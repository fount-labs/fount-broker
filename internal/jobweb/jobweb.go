// Package jobweb is a Cloud job's web rule (fount docs/plans/new-tab-agent-threads.md §9,
// m4-cloud-runners.md §5.7). The coordinator gives each job its agent's web setting and the
// pages members typed or approved; the runner enclave's broker for that job
// enforces it outside the sandbox, since anything in the sandbox, a script included, can reach
// the job's broker socket.
//
//   - Off: tinfoil.websearch and tinfoil.webfetch are refused.
//   - Search: tinfoil.webfetch is refused.
//   - Fetch: a fetch runs when every URL it names is a page the coordinator allowed or one a
//     search in this job returned. Anything else is refused: the agent asks a member first, and
//     the coordinator allows the page for the job that resumes.
package jobweb

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

const (
	ModeFetch  = "fetch"
	ModeSearch = "search"
	ModeOff    = "off"

	DestSearch = "tinfoil.websearch"
	DestFetch  = "tinfoil.webfetch"

	// MaxURLs and MaxURLBytes bound the pages a job is given.
	MaxURLs     = 256
	MaxURLBytes = 2048
	// maxSeen bounds the pages a job's searches can add.
	maxSeen = 4096
)

// Web is a job's rule as the coordinator sends it.
type Web struct {
	Mode string `json:"mode"`
	// URLs are page keys (Key) members typed, in a note or their own words in an email on the
	// job's thread or in the agent's standing instructions, or approved on the thread.
	URLs []string `json:"urls,omitempty"`
}

// ValidMode says mode is one of the three.
func ValidMode(mode string) bool {
	return mode == ModeFetch || mode == ModeSearch || mode == ModeOff
}

// Check refuses a rule out of range.
func (w *Web) Check() error {
	if !ValidMode(w.Mode) {
		return fmt.Errorf("web mode %q", w.Mode)
	}
	if len(w.URLs) > MaxURLs {
		return fmt.Errorf("web has %d URLs, at most %d", len(w.URLs), MaxURLs)
	}
	if w.Mode != ModeFetch && len(w.URLs) > 0 {
		return errors.New("only a fetch rule names URLs")
	}
	for _, u := range w.URLs {
		if len(u) > MaxURLBytes || Key(u) != u {
			return fmt.Errorf("web URL %.80q isn't a page key", u)
		}
	}
	return nil
}

// fetchable is policy's fetchURLPattern: an https URL with an ASCII host, no user info and no
// whitespace. A key is only ever made of one.
var fetchable = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/\S*)?$`)

// Key is the page a URL names, compared as a fetch would ask for it: https, the fragment (which
// the site never sees) dropped, the host lowercased without trailing dots or leading "www."s,
// no :443, and an empty path as "/". The rest stays byte for byte, since a path or query can
// carry data. "" for anything that isn't an http(s) URL a fetch could name. It works on the
// string, not a parsed URL, so fount's TypeScript twin (src/lib/tools/webPage.ts) gives the same
// answer.
func Key(raw string) string {
	rest, ok := cutSchemeFold(raw)
	if !ok {
		return ""
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	if strings.Contains(authority, "@") {
		return ""
	}
	host, port := authority, ""
	if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		host, port = authority[:i], authority[i:]
	}
	host = strings.TrimRight(strings.ToLower(host), ".")
	for strings.HasPrefix(host, "www.") {
		host = host[len("www."):]
	}
	if host == "" {
		return ""
	}
	if port == ":443" {
		port = ""
	}
	if tail == "" || tail[0] == '?' {
		tail = "/" + tail
	}
	key := "https://" + host + port + tail
	if !fetchable.MatchString(key) {
		return ""
	}
	return key
}

func cutSchemeFold(raw string) (string, bool) {
	for _, scheme := range []string{"https://", "http://"} {
		if len(raw) >= len(scheme) && strings.EqualFold(raw[:len(scheme)], scheme) {
			return raw[len(scheme):], true
		}
	}
	return "", false
}

// urlInText is fount's URL_IN_TEXT (src/lib/tools/webAccess.ts): a URL, or a bare domain, in
// what someone wrote.
var urlInText = regexp.MustCompile(`(?i)\b(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::\d{1,5})?(?:[/?#][^\s<>"'` + "`" + `]*)?`)

// InText is the page keys named in texts a member wrote, a bare domain naming its home page, in
// the order first named.
func InText(texts ...string) []string {
	var keys []string
	seen := map[string]bool{}
	for _, text := range texts {
		for _, match := range urlInText.FindAllString(text, -1) {
			written := trimURLEnd(match)
			if _, ok := cutSchemeFold(written); !ok {
				written = "https://" + written
			}
			if k := Key(written); k != "" && len(k) <= MaxURLBytes && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	return keys
}

// trimURLEnd drops sentence punctuation after a URL, and a closing bracket it didn't open.
func trimURLEnd(u string) string {
	for u != "" {
		last := u[len(u)-1]
		switch {
		case strings.IndexByte(".,;:!?'\"", last) >= 0:
			u = u[:len(u)-1]
		case last == ')' && strings.Count(u, "(") < strings.Count(u, ")"):
			u = u[:len(u)-1]
		case last == ']' && strings.Count(u, "[") < strings.Count(u, "]"):
			u = u[:len(u)-1]
		default:
			return u
		}
	}
	return u
}

// Rule enforces one job's Web on every connection to its broker socket. A nil *Web is Off.
type Rule struct {
	mode    string
	allowed map[string]bool

	mu   sync.Mutex
	seen map[string]bool
}

func NewRule(w *Web) *Rule {
	r := &Rule{mode: ModeOff, allowed: map[string]bool{}, seen: map[string]bool{}}
	if w == nil || w.Check() != nil {
		return r
	}
	r.mode = w.Mode
	for _, u := range w.URLs {
		r.allowed[u] = true
	}
	return r
}

var (
	ErrWebOff     = errors.New("this email agent's web access is off")
	ErrFetchOff   = errors.New("this email agent may search the web but not fetch pages")
	ErrNotAllowed = errors.New("a member hasn't seen this page: no search in this job returned it, and no member wrote it or approved it")
)

// Gate is broker.Broker's Gate: it refuses a web request the rule doesn't allow, and for a
// search returns what reads its reply for the pages it found.
func (r *Rule) Gate(dest string, body []byte) (func(reply []byte), error) {
	switch dest {
	case DestSearch:
		if r.mode == ModeOff {
			return nil, ErrWebOff
		}
		return r.observe, nil
	case DestFetch:
		switch r.mode {
		case ModeOff:
			return nil, ErrWebOff
		case ModeSearch:
			return nil, ErrFetchOff
		}
		urls, err := fetchURLs(body)
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, u := range urls {
			k := Key(u)
			if k == "" || (!r.allowed[k] && !r.seen[k]) {
				return nil, fmt.Errorf("%w: %.200s", ErrNotAllowed, u)
			}
		}
		return nil, nil
	}
	return nil, nil
}

func fetchURLs(body []byte) ([]string, error) {
	var call struct {
		Params struct {
			Arguments struct {
				URLs []string `json:"urls"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &call); err != nil {
		return nil, fmt.Errorf("a fetch's body: %w", err)
	}
	if len(call.Params.Arguments.URLs) == 0 {
		return nil, errors.New("a fetch names no URLs")
	}
	return call.Params.Arguments.URLs, nil
}

// observe records the pages a search reply returned.
func (r *Rule) observe(reply []byte) {
	urls := ResultURLs(reply)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range urls {
		if len(r.seen) >= maxSeen {
			return
		}
		if k := Key(u); k != "" {
			r.seen[k] = true
		}
	}
}

// ResultURLs is the url of each result in the web-search enclave's reply to a search: one
// JSON-RPC message, or an SSE stream of them, whose result carries {results: [{url}]} as
// structuredContent or as JSON text, as fount's parseMcpReply reads it.
func ResultURLs(reply []byte) []string {
	var urls []string
	for _, msg := range rpcMessages(reply) {
		var m struct {
			Result *struct {
				StructuredContent *searchResult `json:"structuredContent"`
				Content           []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if json.Unmarshal(msg, &m) != nil || m.Result == nil {
			continue
		}
		results := m.Result.StructuredContent
		if results == nil {
			for _, c := range m.Result.Content {
				var parsed searchResult
				if c.Type == "text" && json.Unmarshal([]byte(c.Text), &parsed) == nil {
					results = &parsed
					break
				}
			}
		}
		if results == nil {
			continue
		}
		for _, hit := range results.Results {
			if hit.URL != "" {
				urls = append(urls, hit.URL)
			}
		}
	}
	return urls
}

type searchResult struct {
	Results []struct {
		URL string `json:"url"`
	} `json:"results"`
}

// rpcMessages is the reply as one JSON message, or each SSE event's data.
func rpcMessages(reply []byte) [][]byte {
	trimmed := bytes.TrimSpace(reply)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return [][]byte{trimmed}
	}
	var out [][]byte
	normalized := bytes.ReplaceAll(reply, []byte("\r\n"), []byte("\n"))
	for event := range bytes.SplitSeq(normalized, []byte("\n\n")) {
		var data [][]byte
		for line := range bytes.SplitSeq(event, []byte("\n")) {
			if rest, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				data = append(data, bytes.TrimPrefix(rest, []byte(" ")))
			}
		}
		if len(data) > 0 {
			out = append(out, bytes.Join(data, []byte("\n")))
		}
	}
	return out
}
