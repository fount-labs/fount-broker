// Package jobweb is a Cloud job's web rule (fount docs/plans/email-only-agents.md
// C5, m4-cloud-runners.md §5.7). The coordinator gives each job its agent's web
// setting; the runner enclave's broker for that job enforces it outside the
// sandbox, since anything in the sandbox, a script included, can reach the
// job's broker socket.
//
//   - Search: tinfoil.websearch runs. Each result carries its page's text, so
//     a job never fetches a page.
//   - Off: tinfoil.websearch is refused.
//
// tinfoil.webfetch is refused for every job.
package jobweb

import (
	"encoding/json"
	"errors"
	"fmt"
)

const (
	ModeSearch = "search"
	ModeOff    = "off"
	// modeFetch is the setting's old widest value, search and fetch. It
	// reads as search wherever it is still found: a stored setting, an old
	// app's setWebAccess or an older coordinator's first frame.
	modeFetch = "fetch"

	DestSearch = "tinfoil.websearch"
	DestFetch  = "tinfoil.webfetch"
)

// Web is a job's rule as the coordinator sends it.
type Web struct {
	Mode string `json:"mode"`
}

// UnmarshalJSON reads a rule, an older coordinator's too: its fetch mode is
// search, and the pages it named ({"urls": […]}) are dropped.
func (w *Web) UnmarshalJSON(b []byte) error {
	var raw struct {
		Mode string          `json:"mode"`
		URLs json.RawMessage `json:"urls"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	w.Mode = Normalize(raw.Mode)
	return nil
}

// Normalize is mode as one of the two, the old fetch as search; anything
// else is returned as it is, for ValidMode to refuse.
func Normalize(mode string) string {
	if mode == modeFetch {
		return ModeSearch
	}
	return mode
}

// ValidMode says mode is search or off.
func ValidMode(mode string) bool {
	return mode == ModeSearch || mode == ModeOff
}

// Check refuses a rule out of range.
func (w *Web) Check() error {
	if !ValidMode(w.Mode) {
		return fmt.Errorf("web mode %q", w.Mode)
	}
	return nil
}

// Rule enforces one job's Web on every connection to its broker socket. A nil
// *Web, or one out of range, is Off.
type Rule struct {
	mode string
}

func NewRule(w *Web) *Rule {
	if w == nil || w.Check() != nil {
		return &Rule{mode: ModeOff}
	}
	return &Rule{mode: w.Mode}
}

var (
	ErrWebOff  = errors.New("this email agent's web access is off")
	ErrNoFetch = errors.New("email agents don't fetch pages: a web search's results carry each page's text")
)

// Gate is broker.Broker's Gate: it refuses a web request the rule doesn't
// allow, and every fetch.
func (r *Rule) Gate(dest string, _ []byte) (func(reply []byte), error) {
	switch dest {
	case DestSearch:
		if r.mode != ModeSearch {
			return nil, ErrWebOff
		}
	case DestFetch:
		return nil, ErrNoFetch
	}
	return nil, nil
}
