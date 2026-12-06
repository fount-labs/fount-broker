package coordinator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/mail/decide"
)

// Web search and fetch in a worker's jobs (m4-cloud-runners.md §5.7; fount
// docs/plans/new-tab-agent-threads.md §9). The searches and fetches go from
// the job, through the runner enclave's broker for the job, sealed to
// Tinfoil's web-search enclave: the coordinator never sees them. What it does
// is decide each job's rule (jobweb.Web) as the job starts, from the worker's
// setting and the thread, and hand it to the job with its credentials. The
// runner's broker enforces it there, outside the sandbox:
//
//   - the setting, setWebAccess: fetch (the default), search, or off;
//   - with fetch, the pages members typed: in a note on the thread, in
//     their own words in an email on it, or in the worker's standing
//     instructions; those a member approved there; and any a search in
//     the job returned.
//
// Any other page waits for a member: the job ends on a fetch question, which
// is answered in the app alone (never emailed, never answered by an emailed
// reply, never forwarded). Approving it resumes the job with the page
// allowed; dismissing it resumes the job told no.

const webSettingsPath = prefixRecord + "web.json"

// webSettings is the worker's web setting. Absent is fetch.
type webSettings struct {
	Mode     string `json:"mode"`
	Revision uint64 `json:"revision"`
}

func loadWebSettings(t *Tree) (*webSettings, error) {
	ws := &webSettings{}
	if _, err := readJSON(t, webSettingsPath, ws); err != nil {
		return nil, err
	}
	if !jobweb.ValidMode(ws.Mode) {
		ws.Mode = jobweb.ModeFetch
	}
	return ws, nil
}

// webReach orders the modes by what they let out.
func webReach(mode string) int {
	switch mode {
	case jobweb.ModeFetch:
		return 2
	case jobweb.ModeSearch:
		return 1
	}
	return 0
}

type webAccessArgs struct {
	Mode         string `json:"mode"`
	BaseRevision uint64 `json:"baseRevision"`
}

// applyWebAccess is setWebAccess {mode, baseRevision}, an admin's.
func (c *Coordinator) applyWebAccess(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	if err := checkID("op", env.OpID); err != nil {
		return OpResult{}, err
	}
	var a webAccessArgs
	if err := decodeArgs(env.Args, &a); err != nil {
		return OpResult{}, err
	}
	if !jobweb.ValidMode(a.Mode) {
		return OpResult{}, fmt.Errorf("%w: mode is fetch, search or off", ErrInvalid)
	}
	hash := argsHash("", env.Kind, a)
	var result OpResult
	err := c.change(workerID, device, func(t *Tree) error {
		ops, err := loadOpLog(t, workerOps)
		if err != nil {
			return err
		}
		if r, ok := retried(ops, env.OpID, hash, 0); ok {
			result = r
			return nil
		}
		ws, err := loadWebSettings(t)
		if err != nil {
			return err
		}
		if err := stale(a.BaseRevision, ws.Revision); err != nil {
			result = refused(ws.Revision, CodeWorkerChanged)
			result.Detail = err.(refusal).detail
			return nil
		}
		ws.Revision++
		ws.Mode = a.Mode
		result = OpResult{OK: true, Revision: ws.Revision}
		ops[env.OpID] = loggedOp{ArgsHash: hash, Revision: ws.Revision, Result: result, At: time.Now().UTC()}
		if err := writeJSON(t, webSettingsPath, ws); err != nil {
			return err
		}
		return saveOpLog(t, workerOps, ops)
	})
	return result, err
}

// jobWebOf is the rule for a job on threadID: the worker's mode and, with
// fetch, the pages members typed or approved (threadPages). members are the
// addresses of the team members who reach the worker (memberAddresses); the
// worker's owner (replySettings.Owner) is one too.
func jobWebOf(t *Tree, threadID string, members []string) (*jobweb.Web, error) {
	ws, err := loadWebSettings(t)
	if err != nil {
		return nil, err
	}
	web := &jobweb.Web{Mode: ws.Mode}
	if ws.Mode != jobweb.ModeFetch || threadID == "" {
		return web, nil
	}
	th, err := loadThread(t, threadID)
	if err != nil {
		// A job without its thread fails on its scope (jobScopeOf); it gets
		// no pages here.
		return web, nil
	}
	rs, err := loadReplySettings(t)
	if err != nil {
		return nil, err
	}
	instructions, err := t.Read(instructionsPath)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	is := map[string]bool{}
	for _, a := range append(members, rs.Owner) {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			is[a] = true
		}
	}
	web.URLs = threadPages(th, is, instructions)
	return web, nil
}

// maxInstructionScan bounds how much of the standing instructions are read
// for pages: as much as setup takes.
const maxInstructionScan = maxSetupInstruction

// threadPages is the pages members typed or allowed for a job on th, up to
// jobweb.MaxURLs: each fetch question answered yes, newest first; each page
// the worker's standing instructions name (instructions.md, which only an
// admin writes: setup and PUT root, never a job); then, newest first, each
// page a note names and each a member wrote in their own email on th
// (memberWords). Notes are only ever a member's (sendNote, startThread).
func threadPages(th *threadRecord, members map[string]bool, instructions []byte) []string {
	var keys []string
	seen := map[string]bool{}
	add := func(texts ...string) {
		for _, k := range jobweb.InText(texts...) {
			if !seen[k] && len(keys) < jobweb.MaxURLs {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	for i := len(th.Entries) - 1; i >= 0; i-- {
		if e := th.Entries[i]; e.approvedFetch() {
			if k := jobweb.Key(e.Fetch); k != "" && !seen[k] && len(keys) < jobweb.MaxURLs {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	add(instructionText(instructions))
	for i := len(th.Entries) - 1; i >= 0; i-- {
		switch e := th.Entries[i]; {
		case e.Kind == entryNote:
			add(e.Text)
		case e.Kind == entryMail && e.Mail.memberWords(members):
			add(e.Mail.Instruction)
		}
	}
	return keys
}

// instructionText is the standing instructions to read for pages: at most
// maxInstructionScan bytes, cut at a space so no page is cut short.
func instructionText(b []byte) string {
	if len(b) <= maxInstructionScan {
		return string(b)
	}
	b = b[:maxInstructionScan]
	if i := bytes.LastIndexFunc(b, unicode.IsSpace); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// memberWords says m's Instruction is words a member wrote: m is an email
// a member sent (their address is in members), the mail check proved it
// theirs (a signed request, reply or copy, which decide gives only a
// requester's mail with their domain's usable DKIM signature), it was never
// held (a stranger's email, or one Fount couldn't check, run by hand still
// counts as the stranger's), and intake split the sender's own words from
// anything forwarded or quoted with certainty (Own). An outside requester's
// mail, however signed, isn't a member's.
func (m *mailEntry) memberWords(members map[string]bool) bool {
	if m == nil || !m.Own || m.Instruction == "" || m.Unread || m.CheckError || m.Held != "" {
		return false
	}
	if m.Signed == "" && m.Signer == "" {
		return false
	}
	switch m.Verdict {
	case string(decide.Request), string(decide.Context), verdictThreadReply:
	default:
		return false
	}
	return members[strings.ToLower(strings.TrimSpace(m.Sender))]
}

func (e threadEntry) approvedFetch() bool {
	return e.Kind == entryQuestion && e.Fetch != "" && e.State == questionAnswered && e.Answer != nil && !e.Answer.Skipped && e.Answer.Via == viaApp
}

var (
	fetchApproved = json.RawMessage(`{"approved":true}`)
	fetchDenied   = json.RawMessage(`{"approved":false}`)
)

// applyFetchQuestion settles a fetch question: answerQuestion approves the
// page (any text or form is ignored), dismissQuestion turns it down. It is
// never forwarded: a page a requester outside Fount approved by email is
// still one no member saw.
func (c *Coordinator) applyFetchQuestion(th *threadRecord, q *threadEntry, device, kind string, rev uint64, now time.Time) ([]string, effects, error) {
	ans, payload := questionAnswer{Device: device, Via: viaApp, At: now}, fetchApproved
	switch kind {
	case "forwardQuestion":
		return nil, effects{}, fmt.Errorf("%w: a page to fetch is approved in Fount", ErrInvalid)
	case "dismissQuestion":
		ans.Skipped, payload = true, fetchDenied
	}
	fx, err := c.settleQuestion(th, q, ans, payload, rev)
	return []string{q.ID}, fx, err
}
