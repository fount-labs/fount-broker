package coordinator

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/fount-labs/fount-broker/internal/jobweb"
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
//   - with fetch, the pages a member named in a note on the thread, or
//     approved there, as well as any a search in the job returned.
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
// fetch, the pages a member approved on the thread, then those named in its
// notes, newest first, up to jobweb.MaxURLs.
func jobWebOf(t *Tree, threadID string) (*jobweb.Web, error) {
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
	web.URLs = threadPages(th)
	return web, nil
}

// threadPages is the pages members allowed on th: each fetch question
// answered yes, and each page a note names. Notes are only ever a member's
// (sendNote, startThread); email is a mail entry and never counts.
func threadPages(th *threadRecord) []string {
	var keys []string
	seen := map[string]bool{}
	add := func(k string) {
		if k != "" && !seen[k] && len(keys) < jobweb.MaxURLs {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for i := len(th.Entries) - 1; i >= 0; i-- {
		if e := th.Entries[i]; e.approvedFetch() {
			add(jobweb.Key(e.Fetch))
		}
	}
	for i := len(th.Entries) - 1; i >= 0; i-- {
		if e := th.Entries[i]; e.Kind == entryNote {
			for _, k := range jobweb.InText(e.Text) {
				add(k)
			}
		}
	}
	return keys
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
