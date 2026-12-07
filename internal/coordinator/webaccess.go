package coordinator

import (
	"fmt"
	"time"

	"github.com/fount-labs/fount-broker/internal/jobweb"
)

// Web search in a worker's jobs (m4-cloud-runners.md §5.7; fount
// docs/plans/email-only-agents.md C5). Searches go from the job, through the
// runner enclave's broker for the job, sealed to Tinfoil's web-search
// enclave: the coordinator never sees them. What it does is give each job
// its rule (jobweb.Web) as the job starts, from the worker's setting
// (setWebAccess: search, the default, or off), with its credentials. The
// runner's broker enforces it there, outside the sandbox. No job fetches a
// page: each search result carries its page's text.

const webSettingsPath = prefixRecord + "web.json"

// webSettings is the worker's web setting. Absent is search, and so is the
// old fetch (search and fetch).
type webSettings struct {
	Mode     string `json:"mode"`
	Revision uint64 `json:"revision"`
}

func loadWebSettings(t *Tree) (*webSettings, error) {
	ws := &webSettings{}
	if _, err := readJSON(t, webSettingsPath, ws); err != nil {
		return nil, err
	}
	if ws.Mode = jobweb.Normalize(ws.Mode); !jobweb.ValidMode(ws.Mode) {
		ws.Mode = jobweb.ModeSearch
	}
	return ws, nil
}

// webReach orders the modes by what they let out.
func webReach(mode string) int {
	if jobweb.Normalize(mode) == jobweb.ModeOff {
		return 0
	}
	return 1
}

type webAccessArgs struct {
	Mode         string `json:"mode"`
	BaseRevision uint64 `json:"baseRevision"`
}

// applyWebAccess is setWebAccess {mode, baseRevision}, an admin's. An old
// app's fetch is search.
func (c *Coordinator) applyWebAccess(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	if err := checkID("op", env.OpID); err != nil {
		return OpResult{}, err
	}
	var a webAccessArgs
	if err := decodeArgs(env.Args, &a); err != nil {
		return OpResult{}, err
	}
	if a.Mode = jobweb.Normalize(a.Mode); !jobweb.ValidMode(a.Mode) {
		return OpResult{}, fmt.Errorf("%w: mode is search or off", ErrInvalid)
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

// jobWebOf is the rule for a job: the worker's setting.
func jobWebOf(t *Tree) (*jobweb.Web, error) {
	ws, err := loadWebSettings(t)
	if err != nil {
		return nil, err
	}
	return &jobweb.Web{Mode: ws.Mode}, nil
}
