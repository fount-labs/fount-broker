package coordinator

import (
	"errors"
	"fmt"
	"maps"
	"time"
)

// The mail operation on the worker's settings. Who may email a worker is its
// owners (owners.go), worked out from its team, so nothing here names them.
// It names the revision of the part it changes as its base (decision 5): a
// stale one is WORKER_CHANGED and changes nothing, so of two admins the first
// wins.
//
//	setPaused       {on, baseRevision}            the worker's pause; the mail loop tells the edge (mailpush.go)

// Who may apply each of these is opRoles' (members.go): the account API
// checks the caller's role on the worker before any operation is applied. The
// coordinator's own changes (mail arriving, jobs ending) aren't operations.

const (
	CodeFountboxAddress     OpCode = "FOUNTBOX_ADDRESS"
	CodeRecipientNotAllowed OpCode = "RECIPIENT_NOT_ALLOWED"
	CodeWorkerChanged       OpCode = "WORKER_CHANGED"
	CodeNoMailbox           OpCode = "NO_MAILBOX"
)

func init() {
	maps.Copy(opMessages, map[OpCode]string{
		CodeFountboxAddress:     "An email agent can't send work to another email agent.",
		CodeRecipientNotAllowed: "That address isn't one of this email agent's owners.",
		CodeWorkerChanged:       "This email agent's settings changed since you looked. Look again, then try.",
		CodeNoMailbox:           "This email agent has no address yet.",
	})
}

// The worker operations on mail settings.

type switchArgs struct {
	On           bool   `json:"on"`
	BaseRevision uint64 `json:"baseRevision"`
}

var mailWorkerOps = map[string]func() any{
	"setPaused": func() any { return &switchArgs{} },
}

func isMailWorkerOp(kind string) bool {
	_, ok := mailWorkerOps[kind]
	return ok
}

// applyMailWorkerOp checks and applies a worker operation on the mail
// settings, logged with the worker's other operations for retries.
func (c *Coordinator) applyMailWorkerOp(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	if err := checkID("op", env.OpID); err != nil {
		return OpResult{}, err
	}
	args := mailWorkerOps[env.Kind]()
	if err := decodeArgs(env.Args, args); err != nil {
		return OpResult{}, err
	}
	hash := argsHash("", env.Kind, args)
	var result OpResult
	owed := false
	err := c.changeThen(workerID, device, func(t *Tree) error {
		ops, err := loadOpLog(t, workerOps)
		if err != nil {
			return err
		}
		if r, ok := retried(ops, env.OpID, hash, 0); ok {
			result = r
			return nil
		}
		mb, err := loadMailbox(t)
		if errors.Is(err, ErrNoMailbox) {
			result = refused(0, CodeNoMailbox)
			return nil
		}
		if err != nil {
			return err
		}
		s, err := loadMailSettings(t)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		rev, err := c.applyMailSettingsOp(mb, s, args, env.Kind, now)
		var r refusal
		if errors.As(err, &r) {
			result = refused(rev, r.code)
			result.Detail = r.detail
			return nil
		}
		if err != nil {
			return err
		}
		result = OpResult{OK: true, Revision: rev}
		ops[env.OpID] = loggedOp{ArgsHash: hash, Revision: rev, Result: result, At: now}
		owed = s.PauseUnsent
		if err := writeJSON(t, mailSettingsPath, s); err != nil {
			return err
		}
		return saveOpLog(t, workerOps, ops)
	}, func() {
		// The edge hears of a pause on the next pass, now.
		if owed && c.mail != nil {
			c.mail.kick(workerID)
		}
	})
	return result, err
}

// stale is WORKER_CHANGED unless base is the part's revision now.
func stale(base, current uint64) error {
	if base != current {
		return refusal{code: CodeWorkerChanged, detail: map[string]string{"revision": fmt.Sprint(current)}}
	}
	return nil
}

// applyMailSettingsOp changes s and returns the changed part's revision, or
// on a refusal its revision as it stands.
func (c *Coordinator) applyMailSettingsOp(_ *Mailbox, s *MailSettings, args any, kind string, _ time.Time) (uint64, error) {
	if a, ok := args.(*switchArgs); ok && kind == "setPaused" {
		if err := stale(a.BaseRevision, s.PausedRev); err != nil {
			return s.PausedRev, err
		}
		if s.Paused != a.On {
			s.Paused = a.On
			s.PausedRev++
			s.PauseUnsent = true
		}
		return s.PausedRev, nil
	}
	return 0, fmt.Errorf("%w: no mail operation %q", ErrInvalid, kind)
}
