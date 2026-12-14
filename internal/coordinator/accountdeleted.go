package coordinator

import (
	"context"
	"fmt"
	"log"
	"maps"
	"time"
)

// A deleted account's workers (fount account-deletion-removes-agents.md
// §3.3). The owner removing them, signed, is the way they should go; this is
// the backstop for an account deleted with its workers still running.
// fount-infra holds no mailbox ids and isn't attested, so it may only say
// that the account was deleted (ErrAccountDeleted, on the renewal renew.go
// asks for each of the account's workers); what that means is the
// coordinator's to decide:
//
//   - the worker is paused at the edge as a lapse pauses it (lapse.go), but
//     its owner is told nothing, at any step: they asked to be deleted;
//   - Renewed.Deleted keeps when fount-infra first said so, which later
//     answers don't move;
//   - once deletedGrace has passed since then, and fount-infra says it
//     again, the worker is removed as an owner's list leaving it out
//     removes it (commitEntry): it and its jobs leave the state, its mailbox
//     is queued on State.Releases for the mail pass to remove at the edge,
//     in the same security commit, and its stored objects are deleted;
//   - fount-infra entitling the account again within the grace resumes it,
//     and calls the removal off.
//
// No owner signed the removal, so nothing is appended to the team's log,
// which only an admin's device or the proofs it checks may write. The
// commit records it in State.Removed instead, with its cause and the answer
// that triggered it, and securityDigest binds that to the vault's count. The
// log of a solo account's team, whose id is the account, may then name a
// worker the state no longer has; commitEntry takes one State.Removed names
// as gone, so the rest of the team (a member the account invited) can still
// change it.
//
// A firm team's worker is billed to its team, so a member's deletion doesn't
// remove it: on any refusal it lapses as before (renew.go).

// RemovedAccountDeleted is a removal's cause when fount-infra said the
// worker's account was deleted.
const RemovedAccountDeleted = "fount-infra: account deleted"

// Deletion is a worker paused because its account was deleted, kept in its
// Renewed.
type Deletion struct {
	// At is when fount-infra first answered that it was deleted.
	At time.Time `json:"at"`
}

// Removal is a worker the coordinator removed on its own, kept in
// State.Removed.
type Removal struct {
	Account string `json:"account"`
	Cause   string `json:"cause"`
	// Answer is fount-infra's refusal that removed it, and DeletedAt when
	// fount-infra first said the account was deleted.
	Answer    string    `json:"answer"`
	DeletedAt time.Time `json:"deletedAt"`
	At        time.Time `json:"at"`
}

// accountDeleted applies fount-infra's answer that w's account was deleted:
// the worker is paused and the edge holds its mail, as lapsed does, with no
// notice. It returns the Renewed to keep.
func (c *Coordinator) accountDeleted(ctx context.Context, w Worker, r Renewed, now time.Time, cause error) Renewed {
	r = failed(r, now, cause)
	if r.Deleted == nil {
		r.Deleted = &Deletion{At: now.UTC()}
		log.Printf("worker %s: paused, as fount-infra says its account was deleted; removed if it still says so after %s", w.ID, now.Add(deletedGrace).UTC().Format(time.RFC3339))
	}
	if r.Lapsed == nil {
		r.Lapsed = &Lapse{At: now.UTC()}
	}
	c.holdAtEdge(ctx, w, &r)
	return r
}

// removeDeleted removes w, whose account fount-infra has said was deleted
// since d, in one security commit that records why. answer is fount-infra's
// refusal this pass. A worker with a job running is left for the next pass.
func (c *Coordinator) removeDeleted(w Worker, d Deletion, answer error, now time.Time) error {
	unlock := c.lockTeam("", []string{w.ID})
	defer unlock()
	c.mu.Lock()
	cur := c.state.Workers[w.ID]
	switch {
	case cur == nil:
		c.mu.Unlock()
		return nil
	case isFirmTeam(cur.Account):
		c.mu.Unlock()
		return fmt.Errorf("it has joined a firm team, which pays for it")
	case c.busy[w.ID]:
		c.mu.Unlock()
		return fmt.Errorf("worker %s: %w", w.ID, ErrBusy)
	}
	removed := *cur
	unforget := c.forgetLocked([]Worker{removed})
	oldRemoved := c.state.Removed
	c.state.Removed = maps.Clone(oldRemoved)
	if c.state.Removed == nil {
		c.state.Removed = map[string]Removal{}
	}
	c.state.Removed[w.ID] = Removal{Account: removed.Account, Cause: RemovedAccountDeleted, Answer: answer.Error(), DeletedAt: d.At.UTC(), At: now.UTC()}
	err := c.commitSecurity(func() {
		unforget()
		c.state.Removed = oldRemoved
	})
	if err == nil {
		delete(c.locks, w.ID)
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("worker %s: removed, cause %q: fount-infra has said its account %s was deleted since %s", w.ID, RemovedAccountDeleted, removed.Account, d.At.UTC().Format(time.RFC3339))
	c.deleteObjects(removed)
	return nil
}
