package coordinator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestADeletedAccountIsALapseToWhatKnowsOnlyLapses(t *testing.T) {
	err := fmt.Errorf("fount-infra: %w (deleted)", ErrAccountDeleted)
	if !errors.Is(err, ErrAccountDeleted) || !errors.Is(err, ErrAccountLapsed) {
		t.Fatalf("%v", err)
	}
	if errors.Is(fmt.Errorf("%w (canceled)", ErrAccountLapsed), ErrAccountDeleted) {
		t.Fatal("a lapse is a deletion")
	}
}

// sweeper is a mail pass at a time of the test's choosing, with a sweep.
func sweeper(t *testing.T, r *mailRig) func(time.Time) {
	return func(at time.Time) {
		t.Helper()
		r.c.mail.mu.Lock()
		r.c.mail.lastSweep = time.Time{}
		r.c.mail.mu.Unlock()
		r.c.mailPass(context.Background(), at)
	}
}

func TestADeletedAccountsWorkerPausesSilentlyAndGoesAfterTheGrace(t *testing.T) {
	ents, owner := &standing{}, &notices{}
	r := genRig(t, MailConfig{Entitlements: ents, Notices: owner})
	w, mb := r.worker()
	sweep := sweeper(t, r)
	now := time.Now()
	ran := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr})
	sweep(now)
	waitJob(t, r.c, mailJobID(ran))
	if _, err := r.store.Get(w.ID, manifestObject); err != nil {
		t.Fatal(err)
	}

	// Deleted: paused, the edge holds its mail, and the owner hears nothing.
	ents.set(func(s *standing) { s.deleted = true })
	at := now.Add(renewAfter + time.Minute)
	sweep(at)
	if !r.edge.coord.Mailbox(mb.MailboxID).Lapsed || !r.c.Lapsed("acct_1") {
		t.Fatal("not held at the edge")
	}
	d := r.c.mailRenewed(w.ID).Deleted
	if d == nil || !d.At.Equal(at.UTC()) {
		t.Fatalf("deleted %+v", d)
	}
	held := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "After the deletion"})
	sweep(at.Add(time.Minute))
	if act, ok := r.ledger(w.ID).Acted[held]; ok {
		t.Fatalf("a deleted account's mail was acted on: %+v", act)
	}

	// Asked again through the grace: At stays, nothing goes, and a lapse
	// answered meanwhile doesn't start the owner's notices either.
	ents.set(func(s *standing) { s.deleted, s.lapsed = false, true })
	sweep(at.Add(renewRetry + time.Minute))
	ents.set(func(s *standing) { s.deleted, s.lapsed = true, false })
	last := at.Add(deletedGrace - time.Minute)
	sweep(last)
	if d := r.c.mailRenewed(w.ID).Deleted; d == nil || !d.At.Equal(at.UTC()) {
		t.Fatalf("a later answer moved the deletion: %+v", d)
	}
	if _, err := r.c.Worker(w.ID); err != nil {
		t.Fatalf("removed within the grace: %v", err)
	}
	if r.edge.coord.Mailbox(mb.MailboxID).Removed {
		t.Fatal("removed at the edge within the grace")
	}
	// The edge's hold ending doesn't tell them either.
	rn := r.c.mailRenewed(w.ID)
	if rn.Lapsed.HoldUntil.IsZero() {
		t.Fatal("no hold")
	}
	c := r.c.holdNotices(context.Background(), w, rn.clone(), rn.Lapsed.HoldUntil.Add(time.Minute))
	if len(c.Notices) != 0 || len(owner.kinds()) != 0 {
		t.Fatalf("notices %v", owner.kinds())
	}

	// Past the grace, and fount-infra still says so: removed as an owner's
	// list would remove it, in one pass.
	gone := at.Add(deletedGrace + renewRetry)
	sweep(gone)
	if _, err := r.c.Worker(w.ID); !errors.Is(err, ErrNoWorker) {
		t.Fatalf("still there: %v", err)
	}
	if !r.edge.coord.Mailbox(mb.MailboxID).Removed {
		t.Fatal("the edge didn't remove it")
	}
	r.c.mu.Lock()
	releases := slices.Clone(r.c.state.Releases)
	var jobs []string
	for id, j := range r.c.state.Jobs {
		if j.WorkerID == w.ID {
			jobs = append(jobs, id)
		}
	}
	rec, recorded := r.c.state.Removed[w.ID]
	r.c.mu.Unlock()
	if len(releases) != 0 || len(jobs) != 0 {
		t.Fatalf("releases %v, jobs %v", releases, jobs)
	}
	if !recorded || rec.Cause != RemovedAccountDeleted || rec.Account != "acct_1" || !rec.DeletedAt.Equal(at.UTC()) || !rec.At.Equal(gone.UTC()) || rec.Answer != "fount-infra: the account was deleted (deleted)" {
		t.Fatalf("removal %+v", rec)
	}
	if _, err := r.store.Get(w.ID, manifestObject); err == nil {
		t.Fatal("its objects are still stored")
	}
	if k := owner.kinds(); len(k) != 0 {
		t.Fatalf("notices %v", k)
	}

	// The record survives a restart.
	r.start()
	r.c.mu.Lock()
	_, kept := r.c.state.Removed[w.ID]
	r.c.mu.Unlock()
	if !kept {
		t.Fatal("the removal's record was lost")
	}
}

func TestADeletedAccountEntitledAgainWithinTheGraceResumes(t *testing.T) {
	ents, owner := &standing{}, &notices{}
	r := genRig(t, MailConfig{Entitlements: ents, Notices: owner})
	w, mb := r.worker()
	sweep := sweeper(t, r)
	now := time.Now()
	sweep(now)
	ents.set(func(s *standing) { s.deleted = true })
	at := now.Add(renewAfter + time.Minute)
	sweep(at)
	if r.c.mailRenewed(w.ID).Deleted == nil {
		t.Fatal("not deleted")
	}

	// Undone: the edge stops holding, the removal is off, and the owner,
	// who was told nothing, isn't told this.
	ents.set(func(s *standing) { s.deleted = false })
	sweep(at.Add(renewRetry + time.Minute))
	rn := r.c.mailRenewed(w.ID)
	if r.edge.coord.Mailbox(mb.MailboxID).Lapsed || rn.Lapsed != nil || rn.Deleted != nil {
		t.Fatalf("still paused: %+v", rn)
	}
	if k := owner.kinds(); len(k) != 0 {
		t.Fatalf("notices %v", k)
	}
	again := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr})
	sweep(at.Add(renewRetry + 2*time.Minute))
	if r.ledger(w.ID).Acted[again].Outcome != outcomeJob {
		t.Fatal("a resumed worker's mail didn't run")
	}
	waitJob(t, r.c, mailJobID(again))

	// Past what the grace would have been, it stays.
	sweep(at.Add(deletedGrace + renewAfter + time.Hour))
	if _, err := r.c.Worker(w.ID); err != nil {
		t.Fatal(err)
	}

	// Deleted again: a new grace, from then.
	ents.set(func(s *standing) { s.deleted = true })
	later := at.Add(deletedGrace + 2*renewAfter + time.Hour)
	sweep(later)
	if d := r.c.mailRenewed(w.ID).Deleted; d == nil || !d.At.Equal(later.UTC()) {
		t.Fatalf("deleted %+v", d)
	}
	sweep(later.Add(renewRetry + time.Minute))
	if _, err := r.c.Worker(w.ID); err != nil {
		t.Fatalf("removed on the old grace: %v", err)
	}
}

// A firm team's worker follows its team: a deleted answer lapses it, with
// the notices, and never removes it.
func TestAFirmTeamsWorkerIsNotRemovedForADeletedAnswer(t *testing.T) {
	ents, owner := &standing{}, &notices{}
	r := genRig(t, MailConfig{Entitlements: ents, Notices: owner})
	w, _ := r.teamWorker(runnerTeam, "ap@fountbox.com")
	r.c.mu.Lock()
	r.c.state.Workers[w.ID].Account = runnerTeam
	r.c.mu.Unlock()
	sweep := sweeper(t, r)
	now := time.Now()
	ents.set(func(s *standing) { s.deleted = true })
	sweep(now)
	sweep(now.Add(deletedGrace + renewRetry))
	if _, err := r.c.Worker(w.ID); err != nil {
		t.Fatal(err)
	}
	rn := r.c.mailRenewed(w.ID)
	if rn.Deleted != nil || rn.Lapsed == nil {
		t.Fatalf("renewed %+v", rn)
	}
	if k := owner.kinds(); !slices.Contains(k, NoticeLapsed) {
		t.Fatalf("notices %v", k)
	}
}

// The log of a solo account's team still names a worker removeDeleted
// removed: the team can still change it, and the removal is counted.
func TestATeamLogNamingAWorkerRemovedForDeletionStillMoves(t *testing.T) {
	f := newTeamFixture(t)
	f.c.mu.Lock()
	before := securityDigest(f.c.state)
	f.c.mu.Unlock()
	now := time.Now()
	if err := f.c.removeDeleted(f.w2, Deletion{At: now.Add(-deletedGrace)}, fmt.Errorf("fount-infra: %w (deleted)", ErrAccountDeleted), now); err != nil {
		t.Fatal(err)
	}
	f.c.mu.Lock()
	_, there := f.c.state.Workers[f.w2.ID]
	after := securityDigest(f.c.state)
	f.c.mu.Unlock()
	if there || after == before {
		t.Fatalf("still there %v, digest moved %v", there, after != before)
	}
	// A list that still names it, then one that leaves it out.
	f.tt.set("m_reviewer", "maria", RoleAdmin, f.reviewer)
	if err := f.tt.push(f.owner, "acme", nil); err != nil {
		t.Fatalf("a list naming the removed worker: %v", err)
	}
	delete(f.tt.workers, f.w2.ID)
	if err := f.tt.push(f.owner, "acme", nil); err != nil {
		t.Fatalf("a list leaving it out: %v", err)
	}
	if _, err := f.c.Worker(f.w1.ID); err != nil {
		t.Fatal(err)
	}
	c2, err := New(f.c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r := c2.state.Removed[f.w2.ID]; r.Cause != RemovedAccountDeleted {
		t.Fatalf("after a restart: %+v", r)
	}
}
