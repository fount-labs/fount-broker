package coordinator

import (
	"fmt"
	"slices"
	"testing"
)

// The coordinator sends the edge the worker's owners, each with their own
// domain as signer (which clears another recorded one), once per change: a
// pass with nothing new sends nothing.
func TestTheCoordinatorSendsTheOwners(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.pass()
	e := r.edge.coord.Mailbox(mb.MailboxID)
	if e.RoutingVersion != 1 || fmt.Sprint(e.Owners) != "[dana@example.com]" || fmt.Sprint(e.Signers) != "map[dana@example.com:example.com]" {
		t.Fatalf("edge holds %d %v %v", e.RoutingVersion, e.Owners, e.Signers)
	}
	if s := r.settings(w.ID); !s.OwnersSent || s.RoutingVersion != 1 || fmt.Sprint(s.EdgeOwners) != "[dana@example.com]" {
		t.Fatalf("settings after the send %+v", s)
	}
	calls := len(r.edge.coord.Calls())
	r.pass()
	if slices.Contains(r.edge.coord.Calls()[calls:], "POST /coordinator/routing") {
		t.Fatal("a list the edge took was sent again")
	}

	r.c.noteVerifiedEmail(w.Account, "dana@new.example")
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); e.RoutingVersion != 2 || fmt.Sprint(e.Owners) != "[dana@new.example]" {
		t.Fatalf("edge holds %d %v", e.RoutingVersion, e.Owners)
	}
}

// A list a device wrote before the worker was enrolled (its requesters, from
// before owners were worked out) is newer than the coordinator knows: it
// steps past it, replaces it with the owners, and keeps where it got to.
func TestAStaleRoutingVersionStepsPast(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.edge.coord.SetRouting(mb.MailboxID, 5, []string{"old@example.com"})
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); e.RoutingVersion != 6 || fmt.Sprint(e.Owners) != "[dana@example.com]" {
		t.Fatalf("edge holds %d %v", e.RoutingVersion, e.Owners)
	}
	if s := r.settings(w.ID); s.RoutingVersion != 6 {
		t.Fatalf("settings %+v", s)
	}

	// Further ahead than one pass tries: the next pass goes on.
	r.edge.coord.SetRouting(mb.MailboxID, 6+maxRoutingTries+2, []string{"old@example.com"})
	r.c.noteVerifiedEmail(w.Account, "dana@new.example")
	r.pass()
	if s := r.settings(w.ID); s.RoutingVersion != 6+maxRoutingTries || fmt.Sprint(s.EdgeOwners) != "[dana@example.com]" {
		// 7 to 6+maxRoutingTries were tried and refused.
		t.Fatalf("after one pass %+v", s)
	}
	r.pass()
	if s := r.settings(w.ID); s.RoutingVersion != 6+maxRoutingTries+3 || fmt.Sprint(s.EdgeOwners) != "[dana@new.example]" {
		t.Fatalf("after two passes %+v", s)
	}
}

// Owners the edge hasn't taken go on one at a time, each new one in a write
// of its own; owners who left come off at once.
func TestNextOwnersAddsOneAtATime(t *testing.T) {
	for _, c := range []struct {
		taken, wanted []string
		next          string
		more          bool
	}{
		{nil, nil, "[]", false},
		{nil, []string{"a@x.example"}, "[a@x.example]", false},
		{nil, []string{"a@x.example", "b@x.example", "c@x.example"}, "[a@x.example]", true},
		{[]string{"a@x.example"}, []string{"a@x.example", "b@x.example", "c@x.example"}, "[a@x.example b@x.example]", true},
		{[]string{"a@x.example", "b@x.example", "c@x.example"}, []string{"c@x.example"}, "[c@x.example]", false},
		{[]string{"a@x.example", "b@x.example"}, []string{"b@x.example", "d@x.example"}, "[b@x.example d@x.example]", false},
	} {
		next, more := nextOwners(c.taken, c.wanted)
		if fmt.Sprint(next) != c.next || more != c.more {
			t.Errorf("nextOwners(%v, %v) = %v %v, want %s %v", c.taken, c.wanted, next, more, c.next, c.more)
		}
	}
}

func TestSetPausedDropsMailAndTellsTheEdge(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.pass()
	res := r.workerOp(w.ID, "op_pause", "setPaused", switchArgs{On: true})
	if !res.OK || res.Revision != 1 {
		t.Fatalf("setPaused: %+v", res)
	}
	if s := r.settings(w.ID); !s.Paused || !s.PauseUnsent {
		t.Fatalf("settings %+v", s)
	}
	if res := r.workerOp(w.ID, "op_pause2", "setPaused", switchArgs{On: false}); res.OK || res.Code != CodeWorkerChanged {
		t.Fatalf("a stale base: %+v", res)
	}
	id := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr})
	r.pass()
	if !r.edge.coord.Mailbox(mb.MailboxID).Paused {
		t.Fatal("the edge wasn't told")
	}
	if s := r.settings(w.ID); !s.Paused || s.PauseUnsent {
		t.Fatalf("settings after the send %+v", s)
	}
	if a := r.ledger(w.ID).Acted[id]; a.Outcome != outcomeDropped || a.Reason != "the email agent is paused" {
		t.Fatalf("%+v", a)
	}

	if res := r.workerOp(w.ID, "op_resume", "setPaused", switchArgs{On: false, BaseRevision: 1}); !res.OK || res.Revision != 2 {
		t.Fatalf("resume: %+v", res)
	}
	id = r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr})
	r.pass()
	if r.edge.coord.Mailbox(mb.MailboxID).Paused {
		t.Fatal("the edge wasn't told it resumed")
	}
	if a := r.ledger(w.ID).Acted[id]; a.Outcome != outcomeJob {
		t.Fatalf("after resuming %+v", a)
	}
	waitJob(t, r.c, mailJobID(id))
}

// A pause the coordinator hasn't sent drops mail all the same: here, an edge
// with no generation yet to take it.
func TestAnUnsentPauseDropsMail(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, mb := r.worker()
	r.workerOp(w.ID, "op_pause", "setPaused", switchArgs{On: true})
	id := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr})
	r.pass()
	if a := r.ledger(w.ID).Acted[id]; a.Outcome != outcomeDropped || a.Reason != "the email agent is paused" {
		t.Fatalf("%+v", a)
	}
	if s := r.settings(w.ID); !s.PauseUnsent {
		t.Fatalf("settings %+v", s)
	}
}

// The edge's own pause (one from before the worker was enrolled) shows on
// the worker, and its resume too.
func TestTheEdgesPauseShows(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, _ := r.worker()
	paused := true
	r.edge.mu.Lock()
	r.edge.paused = &paused
	r.edge.mu.Unlock()
	r.pass()
	if s := r.settings(w.ID); !s.Paused || s.PauseUnsent || s.PausedRev != 1 {
		t.Fatalf("settings %+v", s)
	}
	running := false
	r.edge.mu.Lock()
	r.edge.paused = &running
	r.edge.mu.Unlock()
	r.pass()
	if s := r.settings(w.ID); s.Paused || s.PausedRev != 2 {
		t.Fatalf("settings %+v", s)
	}
}

// A worker whose owner hasn't connected with a verified email yet keeps the
// list the edge has: an empty first list would refuse all its mail. It goes
// once the email arrives.
func TestOwnersWaitForAVerifiedEmail(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, err := r.c.CreateWorker("acct_1", nil)
	if err != nil {
		t.Fatal(err)
	}
	mb := newMailbox(t, testWorkerAddr)
	r.edge.register(mb)
	if err := r.c.SetMailbox(w.ID, mb); err != nil {
		t.Fatal(err)
	}
	r.edge.coord.SetRouting(mb.MailboxID, 3, []string{"dana@example.com", "old@example.com"})
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); e.RoutingVersion != 3 || fmt.Sprint(e.Owners) != "[dana@example.com old@example.com]" {
		t.Fatalf("the edge's list was replaced: %d %v", e.RoutingVersion, e.Owners)
	}
	if s := r.settings(w.ID); s.OwnersSent {
		t.Fatalf("settings %+v", s)
	}

	r.c.noteVerifiedEmail(w.Account, "dana@example.com")
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); fmt.Sprint(e.Owners) != "[dana@example.com]" {
		t.Fatalf("edge holds %v", e.Owners)
	}
	if s := r.settings(w.ID); !s.OwnersSent {
		t.Fatalf("settings %+v", s)
	}
}

// A team's first owners go together when the edge already had them, as
// requesters or members to notify: re-adding them one per pass would leave
// the rest refused meanwhile, and queue the edge's owner notices.
func TestTheFirstOwnersCountTheEdgesOldList(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.join()
	r.edge.coord.LimitNewOwners(1)
	if err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
		s, err := loadMailSettings(tr)
		if err != nil {
			return err
		}
		s.OwnersSent, s.EdgeOwners = false, nil
		s.OldRequesters = []oldRequester{{Address: "Dana@example.com"}}
		s.OldNoticeOwners = []string{"maria@example.com"}
		return writeJSON(tr, mailSettingsPath, s)
	}); err != nil {
		t.Fatal(err)
	}
	r.edge.coord.SetRouting(r.mb.MailboxID, 2, []string{"dana@example.com", "maria@example.com"})
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com maria@example.com]" {
		t.Fatalf("edge holds %s", got)
	}
	s := r.settings(r.w.ID)
	if !s.OwnersSent || len(s.OldRequesters) != 0 || len(s.OldNoticeOwners) != 0 {
		t.Fatalf("settings %+v", s)
	}
}
