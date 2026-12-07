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

// An account with no verified email kept isn't an owner yet: the edge's
// list is empty until it connects, then it is the account's email.
func TestAnOwnerIsKnownByAVerifiedEmail(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.forgetEmail(w.Account)
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); len(e.Owners) != 0 {
		t.Fatalf("edge holds %v", e.Owners)
	}
	if s := r.settings(w.ID); !s.OwnersSent {
		t.Fatalf("settings %+v", s)
	}
	r.c.noteVerifiedEmail(w.Account, "dana@new.example")
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); fmt.Sprint(e.Owners) != "[dana@new.example]" {
		t.Fatalf("edge holds %v", e.Owners)
	}
}

// forgetEmail drops account's verified email, as for an account that hasn't
// connected since emails were kept.
func (r *mailRig) forgetEmail(account string) {
	r.c.mu.Lock()
	delete(r.c.state.AccountEmails, account)
	r.c.mu.Unlock()
}

// sentOwners has the settings and the edge say the edge took owners.
func (r *mailRig) sentOwners(w Worker, mb Mailbox, owners ...string) {
	r.t.Helper()
	r.edge.coord.SetRouting(mb.MailboxID, 2, owners)
	if err := r.c.changeMailSettings(w.ID, func(s *MailSettings) bool {
		s.OwnersSent, s.EdgeOwners, s.RoutingVersion = true, owners, 2
		return true
	}); err != nil {
		r.t.Fatal(err)
	}
}

// The last known owner leaving comes off the edge's list even while
// another member hasn't connected with a verified email: an empty list is
// right when no known person owns the worker.
func TestTheLastKnownOwnerComesOffWhileAnotherIsUnknown(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.join()
	r.forgetEmail("acme")
	r.sentOwners(r.w, r.mb, "maria@example.com")
	r.tt.drop("m_reviewer")
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if got := r.edgeOwners(); got != "[]" {
		t.Fatalf("edge holds %s", got)
	}
}

// joinUnknown lists maria with her device, but her account has no verified
// email kept yet.
func (r *teamMailRig) joinUnknown() {
	r.t.Helper()
	r.tt.set("m_reviewer", "maria", RoleReviewer, r.reviewer)
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		r.t.Fatal(err)
	}
}

// A worker sends its known owners at once, whoever else isn't known yet.
func TestAWorkerSendsItsKnownOwnersAtOnce(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.joinUnknown()
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com]" {
		t.Fatalf("edge holds %s", got)
	}
}

// A known member leaving comes off while another member isn't known yet.
func TestARemovalGoesWhileAnotherMemberIsUnknown(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	bob := newTestDevice(t)
	r.c.noteVerifiedEmail("bob", "bob@example.com")
	r.tt.set("m_bob", "bob", RoleReviewer, bob)
	r.joinUnknown()
	r.sentOwners(r.w, r.mb, "bob@example.com", "dana@example.com")
	r.tt.drop("m_bob")
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com]" {
		t.Fatalf("after bob left the edge holds %s", got)
	}
}

// A team whose state can't be read sends no list: nothing is known of its
// owners, and an empty list would refuse their mail.
func TestAnUnreadableTeamSendsNoOwners(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.sentOwners(r.w, r.mb, "dana@example.com")
	r.c.mu.Lock()
	team := r.c.state.Teams["acme"]
	team.state = nil
	team.Log[0].Seq = 99
	r.c.mu.Unlock()
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com]" {
		t.Fatalf("edge holds %s", got)
	}
}

// An owner whose domain the edge wouldn't take as a signer, as an IDN, is
// sent without one: the rest of the list still goes.
func TestAnOwnerOnAnUnusualDomainDoesntBlockTheList(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.join()
	r.c.noteVerifiedEmail("maria", "maria@exämple.de")
	r.pass()
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com maria@exämple.de]" {
		t.Fatalf("edge holds %s", got)
	}
}
