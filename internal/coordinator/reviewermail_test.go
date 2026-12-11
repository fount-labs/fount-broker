package coordinator

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// teamMailRig is a sending, enrolled mail rig whose worker is in a team:
// dana, its admin, owns it by her account's verified email; maria, once she
// joins, is a reviewer who owns it too.
type teamMailRig struct {
	*sendRig
	tt       *testTeam
	owner    testDevice
	reviewer testDevice
}

func newTeamMailRig(t *testing.T, mode string) *teamMailRig {
	t.Helper()
	return newTeamMailRigOwned(t, mode, "dana@example.com")
}

// newTeamMailRigOwned is newTeamMailRig with owner as the reply owner, or
// none when it's empty.
func newTeamMailRigOwned(t *testing.T, mode, owner string) *teamMailRig {
	t.Helper()
	r := genRig(t, MailConfig{Send: true})
	old := sendBackoff
	sendBackoff = func(int) time.Duration { return 0 }
	t.Cleanup(func() { sendBackoff = old })
	se := newFakeSendEdge(t)
	r.edge.mu.Lock()
	r.edge.send = se
	r.edge.mu.Unlock()
	r.runner.events = eventsWith(summaryWith(t, func(p map[string]any) {
		p["state"], p["text"], p["steps"] = "ready_for_review", agentAnswer, []any{}
		delete(p, "question")
	}))
	tr := &teamMailRig{owner: newTestDevice(t), reviewer: newTestDevice(t)}
	tr.tt = newTestTeam(t, r.c, "acme")
	tr.tt.set("m_owner", "acme", RoleAdmin, tr.owner)
	if err := tr.tt.push(tr.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	w, err := tr.tt.addWorker(tr.owner, "acme", mustDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	r.c.noteAccountEmail("acme", "dana@example.com")
	mb := newMailbox(t, testWorkerAddr)
	r.edge.register(mb)
	if err := r.c.SetMailbox(w.ID, mb); err != nil {
		t.Fatal(err)
	}
	if res := r.workerOp(w.ID, "op_mode", "setReplyMode", replyArgs(mode, owner)); !res.OK {
		t.Fatalf("setReplyMode: %+v", res)
	}
	w, _ = r.c.Worker(w.ID)
	tr.sendRig = &sendRig{mailRig: r, send: se, w: w, mb: mb}
	return tr
}

// join lists maria as a reviewer with her device; her account's verified
// email is maria@example.com, whatever the list says.
func (r *teamMailRig) join() {
	r.t.Helper()
	r.c.noteVerifiedEmail("maria", r.reviewer.caller("maria").Device, "maria@example.com")
	r.tt.set("m_reviewer", "maria", RoleReviewer, r.reviewer)
	r.tt.update("m_reviewer", func(m *ListMember) { m.Email = "maria@list.example" })
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		r.t.Fatal(err)
	}
}

func (r *teamMailRig) sentRaw(id string) string {
	r.send.mu.Lock()
	defer r.send.mu.Unlock()
	return string(r.send.raw[id])
}

func (r *teamMailRig) edgeOwners() string {
	return fmt.Sprint(r.edge.coord.Mailbox(r.mb.MailboxID).Owners)
}

// A member who joins is an owner: on the edge's list, and their email
// runs. Leaving takes them off it, and their email is then dropped.
func TestAMemberWhoJoinsIsAnOwner(t *testing.T) {
	r := newTeamMailRig(t, modeNotify)
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com]" {
		t.Fatalf("before maria joins the edge holds %s", got)
	}
	r.join()
	r.c.mail.mu.Lock()
	kicked := r.c.mail.kicked[r.w.ID]
	r.c.mail.mu.Unlock()
	if !kicked {
		t.Fatal("a list change didn't kick the team's worker")
	}
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com maria@example.com]" {
		t.Fatalf("the edge holds %s", got)
	}
	calls := len(r.edge.coord.Calls())
	r.pass()
	if slices.Contains(r.edge.coord.Calls()[calls:], "POST /coordinator/routing") {
		t.Fatal("a list the edge took was sent again")
	}
	id := r.edge.deliver(r.mb, email{from: "maria@example.com", to: testWorkerAddr, subject: "Please file it"})
	r.pass()
	if a := r.ledger(r.w.ID).Acted[id]; a.Outcome != outcomeJob {
		t.Fatalf("maria's email: %+v", a)
	}
	waitJob(t, r.c, mailJobID(id))

	r.tt.drop("m_reviewer")
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com]" {
		t.Fatalf("after maria left the edge holds %s", got)
	}
	id = r.edge.deliver(r.mb, email{from: "maria@example.com", to: testWorkerAddr, subject: "Again"})
	r.pass()
	if a := r.ledger(r.w.ID).Acted[id]; a.Outcome != outcomeDropped {
		t.Fatalf("maria's email after leaving: %+v", a)
	}
}

// A question goes to the owner who asked, by email, and no one hears of it
// in Fount.
func TestAQuestionGoesToWhoeverAsked(t *testing.T) {
	r := newTeamMailRig(t, modeNotify)
	r.join()
	r.pass()
	r.runner.events = eventsWith(goodSummary)
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Bank statements"})
	r.pass()
	waitJob(t, r.c, mailJobID(id))
	r.waitStatus(r.w.ID, onlyThread(t, r.threads(r.w.ID)).ID, StatusWaiting)
	r.pass()
	if got := r.send.sentTo("dana@example.com", "Re: Bank statements"); len(got) != 1 || !strings.Contains(r.sentRaw(got[0]), "Which month?") {
		t.Fatalf("the question to dana: %v", got)
	}
	if got := r.send.sentTo("maria@example.com", "Re: Bank statements"); len(got) != 0 {
		t.Fatalf("the question to maria: %v", got)
	}
	for _, to := range []string{"dana@example.com", "maria@example.com"} {
		if got := r.send.sentTo(to, "A question is waiting in Acme"); len(got) != 0 {
			t.Fatalf("question notices to %s: %v", to, got)
		}
	}
}

// The edge's new-owner cap holds a new owner back for a later pass, without
// fencing the worker.
func TestTheNewOwnerCapHoldsANewOwnerBack(t *testing.T) {
	r := newTeamMailRig(t, modeNotify)
	r.pass()
	r.edge.coord.LimitNewOwners(1)
	r.join()
	sam := newTestDevice(t)
	r.c.noteVerifiedEmail("sam", sam.caller("sam").Device, "sam@example.com")
	r.tt.set("m_sam", "sam", RoleReviewer, sam)
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	r.pass()
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com maria@example.com]" {
		t.Fatalf("the edge holds %s", got)
	}
	if s := r.settings(r.w.ID); fmt.Sprint(s.EdgeOwners) != "[dana@example.com maria@example.com]" {
		t.Fatalf("settings %+v", s)
	}
	calls := len(r.edge.coord.Calls())
	r.pass()
	if slices.Contains(r.edge.coord.Calls()[calls:], "fenced") {
		t.Fatal("a refused owner fenced the worker")
	}
	r.edge.coord.LimitNewOwners(0)
	r.pass()
	if got := r.edgeOwners(); got != "[dana@example.com maria@example.com sam@example.com]" {
		t.Fatalf("later the edge holds %s", got)
	}
}
