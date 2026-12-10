package coordinator

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/fount-labs/fount-broker/internal/mail"
)

func (r *mailRig) setSenders(workerID, opID string, base uint64, senders ...string) OpResult {
	r.t.Helper()
	return r.workerOp(workerID, opID, "setSenders", sendersArgs{Senders: senders, BaseRevision: base})
}

func (r *mailRig) setSendersErr(workerID string, senders ...string) error {
	r.t.Helper()
	raw, _ := json.Marshal(sendersArgs{Senders: senders, BaseRevision: 1})
	_, err := r.c.applyWorkerOp(anyDevice, workerID, workerOpEnvelope{OpID: "op_bad", Kind: "setSenders", Args: raw})
	return err
}

func TestSetSendersCleansAndChecksTheList(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, _ := r.worker()
	res := r.setSenders(w.ID, "op_s1", 0, "  Lee@Client.Example ", "lee@client.example", "sam+fount@gmail.com")
	if !res.OK || res.Revision != 1 {
		t.Fatalf("setSenders: %+v", res)
	}
	if got := fmt.Sprint(r.c.ownersOf(w.ID, testWorkerAddr)); got != "[dana@example.com lee@client.example sam@gmail.com]" {
		t.Fatalf("owners %s", got)
	}
	// A retry answers the same; a stale base changes nothing.
	if again := r.setSenders(w.ID, "op_s1", 0, "  Lee@Client.Example ", "lee@client.example", "sam+fount@gmail.com"); !again.OK || again.Revision != res.Revision {
		t.Fatalf("a retry: %+v", again)
	}
	if res := r.setSenders(w.ID, "op_s2", 0, "eve@else.example"); res.OK || res.Code != CodeWorkerChanged || res.Revision != 1 || res.Detail["revision"] != "1" {
		t.Fatalf("a stale base: %+v", res)
	}

	tooMany := make([]string, maxSenders+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("p%d@client.example", i)
	}
	for name, senders := range map[string][]string{
		"a Fount address":            {"lee@client.example", "other@fountbox.com"},
		"a Fount subdomain":          {"x@acme.fountbox.com"},
		"not an address":             {"lee"},
		"a list in one":              {"lee@client.example, sam@client.example"},
		fmt.Sprint(maxSenders + 1):   tooMany,
		"an address with no domain.": {"lee@client"},
	} {
		if err := r.setSendersErr(w.ID, senders...); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_x", Kind: "setSenders", Args: json.RawMessage(`{"senders":[],"baseRevision":1,"owners":["x@y.example"]}`)}); err == nil {
		t.Fatal("an unknown argument was taken")
	}
	if res := r.setSenders(w.ID, "op_25", 1, tooMany[:maxSenders]...); !res.OK || res.Revision != 2 {
		t.Fatalf("%d senders: %+v", maxSenders, res)
	}
	if role, ok := opRole("setSenders"); !ok || role != RoleAdmin {
		t.Fatalf("role %v", role)
	}

	// The owner, added, is kept but adds nothing while an owner.
	if res := r.setSenders(w.ID, "op_dana", 2, "dana@example.com"); !res.OK {
		t.Fatalf("the owner: %+v", res)
	}
	if got := fmt.Sprint(r.c.ownersOf(w.ID, testWorkerAddr)); got != "[dana@example.com]" {
		t.Fatalf("owners %s", got)
	}
	if v, _ := r.c.mailView(anyDevice, w.ID); len(v.Senders) != 1 || v.Senders[0].Address != "dana@example.com" {
		t.Fatalf("view %+v", v.Senders)
	}
}

// An address at the worker's own domain is refused, whatever its domain.
func TestSetSendersRefusesTheWorkersOwnDomain(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, err := r.c.CreateWorker("acct_2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.c.SetMailbox(w.ID, newMailbox(t, "ap@agents.example")); err != nil {
		t.Fatal(err)
	}
	if err := r.setSendersErr(w.ID, "ar@agents.example"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("own domain: %v", err)
	}
	if res := r.setSenders(w.ID, "op_ok", 0, "lee@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
}

// Removing a sender is counted before it is acknowledged, as a pause is: a
// replayed disk can't bring them back. Adding isn't.
func TestRemovingASenderIsCounted(t *testing.T) {
	r := newCountedRig(t)
	w, _ := r.worker()
	before := r.v.count().Count
	if res := r.setSenders(w.ID, "op_s1", 0, "lee@client.example", "sam@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	if got := r.v.count().Count; got != before {
		t.Fatalf("adding moved the vault to %d", got)
	}
	if res := r.setSenders(w.ID, "op_s2", 1, "sam@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	if got := r.v.count().Count; got != before+1 {
		t.Fatalf("removing left the vault at %d, from %d", got, before)
	}
}

// The state's copy follows the tree's list: a copy that wasn't kept is put
// right on the next mail pass.
func TestTheStatesCopyOfTheSendersFollowsTheTree(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	if res := r.setSenders(w.ID, "op_s", 0, "lee@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.c.mu.Lock()
	r.c.state.Workers[w.ID].Senders, r.c.state.Workers[w.ID].SendersRevision = nil, 0
	r.c.mu.Unlock()
	r.pass()
	r.pass() // one new owner per write
	if got, _ := r.c.Worker(w.ID); fmt.Sprint(got.Senders) != "[lee@client.example]" || got.SendersRevision != 1 {
		t.Fatalf("the copy %v %d", got.Senders, got.SendersRevision)
	}
	if e := r.edge.coord.Mailbox(mb.MailboxID); fmt.Sprint(e.Owners) != "[dana@example.com lee@client.example]" {
		t.Fatalf("edge holds %v", e.Owners)
	}
}

// setSenders has the mail loop send the edge the list at once, each added
// sender marked; removing one takes them off, and a sender becoming a
// derived owner is sent unmarked.
func TestSendersGoToTheEdgeMarked(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.pass()
	if res := r.setSenders(w.ID, "op_s", 0, "lee@client.example", "dana@example.com"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.c.mail.mu.Lock()
	kicked := r.c.mail.kicked[w.ID]
	r.c.mail.mu.Unlock()
	if !kicked {
		t.Fatal("the change waits for the next sweep")
	}
	r.pass()
	e := r.edge.coord.Mailbox(mb.MailboxID)
	if fmt.Sprint(e.Owners) != "[dana@example.com lee@client.example]" || fmt.Sprint(e.Senders) != "[lee@client.example]" ||
		fmt.Sprint(e.Signers) != "map[dana@example.com:example.com lee@client.example:client.example]" {
		t.Fatalf("edge holds %v senders %v signers %v", e.Owners, e.Senders, e.Signers)
	}
	var body map[string]any
	json.Unmarshal(e.RoutingBody, &body)
	if fmt.Sprint(body["senders"]) != "[lee@client.example]" {
		t.Fatalf("the routing body %s", e.RoutingBody)
	}
	if s := r.settings(w.ID); fmt.Sprint(s.EdgeSenders) != "[lee@client.example]" {
		t.Fatalf("settings %+v", s)
	}

	// lee's address becoming the account's own: sent as an owner, unmarked;
	// and back.
	r.c.noteVerifiedEmail(w.Account, "lee@client.example")
	if res := r.setSenders(w.ID, "op_s2", 1, "lee@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); fmt.Sprint(e.Owners) != "[lee@client.example]" || len(e.Senders) != 0 {
		t.Fatalf("edge holds %v senders %v", e.Owners, e.Senders)
	}
	r.c.noteVerifiedEmail(w.Account, "dana@example.com")
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); fmt.Sprint(e.Owners) != "[dana@example.com lee@client.example]" || fmt.Sprint(e.Senders) != "[lee@client.example]" {
		t.Fatalf("edge holds %v senders %v", e.Owners, e.Senders)
	}
	if s := r.settings(w.ID); fmt.Sprint(s.EdgeSenders) != "[lee@client.example]" {
		t.Fatalf("settings %+v", s)
	}

	// Removing lee takes them off at once.
	if res := r.setSenders(w.ID, "op_s3", 2); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.pass()
	e = r.edge.coord.Mailbox(mb.MailboxID)
	if fmt.Sprint(e.Owners) != "[dana@example.com]" || len(e.Senders) != 0 {
		t.Fatalf("edge holds %v senders %v", e.Owners, e.Senders)
	}
	body = nil
	json.Unmarshal(e.RoutingBody, &body)
	if _, ok := body["senders"]; ok {
		t.Fatalf("an empty senders list was sent: %s", e.RoutingBody)
	}
}

// GET …/mail: owners are the derived owners alone; senders each say
// whether they are proved; sendersRevision is setSenders' base.
func TestTheMailViewShowsTheSenders(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, _ := r.worker()
	v, _ := r.c.mailView(anyDevice, w.ID)
	data, _ := json.Marshal(v)
	var got map[string]any
	json.Unmarshal(data, &got)
	if fmt.Sprint(got["senders"]) != "[]" || got["sendersRevision"] != float64(0) {
		t.Fatalf("before: %s", data)
	}
	if res := r.setSenders(w.ID, "op_s", 0, "lee@client.example", "sam@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.setProvedFor(w.ID, "sam@client.example", true)
	v, _ = r.c.mailView(anyDevice, w.ID)
	data, _ = json.Marshal(v)
	got = nil
	json.Unmarshal(data, &got)
	if fmt.Sprint(got["owners"]) != "[dana@example.com]" || got["sendersRevision"] != float64(1) {
		t.Fatalf("view %s", data)
	}
	senders, _ := json.Marshal(got["senders"])
	if string(senders) != `[{"address":"lee@client.example","proved":false},{"address":"sam@client.example","proved":true}]` {
		t.Fatalf("senders %s", senders)
	}
}

// repliedFrom delivers a request from from, cc'd to cc, with subject (to
// the thread whose handle is set, when it is), and waits for the job's
// draft.
func (r *sendRig) repliedFrom(e email) (*threadRecord, *draftEntry) {
	r.t.Helper()
	if e.to == "" {
		e.to = testWorkerAddr
	}
	id := r.edge.deliver(r.mb, e)
	r.pass()
	if a := r.ledger(r.w.ID).Acted[id]; a.Outcome != outcomeJob {
		r.t.Fatalf("%s's mail: %+v", e.from, a)
	}
	waitJob(r.t, r.c, mailJobID(id))
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, th := range r.threads(r.w.ID) {
			if e := th.draftFor(mailJobID(id)); e != nil {
				return th, e.Draft
			}
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("no reply to %+v", e)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An added sender's signed mail starts a job, proves them, and the reply
// goes to them.
func TestAnAddedSendersMailIsRepliedTo(t *testing.T) {
	r := newAgentSendRig(t)
	if res := r.setSenders(r.w.ID, "op_s", 0, "lee@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.pass()
	// Before setSenders, lee's mail would be a stranger's.
	_, d := r.repliedFrom(email{from: "lee@client.example", subject: "Payroll"})
	if d.State != draftSent || !slices.Equal(d.To, []string{"lee@client.example"}) {
		t.Fatalf("reply %+v", d)
	}
	r.pass()
	if n := len(r.send.sentTo("lee@client.example", "Re: Payroll")); n != 1 {
		t.Fatalf("lee was sent %d replies", n)
	}
	if v, _ := r.c.mailView(anyDevice, r.w.ID); len(v.Senders) != 1 || !v.Senders[0].Proved {
		t.Fatalf("lee isn't proved: %+v", v.Senders)
	}
}

// An added sender who hasn't emailed the agent is sent nothing, though
// copied on a thread.
func TestAnUnprovedSenderIsSentNothing(t *testing.T) {
	r := newAgentSendRig(t)
	if res := r.setSenders(r.w.ID, "op_s", 0, "lee@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.pass()
	th, d := r.repliedFrom(email{from: "dana@example.com", cc: []string{"lee@client.example"}, subject: "Q3 close"})
	if !th.hasParticipant("lee@client.example") {
		t.Fatalf("lee, copied, isn't on the thread: %v", th.Participants)
	}
	if d.State != draftSent || !slices.Equal(d.To, []string{"dana@example.com"}) {
		t.Fatalf("reply %+v", d)
	}
	if n := len(r.send.sentTo("lee@client.example", "")); n != 0 {
		t.Fatalf("lee was sent %d emails", n)
	}
	if got := r.c.notOwners(r.w.ID, r.mb.Address, &sendRecord{Kind: sendKindReply, ThreadID: th.ID, To: []string{"lee@client.example"}}); !slices.Equal(got, []string{"lee@client.example"}) {
		t.Fatalf("the last gate passes lee: %v", got)
	}
}

// Removing a sender mid-thread: the reply on the open thread skips them,
// the edge's list drops them, and their next mail is refused.
func TestARemovedSenderIsDroppedFromTheThreadAndTheEdge(t *testing.T) {
	r := newAgentSendRig(t)
	if res := r.setSenders(r.w.ID, "op_s", 0, "lee@client.example"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	r.pass()
	th, d := r.repliedFrom(email{from: "lee@client.example", subject: "Payroll"})
	if !slices.Equal(d.To, []string{"lee@client.example"}) {
		t.Fatalf("first reply %+v", d)
	}

	// dana answers on the thread; lee is removed while the job runs.
	keys, _ := r.c.mailKeys(&r.mb)
	token, err := mail.MintReplyToken(keys, th.Handle)
	if err != nil {
		t.Fatal(err)
	}
	r.runner.mu.Lock()
	r.runner.act = func(string) {
		if res := r.setSenders(r.w.ID, "op_rm", 1); !res.OK {
			r.t.Errorf("removing lee: %+v", res)
		}
	}
	r.runner.mu.Unlock()
	th2, d2 := r.repliedFrom(email{from: "dana@example.com", recipient: "ap+" + token + "@fountbox.com", subject: "Re: Payroll"})
	r.runner.mu.Lock()
	r.runner.act = nil
	r.runner.mu.Unlock()
	if th2.ID != th.ID || !th2.hasParticipant("lee@client.example") || !th2.hasParticipant("dana@example.com") {
		t.Fatalf("the thread %s %v", th2.ID, th2.Participants)
	}
	if d2.State != draftSent || !slices.Equal(d2.To, []string{"dana@example.com"}) {
		t.Fatalf("the reply after lee left %+v", d2)
	}
	if n := len(r.send.sentTo("lee@client.example", "Re: Payroll")); n != 1 {
		t.Fatalf("lee was sent %d replies", n)
	}

	r.pass()
	if e := r.edge.coord.Mailbox(r.mb.MailboxID); fmt.Sprint(e.Owners) != "[dana@example.com]" || len(e.Senders) != 0 {
		t.Fatalf("edge holds %v senders %v", e.Owners, e.Senders)
	}
	id := r.edge.deliver(r.mb, email{from: "lee@client.example", to: testWorkerAddr, subject: "Again"})
	r.pass()
	if a := r.ledger(r.w.ID).Acted[id]; a.Outcome != outcomeDropped || a.Reason != "not from an owner" {
		t.Fatalf("lee's mail after removal: %+v", a)
	}
}
