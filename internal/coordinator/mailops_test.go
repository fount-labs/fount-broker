package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Each part of the mail settings has its own revision (decision 5): a stale
// base is refused, and changes to different parts don't refuse each other.
func TestMailSettingsOpsNameTheirRevision(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, _ := r.worker()
	s := r.settings(w.ID)
	if s.AutoRunRev != 1 || s.RequestersRev != 1 || s.AcknowledgeRev != 0 {
		t.Fatalf("%+v", s)
	}
	// Two reviewers, both having seen the same settings.
	if res := r.workerOp(w.ID, "op_a", "addRequester", requesterArgs{Address: "lee@client.example", BaseRevision: 1}); !res.OK || res.Revision != 2 {
		t.Fatalf("addRequester: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_b", "setAutoRun", switchArgs{On: false, BaseRevision: 1}); !res.OK || res.Revision != 2 {
		t.Fatalf("setAutoRun on another part: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_c", "addRequester", requesterArgs{Address: "kim@client.example", BaseRevision: 1}); res.OK || res.Code != CodeWorkerChanged || res.Revision != 2 {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_a", "addRequester", requesterArgs{Address: "lee@client.example", BaseRevision: 1}); !res.OK || res.Revision != 2 {
		t.Fatalf("a retry answers as the first time: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_a", "addRequester", requesterArgs{Address: "kim@client.example", BaseRevision: 2}); res.Code != CodeOpIDReused {
		t.Fatalf("an opId reused: %+v", res)
	}
	for _, tc := range []struct {
		address string
		code    OpCode
	}{
		{"lee@client.example", CodeAlreadyRequester},
		{"other@fountbox.com", CodeFountboxAddress},
	} {
		if res := r.workerOp(w.ID, "op_"+strings.Split(tc.address, "@")[0], "addRequester", requesterArgs{Address: tc.address, BaseRevision: 2}); res.Code != tc.code {
			t.Errorf("%s: %+v, want %s", tc.address, res, tc.code)
		}
	}
	raw, _ := json.Marshal(requesterArgs{Address: "not an address", BaseRevision: 2})
	if _, err := r.c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_x", Kind: "addRequester", Args: raw}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad address: %v", err)
	}
	if res := r.workerOp(w.ID, "op_saved", "routingSaved", routingSavedArgs{RequestersRevision: 2}); !res.OK {
		t.Fatalf("routingSaved: %+v", res)
	}
	if s := r.settings(w.ID); s.RoutingUnsent || s.AutoRun || s.requester("lee@client.example") == nil {
		t.Fatalf("%+v", s)
	}

	bare, _ := r.c.CreateWorker("acct_1", nil)
	if res := r.workerOp(bare.ID, "op_1", "setAutoRun", switchArgs{On: true}); res.Code != CodeNoMailbox {
		t.Fatalf("no mailbox: %+v", res)
	}
}

// Removing a requester names the list's revision, moves it on and owes the
// edge the shorter list. Their next mail is a stranger's, held unread.
func TestRemoveRequester(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.pass()
	rev := r.settings(w.ID).RequestersRev
	if r.settings(w.ID).requester("dana@example.com") == nil {
		t.Fatal("the rig's worker has no dana")
	}
	if res := r.workerOp(w.ID, "op_stale", "removeRequester", requesterArgs{Address: "dana@example.com", BaseRevision: rev + 1}); res.OK || res.Code != CodeWorkerChanged {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_rm", "removeRequester", requesterArgs{Address: " Dana@Example.com ", BaseRevision: rev}); !res.OK || res.Revision != rev+1 {
		t.Fatalf("removeRequester: %+v", res)
	}
	s := r.settings(w.ID)
	if s.requester("dana@example.com") != nil || s.RequestersRev != rev+1 || !s.RoutingUnsent {
		t.Fatalf("%+v", s)
	}
	if res := r.workerOp(w.ID, "op_again", "removeRequester", requesterArgs{Address: "dana@example.com", BaseRevision: rev + 1}); res.OK || res.Code != CodeNotRequester {
		t.Fatalf("removing them again: %+v", res)
	}
	id := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q4"})
	r.pass()
	if a := r.ledger(w.ID).Acted[id]; a.Outcome == outcomeJob {
		t.Fatalf("a removed requester's mail ran: %+v", a)
	}
	if e := r.edge.coord.Mailbox(mb.MailboxID); len(e.Owners) != 0 || r.settings(w.ID).RoutingUnsent {
		t.Fatalf("the edge holds %v", e.Owners)
	}
}

// Every mail operation is role-checked against the worker's team log: the
// requester list, automatic runs and the acknowledgement are an admin's; running held mail is any reviewer's who reaches the worker.
func TestMailOpsCheckTheRole(t *testing.T) {
	f := newTeamFixture(t)
	if err := f.c.SetMailbox(f.w1.ID, newMailbox(t, testWorkerAddr), nil); err != nil {
		t.Fatal(err)
	}
	reviewer, admin := f.api(t, f.reviewer, "maria"), f.api(t, f.admin, "dev")
	base := "/v1/workers/" + f.w1.ID
	op := func(id, kind string, args any) string {
		raw, _ := json.Marshal(args)
		return `{"opId":"` + id + `","kind":"` + kind + `","args":` + string(raw) + `}`
	}
	for _, tc := range []struct {
		kind string
		args any
	}{
		{"setAutoRun", switchArgs{On: true}},
		{"setAcknowledge", switchArgs{On: true}},
		{"addRequester", requesterArgs{Address: "lee@client.example"}},
		{"removeRequester", requesterArgs{Address: "kim@client.example"}},
		{"routingSaved", routingSavedArgs{}},
	} {
		if code, out := do(t, reviewer, "POST", base+"/ops", op("op_r_"+tc.kind, tc.kind, tc.args)); code != 403 {
			t.Errorf("reviewer %s: %d %v", tc.kind, code, out)
		}
		if code, out := do(t, admin, "POST", base+"/ops", op("op_a_"+tc.kind, tc.kind, tc.args)); code != 200 {
			t.Errorf("admin %s: %d %v", tc.kind, code, out)
		}
	}
	v, err := f.c.mailView(anyDevice, f.w1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.MailSettings; !s.AutoRun || !s.Acknowledge || s.requester("lee@client.example") == nil {
		t.Fatalf("the admin's operations didn't apply: %+v", v.MailSettings)
	}
	if code, out := do(t, reviewer, "GET", base+"/mail", ""); code != 200 || out["address"] != testWorkerAddr {
		t.Errorf("the reviewer reads the mail settings: %d %v", code, out)
	}

	// Held mail: the reviewer may run it, not add its sender.
	f.c.cfg.JobConfig = json.RawMessage(`{"model":"m"}`)
	var th *threadRecord
	entry := &mailEntry{EdgeID: "e_9", Sender: "eve@else.example", Verdict: "unknown", Held: heldWaiting, Folder: "01 2026-11-19 eve@else.example"}
	if err := f.c.change(f.w1.ID, anyDevice, func(tr *Tree) (err error) {
		if th, err = newMailThread(tr, f.w1.ID, "hello", time.Now()); err != nil {
			return err
		}
		if _, err := threadHandle(tr, th); err != nil {
			return err
		}
		if _, err := th.push(1, time.Now(), threadEntry{Kind: entryMail, Mail: entry}); err != nil {
			return err
		}
		th.finish(1, time.Now())
		return saveThread(tr, th)
	}); err != nil {
		t.Fatal(err)
	}
	tops := base + "/threads/" + th.ID + "/ops"
	threadOp := func(id, kind string, args any) string {
		raw, _ := json.Marshal(args)
		return `{"opId":"` + id + `","threadId":"` + th.ID + `","baseRevision":1,"kind":"` + kind + `","args":` + string(raw) + `}`
	}
	mailID := th.Entries[0].ID
	if code, out := do(t, reviewer, "POST", tops, threadOp("op_add", "addRequester", mailRequesterArgs{MailID: mailID, Address: "eve@else.example"})); code != 403 {
		t.Errorf("reviewer addRequester from held mail: %d %v", code, out)
	}
	if code, out := do(t, reviewer, "POST", tops, threadOp("op_run", "runHeldMail", heldMailArgs{MailID: mailID})); code != 200 || out["ok"] != true {
		t.Errorf("reviewer runHeldMail: %d %v", code, out)
	}
}

// A requester typed in is saved with their address's domain and automatic
// runs: nothing is emailed to them, and their own signed mail runs.
func TestATypedInRequestersSignedMailRuns(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, mb := r.worker()
	if res := r.workerOp(w.ID, "op_add", "addRequester", requesterArgs{Address: "Lee@Client.example", BaseRevision: r.settings(w.ID).RequestersRev}); !res.OK {
		t.Fatalf("addRequester: %+v", res)
	}
	q := r.settings(w.ID).requester("lee@client.example")
	if q == nil || !q.AutoRun || q.DKIMDomain != "client.example" || q.PairedBy != "added" {
		t.Fatalf("the typed-in requester: %+v", q)
	}
	id := r.edge.deliver(mb, email{from: "lee@client.example", to: testWorkerAddr, subject: "Q3"})
	r.pass()
	waitJob(t, r.c, mailJobID(id))
	if l := r.ledger(w.ID); l.Acted[id].Outcome != outcomeJob {
		t.Fatalf("ledger: %+v", l.Acted[id])
	}
}

// Mail another domain signs is held; confirming it records that domain as
// the requester's signer, the edge is told, and the next such email runs.
func TestConfirmingHeldMailRecordsItsSigner(t *testing.T) {
	const gapps = "client-example.20230601.gappssmtp.com"
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.workerOp(w.ID, "op_add", "addRequester", requesterArgs{Address: "lee@client.example", BaseRevision: r.settings(w.ID).RequestersRev})
	first := r.edge.deliver(mb, email{from: "lee@client.example", to: testWorkerAddr, subject: "Q3", signer: gapps})
	r.pass()
	th := onlyThread(t, r.threads(w.ID))
	m := mailEntries(th)
	if th.Status != StatusHeld || len(m) != 1 || m[0].Held != heldWaiting || m[0].Reason != "signed by "+gapps+", not client.example" || m[0].Signer != gapps {
		t.Fatalf("held: %s %+v", th.Status, m)
	}
	if res := r.threadOp(w.ID, th.ID, "op_me", "addRequester", mailRequesterArgs{MailID: th.Entries[0].ID, Address: "lee@client.example"}); !res.OK {
		t.Fatalf("this is me: %+v", res)
	}
	s := r.settings(w.ID)
	if q := s.requester("lee@client.example"); q == nil || !q.AutoRun || q.DKIMDomain != gapps || !s.RoutingUnsent {
		t.Fatalf("the requester after confirming: %+v", s)
	}
	th, _ = r.c.thread(anyDevice, w.ID, th.ID)
	if res := r.threadOp(w.ID, th.ID, "op_me2", "addRequester", mailRequesterArgs{MailID: th.Entries[0].ID, Address: "lee@client.example"}); res.Code != CodeAlreadyRequester {
		t.Fatalf("twice: %+v", res)
	}

	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); e.Signers["lee@client.example"] != gapps {
		t.Fatalf("the edge's signers: %v", e.Signers)
	}
	second := r.edge.deliver(mb, email{from: "lee@client.example", to: testWorkerAddr, subject: "Q4", signer: gapps})
	r.pass()
	waitJob(t, r.c, mailJobID(second))
	if l := r.ledger(w.ID); l.Acted[first].Outcome != outcomeHeld || l.Acted[second].Outcome != outcomeJob {
		t.Fatalf("ledger: %+v", l.Acted)
	}
}

type fakeEntitlements struct {
	issued []EntitlementRequest
	err    error
}

func (f *fakeEntitlements) Issue(_ context.Context, req EntitlementRequest) (Entitlement, error) {
	f.issued = append(f.issued, req)
	if f.err != nil {
		return Entitlement{}, f.err
	}
	return Entitlement{Token: "ent-" + req.MailboxID[:8], IssuedAt: time.Now()}, nil
}

func TestCloudMailboxesRenewDaily(t *testing.T) {
	ents := &fakeEntitlements{err: errors.New("fount-infra is down")}
	r := newMailRig(t, MailConfig{Entitlements: ents})
	w, mb := r.worker()
	now := time.Now()
	sweep := func(at time.Time) {
		r.c.mail.mu.Lock()
		r.c.mail.lastSweep = time.Time{}
		r.c.mail.mu.Unlock()
		r.c.mailPass(context.Background(), at)
	}
	sweep(now)
	if len(ents.issued) != 1 || len(r.edge.renews) != 0 {
		t.Fatalf("%d issued, %d presented", len(ents.issued), len(r.edge.renews))
	}
	keys, _ := mb.keys()
	if req := ents.issued[0]; req.Account != "acct_1" || req.Pay != "acct_1" || req.WorkerID != w.ID || !req.SigningKey.Equal(keys.SigningPublic()) {
		t.Fatalf("%+v", req)
	}
	v, _ := r.c.mailView(anyDevice, w.ID)
	if v.Renewal == nil || v.Renewal.Error == "" {
		t.Fatalf("the failure is kept: %+v", v.Renewal)
	}
	sweep(now.Add(time.Minute))
	if len(ents.issued) != 1 {
		t.Fatal("a failure is retried within the hour")
	}
	ents.err = nil
	sweep(now.Add(renewRetry))
	if len(ents.issued) != 2 || len(r.edge.renews) != 1 || r.edge.renews[0] != "ent-"+mb.MailboxID[:8] {
		t.Fatalf("renewed: %d %v", len(ents.issued), r.edge.renews)
	}
	v, _ = r.c.mailView(anyDevice, w.ID)
	if v.Renewal.Error != "" || v.Renewal.ExpiresAt.Unix() != r.edge.expiry {
		t.Fatalf("%+v", v.Renewal)
	}
	sweep(now.Add(renewRetry + time.Hour))
	if len(ents.issued) != 2 {
		t.Fatal("renewed again within the day")
	}
	r.start()
	r.pass()
	if len(ents.issued) != 2 {
		t.Fatal("a restart renewed again within the day")
	}
	sweep(now.Add(renewRetry + renewAfter + time.Minute))
	if len(ents.issued) != 3 {
		t.Fatal("not renewed after a day")
	}
}

// A worker made by an account and then added to a firm team renews under
// its creator's license, which the edge bound its mailbox to, paid for by the
// team.
func TestATeamWorkerRenewsUnderItsCreatorsLicense(t *testing.T) {
	ents := &fakeEntitlements{}
	r := newMailRig(t, MailConfig{Entitlements: ents})
	me := newTestDevice(t)
	team, err := r.c.MintTeam(me.caller("acct_1"))
	if err != nil {
		t.Fatal(err)
	}
	tt := newTestTeam(t, r.c, team)
	tt.set("m_owner", "acct_1", RoleAdmin, me)
	if err := tt.push(me, "acct_1", nil); err != nil {
		t.Fatal(err)
	}
	w, err := tt.addWorker(me, "acct_1", mustDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	if w.Team != team || w.Account != team || w.License != "acct_1" {
		t.Fatalf("the team worker: team %s account %s license %s", w.Team, w.Account, w.License)
	}
	mb := newMailbox(t, testWorkerAddr)
	r.edge.register(mb)
	if err := r.c.SetMailbox(w.ID, mb, nil); err != nil {
		t.Fatal(err)
	}
	// Another list keeps the license.
	tt.set("m_rev", "acct_2", RoleReviewer, newTestDevice(t))
	if err := tt.push(me, "acct_1", nil); err != nil {
		t.Fatal(err)
	}
	r.start()
	if got, _ := r.c.Worker(w.ID); got.License != "acct_1" || got.Account != team {
		t.Fatalf("after another list and a restart: account %s license %s", got.Account, got.License)
	}
	r.c.mailPass(context.Background(), time.Now())
	if len(ents.issued) != 1 {
		t.Fatalf("%d issued", len(ents.issued))
	}
	if req := ents.issued[0]; req.Account != "acct_1" || req.Pay != team || req.WorkerID != w.ID {
		t.Fatalf("renewed as %+v", req)
	}
}

func TestTheMailboxThroughTheDevAPI(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, err := r.c.CreateWorker("acct_1", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(r.c.Handler())
	defer srv.Close()
	mb := newMailbox(t, "AP@fountbox.com")
	body, _ := json.Marshal(putMailboxBody{Mailbox: mb, Requesters: []Requester{{Address: "dana@example.com"}}})
	code, out := do(t, srv, "PUT", "/v0/workers/"+w.ID+"/mail", string(body))
	if code != 200 || out["address"] != "ap@fountbox.com" || out["signingKey"] != nil || out["requestersRevision"] != float64(1) {
		t.Fatalf("PUT: %d %v", code, out)
	}
	if got, _ := r.c.Worker(w.ID); got.Mailbox != mb.MailboxID {
		t.Fatalf("the volume's mailbox: %+v", got)
	}
	if code, out := do(t, srv, "GET", "/v0/workers/"+w.ID+"/mail", ""); code != 200 || out["autoRun"] != false {
		t.Fatalf("GET: %d %v", code, out)
	}
	bad := mb
	bad.SigningKey = []byte{1}
	body, _ = json.Marshal(putMailboxBody{Mailbox: bad})
	if code, _ := do(t, srv, "PUT", "/v0/workers/"+w.ID+"/mail", string(body)); code != 400 {
		t.Fatalf("bad keys: %d", code)
	}
	other, _ := r.c.CreateWorker("acct_1", nil)
	if code, _ := do(t, srv, "GET", "/v0/workers/"+other.ID+"/mail", ""); code != 404 {
		t.Fatalf("no mailbox: %d", code)
	}
}
