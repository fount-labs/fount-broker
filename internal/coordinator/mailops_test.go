package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// setPaused names the pause's revision (decision 5): a stale base is
// refused, a retry answers as the first time.
func TestSetPausedNamesItsRevision(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, _ := r.worker()
	if res := r.workerOp(w.ID, "op_a", "setPaused", switchArgs{On: true}); !res.OK || res.Revision != 1 {
		t.Fatalf("setPaused: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_b", "setPaused", switchArgs{On: false}); res.OK || res.Code != CodeWorkerChanged || res.Revision != 1 {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := r.workerOp(w.ID, "op_a", "setPaused", switchArgs{On: true}); !res.OK || res.Revision != 1 {
		t.Fatalf("a retry answers as the first time: %+v", res)
	}
	if s := r.settings(w.ID); !s.Paused || !s.PauseUnsent {
		t.Fatalf("%+v", s)
	}
	bare, _ := r.c.CreateWorker("acct_1", nil)
	if res := r.workerOp(bare.ID, "op_1", "setPaused", switchArgs{On: true}); res.Code != CodeNoMailbox {
		t.Fatalf("no mailbox: %+v", res)
	}
}

// An owner whose verified email changes is, from then, that address: the
// edge is sent it in place of the old one, and the old address's mail is
// dropped unread.
func TestAnOwnersOldAddressIsDroppedAndOffTheEdge(t *testing.T) {
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	r.pass()
	if e := r.edge.coord.Mailbox(mb.MailboxID); !slices.Equal(e.Owners, []string{"dana@example.com"}) {
		t.Fatalf("the edge holds %v", e.Owners)
	}
	r.c.noteVerifiedEmail(w.Account, "dana@new.example")
	id := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q4"})
	r.pass()
	if a := r.ledger(w.ID).Acted[id]; a.Outcome != outcomeDropped || a.Thread != "" {
		t.Fatalf("an old address's mail: %+v", a)
	}
	if ths := r.threads(w.ID); len(ths) != 0 {
		t.Fatalf("dropped mail made threads: %+v", ths)
	}
	if e := r.edge.coord.Mailbox(mb.MailboxID); !slices.Equal(e.Owners, []string{"dana@new.example"}) {
		t.Fatalf("the edge holds %v", e.Owners)
	}
	if s := r.settings(w.ID); !slices.Equal(s.EdgeOwners, []string{"dana@new.example"}) {
		t.Fatalf("settings: %+v", s)
	}
}

// The pause is an admin's; the operations that named requesters are gone.
func TestMailOpsCheckTheRole(t *testing.T) {
	f := newTeamFixture(t)
	if err := f.c.SetMailbox(f.w1.ID, newMailbox(t, testWorkerAddr)); err != nil {
		t.Fatal(err)
	}
	reviewer, admin := f.api(t, f.reviewer, "maria"), f.api(t, f.admin, "dev")
	base := "/v1/workers/" + f.w1.ID
	op := func(id, kind string, args any) string {
		raw, _ := json.Marshal(args)
		return `{"opId":"` + id + `","kind":"` + kind + `","args":` + string(raw) + `}`
	}
	if code, out := do(t, reviewer, "POST", base+"/ops", op("op_r", "setPaused", switchArgs{On: true})); code != 403 {
		t.Errorf("reviewer setPaused: %d %v", code, out)
	}
	if code, out := do(t, admin, "POST", base+"/ops", op("op_a", "setPaused", switchArgs{On: true})); code != 200 {
		t.Errorf("admin setPaused: %d %v", code, out)
	}
	for _, kind := range []string{"setAutoRun", "addRequester", "removeRequester", "routingSaved"} {
		if code, out := do(t, admin, "POST", base+"/ops", op("op_"+kind, kind, map[string]any{})); code == 200 {
			t.Errorf("admin %s: %d %v", kind, code, out)
		}
	}
	if code, out := do(t, reviewer, "GET", base+"/mail", ""); code != 200 || out["address"] != testWorkerAddr {
		t.Errorf("the reviewer reads the mail settings: %d %v", code, out)
	}
}

// An owner's mail signed by another domain than their address's is dropped:
// each owner's signer is sent as their own domain, which clears any other.
func TestAnOwnersMailSignedElsewhereIsDropped(t *testing.T) {
	const gapps = "example-com.20230601.gappssmtp.com"
	r := genRig(t, MailConfig{})
	w, mb := r.worker()
	id := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", signer: gapps})
	r.pass()
	if a := r.ledger(w.ID).Acted[id]; a.Outcome != outcomeDropped || a.Reason != "signed by "+gapps+", not example.com" {
		t.Fatalf("ledger: %+v", a)
	}
	if e := r.edge.coord.Mailbox(mb.MailboxID); fmt.Sprint(e.Signers) != "map[dana@example.com:example.com]" {
		t.Fatalf("the edge's signers: %v", e.Signers)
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
	if err := r.c.SetMailbox(w.ID, mb); err != nil {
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
	mbJSON, _ := json.Marshal(mb)
	body := `{"mailbox":` + string(mbJSON) + `,"requesters":[{"address":"dana@example.com"}]}`
	code, out := do(t, srv, "PUT", "/v0/workers/"+w.ID+"/mail", body)
	if code != 200 || out["address"] != "ap@fountbox.com" || out["signingKey"] != nil || out["owners"] == nil {
		t.Fatalf("PUT: %d %v", code, out)
	}
	if got, _ := r.c.Worker(w.ID); got.Mailbox != mb.MailboxID {
		t.Fatalf("the volume's mailbox: %+v", got)
	}
	if code, out := do(t, srv, "GET", "/v0/workers/"+w.ID+"/mail", ""); code != 200 || out["paused"] != false {
		t.Fatalf("GET: %d %v", code, out)
	}
	bad := mb
	bad.SigningKey = []byte{1}
	raw, _ := json.Marshal(putMailboxBody{Mailbox: bad})
	if code, _ := do(t, srv, "PUT", "/v0/workers/"+w.ID+"/mail", string(raw)); code != 400 {
		t.Fatalf("bad keys: %d", code)
	}
	other, _ := r.c.CreateWorker("acct_1", nil)
	if code, _ := do(t, srv, "GET", "/v0/workers/"+other.ID+"/mail", ""); code != 404 {
		t.Fatalf("no mailbox: %d", code)
	}
}
