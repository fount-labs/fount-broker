package coordinator

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// draftFileRig is a team worker with a mailbox and a pending draft whose
// job wrote two files, one nested.
type draftFileRig struct {
	f                   teamFixture
	threadID, draftID   string
	report, data        string
	reviewer, admin     *httptest.Server
	reviewerID, adminID string
}

func newDraftFileRig(t *testing.T, mode string) *draftFileRig {
	t.Helper()
	f := newTeamFixture(t)
	f.tt.update("m_owner", func(m *ListMember) { m.Email = "dana@example.com" })
	f.tt.update("m_reviewer", func(m *ListMember) { m.Email = "maria@example.com" })
	f.tt.update("m_admin", func(m *ListMember) { m.Email = "dev@firm.example" })
	if err := f.tt.push(f.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	f.c.noteVerifiedEmail("acme", "dana@example.com")
	f.c.noteVerifiedEmail("maria", "maria@example.com")
	f.c.noteVerifiedEmail("dev", "dev@firm.example")
	mb := newMailbox(t, testWorkerAddr)
	if err := f.c.SetMailbox(f.w1.ID, mb); err != nil {
		t.Fatal(err)
	}
	if mode != "" {
		raw, _ := json.Marshal(replyArgs(mode, "dana@example.com"))
		if res, err := f.c.applyWorkerOp(anyDevice, f.w1.ID, workerOpEnvelope{OpID: "op_mode", Kind: "setReplyMode", Args: raw}); err != nil || !res.OK {
			t.Fatalf("setReplyMode: %+v %v", res, err)
		}
	}
	r := &draftFileRig{f: f, reviewer: f.api(t, f.reviewer, "maria"), admin: f.api(t, f.admin, "dev"), reviewerID: f.reviewer.id(), adminID: f.admin.id()}
	err := f.c.change(f.w1.ID, anyDevice, func(t *Tree) error {
		now := time.Now().UTC()
		th, err := newMailThread(t, f.w1.ID, "Q3", now)
		if err != nil {
			return err
		}
		r.threadID = th.ID
		r.report = "jobs/j_done/outbox/report.md"
		r.data = "jobs/j_done/outbox/tables/data.csv"
		for p, body := range map[string]string{r.report: "Q3 report", r.data: "a,b\n1,2\n"} {
			if err := t.Write(p, []byte(body)); err != nil {
				return err
			}
		}
		th.Participants = []string{"dana@example.com"}
		th.Jobs = []threadJob{{ID: "j_done", State: JobFinished, Rev: 1}}
		if err := askedByMail(th, "j_done", "dana@example.com", now); err != nil {
			return err
		}
		if _, err := th.push(1, now, threadEntry{Kind: entryTurn, JobID: "j_done", State: turnDone, Text: "Done.", Outputs: []string{r.report, r.data}}); err != nil {
			return err
		}
		th.finish(1, now)
		return saveThread(t, th)
	})
	if err != nil {
		t.Fatal(err)
	}
	code, view := do(t, r.reviewer, "GET", r.base(), "")
	if code != 200 {
		t.Fatalf("the thread: %d %v", code, view)
	}
	for _, e := range view["entries"].([]any) {
		if e := e.(map[string]any); e["kind"] == "draft" {
			r.draftID = e["id"].(string)
		}
	}
	if r.draftID == "" {
		t.Fatalf("no draft: %v", view)
	}
	return r
}

// askedByMail puts on th the requester's email that queued jobID, so its
// turn's answer is drafted as a reply when it ends.
func askedByMail(th *threadRecord, jobID, sender string, now time.Time) error {
	_, err := th.push(1, now, threadEntry{Kind: entryMail, Mail: &mailEntry{
		EdgeID: "e_" + jobID, ReceivedAt: now.UnixMilli(), Sender: sender, Verdict: "request", Folder: "01 request", Intake: "queued", JobID: jobID,
	}})
	return err
}

func (r *draftFileRig) base() string { return "/v1/workers/" + r.f.w1.ID + "/threads/" + r.threadID }

func (r *draftFileRig) draft(t *testing.T) *draftEntry {
	t.Helper()
	th, err := r.f.c.thread(anyDevice, r.f.w1.ID, r.threadID)
	if err != nil {
		t.Fatal(err)
	}
	return th.entry(r.draftID).Draft
}

func (r *draftFileRig) save(t *testing.T, srv *httptest.Server, file string, rev int, body string) map[string]any {
	t.Helper()
	code, out := do(t, srv, "PUT", r.base()+"/drafts/"+r.draftID+"/files/"+file+"?rev="+strconv.Itoa(rev), body)
	if code != 200 {
		t.Fatalf("save %s: %d %v", file, code, out)
	}
	return out
}

func (r *draftFileRig) op(t *testing.T, srv *httptest.Server, opID, kind string, args map[string]any) map[string]any {
	t.Helper()
	th, err := r.f.c.thread(anyDevice, r.f.w1.ID, r.threadID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"opId": opID, "threadId": r.threadID, "baseRevision": th.Revision, "kind": kind, "args": args})
	code, out := do(t, srv, "POST", r.base()+"/ops", string(raw))
	if code != 200 {
		t.Fatalf("%s: %d %v", kind, code, out)
	}
	return out
}

// approval is d's signed approval of the draft as it stands, by dev.
func (r *draftFileRig) approval(t *testing.T, d testDevice, rev int, hashes map[string]string) string {
	t.Helper()
	dr := r.draft(t)
	files := []ApprovedFile{}
	for _, p := range dr.Files {
		files = append(files, ApprovedFile{Path: p, SHA256: hashes[p]})
	}
	token, err := SignApproval(d.key, ApprovalClaims{Aud: testAudience, Worker: r.f.w1.ID, Thread: r.threadID, Draft: r.draftID, DraftRev: rev,
		To: dr.To, Subject: dr.Subject, Text: sha256Hex([]byte(dr.Text)), Files: files, Iat: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Security review M6: sending an in-doubt reply again rebuilds it under a
// new Message-ID; a file changed since the approval is refused, and the
// approval stays the approver's, with the resend recorded beside it.
func TestSendingAgainSendsOnlyTheApprovedFiles(t *testing.T) {
	r := newSendRig(t, modeFull)
	th, e := r.drafted()
	file := "jobs/j_extra/outbox/r.txt"
	err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
		if err := tr.Write(file, []byte("A")); err != nil {
			return err
		}
		cur, err := loadThread(tr, th.ID)
		if err != nil {
			return err
		}
		mb, err := loadMailbox(tr)
		if err != nil {
			return err
		}
		rs, err := loadReplySettings(tr)
		if err != nil {
			return err
		}
		d := cur.entry(e.ID).Draft
		now := time.Now().UTC()
		if err := r.c.dropDraftBytes(tr, d.SendID, now); err != nil {
			return err
		}
		d.Files, d.DraftRev = []string{file}, d.DraftRev+1
		if err := r.c.buildDraft(tr, cur, mb, rs, e.ID, d, 1, now); err != nil {
			return err
		}
		return saveThread(tr, cur)
	})
	if err != nil {
		t.Fatal(err)
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	r.send.mu.Lock()
	r.send.doubtNext = true
	r.send.mu.Unlock()
	if res := r.approve(th, e, "op_ok", 2); !res.OK {
		t.Fatalf("approve: %+v", res)
	}
	r.pass()
	r.pass()
	r.pass()
	d := r.draft(th.ID, e.ID)
	if d.Send.State != sendMaybe {
		t.Fatalf("send %+v", d.Send)
	}
	first, approver := d.SendID, d.Approval.By
	sendAgain := func(opID string) OpResult {
		th, _ := r.c.thread(anyDevice, r.w.ID, th.ID)
		raw, _ := json.Marshal(sendAgainArgs{SentID: first, DuplicateOK: true})
		res, err := r.c.applyThreadOp(anyDevice, r.w.ID, th.ID, opEnvelope{OpID: opID, ThreadID: th.ID, BaseRevision: th.Revision, Kind: "sendAgain", Args: raw})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	write := func(body string) {
		if err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error { return tr.Write(file, []byte(body)) }); err != nil {
			t.Fatal(err)
		}
	}
	write("SWAPPED")
	if res := sendAgain("op_again"); res.OK || res.Code != CodeFilesChanged || res.Detail["path"] != file {
		t.Fatalf("sending again over a swapped file: %+v", res)
	}
	if d := r.draft(th.ID, e.ID); d.SendID != first || d.Send.State != sendMaybe {
		t.Fatalf("a refused resend changed the draft: %+v", d.Send)
	}
	write("A")
	if res := sendAgain("op_again2"); !res.OK {
		t.Fatalf("sending again: %+v", res)
	}
	d = r.draft(th.ID, e.ID)
	if d.SendID == first || d.Approval.By != approver || d.Approval.Resent == nil || d.Approval.Resent.From != first {
		t.Fatalf("the resend's approval: %+v", d.Approval)
	}
	if data, err := r.c.ReadFile(r.w.ID, signoffDir+d.SendID+".json"); err != nil || !strings.Contains(string(data), `"resent"`) {
		t.Fatalf("no sign-off for the resend: %s %v", data, err)
	}
}
