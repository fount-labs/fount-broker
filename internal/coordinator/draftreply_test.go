package coordinator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// turnOf is jobID's turn as a client draws it.
func turnOf(t *testing.T, th *threadRecord, jobID string) turnView {
	t.Helper()
	for _, v := range th.display(0) {
		if v, ok := v.(turnView); ok && v.JobID == jobID {
			return v
		}
	}
	t.Fatalf("no turn of %s", jobID)
	return turnView{}
}

// note sends a note on th and returns its job.
func (r *sendRig) note(th *threadRecord, opID, text string) string {
	r.t.Helper()
	th = readThread(r.t, r.c, r.w, th.ID)
	res := threadOp(r.t, r.c, r.w, th.ID, opID, th.Revision, "sendNote", noteArgs{Text: text})
	if !res.OK {
		r.t.Fatalf("sendNote: %+v", res)
	}
	return readThread(r.t, r.c, r.w, th.ID).entry(res.EntryIDs[0]).JobID
}

func (r *sendRig) draftReply(th *threadRecord, opID, jobID string) OpResult {
	r.t.Helper()
	th = readThread(r.t, r.c, r.w, th.ID)
	return threadOp(r.t, r.c, r.w, th.ID, opID, th.Revision, "draftReply", draftReplyArgs{JobID: jobID})
}

func resultDrafts(th *threadRecord) []*threadEntry {
	var out []*threadEntry
	for i, e := range th.Entries {
		if e.Kind == entryDraft && e.Draft.Content == draftContentResult {
			out = append(out, &th.Entries[i])
		}
	}
	return out
}

// A turn asked for in Fount ends as the agent's turn with no email; the
// reply a requester's email asked for still goes as before. draftReply makes
// the note's email on request, with its outbox files, held for approval in
// Fount, even while the worker is paused, and emails nobody about it.
func TestANotesTurnDraftsNoEmailUntilAsked(t *testing.T) {
	r := newAgentSendRig(t)
	th, first := r.replied("Q3 close")
	if !first.ByAgent || first.State != draftSent {
		t.Fatalf("the requester's reply %+v", first)
	}
	mailJob := mailJobIDOf(t, th)

	r.runner.mu.Lock()
	r.runner.act = func(ws string) {
		os.WriteFile(filepath.Join(ws, "outbox", "totals.md"), []byte("total: 42"), fileMode)
	}
	r.runner.mu.Unlock()
	job := r.note(th, "op_note", "Add the totals")
	waitJob(t, r.c, job)
	th = waitThread(t, r.c, r.w, th.ID, "the note's turn ended", func(th *threadRecord) bool {
		i := th.lastTurn(job)
		return i >= 0 && th.Entries[i].State == turnDone
	})
	if got := resultDrafts(th); len(got) != 1 {
		t.Fatalf("%d drafts, want only the requester's", len(got))
	}
	if !turnOf(t, th, job).CanDraftReply {
		t.Fatal("the note's turn doesn't offer a reply")
	}
	if turnOf(t, th, mailJob).CanDraftReply {
		t.Fatal("the requester's turn offers a second reply")
	}
	if res := r.draftReply(th, "op_mail", mailJob); res.OK || res.Code != CodeNotFromApp || res.Message != opMessages[CodeNotFromApp] {
		t.Fatalf("draftReply on the requester's turn: %+v", res)
	}

	if res := r.workerOp(r.w.ID, "op_pause", "setPaused", switchArgs{On: true}); !res.OK {
		t.Fatalf("setPaused: %+v", res)
	}
	res := r.draftReply(th, "op_draft", job)
	if !res.OK || len(res.EntryIDs) != 1 {
		t.Fatalf("draftReply: %+v", res)
	}
	th = readThread(t, r.c, r.w, th.ID)
	e := th.entry(res.EntryIDs[0])
	d := e.Draft
	if e.JobID != job || d.Content != draftContentResult || d.State != draftPending || d.ByAgent || d.Held != heldFromApp {
		t.Fatalf("the note's reply %+v", d)
	}
	if !slices.Equal(d.To, []string{"dana@example.com"}) || d.Text != agentAnswer || d.Subject != "Re: Q3 close" || d.SendID == "" {
		t.Fatalf("the note's reply %+v", d)
	}
	if want := []string{"jobs/" + job + "/outbox/totals.md"}; !slices.Equal(d.Files, want) || d.FileHashes[want[0]] != sha256Hex([]byte("total: 42")) {
		t.Fatalf("the reply's files %v %v", d.Files, d.FileHashes)
	}
	if v := turnOf(t, th, job); v.CanDraftReply || v.Rev != res.Revision {
		t.Fatalf("the turn after: %+v", v)
	}
	tree := mustTree(t, r.c, r.w.ID)
	if tree.Has(sendPath(r.c.sendID(r.w.ID, sendKindNotice, noticeDraft, e.ID, "1"))) {
		t.Fatal("the owner was told about a reply drafted in Fount")
	}
	if r2, _ := loadSend(tree, d.SendID); r2 == nil || r2.State != sendDraft {
		t.Fatalf("the reply's record %+v", r2)
	}

	// A retry answers as the first; another ask is ALREADY_DRAFTED.
	if again := r.draftReply(th, "op_draft", job); !again.OK || again.Revision != res.Revision || again.EntryIDs[0] != res.EntryIDs[0] {
		t.Fatalf("a retry: %+v, want %+v", again, res)
	}
	if again := r.draftReply(th, "op_draft2", job); again.OK || again.Code != CodeAlreadyDrafted {
		t.Fatalf("a second draftReply: %+v", again)
	}
	// Discarded, it still has its draft.
	th = readThread(t, r.c, r.w, th.ID)
	if res := threadOp(t, r.c, r.w, th.ID, "op_discard", th.Revision, "discardDraft", discardArgs{DraftID: e.ID}); !res.OK {
		t.Fatalf("discardDraft: %+v", res)
	}
	if again := r.draftReply(th, "op_draft3", job); again.OK || again.Code != CodeAlreadyDrafted {
		t.Fatalf("draftReply after a discard: %+v", again)
	}
	if again := r.draftReply(th, "op_nojob", "j_nothere"); again.OK || again.Code != CodeNotFound {
		t.Fatalf("draftReply on no job: %+v", again)
	}
}

// draftReply is refused while the turn's job runs, and when nobody on the
// thread is still a requester; the turn offers no reply then either.
func TestDraftReplyRefusals(t *testing.T) {
	r := newAgentSendRig(t)
	th, _ := r.replied("Q3 close")

	release := make(chan struct{})
	r.runner.mu.Lock()
	r.runner.act = func(string) { <-release }
	r.runner.mu.Unlock()
	job := r.note(th, "op_note", "Add the totals")
	waitThread(t, r.c, r.w, th.ID, "the note's job runs", func(th *threadRecord) bool {
		j := th.job(job)
		return j != nil && j.State == JobRunning
	})
	res := r.draftReply(th, "op_running", job)
	close(release)
	if res.OK || res.Code != CodeJobRunning || res.Message != "The agent is still working. Stop it first." {
		t.Fatalf("draftReply while it runs: %+v", res)
	}
	waitJob(t, r.c, job)
	th = waitThread(t, r.c, r.w, th.ID, "the note's turn ended", func(th *threadRecord) bool {
		i := th.lastTurn(job)
		return i >= 0 && th.Entries[i].State == turnDone
	})
	if !turnOf(t, th, job).CanDraftReply {
		t.Fatal("the ended turn doesn't offer a reply")
	}

	if res := r.workerOp(r.w.ID, "op_remove", "removeRequester", requesterArgs{Address: "dana@example.com", BaseRevision: r.settings(r.w.ID).RequestersRev}); !res.OK {
		t.Fatalf("removeRequester: %+v", res)
	}
	th = readThread(t, r.c, r.w, th.ID)
	if turnOf(t, th, job).CanDraftReply {
		t.Fatal("a turn with nobody to reply to offers a reply")
	}
	if res := r.draftReply(th, "op_nobody", job); res.OK || res.Code != CodeNoRequesters || res.Message != "Nobody on this thread can get a reply." {
		t.Fatalf("draftReply with nobody to reply to: %+v", res)
	}
	if got := resultDrafts(readThread(t, r.c, r.w, th.ID)); len(got) != 1 {
		t.Fatalf("a refused draftReply left %d drafts", len(got))
	}
}
