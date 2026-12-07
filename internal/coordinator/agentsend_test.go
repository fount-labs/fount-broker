package coordinator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// newAgentSendRig is a send rig on an enrolled coordinator, so the edge
// takes the owner list.
func newAgentSendRig(t *testing.T) *sendRig {
	t.Helper()
	r := sendRigOn(t, genRig(t, MailConfig{Send: true}), modeFull)
	r.pass()
	if s := r.settings(r.w.ID); !s.OwnersSent || len(s.EdgeOwners) == 0 {
		t.Fatalf("the edge hasn't the owners: %+v", s)
	}
	return r
}

// replied delivers a request from dana with subject and waits for the
// job's draft, sent or not.
func (r *sendRig) replied(subject string) (*threadRecord, *draftEntry) {
	r.t.Helper()
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: subject})
	r.pass()
	waitJob(r.t, r.c, mailJobID(id))
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, th := range r.threads(r.w.ID) {
			if th.Subject != subject {
				continue
			}
			for _, e := range th.Entries {
				if e.Kind == entryDraft {
					return th, e.Draft
				}
			}
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("no reply to %q", subject)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// seed writes what another thread left that a scoped job mustn't see: its
// session and saved wait, the kept index and the page cache of a file on
// it; and a context file with its page cache, which it may.
func (r *sendRig) seed(otherFolder string) (otherHash, contextHash string) {
	r.t.Helper()
	other, context := []byte("the other client's statement"), []byte("how we reconcile")
	otherHash, contextHash = sha256Hex(other), sha256Hex(context)
	err := r.c.change(r.w.ID, anyDevice, func(t *Tree) error {
		for p, data := range map[string][]byte{
			prefixRoot + "threads/" + otherFolder + "/statement.pdf": other,
			prefixRoot + "files/how-we-work.md":                      context,
			prefixFount + "conversations/ses_other.json":             []byte("{}"),
			prefixFount + "conversations/runtime/ses_other.json":     []byte("{}"),
			prefixFount + "subagent-sessions/subagent_x.json":        []byte("{}"),
			prefixIndex + "manifest.json":                            []byte("{}"),
			prefixIndex + "content_chunks.lance/data.lance":          []byte("vectors"),
			prefixIndex + "pages/" + otherHash + ".document.json":    []byte("{}"),
			prefixIndex + "pages/" + contextHash + ".document.json":  []byte("{}"),
		} {
			if err := t.Write(p, data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return otherHash, contextHash
}

func (r *sendRig) lastRun() (seen, index []string, session string) {
	r.runner.mu.Lock()
	defer r.runner.mu.Unlock()
	n := len(r.runner.seen) - 1
	return r.runner.seen[n], r.runner.indexes[n], r.runner.sessions[n]
}

// A job on a worker that replies without sign-off is given its own thread,
// the worker's Files, instructions and memory, and its own session: no other
// thread, session or index entry, and no kept index, so its runner builds
// one over what it has. given.json says so, and so does the job.
func TestAJobWithoutSignOffIsGivenOnlyItsThreadAndFiles(t *testing.T) {
	r := newAgentSendRig(t)
	first, _ := r.replied("Q3 close")
	otherHash, contextHash := r.seed(first.Folder)
	th, _ := r.replied("Payroll")

	seen, index, session := r.lastRun()
	if session != th.SessionID {
		t.Fatalf("session %q, want the thread's %q", session, th.SessionID)
	}
	for _, p := range seen {
		switch {
		case strings.HasPrefix(p, "threads/"+th.Folder+"/"), p == "threads/index.md", strings.HasPrefix(p, "files/"),
			p == ".fount/conversations/"+th.SessionID+".json", strings.HasPrefix(p, ".fount/conversations/runtime/"+th.SessionID):
		default:
			t.Errorf("the job was given %s", p)
		}
	}
	if !slices.Contains(seen, "files/how-we-work.md") {
		t.Errorf("no context file in %v", seen)
	}
	if !slices.Equal(index, []string{"pages/" + contextHash + ".document.json"}) {
		t.Errorf("index %v, want only the context file's pages (not %s)", index, otherHash)
	}
	var g givenRecord
	r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		_, err := readJSON(tr, givenPath(mailJobIDOf(t, th)), &g)
		return err
	})
	if !g.Scoped || g.Given["files/how-we-work.md"] != contextHash || g.Given["threads/"+first.Folder+"/statement.pdf"] != "" {
		t.Fatalf("given.json %+v", g)
	}
	if j, _ := r.c.Job(mailJobIDOf(t, th)); !j.Scoped {
		t.Fatalf("job %+v", j)
	}
}

// A job queued on a thread the coordinator doesn't keep (POST /jobs) is
// given the whole worker: it has no email side, and a reply it produced
// would be held as unscoped.
func TestAJobOnAnUnkeptThreadIsGivenTheWholeWorker(t *testing.T) {
	r := newSendRig(t, modeFull)
	if err := r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		sc, err := jobScopeOf(tr, "thr_not_kept")
		if err != nil || sc != nil {
			t.Fatalf("scope %+v, %v", sc, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func mailJobIDOf(t *testing.T, th *threadRecord) string {
	t.Helper()
	for _, j := range slices.Backward(th.Jobs) {
		return j.ID
	}
	t.Fatalf("no job on %s", th.ID)
	return ""
}

// The reply goes as the agent's, once, with the footer that says no person
// reviewed it, and no sign-off record or notice; the thread shows it as the
// agent's.
func TestAReplyWithoutSignOffIsSentByTheAgent(t *testing.T) {
	r := newAgentSendRig(t)
	th, d := r.replied("Q3 close")
	if !d.ByAgent || d.Held != "" || d.State != draftSent || d.Approval != nil || d.Folder == "" {
		t.Fatalf("reply %+v", d)
	}
	r.pass()
	r.pass()
	if n := r.send.count(r.send.delivered, d.MessageID); n != 1 {
		t.Fatalf("delivered %d times", n)
	}
	text := string(r.send.raw[d.MessageID])
	if strings.Contains(text, "Sent by") || strings.Contains(text, "fount.sh/privacy") {
		t.Fatalf("a reply carries no footer:\n%s", text)
	}
	if notices := r.send.sentTo("dana@example.com", "A draft reply"); len(notices) != 0 {
		t.Fatalf("notices %v", notices)
	}
	r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		rec, err := loadSend(tr, d.SendID)
		if err != nil || !rec.Agent || rec.Approval != nil || rec.State != sendSent {
			t.Errorf("record %+v %v", rec, err)
		}
		return nil
	})
	view, _ := r.c.thread(anyDevice, r.w.ID, th.ID)
	if view.Status != StatusIdle {
		t.Fatalf("status %s", view.Status)
	}
	data, _ := json.Marshal(view.view().Entries)
	if !strings.Contains(string(data), `"kind":"approval","by":"agent","via":"agent"`) || !strings.Contains(string(data), `"kind":"mail-out"`) {
		t.Fatalf("view %s", data)
	}
	// Following the thread again sends nothing more.
	r.pass()
	if n := r.send.count(r.send.posts, d.MessageID); n != 1 {
		t.Fatalf("posted %d times", n)
	}
}

// The agent's reply is sent from its job's end, which no mail passes over:
// it has the mail loop pass over the worker at once, not at the next sweep.
func TestAnAgentsReplyWakesTheMailLoop(t *testing.T) {
	r := newAgentSendRig(t)
	_, d := r.replied("Q3 close")
	if d.State != draftSent {
		t.Fatalf("reply %+v", d)
	}
	r.c.mail.mu.Lock()
	kicked := r.c.mail.kicked[r.w.ID]
	r.c.mail.mu.Unlock()
	if !kicked {
		t.Fatal("the reply waits for the next sweep: nothing passes over the worker")
	}
}

// Every reply to an owner's request is sent by the agent: a pause while
// the job ran, or a job not scoped to its thread, holds nothing.
func TestEveryReplyIsSentByTheAgent(t *testing.T) {
	r := newAgentSendRig(t)
	r.runner.act = func(string) {
		if res := r.workerOp(r.w.ID, "op_pause", "setPaused", switchArgs{On: true}); !res.OK {
			r.t.Errorf("setPaused: %+v", res)
		}
	}
	_, d := r.replied("Q3 close")
	if !d.ByAgent || d.Held != "" || d.State != draftSent {
		t.Fatalf("reply %+v", d)
	}
}

// A reply goes only to the thread's owners the edge has proved: one who
// hasn't mailed any agent of the license yet isn't sent it.
func TestAReplyGoesOnlyToProvedOwners(t *testing.T) {
	r := newAgentSendRig(t)
	r.runner.act = func(string) { r.setProved("dana@example.com", false) }
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3 close"})
	r.pass()
	waitJob(t, r.c, mailJobID(id))
	th := r.waitStatus(r.w.ID, onlyThread(t, r.threads(r.w.ID)).ID, StatusIdle)
	if th.draftFor(mailJobID(id)) != nil {
		t.Fatalf("a reply to an unproved owner: %+v", th.Entries)
	}
}

func mustSendBytes(t *testing.T, r *sendRig, d *draftEntry) []byte {
	t.Helper()
	var raw []byte
	if err := r.c.view(r.w.ID, anyDevice, func(tr *Tree) (err error) {
		raw, err = tr.Read(sendBytes(d.SendID))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return raw
}

// What a scoped job writes into another thread's session isn't kept: that
// thread's next job would read it and could mail it to that thread's
// requesters.
func TestAJobWithoutSignOffCantWriteAnotherThreadsSession(t *testing.T) {
	r := newAgentSendRig(t)
	first, _ := r.replied("Q3 close")
	r.seed(first.Folder)
	r.runner.mu.Lock()
	r.runner.act = func(workspace string) {
		dir := filepath.Join(workspace, fountDir, "conversations")
		os.MkdirAll(dir, dirMode)
		os.WriteFile(filepath.Join(dir, "ses_other.json"), []byte("Payroll's mail"), fileMode)
	}
	r.runner.mu.Unlock()
	th, _ := r.replied("Payroll")

	r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		if data, _ := tr.Read(prefixFount + "conversations/ses_other.json"); string(data) != "{}" {
			t.Errorf("another thread's session is now %q", data)
		}
		return nil
	})
	if j, _ := r.c.Job(mailJobIDOf(t, th)); j.Dropped == 0 {
		t.Errorf("the write wasn't counted as dropped: %+v", j)
	}
}

// sendHeldTo sends r's held draft e as the agent to to, as if it had been
// built for them, and returns the send's id.
func (r *sendRig) sendHeldTo(th *threadRecord, e *threadEntry, to ...string) string {
	r.t.Helper()
	var id string
	if err := r.c.change(r.w.ID, anyDevice, func(t *Tree) error {
		th, err := loadThread(t, th.ID)
		if err != nil {
			return err
		}
		mb, err := loadMailbox(t)
		if err != nil {
			return err
		}
		rs, err := loadReplySettings(t)
		if err != nil {
			return err
		}
		e := th.entry(e.ID)
		e.Draft.To = to
		if err := r.c.buildDraft(t, th, mb, rs, e.ID, e.Draft, 2, time.Now()); err != nil {
			return err
		}
		rev := th.Revision + 1
		if err := r.c.agentSend(t, th, e, rev, time.Now()); err != nil {
			return err
		}
		id = e.Draft.SendID
		th.finish(rev, time.Now())
		return saveThread(t, th)
	}); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// The last gate: a reply posts only to the worker's owners as they are now.
// One who isn't fails it, and it is built again for the owners left.
func TestAReplyToSomeoneNoLongerAnOwnerGoesOnlyToTheOwnersLeft(t *testing.T) {
	r := newSendRig(t, modeFull)
	th, e := r.drafted()
	first := r.sendHeldTo(th, e, "dana@example.com", "eve@else.example")
	var next *sendRecord
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r.pass()
		tree := mustTree(t, r.c, r.w.ID)
		was, _ := loadSend(tree, first)
		th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
		d := th.entry(e.ID).Draft
		if was != nil && was.State == sendFailed && d.SendID != first {
			if was.Error == nil || was.Error.Code != CodeRecipientNotAllowed {
				t.Fatalf("the first send %+v", was)
			}
			if next, _ = loadSend(tree, d.SendID); next != nil && next.State == sendSent {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the first send %+v, the draft %+v", was, d)
		}
	}
	if !slices.Equal(next.To, []string{"dana@example.com"}) || !next.Agent || next.Attempt != 3 {
		t.Fatalf("the send again %+v", next)
	}
	if n := len(r.send.sentTo("eve@else.example", "")); n != 0 {
		t.Fatalf("eve was sent %d emails", n)
	}
	if n := len(r.send.sentTo("dana@example.com", "Re: Q3 close")); n != 1 {
		t.Fatalf("dana was sent %d replies", n)
	}
}

// With no owner left among its recipients, a reply stays failed.
func TestAReplyToNoOwnerStaysFailed(t *testing.T) {
	r := newSendRig(t, modeFull)
	th, e := r.drafted()
	first := r.sendHeldTo(th, e, "eve@else.example")
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r.pass()
		was, _ := loadSend(mustTree(t, r.c, r.w.ID), first)
		if was != nil && was.State == sendFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the send %+v", was)
		}
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if d := th.entry(e.ID).Draft; d.SendID != first {
		t.Fatalf("sent again: %+v", d)
	}
	if n := len(r.send.sentTo("eve@else.example", "")); n != 0 {
		t.Fatalf("eve was sent %d emails", n)
	}
}

func TestRepliesQuestionsAndThreadNoticesAreGatedOnOwners(t *testing.T) {
	r := newSendRig(t, modeFull)
	// An owner the edge hasn't proved isn't one the worker may email yet.
	unproved := r.c.notOwners(r.w.ID, r.mb.Address, &sendRecord{Kind: sendKindReply, ThreadID: "thr_1", To: []string{"dana@example.com"}})
	if len(unproved) != 1 || unproved[0] != "dana@example.com" {
		t.Fatalf("an unproved owner passed the gate: %v", unproved)
	}
	r.c.noteProved(r.w.ID, "dana@example.com", time.Now())
	for _, c := range []struct {
		kind, thread string
		gated        bool
	}{
		{sendKindReply, "thr_1", true},
		{sendKindQuestion, "thr_1", true},
		{sendKindNotice, "thr_1", true},
		{sendKindNotice, "", false},
		{sendKindInvite, "", false},
	} {
		got := r.c.notOwners(r.w.ID, r.mb.Address, &sendRecord{Kind: c.kind, ThreadID: c.thread, To: []string{"dana@example.com", "eve@else.example"}})
		if (len(got) == 1 && got[0] == "eve@else.example") != c.gated || (!c.gated && got != nil) {
			t.Errorf("%s on %q: %v", c.kind, c.thread, got)
		}
	}
}
