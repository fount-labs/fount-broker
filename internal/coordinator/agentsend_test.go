package coordinator

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// newAgentSendRig is a send rig whose worker replies by email without
// sign-off, on an enrolled coordinator, so the edge takes the requester
// list.
func newAgentSendRig(t *testing.T) *sendRig {
	t.Helper()
	r := sendRigOn(t, genRig(t, MailConfig{Send: true}), modeNotify)
	r.setReply(modeFull, false)
	r.pass()
	if s := r.settings(r.w.ID); s.RoutingUnsent {
		t.Fatalf("the edge hasn't the requesters: %+v", s)
	}
	return r
}

func (r *sendRig) setReply(mode string, signOff bool) {
	r.t.Helper()
	rev := r.replySettings().Revision
	a := replyModeArgs{Mode: mode, SignOff: signOff, Owner: "dana@example.com", Firm: "Acme", AcceptDisclosure: true, BaseRevision: rev}
	if res := r.workerOp(r.w.ID, fmt.Sprintf("op_reply_%d", rev), "setReplyMode", a); !res.OK {
		r.t.Fatalf("setReplyMode: %+v", res)
	}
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

// With sign-off a job is given the whole worker, as before.
func TestAJobWithSignOffIsGivenTheWholeWorker(t *testing.T) {
	r := newSendRig(t, modeFull)
	first, _ := r.replied("Q3 close")
	otherHash, _ := r.seed(first.Folder)
	th, d := r.replied("Payroll")
	if d.ByAgent || d.State != draftPending {
		t.Fatalf("draft %+v", d)
	}
	seen, index, _ := r.lastRun()
	for _, want := range []string{"threads/" + first.Folder + "/statement.pdf", ".fount/conversations/ses_other.json", ".fount/subagent-sessions/subagent_x.json"} {
		if !slices.Contains(seen, want) {
			t.Errorf("the job lacks %s", want)
		}
	}
	for _, want := range []string{"manifest.json", "content_chunks.lance/data.lance", "pages/" + otherHash + ".document.json"} {
		if !slices.Contains(index, want) {
			t.Errorf("the index lacks %s", want)
		}
	}
	if j, _ := r.c.Job(mailJobIDOf(t, th)); j.Scoped {
		t.Fatalf("job %+v", j)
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
	if !strings.Contains(text, "without a person reviewing it") || strings.Contains(text, "reviewed by a person") {
		t.Fatalf("the footer:\n%s", text)
	}
	if notices := r.send.sentTo("dana@example.com", "A draft reply"); len(notices) != 0 {
		t.Fatalf("notices %v", notices)
	}
	r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		if tr.Has(signoffDir + d.SendID + ".json") {
			t.Error("a sign-off record for a reply no one approved")
		}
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

// A reply waits for sign-off, with why, when its job wasn't scoped, the
// worker was paused, or a recipient's mail doesn't run by itself; and is an
// ordinary sign-off draft when the setting was lowered while it ran.
func TestAReplyWithoutSignOffIsHeldWithItsReason(t *testing.T) {
	for _, c := range []struct {
		name string
		// during runs inside the job.
		during func(r *sendRig)
		before func(r *sendRig)
		held   string
	}{
		{name: "unscoped", before: func(r *sendRig) { r.setReply(modeFull, true) }, during: func(r *sendRig) { r.setReply(modeFull, false) }, held: heldUnscoped},
		{name: "paused", during: func(r *sendRig) {
			if res := r.workerOp(r.w.ID, "op_pause", "setPaused", switchArgs{On: true}); !res.OK {
				r.t.Errorf("setPaused: %+v", res)
			}
		}, held: heldPaused},
		{name: "recipient", during: func(r *sendRig) {
			r.c.change(r.w.ID, anyDevice, func(t *Tree) error {
				s, err := loadMailSettings(t)
				if err != nil {
					return err
				}
				s.Requesters[0].AutoRun = false
				return writeJSON(t, mailSettingsPath, s)
			})
		}, held: heldRecipient},
		{name: "lowered", during: func(r *sendRig) { r.setReply(modeFull, true) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newAgentSendRig(t)
			if c.before != nil {
				c.before(r)
			}
			r.runner.act = func(string) { c.during(r) }
			_, d := r.replied("Q3 close")
			if d.ByAgent || d.State != draftPending || d.Held != c.held || d.Approval != nil {
				t.Fatalf("reply %+v", d)
			}
			r.pass()
			if n := r.send.count(r.send.delivered, d.MessageID); n != 0 {
				t.Fatalf("delivered %d times", n)
			}
			if strings.Contains(string(mustSendBytes(t, r, d)), "without a person reviewing it") {
				t.Fatal("a held draft's bytes say no one reviewed it")
			}
		})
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

// A turn someone asked for in Fount waits for them to approve its reply,
// even without sign-off: the person who asked is in Fount.
func TestANoteInFountIsReviewedThere(t *testing.T) {
	r := newAgentSendRig(t)
	th, first := r.replied("Q3 close")
	if !first.ByAgent {
		t.Fatalf("first reply %+v", first)
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	res := threadOp(t, r.c, r.w, th.ID, "op_note", th.Revision, "sendNote", noteArgs{Text: "Add the totals"})
	if !res.OK {
		t.Fatalf("sendNote: %+v", res)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
		var drafts []*draftEntry
		for _, e := range th.Entries {
			if e.Kind == entryDraft {
				drafts = append(drafts, e.Draft)
			}
		}
		if len(drafts) == 2 {
			if d := drafts[1]; d.ByAgent || d.State != draftPending || d.Held != heldFromApp {
				t.Fatalf("the note's reply %+v", d)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("drafts %d", len(drafts))
		}
		time.Sleep(20 * time.Millisecond)
	}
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
