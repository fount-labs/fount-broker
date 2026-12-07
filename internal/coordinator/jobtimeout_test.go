package coordinator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A job that runs past the limit is stopped: its sandbox's context ends, it
// keeps no outputs, its thread records why, and the agent emails the
// requester that it was stopped, by the reply path, with no files.
func TestAJobPastTheLimitIsStoppedAndTheRequesterTold(t *testing.T) {
	r := newAgentSendRig(t)
	r.c.mu.Lock()
	r.c.jobLimit = 300 * time.Millisecond
	r.c.mu.Unlock()
	r.runner.mu.Lock()
	r.runner.block = true
	r.runner.act = func(ws string) {
		os.MkdirAll(filepath.Join(ws, "outbox"), dirMode)
		os.MkdirAll(filepath.Join(ws, "files"), dirMode)
		os.WriteFile(filepath.Join(ws, "outbox", "partial.md"), []byte("half done"), fileMode)
		os.WriteFile(filepath.Join(ws, "files", "ledger.md"), []byte("half a ledger"), fileMode)
	}
	r.runner.mu.Unlock()

	th, d := r.replied("Q3 close")
	job := mailJobIDOf(t, th)
	if j, _ := r.c.Job(job); j.State != JobFailed || j.Error != errJobTimedOut.Error() {
		t.Fatalf("job %+v", j)
	}
	if d.Text != timedOutReply || len(d.Files) != 0 || !d.ByAgent || d.State != draftSent {
		t.Fatalf("reply %+v", d)
	}
	if want := []string{"dana@example.com"}; len(d.To) != 1 || d.To[0] != want[0] {
		t.Fatalf("to %v", d.To)
	}
	r.pass()
	raw := string(r.send.raw[d.MessageID])
	if !strings.Contains(raw, "This took longer than 30 minutes and was stopped. Nothing was changed.") ||
		strings.Contains(raw, "partial.md") || strings.Contains(raw, "Attached") {
		t.Fatalf("the email:\n%s", raw)
	}
	if notices := r.send.sentTo("dana@example.com", "A job failed"); len(notices) != 0 {
		t.Fatalf("a failure notice as well: %v", notices)
	}

	th = r.waitStatus(r.w.ID, th.ID, StatusIdle)
	var turn, event *threadEntry
	for i := range th.Entries {
		switch e := &th.Entries[i]; {
		case e.Kind == entryTurn && e.JobID == job:
			turn = e
		case e.Kind == entryEvent && e.Args["jobId"] == job:
			event = e
		}
	}
	if turn == nil || turn.State != turnFailed || len(turn.Outputs) != 0 {
		t.Fatalf("turn %+v", turn)
	}
	if event == nil || event.Code != eventJobTimedOut || eventText(event.Code, event.Args) != timedOutReply {
		t.Fatalf("event %+v", event)
	}
	r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		if kept := tr.List(jobOutbox(job)); len(kept) != 0 {
			t.Errorf("outputs kept: %v", kept)
		}
		if tr.Has(prefixRoot + "files/ledger.md") {
			t.Error("a partial file reached Files")
		}
		if !tr.Has(prefixJobs + job + "/events.jsonl") {
			t.Error("the job's log wasn't kept")
		}
		return nil
	})

	// Following the thread again sends nothing more.
	r.pass()
	if n := r.send.count(r.send.posts, d.MessageID); n != 1 {
		t.Fatalf("posted %d times", n)
	}
}

func TestTheJobLimitIsThirtyMinutes(t *testing.T) {
	if agentJobLimit != 30*time.Minute {
		t.Fatalf("limit %v", agentJobLimit)
	}
	c, _, _ := newWebCoordinator(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jobLimit != agentJobLimit {
		t.Fatalf("a coordinator's limit %v", c.jobLimit)
	}
}
