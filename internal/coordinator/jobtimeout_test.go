package coordinator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A job that runs past the limit is stopped: its sandbox's context ends, it
// keeps no outputs, its thread records why, and the thread's owners the
// worker may mail are emailed that it was stopped, once, with no files, and
// no failure notice besides.
func TestAJobPastTheLimitIsStoppedAndTheOwnersTold(t *testing.T) {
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

	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3 close"})
	r.pass()
	job := mailJobID(id)
	waitJob(r.t, r.c, job)
	if j, _ := r.c.Job(job); j.State != JobFailed || j.Error != errJobTimedOut.Error() {
		t.Fatalf("job %+v", j)
	}
	var stopped []string
	deadline := time.Now().Add(10 * time.Second)
	for len(stopped) == 0 {
		r.pass()
		stopped = r.send.sentTo("dana@example.com", "Your request to")
		if time.Now().After(deadline) {
			t.Fatal("no notice to dana")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(stopped) != 1 {
		t.Fatalf("notices %v", stopped)
	}
	raw := strings.ReplaceAll(string(r.send.raw[stopped[0]]), "=\r\n", "")
	raw = strings.ReplaceAll(raw, "=\n", "")
	if !strings.Contains(raw, "was stopped") || !strings.Contains(raw, "took longer than 30 minutes and was stopped. Nothing was changed.") ||
		strings.Contains(raw, "failed") || strings.Contains(raw, "partial.md") {
		t.Fatalf("the email:\n%s", raw)
	}

	var th *threadRecord
	for _, x := range r.threads(r.w.ID) {
		if x.Subject == "Q3 close" {
			th = r.waitStatus(r.w.ID, x.ID, StatusIdle)
		}
	}
	if th == nil {
		t.Fatal("no thread")
	}
	var turn, event *threadEntry
	for i := range th.Entries {
		switch e := &th.Entries[i]; {
		case e.Kind == entryTurn && e.JobID == job:
			turn = e
		case e.Kind == entryEvent && e.Args["jobId"] == job:
			event = e
		case e.Kind == entryDraft:
			t.Fatalf("a reply was drafted: %+v", e.Draft)
		}
	}
	if turn == nil || turn.State != turnFailed || len(turn.Outputs) != 0 {
		t.Fatalf("turn %+v", turn)
	}
	if event == nil || event.Code != eventJobTimedOut || eventText(event.Code, event.Args) != timedOutText {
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
	if n := len(r.send.sentTo("dana@example.com", "")); n != 1 {
		t.Fatalf("dana was sent %d emails", n)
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
