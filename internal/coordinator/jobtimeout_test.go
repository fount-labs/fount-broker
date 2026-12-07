package coordinator

import (
	"os"
	"path/filepath"
	"slices"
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

// A run that ended well is kept even when the limit passed before it was
// checked: the limit stops a job, it doesn't take a finished one's work.
func TestARunThatEndedWellAtTheLimitKeepsItsWork(t *testing.T) {
	r := newAgentSendRig(t)
	r.c.mu.Lock()
	r.c.jobLimit = 200 * time.Millisecond
	r.c.mu.Unlock()
	r.runner.mu.Lock()
	r.runner.block, r.runner.late = true, true
	r.runner.act = func(ws string) {
		os.MkdirAll(filepath.Join(ws, "outbox"), dirMode)
		os.WriteFile(filepath.Join(ws, "outbox", "ledger.md"), []byte("done"), fileMode)
	}
	r.runner.mu.Unlock()
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3 close"})
	r.pass()
	job := mailJobID(id)
	waitJob(r.t, r.c, job)
	if j, _ := r.c.Job(job); j.State != JobFinished {
		t.Fatalf("job %+v", j)
	}
	r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		if kept := tr.List(jobOutbox(job)); len(kept) != 1 {
			t.Errorf("outputs kept: %v", kept)
		}
		return nil
	})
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

// followFailed adds a failed job to th's jobs, with th's participants set to
// participants, and follows th as a job change would.
func (r *sendRig) followFailed(thID, jobID string, participants ...string) {
	r.t.Helper()
	if err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
		th, err := loadThread(tr, thID)
		if err != nil {
			return err
		}
		th.Participants = participants
		if jobID != "" && th.job(jobID) == nil {
			th.Jobs = append(th.Jobs, threadJob{ID: jobID, State: JobFailed, Rev: th.Revision})
		}
		if _, err := r.c.afterFollow(tr, th, time.Now().UTC()); err != nil {
			return err
		}
		return saveThread(tr, th)
	}); err != nil {
		r.t.Fatal(err)
	}
	r.pass()
}

// A failed job's owners are told once: following the thread again tells
// no one. A failure nobody could be told of is told to the first owner on
// the thread since.
func TestAFailedJobIsToldOnce(t *testing.T) {
	r := newAgentSendRig(t)
	th, _ := r.replied("Q3 close")
	r.followFailed(th.ID, "job_failed1", "dana@example.com")
	if got := r.failedTo("dana@example.com"); len(got) != 1 {
		t.Fatalf("failure notices %v", got)
	}
	r.followFailed(th.ID, "", "dana@example.com")
	if got := r.failedTo("dana@example.com"); len(got) != 1 {
		t.Fatalf("after following again %v", got)
	}

	r.followFailed(th.ID, "job_failed2")
	r.followFailed(th.ID, "", "dana@example.com")
	if got := r.failedTo("dana@example.com"); len(got) != 2 {
		t.Fatalf("dana, on the thread since, wasn't told of a failure owed: %v", got)
	}
}

// A failure with no owner to tell yet isn't marked told: once an owner is
// proved, the next follow tells them.
func TestAFailureNobodyCouldBeToldStaysOwed(t *testing.T) {
	r := newAgentSendRig(t)
	th, _ := r.replied("Q3 close")
	r.c.mu.Lock()
	r.c.state.ProvedOwners = nil
	r.c.mu.Unlock()
	r.followFailed(th.ID, "job_failed1", "dana@example.com")
	if got := r.failedTo("dana@example.com"); len(got) != 0 {
		t.Fatalf("an unproved owner was told: %v", got)
	}
	r.c.noteProved(r.w.ID, "dana@example.com", time.Now())
	r.followFailed(th.ID, "", "dana@example.com")
	if got := r.failedTo("dana@example.com"); len(got) != 1 {
		t.Fatalf("once proved %v", got)
	}
}

// notOwnersOnly has the worker's settings say what its tree kept from
// before owners hasn't been dropped yet.
func (r *sendRig) notOwnersOnly() {
	r.t.Helper()
	if err := r.c.changeMailSettings(r.w.ID, func(s *MailSettings) bool {
		s.OwnersOnly = false
		return true
	}); err != nil {
		r.t.Fatal(err)
	}
}

// Before what the tree kept from before owners is dropped, a job that
// failed sends no notice: the cleanup decides what was told.
func TestJobsFailedBeforeOwnersSendNothing(t *testing.T) {
	r := newAgentSendRig(t)
	th, _ := r.replied("Q3 close")
	r.notOwnersOnly()
	r.followFailed(th.ID, "job_old", "dana@example.com")
	if got := r.failedTo("dana@example.com"); len(got) != 0 {
		t.Fatalf("an old failure was told: %v", got)
	}
}

// Nor does a turn that ended then get a reply drafted.
func TestTurnsEndedBeforeOwnersDraftNothing(t *testing.T) {
	r := newAgentSendRig(t)
	th, _ := r.replied("Q3 close")
	r.notOwnersOnly()
	drafts := 0
	if err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
		th, err := loadThread(tr, th.ID)
		if err != nil {
			return err
		}
		th.Entries = slices.DeleteFunc(th.Entries, func(e threadEntry) bool { return e.Kind == entryDraft })
		if _, err := r.c.afterFollow(tr, th, time.Now().UTC()); err != nil {
			return err
		}
		for _, e := range th.Entries {
			if e.Kind == entryDraft {
				drafts++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if drafts != 0 {
		t.Fatalf("%d drafts made before owners", drafts)
	}
}

// failedTo is the failure notices delivered to address.
func (r *sendRig) failedTo(address string) []string {
	var out []string
	for _, id := range r.send.sentTo(address, "Your request to") {
		r.send.mu.Lock()
		raw := string(r.send.raw[id])
		r.send.mu.Unlock()
		if subject, _, _ := strings.Cut(raw[strings.Index(raw, "Subject: "):], "\r\n"); strings.HasSuffix(subject, " failed") {
			out = append(out, id)
		}
	}
	return out
}
