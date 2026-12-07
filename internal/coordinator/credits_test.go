package coordinator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const creditsSubject = "Acme's email agents are waiting for credits"

// creditsRig is a send rig whose clock a test moves, for the retries and the
// 30 days.
type creditsRig struct {
	*sendRig
	offset atomic.Int64
}

func newCreditsRig(t *testing.T, exits ...int) *creditsRig {
	t.Helper()
	r := &creditsRig{sendRig: newSendRig(t, modeNotify)}
	r.runner.mu.Lock()
	r.runner.exits = exits
	r.runner.mu.Unlock()
	r.clock()
	return r
}

// clock sets the rig's coordinator on the moved clock; a restart needs it
// again.
func (r *creditsRig) clock() {
	r.c.setClock(func() time.Time { return time.Now().Add(time.Duration(r.offset.Load())) })
}

// later moves the clock on by d and wakes the scheduler.
func (r *creditsRig) later(d time.Duration) {
	r.offset.Add(int64(d))
	r.c.poke()
}

func (r *creditsRig) request(subject string) string {
	r.t.Helper()
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: subject})
	r.pass()
	return mailJobID(id)
}

func (r *creditsRig) runs() int {
	r.runner.mu.Lock()
	defer r.runner.mu.Unlock()
	return len(r.runner.prompts)
}

// waitState waits for job id to be in state.
func waitState(t *testing.T, c *Coordinator, id string, want JobState) Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		j, err := c.Job(id)
		if err != nil {
			t.Fatal(err)
		}
		if j.State == want {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s is %s, want %s", id, j.State, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *creditsRig) wait() *CreditsWait {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if w := r.c.state.Credits[r.w.Account]; w != nil {
		out := *w
		return &out
	}
	return nil
}

// waitTold waits for the stretch's notice to be staged.
func (r *creditsRig) waitTold() {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if w := r.wait(); w != nil && w.Told {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the account wasn't told: %+v", r.wait())
		}
	}
}

// waitTurn waits for the thread's turn of jobID to show queued as want.
func (r *creditsRig) waitTurn(jobID, want string) *threadRecord {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		th := onlyThread(r.t, r.threads(r.w.ID))
		if live := th.liveTurn(jobID); live != nil && live.Queued == want {
			return th
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the turn of %s doesn't show queued %q: %+v", jobID, want, th.Entries)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func hasEvent(th *threadRecord, code string) bool {
	for _, e := range th.Entries {
		if e.Kind == entryEvent && e.Code == code {
			return true
		}
	}
	return false
}

// A job the runner stopped for credits (exit 3) waits: no job_failed, its
// partial output dropped, its turn live and shown waiting for credits, and
// the account told once. The requester hears nothing.
func TestAJobOutOfCreditsWaits(t *testing.T) {
	r := newCreditsRig(t, exitNoCredits)
	r.runner.mu.Lock()
	r.runner.act = func(ws string) {
		os.MkdirAll(filepath.Join(ws, "outbox"), dirMode)
		os.WriteFile(filepath.Join(ws, "outbox", "half.txt"), []byte("half"), fileMode)
	}
	r.runner.mu.Unlock()
	id := r.request("Q3 close")
	j := waitState(t, r.c, id, JobWaitingCredits)
	if j.Error != "" || j.Waiting.IsZero() {
		t.Fatalf("job %+v", j)
	}
	th := r.waitTurn(id, queuedCredits)
	if th.Status != StatusWorking || hasEvent(th, "job_failed") {
		t.Fatalf("thread %s: %+v", th.Status, th.Entries)
	}
	data, _ := json.Marshal(th.view().Entries)
	if !strings.Contains(string(data), `"live":true,"queued":"credits"`) {
		t.Fatalf("the turn's view: %s", data)
	}
	if files, _ := r.c.ListFiles(r.w.ID, jobOutbox(id)); len(files) != 0 {
		t.Fatalf("its partial outbox was kept: %v", files)
	}
	r.waitTold()
	r.pass()
	if got := r.send.sentTo("dana@example.com", creditsSubject); len(got) != 1 {
		t.Fatalf("credits notices %v", got)
	}
	if got := r.send.sentTo("dana@example.com", "Your request to"); len(got) != 0 {
		t.Fatalf("job_failed notices %v", got)
	}
	if w := r.wait(); w == nil || !w.Told || w.Trying != "" {
		t.Fatalf("wait %+v", w)
	}
}

// Every 20 minutes the oldest waiting job is tried again; another refusal
// tells no one again, and a success starts the rest and ends the stretch.
func TestWaitingJobsAreTriedAgainOldestFirst(t *testing.T) {
	r := newCreditsRig(t, exitNoCredits)
	first := r.request("Q3 close")
	waitState(t, r.c, first, JobWaitingCredits)
	// A request while the account waits waits too, without running.
	second := r.request("Q4 close")
	waitState(t, r.c, second, JobWaitingCredits)
	if n := r.runs(); n != 1 {
		t.Fatalf("%d runs, want 1", n)
	}
	r.later(10 * time.Minute)
	time.Sleep(100 * time.Millisecond)
	if n := r.runs(); n != 1 {
		t.Fatalf("tried before 20 minutes: %d runs", n)
	}

	r.runner.mu.Lock()
	r.runner.exits = []int{exitNoCredits}
	r.runner.mu.Unlock()
	r.later(11 * time.Minute)
	for deadline := time.Now().Add(10 * time.Second); r.runs() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not tried again")
		}
	}
	waitState(t, r.c, first, JobWaitingCredits)
	if j, _ := r.c.Job(second); j.State != JobWaitingCredits {
		t.Fatalf("the newer job ran first: %+v", j)
	}

	r.later(21 * time.Minute)
	if j := waitJob(t, r.c, first); j.State != JobFinished {
		t.Fatalf("first %+v", j)
	}
	if j := waitJob(t, r.c, second); j.State != JobFinished {
		t.Fatalf("second %+v", j)
	}
	if n := r.runs(); n != 4 {
		t.Fatalf("%d runs, want 4", n)
	}
	if w := r.wait(); w != nil {
		t.Fatalf("the stretch didn't end: %+v", w)
	}
	r.pass()
	if got := r.send.sentTo("dana@example.com", creditsSubject); len(got) != 1 {
		t.Fatalf("credits notices %v", got)
	}

	// A new stretch is told again.
	r.runner.mu.Lock()
	r.runner.exits = []int{exitNoCredits}
	r.runner.mu.Unlock()
	third := r.request("Q1 close")
	waitState(t, r.c, third, JobWaitingCredits)
	r.waitTold()
	r.pass()
	if got := r.send.sentTo("dana@example.com", creditsSubject); len(got) != 2 {
		t.Fatalf("credits notices %v, want one per stretch", got)
	}
}

// A waiting job and its stretch survive a restart, and run once credits are
// back.
func TestAWaitingJobSurvivesARestart(t *testing.T) {
	r := newCreditsRig(t, exitNoCredits)
	id := r.request("Q3 close")
	waitState(t, r.c, id, JobWaitingCredits)
	r.start()
	r.clock()
	if j := waitState(t, r.c, id, JobWaitingCredits); j.Waiting.IsZero() {
		t.Fatalf("job %+v", j)
	}
	if w := r.wait(); w == nil {
		t.Fatal("the stretch was lost")
	}
	r.later(21 * time.Minute)
	if j := waitJob(t, r.c, id); j.State != JobFinished {
		t.Fatalf("job %+v", j)
	}
	th := r.waitStatus(r.w.ID, onlyThread(t, r.threads(r.w.ID)).ID, StatusIdle)
	if hasEvent(th, "job_failed") {
		t.Fatalf("thread %+v", th.Entries)
	}
}

// A job that waits 30 days fails, with the job_failed notice.
func TestAJobWaitingThirtyDaysFails(t *testing.T) {
	r := newCreditsRig(t, exitNoCredits)
	id := r.request("Q3 close")
	waitState(t, r.c, id, JobWaitingCredits)
	r.later(creditsGiveUp + time.Hour)
	j := waitJob(t, r.c, id)
	if j.State != JobFailed || !strings.Contains(j.Error, "30 days") {
		t.Fatalf("job %+v", j)
	}
	if n := r.runs(); n != 1 {
		t.Fatalf("%d runs, want 1", n)
	}
	// The thread follows the job a moment after it fails.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		th := onlyThread(t, r.threads(r.w.ID))
		if hasEvent(th, "job_failed") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("thread %+v", th.Entries)
		}
	}
	r.pass()
	if got := r.send.sentTo("dana@example.com", "Your request to"); len(got) != 1 {
		t.Fatalf("job_failed notices %v", got)
	}
}

// Other exits are unchanged: exit 1 fails the job and starts no stretch.
func TestOtherExitsStillFail(t *testing.T) {
	for _, exit := range []int{1, 2} {
		r := newCreditsRig(t, exit)
		id := r.request("Q3 close")
		if j := waitJob(t, r.c, id); j.State != JobFailed {
			t.Fatalf("exit %d: %+v", exit, j)
		}
		if w := r.wait(); w != nil {
			t.Fatalf("exit %d: a stretch %+v", exit, w)
		}
		r.pass()
		if got := r.send.sentTo("dana@example.com", creditsSubject); len(got) != 0 {
			t.Fatalf("exit %d: credits notices %v", exit, got)
		}
	}
}

// The account's app connecting tries its waiting jobs at once.
func TestTheAppConnectingTriesWaitingJobs(t *testing.T) {
	r := newCreditsRig(t, exitNoCredits)
	id := r.request("Q3 close")
	waitState(t, r.c, id, JobWaitingCredits)
	r.later(creditsCallInGap)
	r.c.AccountHandler(Caller{Account: r.w.Account, Device: "dev_1"})
	if j := waitJob(t, r.c, id); j.State != JobFinished {
		t.Fatalf("job %+v", j)
	}
}

// Approving a held reply runs no job, so it sends while the account waits.
func TestAHeldReplyIsApprovedWithoutCredits(t *testing.T) {
	r := newCreditsRig(t)
	th, e := r.drafted()
	r.c.mu.Lock()
	now := r.c.now()
	r.c.state.Credits[r.w.Account] = &CreditsWait{Since: now, Retry: now.Add(creditsRetryEvery), Told: true}
	r.c.mu.Unlock()
	r.pass()
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if res := r.approve(th, e, "op_ok", 1); !res.OK {
		t.Fatalf("approve: %+v", res)
	}
	r.pass()
	if d := r.draft(th.ID, e.ID); r.send.count(r.send.delivered, d.MessageID) != 1 {
		t.Fatalf("not sent: %+v", d)
	}
}
