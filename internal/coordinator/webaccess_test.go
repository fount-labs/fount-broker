package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/jobwire"
)

const fetchSummary = `{"event":"turn-summary","payload":{"state":"waiting_for_you","text":"","steps":[],"question":{"waitId":"call_9","text":"Fetch https://unseen.example/rates?y=2026?","fetch":"https://unseen.example/rates?y=2026"}}}`

// webRunner asks to fetch a page on its first job and finishes on a resume.
// It keeps each job file and the web rule each job's broker would get.
type webRunner struct {
	mu    sync.Mutex
	jobs  []runnerJob
	rules []*jobweb.Web
}

func (r *webRunner) Run(_ context.Context, _, _ string, job JobDirs) (RunResult, error) {
	if job.Mode == jobwire.ModeIndex {
		return RunResult{}, os.MkdirAll(job.Index, dirMode)
	}
	data, err := os.ReadFile(job.JobFile)
	if err != nil {
		return RunResult{}, err
	}
	var rj runnerJob
	if err := json.Unmarshal(data, &rj); err != nil {
		return RunResult{}, err
	}
	r.mu.Lock()
	r.jobs = append(r.jobs, rj)
	r.rules = append(r.rules, job.Web)
	r.mu.Unlock()
	if rj.Resume != nil {
		return RunResult{Events: eventsWith(readySummary)}, nil
	}
	return RunResult{Events: eventsWith(fetchSummary)}, nil
}

func (r *webRunner) job(i int) (runnerJob, *jobweb.Web) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobs[i], r.rules[i]
}

func newWebCoordinator(t *testing.T) (*Coordinator, *webRunner, Worker) {
	t.Helper()
	key, _ := NewWrappingKey()
	dir := t.TempDir()
	r := &webRunner{}
	c, err := New(Config{
		StateDir: filepath.Join(dir, "state"), WorkDir: filepath.Join(dir, "work"),
		Store: DirStore{Root: filepath.Join(dir, "objects")}, Key: key, Pool: NewPool(1, 2, nil),
		Runner: r, Audience: testAudience, JobConfig: json.RawMessage(`{"model":"m"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	w, err := c.CreateWorker("acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, r, w
}

func setWebAccess(t *testing.T, c *Coordinator, w Worker, opID, mode string, base uint64) OpResult {
	t.Helper()
	raw, _ := json.Marshal(webAccessArgs{Mode: mode, BaseRevision: base})
	res, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: opID, Kind: "setWebAccess", Args: raw})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestAJobGetsTheWorkersWebRuleAndTheThreadsPages(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	tid := startThread(t, c, w, "op_start", "Check https://www.sec.gov/rules/x?id=7#top and irs.gov, thanks.").ThreadID
	th := waitThread(t, c, w, tid, "the fetch question", func(th *threadRecord) bool { return th.Status == StatusWaiting })
	rj, rule := r.job(0)
	want := []string{"https://sec.gov/rules/x?id=7", "https://irs.gov/"}
	if rule == nil || rule.Mode != jobweb.ModeFetch || !slices.Equal(rule.URLs, want) {
		t.Fatalf("the broker's rule %+v", rule)
	}
	if rj.Web == nil || !slices.Equal(rj.Web.URLs, want) {
		t.Fatalf("the job file's rule %+v", rj.Web)
	}
	q := th.Entries[len(th.Entries)-1]
	if q.Kind != entryQuestion || q.Fetch != "https://unseen.example/rates?y=2026" {
		t.Fatalf("question %+v", q)
	}
	if v := questionIn(entryHead{}, q); v.Fetch != q.Fetch {
		t.Fatalf("view %+v", v)
	}

	// It's never forwarded.
	if _, err := c.applyThreadOp(anyDevice, w.ID, tid, opEnvelope{OpID: "op_fwd", ThreadID: tid, BaseRevision: th.Revision, Kind: "forwardQuestion", Args: json.RawMessage(`{"questionId":"` + q.ID + `","questionRev":` + jsonUint(q.Rev) + `,"to":"dana@example.com"}`)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("forwarding a fetch question: %v", err)
	}

	// Approving resumes the job with the page allowed; any text is ignored.
	res := threadOp(t, c, w, tid, "op_ok", th.Revision, "answerQuestion", answerArgs(q, "sure"))
	if !res.OK {
		t.Fatalf("approve: %+v", res)
	}
	waitThread(t, c, w, tid, "the resumed turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	resumed, rule := r.job(1)
	if string(resumed.Resume.Answer) != `{"approved":true}` || resumed.Resume.WaitID != "call_9" {
		t.Fatalf("resume %+v", resumed.Resume)
	}
	if !slices.Contains(rule.URLs, "https://unseen.example/rates?y=2026") || !slices.Contains(rule.URLs, "https://irs.gov/") {
		t.Fatalf("the resumed job's pages %q", rule.URLs)
	}
}

func jsonUint(n uint64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestTurningAFetchDownResumesToldNo(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	tid := startThread(t, c, w, "op_start", "Rates please").ThreadID
	th := waitThread(t, c, w, tid, "the fetch question", func(th *threadRecord) bool { return th.Status == StatusWaiting })
	q := th.Entries[len(th.Entries)-1]
	if res := threadOp(t, c, w, tid, "op_no", th.Revision, "dismissQuestion", map[string]any{"questionId": q.ID, "questionRev": q.Rev}); !res.OK {
		t.Fatalf("dismiss: %+v", res)
	}
	waitThread(t, c, w, tid, "the resumed turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	resumed, rule := r.job(1)
	if string(resumed.Resume.Answer) != `{"approved":false}` {
		t.Fatalf("resume %s", resumed.Resume.Answer)
	}
	if slices.Contains(rule.URLs, "https://unseen.example/rates?y=2026") {
		t.Fatal("a page turned down was allowed")
	}
}

func TestAnEmailedReplyNeverApprovesAFetch(t *testing.T) {
	th := &threadRecord{Participants: []string{"dana@example.com"}, Entries: []threadEntry{{ID: "q1", Kind: entryQuestion, State: questionOpen, WaitID: "w", Fetch: "https://a.example/"}}}
	c := &Coordinator{cfg: Config{JobConfig: json.RawMessage(`{"model":"m"}`)}}
	spec, err := c.answerByMail(th, "dana@example.com", "yes fetch it", "j1", 2, th.Entries[0].At)
	if err != nil || spec != nil || th.Entries[0].State != questionOpen {
		t.Fatalf("spec %+v err %v state %s", spec, err, th.Entries[0].State)
	}
}

func TestTheWebSettingNarrowsTheRule(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	if res := setWebAccess(t, c, w, "op_w1", jobweb.ModeSearch, 0); !res.OK || res.Revision != 1 {
		t.Fatalf("setWebAccess: %+v", res)
	}
	if res := setWebAccess(t, c, w, "op_w2", jobweb.ModeOff, 0); res.OK || res.Code != CodeWorkerChanged {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := setWebAccess(t, c, w, "op_w1", jobweb.ModeSearch, 0); !res.OK || res.Revision != 1 {
		t.Fatalf("a retry: %+v", res)
	}
	raw, _ := json.Marshal(webAccessArgs{Mode: "all", BaseRevision: 1})
	if _, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_bad", Kind: "setWebAccess", Args: raw}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mode all: %v", err)
	}
	startThread(t, c, w, "op_start", "See https://a.example/")
	eventually(t, "the job", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.jobs) == 1 })
	if _, rule := r.job(0); rule == nil || rule.Mode != jobweb.ModeSearch || len(rule.URLs) != 0 {
		t.Fatalf("rule %+v", rule)
	}
	if role, ok := opRole("setWebAccess"); !ok || role != RoleAdmin {
		t.Fatalf("role %v", role)
	}
}

func TestThreadPagesPutApprovalsFirstAndStopAtTheCap(t *testing.T) {
	th := &threadRecord{}
	for i := range jobweb.MaxURLs + 10 {
		th.Entries = append(th.Entries, threadEntry{Kind: entryNote, Text: "https://n.example/" + jsonUint(uint64(i))})
	}
	th.Entries = append(th.Entries,
		threadEntry{Kind: entryMail, Text: "https://mail.example/"},
		threadEntry{Kind: entryQuestion, Fetch: "https://ok.example/", State: questionAnswered, Answer: &questionAnswer{Via: viaApp}},
		threadEntry{Kind: entryQuestion, Fetch: "https://no.example/", State: questionAnswered, Answer: &questionAnswer{Via: viaApp, Skipped: true}},
		threadEntry{Kind: entryQuestion, Fetch: "https://open.example/", State: questionOpen},
	)
	keys := threadPages(th)
	if len(keys) != jobweb.MaxURLs || keys[0] != "https://ok.example/" || keys[1] != "https://n.example/265" {
		t.Fatalf("%d keys, first %q", len(keys), keys[:2])
	}
	for _, k := range []string{"https://mail.example/", "https://no.example/", "https://open.example/"} {
		if slices.Contains(keys, k) {
			t.Errorf("%s was allowed", k)
		}
	}
	if err := (&jobweb.Web{Mode: jobweb.ModeFetch, URLs: keys}).Check(); err != nil {
		t.Fatal(err)
	}
}
