package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/fount-labs/fount-broker/internal/jobreach"
	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/jobwire"
)

// webRunner finishes each job. It keeps each job file and the web rule each
// job's broker would get.
type webRunner struct {
	mu    sync.Mutex
	jobs  []runnerJob
	rules []*jobweb.Web
	// hold, when set, keeps each job running until it is closed, and
	// started has a value once one is.
	hold, started chan struct{}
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
	if r.hold != nil {
		r.started <- struct{}{}
		<-r.hold
	}
	return RunResult{Events: eventsWith(readySummary)}, nil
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

// An agent that never set its web access searches, and no job's broker
// fetches a page, whatever the setting.
func TestAJobSearchesAndNeverFetches(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	tid := startThread(t, c, w, "op_start", "Check https://www.sec.gov/rules/x?id=7 and irs.gov, thanks.").ThreadID
	waitThread(t, c, w, tid, "the turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	rj, rule := r.job(0)
	if rule == nil || *rule != (jobweb.Web{Mode: jobweb.ModeSearch}) {
		t.Fatalf("the broker's rule %+v", rule)
	}
	if rj.Web == nil || *rj.Web != *rule {
		t.Fatalf("the job file's rule %+v", rj.Web)
	}
	data, _ := json.Marshal(rj)
	var file map[string]json.RawMessage
	json.Unmarshal(data, &file)
	if string(file["web"]) != `{"mode":"search"}` {
		t.Fatalf("the job file's web %s", file["web"])
	}
	jobFile := []byte(`{"config":{"route":"tinfoil"}}`)
	for _, mode := range []string{jobweb.ModeSearch, jobweb.ModeOff} {
		web := &jobweb.Web{Mode: mode}
		gate := jobreach.Of(jobwire.ModeAgent, web, jobFile).Gate(jobweb.NewRule(web))
		if _, err := gate(jobweb.DestFetch, []byte(`{"params":{"arguments":{"urls":["https://sec.gov/rules/x?id=7"]}}}`)); err == nil {
			t.Fatalf("%s: a typed page was fetched", mode)
		}
	}
}

func TestTheWebSettingIsSearchOrOff(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	if res := setWebAccess(t, c, w, "op_w1", jobweb.ModeOff, 0); !res.OK || res.Revision != 1 {
		t.Fatalf("setWebAccess: %+v", res)
	}
	if res := setWebAccess(t, c, w, "op_w2", jobweb.ModeSearch, 0); res.OK || res.Code != CodeWorkerChanged {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := setWebAccess(t, c, w, "op_w1", jobweb.ModeOff, 0); !res.OK || res.Revision != 1 {
		t.Fatalf("a retry: %+v", res)
	}
	for _, bad := range []string{"all", ""} {
		raw, _ := json.Marshal(webAccessArgs{Mode: bad, BaseRevision: 1})
		if _, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_bad", Kind: "setWebAccess", Args: raw}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("mode %q: %v", bad, err)
		}
	}
	startThread(t, c, w, "op_start", "See https://a.example/")
	eventually(t, "the job", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.jobs) == 1 })
	if _, rule := r.job(0); rule == nil || rule.Mode != jobweb.ModeOff {
		t.Fatalf("rule %+v", rule)
	}
	// An old app's search and fetch is search.
	if res := setWebAccess(t, c, w, "op_w3", "fetch", 1); !res.OK || res.Revision != 2 {
		t.Fatalf("fetch: %+v", res)
	}
	if err := c.view(w.ID, anyDevice, func(tr *Tree) error {
		ws, err := loadWebSettings(tr)
		if err != nil || ws.Mode != jobweb.ModeSearch || ws.Revision != 2 {
			t.Fatalf("setting %+v %v", ws, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if role, ok := opRole("setWebAccess"); !ok || role != RoleAdmin {
		t.Fatalf("role %v", role)
	}
}

// A setting kept as the old fetch reads as search.
func TestAStoredFetchSettingIsSearch(t *testing.T) {
	c, _, w := newWebCoordinator(t)
	if err := c.change(w.ID, anyDevice, func(tr *Tree) error {
		return tr.Write(webSettingsPath, []byte(`{"mode":"fetch","revision":3}`))
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.view(w.ID, anyDevice, func(tr *Tree) error {
		web, err := jobWebOf(tr)
		if err != nil || web.Mode != jobweb.ModeSearch {
			t.Fatalf("rule %+v %v", web, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
