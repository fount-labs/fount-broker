package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain doubles as the fake runner: run with FAKE_RUNNER set, the test binary
// acts like fount-runner given the coordinator's folder flags.
func TestMain(m *testing.M) {
	if mode := os.Getenv("FAKE_RUNNER"); mode != "" {
		os.Exit(fakeRunner(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeRunner(mode string, args []string) int {
	flags := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		flags[strings.TrimPrefix(args[i], "--")] = args[i+1]
	}
	ws := flags["workspace"]
	if flags["mode"] == "index" {
		files, _ := filepath.Glob(filepath.Join(ws, "files", "*"))
		os.MkdirAll(flags["index"], 0o755)
		os.WriteFile(filepath.Join(flags["index"], "manifest.json"), []byte(fmt.Sprintf(`{"files":%d}`, len(files))), 0o644)
		os.WriteFile(filepath.Join(ws, "files", "memo.md"), []byte("written by the index step"), 0o644)
		fmt.Println(`{"event":"index-built"}`)
		return 0
	}
	if flags["index-read-only"] == "" || flags["index"] != "" {
		return 2
	}
	job, _ := os.ReadFile(flags["job"])
	var spec runnerJob
	json.Unmarshal(job, &spec)
	instructions, _ := os.ReadFile(filepath.Join(ws, "instructions.md"))
	out := filepath.Join(ws, "outbox")
	os.WriteFile(filepath.Join(out, "reply.md"), []byte("reply to: "+spec.Prompt+"\ninstructions: "+string(instructions)), 0o644)
	os.Symlink("/etc/hosts", filepath.Join(out, "hosts"))
	os.WriteFile(filepath.Join(ws, "instructions.md"), []byte("rewritten by the runner"), 0o644)
	os.MkdirAll(filepath.Join(ws, ".fount", "conversations"), 0o755)
	os.WriteFile(filepath.Join(ws, ".fount", "conversations", spec.SessionID+".json"), []byte(`{"turns":1}`), 0o644)
	os.WriteFile(filepath.Join(ws, "files", "memo.md"), []byte("memo v2"), 0o644)
	// A hijacked job poisoning the index it was given.
	os.WriteFile(filepath.Join(flags["index-read-only"], "manifest.json"), []byte(`{"poisoned":true}`), 0o644)
	fmt.Println(`{"event":"job-finished","payload":{"state":"ready_for_review"}}`)
	switch mode {
	case "fail":
		return 1
	case "hang":
		time.Sleep(time.Minute)
	}
	return 0
}

func newTestCoordinator(t testing.TB, mode string, timeout time.Duration) (*Coordinator, context.CancelFunc) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewWrappingKey()
	dir := t.TempDir()
	c, err := New(Config{
		StateDir: filepath.Join(dir, "state"),
		WorkDir:  filepath.Join(dir, "work"),
		Store:    DirStore{Root: filepath.Join(dir, "objects")},
		Key:      key,
		Pool:     NewPool(1, 2, nil),
		Runner:   envRunner{LocalRunner{Command: []string{self}, Timeout: timeout}, mode},
		Audience: testAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkTeamStates(t, c) })
	ctx, cancel := context.WithCancel(context.Background())
	go c.Run(ctx)
	t.Cleanup(cancel)
	return c, cancel
}

// envRunner sets FAKE_RUNNER, which LocalRunner's cleared environment drops.
type envRunner struct {
	LocalRunner
	mode string
}

func (e envRunner) Run(ctx context.Context, id, account string, job JobDirs) (RunResult, error) {
	l := e.LocalRunner
	l.Command = append([]string{"/usr/bin/env", "FAKE_RUNNER=" + e.mode}, l.Command...)
	return l.Run(ctx, id, account, job)
}

func waitJob(t *testing.T, c *Coordinator, id string) Job {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		j, err := c.Job(id)
		if err != nil {
			t.Fatal(err)
		}
		if j.State == JobFinished || j.State == JobFailed || j.State == JobCancelled {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("job didn't end")
	return Job{}
}

func spec(thread string) JobSpec {
	return JobSpec{ThreadID: thread, SessionID: "s_" + thread, Instruction: "Answer Ann", Config: json.RawMessage(`{"model":"m"}`)}
}

func TestAJobRunsAndKeepsOnlyItsResults(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", 0)
	w, err := c.CreateWorker("acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.PutFile(w.ID, "instructions.md", []byte("be brief"))
	c.PutFile(w.ID, "files/memo.md", []byte("memo v1"))
	c.PutFile(w.ID, "threads/t1/2026-11-13-e_1/message.md", []byte("From Ann: please send the memo"))

	job, err := c.Enqueue(w.ID, spec("t1"))
	if err != nil {
		t.Fatal(err)
	}
	done := waitJob(t, c, job.ID)
	if done.State != JobFinished {
		t.Fatalf("job %s: %s", done.State, done.Error)
	}
	// The files changed, so the index step ran first.
	if len(done.Steps) != 2 || done.Steps[0].Mode != "index" || done.Steps[1].Mode != "agent" {
		t.Errorf("steps %+v", done.Steps)
	}

	reply, err := c.ReadFile(w.ID, "jobs/"+job.ID+"/outbox/reply.md")
	if err != nil || string(reply) != "reply to: Answer Ann\ninstructions: be brief" {
		t.Fatalf("reply: %q %v", reply, err)
	}
	if got, _ := c.ReadFile(w.ID, "root/instructions.md"); string(got) != "be brief" {
		t.Fatalf("the runner changed instructions.md to %q", got)
	}
	if got, _ := c.ReadFile(w.ID, "root/files/memo.md"); string(got) != "memo v1" {
		t.Fatalf("the memo changed without review: %q", got)
	}
	if got, _ := c.ReadFile(w.ID, "jobs/"+job.ID+"/proposed/files/memo.md"); string(got) != "memo v2" {
		t.Fatalf("proposal: %q", got)
	}
	if got, _ := c.ReadFile(w.ID, "fount/conversations/s_t1.json"); string(got) != `{"turns":1}` {
		t.Fatalf("session: %q", got)
	}
	// The index step built the index from the files before the job; the
	// job's write to it was dropped, and so was the index step's to the files.
	if got, _ := c.ReadFile(w.ID, "index/manifest.json"); string(got) != `{"files":1}` {
		t.Fatalf("index: %q", got)
	}
	if got, _ := c.ReadFile(w.ID, "jobs/"+job.ID+"/index-events.jsonl"); !strings.Contains(string(got), "index-built") {
		t.Fatalf("index events: %q", got)
	}
	if got, _ := c.ReadFile(w.ID, "jobs/"+job.ID+"/events.jsonl"); !strings.Contains(string(got), "job-finished") {
		t.Fatalf("events: %q", got)
	}
	if _, err := c.ReadFile(w.ID, "jobs/"+job.ID+"/outbox/hosts"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a link the runner left was followed")
	}
	if done.Dropped != 2 {
		t.Fatalf("dropped %d, want 2 (instructions.md and the link)", done.Dropped)
	}

	// The next job is given the kept session and index.
	second, _ := c.Enqueue(w.ID, spec("t1"))
	if j := waitJob(t, c, second.ID); j.State != JobFinished {
		t.Fatalf("second job: %s %s", j.State, j.Error)
	}
	// The first job's reply is in its outbox, not the worker's files, so the
	// index wasn't built again.
	if got, err := c.ReadFile(w.ID, "jobs/"+second.ID+"/index-events.jsonl"); err == nil {
		t.Fatalf("second index events: %q", got)
	}
	worker, _ := c.Worker(w.ID)
	if worker.Version < 5 {
		t.Fatalf("worker at version %d after 3 puts and 2 jobs", worker.Version)
	}
}

func TestFailedAndTimedOutJobs(t *testing.T) {
	c, _ := newTestCoordinator(t, "fail", 0)
	w, _ := c.CreateWorker("acme", nil)
	j, _ := c.Enqueue(w.ID, spec("t1"))
	done := waitJob(t, c, j.ID)
	if done.State != JobFailed || !strings.Contains(done.Error, "exit 1") {
		t.Fatalf("failed job: %s %q", done.State, done.Error)
	}
	// A failed job's session and events are still kept, for the app to show.
	if _, err := c.ReadFile(w.ID, "fount/conversations/s_t1.json"); err != nil {
		t.Fatal(err)
	}

	slow, _ := newTestCoordinator(t, "hang", 300*time.Millisecond)
	w2, _ := slow.CreateWorker("acme", nil)
	j2, _ := slow.Enqueue(w2.ID, spec("t1"))
	if done := waitJob(t, slow, j2.ID); done.State != JobFailed || !strings.Contains(done.Error, "deadline") {
		t.Fatalf("timed-out job: %s %q", done.State, done.Error)
	}
}

func TestAWorkerRunsOneJobAtATime(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", 0)
	w, _ := c.CreateWorker("acme", nil)
	var ids []string
	for _, thread := range []string{"t1", "t2", "t3"} {
		j, _ := c.Enqueue(w.ID, spec(thread))
		ids = append(ids, j.ID)
	}
	var prevEnd time.Time
	for _, id := range ids {
		j := waitJob(t, c, id)
		if j.State != JobFinished {
			t.Fatalf("%s: %s %s", id, j.State, j.Error)
		}
		if j.Started.Before(prevEnd) {
			t.Fatalf("%s started before the previous job ended", id)
		}
		prevEnd = j.Ended
	}
}

func TestThreadFilesAreWriteOnce(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", 0)
	w, _ := c.CreateWorker("acme", nil)
	if err := c.PutFile(w.ID, "threads/t1/e_1/message.md", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := c.PutFile(w.ID, "threads/t1/e_1/message.md", []byte("b")); !errors.Is(err, ErrWriteOnce) {
		t.Fatalf("overwrote a thread file: %v", err)
	}
	if err := c.PutFile(w.ID, ".fount/conversations/x.json", []byte("{}")); !errors.Is(err, ErrReserved) {
		t.Fatalf("wrote into .fount: %v", err)
	}
	if err := c.PutFile(w.ID, "memory.md", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := c.PutFile(w.ID, "memory.md", []byte("2")); err != nil {
		t.Fatalf("memory.md is not write-once: %v", err)
	}
}

func TestRestartFailsInterruptedJobs(t *testing.T) {
	dir := t.TempDir()
	s := &State{Workers: map[string]*Worker{}, Jobs: map[string]*Job{"j_1": {ID: "j_1", State: JobRunning}, "j_2": {ID: "j_2", State: JobQueued}}}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Jobs["j_1"].State != JobFailed || loaded.Jobs["j_2"].State != JobQueued {
		t.Fatalf("after restart: running job %s, queued job %s", loaded.Jobs["j_1"].State, loaded.Jobs["j_2"].State)
	}
}

func TestBootRefusesAKeyThatDoesntFitTheVolume(t *testing.T) {
	dir := t.TempDir()
	cfg := func(key WrappingKey) Config {
		return Config{
			StateDir: filepath.Join(dir, "state"),
			WorkDir:  filepath.Join(dir, "work"),
			Store:    DirStore{Root: filepath.Join(dir, "objects")},
			Key:      key,
			Pool:     NewPool(1, 1, nil),
			Runner:   LocalRunner{Command: []string{"true"}},
		}
	}
	devKey, _ := NewWrappingKey()
	c, err := New(cfg(devKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateWorker("acct", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg(devKey)); err != nil {
		t.Fatalf("the same key: %v", err)
	}
	vaultKey, _ := NewWrappingKey()
	if _, err := New(cfg(vaultKey)); err == nil || !strings.Contains(err.Error(), "doesn't fit this volume") {
		t.Fatalf("another key booted on the volume: %v", err)
	}
}

func TestAPI(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", 0)
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()
	do := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, w := do("POST", "/v0/workers", `{"account":"acme"}`)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, w)
	}
	if _, leaked := w["wrappedDek"]; leaked {
		t.Fatal("the API returned the wrapped DEK")
	}
	id := w["id"].(string)
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/v0/workers", `{"account":"acme","extra":1}`, 400},
		{"POST", "/v0/workers", `{"account":"acme","dek":"c2hvcnQ="}`, 400},
		{"GET", "/v0/workers/w_nope", "", 404},
		{"PUT", "/v0/workers/" + id + "/root/instructions.md", "be brief", 204},
		{"PUT", "/v0/workers/" + id + "/root/a/%2E%2E/b", "x", 400},
		{"GET", "/v0/workers/" + id + "/files/root/missing.md", "", 404},
		{"PUT", "/v0/workers/" + id + "/root/files/ledger.csv", "a,b", 204},
		{"DELETE", "/v0/workers/" + id + "/root/files/ledger.csv", "", 204},
		{"GET", "/v0/workers/" + id + "/files/root/files/ledger.csv", "", 404},
		{"DELETE", "/v0/workers/" + id + "/root/files/ledger.csv", "", 404},
		{"DELETE", "/v0/workers/" + id + "/root/files/%2E%2E/instructions.md", "", 400},
		{"GET", "/v0/workers/" + id + "/files/root/instructions.md", "", 200},
		{"POST", "/v0/workers/" + id + "/jobs", `{"threadId":"t1"}`, 400},
		{"GET", "/v0/jobs/j_nope", "", 404},
	} {
		if code, out := do(tc.method, tc.path, tc.body); code != tc.want {
			t.Errorf("%s %s: %d %v, want %d", tc.method, tc.path, code, out, tc.want)
		}
	}
	code, j := do("POST", "/v0/workers/"+id+"/jobs", `{"threadId":"t1","sessionId":"s1","instruction":"hi","config":{}}`)
	if code != http.StatusAccepted {
		t.Fatalf("enqueue: %d %v", code, j)
	}
	waitJob(t, c, j["id"].(string))
	code, list := do("GET", "/v0/workers/"+id+"/files?prefix=jobs/"+j["id"].(string)+"/outbox/", "")
	if code != 200 || len(list["paths"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, list)
	}
}

func TestTheIndexStepRunsOnlyWhenTheFilesChanged(t *testing.T) {
	c, cancel := newTestCoordinator(t, "ok", 0)
	cancel()
	w, _ := c.CreateWorker("acme", nil)
	c.PutFile(w.ID, "files/a.md", []byte("a"))
	worker, _ := c.Worker(w.ID)
	if err := c.refreshIndex(context.Background(), Job{ID: "j_1"}, worker); err != nil {
		t.Fatal(err)
	}
	if err := c.refreshIndex(context.Background(), Job{ID: "j_2"}, worker); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadFile(w.ID, "jobs/j_2/index-events.jsonl"); !errors.Is(err, ErrNotFound) {
		t.Fatal("the index step ran with no file changed")
	}
	c.PutFile(w.ID, "files/b.md", []byte("b"))
	if err := c.refreshIndex(context.Background(), Job{ID: "j_3"}, worker); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.ReadFile(w.ID, "index/manifest.json"); string(got) != `{"files":2}` {
		t.Fatalf("index: %q", got)
	}
}

// credsRunner records each run's credentials.
type credsRunner struct {
	envRunner
	seen chan map[string]string
}

func (r credsRunner) Run(ctx context.Context, id, account string, job JobDirs) (RunResult, error) {
	r.seen <- job.Credentials
	return r.envRunner.Run(ctx, id, account, job)
}

func TestEachRunGetsCredentialsMintedForItsJob(t *testing.T) {
	c, cancel := newTestCoordinator(t, "ok", 0)
	cancel()
	seen := make(chan map[string]string, 4)
	c.cfg.Runner = credsRunner{c.cfg.Runner.(envRunner), seen}
	c.cfg.Credentials = func(account, workerID, jobID string) (map[string]string, error) {
		return map[string]string{"license": account + "/" + workerID + "/" + jobID}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go c.Run(ctx)
	w, _ := c.CreateWorker("acme", nil)
	c.PutFile(w.ID, "files/a.md", []byte("a"))
	j, _ := c.Enqueue(w.ID, spec("t1"))
	if done := waitJob(t, c, j.ID); done.State != JobFinished {
		t.Fatalf("%s %s", done.State, done.Error)
	}
	want := "acme/" + w.ID + "/" + j.ID
	for _, run := range []string{"index step", "job"} {
		if got := <-seen; got["license"] != want {
			t.Errorf("the %s got %v, want %s", run, got, want)
		}
	}
}

func TestTheAccountAPIServesOnlyItsAccount(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", 0)
	me := newTestDevice(t)
	acme := httptest.NewServer(c.AccountHandler(me.caller("acme")))
	defer acme.Close()
	// The other account's device, and the same device's credential for the
	// other account: neither reaches acme's worker.
	other := httptest.NewServer(c.AccountHandler(newTestDevice(t).caller("other")))
	defer other.Close()
	mine := httptest.NewServer(c.AccountHandler(me.caller("other")))
	defer mine.Close()

	if code, out := do(t, acme, "POST", "/v1/workers", `{"account":"other"}`); code != http.StatusBadRequest {
		t.Fatalf("a client-named account: %d %v", code, out)
	}
	if code, out := do(t, acme, "POST", "/v1/workers", `{"dek":"`+strings.Repeat("A", 43)+`="}`); code != http.StatusBadRequest {
		t.Fatalf("a DEK outside a grant: %d %v", code, out)
	}
	code, w := do(t, acme, "POST", "/v1/workers", `{}`)
	if code != http.StatusCreated || w["account"] != "acme" || w["granted"] != false {
		t.Fatalf("create: %d %v", code, w)
	}
	id := w["id"].(string)
	dek := mustDEK(t)
	tt := newTestTeam(t, c, "acme")
	tt.set("m_owner", "acme", RoleAdmin, me)
	tt.workers[id] = DEKCommitment(id, dek)
	body, _ := json.Marshal(map[string]any{"v": TeamListVersion, "list": me.sign(t, tt.list()), "deks": map[string][]byte{id: dek[:]}})
	if code, out := do(t, acme, "POST", "/v1/teams/acme/log", string(body)); code != http.StatusOK || out["seq"] != 1.0 {
		t.Fatalf("the team's first list: %d %v", code, out)
	}
	if code, out := do(t, acme, "GET", "/v1/workers/"+id, ""); code != http.StatusOK || out["granted"] != true || out["role"] != "admin" {
		t.Fatalf("the worker: %d %v", code, out)
	}
	code, j := do(t, acme, "POST", "/v1/workers/"+id+"/jobs", `{"threadId":"t1","sessionId":"s1","instruction":"hi","config":{}}`)
	if code != http.StatusAccepted {
		t.Fatalf("enqueue: %d %v", code, j)
	}
	jobID := j["id"].(string)
	waitJob(t, c, jobID)

	for _, tc := range []struct {
		method, path, body string
		acme, other        int
	}{
		{"GET", "/v1/workers/" + id, "", 200, 404},
		{"PUT", "/v1/workers/" + id + "/root/instructions.md", "be brief", 204, 404},
		{"GET", "/v1/workers/" + id + "/files?prefix=root/", "", 200, 404},
		{"GET", "/v1/workers/" + id + "/files/root/instructions.md", "", 200, 404},
		{"POST", "/v1/workers/" + id + "/jobs", `{"threadId":"t2","sessionId":"s2","instruction":"hi","config":{}}`, 202, 404},
		{"GET", "/v1/jobs/" + jobID, "", 200, 404},
		{"GET", "/v1/teams/acme/log", "", 200, 404},
		{"POST", "/v1/teams/acme/log", `{"v":2,"list":"x.y"}`, 400, 400},
		{"POST", "/v1/teams/acme/log", `{"v":3,"list":"x.y"}`, 403, 403},
		{"POST", "/v1/workers/" + id + "/grant", `{"v":2}`, 410, 410},
		{"GET", "/v0/workers/" + id, "", 404, 404},
	} {
		for name, srv := range map[string]*httptest.Server{"other": other, "mine": mine} {
			if code, out := do(t, srv, tc.method, tc.path, tc.body); code != tc.other {
				t.Errorf("%s: %s %s: %d %v, want %d", name, tc.method, tc.path, code, out, tc.other)
			}
		}
		if code, out := do(t, acme, tc.method, tc.path, tc.body); code != tc.acme {
			t.Errorf("acme: %s %s: %d %v, want %d", tc.method, tc.path, code, out, tc.acme)
		}
	}
	c.mu.Lock()
	var jobs []string
	for id := range c.state.Jobs {
		jobs = append(jobs, id)
	}
	c.mu.Unlock()
	for _, id := range jobs {
		waitJob(t, c, id)
	}
	if _, list := do(t, acme, "GET", "/v1/workers", ""); len(list["workers"].([]any)) != 1 {
		t.Errorf("acme's workers: %v", list)
	}
	for _, srv := range []*httptest.Server{other, mine} {
		if _, list := do(t, srv, "GET", "/v1/workers", ""); len(list["workers"].([]any)) != 0 {
			t.Errorf("other's workers: %v", list)
		}
	}
}

func do(t *testing.T, srv *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAnAccountAPIForNoAccountPanics(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", 0)
	defer func() {
		if recover() == nil {
			t.Error("AccountHandler made a handler for no account")
		}
	}()
	c.AccountHandler(Caller{Device: "d"})
}
