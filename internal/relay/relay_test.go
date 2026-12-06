package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fount-labs/fount-broker/internal/broker"
	"github.com/fount-labs/fount-broker/internal/coordinator"
	"github.com/fount-labs/fount-broker/internal/frame"
	"github.com/fount-labs/fount-broker/internal/jobreach"
	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/jobwire"
	"github.com/fount-labs/fount-broker/internal/link"
	"github.com/fount-labs/fount-broker/internal/policy"
	"github.com/fount-labs/fount-broker/internal/route"
	"github.com/fount-labs/fount-broker/internal/supervisor"
)

// fakeSandbox stands in for runsc: it checks what the job was given, talks to
// the job's broker socket, and leaves an output.
type fakeSandbox struct {
	t      *testing.T
	sawJob chan supervisor.Job
	block  bool
	// intake, if set, runs in place of an agent job's checks.
	intake func(job supervisor.Job, stdout io.Writer) (supervisor.Result, error)
	// probe, if set, runs in place of an agent job's checks too.
	probe func(job supervisor.Job, stdout io.Writer) (supervisor.Result, error)
}

func (f *fakeSandbox) Run(ctx context.Context, job supervisor.Job, stdout, stderr io.Writer) (supervisor.Result, error) {
	f.sawJob <- job
	if f.block {
		<-ctx.Done()
		return supervisor.Result{ExitCode: -1}, ctx.Err()
	}
	if f.intake != nil {
		return f.intake(job, stdout)
	}
	if f.probe != nil {
		return f.probe(job, stdout)
	}
	in, err := os.ReadFile(filepath.Join(job.Workspace, "files", "in.md"))
	if err != nil {
		return supervisor.Result{}, err
	}
	// The job's socket answers ready, and refuses to change its credentials.
	c, err := net.Dial("unix", filepath.Join(job.SocketDir, JobSocket))
	if err != nil {
		return supervisor.Result{}, err
	}
	defer c.Close()
	ready, err := frame.Read(c)
	if err != nil {
		return supervisor.Result{}, err
	}
	frame.NewWriter(c).Write(frame.Frame{Header: []byte(`{"kind":"credential","id":1,"name":"license"}`), Body: []byte("mine")})
	refused, err := frame.Read(c)
	if err != nil {
		return supervisor.Result{}, err
	}
	fmt.Fprintf(stdout, "%s\n%s\n", ready.Header, refused.Header)
	fmt.Fprint(stderr, "log line")
	os.WriteFile(filepath.Join(job.Workspace, "files", "in.md"), append(in, " edited"...), 0o644)
	os.Remove(filepath.Join(job.Workspace, "files", "gone.md"))
	os.WriteFile(filepath.Join(job.Index, "idx"), []byte(string(job.Mode)), 0o644)
	return supervisor.Result{ExitCode: 0, Duration: time.Second, PeakBytes: 300 << 20}, nil
}

type harness struct {
	addr string
	// linked takes jobs over the link only.
	linked  string
	sockets string
	sandbox *fakeSandbox
	vaults  chan *broker.Vault
	// sent is each request a job's broker sent, by its path.
	sent chan string
}

func start(t *testing.T, account string) *harness {
	t.Helper()
	// Unix socket paths are short on macOS.
	sockets, err := os.MkdirTemp("/tmp", "relay")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockets) })
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{sockets: sockets, sandbox: &fakeSandbox{t: t, sawJob: make(chan supervisor.Job, 4)}, vaults: make(chan *broker.Vault, 4), sent: make(chan string, 64)}
	// Every route answers, so what a job is refused is refused by its gate.
	routes := map[string]route.Route{}
	for _, d := range policy.Destinations {
		routes[d.Route] = okRoute{sent: h.sent}
	}

	supL, err := net.Listen("unix", filepath.Join(sockets, SupervisorSocket))
	if err != nil {
		t.Fatal(err)
	}
	srv := &supervisor.Server{Sandboxes: h.sandbox, JobsDir: t.TempDir(), Sockets: sockets, Account: account, MaxJobs: 2, Timeout: time.Minute}
	supDone := make(chan struct{})
	go func() { srv.Serve(ctx, supL); close(supDone) }()

	jobL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr = jobL.Addr().String()
	r := &Relay{Sockets: sockets, NewBroker: func(v *broker.Vault) *broker.Broker {
		h.vaults <- v
		b := broker.New("test", routes, v)
		b.Locked = true
		return b
	}}
	relayDone := make(chan struct{})
	go func() { r.Serve(ctx, jobL); close(relayDone) }()
	linkedL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// As in an enclave: HTTP, the link an upgrade on its path.
	h.linked = "http://" + linkedL.Addr().String()
	upgrades := link.NewListener(linkedL.Addr())
	web := &http.Server{Handler: upgrades}
	go web.Serve(linkedL)
	t.Cleanup(func() { web.Close() })
	runnerEnd, err := link.Unattested()
	if err != nil {
		t.Fatal(err)
	}
	linked := &Relay{Sockets: r.Sockets, Link: runnerEnd, NewBroker: r.NewBroker}
	linkedDone := make(chan struct{})
	go func() { linked.Serve(ctx, upgrades); close(linkedDone) }()
	t.Cleanup(func() {
		cancel()
		<-supDone
		<-relayDone
		<-linkedDone
	})
	return h
}

func jobDirs(t *testing.T) coordinator.JobDirs {
	t.Helper()
	root := t.TempDir()
	d := coordinator.JobDirs{
		Workspace: filepath.Join(root, "workspace"), Index: filepath.Join(root, "index"),
		Data: filepath.Join(root, "data"), JobFile: filepath.Join(root, "job.json"),
	}
	for _, dir := range []string{filepath.Join(d.Workspace, "files"), d.Index, d.Data} {
		os.MkdirAll(dir, 0o755)
	}
	os.WriteFile(filepath.Join(d.Workspace, "files", "in.md"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(d.Workspace, "files", "gone.md"), []byte("bye"), 0o644)
	os.WriteFile(filepath.Join(d.Index, "kept"), []byte("kept"), 0o644)
	os.WriteFile(d.JobFile, []byte(`{"sessionId":"s","prompt":"p","config":{}}`), 0o644)
	return d
}

func TestAJobGoesThroughAndComesBack(t *testing.T) {
	h := start(t, "")
	dirs := jobDirs(t)
	dirs.Credentials = map[string]string{"license": "L-acct1"}
	runner := coordinator.RemoteRunner{Addr: h.addr}
	res, err := runner.Run(context.Background(), "runner-1", "acct1", dirs)
	if err != nil {
		t.Fatalf("%v\nstdout %s\nstderr %s", err, res.Events, res.Stderr)
	}
	job := <-h.sandbox.sawJob
	if !strings.HasPrefix(job.ID, "j-") || job.SocketDir != filepath.Join(h.sockets, job.ID) {
		t.Errorf("job %+v", job)
	}
	lines := strings.Split(strings.TrimSpace(string(res.Events)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"kind":"ready"`) || !strings.Contains(lines[1], "set by its runner") {
		t.Errorf("events %q", res.Events)
	}
	if string(res.Stderr) != "log line" {
		t.Errorf("stderr %q", res.Stderr)
	}
	if res.Seconds != 1 || res.PeakBytes != 300<<20 {
		t.Errorf("usage %.1fs, peak %d", res.Seconds, res.PeakBytes)
	}
	vault := <-h.vaults
	if v, _ := vault.Get("license"); v != "L-acct1" {
		t.Errorf("the job's vault holds license %q", v)
	}
	if data, _ := os.ReadFile(filepath.Join(dirs.Workspace, "files", "in.md")); string(data) != "hello edited" {
		t.Errorf("in.md came back %q", data)
	}
	if _, err := os.Stat(filepath.Join(dirs.Workspace, "files", "gone.md")); err == nil {
		t.Error("a file the job deleted came back")
	}
	if job.Mode != jobwire.ModeAgent {
		t.Errorf("mode %q", job.Mode)
	}
	// The index went in and stayed behind.
	if entries, _ := os.ReadDir(dirs.Index); len(entries) != 1 {
		t.Errorf("index came back %v", entries)
	}
	// The job's socket, its folder and its job folder are gone. The relay
	// removes them as it returns, just after the reply reaches the runner.
	var entries []os.DirEntry
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if entries, _ = os.ReadDir(h.sockets); len(entries) == 1 {
			break
		}
	}
	if len(entries) != 1 {
		t.Errorf("sockets volume holds %v", entries)
	}
}

// fount-runner's exit 3, a job stopped for credits, reaches the coordinator
// as it left the sandbox: the supervisor and the relay pass exit codes on
// unread.
func TestAnOutOfCreditsExitComesBackAsIs(t *testing.T) {
	h := start(t, "")
	h.sandbox.intake = func(supervisor.Job, io.Writer) (supervisor.Result, error) {
		return supervisor.Result{ExitCode: 3}, nil
	}
	res, err := coordinator.RemoteRunner{Addr: h.addr}.Run(context.Background(), "runner-1", "acct1", jobDirs(t))
	if err != nil || res.ExitCode != 3 {
		t.Fatalf("%+v: %v", res, err)
	}
}

func TestTheIndexStepHandsBackOnlyTheIndex(t *testing.T) {
	h := start(t, "")
	dirs := jobDirs(t)
	dirs.Mode = jobwire.ModeIndex
	if _, err := (coordinator.RemoteRunner{Addr: h.addr}).Run(context.Background(), "r", "acct1", dirs); err != nil {
		t.Fatal(err)
	}
	if job := <-h.sandbox.sawJob; job.Mode != jobwire.ModeIndex {
		t.Errorf("mode %q", job.Mode)
	}
	if data, _ := os.ReadFile(filepath.Join(dirs.Index, "idx")); string(data) != "index" {
		t.Errorf("index came back %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(dirs.Index, "kept")); string(data) != "kept" {
		t.Errorf("the kept index wasn't given to the step: %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(dirs.Workspace, "files", "in.md")); string(data) != "hello" {
		t.Errorf("the index step's workspace came back: %q", data)
	}
}

func TestJobsCrossTheLink(t *testing.T) {
	h := start(t, "")
	coordinatorEnd, err := link.Unattested()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (coordinator.RemoteRunner{Addr: h.linked, Link: coordinatorEnd}).Run(context.Background(), "r", "acct1", jobDirs(t)); err != nil {
		t.Fatal(err)
	}
	<-h.sandbox.sawJob
	// A coordinator that won't do the handshake gets nothing back, not even
	// an error frame.
	if _, err := (coordinator.RemoteRunner{Addr: h.linked}).Run(context.Background(), "r", "acct1", jobDirs(t)); err == nil {
		t.Fatal("a plain connection ran a job")
	}
	select {
	case <-h.sandbox.sawJob:
		t.Fatal("a plain connection's job reached the supervisor")
	default:
	}
}

func TestTheSupervisorNeverSeesCredentials(t *testing.T) {
	sockets, _ := os.MkdirTemp("/tmp", "relay")
	defer os.RemoveAll(sockets)
	supL, err := net.Listen("unix", filepath.Join(sockets, SupervisorSocket))
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	go func() {
		c, err := supL.Accept()
		if err != nil {
			return
		}
		f, _ := frame.Read(c)
		got <- f.Header
		c.Close()
	}()
	jobL, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{Sockets: sockets, NewBroker: func(v *broker.Vault) *broker.Broker { return nil }}
	go r.Serve(ctx, jobL)
	dirs := jobDirs(t)
	dirs.Credentials = map[string]string{"license": "SECRET"}
	dirs.Web = &jobweb.Web{Mode: jobweb.ModeFetch, URLs: []string{"https://typed.example/secret-page"}}
	coordinator.RemoteRunner{Addr: jobL.Addr().String()}.Run(context.Background(), "r", "acct1", dirs)
	header := <-got
	var j map[string]any
	json.Unmarshal(header, &j)
	if strings.Contains(string(header), "SECRET") || strings.Contains(string(header), "secret-page") || j["credentials"] != nil || j["web"] != nil || j["account"] != "acct1" {
		t.Errorf("supervisor got %s", header)
	}
}

func TestDedicatedRunnerRefusesOtherAccounts(t *testing.T) {
	h := start(t, "acct1")
	_, err := coordinator.RemoteRunner{Addr: h.addr}.Run(context.Background(), "r", "acct2", jobDirs(t))
	if err == nil || !strings.Contains(err.Error(), "serves one account") {
		t.Fatalf("%v", err)
	}
}

func TestCancellingStopsTheSandbox(t *testing.T) {
	h := start(t, "")
	h.sandbox.block = true
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := coordinator.RemoteRunner{Addr: h.addr}.Run(ctx, "r", "acct1", jobDirs(t))
		errc <- err
	}()
	<-h.sandbox.sawJob
	cancel()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("a cancelled job succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel didn't end the job")
	}
	// The sandbox saw its context end, so the supervisor freed the slot and
	// the relay removed the job's socket.
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, _ := os.ReadDir(h.sockets)
		if len(entries) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sockets volume still holds %v", entries)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUnlockedBrokersAreRefused(t *testing.T) {
	sockets, _ := os.MkdirTemp("/tmp", "relay")
	defer os.RemoveAll(sockets)
	l, _ := net.Listen("unix", filepath.Join(sockets, "j.sock"))
	ctx, cancel := context.WithCancel(context.Background())
	r := &Relay{NewBroker: func(v *broker.Vault) *broker.Broker { return broker.New("t", nil, v) }}
	done := make(chan struct{})
	go func() { r.serveJob(ctx, l, broker.NewVault(), jobreach.Reach{}.Gate(jobweb.NewRule(nil))); close(done) }()
	c, err := net.Dial("unix", filepath.Join(sockets, "j.sock"))
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := frame.Read(c); err == nil {
		t.Error("an unlocked broker answered")
	}
	cancel()
	<-done
}

// Each connection to a job's socket gets the job's web rule, one rule for the
// whole job.
func TestJobBrokersEnforceTheJobsWebRule(t *testing.T) {
	sockets, _ := os.MkdirTemp("/tmp", "relay")
	defer os.RemoveAll(sockets)
	l, _ := net.Listen("unix", filepath.Join(sockets, "j.sock"))
	ctx, cancel := context.WithCancel(context.Background())
	brokers := make(chan *broker.Broker, 2)
	r := &Relay{NewBroker: func(v *broker.Vault) *broker.Broker {
		b := broker.New("t", map[string]route.Route{}, v)
		b.Locked = true
		brokers <- b
		return b
	}}
	web := &jobweb.Web{Mode: jobweb.ModeSearch}
	gate := jobreach.Of(jobwire.ModeAgent, web, []byte(tinfoilJobFile)).Gate(jobweb.NewRule(web))
	done := make(chan struct{})
	go func() { r.serveJob(ctx, l, broker.NewVault(), gate); close(done) }()
	for range 2 {
		c, err := net.Dial("unix", filepath.Join(sockets, "j.sock"))
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := frame.Read(c); err != nil {
			t.Fatal(err)
		}
		b := <-brokers
		if b.Gate == nil {
			t.Fatal("a job broker has no web gate")
		}
		if _, err := b.Gate(jobweb.DestFetch, []byte(`{"params":{"arguments":{"urls":["https://a.example/"]}}}`)); err == nil {
			t.Fatal("search-only job fetched")
		}
		if _, err := b.Gate("openrouter.chat_completions", []byte(`{}`)); err == nil {
			t.Fatal("a job reached OpenRouter")
		}
		c.Close()
	}
	cancel()
	<-done
}

const tinfoilJobFile = `{"sessionId":"s","prompt":"p","config":{"model":"m","modelId":"m","route":"tinfoil"}}`

// okRoute answers every request with an empty JSON object.
type okRoute struct{ sent chan string }

func (o okRoute) Do(_ context.Context, r route.Request) (*http.Response, error) {
	o.sent <- r.Dest.Path
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
}

func (okRoute) Status(context.Context) (any, error) { return nil, nil }

// probeBodies are valid bodies, so a refusal is the job's gate, not the policy.
var probeBodies = map[string]string{
	"tinfoil.chat_completions":         `{"model":"m"}`,
	"tinfoil.websearch":                `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"q"}}}`,
	"tinfoil.webfetch":                 `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"urls":["https://typed.example/"]}}}`,
	"openrouter.chat_completions":      `{"model":"m"}`,
	"openrouter_byok.chat_completions": `{"model":"m"}`,
	"fount.feedback_report":            `{"source":"report-button","client":{},"install_id":"i","submitted_at":"t","comment":"the job's files"}`,
}

// probeSocket asks the job's broker for each destination, as a script in the
// sandbox could, and writes "dest ok" or "dest <error message>" per line.
func probeSocket(job supervisor.Job, stdout io.Writer) (supervisor.Result, error) {
	c, err := net.Dial("unix", filepath.Join(job.SocketDir, JobSocket))
	if err != nil {
		return supervisor.Result{}, err
	}
	defer c.Close()
	if _, err := frame.Read(c); err != nil {
		return supervisor.Result{}, err
	}
	w := frame.NewWriter(c)
	id := 0
	for _, dest := range slices.Sorted(maps.Keys(probeBodies)) {
		id++
		w.Write(frame.Frame{Header: fmt.Appendf(nil, `{"kind":"fetch","id":%d,"dest":%q}`, id, dest), Body: []byte(probeBodies[dest])})
		for {
			f, err := frame.Read(c)
			if err != nil {
				return supervisor.Result{}, err
			}
			var r struct{ Kind, Code, Message string }
			json.Unmarshal(f.Header, &r)
			if r.Kind == "end" {
				fmt.Fprintf(stdout, "%s ok\n", dest)
				break
			}
			if r.Kind == "error" {
				fmt.Fprintf(stdout, "%s %s: %s\n", dest, r.Code, r.Message)
				break
			}
		}
	}
	return supervisor.Result{}, nil
}

// A script in a job's sandbox, talking to the job's broker socket itself,
// reaches the job's model and the web its rule allows, and nothing else of
// the policy: not OpenRouter, not feedback. The reach comes from what the
// coordinator sent; the supervisor never hears of it.
func TestAJobReachesOnlyItsOwnDestinations(t *testing.T) {
	cases := []struct {
		name    string
		jobFile string
		web     *jobweb.Web
		reaches []string
	}{
		{"tinfoil, fetch", tinfoilJobFile, &jobweb.Web{Mode: jobweb.ModeFetch, URLs: []string{"https://typed.example/"}},
			[]string{"tinfoil.chat_completions", "tinfoil.websearch", "tinfoil.webfetch"}},
		{"tinfoil, search", tinfoilJobFile, &jobweb.Web{Mode: jobweb.ModeSearch}, []string{"tinfoil.chat_completions", "tinfoil.websearch"}},
		{"tinfoil, off", tinfoilJobFile, &jobweb.Web{Mode: jobweb.ModeOff}, []string{"tinfoil.chat_completions"}},
		{"tinfoil, an older coordinator's job", tinfoilJobFile, nil, []string{"tinfoil.chat_completions"}},
		{"openrouter", `{"sessionId":"s","prompt":"p","config":{"route":"openrouter"}}`, &jobweb.Web{Mode: jobweb.ModeFetch}, nil},
		{"no route", `{"sessionId":"s","prompt":"p","config":{}}`, &jobweb.Web{Mode: jobweb.ModeFetch}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := start(t, "")
			h.sandbox.probe = probeSocket
			dirs := jobDirs(t)
			os.WriteFile(dirs.JobFile, []byte(c.jobFile), 0o644)
			dirs.Credentials = map[string]string{"license": "L"}
			dirs.Web = c.web
			res, err := coordinator.RemoteRunner{Addr: h.addr}.Run(context.Background(), "r", "acct1", dirs)
			if err != nil {
				t.Fatalf("%v\n%s", err, res.Stderr)
			}
			job := <-h.sandbox.sawJob
			if job.Mode != jobwire.ModeAgent {
				t.Fatalf("mode %q", job.Mode)
			}
			lines := strings.Split(strings.TrimSpace(string(res.Events)), "\n")
			if len(lines) != len(probeBodies) {
				t.Fatalf("got %q", res.Events)
			}
			for _, line := range lines {
				dest, outcome, _ := strings.Cut(line, " ")
				if slices.Contains(c.reaches, dest) {
					if outcome != "ok" {
						t.Errorf("%s: %s", dest, outcome)
					}
				} else if !strings.HasPrefix(outcome, "policy: ") || !strings.Contains(outcome, jobreach.ErrOutOfReach.Error()) {
					t.Errorf("%s: got %q, want refused as out of reach", dest, outcome)
				}
			}
			if len(h.sent) != len(c.reaches) {
				t.Errorf("%d requests left the broker, want %d", len(h.sent), len(c.reaches))
			}
		})
	}
}
