package coordinator

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/fount-labs/fount-broker/internal/jobreach"
	"github.com/fount-labs/fount-broker/internal/jobwire"
)

// reachRunner keeps, for each sandbox, the destinations its broker would
// carry, worked out as the relay does from what the coordinator sends.
type reachRunner struct {
	mu      sync.Mutex
	reaches map[jobwire.Mode][][]string
}

func (r *reachRunner) Run(_ context.Context, _, _ string, job JobDirs) (RunResult, error) {
	data, err := os.ReadFile(job.JobFile)
	if err != nil {
		return RunResult{}, err
	}
	r.mu.Lock()
	r.reaches[job.Mode] = append(r.reaches[job.Mode], jobreach.Of(job.Mode, job.Web, data).Destinations())
	r.mu.Unlock()
	if job.Mode == jobwire.ModeIndex {
		return RunResult{}, os.MkdirAll(job.Index, dirMode)
	}
	return RunResult{Events: eventsWith(readySummary)}, nil
}

func (r *reachRunner) last(mode jobwire.Mode) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.reaches[mode]); n > 0 {
		return r.reaches[mode][n-1]
	}
	return nil
}

// The deployed --job-config's shape (fount-cloud-coordinator tinfoil-config.yml).
const tinfoilJobConfig = `{"model":"deepseek-v4-1-flash","providerId":"tinfoil","modelId":"deepseek-v4-1-flash","route":"tinfoil","supportsTools":true,"scriptsApproved":true}`

func newReachCoordinator(t *testing.T, config string) (*Coordinator, *reachRunner, Worker) {
	t.Helper()
	key, _ := NewWrappingKey()
	dir := t.TempDir()
	r := &reachRunner{reaches: map[jobwire.Mode][][]string{}}
	c, err := New(Config{
		StateDir: filepath.Join(dir, "state"), WorkDir: filepath.Join(dir, "work"),
		Store: DirStore{Root: filepath.Join(dir, "objects")}, Key: key, Pool: NewPool(1, 2, nil),
		Runner: r, Audience: testAudience, JobConfig: json.RawMessage(config),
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

// What the coordinator sends gives each job's broker the job's model, OCR and
// its agent's web, and nothing else; the index step gets OCR alone.
func TestEachJobsBrokerReachesOnlyWhatItNeeds(t *testing.T) {
	c, r, w := newReachCoordinator(t, tinfoilJobConfig)
	tid := startThread(t, c, w, "op_start", "Summarize the files").ThreadID
	waitThread(t, c, w, tid, "the turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	if got, want := r.last(jobwire.ModeAgent), []string{"tinfoil.chat_completions", "tinfoil.convert_file", "tinfoil.webfetch", "tinfoil.websearch"}; !slices.Equal(got, want) {
		t.Errorf("a fetch agent's job reaches %v, want %v", got, want)
	}
	if got, want := r.last(jobwire.ModeIndex), []string{"tinfoil.convert_file"}; !slices.Equal(got, want) {
		t.Errorf("the index step reaches %v, want %v", got, want)
	}

	if res := setWebAccess(t, c, w, "op_search", "search", 0); !res.OK {
		t.Fatalf("setWebAccess: %+v", res)
	}
	th := waitThread(t, c, w, tid, "idle", func(th *threadRecord) bool { return th.Status == StatusIdle })
	if res := threadOp(t, c, w, tid, "op_note", th.Revision, "sendNote", map[string]any{"text": "again"}); !res.OK {
		t.Fatalf("sendNote: %+v", res)
	}
	waitThread(t, c, w, tid, "the second turn", func(th *threadRecord) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return th.Status == StatusIdle && len(r.reaches[jobwire.ModeAgent]) == 2
	})
	if got, want := r.last(jobwire.ModeAgent), []string{"tinfoil.chat_completions", "tinfoil.convert_file", "tinfoil.websearch"}; !slices.Equal(got, want) {
		t.Errorf("a search agent's job reaches %v, want %v", got, want)
	}
}

// A job configured for OpenRouter reaches nothing: its provider isn't an
// attested enclave.
func TestAnOpenRouterJobReachesNothing(t *testing.T) {
	c, r, w := newReachCoordinator(t, `{"model":"m","modelId":"m","route":"openrouter"}`)
	tid := startThread(t, c, w, "op_start", "Summarize the files").ThreadID
	waitThread(t, c, w, tid, "the turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	if got := r.last(jobwire.ModeAgent); len(got) != 0 {
		t.Errorf("an OpenRouter job reaches %v", got)
	}
}
