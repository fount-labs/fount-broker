package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fount-labs/fount-broker/internal/jobwire"
)

const readySummary = `{"event":"turn-summary","payload":{"state":"ready_for_review","text":"Reconciled April.","steps":[]}}`

// questionRunner is an agent job that asks goodSummary's question, or, when
// it resumes a wait, finishes. It keeps each job file it was given.
type questionRunner struct {
	mu   sync.Mutex
	jobs []runnerJob
}

func (r *questionRunner) Run(_ context.Context, _, _ string, job JobDirs) (RunResult, error) {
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
	r.mu.Unlock()
	if rj.Resume != nil {
		return RunResult{Events: eventsWith(readySummary)}, nil
	}
	return RunResult{Events: eventsWith(goodSummary)}, nil
}

func (r *questionRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.jobs)
}

func (r *questionRunner) job(i int) runnerJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobs[i]
}

func newQuestionCoordinator(t *testing.T) (*Coordinator, *questionRunner, Worker) {
	t.Helper()
	key, _ := NewWrappingKey()
	dir := t.TempDir()
	r := &questionRunner{}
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

// askedThread is a thread whose first job ended waiting on its question.
func askedThread(t *testing.T, c *Coordinator, w Worker) (*threadRecord, threadEntry) {
	t.Helper()
	tid := startThread(t, c, w, "op_start", "Reconcile April").ThreadID
	th := waitThread(t, c, w, tid, "the question", func(th *threadRecord) bool { return th.Status == StatusWaiting })
	q := th.Entries[len(th.Entries)-1]
	if q.Kind != entryQuestion || q.State != questionOpen {
		t.Fatalf("entries %s", kinds(th))
	}
	return th, q
}

func TestAnEmailedAnswerResumesTheSessionAndTheFirstWins(t *testing.T) {
	c, r, w := newQuestionCoordinator(t)
	th, q := askedThread(t, c, w)
	var spec *JobSpec
	jobID := mailJobID("e_1")
	err := c.changeThen(w.ID, anyDevice, func(tr *Tree) error {
		th, err := loadThread(tr, th.ID)
		if err != nil {
			return err
		}
		rev, now := th.Revision+1, time.Now().UTC()
		// Someone not on the thread can't answer.
		if s, err := c.answerByMail(th, "eve@else.example", "April", jobID, rev, now); s != nil || err != nil {
			t.Errorf("a stranger's answer: %+v %v", s, err)
		}
		th.Participants = []string{"lee@client.example"}
		if spec, err = c.answerByMail(th, "Lee@client.example", "Reply in threads/x/2026-11-19-e_1/.", jobID, rev, now); err != nil || spec == nil {
			return errors.Join(err, errors.New("no spec"))
		}
		th.Jobs = append(th.Jobs, threadJob{ID: jobID, State: JobQueued, Rev: rev})
		th.finish(rev, now)
		return saveThread(tr, th)
	}, func() {
		if spec != nil {
			c.enqueueAs(anyDevice, w.ID, jobID, *spec)
			c.poke()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	th = waitThread(t, c, w, th.ID, "the resumed turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	a := th.entry(q.ID).Answer
	if a == nil || a.Via != viaEmail || a.Requester != "lee@client.example" || a.JobID != jobID {
		t.Fatalf("the emailed answer %+v", a)
	}
	if rs := r.job(1).Resume; rs == nil || rs.WaitID != "call_7" || !strings.Contains(string(rs.Answer), "2026-11-19-e_1") {
		t.Errorf("the resume %+v", rs)
	}
	// The first answer wins: a later one is a reply, not an answer.
	if err := c.change(w.ID, anyDevice, func(tr *Tree) error {
		th, err := loadThread(tr, th.ID)
		if err != nil {
			return err
		}
		spec, err := c.answerByMail(th, "lee@client.example", "May", mailJobID("e_2"), th.Revision+1, time.Now())
		if spec != nil {
			t.Errorf("a second answer: %+v", spec)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r.count() != 2 {
		t.Errorf("%d jobs ran, want the question's and one resume", r.count())
	}
}

// An emailed answer is the owner's words when intake split them out, and the
// whole email otherwise, cut to fit; attachments are pointed to.
func TestAnEmailedAnswerIsTheReplyUnparsed(t *testing.T) {
	md := []byte("May, and the restated figures.\n\n> Which month?")
	folder := "threads/t_1/2026-12-08-e_9"
	if got := emailAnswer(IntakeSpec{Instruction: "May.", InstructionSource: "owner"}, md, folder); got != "May." {
		t.Errorf("a certain split: %q", got)
	}
	if got := emailAnswer(IntakeSpec{Instruction: "The owner replied on this thread.", InstructionSource: "fount"}, md, folder); got != string(md) {
		t.Errorf("an unsure split: %q", got)
	}
	withFile := IntakeSpec{Instruction: "Here it is.", InstructionSource: "owner", Attachments: []IntakeAttachment{{Path: "attachments/a.pdf"}}}
	if got := emailAnswer(withFile, md, folder); got != "Here it is.\n\n(Their email and its attachments are in `"+folder+"/`.)" {
		t.Errorf("with an attachment: %q", got)
	}
	long := emailAnswer(IntakeSpec{InstructionSource: "fount"}, []byte(strings.Repeat("é<\"", maxEmailAnswer)), folder)
	if !strings.HasSuffix(long, "[Cut here. The rest is in `"+folder+"/message.md`.]") || !utf8.ValidString(long) {
		t.Fatalf("a long email isn't cut cleanly: ...%q", long[len(long)-80:])
	}
	payload, err := emailAnswerPayload(long)
	if err != nil || len(payload) > maxResumeAnswer {
		t.Fatalf("the payload is %d bytes, over %d: %v", len(payload), maxResumeAnswer, err)
	}
	var back struct {
		Answers map[string]string `json:"answers"`
		Reply   string            `json:"reply"`
	}
	if err := json.Unmarshal(payload, &back); err != nil || back.Reply != long || back.Answers == nil || len(back.Answers) != 0 {
		t.Fatalf("the payload %s: %v", payload[:80], err)
	}
}

func TestAResumeSpecIsChecked(t *testing.T) {
	ok := JobSpec{ThreadID: "thr_1", SessionID: "ses_1", Config: json.RawMessage(`{"model":"m"}`), Resume: &ResumeSpec{WaitID: "call_7", Answer: json.RawMessage(`{"answers":{"0":"April"}}`)}}
	if err := ok.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(s *JobSpec){
		"an instruction": func(s *JobSpec) { s.Instruction = "and this" },
		"a message":      func(s *JobSpec) { s.Message = "threads/thr_1/m" },
		"no wait":        func(s *JobSpec) { s.Resume.WaitID = "" },
		"a control wait": func(s *JobSpec) { s.Resume.WaitID = "a\x00b" },
		"a list answer":  func(s *JobSpec) { s.Resume.Answer = json.RawMessage(`["April"]`) },
		"no answer":      func(s *JobSpec) { s.Resume.Answer = nil },
		"a long answer": func(s *JobSpec) {
			s.Resume.Answer = json.RawMessage(`{"a":"` + strings.Repeat("x", maxResumeAnswer) + `"}`)
		},
	} {
		s := ok
		r := *ok.Resume
		s.Resume = &r
		change(&s)
		if err := s.check(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// testdata/resume-job.json is the job file the coordinator writes for a
// resume. fount-runner's tests read the same bytes
// (crates/fount-runner/tests/fixtures/resume-job.json in the Fount repo), so
// the two sides of the field stay one. Regenerate it with
// FOUNT_RESUME_GOLDEN=1.
func TestTheResumeJobFileIsTheRunnersGolden(t *testing.T) {
	spec := JobSpec{
		ThreadID: "thr_golden", SessionID: "ses_golden", Config: json.RawMessage(`{"model":"kimi-k3-1-pro"}`),
		Resume: &ResumeSpec{WaitID: "call_7", Answer: json.RawMessage(`{"answers":{"0":"April"}}`)},
	}
	got, err := spec.runnerJob()
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/resume-job.json"
	if os.Getenv("FOUNT_RESUME_GOLDEN") != "" {
		if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(got, '\n'), want) {
		t.Errorf("runner job\n%s\nwant\n%s", got, want)
	}
}
