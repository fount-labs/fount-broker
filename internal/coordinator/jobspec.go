package coordinator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/fount-labs/fount-broker/internal/jobweb"
)

// A JobSpec asks for one job on one worker's thread. It is one of the
// coordinator's few parse surfaces (fount-cloud-agents.md §4.2): it comes from a
// client or an intake runner, is bounded, and is refused whole if anything in it
// is unknown or out of range.
type JobSpec struct {
	ThreadID  string `json:"threadId"`
	SessionID string `json:"sessionId"`
	// Instruction is the turn's instruction: the owner's note or the worker's
	// standing instructions. Mail is never pasted in here; the runner reads it
	// from the thread's folder as data (m4-cloud-runners.md §5.5).
	Instruction string `json:"instruction"`
	// Config is the model settings, passed to the runner unread.
	Config json.RawMessage `json:"config"`
	// Script stands in for the model in scripted jobs, which only debug and
	// release-scripted runners accept. Passed to the runner unread.
	Script json.RawMessage `json:"script,omitempty"`
	// Message makes the job a mail turn: the email's folder in the worker
	// root, threads/<thread folder>/<folder>, as intake wrote it (intake.go). The
	// runner tells the turn where the email is and that it's data, and starts
	// it once each attachment has been indexed or has failed to.
	Message string `json:"message,omitempty"`
	// Resume makes the job continue the session's saved wait with an
	// answer (question.go), with no instruction of its own.
	Resume *ResumeSpec `json:"resume,omitempty"`
	// FromApp says the turn was asked for in Fount: no requester's email
	// started or answered it, so the runner gives it the chat's tools. Only
	// the coordinator sets it (noteJob, resumeJob); a spec that comes with it
	// is refused.
	FromApp bool `json:"fromApp,omitempty"`
	// Web is the job's web rule (webaccess.go), which runJob fills in from
	// the worker's setting and the thread as the job starts. Never parsed or
	// stored.
	Web *jobweb.Web `json:"-"`
}

const (
	MaxJobSpecBytes = 256 << 10
	maxInstruction  = 64 << 10
	maxConfigBytes  = 16 << 10
	maxScriptBytes  = 160 << 10
)

// ParseJobSpec reads and checks a JobSpec, failing closed.
func ParseJobSpec(r io.Reader) (JobSpec, error) {
	var spec JobSpec
	body, err := io.ReadAll(io.LimitReader(r, MaxJobSpecBytes+1))
	if err != nil {
		return spec, err
	}
	if len(body) > MaxJobSpecBytes {
		return spec, fmt.Errorf("job spec is over %d bytes", MaxJobSpecBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return spec, fmt.Errorf("job spec: %w", err)
	}
	if dec.More() {
		return spec, errors.New("job spec: trailing data after the object")
	}
	if spec.FromApp {
		return spec, fmt.Errorf("%w: fromApp is the coordinator's to set", ErrInvalid)
	}
	return spec, spec.check()
}

func (s JobSpec) check() error {
	if err := checkID("thread", s.ThreadID); err != nil {
		return err
	}
	if err := checkID("session", s.SessionID); err != nil {
		return err
	}
	if s.Resume != nil {
		if s.Instruction != "" || s.Message != "" {
			return fmt.Errorf("%w: a resume has no instruction or message of its own", ErrInvalid)
		}
		if err := s.Resume.check(); err != nil {
			return err
		}
	} else if s.Instruction == "" || len(s.Instruction) > maxInstruction {
		return fmt.Errorf("%w: instruction must be 1 to %d bytes", ErrInvalid, maxInstruction)
	}
	if len(s.Config) == 0 || s.Config[0] != '{' || len(s.Config) > maxConfigBytes {
		return fmt.Errorf("%w: config must be an object of at most %d bytes", ErrInvalid, maxConfigBytes)
	}
	if len(s.Script) > 0 && (s.Script[0] != '[' || len(s.Script) > maxScriptBytes) {
		return fmt.Errorf("%w: script must be an array of at most %d bytes", ErrInvalid, maxScriptBytes)
	}
	if s.Message != "" {
		parts := strings.Split(s.Message, "/")
		if len(parts) != 3 || parts[0] != "threads" || checkPath(s.Message) != nil {
			return fmt.Errorf("%w: message must be a folder of a thread, threads/<thread folder>/<folder>", ErrInvalid)
		}
	}
	return nil
}

// runnerJob is the job file fount-runner reads (its JobSpec in main.rs). The
// workspace is given on its command line, never here.
type runnerJob struct {
	SessionID string          `json:"sessionId"`
	Prompt    string          `json:"prompt"`
	Config    json.RawMessage `json:"config"`
	Script    json.RawMessage `json:"script,omitempty"`
	Message   string          `json:"message,omitempty"`
	// Resume is the JobSpec's: fount-runner answers the session's saved
	// wait and runs the turn it queues, with an empty prompt.
	Resume *ResumeSpec `json:"resume,omitempty"`
	// FromApp is the JobSpec's, which fount-runner hands on to the job
	// (job.ts's JobFrame, job.fromApp). Absent for a mail turn, so a runner
	// that predates it still takes those.
	FromApp bool `json:"fromApp,omitempty"`
	// Web is the JobSpec's, which fount-runner hands on to the job (job.ts's
	// JobFrame, web): which web tools the agent gets, and the pages it may
	// fetch without asking. Absent is Off.
	Web *jobweb.Web `json:"web,omitempty"`
}

func (s JobSpec) runnerJob() ([]byte, error) {
	return json.Marshal(runnerJob{SessionID: s.SessionID, Prompt: s.Instruction, Config: s.Config, Script: s.Script, Message: s.Message, Resume: s.Resume, FromApp: s.FromApp, Web: s.Web})
}
