package coordinator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// A question is a saved wait (m4-cloud-runners.md §5.4): its job saved the
// session and ended waiting_for_you, and its turn summary put an open
// question on the thread (thread.go endTurn). The first valid answer, from
// the app or by email, settles it and starts a new job that resumes the
// saved session with the answer (JobSpec.Resume). A later one is refused.
//
// A question is answered only by email, by the owner it was emailed to
// (email-only-agents.md C3): answerByMail, for the mail path to call.

// A question's states past open, Desktop's QuestionStateView.
const (
	questionAnswered = "answered"
	questionClosed   = "closed"
)

// How an answer came.
const (
	viaApp   = "app"
	viaEmail = "email"
	// viaAgent is a reply the agent sent without a person's approval.
	viaAgent = "agent"
)

// maxResumeAnswer bounds a resume's answer: a form answer is held to
// maxNoteText, and an emailed one to maxEmailAnswer.
const maxResumeAnswer = 2 * maxNoteText

// questionAnswer is who settled a question, how and when: Desktop's Answer,
// with the answer's text kept for drawing it.
type questionAnswer struct {
	// Device is the member's device for an answer in the app; Requester
	// the sender of an emailed one.
	Device    string    `json:"device,omitempty"`
	Requester string    `json:"requester,omitempty"`
	Via       string    `json:"via"`
	At        time.Time `json:"at"`
	Text      string    `json:"text,omitempty"`
	// Skipped is a dismissal.
	Skipped bool `json:"skipped,omitempty"`
	// JobID is the job that resumes the session with it.
	JobID string `json:"jobId,omitempty"`
}

// questionForward is a question forwarded to a requester: the draft it is
// sent as, once approved.
type questionForward struct {
	To      string    `json:"to"`
	Device  string    `json:"device"`
	At      time.Time `json:"at"`
	DraftID string    `json:"draftId"`
}

// ResumeSpec makes a job continue its thread's saved session: the wait it
// answers and the answer, as Desktop's answer_wait takes it. fount-runner
// (main.rs JobSpec.resume) answers the saved wait and runs the queued turn,
// with no new prompt.
type ResumeSpec struct {
	WaitID string          `json:"waitId"`
	Answer json.RawMessage `json:"answer"`
}

func (r *ResumeSpec) check() error {
	if r.WaitID == "" || len(r.WaitID) > maxWaitID || !plainText(r.WaitID) {
		return fmt.Errorf("%w: resume's waitId is out of range", ErrInvalid)
	}
	if len(r.Answer) == 0 || r.Answer[0] != '{' || len(r.Answer) > maxResumeAnswer || !json.Valid(r.Answer) {
		return fmt.Errorf("%w: resume's answer must be an object of at most %d bytes", ErrInvalid, maxResumeAnswer)
	}
	return nil
}

func (a *questionAnswer) detail() map[string]string {
	if a == nil {
		return nil
	}
	d := map[string]string{"via": a.Via, "at": a.At.UTC().Format(time.RFC3339)}
	if a.Requester != "" {
		d["by"] = a.Requester
	}
	if a.Skipped {
		d["skipped"] = "true"
	}
	return d
}

// settleQuestion marks q settled by ans and queues the job that resumes its
// session with payload.
func (c *Coordinator) settleQuestion(th *threadRecord, q *threadEntry, ans questionAnswer, payload json.RawMessage, rev uint64) (effects, error) {
	jobID, spec, err := c.resumeJob(th, q, payload)
	if err != nil {
		return effects{}, err
	}
	ans.JobID = jobID
	q.State, q.Rev, q.Answer = questionAnswered, rev, &ans
	th.Jobs = append(th.Jobs, threadJob{ID: jobID, State: JobQueued, Rev: rev})
	return effects{jobID: jobID, spec: spec}, nil
}

// resumeJob is the job that continues th's session from q's wait, answered
// in Fount. It is from the app unless a requester's email asked the work
// that asked q, as requesterOf reads it.
func (c *Coordinator) resumeJob(th *threadRecord, q *threadEntry, payload json.RawMessage) (string, JobSpec, error) {
	if len(c.cfg.JobConfig) == 0 {
		return "", JobSpec{}, refusal{code: CodeNoModel}
	}
	if len(payload) > maxResumeAnswer {
		return "", JobSpec{}, refusal{code: CodeTextTooLong}
	}
	id, err := newID("j")
	if err != nil {
		return "", JobSpec{}, err
	}
	spec := JobSpec{ThreadID: th.ID, SessionID: th.SessionID, Config: c.cfg.JobConfig, Resume: &ResumeSpec{WaitID: q.WaitID, Answer: payload}, FromApp: q.AskedOf == ""}
	return id, spec, spec.check()
}

// answerByMail is the hook for an answer by email (§5.4), for the mail path
// to call while it places a requester's reply on th: one carrying a valid
// reply token for th, from sender, a participant, that would otherwise start
// a turn (verdictThreadReply). reply is the email as the answer, emailAnswer's
// text.
//
// If th's job is waiting on an open question asked of sender (or of no one
// in particular, on a thread from before), the reply answers it: the
// question is settled at rev, via email, by sender, and the returned spec
// resumes the saved session with the answer, to be queued as jobID the way
// the mail path queues a reply's turn (owe, then settle names it on th).
// Otherwise, as when someone answered first, another owner replied, or with
// no model settings, it returns nil and changes nothing: the reply is a reply, not an answer.
func (c *Coordinator) answerByMail(th *threadRecord, sender, reply, jobID string, rev uint64, now time.Time) (*JobSpec, error) {
	sender = strings.ToLower(strings.TrimSpace(sender))
	if !th.hasParticipant(sender) {
		return nil, nil
	}
	q := th.waitingQuestion()
	if q == nil || q.AskedOf != "" && !strings.EqualFold(sender, q.AskedOf) {
		return nil, nil
	}
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return nil, errors.New("an answer by email needs its text")
	}
	payload, err := emailAnswerPayload(reply)
	if err != nil {
		return nil, err
	}
	if len(c.cfg.JobConfig) == 0 {
		return nil, nil
	}
	spec := JobSpec{ThreadID: th.ID, SessionID: th.SessionID, Config: c.cfg.JobConfig, Resume: &ResumeSpec{WaitID: q.WaitID, Answer: payload}}
	if err := spec.check(); err != nil {
		return nil, err
	}
	q.State, q.Rev = questionAnswered, rev
	q.Answer = &questionAnswer{Requester: sender, Via: viaEmail, At: now, JobID: jobID}
	return &spec, nil
}

// maxEmailAnswer bounds an emailed answer's text, so its payload, escaped,
// stays within maxResumeAnswer.
const maxEmailAnswer = 16 << 10

// emailAnswer is an owner's reply as the answer to a question, unparsed: their
// words when intake split them from the quote for certain, and otherwise the
// whole message.md, cut at maxEmailAnswer. folder is the email's folder in
// the worker root, named when the model has more to read there.
func emailAnswer(spec IntakeSpec, messageMD []byte, folder string) string {
	text := spec.Instruction
	if spec.InstructionSource != "owner" {
		text = string(messageMD)
	}
	text = strings.TrimSpace(text)
	if len(text) > maxEmailAnswer {
		end := maxEmailAnswer
		for end > 0 && !utf8.RuneStart(text[end]) {
			end--
		}
		text = text[:end] + "\n\n[Cut here. The rest is in `" + folder + "/message.md`.]"
	}
	if len(spec.Attachments) > 0 {
		text += "\n\n(Their email and its attachments are in `" + folder + "/`.)"
	}
	return text
}

// emailAnswerPayload is the resume's answer for an emailed reply: no form
// answers, and the reply whole, which the agent's ask returns as it is.
func emailAnswerPayload(reply string) (json.RawMessage, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"answers": map[string]string{}, "reply": reply}); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

// waitingQuestion is th's open question whose job ended waiting on it, with
// no job since: the newest, as each turn asks at most one.
func (th *threadRecord) waitingQuestion() *threadEntry {
	if slices.ContainsFunc(th.Jobs, threadJob.unfinished) {
		return nil
	}
	for i := len(th.Entries) - 1; i >= 0; i-- {
		if e := &th.Entries[i]; e.Kind == entryQuestion && e.State == questionOpen {
			return e
		}
	}
	return nil
}

// closeQuestions closes th's open questions at rev: a note took over the
// session, so their waits are never resumed.
func (th *threadRecord) closeQuestions(rev uint64) {
	for i := range th.Entries {
		if e := &th.Entries[i]; e.Kind == entryQuestion && e.State == questionOpen {
			e.State, e.Rev = questionClosed, rev
		}
	}
}

// questionView is Desktop's Question entry: what a job ended waiting on and,
// once settled, the answer.
type questionView struct {
	entryHead
	WaitID   string              `json:"waitId,omitempty"`
	State    string              `json:"state"`
	Question string              `json:"question"`
	Detail   string              `json:"detail,omitempty"`
	Answer   *questionAnswerView `json:"answer,omitempty"`
	// Forwarded is who the question was forwarded to, and DraftID the draft
	// it is sent as. Desktop shows that draft as its own entry.
	Forwarded string `json:"forwarded,omitempty"`
	DraftID   string `json:"draftId,omitempty"`
	// AskedOf is the requester the question is for, and Emailed says it was
	// emailed to them.
	AskedOf string `json:"askedOf,omitempty"`
	Emailed bool   `json:"emailed,omitempty"`
}

// questionAnswerView is Desktop's QuestionAnswerView. By is "You" for an
// answer in the app, as notes are drawn, and the sender's address for an
// emailed one; ByDevice names the member's device, for a team's Home to put
// a name to.
type questionAnswerView struct {
	By       string `json:"by"`
	ByDevice string `json:"byDevice,omitempty"`
	Via      string `json:"via"`
	At       string `json:"at"`
	Text     string `json:"text"`
	Skipped  bool   `json:"skipped,omitempty"`
	JobID    string `json:"jobId,omitempty"`
}

func questionIn(head entryHead, e threadEntry) questionView {
	v := questionView{entryHead: head, WaitID: e.WaitID, State: e.State, Question: e.Text, Detail: e.Detail, AskedOf: e.AskedOf, Emailed: e.Emailed != nil}
	if a := e.Answer; a != nil {
		by := "You"
		if a.Via == viaEmail {
			by = a.Requester
		}
		v.Answer = &questionAnswerView{
			By: by, ByDevice: a.Device, Via: a.Via, At: a.At.UTC().Format(time.RFC3339),
			Text: a.Text, Skipped: a.Skipped, JobID: a.JobID,
		}
	}
	if f := e.Forward; f != nil {
		v.Forwarded, v.DraftID = f.To, f.DraftID
	}
	return v
}
