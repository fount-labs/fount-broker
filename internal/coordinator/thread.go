package coordinator

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// A worker's threads are records in its tree, under its DEK: a thread's
// subject and notes are the user's words, which the volume mustn't hold
// (thread-operations.md §2, in the Fount repo's docs/features/fount-fleet).
// The coordinator is each Cloud thread's only writer. Client operations
// (threadops.go) and its own job changes each move a thread's revision on by
// one, and every entry keeps the revision it last changed at, so a client
// that saw revision N asks for what changed since N.
//
// The record is the coordinator's, not Desktop's schema 2: it has notes,
// turns and events, the entries a thread started in the app has before mail,
// questions and drafts reach Cloud. The reads give Desktop's display form
// (src-tauri/src/workers/thread/view.rs), so a client draws either home's
// threads the same way.
const (
	prefixRecord = "record/"
	// threadsDir holds each thread's record, <id>.json, and the operations
	// applied to it, <id>.ops.json.
	threadsDir = prefixRecord + "threads/"
	// workerOps is the worker operations applied, for retries.
	workerOps = prefixRecord + "ops.json"

	threadSchema = 1
	previewChars = 160
)

// ErrNoThread is a thread the worker doesn't have.
var ErrNoThread = errors.New("no such thread")

// ThreadStatus is thread-operations.md §3's, first match wins: working,
// waiting on a question its job ended on, review while a draft reply waits
// for a decision, held or idle.
type ThreadStatus string

const (
	StatusWorking ThreadStatus = "working"
	StatusWaiting ThreadStatus = "waiting"
	StatusReview  ThreadStatus = "review"
	StatusHeld    ThreadStatus = "held"
	StatusIdle    ThreadStatus = "idle"
)

type threadRecord struct {
	Schema   int    `json:"schema"`
	ID       string `json:"id"`
	WorkerID string `json:"workerId"`
	// Origin is "mail", one an email started (mailthread.go), or "app", one
	// started in Fount before work was asked for by email alone.
	Origin string `json:"origin"`
	// Handle is the thread's reply-token handle, once it has one, and
	// Participants the requesters on a mail thread.
	Handle       string   `json:"handle,omitempty"`
	Participants []string `json:"participants,omitempty"`
	// SessionID is the runner's session for every job on the thread, so
	// each turn continues the last.
	SessionID string `json:"sessionId"`
	Subject   string `json:"subject"`
	// Folder is the thread's folder under threads/ in the worker root,
	// "<n> <subject>" (names.go), fixed when the thread is made. Messages
	// counts its message folders, mail in and replies out.
	Folder    string       `json:"folder"`
	Messages  int          `json:"messages,omitempty"`
	Revision  uint64       `json:"revision"`
	Status    ThreadStatus `json:"status"`
	StatusAt  uint64       `json:"statusAt"`
	CreatedAt time.Time    `json:"createdAt"`
	UpdatedAt time.Time    `json:"updatedAt"`
	// Seq is the last seq given to an entry: entries are ordered by it.
	Seq     uint64        `json:"seq"`
	Entries []threadEntry `json:"entries"`
	// Jobs is every job run on the thread, with the last state the thread
	// followed. The job queue is the authority on a job (followJobs).
	Jobs []threadJob `json:"jobs"`
	// reply is the worker's reply settings, for the header; records from
	// before one setting per worker also hold replyMode and modeSet, which
	// are no longer read.
	reply *replySettings
	// sources is, by job ID, the given file each of its outbox files is a
	// copy of (keepOutboxSources), for its turn's outputs; withSources fills
	// it in.
	sources map[string]map[string]outboxSource
}

const (
	entryNote     = "note"
	entryTurn     = "turn"
	entryEvent    = "event"
	entryQuestion = "question"
	entryMail     = "mail"
)

// A question's states, Desktop's QuestionStateView.
const questionOpen = "open"

const (
	turnLive      = "live"
	turnDone      = "done"
	turnFailed    = "failed"
	turnCancelled = "cancelled"
)

// threadEntry is one work entry. Entries are never removed, only changed, so
// "changed since" needs no tombstones.
type threadEntry struct {
	ID   string    `json:"id"`
	Seq  uint64    `json:"seq"`
	Rev  uint64    `json:"rev"`
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
	// A note's author and text, and the job it started; with files, its
	// message folder in the thread and the files' worker-root paths. Notes
	// are from before work was asked for by email alone.
	Device string   `json:"device,omitempty"`
	Text   string   `json:"text,omitempty"`
	Folder string   `json:"folder,omitempty"`
	Files  []string `json:"files,omitempty"`
	// A turn's job, its state and, once it ends, the files it put in
	// outbox/, by tree path (jobs/<job id>/outbox/…). A note names its job
	// here too. Proposed and Decided are a turn's from before jobs only read
	// the worker's Files: the changes it proposed (jobs/<job id>/proposed/),
	// by the path each would have in the worker root, and what became of
	// each one decided. They are only shown.
	JobID    string            `json:"jobId,omitempty"`
	State    string            `json:"state,omitempty"`
	Outputs  []string          `json:"outputs,omitempty"`
	Proposed []string          `json:"proposed,omitempty"`
	Decided  map[string]string `json:"decided,omitempty"`
	// An event's code and arguments: fixed text, filled in when shown.
	Code string            `json:"code,omitempty"`
	Args map[string]string `json:"args,omitempty"`
	// A live turn's Queued is why its job hasn't started yet.
	Queued string `json:"queued,omitempty"`
	// An ended turn's steps, from its turn summary (jobresult.go); its final
	// text is Text.
	Steps []workStep `json:"steps,omitempty"`
	// An ended turn's enclave: where its job ran, and the runner's release.
	Enclave *RunnerEnclave `json:"enclave,omitempty"`
	// A turn's model: the id its job ran on (Job.Model), once known.
	Model string `json:"model,omitempty"`
	// A question's wait, its state in State, its text in Text and the job
	// that asked it in JobID.
	WaitID string `json:"waitId,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Once settled, how (question.go); Forward once forwarded.
	Answer  *questionAnswer  `json:"answer,omitempty"`
	Forward *questionForward `json:"forward,omitempty"`
	// AskedOf is the requester whose email started the work that asked it;
	// Emailed once it was emailed to them, and InFount once it was decided
	// it waits in Fount instead (questionmail.go). It is decided once.
	AskedOf string         `json:"askedOf,omitempty"`
	Emailed *questionEmail `json:"emailed,omitempty"`
	InFount bool           `json:"inFount,omitempty"`
	// A received email's.
	Mail *mailEntry `json:"mail,omitempty"`
	// A draft reply's (draft.go); its job is JobID.
	Draft *draftEntry `json:"draft,omitempty"`
}

type threadJob struct {
	ID    string   `json:"id"`
	State JobState `json:"state"`
	Rev   uint64   `json:"rev"`
	// Told says the job's end was dealt with for its owners: a failed or
	// stopped job's notice was sent to the owners then on the thread, or it
	// ended before owners were worked out (oldmail.go). Nothing is sent
	// about it after.
	Told bool `json:"told,omitempty"`
}

func (j threadJob) unfinished() bool { return j.State == JobQueued || j.State == JobRunning }

func threadPath(id string) string { return threadsDir + id + ".json" }

func loadThread(t *Tree, id string) (*threadRecord, error) {
	if checkID("thread", id) != nil {
		return nil, ErrNoThread
	}
	data, err := t.Read(threadPath(id))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoThread
	}
	if err != nil {
		return nil, err
	}
	th := &threadRecord{}
	if err := json.Unmarshal(data, th); err != nil {
		return nil, fmt.Errorf("thread %s: %w", id, err)
	}
	if th.Schema != threadSchema {
		return nil, fmt.Errorf("thread %s: schema %d, want %d", id, th.Schema, threadSchema)
	}
	return th, nil
}

func saveThread(t *Tree, th *threadRecord) error {
	data, err := json.Marshal(th)
	if err != nil {
		return err
	}
	return t.Write(threadPath(th.ID), data)
}

// threadIDs lists the worker's threads.
func threadIDs(t *Tree) []string {
	var ids []string
	for _, p := range t.List(threadsDir) {
		name := strings.TrimPrefix(p, threadsDir)
		if id, ok := strings.CutSuffix(name, ".json"); ok && !strings.HasSuffix(id, ".ops") {
			ids = append(ids, id)
		}
	}
	return ids
}

func (th *threadRecord) push(rev uint64, at time.Time, e threadEntry) (string, error) {
	id, err := newID("ent")
	if err != nil {
		return "", err
	}
	th.Seq++
	e.ID, e.Seq, e.Rev, e.At = id, th.Seq, rev, at
	th.Entries = append(th.Entries, e)
	return id, nil
}

func (th *threadRecord) event(rev uint64, at time.Time, code string, args map[string]string) error {
	_, err := th.push(rev, at, threadEntry{Kind: entryEvent, Code: code, Args: args})
	return err
}

// finish moves the thread to rev after a change.
func (th *threadRecord) finish(rev uint64, now time.Time) {
	th.Revision, th.UpdatedAt = rev, now
	if s := th.status(); s != th.Status {
		th.Status, th.StatusAt = s, rev
	}
}

func (th *threadRecord) status() ThreadStatus {
	if slices.ContainsFunc(th.Jobs, threadJob.unfinished) || th.intakePending() {
		return StatusWorking
	}
	if slices.ContainsFunc(th.Entries, func(e threadEntry) bool { return e.Kind == entryQuestion && e.State == questionOpen }) {
		return StatusWaiting
	}
	if th.pendingDraft() {
		return StatusReview
	}
	if th.holding() {
		return StatusHeld
	}
	return StatusIdle
}

// What a thread's summary and header say it asks the caller to look at,
// their Review: a draft reply, which comes first, or, on a summary, the
// outputs of a turn the caller's device hasn't read.
const (
	reviewReply   = "reply"
	reviewOutputs = "outputs"
)

// review is what th waits on while it is in review, or "".
func (th *threadRecord) review() string {
	if th.Status == StatusReview && th.pendingDraft() {
		return reviewReply
	}
	return ""
}

// hasOutputs says th's latest finished turn left outputs, other than
// unchanged copies of the thread's own files, whether or not a reply took
// them.
func (th *threadRecord) hasOutputs(t *Tree) (bool, error) {
	for _, e := range slices.Backward(th.Entries) {
		if e.Kind != entryTurn || e.State != turnDone {
			continue
		}
		if len(e.Outputs) == 0 {
			return false, nil
		}
		sources := map[string]outboxSource{}
		if _, err := readJSON(t, outboxSourcesPath(e.JobID), &sources); err != nil {
			return false, err
		}
		return slices.ContainsFunc(e.Outputs, func(p string) bool { return !th.inThread(sources[p]) }), nil
	}
	return false, nil
}

// inThread says src is an unchanged copy of one of th's own files: it's in
// the thread already, so a reply leaves it out.
func (th *threadRecord) inThread(src outboxSource) bool {
	return src.Same && th.Folder != "" && strings.HasPrefix(src.Path, th.rootThreadDir())
}

func (th *threadRecord) job(id string) *threadJob {
	for i := range th.Jobs {
		if th.Jobs[i].ID == id {
			return &th.Jobs[i]
		}
	}
	return nil
}

func (th *threadRecord) liveTurn(jobID string) *threadEntry {
	for i := range th.Entries {
		if e := &th.Entries[i]; e.Kind == entryTurn && e.JobID == jobID && e.State == turnLive {
			return e
		}
	}
	return nil
}

// stopJob marks an unfinished job cancelled at rev, and its live turn.
func (th *threadRecord) stopJob(id string, rev uint64) {
	if j := th.job(id); j != nil {
		j.State, j.Rev = JobCancelled, rev
	}
	if turn := th.liveTurn(id); turn != nil {
		turn.State, turn.Rev = turnCancelled, rev
	}
}

// queuedReason is the Queued of a turn whose job is cur.
func queuedReason(cur jobView) string {
	if cur.State == JobQueued {
		return cur.Queued
	}
	return ""
}

// jobView is what followJobs reads of a job in the queue.
type jobView struct {
	State JobState
	Error string
	// Model is the model id the job runs on, once it has started.
	Model string
	// Queued is why a queued job hasn't started, once the scheduler has
	// tried it (queuedBusy, queuedWaiting), or queuedCredits.
	Queued string
}

// followJobs brings the thread's jobs up to the queue's, one revision per
// job that changed, as Desktop's jobState does (home.rs turn_follows): a turn
// opens, live, when its job runs, and ends done when the job finishes or
// failed when it fails. A job the thread already saw end is never changed
// again: a cancel the thread recorded stands even if the job finished first.
// left lists what a finished job left. It reports whether anything changed.
// jobFiles are what a finished job left: its outbox, and its turn summary,
// nil when its events have none that holds.
type jobFiles struct {
	outputs []string
	turn    *turnSummary
	enclave *RunnerEnclave
}

// endTurn fills an ended turn from what its job left, and asks the question
// the job ended on.
func (th *threadRecord) endTurn(e *threadEntry, f jobFiles, rev uint64, now time.Time) error {
	e.State, e.Outputs, e.Enclave = turnDone, f.outputs, f.enclave
	if f.turn == nil {
		return nil
	}
	e.Text, e.Steps = f.turn.Text, f.turn.Steps
	if q := f.turn.Question; q != nil {
		_, err := th.push(rev, now, threadEntry{Kind: entryQuestion, JobID: e.JobID, State: questionOpen, WaitID: q.WaitID, Text: q.Text, Detail: q.Detail, AskedOf: th.requesterOf(e.JobID)})
		return err
	}
	return nil
}

func (th *threadRecord) followJobs(jobs map[string]jobView, left func(jobID string) jobFiles, now time.Time) (bool, error) {
	changed := false
	for i := range th.Jobs {
		j := &th.Jobs[i]
		if !j.unfinished() {
			continue
		}
		cur, ok := jobs[j.ID]
		if !ok {
			cur = jobView{State: JobFailed, Error: "the job is gone"}
		}
		rev := th.Revision + 1
		live := th.liveTurn(j.ID)
		if cur.State == j.State && cur.State == JobRunning && live != nil && cur.Model != "" && live.Model != cur.Model {
			// The model a running job's turn runs on, once it started.
			live.Model, live.Rev = cur.Model, rev
			th.finish(rev, now)
			changed = true
			continue
		}
		if cur.State == j.State {
			// A queued job's turn shows why it waits, once it does.
			if cur.State != JobQueued || cur.Queued == "" || live != nil && live.Queued == cur.Queued {
				continue
			}
			if live == nil {
				if _, err := th.push(rev, now, threadEntry{Kind: entryTurn, JobID: j.ID, State: turnLive, Queued: cur.Queued}); err != nil {
					return changed, err
				}
			} else {
				live.Queued, live.Rev = cur.Queued, rev
			}
			th.finish(rev, now)
			changed = true
			continue
		}
		if want := queuedReason(cur); live != nil && live.Queued != want {
			// A job that ran and now waits for credits is queued again.
			live.Queued, live.Rev = want, rev
		}
		switch {
		case cur.State == JobRunning && live == nil:
			if _, err := th.push(rev, now, threadEntry{Kind: entryTurn, JobID: j.ID, State: turnLive}); err != nil {
				return changed, err
			}
		case cur.State == JobFinished && live == nil:
			// It ran between two reads, so it was never seen running.
			turn := threadEntry{Kind: entryTurn, JobID: j.ID}
			if _, err := th.push(rev, th.UpdatedAt, turn); err != nil {
				return changed, err
			}
			if err := th.endTurn(&th.Entries[len(th.Entries)-1], left(j.ID), rev, now); err != nil {
				return changed, err
			}
		case live != nil && cur.State != JobRunning:
			live.Rev = rev
			switch cur.State {
			case JobFinished:
				if err := th.endTurn(live, left(j.ID), rev, now); err != nil {
					return changed, err
				}
			case JobFailed:
				live.State = turnFailed
			case JobCancelled:
				live.State = turnCancelled
			}
		}
		switch {
		case cur.State == JobFailed && cur.Error == errJobTimedOut.Error():
			if err := th.event(rev, now, eventJobTimedOut, map[string]string{"jobId": j.ID}); err != nil {
				return changed, err
			}
		case cur.State == JobFailed:
			args := map[string]string{"jobId": j.ID}
			if cur.Error != "" {
				args["error"] = cur.Error
			}
			if err := th.event(rev, now, "job_failed", args); err != nil {
				return changed, err
			}
		}
		th.noteTurnModel(j.ID, cur.Model, rev)
		j.State, j.Rev = cur.State, rev
		th.finish(rev, now)
		changed = true
	}
	return changed, nil
}

// noteTurnModel names model on jobID's turns that don't name it, at rev.
func (th *threadRecord) noteTurnModel(jobID, model string, rev uint64) {
	if model == "" {
		return
	}
	for i := range th.Entries {
		if e := &th.Entries[i]; e.Kind == entryTurn && e.JobID == jobID && e.Model != model {
			e.Model, e.Rev = model, rev
		}
	}
}

// followJob brings a thread up to its jobs' states, after one changed. A job
// queued with no thread record (the JobSpec API's) changes nothing.
func (c *Coordinator) followJob(workerID, threadID string) {
	err := c.change(workerID, anyDevice, func(t *Tree) error {
		th, err := loadThread(t, threadID)
		if errors.Is(err, ErrNoThread) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = c.follow(t, th)
		return err
	})
	if err != nil && !errors.Is(err, ErrNoWorker) {
		// The error isn't logged: it can name the worker's files.
		log.Printf("worker %s: couldn't bring a thread up to its jobs", workerID)
	}
}

// follow brings th up to the queue and stages it if it changed.
func (c *Coordinator) follow(t *Tree, th *threadRecord) (bool, error) {
	jobs := map[string]jobView{}
	c.mu.Lock()
	for _, j := range th.Jobs {
		if held, ok := c.state.Jobs[j.ID]; ok {
			jobs[j.ID] = jobView{State: held.State, Error: held.Error, Model: held.Model}
			switch held.State {
			case JobQueued:
				jobs[j.ID] = jobView{State: held.State, Queued: c.queued[j.ID]}
			case JobWaitingCredits:
				// The thread sees a queued job, whose turn says it waits
				// for credits.
				jobs[j.ID] = jobView{State: JobQueued, Queued: queuedCredits}
			}
		}
	}
	c.mu.Unlock()
	// A job's results are kept before it is marked finished, so they are
	// here when its turn ends.
	left := func(jobID string) jobFiles {
		var f jobFiles
		f.outputs = t.List(jobOutbox(jobID))
		if events, err := t.Read(prefixJobs + jobID + "/events.jsonl"); err == nil {
			// A summary that doesn't hold is dropped; the error would quote
			// nothing, but the turn shows its state and files without it.
			f.turn, _ = readTurnSummary(events)
		}
		if data, err := t.Read(prefixJobs + jobID + "/" + enclaveFile); err == nil {
			f.enclave = readEnclave(data)
		}
		return f
	}
	now := time.Now().UTC()
	changed, err := th.followJobs(jobs, left, now)
	if err != nil {
		return changed, err
	}
	drafted, err := c.afterFollow(t, th, now)
	if err != nil || !(changed || drafted) {
		return changed, err
	}
	return true, saveThread(t, th)
}

// The display form: Desktop's view.rs types, field for field.

type ThreadSummary struct {
	ID       string       `json:"id"`
	Worker   string       `json:"worker"`
	Revision uint64       `json:"revision"`
	Status   ThreadStatus `json:"status"`
	// Review is what the thread asks the caller to look at: "reply", a
	// draft reply, or "outputs", the files its latest finished turn left,
	// when the caller's device hasn't read the thread. Absent otherwise.
	Review  string  `json:"review,omitempty"`
	Subject string  `json:"subject"`
	Preview *string `json:"preview"`
	// UpdatedAt is epoch milliseconds.
	UpdatedAt int64 `json:"updatedAt"`
	// Unread says the caller's device hasn't read the thread at this
	// revision (markRead, threadread.go).
	Unread bool `json:"unread"`
	// SessionID is always null: the session is the coordinator's, not on
	// the client's device.
	SessionID *string `json:"sessionId"`
}

type ThreadHeader struct {
	ID       string       `json:"id"`
	Revision uint64       `json:"revision"`
	Worker   WorkerName   `json:"worker"`
	Subject  string       `json:"subject"`
	Status   ThreadStatus `json:"status"`
	// Review is "reply" while a draft reply waits; the thread is being
	// read, so never "outputs".
	Review string `json:"review,omitempty"`
	// ReplyMode and SignOff are the worker's (draft.go's replySettings).
	ReplyMode    string   `json:"replyMode"`
	SignOff      bool     `json:"signOff"`
	Participants []any    `json:"participants"`
	Viewers      []string `json:"viewers"`
	SessionID    *string  `json:"sessionId"`
}

// WorkerName is empty: the worker's name and address are in its worker.json,
// which the client has.
type WorkerName struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type ThreadView struct {
	ThreadHeader
	Entries []DisplayEntry `json:"entries"`
}

type ThreadChanges struct {
	Full     bool           `json:"full"`
	Revision uint64         `json:"revision"`
	Header   *ThreadHeader  `json:"header"`
	Entries  []DisplayEntry `json:"entries"`
}

// DisplayEntry is one drawn item: an entryHead and the fields of its kind,
// flat beside it.
type DisplayEntry any

type entryHead struct {
	ID   string `json:"id"`
	Seq  uint64 `json:"seq"`
	Rev  uint64 `json:"rev"`
	At   string `json:"at"`
	Kind string `json:"kind"`
}

type noteView struct {
	entryHead
	Author string           `json:"author"`
	Text   string           `json:"text"`
	Files  []attachmentView `json:"files,omitempty"`
}

// turnView is an agent turn: its steps and final text from the runner's turn
// summary, and its outbox files, as Desktop's turns are drawn. An older
// turn's proposals are drawn as files too, read-only.
type turnView struct {
	entryHead
	JobID string           `json:"jobId"`
	Steps []workStep       `json:"steps"`
	Text  string           `json:"text,omitempty"`
	Files []attachmentView `json:"files,omitempty"`
	Live  bool             `json:"live,omitempty"`
	// Queued is why a live turn's job hasn't started: "busy", the runners
	// are all in use, "waiting", behind the account's own jobs, or
	// "credits", waiting for the account's credits (credits.go). A job
	// that ran and stopped for credits is queued again, its turn live.
	Queued string `json:"queued,omitempty"`
	// Enclave is where an ended turn's job ran: "pool" or "team", and the
	// release the coordinator verified its runner runs. Absent for a turn
	// that ended before the coordinator kept it.
	Enclave *RunnerEnclave `json:"enclave,omitempty"`
	// Model is the model id the turn's job ran on, once known.
	Model string `json:"model,omitempty"`
}

type attachmentView struct {
	Name string `json:"name"`
	// Path is a file's path in the worker's tree, as the files route reads
	// it: an outbox file's (jobs/<job id>/outbox/…), a draft's save of one
	// (jobs/<job id>/drafts/…) or a sent reply's (root/threads/…).
	Path string `json:"path,omitempty"`
	// Source is the worker-root path of the given file an outbox file is a
	// copy of, edited or not.
	Source string `json:"source,omitempty"`
}

type eventView struct {
	entryHead
	Code string `json:"code,omitempty"`
	Text string `json:"text"`
}

func (th *threadRecord) summary() ThreadSummary {
	return ThreadSummary{
		ID: th.ID, Worker: th.WorkerID, Revision: th.Revision, Status: th.Status, Review: th.review(), Subject: th.Subject,
		Preview: th.preview(), UpdatedAt: th.UpdatedAt.UnixMilli(),
	}
}

// header is th's header, with the worker's reply settings when withReply
// filled them in.
func (th *threadRecord) header() ThreadHeader {
	rs := th.reply
	if rs == nil {
		rs = &replySettings{}
		rs.normalize()
	}
	return ThreadHeader{
		ID: th.ID, Revision: th.Revision, Subject: th.Subject, Status: th.Status, Review: th.review(),
		ReplyMode: rs.Mode, SignOff: rs.SignOff, Participants: th.participantViews(), Viewers: []string{},
	}
}

// withReply reads the worker's reply settings into th, for its header.
func (c *Coordinator) withReply(t *Tree, th *threadRecord) error {
	rs, err := loadReplySettings(t)
	th.reply = rs
	return err
}

// withSources reads, for each turn with outputs, the given files they are
// copies of into th, so its view names an output's source.
func (th *threadRecord) withSources(t *Tree) error {
	th.sources = map[string]map[string]outboxSource{}
	for _, e := range th.Entries {
		if e.Kind != entryTurn || len(e.Outputs) == 0 || th.sources[e.JobID] != nil {
			continue
		}
		sources := map[string]outboxSource{}
		if _, err := readJSON(t, outboxSourcesPath(e.JobID), &sources); err != nil {
			return err
		}
		th.sources[e.JobID] = sources
	}
	return nil
}

func (th *threadRecord) view() ThreadView {
	return ThreadView{ThreadHeader: th.header(), Entries: th.display(0)}
}

// changes is thread-operations.md §7.2's getChanges: everything when since is
// 0 or newer than the thread, as a client that must replace its copy;
// otherwise the header if the thread moved, and the entries changed after
// since.
func (th *threadRecord) changes(since uint64) ThreadChanges {
	full := since == 0 || since > th.Revision
	out := ThreadChanges{Full: full, Revision: th.Revision, Entries: th.display(since)}
	if full {
		out.Entries = th.display(0)
	}
	if full || th.Revision > since {
		h := th.header()
		out.Header = &h
	}
	return out
}

// display is the entries changed after since, in seq order.
func (th *threadRecord) display(since uint64) []DisplayEntry {
	out := []DisplayEntry{}
	for _, e := range th.Entries {
		if e.Rev <= since {
			continue
		}
		head := entryHead{ID: e.ID, Seq: e.Seq, Rev: e.Rev, At: e.At.UTC().Format(time.RFC3339)}
		switch e.Kind {
		case entryNote:
			head.Kind = "note"
			v := noteView{entryHead: head, Author: "You", Text: e.Text}
			for _, p := range e.Files {
				v.Files = append(v.Files, attachmentView{Name: path.Base(p), Path: prefixRoot + p})
			}
			out = append(out, v)
		case entryTurn:
			head.Kind = "agent-turn"
			v := turnView{
				entryHead: head, JobID: e.JobID, Steps: e.Steps, Text: e.Text, Live: e.State == turnLive, Queued: e.Queued, Enclave: e.Enclave, Model: e.Model,
			}
			if v.Steps == nil {
				v.Steps = []workStep{}
			}
			for _, p := range e.Outputs {
				v.Files = append(v.Files, attachmentView{Name: path.Base(p), Path: p, Source: th.sources[e.JobID][p].Path})
			}
			for _, p := range e.Proposed {
				// Accepting or discarding a proposal removed its file.
				a := attachmentView{Name: path.Base(p)}
				if e.Decided[p] == "" {
					a.Path = prefixJobs + e.JobID + "/proposed/" + p
				}
				v.Files = append(v.Files, a)
			}
			out = append(out, v)
		case entryEvent:
			head.Kind = "event"
			out = append(out, eventView{entryHead: head, Code: e.Code, Text: eventText(e.Code, e.Args)})
		case entryQuestion:
			head.Kind = "question"
			out = append(out, questionIn(head, e))
		case entryMail:
			out = append(out, mailIn(head, th, e))
		case entryDraft:
			out = append(out, draftViews(head, th, e)...)
		}
	}
	return out
}

// eventText is the fixed English for each event, as Desktop's assemble.rs
// event_text words it.
func eventText(code string, args map[string]string) string {
	switch code {
	case "job_replaced":
		return "Your note replaced the job, so it was stopped and restarted with your note."
	case "job_failed":
		if args["error"] != "" {
			return "The job failed: " + args["error"]
		}
		return "The job failed."
	case eventJobTimedOut:
		return timedOutText
	}
	return strings.ReplaceAll(code, "_", " ")
}

// preview is the latest note's first line.
func (th *threadRecord) preview() *string {
	for _, e := range slices.Backward(th.Entries) {
		if e.Kind == entryNote {
			if line := firstLine(e.Text); line != "" {
				line = cut(line, previewChars)
				return &line
			}
		}
	}
	return nil
}

func firstLine(text string) string {
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

func cut(text string, max int) string {
	if utf8.RuneCountInString(text) <= max {
		return text
	}
	return strings.TrimRight(string([]rune(text)[:max]), " \t") + "…"
}
