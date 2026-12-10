package coordinator

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Operations are how a client changes a thread (thread-operations.md §4, §5):
// an envelope naming the operation, the thread revision the user saw and an
// opId the client reuses for every retry of one action. The coordinator
// checks and applies each under the worker's tree lock, so a worker's
// operations and job changes are applied one at a time, in order. A refused
// operation changes nothing and answers with a §6 code; the actor is the
// channel's device, never a field of the body.
//
// A thread has one operation, markRead (threadread.go): its work is asked
// for and answered by email alone (email-only-agents.md C3). A worker's are
// its settings: setPaused (mailops.go), setReplyMode (draftops.go),
// setWebAccess, setModel (agentmodel.go) and setSenders (senders.go).

// ErrUnsupported is an operation this home doesn't apply yet.
var ErrUnsupported = errors.New("not supported by Fount Cloud yet")

const (
	// maxOpBody bounds an operation's body: a 64 KiB note, escaped.
	maxOpBody = 512 << 10
	// maxNoteText is Desktop's MAX_TEXT.
	maxNoteText = 64 << 10
)

// opEnvelope is a thread operation, §4.1: kind and args beside the opId,
// thread and base revision.
type opEnvelope struct {
	OpID         string          `json:"opId"`
	ThreadID     string          `json:"threadId"`
	BaseRevision uint64          `json:"baseRevision"`
	Kind         string          `json:"kind"`
	Args         json.RawMessage `json:"args"`
}

// workerOpEnvelope is a worker operation: no thread, and its base revision,
// where it has one, in its args.
type workerOpEnvelope struct {
	OpID string          `json:"opId"`
	Kind string          `json:"kind"`
	Args json.RawMessage `json:"args"`
}

// OpResult is §4.1's answer, Desktop's ops.rs OpResult. A refusal carries the
// thread's revision, which it didn't move.
type OpResult struct {
	OK       bool              `json:"ok"`
	Revision uint64            `json:"revision"`
	EntryIDs []string          `json:"entryIds,omitempty"`
	Code     OpCode            `json:"code,omitempty"`
	Message  string            `json:"message,omitempty"`
	Detail   map[string]string `json:"detail,omitempty"`
	// ThreadID is the thread a worker operation made or acted on.
	ThreadID string `json:"threadId,omitempty"`
}

// OpCode is a §6 refusal code.
type OpCode string

const (
	CodeNotFound    OpCode = "NOT_FOUND"
	CodeTextTooLong OpCode = "TEXT_TOO_LONG"
	CodeOpIDReused  OpCode = "OP_ID_REUSED"
	CodeNoModel     OpCode = "NO_MODEL"
)

// opMessages are §6's messages, as Desktop's Code::message words them.
var opMessages = map[OpCode]string{
	CodeNotFound:    "This thread is gone.",
	CodeTextTooLong: "That's too long to send. Attach it as a file instead.",
	CodeOpIDReused:  "Fount sent this action twice with different content. Try again.",
	CodeNoModel:     "Choose a model for this email agent's jobs first.",
}

func refused(rev uint64, code OpCode) OpResult {
	return OpResult{Revision: rev, Code: code, Message: opMessages[code]}
}

// refusal is an operation the coordinator turns down with a code.
type refusal struct {
	code   OpCode
	detail map[string]string
}

func (r refusal) Error() string { return string(r.code) }

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: the operation has no args", ErrInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: args: %v", ErrInvalid, err)
	}
	return nil
}

func argsHash(threadID, kind string, args any) string {
	data, _ := json.Marshal(struct {
		Thread string `json:"thread"`
		Kind   string `json:"kind"`
		Args   any    `json:"args"`
	}{threadID, kind, args})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// loggedOp is an applied client operation (§4.4). The log is in the worker's
// tree, under its DEK, so the opIds need no MAC.
type loggedOp struct {
	ArgsHash string    `json:"argsHash"`
	Revision uint64    `json:"revision"`
	Result   OpResult  `json:"result"`
	At       time.Time `json:"at"`
}

func loadOpLog(t *Tree, path string) (map[string]loggedOp, error) {
	ops := map[string]loggedOp{}
	data, err := t.Read(path)
	if errors.Is(err, ErrNotFound) {
		return ops, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &ops); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ops, nil
}

func saveOpLog(t *Tree, path string, ops map[string]loggedOp) error {
	data, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	return t.Write(path, data)
}

// retried is the answer to an opId already applied: its first result if the
// args match, else OP_ID_REUSED.
func retried(ops map[string]loggedOp, opID, hash string, rev uint64) (OpResult, bool) {
	logged, ok := ops[opID]
	switch {
	case !ok:
		return OpResult{}, false
	case logged.ArgsHash == hash:
		return logged.Result, true
	default:
		return refused(rev, CodeOpIDReused), true
	}
}

// effects are what an applied operation does once the thread is committed:
// jobs to cancel, then a job to queue.
type effects struct {
	cancel []string
	jobID  string
	spec   JobSpec
	// mail is set when the operation left its worker's mail owing something
	// (mailintake.go), for the mail loop to do now.
	mail bool
}

// applyThreadOp checks and applies a thread operation: markRead, the one
// there is.
func (c *Coordinator) applyThreadOp(device, workerID, threadID string, env opEnvelope) (OpResult, error) {
	if env.Kind == "markRead" {
		return c.applyMarkRead(device, workerID, threadID, env)
	}
	return OpResult{}, fmt.Errorf("%w: no thread operation %q", ErrInvalid, env.Kind)
}

// applyWorkerOp checks and applies a worker operation: one of its
// settings.
func (c *Coordinator) applyWorkerOp(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	switch {
	case isMailWorkerOp(env.Kind):
		return c.applyMailWorkerOp(device, workerID, env)
	case env.Kind == "setReplyMode":
		return c.applyReplyMode(device, workerID, env)
	case env.Kind == "setWebAccess":
		return c.applyWebAccess(device, workerID, env)
	case env.Kind == "setModel":
		return c.applyModel(device, workerID, env)
	case env.Kind == "setSenders":
		return c.applySenders(device, workerID, env)
	}
	return OpResult{}, fmt.Errorf("%w: no worker operation %q", ErrInvalid, env.Kind)
}

// threads is the worker's threads, newest first, each brought up to its jobs.
func (c *Coordinator) threads(device, workerID string) ([]ThreadSummary, error) {
	out := []ThreadSummary{}
	err := c.change(workerID, device, func(t *Tree) error {
		out = out[:0]
		for _, id := range threadIDs(t) {
			th, err := loadThread(t, id)
			if err != nil {
				return err
			}
			if _, err := c.follow(t, th); err != nil {
				return err
			}
			reads, err := loadReads(t, id)
			if err != nil {
				return err
			}
			s := th.summary()
			s.Unread = unread(reads, device, th)
			if s.Review == "" && s.Unread {
				has, err := th.hasOutputs(t)
				if err != nil {
					return err
				}
				if has {
					s.Review = reviewOutputs
				}
			}
			out = append(out, s)
		}
		return nil
	})
	slices.SortFunc(out, func(a, b ThreadSummary) int {
		return cmp.Or(cmp.Compare(b.UpdatedAt, a.UpdatedAt), strings.Compare(a.ID, b.ID))
	})
	return out, err
}

// thread is one thread, brought up to its jobs.
func (c *Coordinator) thread(device, workerID, threadID string) (*threadRecord, error) {
	var th *threadRecord
	err := c.change(workerID, device, func(t *Tree) (err error) {
		if th, err = loadThread(t, threadID); err != nil {
			return err
		}
		if _, err = c.follow(t, th); err != nil {
			return err
		}
		if err = th.withSources(t); err != nil {
			return err
		}
		return c.withReply(t, th)
	})
	return th, err
}
