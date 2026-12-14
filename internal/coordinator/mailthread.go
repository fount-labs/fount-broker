package coordinator

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/fount-labs/fount-broker/internal/mail"
)

// A received email on a thread is one entry, kind "mail": the edge's id for
// it, who the edge's check says sent it, what was decided, and its folder in
// the thread, where intake (C) put message.eml, message.md and its
// attachments. The coordinator parses no email. Mail from before owners
// were worked out may say it was held, waiting for someone; none is now
// (oldmail.go).
type mailEntry struct {
	EdgeID     string `json:"edgeId"`
	ReceivedAt int64  `json:"receivedAt"`
	Sender     string `json:"sender"`
	SenderName string `json:"senderName,omitempty"`
	// Signed is the aligned DKIM domain the edge found, or empty; CheckError
	// says the edge couldn't check the sender at all.
	Signed string `json:"signed,omitempty"`
	// Signer is the domain confirming this email as its sender's records
	// (decide.SignerDomain): Signed, else a usable signature's that isn't
	// aligned, such as a gappssmtp.com one. Empty when nothing usable
	// signed it, and on entries from before it was kept.
	Signer     string `json:"signer,omitempty"`
	CheckError bool   `json:"checkError,omitempty"`
	// Verdict and Reason are message-format.md §6.3's, as decide words them.
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	// Held is "held" while it waits for someone, then "run" or "added", or
	// "dropped" once held mail was dropped with owners (oldmail.go). Empty
	// for mail that ran by itself or needs nothing.
	Held string `json:"held,omitempty"`
	// Folder is the email's folder in the thread, "<nn> <date> <who>"
	// (names.go), named once when it is placed. While the email is held it
	// is kept in the record, not the worker root (mailFolderPath).
	Folder string `json:"folder"`
	// Instruction is the turn's instruction intake made, kept for running
	// held mail later. Unread says intake couldn't read the email, and the
	// folder has only message.eml.
	Instruction string `json:"instruction,omitempty"`
	Unread      bool   `json:"unread,omitempty"`
	// Intake is "pending" from when it was run until its job is queued, then
	// "queued" (mailintake.go). JobID is that job's.
	Intake string `json:"intake,omitempty"`
	JobID  string `json:"jobId,omitempty"`
	// The signed headers a reply to it needs, as the edge's check read them.
	MessageID  string `json:"messageId,omitempty"`
	InReplyTo  string `json:"inReplyTo,omitempty"`
	References string `json:"references,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// references is what a reply's References carries: the email's own, then
// its Message-ID.
func (m *mailEntry) references() []string {
	var refs []string
	for _, f := range strings.Fields(m.References) {
		if strings.HasPrefix(f, "<") && strings.HasSuffix(f, ">") {
			refs = append(refs, f)
		}
	}
	if m.MessageID != "" {
		refs = append(refs, m.MessageID)
	}
	return refs
}

const (
	heldWaiting = "held"
	heldAdded   = "added"
	heldDropped = "dropped"

	intakePending = "pending"
	intakeQueued  = "queued"

	// verdictThreadReply is a requester on the thread answering it with its
	// token (message-format.md §6.3), which gets a turn.
	verdictThreadReply = "thread_reply"

	maxSubjectChars = 200
)

func (th *threadRecord) intakePending() bool {
	return slices.ContainsFunc(th.Entries, func(e threadEntry) bool {
		return e.Kind == entryMail && e.Mail.Intake == intakePending
	})
}

func (th *threadRecord) holding() bool {
	return slices.ContainsFunc(th.Entries, func(e threadEntry) bool {
		return e.Kind == entryMail && e.Mail.Held == heldWaiting
	})
}

func (th *threadRecord) hasParticipant(address string) bool {
	return slices.ContainsFunc(th.Participants, func(p string) bool { return strings.EqualFold(p, address) })
}

func (th *threadRecord) entry(id string) *threadEntry {
	for i := range th.Entries {
		if th.Entries[i].ID == id {
			return &th.Entries[i]
		}
	}
	return nil
}

// mailOn is the mail entry for edgeID on th.
func (th *threadRecord) mailOn(edgeID string) *threadEntry {
	for i := range th.Entries {
		if e := &th.Entries[i]; e.Kind == entryMail && e.Mail.EdgeID == edgeID {
			return e
		}
	}
	return nil
}

// newMailThread is a thread an email starts. Its subject is the one the
// edge's check read from the signed headers, and its folder the worker's next
// thread number with it.
func newMailThread(t *Tree, workerID, subject string, now time.Time) (*threadRecord, error) {
	id, err := newID("thr")
	if err != nil {
		return nil, err
	}
	session, err := newID("ses")
	if err != nil {
		return nil, err
	}
	subject = strings.Join(strings.Fields(subject), " ")
	if subject == "" {
		subject = "(no subject)"
	}
	folder, err := newThreadFolder(t, subject)
	if err != nil {
		return nil, err
	}
	return &threadRecord{
		Schema: threadSchema, ID: id, WorkerID: workerID, Origin: "mail", SessionID: session,
		Subject: cut(subject, maxSubjectChars), Folder: folder, CreatedAt: now, Status: StatusIdle, Entries: []threadEntry{}, Jobs: []threadJob{},
	}, nil
}

// handles maps each reply-token handle to its thread.
type handles map[string]string

func loadHandles(t *Tree) (handles, error) {
	h := handles{}
	if _, err := readJSON(t, mailHandlesPath, &h); err != nil {
		return nil, err
	}
	return h, nil
}

// threadHandle gives th a reply-token handle if it has none, and stages the
// index. Sending (D) mints the token from it (mail.MintReplyToken).
func threadHandle(t *Tree, th *threadRecord) (string, error) {
	if th.Handle != "" {
		return th.Handle, nil
	}
	h, err := loadHandles(t)
	if err != nil {
		return "", err
	}
	for {
		var b [5]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		handle := hex.EncodeToString(b[:])
		if _, taken := h[handle]; taken {
			continue
		}
		h[handle], th.Handle = th.ID, handle
		return handle, writeJSON(t, mailHandlesPath, h)
	}
}

// messageThreads maps each received email's Message-ID, without its angle
// brackets and lowercased, to the thread it was placed on.
type messageThreads map[string]string

func messageKey(id string) string {
	return strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(id), "<>")))
}

// noteMessageID records that the email with Message-ID id is on thread. The
// first thread an ID was placed on keeps it.
func noteMessageID(t *Tree, id, thread string) error {
	key := messageKey(id)
	if key == "" {
		return nil
	}
	m := messageThreads{}
	if _, err := readJSON(t, mailMessagesPath, &m); err != nil {
		return err
	}
	if _, ok := m[key]; ok {
		return nil
	}
	m[key] = thread
	return writeJSON(t, mailMessagesPath, m)
}

// conversationThread is the thread of the nearest email the worker has that
// an email answers: its In-Reply-To, else the last of its References that
// one was placed on. It reads them signed or not, as reply tokens are read
// (mail.CheckReplyTokenHeaders). Nil when none is.
func conversationThread(t *Tree, inReplyTo, references string) (*threadRecord, error) {
	m := messageThreads{}
	if _, err := readJSON(t, mailMessagesPath, &m); err != nil || len(m) == 0 {
		return nil, err
	}
	ids := mail.MessageIDs(inReplyTo)
	refs := mail.MessageIDs(references)
	slices.Reverse(refs)
	for _, id := range append(ids, refs...) {
		thread, ok := m[messageKey(id)]
		if !ok {
			continue
		}
		th, err := loadThread(t, thread)
		if errors.Is(err, ErrNoThread) {
			continue
		}
		return th, err
	}
	return nil, nil
}

// The display form of a mail entry is Desktop's mail-in (view.rs), with an
// empty text until intake reads the message.

type namedAddress struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type senderCheckView struct {
	Kind   string `json:"kind"`
	Domain string `json:"domain,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type verdictView struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
}

type mailInView struct {
	entryHead
	From    namedAddress    `json:"from"`
	Text    string          `json:"text"`
	Check   senderCheckView `json:"check"`
	Verdict verdictView     `json:"verdict"`
	Held    bool            `json:"held,omitempty"`
	// HeldState is what became of held mail: "held", "run" or "added".
	HeldState string `json:"heldState,omitempty"`
	// Files is the email's folder in the worker's tree, ending in "/", for
	// reading its files with GET /workers/{id}/files/{path}: in the record
	// while it is held, in the worker root once it may run.
	Files string `json:"files"`
}

func mailIn(head entryHead, th *threadRecord, e threadEntry) mailInView {
	head.Kind = "mail-in"
	m := e.Mail
	v := mailInView{
		entryHead: head, From: namedAddress{Name: m.SenderName, Address: m.Sender},
		Held: m.Held == heldWaiting, HeldState: m.Held,
		Files: mailFolderPath(th, m.Folder),
	}
	switch {
	case m.CheckError:
		v.Check = senderCheckView{Kind: "unchecked", Reason: "Fount couldn't check the sender"}
	case m.Signed != "":
		v.Check = senderCheckView{Kind: "signed", Domain: m.Signed}
	default:
		v.Check = senderCheckView{Kind: "unsigned"}
	}
	switch m.Verdict {
	case "request", verdictThreadReply:
		v.Verdict = verdictView{Kind: "request"}
	case "context", verdictApproval:
		v.Verdict = verdictView{Kind: "context"}
	default:
		v.Verdict = verdictView{Kind: m.Verdict, Reason: m.Reason}
	}
	if m.Held == heldWaiting && v.Verdict.Kind == "request" {
		// A request that couldn't run by itself waits as held mail.
		v.Verdict = verdictView{Kind: "held", Reason: m.Reason}
	}
	return v
}

type participantView struct {
	Address string `json:"address"`
	Role    string `json:"role"`
}

func (th *threadRecord) participantViews() []any {
	out := []any{}
	for _, p := range th.Participants {
		out = append(out, participantView{Address: p, Role: "requester"})
	}
	return out
}
