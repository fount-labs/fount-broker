package coordinator

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// Drafts (launch-plan D). A job's final answer on a mail thread becomes a
// draft reply, by Desktop's rules (thread/home.rs draft_created): to the
// thread's participants who are still requesters, the turn's text, once per
// job; no recipient or no text is no draft. Its exact bytes are built then
// (decision 14) and kept in the send journal as a "draft" record, under a
// Message-ID derived from the draft id, its draft_rev and the attempt, with the
// footer (decision 13). Approving sends exactly those bytes.
//
// How finished work reaches people is one setting per worker (permissions.md
// §5, 2026-12-01): notify, where results stay in Fount, or full, by email,
// with signOff saying a reviewer approves each reply first. Every thread on
// the worker uses it. Notices (decision 8) follow it: under notify each
// reviewer hears what's waiting without content; under full they get the
// draft itself, which they can approve by replying (sendapproval.go). Under
// full without sign-off the agent sends it itself (agentSend), unless a
// check holds it for sign-off, with the reason on the draft.

const (
	entryDraft = "draft"

	draftPending   = "pending"
	draftSent      = "sent"
	draftDiscarded = "discarded"

	draftContentResult = "result"

	modeNotify = "notify"
	modeFull   = "full"

	replySettingsPath = prefixMailRecord + "reply.json"
	replySettingsV    = 2
)

// draftEntry is a draft reply on its thread entry, kind "draft".
type draftEntry struct {
	Content string `json:"content"`
	// QuestionID is the question a "question" draft forwards.
	QuestionID string   `json:"questionId,omitempty"`
	DraftRev   int      `json:"draftRev"`
	State      string   `json:"state"`
	To         []string `json:"to"`
	Subject    string   `json:"subject"`
	// AgentText is what the job wrote; Text is what the bytes carry, the
	// approver's edit if they made one.
	AgentText string `json:"agentText"`
	Text      string `json:"text"`
	// Files are the files the email carries, by path in the worker's tree:
	// its job's outbox (jobs/<job id>/outbox/) and members' saves of them
	// (draftfiles.go). FileHashes are each one's SHA-256, hex, which a signed
	// approval names. Sources are the files the job was given that an outbox
	// file's bytes equal, by its path: the version it sends.
	Files      []string                `json:"files,omitempty"`
	FileHashes map[string]string       `json:"fileHashes,omitempty"`
	Sources    map[string]outboxSource `json:"sources,omitempty"`
	// Folder is the reply's message folder in the thread once it's sent
	// (threadfiles.go), and SentFiles its files there, by tree path.
	Folder     string   `json:"folder,omitempty"`
	SentFiles  []string `json:"sentFiles,omitempty"`
	InReplyTo  string   `json:"inReplyTo,omitempty"`
	References []string `json:"references,omitempty"`
	// SendID is the journal record of the current bytes; MessageID and Hash
	// are its. Binding is the hash an email approval is bound to: the
	// recipients, the files and the bytes.
	SendID    string `json:"sendId"`
	MessageID string `json:"messageId"`
	Hash      string `json:"hash"`
	Binding   string `json:"binding"`
	// Approval is who approved it; Discarded who discarded it.
	Approval  *approval  `json:"approval,omitempty"`
	Discarded *decidedBy `json:"discarded,omitempty"`
	// Ask is the approval email the owner was sent for this draft_rev.
	Ask *approvalAsk `json:"ask,omitempty"`
	// Claim is who said they're reviewing it, until when (claim.go).
	Claim *draftClaim `json:"claim,omitempty"`
	// Edits are the members' saves of its files, each a draft_rev
	// (draftfiles.go); every version stays in the worker root.
	Edits []draftEdit `json:"edits,omitempty"`
	// Asks are the approval emails sent to reviewers other than the owner
	// on Full for this draft_rev, each with its own token (Ask is the
	// owner's).
	Asks []approvalAsk `json:"asks,omitempty"`
	// Send mirrors the journal record once it is sending.
	Send *sendView `json:"send,omitempty"`
	// SupersededBy is the newer draft made on the thread while this one
	// was pending: its approval emails no longer send it (2026-11-25
	// re-review, N6). It can still be approved in Fount.
	SupersededBy string `json:"supersededBy,omitempty"`
	// ByAgent says the agent sent it without a person's approval, on a
	// worker on full without sign-off. Held is why such a worker's draft
	// waits for sign-off instead (holdReason).
	ByAgent bool   `json:"byAgent,omitempty"`
	Held    string `json:"held,omitempty"`
}

type decidedBy struct {
	By  string    `json:"by"`
	At  time.Time `json:"at"`
	Via string    `json:"via"`
}

// replySettings are how the worker's finished work reaches people
// (permissions.md §5): Mode, notify or full, and for full SignOff; the
// owner's address, which notices go to first; and the firm's name for the
// footer. Revision is setReplyMode's base. Lowered is the revision at which
// they last let out less: approval emails asked before it no longer count.
// Disclosure is when and on which device email replies were last accepted.
type replySettings struct {
	V          int              `json:"v"`
	Mode       string           `json:"mode"`
	SignOff    bool             `json:"signOff"`
	Owner      string           `json:"owner,omitempty"`
	Firm       string           `json:"firm,omitempty"`
	Revision   uint64           `json:"revision"`
	Lowered    uint64           `json:"lowered,omitempty"`
	Disclosure *replyDisclosure `json:"disclosure,omitempty"`
}

type replyDisclosure struct {
	At     time.Time `json:"at"`
	Device string    `json:"device"`
}

func loadReplySettings(t *Tree) (*replySettings, error) {
	rs := &replySettings{}
	_, err := readJSON(t, replySettingsPath, rs)
	rs.normalize()
	return rs, err
}

// normalize reads settings from before v2, when a mode was per requester
// and per thread: full and full_owner were reviewed by email, so they are
// full with sign-off; off, unset and notify are notify. A worker whose mode
// was never chosen is on notify: nothing leaves with content until someone
// chooses.
func (rs *replySettings) normalize() {
	if rs.V < replySettingsV {
		full := rs.Mode == modeFull || rs.Mode == "full_owner"
		rs.V, rs.Mode, rs.SignOff = replySettingsV, modeNotify, false
		if full {
			rs.Mode, rs.SignOff = modeFull, true
		}
	}
	if rs.Mode != modeFull {
		rs.Mode, rs.SignOff = modeNotify, false
	}
}

// replyRank orders settings by what they let out without a person in Fount.
func replyRank(mode string, signOff bool) int {
	switch {
	case mode == modeFull && !signOff:
		return 3
	case mode == modeFull:
		return 2
	}
	return 1
}

func (rs *replySettings) rank() int {
	return replyRank(rs.Mode, rs.SignOff)
}

// set moves rs to mode and signOff at the next revision, or says why not.
// Letting out more needs the disclosure accepted on device, which is kept;
// letting out less marks the revision Lowered.
func (rs *replySettings) set(mode string, signOff, acceptDisclosure bool, device string, now time.Time) OpCode {
	if mode != modeFull {
		signOff = false
	}
	was, next := rs.rank(), replyRank(mode, signOff)
	if next > was && !acceptDisclosure {
		return CodeNeedsDisclosure
	}
	rs.V, rs.Mode, rs.SignOff = replySettingsV, mode, signOff
	rs.Revision++
	switch {
	case next > was:
		rs.Disclosure = &replyDisclosure{At: now, Device: device}
	case next < was:
		rs.Lowered = rs.Revision
	}
	return ""
}

func (rs *replySettings) firm(mb *Mailbox) string {
	return cmp.Or(rs.Firm, mb.Address)
}

func (th *threadRecord) pendingDraft() bool {
	return slices.ContainsFunc(th.Entries, func(e threadEntry) bool {
		return e.Kind == entryDraft && e.Draft.State == draftPending
	})
}

// supersede marks every draft pending on th before draft id as superseded
// by it, so a "yes" to one of their approval emails is refused, whatever
// becomes of id: sent from Fount, discarded or still waiting (2026-11-25
// re-review, N6). Their approval emails no longer send anything, which the
// vault counts.
func (th *threadRecord) supersede(t *Tree, id string) {
	for i := range th.Entries {
		e := &th.Entries[i]
		if e.ID == id {
			return
		}
		if e.Kind == entryDraft && e.Draft.State == draftPending && e.Draft.SupersededBy == "" {
			e.Draft.SupersededBy = id
			if e.Draft.Ask != nil || len(e.Draft.Asks) > 0 {
				t.countChange()
			}
		}
	}
}

// draftFor is the draft a job's turn made, or nil.
func (th *threadRecord) draftFor(jobID string) *threadEntry {
	for i := range th.Entries {
		if e := &th.Entries[i]; e.Kind == entryDraft && e.JobID == jobID {
			return e
		}
	}
	return nil
}

// newestMail is the newest received email on th from one of its
// participants, which a reply answers: not an approval of a draft, which
// answers an email only its reviewer got (broker review L10).
func (th *threadRecord) newestMail() *mailEntry {
	for _, e := range slices.Backward(th.Entries) {
		if e.Kind == entryMail && e.Mail != nil && e.Mail.Verdict != verdictApproval && th.hasParticipant(e.Mail.Sender) {
			return e.Mail
		}
	}
	return nil
}

// replyTo sets d's subject and threading to answer th's newest email, if
// any. Its References keep none of the worker's own Message-IDs but the
// replies sent on th: the rest are approval emails and notices, which only
// the owner and reviewers got, and whose IDs carry a live approval's token
// (broker review L10).
func (th *threadRecord) replyTo(d *draftEntry, domain string) {
	m := th.newestMail()
	if m == nil {
		return
	}
	sent := map[string]bool{}
	for _, e := range th.Entries {
		if e.Kind == entryDraft && e.Draft != nil && e.Draft.MessageID != "" && (e.Draft.State == draftSent || e.Draft.Approval != nil) {
			sent[strings.ToLower(e.Draft.MessageID)] = true
		}
	}
	d.Subject = replySubject(cmp.Or(m.Subject, th.Subject))
	d.InReplyTo, d.References = m.MessageID, nil
	for _, ref := range m.references() {
		if len(approvalIDs(ref, domain)) == 0 || sent[strings.ToLower(ref)] {
			d.References = append(d.References, ref)
		}
	}
}

// afterFollow is what the coordinator does once a thread is up to its jobs:
// keep its reply mode, make a draft of each turn that ended with an answer,
// and tell the owner of a failed job. It changes th at one new revision, or
// not at all.
func (c *Coordinator) afterFollow(t *Tree, th *threadRecord, now time.Time) (bool, error) {
	if len(th.Participants) == 0 && !slices.ContainsFunc(th.Jobs, func(j threadJob) bool { return j.State == JobFailed }) {
		return false, nil
	}
	mb, err := loadMailbox(t)
	if errors.Is(err, ErrNoMailbox) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rs, err := loadReplySettings(t)
	if err != nil {
		return false, err
	}
	s, err := loadMailSettings(t)
	if err != nil {
		return false, err
	}
	rev, changed := th.Revision+1, false
	for i := 0; i < len(th.Entries); i++ {
		e := th.Entries[i]
		if e.Kind != entryTurn || e.State != turnDone || strings.TrimSpace(e.Text) == "" || th.draftFor(e.JobID) != nil || th.asked(e.JobID) {
			continue
		}
		made, err := c.makeDraft(t, th, mb, rs, s, e, rev, now)
		if err != nil {
			return false, err
		}
		changed = changed || made
	}
	for _, j := range th.Jobs {
		if j.State == JobFailed {
			if err := c.problemNotice(t, th.WorkerID, th.ID, noticeJobFailed, j.ID, now); err != nil {
				return false, err
			}
		}
	}
	asked, err := c.askQuestions(t, th, mb, rs, s, rev, now)
	if err != nil {
		return false, err
	}
	changed = changed || asked
	if changed {
		th.finish(rev, now)
	}
	return changed, nil
}

func isRefusal(err error) bool {
	var r refusal
	return errors.As(err, &r)
}

// asked says a job's turn ended on a question, which isn't a reply, or that
// its answer couldn't be made a draft.
func (th *threadRecord) asked(jobID string) bool {
	return slices.ContainsFunc(th.Entries, func(e threadEntry) bool {
		return (e.Kind == entryQuestion && e.JobID == jobID) || (e.Kind == entryEvent && e.Code == "draft_failed" && e.Args["jobId"] == jobID)
	})
}

// makeDraft makes the draft of a turn's answer, and its notice.
func (c *Coordinator) makeDraft(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, s *MailSettings, turn threadEntry, rev uint64, now time.Time) (bool, error) {
	var to []string
	for _, p := range th.Participants {
		if s.requester(p) != nil {
			to = append(to, strings.ToLower(p))
		}
	}
	if len(to) == 0 {
		return false, nil
	}
	d := &draftEntry{
		Content: draftContentResult, DraftRev: 1, State: draftPending, To: to, Subject: replySubject(th.Subject),
		AgentText: strings.TrimSpace(turn.Text), Text: strings.TrimSpace(turn.Text),
	}
	th.replyTo(d, domainOf(mb.Address))
	if rs.Mode == modeFull && !rs.SignOff {
		d.Held = holdReason(t, th, s, turn.JobID, d.To)
		d.ByAgent = d.Held == ""
	}
	d.Files = slices.Clone(turn.Outputs)
	if len(d.Files) > 0 {
		sources := map[string]outboxSource{}
		if _, err := readJSON(t, outboxSourcesPath(turn.JobID), &sources); err != nil {
			return false, err
		}
		for _, p := range d.Files {
			if src, ok := sources[p]; ok {
				if d.Sources == nil {
					d.Sources = map[string]outboxSource{}
				}
				d.Sources[p] = src
			}
		}
	}
	id, err := th.push(rev, now, threadEntry{Kind: entryDraft, JobID: turn.JobID, Draft: d})
	if err != nil {
		return false, err
	}
	err = c.buildDraft(t, th, mb, rs, id, d, 1, now)
	if isRefusal(err) && len(d.Files) > 0 {
		// Files that can't go with it stay in the job's outbox, unattached.
		d.Files, d.Sources = nil, nil
		err = c.buildDraft(t, th, mb, rs, id, d, 1, now)
	}
	if isRefusal(err) || errors.Is(err, ErrInvalid) {
		// No email can be made of it: the turn's answer stays on the
		// thread, and the thread says why there's no draft.
		th.Entries, th.Seq = th.Entries[:len(th.Entries)-1], th.Seq-1
		return true, th.event(rev, now, "draft_failed", map[string]string{"jobId": turn.JobID})
	}
	if err != nil {
		return false, err
	}
	th.supersede(t, id)
	if d.ByAgent {
		return true, c.agentSend(t, th, th.entry(id), rev, now)
	}
	return true, c.draftNotice(t, th, mb, rs, id, d, now)
}

// Why a reply on a worker on full without sign-off waits for sign-off
// (permissions.md §5, "When a reply without sign-off is held").
const (
	// heldUnscoped: the job was given more than its thread and the
	// worker's Files, as a job that started before the setting was.
	heldUnscoped = "unscoped"
	// heldFromApp: the turn was asked for in Fount, so whoever asked
	// reviews it there.
	heldFromApp = "from_app"
	heldPaused  = "paused"
	// heldRecipient: a recipient isn't a requester whose mail runs by
	// itself, or the edge hasn't taken the requester list yet.
	heldRecipient = "recipient"
)

// holdReason is why jobID's reply to to can't go without sign-off, or "".
func holdReason(t *Tree, th *threadRecord, s *MailSettings, jobID string, to []string) string {
	switch {
	case !ranScoped(t, jobID):
		return heldUnscoped
	case th.requesterOf(jobID) == "":
		return heldFromApp
	case s.Paused:
		return heldPaused
	case s.RoutingUnsent:
		return heldRecipient
	}
	for _, a := range to {
		if req := s.requester(a); req == nil || !req.AutoRun {
			return heldRecipient
		}
	}
	return ""
}

// agentSend sends e's draft as the agent, with no person's approval: its
// bytes, built ByAgent, carry the footer saying no person reviewed it, and
// its record is marked as the agent's, which its seal binds.
func (c *Coordinator) agentSend(t *Tree, th *threadRecord, e *threadEntry, rev uint64, now time.Time) error {
	d := e.Draft
	r, err := loadSend(t, d.SendID)
	if err != nil {
		return err
	}
	if r.State != sendDraft {
		return nil
	}
	r.Agent = true
	if err := c.startSending(t, th.WorkerID, r, now); err != nil {
		return err
	}
	d.State, d.Send, e.Rev = draftSent, r.view(), rev
	return writeReplyFolder(t, th, d, now)
}

// buildDraft builds d's bytes at its draft_rev and attempt, and stages the
// journal record for them, "draft" until approved.
func (c *Coordinator) buildDraft(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, draftID string, d *draftEntry, attempt int, now time.Time) error {
	var files []outFile
	var names []string
	for _, p := range d.Files {
		data, err := t.Read(p)
		if errors.Is(err, ErrNotFound) {
			return refusal{code: CodeAttachmentMissing, detail: map[string]string{"path": p}}
		}
		if err != nil {
			return err
		}
		files = append(files, outFile{Name: path.Base(p), Data: data})
		names = append(names, path.Base(p))
	}
	d.FileHashes = nil
	if len(files) > 0 {
		d.FileHashes = map[string]string{}
		for i, p := range d.Files {
			d.FileHashes[p] = sha256Hex(files[i].Data)
		}
	}
	parts := []string{sendKindReply, draftID, fmt.Sprint(d.DraftRev), fmt.Sprint(attempt)}
	r := &sendRecord{
		ID: c.sendID(th.WorkerID, parts...), Kind: sendKindReply, ThreadID: th.ID, DraftID: draftID,
		DraftRev: d.DraftRev, Attempt: attempt, State: sendDraft, To: d.To,
	}
	text := renderBody(d.Text, names, footer(rs.firm(mb), !d.ByAgent))
	raw, err := c.buildOut(t, th, mb, r, parts, d.Subject, d.InReplyTo, d.References, text, files, now)
	if err != nil {
		return err
	}
	if _, err := c.stageSend(t, th.WorkerID, r, raw); err != nil {
		return err
	}
	d.To, d.SendID, d.MessageID, d.Hash = r.To, r.ID, r.MessageID, r.Hash
	d.Binding = binding(r.To, d.Files, files, r.Hash)
	return nil
}

// binding is the hash an email approval is bound to (m4 §3.3): the
// recipients, each file by name and content, and the bytes.
func binding(to, paths []string, files []outFile, hash string) string {
	var b strings.Builder
	for _, a := range slices.Sorted(slices.Values(to)) {
		b.WriteString("to " + a + "\n")
	}
	for i, f := range files {
		b.WriteString("file " + paths[i] + " " + sha256Hex(f.Data) + "\n")
	}
	b.WriteString("bytes " + hash + "\n")
	return sha256Hex([]byte(b.String()))
}

// The notices (decisions 8 and 10). Each is a journal record sent at once to
// every reviewer (reviewers.go), without content except the approval email
// to a reviewer on Full, with an id from what it is about and to whom, so
// each goes once.
const (
	noticeDraft     = "draft_ready"
	noticeQuestion  = "question_waiting"
	noticeJobFailed = "job_failed"
	noticeHeld      = "mail_held"
	noticeBounced   = "send_failed"
)

var noticeText = map[string][2]string{
	noticeDraft:     {"A draft reply is ready in %s", "A draft reply is waiting for review in %s. Nothing is sent until someone approves it in Fount."},
	noticeQuestion:  {"A question is waiting in %s", "A job in %s asked a question. It waits until someone answers it in Fount."},
	noticeJobFailed: {"A job failed in %s", "A job failed in %s. Nothing was sent."},
	noticeHeld:      {"An email is waiting in %s", "An email to %s is held until someone decides what to do with it."},
	noticeBounced:   {"An email from %s wasn't delivered", "An email from %s didn't reach everyone it was for."},
}

// problemNotice tells every reviewer about kind on a thread, once per ref.
// The owner's notice keeps the id it had before others got one. A worker
// with no owner still tells its members.
func (c *Coordinator) problemNotice(t *Tree, workerID, threadID, kind, ref string, now time.Time) error {
	rs, err := loadReplySettings(t)
	if err != nil {
		return err
	}
	mb, err := loadMailbox(t)
	if errors.Is(err, ErrNoMailbox) {
		return nil
	}
	if err != nil {
		return err
	}
	th, err := loadThread(t, threadID)
	if errors.Is(err, ErrNoThread) {
		return nil
	}
	if err != nil {
		return err
	}
	s, err := loadMailSettings(t)
	if err != nil {
		return err
	}
	for _, to := range c.reviewers(workerID, rs, s) {
		parts := []string{sendKindNotice, kind, ref}
		if !strings.EqualFold(to, rs.Owner) {
			parts = append(parts, to)
		}
		id := c.sendID(workerID, parts...)
		if t.Has(sendPath(id)) {
			continue
		}
		if err := c.sendNoticeTo(t, th, mb, rs, id, parts, kind, to, now); err != nil {
			return err
		}
	}
	return nil
}

func (c *Coordinator) sendNoticeTo(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, id string, parts []string, kind, to string, now time.Time) error {
	words, firm := noticeText[kind], rs.firm(mb)
	text := fmt.Sprintf(words[1], firm) + "\n\nOpen Fount to see it.\n\n" + footer(firm, false) + "\n"
	r := &sendRecord{ID: id, Kind: sendKindNotice, ThreadID: th.ID, Attempt: 1, State: sendSending, To: []string{to}}
	raw, err := c.buildOut(t, th, mb, r, parts, fmt.Sprintf(words[0], firm), "", nil, text, nil, now)
	if err != nil {
		return err
	}
	_, err = c.stageSend(t, th.WorkerID, r, raw)
	return err
}

// draftNotice tells every reviewer a draft is waiting (decision 27), each
// once per draft_rev: under full the approval email, under notify a notice
// without content. The reviewers are reviewers().
func (c *Coordinator) draftNotice(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, draftID string, d *draftEntry, now time.Time) error {
	s, err := loadMailSettings(t)
	if err != nil {
		return err
	}
	for _, to := range c.reviewers(th.WorkerID, rs, s) {
		parts := []string{sendKindNotice, noticeDraft, draftID, fmt.Sprint(d.DraftRev)}
		if to != rs.Owner {
			parts = append(parts, to)
		}
		id := c.sendID(th.WorkerID, parts...)
		if t.Has(sendPath(id)) {
			continue
		}
		if rs.Mode != modeFull {
			err = c.sendNoticeTo(t, th, mb, rs, id, parts, noticeDraft, to, now)
		} else {
			err = c.askApproval(t, th, mb, rs, id, draftID, d, to, s.requester(to) != nil, now)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The display form: Desktop's Draft, Approval and MailOut entries (view.rs).
// A decided draft shows as the draft, then its approval and the email, which
// share its seq and come after it.

type draftView struct {
	entryHead
	Content  string           `json:"content"`
	State    string           `json:"state"`
	DraftRev int              `json:"draftRev"`
	To       []string         `json:"to"`
	Subject  string           `json:"subject"`
	Text     string           `json:"text"`
	Files    []attachmentView `json:"files,omitempty"`
	JobID    string           `json:"jobId,omitempty"`
	// QuestionID is the question a forwarded question's draft asks.
	QuestionID string `json:"questionId,omitempty"`
	// Hash is the SHA-256 of the bytes approving sends, which approveDraft
	// may name; MessageID is theirs.
	Hash      string `json:"hash"`
	MessageID string `json:"messageId"`
	// FileHashes are each file's SHA-256 by its path in the worker root,
	// which a device's signed approval names (approvalsig.go); Claim is a
	// claim in force (claim.go).
	FileHashes map[string]string `json:"fileHashes,omitempty"`
	Claim      *draftClaim       `json:"claim,omitempty"`
	// Edits are the members' saves of its files (draftfiles.go), oldest
	// first.
	Edits []editView `json:"edits,omitempty"`
	// Held is why a draft on a worker on full without sign-off waits for
	// sign-off (holdReason).
	Held string `json:"held,omitempty"`
}

type approvalView struct {
	entryHead
	By      string `json:"by"`
	Via     string `json:"via"`
	DraftID string `json:"draftId"`
	Outcome string `json:"outcome"`
	// Member is the approving team member's id, on a team worker.
	Member string `json:"member,omitempty"`
}

type mailOutView struct {
	entryHead
	To     []string         `json:"to"`
	Text   string           `json:"text"`
	Files  []attachmentView `json:"files,omitempty"`
	SentID string           `json:"sentId,omitempty"`
	Send   *sendView        `json:"send,omitempty"`
	// Folder is the reply's message folder by tree path, ending in "/".
	Folder string `json:"folder,omitempty"`
}

func draftViews(head entryHead, th *threadRecord, e threadEntry) []DisplayEntry {
	d := e.Draft
	head.Kind = "draft"
	v := draftView{
		entryHead: head, Content: d.Content, State: d.State, DraftRev: d.DraftRev, To: d.To, Subject: d.Subject,
		Text: d.Text, JobID: e.JobID, QuestionID: d.QuestionID, Hash: d.Hash, MessageID: d.MessageID,
		FileHashes: d.FileHashes, Claim: d.Claim, Held: d.Held,
	}
	var files []attachmentView
	for _, p := range d.Files {
		a := attachmentView{Name: path.Base(p), Path: p}
		if src, ok := d.Sources[p]; ok {
			a.Source = src.Path
		}
		files = append(files, a)
	}
	v.Files = files
	sent := ""
	if d.Folder != "" {
		// The email as sent: its message folder, and its files there.
		sent = prefixRoot + th.rootThreadDir() + d.Folder + "/"
		files = nil
		for _, p := range d.SentFiles {
			files = append(files, attachmentView{Name: path.Base(p), Path: p})
		}
	}
	for _, ed := range d.Edits {
		v.Edits = append(v.Edits, editView{Path: ed.Path, Name: path.Base(ed.Path), DraftRev: ed.DraftRev, By: ed.By, Member: ed.Member, At: ed.At.UTC().Format(time.RFC3339)})
	}
	out := []DisplayEntry{v}
	switch {
	case d.ByAgent:
		a := head
		a.ID, a.Kind = e.ID+"-approval", "approval"
		out = append(out, approvalView{entryHead: a, By: "agent", Via: viaAgent, DraftID: e.ID, Outcome: "sent"})
		m := head
		m.ID, m.Kind = e.ID+"-sent", "mail-out"
		out = append(out, mailOutView{entryHead: m, To: d.To, Text: d.Text, Files: files, SentID: d.SendID, Send: d.Send, Folder: sent})
	case d.Approval != nil:
		a := head
		a.ID, a.Kind = e.ID+"-approval", "approval"
		out = append(out, approvalView{entryHead: a, By: d.Approval.By, Via: d.Approval.Via, DraftID: e.ID, Outcome: "sent", Member: d.Approval.Member})
		m := head
		m.ID, m.Kind = e.ID+"-sent", "mail-out"
		out = append(out, mailOutView{entryHead: m, To: d.To, Text: d.Text, Files: files, SentID: d.SendID, Send: d.Send, Folder: sent})
	case d.Discarded != nil:
		a := head
		a.ID, a.Kind = e.ID+"-approval", "approval"
		out = append(out, approvalView{entryHead: a, By: d.Discarded.By, Via: d.Discarded.Via, DraftID: e.ID, Outcome: "discarded"})
	}
	return out
}
