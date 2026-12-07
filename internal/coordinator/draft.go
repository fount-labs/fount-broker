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
// How finished work reaches people (permissions.md §5, decision 12,
// 2026-12-02): the agent sends each draft itself (agentSend), unless a check
// holds it (holdReason), with the reason on the draft. A held draft is
// approved in Fount only; every reviewer hears it's waiting without its
// content (draftNotice).

const (
	entryDraft = "draft"

	draftPending   = "pending"
	draftSent      = "sent"
	draftDiscarded = "discarded"

	draftContentResult = "result"

	// modeNotify and modeFull are the reply modes old Desktops still send.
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
	// file is a copy of, edited or not, by its path (keepOutboxSources).
	// Summaries are what the job said changed in each outbox file, by its
	// path (keepOutputSummaries).
	Files      []string                `json:"files,omitempty"`
	FileHashes map[string]string       `json:"fileHashes,omitempty"`
	Sources    map[string]outboxSource `json:"sources,omitempty"`
	Summaries  map[string]string       `json:"summaries,omitempty"`
	// Names are the names the email carries files under where they aren't
	// their own, by path: a later version of a file sent before on the
	// thread, "Q3 report v2.xlsx" (versionName).
	Names map[string]string `json:"names,omitempty"`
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
	// for this draft_rev, each with its own token (Ask is the owner's),
	// before approval by email was dropped.
	Asks []approvalAsk `json:"asks,omitempty"`
	// Send mirrors the journal record once it is sending.
	Send *sendView `json:"send,omitempty"`
	// SupersededBy is the newer draft made on the thread while this one
	// was pending. It can still be approved in Fount.
	SupersededBy string `json:"supersededBy,omitempty"`
	// ByAgent says the agent sent it without a person's approval. Held is
	// why it waits for a reviewer instead (holdReason).
	ByAgent bool   `json:"byAgent,omitempty"`
	Held    string `json:"held,omitempty"`
}

type decidedBy struct {
	By  string    `json:"by"`
	At  time.Time `json:"at"`
	Via string    `json:"via"`
}

// replySettings are the worker's reply settings: the owner's address, which
// notices go to first, and the firm's name for the footer. Revision is
// setReplyMode's base. There is one way replies go (permissions.md decision
// 12): by email to whoever asked, so Mode is always full and SignOff false;
// both stay for old Desktops, which read them in thread headers. Disclosure
// is when and on which device email replies were last accepted, from before
// decision 12.
type replySettings struct {
	V          int              `json:"v"`
	Mode       string           `json:"mode"`
	SignOff    bool             `json:"signOff"`
	Owner      string           `json:"owner,omitempty"`
	Firm       string           `json:"firm,omitempty"`
	Revision   uint64           `json:"revision"`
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

// normalize reads any stored settings as the one way replies go: notify, and
// full with sign-off, are from before decision 12, and read as full.
func (rs *replySettings) normalize() {
	rs.V, rs.Mode, rs.SignOff = replySettingsV, modeFull, false
}

// validReplyMode says mode is one an old Desktop may still send to
// setReplyMode or mail setup, which takes it and ignores it.
func validReplyMode(mode string) bool {
	return mode == "" || mode == modeNotify || mode == modeFull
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
// keep its reply mode, make a draft of each turn a requester's email asked for
// that ended with an answer, and tell the owner of a failed job. A turn asked
// for in Fount drafts nothing: draftReply makes its email on request. It changes th at one new revision, or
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
		if !th.answered(e) || th.requesterOf(e.JobID) == "" || th.draftFor(e.JobID) != nil {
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

// answered says e is a turn that ended with an answer: not on a question,
// and not one whose answer couldn't be made a draft.
func (th *threadRecord) answered(e threadEntry) bool {
	return e.Kind == entryTurn && e.State == turnDone && strings.TrimSpace(e.Text) != "" && !th.asked(e.JobID)
}

// replyRecipients is who a reply on th goes to: its participants who are
// still owners.
func (th *threadRecord) replyRecipients(owners []string) []string {
	var to []string
	for _, p := range th.Participants {
		if isOwner(owners, p) {
			to = append(to, strings.ToLower(p))
		}
	}
	return to
}

// makeDraft makes the draft of a turn's answer, and its notice.
func (c *Coordinator) makeDraft(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, s *MailSettings, turn threadEntry, rev uint64, now time.Time) (bool, error) {
	to := th.replyRecipients(c.ownersOf(th.WorkerID, mb.Address))
	if len(to) == 0 {
		return false, nil
	}
	id, d, err := c.resultDraft(t, th, mb, rs, turn, to, holdReason(t, s, turn.JobID, to), rev, now)
	if isRefusal(err) || errors.Is(err, ErrInvalid) {
		// No email can be made of it: the turn's answer stays on the
		// thread, and the thread says why there's no draft.
		return true, th.event(rev, now, "draft_failed", map[string]string{"jobId": turn.JobID})
	}
	if err != nil {
		return false, err
	}
	if d.ByAgent {
		return true, c.agentSend(t, th, th.entry(id), rev, now)
	}
	return true, c.draftNotice(t, th, mb, rs, id, d, now)
}

// resultDraft puts the draft of a turn's answer to to on th at rev, with its
// job's outbox files and its bytes, held for held or, with none, the agent's
// to send. An unchanged copy of one of the thread's own files is left out:
// it's in the thread already. Files that can't go with it stay in the job's
// outbox, unattached.
// When no email can be made of it, it takes the entry off th again and
// returns the build's error.
func (c *Coordinator) resultDraft(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, turn threadEntry, to []string, held string, rev uint64, now time.Time) (string, *draftEntry, error) {
	d := &draftEntry{
		Content: draftContentResult, DraftRev: 1, State: draftPending, To: to, Subject: replySubject(th.Subject),
		AgentText: strings.TrimSpace(turn.Text), Text: strings.TrimSpace(turn.Text), Held: held, ByAgent: held == "",
	}
	th.replyTo(d, domainOf(mb.Address))
	if len(turn.Outputs) > 0 {
		sources := map[string]outboxSource{}
		if _, err := readJSON(t, outboxSourcesPath(turn.JobID), &sources); err != nil {
			return "", nil, err
		}
		for _, p := range turn.Outputs {
			src, ok := sources[p]
			if th.inThread(src) {
				continue
			}
			d.Files = append(d.Files, p)
			if ok {
				if d.Sources == nil {
					d.Sources = map[string]outboxSource{}
				}
				d.Sources[p] = src
			}
			if s, ok := turn.Summaries[p]; ok {
				if d.Summaries == nil {
					d.Summaries = map[string]string{}
				}
				d.Summaries[p] = s
			}
		}
	}
	id, err := th.push(rev, now, threadEntry{Kind: entryDraft, JobID: turn.JobID, Draft: d})
	if err != nil {
		return "", nil, err
	}
	err = c.buildDraft(t, th, mb, rs, id, d, 1, now)
	if isRefusal(err) && len(d.Files) > 0 {
		d.Files, d.Sources, d.Summaries = nil, nil, nil
		err = c.buildDraft(t, th, mb, rs, id, d, 1, now)
	}
	if isRefusal(err) || errors.Is(err, ErrInvalid) {
		th.Entries, th.Seq = th.Entries[:len(th.Entries)-1], th.Seq-1
		return "", nil, err
	}
	if err != nil {
		return "", nil, err
	}
	th.supersede(t, id)
	return id, d, nil
}

// Why a reply waits for a reviewer in Fount (permissions.md §5, "When a reply
// is held").
const (
	// heldUnscoped: the job was given more than its thread and the
	// worker's Files, as a job that started before the setting was.
	heldUnscoped = "unscoped"
	// heldFromApp: the turn was asked for in Fount and its reply drafted
	// there on request (draftReply), so whoever asked reviews it there.
	heldFromApp = "from_app"
	heldPaused  = "paused"
	// heldRecipient: a recipient isn't a requester whose mail runs by
	// itself, or the edge hasn't taken the requester list yet.
	heldRecipient = "recipient"
)

// holdReason is why the reply to to of jobID, a job a requester's email
// asked for, waits for a reviewer, or "".
func holdReason(t *Tree, s *MailSettings, jobID string, to []string) string {
	switch {
	case !ranScoped(t, jobID):
		return heldUnscoped
	case s.Paused:
		return heldPaused
	}
	return ""
}

// agentSend sends e's draft as the agent, with no person's approval: its
// record is marked as the agent's, which its seal binds.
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
	d.FileHashes, d.Names = nil, nil
	for _, p := range d.Files {
		data, err := t.Read(p)
		if errors.Is(err, ErrNotFound) {
			return refusal{code: CodeAttachmentMissing, detail: map[string]string{"path": p}}
		}
		if err != nil {
			return err
		}
		if d.FileHashes == nil {
			d.FileHashes = map[string]string{}
		}
		d.FileHashes[p] = sha256Hex(data)
		name := th.versionName(draftID, path.Base(p), d.FileHashes[p])
		if name != path.Base(p) {
			if d.Names == nil {
				d.Names = map[string]string{}
			}
			d.Names[p] = name
		}
		files = append(files, outFile{Name: name, Data: data})
		names = append(names, name)
	}
	// A result's files are named once, in its Changes list.
	attached, outputs := names, []outputLine(nil)
	if d.Content == draftContentResult {
		attached, outputs = nil, d.outputLines(names)
	}
	parts := []string{sendKindReply, draftID, fmt.Sprint(d.DraftRev), fmt.Sprint(attempt)}
	r := &sendRecord{
		ID: c.sendID(th.WorkerID, parts...), Kind: sendKindReply, ThreadID: th.ID, DraftID: draftID,
		DraftRev: d.DraftRev, Attempt: attempt, State: sendDraft, To: d.To,
	}
	text := renderBody(d.Text, attached, outputs, c.openLink(th))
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

// sentName is the name d's email carries the file at p under.
func (d *draftEntry) sentName(p string) string {
	return cmp.Or(d.Names[p], path.Base(p))
}

// versionName is the name a reply, draftID, sends a file named name with
// bytes hash under: name itself the first time, then "<stem> v<n><ext>",
// where n counts the different bytes sent under name on th before it.
// Bytes sent before keep their version's number.
func (th *threadRecord) versionName(draftID, name, hash string) string {
	var sent []string
	for _, e := range th.Entries {
		if e.ID == draftID {
			break
		}
		if e.Kind != entryDraft || e.Draft == nil || e.Draft.State != draftSent {
			continue
		}
		for _, p := range e.Draft.Files {
			if h := e.Draft.FileHashes[p]; strings.EqualFold(path.Base(p), name) && !slices.Contains(sent, h) {
				sent = append(sent, h)
			}
		}
	}
	n := slices.Index(sent, hash) + 1
	if n == 0 {
		n = len(sent) + 1
	}
	if n == 1 {
		return name
	}
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" {
		stem, ext = name, ""
	}
	return fmt.Sprintf("%s v%d%s", stem, n, ext)
}

// outputLines are d's files as its reply lists them, by the names in names:
// what the job said changed in each, or else changed from the file it is a
// copy of, or new. A Context file sent unchanged is unchanged whatever the
// job said. A member's save of a file is the file it replaced, changed.
func (d *draftEntry) outputLines(names []string) []outputLine {
	var out []outputLine
	for i, p := range d.Files {
		from := d.origin(p)
		summary := "new"
		if src, ok := d.Sources[from]; ok {
			summary = "changed"
			if d.FileHashes[p] == src.SHA256 {
				out = append(out, outputLine{Name: names[i], Summary: "unchanged"})
				continue
			}
		}
		out = append(out, outputLine{Name: names[i], Summary: cmp.Or(d.Summaries[from], summary)})
	}
	return out
}

// origin is the outbox file d's file p is, through members' saves of it.
func (d *draftEntry) origin(p string) string {
	for _, ed := range slices.Backward(d.Edits) {
		if ed.Path == p {
			p = ed.From
		}
	}
	return p
}

// openLink is a reply's "Open in Fount" link to th: ids only, in the
// fragment, which the page never sends to its server.
func (c *Coordinator) openLink(th *threadRecord) string {
	return c.cfg.OpenBase + "/t#" + th.WorkerID + "/" + th.ID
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
// every reviewer (reviewers.go), without content, with an id from what it is
// about and to whom, so each goes once.
const (
	noticeDraft     = "draft_ready"
	noticeQuestion  = "question_waiting"
	noticeJobFailed = "job_failed"
	noticeHeld      = "mail_held"
	noticeBounced   = "send_failed"
	// noticeUnread and noticeRestored tell an owner their email wasn't run
	// (notRunNotice).
	noticeUnread   = "mail_unread"
	noticeRestored = "mail_restored"
)

var noticeText = map[string][2]string{
	noticeDraft:     {"A reply is waiting for you in %s", "A reply in %s is waiting for review. Nothing is sent until someone approves it in Fount."},
	noticeQuestion:  {"A question is waiting in %s", "A job in %s asked a question. It waits until someone answers it in Fount."},
	noticeJobFailed: {"A job failed in %s", "A job failed in %s. Nothing was sent."},
	noticeHeld:      {"An email is waiting in %s", "An email to %s is held until someone decides what to do with it."},
	noticeBounced:   {"An email from %s wasn't delivered", "An email from %s didn't reach everyone it was for."},
	noticeUnread:    {"Your email to %s wasn't worked on", "%s couldn't read your email, so nothing was done with it. Please send it again."},
	noticeRestored:  {"Your email to %s wasn't worked on", "Fount was restored from a backup, and %s may have worked on your email before, so it wasn't run again. Send it again if nothing came of it."},
}

// notRunReason is what an owner's email that couldn't run says on its
// thread, by the notice it got.
var notRunReason = map[string]string{
	noticeUnread:   "Fount couldn't read this email",
	noticeRestored: restoredReason,
}

// notRunNotice tells the owner who sent e that it wasn't run, and why, once.
func (c *Coordinator) notRunNotice(t *Tree, th *threadRecord, mb *Mailbox, e *mailEntry, kind string, now time.Time) error {
	rs, err := loadReplySettings(t)
	if err != nil {
		return err
	}
	parts := []string{sendKindNotice, kind, e.EdgeID}
	id := c.sendID(th.WorkerID, parts...)
	if t.Has(sendPath(id)) {
		return nil
	}
	return c.sendNoticeTo(t, th, mb, rs, id, parts, kind, e.Sender, now)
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
	for _, to := range c.reviewers(workerID, mb) {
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
	text := fmt.Sprintf(words[1], firm) + "\n\nOpen Fount to see it.\n"
	r := &sendRecord{ID: id, Kind: sendKindNotice, ThreadID: th.ID, Attempt: 1, State: sendSending, To: []string{to}}
	raw, err := c.buildOut(t, th, mb, r, parts, fmt.Sprintf(words[0], firm), "", nil, text, nil, now)
	if err != nil {
		return err
	}
	_, err = c.stageSend(t, th.WorkerID, r, raw)
	return err
}

// draftNotice tells every reviewer a held draft is waiting (decision 27),
// each once per draft_rev, without its content: a held reply is approved in
// Fount only (permissions.md §5, decided 2026-12-02), so there's no approval
// email. The reviewers are reviewers().
func (c *Coordinator) draftNotice(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, draftID string, d *draftEntry, now time.Time) error {
	for _, to := range c.reviewers(th.WorkerID, mb) {
		parts := []string{sendKindNotice, noticeDraft, draftID, fmt.Sprint(d.DraftRev)}
		if to != rs.Owner {
			parts = append(parts, to)
		}
		id := c.sendID(th.WorkerID, parts...)
		if t.Has(sendPath(id)) {
			continue
		}
		if err := c.sendNoticeTo(t, th, mb, rs, id, parts, noticeDraft, to, now); err != nil {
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
	// Held is why a draft waits for a reviewer (holdReason).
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
		a := attachmentView{Name: d.sentName(p), Path: p, Note: d.Summaries[d.origin(p)]}
		if src, ok := d.Sources[p]; ok {
			a.Source = src.Path
		}
		files = append(files, a)
	}
	v.Files = files
	sent := ""
	if d.Folder != "" {
		// The email as sent: its message folder, and its files there, in
		// the order of d's.
		sent = prefixRoot + th.rootThreadDir() + d.Folder + "/"
		files = nil
		for i, p := range d.SentFiles {
			a := attachmentView{Name: path.Base(p), Path: p}
			if len(d.SentFiles) == len(d.Files) {
				a.Note = d.Summaries[d.origin(d.Files[i])]
			}
			files = append(files, a)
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
