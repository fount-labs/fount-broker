package coordinator

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// A question is emailed to the requester it is for
// (permissions.md §6), when their reply would answer it: answerByMail takes
// a reply carrying the thread's token, from a participant whose email runs by
// itself. Anywhere else it waits in Fount, and every reviewer gets the
// content-free question_waiting notice. Which of the two is decided once, the
// first time the coordinator follows the thread after the question opens, so
// a later change of setting or pause neither emails an old question nor
// drops one already emailed: an emailed question takes its answer by email
// for as long as it is open.

// questionEmail is a question emailed to its requester: the send it went as.
type questionEmail struct {
	To     string    `json:"to"`
	At     time.Time `json:"at"`
	SendID string    `json:"sendId"`
}

// requesterOf is the requester whose email started jobID's work: the sender
// of the email that queued it, or, for a job resuming a question, whoever
// that question was asked of. Empty for work started in the app.
func (th *threadRecord) requesterOf(jobID string) string {
	for _, e := range th.Entries {
		switch {
		case e.Kind == entryMail && e.Mail != nil && e.Mail.JobID == jobID:
			return strings.ToLower(strings.TrimSpace(e.Mail.Sender))
		case e.Kind == entryQuestion && e.Answer != nil && e.Answer.JobID == jobID:
			return e.AskedOf
		}
	}
	return ""
}

// askQuestions emails each of th's open questions not yet decided to the
// owner who asked, at rev, or closes it when they can't be mailed: no one
// else answers it. It reports whether th changed.
func (c *Coordinator) askQuestions(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, s *MailSettings, mailable []string, rev uint64, now time.Time) (bool, error) {
	changed := false
	for i := range th.Entries {
		q := &th.Entries[i]
		if q.Kind != entryQuestion || q.State != questionOpen {
			continue
		}
		if q.Emailed == nil && !q.InFount {
			changed = true
			switch {
			case q.Fetch != "":
				q.InFount = true
			case answersByMail(th, s, mailable, q.AskedOf):
				if err := c.emailQuestion(t, th, mb, rs, q, rev, now); err != nil {
					return false, err
				}
			default:
				q.State, q.Rev = questionClosed, rev
			}
		}
	}
	return changed, nil
}

// answersByMail says to's reply on th would answer a question there now: the
// worker isn't paused, and to is an owner on th it may mail.
func answersByMail(th *threadRecord, s *MailSettings, mailable []string, to string) bool {
	if to == "" || s.Paused || !th.hasParticipant(to) {
		return false
	}
	return isOwner(mailable, to)
}

// emailQuestion emails q to its requester, once, and marks it emailed at
// rev. It reads as the agent's: in the requester's conversation when they
// wrote on the thread, and with the thread's token in its Message-ID, so a
// reply comes back on th as an answer.
func (c *Coordinator) emailQuestion(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, q *threadEntry, rev uint64, now time.Time) error {
	parts := []string{sendKindQuestion, q.ID}
	id := c.sendID(th.WorkerID, parts...)
	if !t.Has(sendPath(id)) {
		subject, inReplyTo, refs := replySubject(th.Subject), "", []string(nil)
		if m := th.newestMailFrom(q.AskedOf); m != nil {
			subject, inReplyTo, refs = replySubject(cmp.Or(m.Subject, th.Subject)), m.MessageID, m.references()
		}
		r := &sendRecord{ID: id, Kind: sendKindQuestion, ThreadID: th.ID, Attempt: 1, State: sendSending, To: []string{q.AskedOf}}
		raw, err := c.buildOut(t, th, mb, r, parts, subject, inReplyTo, refs, questionText(q), nil, now)
		if err != nil {
			return err
		}
		if _, err := c.stageSend(t, th.WorkerID, r, raw); err != nil {
			return err
		}
	}
	q.Emailed, q.Rev = &questionEmail{To: q.AskedOf, At: now, SendID: id}, rev
	return nil
}

// questionText is a question email's body: the agent's question and its
// detail, and how to answer.
func questionText(q *threadEntry) string {
	var b strings.Builder
	b.WriteString("The email agent working on your request has a question:\n\n")
	b.WriteString(strings.TrimSpace(q.Text) + "\n")
	if detail := strings.TrimSpace(q.Detail); detail != "" {
		b.WriteString("\n" + detail + "\n")
	}
	b.WriteString("\nReply to this email to answer. Your answer goes back to the email agent.\n")
	return b.String()
}

// newestMailFrom is the newest email on th from address, signed by its
// domain, which an approval email to address answers, or nil. An unsigned
// one may be anyone's, whose Subject and References the approval email
// would otherwise carry.
func (th *threadRecord) newestMailFrom(address string) *mailEntry {
	for _, e := range slices.Backward(th.Entries) {
		if e.Kind == entryMail && e.Mail != nil && e.Mail.MessageID != "" && strings.EqualFold(strings.TrimSpace(e.Mail.Sender), address) &&
			e.Mail.Signed != "" && strings.EqualFold(e.Mail.Signed, domainOf(address)) {
			return e.Mail
		}
	}
	return nil
}
