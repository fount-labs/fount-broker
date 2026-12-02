package coordinator

import (
	"cmp"
	"strings"
	"time"
)

// A question on a worker on full is emailed to the requester it is for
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

// askQuestions decides, for each of th's open questions not yet decided,
// whether it is emailed or waits in Fount, at rev, and sends each that waits
// its notice. It reports whether th changed.
func (c *Coordinator) askQuestions(t *Tree, th *threadRecord, mb *Mailbox, rs *replySettings, s *MailSettings, rev uint64, now time.Time) (bool, error) {
	changed := false
	for i := range th.Entries {
		q := &th.Entries[i]
		if q.Kind != entryQuestion || q.State != questionOpen {
			continue
		}
		if q.Emailed == nil && !q.InFount {
			changed = true
			if answersByMail(th, rs, s, q.AskedOf) {
				if err := c.emailQuestion(t, th, mb, rs, q, rev, now); err != nil {
					return false, err
				}
			} else {
				q.InFount = true
			}
		}
		if q.Emailed != nil || len(th.Participants) == 0 {
			continue
		}
		if err := c.problemNotice(t, th.WorkerID, th.ID, noticeQuestion, q.ID, now); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// answersByMail says to's reply on th would answer a question there now: the
// worker is on full, running mail by itself and not paused, and to is a
// requester on th paired to run by itself with the domain that signs their
// mail.
func answersByMail(th *threadRecord, rs *replySettings, s *MailSettings, to string) bool {
	if to == "" || rs.Mode != modeFull || !s.AutoRun || s.Paused || !th.hasParticipant(to) {
		return false
	}
	req := s.requester(to)
	return req != nil && req.AutoRun && req.DKIMDomain != ""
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
		raw, err := c.buildOut(t, th, mb, r, parts, subject, inReplyTo, refs, questionText(q, rs.firm(mb)), nil, now)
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
// detail, how to answer, and the footer of an email no person reviewed.
func questionText(q *threadEntry, firm string) string {
	var b strings.Builder
	b.WriteString("The email agent working on your request has a question:\n\n")
	b.WriteString(strings.TrimSpace(q.Text) + "\n")
	if detail := strings.TrimSpace(q.Detail); detail != "" {
		b.WriteString("\n" + detail + "\n")
	}
	b.WriteString("\nReply to this email to answer. Your answer goes back to the email agent.\n\n" + footer(firm, false) + "\n")
	return b.String()
}
