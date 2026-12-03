package coordinator

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fount-labs/fount-broker/internal/mail"
)

// Approval by email is gone (permissions.md §5, decided 2026-12-02): a held
// reply is approved in Fount only, and reviewers get a notice without its
// content (draftNotice). What stays here is what approval emails already sent
// still need: their records (approvalAsk), recognizing a reply to one so it
// starts no turn (oldApprovalReply), and approvalIDs, which keeps their
// Message-IDs out of a reply's References. approve is a device's approval.

const verdictApproval = "approval"

// approvalAsk is the approval email sent for one draft_rev.
type approvalAsk struct {
	DraftRev  int       `json:"draftRev"`
	Binding   string    `json:"binding"`
	To        string    `json:"to"`
	ExpiresAt time.Time `json:"expiresAt"`
	SendID    string    `json:"sendId"`
	// Since is the thread's revision before the email went: an email or
	// change of people on it after that refuses a reply to this one, as
	// NEW_MAIL_SINCE and PARTICIPANTS_CHANGED refuse a device's approval.
	// Zero, from before it was kept, is before everything.
	Since uint64 `json:"since,omitempty"`
	// Reply is the worker's reply settings' revision when the email went.
	Reply uint64 `json:"reply,omitempty"`
	// UsedBy is the edge id of the reply that used it.
	UsedBy string `json:"usedBy,omitempty"`
}

func (c *Coordinator) approvalToken(workerID, threadID, draftID string, a *approvalAsk) string {
	return c.derivedPart(approvalIDInfo, workerID, threadID, draftID, fmt.Sprint(a.DraftRev), a.Binding, a.To, fmt.Sprint(a.ExpiresAt.Unix()))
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

// asks are the approval emails out for d's draft_rev: the owner's, then the
// other reviewers'.
func (d *draftEntry) asks() []*approvalAsk {
	var out []*approvalAsk
	if d.Ask != nil {
		out = append(out, d.Ask)
	}
	for i := range d.Asks {
		out = append(out, &d.Asks[i])
	}
	return out
}

// approvalIDs are the random parts of the worker's Message-IDs a header
// value names, fm.<26>.<token>@<domain>.
func approvalIDs(value, domain string) []string {
	var out []string
	for rest := value; ; {
		_, after, ok := strings.Cut(rest, "<")
		if !ok {
			break
		}
		id, next, ok := strings.Cut(after, ">")
		if !ok {
			break
		}
		rest = next
		local, d, ok := cutLast(id, "@")
		parts := strings.Split(local, ".")
		if ok && strings.EqualFold(d, domain) && len(parts) == 3 && parts[0] == "fm" && len(parts[1]) == 26 {
			out = append(out, strings.ToLower(parts[1]))
		}
	}
	return out
}

// tokenIn says ids has token, comparing in constant time.
func tokenIn(ids []string, token string) bool {
	found := 0
	for _, id := range ids {
		found |= subtle.ConstantTimeCompare([]byte(id), []byte(token))
	}
	return found == 1
}

// askOnThread is an approval email out for one of th's drafts.
type askOnThread struct {
	e   *threadEntry
	ask *approvalAsk
}

// asksNamed are the approval emails out for th's drafts whose tokens ids
// has, oldest draft first.
func (c *Coordinator) asksNamed(th *threadRecord, ids []string) []askOnThread {
	var out []askOnThread
	for i := range th.Entries {
		e := &th.Entries[i]
		if e.Kind != entryDraft {
			continue
		}
		for _, a := range e.Draft.asks() {
			if tokenIn(ids, c.approvalToken(th.WorkerID, th.ID, e.ID, a)) {
				out = append(out, askOnThread{e, a})
			}
		}
	}
	return out
}

// oldApprovalReply says msg answers an approval email sent before approval
// by email was dropped, by naming one in its In-Reply-To or References. Such a
// reply starts no turn: the thread says to approve in Fount instead, at its
// next revision, which the caller finishes.
func (c *Coordinator) oldApprovalReply(th *threadRecord, mb *Mailbox, check *mail.EdgeCheck, now time.Time) (bool, error) {
	if check == nil {
		return false, nil
	}
	domain := domainOf(mb.Address)
	named := c.asksNamed(th, approvalIDs(check.Headers.InReplyTo+" "+check.Headers.References, domain))
	if len(named) == 0 {
		return false, nil
	}
	e := named[len(named)-1].e
	return true, th.event(th.Revision+1, now, "approval_refused", map[string]string{"draftId": e.ID, "reason": "approval by email is no longer available; approve in Fount"})
}

// approve moves a pending draft's record to sending with a, at rev.
func (c *Coordinator) approve(t *Tree, th *threadRecord, e *threadEntry, a approval, rev uint64, now time.Time) error {
	d := e.Draft
	r, err := loadSend(t, d.SendID)
	if errors.Is(err, ErrNotFound) {
		return refusal{code: CodeNotFound}
	}
	if err != nil {
		return err
	}
	if r.State != sendDraft {
		return refusal{code: CodeAlreadySent}
	}
	a.At, a.Hash = now, r.Hash
	a.AgentTextHash, a.SentTextHash = sha256Hex([]byte(d.AgentText)), sha256Hex([]byte(d.Text))
	r.Approval = &a
	if err := c.startSending(t, th.WorkerID, r, now); err != nil {
		return err
	}
	if err := writeSignoff(t, th, e, r, a); err != nil {
		return err
	}
	d.State, d.Approval, d.Send, e.Rev = draftSent, &a, r.view(), rev
	return writeReplyFolder(t, th, d, now)
}
