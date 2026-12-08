package coordinator

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/fount-labs/fount-broker/internal/mail"
)

// The send journal (decision 14; launch-plan H). Every email the coordinator
// sends is a record in the worker's tree, with its exact bytes beside it:
//
//	record/mail/sends/<id>.json  the record
//	record/mail/sends/<id>.eml   the bytes, built once when the record is made
//	record/mail/outbox.json      the records "sending", for the driver
//
// A record moves through these states, each written in a tree change:
//
//	draft ──agentSend──▶ sending ──▶ sent | partly_sent | failed | maybe_sent
//	failed (RECIPIENT_NOT_ALLOWED) ──▶ a new record, attempt+1, for the owners left (replyToOwners)
//	sending ──▶ skipped (a notice to someone the edge won't mail yet)
//
// "sending" is committed before anything is posted. The driver (runSends)
// then asks the edge what it knows of the Message-ID (POST /sent/query) before
// every post, so a crash after a post and before "sent" was written, or a
// restore, finds the send instead of making a second one: none or retryable
// posts the same bytes again; done records the edge's results; in_doubt (the
// edge stopped mid-send and won't send that ID again) is maybe_sent, which is
// never resent under that ID. Notices are records too,
// made "sending" at once: nothing a person approves, nothing a job wrote.

const (
	sendsDir   = prefixMailRecord + "sends/"
	outboxPath = prefixMailRecord + "outbox.json"

	sendKindReply  = "reply"
	sendKindNotice = "notice"
	// sendKindQuestion is a job's question emailed to its requester
	// (questionmail.go).
	sendKindQuestion = "question"
	// sendKindInvite is a team invite (teaminvite.go), posted on the edge's
	// coordinator route rather than /send.
	sendKindInvite = "invite"

	// A record's states. sent, partly_sent, maybe_sent and failed are
	// Desktop's SendState.
	sendDraft   = "draft"
	sendSending = "sending"
	sendSent    = "sent"
	sendPartly  = "partly_sent"
	sendMaybe   = "maybe_sent"
	sendFailed  = "failed"
	// sendSkipped is a notice the edge wouldn't post because its recipient
	// hasn't emailed the worker yet, so isn't proved to it ("not_proven").
	// Fount shows the notice anyway; nothing is wrong and nothing is retried.
	sendSkipped = "skipped"

	// A recipient's delivery, Desktop's DeliveryStatus.
	deliverySent     = "sent"
	deliveryRefused  = "refused"
	deliveryDeferred = "deferred"
	deliveryMaybe    = "maybe_sent"
	deliveryNotSent  = "not_sent"

	// notProvenDetail is a skipped notice's delivery detail.
	notProvenDetail = "hasn't emailed yet"

	// Why a try didn't settle a record, its Retry.
	retryQueryFailed  = "query_failed"
	retryQueryUnknown = "query_unknown"
	retryInProgress   = "in_progress"
	retryNoAnswer     = "post_no_answer"
	retryConflict     = "post_conflict"
	retryUnavailable  = "edge_unavailable"
	retryEdgeError    = "edge_error"
	retryDeferred     = "deferred"

	// maxSendTries bounds the posts of one record whose recipients the
	// recipient's server keeps deferring; after it they are deferred.
	maxSendTries = 6

	sendIDInfo   = "fount-coordinator/send-id/v1"
	sendSealInfo = "fount-coordinator/send-seal/v1"
)

// sendBackoff is how long a record waits after its tries'th failed attempt.
var sendBackoff = func(tries int) time.Duration {
	d := 30 * time.Second << min(tries, 5)
	return min(d, 10*time.Minute)
}

type sendRecord struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	ThreadID string `json:"threadId"`
	// A reply's draft and its revision, and which attempt at it this is: 1,
	// then one more for each new Message-ID it was built again under.
	DraftID   string `json:"draftId,omitempty"`
	DraftRev  int    `json:"draftRev,omitempty"`
	Attempt   int    `json:"attempt"`
	MessageID string `json:"messageId"`
	// Hash is the bytes' SHA-256, hex: what an approval binds and what the
	// edge reports back.
	Hash  string   `json:"hash"`
	To    []string `json:"to"`
	State string   `json:"state"`
	// Approval is who approved a reply; Seal is the coordinator's MAC over
	// the record's identity, hash and approval, which the driver checks
	// before it posts.
	Approval *approval `json:"approval,omitempty"`
	// Agent says the agent sent a reply without a person's approval
	// (draft.go agentSend).
	Agent    bool         `json:"agent,omitempty"`
	Seal     string       `json:"seal,omitempty"`
	Delivery []delivered  `json:"delivery,omitempty"`
	Error    *sendFailure `json:"error,omitempty"`
	Tries    int          `json:"tries"`
	NextAt   time.Time    `json:"nextAt,omitzero"`
	// Retry is why the last try didn't settle it (a retry* constant), so a
	// send that waits says what it waits on.
	Retry   string    `json:"retry,omitempty"`
	Created time.Time `json:"createdAt"`
	Updated time.Time `json:"updatedAt"`
	SentAt  time.Time `json:"sentAt,omitzero"`
}

// delivered is one recipient's outcome, Desktop's Delivered.
type delivered struct {
	Address string `json:"address"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

// sendFailure is why a send didn't fully go: a §6 code and its message.
type sendFailure struct {
	Code    OpCode `json:"code"`
	Message string `json:"message"`
}

// approval is a reply's approval: by whom, how, and of which bytes.
type approval struct {
	// By is the member's email, or the device id with no team.
	By     string    `json:"by"`
	Device string    `json:"device,omitempty"`
	Via    string    `json:"via"` // "app" or "email"
	At     time.Time `json:"at"`
	Hash   string    `json:"hash"`
	// AgentTextHash and SentTextHash are thread-operations.md §4.3's.
	AgentTextHash string `json:"agentTextHash"`
	SentTextHash  string `json:"sentTextHash"`
	// An email approval's aligned DKIM domain and the edge id of the reply
	// that approved.
	DKIM  string `json:"dkim,omitempty"`
	Email string `json:"email,omitempty"`
	// Member is the approver's team member id; Token the approving
	// device's signed approval, for an approval in the app before every
	// reply was the agent's.
	Member string `json:"member,omitempty"`
	// Resent is who asked for this attempt after an earlier one may have
	// arrived; the approval above is still the one that signed it.
	Resent *resend `json:"resent,omitempty"`
	Token  string  `json:"token,omitempty"`
}

func sendPath(id string) string  { return sendsDir + id + ".json" }
func sendBytes(id string) string { return sendsDir + id + ".eml" }

func loadSend(t *Tree, id string) (*sendRecord, error) {
	if checkID("send", id) != nil {
		return nil, ErrNotFound
	}
	var r sendRecord
	ok, err := readJSON(t, sendPath(id), &r)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	return &r, nil
}

func loadOutbox(t *Tree) ([]string, error) {
	var ids []string
	_, err := readJSON(t, outboxPath, &ids)
	return ids, err
}

// sendID is the record id for what parts name: derived, so making the same
// notice twice finds the first.
func (c *Coordinator) sendID(workerID string, parts ...string) string {
	return "snd_" + c.derivedPart(sendIDInfo, append([]string{workerID}, parts...)...)
}

func (c *Coordinator) sealOf(workerID string, r *sendRecord) string {
	parts := []string{workerID, r.ID, r.Kind, r.ThreadID, r.MessageID, r.Hash}
	if a := r.Approval; a != nil {
		parts = append(parts, a.By, a.Via, a.Hash)
	}
	if r.Agent {
		parts = append(parts, viaAgent)
	}
	return c.derivedPart(sendSealInfo, parts...)
}

// stageSend writes r and its bytes, and puts it in the outbox if it is
// sending. A record that is already there is left as it is: ok is false.
func (c *Coordinator) stageSend(t *Tree, workerID string, r *sendRecord, raw []byte) (bool, error) {
	if t.Has(sendPath(r.ID)) {
		return false, nil
	}
	r.Hash = sha256Hex(raw)
	if r.State == sendSending {
		r.Seal = c.sealOf(workerID, r)
	}
	if err := t.Write(sendBytes(r.ID), raw); err != nil {
		return false, err
	}
	if err := c.saveSend(t, r); err != nil {
		return false, err
	}
	if r.State == sendSending {
		c.sendSoon(workerID)
	}
	return true, nil
}

// sendSoon has the mail loop pass over workerID now, for the record just put
// in its outbox. Without it an email made outside a pass over the worker's
// mail, as a draft's notice or approval email is when its job ends, waited
// for whatever passed over the mailbox next: up to a sweep (10 min with the
// changes feed). The pass reads the outbox under the tree's lock, so it sees
// the record once its change is committed.
func (c *Coordinator) sendSoon(workerID string) {
	if c.mail != nil && c.mail.cfg.Send {
		c.mail.kick(workerID)
	}
}

// sendAfter has the mail loop pass over workerID once d has passed, when a
// record's next try is due. Without it the try waited for whatever passed
// over the mailbox next, up to a sweep. A restart drops the timer; the
// first pass after one is a sweep, which drives every outbox.
func (c *Coordinator) sendAfter(workerID string, d time.Duration) {
	if c.mail != nil && c.mail.cfg.Send {
		time.AfterFunc(d, func() { c.mail.kick(workerID) })
	}
}

// saveSend writes r and keeps the outbox to the records sending.
func (c *Coordinator) saveSend(t *Tree, r *sendRecord) error {
	if err := writeJSON(t, sendPath(r.ID), r); err != nil {
		return err
	}
	ids, err := loadOutbox(t)
	if err != nil {
		return err
	}
	has := slices.Contains(ids, r.ID)
	switch {
	case r.State == sendSending && !has:
		ids = append(ids, r.ID)
	case r.State != sendSending && has:
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == r.ID })
	default:
		return nil
	}
	return writeJSON(t, outboxPath, ids)
}

// startSending moves a record to sending, sealed, for the driver, and has
// the mail loop pass over the worker for it: an agent's own reply is sent
// from a job's end, which nothing else passes over.
func (c *Coordinator) startSending(t *Tree, workerID string, r *sendRecord, now time.Time) error {
	r.State, r.Tries, r.NextAt, r.Error, r.Delivery, r.Updated = sendSending, 0, time.Time{}, nil, nil, now
	r.Seal = c.sealOf(workerID, r)
	if err := c.saveSend(t, r); err != nil {
		return err
	}
	c.sendSoon(workerID)
	return nil
}

// sendOutcome is what one attempt found: a final state with its deliveries,
// or a time to try again.
type sendOutcome struct {
	state    string
	delivery []delivered
	failure  *sendFailure
	retry    time.Duration
	// why is a retry's reason, a retry* constant.
	why string
	// posted says a post reached the edge, so the record counts a try.
	posted bool
}

// runSends drives workerID's outbox: each record due is checked against the
// edge, posted if the edge hasn't it, and its outcome written. It runs from
// the mail pass, under the worker's mail lock, so one worker's sends run one
// at a time.
func (c *Coordinator) runSends(ctx context.Context, workerID string) error {
	sender := c.sender
	if sender == nil {
		return nil
	}
	type due struct {
		rec *sendRecord
		raw []byte
	}
	var list []due
	var keys *mail.Keys
	var address string
	now := time.Now().UTC()
	err := c.view(workerID, anyDevice, func(t *Tree) error {
		ids, err := loadOutbox(t)
		if err != nil || len(ids) == 0 {
			return err
		}
		mb, err := loadMailbox(t)
		if err != nil {
			return err
		}
		if keys, err = c.mailKeys(mb); err != nil {
			return err
		}
		address = mb.Address
		for _, id := range ids {
			r, err := loadSend(t, id)
			if err != nil {
				return err
			}
			if r.State != sendSending || r.NextAt.After(now) {
				continue
			}
			raw, err := t.Read(sendBytes(id))
			if err != nil {
				return err
			}
			list = append(list, due{r, raw})
		}
		return nil
	})
	if err != nil || len(list) == 0 {
		return err
	}
	var errs []error
	for _, d := range list {
		if ctx.Err() != nil {
			break
		}
		out := c.attemptSend(ctx, sender, keys, workerID, address, d.rec, d.raw)
		if err := c.recordOutcome(workerID, d.rec.ID, out); err != nil {
			errs = append(errs, fmt.Errorf("send %s: %w", d.rec.ID, err))
			continue
		}
		if out.state == "" {
			c.sendAfter(workerID, out.retry)
		}
	}
	return errors.Join(errs...)
}

// attemptSend is one try at r: the query, then a post if the edge hasn't
// the message or asks for it again.
func (c *Coordinator) attemptSend(ctx context.Context, sender MailSender, keys *mail.Keys, workerID, address string, r *sendRecord, raw []byte) sendOutcome {
	if sha256Hex(raw) != r.Hash || !hmac.Equal([]byte(r.Seal), []byte(c.sealOf(workerID, r))) {
		// The bytes or the approval aren't what was approved: never post.
		return sendOutcome{state: sendFailed, failure: failure(CodeBadMessage)}
	}
	q, err := sender.QuerySent(ctx, keys, r.MessageID)
	if err != nil {
		return sendOutcome{retry: sendBackoff(r.Tries), why: retryQueryFailed}
	}
	switch q.State {
	case sentDone:
		if !strings.EqualFold(q.SHA256, r.Hash) {
			return maybeSent(r)
		}
		return settleResults(r, q.Results, false)
	case sentInDoubt:
		return maybeSent(r)
	case sentInProgress:
		return sendOutcome{retry: 30 * time.Second, why: retryInProgress}
	case sentRetryable:
		if !strings.EqualFold(q.SHA256, r.Hash) {
			return maybeSent(r)
		}
	case sentNone:
	default:
		return sendOutcome{retry: sendBackoff(r.Tries), why: retryQueryUnknown}
	}
	// The last gate (email-only-agents.md C3): a reply, a question or a
	// notice about a thread posts only to the worker's owners as they are
	// now, and only those the edge has proved. One who isn't since it was
	// built fails it, and recordOutcome builds it again for the rest.
	if who := c.notOwners(workerID, address, r); len(who) > 0 {
		log.Printf("worker %s: send %s not posted: %d recipients are no longer owners", workerID, r.ID, len(who))
		return sendOutcome{state: sendFailed, failure: failure(CodeRecipientNotAllowed)}
	}
	post := sender.Send
	if r.Kind == sendKindInvite {
		post = sender.SendInvite
	}
	results, err := post(ctx, keys, raw)
	if err != nil {
		return refusedSend(err, r)
	}
	out := settleResults(r, results, true)
	out.posted = true
	return out
}

// settleResults turns the edge's results into a state. Recipients deferred
// are tried again until maxSendTries.
func settleResults(r *sendRecord, results []RecipientResult, posted bool) sendOutcome {
	byAddr := map[string]RecipientResult{}
	for _, res := range results {
		byAddr[strings.ToLower(res.Recipient)] = res
	}
	var out sendOutcome
	var sent, refusedN, deferred, unknown int
	for _, to := range r.To {
		res, ok := byAddr[to]
		d := delivered{Address: to, Detail: cut(res.Detail, 300)}
		switch {
		case !ok:
			d.Status = deliveryNotSent
			deferred++
		case res.Status == resultSent:
			d.Status = deliverySent
			sent++
		case res.Status == resultPermanent:
			d.Status = deliveryRefused
			refusedN++
		case res.Status == resultTemporary:
			d.Status = deliveryDeferred
			deferred++
		default:
			d.Status = deliveryMaybe
			unknown++
		}
		out.delivery = append(out.delivery, d)
	}
	tries := r.Tries
	if posted {
		tries++
	}
	switch {
	case unknown > 0:
		out.state, out.failure = sendMaybe, failure(CodeMaybeSent)
	case deferred > 0 && tries < maxSendTries:
		out.retry, out.why = sendBackoff(tries), retryDeferred
	case sent == len(r.To):
		out.state = sendSent
	case sent > 0:
		out.state, out.failure = sendPartly, failure(CodeSendFailed)
	default:
		out.state, out.failure = sendFailed, failure(CodeSendFailed)
	}
	return out
}

func maybeSent(r *sendRecord) sendOutcome {
	out := sendOutcome{state: sendMaybe, failure: failure(CodeMaybeSent)}
	for _, to := range r.To {
		out.delivery = append(out.delivery, delivered{Address: to, Status: deliveryMaybe})
	}
	return out
}

func failure(code OpCode) *sendFailure {
	return &sendFailure{Code: code, Message: opMessages[code]}
}

// refusedSend is a post that failed: a transport failure is tried again,
// after the query; each refusal the edge names becomes its §6 code.
func refusedSend(err error, r *sendRecord) sendOutcome {
	se := asSendError(err)
	if se == nil {
		// The post may or may not have reached the edge; the next try's
		// query says which.
		return sendOutcome{retry: sendBackoff(r.Tries), why: retryNoAnswer, posted: true}
	}
	final := func(code OpCode) sendOutcome {
		out := sendOutcome{state: sendFailed, failure: failure(code)}
		for _, to := range r.To {
			out.delivery = append(out.delivery, delivered{Address: to, Status: deliveryNotSent})
		}
		return out
	}
	switch se.Status {
	case 409:
		if se.Code == "send_in_doubt" {
			return maybeSent(r)
		}
		// A send of it in progress, or the ID taken by
		// other bytes. The next try's query tells them apart: a hash that
		// isn't ours is maybe_sent, and the ID is never posted again.
		return sendOutcome{retry: sendBackoff(r.Tries), why: retryConflict, posted: true}
	case 503:
		return sendOutcome{retry: sendBackoff(r.Tries), why: retryUnavailable}
	case 429:
		// A worker's invites for the day, or its sending limit.
		if se.Code == "invite_limit" {
			return final(CodeInviteLimit)
		}
		return final(CodeSendLimit)
	case 403:
		msg := strings.ToLower(se.Message)
		switch {
		case se.Code == "not_proven" && r.Kind == sendKindNotice:
			// The edge mails only owners who have sent it signed mail; a
			// requester or member who hasn't yet sees notices in Fount.
			out := sendOutcome{state: sendSkipped}
			for _, to := range r.To {
				out.delivery = append(out.delivery, delivered{Address: to, Status: deliveryNotSent, Detail: notProvenDetail})
			}
			return out
		case se.Code == "not_proven" || se.Code == "not_owner":
			// A reply or question goes only to someone who
			// emailed, so the edge has them proved: this shouldn't happen.
			return final(CodeRecipientNotAllowed)
		case strings.Contains(msg, "lapse"):
			return final(CodeMailLapsed)
		case strings.Contains(msg, "pause"):
			return final(CodeWorkerPaused)
		}
		return final(CodeRecipientNotAllowed)
	case 404:
		return final(CodeNoMailbox)
	case 501:
		return final(CodeSendingOff)
	case 400, 413:
		return final(CodeBadMessage)
	}
	if se.Status >= 500 {
		return sendOutcome{retry: sendBackoff(r.Tries), why: retryEdgeError, posted: true}
	}
	return final(CodeSendFailed)
}

// recordOutcome writes what an attempt found, if the record is still the
// one tried, and mirrors it onto a reply's draft. A refused recipient tells
// the owner (decision 10).
func (c *Coordinator) recordOutcome(workerID, id string, out sendOutcome) error {
	return c.change(workerID, anyDevice, func(t *Tree) error {
		r, err := loadSend(t, id)
		if err != nil {
			return err
		}
		if r.State != sendSending {
			return nil
		}
		now := time.Now().UTC()
		r.Updated = now
		if out.posted {
			r.Tries++
		}
		if out.state == "" {
			changed := r.Retry != out.why
			r.NextAt, r.Retry = now.Add(out.retry), out.why
			if out.delivery != nil {
				r.Delivery = out.delivery
			}
			if err := c.saveSend(t, r); err != nil {
				return err
			}
			// The thread shows why a reply waits, written again only when
			// the reason changes.
			if changed && r.Kind == sendKindReply {
				return c.mirrorSend(t, r, now)
			}
			return nil
		}
		r.State, r.Delivery, r.Error, r.NextAt = out.state, out.delivery, out.failure, time.Time{}
		if out.state == sendSent || out.state == sendPartly {
			r.SentAt = now
		}
		if err := c.saveSend(t, r); err != nil {
			return err
		}
		if r.Kind == sendKindReply {
			if err := c.mirrorSend(t, r, now); err != nil {
				return err
			}
		}
		if r.State == sendFailed && r.Error != nil && r.Error.Code == CodeRecipientNotAllowed {
			if r.Kind == sendKindReply {
				return c.replyToOwners(t, workerID, r, now)
			}
			return nil
		}
		bounced := slices.ContainsFunc(r.Delivery, func(d delivered) bool { return d.Status == deliveryRefused })
		if r.Kind != sendKindNotice && r.Kind != sendKindInvite && (bounced || r.State == sendMaybe || r.State == sendFailed) {
			return c.problemNotice(t, workerID, r.ThreadID, noticeBounced, r.ID, now)
		}
		return nil
	})
}

// notOwners are r's recipients who aren't owners of workerID, whose address
// is address, that it may email now (mailableOwners), when r is a reply, a
// question or a notice about a thread (a failed or stopped job, a bounce,
// an email not run): nobody else may get one. An account's own notices,
// which carry no thread, go to its admins.
func (c *Coordinator) notOwners(workerID, address string, r *sendRecord) []string {
	threadNotice := r.Kind == sendKindNotice && r.ThreadID != ""
	if r.Kind != sendKindReply && r.Kind != sendKindQuestion && !threadNotice {
		return nil
	}
	owners := c.mailableOwners(workerID, address)
	var out []string
	for _, to := range r.To {
		if !isOwner(owners, to) {
			out = append(out, to)
		}
	}
	return out
}

// replyToOwners builds the agent's reply r again, as a new attempt, for
// those of its recipients who are still owners, and sends it; with none
// left, or for a reply a person approved to whom it was, it stays failed.
func (c *Coordinator) replyToOwners(t *Tree, workerID string, r *sendRecord, now time.Time) error {
	th, err := loadThread(t, r.ThreadID)
	if errors.Is(err, ErrNoThread) {
		return nil
	}
	if err != nil {
		return err
	}
	e := th.entry(r.DraftID)
	if !r.Agent || e == nil || e.Draft == nil || e.Draft.SendID != r.ID {
		return nil
	}
	mb, err := loadMailbox(t)
	if err != nil {
		return err
	}
	// The same owners the last gate passes, or it would fail again.
	owners := c.mailableOwners(workerID, mb.Address)
	var to []string
	for _, a := range e.Draft.To {
		if isOwner(owners, a) {
			to = append(to, a)
		}
	}
	if len(to) == 0 {
		return nil
	}
	rs, err := loadReplySettings(t)
	if err != nil {
		return err
	}
	e.Draft.To = to
	if err := c.buildDraft(t, th, mb, rs, e.ID, e.Draft, r.Attempt+1, now); err != nil {
		return err
	}
	next, err := loadSend(t, e.Draft.SendID)
	if err != nil {
		return err
	}
	next.Agent = true
	if err := c.startSending(t, workerID, next, now); err != nil {
		return err
	}
	rev := th.Revision + 1
	e.Draft.Send, e.Rev = next.view(), rev
	if err := th.event(rev, now, "send_again", map[string]string{"sentId": r.ID, "was": "not_owner", "newSentId": next.ID}); err != nil {
		return err
	}
	th.finish(rev, now)
	return saveThread(t, th)
}

// mirrorSend shows a reply's send state on its draft entry.
func (c *Coordinator) mirrorSend(t *Tree, r *sendRecord, now time.Time) error {
	th, err := loadThread(t, r.ThreadID)
	if errors.Is(err, ErrNoThread) {
		return nil
	}
	if err != nil {
		return err
	}
	e := th.entry(r.DraftID)
	if e == nil || e.Draft == nil || e.Draft.SendID != r.ID {
		return nil
	}
	rev := th.Revision + 1
	e.Draft.Send, e.Rev = r.view(), rev
	if r.State != sendSending && r.State != sendSent {
		if err := th.event(rev, now, "send_"+r.State, map[string]string{"sentId": r.ID}); err != nil {
			return err
		}
	}
	th.finish(rev, now)
	return saveThread(t, th)
}

// sendView is a send's state as a draft shows it: Desktop's SendStatusView,
// with every recipient's delivery.
type sendView struct {
	SentID   string      `json:"sentId"`
	State    string      `json:"state"`
	Message  string      `json:"message,omitempty"`
	Code     OpCode      `json:"code,omitempty"`
	Missing  []delivered `json:"missing,omitempty"`
	Delivery []delivered `json:"delivery,omitempty"`
	// Retry and Tries are a send still sending's last retry reason and its
	// posts so far.
	Retry string `json:"retry,omitempty"`
	Tries int    `json:"tries,omitempty"`
}

func (r *sendRecord) view() *sendView {
	v := &sendView{SentID: r.ID, State: r.State, Delivery: r.Delivery}
	if r.State == sendSending {
		v.Retry, v.Tries = r.Retry, r.Tries
	}
	if r.Error != nil {
		v.Code, v.Message = r.Error.Code, r.Error.Message
	}
	for _, d := range r.Delivery {
		if d.Status != deliverySent {
			v.Missing = append(v.Missing, d)
		}
	}
	return v
}

// buildOut builds r's bytes: its Message-ID from parts and the thread's reply
// token, from the worker's address. It fills r.MessageID, r.To and r.Created.
func (c *Coordinator) buildOut(t *Tree, th *threadRecord, mb *Mailbox, r *sendRecord, parts []string, subject, inReplyTo string, refs []string, text string, files []outFile, now time.Time) ([]byte, error) {
	keys, err := c.mailKeys(mb)
	if err != nil {
		return nil, err
	}
	domain := domainOf(mb.Address)
	if th == nil {
		// An account notice belongs to no thread; its caller set its
		// Message-ID, and a reply to it is a new request.
		if r.MessageID == "" {
			return nil, errors.New("an email on no thread needs its Message-ID")
		}
	} else if r.MessageID == "" {
		handle, err := threadHandle(t, th)
		if err != nil {
			return nil, err
		}
		token, err := mail.MintReplyToken(keys, handle)
		if err != nil {
			return nil, err
		}
		r.MessageID = messageID(c.derivedPart(messageIDInfo, append([]string{th.WorkerID}, parts...)...), token, domain)
	}
	to, err := recipients(r.To, domain)
	if err != nil {
		return nil, err
	}
	r.To, r.Created, r.Updated = to, now, now
	return buildMessage(outgoing{
		From: mb.Address, To: to, Subject: subject, Date: now, MessageID: r.MessageID,
		InReplyTo: inReplyTo, References: refs, Text: text, Files: files, PlainOnly: r.Kind == sendKindInvite,
		// Every email on a thread answers an owner's: a reply, a question, a
		// failure or timeout notice.
		AutoReplied: th != nil,
	})
}

// resend is a member's choice to send an approved reply again under a new
// Message-ID, from the record From.
type resend struct {
	By     string    `json:"by"`
	Device string    `json:"device,omitempty"`
	At     time.Time `json:"at"`
	From   string    `json:"from"`
}
