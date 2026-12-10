// Package decide says what a received email may do (fount docs
// fount-mail-design.md §11, "Verdicts"; email-only-agents.md C4), from the
// edge's sender check and the worker's owners. The coordinator decides without
// parsing the email: every input here is the edge's signed check or state the
// coordinator already holds.
//
// Only an owner's signed mail does anything: it runs, or, when the worker was
// only copied, it is context. The edge refuses everyone else's (550), so what
// still arrives that isn't an owner's properly signed mail is dropped, with
// the reason logged, and nothing is kept of it.
package decide

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
)

// How far the signed Date may be behind the edge's received_at. Mail normally
// arrives within minutes, so two days allows for slow relays and still refuses
// old signed mail resent later.
const MaxDateAgeSecs = 2 * 24 * 60 * 60

// How far the signed Date may be ahead of it, for a sender's clock running fast.
const MaxDateAheadSecs = 60 * 60

// How far the signed Date may be behind received_at when the signature doesn't
// sign the To or Cc that names the worker (Microsoft 365 never signs To). The
// signed Message-ID and this short window, with the license-wide replay check,
// stand in for the signed recipient (fount sender-rules.md).
const MaxUnsignedRecipientAgeSecs = 6 * 60 * 60

type Verdict string

const (
	Request Verdict = "request"
	Context Verdict = "context"
	// Dropped is mail that isn't an owner's, or whose proof doesn't hold.
	Dropped Verdict = "dropped"
	Ignored Verdict = "ignored"
)

type Decision struct {
	Verdict Verdict
	// Reason is why, for the user. Empty for a request.
	Reason string
	// SignatureHash is the hash of the signature that counts, for the replay
	// check, or empty.
	SignatureHash string
	// Unsigned is what the signature that counts leaves unsigned, as the
	// edge names fields. Cc, reply-to, in-reply-to and references in it are
	// treated as absent: no Cc participants, no Reply-To, no threading.
	Unsigned []string
}

// Owner is someone whose mail starts the worker's work. DKIMDomain is the d=
// their mail must be signed by; empty means their From domain.
type Owner struct {
	Address    string
	DKIMDomain string
}

type Worker struct {
	Address string
	Owners  []Owner
	// SeenElsewhere reports whether a signature hash already arrived on
	// another worker of this worker's license. Mail whose recipient isn't
	// signed is refused then. Nil is never.
	SeenElsewhere func(hash string) bool
}

// Received is one message as the coordinator holds it.
type Received struct {
	ID             string
	Sequence       uint64
	ReceivedAt     int64
	BootAttested   bool
	Reused         bool
	Quarantined    bool
	EnvelopeSender string
	// SenderCheck is the edge's check; SenderCheckError says it couldn't be
	// had. Either way an unreadable check drops the message.
	SenderCheck      json.RawMessage
	SenderCheckError string
}

// check is the parts of the edge's check this reads.
type check struct {
	From struct {
		Address string `json:"address"`
		Domain  string `json:"domain"`
		Error   string `json:"error"`
	} `json:"from"`
	DKIM            []signature `json:"dkim"`
	DateSkewSeconds *int64      `json:"date_skew_seconds"`
	Headers         struct {
		To        []string `json:"to"`
		Cc        []string `json:"cc"`
		MessageID string   `json:"message_id"`
	} `json:"headers"`
}

type signature struct {
	Domain     string `json:"domain"`
	Algorithm  string `json:"algorithm"`
	Result     string `json:"result"`
	KeyBits    int    `json:"key_bits"`
	BodyLength bool   `json:"body_length"`
	Testing    bool   `json:"testing"`
	Covers     bool   `json:"covers"`
	// Identity is the edge's: strong, and every copy of From, Date and
	// Subject signed. A check from before the edge sent it reads false.
	Identity bool     `json:"identity"`
	Unsigned []string `json:"unsigned"`
	Hash     string   `json:"hash"`
	Aligned  bool     `json:"aligned"`
}

// usable is a signature a request may rest on: it passes, its algorithm and
// key are strong, it has no l= and no t=y key, and it signs the sender's
// identity. A signature that Covers signs it too, so a check from before
// Identity reads as strictly as it did.
func (s signature) usable() bool {
	strong := s.Algorithm == "ed25519-sha256" || s.Algorithm == "rsa-sha256" && s.KeyBits >= 1024
	return s.Result == "pass" && s.Hash != "" && strong && !s.BodyLength && !s.Testing && (s.Identity || s.Covers)
}

// signs is whether s signs every copy of field. A signature that Covers
// signs every field Unsigned names but message-id; Unsigned lists the rest.
func (s signature) signs(field string) bool {
	if field == "message-id" && !s.Identity {
		return false
	}
	return !slices.Contains(s.Unsigned, field)
}

func parse(raw json.RawMessage) (*check, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var c check
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, false
	}
	return &c, true
}

// signatureFrom is the usable signature whose d= is domain, or -1.
func signatureFrom(c *check, domain string) int {
	return slices.IndexFunc(c.DKIM, func(s signature) bool {
		return s.usable() && strings.EqualFold(s.Domain, domain)
	})
}

// signer is the signature that counts for the record: the aligned one, else
// the first usable one, or -1.
func signer(c *check) int {
	if i := signatureFrom(c, c.From.Domain); i >= 0 && c.From.Domain != "" {
		return i
	}
	return slices.IndexFunc(c.DKIM, signature.usable)
}

// SignerDomain is the lowercase d= of the signature that counts for the
// record (signer), or empty when no signature is usable.
func SignerDomain(raw json.RawMessage) string {
	c, ok := parse(raw)
	if !ok {
		return ""
	}
	if i := signer(c); i >= 0 {
		return strings.ToLower(c.DKIM[i].Domain)
	}
	return ""
}

// Unsigned is what the usable signature whose d= is domain, or the From
// domain when domain is empty, leaves unsigned (Decision.Unsigned), and
// false when there is none.
func Unsigned(raw json.RawMessage, domain string) ([]string, bool) {
	c, ok := parse(raw)
	if !ok {
		return nil, false
	}
	domain = cmp.Or(domain, c.From.Domain)
	if domain == "" {
		return nil, false
	}
	i := signatureFrom(c, domain)
	if i < 0 {
		return nil, false
	}
	return c.DKIM[i].Unsigned, true
}

// FirstSigners maps each usable signature's hash to the first message, by
// arrival, carrying it. A later message with the same signature is a replay:
// someone who received the requester's signed mail sent it again, or an SMTP
// retry delivered it twice (design §11, "Replay").
func FirstSigners(messages []Received) map[string]string {
	sorted := slices.Clone(messages)
	slices.SortStableFunc(sorted, func(a, b Received) int {
		return cmp.Or(cmp.Compare(a.ReceivedAt, b.ReceivedAt), cmp.Compare(a.Sequence, b.Sequence), cmp.Compare(a.ID, b.ID))
	})
	first := map[string]string{}
	for _, m := range sorted {
		c, ok := parse(m.SenderCheck)
		if !ok {
			continue
		}
		for _, s := range c.DKIM {
			if !s.usable() {
				continue
			}
			if _, seen := first[s.Hash]; !seen {
				first[s.Hash] = m.ID
			}
		}
	}
	return first
}

// listed is whether address is in list, a tag (local+tag@) included, as the
// edge routes it.
func listed(list []string, address string) bool {
	return slices.ContainsFunc(list, func(a string) bool { return strings.EqualFold(withoutTag(strings.TrimSpace(a)), address) })
}

func withoutTag(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return address
	}
	local, domain := address[:at], address[at:]
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	return local + domain
}

// Decide decides one message. automatic is intake's reason the email looks
// automatic, or empty, and firstSigners is FirstSigners over every message the
// worker has.
func Decide(w Worker, r Received, automatic string, firstSigners map[string]string) Decision {
	c, ok := parse(r.SenderCheck)
	if !ok || r.SenderCheckError != "" || r.Quarantined {
		return Decision{Verdict: Dropped, Reason: "Fount couldn't check the sender"}
	}
	if r.Reused {
		return Decision{Verdict: Dropped, Reason: "the edge reused this message's number"}
	}
	if strings.TrimSpace(r.EnvelopeSender) == "" {
		return Decision{Verdict: Ignored, Reason: "a bounce (no envelope sender)"}
	}
	if automatic != "" {
		return Decision{Verdict: Ignored, Reason: "sent automatically (" + automatic + ")"}
	}
	if c.From.Error != "" || c.From.Address == "" {
		return Decision{Verdict: Dropped, Reason: "it has no single sender address"}
	}
	oi := slices.IndexFunc(w.Owners, func(o Owner) bool { return strings.EqualFold(o.Address, c.From.Address) })
	if oi < 0 {
		return Decision{Verdict: Dropped, Reason: "not from an owner"}
	}
	want := w.Owners[oi].DKIMDomain
	if want == "" {
		want = c.From.Domain
	}
	si := signatureFrom(c, want)
	if si < 0 {
		if other := signer(c); other >= 0 {
			hash := c.DKIM[other].Hash
			if first, ok := firstSigners[hash]; ok && first != r.ID {
				return Decision{Verdict: Ignored, Reason: "a replay of an email already received", SignatureHash: hash}
			}
			return Decision{Verdict: Dropped, Reason: "signed by " + c.DKIM[other].Domain + ", not " + strings.ToLower(want), SignatureHash: hash}
		}
		return Decision{Verdict: Dropped, Reason: "no DKIM signature from " + strings.ToLower(want)}
	}
	sig := c.DKIM[si]
	with := func(v Verdict, reason string) Decision {
		return Decision{Verdict: v, Reason: reason, SignatureHash: sig.Hash, Unsigned: sig.Unsigned}
	}
	if first, ok := firstSigners[sig.Hash]; ok && first != r.ID {
		return with(Ignored, "a replay of an email already received")
	}
	if c.DateSkewSeconds == nil {
		return with(Dropped, "it has no single signed date")
	}
	skew := *c.DateSkewSeconds
	if skew < -MaxDateAgeSecs || skew > MaxDateAheadSecs {
		return with(Dropped, "its signed date is too far from when it arrived")
	}
	if !r.BootAttested {
		return with(Dropped, "the mail edge that received it wasn't attested")
	}
	inTo := listed(c.Headers.To, w.Address)
	inCc := listed(c.Headers.Cc, w.Address)
	if !inTo && !inCc {
		return with(Dropped, "the email agent's address isn't in its To or Cc (Bcc)")
	}
	// The verdict follows the field the address was found in: To runs, Cc
	// is context. A To or Cc the signature signs is enough; otherwise the
	// signed Message-ID, a fresh Date and a signature no other email agent
	// of the license has seen stand in for it.
	verdict, reason := Request, ""
	recipientSigned := inTo && sig.signs("to")
	if !inTo {
		verdict, reason = Context, "the email agent was only copied (Cc)"
		recipientSigned = sig.signs("cc")
	}
	if recipientSigned {
		return with(verdict, reason)
	}
	if !sig.signs("message-id") || strings.TrimSpace(c.Headers.MessageID) == "" {
		return with(Dropped, "the email agent's address isn't in a signed To or Cc, and its Message-ID isn't signed")
	}
	if skew < -MaxUnsignedRecipientAgeSecs {
		return with(Dropped, "its To or Cc isn't signed, and its signed date is more than 6 hours before it arrived")
	}
	if w.SeenElsewhere != nil && w.SeenElsewhere(sig.Hash) {
		return with(Dropped, "a replay of an email another email agent already received")
	}
	return with(verdict, reason)
}
