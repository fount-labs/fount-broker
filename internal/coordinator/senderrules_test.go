package coordinator

import (
	"slices"
	"strings"
	"testing"

	"github.com/fount-labs/fount-broker/internal/mail"
)

// Sender rules (fount sender-rules.md): mail whose signature signs the
// sender's identity but not every field the old rule required.

// loosely is an edge check whose one signature signs the sender's identity
// (Identity) but leaves unsigned, so it doesn't Cover and isn't Aligned.
func loosely(skewSecs int, unsigned ...string) func(map[string]any) {
	return func(c map[string]any) {
		sig := c["dkim"].([]any)[0].(map[string]any)
		sig["covers"], sig["aligned"], sig["identity"], sig["unsigned"] = false, false, true, unsigned
		c["aligned"], c["recipient_signed"], c["date_skew_seconds"] = false, false, skewSecs
	}
}

// microsoft is Microsoft 365's shape: To unsigned, Message-ID signed.
func microsoft(skewSecs int) func(map[string]any) { return loosely(skewSecs, "to") }

const hour = 60 * 60

func TestMicrosoftMailRunsWithinSixHours(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, mb := r.worker()
	fresh := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", messageID: "<m1@example.com>", edit: microsoft(-5 * hour)})
	old := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", messageID: "<m2@example.com>", edit: microsoft(-7 * hour)})
	noID := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", edit: microsoft(-60)})
	idUnsigned := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", messageID: "<m3@example.com>", edit: loosely(-60, "to", "message-id")})
	beforeIdentity := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", messageID: "<m4@example.com>", edit: func(c map[string]any) {
		microsoft(-60)(c)
		delete(c["dkim"].([]any)[0].(map[string]any), "identity")
	}})
	gmail := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3", messageID: "<m5@example.com>", edit: func(c map[string]any) { c["date_skew_seconds"] = -40 * hour }})
	r.pass()
	l := r.ledger(w.ID)
	if a := l.Acted[fresh]; a.Outcome != outcomeJob {
		t.Fatalf("fresh: %+v", a)
	}
	if a := l.Acted[old]; a.Outcome != outcomeDropped || !strings.Contains(a.Reason, "6 hours") {
		t.Fatalf("7 hours old: %+v", a)
	}
	for name, id := range map[string]string{"no Message-ID": noID, "Message-ID unsigned": idUnsigned} {
		if a := l.Acted[id]; a.Outcome != outcomeDropped || !strings.Contains(a.Reason, "Message-ID") {
			t.Fatalf("%s: %+v", name, a)
		}
	}
	if a := l.Acted[beforeIdentity]; a.Outcome != outcomeDropped {
		t.Fatalf("a check from before identity: %+v", a)
	}
	if a := l.Acted[gmail]; a.Outcome != outcomeJob {
		t.Fatalf("fully signed, 40 hours: %+v", a)
	}
}

// A signature that doesn't sign the recipient can't be sent on to another
// email agent of the license: the second arrival is refused.
func TestMicrosoftMailReplayedToAnotherAgentIsDropped(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, mb := r.worker()
	w2, err := r.c.CreateWorker(w.Account, nil)
	if err != nil {
		t.Fatal(err)
	}
	mb2 := newMailbox(t, "ar@fountbox.com")
	r.edge.register(mb2)
	if err := r.c.SetMailbox(w2.ID, mb2); err != nil {
		t.Fatal(err)
	}
	first := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, messageID: "<m1@example.com>", sigHash: "same", edit: microsoft(-60)})
	r.pass()
	replay := r.edge.deliver(mb2, email{from: "dana@example.com", to: "ar@fountbox.com", messageID: "<m1@example.com>", sigHash: "same", edit: microsoft(-60)})
	r.pass()
	if a := r.ledger(w.ID).Acted[first]; a.Outcome != outcomeJob {
		t.Fatalf("first: %+v", a)
	}
	if a := r.ledger(w2.ID).Acted[replay]; a.Outcome != outcomeDropped || !strings.Contains(a.Reason, "another email agent") {
		t.Fatalf("replay on another agent: %+v", a)
	}
	if r.intake.ran(replay) {
		t.Fatal("the replay was read")
	}
	if len(r.c.state.LicenseSigners[licenseOf(r.c.state.Workers[w.ID])]) == 0 {
		t.Fatal("no license-wide record")
	}
}

// replyMessageID is a worker email's Message-ID carrying token.
func replyMessageID(token string) string {
	return "<fm." + strings.Repeat("0", 26) + "." + token + "@fountbox.com>"
}

// Proton signs neither In-Reply-To nor References: its reply runs, but on
// a new thread, never joined through them.
func TestProtonMailRunsButDoesntJoinAThreadThroughUnsignedHeaders(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, mb := r.worker()
	first := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Q3"})
	r.pass()
	th := onlyThread(t, r.threads(w.ID))
	waitJob(t, r.c, mailJobID(first))
	keys, _ := r.c.mailKeys(&mb)
	token, err := mail.MintReplyToken(keys, th.Handle)
	if err != nil {
		t.Fatal(err)
	}
	parent := replyMessageID(token)
	proton := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Re: Q3", messageID: "<p1@example.com>",
		inReplyTo: parent, references: parent, edit: loosely(-60, "in-reply-to", "references", "content-type", "mime-version")})
	r.pass()
	a := r.ledger(w.ID).Acted[proton]
	if a.Outcome != outcomeJob || a.Thread == th.ID || a.Verdict != "request" {
		t.Fatalf("proton reply: %+v", a)
	}
	nt, _ := r.c.thread(anyDevice, w.ID, a.Thread)
	if m := mailEntries(nt); len(m) != 1 || m[0].InReplyTo != "" || m[0].References != "" {
		t.Fatalf("its unsigned thread headers were kept: %+v", m)
	}

	signed := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Re: Q3", messageID: "<g1@example.com>", inReplyTo: parent, references: parent})
	r.pass()
	if a := r.ledger(w.ID).Acted[signed]; a.Thread != th.ID || a.Verdict != verdictThreadReply {
		t.Fatalf("a signed In-Reply-To joins the thread: %+v", a)
	}
}

// An unsigned Cc is no one's word: an added sender on it doesn't join the
// thread, so the reply goes only to the sender.
func TestAnUnsignedCcAddsNoParticipants(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, mb := r.worker()
	if res := r.setSenders(w.ID, "op_s", 0, "sam@example.com"); !res.OK {
		t.Fatalf("setSenders: %+v", res)
	}
	unsigned := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, cc: []string{"sam@example.com"}, subject: "A", messageID: "<c1@example.com>", edit: loosely(-60, "cc")})
	signed := r.edge.deliver(mb, email{from: "dana@example.com", to: testWorkerAddr, cc: []string{"sam@example.com"}, subject: "B"})
	r.pass()
	l := r.ledger(w.ID)
	for id, want := range map[string][]string{unsigned: {"dana@example.com"}, signed: {"dana@example.com", "sam@example.com"}} {
		a := l.Acted[id]
		th, err := r.c.thread(anyDevice, w.ID, a.Thread)
		if err != nil || a.Outcome != outcomeJob || !slices.Equal(th.Participants, want) {
			t.Fatalf("%+v: participants %v, want %v", a, th.Participants, want)
		}
	}
}
