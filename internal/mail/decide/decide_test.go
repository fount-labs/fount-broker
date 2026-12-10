package decide

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Ported from Desktop's src-tauri/src/workers/verdict/tests.rs.

const worker = "ap.smithcpa@fountbox.com"

func newWorker(rs ...Owner) Worker { return Worker{Address: worker, Owners: rs} }

func checkJSON(t *testing.T, from string, to, cc []string, hash string, edit func(map[string]any)) json.RawMessage {
	t.Helper()
	domain := from[strings.LastIndex(from, "@")+1:]
	sig := map[string]any{"domain": domain, "selector": "s", "algorithm": "rsa-sha256", "key_bits": 2048, "result": "pass",
		"headers": []string{}, "body_length": false, "testing": false, "covers": true, "hash": hash, "aligned": true}
	c := map[string]any{
		"from":              map[string]any{"address": from, "domain": domain},
		"dkim":              []any{sig},
		"aligned":           true,
		"recipient_signed":  true,
		"date_skew_seconds": -30,
		"headers":           map[string]any{"to": to, "cc": cc, "subject": "Q3"},
	}
	if edit != nil {
		edit(c)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func received(id string, at int64, c json.RawMessage) Received {
	return Received{ID: id, Sequence: 1, ReceivedAt: at, BootAttested: true, EnvelopeSender: "dana@example.com", SenderCheck: c}
}

func verdictOf(w Worker, r Received) Decision {
	return Decide(w, r, "", FirstSigners([]Received{r}))
}

var dana = Owner{Address: "dana@example.com", DKIMDomain: "example.com"}

func TestAnOwnersSignedMailToTheWorkerIsARequest(t *testing.T) {
	r := received("a", 1, checkJSON(t, "Dana@example.com", []string{worker}, nil, "h1", nil))
	d := verdictOf(newWorker(dana), r)
	if d.Verdict != Request || d.SignatureHash != "h1" {
		t.Fatalf("%+v", d)
	}
}

func TestAWorkerWithNoOwnersDropsEverything(t *testing.T) {
	r := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", nil))
	if d := verdictOf(newWorker(), r); d.Verdict != Dropped {
		t.Fatalf("%+v", d)
	}
}

func TestCopiesAndBlindCopiesDontRun(t *testing.T) {
	w := newWorker(dana)
	cases := []struct {
		name string
		w    Worker
		r    Received
		want Verdict
	}{
		{"cc", w, received("a", 1, checkJSON(t, "dana@example.com", []string{"x@example.com"}, []string{worker}, "h1", nil)), Context},
		{"bcc", w, received("b", 1, checkJSON(t, "dana@example.com", []string{"x@example.com"}, nil, "h2", nil)), Dropped},
		{"no switch per owner", newWorker(Owner{Address: "dana@example.com", DKIMDomain: "example.com"}),
			received("c", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h3", nil)), Request},
		{"recorded elsewhere", newWorker(Owner{Address: "dana@example.com", DKIMDomain: "mail.example.net"}),
			received("c", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h3", nil)), Dropped},
	}
	for _, c := range cases {
		if d := verdictOf(c.w, c.r); d.Verdict != c.want {
			t.Errorf("%s: %+v, want %s", c.name, d, c.want)
		}
	}
}

func TestUnsignedStaleOrUnattestedMailNeedsConfirming(t *testing.T) {
	w := newWorker(dana)
	unsigned := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", func(c map[string]any) {
		c["dkim"], c["aligned"] = []any{}, false
	}))
	stale := received("b", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h2", func(c map[string]any) {
		c["date_skew_seconds"] = -(MaxDateAgeSecs + 1)
	}))
	ahead := received("d", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h4", func(c map[string]any) {
		c["date_skew_seconds"] = MaxDateAheadSecs + 1
	}))
	undated := received("e", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h5", func(c map[string]any) {
		delete(c, "date_skew_seconds")
	}))
	unattested := received("c", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h3", nil))
	unattested.BootAttested = false
	for name, r := range map[string]Received{"unsigned": unsigned, "stale": stale, "ahead": ahead, "undated": undated, "unattested": unattested} {
		if d := verdictOf(w, r); d.Verdict != Dropped {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestAutomaticMailBouncesAndReplaysAreIgnored(t *testing.T) {
	w := newWorker(dana)
	r := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", nil))
	auto := Decide(w, r, "Auto-Submitted: auto-replied", FirstSigners([]Received{r}))
	if auto.Verdict != Ignored || !strings.Contains(auto.Reason, "auto-replied") {
		t.Fatalf("auto: %+v", auto)
	}

	bounce := r
	bounce.EnvelopeSender = ""
	if d := verdictOf(w, bounce); d.Verdict != Ignored {
		t.Fatalf("bounce: %+v", d)
	}

	again := received("b", 2, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", nil))
	first := FirstSigners([]Received{again, r})
	if d := Decide(w, r, "", first); d.Verdict != Request {
		t.Fatalf("first: %+v", d)
	}
	if d := Decide(w, again, "", first); d.Verdict != Ignored {
		t.Fatalf("replay: %+v", d)
	}
}

func TestUncheckedMailIsDropped(t *testing.T) {
	w := newWorker(dana)
	r := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", nil))
	r.SenderCheckError = "timeout"
	if d := verdictOf(w, r); d.Verdict != Dropped {
		t.Fatalf("%+v", d)
	}
	r.SenderCheckError = ""
	r.Quarantined = true
	if d := verdictOf(w, r); d.Verdict != Dropped {
		t.Fatalf("%+v", d)
	}
	r.Quarantined = false
	r.SenderCheck = json.RawMessage(`{"date_skew_seconds":"soon"}`)
	if d := verdictOf(w, r); d.Verdict != Dropped {
		t.Fatalf("malformed: %+v", d)
	}
}

func TestAnOldRecordWithNoDomainUsesTheFromDomain(t *testing.T) {
	r := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", nil))
	if d := verdictOf(newWorker(Owner{Address: "dana@example.com"}), r); d.Verdict != Request {
		t.Fatalf("%+v", d)
	}
}

const gapps = "example-com.20230601.gappssmtp.com"

// signedByGapps is Dana's mail as Google Workspace without its own DKIM sends
// it: one passing signature, from the customer's gappssmtp domain, not aligned.
func signedByGapps(t *testing.T, id, hash string, to []string, edit func(sig map[string]any)) Received {
	return received(id, 1, checkJSON(t, "dana@example.com", to, nil, hash, func(c map[string]any) {
		sig := c["dkim"].([]any)[0].(map[string]any)
		sig["domain"], sig["aligned"] = gapps, false
		if edit != nil {
			edit(sig)
		}
		c["aligned"], c["recipient_signed"] = false, false
	}))
}

func TestARecordedNonAlignedSignerRuns(t *testing.T) {
	recorded := newWorker(Owner{Address: "dana@example.com", DKIMDomain: gapps})
	if d := verdictOf(recorded, signedByGapps(t, "a", "h1", []string{worker}, nil)); d.Verdict != Request || d.SignatureHash != "h1" {
		t.Fatalf("recorded: %+v", d)
	}
	if d := verdictOf(recorded, signedByGapps(t, "b", "h2", []string{"x@example.com"}, nil)); d.Verdict != Dropped {
		t.Fatalf("bcc: %+v", d)
	}
	notCovered := signedByGapps(t, "c", "h3", []string{worker}, func(s map[string]any) { s["covers"] = false })
	if d := verdictOf(recorded, notCovered); d.Verdict != Dropped {
		t.Fatalf("to not signed: %+v", d)
	}

	unrecorded := verdictOf(newWorker(dana), signedByGapps(t, "d", "h4", []string{worker}, nil))
	if unrecorded.Verdict != Dropped || unrecorded.Reason != "signed by "+gapps+", not example.com" {
		t.Fatalf("unrecorded: %+v", unrecorded)
	}
}

func TestATaggedWorkerAddressCounts(t *testing.T) {
	r := received("a", 1, checkJSON(t, "dana@example.com", []string{"AP+q3@smithcpa.fountbox.com"}, nil, "h1", nil))
	w := Worker{Address: "ap@smithcpa.fountbox.com", Owners: []Owner{dana}}
	if d := verdictOf(w, r); d.Verdict != Request {
		t.Fatalf("%+v", d)
	}
}

func TestOnlyAStrongCoveringSignatureCounts(t *testing.T) {
	w := newWorker(dana)
	for name, edit := range map[string]func(map[string]any){
		"short key":   func(s map[string]any) { s["key_bits"] = 512 },
		"sha1":        func(s map[string]any) { s["algorithm"] = "rsa-sha1" },
		"l=":          func(s map[string]any) { s["body_length"] = true },
		"testing key": func(s map[string]any) { s["testing"] = true },
		"not covers":  func(s map[string]any) { s["covers"] = false },
		"failed":      func(s map[string]any) { s["result"] = "fail" },
	} {
		r := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", func(c map[string]any) {
			edit(c["dkim"].([]any)[0].(map[string]any))
		}))
		if d := verdictOf(w, r); d.Verdict != Dropped {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestSignerDomainIsTheSignatureConfirmingRecords(t *testing.T) {
	if got := SignerDomain(signedByGapps(t, "a", "h1", []string{worker}, nil).SenderCheck); got != gapps {
		t.Fatalf("gapps: %q", got)
	}
	both := checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", func(c map[string]any) {
		c["dkim"] = []any{
			map[string]any{"domain": gapps, "algorithm": "rsa-sha256", "key_bits": 2048, "result": "pass", "covers": true, "hash": "g"},
			c["dkim"].([]any)[0],
		}
	})
	if got := SignerDomain(both); got != "example.com" {
		t.Fatalf("aligned first: %q", got)
	}
	none := checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", func(c map[string]any) { c["dkim"] = []any{} })
	if got := SignerDomain(none); got != "" {
		t.Fatalf("unsigned: %q", got)
	}
}

// loose is a check whose signature signs the sender's identity but leaves
// unsigned, so it neither Covers nor is Aligned (fount sender-rules.md).
func loose(t *testing.T, to, cc []string, hash string, skew int, messageID string, unsigned ...string) Received {
	return received("a", 1, checkJSON(t, "dana@example.com", to, cc, hash, func(c map[string]any) {
		sig := c["dkim"].([]any)[0].(map[string]any)
		sig["covers"], sig["aligned"], sig["identity"], sig["unsigned"] = false, false, true, unsigned
		c["aligned"], c["recipient_signed"], c["date_skew_seconds"] = false, false, skew
		c["headers"].(map[string]any)["message_id"] = messageID
	}))
}

const hour = 60 * 60

func TestMicrosoftShapedMail(t *testing.T) {
	w := newWorker(dana)
	toWorker := []string{worker}
	for _, c := range []struct {
		name string
		r    Received
		want Verdict
	}{
		{"within 6 hours", loose(t, toWorker, nil, "h1", -5*hour, "<m@example.com>", "to"), Request},
		{"at 7 hours", loose(t, toWorker, nil, "h1", -7*hour, "<m@example.com>", "to"), Dropped},
		{"an hour ahead", loose(t, toWorker, nil, "h1", hour, "<m@example.com>", "to"), Request},
		{"no Message-ID", loose(t, toWorker, nil, "h1", -60, "", "to"), Dropped},
		{"Message-ID unsigned", loose(t, toWorker, nil, "h1", -60, "<m@example.com>", "to", "message-id"), Dropped},
		{"only copied, Cc unsigned", loose(t, []string{"x@example.com"}, toWorker, "h1", -60, "<m@example.com>", "to", "cc"), Context},
		{"Bcc", loose(t, []string{"x@example.com"}, nil, "h1", -60, "<m@example.com>", "to"), Dropped},
	} {
		d := verdictOf(w, c.r)
		if d.Verdict != c.want {
			t.Errorf("%s: %+v, want %s", c.name, d, c.want)
		}
		if d.Verdict == Dropped && (d.Reason == "" || strings.Contains(d.Reason, "message-id")) {
			t.Errorf("%s: reason %q", c.name, d.Reason)
		}
	}
}

func TestAnUnsignedRecipientsSignatureSeenOnAnotherAgentIsDropped(t *testing.T) {
	w := newWorker(dana)
	w.SeenElsewhere = func(h string) bool { return h == "h1" }
	if d := verdictOf(w, loose(t, []string{worker}, nil, "h1", -60, "<m@example.com>", "to")); d.Verdict != Dropped || !strings.Contains(d.Reason, "another email agent") {
		t.Fatalf("unsigned recipient: %+v", d)
	}
	// A signed recipient names this agent: the same mail sent to two of
	// them runs on each.
	if d := verdictOf(w, received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", nil))); d.Verdict != Request {
		t.Fatalf("signed recipient: %+v", d)
	}
}

func TestProtonShapedMailRunsAndDropsItsUnsignedFields(t *testing.T) {
	d := verdictOf(newWorker(dana), loose(t, []string{worker}, nil, "h1", -40*hour, "<p@example.com>", "in-reply-to", "references", "content-type", "mime-version"))
	if d.Verdict != Request || !slices.Contains(d.Unsigned, "in-reply-to") || !slices.Contains(d.Unsigned, "references") {
		t.Fatalf("%+v", d)
	}
}

func TestACheckFromBeforeIdentityStaysStrict(t *testing.T) {
	r := received("a", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h1", func(c map[string]any) {
		sig := c["dkim"].([]any)[0].(map[string]any)
		sig["covers"], sig["aligned"], sig["unsigned"] = false, false, []string{"to"}
		c["headers"].(map[string]any)["message_id"] = "<m@example.com>"
	}))
	if d := verdictOf(newWorker(dana), r); d.Verdict != Dropped {
		t.Fatalf("%+v", d)
	}
	gmail := verdictOf(newWorker(dana), received("b", 1, checkJSON(t, "dana@example.com", []string{worker}, nil, "h2", nil)))
	if gmail.Verdict != Request || len(gmail.Unsigned) != 0 {
		t.Fatalf("fully signed: %+v", gmail)
	}
}

func TestUnsignedIsTheCountingSignatures(t *testing.T) {
	raw := loose(t, []string{worker}, nil, "h1", -60, "<m@example.com>", "to", "cc").SenderCheck
	if u, ok := Unsigned(raw, ""); !ok || !slices.Equal(u, []string{"to", "cc"}) {
		t.Fatalf("%v %v", u, ok)
	}
	if _, ok := Unsigned(raw, "example.net"); ok {
		t.Fatal("another domain")
	}
}
