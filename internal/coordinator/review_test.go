package coordinator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A finished turn's undecided proposal keeps the thread in review, after any
// reply; a draft reply comes first.
func TestAPendingProposalIsReview(t *testing.T) {
	turn := threadEntry{Kind: entryTurn, JobID: "j_1", State: turnDone, Proposed: []string{"files/a.xlsx", "files/b.md"}}
	th := &threadRecord{Entries: []threadEntry{turn}}
	th.finish(1, time.Now())
	if th.Status != StatusReview || th.review() != reviewChanges || th.summary().Review != reviewChanges || th.header().Review != reviewChanges {
		t.Fatalf("status %s, review %q", th.Status, th.review())
	}
	data, _ := json.Marshal(th.summary())
	if !bytes.Contains(data, []byte(`"status":"review","review":"changes"`)) {
		t.Fatalf("summary %s", data)
	}

	th.Entries[0].Decided = map[string]string{"files/a.xlsx": proposalAccepted}
	th.finish(2, time.Now())
	if th.Status != StatusReview {
		t.Fatalf("one of two decided: %s", th.Status)
	}
	th.Entries = append(th.Entries, threadEntry{Kind: entryDraft, JobID: "j_1", Draft: &draftEntry{State: draftPending}})
	th.finish(3, time.Now())
	if th.Status != StatusReview || th.review() != reviewReply {
		t.Fatalf("with a draft: %s %q", th.Status, th.review())
	}
	th.Entries[1].Draft.State = draftSent
	th.Entries[0].Decided["files/b.md"] = proposalDiscarded
	th.finish(4, time.Now())
	if th.Status != StatusIdle || th.review() != "" {
		t.Fatalf("all decided: %s %q", th.Status, th.review())
	}
	data, _ = json.Marshal(th.summary())
	if bytes.Contains(data, []byte(`"review"`)) {
		t.Fatalf("an idle summary says review: %s", data)
	}

	// A live turn's proposals aren't anyone's to decide yet.
	live := &threadRecord{Entries: []threadEntry{{Kind: entryTurn, State: turnLive, Proposed: []string{"files/a.xlsx"}}}}
	if s := live.status(); s != StatusIdle {
		t.Fatalf("a live turn's proposal: %s", s)
	}
}

func TestRenderBodyListsChangesAndTheLink(t *testing.T) {
	got := renderBody("See [[files/q3.pdf?page=4]].\n", []string{"Q3 report v2.xlsx"},
		[]changedFile{{Name: "ledger.xlsx", Summary: "changed"}, {Name: "notes.md"}}, "https://fount.sh/t#w_1/thr_2")
	want := "See [1].\n\nAttached\n- Q3 report v2.xlsx\n\nChanges\n- ledger.xlsx: changed\n- notes.md\n\n" +
		"Sources\n[1] q3.pdf, page 4\n\nOpen in Fount: https://fount.sh/t#w_1/thr_2\n"
	if got != want {
		t.Fatalf("body\n%q\nwant\n%q", got, want)
	}
	if got := renderBody("Done.", nil, nil, ""); got != "Done.\n" {
		t.Fatalf("bare body %q", got)
	}
}

func TestOutputsAreVersionNamedOnTheirThread(t *testing.T) {
	sent := func(id string, files map[string]string) threadEntry {
		d := &draftEntry{State: draftSent, FileHashes: map[string]string{}}
		for p, h := range files {
			d.Files, d.FileHashes[p] = append(d.Files, p), h
		}
		return threadEntry{ID: id, Kind: entryDraft, Draft: d}
	}
	th := &threadRecord{Entries: []threadEntry{
		sent("d_1", map[string]string{"jobs/j_1/outbox/Q3 report.xlsx": "h1", "jobs/j_1/outbox/README": "r1"}),
		sent("d_2", map[string]string{"jobs/j_2/outbox/q3 REPORT.xlsx": "h2"}),
		{ID: "d_3", Kind: entryDraft, Draft: &draftEntry{State: draftDiscarded, Files: []string{"jobs/j_3/outbox/Q3 report.xlsx"}, FileHashes: map[string]string{"jobs/j_3/outbox/Q3 report.xlsx": "h3"}}},
		{ID: "d_4", Kind: entryDraft, Draft: &draftEntry{State: draftPending}},
		sent("d_5", map[string]string{"jobs/j_5/outbox/Q3 report.xlsx": "h5"}),
	}}
	for _, c := range []struct{ draft, name, hash, want string }{
		{"d_1", "Q3 report.xlsx", "h1", "Q3 report.xlsx"},
		{"d_2", "Q3 report.xlsx", "h2", "Q3 report v2.xlsx"},
		{"d_4", "Q3 report.xlsx", "h9", "Q3 report v3.xlsx"},
		{"d_4", "Q3 report.xlsx", "h1", "Q3 report.xlsx"},
		{"d_4", "Q3 report.xlsx", "h2", "Q3 report v2.xlsx"},
		{"d_4", "README", "r2", "README v2"},
		{"d_4", ".env", "e1", ".env"},
		{"d_4", "summary.md", "s1", "summary.md"},
	} {
		if got := th.versionName(c.draft, c.name, c.hash); got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.draft, c.name, c.hash, got, c.want)
		}
	}
}

// A mail job's reply, sent by the agent, carries its outputs by version, lists
// the changes it proposed without attaching them, and links the thread; the
// thread stays in review until each change is decided.
func TestAnAgentsReplyListsItsChangesAndLeavesThemInReview(t *testing.T) {
	r := newAgentSendRig(t)
	r.runner.mu.Lock()
	r.runner.act = func(ws string) {
		os.WriteFile(filepath.Join(ws, "outbox", "total.md"), []byte("total: 42"), fileMode)
		os.WriteFile(filepath.Join(ws, "files", "ledger.md"), []byte("ledger"), fileMode)
	}
	r.runner.mu.Unlock()
	th, d := r.replied("Q3 close")
	if d.State != draftSent || !d.ByAgent || len(d.Names) != 0 {
		t.Fatalf("reply %+v", d)
	}
	r.pass()
	raw := strings.ReplaceAll(string(r.send.raw[d.MessageID]), "=\r\n", "")
	link := "Open in Fount: https://fount.sh/t#" + r.w.ID + "/" + th.ID
	for _, want := range []string{"Attached\r\n- total.md", "Changes\r\n- ledger.md: new", link} {
		if !strings.Contains(raw, want) {
			t.Errorf("the reply lacks %q:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, `filename="ledger.md"`) {
		t.Errorf("a change was attached:\n%s", raw)
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if th.Status != StatusReview || th.summary().Review != reviewChanges {
		t.Fatalf("after the reply: %s %q", th.Status, th.summary().Review)
	}
	job := mailJobIDOf(t, th)
	args, _ := json.Marshal(proposalArgs{JobID: job, Path: "files/ledger.md"})
	res, err := r.c.applyThreadOp(anyDevice, r.w.ID, th.ID, opEnvelope{OpID: "op_discard", ThreadID: th.ID, BaseRevision: th.Revision, Kind: "discardProposal", Args: args})
	if err != nil || !res.OK {
		t.Fatalf("discard: %+v %v", res, err)
	}
	if th, _ = r.c.thread(anyDevice, r.w.ID, th.ID); th.Status != StatusIdle {
		t.Fatalf("after the discard: %s", th.Status)
	}
}

func TestOnlyTurnsAskedForInFountAreFromApp(t *testing.T) {
	c := &Coordinator{cfg: Config{JobConfig: json.RawMessage(`{"model":"m"}`)}}
	th := &threadRecord{ID: "thr_1", SessionID: "ses_1"}
	_, spec, err := c.noteJob(th, "Add the totals", false)
	if err != nil || !spec.FromApp {
		t.Fatalf("a note's job %+v %v", spec, err)
	}
	job, _ := spec.runnerJob()
	var file map[string]any
	if err := json.Unmarshal(job, &file); err != nil || file["fromApp"] != true {
		t.Fatalf("the runner's job file %s", job)
	}

	for asked, want := range map[string]bool{"": true, "dana@example.com": false} {
		q := &threadEntry{WaitID: "call_1", AskedOf: asked}
		_, spec, err := c.resumeJob(th, q, json.RawMessage(`{"answers":{}}`))
		if err != nil || spec.FromApp != want {
			t.Errorf("a resume of a question asked of %q: %+v %v", asked, spec, err)
		}
	}

	mail, err := IntakeSpec{Instruction: "Reconcile it."}.JobSpec(&threadRecord{ID: "thr_1", SessionID: "ses_1", Folder: "1 Q3"}, "01 e", json.RawMessage(`{}`))
	if err != nil || mail.FromApp {
		t.Fatalf("a mail job %+v %v", mail, err)
	}
	if job, _ := mail.runnerJob(); bytes.Contains(job, []byte("fromApp")) {
		t.Fatalf("a mail job's file names fromApp: %s", job)
	}

	body := `{"threadId":"thr_1","sessionId":"ses_1","instruction":"x","config":{},"fromApp":true}`
	if _, err := ParseJobSpec(strings.NewReader(body)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a client's fromApp: %v", err)
	}
}
