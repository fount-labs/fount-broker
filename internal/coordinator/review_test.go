package coordinator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Only a draft reply puts a thread in review; an older turn's proposals
// don't. A reply that went is Idle.
func TestOnlyADraftIsReview(t *testing.T) {
	turn := threadEntry{Kind: entryTurn, JobID: "j_1", State: turnDone, Outputs: []string{"jobs/j_1/outbox/a.xlsx"}, Proposed: []string{"files/b.md"}}
	th := &threadRecord{Entries: []threadEntry{turn}}
	th.finish(1, time.Now())
	if th.Status != StatusIdle || th.review() != "" {
		t.Fatalf("no draft: %s %q", th.Status, th.review())
	}
	th.Entries = append(th.Entries, threadEntry{Kind: entryDraft, JobID: "j_1", Draft: &draftEntry{State: draftPending, Files: turn.Outputs}})
	th.finish(2, time.Now())
	if th.Status != StatusReview || th.review() != reviewReply || th.summary().Review != reviewReply || th.header().Review != reviewReply {
		t.Fatalf("with a draft: %s %q", th.Status, th.review())
	}
	th.Entries[1].Draft.State = draftSent
	th.finish(3, time.Now())
	if th.Status != StatusIdle || th.review() != "" {
		t.Fatalf("sent: %s %q", th.Status, th.review())
	}
	data, _ := json.Marshal(th.summary())
	if bytes.Contains(data, []byte(`"review"`)) {
		t.Fatalf("an idle summary says review: %s", data)
	}
}

// A thread started in Fount has no one to reply to, so no draft: its turn's
// outputs still ask a device that hasn't read it to look, until the latest
// finished turn has none.
func TestATurnsOutputsAreReviewWithoutAReply(t *testing.T) {
	c, r, w := newThreadCoordinator(t, `{"model":"m"}`)
	tid := startThread(t, c, w, "op_1", "Write the report").ThreadID
	r.release <- struct{}{}
	waitThread(t, c, w, tid, "the job ends", func(th *threadRecord) bool { return th.Status == StatusIdle })
	summary := func() ThreadSummary {
		list, err := c.threads(anyDevice, w.ID)
		if err != nil || len(list) != 1 {
			t.Fatalf("list: %v %+v", err, list)
		}
		return list[0]
	}
	if s := summary(); !s.Unread || s.Review != reviewOutputs {
		t.Fatalf("after the turn: %+v", s)
	}
	if res, err := c.applyMarkRead(anyDevice, w.ID, tid, opEnvelope{OpID: "op_read", ThreadID: tid, Kind: "markRead"}); err != nil || !res.OK {
		t.Fatalf("markRead: %+v %v", res, err)
	}
	if s := summary(); s.Unread || s.Review != "" {
		t.Fatalf("after reading: %+v", s)
	}

	err := c.change(w.ID, anyDevice, func(tr *Tree) error {
		th, err := loadThread(tr, tid)
		if err != nil {
			return err
		}
		if has, err := th.hasOutputs(tr); err != nil || !has {
			t.Errorf("the turn's outputs: %v %v", has, err)
		}
		th.Entries = append(th.Entries, threadEntry{Kind: entryTurn, JobID: "j_none", State: turnDone})
		if has, err := th.hasOutputs(tr); err != nil || has {
			t.Errorf("a later turn with none: %v %v", has, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRenderBodyListsOutputsAndTheLink(t *testing.T) {
	got := renderBody("See [[files/q3.pdf?page=4]].\n", nil,
		[]outputLine{{Name: "Q3 report v2.xlsx", Summary: "changed"}, {Name: "notes.md", Summary: "new"}, {Name: "guide.md", Summary: "unchanged"}}, "https://fount.sh/t#w_1/thr_2")
	want := "See [1].\n\nChanges\n- Q3 report v2.xlsx: changed\n- notes.md: new\n- guide.md: unchanged\n\n" +
		"Sources\n[1] q3.pdf, page 4\n\nOpen in Fount: https://fount.sh/t#w_1/thr_2\n"
	if got != want {
		t.Fatalf("body\n%q\nwant\n%q", got, want)
	}
	if got := renderBody("Here.", []string{"a.md"}, nil, ""); got != "Here.\n\nAttached\n- a.md\n" {
		t.Fatalf("a non-result body %q", got)
	}
	if got := renderBody("Done.", nil, nil, ""); got != "Done.\n" {
		t.Fatalf("bare body %q", got)
	}
}

func TestOutputLinesSayWhatEachFileIs(t *testing.T) {
	out := "jobs/j_1/outbox/"
	saved := "jobs/j_1/drafts/d_1/2/memo.md"
	d := &draftEntry{
		Files: []string{out + "report.xlsx", out + "guide.md", out + "new.md", saved},
		FileHashes: map[string]string{
			out + "report.xlsx": "h2", out + "guide.md": "g1", out + "new.md": "n1", saved: "m2",
		},
		Sources: map[string]outboxSource{
			out + "report.xlsx": {Path: "threads/1 Q3/01 x/report.xlsx", SHA256: "h1"},
			out + "guide.md":    {Path: "files/guide.md", SHA256: "g1", Same: true},
			out + "memo.md":     {Path: "files/memo.md", SHA256: "m1", Same: true},
		},
		Edits: []draftEdit{{DraftRev: 2, From: out + "memo.md", Path: saved}},
	}
	names := []string{"report v2.xlsx", "guide.md", "new.md", "memo.md"}
	got := d.outputLines(names)
	want := []outputLine{{"report v2.xlsx", "changed"}, {"guide.md", "unchanged"}, {"new.md", "new"}, {"memo.md", "changed"}}
	if !slices.Equal(got, want) {
		t.Fatalf("lines %v, want %v", got, want)
	}
	// What the job said changed replaces "changed" and "new", for a
	// member's save too; an unchanged file stays unchanged.
	d.Summaries = map[string]string{
		out + "report.xlsx": "Reconciled March.", out + "guide.md": "Tidied.", out + "new.md": "Listed the open items.", out + "memo.md": "Shortened it.",
	}
	got = d.outputLines(names)
	want = []outputLine{{"report v2.xlsx", "Reconciled March."}, {"guide.md", "unchanged"}, {"new.md", "Listed the open items."}, {"memo.md", "Shortened it."}}
	if !slices.Equal(got, want) {
		t.Fatalf("lines with summaries %v, want %v", got, want)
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

// A mail job's reply, sent by the agent, carries its outputs and says what
// each is: an edit of the email's message, a Context file it wrote, and an
// unchanged copy of a Context file. An unchanged copy of the thread's own
// file stays out. The thread is Idle, and asks a device that hasn't read it
// to look at the outputs.
func TestAnAgentsReplyListsItsOutputsUntilRead(t *testing.T) {
	r := newAgentSendRig(t)
	if err := r.c.PutFile(r.w.ID, "files/guide.md", []byte("how we close")); err != nil {
		t.Fatal(err)
	}
	r.runner.mu.Lock()
	r.runner.act = func(ws string) {
		msgs, _ := filepath.Glob(filepath.Join(ws, "threads", "*", "01 *", "message.md"))
		for _, m := range msgs {
			data, _ := os.ReadFile(m)
			os.WriteFile(filepath.Join(ws, "outbox", "message.md"), data, fileMode)
			os.WriteFile(filepath.Join(ws, "outbox", "message v2.md"), append(data, "noted\n"...), fileMode)
		}
		guide, _ := os.ReadFile(filepath.Join(ws, "files", "guide.md"))
		os.WriteFile(filepath.Join(ws, "outbox", "guide.md"), guide, fileMode)
		os.WriteFile(filepath.Join(ws, "files", "ledger.md"), []byte("ledger"), fileMode)
		os.MkdirAll(filepath.Join(ws, "scratch"), dirMode)
		os.WriteFile(filepath.Join(ws, "scratch", "outputs.json"), []byte(`{
			"files/ledger.md": "Started the Q3 ledger.\nIt has one line.",
			"outbox/message v2.md": "Added a note to the message.",
			"outbox/guide.md": "Nothing changed, said anyway."
		}`), fileMode)
	}
	r.runner.mu.Unlock()
	th, d := r.replied("Q3 close")
	if d.State != draftSent || !d.ByAgent {
		t.Fatalf("reply %+v", d)
	}
	job := mailJobIDOf(t, th)
	out := "jobs/" + job + "/outbox/"
	if want := []string{out + "guide.md", out + "ledger.md", out + "message v2.md"}; !slices.Equal(d.Files, want) {
		t.Fatalf("the reply's files %v, want %v", d.Files, want)
	}
	r.pass()
	raw := strings.ReplaceAll(string(r.send.raw[d.MessageID]), "=\r\n", "")
	link := "Open in Fount: https://fount.sh/t#" + r.w.ID + "/" + th.ID
	changes := "Changes\r\n- guide.md: unchanged\r\n- ledger.md: Started the Q3 ledger.\r\n- message v2.md: Added a note to the message."
	for _, want := range []string{changes, `filename="ledger.md"`, link} {
		if !strings.Contains(raw, want) {
			t.Errorf("the reply lacks %q:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, "outputs.json") {
		t.Errorf("the summaries went with the reply:\n%s", raw)
	}
	// The summaries stay with the outputs: on the turn's files, the draft's
	// and the sent email's.
	notes := map[string][]string{}
	for _, e := range th.display(0) {
		var files []attachmentView
		switch v := e.(type) {
		case turnView:
			files = v.Files
		case draftView:
			files = v.Files
		case mailOutView:
			files = v.Files
		default:
			continue
		}
		for _, f := range files {
			notes[f.Name] = append(notes[f.Name], f.Note)
		}
	}
	ledger := "Started the Q3 ledger."
	if got := notes["ledger.md"]; !slices.Equal(got, []string{ledger, ledger, ledger}) {
		t.Errorf("ledger.md's notes %q (all %v)", got, notes)
	}
	if got := notes["guide.md"]; !slices.Equal(got, []string{"", "", ""}) {
		t.Errorf("an unchanged copy has notes %q", got)
	}
	if strings.Contains(raw, "Attached\r\n") {
		t.Errorf("a result names its files twice:\n%s", raw)
	}
	if data, _ := r.c.ReadFile(r.w.ID, prefixRoot+"files/ledger.md"); data != nil {
		t.Errorf("the job wrote the worker's Files: %q", data)
	}

	summary := func() ThreadSummary {
		list, err := r.c.threads(anyDevice, r.w.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			if s.ID == th.ID {
				return s
			}
		}
		t.Fatalf("no thread %s", th.ID)
		return ThreadSummary{}
	}
	if s := summary(); s.Status != StatusIdle || !s.Unread || s.Review != reviewOutputs {
		t.Fatalf("after the reply: %+v", s)
	}
	if res, err := r.c.applyMarkRead(anyDevice, r.w.ID, th.ID, opEnvelope{OpID: "op_read", ThreadID: th.ID, Kind: "markRead"}); err != nil || !res.OK {
		t.Fatalf("markRead: %+v %v", res, err)
	}
	if s := summary(); s.Unread || s.Review != "" {
		t.Fatalf("after reading: %+v", s)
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
