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

func TestRenderBodyListsOutputNamesAndNoLink(t *testing.T) {
	got := renderBody("See [[files/q3.pdf?page=4]].\n", []string{"Q3 report v2.xlsx", "notes.md"})
	want := "See [1].\n\nAttached\n- Q3 report v2.xlsx\n- notes.md\n\nSources\n[1] q3.pdf, page 4\n"
	if got != want {
		t.Fatalf("body\n%q\nwant\n%q", got, want)
	}
	if got := renderBody("Done.", nil); got != "Done.\n" {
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

// A mail job's reply, sent by the agent, carries its outputs and lists them
// by name alone: an edit of the email's message, a Context file it wrote, and
// an unchanged copy of a Context file. What a job writes to
// scratch/outputs.json is never read. An unchanged copy of the thread's own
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
	listed := "Attached\r\n- guide.md\r\n- ledger.md\r\n- message v2.md\r\n"
	for _, want := range []string{listed, `filename="ledger.md"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("the reply lacks %q:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, "Open in Fount") || strings.Contains(raw, "/t#") {
		t.Errorf("the reply links into Fount:\n%s", raw)
	}
	for _, unwanted := range []string{"outputs.json", "Started the Q3 ledger", "Added a note", "Changes", "unchanged"} {
		if strings.Contains(raw, unwanted) {
			t.Errorf("the reply has %q:\n%s", unwanted, raw)
		}
	}
	if err := r.c.view(r.w.ID, anyDevice, func(tr *Tree) error {
		if !tr.Has(out+"ledger.md") || tr.Has("jobs/"+job+"/summaries.json") {
			t.Error("the job's summaries were kept, or its outputs weren't")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(raw, "- ledger.md") != 1 {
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
