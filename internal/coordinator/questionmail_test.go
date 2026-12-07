package coordinator

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// questionsTo is the Message-IDs of the question emails delivered to address.
func (f *fakeSendEdge) questionsTo(address string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, raw := range f.raw {
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil || !strings.Contains(m.Header.Get("To"), address) {
			continue
		}
		if body := decodedBody(f.t, m); strings.Contains(body, "has a question") {
			out = append(out, id)
		}
	}
	return out
}

// askedOnFull delivers a request from dana to r's worker, whose job asks
// "Which month?", and waits for the question.
func askedOnFull(t *testing.T, r *teamMailRig) *threadRecord {
	t.Helper()
	r.runner.events = eventsWith(goodSummary)
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Bank statements"})
	r.pass()
	waitJob(t, r.c, mailJobID(id))
	th := r.waitStatus(r.w.ID, onlyThread(t, r.threads(r.w.ID)).ID, StatusWaiting)
	r.pass()
	return th
}

func questionsOn(th *threadRecord) []threadEntry {
	var out []threadEntry
	for _, e := range th.Entries {
		if e.Kind == entryQuestion {
			out = append(out, e)
		}
	}
	return out
}

// A job's question is emailed to the requester who asked, once, with its
// content and the thread's token, and the reviewers get no notice of it.
// Only that requester's signed reply answers it and resumes the job; a
// question the resumed job asks goes to them too, even after an old Desktop
// sets notify.
func TestAQuestionIsEmailedToTheRequester(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.join()
	r.edge.coord.LimitNewOwners(0)
	r.pass()
	th := askedOnFull(t, r)
	r.pass()

	sent := r.send.questionsTo("dana@example.com")
	if len(sent) != 1 {
		t.Fatalf("question emails to dana: %v", sent)
	}
	m, err := mail.ReadMessage(bytes.NewReader(r.send.raw[sent[0]]))
	if err != nil {
		t.Fatal(err)
	}
	body := decodedBody(t, m)
	for _, want := range []string{"Which month?", "April: The statement's month", "Reply to this email to answer."} {
		if !strings.Contains(body, want) {
			t.Fatalf("the question email lacks %q:\n%s", want, body)
		}
	}
	if subject := m.Header.Get("Subject"); subject != "Re: Bank statements" {
		t.Fatalf("subject %q", subject)
	}
	for _, to := range []string{"dana@example.com", "maria@example.com"} {
		if got := r.send.sentTo(to, "A question is waiting"); len(got) != 0 {
			t.Fatalf("a question notice to %s on full: %v", to, got)
		}
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	q := questionsOn(th)[0]
	if q.AskedOf != "dana@example.com" || q.Emailed == nil || q.Emailed.SendID == "" || q.InFount {
		t.Fatalf("the question %+v", q)
	}
	if v := questionIn(entryHead{}, q); v.AskedOf != "dana@example.com" || !v.Emailed {
		t.Fatalf("the view %+v", v)
	}

	set := replyModeArgs{Mode: modeNotify, BaseRevision: r.replySettings().Revision}
	if res := r.workerOp(r.w.ID, "op_down", "setReplyMode", set); !res.OK {
		t.Fatalf("to notify: %+v", res)
	}
	reply := func(e email) string {
		e.from, e.to, e.subject, e.inReplyTo = cmpOrStr(e.from, "dana@example.com"), testWorkerAddr, "Re: Bank statements", sent[0]
		id := r.edge.deliver(r.mb, e)
		r.pass()
		return id
	}
	open := func(why string) {
		t.Helper()
		th, _ := r.c.thread(anyDevice, r.w.ID, th.ID)
		if q := questionsOn(th)[0]; q.State != questionOpen {
			t.Fatalf("%s answered it: %+v", why, q.Answer)
		}
	}
	reply(email{from: "eve@else.example"})
	open("a forwarded copy")
	reply(email{unsigned: true})
	open("an unsigned reply")

	id := reply(email{})
	waitJob(t, r.c, mailJobID(id))
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	q = questionsOn(th)[0]
	if q.State != questionAnswered || q.Answer.Via != viaEmail || q.Answer.Requester != "dana@example.com" || q.Answer.JobID != mailJobID(id) {
		t.Fatalf("the answer %+v", q.Answer)
	}
	r.runner.mu.Lock()
	resumes := r.runner.resumes
	r.runner.mu.Unlock()
	if last := resumes[len(resumes)-1]; last == nil || last.WaitID != "call_7" {
		t.Fatalf("the reply didn't resume the job: %+v", last)
	}
	// The resumed job asked again, of dana: emailed too, notify or not.
	r.waitStatus(r.w.ID, th.ID, StatusWaiting)
	r.pass()
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if qs := questionsOn(th); len(qs) != 2 || qs[1].AskedOf != "dana@example.com" || qs[1].Emailed == nil || qs[1].InFount {
		t.Fatalf("the second question %+v", qs)
	}
	if got := r.send.questionsTo("dana@example.com"); len(got) != 2 {
		t.Fatalf("question emails after an old Desktop's notify: %v", got)
	}
}

// A question is emailed only when its owner's reply would answer it.
func TestAQuestionIsEmailedOnlyWhenAReplyWouldAnswerIt(t *testing.T) {
	const dana = "dana@example.com"
	th := &threadRecord{Participants: []string{dana}}
	settings := func(change func(s *MailSettings)) *MailSettings {
		s := &MailSettings{EdgeOwners: []string{"dana@example.com"}, OwnersSent: true}
		if change != nil {
			change(s)
		}
		return s
	}
	if !answersByMail(th, settings(nil), []string{dana}, "Dana@Example.com") {
		t.Fatal("an owner isn't emailed")
	}
	for why, c := range map[string]struct {
		th       *threadRecord
		s        *MailSettings
		mailable []string
		to       string
	}{
		"paused":                {th, settings(func(s *MailSettings) { s.Paused = true }), []string{dana}, dana},
		"work started in Fount": {th, settings(nil), []string{dana}, ""},
		"not on the thread":     {&threadRecord{}, settings(nil), []string{dana}, dana},
		"not mailable":          {th, settings(nil), nil, dana},
	} {
		if answersByMail(c.th, c.s, c.mailable, c.to) {
			t.Errorf("%s: emailed", why)
		}
	}
}

// A paused worker's question can't be emailed, so it closes: no one else
// answers it, and resuming doesn't send it.
func TestAPausedWorkersQuestionCloses(t *testing.T) {
	r := newTeamMailRig(t, modeFull)
	r.runner.events = eventsWith(goodSummary)
	started, gate := make(chan struct{}, 1), make(chan struct{})
	r.runner.act = func(string) {
		started <- struct{}{}
		<-gate
	}
	id := r.edge.deliver(r.mb, email{from: "dana@example.com", to: testWorkerAddr, subject: "Bank statements"})
	r.pass()
	<-started
	if res := r.workerOp(r.w.ID, "op_pause", "setPaused", switchArgs{On: true}); !res.OK {
		t.Fatalf("setPaused: %+v", res)
	}
	close(gate)
	waitJob(t, r.c, mailJobID(id))
	th := r.waitStatus(r.w.ID, onlyThread(t, r.threads(r.w.ID)).ID, StatusIdle)
	if res := r.workerOp(r.w.ID, "op_resume", "setPaused", switchArgs{On: false, BaseRevision: r.settings(r.w.ID).PausedRev}); !res.OK {
		t.Fatalf("resume: %+v", res)
	}
	r.pass()
	if got := r.send.questionsTo("dana@example.com"); len(got) != 0 {
		t.Fatalf("a paused worker's question was emailed: %v", got)
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if q := questionsOn(th)[0]; q.Emailed != nil || q.State != questionClosed {
		t.Fatalf("the question %+v", q)
	}
}

func decodedBody(t *testing.T, m *mail.Message) string {
	t.Helper()
	var r io.Reader = m.Body
	if strings.EqualFold(m.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		r = quotedprintable.NewReader(m.Body)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// A question is answered only by the owner it was emailed to: another owner
// on the thread replying is a new turn, not its answer.
func TestOnlyTheOwnerAskedAnswersAQuestion(t *testing.T) {
	c := &Coordinator{cfg: Config{JobConfig: json.RawMessage(tinfoilJobConfig)}}
	th := &threadRecord{ID: "thr_1", SessionID: "ses_1", Participants: []string{"dana@example.com", "maria@example.com"}}
	if _, err := th.push(1, time.Now(), threadEntry{Kind: entryQuestion, State: questionOpen, WaitID: "call_1", Text: "Which month?", AskedOf: "dana@example.com"}); err != nil {
		t.Fatal(err)
	}
	spec, err := c.answerByMail(th, "Maria@Example.com", "use March", "job_m", 2, time.Now())
	if err != nil || spec != nil {
		t.Fatalf("another owner's reply answered it: %+v %v", spec, err)
	}
	if q := questionsOn(th)[0]; q.State != questionOpen || q.Answer != nil {
		t.Fatalf("the question %+v", q)
	}
	spec, err = c.answerByMail(th, "DANA@example.com", "April", "job_d", 3, time.Now())
	if err != nil || spec == nil || spec.Resume == nil || spec.Resume.WaitID != "call_1" {
		t.Fatalf("the owner asked didn't answer it: %+v %v", spec, err)
	}
	if q := questionsOn(th)[0]; q.State != questionAnswered || q.Answer.Requester != "dana@example.com" {
		t.Fatalf("the question %+v", q)
	}
}
