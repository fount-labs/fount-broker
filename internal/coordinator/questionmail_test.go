package coordinator

import (
	"bytes"
	"net/mail"
	"strings"
	"testing"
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

// On full a job's question is emailed to the requester who asked, once, with
// its content and the thread's token, and the reviewers get no notice of it.
// Only that requester's signed reply answers it, even after a move to
// notify, and resumes the job; a question the resumed job asks goes to them
// too.
func TestAQuestionOnFullIsEmailedToTheRequester(t *testing.T) {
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
	for _, want := range []string{"Which month?", "April: The statement's month", "Reply to this email to answer.", "without a person reviewing it"} {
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
	// The resumed job asked again, of dana, on notify now: it waits in Fount.
	r.waitStatus(r.w.ID, th.ID, StatusWaiting)
	r.pass()
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if qs := questionsOn(th); len(qs) != 2 || qs[1].AskedOf != "dana@example.com" || qs[1].Emailed != nil || !qs[1].InFount {
		t.Fatalf("the second question %+v", qs)
	}
	if got := r.send.questionsTo("dana@example.com"); len(got) != 1 {
		t.Fatalf("question emails after the move to notify: %v", got)
	}
}

// On notify a question waits in Fount: no email with its content, and every
// reviewer's notice, as before.
func TestAQuestionOnNotifyWaitsInFount(t *testing.T) {
	r := newTeamMailRig(t, modeNotify)
	r.join()
	r.edge.coord.LimitNewOwners(0)
	r.pass()
	th := askedOnFull(t, r)
	r.pass()
	if got := r.send.questionsTo("dana@example.com"); len(got) != 0 {
		t.Fatalf("a question emailed on notify: %v", got)
	}
	for _, to := range []string{"dana@example.com", "maria@example.com"} {
		if got := r.send.sentTo(to, "A question is waiting"); len(got) != 1 {
			t.Fatalf("question notices to %s: %v", to, got)
		}
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if q := questionsOn(th)[0]; q.Emailed != nil || !q.InFount || q.AskedOf != "dana@example.com" {
		t.Fatalf("the question %+v", q)
	}
}

// A question is emailed only when the requester's reply would answer it.
func TestAQuestionIsEmailedOnlyWhenAReplyWouldAnswerIt(t *testing.T) {
	const dana = "dana@example.com"
	th := &threadRecord{Participants: []string{dana}}
	full := &replySettings{Mode: modeFull, SignOff: true}
	settings := func(change func(s *MailSettings)) *MailSettings {
		s := &MailSettings{AutoRun: true, Requesters: []Requester{{Address: "Dana@Example.com", DKIMDomain: "example.com", AutoRun: true}}}
		if change != nil {
			change(s)
		}
		return s
	}
	if !answersByMail(th, full, settings(nil), dana) {
		t.Fatal("a requester on full isn't emailed")
	}
	if !answersByMail(th, &replySettings{Mode: modeFull}, settings(nil), dana) {
		t.Fatal("full without sign-off isn't emailed")
	}
	if !answersByMail(th, full, settings(func(s *MailSettings) { s.AutoRun = false }), dana) {
		t.Fatal("automatic runs off, which gates nothing, stopped the email")
	}
	for why, c := range map[string]struct {
		th *threadRecord
		rs *replySettings
		s  *MailSettings
		to string
	}{
		"notify":                {th, &replySettings{Mode: modeNotify}, settings(nil), dana},
		"paused":                {th, full, settings(func(s *MailSettings) { s.Paused = true }), dana},
		"work started in Fount": {th, full, settings(nil), ""},
		"not a requester":       {th, full, settings(func(s *MailSettings) { s.Requesters = nil }), dana},
		"each job confirmed":    {th, full, settings(func(s *MailSettings) { s.Requesters[0].AutoRun = false }), dana},
		"no signing domain":     {th, full, settings(func(s *MailSettings) { s.Requesters[0].DKIMDomain = "" }), dana},
		"not on the thread":     {&threadRecord{}, full, settings(nil), dana},
	} {
		if answersByMail(c.th, c.rs, c.s, c.to) {
			t.Errorf("%s: emailed", why)
		}
	}
}

// A paused worker's question waits in Fount, and stays there once resumed.
func TestAPausedWorkersQuestionWaitsInFount(t *testing.T) {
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
	th := r.waitStatus(r.w.ID, onlyThread(t, r.threads(r.w.ID)).ID, StatusWaiting)
	r.pass()
	if res := r.workerOp(r.w.ID, "op_resume", "setPaused", switchArgs{On: false, BaseRevision: r.settings(r.w.ID).PausedRev}); !res.OK {
		t.Fatalf("resume: %+v", res)
	}
	r.pass()
	if got := r.send.questionsTo("dana@example.com"); len(got) != 0 {
		t.Fatalf("a paused worker's question was emailed: %v", got)
	}
	if got := r.send.sentTo("dana@example.com", "A question is waiting"); len(got) != 1 {
		t.Fatalf("the question notice: %v", got)
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if q := questionsOn(th)[0]; q.Emailed != nil || !q.InFount {
		t.Fatalf("the question %+v", q)
	}
}
