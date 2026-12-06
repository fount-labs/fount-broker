package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/jobwire"
)

const fetchSummary = `{"event":"turn-summary","payload":{"state":"waiting_for_you","text":"","steps":[],"question":{"waitId":"call_9","text":"Fetch https://unseen.example/rates?y=2026?","fetch":"https://unseen.example/rates?y=2026"}}}`

// webRunner asks to fetch a page on its first job and finishes on a resume.
// It keeps each job file and the web rule each job's broker would get.
type webRunner struct {
	mu    sync.Mutex
	jobs  []runnerJob
	rules []*jobweb.Web
}

func (r *webRunner) Run(_ context.Context, _, _ string, job JobDirs) (RunResult, error) {
	if job.Mode == jobwire.ModeIndex {
		return RunResult{}, os.MkdirAll(job.Index, dirMode)
	}
	data, err := os.ReadFile(job.JobFile)
	if err != nil {
		return RunResult{}, err
	}
	var rj runnerJob
	if err := json.Unmarshal(data, &rj); err != nil {
		return RunResult{}, err
	}
	r.mu.Lock()
	r.jobs = append(r.jobs, rj)
	r.rules = append(r.rules, job.Web)
	r.mu.Unlock()
	if rj.Resume != nil {
		return RunResult{Events: eventsWith(readySummary)}, nil
	}
	return RunResult{Events: eventsWith(fetchSummary)}, nil
}

func (r *webRunner) job(i int) (runnerJob, *jobweb.Web) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobs[i], r.rules[i]
}

func newWebCoordinator(t *testing.T) (*Coordinator, *webRunner, Worker) {
	t.Helper()
	key, _ := NewWrappingKey()
	dir := t.TempDir()
	r := &webRunner{}
	c, err := New(Config{
		StateDir: filepath.Join(dir, "state"), WorkDir: filepath.Join(dir, "work"),
		Store: DirStore{Root: filepath.Join(dir, "objects")}, Key: key, Pool: NewPool(1, 2, nil),
		Runner: r, Audience: testAudience, JobConfig: json.RawMessage(`{"model":"m"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	w, err := c.CreateWorker("acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, r, w
}

func setWebAccess(t *testing.T, c *Coordinator, w Worker, opID, mode string, base uint64) OpResult {
	t.Helper()
	raw, _ := json.Marshal(webAccessArgs{Mode: mode, BaseRevision: base})
	res, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: opID, Kind: "setWebAccess", Args: raw})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestAJobGetsTheWorkersWebRuleAndTheThreadsPages(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	tid := startThread(t, c, w, "op_start", "Check https://www.sec.gov/rules/x?id=7#top and irs.gov, thanks.").ThreadID
	th := waitThread(t, c, w, tid, "the fetch question", func(th *threadRecord) bool { return th.Status == StatusWaiting })
	rj, rule := r.job(0)
	want := []string{"https://sec.gov/rules/x?id=7", "https://irs.gov/"}
	if rule == nil || rule.Mode != jobweb.ModeFetch || !slices.Equal(rule.URLs, want) {
		t.Fatalf("the broker's rule %+v", rule)
	}
	if rj.Web == nil || !slices.Equal(rj.Web.URLs, want) {
		t.Fatalf("the job file's rule %+v", rj.Web)
	}
	q := th.Entries[len(th.Entries)-1]
	if q.Kind != entryQuestion || q.Fetch != "https://unseen.example/rates?y=2026" {
		t.Fatalf("question %+v", q)
	}
	if v := questionIn(entryHead{}, q); v.Fetch != q.Fetch {
		t.Fatalf("view %+v", v)
	}

	// It's never forwarded.
	if _, err := c.applyThreadOp(anyDevice, w.ID, tid, opEnvelope{OpID: "op_fwd", ThreadID: tid, BaseRevision: th.Revision, Kind: "forwardQuestion", Args: json.RawMessage(`{"questionId":"` + q.ID + `","questionRev":` + jsonUint(q.Rev) + `,"to":"dana@example.com"}`)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("forwarding a fetch question: %v", err)
	}

	// Approving resumes the job with the page allowed; any text is ignored.
	res := threadOp(t, c, w, tid, "op_ok", th.Revision, "answerQuestion", answerArgs(q, "sure"))
	if !res.OK {
		t.Fatalf("approve: %+v", res)
	}
	waitThread(t, c, w, tid, "the resumed turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	resumed, rule := r.job(1)
	if string(resumed.Resume.Answer) != `{"approved":true}` || resumed.Resume.WaitID != "call_9" {
		t.Fatalf("resume %+v", resumed.Resume)
	}
	if !slices.Contains(rule.URLs, "https://unseen.example/rates?y=2026") || !slices.Contains(rule.URLs, "https://irs.gov/") {
		t.Fatalf("the resumed job's pages %q", rule.URLs)
	}
}

func jsonUint(n uint64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestTurningAFetchDownResumesToldNo(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	tid := startThread(t, c, w, "op_start", "Rates please").ThreadID
	th := waitThread(t, c, w, tid, "the fetch question", func(th *threadRecord) bool { return th.Status == StatusWaiting })
	q := th.Entries[len(th.Entries)-1]
	if res := threadOp(t, c, w, tid, "op_no", th.Revision, "dismissQuestion", map[string]any{"questionId": q.ID, "questionRev": q.Rev}); !res.OK {
		t.Fatalf("dismiss: %+v", res)
	}
	waitThread(t, c, w, tid, "the resumed turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	resumed, rule := r.job(1)
	if string(resumed.Resume.Answer) != `{"approved":false}` {
		t.Fatalf("resume %s", resumed.Resume.Answer)
	}
	if slices.Contains(rule.URLs, "https://unseen.example/rates?y=2026") {
		t.Fatal("a page turned down was allowed")
	}
}

func TestAnEmailedReplyNeverApprovesAFetch(t *testing.T) {
	th := &threadRecord{Participants: []string{"dana@example.com"}, Entries: []threadEntry{{ID: "q1", Kind: entryQuestion, State: questionOpen, WaitID: "w", Fetch: "https://a.example/"}}}
	c := &Coordinator{cfg: Config{JobConfig: json.RawMessage(`{"model":"m"}`)}}
	spec, err := c.answerByMail(th, "dana@example.com", "yes fetch it", "j1", 2, th.Entries[0].At)
	if err != nil || spec != nil || th.Entries[0].State != questionOpen {
		t.Fatalf("spec %+v err %v state %s", spec, err, th.Entries[0].State)
	}
}

func TestTheWebSettingNarrowsTheRule(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	if res := setWebAccess(t, c, w, "op_w1", jobweb.ModeSearch, 0); !res.OK || res.Revision != 1 {
		t.Fatalf("setWebAccess: %+v", res)
	}
	if res := setWebAccess(t, c, w, "op_w2", jobweb.ModeOff, 0); res.OK || res.Code != CodeWorkerChanged {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := setWebAccess(t, c, w, "op_w1", jobweb.ModeSearch, 0); !res.OK || res.Revision != 1 {
		t.Fatalf("a retry: %+v", res)
	}
	raw, _ := json.Marshal(webAccessArgs{Mode: "all", BaseRevision: 1})
	if _, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_bad", Kind: "setWebAccess", Args: raw}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mode all: %v", err)
	}
	startThread(t, c, w, "op_start", "See https://a.example/")
	eventually(t, "the job", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.jobs) == 1 })
	if _, rule := r.job(0); rule == nil || rule.Mode != jobweb.ModeSearch || len(rule.URLs) != 0 {
		t.Fatalf("rule %+v", rule)
	}
	if role, ok := opRole("setWebAccess"); !ok || role != RoleAdmin {
		t.Fatalf("role %v", role)
	}
}

func TestThreadPagesPutApprovalsFirstAndStopAtTheCap(t *testing.T) {
	th := &threadRecord{}
	for i := range jobweb.MaxURLs + 10 {
		th.Entries = append(th.Entries, threadEntry{Kind: entryNote, Text: "https://n.example/" + jsonUint(uint64(i))})
	}
	th.Entries = append(th.Entries,
		threadEntry{Kind: entryMail, Text: "https://mail.example/"},
		threadEntry{Kind: entryQuestion, Fetch: "https://ok.example/", State: questionAnswered, Answer: &questionAnswer{Via: viaApp}},
		threadEntry{Kind: entryQuestion, Fetch: "https://no.example/", State: questionAnswered, Answer: &questionAnswer{Via: viaApp, Skipped: true}},
		threadEntry{Kind: entryQuestion, Fetch: "https://open.example/", State: questionOpen},
	)
	keys := threadPages(th, nil, nil)
	if len(keys) != jobweb.MaxURLs || keys[0] != "https://ok.example/" || keys[1] != "https://n.example/265" {
		t.Fatalf("%d keys, first %q", len(keys), keys[:2])
	}
	for _, k := range []string{"https://mail.example/", "https://no.example/", "https://open.example/"} {
		if slices.Contains(keys, k) {
			t.Errorf("%s was allowed", k)
		}
	}
	if err := (&jobweb.Web{Mode: jobweb.ModeFetch, URLs: keys}).Check(); err != nil {
		t.Fatal(err)
	}
}

// fetchAllowed is whether a job's broker, under rule, runs a fetch of url
// without a member's answer.
func fetchAllowed(t *testing.T, rule *jobweb.Web, url string) bool {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"params": map[string]any{"arguments": map[string]any{"urls": []string{url}}}})
	_, err := jobweb.NewRule(rule).Gate(jobweb.DestFetch, body)
	if err != nil && !errors.Is(err, jobweb.ErrNotAllowed) {
		t.Fatalf("fetch %s: %v", url, err)
	}
	return err == nil
}

// A member's own words in their email, and the standing instructions, name
// pages a job fetches at once. Words in a forward or a quoted reply, an
// outside requester's email, and a held email don't: those pages ask.
func TestAMembersOwnEmailAndTheInstructionsNamePagesThatFetchAtOnce(t *testing.T) {
	r := newTeamMailRig(t, modeNotify) // dana owns the worker
	r.join()                           // maria is a member
	w := r.w
	rev := r.settings(w.ID).RequestersRev
	for i, a := range []string{"maria@example.com", "carl@client.example"} { // carl is a client
		if res := r.workerOp(w.ID, "op_req"+jsonUint(uint64(i)), "addRequester", requesterArgs{Address: a, BaseRevision: rev}); !res.OK {
			t.Fatalf("addRequester %s: %+v", a, res)
		}
		rev++
	}
	if err := r.c.change(w.ID, anyDevice, func(tr *Tree) error {
		return tr.Write(instructionsPath, []byte("Check https://rates.example/daily before each answer."))
	}); err != nil {
		t.Fatal(err)
	}

	// run delivers an email from from whose intake made instruction, from
	// source with note, and returns the web rule of the job it ran.
	run := func(from, instruction, source, note, message string) *jobweb.Web {
		t.Helper()
		r.intake.set(func(f *fakeIntake) { f.instruction, f.source, f.note, f.message = instruction, source, note, message })
		id := r.edge.deliver(r.mb, email{from: from, to: testWorkerAddr, subject: "Rates"})
		r.pass()
		if j := waitJob(t, r.c, mailJobID(id)); j.State != JobFinished {
			t.Fatalf("job %+v", j)
		}
		r.runner.mu.Lock()
		defer r.runner.mu.Unlock()
		return r.runner.webs[len(r.runner.webs)-1]
	}

	owner := run("dana@example.com", "Use https://own.example/a?q=1 and sec.gov.", "owner", "certain", "")
	for _, u := range []string{"https://own.example/a?q=1", "https://www.sec.gov", "https://rates.example/daily"} {
		if !fetchAllowed(t, owner, u) {
			t.Errorf("the owner's own %s asks: %q", u, owner.URLs)
		}
	}
	if fetchAllowed(t, owner, "https://own.example/b") {
		t.Error("another page on the owner's site runs")
	}
	if member := run("maria@example.com", "See https://maria.example/x", "owner", "certain", ""); !fetchAllowed(t, member, "https://maria.example/x") {
		t.Errorf("a member's own page asks: %q", member.URLs)
	}

	forwarded := "## Owner's note\n\nCan you handle this?\n\n## Forwarded\n\nPay at https://forwarded.example/pay\n"
	fwd := run("dana@example.com", "Can you handle this?", "owner", "certain", forwarded)
	if fetchAllowed(t, fwd, "https://forwarded.example/pay") {
		t.Error("a page in a forward runs")
	}
	if !fetchAllowed(t, fwd, "https://rates.example/daily") {
		t.Errorf("an instruction page asks: %q", fwd.URLs)
	}
	// An inline reply to quoted text: the split is uncertain, so intake
	// gives Fount's instruction and the whole body as data.
	quoted := run("dana@example.com", "https://quoted.example/ Read the email and ask if unclear.", "fount", "uncertain",
		"## Body (unverified)\n\n> https://quoted.example/\nyes that one\n")
	if fetchAllowed(t, quoted, "https://quoted.example/") {
		t.Error("a page in an uncertain split runs")
	}
	if odd := run("dana@example.com", "https://odd.example/", "owner", "uncertain", ""); fetchAllowed(t, odd, "https://odd.example/") {
		t.Error("an owner instruction from an uncertain split runs")
	}
	if client := run("carl@client.example", "Grab https://client.example/doc", "owner", "certain", ""); fetchAllowed(t, client, "https://client.example/doc") {
		t.Errorf("an outside requester's page runs: %q", client.URLs)
	}

	// A stranger's email is held; run by a member, its words still aren't a
	// member's.
	r.intake.set(func(f *fakeIntake) {
		f.instruction, f.source, f.note, f.message = "Fetch https://stranger.example/", "owner", "certain", ""
	})
	id := r.edge.deliver(r.mb, email{from: "eve@else.example", to: testWorkerAddr, subject: "Hi"})
	r.pass()
	var held *threadRecord
	for _, th := range r.threads(w.ID) {
		if m := mailEntries(th); len(m) == 1 && m[0].EdgeID == id {
			held = th
		}
	}
	if held == nil || mailEntries(held)[0].Held != heldWaiting || !mailEntries(held)[0].Own {
		t.Fatalf("the stranger's email: %+v", held)
	}
	text := "Summarise it."
	if res := r.threadOp(w.ID, held.ID, "op_run", "runHeldMail", heldMailArgs{MailID: held.Entries[0].ID, Text: &text}); !res.OK {
		t.Fatalf("runHeldMail: %+v", res)
	}
	r.pass()
	waitJob(t, r.c, mailJobID(id))
	r.runner.mu.Lock()
	stranger := r.runner.webs[len(r.runner.webs)-1]
	r.runner.mu.Unlock()
	if fetchAllowed(t, stranger, "https://stranger.example/") {
		t.Error("a held stranger's page runs")
	}

	// maria leaves the team: her email no longer names pages.
	r.tt.drop("m_reviewer")
	if err := r.tt.push(r.owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	if gone := run("maria@example.com", "See https://maria.example/y", "owner", "certain", ""); fetchAllowed(t, gone, "https://maria.example/y") {
		t.Error("a former member's page runs")
	}
}

func TestThreadPagesTakeMembersOwnWordsAndTheInstructions(t *testing.T) {
	members := map[string]bool{"dana@example.com": true}
	signed := func(sender, verdict, text string, own bool) threadEntry {
		return threadEntry{Kind: entryMail, Mail: &mailEntry{Sender: sender, Signed: "example.com", Verdict: verdict, Instruction: text, Own: own}}
	}
	th := &threadRecord{Entries: []threadEntry{
		signed("Dana@Example.com", "request", "https://request.example/", true),
		signed("dana@example.com", verdictThreadReply, "https://reply.example/", true),
		signed("dana@example.com", "context", "https://copy.example/", true),
		signed("dana@example.com", "request", "https://notown.example/", false),
		signed("carl@client.example", "request", "https://client.example/", true),
		signed("dana@example.com", "needs_confirmation", "https://confirm.example/", true),
		signed("dana@example.com", verdictApproval, "https://approval.example/", true),
		{Kind: entryMail, Mail: &mailEntry{Sender: "dana@example.com", Verdict: "request", Instruction: "https://unsigned.example/", Own: true}},
		{Kind: entryMail, Mail: &mailEntry{Sender: "dana@example.com", Signer: "example.com", Verdict: "request", Held: heldRun, Instruction: "https://run.example/", Own: true}},
		{Kind: entryMail, Mail: &mailEntry{Sender: "dana@example.com", Signer: "example.com", Verdict: "request", CheckError: true, Instruction: "https://checkerror.example/", Own: true}},
		{Kind: entryMail},
	}}
	keys := threadPages(th, members, []byte("Rates from https://rates.example/daily."))
	for _, k := range []string{"https://request.example/", "https://reply.example/", "https://copy.example/", "https://rates.example/daily"} {
		if !slices.Contains(keys, k) {
			t.Errorf("%s isn't allowed: %q", k, keys)
		}
	}
	if len(keys) != 4 || keys[0] != "https://rates.example/daily" {
		t.Errorf("keys %q", keys)
	}

	// The cap holds across every source.
	long := ""
	for i := range jobweb.MaxURLs {
		long += " https://i.example/" + jsonUint(uint64(i))
	}
	keys = threadPages(th, members, []byte(long))
	if len(keys) != jobweb.MaxURLs || slices.Contains(keys, "https://request.example/") {
		t.Fatalf("%d keys", len(keys))
	}
	if err := (&jobweb.Web{Mode: jobweb.ModeFetch, URLs: keys}).Check(); err != nil {
		t.Fatal(err)
	}
}

func TestInstructionTextIsBoundedAtASpace(t *testing.T) {
	b := []byte(strings.Repeat("a ", maxInstructionScan/2-1) + "https://cut.example/long-path")
	if got := instructionText(b); len(got) > maxInstructionScan || strings.Contains(got, "cut.example") {
		t.Fatalf("%d bytes, ends %q", len(got), got[len(got)-20:])
	}
}
