package coordinator

import (
	"cmp"
	"context"
	"errors"
	"log"
	"slices"
	"strconv"
	"time"
)

// Jobs wait for credits (fount docs/plans/jobs-wait-for-credits.md,
// permissions.md §4). fount-runner exits exitNoCredits when a model call was
// refused because the account's credits ran out: fount-infra's proxy answers
// 402 payment_required before spending anything. The job doesn't fail. It
// waits (JobWaitingCredits) with its spec put back, its partial output
// dropped, and is redone from the start later. Every agent job waits this
// way, whatever started it; intake and the index step don't call a model
// that bills.
//
// While an account has a CreditsWait, its queued jobs wait too, and every
// creditsRetryEvery (or when the account's app connects, creditsCalledIn)
// its oldest waiting job is queued again as the one try: the scheduler starts
// it under the usual rules. A try that ends exitNoCredits again waits again.
// One that finishes ran past the credits check, so the stretch ends: the
// rest of the account's waiting jobs are queued, oldest first, and start as
// any job does. The account is told once per stretch (noticeCreditsWaiting),
// and the requester nothing. A job that waits creditsGiveUp is failed, with
// the job_failed notice any failed job gets.
//
// A held reply's approval runs no job, so nothing here gates it.

// exitNoCredits is fount-runner's exit when a model call was refused for
// credits. Runners before it never exit 3.
const exitNoCredits = 3

// ErrNoCredits is a job the runner stopped because the account's credits ran
// out.
var ErrNoCredits = errors.New("the account's credits ran out")

const (
	// creditsRetryEvery is how often an account's waiting jobs are tried
	// again: a refused try costs nothing.
	creditsRetryEvery = 20 * time.Minute
	// creditsCallInGap is the least time between the tries an account's app
	// connecting starts.
	creditsCallInGap = 2 * time.Minute
	// creditsGiveUp is how long a job waits for credits before it fails.
	creditsGiveUp = 30 * 24 * time.Hour
)

// queuedCredits is a queued job's turn's reason when the job waits for
// credits (JobWaitingCredits), beside queuedBusy and queuedWaiting.
const queuedCredits = "credits"

// noticeCreditsWaiting is the account notice of a stretch without credits.
const noticeCreditsWaiting = "credits_waiting"

// CreditsWait is an account whose jobs wait for credits: one stretch, from
// the first refused job until one runs past the credits check.
type CreditsWait struct {
	// Since is when the stretch began, which keys its one notice.
	Since time.Time `json:"since"`
	// Retry is when the next try may start; Tried when the last one did.
	Retry time.Time `json:"retry"`
	Tried time.Time `json:"tried,omitzero"`
	// Trying is the job queued again as the try, until it ends.
	Trying string `json:"trying,omitempty"`
	// Told says the account's notice went out.
	Told bool `json:"told,omitempty"`
}

// creditsEnded settles job j's end, just recorded, against its account's
// wait: a job refused for credits waits, starting a stretch if none is on,
// and one that finished after the stretch began ends it. It reports a
// stretch to tell the account of. Called with c.mu held.
func (c *Coordinator) creditsEnded(j *Job, account string, spec JobSpec, err error) (tell *CreditsWait) {
	now := c.now().UTC()
	wait := c.state.Credits[account]
	switch {
	case j.State == JobCancelled:
	case errors.Is(err, ErrNoCredits):
		s := spec
		j.State, j.Spec, j.Error, j.Runner = JobWaitingCredits, &s, "", ""
		j.Started, j.Ended, j.Kept, j.Dropped, j.Scoped = time.Time{}, time.Time{}, 0, 0, false
		if j.Waiting.IsZero() {
			j.Waiting = now
		}
		if wait == nil {
			wait = &CreditsWait{Since: now}
			if c.state.Credits == nil {
				c.state.Credits = map[string]*CreditsWait{}
			}
			c.state.Credits[account] = wait
			log.Printf("account %s: out of credits, so its jobs wait", account)
		}
		wait.Retry = now.Add(creditsRetryEvery)
		if wait.Trying == j.ID {
			wait.Trying = ""
		}
		if !wait.Told {
			out := *wait
			tell = &out
		}
	case wait != nil && j.State == JobFinished && (wait.Trying == j.ID || j.Started.After(wait.Since)):
		c.creditsBack(account)
	}
	return tell
}

// creditsBack ends account's stretch: its waiting jobs are queued again,
// keeping their place. Called with c.mu held.
func (c *Coordinator) creditsBack(account string) {
	delete(c.state.Credits, account)
	n := 0
	for _, j := range c.state.Jobs {
		if j.State == JobWaitingCredits && c.accountOf(j) == account {
			j.State, j.Waiting = JobQueued, time.Time{}
			n++
		}
	}
	log.Printf("account %s: a job ran past the credits check, so its %d waiting jobs start", account, n)
}

func (c *Coordinator) accountOf(j *Job) string {
	if w := c.state.Workers[j.WorkerID]; w != nil {
		return w.Account
	}
	return ""
}

// creditsPass is schedule's first step: queued jobs of an account without
// credits wait, a job that has waited creditsGiveUp fails, and each account
// whose try is due gets its oldest waiting job queued again. It returns the
// jobs whose threads should follow them. Called with c.mu held.
func (c *Coordinator) creditsPass() (changed []*Job) {
	now := c.now().UTC()
	waiting := map[string][]*Job{}
	for _, j := range c.state.Jobs {
		account := c.accountOf(j)
		wait := c.state.Credits[account]
		switch {
		case j.State == JobWaitingCredits && now.Sub(j.Waiting) >= creditsGiveUp:
			j.State, j.Spec, j.Ended = JobFailed, nil, now
			j.Error = "it waited " + strconv.Itoa(int(creditsGiveUp/(24*time.Hour))) + " days for credits"
			changed = append(changed, j)
		case j.State == JobWaitingCredits && wait == nil:
			// Its stretch is gone, as with a volume from before one was
			// kept: it starts as any job.
			j.State, j.Waiting = JobQueued, time.Time{}
			changed = append(changed, j)
		case j.State == JobQueued && wait != nil && wait.Trying != j.ID:
			j.State, j.Waiting = JobWaitingCredits, now
			changed = append(changed, j)
			waiting[account] = append(waiting[account], j)
		case j.State == JobWaitingCredits:
			waiting[account] = append(waiting[account], j)
		}
	}
	for account, wait := range c.state.Credits {
		if wait.Trying != "" {
			if j := c.state.Jobs[wait.Trying]; j == nil || (j.State != JobQueued && j.State != JobRunning) {
				// It ended without settling the stretch: failed for another
				// reason, or cancelled.
				wait.Trying = ""
			}
		}
		jobs := waiting[account]
		if wait.Trying != "" || now.Before(wait.Retry) || len(jobs) == 0 {
			continue
		}
		j := slices.MinFunc(jobs, func(a, b *Job) int { return cmp.Compare(a.Seq, b.Seq) })
		j.State = JobQueued
		wait.Trying, wait.Tried = j.ID, now
		changed = append(changed, j)
	}
	if len(changed) > 0 {
		if err := c.state.Save(c.cfg.StateDir); err != nil {
			log.Printf("save state: %v", err)
		}
	}
	return changed
}

// tellCredits sends account's notice of the stretch wait, once: its key is
// the stretch's start, so a retry is the same notice.
func (c *Coordinator) tellCredits(account string, wait CreditsWait) {
	key := account + "/" + noticeCreditsWaiting + "/" + strconv.FormatInt(wait.Since.Unix(), 10)
	reached, err := c.notifyAdmins(context.Background(), key, noticeCreditsWaiting, account, "", time.Time{}, nil)
	if err != nil {
		log.Printf("account %s: couldn't send the credits notice: %v", account, err)
	}
	if len(reached) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := c.state.Credits[account]; w != nil && w.Since.Equal(wait.Since) {
		w.Told = true
		if err := c.state.Save(c.cfg.StateDir); err != nil {
			log.Printf("save state: %v", err)
		}
	}
}

// creditsCalledIn makes the tries of accounts that wait due now, as their
// app connected: credits may be back from an upgrade or a top-up.
func (c *Coordinator) creditsCalledIn(accounts ...string) {
	now := c.now().UTC()
	c.mu.Lock()
	due := false
	for _, account := range accounts {
		if w := c.state.Credits[account]; w != nil && w.Trying == "" && now.Before(w.Retry) && now.Sub(w.Tried) >= creditsCallInGap {
			w.Retry, due = now, true
		}
	}
	c.mu.Unlock()
	if due {
		c.poke()
	}
}

// callerAccounts are the accounts whose jobs caller's app connecting may
// try again: its own, and the teams it is a member of.
func (c *Coordinator) callerAccounts(caller Caller) []string {
	out := []string{caller.Account}
	for _, m := range c.Memberships(caller) {
		out = append(out, m.Team)
	}
	return out
}
