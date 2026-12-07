package coordinator

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// What a worker's tree kept from before its owners were worked out
// (email-only-agents.md C1-C4) is dropped once, on the first mail pass over
// it, and MailSettings.OwnersOnly says it was:
//
//   - held mail's folders (record/mail/held/): mail that didn't run then
//     isn't run now, and its entries say it was dropped, so the thread
//     isn't left held;
//   - drafts waiting for a reviewer, and their unsent bytes: nothing
//     approves them now;
//   - questions waiting in Fount: they are answered only by email;
//   - the reply owner: owners are worked out, not kept;
//   - replies and failure notices not yet sent for jobs that had ended:
//     each job that had is marked told (threadJob.Told), so nothing from
//     before is sent late, to owners who weren't its requesters.

// heldMailDir is where held mail's folders were, by thread.
const heldMailDir = prefixMailRecord + "held/"

// The states a draft and its record were left in when it was discarded.
const (
	draftDiscarded = "discarded"
	sendDiscarded  = "discarded"
)

// dropOldMail drops what workerID's tree kept from before owners, once.
func (c *Coordinator) dropOldMail(workerID string) error {
	done := false
	if err := c.view(workerID, anyDevice, func(t *Tree) error {
		s, err := loadMailSettings(t)
		done = err == nil && s.OwnersOnly
		return err
	}); err != nil || done {
		return err
	}
	return c.change(workerID, anyDevice, func(t *Tree) error {
		s, err := loadMailSettings(t)
		if err != nil || s.OwnersOnly {
			return err
		}
		now := time.Now().UTC()
		for _, p := range t.List(heldMailDir) {
			t.Remove(p)
		}
		for _, id := range threadIDs(t) {
			if err := c.dropOldThread(t, id, now); err != nil {
				return fmt.Errorf("thread %s: %w", id, err)
			}
		}
		rs, err := loadReplySettings(t)
		if err != nil {
			return err
		}
		if rs.Owner != "" {
			rs.Owner = ""
			if err := writeJSON(t, replySettingsPath, rs); err != nil {
				return err
			}
		}
		s.OwnersOnly = true
		return writeJSON(t, mailSettingsPath, s)
	})
}

// dropOldThread discards thread id's drafts waiting for a reviewer, closes
// its questions waiting in Fount and marks its ended jobs told, at one new
// revision.
func (c *Coordinator) dropOldThread(t *Tree, id string, now time.Time) error {
	th, err := loadThread(t, id)
	if errors.Is(err, ErrNoThread) {
		return nil
	}
	if err != nil {
		return err
	}
	rev, changed := th.Revision+1, false
	for i := range th.Jobs {
		if j := &th.Jobs[i]; !j.unfinished() && !j.Told {
			j.Told, changed = true, true
		}
	}
	for i := range th.Entries {
		e := &th.Entries[i]
		switch {
		case e.Kind == entryDraft && e.Draft != nil && e.Draft.State == draftPending:
			if err := c.dropDraftBytes(t, e.Draft.SendID, now); err != nil {
				return err
			}
			e.Draft.State, e.Draft.Discarded, e.Rev = draftDiscarded, &decidedBy{By: "Fount Cloud", At: now}, rev
			changed = true
		case e.Kind == entryMail && e.Mail != nil && e.Mail.Held == heldWaiting:
			e.Mail.Held, e.Rev = heldDropped, rev
			changed = true
		case e.Kind == entryQuestion && e.State == questionOpen && e.InFount:
			e.State, e.Rev = questionClosed, rev
			changed = true
		}
	}
	if !changed {
		return nil
	}
	th.finish(rev, now)
	return saveThread(t, th)
}

// dropDraftBytes discards the unsent bytes of the send id, if it is still a
// draft.
func (c *Coordinator) dropDraftBytes(t *Tree, id string, now time.Time) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	r, err := loadSend(t, id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil || r.State != sendDraft {
		return err
	}
	r.State, r.Updated = sendDiscarded, now
	t.Remove(sendBytes(id))
	return c.saveSend(t, r)
}
