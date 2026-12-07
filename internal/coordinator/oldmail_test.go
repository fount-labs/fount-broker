package coordinator

import (
	"testing"
	"time"
)

// What a tree kept from before owners is dropped once, on a mail pass:
// held mail's folders, drafts waiting for a reviewer and their bytes,
// questions waiting in Fount, and the reply owner.
func TestWhatCameBeforeOwnersIsDroppedOnce(t *testing.T) {
	r := newSendRig(t, modeFull)
	th, e := r.drafted()
	if e.Draft.State != draftPending {
		t.Fatalf("the draft %+v", e.Draft)
	}
	var qID, heldID string
	if err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
		if err := tr.Write(heldMailDir+th.ID+"/1/message.eml", []byte("held")); err != nil {
			return err
		}
		th, err := loadThread(tr, th.ID)
		if err != nil {
			return err
		}
		rev := th.Revision + 1
		if qID, err = th.push(rev, time.Now(), threadEntry{Kind: entryQuestion, State: questionOpen, WaitID: "call_1", Text: "Which month?", InFount: true}); err != nil {
			return err
		}
		if heldID, err = th.push(rev, time.Now(), threadEntry{Kind: entryMail, Mail: &mailEntry{EdgeID: "e_held", Sender: "eve@else.example", Held: heldWaiting, Folder: "2 held"}}); err != nil {
			return err
		}
		th.finish(rev, time.Now())
		if err := saveThread(tr, th); err != nil {
			return err
		}
		rs, err := loadReplySettings(tr)
		if err != nil {
			return err
		}
		rs.Owner = "dana@example.com"
		if err := writeJSON(tr, replySettingsPath, rs); err != nil {
			return err
		}
		s, err := loadMailSettings(tr)
		if err != nil {
			return err
		}
		s.OwnersOnly = false
		return writeJSON(tr, mailSettingsPath, s)
	}); err != nil {
		t.Fatal(err)
	}

	r.pass()
	tree := mustTree(t, r.c, r.w.ID)
	if left := tree.List(heldMailDir); len(left) != 0 {
		t.Fatalf("held mail left %v", left)
	}
	th, _ = r.c.thread(anyDevice, r.w.ID, th.ID)
	if d := th.entry(e.ID).Draft; d.State != draftDiscarded || d.Discarded == nil {
		t.Fatalf("the draft %+v", d)
	}
	if rec, err := loadSend(tree, e.Draft.SendID); err != nil || rec.State != sendDiscarded || tree.Has(sendBytes(rec.ID)) {
		t.Fatalf("the draft's record %+v %v", rec, err)
	}
	if q := th.entry(qID); q.State != questionClosed {
		t.Fatalf("the question %+v", q)
	}
	if m := th.entry(heldID).Mail; m.Held != heldDropped || th.status() == StatusHeld {
		t.Fatalf("the held mail %+v, thread %s", m, th.status())
	}
	rs, _ := loadReplySettings(tree)
	s, _ := loadMailSettings(tree)
	if rs.Owner != "" || !s.OwnersOnly {
		t.Fatalf("settings %+v %+v", rs, s)
	}
	if n := r.send.count(r.send.posts, e.Draft.MessageID); n != 0 {
		t.Fatalf("the discarded draft was posted %d times", n)
	}

	// Once: a later pass changes nothing.
	version := tree.Version()
	r.pass()
	if v := mustTree(t, r.c, r.w.ID).Version(); v != version {
		t.Fatalf("the tree moved from %d to %d", version, v)
	}
}
