package coordinator

import (
	"fmt"
	"testing"
)

func (r *sendRig) replySettings() replySettings {
	r.t.Helper()
	rs := &replySettings{}
	if err := r.c.view(r.w.ID, anyDevice, func(t *Tree) (err error) {
		rs, err = loadReplySettings(t)
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
	return *rs
}

// Any stored reply mode loads as the one way replies go (permissions.md
// decision 12): by email to whoever asked, without sign-off.
func TestOldReplySettingsLoadAsFull(t *testing.T) {
	want := replySettings{V: 2, Mode: modeFull, Owner: "dana@example.com", Revision: 4}
	for _, stored := range []string{
		`{"mode":"full","owner":"dana@example.com","revision":4}`,
		`{"mode":"full_owner","owner":"dana@example.com","revision":4}`,
		`{"mode":"notify","owner":"dana@example.com","revision":4}`,
		`{"mode":"off","owner":"dana@example.com","revision":4}`,
		`{"owner":"dana@example.com","revision":4}`,
		`{"v":2,"mode":"full","signOff":true,"owner":"dana@example.com","revision":4}`,
		`{"v":2,"mode":"notify","owner":"dana@example.com","revision":4}`,
	} {
		t.Run(stored, func(t *testing.T) {
			r := newSendRig(t, modeFull)
			err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
				return tr.Write(replySettingsPath, []byte(stored))
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := r.replySettings(); got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

// setReplyMode still takes an old Desktop's mode, sign-off and disclosure,
// and ignores them; the owner and firm still change.
func TestSetReplyModeIgnoresTheMode(t *testing.T) {
	r := newSendRig(t, modeFull)
	th, _ := r.drafted()
	set := func(id string, a replyModeArgs) OpResult {
		t.Helper()
		a.BaseRevision = r.replySettings().Revision
		return r.workerOp(r.w.ID, id, "setReplyMode", a)
	}
	for i, a := range []replyModeArgs{
		{Mode: modeNotify, Owner: "dana@example.com", Firm: "Acme"},
		{Mode: modeFull, SignOff: true, Owner: "dana@example.com", Firm: "Acme"},
		{Mode: modeFull, AcceptDisclosure: true, Owner: "dana@example.com", Firm: "Acme"},
	} {
		if res := set(fmt.Sprintf("op_%d", i+1), a); !res.OK {
			t.Fatalf("%+v: %+v", a, res)
		}
		if rs := r.replySettings(); rs.Mode != modeFull || rs.SignOff || rs.Firm != "Acme" {
			t.Fatalf("after %+v: %+v", a, rs)
		}
		if h, _ := r.c.thread(anyDevice, r.w.ID, th.ID); h.header().ReplyMode != modeFull || h.header().SignOff {
			t.Fatalf("the header: %+v", h.header())
		}
	}
}

// Setting up mail takes an old Desktop's notify, and doesn't need an owner.
func TestMailSetupReplyNeedsNoOwner(t *testing.T) {
	s := vectorSetup()
	s.Reply = SetupReply{Mode: modeNotify}
	if err := s.check(); err != nil {
		t.Fatalf("notify without an owner: %v", err)
	}
}
