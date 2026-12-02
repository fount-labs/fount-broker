package coordinator

import (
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

// A reply.json from before one setting per worker loads as what it did:
// full and full_owner had a reviewer approve every reply, so they are full
// with sign-off; off, unset and notify are notify.
func TestOldReplySettingsLoadAsWhatTheyDid(t *testing.T) {
	for mode, want := range map[string]replySettings{
		"full":       {V: 2, Mode: modeFull, SignOff: true, Owner: "dana@example.com", Revision: 4},
		"full_owner": {V: 2, Mode: modeFull, SignOff: true, Owner: "dana@example.com", Revision: 4},
		"notify":     {V: 2, Mode: modeNotify, Owner: "dana@example.com", Revision: 4},
		"off":        {V: 2, Mode: modeNotify, Owner: "dana@example.com", Revision: 4},
		"":           {V: 2, Mode: modeNotify, Owner: "dana@example.com", Revision: 4},
	} {
		t.Run(mode, func(t *testing.T) {
			r := newSendRig(t, modeNotify)
			err := r.c.change(r.w.ID, anyDevice, func(tr *Tree) error {
				return tr.Write(replySettingsPath, []byte(`{"mode":"`+mode+`","owner":"dana@example.com","revision":4}`))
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

// Letting out more needs the disclosure accepted, which is kept with when
// and where, and notify has no sign-off. Each change shows on the thread's
// header.
func TestSetReplyModeAsksForTheDisclosureAndSignOff(t *testing.T) {
	r := newSendRig(t, modeNotify)
	th, _ := r.drafted()
	set := func(id string, a replyModeArgs) OpResult {
		t.Helper()
		a.BaseRevision = r.replySettings().Revision
		return r.workerOp(r.w.ID, id, "setReplyMode", a)
	}
	full := replyModeArgs{Mode: modeFull, SignOff: true, Owner: "dana@example.com"}
	if res := set("op_1", full); res.OK || res.Code != CodeNeedsDisclosure {
		t.Fatalf("full without the disclosure: %+v", res)
	}
	if rs := r.replySettings(); rs.Mode != modeNotify || rs.Disclosure != nil {
		t.Fatalf("a refused change landed: %+v", rs)
	}
	full.AcceptDisclosure = true
	if res := set("op_3", full); !res.OK {
		t.Fatalf("full: %+v", res)
	}
	rs := r.replySettings()
	if rs.Mode != modeFull || !rs.SignOff || rs.Disclosure == nil || rs.Disclosure.Device != anyDevice || rs.Disclosure.At.IsZero() || rs.Lowered != 0 {
		t.Fatalf("on full: %+v", rs)
	}
	if h, _ := r.c.thread(anyDevice, r.w.ID, th.ID); h.header().ReplyMode != modeFull || !h.header().SignOff {
		t.Fatalf("the header: %+v", h.header())
	}
	// Dropping sign-off lets out more again.
	if res := set("op_5", replyModeArgs{Mode: modeFull}); res.OK || res.Code != CodeNeedsDisclosure {
		t.Fatalf("full without sign-off, without the disclosure: %+v", res)
	}
	if res := set("op_6", replyModeArgs{Mode: modeFull, AcceptDisclosure: true}); !res.OK {
		t.Fatalf("full without sign-off: %+v", res)
	}
	if rs := r.replySettings(); rs.Mode != modeFull || rs.SignOff || rs.Lowered != 0 {
		t.Fatalf("without sign-off: %+v", rs)
	}
	if h, _ := r.c.thread(anyDevice, r.w.ID, th.ID); h.header().ReplyMode != modeFull || h.header().SignOff {
		t.Fatalf("the header: %+v", h.header())
	}
	if res := set("op_4", replyModeArgs{Mode: modeNotify, SignOff: true}); !res.OK {
		t.Fatalf("notify: %+v", res)
	}
	if rs := r.replySettings(); rs.Mode != modeNotify || rs.SignOff || rs.Lowered != rs.Revision || rs.Disclosure == nil {
		t.Fatalf("on notify: %+v", rs)
	}
	if h, _ := r.c.thread(anyDevice, r.w.ID, th.ID); h.header().ReplyMode != modeNotify || h.header().SignOff {
		t.Fatalf("the header: %+v", h.header())
	}
}

// Setting up mail refuses full_owner, gone, and doesn't need an owner.
func TestMailSetupReplyNeedsNoOwner(t *testing.T) {
	s := vectorSetup()
	s.Reply = SetupReply{Mode: modeNotify}
	if err := s.check(); err != nil {
		t.Fatalf("notify without an owner: %v", err)
	}
}
