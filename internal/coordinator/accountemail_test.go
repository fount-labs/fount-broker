package coordinator

import (
	"testing"
	"time"
)

func TestAccountHandlerKeepsTheVerifiedEmail(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	me := newTestDevice(t)
	caller := me.caller("acme")

	caller.Email = ""
	c.AccountHandler(caller)
	if got := c.state.AccountEmails["acme"]; got.Email != "" {
		t.Fatalf("no claim kept %q", got.Email)
	}

	caller.Email = " Dana@Example.com "
	c.AccountHandler(caller)
	c.mu.Lock()
	got := c.verifiedEmail("acme")
	c.mu.Unlock()
	if got != "dana@example.com" {
		t.Fatalf("verified email %q", got)
	}

	// A connection without the claim keeps what was there.
	caller.Email = ""
	c.AccountHandler(caller)
	if got := c.state.AccountEmails["acme"].Email; got != "dana@example.com" {
		t.Fatalf("an empty claim changed it to %q", got)
	}

	caller.Email = "dana@new.example"
	c.AccountHandler(caller)
	if got := c.state.AccountEmails["acme"].Email; got != "dana@new.example" {
		t.Fatalf("changed email %q", got)
	}

	// It survives a restart.
	s, err := LoadState(c.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.AccountEmails["acme"].Email; got != "dana@new.example" {
		t.Fatalf("after loading, %q", got)
	}
}

func TestAGmailTagIsDroppedFromTheVerifiedEmail(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	caller := newTestDevice(t).caller("acme")
	for in, want := range map[string]string{
		"Dana+Fount@Gmail.com":      "dana@gmail.com",
		"dana+a+b@googlemail.com":   "dana@googlemail.com",
		"dana@gmail.com":            "dana@gmail.com",
		"dana+fount@example.com":    "dana+fount@example.com",
		"dana+fount@gmail.com.evil": "dana+fount@gmail.com.evil",
		"dana+fount@mail.gmail.com": "dana+fount@mail.gmail.com",
	} {
		caller.Email = in
		c.AccountHandler(caller)
		c.mu.Lock()
		got := c.verifiedEmail("acme")
		c.mu.Unlock()
		if got != want {
			t.Errorf("%q kept as %q, want %q", in, got, want)
		}
	}

	// A bare +tag isn't an address to send from; it's kept as it came.
	caller.Email = "+fount@gmail.com"
	c.AccountHandler(caller)
	if got := c.state.AccountEmails["acme"].Email; got != "+fount@gmail.com" {
		t.Errorf("a tag with no base kept as %q", got)
	}
}
