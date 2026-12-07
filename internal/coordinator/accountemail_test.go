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
