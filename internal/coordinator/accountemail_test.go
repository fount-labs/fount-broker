package coordinator

import (
	"fmt"
	"testing"
	"time"
)

func TestAccountHandlerKeepsTheVerifiedEmail(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	me := newTestDevice(t)
	caller := me.caller("acme")
	devices := []string{caller.Device}
	email := func() string {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.verifiedEmail("acme", devices)
	}

	caller.Email = ""
	c.AccountHandler(caller)
	if got := email(); got != "" {
		t.Fatalf("no claim kept %q", got)
	}

	caller.Email = " Dana@Example.com "
	c.AccountHandler(caller)
	if got := email(); got != "dana@example.com" {
		t.Fatalf("verified email %q", got)
	}

	// A connection without the claim keeps what was there.
	caller.Email = ""
	c.AccountHandler(caller)
	if got := email(); got != "dana@example.com" {
		t.Fatalf("an empty claim changed it to %q", got)
	}

	caller.Email = "dana@new.example"
	c.AccountHandler(caller)
	if got := email(); got != "dana@new.example" {
		t.Fatalf("changed email %q", got)
	}

	// It survives a restart.
	s, err := LoadState(c.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.AccountEmails["acme"][caller.Device].Email; got != "dana@new.example" {
		t.Fatalf("after loading, %q", got)
	}
}

// A credential Fount's control plane mints for an account, naming any eml,
// connects from a device that account never admitted: its address must never
// become an owner, nor displace the owner's.
func TestAMintedCredentialsEmailNeverOwnsAWorker(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	const addr = "ap@fountbox.com"
	owner, minted := newTestDevice(t), newTestDevice(t)

	solo, err := c.CreateWorkerFor(owner.caller("acme"))
	if err != nil {
		t.Fatal(err)
	}
	tt := newTestTeam(t, c, "acme")
	tt.set("m_admin", "acme", RoleAdmin, owner)
	if err := tt.push(owner, "acme", nil); err != nil {
		t.Fatal(err)
	}
	team, err := tt.addWorker(owner, "acme", mustDEK(t))
	if err != nil {
		t.Fatal(err)
	}

	connect := func(d testDevice, email string) {
		caller := d.caller("acme")
		caller.Email = email
		c.AccountHandler(caller)
	}
	connect(owner, "dana@example.com")
	connect(minted, "mallory@evil.example")
	for _, w := range []Worker{solo, team} {
		if got := fmt.Sprint(c.ownersOf(w.ID, addr)); got != "[dana@example.com]" {
			t.Fatalf("%s after a minted connect: %s", w.ID, got)
		}
	}

	// Nor before the owner's device has said anything.
	c2, _ := newTestCoordinator(t, "ok", time.Minute)
	w2, err := c2.CreateWorkerFor(owner.caller("acme"))
	if err != nil {
		t.Fatal(err)
	}
	caller := minted.caller("acme")
	caller.Email = "mallory@evil.example"
	c2.AccountHandler(caller)
	if got := c2.ownersOf(w2.ID, addr); len(got) != 0 {
		t.Fatalf("a minted connect alone owns it: %v", got)
	}
}

func TestAnAccountsEmailsAreKeptForBoundedDevices(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	first := newTestDevice(t).caller("acme")
	first.Email = "first@example.com"
	c.AccountHandler(first)
	for range maxEmailDevices {
		caller := newTestDevice(t).caller("acme")
		caller.Email = "mallory@evil.example"
		c.AccountHandler(caller)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.state.AccountEmails["acme"]); n != maxEmailDevices {
		t.Fatalf("%d devices kept", n)
	}
	if _, ok := c.state.AccountEmails["acme"][first.Device]; ok {
		t.Fatal("the oldest device's email outlived the bound")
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
		got := c.verifiedEmail("acme", []string{caller.Device})
		c.mu.Unlock()
		if got != want {
			t.Errorf("%q kept as %q, want %q", in, got, want)
		}
	}

	// A bare +tag isn't an address to send from; it's kept as it came.
	caller.Email = "+fount@gmail.com"
	c.AccountHandler(caller)
	if got := c.state.AccountEmails["acme"][caller.Device].Email; got != "+fount@gmail.com" {
		t.Errorf("a tag with no base kept as %q", got)
	}
}
