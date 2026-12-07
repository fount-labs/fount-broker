package coordinator

import (
	"fmt"
	"testing"
	"time"
)

func TestOwnersAreTheMembersWhoReachTheWorkerByVerifiedEmail(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	admin, maria, sam, noEmail := newTestDevice(t), newTestDevice(t), newTestDevice(t), newTestDevice(t)
	tt := newTestTeam(t, c, "acme")
	tt.set("m_admin", "acme", RoleAdmin, admin)
	if err := tt.push(admin, "acme", nil); err != nil {
		t.Fatal(err)
	}
	w, err := tt.addWorker(admin, "acme", mustDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	other, err := tt.addWorker(admin, "acme", mustDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	const addr = "ap@fountbox.com"

	c.noteVerifiedEmail("acme", "Dana@Example.com")
	if got := fmt.Sprint(c.ownersOf(w.ID, addr)); got != "[dana@example.com]" {
		t.Fatalf("an admin alone: %s", got)
	}

	// maria reaches every worker; sam only the other one; one member has
	// no device and one no verified email. The list's own emails, which an
	// admin writes, count for nothing.
	tt.set("m_maria", "maria", RoleReviewer, maria)
	tt.update("m_maria", func(m *ListMember) { m.Email = "outsider@evil.example" })
	tt.set("m_sam", "sam", RoleReviewer, sam)
	tt.update("m_sam", func(m *ListMember) { m.Workers = []string{other.ID} })
	tt.set("m_nodev", "nodev", RoleReviewer)
	tt.set("m_noemail", "noemail", RoleReviewer, noEmail)
	if err := tt.push(admin, "acme", nil); err != nil {
		t.Fatal(err)
	}
	c.noteVerifiedEmail("maria", "maria@example.com")
	c.noteVerifiedEmail("sam", "sam@example.com")
	c.noteVerifiedEmail("nodev", "nodev@example.com")
	if got := fmt.Sprint(c.ownersOf(w.ID, addr)); got != "[dana@example.com maria@example.com]" {
		t.Fatalf("owners of w: %s", got)
	}
	if got := fmt.Sprint(c.ownersOf(other.ID, addr)); got != "[dana@example.com maria@example.com sam@example.com]" {
		t.Fatalf("owners of the other worker: %s", got)
	}

	// An address at the worker's own domain never owns it.
	c.noteVerifiedEmail("maria", "maria@fountbox.com")
	if got := fmt.Sprint(c.ownersOf(w.ID, addr)); got != "[dana@example.com]" {
		t.Fatalf("a fountbox address: %s", got)
	}
	c.noteVerifiedEmail("maria", "maria@example.com")

	// Removing maria, and limiting her away, each take her off.
	tt.update("m_maria", func(m *ListMember) { m.Workers = []string{other.ID} })
	if err := tt.push(admin, "acme", nil); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(c.ownersOf(w.ID, addr)); got != "[dana@example.com]" {
		t.Fatalf("maria limited away: %s", got)
	}
	tt.drop("m_maria")
	if err := tt.push(admin, "acme", nil); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(c.ownersOf(other.ID, addr)); got != "[dana@example.com sam@example.com]" {
		t.Fatalf("maria removed: %s", got)
	}
}

func TestASoloWorkersOwnerIsItsAccount(t *testing.T) {
	c, _ := newTestCoordinator(t, "ok", time.Minute)
	w, err := c.CreateWorker("acct_1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.ownersOf(w.ID, "ap@fountbox.com"); len(got) != 0 {
		t.Fatalf("no verified email yet: %v", got)
	}
	c.noteVerifiedEmail("acct_1", "dana@example.com")
	if got := fmt.Sprint(c.ownersOf(w.ID, "ap@fountbox.com")); got != "[dana@example.com]" {
		t.Fatalf("owners %s", got)
	}
	if got := c.ownersOf("w_missing", "ap@fountbox.com"); got != nil {
		t.Fatalf("a missing worker has %v", got)
	}
}
