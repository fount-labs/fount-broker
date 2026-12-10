package coordinator

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/fount-labs/fount-broker/internal/mail"
)

// Since the security review (2026-11-19, H1) the edge takes an enrolled
// worker's owner list and pause only from its coordinator: POST
// /coordinator/routing and POST /coordinator/pause, signed by the current
// generation's key. The device's PUT /routing and passkey POST /pause refuse
// it. Each mail pass over the worker, once its mailbox is enrolled, sends the
// edge its owners when they aren't what the edge took last
// (MailSettings.EdgeOwners), and its pause when PauseUnsent says so, clearing
// that only once the edge has answered and only if nothing changed it
// meanwhile. A team's list changing kicks its workers' passes (teamlog.go),
// and so do an owner's verified email changing (accountemail.go) and an
// admin changing the worker's added senders (senders.go).

// maxRoutingTries bounds the versions one pass tries when the edge says a
// version is stale: it holds a newer list than the coordinator knows, as when
// a device wrote one before the worker moved to Cloud. The highest version
// tried is kept, so the next pass goes on from there.
const maxRoutingTries = 8

// sendOwedSettings sends the edge what it hasn't taken of w's pause and
// owner list: its owners as they stand (owners.go). It returns the settings
// as read, for the pass to compare the edge's listing with.
func (c *Coordinator) sendOwedSettings(ctx context.Context, w Worker) (*MailSettings, error) {
	var s *MailSettings
	var mb *Mailbox
	if err := c.view(w.ID, anyDevice, func(t *Tree) (err error) {
		if s, err = loadMailSettings(t); err != nil {
			return err
		}
		// The state's copy of the added senders follows the tree's, in
		// case keeping it after a change failed.
		ss, err := loadSenderSettings(t)
		if err != nil {
			return err
		}
		c.syncSenders(w.ID, ss)
		mb, err = loadMailbox(t)
		if errors.Is(err, ErrNoMailbox) {
			mb, err = nil, nil
		}
		return err
	}); err != nil {
		return nil, err
	}
	if c.mail.service.Generation() == 0 || mb == nil {
		// Not enrolled: the edge takes these only from a coordinator.
		return s, nil
	}
	var errs []error
	if s.PauseUnsent {
		if err := c.sendPause(ctx, w, s); err != nil {
			errs = append(errs, fmt.Errorf("pause: %w", err))
		}
	}
	derived, senders, err := c.ownersSplit(w.ID, mb.Address)
	if err != nil {
		// Nothing is known of the owners: the edge keeps the list it has
		// until a later pass can read them.
		log.Printf("worker %s: owners not sent: %v", w.ID, err)
		return s, errors.Join(errs...)
	}
	next, more := nextOwners(s.EdgeOwners, append(derived, senders...))
	if !s.OwnersSent || !slices.Equal(next, s.EdgeOwners) || !slices.Equal(sendersIn(next, senders), s.EdgeSenders) {
		took, err := c.sendRouting(ctx, w, s, next, senders)
		if err != nil {
			errs = append(errs, fmt.Errorf("owners: %w", err))
		}
		if took && more {
			// The next owner waits for the next pass, which is now.
			c.mail.kick(w.ID)
		}
	}
	return s, errors.Join(errs...)
}

func (c *Coordinator) sendPause(ctx context.Context, w Worker, s *MailSettings) error {
	if err := c.mail.service.SetPaused(ctx, w.Mailbox, s.Paused); err != nil {
		return err
	}
	return c.changeMailSettings(w.ID, func(cur *MailSettings) bool {
		if cur.PausedRev != s.PausedRev || !cur.PauseUnsent {
			return false
		}
		cur.PauseUnsent = false
		return true
	})
}

// sendRouting writes w's owner list, owners, marking those of them among
// senders as added senders (the edge sends owner notices only to the rest).
// It reports whether the edge took a list with a new owner in it.
//
// An owner is proved only by their own domain's signature
// (owner-signer-confirmation.md: no other signer for launch). The edge keeps
// a signer it recorded before for an owner a list names without one, and
// mail it admits by that signer decide drops, so each owner is sent with
// their own domain, which clears it.
func (c *Coordinator) sendRouting(ctx context.Context, w Worker, s *MailSettings, owners, senders []string) (bool, error) {
	version := s.RoutingVersion + 1
	added := !isSubset(owners, s.EdgeOwners)
	var err error
	for tries := 0; tries < maxRoutingTries; {
		err = c.mail.service.SetRouting(ctx, w.Mailbox, version, owners, sendersIn(owners, senders), ownSigners(owners))
		switch {
		case mail.StaleRouting(err):
			version++
			tries++
			continue
		case mail.OwnerLimit(err) && added:
			// The edge's queue of owner notices is full: the new owner
			// waits for a later pass, and the rest of the list goes now.
			log.Printf("worker %s: the edge's owner-notice limit holds a new owner back for now", w.ID)
			owners = slices.DeleteFunc(slices.Clone(owners), func(a string) bool { return !slices.Contains(s.EdgeOwners, a) })
			added = false
			if s.OwnersSent && slices.Equal(owners, s.EdgeOwners) && slices.Equal(sendersIn(owners, senders), s.EdgeSenders) {
				return false, nil
			}
			continue
		}
		break
	}
	switch {
	case err == nil:
		return added, c.changeMailSettings(w.ID, func(cur *MailSettings) bool {
			cur.RoutingVersion = max(cur.RoutingVersion, version)
			cur.EdgeOwners, cur.EdgeSenders, cur.OwnersSent = owners, sendersIn(owners, senders), true
			return true
		})
	case mail.StaleRouting(err):
		// version is one past the last the edge refused.
		refused := version - 1
		if kept := c.changeMailSettings(w.ID, func(cur *MailSettings) bool {
			if cur.RoutingVersion >= refused {
				return false
			}
			cur.RoutingVersion = refused
			return true
		}); kept != nil {
			return false, errors.Join(err, kept)
		}
	}
	return false, err
}

// ownSigners maps each of owners to their own address's domain: the edge
// clears any other signer it recorded for them. An owner whose domain the
// edge won't take as a signer (validSignerDomain), as an IDN, goes without
// one rather than having the edge refuse the whole list.
func ownSigners(owners []string) map[string]string {
	var out map[string]string
	for _, o := range owners {
		if d := domainOf(o); validSignerDomain(d) {
			if out == nil {
				out = make(map[string]string, len(owners))
			}
			out[o] = d
		}
	}
	return out
}

// validSignerDomain is the edge's routing.ValidSignerDomain: a lowercase DNS
// domain of at least two labels, each letters, digits and inner hyphens,
// what a DKIM d= can be.
func validSignerDomain(d string) bool {
	labels := strings.Split(d, ".")
	if len(d) > 253 || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// edgeMaxOwners is the most owners the edge takes on one list.
const edgeMaxOwners = 256

// nextOwners is the owner list the next routing write carries, given those
// the edge took last and the owners as they stand: those taken who still
// are, at once, then at most one new one. A new owner queues a notice to every
// owner the edge has proved, and a full queue refuses the whole list; one at a
// time, a refusal costs only that one (sendRouting drops it and tries again
// later). more says owners remain to add after this write. The list stays
// within the edge's limit, and in wanted's order.
func nextOwners(taken, wanted []string) (next []string, more bool) {
	next = []string{}
	for _, a := range wanted {
		if slices.Contains(taken, a) && len(next) < edgeMaxOwners {
			next = append(next, a)
		}
	}
	added := false
	for _, a := range wanted {
		if slices.Contains(next, a) || len(next) >= edgeMaxOwners {
			continue
		}
		if added {
			return sortedOwners(next), true
		}
		next, added = append(next, a), true
	}
	return sortedOwners(next), false
}

func sortedOwners(owners []string) []string {
	slices.Sort(owners)
	return owners
}

func isSubset(a, b []string) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

// takeEdgePause takes in the edge's pause, as its listing said, when the
// worker owes the edge no pause of its own: a pause from before the worker
// was enrolled, or the edge's own. s is the settings the pass read.
func (c *Coordinator) takeEdgePause(w Worker, s *MailSettings, edge *bool) error {
	if s == nil || edge == nil || s.PauseUnsent || s.Paused == *edge {
		return nil
	}
	return c.changeMailSettings(w.ID, func(cur *MailSettings) bool {
		if cur.PauseUnsent || cur.PausedRev != s.PausedRev || cur.Paused == *edge {
			return false
		}
		cur.Paused = *edge
		cur.PausedRev++
		return true
	})
}

// changeMailSettings applies fn to w's settings and keeps them when it says
// it changed them.
func (c *Coordinator) changeMailSettings(workerID string, fn func(*MailSettings) bool) error {
	return c.change(workerID, anyDevice, func(t *Tree) error {
		s, err := loadMailSettings(t)
		if err != nil {
			return err
		}
		if !fn(s) {
			return nil
		}
		return writeJSON(t, mailSettingsPath, s)
	})
}
