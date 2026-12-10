package coordinator

import (
	"cmp"
	"errors"
	"log"
	"slices"
	"strings"
	"time"
)

// A worker's owners (email-only-agents.md C1, new-tab-agent-threads.md P1):
// the only people whose email starts its work and the only people it emails.
// They are worked out, never entered:
//
//   - a worker in a team: each member who reaches it (an admin, or a member
//     whose list names it or every worker), has joined with an account and a
//     device, and holds a seat;
//   - a worker no list has put in a team yet (the dev and test API's): its
//     account;
//
// each by the verified email their account last connected with
// (accountemail.go). Anyone without one isn't an owner. Then the addresses
// an admin added to the worker (senders.go), each treated as an owner for
// mail. An address at the worker's own mail domain never is, nor an added
// one at a Fount mail domain.

// ownersOf are the owners of workerID, whose address is address, lower-case,
// each once: the derived owners sorted, then the added senders.
func (c *Coordinator) ownersOf(workerID, address string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ownersLocked(workerID, address)
}

// ownersLocked is ownersOf with c.mu held.
func (c *Coordinator) ownersLocked(workerID, address string) []string {
	owners, _ := c.ownersKnownLocked(workerID, address)
	return owners
}

// ownersKnown is ownersOf, or an error when its team's state can't be read
// and nothing is known of them.
func (c *Coordinator) ownersKnown(workerID, address string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ownersKnownLocked(workerID, address)
}

// ownersKnownLocked is ownersKnown with c.mu held: the derived owners,
// sorted, then the added senders who aren't among them, each once.
func (c *Coordinator) ownersKnownLocked(workerID, address string) ([]string, error) {
	owners, senders, err := c.ownersSplitLocked(workerID, address)
	if err != nil {
		return nil, err
	}
	return append(owners, senders...), nil
}

// ownersSplit is ownersKnown as its two parts: the owners worked out from
// the team or account, and the added senders who aren't among them.
func (c *Coordinator) ownersSplit(workerID, address string) (owners, senders []string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ownersSplitLocked(workerID, address)
}

// ownersSplitLocked is ownersSplit with c.mu held.
func (c *Coordinator) ownersSplitLocked(workerID, address string) (owners, senders []string, err error) {
	owners, err = c.derivedOwnersLocked(workerID, address)
	if err != nil {
		return nil, nil, err
	}
	w, ok := c.state.Workers[workerID]
	if !ok || owners == nil && c.teamGone(w) {
		return owners, nil, nil
	}
	for _, s := range w.Senders {
		d := domainOf(s)
		if slices.Contains(owners, s) || slices.Contains(senders, s) || fountMailDomain(d) || strings.EqualFold(d, domainOf(address)) {
			continue
		}
		senders = append(senders, s)
	}
	return owners, senders, nil
}

// derivedOwners is derivedOwnersLocked, taking c.mu.
func (c *Coordinator) derivedOwners(workerID, address string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	owners, _ := c.derivedOwnersLocked(workerID, address)
	return owners
}

// derivedOwnersLocked are the owners worked out from the worker's team or
// account, sorted, each once: no added senders. An account with no
// verified email kept yet isn't an owner until it connects. Called with
// c.mu held.
func (c *Coordinator) derivedOwnersLocked(workerID, address string) ([]string, error) {
	w, ok := c.state.Workers[workerID]
	if !ok {
		return nil, nil
	}
	var accounts []string
	if w.Team == "" {
		accounts = append(accounts, w.Account)
	} else {
		st, err := c.teamState(w.Team)
		if err != nil {
			return nil, err
		}
		if st.deleted {
			return nil, nil
		}
		unseated := c.unseated(w.Team, st, c.now())
		for _, m := range st.members {
			if m.Account != "" && len(m.Devices) > 0 && m.reaches(workerID) && !unseated[m.ID] {
				accounts = append(accounts, m.Account)
			}
		}
	}
	var out []string
	for _, a := range accounts {
		addr := c.verifiedEmail(a)
		if addr == "" || slices.Contains(out, addr) || strings.EqualFold(domainOf(addr), domainOf(address)) {
			continue
		}
		out = append(out, addr)
	}
	slices.Sort(out)
	return out, nil
}

// isOwner says addr is one of owners.
func isOwner(owners []string, addr string) bool {
	return slices.ContainsFunc(owners, func(o string) bool { return strings.EqualFold(o, strings.TrimSpace(addr)) })
}

// licenseOf is the license whose owners' proof w shares: the edge proves an
// owner once for every address under one license. Called with c.mu held.
func licenseOf(w *Worker) string {
	return cmp.Or(w.License, w.Account)
}

// noteProved records that owner's signed mail passed decide on workerID, so
// the edge has proved them for its license.
func (c *Coordinator) noteProved(workerID, owner string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.state.Workers[workerID]
	if !ok {
		return
	}
	license := licenseOf(w)
	if _, ok := c.state.ProvedOwners[license][owner]; ok {
		return
	}
	if c.state.ProvedOwners == nil {
		c.state.ProvedOwners = map[string]map[string]time.Time{}
	}
	if c.state.ProvedOwners[license] == nil {
		c.state.ProvedOwners[license] = map[string]time.Time{}
	}
	c.state.ProvedOwners[license][owner] = now.UTC()
	if err := c.state.Save(c.cfg.StateDir); err != nil {
		delete(c.state.ProvedOwners[license], owner)
		log.Printf("worker %s: an owner's proof isn't kept: %v", workerID, err)
	}
}

// mailableOwners are the owners of workerID, whose address is address, that
// it may email: those the edge has proved.
func (c *Coordinator) mailableOwners(workerID, address string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.state.Workers[workerID]
	if !ok {
		return nil
	}
	proved := c.state.ProvedOwners[licenseOf(w)]
	var out []string
	for _, o := range c.ownersLocked(workerID, address) {
		if _, ok := proved[o]; ok {
			out = append(out, o)
		}
	}
	return out
}

// treeMailable is mailableOwners for the worker whose tree t is, or none
// when it has no mailbox.
func (c *Coordinator) treeMailable(t *Tree, workerID string) ([]string, error) {
	mb, err := loadMailbox(t)
	if errors.Is(err, ErrNoMailbox) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c.mailableOwners(workerID, mb.Address), nil
}

// teamGone says w's team was deleted: nobody emails its workers, added
// senders neither. Called with c.mu held.
func (c *Coordinator) teamGone(w *Worker) bool {
	if w.Team == "" {
		return false
	}
	st, err := c.teamState(w.Team)
	return err == nil && st.deleted
}
