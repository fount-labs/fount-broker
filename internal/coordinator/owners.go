package coordinator

import (
	"errors"
	"slices"
	"strings"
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
// (accountemail.go). Anyone without one isn't an owner. An address at the
// worker's own mail domain never is.

// ownersOf are the owners of workerID, whose address is address, lower-case,
// sorted, each once.
func (c *Coordinator) ownersOf(workerID, address string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ownersLocked(workerID, address)
}

// ownersLocked is ownersOf with c.mu held.
func (c *Coordinator) ownersLocked(workerID, address string) []string {
	w, ok := c.state.Workers[workerID]
	if !ok {
		return nil
	}
	var accounts []string
	if w.Team == "" {
		accounts = append(accounts, w.Account)
	} else {
		st, err := c.teamState(w.Team)
		if err != nil || st.deleted {
			return nil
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
	return out
}

// isOwner says addr is one of owners.
func isOwner(owners []string, addr string) bool {
	return slices.ContainsFunc(owners, func(o string) bool { return strings.EqualFold(o, strings.TrimSpace(addr)) })
}

// treeOwners are the owners of workerID, whose tree t is, or none when it
// has no mailbox.
func (c *Coordinator) treeOwners(t *Tree, workerID string) ([]string, error) {
	mb, err := loadMailbox(t)
	if errors.Is(err, ErrNoMailbox) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c.ownersOf(workerID, mb.Address), nil
}
