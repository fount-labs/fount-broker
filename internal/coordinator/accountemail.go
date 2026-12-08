package coordinator

import (
	"log"
	"strings"
	"time"
)

// An account's verified email (email-only-agents.md C1). Who may email a
// worker, and whom it emails, are its owners (owners.go), each by the one
// address their Cloud credential's eml claim says Clerk verified. That claim
// comes with each client channel (Caller.Email), so the coordinator keeps the
// last one each account connected with. A team list's member emails are never
// used for this: an admin's signed list may name any address for any member.

// AccountEmail is the verified email an account last connected with.
type AccountEmail struct {
	Email string    `json:"email"`
	At    time.Time `json:"at"`
}

// noteVerifiedEmail keeps email as account's verified email, when it is one
// and isn't kept already, and has the mail loop pass over the workers whose
// owners that may change. An empty email changes nothing: a credential
// without the claim says nothing about the address.
func (c *Coordinator) noteVerifiedEmail(account, email string) {
	email = mailboxAddress(strings.ToLower(strings.TrimSpace(email)))
	if account == "" || email == "" || !isEmail(email) {
		return
	}
	c.mu.Lock()
	if cur, ok := c.state.AccountEmails[account]; ok && cur.Email == email {
		c.mu.Unlock()
		return
	}
	if c.state.AccountEmails == nil {
		c.state.AccountEmails = map[string]AccountEmail{}
	}
	was, had := c.state.AccountEmails[account]
	c.state.AccountEmails[account] = AccountEmail{Email: email, At: c.now().UTC()}
	if err := c.state.Save(c.cfg.StateDir); err != nil {
		if had {
			c.state.AccountEmails[account] = was
		} else {
			delete(c.state.AccountEmails, account)
		}
		c.mu.Unlock()
		log.Printf("account %s: its verified email isn't kept: %v", account, err)
		return
	}
	ids := c.accountWorkers(account)
	c.mu.Unlock()
	if c.mail != nil {
		for _, id := range ids {
			c.mail.kick(id)
		}
	}
}

// mailboxAddress is the address Gmail sends from for email: a Gmail
// address without its +tag. Gmail delivers every +tag to the one mailbox but
// sends only from the base address, so an owner who signed in with
// dana+fount@gmail.com could never email the agent as that address, and
// proving the tagged address proves the mailbox. Other domains are left
// alone: what a tag means there is up to the provider.
func mailboxAddress(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || (domain != "gmail.com" && domain != "googlemail.com") {
		return email
	}
	if base, _, tagged := strings.Cut(local, "+"); tagged && base != "" {
		return base + "@" + domain
	}
	return email
}

// verifiedEmail is the verified email account last connected with, or
// empty. Called with c.mu held.
func (c *Coordinator) verifiedEmail(account string) string {
	return c.state.AccountEmails[account].Email
}

// accountWorkers are the workers whose owners account may be among: its own
// not yet in a team, and every worker of a team it is a member of. Called
// with c.mu held.
func (c *Coordinator) accountWorkers(account string) []string {
	teams := map[string]bool{}
	for id := range c.state.Teams {
		st, err := c.teamState(id)
		if err != nil {
			continue
		}
		for _, m := range st.members {
			if m.Account == account {
				teams[id] = true
			}
		}
	}
	var out []string
	for id, w := range c.state.Workers {
		if teams[w.Team] || w.Team == "" && w.Account == account {
			out = append(out, id)
		}
	}
	return out
}
