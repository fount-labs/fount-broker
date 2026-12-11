package coordinator

import (
	"log"
	"maps"
	"slices"
	"strings"
	"time"
)

// An account's verified email (email-only-agents.md C1). Who may email a
// worker, and whom it emails, are its owners (owners.go), each by the one
// address their Cloud credential's eml claim says Clerk verified. That claim
// comes with each client channel (Caller.Email), so the coordinator keeps the
// last one each of an account's devices connected with. A team list's member
// emails are never used for this: an admin's signed list may name any
// address for any member.
//
// An address counts only through a device the worker admits: a device of the
// member in its team's list, or of a solo worker. Fount's control plane signs
// the credential, so it could mint one for any account with any eml; but the
// channel proves the device key, and a device only joins a team with the
// member's passkey. A minted credential's device is admitted nowhere, so its
// address never becomes an owner.

// maxEmailDevices bounds the devices an account's emails are kept for: a
// device minted credentials connect from is admitted nowhere, and mustn't
// grow the state.
const maxEmailDevices = 32

// AccountEmail is the verified email a device last connected with.
type AccountEmail struct {
	Email string    `json:"email"`
	At    time.Time `json:"at"`
}

// noteVerifiedEmail keeps email as the verified email account's device
// connected with, when it is one and isn't kept already, and has the mail
// loop pass over the workers whose owners that may change. An empty email
// changes nothing: a credential without the claim says nothing about the
// address.
func (c *Coordinator) noteVerifiedEmail(account, device, email string) {
	email = mailboxAddress(strings.ToLower(strings.TrimSpace(email)))
	if account == "" || device == "" || email == "" || !isEmail(email) {
		return
	}
	c.mu.Lock()
	byDevice := c.state.AccountEmails[account]
	if cur, ok := byDevice[device]; ok && cur.Email == email {
		c.mu.Unlock()
		return
	}
	next := maps.Clone(byDevice)
	if next == nil {
		next = map[string]AccountEmail{}
	}
	next[device] = AccountEmail{Email: email, At: c.now().UTC()}
	for len(next) > maxEmailDevices {
		delete(next, oldestDevice(next))
	}
	if c.state.AccountEmails == nil {
		c.state.AccountEmails = map[string]map[string]AccountEmail{}
	}
	c.state.AccountEmails[account] = next
	if err := c.state.Save(c.cfg.StateDir); err != nil {
		if byDevice != nil {
			c.state.AccountEmails[account] = byDevice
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

func oldestDevice(byDevice map[string]AccountEmail) string {
	var oldest string
	for d, e := range byDevice {
		if oldest == "" || e.At.Before(byDevice[oldest].At) {
			oldest = d
		}
	}
	return oldest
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

// verifiedEmail is the verified email account last connected with from
// one of devices, or empty. Called with c.mu held.
func (c *Coordinator) verifiedEmail(account string, devices []string) string {
	var out AccountEmail
	for _, d := range devices {
		if e, ok := c.state.AccountEmails[account][d]; ok && e.At.After(out.At) {
			out = e
		}
	}
	return out.Email
}

// emailOn is the verified email account last connected with from a device
// worker w admits for it, or empty. A solo worker made with no device (the
// test API's) admits each of its account's. Called with c.mu held.
func (c *Coordinator) emailOn(w *Worker, account string) string {
	if w.Team == "" {
		if w.Account != account {
			return ""
		}
		if len(w.Devices) == 0 {
			return c.verifiedEmail(account, slices.Collect(maps.Keys(c.state.AccountEmails[account])))
		}
		return c.verifiedEmail(account, workerDeviceIDs(w.Devices))
	}
	st, err := c.teamState(w.Team)
	if err != nil {
		return ""
	}
	var devices []string
	for _, m := range st.members {
		if m.Account == account && m.reaches(w.ID) {
			devices = append(devices, memberDeviceIDs(m)...)
		}
	}
	return c.verifiedEmail(account, devices)
}

func workerDeviceIDs(ds []Device) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.ID)
	}
	return out
}

func memberDeviceIDs(m *Member) []string {
	out := make([]string, 0, len(m.Devices))
	for _, d := range m.Devices {
		out = append(out, d.ID)
	}
	return out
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
