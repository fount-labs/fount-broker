package coordinator

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"
)

// Added senders (fount docs/plans/allowed-senders.md S1-S2): addresses an
// admin adds to a worker's "Who can email it" list, each treated as an owner
// for mail (owners.go). setSenders {senders, baseRevision} replaces the whole
// list over the revision the admin read; a stale one is WORKER_CHANGED, as
// for setModel.
//
// The list is the worker's setting, kept in its tree beside the model and web
// settings (senders.json), so a removal is counted as a change that takes
// something away (countedtree.go) and a replayed disk can't bring a removed
// sender back. Owners are worked out under c.mu from the state, never from a
// tree, so the state keeps a copy on the worker (Worker.Senders), written
// under the tree's lock after each change and checked against the tree on
// every mail pass (syncSenders). A deleted worker's copy goes with it.

const (
	sendersPath = prefixRecord + "senders.json"
	// maxSenders is the most addresses a worker's list takes.
	maxSenders = 25
)

// senderSettings is the worker's added senders, lower-case, sorted, each
// once.
type senderSettings struct {
	Senders  []string `json:"senders"`
	Revision uint64   `json:"revision"`
}

func loadSenderSettings(t *Tree) (*senderSettings, error) {
	ss := &senderSettings{}
	if _, err := readJSON(t, sendersPath, ss); err != nil {
		return nil, err
	}
	return ss, nil
}

type sendersArgs struct {
	Senders      []string `json:"senders"`
	BaseRevision uint64   `json:"baseRevision"`
}

// fountMailDomain says d is a Fount mail domain: an address there is an
// agent, and agents don't drive each other.
func fountMailDomain(d string) bool {
	d = strings.ToLower(d)
	return d == "fountbox.com" || strings.HasSuffix(d, ".fountbox.com")
}

// cleanSenders is typed as the list keeps it: each address trimmed,
// lower-case, a Gmail one without its +tag (mailboxAddress), sorted, each
// once; or ErrInvalid for one that isn't an email address, one at a Fount
// mail domain, or more than maxSenders.
func cleanSenders(typed []string) ([]string, error) {
	out := []string{}
	for _, s := range typed {
		a, err := mailAddress(s)
		if err != nil {
			return nil, err
		}
		a = mailboxAddress(a)
		if !isEmail(a) {
			return nil, fmt.Errorf("%w: %q isn't an email address", ErrInvalid, strings.TrimSpace(s))
		}
		if fountMailDomain(domainOf(a)) {
			return nil, fmt.Errorf("%w: %s is an email agent's address", ErrInvalid, a)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) > maxSenders {
		return nil, fmt.Errorf("%w: at most %d addresses", ErrInvalid, maxSenders)
	}
	slices.Sort(out)
	return out, nil
}

// applySenders is setSenders {senders, baseRevision}, an admin's: the whole
// list, replaced. An address that is already a derived owner is kept but
// adds nothing while it is one.
func (c *Coordinator) applySenders(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	if err := checkID("op", env.OpID); err != nil {
		return OpResult{}, err
	}
	var a sendersArgs
	if err := decodeArgs(env.Args, &a); err != nil {
		return OpResult{}, err
	}
	senders, err := cleanSenders(a.Senders)
	if err != nil {
		return OpResult{}, err
	}
	hash := argsHash("", env.Kind, a)
	var result OpResult
	var kept *senderSettings
	err = c.changeThen(workerID, device, func(t *Tree) error {
		ops, err := loadOpLog(t, workerOps)
		if err != nil {
			return err
		}
		ss, err := loadSenderSettings(t)
		if err != nil {
			return err
		}
		kept = ss
		if r, ok := retried(ops, env.OpID, hash, 0); ok {
			result = r
			return nil
		}
		mb, err := loadMailbox(t)
		switch {
		case errors.Is(err, ErrNoMailbox):
		case err != nil:
			return err
		default:
			own := domainOf(mb.Address)
			for _, s := range senders {
				if strings.EqualFold(domainOf(s), own) {
					return fmt.Errorf("%w: %s is at this email agent's own domain", ErrInvalid, s)
				}
			}
		}
		if err := stale(a.BaseRevision, ss.Revision); err != nil {
			result = refused(ss.Revision, CodeWorkerChanged)
			result.Detail = err.(refusal).detail
			return nil
		}
		ss.Revision++
		ss.Senders = senders
		result = OpResult{OK: true, Revision: ss.Revision}
		ops[env.OpID] = loggedOp{ArgsHash: hash, Revision: ss.Revision, Result: result, At: time.Now().UTC()}
		if err := writeJSON(t, sendersPath, ss); err != nil {
			return err
		}
		return saveOpLog(t, workerOps, ops)
	}, func() {
		// The owners changed: the mail loop sends the edge the list now.
		if c.syncSenders(workerID, kept) && c.mail != nil {
			c.mail.kick(workerID)
		}
	})
	return result, err
}

// syncSenders keeps ss, the worker's list as its tree has it, on the
// worker in the state, where owners are worked out from. It reports whether
// that changed them. Called with the worker's tree lock held, so the copy
// follows the tree's changes in order.
func (c *Coordinator) syncSenders(workerID string, ss *senderSettings) bool {
	if ss == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.state.Workers[workerID]
	if !ok || slices.Equal(w.Senders, ss.Senders) && w.SendersRevision == ss.Revision {
		return false
	}
	was, wasRev := w.Senders, w.SendersRevision
	w.Senders, w.SendersRevision = slices.Clone(ss.Senders), ss.Revision
	if err := c.state.Save(c.cfg.StateDir); err != nil {
		w.Senders, w.SendersRevision = was, wasRev
		log.Printf("worker %s: its added senders aren't kept on the volume yet: %v", workerID, err)
		return false
	}
	return !slices.Equal(was, ss.Senders)
}

// SenderView is an added sender as the mail view shows it: whether the edge
// has proved them (owners.go noteProved), so the app can say it waits for
// their first email.
type SenderView struct {
	Address string `json:"address"`
	Proved  bool   `json:"proved"`
}

// senderViews are senders, each with whether workerID's license has proved
// them.
func (c *Coordinator) senderViews(workerID string, senders []string) []SenderView {
	c.mu.Lock()
	defer c.mu.Unlock()
	var proved map[string]time.Time
	if w, ok := c.state.Workers[workerID]; ok {
		proved = c.state.ProvedOwners[licenseOf(w)]
	}
	out := make([]SenderView, 0, len(senders))
	for _, s := range senders {
		_, ok := proved[s]
		out = append(out, SenderView{Address: s, Proved: ok})
	}
	return out
}

// sendersIn are those of owners that are among senders, sorted: what a
// routing write marks as added senders.
func sendersIn(owners, senders []string) []string {
	var out []string
	for _, o := range owners {
		if slices.Contains(senders, o) {
			out = append(out, o)
		}
	}
	slices.Sort(out)
	return out
}
