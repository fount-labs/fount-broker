package coordinator

import (
	"time"

	"github.com/fount-labs/fount-broker/internal/mail/decide"
)

// licenseSigner is where a signature hash first arrived among a license's
// workers.
type licenseSigner struct {
	Worker string    `json:"worker"`
	At     time.Time `json:"at"`
}

// How long a license keeps a signature hash: the longest a signed Date may be
// behind arrival. A replay older than that is refused by its date anyway.
const licenseSignerKeep = decide.MaxDateAgeSecs * time.Second

// claimSigners records hashes, the usable signatures of a message to
// workerID, for its license, and returns those that first arrived on another
// worker of the license. A message whose recipient isn't signed may not
// reuse one (decide.Worker.SeenElsewhere, fount sender-rules.md): the
// signature proves who sent it but not to which address. An error is the
// record not being kept, and the message waits.
func (c *Coordinator) claimSigners(workerID string, hashes []string, now time.Time) (map[string]bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.state.Workers[workerID]
	if !ok || len(hashes) == 0 {
		return nil, nil
	}
	license := licenseOf(w)
	seen := c.state.LicenseSigners[license]
	changed := false
	for h, s := range seen {
		if now.Sub(s.At) > licenseSignerKeep {
			delete(seen, h)
			changed = true
		}
	}
	elsewhere := map[string]bool{}
	var added []string
	for _, h := range hashes {
		if s, ok := seen[h]; ok {
			if s.Worker != workerID {
				elsewhere[h] = true
			}
			continue
		}
		if seen == nil {
			seen = map[string]licenseSigner{}
			if c.state.LicenseSigners == nil {
				c.state.LicenseSigners = map[string]map[string]licenseSigner{}
			}
			c.state.LicenseSigners[license] = seen
		}
		seen[h] = licenseSigner{Worker: workerID, At: now.UTC()}
		added = append(added, h)
	}
	if !changed && len(added) == 0 {
		return elsewhere, nil
	}
	if err := c.state.Save(c.cfg.StateDir); err != nil {
		for _, h := range added {
			delete(seen, h)
		}
		return nil, err
	}
	return elsewhere, nil
}
