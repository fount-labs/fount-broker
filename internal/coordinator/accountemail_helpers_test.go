package coordinator

// noteAccountEmail notes email for each device account has admitted now: a
// member's in any team, or a solo worker's, and a device admitted nowhere,
// which counts only for the test API's workers made with no device.
func (c *Coordinator) noteAccountEmail(account, email string) {
	c.mu.Lock()
	devices := []string{"d_unadmitted"}
	for id := range c.state.Teams {
		st, err := c.teamState(id)
		if err != nil {
			continue
		}
		for _, m := range st.members {
			if m.Account == account {
				devices = append(devices, memberDeviceIDs(m)...)
			}
		}
	}
	for _, w := range c.state.Workers {
		if w.Team == "" && w.Account == account {
			devices = append(devices, workerDeviceIDs(w.Devices)...)
		}
	}
	c.mu.Unlock()
	for _, d := range devices {
		c.noteVerifiedEmail(account, d, email)
	}
}
