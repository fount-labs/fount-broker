package coordinator

// memberAddresses are the worker's owners: its members who reach it, by
// their verified emails.
func (c *Coordinator) memberAddresses(workerID string) []string {
	return c.ownersOf(workerID, "")
}
