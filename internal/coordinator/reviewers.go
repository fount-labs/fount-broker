package coordinator

// reviewers are the addresses a notice goes to: the worker's owners
// (owners.go).
func (c *Coordinator) reviewers(workerID string, mb *Mailbox) []string {
	return c.ownersOf(workerID, mb.Address)
}

// memberAddresses are the worker's owners: its members who reach it, by
// their verified emails.
func (c *Coordinator) memberAddresses(workerID string) []string {
	return c.ownersOf(workerID, "")
}
