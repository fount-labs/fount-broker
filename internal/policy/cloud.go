package policy

// Fount Cloud's coordinator, reached over the attested client channel
// (package channel): CoordinatorOrigin is its origin, and CoordinatorRepo the
// config repo whose releases it must run. fount-labs/fount-cloud is the
// production coordinator's, whose wrapping key comes from the Cloud vault
// pair. fount-labs/fount-cloud-coordinator is the test coordinator's, whose
// wrapping key is the dev one; it is never pinned here.
const (
	CoordinatorOrigin = "https://coordinator.fount.containers.tinfoil.dev"
	CoordinatorRepo   = "fount-labs/fount-cloud"
	// CoordinatorMinTag is the oldest release of CoordinatorRepo the broker
	// takes. Raise it with each coordinator release that fixes something, so
	// a host can't roll the coordinator back to an older public release.
	CoordinatorMinTag = "v0.1.0"
)
