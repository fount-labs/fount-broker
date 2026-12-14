package policy

import (
	"testing"

	"golang.org/x/mod/semver"
)

// A floor that isn't a full tag would refuse every release (MailEdgeMinTag)
// or fail the broker's start (CoordinatorMinTag).
func TestReleaseFloorsAreFullTags(t *testing.T) {
	for name, tag := range map[string]string{"MailEdgeMinTag": MailEdgeMinTag, "CoordinatorMinTag": CoordinatorMinTag} {
		if !semver.IsValid(tag) || semver.Canonical(tag) != tag {
			t.Errorf("%s = %q, not vMAJOR.MINOR.PATCH", name, tag)
		}
	}
}
