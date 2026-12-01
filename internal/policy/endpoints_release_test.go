//go:build !dev

package policy

import "testing"

// A device reaches the proxy through CloudFront; a Cloud runner through the
// NLB's fixed addresses (decision 39). Both are the same proxy's /proxy/.
func TestReleaseProxyBases(t *testing.T) {
	if got, want := FountProxyBase(), "https://api.fount.sh/proxy/"; got != want {
		t.Errorf("FountProxyBase() = %q, want %q", got, want)
	}
	if got, want := RunnerProxyBase(), "https://proxy.fount.sh/proxy/"; got != want {
		t.Errorf("RunnerProxyBase() = %q, want %q", got, want)
	}
	if got, want := TinfoilProxyBase(RunnerProxyBase()), "https://proxy.fount.sh/proxy/v1/"; got != want {
		t.Errorf("TinfoilProxyBase(RunnerProxyBase()) = %q, want %q", got, want)
	}
}
