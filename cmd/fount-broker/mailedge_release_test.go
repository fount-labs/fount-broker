//go:build !dev

package main

import "testing"

func TestReleaseBuildsCantChangeTheMailEdge(t *testing.T) {
	t.Setenv("FOUNT_BROKER_MAIL_EDGE", "https://localhost:18443")
	t.Setenv("FOUNT_BROKER_MAIL_EDGE_HOST", "dev-edge.fount.containers.tinfoil.dev")
	t.Setenv("FOUNT_BROKER_MAIL_EDGE_REPO", "fount-labs/fount-mail-edge-dev")
	edge, err := mailEdge()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := edge.Base(), "https://edge.fount.containers.tinfoil.dev/"; got != want {
		t.Errorf("mailEdge().Base() = %q, want %q", got, want)
	}
}
