//go:build dev

package main

import (
	"testing"

	"github.com/fount-labs/fount-broker/internal/route"
)

func TestDevBuildsChooseTheMailEdge(t *testing.T) {
	for name, c := range map[string]struct {
		base, host, repo string
		want             string
		attested         bool
	}{
		"none":       {want: "https://edge.fount.containers.tinfoil.dev/", attested: true},
		"attested":   {host: "dev-edge.fount.containers.tinfoil.dev", repo: "fount-labs/fount-mail-edge-dev", want: "https://dev-edge.fount.containers.tinfoil.dev/", attested: true},
		"unattested": {base: "https://localhost:18443", want: "https://localhost:18443/"},
		"both":       {base: "https://localhost:18443", host: "dev-edge.fount.containers.tinfoil.dev", repo: "fount-labs/fount-mail-edge-dev"},
		"host only":  {host: "dev-edge.fount.containers.tinfoil.dev"},
		"repo only":  {repo: "fount-labs/fount-mail-edge-dev"},
		"a URL":      {host: "https://dev-edge.fount.containers.tinfoil.dev", repo: "fount-labs/fount-mail-edge-dev"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("FOUNT_BROKER_MAIL_EDGE", c.base)
			t.Setenv("FOUNT_BROKER_MAIL_EDGE_HOST", c.host)
			t.Setenv("FOUNT_BROKER_MAIL_EDGE_REPO", c.repo)
			edge, err := mailEdge()
			if c.want == "" {
				if err == nil {
					t.Fatalf("took an edge at %q", edge.Base())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := edge.Base(); got != c.want {
				t.Errorf("Base() = %q, want %q", got, c.want)
			}
			if _, ok := edge.(*route.MailEdge); ok != c.attested {
				t.Errorf("attested = %v, want %v", ok, c.attested)
			}
		})
	}
}
