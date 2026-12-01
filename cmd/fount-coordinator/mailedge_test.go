package main

import (
	"testing"

	"github.com/fount-labs/fount-broker/internal/policy"
)

func TestMailEdgeFlagsNameAnAttestedEdge(t *testing.T) {
	const devHost, devRepo = "dev-edge.fount.containers.tinfoil.dev", "fount-labs/fount-mail-edge-dev"
	for name, c := range map[string]struct {
		on         bool
		host, repo string
		ok         bool
	}{
		"the policy's":         {on: true, host: policy.MailEdgeHost, repo: policy.MailEdgeRepo, ok: true},
		"the dev edge":         {on: true, host: devHost, repo: devRepo, ok: true},
		"no mail":              {host: policy.MailEdgeHost, repo: policy.MailEdgeRepo, ok: true},
		"an edge without mail": {host: devHost, repo: devRepo},
		"no host":              {on: true, repo: devRepo},
		"no repo":              {on: true, host: devHost},
		"a URL":                {on: true, host: "https://" + devHost, repo: devRepo},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := mailConfig(c.on, c.host, c.repo, "", keyDev, t.TempDir(), nil)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok %v", err, c.ok)
			}
			if c.ok && (cfg.Service != nil) != c.on {
				t.Errorf("Service = %v with --mail %v", cfg.Service, c.on)
			}
		})
	}
}
