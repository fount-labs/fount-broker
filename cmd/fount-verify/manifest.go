package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/mod/semver"
)

// The manifest is what to expect: which enclaves exist, the repository each
// must run, the oldest release accepted, and the keys and hosts that tie them
// together. None of it comes from the servers being checked
// (fount docs/features/fount-fleet/verify-cli.md §3). Until the manifest has
// its own signed repository, this copy is compiled in and changes only with a
// release of this repository.
//
//go:embed manifest.json
var builtinManifest []byte

type manifest struct {
	Version  int           `json:"version"`
	Updated  string        `json:"updated"`
	Enclaves []enclaveSpec `json:"enclaves"`
	Keys     struct {
		// AccountSigningSPKI is fount-infra's prod credential-signing key
		// (KMS alias/fount-certificate-signing-prod), SPKI DER as base64.
		AccountSigningSPKI string `json:"account_signing_spki"`
		// EntitlementVerifyKey is the raw Ed25519 key, base64, of KMS
		// alias/fount-mail-entitlement-signing-prod.
		EntitlementVerifyKey string `json:"entitlement_verify_key"`
		// OperatorKey signs edgectl and vaultctl requests, hex Ed25519.
		OperatorKey string `json:"operator_key"`
	} `json:"keys"`
	// RunnerAllowlist is every host a runner may reach, exactly.
	RunnerAllowlist []string      `json:"runner_allowlist"`
	Trusted         []trustedSpec `json:"trusted"`
}

type enclaveSpec struct {
	Name string `json:"name"`
	// Kind selects the config rules and links: mail-edge, mail-vault,
	// coordinator, cloud-vault, runner, or tinfoil (attested only).
	Kind string `json:"kind"`
	Host string `json:"host,omitempty"`
	// Discover finds the host through Tinfoil's router list, as the broker
	// does for inference.
	Discover bool   `json:"discover,omitempty"`
	Repo     string `json:"repo"`
	MinTag   string `json:"min_tag,omitempty"`
	// OpenEgress names the networks allowed `egress: open`, and why.
	OpenEgress map[string]string `json:"open_egress,omitempty"`
}

type trustedSpec struct {
	Name string `json:"name"`
	Sees string `json:"sees"`
}

var kinds = map[string]bool{"mail-edge": true, "mail-vault": true, "coordinator": true, "cloud-vault": true, "runner": true, "tinfoil": true}

func loadManifest(raw []byte) (*manifest, error) {
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if len(m.Enclaves) == 0 {
		return nil, errors.New("manifest: no enclaves")
	}
	seen := map[string]bool{}
	for _, e := range m.Enclaves {
		switch {
		case e.Name == "" || seen[e.Name]:
			return nil, fmt.Errorf("manifest: enclave name %q is empty or repeated", e.Name)
		case !kinds[e.Kind]:
			return nil, fmt.Errorf("manifest: %s: unknown kind %q", e.Name, e.Kind)
		case e.Repo == "":
			return nil, fmt.Errorf("manifest: %s: no repo", e.Name)
		case e.Host == "" && !e.Discover:
			return nil, fmt.Errorf("manifest: %s: no host", e.Name)
		case e.MinTag != "" && (!semver.IsValid(e.MinTag) || semver.Canonical(e.MinTag) != e.MinTag):
			return nil, fmt.Errorf("manifest: %s: min_tag %q isn't vMAJOR.MINOR.PATCH", e.Name, e.MinTag)
		case e.Kind != "tinfoil" && e.MinTag == "":
			return nil, fmt.Errorf("manifest: %s: Fount's enclaves need a min_tag", e.Name)
		}
		seen[e.Name] = true
	}
	return &m, nil
}

// ofKind is every enclave of kind, in manifest order.
func (m *manifest) ofKind(kind string) []enclaveSpec {
	var out []enclaveSpec
	for _, e := range m.Enclaves {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// one is the single enclave of kind; the manifest has exactly one edge and
// one coordinator.
func (m *manifest) one(kind string) (enclaveSpec, bool) {
	all := m.ofKind(kind)
	if len(all) != 1 {
		return enclaveSpec{}, false
	}
	return all[0], true
}
