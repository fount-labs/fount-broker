package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// Config rules (verify-cli.md §4.2): what the measured tinfoil-config.yml of
// each kind of enclave must say. They catch a correct release of public code
// running in an unsafe configuration.

// Public images: each enclave's code comes from one of these repositories.
var publicImages = map[string][]string{
	"mail-edge":   {"ghcr.io/fount-labs/fount-mail-edge"},
	"mail-vault":  {"ghcr.io/fount-labs/fount-mail-vault"},
	"cloud-vault": {"ghcr.io/fount-labs/fount-mail-vault"},
	// The coordinator's forwarder is the mail edge's image in egress-forward mode.
	"coordinator": {"ghcr.io/fount-labs/fount-broker/coordinator", "ghcr.io/fount-labs/fount-mail-edge"},
	"runner":      {"ghcr.io/fount-labs/fount-broker/broker", "ghcr.io/fount-labs/fount-broker/supervisor"},
}

// harnessImage is the runner's closed harness, which runs inside the
// supervisor's gVisor sandboxes.
const harnessImage = "ghcr.io/fount-labs/fount-runner"

func configRules(r *report, m *manifest, e *enclave) {
	c, name := e.config, e.spec.Name
	commonRules(r, e)
	switch e.spec.Kind {
	case "coordinator":
		coordinatorRules(r, m, name, c)
	case "runner":
		runnerRules(r, m, name, c)
	case "mail-edge":
		edgeRules(r, m, name, c)
	case "mail-vault":
		mailVaultRules(r, m, name, c)
	case "cloud-vault":
		cloudVaultRules(r, m, name, c)
	}
}

func commonRules(r *report, e *enclave) {
	c, name := e.config, e.spec.Name
	var unpinned, closed []string
	for _, ct := range c.Containers {
		if !digestPinned.MatchString(ct.Image) {
			unpinned = append(unpinned, ct.Name+" "+ct.Image)
		}
		if !slices.Contains(publicImages[e.spec.Kind], imageRepo(ct.Image)) {
			closed = append(closed, ct.Name+" "+imageRepo(ct.Image))
		}
	}
	r.check(secConfig, name, fmt.Sprintf("every image pinned by @sha256 (%d)", len(c.Containers)),
		errIf(len(unpinned) > 0, "images not pinned by digest: %s", strings.Join(unpinned, ", ")))
	r.check(secConfig, name, "every image is built from a public repository",
		errIf(len(closed) > 0, "images from an unexpected repository: %s", strings.Join(closed, ", ")))

	for _, net := range slices.Sorted(maps.Keys(c.Networks)) {
		if c.Networks[net].Egress != "open" {
			continue
		}
		var on, holding []string
		for _, ct := range c.Containers {
			if slices.Contains(ct.Networks, net) {
				on = append(on, ct.Name)
				if len(ct.Keys) > 0 || len(ct.Secrets) > 0 {
					holding = append(holding, ct.Name)
				}
			}
		}
		why, allowed := e.spec.OpenEgress[net]
		vault := e.spec.Kind == "mail-vault" || e.spec.Kind == "cloud-vault"
		switch {
		case !allowed:
			r.add(secConfig, fail, name, "network %q has egress: open, which the manifest doesn't allow (containers: %s)", net, strings.Join(on, ", "))
		case len(holding) > 0 && !vault:
			r.add(secConfig, fail, name, "network %q has egress: open and carries %s, which hold keys or secrets", net, strings.Join(holding, ", "))
		default:
			r.add(secConfig, pass, name, "egress open on %q (%s): %s", net, strings.Join(on, ", "), why)
		}
	}
}

func coordinatorRules(r *report, m *manifest, name string, c *tinfoilConfig) {
	ct := c.container("coordinator")
	if ct == nil {
		r.add(secConfig, fail, name, "no container named coordinator")
		return
	}
	r.check(secConfig, name, "no --test-api", errIf(ct.hasFlag("--test-api"), "--test-api is on: the test API is reachable"))
	wk, _ := ct.flag("--wrapping-key")
	r.check(secConfig, name, "--wrapping-key vault (held by the Cloud vault pair)", errIf(wk != "vault", "--wrapping-key is %q, want vault", wk))
	r.check(secConfig, name, "FOUNT_ACCOUNT_KEYS = prod account-signing key",
		equal("FOUNT_ACCOUNT_KEYS", ct.env["FOUNT_ACCOUNT_KEYS"], m.Keys.AccountSigningSPKI))
	r.check(secConfig, name, "--cloud-credentials-only (hour-long Cloud credentials)",
		errIf(!ct.hasFlag("--cloud-credentials-only"), "no --cloud-credentials-only: 7-day device credentials open the channel"))
	if runner, ok := m.one("runner"); ok {
		r.check(secConfig, name, "FOUNT_RUNNER_REPO = "+runner.Repo, equal("FOUNT_RUNNER_REPO", ct.env["FOUNT_RUNNER_REPO"], runner.Repo))
		floor, _ := ct.flag("--runner-min-tag")
		r.check(secConfig, name, "--runner-min-tag "+floor+" ≥ manifest "+runner.MinTag, atLeast("--runner-min-tag", floor, runner.MinTag))
	}
	if host, _ := m.one("coordinator"); host.Host != "" {
		aud, _ := ct.flag("--client-audience")
		r.check(secConfig, name, "--client-audience is this enclave's origin", equal("--client-audience", aud, "https://"+host.Host))
	}
}

func runnerRules(r *report, m *manifest, name string, c *tinfoilConfig) {
	broker, super := c.container("broker"), c.container("supervisor")
	if broker == nil || super == nil {
		r.add(secConfig, fail, name, "no broker and supervisor containers")
		return
	}
	r.check(secConfig, name, "broker image is the release build (broker, not broker-dev)",
		equal("broker image", imageRepo(broker.Image), "ghcr.io/fount-labs/fount-broker/broker"))
	if coord, ok := m.one("coordinator"); ok {
		r.check(secConfig, name, "FOUNT_COORDINATOR_REPO = "+coord.Repo, equal("FOUNT_COORDINATOR_REPO", broker.env["FOUNT_COORDINATOR_REPO"], coord.Repo))
		at, _ := broker.flag("--coordinator")
		r.check(secConfig, name, "--coordinator https://"+coord.Host, equal("--coordinator", at, "https://"+coord.Host))
		floor, _ := broker.flag("--coordinator-min-tag")
		r.check(secConfig, name, "--coordinator-min-tag "+floor+" ≥ manifest "+coord.MinTag, atLeast("--coordinator-min-tag", floor, coord.MinTag))
	}
	harness := broker.env["FOUNT_HARNESS_IMAGE"]
	superImage, _ := super.flag("--image")
	var err error
	switch {
	case imageRepo(harness) != harnessImage || !digestPinned.MatchString(harness):
		err = fmt.Errorf("FOUNT_HARNESS_IMAGE %q isn't %s pinned by digest", harness, harnessImage)
	case "sha256:"+imageDigest(harness) != superImage:
		err = fmt.Errorf("the broker pulls %s but the supervisor runs %s", imageDigest(harness), superImage)
	}
	r.check(secConfig, name, "harness pinned by digest, the same in broker and supervisor", err)
	if err == nil {
		r.add(secConfig, limit, name, "DIGEST ONLY: the harness (%s@sha256:%.12s…) is closed source; you can see when it changes, not read it", harnessImage, imageDigest(harness))
	}
	var allow []string
	for _, n := range c.Networks {
		if n.Egress == "allowlist" {
			allow = append(allow, n.Allow...)
		}
	}
	slices.Sort(allow)
	want := slices.Sorted(slices.Values(m.RunnerAllowlist))
	r.check(secConfig, name, fmt.Sprintf("allowlist is the manifest's %d hosts, exactly", len(want)),
		errIf(!slices.Equal(allow, want), "allowlist %v, want %v", allow, want))
}

func edgeRules(r *report, m *manifest, name string, c *tinfoilConfig) {
	r.check(secConfig, name, "ENTITLEMENT_VERIFY_KEY = prod entitlement key", envEverywhere(c, "ENTITLEMENT_VERIFY_KEY", m.Keys.EntitlementVerifyKey))
	r.check(secConfig, name, "OPERATOR_KEY = manifest operator key", envEverywhere(c, "OPERATOR_KEY", m.Keys.OperatorKey))
	r.check(secConfig, name, "VAULT_HOSTS = the mail vaults", envEverywhere(c, "VAULT_HOSTS", hosts(m.ofKind("mail-vault"))))
	r.check(secConfig, name, "COORDINATOR_AUTHORITY_KEY is set", errIf(len(envValues(c, "COORDINATOR_AUTHORITY_KEY")) == 0, "no COORDINATOR_AUTHORITY_KEY"))
}

func mailVaultRules(r *report, m *manifest, name string, c *tinfoilConfig) {
	vaultRules(r, m, name, c, "mail-vault", "mail-edge")
}

func cloudVaultRules(r *report, m *manifest, name string, c *tinfoilConfig) {
	vaultRules(r, m, name, c, "cloud-vault", "coordinator")
	r.check(secConfig, name, "COORDINATOR_MODE 1", envEverywhere(c, "COORDINATOR_MODE", "1"))
	if coord, ok := m.one("coordinator"); ok {
		r.check(secConfig, name, "COORDINATOR_HOSTS = "+coord.Host, envEverywhere(c, "COORDINATOR_HOSTS", coord.Host))
	}
}

// vaultRules: a vault pair holds keys for one kind of enclave, its EDGE_REPO.
func vaultRules(r *report, m *manifest, name string, c *tinfoilConfig, self, serves string) {
	pair := m.ofKind(self)
	if len(pair) > 0 {
		r.check(secConfig, name, "VAULT_REPO = "+pair[0].Repo, envEverywhere(c, "VAULT_REPO", pair[0].Repo))
		r.check(secConfig, name, "VAULT_PEERS = the pair", envEverywhere(c, "VAULT_PEERS", hosts(pair)))
	}
	r.check(secConfig, name, "OPERATOR_KEY = manifest operator key", envEverywhere(c, "OPERATOR_KEY", m.Keys.OperatorKey))
	target, ok := m.one(serves)
	if !ok {
		return
	}
	r.check(secConfig, name, "EDGE_REPO = "+target.Repo, envEverywhere(c, "EDGE_REPO", target.Repo))
	floors := envValues(c, "EDGE_MIN_TAG")
	var err error
	if len(floors) == 0 {
		err = errors.New("no EDGE_MIN_TAG: any release of EDGE_REPO gets the keys")
	}
	for _, f := range floors {
		if e := atLeast("EDGE_MIN_TAG", f, target.MinTag); e != nil {
			err = fmt.Errorf("%w, so the vault would hand keys to a rolled-back %s release", e, target.Name)
		}
	}
	r.check(secConfig, name, fmt.Sprintf("EDGE_MIN_TAG %s ≥ manifest %s floor %s", strings.Join(floors, ","), target.Name, target.MinTag), err)
}

func hosts(specs []enclaveSpec) string {
	var out []string
	for _, s := range specs {
		out = append(out, s.Host)
	}
	return strings.Join(out, ",")
}

// envValues is every value containers in c give key.
func envValues(c *tinfoilConfig, key string) []string {
	var out []string
	for _, ct := range c.Containers {
		if v, ok := ct.env[key]; ok {
			out = append(out, v)
		}
	}
	return out
}

// envEverywhere: at least one container sets key, and every one that does
// sets it to want. Comma-separated host lists compare as sets.
func envEverywhere(c *tinfoilConfig, key, want string) error {
	vals := envValues(c, key)
	if len(vals) == 0 {
		return fmt.Errorf("no container sets %s", key)
	}
	for _, v := range vals {
		if !sameList(v, want) {
			return fmt.Errorf("%s is %q, want %q", key, v, want)
		}
	}
	return nil
}

func sameList(a, b string) bool {
	split := func(s string) []string {
		parts := strings.Split(s, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		slices.Sort(parts)
		return parts
	}
	return slices.Equal(split(a), split(b))
}

func equal(what, got, want string) error {
	if got != want {
		return fmt.Errorf("%s is %.80q, want %.80q", what, got, want)
	}
	return nil
}

// atLeast: got is a release tag no older than floor.
func atLeast(what, got, floor string) error {
	switch {
	case got == "":
		return fmt.Errorf("no %s: any release is accepted", what)
	case !semver.IsValid(got):
		return fmt.Errorf("%s %q isn't a semantic version", what, got)
	case semver.Compare(got, floor) < 0:
		return fmt.Errorf("%s is %s, below the manifest's floor %s", what, got, floor)
	}
	return nil
}

func errIf(cond bool, format string, args ...any) error {
	if cond {
		return fmt.Errorf(format, args...)
	}
	return nil
}
