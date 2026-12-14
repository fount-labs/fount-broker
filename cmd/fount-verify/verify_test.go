package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify"
)

// The fixtures in testdata are prod's measured configs at the releases
// attested on 2026-12-14 (edge v0.15.0, mail vault v0.2.1, coordinator
// v0.1.0, Cloud vault v0.1.2, runner v0.1.0) and their /status that day.

var fixtureFiles = map[string]string{
	"edge": "edge.yml", "vault-a": "mail-vault.yml", "vault-b": "mail-vault.yml",
	"coordinator": "coordinator.yml", "cloud-vault-a": "cloud-vault.yml", "cloud-vault-b": "cloud-vault.yml",
	"runner-pool": "runner.yml",
}

var fixtureTags = map[string]string{
	"edge": "v0.15.0", "vault-a": "v0.2.1", "vault-b": "v0.2.1", "coordinator": "v0.1.0",
	"cloud-vault-a": "v0.1.2", "cloud-vault-b": "v0.1.2", "runner-pool": "v0.1.0",
}

func testManifest(t *testing.T) *manifest {
	t.Helper()
	m, err := loadManifest(builtinManifest)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// prodObserved is what the live run saw, rebuilt from the fixtures. edit, if
// set, changes an enclave's config text before it's parsed.
func prodObserved(t *testing.T, m *manifest, edit func(name, cfg string) string) observed {
	t.Helper()
	o := observed{}
	for _, spec := range m.Enclaves {
		file, ok := fixtureFiles[spec.Name]
		if !ok {
			continue
		}
		raw := string(readFixture(t, file))
		if edit != nil {
			raw = edit(spec.Name, raw)
		}
		cfg, err := parseConfig([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", spec.Name, err)
		}
		e := &enclave{spec: spec, host: spec.Host, repo: spec.Repo, tag: fixtureTags[spec.Name], config: cfg, measured: []byte(raw), keys: map[string]string{}}
		if b, err := os.ReadFile("testdata/status-" + spec.Name + ".json"); err == nil {
			if err := json.Unmarshal(b, &e.status); err != nil {
				t.Fatal(err)
			}
		}
		o[spec.Name] = e
	}
	o["coordinator"].tlsFP = "edc815bc67fffc62894015052c9e144a1d50cb27c53336daeca50db49c3fb739"
	// The pool runner's attested link key; its first 8 bytes are 0463b76f296f0a09.
	o["runner-pool"].keys["fount-link"] = "302a300506032b65700321000463b76f296f0a09" + strings.Repeat("00", 24)
	o["runner-pool"].status = map[string]any{"state": "ready"}
	return o
}

func failures(r *report) []string {
	var out []string
	for _, res := range r.Results {
		if res.Status == fail {
			out = append(out, res.Subject+": "+res.Detail)
		}
	}
	return out
}

// The known gap in the fixture (verify-cli.md §7): mail vault v0.2.1's
// EDGE_MIN_TAG is v0.1.0. v0.2.2 raised it; the app's floors came in broker
// v0.12.0.
func knownGap(f string) bool {
	return strings.Contains(f, "EDGE_MIN_TAG is v0.1.0, below the manifest's floor v0.15.0")
}

func TestProdPassesButForKnownGaps(t *testing.T) {
	m := testManifest(t)
	o := prodObserved(t, m, nil)
	r := &report{}
	for _, spec := range m.Enclaves {
		if e := o[spec.Name]; e != nil {
			configRules(r, m, e)
		}
	}
	links(r, m, o)
	var gaps int
	for _, f := range failures(r) {
		if !knownGap(f) {
			t.Errorf("unexpected FAIL %s", f)
			continue
		}
		gaps++
	}
	if gaps != 2 {
		t.Errorf("%d known-gap FAILs, want 2 (two vaults)", gaps)
	}
	if r.count(pass) < 80 {
		t.Errorf("only %d PASS lines", r.count(pass))
	}
}

func TestConfigRulesCatchUnsafeConfigs(t *testing.T) {
	cases := []struct {
		name, enclave, old, new, want string
	}{
		{"test API on", "coordinator", `- "--dir"`, `- "--test-api"` + "\n      - \"--dir\"", "--test-api is on"},
		{"dev wrapping key", "coordinator", "- \"--wrapping-key\"\n      - \"vault\"", "- \"--wrapping-key\"\n      - \"dev\"", `--wrapping-key is "dev"`},
		{"dev account key", "coordinator", `FOUNT_ACCOUNT_KEYS: "MIIB`, `FOUNT_ACCOUNT_KEYS: "MIIX`, "FOUNT_ACCOUNT_KEYS is"},
		{"device credentials", "coordinator", `- "--cloud-credentials-only"`, ``, "no --cloud-credentials-only"},
		{"test runner repo", "coordinator", `FOUNT_RUNNER_REPO: "fount-labs/fount-cloud-runner-prod"`, `FOUNT_RUNNER_REPO: "fount-labs/fount-cloud-runner"`, "FOUNT_RUNNER_REPO is"},
		{"no runner floor", "coordinator", "- \"--runner-min-tag\"\n      - \"v0.1.0\"", "", "no --runner-min-tag"},
		{"open egress on the coordinator", "coordinator", "coordinator-out:\n    egress: allowlist", "coordinator-out:\n    egress: open", `network "coordinator-out" has egress: open, which the manifest doesn't allow`},
		{"keys on the open network", "coordinator", "networks: [coordinator-out, internal]", "networks: [coordinator-out, internal, storage]", "carries coordinator, which hold keys or secrets"},
		{"dev broker", "runner-pool", "fount-broker/broker@", "fount-broker/broker-dev@", "broker image is"},
		{"dev API host", "runner-pool", "- proxy.fount.sh", "- dev-api.fount.sh", "allowlist"},
		{"extra host", "runner-pool", "- ghcr.io # the harness pull", "- ghcr.io\n      - example.com", "allowlist"},
		{"harness mismatch", "runner-pool", `"--image", "sha256:c110`, `"--image", "sha256:d110`, "the supervisor runs"},
		{"test coordinator", "runner-pool", `FOUNT_COORDINATOR_REPO: "fount-labs/fount-cloud"`, `FOUNT_COORDINATOR_REPO: "fount-labs/fount-cloud-coordinator"`, "FOUNT_COORDINATOR_REPO is"},
		{"unpinned image", "edge", "fount-mail-edge@sha256:67b2df81214f78627d0b0c6045ddf8cd281663003df84e59ba0ff144e0708f79\"", "fount-mail-edge:latest\"", "not pinned by digest"},
		{"dev entitlement key", "edge", `ENTITLEMENT_VERIFY_KEY: "SFGt`, `ENTITLEMENT_VERIFY_KEY: "XFGt`, "ENTITLEMENT_VERIFY_KEY is"},
		{"second coordinator host", "cloud-vault-a", `COORDINATOR_HOSTS: "coordinator.fount.containers.tinfoil.dev"`, `COORDINATOR_HOSTS: "coordinator.fount.containers.tinfoil.dev,coordinator-b.fount.containers.tinfoil.dev"`, "COORDINATOR_HOSTS is"},
		{"vault for the test coordinator", "cloud-vault-a", `EDGE_REPO: "fount-labs/fount-cloud"`, `EDGE_REPO: "fount-labs/fount-cloud-coordinator"`, "EDGE_REPO is"},
	}
	m := testManifest(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := false
			o := prodObserved(t, m, func(name, cfg string) string {
				if name != tc.enclave {
					return cfg
				}
				if !strings.Contains(cfg, tc.old) {
					t.Fatalf("fixture %s has no %q", name, tc.old)
				}
				changed = true
				return strings.Replace(cfg, tc.old, tc.new, 1)
			})
			if !changed {
				t.Fatal("no enclave edited")
			}
			r := &report{}
			configRules(r, m, o[tc.enclave])
			for _, f := range failures(r) {
				if strings.Contains(f, tc.want) {
					return
				}
			}
			t.Errorf("no FAIL containing %q; got %q", tc.want, failures(r))
		})
	}
}

func TestLinksCatchBrokenTrust(t *testing.T) {
	cases := []struct {
		name string
		edit func(cfg string) string // applied to every config
		live func(o observed)
		want string
	}{
		{
			name: "edge trusts the dev coordinator key",
			edit: func(cfg string) string {
				return strings.Replace(cfg, `COORDINATOR_AUTHORITY_KEY: "1wO0`, `COORDINATOR_AUTHORITY_KEY: "dev0`, 1)
			},
			want: "edge → cloud-vault-a",
		},
		{
			name: "a vault's live keyset isn't the measured one",
			live: func(o observed) { o["vault-a"].status["keyset_commitment"] = strings.Repeat("0", 64) },
			want: "live /status keyset_commitment",
		},
		{
			name: "the Cloud vault booted another coordinator",
			live: func(o observed) {
				at(o["cloud-vault-a"].status, "coordinator", "boots").(map[string]any)["last_tls_key_fp"] = strings.Repeat("a", 64)
			},
			want: "last boot's TLS key",
		},
		{
			name: "the coordinator runs on a dev wrapping key",
			live: func(o observed) { o["coordinator"].status["wrapping_key"].(map[string]any)["mode"] = "dev" },
			want: "wrapping_key.mode",
		},
		{
			name: "the coordinator lists another runner",
			live: func(o observed) {
				o["runner-pool"].keys["fount-link"] = "302a300506032b6570032100" + strings.Repeat("11", 32)
			},
			want: "lists no runner with the pool's attested link key",
		},
		{
			name: "the vaults serve an edge newer than they allow",
			live: func(o observed) { o["edge"].tag = "v0.0.9" },
			want: "floor v0.1.0 is above the attested v0.0.9",
		},
		{
			name: "the coordinator's /status didn't load",
			live: func(o observed) { o["coordinator"].status, o["coordinator"].statusErr = nil, os.ErrDeadlineExceeded },
			want: "coordinator /status",
		},
	}
	m := testManifest(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var edit func(string, string) string
			if tc.edit != nil {
				edit = func(_, cfg string) string { return tc.edit(cfg) }
			}
			o := prodObserved(t, m, edit)
			if tc.live != nil {
				tc.live(o)
			}
			r := &report{}
			links(r, m, o)
			for _, f := range failures(r) {
				if strings.Contains(f, tc.want) {
					return
				}
			}
			t.Errorf("no FAIL containing %q; got %q", tc.want, failures(r))
		})
	}
}

// A coordinator attestation captured on 2026-12-14, verified as of then: the
// measured config comes out of the provenance VerifyV3 authenticated, and is
// the release's tinfoil-config.yml.
func TestMeasuredConfigFromAttestation(t *testing.T) {
	doc := readFixture(t, "attestation-coordinator.json")
	nonce := readHexFixture(t, "attestation-coordinator.nonce")
	when, err := time.Parse(time.RFC3339, strings.TrimSpace(string(readFixture(t, "attestation-coordinator.time"))))
	if err != nil {
		t.Fatal(err)
	}
	v, err := verify.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := v.VerifyV3At(doc, nonce, verify.Pin{Repo: "fount-labs/fount-cloud"}, when)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cfg, err := measuredConfig(doc, nonce, verified)
	if err != nil {
		t.Fatal(err)
	}
	if string(cfg) != string(readFixture(t, "coordinator.yml")) {
		t.Error("the measured config isn't fount-labs/fount-cloud v0.1.0's tinfoil-config.yml")
	}
	if _, err := v.VerifyV3At(doc, nonce, verify.Pin{Repo: "fount-labs/fount-cloud-coordinator"}, when); err == nil {
		t.Error("the test coordinator's repo verified prod's document")
	}

	var st statement
	st.Predicate.TDX.RTMR1 = strings.Repeat("0", 96)
	if err := sameMeasurement(verified.CodeMeasurement(), st); err == nil {
		t.Error("a provenance with another measurement was taken")
	}
}

func readHexFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimSpace(string(readFixture(t, name))))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestManifestRejectsBadEntries(t *testing.T) {
	for _, raw := range []string{
		`{"enclaves":[]}`,
		`{"enclaves":[{"name":"edge","kind":"mail-edge","host":"h","repo":"r"}]}`,
		`{"enclaves":[{"name":"edge","kind":"nope","host":"h","repo":"r","min_tag":"v1.0.0"}]}`,
		`{"enclaves":[{"name":"edge","kind":"mail-edge","host":"h","repo":"r","min_tag":"1.0"}]}`,
		`{"enclaves":[{"name":"x","kind":"tinfoil","repo":"r"}]}`,
	} {
		if _, err := loadManifest([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestOnlyKeepsOnePart(t *testing.T) {
	m := testManifest(t)
	r := &report{}
	r.add(secEnclaves, pass, "tinfoil-router", "attested")
	r.add(secEnclaves, fail, "edge", "stale")
	r.add(secLinks, pass, "app broker → tinfoil-router", "pinned")
	r.add(secLinks, pass, "app broker → edge", "pinned")

	want, err := onlyFilter("tinfoil", m)
	if err != nil {
		t.Fatal(err)
	}
	r.keep(want)
	if len(r.Results) != 2 || r.failed() {
		t.Fatalf("--only tinfoil kept %v", r.Results)
	}
	if _, err := onlyFilter("everything", m); err == nil {
		t.Fatal("an unknown --only was accepted")
	}
}
