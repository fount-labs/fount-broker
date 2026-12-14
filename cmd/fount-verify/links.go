package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/fount-labs/fount-broker/internal/policy"
)

// Link checks (verify-cli.md §4.3): a key, commitment or repository named in
// one enclave's measured config, or reported over its attested TLS key, must
// equal what another enclave attests. Together they show the enclaves trust
// only each other.

type observed map[string]*enclave

// ok is the enclaves of kind that attested and carry a measured config.
func (o observed) ok(m *manifest, kind string) []*enclave {
	var out []*enclave
	for _, s := range m.ofKind(kind) {
		if e := o[s.Name]; e != nil && e.err == nil && e.config != nil {
			out = append(out, e)
		}
	}
	return out
}

func (o observed) one(m *manifest, kind string) *enclave {
	all := o.ok(m, kind)
	if len(all) != 1 {
		return nil
	}
	return all[0]
}

func links(r *report, m *manifest, o observed) {
	appPins(r, m)
	edge, coord, runner := o.one(m, "mail-edge"), o.one(m, "coordinator"), o.one(m, "runner")
	mailVaults, cloudVaults := o.ok(m, "mail-vault"), o.ok(m, "cloud-vault")

	if edge != nil && len(mailVaults) > 0 {
		edgeToMailVaults(r, edge, mailVaults)
	}
	if edge != nil && len(cloudVaults) > 0 {
		key := first(envValues(edge.config, "COORDINATOR_AUTHORITY_KEY"))
		for _, v := range cloudVaults {
			cfg := first(envValues(v.config, "GENERATION_AUTHORITY_KEY"))
			live := str(v.status, "coordinator", "authority_key")
			r.check(secLinks, "edge → "+v.spec.Name, "COORDINATOR_AUTHORITY_KEY "+short(key)+" = the vault's GENERATION_AUTHORITY_KEY, measured and live",
				all(equal("the vault's measured GENERATION_AUTHORITY_KEY", cfg, key), statusEqual(v, "coordinator.authority_key", live, key)))
		}
	}
	if coord != nil && len(cloudVaults) > 0 {
		coordToCloudVaults(r, coord, cloudVaults)
	}
	if coord != nil && edge != nil {
		ct := coord.config.container("coordinator")
		host, _ := ct.flag("--mail-edge-host")
		repo, _ := ct.flag("--mail-edge-repo")
		r.check(secLinks, "coordinator → edge", "--mail-edge-host/--mail-edge-repo name the attested edge",
			all(equal("--mail-edge-host", host, edge.host), equal("--mail-edge-repo", repo, edge.repo)))
		key, _ := ct.flag("--coordinator-authority-key")
		r.check(secLinks, "coordinator → edge", "--coordinator-authority-key = the edge's COORDINATOR_AUTHORITY_KEY",
			equal("--coordinator-authority-key", key, first(envValues(edge.config, "COORDINATOR_AUTHORITY_KEY"))))
	}
	if coord != nil && runner != nil {
		coordAndRunner(r, coord, runner)
	}
	if coord != nil {
		runnerRepo := ""
		if spec, ok := m.one("runner"); ok {
			runnerRepo = spec.Repo
		}
		runnersListed(r, coord, runner, runnerRepo)
	}
	r.add(secLinks, limit, "proxy → coordinator", "not checked: the proxy doesn't publish which job-signing key it trusts (coordinator attests %s)", short(keyOf(coord, "job-signing")))
	r.add(secLinks, limit, "edge → its boots", "not checked: the edge serves GET /boots/:id, but there's no public way to learn the live boot's id")
}

// appPins: the broker this verifier is built from pins the same enclaves the
// manifest names, each with a release floor at least the manifest's: a pin
// with no floor accepts any release of the repository, old ones with fixed
// holes included.
func appPins(r *report, m *manifest) {
	type pin struct{ subject, host, repo, kind, minTag string }
	pins := []pin{
		{"app broker → edge", policy.MailEdgeHost, policy.MailEdgeRepo, "mail-edge", policy.MailEdgeMinTag},
		{"app broker → coordinator", strings.TrimPrefix(policy.CoordinatorOrigin, "https://"), policy.CoordinatorRepo, "coordinator", policy.CoordinatorMinTag},
	}
	for _, s := range m.ofKind("tinfoil") {
		switch s.Repo {
		case policy.TinfoilRouterRepo:
			pins = append(pins, pin{"app broker → " + s.Name, "", policy.TinfoilRouterRepo, s.Name, ""})
		case policy.TinfoilWebSearchRepo:
			pins = append(pins, pin{"app broker → " + s.Name, policy.TinfoilWebSearchHost, policy.TinfoilWebSearchRepo, s.Name, ""})
		}
	}
	for _, p := range pins {
		var spec enclaveSpec
		var found bool
		for _, s := range m.Enclaves {
			if s.Kind == p.kind || s.Name == p.kind {
				spec, found = s, true
				break
			}
		}
		if !found {
			r.add(secLinks, fail, p.subject, "the app pins %s, which the manifest doesn't list", p.repo)
			continue
		}
		err := equal("pinned repo", p.repo, spec.Repo)
		if p.host != "" && err == nil {
			err = equal("pinned host", p.host, spec.Host)
		}
		r.check(secLinks, p.subject, "internal/policy pins "+spec.Repo+" = manifest", err)
		if spec.Kind != "tinfoil" {
			r.check(secLinks, p.subject, "internal/policy's release floor "+p.minTag+" ≥ the manifest's "+spec.MinTag, atLeast("release floor in internal/policy", p.minTag, spec.MinTag))
		}
	}
}

func edgeToMailVaults(r *report, edge *enclave, vaults []*enclave) {
	ks := first(envValues(edge.config, "KEYSET_COMMITMENT"))
	send := first(envValues(edge.config, "SEND_KEYSET_COMMITMENT"))
	sawEdge := false
	for _, v := range vaults {
		subject := "edge → " + v.spec.Name
		r.check(secLinks, subject, "KEYSET_COMMITMENT "+short(ks)+" = the vault's, measured and live",
			all(equal("the vault's measured KEYSET_COMMITMENT", first(envValues(v.config, "KEYSET_COMMITMENT")), ks),
				statusEqual(v, "keyset_commitment", str(v.status, "keyset_commitment"), ks)))
		r.check(secLinks, subject, "SEND_KEYSET_COMMITMENT "+short(send)+" = the vault's, measured and live",
			all(equal("the vault's measured SEND_KEYSET_COMMITMENT", first(envValues(v.config, "SEND_KEYSET_COMMITMENT")), send),
				statusEqual(v, "send_keyset_commitment", str(v.status, "send_keyset_commitment"), send)))
		floor := first(envValues(v.config, "EDGE_MIN_TAG"))
		r.check(secLinks, v.spec.Name+" → edge", "EDGE_MIN_TAG "+floor+" ≤ the edge's attested "+edge.tag, atMost(floor, edge.tag))
		if str(v.status, "last_peer", "kind") == "edge" {
			sawEdge = true
			tag, repo := str(v.status, "last_peer", "tag"), str(v.status, "last_peer", "repo")
			r.check(secLinks, v.spec.Name+" → edge", "last handed keys to "+repo+" "+tag+", the release now attested",
				all(equal("last peer repo", repo, edge.repo), equal("last peer tag", tag, edge.tag)))
		}
	}
	if !sawEdge {
		r.add(secLinks, warn, "mail vaults → edge", "neither vault's /status names an edge as its last peer, so which edge release took the keys isn't shown")
	}
}

func coordToCloudVaults(r *report, coord *enclave, vaults []*enclave) {
	ct := coord.config.container("coordinator")
	ks, _ := ct.flag("--keyset-commitment")
	vrepo, _ := ct.flag("--vault-repo")
	vhosts, _ := ct.flag("--vaults")
	booted := false
	for _, v := range vaults {
		subject := "coordinator → " + v.spec.Name
		r.check(secLinks, subject, "--keyset-commitment "+short(ks)+" = the vault's, measured and live",
			all(equal("the vault's measured KEYSET_COMMITMENT", first(envValues(v.config, "KEYSET_COMMITMENT")), ks),
				statusEqual(v, "keyset_commitment", str(v.status, "keyset_commitment"), ks)))
		r.check(secLinks, subject, "--vault-repo and --vaults name this vault",
			all(equal("--vault-repo", vrepo, v.repo), errIf(!strings.Contains(","+vhosts+",", ","+v.host+","), "--vaults %q doesn't list %s", vhosts, v.host)))
		floor := first(envValues(v.config, "EDGE_MIN_TAG"))
		r.check(secLinks, v.spec.Name+" → coordinator", "EDGE_MIN_TAG "+floor+" ≤ the coordinator's attested "+coord.tag+"; EDGE_REPO = its repo",
			all(atMost(floor, coord.tag), equal("EDGE_REPO", first(envValues(v.config, "EDGE_REPO")), coord.repo)))
		if n, _ := num(v.status, "coordinator", "boots", "count"); n > 0 {
			booted = true
			fp, repo, tag := str(v.status, "coordinator", "boots", "last_tls_key_fp"), str(v.status, "coordinator", "boots", "last_repo"), str(v.status, "coordinator", "boots", "last_tag")
			r.check(secLinks, v.spec.Name+" → coordinator", "last boot went to the coordinator attested now (TLS key "+short(fp)+", "+repo+" "+tag+")",
				all(equal("last boot's TLS key", fp, coord.tlsFP), equal("last boot's repo", repo, coord.repo), equal("last boot's tag", tag, coord.tag)))
		}
	}
	if !booted {
		r.add(secLinks, fail, "cloud vaults → coordinator", "neither Cloud vault reports a coordinator boot")
	}
	mode, state := str(coord.status, "wrapping_key", "mode"), str(coord.status, "wrapping_key", "state")
	live := str(coord.status, "wrapping_key", "keyset_commitment")
	r.check(secLinks, "coordinator", "holds its wrapping key from the vaults (mode "+mode+", "+state+"), keyset "+short(live),
		all(statusErr(coord), equal("wrapping_key.mode", mode, "vault"), equal("wrapping_key.state", state, "held"), equal("wrapping_key.keyset_commitment", live, ks)))
}

func coordAndRunner(r *report, coord, runner *enclave) {
	cc, rc := coord.config.container("coordinator"), runner.config.container("broker")
	cfloor, _ := cc.flag("--runner-min-tag")
	rfloor, _ := rc.flag("--coordinator-min-tag")
	r.check(secLinks, "coordinator → runner", "FOUNT_RUNNER_REPO = the runner's attested repo; its "+runner.tag+" ≥ --runner-min-tag "+cfloor,
		all(equal("FOUNT_RUNNER_REPO", cc.env["FOUNT_RUNNER_REPO"], runner.repo), atMost(cfloor, runner.tag)))
	r.check(secLinks, "runner → coordinator", "FOUNT_COORDINATOR_REPO = the coordinator's attested repo; its "+coord.tag+" ≥ --coordinator-min-tag "+rfloor,
		all(equal("FOUNT_COORDINATOR_REPO", rc.env["FOUNT_COORDINATOR_REPO"], coord.repo), atMost(rfloor, coord.tag)))
}

// runnersListed: the runners the coordinator says are linked, against the
// pool runner this verifier attested itself.
func runnersListed(r *report, coord, pool *enclave, runnerRepo string) {
	if err := statusErr(coord); err != nil {
		r.add(secLinks, fail, "coordinator → runners", "%v", err)
		return
	}
	list, _ := coord.status["runners"].([]any)
	poolKey := ""
	if pool != nil {
		poolKey = linkKeyPrefix(keyOf(pool, "fount-link"))
	}
	var team []string
	matched := false
	for _, item := range list {
		run, _ := item.(map[string]any)
		key, _ := run["key"].(string)
		if t, _ := run["team"].(bool); t {
			team = append(team, key)
			continue
		}
		if key != "" && key == poolKey {
			matched = true
		}
	}
	switch {
	case pool == nil:
		r.add(secLinks, fail, "coordinator → runner-pool", "the pool runner didn't attest, so its link can't be matched")
	case !matched:
		r.add(secLinks, fail, "coordinator → runner-pool", "the coordinator lists no runner with the pool's attested link key %s", poolKey)
	default:
		r.add(secLinks, pass, "coordinator → runner-pool", "the coordinator's linked runner %s is the pool runner attested above", poolKey)
	}
	if len(team) > 0 {
		r.add(secLinks, limit, "coordinator → team runners", "%d team runner(s) linked (%s): each had to attest to the coordinator, but their hosts aren't public, so this tool doesn't attest them", len(team), strings.Join(team, ", "))
	}
	r.add(secLinks, limit, "coordinator → runners", "can't prove the list is complete: an unlisted runner would still run %s's public config, but nothing shows the coordinator links only the runners it lists", runnerRepo)
}

// linkKeyPrefix is how the coordinator's /status names a runner: the first 8
// bytes of its attested Ed25519 link key, as hex.
func linkKeyPrefix(spkiHex string) string {
	der, err := hex.DecodeString(spkiHex)
	if err != nil {
		return ""
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return ""
	}
	k, ok := pub.(ed25519.PublicKey)
	if !ok {
		return ""
	}
	return hex.EncodeToString(k[:8])
}

func keyOf(e *enclave, id string) string {
	if e == nil {
		return ""
	}
	return e.keys[id]
}

// atMost: floor is a release tag no newer than tag.
func atMost(floor, tag string) error {
	switch {
	case floor == "":
		return errors.New("no floor set")
	case !semver.IsValid(floor) || !semver.IsValid(tag):
		return fmt.Errorf("can't compare %q with %q", floor, tag)
	case semver.Compare(floor, tag) > 0:
		return fmt.Errorf("floor %s is above the attested %s: the enclave would refuse it", floor, tag)
	}
	return nil
}

func statusErr(e *enclave) error {
	switch {
	case e.statusErr != nil:
		return fmt.Errorf("%s /status: %w", e.spec.Name, e.statusErr)
	case e.status == nil:
		return fmt.Errorf("%s /status wasn't read", e.spec.Name)
	}
	return nil
}

func statusEqual(e *enclave, field, got, want string) error {
	if err := statusErr(e); err != nil {
		return err
	}
	return equal("live /status "+field, got, want)
}

// str is the string at path in a decoded JSON object, or "".
func str(m map[string]any, path ...string) string {
	v := at(m, path...)
	s, _ := v.(string)
	return s
}

func num(m map[string]any, path ...string) (float64, bool) {
	f, ok := at(m, path...).(float64)
	return f, ok
}

func at(m map[string]any, path ...string) any {
	var v any = m
	for _, p := range path {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[p]
	}
	return v
}

func all(errs ...error) error { return errors.Join(errs...) }

func first(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}
