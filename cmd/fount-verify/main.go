// Command fount-verify checks, from outside, that every Fount server that can
// see plaintext runs the public release it claims to, in a configuration the
// manifest accepts, and trusts only the other parts it should
// (fount docs/features/fount-fleet/verify-cli.md).
//
//	go install github.com/fount-labs/fount-broker/cmd/fount-verify@latest
//	fount-verify          # every enclave, its measured config, and the links
//	fount-verify --json   # the same, for scripts
//
// The exit code is 1 when any check FAILs. TRUSTED lines are hops that aren't
// attested, printed with what each sees; they never fail the run.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify"
	"golang.org/x/mod/semver"
)

func main() {
	asJSON := flag.Bool("json", false, "print the results as JSON")
	manifestFile := flag.String("manifest", "", "check against this manifest instead of the built-in one")
	timeout := flag.Duration("timeout", 3*time.Minute, "give up after this long")
	only := flag.String("only", "", "print one part: enclaves, config, links, trusted, or tinfoil (Tinfoil's enclaves and the app's pins to them)")
	flag.Parse()

	raw, source := builtinManifest, "built in"
	if *manifestFile != "" {
		var err error
		if raw, err = os.ReadFile(*manifestFile); err != nil {
			fmt.Fprintln(os.Stderr, "fount-verify:", err)
			os.Exit(2)
		}
		source = *manifestFile
	}
	m, err := loadManifest(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fount-verify:", err)
		os.Exit(2)
	}
	v, err := verify.NewVerifier()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fount-verify:", err)
		os.Exit(2)
	}

	want, err := onlyFilter(*only, m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fount-verify:", err)
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	r := &report{
		Verifier: "fount-verify " + buildVersion(),
		Manifest: fmt.Sprintf("v%d, %s (%s)", m.Version, m.Updated, source),
	}
	run(ctx, r, m, v, time.Now())
	if want != nil {
		r.keep(want)
	}

	if *asJSON {
		if err := r.writeJSON(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "fount-verify:", err)
			os.Exit(2)
		}
	} else {
		r.writeText(os.Stdout)
	}
	if r.failed() {
		os.Exit(1)
	}
}

// onlyFilter is --only's result filter, nil for the whole report.
func onlyFilter(only string, m *manifest) (func(result) bool, error) {
	bySection := map[string]section{"enclaves": secEnclaves, "config": secConfig, "links": secLinks, "trusted": secTrusted}
	switch {
	case only == "":
		return nil, nil
	case bySection[only] != "":
		sec := bySection[only]
		return func(res result) bool { return res.Section == sec }, nil
	case only == "tinfoil":
		subjects := map[string]bool{}
		for _, s := range m.ofKind("tinfoil") {
			subjects[s.Name] = true
			subjects["app broker → "+s.Name] = true
		}
		return func(res result) bool { return subjects[res.Subject] }, nil
	}
	return nil, fmt.Errorf("--only %q: want enclaves, config, links, trusted or tinfoil", only)
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

// hasStatus is the kinds whose /status the links read.
var hasStatus = map[string]bool{"mail-vault": true, "cloud-vault": true, "coordinator": true, "runner": true}

func run(ctx context.Context, r *report, m *manifest, v *verify.Verifier, now time.Time) {
	o := observed{}
	published := map[string][]byte{}
	publishedErr := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, spec := range m.Enclaves {
		wg.Go(func() {
			host := spec.Host
			var e *enclave
			if spec.Discover {
				h, err := discoverRouter(ctx, spec.Repo)
				if err != nil {
					e = &enclave{spec: spec, err: fmt.Errorf("discovery: %w", err)}
				}
				host = h
			}
			if e == nil {
				e = attest(ctx, v, spec, host)
			}
			var pub []byte
			var pubErr error
			if e.err == nil && spec.Kind != "tinfoil" {
				if hasStatus[spec.Kind] {
					e.readStatus(ctx)
				}
				pub, pubErr = publishedConfig(ctx, e.repo, e.tag)
			}
			mu.Lock()
			defer mu.Unlock()
			o[spec.Name] = e
			published[spec.Name], publishedErr[spec.Name] = pub, pubErr
		})
	}
	wg.Wait()

	for _, spec := range m.Enclaves {
		enclaveLines(r, o[spec.Name], now)
	}
	for _, spec := range m.Enclaves {
		e := o[spec.Name]
		if e.err != nil || spec.Kind == "tinfoil" {
			continue
		}
		switch {
		case e.configErr != nil:
			r.add(secConfig, fail, spec.Name, "measured config: %v", e.configErr)
			continue
		case e.config == nil:
			r.add(secConfig, fail, spec.Name, "the release's provenance carries no tinfoil-config.yml")
			continue
		}
		var err error
		if publishedErr[spec.Name] != nil {
			err = fmt.Errorf("reading it from GitHub: %w", publishedErr[spec.Name])
		} else if string(published[spec.Name]) != string(e.measured) {
			err = fmt.Errorf("the measured config differs from tinfoil-config.yml at %s on GitHub", e.tag)
		}
		r.check(secConfig, spec.Name, "measured config = tinfoil-config.yml at "+e.tag+" on GitHub (hash in the measured command line)", err)
		configRules(r, m, e)
	}
	links(r, m, o)
	for _, t := range m.Trusted {
		r.add(secTrusted, trusted, t.Name, "%s", t.Sees)
	}
}

func enclaveLines(r *report, e *enclave, now time.Time) {
	name := e.spec.Name
	if e.err != nil {
		r.add(secEnclaves, fail, name, "%s against %s: %v", e.host, e.spec.Repo, e.err)
		return
	}
	digest := e.digest
	if len(digest) > 12 {
		digest = digest[:12] + "…"
	}
	r.add(secEnclaves, pass, name, "%s@%s  sha256:%s  %s  TLS key = attested  witness until %s",
		e.repo, e.tag, digest, e.host, e.fresh.UTC().Format("2006-01-02 15:04Z"))
	if e.spec.MinTag != "" {
		var err error
		if !semver.IsValid(e.tag) || semver.Compare(e.tag, e.spec.MinTag) < 0 {
			err = fmt.Errorf("runs %q, below the manifest's floor %s", e.tag, e.spec.MinTag)
		}
		r.check(secEnclaves, name, e.tag+" ≥ floor "+e.spec.MinTag, err)
	}
	if left := e.fresh.Sub(now); left < 48*time.Hour {
		r.add(secEnclaves, warn, name, "freshness witness lapses in %s (%s); after that the enclave fails verification until it's renewed", left.Round(time.Minute), e.fresh.UTC().Format(time.RFC3339))
	}
	if hasStatus[e.spec.Kind] && e.statusErr != nil {
		r.add(secEnclaves, fail, name, "/status over the attested key: %v", e.statusErr)
	}
}
