package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	tinfoil "github.com/tinfoilsh/tinfoil-go"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

// enclave is what the verifier learned about one enclave: from its
// attestation, the measured config that attestation carries, and its /status
// read over TLS pinned to the attested key.
type enclave struct {
	spec enclaveSpec
	host string
	err  error // attestation failed; nothing else here is set

	repo, tag, digest string
	fresh             time.Time
	tlsFP             string
	keys              map[string]string // attested id -> SPKI hex

	// measured is the tinfoil-config.yml the release's signed provenance
	// carries, whose hash is in the measured kernel command line.
	measured  []byte
	config    *tinfoilConfig
	configErr error

	status    map[string]any
	statusErr error
}

const maxDocument = 32 << 20

// attest fetches host's attestation with a fresh nonce over TLS, verifies it
// against repo with tinfoil-go's V3 verifier (hardware, Sigstore provenance,
// freshness, revocation), checks that the TLS key that served it is the one it
// endorses, and reads the measured config out of the verified provenance.
func attest(ctx context.Context, v *verify.Verifier, spec enclaveSpec, host string) *enclave {
	e := &enclave{spec: spec, host: host}
	if err := v.CheckPinVerifiability(verify.Pin{Repo: spec.Repo}); err != nil {
		e.err = fmt.Errorf("pin %q: %w", spec.Repo, err)
		return e
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	doc, cert, err := fetch(ctx, &http.Client{Timeout: time.Minute}, "https://"+host+"/.well-known/tinfoil-attestation?nonce="+hex.EncodeToString(nonce), maxDocument)
	if err != nil {
		e.err = err
		return e
	}
	verified, err := v.VerifyV3(doc, nonce, verify.Pin{Repo: spec.Repo})
	if err != nil {
		e.err = err
		return e
	}
	if verified.ConfigRepo() != spec.Repo {
		e.err = fmt.Errorf("verified as %q, want %q", verified.ConfigRepo(), spec.Repo)
		return e
	}
	want, ok := verified.TLSPublicKeyFP()
	if !ok {
		e.err = errors.New("the attestation endorses no TLS key")
		return e
	}
	got, err := verify.CertPubkeyFP(cert)
	if err != nil || got != want {
		e.err = fmt.Errorf("served over TLS key %s, but the attestation endorses %s", got, want)
		return e
	}
	e.repo, e.tag, e.digest = verified.ConfigRepo(), verified.CodeTag(), verified.CodeDigest()
	e.fresh, e.tlsFP = verified.FreshnessExpiresAt(), want
	e.keys = map[string]string{}
	for _, item := range verified.CryptoMaterial() {
		if item.Format == document.KeySPKIV1Format {
			e.keys[item.ID] = item.Data
		}
	}
	e.measured, e.configErr = measuredConfig(doc, nonce, verified)
	if e.configErr == nil && e.measured != nil {
		e.config, e.configErr = parseConfig(e.measured)
	}
	return e
}

// pinned is a client for host that refuses any TLS key but tlsFP.
func (e *enclave) pinned() *http.Client {
	want := e.tlsFP
	return &http.Client{
		Timeout: time.Minute,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("no certificate")
				}
				if fp, err := verify.CertPubkeyFP(cs.PeerCertificates[0]); err != nil || fp != want {
					return fmt.Errorf("TLS key %s isn't the attested %s", fp, want)
				}
				return nil
			},
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// readStatus reads host's /status over the attested TLS key.
func (e *enclave) readStatus(ctx context.Context) {
	body, _, err := fetch(ctx, e.pinned(), "https://"+e.host+"/status", 1<<20)
	if err != nil {
		e.statusErr = err
		return
	}
	if err := json.Unmarshal(body, &e.status); err != nil {
		e.statusErr = fmt.Errorf("/status: %w", err)
	}
}

func fetch(ctx context.Context, c *http.Client, url string, limit int64) ([]byte, *x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("GET %s: %s: %.200s", url, resp.Status, body)
	}
	var cert *x509.Certificate
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert = resp.TLS.PeerCertificates[0]
	}
	if cert == nil {
		return nil, nil, fmt.Errorf("GET %s: no TLS certificate", url)
	}
	return body, cert, nil
}

// statement is the in-toto statement in a Tinfoil release's provenance.
type statement struct {
	Subject []struct {
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		SNP string `json:"snp_measurement"`
		TDX struct {
			RTMR1 string `json:"rtmr1"`
			RTMR2 string `json:"rtmr2"`
		} `json:"tdx_measurement"`
		Cmdline string `json:"cmdline"`
		Config  string `json:"config"`
	} `json:"predicate"`
}

var configHashArg = regexp.MustCompile(`(?:^| )tinfoil-config-hash=([0-9a-f]{64})(?: |$)`)

// measuredConfig is the tinfoil-config.yml in the code provenance VerifyV3
// just authenticated. Its measurements must be the ones verified, and its
// hash the one the measured kernel command line names. A release whose
// provenance carries no config returns nil.
func measuredConfig(doc, nonce []byte, verified *verify.Verification) ([]byte, error) {
	parsed, err := document.Parse(doc, nonce)
	if err != nil {
		return nil, err
	}
	code, err := parsed.SigstoreCode()
	if err != nil {
		return nil, err
	}
	var bundle struct {
		DSSE struct {
			Payload     string `json:"payload"`
			PayloadType string `json:"payloadType"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(code.Bundle, &bundle); err != nil {
		return nil, fmt.Errorf("provenance bundle: %w", err)
	}
	if bundle.DSSE.PayloadType != "application/vnd.in-toto+json" {
		return nil, fmt.Errorf("provenance payload type %q", bundle.DSSE.PayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(bundle.DSSE.Payload)
	if err != nil {
		return nil, err
	}
	var st statement
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, fmt.Errorf("provenance statement: %w", err)
	}
	if len(st.Subject) != 1 || st.Subject[0].Digest["sha256"] != verified.CodeDigest() {
		return nil, errors.New("the provenance's subject isn't the verified release")
	}
	if err := sameMeasurement(verified.CodeMeasurement(), st); err != nil {
		return nil, err
	}
	if st.Predicate.Config == "" {
		return nil, nil
	}
	cfg, err := base64.StdEncoding.DecodeString(st.Predicate.Config)
	if err != nil {
		return nil, fmt.Errorf("provenance config: %w", err)
	}
	m := configHashArg.FindStringSubmatch(st.Predicate.Cmdline)
	if m == nil {
		return nil, errors.New("the measured command line names no tinfoil-config-hash")
	}
	if sum := sha256.Sum256(cfg); hex.EncodeToString(sum[:]) != m[1] {
		return nil, fmt.Errorf("the provenance's config hashes to %x, but the measured command line names %s", sum, m[1])
	}
	return cfg, nil
}

func sameMeasurement(got measurement.Expected, st statement) error {
	eq := func(r *measurement.Register, want string) bool { return r != nil && r.String() == want }
	switch m := got.(type) {
	case measurement.ExpectedTDX:
		if !eq(m.RTMR1, st.Predicate.TDX.RTMR1) || !eq(m.RTMR2, st.Predicate.TDX.RTMR2) {
			return errors.New("the provenance's TDX measurement isn't the verified one")
		}
	case measurement.ExpectedSEVSNP:
		if !eq(m.Launch, st.Predicate.SNP) {
			return errors.New("the provenance's SEV-SNP measurement isn't the verified one")
		}
	default:
		return fmt.Errorf("unknown measurement type %T", got)
	}
	return nil
}

// discoverRouter finds the router the broker would use: tinfoil-go's
// discovery, checked against repo.
func discoverRouter(ctx context.Context, repo string) (string, error) {
	c, err := tinfoil.NewRouterHTTPClient(ctx, &tinfoil.RouterOptions{
		VerificationCheck: func(v *verify.Verification) error {
			if v.ConfigRepo() != repo {
				return fmt.Errorf("router built from %q, want %q", v.ConfigRepo(), repo)
			}
			return nil
		},
	})
	if err != nil {
		return "", err
	}
	return c.Enclave(), nil
}

// publishedConfig is tinfoil-config.yml at tag in repo on GitHub, for the
// check that what's measured is what the repository shows.
func publishedConfig(ctx context.Context, repo, tag string) ([]byte, error) {
	url := "https://raw.githubusercontent.com/" + repo + "/" + tag + "/tinfoil-config.yml"
	body, _, err := fetch(ctx, &http.Client{Timeout: time.Minute}, url, 1<<20)
	return body, err
}
