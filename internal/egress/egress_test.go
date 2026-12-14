package egress

import (
	"net/http"
	"net/url"
	"testing"
)

func TestLockIgnoresTheEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://user:secret@proxy.example:8080")
	t.Setenv("GODEBUG", "")
	req := &http.Request{URL: &url.URL{Scheme: "https", Host: "inference.tinfoil.sh"}}
	if p, _ := http.ProxyFromEnvironment(req); p == nil {
		t.Skip("ProxyFromEnvironment cached an empty environment earlier in this process")
	}

	if err := Lock(); err != nil {
		t.Fatal(err)
	}
	if http.DefaultTransport.(*http.Transport).Proxy != nil {
		t.Fatal("DefaultTransport still has a Proxy func")
	}
	if http.DefaultTransport.(*http.Transport).Clone().Proxy != nil {
		t.Fatal("a clone made after Lock has a Proxy func")
	}
}

func TestLockRefusesGODEBUG(t *testing.T) {
	t.Setenv("GODEBUG", "tlsrsakex=1")
	if err := Lock(); err == nil {
		t.Fatal("Lock accepted a GODEBUG")
	}
}
