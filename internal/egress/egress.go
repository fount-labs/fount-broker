// Package egress pins down how the process reaches the network before the
// first request, so the destinations in package policy are the only ones it
// connects to.
//
// Every client in this module, and every one tinfoil-go and openai-go build,
// starts from http.DefaultTransport, whose Proxy reads HTTPS_PROXY from the
// environment. The app starts the broker with its own environment, so a proxy
// set there would see every connection's destination and could be handed the
// proxy credentials in it. Lock clears that, and refuses a GODEBUG, which can
// switch off TLS and HTTP behaviour the broker relies on.
package egress

import (
	"errors"
	"net/http"
	"os"
)

// Lock makes http.DefaultTransport connect directly, ignoring HTTPS_PROXY and
// the rest, and fails if GODEBUG is set. Call it first in main, before anything
// clones the default transport.
func Lock() error {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return errors.New("http.DefaultTransport isn't an *http.Transport")
	}
	t.Proxy = nil
	if v, set := os.LookupEnv("GODEBUG"); set && v != "" {
		return errors.New("GODEBUG is set; refusing to start, since it can change TLS and HTTP behaviour")
	}
	return nil
}
