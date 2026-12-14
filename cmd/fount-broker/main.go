// Command fount-broker is Fount's only route to the network. The app starts it
// as a child process and speaks frames over its stdin and stdout; see package
// protocol. It exits when stdin closes, so it never outlives the app. It also
// runs a loopback tunnel for Python's package manager; see package proxy.
//
// Run as "fount-broker mail-verify", it is the offline mail sender verifier the
// broker starts for each message; see package verify. Run as "fount-broker
// runner", it is a Cloud runner enclave's broker; see runner.go.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/fount-labs/fount-broker/internal/broker"
	"github.com/fount-labs/fount-broker/internal/egress"
	"github.com/fount-labs/fount-broker/internal/mail/verify"
	"github.com/fount-labs/fount-broker/internal/policy"
	"github.com/fount-labs/fount-broker/internal/proxy"
	"github.com/fount-labs/fount-broker/internal/route"
)

// version is set at release build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("fount-broker: ")
	if err := egress.Lock(); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println(version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == verify.Subcommand {
		log.SetPrefix("fount-broker mail-verify: ")
		if err := verify.Run(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "health" {
		if err := health(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "runner" {
		log.SetPrefix("fount-broker runner: ")
		if err := runner(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	vault := broker.NewVault()
	b := broker.New(version, newRoutes(vault, nil, policy.FountProxyBase()), vault)
	if m, err := newMail(); err != nil {
		log.Printf("mail unavailable: %v", err)
	} else {
		b.Mail = m
	}
	if c, err := newCloud(vault); err != nil {
		log.Printf("Cloud unavailable: %v", err)
	} else if c != nil {
		b.Cloud = c
		b.Coordinator, _ = coordinator()
	}
	// Chat and the rest work without the tunnel, so failing to open it only
	// leaves uv without a way out.
	if tunnel, err := proxy.Listen(policy.PythonPackageHosts); err != nil {
		log.Printf("package tunnel unavailable: %v", err)
	} else {
		go func() {
			if err := tunnel.Serve(ctx); err != nil {
				log.Printf("package tunnel stopped: %v", err)
			}
		}()
		b.ProxyURL = tunnel.URL()
	}
	if err := b.Serve(ctx, os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// newRoutes is every route, holding vault's credentials. Routes made with the
// same routers share the Tinfoil router discovery chose, and nil discovers
// for these routes alone.
// newRoutes reaches Fount's model proxy at proxyBase: FountProxyBase on a
// device, RunnerProxyBase in a Cloud runner.
func newRoutes(vault *broker.Vault, routers *route.RouterMemory, proxyBase string) map[string]route.Route {
	cacheSecret := func() string {
		s, _ := vault.Get(policy.CredentialTinfoilCacheSecret)
		return s
	}
	tinfoil := route.NewTinfoil(policy.TinfoilProxyBase(proxyBase), cacheSecret)
	if routers != nil {
		tinfoil = route.NewTinfoilRemembering(policy.TinfoilProxyBase(proxyBase), cacheSecret, routers)
	}
	vault.OnChange(policy.CredentialTinfoilCacheSecret, tinfoil.Reset)
	return map[string]route.Route{
		policy.RouteTinfoil: tinfoil,
		policy.RouteTinfoilWebSearch: route.NewTinfoilEnclave(
			policy.TinfoilWebSearchHost, policy.TinfoilWebSearchRepo, proxyBase),
		policy.RouteFountAPI:    route.NewHTTPS(policy.FountAPIBase(), nil),
		policy.RouteFountProxy:  route.NewHTTPS(proxyBase, nil),
		policy.RouteModels:      route.NewHTTPS(policy.ModelsBase, func() any { return policy.ModelFiles }),
		policy.RouteOpenRouter:  route.NewHTTPS(policy.OpenRouterBase, nil),
		policy.RouteHuggingFace: route.NewHTTPS(policy.HuggingFaceBase, func() any { return policy.VisionModels }, policy.HuggingFaceRedirectHosts...),
		policy.RouteUpdates:     route.NewHTTPS(policy.UpdatesBase, nil, policy.UpdatesRedirectHosts...),
		policy.RouteLatex:       route.NewHTTPS(policy.LatexBase, nil),
	}
}
