// Command fount-coordinator is the dev build of Fount Cloud's coordinator: it
// keeps Cloud workers' files under their keys, queues jobs and runs each with a
// local runner command. See package coordinator for what isn't built yet.
//
//	fount-coordinator --dir <folder> --wrapping-key dev [--listen 127.0.0.1:8790] [--runners 2] [--slots 2]
//	  [--account-jobs 12] [--job-timeout 30m] [--job-config <file.json>] -- <runner command...>
//	fount-coordinator --dir <folder> [flags] --runner-addr https://<domain> --runner-repo <owner/repo>
//	  [--credentials <file.json>] [--wrapping-key dev --test-api --listen 0.0.0.0:8790]
//	  [--wrapping-key vault --vaults <host,host> --vault-repo <owner/repo> --keyset-commitment <hex>
//	   [--coordinator-authority-key <base64>] --status-listen 0.0.0.0:8791]
//	  [--client-listen 0.0.0.0:8792 --account-keys <base64 SPKI,...> [--client-attestation tinfoil]
//	   [--cloud-credentials-only]] [--mail [--mail-generation-authority <file>]]
//	  [--backup-bucket https://<bucket>.s3.<region>.amazonaws.com --backup-region <region>
//	   [--backup-forwarder <host:port>] [--dev-vault <file>] [--restore latest|roots/<key> [--restore-dry-run]]]
//	  [--volume <mount>]
//	fount-coordinator health [http://127.0.0.1:8790/health]
//
// The runner command is started once per job with fount-runner's --workspace,
// --job, --data and --index-read-only added (or --mode index and --index for
// the index step): fount-runner itself, or scripts/dev-runner.sh for the
// runner image in Docker. With --runner-addr, each job goes instead to a
// runner enclave's broker (fount-broker runner) over the attested link, an
// upgrade on its /fount-link path, which checks the runner runs a release of
// --runner-repo; dev builds also take "unattested", a link no hardware vouches
// for, to a dev build's runner. Each job carries credentials
// minted for that job (package jobcred), signed by the enclave's attested
// job-signing key, which the proxy learns from this enclave's attestation; a
// dev build signs with a key kept in --dir instead. The key is logged. --credentials gives every job the
// file's tokens instead, by the broker's names: a device credential, to reach
// a proxy that doesn't take job credentials yet.
//
// With --runners-dial-in, runner enclaves dial the coordinator instead
// (coordinator.RunnerHub). --team-runner-stage turns team runners on: a
// runner linking in as runner-<stage>-tm-<24 hex> serves that team alone for
// its boot, a team's jobs go only to its runner and wait in the queue while
// it is stopped, and solo accounts' jobs go to the other runners. With
// $FOUNT_CONTROL_TOKEN as well, the client port serves GET /control/runners
// behind it, each team's queue and last activity for the control plane that
// starts and stops team runners (fount-infra docs/TEAM_RUNNERS.md).
//
// --job-config is the model settings, a JSON object passed to the runner
// unread, of every job a thread operation (startThread, sendNote) starts: the
// coordinator builds those jobs itself: a file, or the object itself when it
// starts with `{`, as a Tinfoil deploy can't ship a file. Without it they are
// refused with NO_MODEL.
//
// --client-listen serves the attested client channel (package channel) on
// its /fount-client upgrade, with /health and /status, so the shim needs one
// port: the way Desktop's broker reaches an account's workers, files and jobs.
// The coordinator proves itself with its attested fount-client key, and each
// client its account with a credential that one of --account-keys,
// fount-infra's, signed and whose subscription includes Cloud, and its device
// with that device key's grant. Each channel serves coordinator.AccountHandler
// for the account and device it proved; a worker opens only to the devices
// its DEK grant names. --cloud-credentials-only refuses 7-day device
// credentials, for when fount-infra issues hour-long Cloud ones. Dev builds
// also take --client-attestation unattested, for a dev broker.
//
// --test-api lets the dev API listen beyond loopback behind a bearer token in
// $FOUNT_TEST_API_TOKEN: the test coordinator enclave's way in, which the
// client channel replaces (m4-cloud-runners.md §7, P2). Test data only, while
// the wrapping key is the dev one. With --client-listen, that listener serves
// its /v0/ too, so the shim needs one port for both.
//
// --wrapping-key says where the key that wraps every worker's DEK comes from:
// vault (the default) is Fount Cloud's vault pair, which hands it only to an
// attested release of the real coordinators' config repo (package vaultkey);
// dev is a file in --dir, made on first run, for test coordinators
// (fount-labs/fount-cloud-coordinator), which must say --wrapping-key dev. The
// vault's key lives in memory only, and a coordinator waits for a vault before
// it loads the volume. It refuses --test-api. --status-listen serves /health and /status, which
// says where the key came from, on an address the shim can reach; vault needs
// it or --client-listen, which serves both too, and the healthcheck must point
// at one. Vault serves no dev API: its workers come only over the client
// channel, to the devices their grants name.
//
// --coordinator-authority-key, with the vault's key, is the Cloud vaults'
// GENERATION_AUTHORITY_KEY: every boot then takes a generation from the
// vault, which fences the coordinator before it at the vault and the edge.
// --mail with the vault's key needs it.
//
// --backup-bucket backs the volume up to S3 and counts every security change
// in the vault (coordinator.BackupConfig); --restore puts a backup onto an
// empty --dir before serving, and --restore-dry-run checks one and writes
// nothing, and takes no generation. With the vault's key they need
// --coordinator-authority-key, and the bucket's credentials come from the
// vault; with the dev key, --dev-vault, a file standing in for the vault's
// generation and counter, and the credentials from $AWS_*. --mail with the
// vault's key needs --backup-bucket. See docs/backups.md.
//
// --counter-states binds each count to the state it counts (counter version
// 2), so a fork of the volume at the count is refused; only Cloud vaults
// with version 2 answer it, so it is off until they serve.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fount-labs/fount-broker/internal/channel"
	"github.com/fount-labs/fount-broker/internal/coordinator"
	"github.com/fount-labs/fount-broker/internal/healthcheck"
	"github.com/fount-labs/fount-broker/internal/infraent"
	"github.com/fount-labs/fount-broker/internal/jobcred"
	"github.com/fount-labs/fount-broker/internal/link"
	"github.com/fount-labs/fount-broker/internal/mail"
	"github.com/fount-labs/fount-broker/internal/policy"
	"github.com/fount-labs/fount-broker/internal/route"
	"github.com/fount-labs/fount-broker/internal/teambill"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("fount-coordinator: ")
	if len(os.Args) > 1 && os.Args[1] == "health" {
		url := "http://127.0.0.1:8790/health"
		if len(os.Args) > 2 {
			url = os.Args[2]
		}
		if err := healthcheck.Check(url); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	dir := flag.String("dir", "", "folder for the state, the stored objects, job folders and the dev wrapping key")
	listen := flag.String("listen", "127.0.0.1:8790", "loopback address for the dev API, with --wrapping-key dev")
	poolRunners := flag.Int("runners", 2, "runners in the pool")
	slots := flag.Int("slots", 2, "jobs at once per runner")
	accountJobs := flag.Int("account-jobs", 12, "jobs at once per account, which share its inference key's rate limit; more wait in the queue; 0 for no cap")
	timeout := flag.Duration("job-timeout", 30*time.Minute, "longest a job may run")
	runnerAddr := flag.String("runner-addr", "", "a runner enclave broker's origin, https://<domain>, in place of a runner command")
	runnersDialIn := flag.Bool("runners-dial-in", false, "runner enclaves dial in on --client-listen's "+link.Path+", checked against --runner-repo, in place of a runner command or --runner-addr")
	teamStage := flag.String("team-runner-stage", os.Getenv("FOUNT_TEAM_RUNNER_STAGE"), "with --runners-dial-in: turn team runners on; a runner linking in as runner-<stage>-tm-<24 hex> serves that team alone, and teams' jobs go only to theirs")
	credentials := flag.String("credentials", "", "JSON file of every job's broker credentials, with --runner-addr or --runners-dial-in")
	jobConfig := flag.String("job-config", "", "JSON file, or a JSON object, of the model settings for every job a thread operation starts; without it those operations are refused with NO_MODEL")
	test := flag.Bool("test-api", false, "listen beyond loopback, behind the bearer token in $"+testTokenEnv+"; test data only")
	runnerRepo := flag.String("runner-repo", os.Getenv("FOUNT_RUNNER_REPO"), "GitHub repository whose releases the runner enclave must run, or unattested")
	runnerMinTag := flag.String("runner-min-tag", "", "the oldest release of --runner-repo a runner may run, vMAJOR.MINOR.PATCH; none when empty. A flag, not an environment variable, so it is in the measured config")
	keyMode := flag.String("wrapping-key", keyVault, "where the wrapping key comes from: vault, Fount Cloud's vaults, held in memory only; or dev, a file in --dir, for test coordinators")
	vaults := flag.String("vaults", os.Getenv("FOUNT_VAULTS"), "with --wrapping-key vault: the vaults' hostnames, comma-separated")
	vaultRepo := flag.String("vault-repo", os.Getenv("FOUNT_VAULT_REPO"), "with --wrapping-key vault: GitHub repository whose releases the vaults must run")
	commitment := flag.String("keyset-commitment", os.Getenv("FOUNT_KEYSET_COMMITMENT"), "with --wrapping-key vault: the vaults' KEYSET_COMMITMENT")
	counterStates := flag.Bool("counter-states", os.Getenv("FOUNT_COORDINATOR_COUNTER_STATES") == "1", "with --coordinator-authority-key: count each security change bound to its state (counter version 2), once every Cloud vault serves it")
	authorityKey := flag.String("coordinator-authority-key", os.Getenv("FOUNT_COORDINATOR_AUTHORITY_KEY"), "with --wrapping-key vault: the Cloud vaults' GENERATION_AUTHORITY_KEY (the edge's COORDINATOR_AUTHORITY_KEY); every boot then takes a generation, fencing the coordinator before it, and backups count in the vault")
	statusListen := flag.String("status-listen", "", "address for /health and /status, which may be beyond loopback")
	clientListen := flag.String("client-listen", "", "address for the attested client channel ("+channel.Path+"), /health and /status, which may be beyond loopback")
	accountKeys := flag.String("account-keys", "", "with --client-listen: fount-infra's device-credential keys, SPKI DER as base64, comma-separated (default $"+accountKeysEnv+")")
	clientAttest := flag.String("client-attestation", attestTinfoil, "with --client-listen: how the coordinator proves itself: tinfoil, or unattested in a dev build")
	cloudOnly := flag.Bool("cloud-credentials-only", false, "with --client-listen: take only hour-long Cloud credentials, not device credentials")
	mailLoop := flag.Bool("mail", false, "receive Cloud workers' mail from the mail edge: each worker with a mailbox gets its requests as thread turns")
	entitlementsAPI := flag.String("mail-entitlements", "", "with --mail: fount-infra's API, https://api.fount.sh/, which issues Cloud mailboxes' entitlements to this coordinator (POST coordinator/mail-entitlement, signed with the job-signing key), so they renew with every laptop closed; without it nothing renews them")
	teamBillingAPI := flag.String("team-billing", "", "fount-infra's API, https://api.fount.sh/, which firm teams' subscriptions are asked of (POST coordinator/team-entitlement) and whose billing statements this coordinator signs, both with the job-signing key; without it teams have no billing")
	mailEdgeHost := flag.String("mail-edge-host", policy.MailEdgeHost, "with --mail: the mail edge's hostname, such as the dev edge's. A flag, not an environment variable, so it is in the measured config")
	mailEdgeRepo := flag.String("mail-edge-repo", policy.MailEdgeRepo, "with --mail: GitHub repository whose releases --mail-edge-host must run, checked against its attestation")
	mailAuthority := flag.String("mail-generation-authority", "", "with --mail and --wrapping-key dev: a file holding the Ed25519 seed a dev edge has as COORDINATOR_AUTHORITY_KEY, made on first run, or env:NAME for a base64 seed in $NAME; the coordinator signs its own generation certificates with it, standing in for the vault")
	openBase := flag.String("open-link-base", coordinator.DefaultOpenBase, "the https origin of every reply's Open in Fount link, <origin>/t#<worker>/<thread>. A flag, not an environment variable, so it is in the measured config")
	audience := flag.String("client-audience", os.Getenv("FOUNT_CLIENT_AUDIENCE"), "with --client-listen: the coordinator's origin, https://<host>, which worker grants must name")
	vol := volumeFlags{}
	flag.StringVar(&vol.name, "volume", "", "the Tinfoil encrypted volume mount --dir is on, by its name in tinfoil-config.yml's volumes: the coordinator opens it before reading --dir, keyed from the vaults' wrapping key, or with --wrapping-key dev from the --mail-generation-authority seed")
	backups := backupFlags{getenv: os.Getenv}
	flag.StringVar(&backups.bucket, "backup-bucket", os.Getenv("FOUNT_BACKUP_BUCKET"), "back the volume up to this S3 bucket, its endpoint https://<bucket>.s3.<region>.amazonaws.com; credentials from the vault with --wrapping-key vault, else from $AWS_ACCESS_KEY_ID and $AWS_SECRET_ACCESS_KEY")
	flag.StringVar(&backups.region, "backup-region", os.Getenv("FOUNT_BACKUP_REGION"), "with --backup-bucket: the bucket's region")
	flag.StringVar(&backups.forwarder, "backup-forwarder", os.Getenv("FOUNT_BACKUP_FORWARDER"), "with --backup-bucket: host:port of the S3 forwarder container every connection to the bucket goes through, in an enclave")
	flag.DurationVar(&backups.interval, "backup-interval", coordinator.DefaultBackupInterval, "with --backup-bucket: how often a changed volume is backed up")
	flag.DurationVar(&backups.retention, "backup-retention", coordinator.DefaultBackupRetention, "with --backup-bucket: how long backups are kept, at most 80 days")
	flag.BoolVar(&backups.deleteMail, "backup-delete-mail", false, "with --backup-bucket: delete mail from the edge once every backup a restore could take has acted on it")
	flag.StringVar(&backups.devVault, "dev-vault", "", "with --backup-bucket and --wrapping-key dev: a file, off the volume, standing in for the Cloud vault's generation and security counter")
	flag.StringVar(&backups.restore, "restore", "", "with --backup-bucket: restore this backup, latest or roots/<key>, onto an empty --dir before serving; a volume already restored onto is served as it is")
	flag.BoolVar(&backups.dryRun, "restore-dry-run", false, "with --restore: check the backup opens whole and a restore would take it, write nothing, serve nothing")
	flag.Parse()
	modes := 0
	for _, on := range []bool{flag.NArg() > 0, *runnerAddr != "", *runnersDialIn} {
		if on {
			modes++
		}
	}
	if *dir == "" || modes != 1 {
		return errors.New("usage: fount-coordinator --dir <folder> [flags] (-- <runner command...> | --runner-addr <host:port> | --runners-dial-in)")
	}
	if *runnersDialIn && *clientListen == "" {
		return errors.New("--runners-dial-in needs --client-listen, where runners dial in")
	}
	if err := checkTeamStage(*teamStage, *runnersDialIn); err != nil {
		return err
	}
	if *accountJobs < 0 {
		return fmt.Errorf("--account-jobs %d: a cap of 1 or more, or 0 for none", *accountJobs)
	}
	var runner coordinator.Runner = coordinator.LocalRunner{Command: flag.Args(), Timeout: *timeout}
	var mint func(account, workerID, jobID string) (map[string]string, error)
	var jobs atomic.Pointer[coordinator.Coordinator]
	var hub *coordinator.RunnerHub
	if *runnerAddr != "" || *runnersDialIn {
		side, err := linkSide(*runnerRepo)
		if err != nil {
			return err
		}
		if *runnerMinTag != "" {
			if err := side.RequireMinTag(*runnerMinTag); err != nil {
				return fmt.Errorf("--runner-min-tag: %w", err)
			}
		}
		if *runnersDialIn {
			hub = coordinator.NewRunnerHub(side)
			hub.TeamStage = *teamStage
			defer hub.Close()
			hub.Changed = func() {
				if c := jobs.Load(); c != nil {
					c.RunnersChanged()
				}
			}
			runner = coordinator.RemoteRunner{Hub: hub, Timeout: *timeout}
		} else {
			if u, err := url.Parse(*runnerAddr); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return fmt.Errorf("--runner-addr %s: the runner broker's origin, https://<domain>", *runnerAddr)
			}
			runner = coordinator.RemoteRunner{Addr: *runnerAddr, Timeout: *timeout, Link: side}
		}
		if *credentials != "" {
			data, err := os.ReadFile(*credentials)
			if err != nil {
				return err
			}
			var fixed map[string]string
			if err := json.Unmarshal(data, &fixed); err != nil {
				return fmt.Errorf("%s: %w", *credentials, err)
			}
			mint = func(string, string, string) (map[string]string, error) { return maps.Clone(fixed), nil }
		} else {
			key, cacheSecret, err := jobKeys(*dir)
			if err != nil {
				return fmt.Errorf("the job-signing key: %w", err)
			}
			// Each is minted as its job starts: the job's timeout, and the
			// time to reach the runner.
			m := &jobcred.Minter{Key: key, CacheSecret: cacheSecret, Lifetime: *timeout + 5*time.Minute}
			mint = m.Mint
			log.Printf("job credentials are signed by %s", jobcred.PublicKey(key))
		}
	} else if *credentials != "" {
		return errors.New("--credentials needs --runner-addr or --runners-dial-in")
	}
	config, err := readJobConfig(*jobConfig)
	if err != nil {
		return err
	}
	if !*test {
		if err := loopbackOnly(*listen); err != nil {
			return err
		}
	}
	// --client-listen serves /health and /status too, so it does for vault's
	// --status-listen.
	keys := keyFlags{mode: *keyMode, dir: *dir, vaults: *vaults, vaultRepo: *vaultRepo, commitment: *commitment, authority: *authorityKey, counterStates: *counterStates,
		mail: *mailLoop, dryRun: backups.dryRun, testAPI: *test, statusListen: cmp.Or(*statusListen, *clientListen)}
	if err := keys.check(); err != nil {
		return err
	}
	vol.mode, vol.authority = keys.mode, *mailAuthority
	if err := vol.check(); err != nil {
		return err
	}
	backups.keyMode, backups.dir, backups.authority, backups.mail = keys.mode, *dir, keys.authority, keys.mail
	if err := backups.check(); err != nil {
		return err
	}
	clients, err := clientFlags{listen: *clientListen, accountKeys: *accountKeys, attestation: *clientAttest, cloudOnly: *cloudOnly, audience: *audience}.server()
	if err != nil {
		return err
	}

	// Every listener binds before the wait for the key, so a coordinator
	// that can't serve fails now, not once a vault answers. With the vault's
	// key there is no dev API, so nothing listens on --listen.
	var ln net.Listener
	if keys.mode == keyDev {
		if ln, err = net.Listen("tcp", *listen); err != nil {
			return fmt.Errorf("--listen: %w", err)
		}
		defer ln.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	status := &keyStatus{Mode: keys.mode, State: "waiting", Since: time.Now().UTC(), vol: volumeStatus{State: "none"}}
	var runners func() any
	if hub != nil {
		runners = func() any { return hub.Runners() }
	}
	if *statusListen != "" {
		statusLn, err := net.Listen("tcp", *statusListen)
		if err != nil {
			return fmt.Errorf("--status-listen: %w", err)
		}
		serveBeyond(ctx, stop, "status", statusLn, statusAPI(status, &jobs, runners))
	}
	control, err := controlAPI(controlToken(), *teamStage, hub, &jobs)
	if err != nil {
		return err
	}
	if control != nil && clients == nil {
		return fmt.Errorf("$%s needs --client-listen, which serves /control/runners", controlTokenEnv)
	}
	var channelReady, testReady atomic.Pointer[http.Handler]
	if clients != nil {
		clientLn, err := net.Listen("tcp", *clientListen)
		if err != nil {
			return fmt.Errorf("--client-listen: %w", err)
		}
		var linkIn http.Handler
		if hub != nil {
			linkIn = hub
		}
		serveBeyond(ctx, stop, "client channel", clientLn, withControl(clientAPI(statusAPI(status, &jobs, runners), &channelReady, *test, &testReady, linkIn), control))
	}
	// The dev wrapping key is a file on the volume, so its volume opens
	// first; the vaults' key opens the volume.
	devVolumeKey, err := vol.devKey()
	if err != nil {
		return err
	}
	if devVolumeKey != nil {
		if err := openVolume(ctx, vol, devVolumeKey, status); err != nil || ctx.Err() != nil {
			return err
		}
	}
	key, side, err := wrappingKey(ctx, keys, status)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if vol.name != "" && keys.mode == keyVault {
		if err := openVolume(ctx, vol, coordinator.VolumeKey(&key), status); err != nil || ctx.Err() != nil {
			return err
		}
	}
	// Intake runs where jobs do: a local runner command, or the runner
	// enclave as an intake job.
	intake, _ := runner.(coordinator.IntakeRunner)
	if *mailLoop && intake == nil {
		return errors.New("--mail needs a runner that runs intake")
	}
	if err := bootGeneration(ctx, keys, backups, side, key, status); err != nil || ctx.Err() != nil {
		return err
	}
	backups.vault = side
	dur, err := backups.openDurable(*mailAuthority)
	if err != nil {
		return err
	}
	if err := backups.restoreVolume(ctx, dur, key); err != nil {
		if errors.Is(err, errDryRunDone) {
			// Waiting, not exiting, so an enclave that restarts its
			// container doesn't check again and again.
			log.Printf("restore dry run done; serving nothing until stopped")
			<-ctx.Done()
			return nil
		}
		return err
	}
	mailCfg, err := mailConfig(*mailLoop, *mailEdgeHost, *mailEdgeRepo, *mailAuthority, keys.mode, *dir, generations(dur, side))
	if err != nil {
		return err
	}
	if *entitlementsAPI != "" {
		if !*mailLoop {
			return errors.New("--mail-entitlements needs --mail")
		}
		signing, _, err := jobKeys(*dir)
		if err != nil {
			return fmt.Errorf("the job-signing key: %w", err)
		}
		if mailCfg.Entitlements, err = infraent.New(*entitlementsAPI, signing); err != nil {
			return fmt.Errorf("--mail-entitlements: %w", err)
		}
	}
	var biller coordinator.TeamBiller
	if *teamBillingAPI != "" {
		signing, _, err := jobKeys(*dir)
		if err != nil {
			return fmt.Errorf("the job-signing key: %w", err)
		}
		if biller, err = teambill.New(*teamBillingAPI, signing); err != nil {
			return fmt.Errorf("--team-billing: %w", err)
		}
	}
	pool := coordinator.NewPool(*poolRunners, *slots, nil)
	if hub != nil {
		pool.Ready = hub.ReadyFor
		pool.Dedicated = func(account string) bool { return hub.Placement(account) != "" }
		pool.DedicatedSlots = *slots
		if *teamStage != "" {
			log.Printf("team runners on, stage %s; /control/runners served: %t", *teamStage, control != nil)
		}
	}
	cfg := coordinator.Config{
		StateDir: filepath.Join(*dir, "state"),
		WorkDir:  filepath.Join(*dir, "work"),
		Store:    coordinator.DirStore{Root: filepath.Join(*dir, "objects")},
		Key:      key,
		Pool:     pool,
		Runner:   runner,

		Credentials: mint,
		Audience:    *audience,
		AccountJobs: *accountJobs,
		JobConfig:   config,
		Intake:      intake,
		Mail:        mailCfg,
		Backup:      backups.config(dur),
		TeamBilling: biller,
		OpenBase:    *openBase,
	}
	c, err := newCoordinator(ctx, cfg, status)
	if err != nil || ctx.Err() != nil {
		return err
	}
	jobs.Store(c)
	if *mailLoop {
		go c.RunMail(ctx)
	}
	if dur != nil {
		go c.RunBackups(ctx)
	}
	go c.RunTeamBilling(ctx)

	if clients != nil {
		clients.Handler = handler(c)
		h, err := clients.Start(ctx)
		if err != nil {
			return err
		}
		channelReady.Store(&h)
		log.Printf("client channel on %s%s, for device credentials of %d keys", *clientListen, channel.Path, len(clients.AccountKeys))
	}

	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	api, err := devAPI(c, keys, *test)
	if err != nil {
		return err
	}
	if api == nil {
		log.Printf("no dev API: with the vault's wrapping key, workers come only over the client channel")
		<-ctx.Done()
		<-done
		return nil
	}
	if *test {
		testReady.Store(&api)
	}
	srv := &http.Server{Handler: api, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	if *test {
		log.Printf("test API on http://%s behind its bearer token; test data only", *listen)
	} else {
		log.Printf("dev API on http://%s, no client authentication", *listen)
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

// devAPI is what --listen serves: the dev API, behind the test API's token
// with --test-api, or nil with the vault's wrapping key. The dev API opens
// any worker without a device list, and a coordinator with the vault's key
// must open a worker only to the devices its grant names.
func devAPI(c *coordinator.Coordinator, keys keyFlags, test bool) (http.Handler, error) {
	if keys.mode != keyDev {
		return nil, nil
	}
	if test {
		return testAPI(c.Handler())
	}
	return c.Handler(), nil
}

// serveBeyond serves h on ln, which may be beyond loopback, until ctx ends;
// it stops the coordinator if the listener fails.
func serveBeyond(ctx context.Context, stop func(), name string, ln net.Listener, h http.Handler) {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("%s listener: %v", name, err)
			stop()
		}
	}()
}

// The dev API has no client authentication, so it never listens beyond this
// machine.
func loopbackOnly(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("--listen %s: the dev API has no authentication, so it listens only on loopback", addr)
	}
	return nil
}

// devWrappingKey is --wrapping-key dev, standing in for the vault-held
// wrapping key (m4-cloud-runners.md §4): a file made on first run. Losing it
// loses every worker's files.
func devWrappingKey(path string) (coordinator.WrappingKey, error) {
	var key coordinator.WrappingKey
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if key, err = coordinator.NewWrappingKey(); err != nil {
			return key, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return key, err
		}
		return key, os.WriteFile(path, key[:], 0o600)
	case err != nil:
		return key, err
	case len(data) != coordinator.KeySize:
		return key, fmt.Errorf("%s is %d bytes, not a %d-byte key", path, len(data), coordinator.KeySize)
	}
	copy(key[:], data)
	return key, nil
}

// readJobConfig reads --job-config: empty, an inline JSON object, or a file
// holding one.
func readJobConfig(value string) (json.RawMessage, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	data := []byte(value)
	if !strings.HasPrefix(value, "{") {
		read, err := os.ReadFile(value)
		if err != nil {
			return nil, err
		}
		data = bytes.TrimSpace(read)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, fmt.Errorf("--job-config: not a JSON object: %w", err)
	}
	return json.RawMessage(data), nil
}

// mailConfig is the mail loop's, against the attested mail edge at host,
// built from repo: the policy's unless --mail-edge-host names another. It renews
// Cloud mailboxes only with --mail-entitlements (run). Its generation is the
// Cloud vault's (decision 18), or a dev one from --dev-vault or
// --mail-generation-authority; with one the loop reads the edge's changes
// feed. A dev coordinator without one names none, and polls each mailbox.
func mailConfig(on bool, host, repo, authority, keyMode, dir string, gen mail.GenerationSource) (coordinator.MailConfig, error) {
	if !on {
		if authority != "" && gen == nil {
			return coordinator.MailConfig{}, errors.New("--mail-generation-authority needs --mail or --dev-vault")
		}
		if host != policy.MailEdgeHost || repo != policy.MailEdgeRepo {
			return coordinator.MailConfig{}, errors.New("--mail-edge-host and --mail-edge-repo need --mail")
		}
		return coordinator.MailConfig{}, nil
	}
	if host == "" || repo == "" || strings.ContainsAny(host, "/:") {
		return coordinator.MailConfig{}, fmt.Errorf("--mail-edge-host %q and --mail-edge-repo %q: a hostname and a repository", host, repo)
	}
	if host != policy.MailEdgeHost || repo != policy.MailEdgeRepo {
		log.Printf("mail: the edge is %s, built from %s", host, repo)
	}
	cfg := coordinator.MailConfig{Service: mail.New(route.NewMailEdgeAt(host, repo), coordinator.NoLocalCheck{}), Send: true}
	if gen != nil {
		// Mail runs under this process's generation, from the Cloud vault
		// or the dev vault, the one backups count under.
		cfg.Generations = gen
		cfg.Changes = coordinator.EdgeChanges{Service: cfg.Service}
		return cfg, nil
	}
	if authority == "" {
		log.Printf("mail: no coordinator generation (a dev coordinator without --dev-vault or --mail-generation-authority), so the mail loop names none")
		return cfg, nil
	}
	if keyMode != keyDev {
		return cfg, errors.New("--mail-generation-authority is a dev edge's key, for --wrapping-key dev only")
	}
	seed, err := devSeed(authority)
	if err != nil {
		return cfg, fmt.Errorf("--mail-generation-authority: %w", err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	log.Printf("mail: dev generation certificates are signed by %s (the dev edge's COORDINATOR_AUTHORITY_KEY)", base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	cfg.Generations = &mail.DevGenerations{Authority: key, Path: filepath.Join(dir, "state", "mail-generation")}
	// With a generation the edge's changes feed says which mailboxes to read.
	cfg.Changes = coordinator.EdgeChanges{Service: cfg.Service}
	return cfg, nil
}

// devSeed reads a 32-byte seed from path, making one on first use. A path
// env:NAME reads it as base64 from $NAME instead, for an enclave given it as a
// secret, so the dev edge's COORDINATOR_AUTHORITY_KEY is known before boot.
func devSeed(path string) ([]byte, error) {
	if name, ok := strings.CutPrefix(path, "env:"); ok {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv(name)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("$%s isn't a base64 %d-byte seed", name, ed25519.SeedSize)
		}
		return seed, nil
	}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		return seed, os.WriteFile(path, seed, 0o600)
	case err != nil:
		return nil, err
	case len(data) != ed25519.SeedSize:
		return nil, fmt.Errorf("%s is %d bytes, not a %d-byte seed", path, len(data), ed25519.SeedSize)
	}
	return data, nil
}
