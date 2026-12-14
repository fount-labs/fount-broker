# fount-broker

The broker is Fount's only route to the network. The Fount app is closed
source; this program is open so anyone can read exactly what can leave their
machine, and check that the binary shipped inside Fount was built from this
source.

The app runs the broker as a child process and names a destination from a fixed
list over stdin and stdout. It never passes a URL. The broker holds the
credentials, attests enclaves, and sends the request.

**The guarantee: your documents reach only an attested Tinfoil enclave, unless
they leave through one of the [channels below](#what-the-app-could-still-send).**

## What it allows

Everything the broker can reach is in [`internal/policy`](internal/policy/policy.go)
and can't change at runtime. A body that breaks its destination's rule is
refused before anything is sent.

| Destination | Goes to | Sealed |
|---|---|---|
| `tinfoil.chat_completions` | Fount's proxy, to an attested Tinfoil router | yes |
| `tinfoil.convert_file` | Fount's proxy, to an attested Tinfoil router, then Tinfoil's document enclave. Up to 16 MiB of PDF pages for OCR | yes |
| `tinfoil.websearch`, `tinfoil.webfetch` | Fount's proxy, to Tinfoil's attested web enclave, then Exa | to the enclave |
| `openrouter.chat_completions` | Fount's proxy, to OpenRouter | no |
| `openrouter_byok.chat_completions` | OpenRouter, with the user's key | no |
| `fount.device_credential`, `fount.device_renew`, `fount.device_cloud_credential`, `fount.team_checkout`, `fount.team_portal`, `fount.team_cancel`, `fount.devices`, `fount.device_revoke`, `fount.feedback_report` | `api.fount.sh` | no |
| `models.*`, `vision.*`, `latex.index` | S3, Hugging Face and the Tectonic bundle host, pinned by SHA-256 | no body |
| `latex.file` | The Tectonic bundle host, one file's byte range from the embedded index | no body |
| `updates.*` | Fount's GitHub releases. Fount verifies each package's signature, not the broker | no body |
| `mail` requests | The Fount Mail edge, an attested Tinfoil enclave. See [Mail](#mail) | TLS to the attested key |

Fount's proxy sees the metadata and ciphertext size of a sealed request, not
its contents. Tinfoil enclaves are verified with
[`tinfoil-go`](https://github.com/tinfoilsh/tinfoil-go) (V3 attestation, AMD
SEV-SNP or Intel TDX), and bodies are sealed to the attested key with
[EHBP](https://docs.tinfoil.sh/resources/ehbp).

Redirects are followed only for `updates` and `vision` GETs, and only to
GitHub's release hosts or Hugging Face's CDN.

uv can't speak the broker's protocol, so the broker also runs a password-protected
proxy on `127.0.0.1` ([`internal/proxy`](internal/proxy/proxy.go)). It opens
CONNECT tunnels on port 443 to the hosts in
[`python.go`](internal/policy/python.go) and nothing else.

## What the app could still send

The broker limits where requests go. It can't tell whether you asked for a
request. If the closed app were malicious, these are the channels it could use:

| Channel | Who can read it | What the app chooses |
|---|---|---|
| `tinfoil.webfetch` | Exa and each site | Up to 20 `https` URLs per call; a path or query can carry anything. No PII filter |
| `tinfoil.websearch` | Exa, after a best-effort PII filter | The search arguments, up to 16 KiB |
| `openrouter.chat_completions`, `openrouter_byok.chat_completions` | OpenRouter and the model provider | The whole request |
| `fount.feedback_report` | Fount | Up to 2 MiB, including free text. The app draws the preview you see |
| Python package tunnel | PyPI, GitHub | Paths on those hosts. `github.com` serves any repository, so a path can carry data |
| `fount.device_credential`, `fount.device_renew` | Fount | A sign-in code of up to 128 URL-safe characters, and a device id, timestamp and signature in fixed shapes. The app signs these itself; the broker forwards the three `Fount-*` headers and the body unchanged and adds no bearer |
| `fount.team_checkout`, `fount.team_portal`, `fount.team_cancel` | Fount, and Stripe through it | A team statement in a fixed shape, a seat count of 1 to 999, and up to two `http(s)` return URLs (fount-infra accepts only its allowlisted origins). Device-signed like a renewal |
| `fount.devices`, `fount.device_revoke` | Fount | Which of 2^128 device ids to revoke |
| Mail writes (`mailbox`, `address`, `routing`, `connect`, `renew`, `recover`, `pause`) and challenges (`recover_challenge`, `pause_challenge`) | The edge enclave, and its storage for what it keeps | Up to 64 KiB of signed JSON, or of public keys and a passkey assertion. The edge refuses anything that isn't a valid request |
| Mail `send` | The edge enclave, which delivers it over SMTP to the mail servers of the worker's requesters | Up to 34 MiB: a whole email of up to 25 MiB the app wrote, files attached, base64 in signed JSON. The edge sends only as the worker whose key signed it, and only to that worker's requesters |
| `latex.file` | The bundle's host | Which of about 130,000 files it asks for, and in what order |
| Mail sender checks | Google and Cloudflare DNS | Nothing. The verifier asks for the DKIM, DMARC and SPF records of mail you received, at most 48 questions per message. Senders choose those names |

Exa's zero-data-retention terms are a contract, not something the broker can
check. The PII filter and prompt-injection headers aren't sealed, so Fount's
proxy could remove them. Checking that the app uses these channels only when you
ask needs the app's source, which an audit covers, or an operating system
sandbox around the app, which is planned.

## Mail

The broker is the device's side of Fount Mail
([`internal/mail`](internal/mail/service.go)). The app gives it each address's
keys once, as the `mail_keys` credential, and then names an operation and a
mailbox: `list`, `get`, `delete`, `gaps`, and `ledger` and `restore` for the
sequence ledger. The broker signs each of these reads with the address's key,
so the app never builds one. Writes are different; see the end of this section.

`reply_token` takes a thread handle, 10 lowercase hex characters, as its path
and returns `{"token":"<16 characters>"}`. It contacts no edge. The app puts it
in each email's `Message-ID`, `<fm.<26 random>.<token>@fountbox.com>`, so a
reply carries it back in `In-Reply-To` and `References`. Emails sent before
that had a `Reply-To` of `<local>+<token>@fountbox.com`, so a reply to one
carries it in its recipient. The token is the handle and a MAC under a key derived from the
address's signing key ([`mail/replytoken.go`](internal/mail/replytoken.go)):

```
k     = HKDF-SHA256(ikm = Ed25519 seed, salt = none, info = "fount reply token v1"), 32 bytes
mac   = HMAC-SHA256(k, "reply" || handle)[:5]
token = lowercase unpadded base32 of handle || mac
```

`get` reads the `+tag` of the envelope recipient the edge sealed, and the
token `Message-ID`s in `In-Reply-To` and `References` as the sender check read
them, only when an aligned signature covers both. It adds
`"reply_token":{"handle":"<10 hex>"}` when a token is this address's, or
`"reply_token":{"error":"…"}` when it is malformed or doesn't match. A `+tag`'s
handle wins. When the headers name several threads, the parent's wins: the
`In-Reply-To` one, else the last in `References`. Case is ignored in the token.
A message with neither has no `reply_token`.

For each message it:

1. Checks the edge's signature against the boot that signed it, from
   `GET /boots/:id`. A boot whose key the edge's live attestation endorses is
   marked attested. An older boot's key comes only from storage, and the
   message says so.
2. Refuses a message for another mailbox or sealed to a key the device doesn't
   hold, and decrypts the rest (HPKE from Go's standard library).
3. Records its sequence number. With the edge's signed gap records, every
   number must be a message, an expired message or a voided one. A number
   that's none of these is withheld mail, and one used twice is an anomaly.
4. Takes the sender check the edge sealed into it, or runs the sender verifier
   on it if there's none.

From stored-message format 3 the edge checks the sender when the message
arrives and seals the result inside the message, under the same signature
([`mail/edgecheck.go`](internal/mail/edgecheck.go)). The broker decodes it
strictly and confirms it was made over the message it opened. Its fields are the
verifier's, without SPF and DMARC. A check the edge couldn't make, or one that
doesn't hold, fails the message's check. The local verifier below is the
fallback for format 1 and 2 messages, stored before the edge checked senders.

The verifier ([`internal/mail/verify`](internal/mail/verify/check.go)) is this
binary run as `fount-broker mail-verify`, a fresh process for each message,
with no keys and an empty environment. On macOS it runs under `sandbox-exec`
with no network and no files beyond the system libraries. On Windows and Linux
it isn't confined yet. It parses the headers, checks DKIM, DMARC and SPF, and
gets DNS answers only by asking the broker, which fetches them from both
resolvers above and passes them back unread. The two must agree. A crash or
timeout fails the check, and after three failures the message is quarantined.

SPF checks the sending server's address and HELO name, which the edge seals
with each message from stored-message format 2. The edge reads that address
from the PROXY header its gateway writes, and nothing attests the gateway, so
an SPF result is only as honest as the gateway. The verdict says so: `spf`
carries the `client_ip` it checked and `client_ip_source: "gateway_proxy"`.
Mail with no recorded address (format 1, or format 2 without one) reports SPF
`none`. The automatic-request rule needs strict DKIM alignment, not SPF.

The app signs its own writes, which carry only public keys, and the broker
carries them unchanged ([`mail/passthrough.go`](internal/mail/passthrough.go)).
Recovery and pause aren't signed by a device key: the mailbox's passkey approves
them with an assertion over a challenge the edge mints for that mailbox and that
change. Each op has a fixed method and path, because the signature or the
challenge covers both:

| Op | Sends | `mailbox` |
|---|---|---|
| `handle` | `GET /handle/{path}`, `path` matching `^[a-z0-9-]{1,64}$` | empty |
| `mailbox` | `POST /mailbox` | empty |
| `address` | `POST /address` | the parent mailbox |
| `address_remove` | `POST /address/remove` | any mailbox of the handle, or the removed one |
| `routing` | `PUT /routing` | the mailbox |
| `send` | `POST /send`, with a body of up to 34 MiB | the mailbox |
| `renew` | `POST /entitlement` | the mailbox |
| `recover_challenge` | `GET /recover/{mailbox}?kc={path}`, `path` 64 lowercase hex | the mailbox |
| `recover` | `POST /recover` | the mailbox |
| `pause_challenge` | `GET /pause/{mailbox}?paused={path}`, `path` `true` or `false` | the mailbox |
| `pause` | `POST /pause` | the mailbox |
| `license_entitlement` | `api.fount.sh` `POST mail/entitlement` | empty |

The frame's `headers` may hold only `Fount-Key-Id`, `Fount-Timestamp`,
`Fount-Nonce`, `Fount-Signature` and `Fount-Entitlement`, and `Fount-Key-Id`
must equal `mailbox`. The two challenges take no headers. `recover` and `pause`
take `Fount-Key-Id`, `Fount-Timestamp` and `Fount-Nonce`, and no signature or
entitlement. Edge ops go only to the attested edge. For
`license_entitlement` the app sends `{"deviceKey":"<base64>"}` and nothing
else (a `licenseKey` is refused); the broker sends the `license` credential it
holds, a device credential, as Bearer. Every op answers with a result
`{"status":N,"body":<reply JSON>,"retry_after":N}`, 4xx included; an `error`
frame means the broker itself failed. Bodies and replies are capped at 64 KiB.

## Parse surfaces

Every place the broker parses bytes it didn't make. Each is bounded and fails
closed.

In the broker:

| Input | From | Code |
|---|---|---|
| Frames and request headers | The app | [`frame`](internal/frame/frame.go), [`protocol`](internal/protocol/protocol.go) |
| Request bodies with a schema | The app | [`policy/body.go`](internal/policy/body.go) |
| Mail write frames: signature headers, handle names, `deviceKey` | The app | [`mail/passthrough.go`](internal/mail/passthrough.go) |
| `mail_keys` and saved ledgers | The app | [`mail/keys.go`](internal/mail/keys.go), [`mail/service.go`](internal/mail/service.go) |
| Reply token handles | The app | [`mail/replytoken.go`](internal/mail/replytoken.go) |
| CONNECT requests | Local processes with the tunnel password | [`proxy`](internal/proxy/proxy.go) |
| Attestation documents | Tinfoil enclaves | `tinfoil-go` |
| HTTP responses | Every destination. Bodies are streamed to the app unread | `net/http` |
| Device API JSON: listings, gap pages, boot records. Write replies are only checked to be JSON, then passed to the app | The edge | [`mail/edge.go`](internal/mail/edge.go) |
| Stored messages and gap records, checked against a boot's key | The edge and its storage | [`mail/object.go`](internal/mail/object.go), [`mail/record.go`](internal/mail/record.go) |
| The edge's sender check inside a format 3 message, after its signature verifies | The edge | [`mail/edgecheck.go`](internal/mail/edgecheck.go) |
| The `+tag` of a stored message's envelope recipient, and the `In-Reply-To` and `References` in its sender check | Senders | [`mail/replytoken.go`](internal/mail/replytoken.go) |
| The verifier's frames | The verifier | [`mail/verify/process.go`](internal/mail/verify/process.go) |

In the verifier, which holds nothing worth taking:

| Input | From | Code |
|---|---|---|
| Message headers, `From`, address lists, encoded words | Senders | [`verify/check.go`](internal/mail/verify/check.go), `net/mail`, `mime` |
| DKIM signatures and key records, DMARC records, SPF records | Senders and their DNS | `go-msgauth`, `blitiri.com.ar/go/spf` |
| DNS responses | The two resolvers | `golang.org/x/net/dns/dnsmessage` |

## Build

```sh
go test -race ./...
scripts/build-release.sh v0.0.0   # writes dist/
```

`-tags dev` builds a binary that honours `FOUNT_BROKER_PROXY`,
`FOUNT_BROKER_FOUNT_API`, `FOUNT_BROKER_MAIL_EDGE` (an unattested local edge),
and `FOUNT_BROKER_MAIL_EDGE_HOST` with `FOUNT_BROKER_MAIL_EDGE_REPO` (an
attested edge, such as the dev edge). Release builds don't contain that code. The wire
format is in [`internal/protocol`](internal/protocol/protocol.go).

A release build reaches Fount's model proxy at `https://api.fount.sh/proxy/`
(CloudFront), except as `fount-broker runner` in a Cloud runner, which uses
`https://proxy.fount.sh/proxy/`: fount-infra's NLB on fixed addresses, since a
Tinfoil allowlist holds the addresses one DNS answer gave at deploy (decision 39).

## Coordinator (in development)

In Fount Cloud the broker's role grows into the coordinator
([`internal/coordinator`](internal/coordinator/coordinator.go)): it holds each
Cloud worker's data key and files, queues jobs, and hands each one to a runner
with no network. Releases build its image for the test coordinator enclave
(`deploy/coordinator`). The dev build keeps everything in one folder, serves an
API with no authentication on loopback, and starts a command for each job:

```sh
go run ./cmd/fount-coordinator --dir /tmp/coordinator --wrapping-key dev -- scripts/dev-runner.sh
```

`--wrapping-key` defaults to `vault`: the key that wraps every worker's data
key comes from Fount Cloud's vault pair, in memory only, and the coordinator
waits for a vault before it loads anything. Vault mode serves no dev API, so
its workers come only over the client channel; it refuses `--test-api` and
needs `--status-listen` or `--client-listen`, either of which serves `/health`
and `/status` while it waits, for the healthcheck. Test coordinators and the
dev build say `--wrapping-key dev`, a key file in `--dir`.

`--backup-bucket` backs the volume up to S3, and `--restore` restores a backup
onto an empty volume (with `--restore-dry-run` to check one first). For now
this works only with `--wrapping-key dev` and `--dev-vault`, a stand-in for the
Cloud vault's generation and counter, which aren't built. Flags, the restore
runbook and the AWS setup: [docs/backups.md](docs/backups.md).

Desktop's broker reaches a coordinator over the attested client channel
([`internal/channel`](internal/channel/channel.go)), served by `--client-listen`
with `--client-audience`, the origin grants must name. The broker announces that
origin in its `ready` frame. `--cloud-credentials-only` takes only fount-infra's
hour-long Cloud credentials. Tinfoil's shim forwards one port, so with
`--test-api` the client port serves the test API's `/v0/` too.

Both APIs serve the same worker routes, under `/v0` (dev and test) and `/v1`
(the client channel, for the channel's account and device):

| Route | Does |
|---|---|
| `GET /workers/{id}`, `PUT /workers/{id}/root/{path}`, `GET /workers/{id}/files[/{path}]` | The worker and its files |
| `POST /workers/{id}/jobs`, `GET /jobs/{id}` | Queue a JobSpec (tests), and a job's state: `queued`, `running`, `finished`, `failed` or `cancelled` |
| `GET /workers/{id}/threads` | `{"threads":[ThreadSummary…]}`, newest first |
| `GET /workers/{id}/threads/{tid}` | The thread's display form, a `ThreadView` |
| `GET /workers/{id}/threads/{tid}?since=N` | A `ThreadChanges`: everything (`full`) when `N` is 0 or past the thread's revision, else the header if the thread moved and each entry changed after `N` |
| `POST /workers/{id}/threads/{tid}/ops` | A thread operation: `sendNote`, `cancelJob`, `draftReply` |
| `POST /workers/{id}/ops` | A worker operation: `startThread` |

A worker's threads are records in its tree, under its DEK
([`thread.go`](internal/coordinator/thread.go)), and the coordinator is their
only writer. The shapes are Fount's (`view.rs`, `ops.rs` in the app, and
`thread-operations.md` §4 to §7): every change moves a thread's revision on by
one and every entry keeps the revision it last changed at. A thread operation
is `{"opId","threadId","baseRevision","kind","args"}`, a worker operation
`{"opId","kind","args"}`, and either answers 200 with
`{"ok","revision","entryIds"?,"code"?,"message"?,"threadId"?}`: a refusal is
`ok: false` with a code such as `EMPTY_TEXT`, `NO_MODEL` or `JOB_FINISHED`, and
changes nothing. A retry with the same `opId` and arguments gets the first
answer; other arguments get `OP_ID_REUSED`. `startThread` and `sendNote`
(`{"text"}`) add a note and queue a job working from it, which the coordinator
builds itself with `--job-config`'s model settings (a file, or the JSON object
inline); a note stops the thread's
unfinished job first. `cancelJob` (`{"jobId"}`) stops a queued or running job
and drops what it leaves. A turn opens when its job runs and ends done or
failed with it. A thread is `review` only while a draft reply waits; a
summary's `review` is `"reply"` then, or `"outputs"` when the caller's device
hasn't read the thread and its latest finished turn left outputs, an
unchanged copy of the thread's own file aside. A turn
asked for in Fount drafts no email; its
view carries `canDraftReply: true` while `draftReply` (`{"jobId"}`) can make
one, a reply held for approval in Fount (`JOB_RUNNING`, `NOT_FROM_APP`,
`ALREADY_DRAFTED`, `NO_REQUESTERS` otherwise). The other operations Fount has answer 501 until
Cloud has questions, drafts and mail.

A job's workspace is the worker root with readable names (Fount's
m4-cloud-runners.md §5.5): `threads/<n> <subject>/<nn> <date> <who>/` for each
email and sent reply, `threads/index.md` and each thread's `thread.md` written
from the thread records into the job's copy only, the worker's Files under
`files/`, and an empty `outbox/` and `scratch/`. The coordinator keeps its IDs
in its records, never in a path a job sees.

When a job ends the coordinator keeps the workspace's `.fount` folder and the
files in `outbox/` at `jobs/<job id>/outbox/`, a draft reply's files. The
worker's Files are reference a job only reads: a change or new file under
`files/` is an output too, at `jobs/<job id>/outbox/<path under files/>`,
unless the job put an outbox file there itself. An outbox file that is a file
the job was given names it in `jobs/<job id>/outbox.json`: the one with its
bytes (`same`), or else the one with its name, a ` v<n>` aside, preferring
the job's own thread, then `files/`. An unchanged copy of the thread's own
file isn't attached; the reply's Attached list names each file it carries,
once, by name alone. `scratch/` is thrown away unread, and any
other change, an input's, is dropped and counted. A
thread's turn lists the job's outbox; a turn from before this lists its
proposals as files, a pending one by its kept
`jobs/<job id>/proposed/<path>`. A sent reply becomes the thread's next
message folder, `<nn> <date> Reply/`, with `message.md` as sent and its files
under `attachments/`.

Its parse surfaces are the JobSpec, the API's small JSON bodies (operations
are strict JSON of at most 512 KiB), its own thread records and, over the
client channel, a team's membership log: lists signed by an admin's device
key ([`teamlist.go`](internal/coordinator/teamlist.go),
[`teamlog.go`](internal/coordinator/teamlog.go)) naming the members, their
roles and devices, and the team's workers, each device with an inclusion it
signed itself; every route and operation needs a role on the worker
([`members.go`](internal/coordinator/members.go),
[docs/membership-list.md](docs/membership-list.md)). File contents,
everything a runner leaves behind, and each device's wrap of a worker's DEK
(HPKE, to the device's X25519 key) are stored as opaque bytes.

The coordinator never checks a sender itself. It reads mail only in format 3,
takes who sent it from the edge's sealed check, and decides what the mail may do
with [`mail/decide`](internal/mail/decide/decide.go), the same rules as the
app's. The email itself goes to an intake runner as opaque bytes.

## Supervisor (in development)

In a Cloud runner enclave the supervisor
([`internal/supervisor`](internal/supervisor/image.go)) starts each job in its
own [gVisor](https://gvisor.dev) sandbox. Jobs from different accounts share a
runner, so the sandbox is what keeps them apart, and this code is open so that
claim can be checked. It needs root over the enclave to run gVisor, and holds no
customer data, keys or network.

- **The closed harness image is pinned by digest** in the supervisor's config.
  Whoever fetched the blobs is untrusted: the manifest must match the pin, and
  every layer and the config must match the manifest, before any is parsed. The
  layers are unpacked once, through an `os.Root` so no entry, symlink or
  hardlink lands outside the tree, without setuid bits, devices or file
  capabilities. Each layer's uncompressed digest must match the config's.
- **Each job's sandbox** has that tree as a read-only root, no network, no
  capabilities, `no_new_privs`, uid 10001, a tmpfs `/tmp`, and cgroup caps on
  memory (no swap), processes and optionally CPU. It sees only its own
  workspace, data and index folders, its job file, and, if given, a folder
  holding its own broker socket. The sandbox and its cgroup are deleted when
  the job ends, however it ends.

**In a runner enclave** the broker and the supervisor share two volumes,
`harness-blobs` and `sockets`:

1. `fount-broker runner` pulls the pinned image from the registry into
   `harness-blobs` ([`internal/registry`](internal/registry/registry.go)),
   following redirects only to the policy's hosts and never sending the
   registry token off the registry's host. `index.json` is written last.
2. `fount-supervisor serve` waits for it, checks and unpacks the image as
   above, deletes the blobs, and listens on `sockets/supervisor.sock`. Each
   job's folders go in its own `/jobs` volume. The broker listens from the
   start, but its `/status` says `ready`, and its link takes jobs, only once
   the pull is done and that socket answers.
3. Each job arrives from the coordinator on one connection over the attested
   link ([`internal/link`](internal/link/link.go)). A Tinfoil enclave takes
   only HTTPS through its shim, so the connection is an HTTP upgrade to
   `fount-link/2` on `/fount-link` ([`upgrade.go`](internal/link/upgrade.go)),
   inside the shim's TLS. The link itself is mutual TLS 1.3 over each
   enclave's attested per-boot `fount-link` key, then each end sends an
   attestation document whose nonce is the session's TLS exporter, and checks
   the other's against the repository it pins and against the TLS key. From
   then on each end pings the other every 15 s, under the frames, and drops a
   link that's been quiet for a minute
   ([`keepalive.go`](internal/link/keepalive.go)). Then, as frames
   ([`internal/jobwire`](internal/jobwire/jobwire.go)): a header with the
   job's account, its mode, the credentials the coordinator minted for that
   job alone ([`internal/jobcred`](internal/jobcred/jobcred.go), signed by
   the coordinator enclave's attested `job-signing` key, new each boot and
   named in the credential's `kid`) and
   fount-runner's job file, then the workspace and index as tar streams of plain files and directories
   ([`internal/filetree`](internal/filetree/filetree.go)). The broker
   ([`internal/relay`](internal/relay/relay.go)) keeps the credentials, names
   the job, serves the job's own broker on `sockets/<id>/job.sock` with a vault
   holding only those credentials (which the job can't change), and relays the
   rest to the supervisor unread. The supervisor never sees a credential.
   The job's broker carries only what the job needs
   ([`internal/jobreach`](internal/jobreach/jobreach.go)), worked out from the
   coordinator's first frame: an agent job, its model route's destination
   (`config.route` in the job file; only `tinfoil`, so
   `tinfoil.chat_completions`), `tinfoil.convert_file`, and
   `tinfoil.websearch` if its web rule is search (never `tinfoil.webfetch`:
   Cloud jobs don't fetch pages); the index
   step, `tinfoil.convert_file`; an agent job with any other route, nothing.
   Everything else in the policy is refused before it's sent, since anything
   in the sandbox, a script included, can reach the socket.
   The job brokers share only the Tinfoil router the first one discovered:
   each verifies it again with its own client and cache secret, and one
   discovers again only when that router fails. The cache secret is the
   coordinator's for the job's account, so one account's jobs share Tinfoil's
   prompt cache and no two accounts do; a job without one gets a random secret
   of its own, never one shared across the runner.
4. The supervisor makes the job's folders from the streams, runs it with
   `sockets/<id>` at `/run/broker` and `--broker-socket /run/broker/job.sock`,
   a fair share of the cores as `--threads`, streams its output back, and
   sends back the one tree the job's mode returns once the sandbox is gone.
   The coordinator cancels a job by closing the connection.

A worker's index is written only by the index step (mode `index`), which the
coordinator runs first whenever the worker's files changed since the last one.
An agent job gets the index read-only, searches a private copy, and doesn't
send it back.

Intake (mode `intake`) reads one received email on the same pool. Its header
carries no credentials and no job file, and only the email's folder goes in
(`message.eml`, `check.json`, `request.json`, `instructions.md`). The broker
opens no job socket for it, and the supervisor runs the harness's runner binary
alone as `--mode intake --workspace /work`, without the entrypoint's other
flags, with nothing else mounted. Only `out/` comes back, which the coordinator
caps to intake's limits and checks as hostile (`internal/coordinator/intake.go`).

A local run of all three, with a registry, both ends of the link unattested
(dev builds only):

```sh
fount-broker runner --image registry:5000/fount-labs/runner@sha256:<digest> \
  --listen 0.0.0.0:7400 --coordinator-repo unattested   # FOUNT_BROKER_REGISTRY=http://registry:5000
fount-supervisor serve --image sha256:<digest>   # privileged, --network none
fount-coordinator --dir /tmp/coordinator --wrapping-key dev --runner-addr http://127.0.0.1:7400 --runner-repo unattested
```

`fount-supervisor run` takes one job as fount-runner's folder flags instead, so
the dev coordinator can run it as its runner command:

```sh
fount-supervisor unpack --blobs <oci layout> --image sha256:<digest> --out /harness
fount-coordinator --dir /tmp/coordinator --wrapping-key dev -- fount-supervisor run --harness /harness
```

Parse surfaces: the image index, manifest and config (JSON, after their digest
matches, 4 MiB cap), and the layers' tar streams (after their digest matches;
capped bytes and entries; fuzzed by `FuzzLayer`); each job's first frame
(strict, both hops; `FuzzDecodeJob`), the link's peer certificate (Go's
x509) and its attestation document (tinfoil-go's verifier) and its tar streams, in both directions
(plain files and directories only, capped; `FuzzExtract`).

## Verifying the broker in your copy of Fount

Each `v*` tag runs [`release.yml`](.github/workflows/release.yml), and Fount
bundles the release binary as it is. Check that it came from that workflow:

```sh
gh attestation verify /Applications/Fount.app/Contents/MacOS/fount-broker \
  --repo fount-labs/fount-broker
```

Builds are reproducible, so rebuilding at the tag gives the same bytes:

```sh
git checkout vX.Y.Z
scripts/build-release.sh vX.Y.Z   # compare with the release's SHA256SUMS
scripts/compare-signed.py /Applications/Fount.app/Contents/MacOS/fount-broker \
  dist/fount-broker-aarch64-apple-darwin
```

`compare-signed.py` checks that the signed binary is the release's `.unsigned`
build plus a signature and nothing else.

## Verifying Fount's servers

`fount-verify` checks every enclave that can see plaintext (the mail edge and
its vaults, the Cloud coordinator and its vaults, the pool runner, Tinfoil's
router and web-search enclave) against
[`cmd/fount-verify/manifest.json`](cmd/fount-verify/manifest.json):

```sh
go install github.com/fount-labs/fount-broker/cmd/fount-verify@latest
fount-verify          # a few seconds
fount-verify --json
fount-verify --only links   # one part: enclaves, config, links, trusted, or tinfoil
```

For each enclave it verifies a fresh attestation with `tinfoil-go`'s V3
verifier, checks that the TLS key serving it is the one attested, and reads
the measured `tinfoil-config.yml` out of the release provenance the
attestation carries. It then checks that config against rules (no test API,
vault-held keys, prod keys, pinned images, exact allowlists, release floors),
and checks the links between enclaves: each key, commitment or repository one
names must be what another attests or reports over its attested key. Hops that
aren't enclaves are printed as TRUSTED with what each sees. The exit code is 1
if any check fails.

## License

Apache-2.0.
