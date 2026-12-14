# The team membership log (grant v3)

Who may reach a Cloud worker, with which role, and how that changes. Short version: **each team
has one append-only membership log in the coordinator. Its entries are lists signed by an admin
device and admission records for devices that joined under a list. Each worker belongs to one
team. A team's admins are admins of every one of its workers; a reviewer reaches the workers the
list assigns them. Every request is checked against the log's current state: the caller's device
must be admitted under a listed member of the caller's account, and the member's role must allow
the operation on that worker.**

**Status, 2026-11-18.** Design reviewed by the user the same day (team-scoped authority, no v2
migration). Built in `internal/coordinator/members*.go`.

Builds on `launch-plan.md` decisions 5, 17, 18, 24–27 and sections T and H,
`teams.md` §2, §7 and §11, and `cloud-worker-devices.md` (all in the fount repo,
`docs/features/fount-fleet/`). Claims about the code before this change were read at 027332b.

---

## 0. Decisions at a glance

| # | Decision | § |
|---|---|---|
| 1 | One authority per **team**: its membership log. Signed lists and admission records, one sequence, hash-chained. | 2 |
| 2 | A **list** names the team's members (by account, or by email while invited), each one's role, the devices admitted so far, the team's workers, and which workers each reviewer reaches. Only a device of a member who is admin in the state before it can sign the next one. | 2.2 |
| 3 | Each worker belongs to one team and **inherits its admins**. A solo account is a team of one, whose id is the account's. A firm team's id is a random one the coordinator makes for the account that signs its first list, never an identity provider's organisation id. | 2.2 |
| 4 | An **admission record** lets a device in without an admin online: an invite redeemed (which lists the member's passkey), a member's new device added by that passkey. Each carries proof a client checks against the list on replay. | 2.3 |
| 5 | Two roles: **admin** and **reviewer**. Every operation has a required role in one table; an operation missing from it is refused. | 3 |
| 6 | The caller is checked on **every request** against the current state: account, device, role and, for a reviewer, the worker. Nothing is cached in the channel. | 3.2 |
| 7 | Each entry's `seq` is the head's plus one and its `prev` is the head's hash. A stale, replayed or forked entry is refused. Clients keep the highest `(seq, hash)` they've seen and refuse anything lower or different. | 4 |
| 8 | Every append is security state (decision 17): durable and counted before it is acknowledged. A stale-generation coordinator can't append (decision 18). | 4.2 |
| 9 | The coordinator seals the DEK wraps itself. Address-key wraps go to every admin device for every team worker (decision 25). Losing an admin rotates the address signing key of every team worker. | 5 |
| 10 | No migration. v2 grants are refused outright; the dev coordinator is wiped. | 6 |
| 11 | Clerk and fount-infra only vouch for an account and a device. They never add a member, make an admin, change a role or admit a device. | 7 |

---

## 1. What the code did before

- **A worker belonged to one account** (`Worker.Account`), and a request was allowed when the
  channel's account was the worker's and its device was in `Worker.Devices`.
- **Every listed device was equal.** A v2 grant from any listed device, numbered `GrantSeq + 1`,
  replaced the list; any listed device could drop the others or revoke (delete) the worker.
- **A device was listed only on its own inclusion**, binding its X25519 key to its Ed25519 key, the
  coordinator, the account, the worker and the DEK.
- **Desktop made the wraps** and the grant signed their digest. The coordinator kept them and never
  opened them, though it held the DEK.

The team log keeps the self-signed inclusion (now team-scoped), the HPKE wrap format and the `aud`
binding. It replaces "every device is equal, per worker" with members and roles per team, and
"every device change is a signed grant" with signed lists plus admission records.

---

## 2. The team log

### 2.1 Shape

Per team, the coordinator keeps an ordered log `[e1, e2, …]`. Each entry is either a **list**
(§2.2) or a **record** (§2.3). Each has:

- `seq`: the head's `seq` + 1. One counter for both kinds, starting at 1.
- `prev`: the head entry's hash, base64url; empty only for `seq` 1.

An entry's hash is `SHA-256(context ‖ payload)`: for a list, `TeamListContext` and the payload
bytes as signed; for a record, `TeamRecordContext` and the record's JSON as stored.

The **state** is what the head implies: the last list, plus every record after it. Requests are
checked against the state; history is kept so a client can verify the chain from the last point
it saw (§4.3). The log is small, kept whole in `state.json` under `teams`, and never compacted at
launch.

### 2.2 The list

A list is an admin device's Ed25519 signature over `TeamListContext` followed by the exact payload
bytes, sent as `base64url(payload) "." base64url(sig)`, as grants were. The coordinator stores the
token as sent and hashes those bytes, so nothing is re-serialized and there is no canonical-JSON
step to get wrong.

```
TeamListVersion = 3
TeamListType    = "fount-team-members"
TeamListContext = "fount-team-members-v3\n"

{
  "v": 3, "typ": "fount-team-members",
  "aud": "<coordinator audience>",
  "team": "<team id>",                  // a solo account's id, or one POST /teams made
  "seq": 7, "prev": "<hash of entry 6>",
  "dev": "<signing device id>",
  "iat": 1795000000,
  "members": [                          // sorted by id, ids unique, 1..MaxMembers, ≥ 1 admin
    {
      "id": "m_…",                      // chosen by the admin device that first lists them
      "account": "acct_…",              // empty only while invited
      "email": "alice@firm.com",        // lower-cased; required while invited
      "role": "admin" | "reviewer",
      "workers": ["*"] | ["w_…", …],    // reviewers only: all the team's workers, or these
      "devices": ["<team inclusion>", …],   // sorted by device id, 0..MaxMemberDevices
      "invite": {"id", "commit", "exp"},    // optional: one open invite (§2.3)
      "rec": {"cred", "pub"}                // optional: the member's passkey, which admits a new device of theirs (§2.3); an invite record lists it, a later list carries it on, and an admin's list naming another changes it
    }
  ],
  "workers": [ {"id": "w_…", "dek": "<DEKCommitment>"}, … ]   // sorted by id, 0..MaxTeamWorkers
}
```

A **team inclusion** is what a device signs to be listed in a team: `TeamInclusionContext =
"fount-team-device-v1\n"`, claims `{v: 1, typ: "fount-team-device", aud, team, acct, dev, key,
enc, seq}`, where `key` and `enc` are its Ed25519 and X25519 public keys and `seq` the log entry
that first admits it. It no longer names a worker or a DEK: a device is admitted to a team, and
the list says which workers it reaches.

What the coordinator checks before it appends a list. Every check is a refusal, never a repair.

1. **Form.** Strict decoding: no unknown fields and no duplicate keys anywhere. A Go decoder takes
   the last duplicate and serde the first, so a duplicate would let Desktop and the coordinator
   read two lists from one signature. `v`, `typ` and `aud` are this coordinator's; `team` is the
   path's; `iat` is within `MaxGrantAge` and `grantSkew`. Members sorted and unique by `id`;
   accounts, emails and devices unique across the list; at least one admin; an admin has no
   `workers`, a reviewer has `["*"]` (every team worker, including ones added later; `"*"` only
   alone) or sorted, unique ids of the list's workers; a member with no
   account has an email and an invite, and no devices. Bounded: `MaxMembers`,
   `MaxMemberDevices`, `MaxTeamWorkers`.
2. **Order.** `seq == head.seq + 1` and `prev == hash(head)`; otherwise `ErrTeamStale`, which
   Desktop answers by fetching the log and signing again (an admission may have landed since it
   read).
3. **Signer.** `dev` is the channel's device and the channel's device key signed the payload.
   In the **state before this list**, that device is admitted under an admin member whose account
   is the channel's. A reviewer's device, a removed member's, or another member's is
   `ErrNotAdmin`. For the first list (`seq` 1) there is no state: the team must be the channel's
   own account (a team of one) or a firm team's id the coordinator made for that account, and the
   signer must be listed in it under an admin member of that account.
4. **Devices.** Each inclusion is signed by the key it names, for this coordinator and team, with
   the member's account. A device the state already admits keeps its inclusion's `seq` and keys,
   under the same member; any other must be included for this list's `seq`. So a removed device's
   old inclusion can't bring it back.
5. **Accounts.** A member's account, once the state has one, can't change.
6. **Workers.** A worker the state lists keeps its DEK commitment. A worker new to the team must be
   one the coordinator made over the channel and hasn't given a team yet, made by a device this
   list admits under an admin, and come with its DEK, which matches the commitment.

Anything the list omits that the state had is **removed** when the list is appended: a member,
one of their devices, an open invite, a reviewer's worker, a worker. A removed device's wraps go
at once and its next request fails (§3.2); a removed worker is deleted, as a revoke did (refused
while it runs a job). Because the list must be signed over the exact head, an admin can only
remove what they saw.

**A firm team's id.** `POST /teams` (account API, no role: it names no team yet) answers
`{"team": "tm_<24 hex>"}`, a random id the coordinator makes and keeps in `state.json`
(`State.TeamMints`) for the caller's account until a first list for it is appended. Asking again
before then returns the same id, so an account holds one at a time. The device signs the first
list, and its inclusions, for that id. Nobody can claim another account's mint or an organisation
id: neither is the signer's account nor minted for it. fount-infra maps a Clerk organisation to
the team id for billing alone. A team worker's `Account` is its team id, solo or firm.

### 2.3 Records

A record admits one device under one member without a new list. The coordinator writes it after
checking its proof, and the record keeps the proof, so a client can check it against the list
before it. Shape, common to all kinds:

```
TeamRecordContext = "fount-team-record-v1\n"

{ "kind", "seq", "prev", "member", "account", "device": "<team inclusion>"?, "at", "proof": {…} }
```

The device's inclusion is for the record's own `seq`. Records aren't signed by the coordinator: a
record's authority is its proof, and the coordinator's attestation vouches for the checks a
client can't repeat (the verified email).

The kinds, and who builds them. **Only the interface is built here; T and P2 build the flows and
their proof checks**, and call `appendRecord` (§9) once a proof checks out.

| Kind | Proof | Checked by the coordinator | Admits | Built in |
|---|---|---|---|---|
| `invite` | `{invite, secret, email, rec: {cred, pub}, authenticatorData, clientDataJSON, signature}`: the invite's secret, revealed once used, and the member's passkey with a WebAuthn assertion by it over `SHA-256(lp("fount-team-invite-passkey-v1\0", aud, team, member, invite, key, enc))`, `key`, `enc` the admitted device's | an open invite on the member, `commit == base64url(SHA-256(lp("fount-team-invite-v1\0", team, member, invite, secret)))`, before `exp`, not used before (a record for it exists = used), the channel credential's **verified email** is the member's, the channel's account isn't another member's and, for a member invited again, is theirs. The passkey: `rec` of a list's shape, ES256 by `rec.pub`, the assertion checked as a `passkey-join`'s (rp, flags, origin, flat client data, sign count). Binds `account`; `rec` becomes the member's passkey. A record with no passkey is refused, appended or replayed. For a member invited again, the record removes every device the member had: the admitted one is their only one (role and workers stay). | a device | T, invites; J, the passkey |
| `passkey-join` | `{nonce, cred, authenticatorData, clientDataJSON, signature}`, base64url: a WebAuthn assertion by the member's `rec` passkey over `SHA-256(lp("fount-team-passkey-join-v1\0", aud, team, member, prev, nonce, key, enc))`, where `prev` is the record's own and `key`, `enc` the admitted device's | `cred` is the member's `rec`; ES256 by `rec.pub`; authenticator data for rp `id.fount.sh` ([passkey-rp-host.md](passkey-rp-host.md)) with user present and verified; client data a `webauthn.get` over that challenge, origin `https://id.fount.sh`, not `crossOrigin`, one flat object of strings, booleans and nulls, valid UTF-8 without escapes; the sign count 0 throughout, or above the last nonzero count a `passkey-join` record carried for that passkey; the channel's account is the member's. The nonce is the coordinator's, single-use, for 5 minutes. | a device, at once | P2, a member's new device (`passkeyjoin.go`) |
| `passkey-vouch` | `{cred, authenticatorData, clientDataJSON, signature}`, base64url: a WebAuthn assertion by the member's `rec` passkey over `SHA-256(lp("fount-team-vouch-v1\0", aud, team, member, start))`, where `start` is the hash of the team's first entry | the team is the member's own (`team == account`); the caller is a device of the member the team admits; `cred` is the member's `rec`; the assertion checks as a `passkey-join`'s, sign count included; no earlier vouch by the same passkey; no device | nothing: says the account's own team is the member's (M3) | S2 (`passkeyvouch.go`) |
| `recovery-start` | `{device, sig}`: the recovering device's id and its Ed25519 signature over `lp("fount-team-recovery-start-v1\0", aud, team, member, prev, device)`, `prev` the record's own | the caller is the device, under the member, of the member's account; the member is an admin; the device was admitted by a record with the member's passkey since the last list; some admin has a device a list included; the member has no open recovery; the record's `at` isn't more than 5 minutes before the latest `iat` or `at` in the log before it | nothing: starts the device's 7-day wait to sign lists (§2.3.1) | `teamrecovery.go` |

The challenge binds the head, so an assertion is good for one append, and the device's keys, so it
admits only the device it was made for. A client replaying the log checks the same things except
the nonce's freshness. An admin can also add a member's new device with a list.

The passkey is the one the member listed on accepting their invite, by an assertion that binds the
invite and the accepting device's keys, or the one an admin's list names since; Fount's servers
can't put another there without that passkey, and the coordinator holds no passkey. The invite
challenge names no passkey, so a person who has a Fount passkey already signs the accept with one
prompt; with none, Desktop makes one, then signs (two). Removing `rec`, or the member, stops it at
once. Every new computer of a member joins with their passkey; there is no other way in. If a
member loses their passkey and every device, a solo account's workers are lost; on a team an admin
invites them again: the list puts an open invite on the member they are (same id, role and
account), and accepting it lists the new passkey in place of the old and removes every computer
they had, so the accepting one is their only one. A list can't invite its signer's own member
again. The six-digit code join is gone, and a `join` record is refused on append and replay
(decided 2026-11-19).

Each admission notifies the team's admins (decision 26 step 5): the owner is emailed
(`member_joined`, `device_added` for a passkey join, or `member_back` for a member invited again,
which says their old computers were removed; the last two also go to the member's own address), and Desktop shows recent admissions with Remove in the members dialog and, on the
member's other devices, as "New computer added". The window to cancel is any admin's next list,
which removes the device by omitting it.

That list also revokes the passkey that added the device (security review 2026-11-24, M4). The
coordinator refuses a list that leaves out a device a record added with its member's passkey since
the last list while it still names that passkey for the member (`revokesRemovedPasskey`,
`teamlog.go`). Desktop's Remove and Cancel clear the member's `rec` in the list. Otherwise the
passkey, the way the device came in, would add it straight back, with wraps of the DEK epoch made
to cut it off, and start another recovery. Until an admin's list names a passkey again
(Desktop's "Set up your passkey") or the member takes an invite again, no passkey join is
possible for the member. The log is the used-token store for
invite secrets, so a restore can't make a secret usable again (§4.2).

#### 2.3.1 Delayed recovery (2026-11-23)

A device an admin's passkey added signs no list while any admin has a device a list included
(H3, `teamsigner.go`): that device includes it. An admin who lost the only such devices, a solo
owner's stolen laptop say, would sign nothing again. They recover as Apple's and Google's accounts
do, with a wait. The passkey-added device posts `POST /v1/teams/{team}/recovery-start
{"prev", "sig"}`, signing over the head it read; the coordinator appends a `recovery-start` record
and emails the owner and every admin (`recovery_started`). `RecoveryDelay` (7 days) later, counted as
below, the device signs lists like a listed one, so it signs the list that drops the lost computers and includes itself.

A list ends every open recovery, as it ends what records admitted since the last one: it includes
the device, which then signs as a listed one, or leaves it out, which removes it. During the wait
only a listed admin device can sign a list, so any list shows an admin who could include the device
is there. Cancel is removing the device, and with it the member's passkey (§2.3; Desktop's
Cancel signs that list); there is no cancel
record. A member invited again loses their devices and their recovery with them. One recovery is
open per member, the signature is good for one append (its `prev`), and a recovery a list ended
can't be used again: the next waits its 7 days from its own start. A passkey-added device whose
member has no listed admin beside it signs at once, so a recovery then is refused.

The wait doesn't rest on the guest's wall clock, which the host sets: set back for the one request
that writes the record, it would date the record a week ago on a quiet team; set forward, it would
end the wait at once (security review 2026-11-24, M3). Three counts must each reach 7 days:

- The coordinator's own count (`RecoveryWait`, kept in the team's state): the process's monotonic
  clock between ticks of its scheduler, at most 2 minutes a tick. Time the coordinator is down,
  and a state restored from before, only make the wait longer.
- The list's `iat` against the record's `at`, and the coordinator's clock against `at`. The
  record's `at` may not be more than 5 minutes before the latest time an entry before it carries.
- Each Desktop's own count (`team_log.rs`). A device records when it read each point of the log.
  A recovery-start it reads past a point it read at local time `T` was appended after `T`, so the
  list its device signs must reach that Desktop no sooner than `T` + 7 days, by the local clock.
  A record whose `at` falls more than an hour before `T` is a backdated one. Either is a
  broken log. A device that reads the record and the list together, with no point before, has
  only the `iat - at` check.

The admins are emailed at the start either way. A coordinator enclave that is itself compromised
(threat 17) can still withhold the record from devices until the list, which the local count
then can't bound.

### 2.4 The state, as code reads it

```go
type Role string // RoleAdmin | RoleReviewer

type Member struct {
	ID, Account, Email string
	Role               Role
	Workers            []string     // a reviewer's; "*" is all the team's
	Devices            []TeamDevice // listed, plus admitted by records after the list
}
```

A worker's `Devices` stays, derived from its team's state whenever the head moves: every admin's
devices and the devices of reviewers assigned to it, each with a DEK wrap the coordinator sealed.
So the existing under-the-lock checks (`loadTree`, `enqueueAs`) keep meaning "this device may reach
this worker" without a rewrite, and a removal takes effect in them at once.

---

**A deleted worker's address** (launch-plan X4). When an entry leaves a worker out, the same commit
puts its edge mailbox in `State.Releases`. Each mail pass asks the edge to remove it (`POST
/coordinator/remove`, signed by the generation key) and drops the entry once the edge answers:
removed, removed before, unknown, not enrolled, or a handle's own address, which the edge keeps.
Anything else is retried next pass, and the list survives a restart. The edge keeps a tombstone, so
the address can't be taken by another handle and comes back to its own only after 30 days.

**A deleted account's worker** (fount `account-deletion-removes-agents.md` §3.3). The owner
removing it with a list is the way it should go. As a backstop, when fount-infra answers a solo
worker's renewal `403 no_access` with reason `deleted`, the coordinator pauses it at the edge as a
lapse does but sends no owner notice, and keeps when that was first said. If fount-infra still says
so once 7 days (`deletedGrace`) have passed, the worker is removed as a list leaving it out would
remove it: it and its jobs leave the state and its mailbox goes on `State.Releases` in one
`commitSecurity`, then its objects are deleted. Being entitled again within the 7 days resumes it.
No admin signed this, so nothing is appended to the log; the commit records the removal in
`State.Removed`, with the cause `fount-infra: account deleted` and fount-infra's answer, and
`securityDigest` covers it. A log that still names such a worker is otherwise unchanged: the
coordinator treats the worker as gone when the next entry is appended, so the team's other
members can still change it. A firm team's worker follows its team's billing and is never removed
this way.

**Deleting a team** (launch-plan X4). An admin deletes a firm team with a list that says
`"deleted": true` and names no member and no worker. It's checked like any list (an admin signs
it, in order), so it leaves out every worker, and each worker's address is released as above. It
is the log's last entry: no list or record follows it, so the id can't be taken back, and
`/v1/teams` stops listing it. The devices the team admitted just before it may still read the log,
so they see the deletion and stop following the team. A team of one, whose id is its account,
isn't deleted.

### 2.5 Invites, second devices, signed approvals and rotation (T)

`lp(ctx, f…)` is `lengthPrefixed`: the context, then each field as a big-endian u16 length and its
bytes. Vectors for every format here: `internal/coordinator/testdata/team-invite-vectors.json`.

- **The team name** is an optional `name` in the list (≤ 120 runes, trimmed, no control
  characters), so it is admin-signed like everything else in it.
- **An invite.** The admin's device makes a 32-byte secret and lists the member with
  `invite: {id, commit, exp}`. The secret never goes in a list: it travels in the code
  `fi1.<team>.<member>.<invite>.<base64url secret>`, after `#` in `https://fount.sh/join#…` and
  `fount://join#…`, so no server log sees it. `POST /v1/teams/{team}/invites/{invite}/open`
  `{member, secret}` checks it without using it (Desktop shows the firm, role and email);
  `…/accept` `{member, secret, device, rec, authenticatorData, clientDataJSON, signature}`
  appends the `invite` record, whose proof is `{invite, secret, email, rec, authenticatorData,
  clientDataJSON, signature}` (§2.3), and seals the device its wraps. An accept with no passkey is
  refused (400). `GET /v1/teams` gives each membership's `rec`, so a new computer asks the
  platform for those credentials first. The checks, in order: not used, an
  open invite with that id, the commit (constant time), before `exp`, the Cloud credential's `eml`
  (lower-case, present only when Clerk verified it) equals the member's email. The record's proof
  rechecks all but the credential when any client replays the log.
- **Sending it.** `…/send` (admin) stages one send record per invite (kind `invite`) on the send
  journal from a team worker's address. `/send` goes only to a mailbox's proven owners, so the
  journal posts an invite on the edge's `POST /coordinator/invite` instead, signed by the
  coordinator's generation key (edge DESIGN.md §8, "Team invites"): the worker enrolled, one
  recipient, one text/plain part, at most 64 KiB, 20 per worker per day. The edge records it
  under the worker like any send, so `/sent/query` finds it and a retry posts nothing twice. A
  refusal fails the record: `invite_limit` (429) as `SEND_LIMIT`, `invite_refused` (400) as
  `BAD_MESSAGE`. Desktop's "Copy invite link" stays the fallback.
- **Notices by email** (`reviewers.go`). Every joined member who reaches a worker hears of its
  drafts, questions, held mail, failed jobs and bounces by email, as the owner does. The edge
  mails only proven owners, so the mail loop puts each such member's invite address on the
  worker's edge owner list (`POST /coordinator/routing`) as a notice owner
  (`MailSettings.NoticeOwners`), one new one per write so the edge's daily new-owner cap holds
  back only that member. The edge then proves them as any owner (its "Reply to turn on email
  updates" mail, and a notice to the owners it has proved) and mails them as soon as they reply;
  the invite email says to expect it. A notice owner isn't a requester: their email starts no work and is held. An
  approval by email from one also needs them to still reach the worker when it arrives. Leaving
  the team takes them off the edge's list on the next pass; a list change kicks the team's
  workers.
- **A second device** joins with the member's passkey (`passkey-join`, §2.3). The six-digit
  code join (`…/joins`) is gone (decided 2026-11-19).
- **Admissions** email the team's owner (`member_joined`, once per entry). The cancel window is
  the next list without the device.
- **A signed approval** of a draft in the app is a token like a list's:
  `base64url(payload).base64url(Ed25519(device, "fount-draft-approval-v1\n" ‖ payload))`, payload
  `{v:1, typ:"fount-draft-approval", aud, worker, thread, draft, draftRev, to (lower-case,
  sorted), subject, text (SHA-256 hex of the exact text sent), files [{path, sha256}] (never
  null), dev, iat}`. A device's `approveDraft` must carry it as `approval`; it is checked against
  the final text and files (after the approver's edit), `iat` within the last hour (5 minutes'
  skew), and kept in the send record, the draft and the sign-off record
  `record/mail/signoff/<sendId>.json` (requesters, reviewer, via, time, recipients, subject, text
  hash, files with hashes, the token; DKIM domain and edge id for an approval by email, which has
  no device signature).
- **A claim** (`claimDraft`, `releaseClaim`) is a label on the draft for 30 minutes, shown as
  "Maria is reviewing". It blocks nothing; a later claim takes it over with a `claim_taken` event;
  an expired one is hidden when the thread is read.
- **Rotation.** The mail pass rotates every worker in `Team.Rotate`: a new seed is kept in the
  mailbox record first, then `POST /coordinator/signing-key` (the edge's 409 for its current key
  is a retry landing), then it becomes the signing key, the old seed is dropped, and the worker
  leaves `Rotate`. Nothing of the old key is kept, because reply tokens don't come from it.
- **Reply tokens** (decision 25). A thread's token (`fm.<26>.<token>@<domain>` in each Message-ID,
  internal/mail `replytoken.go`) is a MAC under a key only the coordinator holds:
  `tokenKey = HKDF-SHA256(ikm = the wrapping key, salt = none, info =
  "fount-coordinator/reply-token-key/v1" ‖ 0x00 ‖ mailbox id hex)`, 32 bytes, used as the HMAC key
  in place of the one a Desktop worker derives from its signing seed. It's derived when needed and
  never stored, so it's in no tree, backup, export or mail setup, and no device gets it. The
  address signing seed, which every admin device can unwrap, mints no token that matches, so a
  removed admin can't forge one; and a rotation leaves every thread's token as it was. The edge
  never reads tokens and holds no key for them. Approval tokens were already the coordinator's
  (`derivedPart` under the wrapping key). Dev threads from before this change carry tokens from the
  signing seed: a reply to one no longer matches and starts a thread of its own (no production
  worker has any).

## 3. Roles and the check on every operation

### 3.1 What each role may do

| Role | May |
|---|---|
| reviewer | On the workers assigned to them: read the worker, its threads and files; start threads; send notes; cancel jobs; approve, discard and resend drafts; answer, dismiss and forward questions; run held mail; claim; mark read. Read the team's log. |
| admin | On every worker of the team: all of that, plus change the worker's settings and requesters, write its own files and queue raw jobs. On the team: sign lists (members, roles, assignments, invites, devices, workers; deleting a worker is omitting it), export (H). |

The table is one map in code, `opRoles`, keyed by route pattern or operation kind:

| Operation | Role |
|---|---|
| `GET /workers`, `GET /workers/{id}`, files, threads, `GET /workers/{id}/mail`, `GET /jobs/{id}`, `GET /teams/{team}/log` | reviewer |
| `POST /workers/{id}/threads/{tid}/ops`, `POST /workers/{id}/ops` (each kind is checked again below) | reviewer |
| `startThread`, `sendNote`, `cancelJob`, `acceptProposal`, `discardProposal` | reviewer |
| `approveDraft`, `discardDraft`, `sendAgain`, `draftReply`, `keepFileAsCopy`, `redoOnLatest` | reviewer |
| `answerQuestion`, `dismissQuestion`, `forwardQuestion`, `runHeldMail`, `markRead` | reviewer |
| `POST /teams/{team}/log` (a list) | admin, checked by the list's signer rule |
| `addRequester`, `removeRequester`, `setReplyMode`, `setAutoRun`, `setAcknowledge`, `setPaused`, `routingSaved` | admin |
| `PUT /workers/{id}/root/{path}`, `POST /workers/{id}/jobs` (a raw JobSpec) | admin |

`POST /workers` (a new worker, before a list adds it to the team) needs no role: it makes a
placeholder only its device sees. Nor does `POST /teams` (a firm team's id, §2.2), which only
reserves an id for the caller's account. Records are posted by the device being admitted, which isn't a
member yet; their routes are authorized by their proof.

### 3.2 Where the check runs

- **The channel** stays as it is: it proves an account and a device (and, for invites, a verified
  email, §7). It knows nothing of teams.
- **Every `/v1` route** finds its role in `opRoles` from its pattern, before it touches the worker.
  A worker the caller can't reach (another team's, one the caller's reviewer role isn't assigned
  to, one whose member is another account) is `ErrNoWorker` (404), as before, so it can't be told
  from a missing one. A member who reaches the worker with too low a role is `ErrRole` (403).
- **Thread and worker operations** check their kind's role too, after the envelope is parsed.
- **Under the lock.** A list takes the tree locks of every worker of the team before it changes
  the state, as a grant did, so a request in flight finishes under the state it was allowed by.
  The tree paths recheck the device against the worker's derived `Devices`, so a removed member or
  device fails there even if its route check passed first.
- **Default deny.** A route or kind with no entry in `opRoles` is refused. A test walks every
  route of `AccountHandler`, every kind `parseThreadOp` and `parseWorkerOp` know and both
  `unsupported…Ops` maps, and fails on any without a role.
- **The coordinator's own operations** (mail arriving, a job ending, intake) act as `anyDevice`,
  as `mayAct` allows, and need no role.

For the other lanes:

```go
// requireRole is the one check: the caller's device is admitted under a
// member of the caller's account in the worker's team, who reaches the worker
// with at least need. Called with c.mu held.
func (c *Coordinator) requireRole(caller Caller, workerID string, need Role) (*Member, error)

// opRole is the role an operation kind or route needs; ok is false for one
// with none, which is refused.
func opRole(kind string) (Role, bool)
```

A new client-facing operation adds one line to `opRoles`. Operations the coordinator applies
itself don't.

---

## 4. Versions, rollback and generations

### 4.1 At the coordinator

- An entry is appended only as `head.seq + 1` with `prev == hash(head)`. A replayed list, a list
  signed over an older head, or a second list racing for the same `seq` is `ErrTeamStale`; the
  first one wins, as decision 5 asks.
- A list is good for `MaxGrantAge` after `iat`, so a list signed and withheld can't be played much
  later even against an unchanged head.

### 4.2 Across a restore (decision 17) and generations (decision 18)

Every append (a list, a record, a used invite) goes through `commitSecurity`, which acknowledges it
only after three steps, in order:

1. The new `state.json`, with the entry and the coordinator's next security sequence, is written.
2. The backup's root, which includes it, is written (H's backup loop, in the same synchronous path,
   not on its timer). Otherwise a crash before the next backup would lose an acknowledged removal,
   and the restore would bring the removed member back.
3. The vault's counter moves to the new security sequence, with a compare-and-swap on
   `(generation, previous count)`.

A restore whose security sequence is below the vault's counter is refused. Because step 3 is
checked against the generation, a coordinator of an older generation (one a restore or an upgrade
replaced, still running across a partition) can't append: it can't admit or remove anyone, make an
admin, or use an invite. H adds that such a coordinator stops serving the channel once the vault
refuses it, so it doesn't keep serving reads under a stale log.

The security sequence is coordinator-wide (one counter in the vault). Each team's `seq` is
separate and is what clients see. Today `commitSecurity` does step 1 only.

### 4.3 At the client

- Desktop keeps, per team, the highest `(seq, hash)` it has verified.
- `GET /teams/{team}/log?since=N` returns the entries after `N` and the head. Desktop verifies the
  chain from its point: each `prev`, each list's signature by an admin device of the state before
  it, each record's proof against that state. Then it moves its point.
- A head below its point, or the same `seq` with another hash, is a rollback or a fork. Desktop
  stops trusting the team's state, says so, and signs nothing over it.

---

## 5. Keys

- **DEK wraps.** The coordinator holds each worker's DEK, so it seals each reaching device's wrap
  itself (`SealWrap`, under the team id as the account) whenever the state changes, and drops it
  when the device no longer reaches the worker. This lets an invite or a passkey admit a device
  with nobody online. The coordinator gains nothing: it holds the DEK already.
- **A new worker** comes with its DEK in the list that adds it to the team, as the first grant did.
  A worker created in Cloud (lane A) may get its DEK from the coordinator instead, which tells the
  admin device the commitment to sign.
- **Address keys** (decision 25) are wrapped to every admin device for every team worker: a new
  worker's to all the current admin devices, and a new admin's devices get every team worker's.
  Address keys aren't in the coordinator yet (lane A); the state gives lane A the admin devices.
- **Losing an admin** — removing an admin member, demoting one to reviewer, or removing one of an
  admin's devices — marks the address signing key of **every** team worker for rotation at the
  edge (lane M), in the same append (`Team.Rotate`). A removed device held those keys' wraps
  whichever of the three it was.
- **Losing reach rotates the DEK** (team security review 2026-11-23, finding 2; `dekepoch.go`).
  Removing a member or a device, unassigning a reviewer or lowering an admin off a worker gives
  each worker that device reached a new DEK epoch, in the same append: the coordinator makes it,
  wraps it under its wrapping key and to every device that still reaches the worker, and seals
  every new object, and at once the manifest, under it. Old epochs are kept, not re-encrypted: the
  removed device held them and may have copied those objects already. Each manifest entry names
  its object's epoch; the manifest is under the current one, which the volume records. A device
  that reaches the worker gets a wrap of every epoch (`workerView.epochs`, each with the
  commitment its wrap is bound to); epoch 0 is still the list-signed DEK in `wrap` and
  `dekCommitment`, so the list's commitment never changes. A removed member's devices are refused
  at once; what they already read can't be taken back, and the dialog says so.

---

## 6. No migration

No v2 worker reaches production: the production coordinator starts on the production wrapping key
(G), which can't open a dev volume. So there is no v2 → v3 path. `POST /v1/workers/{id}/grant` and
`/revoke` answer 410, the v2 grant and inclusion code is gone, and the dev coordinator's volume is
wiped when this ships. Desktop moves to the team log in the same release.

---

## 7. What fount-infra and Clerk do, and don't

- They vouch for **an account and a device** each time the channel opens, as before.
- For invites, the Cloud credential needs one more claim: the account's **verified email**
  (`eml`, lower-case, present only when Clerk verified it, on the `fount-cloud` credential). The
  coordinator compares it with the invite's (`DeviceClaims.VerifiedEmail`). This is T's fount-infra
  work.
- They never name a team. A firm team's id is the coordinator's (§2.2); fount-infra keeps which
  Clerk organisation it bills, and the coordinator never reads an organisation id.
- They never make an admin. A Clerk organisation role, if the credential carries one, may be shown
  or used by Desktop to suggest a change; an admin's device still signs it.
- They can't add a member, change a role, admit a device or remove one: every one of those is an
  admin-signed list, or a record with a proof they can't make (an invite secret they never saw, the
  member's passkey).

---

## 8. Threats, for the security review

The review in `launch-plan.md` T and `teams.md` §11 should take each of these.

| # | Threat | What stops it |
|---|---|---|
| 1 | fount-infra or Clerk mints a device on a member's account | It isn't admitted: a device needs a list, an invite secret with the passkey's assertion, or the passkey. |
| 2 | fount-infra or Clerk adds a person, or makes someone admin | Only an admin device's signature changes the list. No credential claim is read as a role. |
| 3 | A reviewer acts as admin: signs a list, changes settings, writes the worker's files, deletes a worker | The signer must be an admin device in the state before the list; every route and kind checks `opRoles`. |
| 4 | A reviewer reaches a worker they aren't assigned | `requireRole` checks the assignment; the worker's derived `Devices` don't include them. 404. |
| 5 | An admin escalates someone | Allowed: admins may make admins. It is in the log, signed, and every client sees it. |
| 6 | Replay of an old list, or a list signed over an old head | `seq`, `prev` and `iat` (§4.1). |
| 7 | A restore of an old snapshot re-admits a removed member, un-demotes an admin or reopens a used invite | Appends are durable and counted by the vault before acknowledgement; older restores are refused; clients refuse a lower head (§4.2, §4.3). |
| 8 | A partitioned old-generation coordinator keeps admitting, removing or serving | It can't move the vault counter, so it can't append; H makes it stop serving. |
| 9 | A removed member keeps a session open | Authorization is per request against the current state, and rechecked under the tree's lock. |
| 10 | A demoted admin's admin-only write (a file, a raw job) in flight when the list lands | Its route check passed before the list; the tree path rechecks the device, not the role, so the write can finish. Narrow: they were admin a moment before. A removed member's can't. |
| 11 | A removed member keeps the DEK they opened | It opens only what the worker stored before the removal: the removal starts a new DEK epoch, and after it the manifest opens only under the current epoch (or, until the reseal is recorded, the one before), so a forged old-epoch manifest is refused too. Address keys rotate when an admin is lost (§5). |
| 12 | An invite link forwarded or intercepted | Single use, expiring, and only for an account whose verified email is the invite's. Whoever controls that mailbox can accept it, as with every email invite; admins are notified and can remove the device. |
| 12a | A member's passkey phished or synced to an attacker's device | The attacker also needs a sign-in to the member's account. The assertion's rp, origin and user verification are checked; the device is admitted at once, the owner and member are emailed and the member's other devices show it with Remove; an admin's list removes it and, in the same list, the member's `rec`, so the passkey can't add another (M4). A copied authenticator that counts shows as a sign count that doesn't rise. A device a record admits signs no list until a list includes it (H3, `teamsigner.go`), except that a device an admin's passkey added (a passkey join, or the invite record of an admin invited again) signs at once when no admin, that one included, has a device a list included: else an admin whose every device was removed could never sign again. While the owner keeps a listed device, a phished passkey's device reaches the workers but can't drop the owner's devices; the listed device includes it, or Remove drops it. An admin who lost every computer while the log still lists one starts a recovery: their passkey's device signs 7 days later unless a list ends it first, and every admin is emailed at the start (§2.3.1). A phished passkey is then a takeover only if no admin removes the device for 7 days. |
| 13 | Parser differential between Desktop (serde) and the coordinator (Go) on a signed list | Strict decoding with unknown fields and duplicate keys refused on both sides; the stored bytes are what is hashed; shared test vectors (`testdata/team-vectors.json`, `team-passkey-join-vectors.json` (with the invite's passkey), `team-passkey-vouch-vectors.json`). A passkey's client data is one flat object read by exact key with no escapes, so both read the same fields; the vectors carry a high-S signature, nested, numeric, repeated and case-varied keys. |
| 14 | A list that leaves no admin | Refused. |
| 15 | One device under two members, one account as two members, or a worker in two teams | Refused. |
| 16 | Someone claims a team id first | The first list of a team must be for the signer's own account id, or a firm id the coordinator minted at random for that account. An organisation's id, or another account's mint, is refused. |
| 17 | A compromised coordinator enclave | Out of scope: it holds the DEKs. The chain still lets a client see a list no admin signed and a rollback; it doesn't stop a forged invite record, since the coordinator sees invite secrets. It could shorten a recovery's wait on its own count, and on Desktops that never read the log between the record and the list (§2.3.1). |
| 18 | A list or log used to exhaust memory | `MaxMembers`, `MaxMemberDevices`, `MaxTeamWorkers`, a body cap on the route, one open invite per member. |

---

## 9. In code

- `internal/coordinator/members.go`: roles, `opRoles`, `requireRole`, the team's state.
- `internal/coordinator/teamlist.go`: the list and team inclusion formats, `SignTeamList` and
  `SignTeamInclusion` (the references for Desktop's Rust, as `SignGrant` was), strict parsing.
- `internal/coordinator/teamrecovery.go`: `recovery-start`, its check and route (§2.3.1);
  `teamsigner.go`: who may sign a list.
- `internal/coordinator/teamlog.go`: appending lists and records, the checks in §2.2, deriving each
  worker's devices and wraps, `commitSecurity`, the routes.
- `state.go`: `State.Teams`, `State.SecuritySeq`, `Worker.Team`. `api.go`: the role on every route.
  `threadops.go`: the kind's role. `grant.go` and `devicekey.go`: the v2 grant and inclusion go;
  the wrap stays.

For T and H: `appendRecord(caller, team, rec, check)` appends a record once its proof checks out,
under the same order and durability rules as a list.

---

## Choices to confirm

1. **Losing an admin's device rotates too** (confirmed, as built). Rotation is on removing or demoting an admin, and also
   on removing one of an admin's devices, since that device held the address keys' wraps. A lost
   laptop then costs one rotation of every team worker's signing key.
