# Zephyr V3 — GitHub↔Fly 6PN/WireGuard research path (NO mainnet)

**Scope: GitHub-hosted-runner readiness only.** This is an alternative research path to
the Fly public **dedicated IPv4** allocation required by the existing raw-TCP
`v3-gh-fly-direct.yml` experiment. **It does not replace that production
design, operate a live Fly validator, or establish BFT.**

## Why investigate it

The latest real protected-main Fly experiment
[#49036703202](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49036703202)
created an app through Machines REST (HTTP 201), verified the same exact app
by Fly GraphQL, then received HTTP 200 **with GraphQL application errors** on
the sole dedicated-v4 allocation. The safe diagnostic remained
`GRAPHQL_PROVIDER_ERROR`. No Machine or direct GH↔Fly TCP connection was
created. Cloudflare D1 recorded exact app deletion HTTP 202 and independent
GET HTTP 404. This does **not** prove which Fly restriction caused the error.

[Fly's trial rules](https://fly.io/docs/about/free-trial/) explicitly exclude
**dedicated public IPv4 addresses**. The previously reported
USD 0.01 / USD 5.00 30-day usage display is *not* proof of a paid account,
a free-trial status, credit-card enrollment, dedicated-v4 eligibility or
the specific cause of this GraphQL error. A credit/payment requirement
must not be claimed as diagnosed without provider/account evidence.
Shared public IPv4 requires Fly HTTP/TLS processing, and therefore is not
a raw end-to-end TLS/TCP equivalent. Prior GH runner research
[#49031079830](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49031079830)
found no working native outbound IPv6 route, so **public v6 alone is no
validated substitute**.

Fly documents organization private IPv6 6PN and external
[WireGuard peer connectivity](https://fly.io/docs/networking/private-networking/).
[GitHub documents WireGuard support on GitHub-hosted runners](https://docs.github.com/en/actions/how-tos/manage-runners/github-hosted-runners/connect-to-a-private-network/connect-with-wireguard).
WireGuard transports IPv6 inside a tunnel to Fly over public IPv4/UDP,
potentially avoiding a dedicated public IPv4. This remains an unproven
design for Zephyr: do not infer GH UDP reachability, exact access rights,
or a functioning Fly private network from these documents.

## New source-only executable host prerequisite

`.github/workflows/v3-gh-fly-wireguard-host-preflight.yml` uses an original
GitHub-hosted Linux runner. It installs `wireguard-tools` and runs
`scripts/v3-gh-fly-wireguard-host-preflight.sh`, which:

1. Refuses non-GitHub-hosted execution and absent Linux network tools.
2. Generates a fresh ephemeral WireGuard key **locally with mode 0600**.
3. Creates an ephemeral Linux WireGuard interface, programs the private
   key and verifies its derived public key and running interface.
4. Proves that **no peers and no endpoints** were configured, and adds
   **no routes** to Fly, CORTEX or the public Internet.
5. Removes the interface and both keys in an EXIT trap; outputs only
   non-secret host-capability flags and explicit **MAINNET NO-GO**.

This workflow has **no ID-token permission, Fly credential, GH/Fly API call,
Fly Machine, public IP, VPN peer or secret artifact**. A green check only
means GH can create a **local** WireGuard interface. Its host and kernel
capability may vary by runner image: a failed run is a legitimate NO-GO.

### Original GitHub Ubuntu 26.04 AppArmor regression and bounded fix

The first real source-only Actions run
[#49038180975](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49038180975)
installed `wireguard-tools` and passed bash/static guards, but the
local interface-key setup failed with `fopen: Permission denied`.
Ubuntu 26.04's AppArmor confinement for `wg` blocks reading a private
key directly from the runner's temp directory, even with `sudo`.
This behavior is independently reported in Ubuntu bug
[2151123](https://bugs.launchpad.net/bugs/2151123); it is a
**runner client local security policy**, not a Fly API or provider failure.

The test now preserves AppArmor and keeps its temporary key in the
protected root-owned `/etc/wireguard/<exact-ephemeral-interface>.key`,
with file mode 0600. It refuses collisions and removes this exact file,
the runner-local source key, and the ephemeral link in its EXIT trap.
**Any cleanup failure is a failed test**. No AppArmor or kernel security
policy is disabled or modified. A follow-up exact-head GH check is
required before a local-capability PASS can be claimed.

## Future provider-side acceptance gates — NOT implemented by this PR

- **Zephyr-only custom 6PN network required before a peer is created.**
  Never attach a GitHub ephemeral peer to an organization-wide default
  private network that could contain CORTEX or other unrelated apps.
  Refuse any app/peer creation if Fly API does not independently prove
  exact custom-network ID, membership, supported plan and scope.
- Continue to use the **one existing Fly token only inside the private
  Cloudflare Postmaster Zephyr broker** and the separate Zephyr D1 controller;
  never copy it to GitHub, a Fly Machine, logs or new secrets. Use exact
  GitHub OIDC repo, workflow, SHA, run, attempt and nonce checks.
- GH generates **its own volatile WireGuard private key** and sends only the
  public key to a strictly constrained broker mutation. Never export private
  keys or expose general GraphQL/organization capabilities.
- One named peer per approved run, read-only verified expected returned
  gateway/prefix/endpoint; **exact-name peer revocation and independently
  checked absence** are mandatory, separately from Fly app HTTP404 cleanup.
  A crashed runner must leave a D1 lease blocking subsequent resource
  creation until cleanup is externally verified. Never delete unrelated
  peers and never claim app deletion also revokes peers.
- Fly Machine must listen on its **private 6PN interface**, not a public
  port. GH must prove IPv4/UDP tunnel transport, a real private IPv6
  TCP connection to the original Fly process, no Cloudflare relay, and
  original V3 TLS1.3 **X25519MLKEM768-only** handshake plus mutual
  FIPS204 ML-DSA-65 channel-exporter-bound messages. Any failure is NO-GO.
- WireGuard uses **classical Curve25519**, so it is only a network overlay,
  **not** itself a post-quantum authenticated transport or an adequate
  production signer-custody boundary. The inner V3 protocol must remain
  mandatory, independently authenticated and anti-replay protected.
- Even complete two-host application crypto proof would **not** establish
  4-validator executed BFT, nonrollbackable operator-exclusive keys,
  independent administrative domains, trusted genesis or public PQ HTTPS.
  All mainnet release blockers (#42, #290, #292, #327) remain open.

## Decision and costs

Do **not** repeat the existing paid dedicated-IPv4 mutation unchanged.
First verify account eligibility and the safe classification of any provider
error, or research the strictly isolated 6PN path. The current GH-host-only
preflight makes **zero Fly API calls**, so incurs no newly provisioned Fly
resources. A later real 6PN/Machine run would still consume VM time,
even if it needs no dedicated IPv4, and requires advance operator notice.

**Future production is V3 only. CORTEX and V2 production are untouched.
MAINNET NO-GO.**

## 13 December 2026 — signed, zero-resource Fly organization read-only preflight

Source work adds `v3-fly-6pn-readonly.yml`, with two deliberately separate jobs:
a PR/push **sourceguard**, and an original GitHub-hosted-runner **main-push
read-only provider query** requiring signed GitHub OIDC. Neither job can
provision any Fly IP, VPN peer, application or Machine.

The isolated Zephyr controller accepts a new GitHub workflow identity **only**
for `event_name=push` on protected `main`, exact repository IDs and
`v3-fly-6pn-readonly.yml@refs/heads/main`, with one new
`network-readonly` action. It forbids that identity on all existing
`start`, `status`, `cleanup`, `backend-capability` and Fly proxy
actions. Existing paid workflows retain their original
`workflow_dispatch` gating. It never writes the D1 job table.

The unchanged-secret **private shared broker** independently checks the
same signed JWT and requires the strict source/run/attempt/nonce context.
Its only Fly call on this route is this fixed read-only GraphQL query:

```graphql
query { organization(slug: "personal") { slug paidPlan } }
```

All response content is bounded to 4 KiB, redirects and malformed/partial
schema responses fail closed. Only a Boolean `fly_paid_plan_flag` and
strict source-only/no-resource flags reach the GitHub runner. The organization
node ID, app inventory, provider errors, private credential and arbitrary
Fly response bodies never leave the existing private Worker.

**Interpretation:** `paidPlan` is one Fly-provided organization-level
field. Even a value of `true` is **not** proof of dedicated public IPv4
authorization or a guarantee that `addWireGuardPeer`/custom 6PN is
permitted. A value of `false` does **not** authorize bypassing billing
restrictions or using CORTEX. A provider GraphQL error is NO-GO, not a
reason to repeat mutating operations.

**Deployment ordering:** the source-only GH PR tests must succeed first;
the updated additive Postmaster module and isolated Zephyr controller need
exact-source, binding-preserving staged deployments **before** the new
protected-main push triggers the read-only workflow. Merely merging source
without deploying these private Workers is not a valid live probe.

No Fly resource mutation, public IP, WireGuard peering, Machine or PQ
handshake is part of this phase. The next phase must separately prove
Zephyr-only 6PN app isolation, **real** WireGuard peer create+independent
revocation, UDP tunnel reachability and original V3 inner TLS/ML-DSA.
CORTEX unchanged. **MAINNET NO-GO.**

## 13 December 2026 — observed Free-plan flag and isolated 6PN contract (source-only)

The protected-main [read-only Fly workflow #49041190676](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49041190676)
has now **completed SUCCESS**, including the original Linux GitHub runner's
signed OIDC, private Zephyr controller, preserved Postmaster Fly credential
and one bounded provider GraphQL query. Its sole published organization
response was `paidPlan=false` for exactly `personal`.

This does **not** prove that the org is on the old 7-day Free Trial, has
no credit card, is prohibited from all private networks, or is eligible
for dedicated IPv4. Fly announced a [new monthly Free tier with $5
included usage on 23 November 2026](https://fly.io/changelog/introducing-the-free-plan/).
The [$5 Free plan](https://fly.io/pricing/) lists a card requirement,
and the separate [older Free Trial](https://fly.io/docs/about/free-trial/)
excludes dedicated IPv4. **Do not conflate these plans or claim the
HTTP 200 GraphQL mutation failure is definitively caused by billing.**
The provider's direct IPv4 error is still only `GRAPHQL_PROVIDER_ERROR`.

### New offline guarded future 6PN app-and-peer contract

`ci/cloudflare/zephyr-v3-fly-6pn-private-contract.mjs` defines
**pure, production-inert functions only** (no imports into deployed
Workers, no Fly API calls, tokens, D1 writes or payments). The matching
adversarial test file and protected CI workflow check:

- One exact source SHA, original GitHub run/attempt and 128-bit nonce
  deterministically bind the Fly app name, `zephyr-v3-6pn-...` custom
  network name and one WireGuard peer name. An implicit/missing/default
  network is impossible in the constructed app creation request. The
  constructed REST `POST /v1/apps` JSON uses the documented **`name`**
  field together with `org_slug` and **explicit `network`**; `app_name`
  is not the field in Fly's official custom-private-network example.
  This corrects the erroneous assumption in merged PR #364; the existing
  live Zephyr REST broker had already used `name` for app creation and
  is **unmodified**. The source-only constructor is still **not wired**
  into either live Worker or a mutating workflow. Resource names include
  a 12-hex source-SHA prefix, the bounded run ID, attempt and a 16-hex
  nonce prefix (64 bits), rather than reusing names across GH attempts;
  full SHA/nonce equality is still checked in the immutable scope and
  source-only validators. Prefix truncation is not a cryptographic proof
  of globally collision-free names; an independent provider inventory
  remains mandatory.
- Before a future app create, an independently authenticated and
  **complete** Fly organization app-inventory read must show zero apps
  in this exact custom network, and no existing app with this run name.
  After create, require exactly **one** original app on this network
  and **zero foreign/CORTEX members**. Missing, truncated, paginated
  or contradictory provider inventories must fail closed. Even **foreign**
  apps with missing, null, empty or malformed `network` fields make network
  non-membership unprovable and therefore fail closed. These pure
  validators cannot attest to an actual provider response on their own.
- The possible fixed `AddWireGuardPeerInput` mutation is **constructed
  but never sent**, always with the explicit exact custom network,
  original GitHub public key, source-bound peer name, GraphQL *node*
  organization ID (not a numeric REST ID), region `iad`, and
  `ephemeral:true`. A 32-byte canonical nonzero WireGuard public
  key is required; **no GitHub WireGuard private key is exported**.
- A future peer creation reply must prove the original public key and
  custom network, not an org-default gateway; it now verifies the returned
  `fdaa:` address with an actual IPv6 parser, refusing malformed variants
  which would pass a loose prefix/character regex. The source-only parser
  discards private peer IPv6, gateway hostname and all raw provider
  data; it does not claim that a real UDP tunnel or PQ handshake worked.
  The accepted gateway shape must be reverified against the live
  provider before any mutating workflow is authorized.
- **Two separate provider checks are mandatory for cleanup:** the
  exact app GET must return 404 AND an independent, complete
  WireGuard peer inventory must show BOTH the exact peer name absent
  AND the original GitHub-generated WireGuard public key absent (including
  under a renamed peer). Neither one implies the other. The custom network name may continue
  to exist even after all app and peer resources are removed, so a
  permanent network-name reservation is not treated as actual cleanup.
- The unit test contains an explicit synthetic CORTEX app in the
  *default* Fly network to verify we **never join it**. It also
  injects a foreign app into Zephyr's exact network and verifies
  mandatory refusal. This is a local negative safety test, **not**
  confirmation of what the real Fly account currently contains.

Provider API references:
[Fly official Machines REST custom-network app creation (`name`, `org_slug`, `network`)](https://fly.io/docs/networking/custom-private-networks/),
[Fly official GraphQL AddWireGuardPeerInput schema](https://github.com/superfly/fly-go/blob/main/schema.graphql),
[private networking](https://fly.io/docs/networking/private-networking/),
[peer removal CLI](https://fly.io/docs/flyctl/wireguard-remove/).

**No live 6PN resource or WireGuard peer is created by this contract.**
Next: inspect actual custom network and WireGuard admission/teardown
capabilities without broad org changes; only with exact owned-app,
network, peer cleanup and user-notified possible VM costs should a
genuine two-host GH↔Fly test be authorized. All V3 consensus, independent
validators, nonrollbackable global signer custody and public PQ HTTPS
release gates remain open.

**V3 future-only; CORTEX unchanged; MAINNET NO-GO.**

### 13 December 2026 — fixed Fly Machines REST 6PN inventory, read-only OIDC proposal

The `v3-fly-6pn-readonly.yml` protected-main OIDC route also requires a
**second, fixed read-only** request inside the same private Postmaster broker:
`GET https://api.machines.dev/v1/apps?org_slug=personal`. The original
signed GitHub worker identity still cannot invoke `start`, `execute`,
`cleanup`, or any arbitrary Fly REST/GraphQL query. This does not
introduce a Fly credential in GitHub or the public controller.

The broker validates an exact bounded `total_apps` count and matching
complete `apps[]`, unique strictly bounded app names and a syntactically
valid **network on every app**, including unrelated apps. Missing or
contradictory network membership fails closed. It exposes **only**
`fly_6pn_app_inventory_shape_verified:true` if the complete response is
well-formed: never counts, names, private network IDs, private addresses,
CORTEX inventory, Fly raw errors or access tokens. The controller and
original GitHub CI independently require that boolean, also requiring
the original fixed `personal.paidPlan` result.

This is evidence that the authorized Fly token can *read the currently
reported REST inventory shape*; it **does not** authenticate a globally
linearizable point-in-time organization snapshot, confer create/peer
permissions, or prove that any custom 6PN currently exists. A separately
source/nonce-bound before-and-after inventory remains required for any
future mutating experiment. Production V3-only, MAINNET NO-GO.

### 13 December 2026 — source-only legacy Fly create path now uses explicit per-run 6PN

Previously, the isolated V3 controller's historical `start` used
`{name,org_slug:'personal'}` to create the app. That omission implicitly
joins the Fly organization default 6PN, potentially co-resident with
unrelated CORTEX applications. **No further manual V3 source/direct Fly
launch is authorized using this old constructor.**

This source change makes *every future* original OIDC-bound V3 controller
app creation construct `{name,org_slug:'personal',network:<exact-network>}`.
The private broker independently recomputes the original network from the
original authenticated source SHA (first 12 hex), run ID (last 10 digits),
run attempt (last 6 digits), and the ephemeral 128-bit nonce's first
16 hex digits. It denies missing `network`, organization default,
CORTEX/foreign names, duplicated/extra keys and any changed run scope,
while preserving the historical `appName()` format solely for existing
D1 cleanup references. All raw provider responses remain private.

This is **only a source patch and regression proof**; the live deployed
Workers have not been changed. A caller-visible custom network string is
not proof of authorization or exclusive 6PN membership; independent
provider BEFORE/AFTER inventory, original GitHub WireGuard peer and key
revocation proofs, real V3 PQ peer handshake and BFT consensus are still
mandatory. PR #366's read-only REST snapshot is not the same as a
synchronized mutating-run inventory. MAINNET NO-GO.

### 13 December 2026 — provider exact-app 6PN read-back gate before resources

A provider accepting `POST /v1/apps` with an explicit `network` string does
**not** by itself prove it actually assigned the app to that private
network. To avoid a false positive, the controller now requires one
authenticated, exact owned-app `GET /v1/apps/<owned-app>` **immediately
after** API 201, before any Machine or GraphQL dedicated-IP operation.
The private Postmaster broker emits only a bounded `name`, `network`,
and organization slug (never the raw app, foreign inventory, token,
IP or provider text). The controller requires exact app name and
original source/run/attempt/nonce 6PN name, plus the expected personal
organization slug; any non-200, omitted, malformed, contradictory or
unrecognized organization response deletes the original owned app and
requires independent HTTP404 cleanup. A cleanup failure remains NO-GO;
the original run may not be retried under uncertain state.

**Provider documentation conflict:** the newer Fly Machines API
OpenAPI `CreateAppRequest` lists `name`; some older narrative guides
still show `app_name`. The app creation in this source therefore
continues the previously live-verified REST `name` request and never
performs a paid automatic fallback mutation. Relevant sources:
- https://machines-api-spec.fly.dev/models
- https://fly.io/docs/machines/api/apps-resource/
- https://fly.io/changelog/machines-api-pagination/ (opt-in pagination,
  not requested by the fixed org read-only inventory)
- https://fly.io/docs/networking/custom-private-networks/

The `personal` alias might be normalized to a canonical organization
slug in real REST GET responses; if this happens the current gate
**fails closed and cleans the test app**, pending explicit source-bound
provider ownership verification. Source CI and mock receipts do not
prove provider admission, a real WireGuard tunnel or mainnet finality.


### 13 December 2026 — runtime capability attestation for the protected Fly launch fence

The source-only private Postmaster broker can now advertise
`fly_6pn_source_contract_v1_ready:true` **only** after a local
zero-provider-call self-check exercises its compiled exact-original-run
`allowedCommand()` predicate: the precise source/run/attempt/nonce
`{name,org_slug,network}` must be allowed, while the same create
request without `network` or with `network:"default"` must be denied.
The broker's exact owned-app provider GET sanitizer must return only
`{name,network,organization_slug}` and must remove unrelated fields.
Any malformed scope, exception or different behavior reports false.

The isolated Zephyr controller independently binds the private
capability's OIDC-validated source/run/attempt to the request and
requires the new boolean to be **exactly true**, before it reports its
own `backend-capability` as ready. It fails closed on missing, null,
false, mismatched source or unexpected provider/broker behavior.
This bit makes the future protected-main manual `launch_fly` release
fence enforceable without copying Fly credentials onto GitHub.

This flag is only evidence that **both deployed source components** have
the expected local original-run allowlist and sanitization; it is
**not** an attestation from Fly that its custom 6PN is available,
exclusive, fully provisioned or bound to real WireGuard peers.
Actual app creation still requires provider HTTP201, exact saved-network
GET before any Machine or IPv4, and exact-app HTTP404 teardown.
Rollout remains prohibited until all original Postmaster/CORTEX modules
and 23 bindings can be independently preserved and verified. Neither
a staged controller version, a successful GitHub test, nor a user-paid
Fly budget sets the deployed flag. Mainnet NO-GO.


### Independent post-create peer inventory guard (source-only)

The original `addWireGuardPeer` mutation response is **not** sufficient to
approve a GitHub↔Fly 6PN session. Before any future attempt to install a
route, accept a claimed private peer or perform application-level TLS,
`verifyIndependentPrivate6PNPeerInventory` now requires a **separate**
authenticated Fly peer-list readback, normalized by a trusted caller with
`peers_http_status=200`, an explicitly exhausted pagination cursor
(`next_cursor=null`), a bounded exact count, and every item providing
canonical `name`, `network` and `pubkey`.

It refuses a missing or renamed original peer, any other key or peer on
the exact Zephyr-only custom 6PN, a reused original key on another network,
duplicate peer names/keys, malformed foreign entries, partial lists and
provider errors. The accepted response exposes **no** raw peer addresses,
names, source keys or remote network contents in the returned proof.
Regression tests inject a synthetic foreign CORTEX/default-network peer,
a renamed-peer attack, truncated pagination and a forged mutation receipt.

**Evidence boundary:** This is a pure source-only validator and cannot
authenticate its own input. A future private Worker implementation must
retrieve and validate the genuinely independent, complete Fly provider
response itself, then enforce this guard before using the peer. Neither
this patch nor its tests create a Fly peer, VM, custom network, credential
or GitHub WireGuard tunnel. Peer absence following teardown remains an
independent requirement. The teardown verifier now also refuses a missing or
non-null provider pagination cursor, duplicated public keys, malformed
foreign peer records and incomplete listings; an exact owned-app HTTP404
alone is never evidence that a WireGuard key was revoked. CORTEX is unchanged; V3 mainnet remains NO-GO.


### Fixed live Fly WireGuard peer inventory read-only admission (13 December 2026)

A further **zero-Fly-resource** protected-main OIDC probe extends the existing
\`network-readonly\` action. Inside the original, version-verified **private
Postmaster Zephyr broker only**, one additional, non-mutating Fly GraphQL
request retrieves exactly:

\`\`\`graphql
query {
  organization(slug: "personal") {
    slug
    wireGuardPeers {
      totalCount
      nodes { name network pubkey }
    }
  }
}
\`\`\`

This shape follows the Fly GraphQL WireGuard peers model; see
[Fly's published GraphQL schema](https://github.com/superfly/fly-go/blob/main/schema.graphql)
and [its WireGuard peer management documentation](https://fly.io/docs/networking/private-networking/).
The GraphQL API/schema may evolve: a changed or unauthorized field causes a
strict **NO-GO**, not a fallback to an unrelated organization, a guessed
network or a mutating request.

The private broker checks the literal organization slug, HTTP 200 without
redirects, no GraphQL error/extension fields, strict response size, exact
unique names and canonical 32-byte nonzero WireGuard public keys. Most
importantly, the returned \`totalCount\` must **exactly equal**
\`nodes.length\` (maximum 200): an incomplete/paginated provider list is
NOT proof of peer absence. Every entry, including unrelated CORTEX peers,
must have a canonical, nonempty \`network\`; otherwise the whole request
fails closed. We never expose the names, keys, networks, provider errors,
addresses, counts, or raw response to GitHub or the public controller.

The controller and original main-push Actions script now require the
allowlisted boolean \`fly_6pn_peer_inventory_shape_verified===true\` in
addition to the existing signed paidPlan and complete REST app-inventory
shape evidence. The source regression uses a real signed (test) OIDC JWT
and adversarial mocked GraphQL responses including foreign peers,
duplicate keys, truncated \`totalCount\`, malformed network, wrong org,
provider errors, wrong status and oversized bodies.

**Evidence boundary:** this validates the shape of the *current* real
provider peer inventory, once the new reviewed private Workers have been
deployed and the original signed GitHub read-only job has actually passed.
It does **not** create any peer, prove custom 6PN create permission, reveal
an inventory, establish an independently operated network, demonstrate
replay-safe GH↔Fly WireGuard or PQ TLS, or authorize mainnet. For actual
peer creation/teardown we still require **separately authenticated
before/after exact-source inventory**, original key custody and peer
revocation, a real tunnel and full application-level ML-DSA-65 identity.

The shared Worker deployment must retain every unrelated Postmaster/CORTEX
module byte-identical, preserve all original bindings and SQLite Durable
Object identity, and retain an independently verified rollback version.
Do not merge the source into main ahead of source-preserving live
deployment if the protected main-push read-only test would otherwise hit
the old Worker. There are no new GitHub tokens, Fly credentials or
billable mutations. **Future production V3 only, MAINNET NO-GO.**


### Original-run before/after 6PN admission guard (13 December 2026)

The original protected-main-push network-readonly proof now goes beyond
complete *shape*: inside the private Postmaster broker it derives the exact
network from the **original GitHub OIDC claims** (sha, run_id, run_attempt)
and the OIDC-context-bound random **128-bit nonce**.
It must observe **zero** apps on that custom network, zero apps reusing the
original short app name on any network, zero peers on that custom network and
zero peers reusing the source/run-scoped zephyr-v3-wg-* name elsewhere.
This proof is sanitized to fly_6pn_original_scope_vacant=true. The original
main-push script now requires that boolean and still performs no mutations.

Separately, the original manually approved workflow_dispatch-only V3
source smoke or direct-TCP experiment can call a *fixed*
network-inspect private broker operation at two phases:

1. **before-create**: all exact-run app and peer collisions refused before
   any controller D1 job claim or provider app/IP/VM write. Every unrelated
   CORTEX app in its own network is allowed but every item must have strict,
   unique and complete name/network/public-key shape.
2. **after-create**: after the original REST POST app succeeds and the
   independent exact-app provider GET confirms its assigned non-default
   network, reread **both complete provider inventories**. Exactly one
   original-run Zephyr app must be on that network, and **no other app or
   WireGuard peer** may be in it; any name/network collision fails closed.
   On failure the controller attempts to delete **only its exact-owned
   Zephyr app**, verifies provider HTTP 404, and must not allocate a public
   IPv4, create a Machine or claim successful execution.

Both private broker operations independently verify the signed GitHub
OIDC workflow, source/run/attempt/nonce, fixed personal organization,
fixed REST/GraphQL query shape, no GraphQL errors, no redirects and bounded
complete results. No caller-supplied network, app, peer, arbitrary GraphQL,
provider response body or WireGuard private key is accepted. Even when
private broker queries a mixed CORTEX/Zephyr organization, only small
allowlisted boolean counts and non-sensitive state labels leave it.

**Concurrency and trust boundary:** these are sequential provider snapshots,
not a transactional/linearizable Fly organizational lock. Other principals
with Fly org privileges could change membership *between* snapshots or
immediately afterward. The original D1 one-active-job guard only fences
Zephyr's own controller. This gate therefore prevents known collisions and
ambiguous inventories; it **does not certify immutable network isolation**,
remove a malicious peer, establish GitHub-Fly WireGuard, validate actual
host tunnel routing, attest a WireGuard key to ML-DSA signer custody, or
make V3 BFT finality safe. Future network setup requires independently
authenticated **post-peer-create** provider readback with original GH public
key matching the persisted record, actual WireGuard handshake/inner TLS1.3
hybrid ML-KEM+ML-DSA-65 identity, and **after-cleanup** complete peer-list
absence proof. An ambiguous app creation or partial cleanup remains NO-GO.

All changes to the shared Worker are **additive to the isolated Zephyr V3
router only** and must retain byte-identical CORTEX source modules and all
existing binding/DO identity. The bounded, read-only original-main job
can establish no-cost provider evidence without starting Fly Machines.
The only Fly resource-creating jobs remain explicit protected-main
workflow_dispatch launch_fly=true; do **not** substitute a main push,
cron, PR, or source-only assertion for this operator authorization.
**Production V3 only, mainnet NO-GO.**


## Real kernel WireGuard pair on one GitHub-hosted runner (NO Fly)

The original GitHub-hosted-runner preflight initially proved only that one
WireGuard interface could be created and removed, with **no remote peer**.
The V3-only companion test at
scripts/v3-gh-fly-wireguard-two-netns-lab.sh
extends this with a **real same-host network tunnel**:

- Generate two unrelated ephemeral WireGuard private keys using the original
  GH runner, umask 077; copy them to exact root-only /etc/wireguard
  paths required by GitHub Ubuntu AppArmor. The existing AppArmor profile,
  any pre-existing /etc/wireguard directory and all unrelated keys remain
  untouched. **No private key or token is uploaded or printed.**
- Create two separate Linux network namespaces, connected solely over a
  single temporary RFC5737 local veth pair. Each namespace owns its own
  WireGuard wg0, independent peer key, fixed private UDP listener and
  fdaa-prefixed **local test-only** IPv6 address. There is deliberately **no
  default route**. No Fly resource, DNS name, GitHub artifact, shared
  Cloudflare Worker or WAN service is used.
- From the first namespace, complete a **real IPv6 TCP application
  request/response** to a Python listener in the second namespace *over the
  WireGuard interface*, and verify the SHA-256 response. Independently
  examine **both** kernel peer state: positive, fresh WireGuard handshake
  timestamps and positive receive **and** transmit byte counters. Merely
  configuring the interface, hearing a fake underlay echo, or transferring
  only one-way UDP does not count as a successful test.
- On both success and failure, delete exact-owned namespaces, test veth
  links, root-only private keys and runner-local files. Require independent
  namespace absence and private-key absence readback. A teardown error fails
  the workflow. Do not mask errors by treating expired ephemeral runner
  lifetime as successful cleanup.

This measures WireGuard host functionality for a **future GH runner to Fly
custom-6PN experiment**. The two namespaces are inside **ONE physical GitHub
VM**; they are neither independent providers/operators nor proof of remote
UDP reachability. TCP here has no PQ TLS authentication: inner production
identity still requires actual TLS1.3 X25519MLKEM768 with mutual ML-DSA-65
exporter-bound authentication, signed V3 QC, distinct validator custody
and multi-host Byzantine fault recovery. The Fly network-inspect provider
snapshots are also not transactional admission locks.

This new test runs under the existing public, free GitHub Actions
v3-gh-fly-wireguard-host-preflight.yml workflow and cannot request
the existing Fly secret or create a Fly app/Machine/peer. Subsequent paid
Fly experiments remain protected by **manual main-branch
workflow_dispatch launch_fly=true**. Never report this same-host lab as a
remote GitHub-Fly devnet, or as mainnet GO. **MAINNET NO-GO.**


### Live global Fly GraphQL organization ID two-query cross-check (13 December 2026)

Fly's published AddWireGuardPeerInput and RemoveWireGuardPeerInput both
require a GraphQL **organizationId: ID!**, not the REST numeric ID,
human-readable personal slug, user input, or WireGuard network name.
Consequently the original protected-main-push, non-mutating Fly
network-readonly workflow now makes TWO separate private fixed GraphQL
requests:

1. organization(slug: "personal") { id slug paidPlan }, requiring
   exactly one non-numeric canonical global ID of bounded length and a
   boolean paidPlan.
2. organization(slug: "personal") { id slug wireGuardPeers { totalCount
   nodes { name network pubkey } } }, requiring the SAME exact global
   ID, a complete bounded peer inventory, canonical unique public keys,
   and no peer or app collision on the original-run private 6PN.

The existing Machines REST app-list check also remains mandatory.
Original manually protected Fly source/remote TCP workflows use this
same private global-ID check at both network-inspect phases, including
after saving the exact Zephyr app and before allocating any Machine/IP.

Only the boolean fly_6pn_org_global_id_crosscheck_verified exits
Postmaster's private broker. The underlying global org ID, GraphQL
query data, CORTEX app/peer inventory, Fly bearer token, original
public keys and any provider error strings must NOT enter the
controller's response, logs, artifacts or GitHub Actions output.
A signed GH OIDC identity is still scoped to the original protected
workflow, repo, commit, run, attempt and nonce. The main-push
network-readonly flow makes only fixed queries, never a Fly mutation.

**Limitations:** a valid, consistent global ID is a REQUIRED *input
shape* for a later original-run WireGuard peer-create/remove
experiment, not a Fly permission grant, guarantee of org-wide
isolation, proof of access to the private 6PN, proof of a real remote
peer, or an authentication of consensus validators. The two
provider snapshots are not atomic and the ID must never be treated
as a secret or as authorization alone. The real peer-create/revoke
transaction, independently stored runner-generated public-key
readback, UDP handshake and PQ TLS/ML-DSA remain unexecuted.
**MAINNET NO-GO.**


## Same-key WireGuard underlay partition and recovery on ONE GitHub VM (13 December 2026)

The existing protected-source GitHub Actions host preflight now extends its
**actual Linux kernel** two-network-namespace WireGuard/TCP lab with a
repeatable local link-fault negative control, not a simulator:

1. Generate only two different short-lived WireGuard keys, keep each in its
   original namespace (root-only 0600 copies for AppArmor), prove a real
   initial IPv6 application TCP exchange inside the encrypted tunnel, and
   capture the kernel's **four receive/transmit byte counters** before fault.
2. Start a **second real TCP listener in namespace B** and positively verify
   its ready marker *before* fault injection, so a failed TCP connection
   cannot be mistaken for an absent server. Take down B's sole veth
   **underlay** interface, not either WireGuard interface, and require a
   bounded inner IPv6 TCP dial from A to fail.
3. Restore only that original veth. Require another genuine SHA-256-checked
   TCP request/response over the same original WireGuard peer keys, with
   *strictly increasing* kernel RX and TX byte counts on **both** peers.
   Re-read each original WireGuard public key and confirm no namespace got a
   default route, no private key permissions changed and no replacement key
   was generated.
4. Even after an injected failure, the exact-owned cleanup handler removes
   both namespaces, ephemeral root-only key copies, temporary files and
   underlay links; it independently checks resource absence. A cleanup
   failure fails the job.

The workflow executes `bash -n` and the real host lab on a GitHub-hosted
Ubuntu runner. It does not import the Fly token, make any Cloudflare/Fly
provider call, allocate IPs, create peers/Machines, change a shared service
or touch CORTEX. It uses no default route and never uploads keys. CI results
must be read from the exact PR/workflow run: changing source and writing
these assertions is **not** by itself a verified live run.

**Evidence boundary:** both network namespaces still inhabit **one**
GitHub-hosted VM. This tests locally encrypted transport interruption and
recoverability while the kernel retains the *same* ephemeral WireGuard keys.
It does **not** establish WAN or GitHub↔Fly 6PN reachability, remote
nonrollbackable ML-DSA signing custody, partition recovery for a real BFT
state machine, independent operators/providers, verified genesis, finality,
public PQ TLS server authentication or production readiness. See #327,
#290, #284, #292, #298 and #42. **MAINNET NO-GO; future production V3 only.**

## Original hybrid TLS + bilateral ML-DSA inside the real kernel WireGuard tunnel (13 December 2026)

This research-only extension reuses the already validated **same original
WireGuard keys** after the GitHub-hosted-runner two-network-namespace
underlay-partition/recovery test. The next step is not a mocked PQ vote or
plain TCP request: the PR compiles an actual Go 1.27.4 V3 source test
executable and runs **two different original Linux OS processes**, one in
each isolated network namespace.

- Namespace B opens a fixed **private IPv6** TCP listener on
  `[fdaa:4321:0:1::2]:31454`. Inside B it generates a short-lived
  **test-only Ed25519 x509** TLS certificate and private key, publishing
  only the **public** certificate to a runner-local, exclusive 0600
  file. That local file is the out-of-band single-host certificate pin;
  it is **not** a trusted public-Internet or quantum-safe x509 PKI.
- Namespace A verifies the exact pinned certificate and negotiates
  **TLS 1.3, X25519MLKEM768 exclusively**, the original pinned ALPN
  and a real TLS-session exporter. The Linux route for this address
  must point to the existing namespace A `wg0`, with no default route.
- The clients use the actual `serveOne`, `serverConfig`,
  `clientConfig`, `hybrid` and FIPS 204 `pqwire` primitives from
  `cmd/zephyr-v3-gh-fly-direct`. A creates its own independent
  ML-DSA-65 key and signs a PREVOTE-shaped ZPQ3 challenge bound to the
  source SHA, GitHub run/attempt, fresh nonce and **live TLS exporter**;
  B verifies this exact signed request against its own exporter.
  B generates an independent fresh ML-DSA-65 software key, signs the
  corresponding `PurposeWitness` bound to the original PREVOTE,
  and A verifies it. **Neither process forwards an ML-DSA private key.**
- The shell gate requires both original OS test processes to finish
  successfully, B's authenticated peer receipt to be present in the
  original runner-local log, and **new positive encrypted transmit and
  receive byte increments in both original kernel WG peers after the
  previous link-fault recovery test**. No second WireGuard peer, tunnel,
  routing shortcut or silent TLS downgrade is accepted.
- The exact original namespaces, ephemeral WG root-only key copies,
  public TLS pin and logs are removed at exit. No Fly token, API, app,
  public IPv4, private peer mutation, Cloudflare or Postmaster/CORTEX
  binding is touched. A `go test -c` test-only binary is required:
  there is **no new production CLI mode** for bypassing original
  GH↔Fly source, destination, OIDC or certificate restrictions.

**Limits:** These are two isolated processes/network namespaces on
**ONE** GitHub VM. The local certificate pin is from the same
administrator/coordinator; B's ephemeral software key is not HSM-sealed,
independently administered or nonrollbackable. The signed PREVOTE and
WITNESS are a channel-bound peer proof, not committee votes establishing
a 3/4 PRECOMMIT QC or execution-verified BFT finality. The experiment
cannot establish GH↔Fly public/6PN reachability, distinct provider
fault domains, independence of identity pins, public-edge post-quantum
WebPKI, a trusted production genesis or a mainnet GO. The exact CI
run must complete green before claiming this test was executed.
Targets: #327, #290, #284, #292, #298, #42. **V3 only; MAINNET NO-GO.**

## Adversarial LIVE TLS and ML-DSA checks over original kernel WireGuard (13 December 2026)

The same-host two-Linux-namespace research proof now extends its **actual
TLS application execution** beyond a successful handshake. Both original
OS processes retain the **same recovered kernel WireGuard peers** and a
private IPv6 /128 route throughout SIX independent TCP/TLS sessions.
The original V3 direct Fly candidate's strict Go serveOne responder verifies:

1. Client trusts a *different* locally generated CA bearing the same test
   DNS hostname: strict client x509 verification rejects the server.
2. Client trusts the correct test certificate but attempts a
   **classical-only X25519** TLS 1.3 group: the hybrid-only server refuses
   the connection; fallback is forbidden.
3. Original client signs a fresh exporter-bound ML-DSA-65 PREVOTE-shaped
   request; server accepts and returns a newly signed independent WITNESS.
4. Client copies the **original complete signed request from (3)** into
   a **different, fresh X25519MLKEM768 TLS session**. The different real TLS
   exporter makes the old signature target wrong: B refuses it.
5. Client signs a *fresh, exporter-correct* ML-DSA-65 request, then changes
   one canonical signature byte in flight: B refuses it.
6. Both peers complete a second independent signed hybrid TLS session,
   with fresh client and server-side ML-DSA keys, returning a distinct
   second B WITNESS public key.

The exact GitHub workflow fails unless the **original B process** logs
admission/refusal results for every scheduled case (not merely a client
connection failure), the A client confirms both full cryptographic
successes, original WireGuard key fingerprints stay identical, new kernel
WG RX and TX traffic increases in both directions, and all exact-owned
namespaces/interfaces/key files/public certificate/logs are removed.
All adversarial classical/downgrade code remains in a Go _test.go file;
the existing V3 non-test AST sourceguard stays unchanged.

**Boundary:** A malicious holder of the GH runner's same-host test
certificate provisioning authority or copyable software ML-DSA signer
is outside this lab threat model. The replay is **across new TLS exporter
sessions**; it does not prove a global nonrollbackable request replay
reservation, independent operator trust, long-lived peer identities,
public PQ WebPKI, GH-Fly WAN, or real PRECOMMIT-backed BFT finality.
MAINNET stays NO-GO; production remains V3-only.

## D1 original-run-only Fly 6PN WireGuard peer lease source migration

A *separate, additive, not-yet-deployed* migration is at
`ci/cloudflare/zephyr-v3-fly-wg-peer-lease-d1.sql`, with real SQLite
regression tests at `ci/cloudflare/test_zephyr_v3_wg_peer_lease.py`.
This targets ONLY the dedicated `FLY_V3_DB` database that already contains
`zephyr_v3_fly_jobs`: never apply it to a CORTEX/Postmaster database,
shared Durable Object, unrelated Cloudflare Worker or a V2 schema.

Every lease is keyed to the exact original OIDC-backed source SHA,
GitHub run/attempt, nonce, existing RUNNING Fly app job, original GH
WireGuard **public** key, and deterministic original-run custom network
and peer names. The original GH private WireGuard key MUST stay only in
the original runner and may never enter the database, provider body,
artifact or Cloudflare logs. An additive partial unique index admits
at most **one non-revoked lease across all concurrent runs**; another
unique constraint refuses reuse of a previous GH public key even
AFTER that run is revoked. Neither database resets nor retrying the
same workflow can silently reinitialize an original-run lease.

The strictly increasing irreversible sequence is:

`RESERVED → ADD_UNCERTAIN → ACTIVE → REVOKE_PENDING → REVOKED`

When provider add results are ambiguous, the alternate mandatory path is
`ADD_UNCERTAIN → REVOKE_PENDING → REVOKED`. D1 triggers enforce
single-revision transitions, immutable original-run identity and short
deadlines. Both `CLEANUP_PENDING` and `CLEANED` on the parent Fly app
job are denied while ANY non-revoked peer lease survives. This prevents
an administrative cleanup path from marking an app safely deleted
while a 6PN client credential may still exist. Exact provider readback
timestamps and original gateway/public key are persisted only after
a verified admission; removal is a separate verified lifecycle event.

**IMPORTANT:** D1 timestamps and state flags by themselves are NOT
authenticated Fly inventory: a future provider-aware controller MUST
prove original GitHub OIDC, a one-shot addWireGuardPeer,
two independently retrieved organization identity pins, complete
provider peer inventory keyed by the original GH client public key,
the difference between the returned Fly gateway key and saved GH
client key, exact isolated network membership, and eventually a
real WireGuard+TLS transcript. It MUST reserve the D1 uncertain state
BEFORE any mutation and prove absence by provider readback BEFORE
recording REVOKED and deleting the app. A service-binding origin fence
must prevent callers bypassing the D1 lease by hitting the shared
broker directly. The migration and offline SQLite tests deliberately
make NO Fly API calls, provision NO peer or VM and do NOT change
the deployed Zephyr controller, shared Postmaster/CORTEX Worker or
Cloudflare D1. Passing the test is NEVER mainnet authorization.

For historical source smoke jobs with no peer leases, the original
D1 schema, host safety and provider cleanup remain untouched.
The new table must be applied and the entire public+private broker
path separately audited/deployed before this functionality is usable;
do not infer Fly-WAN readiness from the existence of the table.
