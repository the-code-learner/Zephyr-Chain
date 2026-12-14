# Zephyr V3 — DIRECT GitHub Actions ↔ Fly.io original TCP peer source lab

> **Incremental physical WAN milestone:** the original four-GitHub-runner 3/4 ML-DSA PREVOTE quorum transfer and independent Fly Go verification are specified in [v3-four-original-gh-signers-to-real-fly-polka.md](v3-four-original-gh-signers-to-real-fly-polka.md). Older paragraphs below describe the earlier single-PREVOTE run, not the new proposed run.

**12 December 2026 | P0 #327/#290 | MAINNET NO-GO**

## Architecture: Cloudflare is administrative ONLY

- **Application data path:** a real GH-hosted Linux runner opens outbound TCP to `zephyr-v3-fly-<source-run>-<nonce>.fly.dev:443`. The external TCP path reaches **Fly Proxy Anycast** and then **one ephemeral original Fly Machine** on private TCP port 8080. The Fly application service has `protocol:"tcp"`, exactly one external port 443, **handlers: []**, therefore the Fly proxy does **NOT** terminate TLS. The original Go V3 Fly process performs the TLS handshake. Neither Cloudflare Worker nor D1 transports, forwards, stores, signs or votes on either application message.
- **Administrative path:** an existing short-lived source-scoped GitHub OIDC RS256 token reaches only the existing isolated `zephyr-v3-fly-controller` Worker, which relays only **strict exact-mode Fly API operations** over its existing private Cloudflare Worker service binding `FLY_SHARED_INTERNAL`. The existing Postmaster Worker is the **only** holder of the existing Fly token, never GitHub/Zephyr controller. The Fly broker separately verifies the same signed GitHub OIDC JWT and both exact source/workflow/nonce and approved API request. It permits exactly ONE previously source-pinned GitHub-hosted direct workflow (`v3-gh-fly-direct.yml`) and never arbitrary Machine images, commands, ports or Fly paths.
- The previous `v3-fly-machine-source.yml` workflow's completely **unexposed** Fly machine remains unchanged. This new optional `mode:"direct"` has a **separate exact allowlist** with one pinned Docker image, source SHA and command, single 2CPU/4096MiB guest, no restart, no volumes, no production key, single `tcp:8080->443` service with empty handlers and a **dedicated IPv4 Anycast assignment** (the internal GH request remains exactly `POST /<owned-app>/ip_assignments` and body `{"type":"v4"}`; the **private** broker executes only Fly's documented `POST https://api.fly.io/graphql` with a **fixed** `allocateIpAddress(input:{appId:<owned-app>,type:"v4",region:""})` mutation, never arbitrary GH-provided GraphQL) that is deleted with the app after the test. The Direct mode is manual and opt-in only (`workflow_dispatch launch_fly:true`). **This dedicated IPv4 can incur a charge.**
- Existing one-active V3 D1 Fly lease blocks concurrent and uncertain operations, including previous single-host source smoke. On source verification or provider uncertainty, the workflow **fails closed** and the bounded cleanup requests delete only the app associated with the *exact verified owner nonce*. Cleanup passes only after independent provider **GET 404** for the exact ephemeral Zephyr app. If the GitHub runner crashes before cleanup, an operator incident and possible Fly charge remain; the lease blocks a second create. Never misrepresent cleanup intent as verified deletion.

## Protocol proof across the original two hosts

GH creates a fresh **ephemeral self-signed ED25519 x509 TEST certificate and key** in its own 0600 RUNNER_TEMP. Only while creating the Fly Machine, the exact base64 PEM pair is sent along the **administrative OIDC-authorized controller/broker route**, then exposed to that disposable Fly process via `config.env` for one run. The **GH peer pins the original locally generated TEST certificate** before dialing the Fly public address and never trusts a peer-provided certificate or disables TLS certificate verification. Public WebPKI is not tested, this is classical x509 test enrollment, **NOT** quantum-safe TLS identity, independent operator secret custody, production x509 or trusted production genesis. Code in production V3 Go package does **NOT** import or sign with Ed25519: OpenSSL generates the classical test PEM outside Go, retaining the non-test V3 AST sourceguard ban.

The Go client and original Fly Go server both enforce:
- TLS **1.3 only**, exact negotiated `X25519MLKEM768` hybrid KEM, unique custom ALPN `zephyr-v3-gh-fly-direct-mldsa/1`, no classical X25519 fallback, no TLS resumption. GH verifies the **pre-pinned self-signed x509 certificate and hostname**.
- A real local **TLS exporter** `EXPORTER-zephyr-v3-gh-fly-direct-mlkem768/1` from the exact live TLS connection. GH chooses a random original 256-bit nonce and generates an independent ephemeral **FIPS204 ML-DSA-65** private key on GH only, then signs an exact-source/run/attempt/network/nonce/exporter-scoped `PurposePrevote` ZPQ3.
- Fly parses and **verifies** the original GH signature against the negotiated exporter from its own original server TLS connection, refusing wrong source, replay context, forged vote, wrong purpose, TLS KEM or malformed bytes. It independently generates a NEW ML-DSA-65 private key locally on Fly, **never shipped through Cloudflare**, and signs a `PurposeWitness` ZPQ3 over that same exporter, nonce and exact previous PREVOTE signature.
- GH independently verifies the fresh original Fly ML-DSA witness and public key distinction. The only persisted GitHub artifact is a **PUBLIC success/failure flag report**: both original keys, actual negotiated hybrid TLS and two ML-DSA signatures bound to the same TLS channel; flags for `CloudflareDataRelayUsed`, `ExecutedBFTFinalityVerified`, `IndependentOperatorsVerified`, `GloballyNonrollbackableSignerCustody`, `MainnetAuthorized` remain **false**.

**Trust limits:** GH originally knows the disposable server TLS test private key because GH provisions it through the Cloudflare **control plane**. This confirms end-to-end TLS data routing, certificate pinning, ML-DSA peer signing and use of Fly original OS process, **NOT** independent security custody. TLS x509 signing remains classical. There are exactly **two temporary hosts across GitHub/Fly**, not four independent operators. Only one signed PREVOTE plus a `PurposeWitness` is exchanged, **NOT** an authentic executed blockchain block, 3/4 BFT PREVOTE QC, PRECOMMIT, nonrollbackable global journal or partition recovery. Zephyr mainnet remains **NO-GO**. V2 is devnet-only; future production is solely V3.

## Actual REST IPv4 rejection and provider-correct GraphQL replacement

Three authorized V3 direct research runs on **12 December 2026** proved
real Fly app creation HTTP201 but **did not create a Fly Machine**:

- [#49001849709](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49001849709) — IP assignment unverified;
- [#49003105878](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49003105878) — IP assignment unverified;
- [#49004072781](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49004072781) — REST IP assignment returned exact **Fly HTTP422**.

For **each** run, the isolated V3 D1 job was `CLEANED` with
`create_machine_http=NULL`, Fly app delete returned HTTP202 and
an independently checked provider GET returned HTTP404. No original
GH→Fly network exchange was proven. The original signed GH OIDC
broker, V3 private controller and original 0600 signer source gates
passed. Cloudflare was used strictly for Fly administration, not data relay.

Fly's official [Machines API documentation](https://fly.io/docs/mcp/deploy-with/machines-api/#create-ip-addresses-for-your-application)
specifies **GraphQL `allocateIpAddress`** for the public IP of
Machines REST-created apps. The dedicated V3-only broker now maps the
SAME strictly whitelisted internal IP request to one fixed GraphQL
mutation with `type:"v4"`, exact owned app ID, no arbitrary query,
and **only** the previously-bound Fly token. It accepts a response
only if GraphQL returned HTTP200, no errors and a verified public v4
assignment ID. It internally normalizes verified allocation to 201
(the GraphQL provider itself responds 200); errors/uncertainty refuse
Machine creation, keep the one-active lease and delete the app with
a separately proven provider HTTP404. No raw address, token,
GraphQL error text, TLS private key or provider response enters
GitHub or a Cloudflare public response. Existing CORTEX and the
original no-public-listener Fly research test are unaffected.

This modification remains source-only until actual Fly provider
allocation, original Go TCP/TLS/ML-DSA handshake, and app deletion
have ALL been independently confirmed. **MAINNET NO-GO.**

## 12 December 2026 — FlyV1 GraphQL credential-scheme correction

The first live attempt after #353, [GH Actions 49005575368](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49005575368), independently confirmed the original V3 GitHub OIDC controller/broker works, one ephemeral Fly app is created, **GraphQL IPv4 allocation remains unverified**, **no Fly VM** is created and the app is again deleted, with provider HTTP404. This is not a successful GH↔Fly socket or ML-DSA handshake.

The previous private Fly GraphQL implementation accidentally prefixed the *already formatted* existing `FlyV1 fm2_...` macaroon with `Bearer `, producing `Authorization: Bearer FlyV1 fm2_...`. According to Fly's [macaroon authentication specification](https://github.com/superfly/macaroon/blob/main/macaroon-thought.md), both GraphQL and Machines REST authenticate that token using `Authorization: FlyV1 fm2_...`. The new source fix passes the existing authorized token unchanged (identical to known-working Machines REST) with a source-only negative regression test explicitly refusing double-prefixing. **The secret remains only inside the private Postmaster Worker**, and the existing GraphQL mutation, exact app scope, no provider error leakage, non-duplicate allocation, 404 cleanup and all old Fly tests are unchanged.

This is a researched probable cause, **not an assertion that the next live Fly allocation or original hybrid TLS exchange has succeeded**. A new approved one-shot run on protected main must verify IP assignment, original Fly VM, direct GH↔Fly TCP TLS1.3/X25519MLKEM768/ML-DSA, and exact app cleanup.

## 12 December 2026 — fifth direct attempt and zero-leak Fly GraphQL diagnosis

After #354 source fix deployed as Postmaster Worker version **237**, the user
authorized one exact protected-main launch via [PR #355](https://github.com/the-code-learner/Zephyr-Chain/pull/355).
The resulting actual GitHub Actions workflow
[#49028163499](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49028163499)
passed its signed OIDC / Go1.27 TLS / ML-DSA source-preflight and
GitHub OIDC controller capability, but Fly **once again returned no
verifiable dedicated public IPv4 GraphQL allocation**; the controller
reported `ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN`,
`ip_provider_http_status=null`. Its source-owned Fly app was genuinely
created HTTP201 and deleted HTTP202; independently, Fly GET returned
HTTP404. The Zephyr-only D1 lease reports `CLEANED`,
`create_machine_http=NULL`, `machine_id=NULL`. This was a real but
**unsuccessful** provider-control experiment, **not** a GH↔Fly socket,
VM, PQ handshake or consensus vote.

Because Fly GraphQL can use **HTTP200 and an `errors` array**, a generic
null provider status is not enough to distinguish a changed GraphQL
schema, account permissions, dedicated IPv4 limit, billing/account
requirement, input validation or malformed response. The private
broker now inspects only the bounded GraphQL error object while **never
publishing original provider messages, account IDs, IPs, credentials,
certificate keys, arbitrary extensions or raw JSON**. It maps the
outcome to one of ten fixed, non-authorizing categories:
`GRAPHQL_SCHEMA_MISMATCH`,
`GRAPHQL_AUTHORIZATION_DENIED`,
`GRAPHQL_BILLING_OR_ACCOUNT`,
`GRAPHQL_IP_CAPACITY_OR_QUOTA`,
`GRAPHQL_VALIDATION_REJECTED`,
`GRAPHQL_PROVIDER_ERROR`,
`GRAPHQL_ALLOCATION_RESULT_UNVERIFIED`,
`GRAPHQL_BODY_INVALID`,
`GRAPHQL_REDIRECT_OR_HTTP`,
`GRAPHQL_NETWORK_UNAVAILABLE`.
All still **fail closed**. A fixed failure category and numeric HTTP
status, when available, are the only diagnostics relayed back to the
V3-only controller and GitHub source-run logs. Even an apparent GraphQL
HTTP200 error cannot authorize a Machine, extra Fly calls or app reuse;
the original exact-owned app cleanup must be independently verified
HTTP404. The source-only smoke remains unmodified and other CORTEX /
Postmaster Worker routes do not forward consensus messages.

Only a separately authorized follow-up run after the diagnostic is
reviewed and deployed could distinguish the real provider cause.
**MAINNET NO-GO.**

## Source and runtime gates

A pull request first requires V3 sourceguard, Go1.27 race tests, signed GitHub OIDC and exact Fly controller/broker tests, canonical gofmt and bash syntax. No Fly resource is touched by ordinary PRs or pushes. After merging to protected `main`, an explicitly authorized one-shot manual workflow can create the temporary public Fly Machine, run live GH↔Fly network and crypto proof, independently verify provider exit code zero, and remove exact Fly app, verifying provider HTTP 404. Any failed gate remains recorded as a NO-GO, not synthetic proof.

Reference: [Fly's public TCP service documentation](https://fly.io/docs/networking/services/) explicitly states that a service with no handlers forwards raw TCP unchanged and a Machines API app requires a separate public IP assignment. Fly's own L4 Anycast proxy is still in the path; this is **direct GH↔Fly application communication**, not direct IP-to-Machine networking, nor Cloudflare transport.

## 12 December 2026 — global-IP DNS admission and IPv6 egress evidence

The direct test dials `<owned-app>.fly.dev:443`, **not** a user-supplied
regional IP. Fly explains that **regional IP assignments are not included
in the `.fly.dev` DNS response**; the allocation must therefore prove a
**global dedicated** public IPv4 address. The broker now refuses a
regional or absent-region GraphQL result, despite valid IPv4 syntax and
HTTP 200, before ANY Machine is created. It also refuses shared IPv4:
Fly's shared IPv4 requires proxy-terminated HTTP/TLS on port 443, whereas
the original V3 Go peers negotiate raw TCP and their own TLS exporter.
The exact app must still be deleted with independent GET 404 on refusal.
Both `region: ""` and the global result label `"global"` are permitted;
**do not mistake the documented empty GraphQL region input for the
cause of the preceding provider error**.

Sources:
- https://community.fly.io/t/dns-resolution-failing-after-creating-dedicated-ip-addresses/24713
- https://community.fly.io/t/bug-minor-inaccurate-error-message-for-fly-ips-allocate-v4-shared-on-app-with-incompatible-services/10228
- https://fly.io/docs/machines/api/apps-resource/

The separate two-runner research workflow
[49031079830](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49031079830)
on `test/v3-gh-public-ipv6-egress-20261212` succeeded in collecting
the observations (ubuntu-24.04 and ubuntu-26.04), but both had
`ipv6_default_route=false`; direct no-proxy IPv6 HTTPS attempts
failed. A Fly v6-only destination therefore does NOT solve public
GH-hosted-runner connectivity under these observed conditions.

The latest opt-in Fly attempt
[49030625255](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49030625255)
returned **GraphQL HTTP 200 with application errors** classified
`GRAPHQL_PROVIDER_ERROR`. It created one isolated Fly app (HTTP 201),
**zero Machines**, and verified the app's deletion with independent
HTTP 404. The provider-side error remains unproven: do not infer a
billing, quota, credentials, mutation or regional cause from that
generic category. This change is solely preventive source hardening
with deterministic offline tests, not a Fly launch or successful
network proof; do not auto-dispatch a paid Fly attempt.

**Mainnet NO-GO; future single production protocol remains V3 only.
Cloudflare is Fly administration only, not a consensus transport, and
existing CORTEX routes, modules, credentials and resources are unchanged.**

## 12 December 2026 — consumed paid dispatcher retired and guarded

After the one-time authorized `#357` direct Fly diagnostic was actually
dispatched and ended fail-closed (no Machine; exact-app HTTP 404 cleanup),
`.github/workflows/v3-fly-direct-dispatch-once-20261212.yml` is removed
from the source tree. Its historical trigger was pinned to the unique
`#357` squash commit message and has already fired; retaining it
would add an unnecessary second path able to invoke the paid workflow.

A new source-only regression in `zephyr-v3-gh-fly-direct.test.mjs`,
executed by the protected V3 GH↔Fly source check, enforces that:

- no GitHub workflow contains a REST dispatch call to the V3 paid direct workflow;
- both dedicated Fly source-workflow jobs remain explicitly gated on
  protected-main `workflow_dispatch` **and** `launch_fly == true`;
- `launch_fly` defaults to false and Fly workflows serialize concurrent
  launches without cancellation.

The original dedicated `v3-gh-fly-direct.yml` and
`v3-fly-machine-source.yml` opt-in manual research entry points are
**retained**. No Fly resource was created by this source-only cleanup.
The previous public cost observation ($0.01 consumed against $5.00
reported in the last 30 days) does not by itself prove available Fly
IPv4 inventory or solve the GraphQL HTTP 200 application error.

**MAINNET NO-GO. CORTEX, Cloudflare and Fly deployment/credentials unchanged.**

## 12 December 2026 — read-only Fly GraphQL app visibility preflight (SOURCE ONLY)

The prior six Fly DIRECT trials each created an exact Zephyr app through
Machines REST (HTTP 201), but the immediately following GraphQL IPv4
mutation was not verified. The last #49030625255 returned HTTP 200
**with GraphQL application errors** generically mapped to
`GRAPHQL_PROVIDER_ERROR`. This alone does **NOT** identify a billing,
quota, credentials, API schema, propagation, or dedicated-address issue.

Fly's own GraphQL `flyctl` traffic uses a read-only
`query ($appName: String!) { appbasic:app(name: $appName) { name } }`
app lookup (see
https://community.fly.io/t/504-on-deploy-but-retry-works/27966).
Fly has also previously experienced app-not-found errors immediately
following new app creation (2026-08-09).
Neither historical event is proof of our current root cause.

To distinguish app visibility from IP mutation errors **before any
dedicated IPv4 request**, the V3-only private broker now uses a fixed
read-only `app(name:$name){name}` lookup with the original sole FlyV1
token. The name is derived only from the verified GH OIDC source/run/
nonce-bound app. Two read-only probes MAX, 250 ms apart, with a 1.8 s
per-probe limit; ONLY exact-name HTTP200/no-error success permits the
existing ONE fixed `allocateIpAddress` mutation. Missing app after
two probes, wrong app name, unavailable/invalid/error/redirect result
all fail closed before mutation/VM creation and must still delete
the exact source-owned app, independently confirming provider HTTP404.

The new allowlisted diagnostic `GRAPHQL_APP_VISIBILITY_UNVERIFIED`
does not contain provider messages, account IDs, IP addresses, tokens,
TLS private keys or arbitrary GraphQL bodies. Real broker+controller
mock tests prove zero IP mutations on missing/mismatched app, safe
handling of GraphQL authorization errors, and exactly ONE mutation
after a successful second read-only observation. This is diagnostic
and preventive research work only, **not** evidence that Fly allocation
has succeeded or that the app-visibility hypothesis is correct.

The same account's historical 30-day usage report is USD 0.01 against
USD 5.00 reported; low spend must not be interpreted as a capability
proof, paid plan guarantee or permission to bypass source/Fly cleanup.

The private Postmaster Worker must retain the single existing Fly
secret and all original CORTEX routes, modules, bindings and DO export.
Source merge alone is NOT a deployed broker update; the new preflight
requires separate staged Worker module verification before any real
test. No additional automatic paid Fly dispatcher is installed.

**V3 future-only; MAINNET NO-GO.**


## 13 December 2026 — Live Fly manual-dispatch fail-closed fence (ahead of 6PN Worker rollout)

The **currently deployed** isolated Zephyr controller v14 and shared
Postmaster/CORTEX broker v242 have not yet been replaced by the guarded
6PN contract from draft PRs #366, #367 and #368. The legacy Fly create
path may join the personal organization's **default** private 6PN.
Consequently, a user selecting `launch_fly=true` is **not** by itself
sufficient authorization to run an experiment on that version.

Both protected-main manual workflows (`v3-fly-machine-source.yml` and
`v3-gh-fly-direct.yml`) and their original GitHub OIDC controller
scripts now require the exact boolean
`fly_6pn_source_contract_v1_ready===true` in the
`backend-capability` result **before any app-create, paid IPv4 or
Machine step**. Missing, null, false or unrecognized values fail
closed. In addition, the direct workflow independently rechecks the
capability JSON between its OIDC preflight and its first paid action.

The older live controller does **not** report this capability and thus
cannot pass the new guarded workflows. This is a deliberately
non-bypassable preproduction guard, not evidence that private 6PN or
WireGuard works. The flag must **never** be added based only on budget,
source CI, token existence, or user selection. Future rollout must
provide it only after the actual Postmaster broker independently
advertises its immutable original-run isolated 6PN allowlist and the
isolated controller validates that same response. The live provider
read-back of exact saved network and independent cleanup (draft #368)
must still guard every actual run, and the original shared Worker
sources and all CORTEX bindings must be preserved.

All source-only CI and non-Fly GitHub test jobs remain enabled.
This fence makes no secret available on GitHub, causes no new Cloudflare
deploy, creates no Fly resource and does not change current mainnet
NO-GO.

The GH source and direct workflows also distinguish **preflight refusal**
from an **attempted Fly start**: a missing/false 6PN source-contract flag
prevents the start step and skips cleanup (no app was ever created); a
start that ran and then failed must still trigger bounded exact-app
delete/HTTP404 reconciliation. This prevents a false incident and
unnecessary Fly cleanup requests on an intentionally blocked run, while
preserving fail-closed cleanup after any ambiguous provider mutation.

## 13 December 2026: alternate actual two-provider transport — FREE Fly shared IPv4 with nested TLS

**This section supersedes the older dedicated-IPv4 raw passthrough attempt for
the opt-in `v3-gh-fly-direct.yml` workflow.** Dedicated IPv4 GraphQL
allocation never produced an externally verified GH-Fly application session.
The original GH→Fly *source smoke* on
[run 49128754776](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49128754776)
did launch original Go1.27.4 source on a real Fly VM, verify exit 0 and
provider HTTP404 cleanup, but did not carry signed bytes across the WAN.
The direct data-plane remains a separate release gate.

Fly officially documents
[shared IPv4 via GraphQL `type: shared_v4`](https://fly.io/docs/machines/api/)
with exact response `allocateIpAddress { app { sharedIpAddress } }`,
and a [TLS service handler for shared IPv4](https://fly.io/docs/networking/services/).
This path intentionally uses a **Fly Proxy outer TLS-terminating hop**;
a bare one-layer Fly edge TLS connection is NOT end-to-end authentication
of a Zephyr validator. Therefore the original GH peer immediately
starts a **SECOND, independent TLS 1.3 handshake INSIDE the already
encrypted outer Fly Proxy connection**. It strictly pins its own
GH-generated short-lived Ed25519 research-only x509 test certificate
for the original Fly Go process, ALPN and TLS 1.3
`X25519MLKEM768` only. Both real Go processes exchange FIPS 204
ML-DSA-65 PREVOTE/WITNESS over this inner session with the original
source SHA/run/attempt, fresh nonce, *inner TLS exporter*, and distinct
signing purposes. Outer Fly TLS must also be TLS1.3
`X25519MLKEM768` and independently validate the
`<original-zephyr-app>.fly.dev` public CA chain and hostname. It is
not the application's signing identity.

Fly Proxy does not parse the inner TLS data: the immutable and only
`services` port is 443 with `handlers: ['tls']`, private app port
8080 receives opaque **inner** encrypted records. Broker sends one
fixed, source-scoped `shared_v4` GraphQL request only, after verified
whole-personal-org 6PN membership and before creating one Fly Machine.
A provider failure, unexpected `ipAddress` dedicated-v4 payload, raw
GraphQL errors or invalid non-public `sharedIpAddress` must block
VM creation and cause verified Fly app removal. No generic GraphQL,
unrelated CORTEX app, foreign network, token or dedicated public address
is exposed. All admin calls still use GitHub OIDC→isolated V3
Cloudflare→unchanged single-secret private broker. Cloudflare does NOT
relay signed application data.

The CI report must distinguish **FlyProxyOuterTLSUsed=true**,
**FlySharedIPv4Used=true**, **OuterTLS13HybridWebPKIVerified=true**,
**InnerEndToEndHybridTLSVerified=true**,
**RealCrossProviderApplicationExchange=true** and
**DirectGHFlyTCP=false**: there is a real two-provider app exchange
when all these pass, but **NOT direct raw TCP, a WireGuard tunnel,
PQ public WebPKI, persistent validator custody, independent operators
or executable multi-host BFT finality**. Source-only one height
PREVOTE/WITNESS is not a PRECOMMIT QC. Mainnet remains NO-GO.

This is a provider-agnostic **two-layer authenticated transport
experiment**: production V3 nodes/wallets MUST NOT depend on Fly,
Cloudflare, the lab x509 pin or shared IPv4. The eventual native
6PN WireGuard alternative remains an independent research gate.

## Verified protected-main GH↔Fly original-process LIVE proof — 13 December 2026

**SUCCESS — source-verified genuine two-provider application data, not a local
simulation.** Reviewed PR [#390](https://github.com/the-code-learner/Zephyr-Chain/pull/390)
passed **13/13** PR workflow checks and merged as protected-main SHA
`24ca34bdde3d977213a91eee4d64743a3d84ebbe`.
Real manual-dispatched [GitHub Actions run 49132307106](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49132307106)
had two successful jobs including original two-provider application job
`151138433848`. Its source-only, **public nonsecret** proof artifact
`v3-gh-fly-direct-hybrid-fips204-proof` has GitHub Actions artifact ID
**16684215789** (workflow uploads for seven days).

Original GitHub-hosted Linux Go 1.27.4 process connected to original
independently provider-executed Fly Machine through Fly's FREE
`shared_v4` (provider Fly Proxy terminates an OUTER public WebPKI
TLS1.3/X25519MLKEM768 channel, not a raw TCP passthrough).
The GH client then negotiated a **second** strictly pinned
end-to-end TLS1.3/X25519MLKEM768 session with the original Fly Go
process. Fly verified real original GH FIPS204 ML-DSA-65
PREVOTE bound to source SHA, run/attempt, fresh nonce and **INNER
TLS exporter**. Fly generated a genuinely independent ephemeral
ML-DSA-65 key and signed purpose-isolated WITNESS incorporating
the original GH signed PREVOTE. The original GH process verified the
second signature and same inner exporter. GitHub accepted live report:
`DirectGHFlyTCP=false` (explicit Fly Proxy),
`FlyProxyOuterTLSUsed=true`,
`FlySharedIPv4Used=true`,
`OuterTLS13HybridWebPKIVerified=true`,
`InnerEndToEndHybridTLSVerified=true`,
`RealCrossProviderApplicationExchange=true`,
`OriginalGHMLDSAPrevoteVerifiedByFly=true`,
`OriginalFlyMLDSAWitnessVerifiedByGH=true`,
`TLSSessionExporterBound=true`,
`FlyGeneratedIndependentEphemeralKey=true`,
`CloudflareDataRelayUsed=false`,
`MainnetAuthorized=false`,
`ExecutedBFTFinalityVerified=false` and
`IndependentOperatorsVerified=false`.
Runner log explicitly says **PASS: REAL GH-to-Fly two-provider application
TCP over Fly shared IPv4 OUTER hybrid TLS and separate INNER pinned
end-to-end TLS1.3/X25519MLKEM768**.

The original short-lived Fly VM is independently verified via Fly API:
app HTTP **201**, Machine HTTP **200**, VM `stopped` exit code
**0**, owned app removed and provider GET HTTP **404**. Dedicated Zephyr
Cloudflare D1 verified **16 total jobs, all `CLEANED` with 16/16
HTTP404**, no WireGuard peer lease ever created. Fly shared IPv4 was
removed with the original app. No token copied to GitHub. Cloudflare
Worker deployment changed *only* two already-owned Zephyr .mjs parts
inside shared Postmaster Worker, leaving other 27 module bodies byte
identical, all 23 bindings, CORTEX routes, DurableObject and secrets
preserved. Isolated Zephyr Worker got the corresponding controller
revision and retained its two bindings.

The temporary protected-main one-shot dispatcher
`v3-fly-nested-proxy-live-once.yml` has now been retired in the
follow-up source cleanup. Re-running paid Fly experiments requires an
explicitly approved `workflow_dispatch` with `launch_fly:true`, so
normal push or PR cannot accidentally launch a paid VM.

**Residual P0 mainnet gates:** NO original GH↔Fly WireGuard 6PN
handshake or peer revocation was performed; this was Fly Proxy +
end-to-end nested TLS. The research-only short-lived Ed25519
x509 test pin is **not** PQ public WebPKI. Software-generated one-off
ML-DSA PREVOTE/WITNESS are **not** a multi-height executed
PRECOMMIT/QC BFT consensus, independent validator operators,
persistent remotely nonrollbackable signer custody or public
trusted H0 genesis. No wallet PQ production proof; no mainnet GO.
Future protocol remains only V3; Fly is an interchangeable lab host,
not required for nodes or wallets.


## 14 December 2026 — explicit operator policy: Fly API credentials NEVER in GitHub

Architecture decision: retain the existing **credentialless GitHub OIDC →
dedicated Zephyr Cloudflare Worker → narrowly allowlisted private Fly
broker/API** for infrastructure provisioning, status and cleanup. Fly
API credentials remain exclusively in the Cloudflare-side broker. Never
copy them to GitHub Actions `secrets` or `vars`, workflow inputs,
repository files, artifacts, runner environment or logs. **GitHub's
short-lived OIDC JWT is an identity proof for the administrative Worker,
not a Fly API access token**. Do not copy Cloudflare API tokens either.

Only the administration/provisioning path passes through Cloudflare;
once started, original GH and Fly Go V3 peers establish their own
end-to-end application channel and verify ML-DSA-65 identities. **No
Cloudflare Worker in consensus, signed transfers, wallets, or BFT quorum.**
Actual Fly organization/app mutating privileges must remain scoped and
the private broker must continue rejecting foreign apps/CORTEX resources.

The REQUIRED `CI / Go checks` source-security audit now calls
`github_fly_credential_policy` across tracked GitHub workflows and
the four V3 GH Fly control scripts. It rejects Fly secret-variable
bindings, Fly-named `secrets` or `vars` expressions, recognized Fly
API bearer literals, **any GitHub secrets reference** from V3 Fly
workflows, and direct Fly CLI/API bypass of the Cloudflare broker from
V3 Fly workflows/scripts. It deliberately allows GitHub-issued OIDC
tokens and the Cloudflare Worker URL. Adversarial regression tests
inject forbidden assignments/secret references/direct Fly calls and
must fail closed.

This is a **static checkout policy**, NOT proof about GitHub account
secret settings, historical commits, or Cloudflare's deployed
configuration. No live Cloudflare resources, Fly credentials or tokens
are read by the test. The paid Fly launch is still manual
`workflow_dispatch` with `launch_fly:true`, source SHA/run-bound,
single-active, bounded-duration and independently cleaned up.
Existing signed OIDC/source-only two-layer GH↔Fly proof can be
reused without requiring a new permanently running verifier service.

The new H2 dual-run signed operator permit, dedicated D1 claim schema
and real Go ML-DSA-65 D1 receipt are still **source-only**: physical
H2 remains disabled until independent operator authority and
authenticated cross-boundary authorization can actually be proven.
No V2 production activation or MAINNET GO.
