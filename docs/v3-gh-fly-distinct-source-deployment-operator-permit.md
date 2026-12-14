# Zephyr V3 — authenticating TWO GitHub runs before physical GH↔Fly H1→H2 (research only)

**2026-12-14 | #298 #327 #290 #292 #42 | MAINNET NO-GO**

## The actual issue

The existing six-original-GitHub-VM source-only H1→H2 packet is authenticated
for the exact original *source run A* (SHA, run ID and attempt) and four
original GH validator ML-DSA-65 public keys. Independent operator review and
signature happen **after A has completed**. A later *deployment run B* must
create a different GitHub-hosted transport requester key and OIDC run claim
before asking for Fly admission. B is therefore **not A**.

Simply copying A's approval into B's source-run TLS scope, quietly changing
`-mode=serve` to `serve-executed-h2`, or adopting the public packet's own
GH requester hash as a trusted pin is fundamentally incorrect. It would
confuse historical consensus provenance and present physical transport
identity and could incorrectly suggest independently operated genesis.

## New source-only dual-scope verifier

`v3/pq-go127/cmd/zephyr-v3-gh-fly-direct/operator_h2_two_scope.go`
introduces `verifyTwoScopeH2ResearchGate`: a strict, reusable **Go 1.27**
cryptographic admission prerequisite. It does NOT provision Fly, authorize
mainnet, allocate public IPs, change the private Cloudflare broker or accept
network-delivered trust anchors.

Trusted caller-provided, independently authenticated values include:

1. **A**: immutable reviewed Git commit SHA, original run ID/attempt and
   separately pinned original GH transport requester public key SHA-256.
2. **Operator**: ML-DSA-65 public-key SHA-256 independently enrolled at the
   receiver/provider, *not copied from either public signed envelope*.
3. **B**: exact intended main-branch deployment OIDC SHA, new run ID/attempt
   and separately pinned new GH transport public key SHA-256, provisioned
   before any Fly listener launches.
4. **Time**: receiver's current clock; a signed permit is valid for at most
   20 minutes, with a 30-second early-clock tolerance. Expired permits and
   zero clocks fail closed.

A source operator envelope and **complete original public six-VM H1→H2
packet** are UNTRUSTED inputs. The gate first verifies the original source
operator's FIPS 204 signature under the separately pinned authority,
reexecutes the H1 signed wallet transfer and H2 zero-body lineage against
independently approved H0/H1/H2 hashes, and authenticates all four original
validator boots, both proposers, >2/3 original PREVOTE/PRECOMMIT QCs and
polka witnesses. The new deployment key must be distinct from both the
source requester and every original validator.

Only after that succeeds does it verify a **second** operator-signed
`PurposeWitness` on a domain-separated digest of:

- the **exact same immutable source SHA** shared by A and B (changing the
  reviewed binary is NOT an implicit source-upgrade permission),
- the distinct original A run/attempt and deployment B run/attempt,
- SHA-256 of the entire original *signed operator H0/H1/H2 envelope*,
- SHA-256 of the **entire exact canonical public six-VM H1→H2 packet**,
- the independently pinned ML-DSA operator public-key fingerprint,
- B's *separately provided* GH transport requester fingerprint,
- the strict signed validity interval.

The second witness must be signed by the **same independently pinned
operator public key** as the first source H0/H1/H2 approval, with the
exact **B** hybrid GH↔Fly transport witness network (not A's consensus
network). It must never be accepted from a GH artifact alone, even if the
signature is valid: the operator identity is anchored OUTSIDE the packet.

## Operational order — explicit next steps, not completed live tests

1. Original source run **A** executes its six-VM original-key H1→H2 evidence.
   A separate operator reviews the H0/H1/H2 genesis provenance and full
   original evidence before signing. See
   [independent operator ceremony](v3-gh-fly-independent-operator-h2-approval.md).
2. Operator-produced source approval must be separately authenticated
   and its public key fingerprint independently provisioned as a Fly-side
   trust anchor. The source packet remains an untrusted evidence object.
3. A separate main-branch GH workflow **B** obtains its OIDC identity and
   a new GH local-only ML-DSA transport key, **before** its Fly deployment.
   The original source SHA must match B's exact checkout SHA.
4. Operator independently approves B's OIDC run, attempt and requester
   public key, and issues a second **short-lived signed B-specific permit**
   bound to the exact original source approval + packet hashes. The operator
   key must never be made available to GH, Fly or Cloudflare.
5. The Fly control plane must atomically consume the single signed permit
   with a per-run nonrollbackable **one-time claim/CAS**, check exact
   GitHub-issued OIDC claims, and separately pin A/B/operator identity
   before launching one ephemeral Zephyr-only `serve-executed-h2` Machine.
   None of this provider-side deployment wiring is implemented by this PR.
6. Only then can physical GH↔Fly H1/H2 application TLS + exporter-bound
   bilateral ML-DSA be tested. Rollback, 2/4 partitions, custody and
   independent WAN BFT remain separate mainnet blockers.

**Intentional limit:** the new source-only verifier accepts a replay of
the same correct signed permit *within its time interval* because pure
cryptographic verification is stateless. It is **NOT sufficient** for paid
VM creation. An independent provider-side durable, unique one-shot claim,
fresh OIDC verifier and expiry enforcement are required before wiring a
start endpoint. Never represent a source-only success as physical BFT or
mainnet consensus.

## Reproducible unit tests

```bash
cd v3/pq-go127
GOTOOLCHAIN=local go test -race -count=2 \
  ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyTwoScope' -timeout=5m
```

The test constructs REAL FIPS 204 signatures using disposable Go 1.27
synthetic keys, a real signed H1 wallet execution, signed H1/H2 QCs
and a distinct second GH deployment run, and proves acceptance or rejection
for key substitutions, wrong runs/attempts, changed source SHA, tainted
enrollment, source packet/signature mutations, bad JSON, invalid permit
signatures and expired/oversized signed permits. These synthetic unit-test
operator keys are **not** real independently controlled production actors.

This PR deliberately does not add a Cloudflare D1 write, Fly Machine,
new production secret, CORTEX route, additional live chain or public
HTTPS trust assertion. Zephyr still requires a single V3 cutover after
all actual independent consensus/governance/custody/PQ-WebPKI gates pass.

## 14 December 2026 hardening — provider cryptographic preflight, still NO launch

The source-only Go provider boundary `parseProviderTwoScopeH2Admission` in
`operator_h2_two_scope_provider.go` now accepts three bounded, strictly
base64-encoded **public** documents: the independent source-run A
operator-signed enrollment, the complete original H1/H2 signed six-GH-VM
packet and the separate B-deployment operator-signed permit. It checks
canonical outer encoding, rejects oversized/trailing/ambiguous/unknown
JSON and calls the same full FIPS204, wallet-state and dual-run verifier
used by the offline operator signer. Its **trusted parameters** must
come from separately authenticated GH OIDC source/deployment identities,
two independent GH transport requester key pins and an out-of-band
operator ML-DSA public-key fingerprint; public packet contents cannot
establish or replace those authorities.

To prevent a misleading physical trial, `-mode=serve-executed-h2` now
**refuses unconditionally** at the process CLI. The older source-run-only
enrollment mode could not enforce a distinct later B-run OIDC identity or
atomic permit consumption. Existing local cryptographic/TLS test helpers
remain available, but cannot be mistaken for an authorized listener.
The historical source-only `-mode=serve` remains limited to its own
H1 research path; it does not upgrade to H2.

The new provider verifier is deliberately **read-only and stateless**.
Two calls with the same genuine signed public permit both verify, which
is an explicit test of the **remaining blocker**, not proof of
replay safety. Before the listener can be re-enabled or any Fly
API write added: check exact signed B-run OIDC at provider boundary,
independently maintain trust pins, atomically consume the canonical
permit digest exactly once in the **dedicated Zephyr D1**, and carry
separate A-consensus and B-transport identities through the actual
inner hybrid TLS runtime. The current Cloudflare Worker and shared broker
remain untouched and still cannot launch executed H2.

```bash
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^(TestV3GHFlyTwoScope|TestV3GHFlyProvider)' -timeout=5m
```

This does not provision operator trust, prove an independent genesis, run
physical GH↔Fly BFT, ensure nonrollbackable global signing custody or
resolve production PQ WebPKI. `#298`/`#327`/`#290`/`#42` remain NO-GO.

## 14 December 2026 — isolated D1 one-use claim SQL (NOT DEPLOYED)

`ci/cloudflare/zephyr-v3-h2-deployment-permit-claims.sql` now
specifies the prospective **separate Zephyr-only** D1 claim table:
one permanently unique public canonical permit SHA-256, one independently
pinned source A SHA/run/attempt plus requester digest, and one later
deployment B SHA/run/attempt/requester digest, authenticated operator
fingerprint, exact source enrollment/packet digests and approval
lifetime. Unique B-run identity prevents obtaining a second signed
permit for the same deployment runner session. Normal SQL UPDATE/DELETE
are refused by dedicated triggers. Column CHECKs reject malformed hashes,
missing/leading-zero run identities, reused GH requester/operator
identities, cross-code SHA, same source/deployment run, expired/future
claims and approval lifetimes exceeding 20 minutes.

A future **trusted provider-administration** integration may run ONE
single SQL `INSERT ... ON CONFLICT DO NOTHING` after authenticating
the exact GitHub B-run OIDC identity, separately pinned operator public
key and the full FIPS204 Go verifier's B signed deployment permit.
It MUST accept exactly `meta.changes===1` from the D1 write as
exclusive first use, reject `changes===0`, error, timeout or unknown
outcome as NO-GO, and never retry a Fly API create for an ambiguous
claim. The canonical permit digest must be computed from the actual
verified public permit bytes, not a requester-declared digest. The
controller cannot trust a caller-provided `cryptography_verified`
boolean or hash; the cross-process attestation and GH B OIDC policy
are still **unimplemented P0 blockers**. A claim is not permission
to start a Machine; all provider-specific safe runtime gates remain.

This SQL file is **source-only**: it has not been applied to any live
Cloudflare D1, and no new Worker HTTP route, Fly IP/Machine or database
binding was added. Never apply the schema to shared
Postmaster/CORTEX/JOBS_DB. It belongs solely to the isolated Zephyr
`FLY_V3_DB` after separate review. Database restoration by a
privileged account can roll back any such record despite the immutable
SQL triggers: external antirollback governance and signer custody are
still unresolved. A successfully consumed B permit stays consumed
even if Fly launch subsequently fails; cleanup must be proven and a
**new independently reviewed B-run** is needed for another launch.

Offline contract tests run actual SQLite in file-backed WAL mode,
including 8 independent racing connections, replay after reopening,
different second permit to same B-run, invalid trust/expiry/hash
fields, and forbidden update/delete. It is not a D1 network
integration test and does not prove remote CAS durability:

```bash
python3 -m unittest -v ci/cloudflare/test_zephyr_v3_h2_permit_claims.py
```

Actual cross-provider GH↔Fly executed H1/H2, independently controlled
genesis/custody and production PQ WebPKI are **still NO-GO**.

## 14 December 2026 — signed GitHub B OIDC → one-shot D1 admission composition (NOT ROUTED)

`ci/cloudflare/zephyr-v3-h2-oidc-claim-source.mjs` composes the
repository's existing actual **RS256 GitHub-issued OIDC JWT verification**
with the previously reviewed one-shot Zephyr-only D1 `INSERT` contract.
This is isolated, source-only research code, **NOT imported by the
Cloudflare Worker's public `handle`, NOT deployed, NOT a Fly launch
authorization**.

The order is fail-closed:

1. Verify the actual signature using the existing JWKS-backed OIDC
   verifier with fixed audience, main branch, exact Zephyr repo/IDs,
   `workflow_dispatch` and **the direct GH↔Fly deployment workflow**
   identity (not arbitrary GH workflows). Reject source A equal to B.
2. Use **separately preconfigured, non-public source A run identity and
   operator key fingerprint**. Reject caller-supplied operator key
   pinning or replacement of the A source run.
3. Require a *trusted provider-owned Go 1.27 ML-DSA verifier* that
   authenticates the exact A H0/H1/H2 independent operator enrollment,
   original four ML-DSA validator boots, genuine signed wallet transfer,
   both three-of-four PREVOTE/PRECOMMIT QCs, H2 zero-body lineage,
   exact B requester's key, same reviewed code SHA and signed second
   short-lived deployment B permit. The injected callback in the
   source-only tests is a MOCK; it is **NOT an implementation of the
   trusted cross-process Go verifier**.
4. Cross-check the Go verification receipt against A's independently
   configured keys, **B's actual verified OIDC claims** (SHA/run/attempt),
   expiry, distinct requesters, operator key and strict SHA-256 digests.
   A public `verified:true` value, peer claim or supplied B identity
   does not authorize anything.
5. Issue exactly ONE parameterized D1
   `INSERT ... ON CONFLICT DO NOTHING`; accept only `meta.changes===1`
   as a *recorded, consumed claim*, not a Machine permission. A duplicate,
   error, unknown return or ambiguous D1 receipt is NO-GO, with no
   automatic retry, SELECT override or Fly call.

The public controller continues to return **404** for `h2-claim`.
No source-only callback can activate `serve-executed-h2`, which
remains unconditionally disabled. The SQL schema has not been installed
into any D1. No credential, CORTEX app, shared Postmaster broker or
operator private key is exposed or modified.

The real RSA-signed synthetic JWT tests exercise the **actual**
existing GitHub OIDC verifier and reject a foreign workflow,
unauthorized event/repository, changed SHA/run, invalid JWT, absent or
forged public evidence, ambiguous Go receipt, expired permit, duplicate
claim, D1 failure and unintended public route. An eight-way Node
concurrency test complements the prior eight-file-connection SQLite
test, but **neither is a live D1 race test**.

```bash
node --test ci/cloudflare/zephyr-v3-h2-oidc-claim-source.test.mjs
python3 -m unittest -v ci/cloudflare/test_zephyr_v3_h2_permit_claims.py
```

**Critical next blockers:** independently operated provider verifier
with authenticated return channel, real externally enrolled operator
trust, verified B-run requester identity and a feasible same-run
operator-approval lifecycle, D1 deployment/remote concurrency test,
actual physical A-consensus/B-transport split and rollback/fault
recovery. GitHub RSA OIDC is an administrative control-plane token,
not a PQ X.509 transport/production-chain security proof.
**Mainnet remains NO-GO.**


## 14 December 2026 — provider-owned time, OIDC expiration and post-Go CAS fence (NOT ROUTED)

Source-only H2 admission previously accepted `nowUnix` as a
`claimOnce` request parameter. A future endpoint wrapping that
function could accidentally pass attacker-controlled time into both
GitHub RS256 OIDC authentication and one-use D1 receipt validation,
making replay of expired JWTs or operator permits possible.

The isolated `createResearchOnlyH2ClaimGate` now reads the time
**only** from a provider-owned `trustedClockUnix` factory parameter
(defaulting to the Worker process clock). The public request accepts
exactly `authorization` and `publicEvidence`; any third key,
including `nowUnix`, is rejected **before** JWKS, Go verification or
D1. Tests may inject a fake clock at construction, not via a request.

The real GitHub RS256 OIDC verifier now retains `expiresAtUnix` from
the **verified signed JWT**, alongside SHA/run/attempt, in its private
identity object; no claim was added to the JWT itself and existing
public Worker endpoints are unchanged. The H2 gate checks provider
time before OIDC, after JWKS authentication, and again after the Go
FIPS204 verification returns. It denies a missing/invalid or
backward-moving clock, a JWT expired during any intermediate step,
more than 90 seconds of total admission work, and a permit expired
while Go was running. Exactly one SQL INSERT can occur only after
the final clock/JWT/permit/identity checks; `claimed_unix` uses that
last trusted time sample, **not** a caller-provided value. All
responses continue to include `fly_launch_authorized:false` and
`mainnet_authorized:false`.

Adversarial Node tests use genuine RSA-signed synthetic GitHub JWTs
to exercise requester time spoofing, expired token replay, clock
rollback and unknown provider clock, expiry while awaiting JWKS,
time changes during the Go mock, elapsed-work threshold, and an
operator permit expiring after cryptographic verification started.
No test deploys Cloudflare D1 or Fly, starts the disabled H2 server
mode, or replaces the actual Go ML-DSA-65 verification requirements.

**Mainnet remains NO-GO.** This prevents a future time-control
bypass, but it does not provide an independently operated signer,
a trusted Go↔controller interprocess channel, the H2 deployed D1
table, or multi-provider executed H1→H2 BFT finality. Cloudflare
continues to be administrative only; GitHub Actions holds no Fly
API credentials and the actual V3 peer data plane is separate.


## 14 December 2026 — real D1 conflict-resolution regression and fix

The isolated laboratory test on a new disposable Cloudflare D1 database
reproduced a flaw in the previous SOURCE-ONLY claim schema: an eight-way
identical insert race had exactly one winner, normal UPDATE and DELETE
were denied, and a fresh permit for the same deployment scope was
ignored. Nevertheless, `INSERT OR REPLACE` on that scope returned
`meta.changes=1` and replaced both the permit digest and requester digest.
SQLite's implicit conflict delete cannot be assumed to invoke DELETE
triggers when recursive triggers are disabled. This was an actual D1
API observation, not an inference from the local SQLite tests.

The corrected schema at commit
`c128b0e39e15eae1b66a2209c399b2860aa60c74` adds a BEFORE INSERT
collision trigger with RAISE(IGNORE), covering both permit digest and
exact deployment SHA/run/attempt. It preserves the ordinary gate's
atomic one-shot changes=0 acknowledgement. The mandatory Python tests
exercise both recursive trigger settings, REPLACE alias, UPSERT,
conflicts against two different stored rows, and distinct permits racing
for one deployment scope. Both PR and main-push path filters include the
schema and tests.

A second **real D1 laboratory probe**, using the exact corrected source,
returned:

| Check | Observed result |
| --- | --- |
| Apply complete source schema | 5 statements succeeded |
| 8 concurrent identical INSERTs | 1 change=1; 7 change=0 |
| New permit, occupied deployment scope | change=0 |
| UPDATE and DELETE | both denied |
| INSERT OR REPLACE, same run or same permit | both change=0 |
| REPLACE alias and UPSERT | both change=0 |
| 8 distinct permits racing with REPLACE for a new scope | 1 change=1; 7 change=0 |
| Read back stored rows | original row unchanged; exactly one new winner |

All three temporary databases used in this investigation were deleted;
their absence was verified through D1 inventory. An initial probe's
final GET after deletion returned the expected 404 but caused its
query report to be lost; the subsequent reproduction and corrected
probe completed with recorded results. The production Zephyr database,
controller, and shared services were not changed. The D1 probe used
synthetic laboratory rows through the administrative API, not actual
GitHub B OIDC, a live H2 gate, or independently enrolled authority keys.
This establishes real provider SQL behavior for the tested contract,
**not protection against privileged schema edits, D1 restore/time travel,
or global antirollback**. No Fly resource was created and no Fly token
was provided to GitHub. Independent custody, live authorization and
physical WAN execution remain open; MAINNET NO-GO.
