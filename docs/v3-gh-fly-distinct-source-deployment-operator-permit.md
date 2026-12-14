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

## 14 December 2026 — Go-authenticated public D1 claim RECEIPT (source only)

`operator_h2_verified_d1_receipt.go` adds
`verifyProviderH2AndBuildD1ClaimReceipt`, which constructs a public,
strictly shaped 14-field claim-record value **only after** the existing
actual Go 1.27 FIPS204 `parseProviderTwoScopeH2Admission` has
authenticated all original A-scope H0/H1/H2 state roots, signed wallet
execution, >2/3 original PREVOTE/PRECOMMIT QCs and separately pinned
operator signature, plus the later B-run ML-DSA `PurposeWitness`.
It rechecks the exact signed public operator envelope and canonical
deployment permit hash, uses separately pinned A and B requester keys
and emits the valid-from/until dates from the **signed** permit.

The returned JSON field names match the read-only source
`zephyr-v3-h2-oidc-claim-source.mjs` D1 claim contract, which separately
checks actual GitHub-issued B OIDC claims. Unit tests use **real
synthetic FIPS 204** signatures, not a peer-declared `verified:true`,
and deny foreign B runs, altered original proof, bad authority or stale
permit before a receipt can be constructed.

**Critical trust boundary:** A Go-verified JSON record is still
**forgeable if copied over an unauthenticated process/HTTP boundary**.
No new CLI, socket, Cloudflare route, Fly invocation, D1 mutation,
private key or production trust authority has been added. Before
any real deployment an independent provider-side Go verifier must
securely deliver the *authenticated* result to the JWT-verifying
Cloudflare controller; an arbitrary JS callback or HTTP-supplied record
does NOT substitute for this. D1 has not been migrated and
`serve-executed-h2` remains disabled. **Mainnet NO-GO.**
