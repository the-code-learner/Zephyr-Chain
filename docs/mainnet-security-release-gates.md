# Zephyr Chain — Mainnet security and release gates

**Status: PUBLIC MAINNET NOT APPROVED.** This document is a proof and
engineering acceptance plan, not a claim that the goals below are complete.
A successful PR build or a one-host devnet does not constitute a secure
decentralized production network.

## Non-negotiable invariants

### P0 provider independence (15 December 2026)

No compulsory D1, Cloudflare Worker, GitHub/OIDC, Fly.io or centralized
remote wallet/verifier service in production consensus, validator signing,
ledger, wallet/Citizen, peer admission or transport. Administrative
deployment claims and remote CAS probes are lab-only; their identities
are not protocol authorities. Independently controlled recovery and
antirollback state, authenticated genesis/finality, provider-independent
node operation and independent multi-host testing are still mandatory.
See [provider-independence gate](v3-provider-independence.md). The portable
offline CI gate is not proof of production readiness. **NO-GO.**

### Source-only Byzantine equivocation evidence — does NOT satisfy P0 (11 December 2026)

Pending [PR #328](https://github.com/the-code-learner/Zephyr-Chain/pull/328)
adds strict `ZEV3` canonical ML-DSA65 cryptographic evidence of the same
pinned validator key signing **two different target digests** in an exact
consensus signing slot. Independent roster/network/epoch/height/round/phase
pins are required; key self-admission, wrong purpose, stale rounds, equal
targets, forged or classical-size signatures and malformed wire fail.
A real-signature 4-key hostile test exhibits the mandatory overlap of
**two** equivocating keys in two conflicting 3/4 PRECOMMIT certificates.
This is source-only adversarial evidence, **NOT** a legitimate BFT double
finalization test, slashable offense adjudication, live operator observer,
protected key custody, independent physical devnet, authenticated public
genesis or release GO. All #290/#327/#298/#284/#292/#302/#42 release
requirements remain OPEN. See
[explicit ZEV3 boundaries](v3-pq-equivocation-evidence-boundary.md).

## P0 exclusively active V3: V2 is decommissioned, not parallel

Future Zephyr public production has **exactly one active protocol: V3**. V2
P-256 node, wallet, consensus and old lab work remain **nonproduction only**
until shut down or archived. Do not start a second V2 mainnet, enable
concurrent V2/V3 block production/minting, reuse classical V2 signatures,
automatically import unverified legacy state or negotiate a V2 fallback.
Before V3 activation, independently verify ONE-WAY genesis/state semantics,
STOP+REVOKE all V2 signers/state mutations and demonstrate no dual-active
operator network. This is an explicit P0 release blocker [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302);
not a claim that the cutover has happened. **NO-GO.**


**Experimental dual-ML-DSA TLS exporter channel binding (11 December 2026):**
A source-only `ZPH3/ZPA3` research adapter signs a digest of BOTH
independently verified ML-DSA-65 signed peer challenge/answer messages
and the 32-byte LOCAL TLS exporter obtained from the negotiated
TLS1.3 `X25519MLKEM768` connection, using **distinct requester and
responder FIPS204 signing contexts**. Signature verification pins
network/epoch/roster and the EXACT expected peer key and demands BOTH
roles. A true localhost hybrid TLS handshake yields identical local
exporters for both signatures; a mismatched hypothetical connection
exporter, reflected role or tampered message fails. The exporter
SECRET is never serialized into the application proof.

**Strict boundaries:** The supplied exporter must originate from the
exact separately validated TLS connection and never be copied from an
untrusted peer. The code does not itself enforce durable one-time replay
consumption, complete BFT runtime, authenticated genesis provenance,
independent operators or hardware key custody. Its real hybrid TLS test
uses a deliberately classical Ed25519 test certificate, NOT a valid
post-quantum WebPKI certificate. This does NOT replace the public
P-256 leaf/issuing CA (#292), and the crypto helper is not wired to
a production TLS listener or live WAN network. P0 #284/#302 and
mainnet **NO-GO**.
See [V3 exporter-bound peer identity boundary](v3-pq-tls-exporter-channel-binding-boundary.md).

**Experimental TLS 1.3 hybrid-KEM negotiation gate (11 December 2026):**
A source-only Go 1.27 V3 helper now requests ONLY
`X25519MLKEM768` (RFC 10024) via `CurvePreferences`, TLS1.3 and
explicit Zephyr research ALPN; `VerifyConnection` also requires the
actual negotiated `ConnectionState.CurveID`, matching verified classical
X.509 chain and no TLS session resumption. Unit tests include a real
loopback TLS handshake, matched TLS exporter across peers, refusal
to negotiate with a classical-only X25519 server and synthetic
P-256, SecP256r1MLKEM768, TLS1.2, unauthenticated-chain or
ALPN-downgrade cases. No P-256 key exchange is offered.
**CRITICAL: hybrid ML-KEM confidentiality does not imply
post-quantum server authentication.** The test's short-lived
Ed25519 server certificate is deliberately CLASSICAL and exists
ONLY in a `*_test.go` fixture; the helpers cannot replace the
public-edge HTTPS P-256 CA/leaf, do not implement a domain-separated
ML-DSA signature *of the TLS exporter*, and do not authorize any
production network, signer, mainnet traffic or external Cloudflare
deployment. TLS exporter binding and verified PQ server identity
remain blocking #292/#284/#302; **NO-GO**.
See [strict hybrid TLS research boundary](v3-hybrid-tls-research-boundary.md).

**Direct TLS CurveID numeric conversion downgrade guard (11 December 2026):**
The protected Go1.27 AST V3 production-source gate also refuses any
direct `crypto/tls.CurveID(...)` type conversion, including
`CurveID(23)` (classical P-256), `CurveID(0x001d)` (plain X25519)
and dynamic aliases or dot imports. Converting a numerical group ID
can bypass a blacklist of named `CurveP256`/`X25519` constants.
The fixed, explicitly vetted `[]tls.CurveID{tls.X25519MLKEM768}`
declaration and inspection of `ConnectionState.CurveID` remain legal.
Negative and positive AST fixtures run in protected Go1.27 CI.
This is **defense-in-depth only**, not a full Go type/dataflow proof
and not a replacement for the actual negotiated TLS group check or
public x509 PQ WebPKI verification. No mainnet GO.

**Additional explicit TLS group downgrade refusal (11 December 2026):**
The protected Go AST sourceguard also rejects explicit
`crypto/tls` selectors for **classical-only groups**
(`CurveP256`, `CurveP384`, `CurveP521`, `X25519`), P-256
or P-384 hybrid groups (`SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) and currently unapproved standalone
`MLKEM768`/`MLKEM1024`, whether reached through named aliases,
raw-string imports or dot imports. The one tested research-only
TLS group is `X25519MLKEM768`; additional negative fixture tests
run under mandatory Go1.27 protected CI. This lexical/AST policy
is NOT a complete dynamic group analysis, so each actual TLS
connection must still enforce the exactly negotiated group in
`ConnectionState.CurveID` (#313). It does not replace public P-256
server certificates, trust anchors or production release gates.
All mainnet release controls remain **NO-GO**.

**Additional parsed Go AST V3 gate (11 December 2026):** A new
Go-standard-library `go/parser` sourceguard runs inside the existing
branch-protected `V3 PQ mandatory checks` job. It checks every non-test
`.go` file of the isolated Go 1.27 V3 module, refusing forbidden
`crypto/ecdsa`, `crypto/ed25519`, `crypto/elliptic` and `crypto/rsa`
imports regardless of aliases, multiline syntax, comments or raw string
imports; it also rejects explicit `crypto/ecdh.P256()`, TLS 1.0/1.1/1.2
version references and `InsecureSkipVerify` field uses. Symlinked,
unreadable, unparsable, oversized and missing source trees fail closed.
Its targeted negative tests run with the race detector. Deliberate
negative `*_test.go` cases and Go `testdata/` fixtures are excluded.
The AST guard is **a source-level conservative prohibition**, not
interprocedural call-graph, transitive dependency, KEM/TLS quantum-safety,
third-party binary, real network or independent custody certification.
Together with the lexical all-tracked-path SHA-256 inventory, CodeQL,
fuzz tests and mandatory ML-DSA race tests this closes additional easy
source-syntax bypasses, but **mainnet remains NO-GO** (#284/#292/#302).

**Mandatory V3 source-boundary audit (11 December 2026):** The
already-required aggregate `CI` Go job additionally executes the entire
tracked-checkout SHA-256 source-boundary inventory and its adversarial
Python unit tests on **every PR**, not only the optional V2 Security
Regression workflow. It fails closed if production V3 Go directly imports
or invokes ECDSA/P-256, Ed25519 or RSA signing, uses explicit
`ecdh.P256()` classical-only key exchange, turns off TLS verification,
or removes required mainnet NO-GO / V2 launchgate markers. This is a
repeatable *lexical* policy + inventory, **not** a semantic source audit,
supply-chain proof, transitive dependency analysis, independent operator
attestation or license to launch mainnet. P0 #284/#302 remain open.

**Protected-CI V3 gate (11 December 2026):** The repository's existing
branch rule requires the aggregate `CI` check, but the previously separate
path-filtered `V3 PQ ML-DSA-65 cryptographic core tests` workflow was *not*
a required branch status. The `CI` aggregator now explicitly depends on a
Go 1.27.4 V3-only `v3-pq` job (gofmt, vet, real ML-DSA race tests for all
V3 packages, read-only verifier build). This fails closed on every PR,
including changes outside `v3/`. The standalone bounded V3 fuzz and extended
CodeQL workflows remain independently run and must still be inspected before
merging security-critical V3 changes. CI success is *not* deployment, trusted
remote signing, independently operated BFT or a mainnet GO. #284/#290/#302
remain open.




An additional research-only V3 verifier binds real ML-DSA signed
scheduled-proposer identity to every phase-only executed ancestry block,
starting from an independently pinned 3/4-council genesis, and enforces
old→new committee proposer selection and council-key separation at H+1.
It neither implements real BFT, independent custody, V3 runtime nor
production cutover. See [V3 proposer/genesis boundary](v3-single-protocol-proposer-boundary.md).

## P0 cryptographic release block — V3 clean break

**V2 classical-signature software is not an approved production cryptographic
suite.** The current Go consensus/QC and transaction/wallet code uses ECDSA
P-256; libp2p/witness uses Ed25519; randomness VRF uses P-256. No
public mainnet is authorized. The V2 API server now refuses explicit
mainnet/production modes and mainnet-shaped chain IDs before state/network
startup; this negative gate is **not** a cryptographic security guarantee.

Issue [#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284)
and [docs/crypto-pqc-v3-migration.md](crypto-pqc-v3-migration.md) establish
mandatory *additional* release evidence: audited NIST ML-DSA consensus/QC,
wallet/Citizen signatures, authenticated witness/peer identities, PQ
randomness and protected key custody; TLS1.3 negotiated hybrid with no
classical-only fallback, independently verifiable server authentication,
certificate chain with no P-256 CA/leaf and origin/tunnel trust review.
The isolated V3 source-only experimental signed-header chain verifier now
binds old-committee ML-DSA-65 votes and a roster-change commitment to
contiguous headers, requires an externally authenticated parent and
expected tip, and applies a newly authorized roster only at the next height.
See [V3 signed chain boundary](v3-pq-signed-chain-boundary.md).
The original **signed-only** verifier still does not prove execution,
BFT finality or globally fenced remote signing. An additional
`VerifyPinnedExperimentalExecutedBlockChain` now separately verifies a
toy, bounded, FIPS 204 ML-DSA-65-signed transaction body and deterministic
account balances/nonces **against independently pinned parent/tip state
roots**, in conjunction with the signed old-to-new QC/epoch chain.
A real 3/4 QC over a fabricated state root is rejected by this
execution-aware path. It has NO true multi-phase BFT commit, trusted
production genesis, audited real wallet, hardware key custody, network
runtime or fee/gas execution: **still NOT a production release gate**.
See [V3 execution threat boundary](v3-pq-execution-boundary.md).

The standalone V3 module now also has strict independent
`PurposePrevote` and `PurposePrecommit` ML-DSA-65 contexts,
canonical `ZPC3` indexed >2/3 weighted phase certificates
and a source-only `VerifyPinnedExperimentalTwoPhaseExecutedChain`
that checks BOTH phases over the SAME round and executed
candidate block. The conservative in-memory lock refuses
conflicting same-height signing intents, but cannot prove
real BFT locking/unlocking, crash recovery or remote
nonrollbackable signer custody. The previous ordinary vote QC
is temporarily still required for ancestry and **is not a
new production third consensus phase**. Stronger source
evidence does **not** close the BFT mainnet P0 #290.
See [V3 two-phase safety boundary](v3-pq-two-phase-lock-boundary.md).
An opt-in V3 research-only [phase-only executed ancestry verifier](v3-pq-phase-only-executed-boundary.md) now checks BOTH real ML-DSA phase QCs directly, ordered executed state and H+1 old-to-new committee lineage without an additional ordinary ZQC3. This removes a redundant certificate dependency but **does not** provide live BFT consensus, signed-finality WAL recovery, globally fenced keys, independent genesis or mainnet authority. Exact-head tests are required. **NO-GO**.

A subsequent opt-in V3 research-only `ZTA3` ML-DSA-65 signed checkpoint authority proof protects the OFFLINE phase-only verifier against self-advertised peer checkpoint and accounts-state roots, **only when exact parent+tip digest/network/height/authority pins were provisioned independently**. The source-only helper also rejects authority-key reuse by wallet/accounts or old/new validator rosters; key separation alone is not independently operated custody. It is not a trusted public genesis ceremony, HSM, nonrollbackable witness, signed BFT finality or TLS identity. [ZTA3 trust boundary](v3-pq-trusted-checkpoint-anchor-boundary.md). Protected exact-head CI and security review remain mandatory; **mainnet NO-GO**.

A later `ZGM3/ZGC3` experimental V3 genesis candidate provides strict ML-DSA-65 only, source-only 4..16-member distinct authority council, `>2/3` separately indexed signatures, recomputed zero-height initial account/validator commitments and externally provisioned immutable network/chain/release/policy/council pins. This neither distributes genuinely trusted authority keys nor proves real independent operators, a reproducible binary, key revocation, antirollback floor, actual BFT finality or production readiness. See [threshold genesis boundary](v3-pq-threshold-genesis-boundary.md), [#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298). **NO-GO**.

A new **read-only, offline** `cmd/zephyr-v3-verify` executable enforces exact
separately supplied `ZGM3/ZGC3` trust pins, authenticated real
ML-DSA-65 3-of-4 genesis signatures and independently recomputed
accounts/validator roots; its success JSON unconditionally states
`mainnet_authorized: false`. It has no V2 fallback, signing, network,
asset issuing, production activation or independent pin-provisioning
mechanism. This is a useful operator preflight, **not an authorization
to run two chains or a proof V3 production is ready**. See
[genesis CLI threat boundary](v3-readonly-genesis-cli-boundary.md)
and single-active V3 replacement P0 #302. **NO-GO**.

A **V3-only four-OS-process TCP/ML-DSA lab** demonstrates authentic
cross-process (on one CI host) 3/4 PREVOTE/PRECOMMIT messages and
an executed signed H1 block, with one offline validator and actual
network bytes—not mere in-process mocked vote lists. This ephemeral
loopback HTTP signer has NO production identity, secure all-hop TLS,
remote globally nonrollbackable journal, live proposer/timeout protocol,
independent hosting/ownership, or restart/reorg safety. [V3 four-process
security boundary](v3-real-fourprocess-phase-lab-boundary.md).
**V3 production authorization remains NO-GO.**

A separate opt-in V3 research-only `ZPH3/ZPA3` application-layer
mutual ML-DSA-65 peer challenge-response binds exact independently pinned
network/epoch/active roster, both expected public keys and two random
nonce values using distinct FIPS204 signing contexts. It has NO V2
fallback, but it does not encrypt data or authenticate HTTPS CA/leaf,
ensure TLS session exporter binding, permanently fence replay, prevent
live relays, prove independent operators or replace a BFT runtime.
[Peer identity threat boundary](v3-pq-peer-mutual-auth-boundary.md).
**P0 #292/#290/#211 still OPEN, mainnet NO-GO.**

V3 peer-auth research also tests a bounded per-PID use-once
nonce challenge cache: max 32 outstanding challenges, <=2-minute TTL,
atomic burn-before-verify, concurrency-safe replay refusal. This is
strictly IN-MEMORY, resets after process crash or storage rollback,
provides NO global nonrollbackability and MUST NOT substitute for
nonrollbackable custody or all-hop channel binding. **NO-GO**.

The V3 standalone module additionally contains a source-only
`ZSJ3` canonical hash-chained PREVOTE/PRECOMMIT signing journal,
an `ExperimentalMonotonicJournal` **interface** for atomic remote
compare-and-swap, and an `ExperimentalFencedSigner` that reserves
and reads back the new monotonic revision before generating a real
ML-DSA-65 vote. Concurrent same-key conflicts, journal rollback,
stale readback and failed CAS are covered by hostile tests.
**Only a mutex-backed IN-MEMORY test mock exists; no provider-hosted
durable monotonic journal, cryptographically exclusive key custody,
multi-host fencing or remote signer deployment exists.** Hash
chains do NOT prevent a rollback of the complete snapshot;
`SignExperimental` remains callable with a software key.
The journal is single-height and cannot authorize independent
finality/checkpoint advancement. **Custody P0 #211 remains OPEN;
mainnet remains NO-GO.** See
[V3 signing-journal threat boundary](v3-pq-monotonic-signing-boundary.md).

The V3 standalone module also now has a **source-only**
nonce-bound, exact-host/exact-route/complete-body ML-DSA-65
HTTPS response proof with a separately pinned serving public key.
It makes ordinary response forgery detectable if a securely
custodied server signs actual requests and V3 clients verify them,
but **has not been deployed**. It does NOT prove TLS certificate
PQC authentication, endpoint confidentiality, operational key
fencing, correct ledger state, or server availability. Live
Cloudflare public-edge CA rotation and independent origin-to-edge,
client-to-edge, P2P and operator auth remain separate P0 gates.
See [V3 PQ HTTPS body-auth scope](v3-pq-https-response-auth-boundary.md).
Read-only Cloudflare inventory 2026-12-10 found no owned zones or
custom Worker domains in the connected account; no safe Zephyr-only
edge cert rotation was available. NSA CNSA 2.0 compliance is NOT
claimed for the experimental ML-DSA-65/ML-KEM-768 profile.

Green CI, experimental ML-DSA harnesses, synthetic QC, successful TLS KEM,
or Chrome-valid certificates are **insufficient** for public mainnet.

Live source-pinned 2026-12-10 TLS proof to the Zephyr Cloudflare Worker
([GitHub Actions #48572852552](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48572852552))
confirmed hybrid `X25519MLKEM768` but exposed P-256 public leaf and WE1
intermediate CA; the job failed by policy. Chrome intends to distrust P-256
CA chains from **2027-03-15**. Until the managed certificate rotates and the
*new* live chain is independently verified, record TLS as **BLOCKED**.
This is not evidence that P-256 has already been compromised.


- **Safety dominates throughput:** fail closed when quorum, finalized
  validator roots, authentication or deterministic execution cannot be
  verified. Do not treat a missed progress deadline as permission to
  rewrite consensus history or adopt unverified snapshots.
- **No trusted price, compute, identity or randomness oracles** for
  consensus-critical transitions. Publishing an assertion on-chain
  does not make its underlying fact verifiable.
- **Citizen-first verification:** a low-resource user must be able to
  verify finalized headers, quorum certificates, validator transitions
  and state/receipt proofs without trusting one RPC.
- **Economic activation is separate from measurement:** do not enable
  monetary issuance, idle levies, contribution weights or reward
  multipliers merely because telemetry or shadow state exists.
- **1,000,000 TPS finalized through consensus** remains an experimental
  target. Only reproducible, multi-node adversarial benchmarks with
  valid QC and confirmed application state may be used as evidence.

## Evidence required before launch

| Area | Currently available foundation | Missing production evidence / acceptance criterion |
| --- | --- | --- |
| Genesis and native supply | Canonical NetworkID, validator-root derivation, supply-overflow guard, offline pinned-anchor audit | Public independently reviewed genesis, reproducible allocation audit, owner/validator key ceremony, signed distributed fingerprints |
| Consensus and BFT finality | P-256 low-S signatures, proposal/vote/QC, validator-root transition, journaled protected signing-service constructor, 7/20 validator same-host gate | Independent adversarial consensus audit, >=3 independent hosts/providers, message partitions, equivocation, crash/restart, key rotation and long-duration liveness |
| State, WAL and recovery | Canonical Sparse Merkle proofs, WAL/checkpoint and replay, Linux/macOS exclusive same-directory writer lock | Operator-pinned QC-finalized minimum ancestor and external-directory exclusive fsynced high-water ledger (prototype, not hardware/remote monotonic custody); prototype signed supermajority witness checkpoint verification (with independently pinned Ed25519 keys) now available; production still needs genuine independent witness operators, authenticated and monotonic publication/storage, freshness guarantees, multi-height validator-root transitions, production state migration, power-loss recovery, cross-directory validator-key double-sign protection, compaction and archival recovery drills |
| Peer networking | QUIC/libp2p network-scoped protocols; durable provider PeerID | Secure validator transport identity persistence, authenticated peer admission quotas, replay-aware gossip, abuse limits, timeouts, independent-host recovery |
| Execution and transfers | Deterministic state execution, native ZPH, custom tokens and proof-carrying transactions | Full adversarial transaction fuzzing, bounded mempool, replay semantics, resource budgeting, gas accounting and cross-version compatibility tests |
| Sharding | Finalized asynchronous receipt/proof import and replay protection | Shard-aware multi-host sync, controlled 4/16 shard fault tests, validator-set transitions across shards and long-range proof pruning |
| Wallet / Citizen | Local header, QC, Merkle and challenge verification | iOS/Android resource/battery/relay/DA tests, multi-peer comparison, trustworthy update and recovery, anti-phishing key UX, reproducible signed releases |
| Smart contracts | Deterministic metered reference runtime | Production deterministic WASM, compiler/ABI, syscall/resource sandbox, gas/upgrade contracts and external security audit |
| Distributed compute | Offers, escrow, assignments, receipts and settlement primitives | Finalized provider-job authentication, provider isolation, execution metering, anti-DoS quotas, dispute proofs, SLA and economically secure incentives |
| Identity / DeviceCredential | Canonical credential lifecycle and Citizen key-control evidence | Hardware/user identity semantics must remain explicit, never equate one credential to one human, no silent economic eligibility |
| VRF / random beacon | RFC 9381 verification, unweighted selection and historical key-schedule evidence | On-chain finalized key authorization, anti-grinding cutoff, withholding/last-revealer proof model, unbiased multi-producer randomness and deterministic liveness fallback |
| Governance | Proposal/timelock hash foundations | Canonical validator-authorized voting, conflict resolution, quorum proof, security timelock, rollback/upgrade rules without overriding existing QC root |
| ZPH economics | ZECI/ZCSI/ZPPI simulations and shadow economic state | Canonical verifiable production parameters, replay-safe epoch activation, invariant-preserving simulation and audited accounting, explicit community/governance approval |
| Mobile and accessibility | Reference wallet, Citizen light proofs | Independent low-end mobile hardware validation, offline/verifier-first UX, light proof transport coverage and signed builds |
| Deployment and operations | CI, v2 lab, one-host devnet, pinned non-voting observer bootstrap with bounded QC-certified multiheight history replay and operator health/alert foundations | Production runbooks, off-host encrypted recovery/backup, telemetry/privacy review, fire drills, security contact, incident response and SLOs |

## Required external evidence

A release candidate must provide reproducible artefacts for:

1. Independent cryptographic, protocol, runtime and smart-contract
   security review, plus documented remediation.
2. A public, deterministic genesis review with independent NetworkID
   and validator-root agreement before any validator starts.
3. Multi-host, multi-operator and multi-provider consensus/finality
   fault injection with sustained partitions and crash recovery.
4. Threat-modelled resource exhaustion and untrusted-peer admission
   tests for P2P, RPC, compute and DA paths.
5. Data migration and rollback/recovery drills where the signed
   finalized chain is never replaced by a remote unverified snapshot.
6. Controlled hardware throughput studies across shard counts,
   including CPU/memory/bandwidth cost, latency p50/p95/p99, finality
   verification and observer/Citizen correctness.
7. Signed, reproducible release binaries, SBOM, dependency advisories,
   secure operator key handling, emergency patch and rotation policy.

A blocker cannot be waived by a product launch date, a trusted
administrator signature or an external RPC assertion.

## Launch decision

The engineering gate is **NO-GO** until every unresolved security
assumption above is independently tested and documented. New security
tranches should reduce this list through executable evidence, not
merely mark checkboxes. Production activation should be a separate,
reviewed governance/release action after the protocol has demonstrated
safe recovery and no trusted-oracle dependencies.
