# Zephyr V3 — post-quantum migration and HTTPS trust boundary

**Status: P0 / MAINNET NO-GO.** Last reviewed: 2026-12-10.
Tracks [#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
[#250](https://github.com/the-code-learner/Zephyr-Chain/issues/250) and
[experimental draft #251](https://github.com/the-code-learner/Zephyr-Chain/pull/251).
This is an implementation and review plan, **not** a claim of production quantum security.

## Threat-model distinction and sources

The [5 December 2026 OpenAI/Anthropic joint announcement](https://openai.com/index/joint-statement-recent-advances-cryptography/)
reports undisclosed weaknesses in some widely used cryptography; it **does not**
identify a broken primitive, publish a practical P-256 or Ed25519 exploit, or
assert that the NIST PQ standards are affected. Treat this as a trigger to
accelerate conservative migration, not proof of a compromise.

[Chrome's 3 December 2026 announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
states that **as of 15 March 2027 Chrome intends to distrust chains with an
ECDSA P-256 CA key**. It also recommends replacing P-256 *server leaf* keys
and using hybrid X25519MLKEM768. The stated browser distrust concerns **CA
keys**, not all leaf keys. ML-DSA-65 is specified by [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
Go 1.26 supports hybrid TLS by default; Go 1.27 adds `crypto/mldsa` and
ML-DSA TLS signatures. The V2 main Go module currently targets Go 1.26.6.

Post-quantum *key establishment* does not imply post-quantum *authentication*.
Old certificate signatures and Ed25519 peer identities still need separate
migration. SHA-256 and AES-128-GCM are not shown to be broken by these
announcements; algorithm/key lengths must be analyzed by purpose.

## Exact production-blocking algorithm inventory (main V2)

| Domain | Current executable algorithm | P0 V3 requirement |
| --- | --- | --- |
| QC/proposal/votes, authorized validator roots | P-256 ECDSA, fixed 65-byte pubkeys/64-byte signatures | Independently authorized, canonical ML-DSA validator rosters and QC, persistent signing intent/fencing, genesis+transition ancestry |
| User transaction signatures and wallet | WebCrypto P-256 ECDSA | FIPS 204 ML-DSA transaction/wallet signing, audited browser/mobile implementation and non-downgradable V3 chain ID |
| Citizen light proof and checkpoint | P-256 V2 QC verification | Full ML-DSA committee/epoch/transition verification, bounded larger signatures, verified inclusion/absence |
| HTTP peer request authorization | P-256 ECDSA request proofs | PQ-authenticated domain-separated requests with anti-replay, no fallback to classical |
| libp2p Noise/QUIC peer identities | Ed25519 | PQ or hybrid authenticated peers and independently checked end-to-end KEM; private IP/QUIC configuration audited |
| Witness quorum/inventory/publication/custody | Ed25519, TLS for HTTPS/mTLS | PQ-authenticated each signature role, globally fenced monotonic remote signer and genesis-anchored independent floor |
| VRF/randomness verifier | RFC 9381 P-256 TAI | Reviewed PQ-compatible unbiased verifiable beacon with withholding mitigation, key schedule and finality |
| HTTPS reader/transport | Go system X.509, optional TLS 1.3 mTLS; no global PQ policy | TLS 1.3 hybrid-only on high-trust links, no ECDSA P-256 CA/leaf, authenticated audited PQ server/client trust with explicit release exception process |
| Local node HTTP listener | `http.ListenAndServe` (defaults to loopback) | No Internet-exposed plaintext RPC; certified authenticated ingress or direct PQ TLS end-to-end; bind policy and abuse controls |

### Live HTTPS evidence — **partial pass / blocking finding**

Public Zephyr-only Cloudflare Worker
`zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev:443`:
on **2026-12-10** a GitHub-hosted VM completed a real handshake
([Actions run 48572852552](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48572852552),
head `64f876c11ae1bd10b688c37614e0c8df2c432bef`).
It enforced TLS 1.3 and `X25519MLKEM768` *as the sole permitted group*;
the negotiated cipher was `TLS_AES_128_GCM_SHA256` and normal system CA
verification succeeded. The actual validated chain was:

1. `partnerships-536.workers.dev`, leaf **ECDSA P-256**, expires **2027-01-16**.
2. `WE1`, intermediate **CA ECDSA P-256**, expires **2029-02-20**.
3. `GTS Root R4`, root **ECDSA P-384**, expires **2036-06-22**.

The job **failed intentionally** due to the intermediate CA's P-256 key.
This is **not proof of a present certificate exploit**. Rotating the leaf
alone may leave the prohibited CA intermediate unchanged. A future normal
renewal is not independent proof of a compliant chain; remeasure after the
provider rotates it. No Cloudflare zone was available for a self-managed
custom domain in the verified account, and the managed `workers.dev` CA
cannot be replaced by modifying the Zephyr Worker code.

Read-only checker on this repository: `go run ./cmd/zephyr-public-tls-audit`.
Its scheduled/manual GitHub workflow explicitly **fails** on a P-256 leaf
or CA, classical-only key establishment, invalid public CA, or missing TLS 1.3.
It does not issue HTTP or use provider credentials. This measures only the
**client ↔ Cloudflare edge** path; independent checks remain required for
edge ↔ origin, tunnel, internal peer and witness/custodian connections.
Strict V3 TLS client policy in `internal/security/pqtls` is a reusable
**foundation**, not installed automatically on the legacy V2 network.
The opt-in `node.NewHybridOnlyHTTPWitnessFloorSource` configures this
policy on a real HTTP witness-floor client while preserving redirect,
proxy and compression protections. **Its signed witness data still uses
classical Ed25519:** neither an opt-in TLS client nor the X25519MLKEM768
handshake can be accepted as PQ witness identity authentication.

## 2026-12-10 independent HTTPS server-payload proof — source only

New `v3/pq-go127/pqwire` ML-DSA-65 `PurposeHTTPSResponse` signs a
strictly bounded (1 MiB) 200/GET response with an exact DNS hostname,
canonical no-query path, fresh cryptographic client nonce, network,
epoch and height. Verification requires an independently provisioned
**exact** ML-DSA-65 server public-key pin, and checks every signed
body byte; arbitrary self-reported signer public keys cannot authorize
themselves. The distinct signing purpose forbids replay of ordinary
validator votes, witness statements or roster-transition approvals as
HTTP server proofs. Real signatures and hostile input tests run in V3
Go 1.27.4 CI. This is **source-only**: it does not deploy an HTTPS
signing endpoint, replace Cloudflare certificates, encrypt data or
prove ledger finality. The existing strict live HTTPS blocker remains.

Read-only Cloudflare API inventory on 2026-12-10 confirmed the
`zephyr-v2-mixed-oidc-gateway` Worker but **no zones or custom Worker
domains** in the connected account; therefore no self-managed edge
certificate rotation path was available. Cloudflare documents PQ
**key agreement** on visitor→edge but PQ **signatures still planned**
on that leg. The edge→origin leg separately supports PQ ML-DSA
with Authenticated Origin Pulls and Custom Origin Trust Store, with
**classical CA acceptance explicitly prohibited** for a PQ-only
verification policy. A P-384/RSA CA substitution would fix the
P-256-specific browser distrust, but **not** make the WebPKI
post-quantum. See
[V3 PQ HTTPS authentication boundary](v3-pq-https-response-auth-boundary.md)
and [Cloudflare PQ status](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/).

NSA CNSA 2.0 is a **separate stricter NSS-oriented profile**, not
something Zephyr's current ML-DSA-65 / X25519MLKEM768 primitive choice
can claim compliance with. The CNSA 2.0 TLS draft specifies
ML-DSA-87 + ML-KEM-1024, plus cipher/hash rules; applicability
and independent validation require separate review.

## 2026-12-10 offline ML-DSA transfer + executed-state verification

The Go 1.27 V3 source-only module now implements real ML-DSA-65
`ExperimentalTransfer` signing and a transfer-specific FIPS 204 context
distinct from consensus/witness/HTTPS, with strict network, epoch,
height, sender/recipient and monotonic nonce binding. Each
`ExperimentalBlockHeader` now signs an **ordered exact signed
transfer-body root** alongside its state root. The
`VerifyPinnedExperimentalExecutedBlockChain` helper composes
previously verified old/new-epoch weighted ML-DSA vote certificates,
the old committee's next-height roster authorization,
and **deterministic replay of transfers into account balances/nonces**.
Both **parent and final account state roots must be independently pinned**.
Bounded pre-provisioned experimental account state: max 256 accounts,
128 transfers per block, 1024 per 64-header proof, no fees or minting.
A genuine 3/4 validator quorum signing a fabricated state root is
insufficient: the execution-aware checker detects the false root.
Tests also reject P-256-width keys/signatures, replay, overdraft,
mutated transfers, reordered signed body, unsigned/forged pins,
duplicate accounts, overflow and incorrect epoch handovers.

This does **NOT** implement a genuine multi-phase BFT commit/locking
state machine, secure production wallet/Citizen, real genesis, remote
nonrollbackable custody or PQ HTTPS PKI. Existing publicly measured
P-256 Cloudflare certificate chain remains P0 [#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292);
DNS-subdomain delegation is deliberately deferred until the provider
service is activated and a safely separable Zephyr-only zone is
verified. Do not modify CORTEX or shared infrastructure.
See [the explicit V3 execution security boundary](v3-pq-execution-boundary.md).

## 2026-12-10 source-only phase-separated PREVOTE/PRECOMMIT

V3 Go 1.27 now includes purpose-specific, distinct FIPS 204
ML-DSA-65 PREVOTE and PRECOMMIT signatures and canonical indexed
`ZPC3` certificates. Each validates >2/3 weighted authenticated
roster power for one network/epoch/height/round/candidate hash.
`ExperimentalTwoPhaseCommit` refuses single-phase certificates,
legacy ordinary `PurposeVote` signatures, mismatched rounds,
foreign keys and classical downgrades.
`VerifyPinnedExperimentalTwoPhaseExecutedChain` checks both phases
per exact already-executed, signed-header block including old→new
H+1 committee changes and parent/tip state pins. The offline
verifier temporarily also requires the previous ordinary ZQC3 vote
certificate for the already proven signed-chain ancestry; not a
production three-vote protocol.

A conservative local signing-intent lock authorizes a PRECOMMIT
only after a genuine >2/3 PREVOTE certificate for the exact local
voted block/round and then refuses **all different block targets**
at the same height, even at future rounds. It deliberately omits
Tendermint-style safe unlocking and nil-vote/timeouts, so it has
**no production liveness guarantee**. The state is purely in-memory:
a remote, monotonic, crash-consistent, globally fenced signer
must persist the intent BEFORE any ML-DSA vote actually signs.
No live BFT execution, lock safety proof or custodian is deployed.
The new [V3 two-phase safety boundary](v3-pq-two-phase-lock-boundary.md)
states all missing mainnet criteria explicitly. HTTPS #292 remains
provider/DNS blocked independently; no Cloudflare or CORTEX changes.

## 2026-12-10 source-only ZSJ3 conditional-signing guard

The isolated V3 Go 1.27 module now implements canonical, fixed-width
`ZSJ3` journal records whose revision and previous digest commit
the entire ML-DSA validator identity and conservative per-height
prevote/precommit lock state. `ExperimentalFencedSigner` loads
a previously provisioned remote intent, verifies full network/epoch/
height/key identity and monotonic lock transition, performs conditional
CAS of the NEXT revision and independently reads it back *before*
emitting any real FIPS204 ML-DSA65 PREVOTE or PRECOMMIT signature.
The precommit path requires the exact matching local prevote history
and an externally roster-pinned >2/3 PREVOTE certificate.
Tested failure paths include stale readback, lost CAS acknowledgement
after write, missing backend entry, 32 concurrent objects sharing
one key, forbidden lock rollback and cross-phase forgery.

**`ExperimentalMonotonicJournal` is ONLY an interface, not an
implemented remote provider.** Tests use a mutex-backed mock and
ordinary software ML-DSA private keys that could bypass the adapter.
The hash chain does not detect a complete VM snapshot rollback;
a real cross-host linearizable antirollback revision floor, exclusive
HSM/remote key custody, independent host tests and verified
finalized-height advancement remain P0 [#211](https://github.com/the-code-learner/Zephyr-Chain/issues/211).
See [signing journal threat boundary](v3-pq-monotonic-signing-boundary.md).
No production keys or Cloudflare DNS/Workers/Fly/CORTEX resources
changed. Public HTTPS TLS P-256 provider issue #292 is independent.

## Implementable P0 sequence and acceptance

**P0-A — block accidental classical mainnet activation (started).**
`internal/security/launchgate` rejects explicit `mainnet`/`production`
network modes, mainnet-shaped chain IDs, **V3-shaped chain IDs** (no V2 signature downgrade) and enabled mainnet launch flags
before V2 API server state or network initialization. Default mode stays
local lab for current tests. This is a safeguard, **not** a mainnet security
authority: dishonest launch flags cannot make an old chain secure. Legacy V2
is isolated as a development protocol, and there is no public mainnet.

**P0-B — production protocol V3 cryptography (incomplete).**
Migrate to a separately versioned genesis/network ID, algorithm IDs and
canonical signatures, with domain+network+epoch+purpose separation, reject
every V2 signature on V3 paths and prohibit downgrade. Verify a full
ML-DSA-65/87 signed-vote QC against an **independently authorized** roster
root and historical QC-backed validator transitions. Prove a multi-round BFT
state machine, persisted signing intent with remote nonrollbackable global
fencing, equivocation and crash recovery. The Go 1.27 module [`v3/pq-go127`](../v3/pq-go127/README.md)
now supplies genuine FIPS204 ML-DSA-65 domain-separated canonical proposal,
vote and witness evidence and offline weighted roster-quorum checks. The
[detailed race/fuzz CI proof #48580098774](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48580098774)
passed, but this is **preproduction source-only**, not a runtime BFT state
machine, independently trusted genesis, nonrollbackable global signer or
production wallet. An additional isolated `ZQC3` certificate layer supplies bounded,
canonical **index+ML-DSA-65 signature** encodings and rechecks every vote
against the externally pinned roster/epoch/target before accepting >2/3
voting power; the signed bytes omit public-key duplication but do not
aggregate signatures. Example 5/7 QC: **16,681 bytes** (without transport
metadata) versus 5 fully key-bearing signed-evidence envelopes. Dedicated
negative tests cover arbitrary signer index, reordered/duplicate signers,
wrong epoch/height/round/roster root, signature substitution, 4/7 no quorum,
trailing bytes, oversized buffers and canonicality fuzz. This is only an
offline QC-**shaped proof**: **no multi-round locking, finalized ledger,
QC ancestry or remote monotonic custody**. Legacy experimental draft #251
must reconcile duplicate PQ wire primitives before future integration.

An additional isolated ML-DSA-65 `PurposeRosterTransition` domain and
old-roster weighted signature verifier now model sequential epoch changes:
a signed digest commits **from/to epochs, previous/next validator roots,
network and activation height**, requires strict height increase and 1-epoch
advancement, refuses signatures from newly nominated keys, and checks an
externally expected final root/epoch to prevent truncated ancestry. This
is offline source-only: signing a proposed transition is not evidence that
an on-chain state machine or QC **finalized its activation height**, nor
that a separately pinned root came from independently authenticated genesis.
No protected remote signer, historical QC lock/unlock or equivocation safety
is demonstrated by these tests.

**Offline QC-to-transition binding (source-only foundation):** The isolated
`v3/pq-go127/pqwire` block-chain checker now authenticates consecutive
candidate header hashes, independently pinned genesis/parent and expected
final checkpoint, OLD epoch ML-DSA-65 indexed vote quorum over a canonical
header, a separately signed OLD-roster transition digest *committed in that
header*, and NEXT-height activation followed by a NEW-epoch signed QC.
A proof ending on the transition block is rejected until a real
next-height NEW-roster signed QC confirms the handover. The verifier is
limited to 64 headers / 4,096 signature checks. This is
only a **signed block-chain consistency precondition**: it cannot prove that
the state root was executed or finalized, nor BFT lock/unlock, distributed
non-equivocation or nonrollbackable operator custody. See
[V3 PQ signed chain boundary](v3-pq-signed-chain-boundary.md). A production
QC-finalized state transition and authenticated historical checkpoint
remain essential prior to GO.

**P0-C — wallet, witness, P2P and randomness (incomplete).**
Implement and adversarially test ML-DSA transaction signing (including
audited browser/mobile verification), ML-DSA/quantum-resistant witness
authentication and HSM custody, actual hybrid/PQ-authenticated libp2p
identities, separately pinned inventory/publication keys, and a
post-quantum-compatible unbiased VRF/beacon replacement. Do not equate
an ML-KEM key exchange with authenticated peers.

**P0-D — TLS and certificate inventory (partial).**
Keep system CA verification. For critical V3 TLS clients enforce minimum
TLS 1.3 and `X25519MLKEM768` without fallback; refuse P-256 certificate
leafs and CAs. Use authentication certificates and audited end-to-end
identity that meet the evolving PQ deployment policy; private-PKI ML-DSA
certificates and public WebPKI MTC migration have different availability.
Do not claim WebPKI quantum resistance from Go TLS alone. Move Cloudflare
managed certificate use to a proven compliant chain, and re-check the
real public origin before **2027-03-15**; record actual handshake group,
full CA chain, roots, DNS path, TTL and source pin, plus independent
TLS tests for tunnel↔edge and edge↔origin.

**P0-E — multi-host adversarial acceptance and production ceremony.**
Benchmark authentic PQ QC costs, signature serialization and memory
amplification, validator vote verification on x86/ARM/mobile, and 4/16/32
shards; validate signed finality and real network partitions/restarts.
Require multi-operator custody, external cryptographic security review,
production signer backup/recovery drill, signed reproducible builds and
independently pinned public genesis. Do not mark mainnet GO on CI, synthetic
evidence, hybrid TLS handshake or single-cloud service names.

## Release invariants and test commands

- `go test ./internal/security/... ./internal/api`: V2 launch and strict
  hybrid TLS policy including downgrade/CA rejection, while ordinary
  laboratory tests still work. Use `go test -race -count=3 ./internal/security/...`
  as part of the Security Regression workflow.
- `go run ./cmd/zephyr-public-tls-audit`: real strict group offer and
  system trust probe; **currently expected to fail due to WE1 P-256 CA**.
- `cd v3/pq-go127 && go vet ./... && go test -race -count=2 ./...`
  on **Go 1.27.4**; this cleanly isolated module's successful crypto,
  canonical wire, and quorum tests are **not production finality**.
  The dedicated V3 workflow also runs bounded wire-format fuzz.
- No production release without each above acceptance recorded in #284,
  #42 and the mainnet evidence dossier. Blockers cannot be waived with
  operator assertions. **Mainnet remains NO-GO.**
