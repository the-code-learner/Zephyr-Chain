# Zephyr V3 ML-DSA-65 cryptographic core — source-only, preproduction

This is a cleanly isolated **Go 1.27** nested module promoted from the reviewed
experimental `experiments/pq-go127/pqwire` work in [draft PR #251](https://github.com/the-code-learner/Zephyr-Chain/pull/251).
It exists to grow independently testable post-quantum protocol artifacts while
the Go 1.26 legacy V2 application continues testing as **devnet only**.

Actual primitive: NIST FIPS 204 **ML-DSA-65** using Go's `crypto/mldsa`.
It provides strictly bounded, versioned, canonical signed proposal/vote/witness
evidence with independent network/epoch/purpose contexts, authentic ML-DSA
verification, validator roster commitment and >2/3 weighted signer checks.
Negative cases include unauthorized keys, corruption, threshold failure,
round or network change and classical ECDSA P-256 length/downgrade attempts.

## Provider independence — production boundary

Portable V3 protocol, consensus and wallets must never depend on D1,
Workers, GitHub OIDC or Fly.io. The GH/Fly command, operator deployment
permit/claim and remote wallet CAS probes are research/admin adapters,
not production admission or storage authorities. The dedicated offline
gate checks the portable dependency closure and runs actual core,
read-only verifier and peer/signer labs with only loopback and no provider
credentials or module downloads. It does not establish a production
runtime or external antirollback/finality guarantees.
[Provider independence](../../docs/v3-provider-independence.md).

## Four genuinely separate GitHub runner jobs — source-only signed PREVOTE

A new **V3-only** opt-in GitHub Actions workflow launches four **separate
GitHub-hosted Linux runner VM jobs** (not four PIDs in one runner). Each
creates its own disposable, unexported FIPS204 ML-DSA-65 private key,
signs a shared source/run-scoped PREVOTE and its own Linux boot ID witness,
and publishes **only public proof bytes** as a GitHub Actions artifact.
A fifth GitHub job checks exact SHA/run/attempt/slot, four distinct keys
and self-reported boots, two real ML-DSA signatures per host, and a
canonical 3/4 ZPC3 PREVOTE QC; 2/4 is refused. The artifact relay is
**not** direct hybrid TLS or a live BFT network; the roster is assembled
from test receipts (not independent public genesis), guest boot IDs are
not hardware attestation, and no PRECOMMIT/validRound/restart/host
partition is shown. See [GitHub runner evidence boundary](../../docs/v3-github-four-runner-evidence-boundary.md)
and #327. **Production remains NO-GO.**

## Real ML-DSA-65 ZEV3 same-round equivocation evidence (source-only)

`pqwire.ExperimentalEquivocationProof` records two genuinely signed,
canonical full-width ML-DSA-65 `ZPQ3` messages from ONE validator key,
with different targets at the EXACT same network/epoch/height/round and
PROPOSAL, PREVOTE or PRECOMMIT purpose. Its fixed-width `ZEV3` parser
rejects malformed, reordered, cross-purpose, same-target, cross-round and
classical-signature evidence. The verifier demands a **separately trusted
roster root**, not a self-reported key or a witness's claimed committee.
This does **not** establish slashing authority, safe BFT unlocking,
block validity, independent validator operators or production finality.
See [ZEV3 evidence threat boundary](../../docs/v3-pq-equivocation-evidence-boundary.md)
and #290/#327. **Mainnet NO-GO.**

## Read-only ZEV3 evidence against an independently pinned V3 genesis

The existing `cmd/zephyr-v3-verify` gains OPTIONAL `-equivocation-proof`,
`-equivocation-purpose` and `-equivocation-round` flags. It first verifies
the out-of-band FIPS204 threshold-signed H0 manifest and exact initial
validator root, then checks a strictly bounded, independently roster-
authorized `ZEV3` contradiction at H1 only. The proof file is distinct
from the 3 separately supplied genesis inputs; aliases, symlinks,
noncanonical round/role, forged/foreign signatures and H2/changed epochs
fail. A positive read-only result **never** grants slashing or mainnet
status. Later heights require trusted finalized roster history, which
this offline genesis-only CLI deliberately does not pretend to have.
[Read-only mode boundary](../../docs/v3-readonly-genesis-cli-boundary.md).

## Single V3 production target and source-only proposer lineage

**V3 will REPLACE V2; there is no plan for two active mainnets.**
V2 P-256 is temporary, nonproduction lab/reference code only. A new
opt-in `VerifyPinnedExperimentalV3OnlyChain` composes real 3/4 council
ML-DSA-65-signed, independently pinned `ZGM3/ZGC3` genesis with
executed old-roster→new-roster H+1 PREVOTE/PRECOMMIT QCs and separately
verifies the `PurposeProposal` ML-DSA signature of the deterministic
power-weighted, active-roster proposer at each round. It requires the
externally pinned terminal block and executed account root, rejects
old-committee proposal at the next epoch and forbids genesis authority
key reuse by later validator rosters. **This is only offline signature
and execution proof**: no live multi-host BFT runtime, fair/verified
VRF, durable remote signer, public genesis, PQ wallet/TLS or production
activation. See [V3-only proposer boundary](../../docs/v3-single-protocol-proposer-boundary.md)
and cutover P0 [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302).
**Mainnet NO-GO.**

## V3-only independent multi-height executed PREVOTE/PRECOMMIT verifier (source-only)

The existing `cmd/zephyr-v3-verify` can optionally take both `-trusted-tip`
and `-executed-chain`, in addition to the three separately provisioned
original genesis inputs. This reuses the already-tested ML-DSA-65
`VerifyPinnedExperimentalV3OnlyChain` to validate contiguous fully signed
proposal/PREVOTE/PRECOMMIT H1/H2+ block proofs, complete actual ordered
transfer execution, nonces/balances, exact state/body roots and old-to-new
roster activation. The **terminal checkpoint and state root must come from
the operator's separate authenticated pin file**, never the received proof.
Files are strictly size, inode, permission and duplicate/unknown-JSON-checked.
Success emits no private material, no consensus or mainnet authorization.
Physical GH↔Fly quorum verification so far used a source-run challenge;
this new verifier is a **reusable prerequisite** for executing block
proofs over WAN, NOT a claim those transfers already crossed that network.
See [independently pinned executed chain CLI boundary](../../docs/v3-independent-executed-two-phase-cli-boundary.md),
[#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290) and
[#327](https://github.com/the-code-learner/Zephyr-Chain/issues/327).
**Mainnet NO-GO.**

## V3-only read-only genesis verification utility (no V2 runtime)

The first executable V3-only cryptographic preflight now lives at
`cmd/zephyr-v3-verify`: it reads an **out-of-band separately trusted**
root-pin JSON, a public initial account/validator/council inventory and
a canonical binary `ZGC3` certificate from **separate files**; it checks
real ML-DSA-65 >2/3 council signatures, complete state/committee roots,
exact chain/network/release/policy pins and strict bounded unique JSON.
It has **no private key loading, network listener, consensus signer,
transaction execution, V2/P-256 compatibility, minting or mainnet
activation**. Even on cryptographic success its JSON output states
`mainnet_authorized: false`. See [read-only CLI trust boundary](../../docs/v3-readonly-genesis-cli-boundary.md)
and V2→V3 exclusive one-chain cutover P0 [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302).

## Real multi-process experimental V3 TCP quorum (NOT production)

`cmd/zephyr-v3-lab-signer` is a disposable standalone loopback-only
V3 ML-DSA-65 signing daemon. The new Go1.27 race-tested integration
launches FOUR distinct OS PIDs with four separate real software keys,
configures a single H0 threshold-signed roster, kills one process,
collects real TCP PREVOTE/PRECOMMIT signatures from the surviving 3/4,
rejects fake/undersigned quorums, same-height equivocation and precommit
without prevote QC, then verifies a genuine executed H1 ancestry.
No V2 fallback, no production listening, no minting.
**One GitHub runner is not four independent physical providers.**
The localhost HTTP transport is unencrypted and bootstrapped by the
same CI coordinator, NOT public trusted PQ TLS and NOT real BFT
liveness or globally nonrollbackable custody. See [four-process V3
lab security boundary](../../docs/v3-real-fourprocess-phase-lab-boundary.md)
and P0 [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290).
**MAINNET NO-GO.**

## V3-only authentic peer identity proof (NOT authenticated TLS)

`pqwire.ExperimentalPeerRequest` and `ExperimentalPeerAnswer`
provide strict bounded `ZPH3`/`ZPA3` source-only FIPS204 ML-DSA-65
mutual challenge-response signatures, **two distinct signing contexts**,
separately fresh 256-bit requester/responder nonces, exact network/epoch,
independently pinned roster root and **both expected public keys**.
An opt-in `ExperimentalPeerSessionCache` also tracks at most 32 locally
issued signed challenges for up to two minutes and atomically burns
one nonce before checking a response, so concurrent replays cannot pass
twice **within one process**. This is ephemeral; VM rollback or restart
still breaks replay safety. It is not a remote signing floor or HSM.
The responder verifies the requester signature and identity BEFORE signing;
the caller verifies the exact **outstanding** request and responder identity,
rejecting stale nonce, old epoch, wrong committee, unexpected peer, forged
classical signature or consensus-phase reflection. No P-256/Ed25519 V2
compatibility path exists. This is NOT a TLS identity, encryption,
channel binding, durable replay cache or real multi-host BFT; read
[exact limitations](../../docs/v3-pq-peer-mutual-auth-boundary.md).
**Mainnet NO-GO.**

The opt-in `SignExperimentalPeerAnswerReserved` adapter now also
requires an atomic responder-side one-time signed-request digest reservation
BEFORE generating the answer. The bundled 64-entry memory journal is bounded,
never evicts within one PID and is **test-only**: it cannot prevent rollback,
replicated signing or network relays. No remotely trusted monotonic backend,
TLS channel binding, production identity or mainnet authorization exists.

## Real local V3 FIPS204 peer identity wire experiment (NOT production)

The disposable `cmd/zephyr-v3-peer-lab` launches two **genuinely
distinct OS processes**, each holding its own ephemeral ML-DSA-65 key.
The test coordinator relays bytes over real localhost TCP/HTTP requests
to the child processes; the children do not yet open direct peer-to-peer
sessions. The same integration now also has a
direct-local-dial mode in which each peer OS PID initiates TCP to the
other and independently checks the remote ML-DSA answer. Those requests
carry canonical signed
`ZPH3` challenges and independently signed `ZPA3` answers in both
directions. The requesting PID consumes only its own outstanding nonce;
the responding PID must atomically reserve the signed request digest
**before signing**, and refuses repeated requests. Negative cases
reject forged request/answer bytes, replayed legitimate messages,
unconfigured peers, classical-length keys and any public listener.

This is NOT mutually authenticated TLS or a secured WAN channel. Both
processes run on **one GitHub VM**; a test coordinator supplies the
research-only roster with no independently authenticated genesis.
The plaintext loopback HTTP exchange is intentionally unsuitable for
remote deployment. A network relay, VM rollback, replay across other
PIDs, TLS leaf P-256 trust chain and absent remote key custody remain
unresolved. See [peer-wire limits](../../docs/v3-real-peer-identity-wire-lab-boundary.md).
**Mainnet NO-GO; V3 replaces V2, never a second production chain.**

## Experimental indexed ML-DSA vote certificate

`pqwire.VoteCertificate` now provides a deterministic, versioned `ZQC3`
binary representation of a **set of signed votes**: network, epoch,
height, round, target and independently expected roster root plus strictly
increasing canonical validator indices and their full ML-DSA-65 signatures.
The large validator public keys are resolved from a separately trusted,
sorted roster, not supplied by an untrusted certificate. `BuildExperimentalVoteCertificate`
validates >2/3 weighted real signatures and the externally pinned roster
before encoding; `ParseVoteCertificate` rejects malformed/truncated/trailing,
duplicate and reordered indices and bounds all inputs to 4,096 signers.
`VerifyPinnedExperimentalVoteCertificate` must be run independently on the
parsed envelope and an **externally authenticated** roster root. The root in
an envelope is never sufficient authorization. 5-of-7 example costs
`126 + 5 * (2 + 3309) = 16681` bytes before networking overhead; this
is not an aggregate signature and does not prove block finality.

## Experimental old-quorum validator roster lineage

`pqwire.RosterTransitionDigest` binds source/destination epoch, strict one-epoch
advance, activation height, network, previous authenticated roster root and
entire destination roster commitment. Transition approvals use their own
`PurposeRosterTransition` ML-DSA-65 signing context, **not ordinary V3
votes**, and require round zero. `VerifyPinnedExperimentalRosterTransition`
accepts a next committee only after checking **real >2/3 OLD validator
power**, exact pinned old roster root, signature-domain correctness, fresh
activation height and canonical next roster/powers. Duplicate approvals,
foreign keys, malformed roots and skipped epochs fail closed.
`VerifyPinnedExperimentalRosterLineage` composes contiguous old-quorum
signatures from an externally trusted starting root to a separately pinned
**expected final epoch and root**, rejecting omitted/silently downgraded
transitions. In-memory test fixtures are not a public genesis or live QC.
**Crucial limit:** approval of a roster *does not prove QC-finalized on-chain
activation at that height*, independent operator custody, global monotonic
signing, BFT rounds or a real chain. An external finalized checkpoint and
its verified state transition remain mandatory.

## Experimental QC-bound old-to-new block ancestry

`ExperimentalBlockHeader` and `VerifyPinnedExperimentalBlockChain` now
bind canonical headers, real `ZQC3` old-epoch ML-DSA-65 vote certificates,
old-quorum-specific roster approvals, exact parent header hashes and next
height/epoch roster activation. Transitions must commit to a height-H header
signed by the OLD roster and take effect at H+1. The H+1 header must be
signed by the NEW roster, never the reverse. A valid proof cannot end
on an old-roster transition; it must contain the next-height NEW-roster QC. The verifier requires an
**independently authenticated parent checkpoint AND final tip**, rejects
truncated proofs or altered roots, and limits verification to 64 headers
and 4,096 total signatures. These are source-only cryptographic checks,
**not a runtime BFT commit rule**. See the [security boundary and negative
test cases](../../docs/v3-pq-signed-chain-boundary.md).

## Experimental phase-only executed ancestry (NO live BFT)

The opt-in `VerifyPinnedExperimentalPhaseOnlyExecutedChain` accepts exact
externally trusted parent/tip block and accounts-state roots, real
ML-DSA-65 PREVOTE+PRECOMMIT QCs and OLD-roster H / NEW-roster H+1
signed handovers, then replays every ordered signed transfer. Unlike
the earlier three-certificate research proof, the new proof type has
**no generic-vote ZQC3 field**. It is an offline necessary cryptographic
condition and NOT a live BFT commit rule, validator lock/unlock protocol,
durable remote signing backend, trusted production genesis or mainnet GO.
See [phase-only threat boundary](../../docs/v3-pq-phase-only-executed-boundary.md).

## Experimental ZGM3/ZGC3 3-of-4 genesis authority (NO public genesis)

The opt-in `VerifyPinnedExperimentalGenesis` checks a strictly versioned
`ZGM3` height-zero manifest, completely recomputed account and validator
roster roots, an independently pinned exact chain/network/release/policy
and council digest, and a bounded indexed `ZGC3` certificate of real
FIPS204 ML-DSA-65 signatures from strictly >2/3 of a distinct 4..16
member council. Its signing context is separate from validator and HTTPS
signatures; authority keys cannot overlap initial validator or account
keys. The returned height-zero checkpoint is a trust *precondition* only.
This code cannot attest that council keys are held by independent people,
that the build digest is genuine, or that its pins were authenticated
out-of-band. No globally monotonic genesis activation, real BFT, TLS
migration or mainnet GO. See [ZGM3 threshold genesis boundary](../../docs/v3-pq-threshold-genesis-boundary.md).

## Experimental signed checkpoint trust (NO trusted public genesis)

The new fixed-width `ZTA3` `ExperimentalCheckpointAnchor` binds an
exact block-height/checkpoint, active ML-DSA validator-roster root,
account-state root and distinct PARENT/TIP role to a REAL ML-DSA-65
checkpoint-authority signature. `VerifyAnchoredExperimentalPhaseOnlyExecutedChain`
requires TWO separately provisioned immutable `ExperimentalAnchorPin`
values (exact digest, authority public key, network/height and role)
*before* accepting the signed two-phase executed ancestry proof. A
malicious peer cannot self-authorize its embedded signing key or replace
a locally pinned final state. It rejects checkpoint authority key reuse by starting accounts, current
validator roster or any H+1 replacement validator roster. This is a source-only controlled-trust
boundary, **not** genesis trust distribution, an independent witness,
a safe BFT finality rule, a nonrollbackable operator or mainnet GO. See
[ZTA3 security boundary](../../docs/v3-pq-trusted-checkpoint-anchor-boundary.md).

## Experimental remote-CAS-before-sign journal (NO production backend)

The `ZSJ3` `ExperimentalSigningJournalEntry` is a canonical, fixed-width,
hash-chained ML-DSA-65 validator signing-intent record. Its revision,
full validator identity, network, epoch, height, PREVOTE/PRECOMMIT fields
and locks are signed-intent authorization state, **not consensus wire**.
`ExperimentalFencedSigner` checks the prior entry against independently
configured context, reserves exactly the next revision through a
`ExperimentalMonotonicJournal` **atomic remote CAS**, confirms the
linearizable readback, and only THEN emits a genuine ML-DSA PREVOTE
or PRECOMMIT signature. PRECOMMIT also requires local matching prevote
history and a real independently pinned >2/3 PREVOTE QC. A journal
read/CAS error, missing state, cancelled operation, uncertain write
acknowledgement, stale readback, reset, lock rollback or conflicting
same-round target fails closed.

**The backend is an INTERFACE only; no real durable provider is supplied.**
Go race/adversarial tests use an in-memory mutex mock, including 32
same-key concurrent objects, ambiguous CAS acknowledgement and stale
readback, but do not validate cross-host persistence, hardware
monotonic revision, nonrollbackable global custody or HSM key
exclusivity. A software private-key copy can still bypass the adapter.
Hash chains can be rolled back together with a snapshot. The current
adapter is single-height and deliberately has no autonomous reset or
height transition. **MAINNET NO-GO.** See
[the explicit ZSJ3 anti-rollback and signing boundary](../../docs/v3-pq-monotonic-signing-boundary.md).

## Experimental two-phase post-quantum candidate evidence and strict local locks

`PurposePrevote=6` and `PurposePrecommit=7` use **different**
FIPS 204 ML-DSA-65 signing contexts, distinct from generic votes,
roster changes, witnesses, HTTPS responses or signed transfers.
`ExperimentalPhaseCertificate` provides strictly indexed,
size-bounded `ZPC3` wire proofs of genuine >2/3 PREVOTE or PRECOMMIT
weighted power against an independently pinned roster, and rejects
wrong phase, altered height/round/target, duplicate or untrusted
signers and classical signatures. A matching two-phase commit proof
requires BOTH separate phase quorums for an exact header hash and round.

`VerifyPinnedExperimentalTwoPhaseExecutedChain` additionally checks
two-phase quorums across the already verified ordered ML-DSA
transactions, state roots and next-height authorized epoch handover.
For this source-only stage it **also requires the earlier generic
vote QC** to reuse independently checked ancestry; this extra
certificate is NOT a proposed 3-phase production consensus.
`ExperimentalConservativeLock` rejects local conflicting signing
intents at the same height, but intentionally disallows unlocks and
returns **in-memory state only**, with no remote monotonic journal,
multi-host fencing or true BFT safety/liveness proof.
The result is a cryptographic *candidate-commit precondition*,
**NOT finalized BFT runtime or mainnet GO**. See
[two-phase signing/lock security boundary](../../docs/v3-pq-two-phase-lock-boundary.md).

## Experimental FIPS 204 transfers, executed state and QC-bound body roots

`SignExperimentalTransfer` and `VerifyExperimentalTransferSignature`
use REAL domain-separated ML-DSA-65 transfers, explicitly binding network,
epoch, height, account public keys, positive amount and exact sender nonce.
`ExperimentalAccountsRoot` canonically commits to at most 256 already
provisioned accounts, balances and nonces; no issuance, auto-creation or fees.
`ExecuteExperimentalTransfers` replays at most 128 ordered transactions per
block (1024 aggregate per bounded chain) with sender/recipient membership,
balance, nonce, signature and overflow checks, on a defensive copy.

The experimental header now commits to an exact **ordered signed transfer
body root** as well as an execution-derived state root. New
`VerifyPinnedExperimentalExecutedBlockChain` combines genuine ML-DSA
old-to-new QC ancestry with replay of every transaction against an
**independently pinned parent account root AND expected final state root**.
Real 3/4 old/new validator and user signature tests demonstrate that a
perfectly valid supermajority signed QC can approve a *fabricated* state:
the earlier signed-only verifier could not detect the lie, while the
execution-aware verifier rejects it. A checked executed state root is
still **NOT a BFT commit, production genesis or production wallet**.
See [V3 executed-state threat boundary](../../docs/v3-pq-execution-boundary.md).

## Experimental nonce-bound PQ HTTPS response integrity

`NewExperimentalHTTPSChallenge`, `SignExperimentalHTTPSResponse` and
`VerifyPinnedExperimentalHTTPSResponse` use a distinct ML-DSA-65
`PurposeHTTPSResponse` signing context, client-generated random nonce,
strict DNS/GET route grammar and an **independently pinned server key**.
The signed digest binds the complete 200/GET response body (bounded to
1 MiB), network, epoch, height, hostname, canonical route and nonce.
Real ML-DSA hostile tests reject foreign keys, replay, altered bytes,
cross-purpose signatures, redirects/non-200 statuses and routing ambiguity.
This is OFFLINE/source-only; **no HTTPS endpoint or signer was deployed**.
It does not fix a P-256 public CA certificate, confidentiality or
ledger finality. See [HTTPS PQ payload boundary](../../docs/v3-pq-https-response-auth-boundary.md).

**NON-GO / missing:** this module is **not wired into real V2 or V3 consensus,
wallet, transfer signing, libp2p Noise, mTLS/witness HSM or production genesis**.
An independently trusted historical validator-set root is still required;
the standalone roster checksum is not an authoritative genesis.
It contains NO production signing guard, remote cross-host fencing, QC-finalized
state machine, audited VRF/beacon, key rotation/backup, web/mobile signer or
remote operator custody. A ML-DSA signature alone does not finalize a block.

Command: from this directory with Go 1.27.4,
`go vet ./...`, `go test -race -count=2 ./...`.
The root Go 1.26 module does **not** import this nested module.
CI checks this specific module via `.github/workflows/v3-pq-core.yml`.
Follow [P0 #284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[mainnet #42](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
and [migration roadmap](../../docs/crypto-pqc-v3-migration.md).

## Atomic local multi-round catch-up over exporter-bound hybrid TLS (NO WAN)

The four-PID verified-only lab can now receive a **contiguous, separately
authenticated ML-DSA-65 timeout-QC sequence** as a single bounded batch.
Three independent OS signers issue genuine 3/4 round-0, round-1 and round-2
ZTC3 certificates; the original fourth PID remains at round 0, rejects
truncated/replayed/forged/underquorum batches and atomically adopts round 3
only after every QC re-verifies against its own parent/state/committee pins.
It then PREVOTEs and conditionally PRECOMMITs a genuinely executed transfer
block over fresh mutually ML-DSA-exporter-bound TLS1.3 X25519MLKEM768
connections. This is **one GitHub machine, one test controller, ephemeral
software keys, volatile round floor and classical TEST x509**, not live
multi-provider WAN, nonrollbackable remote custody, production TLS identity,
a complete BFT pacemaker or mainnet. See
[the explicit local batch recovery evidence boundary](../../docs/v3-hybrid-timeout-batch-catchup-boundary.md)
and [P0 WAN devnet #327](https://github.com/the-code-learner/Zephyr-Chain/issues/327).
**Mainnet NO-GO.**
