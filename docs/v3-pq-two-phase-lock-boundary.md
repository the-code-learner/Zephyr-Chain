# Zephyr V3 — phase-separated ML-DSA PREVOTE/PRECOMMIT and conservative lock

**P0 / SOURCE-ONLY / MAINNET NO-GO.** Tracks
[#290 V3 runtime](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#284 PQ crypto](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#42 mainnet](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
and the separate [#292 HTTPS/P-256](https://github.com/the-code-learner/Zephyr-Chain/issues/292).
This source-level candidate-commit verifier does NOT establish
production BFT finality or move any actual provider infrastructure.

## Distinct post-quantum consensus voting phases

The earlier `ZQC3` `VoteCertificate` proves a quorum of ordinary
`PurposeVote` ML-DSA-65 signatures. Ordinary votes are insufficient
to demonstrate BFT finality. We now add genuinely distinct
`PurposePrevote=6` and `PurposePrecommit=7` with Go 1.27 FIPS 204
`crypto/mldsa` signature contexts:

- `zephyr/v3/consensus/prevote/1`
- `zephyr/v3/consensus/precommit/1`

A real signature under either purpose cannot count as the other,
nor as a generic vote, HTTPS response, witness, roster transition,
wallet transfer or proposed block. No classical P-256/Ed25519
downgrade or implicit compatibility mode exists.

`ExperimentalPhaseCertificate` is the new bounded, canonical
`ZPC3` indexed wire envelope: magic/version, 1-byte PREVOTE or
PRECOMMIT purpose, network, epoch, height, round, target candidate
block hash, expected roster root, strictly increasing signer indices
and full 3309-byte ML-DSA-65 signatures. Parser rejects truncated,
extra, reordered/duplicate index, malformed-purpose and oversized
wire input before allocating variable-sized signer data. The
verifier requires an externally authenticated roster, recomputes
its root and verifies **every** domain-specific signature, unique
membership and strictly more than 2/3 total weighted voting power
without multiplying powers into an overflowing integer.

`ExperimentalTwoPhaseCommit` needs **BOTH independent** PREVOTE and
PRECOMMIT `ZPC3` certificates for exactly the same network, epoch,
height, round, candidate block hash and authoritative roster root.
A generic vote or single-phase quorum cannot satisfy this property.
The input header is itself a v2-domain commitment to the transaction
body, executed state root, parent hash and transition roster hash.

## Explicitly executed two-phase ancestry

`VerifyPinnedExperimentalTwoPhaseExecutedChain` combines these
independent double-phase quorums with the previously shipped
`VerifyPinnedExperimentalExecutedBlockChain`:

- Trust anchors are independently supplied parent+tip signed-chain
  checkpoints and parent+tip **executed accounts-state roots**.
  Untrusted peer-provided expected roots must NEVER become pins.
- Each height's historical validator roster and voting power must be
  authenticated, including >2/3 OLD-authority authorization of a
  roster transition committed in that old committee's block.
  The NEW roster signs both phases **only starting at height H+1**.
- Each ordered signed ML-DSA transfer body is replayed against the
  previous independently pinned account-state chain; a fabricated
  QC-signed root, altered transfer, changed nonce or inflated supply
  is rejected even with authentic supermajority phase signatures.
- The prototype temporarily requires the prior generic `ZQC3`
  vote certificate **in addition to both ZPC3 phase certificates**
  to reuse the existing audited offline ancestry verifier. This is
  intentionally redundant source-only evidence, **NOT** a proposed
  three-vote production consensus protocol. A live BFT runtime must
  remove that redundant generic certificate after independently
  verifying the complete phase-specific ancestry and lock rules.
- Aggregate signature work is bounded to 4096 across generic vote,
  old-roster change, PREVOTE and PRECOMMIT certificates over at most
  64 blocks and 1024 transactions. Verification is synchronous
  in-memory lab code, not a network consensus process.

## Conservative in-memory lock policy — NOT rollback-protected custody

`NewExperimentalConservativeLock`,
`AuthorizeExperimentalPrevoteIntent` and
`AuthorizeExperimentalPrecommitIntent` model a **restrictive**
non-nil vote authorizer for one (network, epoch, height):

1. A local PREVOTE intent for the exact nonzero target and round
   must be accepted first; conflicting same-round prevotes and
   older-round rollbacks fail.
2. A PRECOMMIT intent is permitted only after **a genuine >2/3
   PREVOTE QC** over exactly that local target, round, network,
   epoch, height and externally pinned voting roster.
3. That PRECOMMIT *locally locks* the target for the height.
   Subsequent same-target later rounds can progress; **any**
   different-target prevote/precommit is forbidden at the height
   even when a later proposal claims an unlock certificate.
4. This policy is **stricter than Tendermint-style validRound
   unlocking**, conservatively sacrificing liveness. It does NOT
   support nil prevotes, nil precommits, proposer verification,
   round timeouts, asynchronous message sequencing or the
   full live BFT state machine. It cannot safely replace a
   standard, independently reviewed BFT lock/unlock protocol.
5. The helper merely returns the next **in-memory signing-intent
   state**. The calling validator must atomically and durably
   reserve the exact state in a **global, remotely fenced,
   nonrollbackable operator journal BEFORE signing** with
   ML-DSA-65. Such a journal, cross-instance admission and HSM
   integrations do not exist in this isolated V3 module.
   Resetting an in-memory object can erase a lock; do not
   mistake this prototype for double-sign prevention.

`AdvanceExperimentalConservativeHeight` requires a caller-supplied
**independently authenticated FINALIZED checkpoint** with exact
locked block hash, height, network and next-height roster. It
does **not** itself establish that external BFT finality.
A malicious caller can supply a fabricated checkpoint, which is why
a proper runtime/genesis trust chain remains a separate release P0.

## Mandatory further security evidence before MAINNET GO

- Implement and audit a real proposer, nil-vote/timeout and round
  protocol with authenticated `validRound` unlock, safety proof,
  liveness under partial synchrony, vote/commit WAL and Byzantine
  adversarial multi-operator tests.
- Replace the redundant legacy ordinary-vote certificate with actual
  BFT-phase ancestry; finalize blocks only after full state execution,
  global signer custody and source-of-truth genesis have been checked.
- Prove H+1 epoch activation following **actual finalized**
  committee decisions and across crash/restart, backup restore,
  concurrent signers, network partitions and forged peer evidence.
- Integrate honest PQ wallet/Citizen signatures, authenticated
  libp2p/QUIC/witness/beacon/VRF paths and end-to-end TLS identity.
  Current Cloudflare public workers.dev P-256 leaf+WE1 CA remains
  an external [#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292)
  release blocker; DNS delegation is waiting for service activation.
  No Cloudflare, warebench.com, CORTEX, Fly or shared resource
  has been changed.

## New optional pre-sign journal evidence

The follow-up [ZSJ3 CAS-before-sign scope](v3-pq-monotonic-signing-boundary.md)
defines a source-only monotonic intent record and a guard that
checks a conditional remote revision BEFORE generating real PREVOTE
or PRECOMMIT signatures. Its **backend is not implemented**:
the 32-object concurrent in-memory mock does not establish
nonrollbackable custody or multi-host fencing, and ordinary
software keys remain bypassable. Therefore the production
BFT/key custody P0 is STILL OPEN.

Go 1.27.4 V3 Actions runs gofmt, go vet, real ML-DSA
`-race -count=2` hostile tests, existing signed body/witness
corpora plus new bounded `ZPC3` parse/canonicality fuzz.
The acceptance claim is **offline phase separation and executed
candidate proof**, never distributed finality or production TPS.
