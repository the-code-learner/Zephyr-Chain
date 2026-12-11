# V3 ZEV3 signed equivocation evidence — source-only

**11 December 2026 — research-only; mainnet NO-GO.**

The isolated Go 1.27 V3 `pqwire` module provides the canonical,
bounded `ZEV3` envelope and independently pinned
`VerifyPinnedExperimentalEquivocationProof` verifier. It verifies
**two genuine FIPS 204 ML-DSA-65 signatures** made by the **same**
validator public key for **different targets** in exactly the same
network, epoch, height, round and signature purpose.

Allowed roles are **PROPOSAL**, **PREVOTE** and **PRECOMMIT**.
A cross-purpose pair, old generic V2-like `PurposeVote`, witness or
timeout signatures, two signatures over the same target, different
heights/epochs/rounds, foreign keys, malformed or classical-sized
signatures **cannot** constitute a `ZEV3` same-slot conflict.

## Verification and trust boundary

The canonical wire is fixed-size:

`ZEV3 || signed ZPQ3 (smaller target) || signed ZPQ3 (larger target)`.

Each embedded `ZPQ3` includes the full public key and signature. The
parser rejects extra bytes, truncation, reversed order, invalid FIPS204
signature, and cross-protocol magic/role substitution. The constructor
can reorder two real proofs; the decoder cannot silently normalize an
untrusted, noncanonical wire frame.

A cryptographically valid pair is **not** sufficient to implicate a
currently authorized validator. The caller must independently obtain
and pin the exact trusted roster commitment from verified genesis or
finalized ancestry, as well as network, epoch, height, round and purpose.
The verifier recomputes that commitment and checks membership with the
actual signing key. An arbitrary peer or evidence producer cannot
self-authorize its own signing key or roster. Changing a validator's
weighted power changes the roster commitment and is rejected.

Even after all checks pass, the evidence proves **only** that the
private key produced contradictory signatures in one signing slot.
It does **not** prove block validity, execute a transaction, establish
a majority quorum, determine whether the private key was stolen, or
authorize slashing, finality, account seizure, governance action or
mainnet activation. Cross-round votes may be valid with a separately
reviewed safe unlocking protocol and are **not** classified as
equivocation by this narrow source-only primitive.

The current V3 four-process experimental lab uses disposable software
ML-DSA keys and localhost hybrid TLS. No integrated production
equivocation observer, live Byzantine scheduler, safe unlocked BFT
runtime, independent physical operators, globally nonrollbackable
signer custody or public authenticated genesis exists yet. The evidence
may be used by a **future** read-only watcher only after authenticated
trust distribution and policy review.

A separate hostile four-key test deliberately constructs TWO distinct
cryptographically genuine 3-of-4 PRECOMMIT certificates over conflicting
candidate hashes. Exactly two keys sign both targets; the remaining two
keys each sign only one. The unavoidable certificate intersection yields
TWO independently verifiable `ZEV3` proofs. Reducing either certificate
to 2-of-4 signatures fails the quorum gate. These are malicious
source-fixture signatures **without** a live protected validator signer:
the test demonstrates quorum-intersection accountability, not that a
correct BFT runtime can finalize both histories.

The required GitHub Go 1.27 V3 CI runs real ML-DSA regression tests,
including valid same-slot conflicts, independently pinned roster
refusal, same-target non-conflicts, cross-role, cross-round and
classical-signature downgrade rejection. This is source-level crypto
validation, not independent public-network fault evidence.

Blocking dependencies: [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290)
(V3 BFT runtime), [#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298)
(trusted genesis), [#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284)
(PQ crypto policy), [#327](https://github.com/the-code-learner/Zephyr-Chain/issues/327)
(independent WAN devnet), [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302)
(V3-only single-chain cutover) and [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42)
(mainnet NO-GO).

No CORTEX, Cloudflare/Fly, external validator, DNS, production signer or
public deployment was changed.
