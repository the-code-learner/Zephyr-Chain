# Zephyr V3 — monotonic validator signing journal and CAS-before-ML-DSA

**P0 / SOURCE-ONLY ADAPTER / MAINNET NO-GO (10 December 2026).**
Tracks [#211 signing custody](https://github.com/the-code-learner/Zephyr-Chain/issues/211),
[#290 real BFT runtime](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#284 PQ crypto](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#42 mainnet](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
and the separate [#292 HTTPS/P-256](https://github.com/the-code-learner/Zephyr-Chain/issues/292).
This feature changes **only** the standalone Go 1.27 V3 source module,
its race/fuzz CI, roadmap and documentation. No production service,
remote KV, database, HSM, Cloudflare zone, DNS or Fly deployment has
been configured by this change.

## The failure being addressed

The prior `ExperimentalConservativeLock` guarded local PREVOTE /
PRECOMMIT signing intents, but its state was an in-memory object.
A validator clone, VM snapshot rollback, crash restart, backup restore
or two concurrent processes using the same private key could start
with an *old lock* and sign conflicting evidence. Genuine FIPS 204
ML-DSA-65 signatures do not prevent a validator from equivocating;
the anti-equivocation property requires **persistent, globally
monotonic and fenced authorization before every signature**.

## Implemented code and source-only security boundary

The new `v3/pq-go127/pqwire/fenced_signer.go` adds:

1. **Canonical ZSJ3 record, revision and complete lock state.**
   `ExperimentalSigningJournalEntry` binds the full 1952-byte
   validator ML-DSA-65 public key, externally controlled network,
   epoch and height, revision, previous revision digest, complete
   PREVOTE/PRECOMMIT/locked target-and-round fields and SHA-256 digest.
   Its fixed-width `ZSJ3` binary encoding is versioned and
   domain-separated (the journal is NOT consensus wire). The decoder
   checks exact length, canonical boolean flags, ML-DSA public-key
   validity, shape, revision genesis rules and all digest bytes.
   Every new revision refers to its predecessor; `math.MaxUint64`
   revision overflow fails closed.
2. **Monotonic intent transition checks.** Even a new record with a
   perfectly recomputed digest is rejected if it clears a previous
   PREVOTE or PRECOMMIT, goes back to a prior round, changes a
   locked target, removes a lock, or creates a PRECOMMIT without
   a previously reserved matching local PREVOTE. An initial
   nonzero target and one target per round are required.
3. **Explicit trusted external backend interface.**
   `ExperimentalMonotonicJournal.Load` and
   `CompareAndSwap` deliberately have **no default working
   production implementation**. A provider must offer globally
   linearizable, authenticated, durable compare-and-swap against
   both expected revision and current digest, and a monotonic
   high-water floor that survives crashes, regions, backups, VM
   snapshot restores, provider failover and signer clone attempts.
   A merely `fsync`ed local file or a mutex/ephemeral database is
   **not** anti-rollback and is not sufficient. The backend must
   prevent re-provisioning or erasing an existing identity and
   enforce the state transition invariants and access controls.
   `NewExperimentalSigningJournalGenesis` only constructs
   proposed bytes: it does not provision protected storage.
4. **Reserve → readback → sign.** `ExperimentalFencedSigner` holds
   an *experimental software* ML-DSA private key and a backend
   reference. Before emitting each `PurposePrevote`, it loads the
   existing revision, checks independent network/epoch/height
   expectations, applies the conservative lock rules, submits a
   conditional `CompareAndSwap` for exactly the next hash-linked
   revision, and **reads it back** through the required linearizable
   backend. Only then does it invoke the real Go `crypto/mldsa`
   signed evidence path and independently validate the resulting
   signature. A missing journal, failed CAS, stale readback,
   unexpected revision, missing key, invalid state, cancellation
   or ambiguous CAS acknowledgement produces no signature.
5. **PRECOMMIT requires genuinely authenticated polka.**
   `SignPrecommit` additionally checks the existing local matching
   PREVOTE intent and a real independently roster-pinned strictly
   >2/3 ML-DSA PREVOTE QC over exactly the same network, epoch,
   height, round and target. It atomically reserves the locked
   state before emitting PRECOMMIT. Concurrent attempts with
   conflicting targets must not both succeed under a correctly
   implemented provider contract.

**Important nuance:** a previous CAS can be successfully persisted
but its acknowledgement lost. The adapter returns an error and
**does not sign** on such an uncertain outcome. A later retry
loads the journal and can re-reserve the **same** prior target under
a higher revision. An ambiguous write is never silently treated
as success.

## Actual tests vs unverified assumptions

`fenced_signer_test.go` has real Go 1.27 ML-DSA65 signing tests:

- Full canonical ZSJ3 binary record and every-bit mutation tests,
  wrong magic, truncated/trailing data, malformed flags, ECDSA
  P-256-width keys, invalid revision ancestry and overflow.
- A genuinely signed PREVOTE followed by a genuinely signed
  PRECOMMIT, checked against a real 3/4 FIPS 204 committee PREVOTE QC.
  Simulated restart constructs a second signer using the **same
  existing journal** and cannot sign a competing target.
- 32 **concurrent same-key independent signer objects** racing
  different blocks at the same height/round through one in-memory
  mutex-backed test CAS. Exactly one signature may succeed; the
  others must be rejected. This tests adapter sequencing and CAS
  protocol, **not multi-host remote provider resilience**.
- Back-end unavailability, missing state, cancelled context,
  wrong network/epoch/height, corrupted quorum or P-256 signatures,
  failed CAS, lost acknowledgement AFTER successful CAS, stale
  readback AFTER successful CAS and recovery by monotonic same-target
  retry. These paths must not emit signatures.
- Hash-consistent forged high-revision attempts to clear a signed
  PREVOTE, PRECOMMIT or lock, reduce rounds or sign another target
  must fail both the pure transition gate and the test CAS mock.
- Bounded canonical ZSJ3 wire fuzz corpus, checked along with
  Go 1.27.4 `gofmt`, `go vet`, real-key `go test -race -count=2`
  and the existing V3 PQ/HTTPS/two-phase/execution fuzz suites.

### What these tests specifically DO NOT prove

The test `testFencedJournal` is an **in-memory mutex mock**. It
provides no crash durability, remote high-water revision, independent
key authorization, protection against forged backend state,
operator separation, replication consistency, VM snapshot restore,
Cloudflare Durable Object linearizability proof, real HSM protection,
hardware monotonic counters, Byzantine provider faults or cross-cloud
concurrency evidence. Its behavior must **never** be cited as
an actual remote signing provider or multi-host devnet deployment.

The experimental `ExperimentalFencedSigner` still holds an ordinary
Go software private key; a caller with a copy can bypass this adapter
and call `SignExperimental` directly. Thus this adapter **does not**
currently enforce exclusive signing. A production backend must
hold the key in protected custody and implement **CAS+sign as one
access-controlled remote operation** with revision fencing, plus
audited operator enrollment and independent trusted genesis.
No production signer interface has been deployed.

A cryptographic hash chain alone is **not** a rollback detector:
restoring an older snapshot with its matching hash still validates.
The remote provider **must** maintain its protected monotonic
revision floor outside the snapshot/restore boundary; the adapter
cannot attest that property.

The present conservative lock refuses all competing nonnil values
at a height after PRECOMMIT. It omits nil votes, safe unlocking,
full proposer/timeout pacemaker, liveness under partial synchrony,
true multi-phase BFT commit, durable finalized-height advancement,
runtime state machines and a public independently pinned genesis.
This adapter deliberately handles only an already provisioned
**single height**; a production operator must not reset a journal to
height+1 based on a peer-provided checkpoint. Proper authenticated
BFT-finalized state and audited handover are mandatory.

## Release requirements / next operational implementation

1. Build a **dedicated Zephyr-only** remotely enforced signer
   backend with actual independent high-water CAS, fencing,
   identity ACL and exclusive ML-DSA key custody. Prove behavior
   on multiple real hosts/accounts, including delayed writes,
   partial outages, split brain, old VM snapshot restore and
   concurrent same-key requests.
2. Define authenticated checkpoint and epoch-transition gates
   to advance protected signer state after real BFT finalization,
   never from untrusted peer-supplied state. Include durable crash
   recovery, timeout/nil vote semantics and safe unlock/liveness.
3. Demonstrate and peer-review real executed BFT finality,
   independent validator operators, trusted public genesis,
   wallet/Citizen and network PQ identity. No release without
   external independent security review and adversarial evidence.
4. TLS public-edge/P-256 issue #292 stays open separately.
   User's warebench.com subdomain delegation service is not yet
   activated: **do not** touch unrelated Cloudflare zones,
   CORTEX, shared infrastructure or registrar DNS.

**Mainnet remains NO-GO.** This implementation is a meaningful
failing-closed laboratory precondition, not an operational
remote-signing guarantee.
