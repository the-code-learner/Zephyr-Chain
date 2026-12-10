# Zephyr V3 — phase-only executed ancestry without legacy ZQC3

**2026-12-10 | SOURCE-ONLY research | Mainnet NO-GO.** Tracks
[P0 #290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[P0 #284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[P0 #211](https://github.com/the-code-learner/Zephyr-Chain/issues/211) and
[release gate #42](https://github.com/the-code-learner/Zephyr-Chain/issues/42).

## Narrow improvement

The previous offline `VerifyPinnedExperimentalTwoPhaseExecutedChain` first
verified a legacy generic-vote `ZQC3` certificate for every block, then
verified separate ML-DSA PREVOTE and PRECOMMIT `ZPC3` quorums. Its three
signature sets are intentionally experimental, **not** a proposed BFT
protocol.

The new `ExperimentalPhaseOnlyExecutedBlock` contains **no** `VoteQC`
field. `VerifyPinnedExperimentalPhaseOnlyExecutedChain` directly verifies:

1. Exact independently authenticated parent checkpoint and executed
   account-state root, and an independently authenticated expected tip
   checkpoint and executed state root; neither can come from the peer's
   claim under verification.
2. Strictly contiguous block heights and parent hashes, correct active
   epoch and external validator-roster commitment at every height.
3. Two *different* domain-isolated, real FIPS 204 ML-DSA-65
   `PREVOTE` and `PRECOMMIT` >2/3 weighted `ZPC3` quorum
   certificates over the exact same candidate block, round and
   old- or new-epoch roster. No P-256, Ed25519 or generic vote fallback.
4. An OLD-committee ML-DSA signed roster transition committed in the
   old header, with activation **only at H+1**; require a subsequent
   new-committee double-phase QC and refuse a terminal handover with
   no next-epoch evidence.
5. The complete ordered, signed ML-DSA-65 transaction body and
   deterministic account execution, computed state root, nonces,
   conservation and exact final independent state-root pin.
6. Aggregate budgets **before expensive signature checks**: at most
   64 blocks, 4,096 total phase+transition signatures, 128 transfers
   per block and 1,024 total transfers.

Hostile tests cover fake and replayed phase QCs, swapped phases,
underquorum, unauthorized committee changes, premature activation,
truncated proofs, tampered transfers, stale state-root pins, aggregate
budget abuse, and even a genuinely signed two-phase quorum approving
a false *executed* state root. Ordinary-vote certificates are omitted
without breaking the new verifier, while the old legacy verifier still
rejects their removal.

## Security boundary that remains

The new function checks a **necessary cryptographic and execution
condition for a candidate commit**, NOT a safe distributed commit protocol.
It does **not** implement or prove: proposer admission, nil-vote/timeout
and unlocking semantics, asynchronous BFT lock safety/liveness, real
durable finalized state/WAL recovery, a trusted production genesis,
globally exclusive remote ML-DSA private-key custody, independently
nonrollbackable CAS journals, or independently operated multi-host
Byzantine recovery tests. A forged externally supplied parent/tip pin
can invalidate the trust premise. The existing `ZSJ3` remote fencing
adapter remains test-only with an in-memory provider.

The new verifier is an independent opt-in V3 research API. It does NOT
alter legacy V2 consensus, production wallet, Cloudflare Worker,
Cloudflare DNS, TLS certificates, Fly or CORTEX. The public Worker
P-256 certificate-chain blocker remains [#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292)
and is unrelated to this source-only proof.

**Release conclusion:** mainnet NO-GO. Run exact-head Go 1.27.4
`v3-pq-core` CI including race, vet, gofmt and bounded fuzz.
Only after successful exact-head checks may these changes be considered
a passing source-only verifier; do not cite earlier runs as proof.
