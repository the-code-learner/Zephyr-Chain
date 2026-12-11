# V3-only genesis→proposer→executed phase ancestry (source-only)

**11 December 2026 | New Zephyr development targets V3 only | MAINNET NO-GO**

Tracks [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302)
(single active protocol),
[#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290)
(BFT runtime),
[#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298)
(trusted genesis),
[#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284)
(PQ crypto) and [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42)
(mainnet NO-GO).

## Purpose

This patch extends the **sole forward V3 protocol track**.
V2 remains a temporarily retained **nonproduction lab/test reference**,
not a second chain that may run in parallel with a future V3 mainnet.
It does not start a V3 network daemon, activate either mainnet or
reissue any asset.

Until now an offline V3 phase/execution ancestry could prove authentic
PREVOTE and PRECOMMIT quorums over executed blocks but did **not** prove
that a correctly scheduled validator had signed the **PROPOSAL**.
Quorum signatures alone are not authorization to propose.

The new opt-in
`VerifyPinnedExperimentalV3OnlyChain` combines all these checks:

1. Verify a precise *externally pinned* `ZGM3` genesis and strict
   `ZGC3` threshold authorization: >2/3 **actual FIPS204
   ML-DSA-65** signatures from a configured canonical council of
   at least 4 distinct keys. Recompute the initial account balances,
   nonces, validator membership and weighted powers. The chain ID,
   network, genesis digest, council root, exact release digest and
   policy digest are supplied as independently trusted pins.
2. Verify contiguous **complete signed transfer execution**, the
   authorized old-committee `H→H+1` roster handover and the **two
   separate** ML-DSA-65 PREVOTE/PRECOMMIT QCs over each candidate,
   checking an independently pinned exact tip block and account root.
   **No ordinary generic V2/ZQC3 vote proof** is accepted or required.
3. For each block, derive a deterministic power-weighted scheduled
   proposer from the active independently authenticated roster,
   network, epoch, height, round and roster root; require a genuine
   **`PurposeProposal`** signature from that single scheduled key
   over the exact header target. Wrong signer, wrong epoch/round/target,
   old-committee proposer at H+1, replay, classical signature and
   valid but unscheduled validator signature are refused.
4. Maintain genesis-council key separation even across **newly
   activated validator rosters**. Initial council membership is already
   separated from accounts and original validators by ZGM3.
5. Apply existing bounds for max 64 ancestry blocks, max 4096 QC/
   transition signers, max 1024 transfers, initial 256 accounts and
   at most one extra fixed-size proposer signature **per block**,
   with an up-front proposer wire shape check.

The deterministic proposer schedule is a **research-only**
SHA256-based modulo-power selector. It can have slight modulo bias and
is **not** an independently reviewed unbiased VRF, threshold beacon,
leader fairness implementation, timeout algorithm or honest-lock proof.
The signatures in CI come from multiple distinct software-generated
ML-DSA keys inside **one runner**, not independent people or hosts.

## Adversarial acceptance evidence

A real-signature fixture authorizes genesis using 3/4 council keys,
executes a signed transfer at H1 under epoch 0, verifies old-committee
quorums and roster-change signatures, then executes a second transfer
at H2 under epoch 1 with a **new authorized active roster** and
genuinely signed different proposer eligibility. Negative tests reject
underquorum genesis, correctly re-signed but **independently unpinned**
alternative genesis policy, wrong chain/council pins, genuinely signed
unscheduled proposer, old-era proposer at H2, wrong round/epoch/network/
target, generic V3 `PurposeVote` masquerading as proposal, classical
P-256-sized signature, stale/replayed proposer, modified transfer,
forged QC, swapped externally expected tip and truncated H+1 ancestry.
Proposer selection is stable under validator enumeration permutations
and bound to exact power and roster root.

GitHub Actions Go 1.27.4 `gofmt`, `vet`, real-signature
`go test -race -count=2` and existing bounded fuzz must pass **on
the exact PR head** before review/merge.

## Explicitly unresolved

- Live V3 BFT proposer/timeouts/rounds, nil prevotes, safe lock/unlock,
  state persistence/WAL, finality witnesses, independent consensus
  operators and real WAN/split-brain recovery.
- Genuine independently controlled 3-of-4 genesis authority keys,
  authenticated out-of-band pin distribution, nonrollbackable global
  custody, revocation/key rotation and release provenance.
- V3 browser/Citizen wallet, transport peer identity, PQ randomness
  beacon, independent all-hop authenticated TLS and P-256 CA migration.
- Version-exclusive production deployment/activation, **one-way**
  V2 shutdown/state transition, V2 signer revocation and proofs of
  no dual-active production network; tracked in #302.

**All new product/runtime development is V3-only.** V2 safety tests
remain temporary engineering tools, not a second production protocol.
Do not declare real-assets mainnet GO on any source-level check.

## Follow-up: execution-gated PREVOTE/PRECOMMIT before signing (11 December 2026)

The `pqwire/verified_proposal_fenced_signer.go` opt-in source-only
`ExperimentalVerifiedCandidateSigner` closes a specific gap between
**offline proposer/execution verification** and the **actual ML-DSA
fenced signature decision**. The previously available low-level
`ExperimentalFencedSigner.SignPrevote(round,target)` can reserve and
sign an arbitrary nonzero target without verifying any proposal.
It remains an **unsafe source-only research primitive** and is NOT
a production voting API. The new verified-only wrapper deliberately
does not expose raw target-only PREVOTE or raw quorum-only PRECOMMIT.

For *each* genuine `PurposePrevote` and `PurposePrecommit` it:

1. Matches exact network, current epoch, current height, predecessor
   checkpoint and independently pinned parent-account root.
2. Checks the active roster commitment and scheduled proposer for
   this round; verifies the scheduled proposer's **actual ML-DSA-65
   PurposeProposal** signature on the exact candidate header hash.
3. Re-executes the full ordered signed transfer body from the
   complete parent account snapshot and validates both body and
   deterministic state roots **before any voting signature**.
4. Refuses all roster changes until validated cross-epoch signing
   handover exists; the scheduling hash is experimental, not a VRF.
5. On PRECOMMIT checks a distinct genuine >2/3 ML-DSA PREVOTE QC
   at exactly the same network/epoch/height/round/hash/roster.
6. Uses an opt-in `ExperimentalVerifiedCandidateJournal` contract
   requiring an **atomic, nonrollbackable (revision,digest)→next CAS**.
   The protected backend must independently authenticate its OWN
   parent/ledger/roster pins and perform proposer + execution checks
   **again inside this same conditional reservation**, then provide
   a linearizable exact readback BEFORE any signature is produced.
   A provider implementing only ordinary same-height CAS is NOT
   eligible for the new verified-only API.
7. Continues through H10→H11→H12 only with the separately required
   `ExperimentalHeightAdvanceJournal` two-QC executed height CAS
   contract. Old-height signer copies cannot advance the mock floor.

Test scenarios include: scheduled vs unscheduled genuinely signed
proposer, genuine proposer signing a false state root, stale parent
checkpoint and alternative peer-supplied parent account root,
changed body/round/height/epoch/roster, P-256-width fake signatures,
phase reflection, missing genuine PREVOTE QC, CAS failure/lost
acknowledgement and restart. A separate concurrency test races
16 signer attempts sharing one lab key/journal over **two different
valid, independently executed block candidates** at the same
height/round; only one target may obtain signed PREVOTE evidence.

**Trust and release limits:** the test provider is a single-process
mutex fixture seeded with local test pins, NOT real independent
trust, durable storage, remote compare-and-swap, exclusive key
custody or HSM. Test clients and software key holders can still call
low-level `SignExperimental` outside the wrapper. There is NO
distributed BFT round/pacemaker, safe unlocking or real finality.
Old-to-new roster handover is deliberately refused in this signer,
despite being separately supported by the offline V3 ancestry verifier.
This change alone does not make mainnet GO. #290, #211, #298,
#302 and #42 remain OPEN. No deployment, DNS, Cloudflare, Fly,
CORTEX or V2 production activation.
