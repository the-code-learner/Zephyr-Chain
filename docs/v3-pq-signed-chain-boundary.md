# V3 PQ — bounded signed block ancestry / epoch activation boundary

**P0 / SOURCE-ONLY PREPRODUCTION / MAINNET NO-GO.** Tracks
[#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42) and
[#250](https://github.com/the-code-learner/Zephyr-Chain/issues/250).

The Go 1.27-only package [pqwire](../v3/pq-go127/pqwire) now composes three
separately checkable artifacts, **without importing the Go 1.26 V2 runtime**:

1. A fixed-field, domain-separated `ExperimentalBlockHeader` commitment
   over Network, Epoch, Height, ParentHash, StateRoot, **TransfersRoot**,
   RosterRoot and an optional TransitionDigest. The TransfersRoot was added
   to cryptographically bind the ordered signed transfer body; the original
   header-only checker intentionally does NOT execute or verify that body. The round stays in signed vote evidence,
   **not** in the block hash. No V2/classical algorithm fallback.
2. A `ZQC3` `VoteCertificate` containing real ML-DSA-65 **vote**
   signatures and canonical roster indices, verified against the old
   committee's **independently pinned** roster root and >2/3 old power.
3. An optional `RosterTransition` with its distinct
   `PurposeRosterTransition` signature context and >2/3 **old-committee**
   approval of network, old/new epochs, activation height and roster roots.
   Its digest must be inside the old committee's signed block header.

## Explicit height semantics

At current active epoch E and height H:

- The old epoch E's validators sign the header of block H, including the
  full roster-change digest if there is a transition. Both the *block QC*
  and the *transition-specific old-roster approval* are checked.
- The transition must specify **activation height H+1**, not H or an
  operator-chosen later height. Its destination roster is then active for
  checking the **next** block, height H+1, in epoch E+1.
- The following header must commit to the prior header hash, carry the new
  epoch and new trusted roster root, and present >2/3 **new-roster** ML-DSA
  votes. It cannot retroactively vote for block H. A proof ending on
  the old-roster transition block is rejected until at least one signed
  new-epoch H+1 header is independently verified.
- Every height is contiguous; the parent hash, epoch and currently active
  root are checked against the previous verified checkpoint. The final
  *hash, height, next-block epoch and root* must all equal an **independently
  authenticated expected tip**. A peer cannot choose either trust anchor.
  A valid signed prefix cannot be silently accepted as the requested tip.

The API `VerifyPinnedExperimentalBlockChain(parent, roster, proofs, tip)`
applies these checks. It is intentionally bounded to 64 headers and **4,096
total QC/transition signatures** per verification call to cap attacker
ML-DSA work. Each vote-certificate remains independently canonical and
limited; this is **not** an unbounded history synchronizer.

## Threats explicitly exercised

The tests create real ML-DSA-65 keys, approvals and vote QCs for two and
three adjacent blocks with one and two epoch changes. Negative cases include
wrong parent/genesis, mismatched finalized-tip pin, height skips/replay,
old/new epoch substitution, new committee self-certifying an earlier block,
2-of-4 QC attempts, tampered signatures, changed signed round, state-root
and block-hash modification, wrong roster roots, altered transition
destination/activation, missing or unsigned transitions, duplicated
transition approvals, unsigned root changes, truncated proof and oversized
verification workload.

The header commitment is **not** state execution evidence. A random nonzero
StateRoot, a source-claimed genesis checkpoint or an old-quorum set of
ordinary vote signatures does **not** prove BFT finalized consensus.
The independent parent/tip pins are required external trust assumptions,
not generated cryptographic truth by this helper.

## Still required before any public testnet/mainnet authorization

Actual V3 consensus must implement and prove: well-defined vote phases,
proposer authenticity, locked-round unlock and conflicting-QC prevention,
durable reserve-before-sign across crashes and remote nonrollbackable global
fencing, *QC-finalized* validator-set changes in deterministic executable
state, genesis and historical ancestry authentication and long-running
multi-host adversarial state/root consistency. Transaction/wallet/Citizen,
P2P/witness/VRF authentication, X25519MLKEM768 transport **and quantum-safe
server authentication** must be migrated and audited separately. The current
Cloudflare managed workers.dev chain was measured with a P-256 leaf and
intermediate CA and fails the strict production TLS policy.

**No measured TPS**, minting, production BFT finality, external hardware
operator independence or mainnet GO is inferred from this source-only suite.
Use GitHub Actions Go 1.27.4 `V3 PQ ML-DSA-65 cryptographic core tests`
(vet, race, bounded fuzz) for cryptographic source regression, and retain
the V2 devnet release isolation.
