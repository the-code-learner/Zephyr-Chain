# Zephyr V3 — independently pinned multi-height executed two-phase read-only verifier

**13 December 2026 | P0 #290 / #327 / #42 | source-only preproduction | MAINNET NO-GO**

## Motivation

[Physical original GitHub ↔ Fly two-phase proof #49160035105](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49160035105) established that six actual GH runner jobs and a real Fly Go receiver verified original ML-DSA PREVOTE/polka/PRECOMMIT signatures over end-to-end TLS1.3/X25519MLKEM768. Its vote target was a source-run challenge rather than a signed, *executed* transfer block. That successful source-boundary test did NOT prove finalized balances, nonces, state roots or multi-height consensus.

The existing V3 PQ core already has `VerifyPinnedExperimentalV3OnlyChain`: real genesis-council ML-DSA quorum, deterministic proposer signatures, complete per-height ordered transfer execution and separate 3/4 PREVOTE/PRECOMMIT certificates, state roots, old-roster signed H+1 transitions and exact trusted tip. This change **exposes that existing verifier**, instead of copying consensus rules, through an opt-in strict read-only CLI mode suitable for inspecting a public node/wallet/CI artifact against *separately authenticated* genesis and expected tip pins.

## Example

```bash
cd v3/pq-go127
go run ./cmd/zephyr-v3-verify \
  -trusted-pin /operator/offline/genesis-root-pin.json \
  -inventory /untrusted/genesis-public-inventory.json \
  -certificate /untrusted/genesis-council.zgc3 \
  -trusted-tip /operator/offline/expected-terminal-checkpoint.json \
  -executed-chain /untrusted/complete-v3-executed-chain.json
```

The first three inputs are exactly the already-existing genesis verifier's sources. The **new fourth input** is independently operator-pinned JSON with EXACT fields (all lowercase hex digests, no extra or duplicated object keys):

```json
{
  "network_hex": "<64 lowercase hexadecimal characters>",
  "height": 2,
  "block_hash_hex": "<64 lowercase hexadecimal characters>",
  "active_epoch": 0,
  "active_roster_root_hex": "<64 lowercase hexadecimal characters>",
  "account_root_hex": "<64 lowercase hexadecimal characters>"
}
```

The fifth input is untrusted JSON `{"blocks":[...]}` where each element is the existing Go `pqwire.ExperimentalV3OnlyProposedBlock` JSON shape. The full public proposal includes an ML-DSA PROPOSAL signature and `Executed` block with all ordered signed `ExperimentalTransfer` bodies and both phase-specific canonical `ExperimentalPhaseCertificate` proofs. It must NOT include private keys, signed server credentials, V2 state or claimed trust pins. Standard Go JSON fields for these existing source-only evidence types are used; binary signatures/keys are base64 encoded.

The verifier uses the operator's separately trusted genesis ZGM3/ZGC3 root and full initial state, and an independently provided terminal block/state/roster root. It recomputes **every** body commitment, exact transaction nonce/balance/replay constraints, state root, scheduled proposer and ML-DSA signatures, both weighted BFT-phase quorums, contiguous historical parents and roster transitions at H+1, rejecting changed tips and truncated histories. It is bounded to 64 heights, 1,024 transfers and 4,096 aggregate phase/transition signatures by the existing verifier, with an additional 32 MiB JSON file cap. This CLI currently verifies an uninterrupted chain beginning at signed height-zero genesis, not arbitrary peer-selected snapshots.

Every file must be regular, non-symlinked and distinct by inode; the trusted pin and trusted tip must not be group/world writable. Each is revalidated by file descriptor identity and bounded reads. JSON must reject duplicate keys **at any depth**, non-UTF-8, unknown fields, trailing documents and excessive nesting. A positive read-only JSON report is issued **only after all checks pass**, and includes verified terminal height/block/state, true executed-transfer/dual-QC/proposer/genesis verification flags, and explicit false `executed_bft_finality_verified`, `independent_operator_custody_verified`, `production_post_quantum_https_verified`, `mainnet_authorized`. An error prints no partial success, chain secrets, input keys or raw signatures.

## Strict trust boundary

A local pin file and a cryptographically valid council-signed genesis are **not independent operator trust** by themselves. A malicious peer can produce internally consistent proof and claimed tip if a verifier copies those *expected* values from the same untrusted object. The operator must supply and authenticate all expected genesis and terminal commitments through a separate trusted out-of-band channel. This offline mode does NOT create those pins or establish they came from independent operators; it never signs, votes, starts a node, exposes a listener, mints, or authorizes mainnet.

Even correct two-phase ML-DSA QC evidence **does not prove a live BFT lock/unlock state machine**, Byzantine-safe round-change, durable nonrollbackable global signing floor, production PQ X.509 HTTPS, independent physical validators, DA, wallet compatibility, economics, or transaction processing under WAN faults. Therefore the next network milestone is to feed this exact executed block/transfer/QC package through original independently owned WAN signing processes and check it on Fly with truly external genesis/roster and state pins, then multi-height/restart/partition faults. No CORTEX, Cloudflare/Fly controller, shared credentials or domains are involved in this CLI source patch. V3 alone is the future production protocol; V2 remains a nonproduction regression baseline.
