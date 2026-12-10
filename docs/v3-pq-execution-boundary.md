# Zephyr V3 — ML-DSA-65 transaction execution and QC-bound state

**P0 / SOURCE-ONLY / NO PUBLIC MAINNET.** This is an experimental
execution-verification precondition, not a consensus implementation.
Parent gates: [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
and the separate [#292 HTTPS / P-256 certificate blocker](https://github.com/the-code-learner/Zephyr-Chain/issues/292).

## What the pre-existing V3 code did NOT prove

The original source-only `VerifyPinnedExperimentalBlockChain` checked a
contiguous ML-DSA-65 signed-header vote quorum against externally
pinned parent/tip and old-roster-approved NEXT-height epoch transitions.
A signed header's 32-byte `StateRoot` was an *unverified assertion*.
A real >2/3 committee could sign an arbitrary fabricated state root:
the verifier had no transactions or execution engine to detect it.
Ordinary >2/3 **vote** QC signatures alone still do **not** make a
multi-phase BFT commit, establish an executed chain or prove finality.

## Added preproduction protocol primitives

Isolated Go 1.27 standard-library `crypto/mldsa` implementation in
`v3/pq-go127/pqwire/experimental_execution.go`:

1. **Pre-provisioned FIPS 204 ML-DSA-65 ledger accounts:** 1952-byte
   public key, non-negative `uint64` balance and last-used outgoing
   `uint64` nonce. Network-scoped canonical accounts-root uses a
   versioned SHA-256 domain, two-byte account count and sorted full key
   bytes with 8-byte big-endian balances/nonces. Reject duplicate
   accounts, invalid public keys, empty or >256 accounts and
   any overflow of aggregate balances. Root does not authenticate
   its own provenance: genesis or previous executed checkpoint MUST
   independently pin it. No sparse Merkle proof or mobile Citizen
   membership proof is implemented.
2. **Real signed experimental transfers:** Sender uses genuine ML-DSA-65
   with unique context `zephyr/v3/experimental/transfer/1` distinct
   from validator votes, roster changes, witnesses and HTTPS
   application response proofs. Versioned message binds exact
   network, epoch, height, next outgoing nonce, positive amount,
   full sender key and recipient key. No classical P-256 or Ed25519
   signature fallback. A signature is necessary but does NOT establish
   that the signer owns any account balance: execution verifies its
   membership in the externally pinned state snapshot.
3. **Block body authenticity:** Experimental signed block header now
   hashes a `TransfersRoot` field **in addition to** its state root,
   parent hash, network, epoch, height, roster and transition digest.
   The transfer-body digest is order-sensitive and covers every
   transfer commitment **AND exact full signature bytes**, framed by
   network/epoch/height/count. Empty bodies have a unique nonzero
   digest. Historic header-only zero body roots may be syntactically
   accepted by the standalone header verifier but are **never
   accepted by execution-aware verification**. The header commitment domain is explicitly bumped from
   `zephyr/v3/experimental/block-header/1` to
   `zephyr/v3/experimental/block-header/2` so mixed-version
   hashes never silently match. This changes *experimental* header
   hashes; the standalone source was never deployed as an authorized
   V3 chain. No old V2 wire paths change.
4. **Deterministic bounded execution:** At most 128 ordered transfers
   per block, 1024 total per proof, max 64 signed headers. All
   transfers replay in order against a defensive in-memory copy of
   complete accounts. Every transfer must have exact current
   network/epoch/height, an authorized sender/recipient, a valid
   transaction-purpose ML-DSA signature, sender balance >= amount,
   next exact nonce and no account overflow. No auto-account-creation,
   partial acceptance, amount rounding, fees or minting. Total
   supply is preserved in this restricted experiment.
5. **Anchored execution + committee evidence:** The new
   `VerifyPinnedExperimentalExecutedBlockChain` first runs the
   previously isolated old-committee / new-committee QC/roster chain
   proof with two separately provisioned parent/tip checkpoints.
   It additionally requires independently authenticated **parent
   account-state root** and **tip account-state root**. It then
   reconstructs the exact signed transaction body per block,
   executes the transfers, and compares each computed state root
   with the state root in the ML-DSA-65 quorum-signed header. Any
   changed transaction, reordered body, falsified balance, replay,
   signer substitution or fabricated (even genuinely QC-signed)
   state root fails closed. Never accept pins copied from an
   untrusted remote proof.

## Tests and explicit security limitations

New genuine ML-DSA-65 fixtures cover two signed adjacent blocks at
heights 10/11 with a weighted 3/4 old-roster approval and NEXT-height
new-epoch 3/4 QC, transfers on both sides, sender nonces across the
handover, 102 units of conserved supply and fresh executed parent/tip
roots. An adversarial test gets a REAL old-roster supermajority to sign
an **incorrect** state root: the old QC-only proof accepts its
cryptographic signatures, while the execution-aware proof rejects its
false state computation. Additional tests cover body reordering,
replay, height/epoch/network mutation, signature bytes and P-256 key
width, spending before receiving, balance overdraft, foreign signer,
unsigned parent/tip pins, authority changes, invalid accounts,
overflow, duplicated accounts, missing transition and bounded resource
exhaustion. Go 1.27.4 V3 Actions runs gofmt, vet, real-signature
race tests, canonical wire/certificate/HTTPS fuzz and newly bounded
canonical account-root/overflow fuzz.

**This is NOT a production wallet or real BFT-finalized state root.**
There is no multi-phase commit, locked-round safety, validator proposer
rule, lock/unlock ancestry, peer topology, deterministic WASM/gas,
authenticated full genesis, production transaction wire decoding,
receipt/inclusion proofs, safe wallet key storage, globally fenced
remote monotonic signer, crash-consistent execution WAL, live signed
RPC serving, zero-knowledge privacy or production data migration.
The 256-account in-memory toy ledger cannot handle account creation
or realistic token issuance. All signatures and votes use a lab
signer, with no production key custody.

**Do not claim mainnet GO, finality TPS, production minting or
quantum-secure HTTPS on this evidence.** The public
`workers.dev` HTTPS certificate P-256 leaf and WE1 CA is separately
BLOCKED under #292 pending dedicated DNS/zone provision and audited
public-edge PQ identity. No CORTEX, Cloudflare/Fly, existing DNS,
origin configuration or production secrets are touched.

## Next mandatory work

- Actual V3 BFT prevote/precommit phase separation, locked-round
  rules, commit safety, finalized execution integration, crash
  recovery and adversarial multi-operator tests.
- Persistent, independently pinned genesis and remote, hardware/
  provider-fenced monotonic ML-DSA signing intent, backed by an
  operator review and external-independent security analysis.
- Canonical transaction wire, real wallet/Citizen verifier, inclusion
  proofs, deterministic gas and account creation/minting policy,
  fault injection and secure network authority.
- Separate active Cloudflare zone/cert solution scoped only to
  Zephyr, live TLS 1.3 hybrid audit of every applicable hop, no
  public P-256 CA/leaf and verified PQ application + WebPKI
  authentication with no classical downgrade.
