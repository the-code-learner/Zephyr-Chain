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
