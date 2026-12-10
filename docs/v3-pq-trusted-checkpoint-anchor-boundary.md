# Zephyr V3 — ZTA3 ML-DSA signed checkpoint trust anchors

**10 December 2026 | P0 source-only design | Mainnet NO-GO.** Tracks
[#290 BFT runtime](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#284 PQ policy](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#211 signing custody](https://github.com/the-code-learner/Zephyr-Chain/issues/211),
[#292 HTTPS](https://github.com/the-code-learner/Zephyr-Chain/issues/292)
and [#42 release](https://github.com/the-code-learner/Zephyr-Chain/issues/42).

## Threat: self-supplied "trusted" parent and tip

The prior V3 `VerifyPinnedExperimentalPhaseOnlyExecutedChain` is correct
**only when** its starting checkpoint, ending checkpoint, active validator
roster and account-state-root expectations are obtained independently of
the untrusted block proof. A hostile peer could otherwise supply both
its fabricated evidence and the expected hashes chosen to match it.
Hash comparison without authorized, independently sourced pins is not
authentication.

## New source-only ZTA3 format and verifier

`v3/pq-go127/pqwire/trust_anchor.go` introduces a canonical
fixed-width `ZTA3` envelope, signed by a **distinct ML-DSA-65
checkpoint authority** using Go 1.27 FIPS 204:

- Exact independently identified network, block height, block hash,
  active validator epoch and canonical roster root, and executed
  account-state root.
- Distinct `PARENT=1` and `TIP=2` role tags; a role-specific
  authority signature cannot be replayed as a different role.
- Full 1952-byte ML-DSA-65 signing public key, versioned domain
  `zephyr/v3/experimental/checkpoint-trust-anchor/1`,
  SHA-256 full-payload commitment, and 3309-byte ML-DSA-65
  signature with a dedicated FIPS 204 signing context.
- Strict `ExperimentalAnchorWireSize` (5410 bytes) with exact
  length, magic and role checks. A successful parse does **not**
  authorize the embedded key or validate its signature.
- `VerifyPinnedExperimentalCheckpointAnchor` requires a
  **separately provisioned `ExperimentalAnchorPin`** containing
  the exact expected commitment, authority key, network, height
  and role, checked before real signature verification.
- `VerifyAnchoredExperimentalPhaseOnlyExecutedChain` first
  verifies **both** independently pinned, authority-signed parent
  and tip anchors (same authority; no implicit rotation), then
  calls the existing two-phase real-ML-DSA QC and deterministic
  transfer/state verifier, including old-to-new committee H+1.

This avoids the unsafe pattern of accepting a network-provided
`expectedRoot` or `expectedTip` simply because the same peer
provided a matching hash. It does NOT make an arbitrary signer into
an independent operator or automatically discover a trusted root.

### Simulated trusted-pin ceremony for tests

The offline fixture owner generates a *different* authority signing
key from all validator and account keys, signs a PARENT checkpoint
and a TIP checkpoint, computes their exact commitments and provisions
`ExperimentalAnchorPin` structures independently before reading
any untrusted proof. Production must implement a reviewed,
authenticated genesis/trust-pin distribution ceremony, a signed
release manifest with pinned root keys, an anti-rollback height
floor, revocation and custody policy; the fixture is NOT such a
ceremony and MUST NOT be copied into a public production bootstrap.

The chained verifier additionally rejects a trusted authority key that
aliases ANY locally supplied account, initial validator or authorized
next-committee validator key. Otherwise compromise of one private
signing key could collapse two supposedly separate roles. This enforces
key-byte distinction only, NOT independent legal operators, remote
HSM custody or separate key material generated under independent policy.

### Adversarial acceptance tests

Real FIPS 204 signatures and executed ML-DSA-65 transfers/QCs
with OLD-roster H to NEW-roster H+1 transition, plus:

- Malicious peer substitutes its own fully valid ML-DSA key and
  checkpoint signature; refuses it even when the attacker also
  supplies its self-computed digest.
- Forged parent or tip hash/state, wrong network/height/role,
  changed out-of-band digest/key and unsigned/tampered signature.
- A previously valid old-height signed tip and a parent reused as
  a terminal tip cannot override an independently pinned final tip.
- Signed same-authority but **unapproved** alternative state/block
  is rejected by the immutable exact commitment pin.
- Fail closed on authority rotation, classical P-256 key/signature,
  malformed/truncated/trailing ZTA3 bytes, invalid phase quorum,
  unauthorized transfers and incomplete committee handover.
- Canonical parser round trip and bounded parser fuzz in exact-head
  Go 1.27.4 Actions CI; race-test `-race -count=2`.

## Remaining P0 risks — release MUST remain blocked

1. **Trust origin**: someone must provision the *real* initial
   root independently. A public key and digest copied from the
   untrusted peer's ZTA3 object do NOT establish trust.
2. **Authority abuse**: an operator with access to the private
   authority key could sign conflicting anchors. Local software
   signing, no HSM, no threshold/rotation/revocation implementation.
3. **Anti-rollback**: static signed old anchors are valid historical
   records. An exact parent+tip pin is required and a production
   independent monotonic height floor is still missing.
4. **Not finality**: a signed checkpoint/2-phase candidate proof
   is not a safe distributed lock/unlock BFT commit, durable WAL,
   proposer admission, independent multi-host custody or a
   public consensus finalization event.
5. **Not transport security**: no TLS or DNS/certificate
   changes; Cloudflare workers.dev P-256 public certificate and
   separately unauthenticated peer/witness/VRF paths remain P0.

CORTEX, Cloudflare account/Worker/DNS, warebench.com, Fly, secret
stores and shared provider resources are not touched by this work.
No source-only test is sufficient to turn mainnet #42 into GO.
