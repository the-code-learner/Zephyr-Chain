# Zephyr V3 — ZGM3/ZGC3 source-only PQ genesis foundation

**11 December 2026 | P0 source-only | MAINNET NO-GO.** Tracks
[#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298),
[#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#211](https://github.com/the-code-learner/Zephyr-Chain/issues/211) and
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42).

## What the actual code verifies

The experimental Go 1.27 FIPS204 module implements a fixed-width 229-byte
`ZGM3` genesis manifest and bounded indexed `ZGC3` ML-DSA-65
authority certificate.

- A separate 32-byte **ChainID** and **Network** identifier; genesis is
  hard-coded to **height 0 / epoch 0**. Suite/version is fixed to `ZGM3/1`
  (ML-DSA-65); P-256, Ed25519-only, implicit algorithm negotiation,
  legacy compatibility, ambiguous chain or zero roots are refused.
- The manifest binds the **fully recomputable canonical root** of the
  pre-provisioned FIPS204 account snapshot (with balances and nonces),
  the power-weighted validator roster root, the separately provisioned
  council root, exact release-binary digest assertion and policy digest.
  **The full account/validator inventories must be acquired, authenticated
  and replayed externally**; ZGM3 commits their roots, not all records.
- A **strict sorted distinct** council of 4–16 valid ML-DSA-65 public keys
  has a domain-separated root binding network, member count and all
  public keys; no public key or voting power is taken from a signature.
  The signing authority quorum is a fixed `floor(2N/3)+1` **distinct**
  indexed members. Signatures explicitly bind the complete manifest
  commitment and signer index to a dedicated ML-DSA signing context.
- An independently provisioned `ExperimentalGenesisPin` commits to
  the exact chain/network, canonical `ZGM3` digest, council root, binary
  release digest and protocol policy digest. No network response,
  presented public key or self-declared hash can self-authorize these.
- The verifier rejects authority key reuse by *any* initial validator
  or wallet/account. A single operator holding distinct key bytes remains
  possible: key separation **is not proof of independent ownership**.
- Exact-size binary parsing rejects truncated/extra bytes, unknown suite,
  duplicate/unordered indices, invalid index lengths or over-budget data
  **before** expensive real signature verification.
- Once all independent pins, account/validator state roots and threshold
  signatures have been validated, the verifier derives a **separate
  domain-separated height-zero genesis block commitment** and returns
  a source-only `ExperimentalCheckpoint` plus account state root.

Source paths: `v3/pq-go127/pqwire/genesis_manifest.go`,
`genesis_manifest_test.go`, the existing `roster.go`,
`experimental_execution.go` and `phase_only_executed_chain.go`.

## Hostile test matrix

At least three genuine distinct ML-DSA-65 council signatures from a
four-member offline fixture are checked, alongside: two-of-four
underquorum; index duplication/reorder/substitution; malformed P-256
signatures/public keys; real ML-DSA signatures over an alternative but
**not independently pinned** source release; altered policy/chain/network
pins; tampered validator power, balances and roster; duplicated,
unsorted or 17-member council; authority reuse by wallet/validator;
trailing/truncated/unknown-suite wire encodings; and bounded
`FuzzV3GenesisCouncilCanonicalWire` round-trip fuzzing.

These tests use ordinary *software-generated fixture keys*, not secure
operator key distribution or a decentralized voting ceremony.

## What this does NOT establish

1. **Real trust distribution:** independent authority/root pin origins,
   attestations to physical individuals or organizations, threshold key
   custody or secure genesis ceremony do not exist. Source tests receive
   authority keys and pins from the SAME offline fixture. A malicious
   installer who accepts a peer-supplied pin remains compromisable.
2. **Actual artifact provenance:** the release digest is an asserted
   nonzero hash, **not an attested reproducible build** or audited binary.
3. **Anti-rollback:** a previously signed genesis/council authorization is
   still mathematically valid. No remote/nonrollbackable height floor,
   expiry, revocation, key rotation, independent witness or incident
   recovery has been delivered.
4. **BFT runtime:** an authority-signed genesis is a necessary
   starting trust premise, not a verified consensus engine, durable
   commit, execution-state WAL, proposer admission, nil/unlock rule or
   independently operated network.
5. **Full post-quantum production migration:** live validators, wallet,
   peer/witness identities, beacon and entire TLS certificate chain are
   not replaced. Chrome P-256 CA/certificate problem #292 remains open.

The `ZGM3/ZGC3` verifier does not call or reconfigure Cloudflare,
warebench.com, Fly, CORTEX, domains, secrets or production infrastructure.
No minting, production TPS or public mainnet approval is claimed.

**Release decision: NO-GO**, regardless of source-level test success.
Validate the exact PR-head Go 1.27.4 gofmt/vet/race x2 and bounded parser
fuzz before merge; preserve all GitHub branch rules. Complete #298's
independent multi-operator authorization and monotonic trust before
a real genesis can be approved.
