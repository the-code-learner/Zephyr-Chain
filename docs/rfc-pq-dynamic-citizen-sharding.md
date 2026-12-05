# RFC (experimental): post-quantum clean break and Citizen-aware dynamic sharding

Status: **proposal / implementation laboratory**, tracking [#250](https://github.com/the-code-learner/Zephyr-Chain/issues/250). No production activation; [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42) remains **MAINNET NO-GO**.

## Scope and trust boundaries

Zephyr has no public mainnet users to migrate. We may choose a new genesis and incompatible, domain-separated V3 signatures and encodings. **Do not silently enable this RFC in V2.** This tranche deliberately adds only an offline deterministic topology model and a real isolated Go 1.27 ML-DSA experimental harness, not a consensus implementation.

* **Signatures:** evaluate NIST FIPS 204 ML-DSA-65 for transaction authorization, validator proposal/vote, witness checkpoints and separately pinned inventory attestations. Define distinct V3 signing contexts for every object and purpose, bind NetworkID, epoch and canonical serialized bytes, and reject algorithm downgrade. Public key 1,952 bytes; signature 3,309 bytes. Never put signing private keys in repository, CI logs or Kaggle datasets.
* **Transport:** separately assess post-quantum authenticated identities and key agreement with ML-KEM over libp2p/QUIC. A PQ TLS handshake alone does not remove Ed25519 peer identity requirements.
* **Randomness:** current RFC 9381 P-256 VRF is **not PQ**; replace with a rigorously analyzed verifiable randomness protocol with withholding and fallback semantics. Do not equate signatures or a random hash with a secure VRF.
* **Consensus:** preserve >2/3 voting-power QC validation, strict double-sign prevention, authenticated committee history and monotonic restart recovery. ML-DSA does not provide free compact aggregate signatures. PQ activation requires full protected signer-custody redesign and adversarial multi-round proofs [#226](https://github.com/the-code-learner/Zephyr-Chain/issues/226).
* **Citizen:** device capabilities are *opt-in and non-authoritative*. Verifying headers/QC/Merkle, relay, DA sampling/cache, or bounded execution does not assign validator power. Any remote execution result needs canonical state commitment and independently verifiable proof/re-execution; never treat self-reported CPU work as proof of consensus.

## Epoch-bound shard topology

A network-wide topology change is proposed at an epoch boundary but **does not activate** until an authentic QC-finalized transition is checked by the production node. The pure Python model in `scripts/experiments/shard_topology_model.py` checks only deterministic numeric invariants; **it does not verify signatures, quorum, state migration or QC proof**.

1. Genesis fixes `network_id`, topology revision, active shard count and finalized activation height.
2. A proposed expansion must increase revision and finalized activation height monotonically, and cannot exceed protocol maximum. The actual activation height must be proven by signed finalized history; this model has no authority to activate.
3. Existing object IDs encode the old canonical shard, and must **not** be silently remapped by computing account modulo the new shard count. Newly created objects may use the approved new topology.
4. Reducing the number of shards is **deferred** until a separately certified state/object migration protocol exists. No silent shrink/remap.
5. Formal gate requirements: shard committee safety under dynamic participation, bounded cross-shard receipts and replay protection, immutable finalized roots, anti-Sybil/custody assumptions, and multi-host rollback/restart and network partition tests.
6. Only claim QC-verified global finalized TPS based on observed finalized state and measured resources. More shard IDs or mobile wallets do not prove increased consensus capacity.

## Measurement plan and budget

Use dedicated CPU baselines first, then optional Kaggle T4 CUDA prototypes if an independently validated accelerator implementation exists. Record Go version, exact code SHA, CPU/GPU model, counts, key/signature bytes, latency distributions, memory and serialized QC sizes. `scripts/experiments/pq_capacity_budget.py` reports **arithmetic only**, not achieved TPS or a promised speedup.

At target T transactions/s carrying one ML-DSA-65 signature, minimum signature traffic is `3309*T` bytes/sec globally before key bytes, payload, consensus, replication, cross-shard fanout or archives. The total is not eliminated by sharding; the per-shard share changes.

## Acceptance stages

- [ ] Isolated cryptographic API tests: genuine ML-DSA sign/verify, tamper, context separation and wrong key/parameter; record tested Go 1.27 version.
- [ ] V3 canonical wire envelope and witness/validator key rules; reject all classical signatures for V3 consensus, no compatibility shim.
- [ ] Certified BFT round/epoch changes, durable signer journal and cross-shard transition; security/race/fuzz regression.
- [ ] Citizen proof-verified job protocol and mobile low-power experiments.
- [ ] Real multi-host QC-finalized throughput and partition/restart with independently controlled hosts.
- [ ] Independent security assurance, genesis ceremony and release sign-off.

## External execution and cost controls

Use manual, opt-in orchestration; do not attach Kaggle/Modal to every push or PR. Existing mandatory GitHub Actions checks must **not** be disabled or bypassed for production merge. When the GitHub Actions free allowance is low, develop and validate in a branch without opening a PR and defer protected merges until required checks can legitimately run.

* Kaggle: existing offline CPU path, exact binary/source SHA and private datasets; CLI API token stored only in secrets; GPU optional. Kaggle kernel runs are not independent validator operators.
* Modal: temporary Functions or Sandboxes with enforced per-invocation timeout and low fixed resource limits; start only on manual request, use workspace budget, store no private signing keys. Sandbox workloads may cost more than Functions. Modal containers are not 3 independent providers.
* Before connecting either platform: prohibit unexpected spending, scope/revoke credentials, audit paths and use immutable artifact checksums.
