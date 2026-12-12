# V3 on four distinct GitHub-hosted runner VMs — signed evidence boundary

**11 December 2026 — P0 #327 Stage 1 partial milestone only. MAINNET NO-GO.**

The V3-only workflow
[`v3-four-runner-pq-evidence.yml`](../.github/workflows/v3-four-runner-pq-evidence.yml)
runs a matrix of **four separate GitHub-hosted Linux runner jobs**.
Each job checks out the same GitHub commit, starts its own Go 1.27.4
process, generates its own **ephemeral FIPS204 ML-DSA-65 signing key**,
reads the Linux kernel `/proc/sys/kernel/random/boot_id`, signs a
shared source/run-scoped **PREVOTE** (`ZPQ3`), a separate **PRECOMMIT**
(`ZPQ3`) over the exact same challenge with a different signature purpose,
and a distinct `PurposeWitness` (`ZPQ3`) over its reported boot ID
plus matrix slot. The additional PRECOMMIT stays in a **detached public
binary artifact** (`precommit-<slot>.zpq3`), preserving the existing
8-field Cloudflare OIDC receipt schema without requiring an edge Worker
update or exposing signing keys.
The signing key stays only in that one job's memory; no private key
is uploaded, downloaded, re-used after the workflow, copied between
jobs or provisioned as a GitHub secret.

The workflow uses a standard GitHub Actions **artifact relay**, not
direct peer-to-peer networking. Four uploaded public JSON receipts
are downloaded into a fifth, separately scheduled GitHub-hosted
verification runner. The verifier:

1. Validates exact lower-case commit SHA, canonical GitHub run ID,
   run attempt and four expected matrix indices, ensuring receipts
   from unrelated commits/reruns cannot be mixed.
2. Refuses missing/truncated/oversized/noncanonical JSON, unknown
   fields, duplicate JSON names, altered signed target, forged ML-DSA
   signature, wrong epoch/round/height/phase, and copied classical
   P-256/Ed25519-size evidence.
3. Requires four distinct genuine signed ML-DSA public keys and
   **four distinct self-reported Linux kernel boot IDs**. Matching
   GitHub matrix slot, SHA and run metadata are part of the proof.
   Both signatures from each job must come from the SAME key.
4. Self-assembles the explicit, equally powered four-key experimental
   roster from the artifacts and computes its deterministic V3
   `RosterCommitment`. This roster is **not independently authenticated
   genesis**; no peer-provided root is treated as a production pin.
5. Builds and re-parses a real 3-of-4 ML-DSA **ZPC3 PREVOTE** quorum
   certificate for one source/run-scoped target; verifies real
   signatures and >2/3 weighted power. It proves 2-of-4 PREVOTEs
   are insufficient. It then independently parses four detached
   PRECOMMIT ZPQ3 proofs, requires **exactly the same four ML-DSA keys**
   and pinned network/epoch/height/round/target as their verified
   PREVOTE and host signatures, and builds/re-parses a separate 3-of-4
   **ZPC3 PRECOMMIT** certificate. Two-of-four PRECOMMITs are also
   insufficient. The report includes both canonical QC SHA256 digests,
   the self-assembled roster root and nonsecret host provenance,
   never validator private keys.
6. Outputs explicit `false` flags for direct hybrid peer TLS,
   independent operator/provider provenance, authenticated external
   genesis, full execution-backed BFT finality and mainnet approval.

### What the workflow really demonstrates

- Four distinct *GitHub job contexts* generated four public-key-distinct
  signatures on separate GitHub-hosted VMs, with Linux boot IDs
  reported by each job and validated for uniqueness.
- A fifth job authenticated the cryptographic signatures and the
  fixed GitHub run context and reconstructed genuine 3/4 source-only
  PREVOTE and PRECOMMIT QCs with mutually distinct signing domains.
  There is NO coordinator fabrication of private keys or synthetic
  votes in this stage.
- The 2/4 no-quorum case is a verifier-side refusal by withholding
  already signed PREVOTE/PRECOMMIT evidence, **NOT** physical `SIGKILL` or a partition
  of two independent live hosts.

### What it does NOT demonstrate

- **No direct connections between runner VMs.** Transferring
  artifacts through the GitHub service is not V3 libp2p, TLS1.3
  X25519MLKEM768, or exporter-bound mutual ML-DSA admission.
- **No BFT PROPOSE/live PREVOTE→PRECOMMIT state machine or finality.**
  Both phases are genuinely signed but predetermined by a static CI
  challenge; a PRECOMMIT is **not** conditionally signed after receiving
  an actual live PREVOTE QC/polka, no persistent lock/round fencing,
  execution-validated block or safe multi-round protocol exists here.
- **No independent operators/providers.** All jobs share GitHub's
  hosting, CI account, control plane and trust domain. A guest
  Linux boot ID is a self-reported identifier, **not remote
  hardware or hypervisor attestation**. Independence claims are
  bounded to distinct CI jobs/boot ID reports, never physical
  ownership or custody.
- **No authenticated public genesis.** The roster is assembled
  from CI artifacts and has no independently provisioned or
  monotonic out-of-band public trust pin; tests cannot use it to
  activate a chain.
- **No durable fencing/restart.** Disposable keys have no HSM
  protection or nonrollbackable global signing floors; each job
  ends without exporting private keys, so there is no same-key
  crash/rejoin/anti-equivocation evidence.
- **No production TLS or DNS action, no external Fly/Cloudflare
  changes, no minting or mainnet.** No V2 consensus compatibility
  or dual-chain production is introduced.

### Continuing P0 work

Stage 2 requires authenticated **direct cross-host** hybrid TLS
traffic, independently provisioned Genesis and committee keys,
execution-backed H1/H2 PREVOTE/PRECOMMIT QCs, 2/4 *physical*
host failure and same-original-key recovery with a globally
nonrollbackable monotonic fence. Repeat across >=3 separately
operated provider fault domains, including a real WAN partition,
signed evidence publication and independent security review.
Only then reconsider the release gates in [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298),
[#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292),
[#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302),
[#327](https://github.com/the-code-learner/Zephyr-Chain/issues/327)
and [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42).

**Public mainnet: NO-GO.** Future Zephyr production is ONE V3
chain replacing V2; V2 remains historical devnet only. Nothing here
operates a second active blockchain, CORTEX, Cloudflare, Fly, DNS,
external providers, or a production validator key.
