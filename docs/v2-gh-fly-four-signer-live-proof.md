# P0 — REAL 3 GitHub VM + 1 Fly Machine signed V2 quorum: **PASS**

**Date:** 2026-12-10 UTC. **Protocol:** Zephyr V2, experimental empty-shard blocks.

**First failed run:** [48541414713](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48541414713). Three real GitHub VM signers independently committed V2 height one with identical hash and all five original libp2p Noise peer identities authenticated. The Fly signer could not publish its h1 local QC because the host predicate incorrectly demanded the unkeyed observer on Fly VM d, although it was exclusively hosted on GitHub runner c. The original run correctly failed; it was not promoted.

**Corrected source:** `bcccead9c7db750cbd906d6c85163aeb84ce72dc`, with strict `verified_signed_qc_for_host` checks and **18 host/observer fail-closed regression tests**. GitHub source safety [#48552740537](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48552740537) SUCCESS. Cloudflare Worker OIDC/controller/Fly API module bytes were compared exactly with the corresponding GitHub-reviewed source modules before aligning **only the Zephyr-specific D1 approved Worker version gate** to the then-current shared version. The CORTEX Worker binary, routes, bindings and tokens were **not modified** for this fix.

## Real provider execution and independent cryptographic proof

[GitHub Actions live signed four-provider-machine test **#48553089753**](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48553089753) **COMPLETED SUCCESS on all 4 jobs**: three separate GitHub runner Linux VM signer processes a, b and c, one genuine Fly Machine signer d, and a fresh fifth GitHub VM performing independently built Go V2 QC verification. The signer on d generated its **own original P-256 key and journal inside its own Fly VM**, not in GitHub or the Worker; only the public key was exported. The shared genesis, network ID and validator root were derived independently using Go V2 trust anchors. Four original VM kernel fingerprints, four private signer locations and five authenticated Noise WSS peers (including unkeyed observer on GitHub c) were checked.

The Cloudflare Worker used its already authorized non-exportable Fly API token, exact GitHub Actions RS256 OIDC challenge, run SHA, run attempt, nonce and Worker-version-pinned D1 lease. The dedicated Zephyr-only Fly app `zephyr-v2-mixed-48553089753-36d3641a` created with Fly HTTP **201**, and Fly VM `8ed5de9a376738` created with HTTP **200**. After finalization it was deleted (DELETE HTTP **202**) and verified absent by Fly API GET **404**, recorded independently in the Zephyr-only D1 lease as `CLEANED`.

Two V2 blocks were genuinely finalized by **all four original signed P-256 votes**, including Fly's own signer, not merely three GitHub votes; the fifth runner checked valid signatures against all four public keys, four-vote QC membership, parent ancestry, and explicit forged-minority/mutated-signature negatives.

| Height | Finalized GlobalHeader hash | Original P-256 votes |
| --- | --- | --- |
| 1 | `e36c4916acde82790af0c8c05c7cb66c4e6a518836d13b8e419bb3dcb3940f23` | 4 / 4 (includes Fly) |
| 2 | `165e8bbe940e0ef5d74729b69b25ef57fd11388bcae3d266962aa853919b76c8` | 4 / 4 (includes Fly) |

**Permanent evidence manifest:** [`docs/evidence/zephyr-gh3-fly1-v2-real-finality-48553089753.json`](./evidence/zephyr-gh3-fly1-v2-real-finality-48553089753.json). The original fifth-runner public ZIP **artifact #16408404077** is attached to the [successful GitHub run](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48553089753) (retention-controlled); verified ZIP SHA256 `31c1517e9fa182fab210c4b6c3165a4f54229f3d1ce2e28347323492339979fd`. The ZIP contains original public genesis, pins and two signed QC snapshots. Its raw JSON was independently inspected: the Fly public key at genesis validator index **3** appears in **both** four-vote certified snapshots, and block two's parent hash equals block one's hash.

## Precisely what this does **NOT** prove

- **Four different VM kernels across TWO providers, not four independently administered operators.** All keys/VMs remain under one Zephyr organization/operator with one Cloudflare Fly credential and GitHub control.
- The lab used ephemeral keys, a temporary relay and two **empty-shard** V2 blocks. No persistent, independently administered multi-provider devnet, nonempty transaction throughput or production TPS claim.
- No cross-provider network partition, Fly VM/process SIGKILL and journal-preserving restart was exercised in this specific four-machine mixed topology. The separate earlier four-GitHub-VM two-host SIGKILL recovery proof [#48514309988](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48514309988) does not magically prove mixed-provider recovery.
- No external monotonic witness, genuinely independent key custody, cross-provider rollbacks/equivocation adversary certification, sustained operator maintenance or paid third-party audit.

**Mainnet stays NO-GO** (#42, #211, #252). Next P0: run a live 3GH+1Fly **2/4 quorum-loss fail-closed** sequence, then journal-preserving cross-provider restart and new certified height; expand duration and operator administration while keeping private keys off GitHub/Cloudflare and without changing CORTEX.
