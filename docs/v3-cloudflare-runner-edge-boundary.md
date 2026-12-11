# V3 Cloudflare↔GitHub OIDC WAN receipt experiment

**12 December 2026 — PREPRODUCTION ONLY. Mainnet NO-GO.**

Dedicated Cloudflare Worker: zephyr-v3-oidc-edge.partnerships-536.workers.dev. This worker is separate from the V2 gateway and from CORTEX. It has no Fly.io service binding, credentials, durable storage, private keys or ability to launch validators.

The dedicated GitHub Actions workflow v3-cloudflare-edge-wan.yml starts four distinct GitHub-hosted VM jobs. Each creates a private ephemeral NIST FIPS204 ML-DSA-65 key, signs canonical ZPQ3 PREVOTE and boot-witness evidence, requests a short-lived GitHub OIDC JWT and sends **only its public signed receipt** to Cloudflare by real HTTPS. The Worker verifies the RS256 JWT with GitHub's JWKS: exact audience, repository and immutable IDs, allowed workflow/ref/event, commit SHA, run identity and bounded freshness. It refuses unauthorized, oversized or noncanonical-context receipts. For an accepted public receipt, the Worker returns only a SHA-256 digest and explicit false release assertions.

A fifth GitHub runner downloads the public receipts and Cloudflare acknowledgments. It independently verifies actual ML-DSA signatures and the 3/4 source-only PREVOTE QC, rejects the 2/4 case and matches the four Cloudflare SHA-256 responses to the exact public signed bytes.

## Strict limits

- This is GitHub-to-Cloudflare WAN **receipt transport**, NOT validator-to-validator BFT transport, authenticated public genesis, execution-backed PRECOMMIT finality or a peer-to-peer devnet.
- The Worker does not cryptographically verify ML-DSA; the fifth GitHub job does. The Worker is stateless and cannot provide replay-safe vote storage or protected key custody.
- GitHub OIDC RS256 is classical infrastructure authentication. Cloudflare's public workers.dev CA identity is provider managed and **does not satisfy the post-quantum HTTPS blocker #292**.
- All four GitHub VM jobs use a common provider and are not independently operated validator operators. Boot ID is not physical attestation.
- No Fly Machine, mint, witness network, independent operator, durable WAL, remote signing floor, physically faulted network or production activation occurs.
- V3 is the sole intended production protocol, replacing the V2 preproduction implementation; no dual active production chains (#302).

Offline tests: node --test ci/cloudflare/zephyr-v3-oidc-edge.test.mjs and bash -n scripts/v3-gh-cloudflare-edge-receipt.sh.

The WAN gate is satisfied only after the actual GitHub workflow completes with **four** OIDC-authorized HTTP transfers and the fifth signature-and-digest verifier. A green local unit test or a successful Worker upload alone is not WAN evidence. Fail closed if remote endpoint is unavailable.

Follow-up: create real direct hybrid-PQ peer channels and independently operated V3 signers; validate executions and PREVOTE/PRECOMMIT finality, restart/partition and monotonic signing. Fly provisioning must be added to a **separate least-privilege V3 controller**, never by weakening the V2/CORTEX Worker.

Release blockers: #327, #290, #284, #292, #298, #302, #42.
