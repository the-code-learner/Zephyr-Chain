# Zephyr V3 — original-run conditional two-phase WAN proof verifier

**13 December 2026 | P0 #290 / #327 | source-only verifier, MAINNET NO-GO**

## Verified real physical baseline

[Actual run #49144264052](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49144264052) completed **SUCCESS** on protected main `bd89caa352ce49c9c0dd7ffc82638b5188688898`: four distinct original GitHub-hosted VM jobs published individually signed ML-DSA PREVOTEs and self-reported signed boot IDs. A fifth actual GH VM authenticated the 3/4 PREVOTE QC; an original GH job sent this QC over outer Fly Proxy TLS and separately negotiated inner TLS1.3/X25519MLKEM768 to one real independently executing Fly Go Machine. Fly independently verified the source-scoped QC and the OIDC-enrolled GH transport signer. The actual source-bound Fly app was deleted and its provider HTTP 404 cleanup check passed. All seven executed jobs relevant to preflight/signers/coordinator/Fly succeeded; no production BFT finality was produced.

## Next necessary check: original PRECOMMIT QC and polka acknowledgement

The existing concurrent original-runner GitHub workflow can keep the four original VM processes alive while a fifth verifier publishes the PREVOTE QC, then have each original key sign a PRECOMMIT and signed QC-digest witness. New `pqwire.VerifyOriginalGHRunnerConditionalPhases` authenticates a combined public packet with *all four* original signed boot claims, the exact 3/4 PREVOTE QC, *all four* same-key polka-digest ML-DSA witnesses and a separate authentic 3/4 PRECOMMIT QC. It refuses duplicate/foreign key, wrong scope/attempt, two-vote quorum, phase reflection, signature tampering, missing receipt and noncanonical binary size. It uses no wallet secret, Fly token, classical signer or Cloudflare data relay.

The concurrent original-GitHub-runner workflow now has a sixth-runner `live-export-gh-fly-conditional` step. Following four genuine original-VM PREVOTE jobs, original-key polka acknowledgements and conditional PRECOMMIT jobs, it builds the exact bounded public `GHRunnerConditionalPhaseBundle`, verifies it independently, and uploads a reusable `v3-gh-live-original-key-conditional-two-phase-for-fly` artifact. The CLI refuses underquorum, missing/wrong-key signatures, replayed run metadata, duplicate export and tampered original-boot evidence. This step uses **GitHub Actions only and creates no Fly Machine**. Its first real separate-runner test must pass GitHub Actions before any claims of verified original-host conditional evidence.

**This PR is deliberately NOT a claim that the conditional PRECOMMIT packet has yet traversed GH↔Fly.** Source-only unit fixtures create the keys in one test process. A valid same-key QC witness proves signature possession and acknowledgement of a digest; **it does not cryptographically prove the witness was signed before the PRECOMMIT**. That causal ordering must be established through original-host run orchestration and a protected PREVOTE journal.

## Follow-on concrete integration gate

1. Reuse concurrent-original-signer artifact-polling rather than the completed-before-coordinator jobs in `v3-gh-fly-direct.yml`; keep the original private ML-DSA keys only on their GH runner while the genuine polka is verified and conditional PRECOMMIT signed.
2. Transfer a combined public two-phase packet to the original Fly Go process over the previously proven inner hybrid TLS; require independent Fly verification, exact source/run/attempt pins and authenticated original GH transport origin before acknowledging it.
3. Replace fixed run challenge with independently executed proposer-signed transfers under an *externally pinned* roster/genesis and a protected, provider-fenced monotonic journal; run real 2/4 partitions, crash/restart, H1/H2 and contradictory-candidate refusals.
4. Distinct independent operators, hardware/remote key custody, public PQ HTTPS server identity and release audit still gate #42. **No production/mainnet GO, no V2 production fallback.**

Run source test: `cd v3/pq-go127 && go test -race -count=2 ./pqwire -run '^TestOriginalGHConditionalPhases' -timeout=4m`.

This addition makes **no Fly deployment, new Cloudflare resource, DNS change or CORTEX modification**.
