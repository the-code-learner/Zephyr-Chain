# Zephyr V3 — actual original-four-GitHub-runner conditional PREVOTE + PRECOMMIT delivered to one real Fly Go Machine

**13 December 2026 | physical proof, source-lab only | Mainnet NO-GO | P0 #290 / #327 / #42**

## Primary independently auditable evidence

- Actual [GitHub Actions workflow #49160035105](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49160035105), `workflow_dispatch` attempt 1, exact protected main source `51f4adfbeab68be6df1e09d7742c08bbd99cb629`: **COMPLETED SUCCESS**.
- Four physically separately scheduled **original GitHub-hosted Linux VMs**, each retaining its own original disposable ML-DSA-65 private key locally with mode `0600`, signed real source-bound PREVOTE and its own signed boot claim. A fifth actual GH VM assembled the original 3-of-4 PREVOTE QC. Four *same original* keys verified that polka before signing their respective conditional PRECOMMIT and signed QC-digest witnesses. A sixth GH VM independently checked both 3-of-4 indexed canonical QCs, all four polka witnesses, source/runner/roster bindings and 2-of-4 refusals; public `v3-gh-live-original-key-conditional-two-phase-for-fly` artifact exists. No private validator seed entered artifacts.
- The distinct OIDC-enrolled GH transport signer independently validated the complete public packet **before** Fly provisioning, then endorsed its full digest with a new per-connection signed PREVOTE bound to the exact inner TLS 1.3/X25519MLKEM768 channel exporter and nonce. The actual original Fly Go process independently verified the same four original signed boot claims, the 3/4 PREVOTE QC, **all four original-key polka witnesses**, the 3/4 PRECOMMIT QC, and original OIDC-bound GH sender identity; it created a fresh original Fly ML-DSA witness which the original GH process verified.
- Fly shared IPv4 **outer TLS** carried a separately negotiated pinned **inner end-to-end TLS** connection to Fly Go. The source-only, self-provisioned experimental inner X.509 server certificate is classical; outer Fly WebPKI is not a PQ-signature trust root. Neither is represented as production-approved post-quantum HTTPS.
- The actual provider inspection verified that the exact source-owned Machine stopped and exited **0**. The guaranteed cleanup step independently verified **exact app deletion / provider HTTP 404** and scrubbed the original disposable GH transport seed and test cert. All actual non-skipped jobs succeeded; consumed one-use tag `zephyr-v3-four-gh-conditional-precommit-real-fly-once-pr400` points to the immutable source SHA. The completed run did not leave that Fly app running.

## Public report independently downloaded and inspected

GitHub Actions artifact `v3-gh-fly-direct-hybrid-fips204-proof` contains `v3-gh-fly-direct-report.json`, with *exact* source SHA and run ID. The following field values are from that artifact, NOT inferred from a step label:

| Report property | Observed value |
|---|---|
| `OriginalRunnerPrevoteQCSHA256` | `3dadeeace504db750ef84300addaff0122968d91b73dbbcda6ae77b5f666ff01` |
| `OriginalRunnerPrecommitQCSHA256` | `b12ce7f7871050624513090a9c17d8d3737c569b165799af789e0b095646415a` |
| `OriginalRunnerRosterRootSHA256` | `55fbd26ac11a87ed8a6c0c4c8865582ffe5fa525381a22edfeb54624c254487e` |
| `OriginalConditionalPrecommitVerified`, `OriginalFourPolkaWitnessesVerified` | `true`, `true` |
| `OriginalFourRunnerPrevoteQCVerifiedOnFly`, `FourOriginalRunnerSignedBootsVerifiedOnFly` | `true`, `true` |
| `InnerEndToEndHybridTLSVerified`, `TLSSessionExporterBound`, `RealCrossProviderApplicationExchange` | `true`, `true`, `true` |
| `OriginalFlyMLDSAWitnessVerifiedByGH`, `OriginalGHMLDSAKeyPinnedBeforeFlyStart` | `true`, `true` |
| `CloudflareDataRelayUsed`, `IndependentOperatorsVerified`, `ExecutedBFTFinalityVerified` | `false`, `false`, `false` |
| `GloballyNonrollbackableSignerCustody`, `ExternalValidatorRosterPinned`, `MainnetAuthorized` | `false`, `false`, `false` |

## Why the physical retry made progress

The earlier real conditional physical run [#49151377073](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49151377073) refused at the immediate post-create 6PN readback, **before** Machine allocation, with exact owned-app cleanup verified. The tightly scoped [PR #399](https://github.com/the-code-learner/Zephyr-Chain/pull/399) merged a bounded four-check independently authenticated read-only 6PN after-create verification and safe failure diagnostics. The isolated `zephyr-v3-fly-controller` Cloudflare Worker was deployed from that exact main source with 100% version `7c98c5e8-78f3-4273-a7b7-93728ba46f90`, preserving only existing `FLY_SHARED_INTERNAL` and `FLY_V3_DB` bindings. The successful follow-on run proves real after-create network admission now passed for one test. It does **not** establish that the earlier failed readback was specifically caused by eventual consistency rather than another transient provider condition.

The one-shot [PR #400](https://github.com/the-code-learner/Zephyr-Chain/pull/400) merged source SHA `51f4adfbeab68be6df1e09d7742c08bbd99cb629` only after all nine exact-head CI workflows passed; a unique atomic tag was reserved before the sole physical dispatch. The source-only cleanup PR removes the consumed paid-dispatch job entirely and adds a regression that rejects automatic source-triggered Fly runs. The remaining explicit manual workflow defaults to `launch_fly:false` and `conditional_two_phase:false`.

## Mainnet remains NO-GO: actionable next gates

1. **Executed, proposer-signed state transitions**, real balances/fees/nonces and deterministic state root bound to PREVOTE and PRECOMMIT; signed test challenges are not executed blocks. Multi-height H1/H2 quorum, partitions, failed proposer, crash/restart/Byzantine contradictory-target refusal with real persisted ancestry must pass.
2. **Externally pinned genesis/validator roster and independent operators**, rather than a committee constructed from four disposable GitHub runner receipts. Fly acts as a remote verifier in this test, **not an independent validator**.
3. **Remote nonrollbackable signing-intent journal and custody fencing** across original validator crashes/restarts and 2/4 partitions, not local disposable runner files. Add real evidence of independent external monotonic witnesses and bounded quorum recovery.
4. **End-to-end production PQ authentication**, including eliminating classical X.509/WebPKI signature dependencies or establishing an independently audited post-quantum identity overlay for every exposed transport hop. Maintain V3-only production with NO V2 fallback.
5. Full externally reproducible security review, performance/reliability/fault gates, and explicit release approval under [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42).

The real result is **physical GH↔Fly two-phase signed-quorum verification**; it is **NOT** a mint, transfer, TPS benchmark, independent distributed consensus finality, production launch or mainnet GO. No Postmaster/CORTEX, shared Fly token, zones, DNS or unrelated compute namespaces were changed for this test.
