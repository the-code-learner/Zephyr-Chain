# Zephyr V3 one-use original-runner conditional PRECOMMIT → Fly physical research dispatch

**13 December 2026 | P0 #290 / #327 | NO MAINNET GO**

## Preconditions: already independently verified on the protected main branch

- PR #396 merged `64ced9e0d74c7f025d5e8e57ea35da9a21b0ee8a`: four original GitHub VM keys each PREVOTE, acknowledge the genuine published PREVOTE polka, then produce independently verified conditional PRECOMMIT; sixth GH VM publishes a **public** exact-source/run/attempt packet with both canonical signed 3/4 ML-DSA-65 QCs.
- PR #397 merged `9aa7eb1dac4c9df6066cba598da57ce20f3c5076` after 11/11 source-only PR CI and additional protected ready-event CI passed. The same packet is independently checked BEFORE Fly creation and signed by the OIDC-enrolled GH transport signer inside genuine end-to-end TLS1.3/X25519MLKEM768, with an original Fly Go signer countersigning the complete packet hash and TLS exporter. The old PREVOTE-only source lab remains compatible but cannot silently satisfy conditional results.
- Real PREVOTE-only GH→Fly physical baseline [GitHub run #49144264052](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49144264052) completed with a real Fly Machine, original Go TLS receiver, and independently verified exact-app HTTP 404 cleanup. This is **not** evidence the NEW two-phase packet reached Fly.

## Authorization and one-shot protocol

Use the repository's preexisting **same** protected-main one-use GitHub Actions dispatch job, changed only to match **the exact protected merge commit of this dedicated audit PR**. The job must check repo, `push` event, `refs/heads/main`, exact commit title, merged PR identity, `merge_commit_sha===context.sha` and `main.data.commit.sha===context.sha`. It must reserve an immutable **unique one-use git tag with atomic createRef BEFORE dispatch**, then dispatch only the existing `.github/workflows/v3-gh-fly-direct.yml` at `main` with `launch_fly:true,conditional_two_phase:true`.

No automatic paid run on branch, PR, generic push, scheduled event, rerun, or another source commit; if any check fails, it must fail closed before Fly. A consumed tag prevents duplicate Fly launches even under concurrent GitHub job retries. Existing strict GitHub OIDC, private Zephyr Fly controller and Postmaster/CORTEX-isolated private broker preserve the one-Fly-app lease and explicit 6PN source contract attestation before any Machine; provider read-back, TLS pinning, one-machine/one-app quota and exact-app cleanup HTTP 404 remain unchanged. The shared Fly IPv4 is free; short-lived Machine usage can incur a small charge within the previously authorized test budget. Notify before using Fly.

## Evidence expected for this specific actual run

- All four **original concurrent GH VMs** must publish signed original boot IDs and genuine PREVOTE receipts, receive fifth-GH-VM signed 3/4 polka, and sign local-pol​ka-dependent PRECOMMIT plus digest witnesses without exporting private keys.
- The sixth GH VM must build and locally verify the public two-phase packet, and the sender must verify it again before Fly allocation.
- The actual original GH PID must send that packet to a real original Fly Go PID using the Fly shared IPv4 outer TLS handler plus a **separate inner** TLS1.3/X25519MLKEM768 session. Fly independently checks **both 3/4 QC digests**, exact 4 original-key signed polka acknowledgments, full exact-run packet hash, original OIDC-bound GH sender key, challenge and TLS exporter. GH independently validates the Fly ML-DSA witness and explicit conditional PRECOMMIT flags. No substituted legacy PREVOTE-only success.
- The protected report must include `OriginalConditionalPrecommitVerified==true`, `OriginalFourPolkaWitnessesVerified==true`, both nonzero QC digest hex strings, `InnerEndToEndHybridTLSVerified==true`, and the usual `mainnet_authorized==false` equivalents; proof artifact contains NO private keys or provider token.
- The actual Machine must exit 0, and a provider-signed/verified status and exact-owned Fly HTTP 404 deletion must be observed. On failure, retain a precise NO-GO reason and failed cleanup incident rather than claim success.

This is STILL a **CI-self-assembled roster on disposable GitHub/Fly VMs**; it proves neither independently authenticated public genesis nor an executed transfer block, BFT multiheight finality, original-key restart after SIGKILL, monotonic HSM/floor, independent operators, production PQ X.509/WebPKI or launch authorization. P0 #42 #290 #327 remain **OPEN**. Future production remains **only Zephyr V3** (no active V2+V3 mainnet).

After consumption, retire the exact one-shot dispatch code in a dedicated source-only cleanup PR without affecting CORTEX or shared infrastructure.
