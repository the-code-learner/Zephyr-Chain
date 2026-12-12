# Zephyr V3 isolated Fly Machine source smoke (opt-in)

**12 December 2026 — MAINNET NO-GO.** Scope: exercise the **actual Fly.io Machines API** from a new, standalone Cloudflare Worker using exactly ONE source-pinned disposable V3 software-crypto test VM, separate from V2, CORTEX, public consensus and mainnet. This is a preparatory probe, not a validator network.

## Components and trust boundary

- Dedicated source module: `ci/cloudflare/zephyr-v3-fly-controller.mjs`.
- Worker target name: `zephyr-v3-fly-controller`, and isolated `workers.dev` HTTPS entry point.
- Dedicated **new** D1 database and `ci/cloudflare/zephyr-v3-fly-d1.sql`; **never** bind CORTEX `JOBS_DB` or `RUN_DB`.
- **Exactly one existing Fly credential:** `FLY_READONLY_TOKEN` stays bound to `postmaster-v10-kaggle-autolaunch`. The Zephyr V3 Worker binds privately to that existing Worker as `FLY_SHARED_INTERNAL` (service binding) and carries **no Fly token**. V3 uses only an independent OIDC-validated, allowlisted broker route on that private Worker. Do not touch the V2 gateway, copy or rotate secrets, or expose Postmaster publicly.
- Exact GitHub OAuth/OIDC audience: `zephyr-v3-fly-source-smoke-v1`; verified against GitHub RS256 JWKS with strict repository and immutable owner IDs, dedicated workflow, `refs/heads/main`, `workflow_dispatch` event, fresh run/commit/attempt and short token lifetime. RS256 here is **classical CI control-plane authentication**, not a PQ blockchain identity.
- Workflow `.github/workflows/v3-fly-machine-source.yml` is **manual and opt-in** (`launch_fly: true` only). No scheduled or PR-driven Fly launches. No Fly or Cloudflare token in GitHub secrets.
- Fly VM runs exactly the GitHub commit in the job, shallow-clones public main and **refuses if HEAD moved**, uses Go 1.27.4 and runs the **V3 AST sourceguard**, real ML-DSA-65 two-phase phase-certificate tests, hybrid TLS including classical-downgrade and unsafe/unpinned-trust refusals, and separate-process local ML-DSA peer-handshake tests including public-listener refusal. The VM has no external listener, service, public IP, volume or production key; restart is disabled and the source command is hard-coded. Bounded `timeout` and no production environment or minting.
- Once the additive shared-worker V3 broker is installed and verified, Cloudflare records the HTTP 201 app claim and real Machines API 200/201+machine ID. It reports source tests successful only for an exact API-returned machine ID with `stopped` state and an authentic exit event with code zero. A *GitHub* job polls the controller and then always requests cleanup, accepting success only after deleting the exact **newly created Zephyr V3 app** and separately observing HTTP 404. Any uncertainty fails closed.
- The D1 partial UNIQUE index permits **at most one active Zephyr V3 Fly job**, including an ambiguous app-creation outcome, so a failed network POST can never launch an uncontrolled second VM. An unknown create result is **not** permission to delete an existing or same-named unrelated Fly app.

## Verified isolated Cloudflare deployment (12 December 2026)

- A **new** Worker `zephyr-v3-fly-controller` was deployed and its `workers.dev` subdomain enabled. No existing CORTEX or V2 Worker was modified.
- A dedicated D1 `zephyr-v3-fly-devnet-lab` was created, schema applied and confirmed with both index names `zephyr_v3_one_active` and `zephyr_v3_cleanup_by_deadline`. Database initially has **zero jobs**.
- Initial Cloudflare Worker settings included ONLY `FLY_V3_DB`. A new **private service binding** named `FLY_SHARED_INTERNAL` can point to the existing `postmaster-v10-kaggle-autolaunch` Worker, without changing its code or revealing the original Fly secret. The single-token V3 broker is still not deployed in the shared Worker, so live V3 Fly POST is deliberately denied.
- GitHub Actions source workflow checked actual HTTPS health (200 with no mainnet claim), and unauthenticated launch was refused with HTTP 401. Neither response proves a Fly VM existed.
- The Fly Machine status path now also checks the returned Fly API image, exact source-pinned launch command, run-region, guest resources, restart policy and absence of public services **before** accepting any exit-zero report, and refuses mismatches.

## Immutable test image and asynchronous cleanup

The Go container reference is pinned to the Docker Hub manifest-list digest
`golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34`,
observed from the GitHub Docker preflight on 12 December 2026. A separate CI
Docker preflight now exercises that exact immutable reference. The controller
refuses a Machine whose Fly API configuration does not match the reviewed
image, launch command, resource limits or no-listener policy. If Fly normalizes
the image URL differently, the source-only report must fail closed until the
actual Fly config and resolved image digest have been reviewed.

Fly app deletion is asynchronous (HTTP 202 may precede GET 404). The GitHub
workflow retries only the **same authorized app's cleanup** within a bounded
window, never VM creation; it reports an incident if no independent GET 404
can be established. Workflow cancellation, runner termination and uncertainty
after a successful remote create can still leave an operator cleanup incident.
The D1 uniqueness gate will block a second Fly launch while ownership is
unresolved; this is **not** automated billing containment.

## Deployment prerequisites / current blocker

**No additional Fly token is required or requested.** The one existing `FLY_READONLY_TOKEN` must remain on the existing private `postmaster-v10-kaggle-autolaunch` Worker. What is missing is an independently authenticated **V3-only additive internal broker route** on that existing Worker (see `ci/cloudflare/zephyr-v3-shared-fly-broker.mjs`). The V3 Worker's `FLY_SHARED_INTERNAL` service binding can invoke that route only after verified GitHub OIDC. Until the existing shared Worker's complete deployed source is available for a safely additive installation and its Fly write scope is confirmed, **no V3 VM can be launched through it**. A V2 route is not a fallback.

Do not overwrite or patch the shared Postmaster Worker from an incomplete source snapshot. Import the reviewed **additive** broker handler into its real source and retain all existing routes/bindings/DO alarms; test CORTEX invariants before any shared Worker deployment. The internal broker verifies the GitHub OIDC **again**, restricts the Fly API methods, app ownership, exact Go image/launch command and return fields, and never forwards secret content. Its `capabilities` preflight must pass **before** the V3 D1 app claim. The token's name `FLY_READONLY_TOKEN` does not prove it has write privileges; verify actual Fly permissions only through an authorized, fail-closed controlled test. Even a single leased VM is **not** a hard billing cap.


## Existing token / private Worker broker integration

The V3 controller no longer requires `FLY_V3_TOKEN`. It forwards only the authenticated, source/run/nonce-bound `capabilities` and `execute` operations over a private Cloudflare Worker service binding. The companion broker module `ci/cloudflare/zephyr-v3-shared-fly-broker.mjs` is designed to be **additively imported** into the already-running `postmaster-v10-kaggle-autolaunch` Worker, where `FLY_READONLY_TOKEN` exists. The broker performs independent GitHub OIDC signature verification and limits app create, machine create/read and owned app delete to the reviewed Zephyr V3 source-only experiment. A missing broker route must fail with HTTP 503 before even claiming a Fly D1 job. This is separate from the CORTEX service's existing `/_zephyr/mixed/v1/` V2 gateway and never accepts P-256 V2 jobs. **Importing the broker into the shared Worker has NOT been performed**, because modifying a shared production Worker without the complete existing source and regression tests could break CORTEX.

## Still **not** a V3 validator or devnet

This Fly VM executes test code locally and exits. It cannot participate in independent operator consensus, external genesis or remote monotonic signer custody. The peer experiment is **loopback within one Fly VM**, not GitHub-to-Fly mutual hybrid TLS, live PREVOTE/PRECOMMIT BFT, WAL/failure recovery, independent three-provider fault domains or trusted production TLS. Success on Fly only establishes that real source-pinned V3 cryptographic tests ran on a genuine, externally inspected Fly Machine. Existing GitHub→Cloudflare signed receipt WAN evidence is a separate milestone. **One future production V3 protocol replaces V2; mainnet NO-GO.**

Source tests: `node --test ci/cloudflare/zephyr-v3-fly-controller.test.mjs`, `bash -n scripts/v3-gh-fly-controller.sh`, standalone SQLite D1 unique lease regression, Go 1.27.4 Docker source image preflight. Existing Zephyr V2, CORTEX and unrelated Cloudflare Worker versions must remain unchanged.
