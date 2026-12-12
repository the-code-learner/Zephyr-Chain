# Zephyr V3 isolated Fly Machine source smoke (opt-in)

**12 December 2026 — MAINNET NO-GO.** Scope: exercise the **actual Fly.io Machines API** from a new, standalone Cloudflare Worker using exactly ONE source-pinned disposable V3 software-crypto test VM, separate from V2, CORTEX, public consensus and mainnet. This is a preparatory probe, not a validator network.

## Components and trust boundary

- Dedicated source module: `ci/cloudflare/zephyr-v3-fly-controller.mjs`.
- Worker target name: `zephyr-v3-fly-controller`, and isolated `workers.dev` HTTPS entry point.
- Dedicated **new** D1 database and `ci/cloudflare/zephyr-v3-fly-d1.sql`; **never** bind CORTEX `JOBS_DB` or `RUN_DB`.
- Only new secret binding: `FLY_V3_TOKEN`, held in Cloudflare, never emitted to GitHub. It must support the Fly Machines API endpoints for apps + machines and application deletion. The token currently bound as `FLY_READONLY_TOKEN` to `postmaster-v10-kaggle-autolaunch` is **not available** to this Worker, and **MUST NOT be copied by reading CORTEX secrets or altering its bindings**. Do not silently use the V2 gateway.
- Exact GitHub OAuth/OIDC audience: `zephyr-v3-fly-source-smoke-v1`; verified against GitHub RS256 JWKS with strict repository and immutable owner IDs, dedicated workflow, `refs/heads/main`, `workflow_dispatch` event, fresh run/commit/attempt and short token lifetime. RS256 here is **classical CI control-plane authentication**, not a PQ blockchain identity.
- Workflow `.github/workflows/v3-fly-machine-source.yml` is **manual and opt-in** (`launch_fly: true` only). No scheduled or PR-driven Fly launches. No Fly or Cloudflare token in GitHub secrets.
- Fly VM runs exactly the GitHub commit in the job, shallow-clones public main and **refuses if HEAD moved**, uses Go 1.27.4 and runs the **V3 AST sourceguard**, real ML-DSA-65 two-phase phase-certificate tests, hybrid TLS including classical-downgrade and unsafe/unpinned-trust refusals, and separate-process local ML-DSA peer-handshake tests including public-listener refusal. The VM has no external listener, service, public IP, volume or production key; restart is disabled and the source command is hard-coded. Bounded `timeout` and no production environment or minting.
- Cloudflare records the HTTP 201 app claim and real Machines API 200/201+machine ID. It reports source tests successful only for an exact API-returned machine ID with `stopped` state and an authentic exit event with code zero. A *GitHub* job polls the controller and then always requests cleanup, accepting success only after deleting the exact **newly created Zephyr V3 app** and separately observing HTTP 404. Any uncertainty fails closed.
- The D1 partial UNIQUE index permits **at most one active Zephyr V3 Fly job**, including an ambiguous app-creation outcome, so a failed network POST can never launch an uncontrolled second VM. An unknown create result is **not** permission to delete an existing or same-named unrelated Fly app.

## Verified isolated Cloudflare deployment (12 December 2026)

- A **new** Worker `zephyr-v3-fly-controller` was deployed and its `workers.dev` subdomain enabled. No existing CORTEX or V2 Worker was modified.
- A dedicated D1 `zephyr-v3-fly-devnet-lab` was created, schema applied and confirmed with both index names `zephyr_v3_one_active` and `zephyr_v3_cleanup_by_deadline`. Database initially has **zero jobs**.
- Cloudflare Worker settings were inspected: the ONLY binding is `FLY_V3_DB` pointing to the new database. There is NO `FLY_V3_TOKEN` and no CORTEX service binding. Therefore the V3 Fly POST API cannot run.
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

An isolated Fly token is required. Cloudflare cannot retrieve the existing private CORTEX Worker's token value, and it has no V3-scoped launch endpoint. Therefore creating an isolated Worker, D1 and source/test pipeline does NOT in itself create a real Fly VM. Until a dedicated `FLY_V3_TOKEN` is bound and a source-pinned manual workflow is executed successfully, do not report the Fly smoke as passed.

Do not deploy the isolated Worker with a fabricated credential, borrow a CORTEX or V2 service binding, weaken the V3 OIDC checks or overwrite existing shared scripts. Explicit owner provisioning of the new Fly credential via Cloudflare (not GitHub) is necessary. A token with write rights for Machines may permit additional app creation/billing, so the fixed one-machine lease, region, machine class, timeout and cleanup are essential but **not a hard external billing cap**.

## Still **not** a V3 validator or devnet

This Fly VM executes test code locally and exits. It cannot participate in independent operator consensus, external genesis or remote monotonic signer custody. The peer experiment is **loopback within one Fly VM**, not GitHub-to-Fly mutual hybrid TLS, live PREVOTE/PRECOMMIT BFT, WAL/failure recovery, independent three-provider fault domains or trusted production TLS. Success on Fly only establishes that real source-pinned V3 cryptographic tests ran on a genuine, externally inspected Fly Machine. Existing GitHub→Cloudflare signed receipt WAN evidence is a separate milestone. **One future production V3 protocol replaces V2; mainnet NO-GO.**

Source tests: `node --test ci/cloudflare/zephyr-v3-fly-controller.test.mjs`, `bash -n scripts/v3-gh-fly-controller.sh`, standalone SQLite D1 unique lease regression, Go 1.27.4 Docker source image preflight. Existing Zephyr V2, CORTEX and unrelated Cloudflare Worker versions must remain unchanged.
