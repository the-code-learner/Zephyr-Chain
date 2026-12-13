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
- The additive shared-worker V3 broker is now installed. Only after a real authorized, GitHub OIDC-bound opt-in run passes the private broker preflight can Cloudflare record an HTTP 201 app claim and real Machines API 200/201+machine ID. It reports source tests successful only for an exact API-returned machine ID with `stopped` state and an authentic exit event with code zero. A *GitHub* job polls the controller and then always requests cleanup, accepting success only after deleting the exact **newly created Zephyr V3 app** and separately observing HTTP 404. Any uncertainty fails closed.
- The D1 partial UNIQUE index permits **at most one active Zephyr V3 Fly job**, including an ambiguous app-creation outcome, so a failed network POST can never launch an uncontrolled second VM. An unknown create result is **not** permission to delete an existing or same-named unrelated Fly app.

## Verified isolated Cloudflare deployment (12 December 2026)

- A **new** Worker `zephyr-v3-fly-controller` was deployed and its `workers.dev` subdomain enabled. No existing CORTEX or V2 Worker was modified.
- A dedicated D1 `zephyr-v3-fly-devnet-lab` was created, schema applied and confirmed with both index names `zephyr_v3_one_active` and `zephyr_v3_cleanup_by_deadline`. Database initially has **zero jobs**.
- The dedicated V3 controller now has exactly two verified bindings: its own D1 `FLY_V3_DB` and private `FLY_SHARED_INTERNAL` service binding to `postmaster-v10-kaggle-autolaunch`. It has **no Fly secret**. The additive V3 broker is deployed in Postmaster. Authentic GitHub OIDC broker capability and real Fly Machine creation/execution have now been proven by V3-only workflow #48911037384 attempt 4, detailed below.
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

## Deployed shared broker and verified authorized Fly source test

**No additional Fly token is required or requested.** The original private `FLY_READONLY_TOKEN` remains on `postmaster-v10-kaggle-autolaunch`. On **12 December 2026**, corrected Worker **version #233** was deployed at 100% (deployment `9cc1f8e2-b06f-4c8a-be4f-d8bce3e1b389`). The complete deployed multipart source was reviewed: all 27 original modules, 23 bindings, `KaggleAlarmClock` SQLite Durable Object export and fetch/scheduled handlers were preserved; only the V3-only broker modules and narrow router branch were added. The incomplete candidate version #232 lacking the Durable Object export was never deployed. The previous Worker version #231 is the identified rollback target. The V3 Worker's private `FLY_SHARED_INTERNAL` binding now points to the live V3-only broker.

The **runtime gate has now been exercised successfully**: operator-approved one-shot [PR #339](https://github.com/the-code-learner/Zephyr-Chain/pull/339) used GitHub's short-lived in-workflow token to invoke the **existing unchanged manual** `.github/workflows/v3-fly-machine-source.yml` with `launch_fly:true` on protected `main` SHA `5266b38b1d99e0c4131869d91866d5e158f12953`. The one-shot dispatcher disabled itself. [Real workflow #48911037384 attempt 4](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48911037384) accepted the genuine GitHub `workflow_dispatch` OIDC identity/run nonce; independently verified the private broker `capabilities` preflight **before** D1 claim, one Fly Machine creation, the exact source-pinned Go1.27.4 V3 crypto tests with Machine exit code zero, and Fly app deletion HTTP 404. No V2 signer route, copied Fly token, production node or CORTEX service was used.

Do not overwrite the shared Postmaster Worker from an incomplete source snapshot or replace existing CORTEX handlers. The deployed additive broker independently verifies GitHub OIDC, restricts Fly API methods, app ownership, pinned image/command and returned fields, and never forwards secret content. Its live `capabilities` preflight must pass **before** the V3 D1 app claim. Preserve and independently regression-test all CORTEX services and alarms whenever subsequently changing the shared Worker. The `FLY_READONLY_TOKEN` binding name alone did not establish write privileges; the real V3 workflow now independently proves that the existing shared Fly credential successfully created and deleted the exact V3-only disposable app/Machine. No credential was copied or exposed. Even one leased VM is **not** a hard billing cap.


## Existing token / private Worker broker integration

The V3 controller does not require `FLY_V3_TOKEN`. It forwards only authenticated, source/run/nonce-bound `capabilities` and `execute` requests through the dedicated private Cloudflare service binding. The `ci/cloudflare/zephyr-v3-shared-fly-broker.mjs` source module has now been **additively deployed** inside `postmaster-v10-kaggle-autolaunch`, which alone retains the original `FLY_READONLY_TOKEN`. Independent OIDC signature checks and exact source-pinned app/Machine allowlists restrict the new route. A missing or unverified broker capability fails closed before any V3 D1 job claim. It is separate from the existing CORTEX/V2 `/_zephyr/mixed/v1/` gateway and never accepts P-256 V2 jobs. The broker route alone was not a sufficient proof; actual Machine execution was separately confirmed by run #48911037384 attempt 4 and its D1 exit/cleanup record.

## Real Fly source-only run evidence (12 December 2026)

- [GitHub V3 Fly workflow #48911037384](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48911037384), event `workflow_dispatch` at fixed protected `main` source SHA `5266b38b1d99e0c4131869d91866d5e158f12953`, with four run attempts. Every attempt used actual GitHub OIDC, a private Postmaster broker re-verifying OIDC, a run/nonce-specific one-app single-active lease and one ephemeral Fly Machine.
- Attempts 1–3 failed closed because Fly's GET machine config omits the optional `auto_destroy:false` field. [Fly Machines API](https://machines-api-spec.fly.dev/models) specifies **default false** for omission. No failing attempt was counted as a source-pass; each temporary Fly app was deleted and independently verified absent via provider HTTP 404.
- PR [#340](https://github.com/the-code-learner/Zephyr-Chain/pull/340) implements safe provider schema normalization: accept explicit `false` or omission ONLY, reject `true`, `null` and invalid types. Strict image digest, immutable run command, no public listener, guest and restart checks all remain. The isolated Zephyr-only Cloudflare controller v9 `7d9c305c-addb-48df-982d-5d92a901f7da` was deployed with the exact original two bindings; shared Postmaster/CORTEX Worker was not modified.
- **Attempt 4 completed SUCCESS:** real Fly Machine ID `82d4de5b024498`, app `zephyr-v3-fly-8911037384-4c282913`; controller independently inspected exact machine ID, image, init, region, guest, restart and service policy; Fly returned `stopped` with `exit_code=0`. GitHub output `FLY_MACHINE_REAL_SOURCE_SHA_GO_127_V3_CRYPTO_AND_LOCAL_PEER_TESTS_EXIT_0=PASS`.
- Cleanup independently confirmed provider GET 404 for that exact app and D1 `CLEANED`, `cleanup_http=404`. After the run, all four D1 job records were cleaned and none active. Machine logs contain no production private keys. The Go/PQ tests are **within one Machine**, not independently operated validator BFT or production-finality claims.

## Still **not** a V3 validator or devnet

This Fly VM executes test code locally and exits. It cannot participate in independent operator consensus, external genesis or remote monotonic signer custody. The peer experiment is **loopback within one Fly VM**, not GitHub-to-Fly mutual hybrid TLS, live PREVOTE/PRECOMMIT BFT, WAL/failure recovery, independent three-provider fault domains or trusted production TLS. Success on Fly only establishes that real source-pinned V3 cryptographic tests ran on a genuine, externally inspected Fly Machine. Existing GitHub→Cloudflare signed receipt WAN evidence is a separate milestone. **One future production V3 protocol replaces V2; mainnet NO-GO.**

Source tests: `node --test ci/cloudflare/zephyr-v3-fly-controller.test.mjs`, `bash -n scripts/v3-gh-fly-controller.sh`, standalone SQLite D1 unique lease regression, Go 1.27.4 Docker source image preflight. Existing Zephyr V2, CORTEX and unrelated Cloudflare Worker versions must remain unchanged.

## 13 December 2026: real Fly GET app vs complete 6PN inventory

Real protected-main GitHub Actions run [49125847330](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49125847330)
passed original signed GH OIDC and source broker capability, received real
Fly app creation HTTP 201, then **refused a Machine** with
`ZEPHYR_V3_FLY_APP_6PN_PROVIDER_READBACK_UNVERIFIED`. Its exact app
was subsequently deleted and Fly independently returned 404. The test
did not produce cross-host data traffic, a validator or a BFT QC.

The Fly provider documents that the complete organization app list,
not only one-app GET, is needed to retrieve an app's custom private
network: see [Fly custom private networks](https://fly.io/docs/networking/custom-private-networks/)
and [Machines List Apps](https://docs.machines.dev/apps/Apps_list).
The isolated V3 controller now tolerates **only an omitted/null
network field** in the exact-app GET, never an explicitly different
network, **and still refuses any paid VM** unless the separately
authenticated, complete org-wide app AND WireGuard peer inventories
prove one exact original-run app, its exact custom 6PN, no foreign app
or WireGuard peer attached to that 6PN, and independently checked Fly
GraphQL org identity. A wrong name or organization slug in the
GET always fails closed. Missing GET network is not considered proof;
the full org roster remains authoritative. Tests include both a
missing-field positive with full independent Fly inventory and a
missing-field negative with provider roster in the default network,
which must clean up without any new VM or IPv4.

This is control-plane correction ONLY. Live Fly Machine execution and
cross-provider crypto are separately unproven until an actual GH run
passes and independently verifies provider receipt and cleanup.

## 13 December 2026: real GitHub-Fly exact-app GET organization omission

Real protected-main original GitHub-Fly run
[49127973944](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49127973944)
recorded `GET_ORGANIZATION_SLUG_UNVERIFIED` with no Machine created;
the original exact Fly app was deleted and HTTP 404 verified.
The preceding [run 49127051642](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49127051642)
also failed the app-GET 6PN gate and cleaned up. Neither run proved
cross-host traffic or full BFT.

The Fly GET single-app response is **not the source of independent
org authority**. If the safe private broker's GET reports null/omitted
organization, the controller may *provisionally* leave it UNKNOWN,
but **MUST STILL** require the private broker's independently
authenticated and COMPLETE
`GET /v1/apps?org_slug=personal` app inventory, a matching
independently verified GraphQL organization global ID, and the complete
WireGuard peer roster to prove:
the original app exists EXACTLY ONCE in the expected original-run
custom 6PN, no foreign app shares that network, and no existing WG
peer survives there. Unknown GET organization by itself is NEVER
proof. A non-null explicit wrong organization continues to fail
immediately. A wrong/absent original app or custom network in the
authoritative roster MUST abort and verify exact-app deletion before
any paid VM or IP mutation.

The current Fly private broker intentionally hides exact provider
org names, credential, app inventories and foreign/CORTEX details; it
normalizes non-personal/missing GET organization to UNKNOWN. The
complete *personal-org-filtered provider roster* is the independent
positive test; if it contradicts the GET, the only acceptable launch
is still on a fully proven original custom 6PN. This is a research-only
administrative boundary, not a production genesis or independent
operator proof. Mainnet **NO-GO**.
