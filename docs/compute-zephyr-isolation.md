# Zephyr isolated Kaggle + Modal compute onboarding (2026-12-08)

Status (2026-12-08, later follow-up): **Kaggle CPU independently verified 5/5 PASS; a distinct Zephyr Modal *project admission* has been registered and enabled in Cloudflare D1 (CPU-only, zero GPU, max one job). Modal execution is NOT yet available through the existing CORTEX-only Worker: the isolated Zephyr Modal app still needs a secondary-workspace deployment and a reviewed project-specific dispatch route.** No Zephyr Modal job was launched, and mainnet remains **NO-GO** (#42). This work tracks #252 and [draft PR #251](https://github.com/the-code-learner/Zephyr-Chain/pull/251).

## Isolation boundary (CORTEX and other projects)

This onboarding does **not** change the Postmaster Worker deployment, the CORTEX Modal Workbench image, any CORTEX source pin or project record, any Modal workspace settings, or any shared CPU/GPU budget. Cloudflare account credentials remain secret and are **not copied** into GitHub or this repository.

Only a new, independent `compute_projects` row was added to the existing shared `JOBS_DB` D1 database:

| Field | Registered value |
|---|---|
| `project_id` | `zephyr-chain-v3-cpu` |
| `github_repo` | `the-code-learner/Zephyr-Chain` |
| `approved_sha` | `ae06bbf4fea74e2f04e47e52e7113fc98459f9ba` |
| `enabled` | `1` |
| `allow_internet` | `0` |
| `max_kaggle_gpu_seconds` | `0` |
| `allow_modal` | `0` |
| `max_modal_jobs` | `0` |

Live before/after D1 checks at registration showed all **25 existing projects**, shared budgets and Modal workspace records unchanged. Keep this isolation invariant when onboarding new tests.

## Kaggle CPU — bounded single-source test

The existing multi-repository Cloudflare Worker can fetch a reviewed **public single Python file** from the exact immutable Git SHA. It cannot execute an entire Go repo as a source-bound checkout. The first independent Zephyr source is `ci/kaggle/zephyr_offline_cpu_smoke.py` (5 offline numeric tests: expansion bounds, antirollback/object ownership, ML-DSA-65 byte arithmetic).

One job was admitted on the shared queue, using no GPU seconds:
- `job_id = zephyr-pq-cpu-smoke-dec08a`
- `provider = kaggle`, `profile = cpu`, `timeout_seconds = 300`, `planned_gpu_seconds = 0`
- [Provider notebook](https://www.kaggle.com/code/itsameeee/mcp-zephyr-pq-cpu-smoke-dec08a), `receipt_version = 1`.
- D1 reported `COMPLETE` after authenticating the provider status. A separate [standard GitHub Actions verification run 48138846489](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48138846489) fetched the actual **authenticated provider stdout JSON events**, verified **5/5 Kaggle CPU tests PASS**, exact source path and immutable SHA, and passed **7/7 adversarial verifier unit tests**. Structured proof: `kind=ZEPHYR_KAGGLE_CPU_AUTHENTICATED_LOG_PROOF_V1`, `receipt_sha256=07ff05ad38600dd92870c2179c8d9488ce52147360efef7d18d2c9a1c207fb70`, `log_sha256=45a1adada440234818458921a7bb686f53296464a3e73930c32e2c152f4b5c76`. This independently verified result is **limited to five offline Python numeric checks**, not Go consensus or ML-DSA. A generic D1 `COMPLETE` alone is never PASS.

The strict verifier lives at `ci/kaggle/verify_zephyr_cpu_log.py`; the read-only retrieval workflow is `.github/workflows/zephyr-kaggle-cpu-proof.yml`, using the existing `KAGGLE_API_TOKEN` GitHub secret (without printing or copying it). Kaggle CLI 2.2.5 is required for `kaggle kernels logs`. This proof workflow downloads provider evidence only; it **does not submit any new Kaggle job**. It supports Kaggle CLI 2.x JSON log streams and strictly rejects non-stdout source echoes, duplicate receipts, wrong SHA, failed tests and false claims of Go/GPU/QC coverage.

For future Go source-exact Kaggle tests, design a reviewed offline source-bundle/adapter **before** claiming Go/PQ coverage. The five numeric Python checks are not consensus or ML-DSA verification.

## Modal — completely separate Zephyr app

CORTEX uses a SHA-baked Python/torchrun Workbench image. That image must not be changed, redeployed or borrowed for Zephyr tests.

Zephyr provides an **independent** `ci/modal/zephyr_cpu_lab.py` app named `zephyr-v3-cpu-regression`, with:
- Go 1.27.4 and Python 3.13 image layers, built from the **reviewed Zephyr checkout** rather than CORTEX;
- baked files and a canonical SHA-256 manifest checked both locally and on the remote container;
- `go vet`, offline `go test` ML-DSA and Python reference tests;
- exactly one CPU function invocation, 1 CPU, 2 GiB RAM, 240-second remote hard timeout, no GPU;
- no validator private keys, witness secrets or external network acceptance claims.

The GitHub workflow `.github/workflows/zephyr-modal-cpu.yml` is **workflow_dispatch-only** (no push / PR triggers, no automatic Modal spend). It uses standard public runners only for a thin source-pinned trigger, and **only** the following Zephyr-repository secrets:

- `MODAL_SECONDARY_TOKEN_ID`
- `MODAL_SECONDARY_TOKEN_SECRET`

**Required user connection before Modal execution:** create/authorize a Modal API token for the enabled `andanotheroneandanotherone` secondary workspace, then save these two secrets in **Zephyr-Chain → Settings → Secrets and variables → Actions**. Do not paste token values into issues, chat, shell logs or git. The already-present generic `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET` on Zephyr resolved to the **primary** workspace `the-code-learner`, which is disabled for this period. Preflight deliberately denied its use before any remote Modal job; never bypass it or change CORTEX's billing/workspace configuration to make it pass.

Source/workspace preflights run **before** Modal submission; require a verified credit balance and provider-side spend limit as well as explicit fixed timeout. The GH workflow has bounded runtime and is not attached to every general push.

## 2026-12-08 follow-up: separate Modal control-plane permission registered

The user explicitly authorized extending the shared Kaggle/Modal compute access to Zephyr. The authenticated Cloudflare D1 registry `postmaster-compute-mcp` now holds a **second Zephyr row**, deliberately separate from the already-tested Kaggle CPU project:

| Field | Zephyr Kaggle CPU (unchanged) | Zephyr Modal CPU (new) |
| --- | --- | --- |
| `project_id` | `zephyr-chain-v3-cpu` | `zephyr-chain-v3-modal` |
| `github_repo` | `the-code-learner/Zephyr-Chain` | `the-code-learner/Zephyr-Chain` |
| `approved_sha` | `ae06bbf4fea74e2f04e47e52e7113fc98459f9ba` | `3d0d82ed64ff1675fc393aca16332de285763c8e` |
| `enabled` | `1` | `1` |
| `allow_internet` | `0` | `0` |
| `max_kaggle_gpu_seconds` | `0` | `0` |
| `allow_modal` | `0` | `1` |
| `max_modal_jobs` | `0` | `1` |

Both SHA values are **full immutable 40-character Git commits**. Modal admission pins Zephyr's reviewed feature-branch HEAD at the time of registration; it does not point to a floating branch or borrow CORTEX's SHA.

**Resource and isolation preflight / postflight:** the global Kaggle GPU cap stayed `108000` seconds, the global Modal concurrent-job cap stayed `1`, no workspace budget was raised, the Modal primary workspace remained disabled, and the independently verified secondary workspace remained enabled. The existing `cortex-24b` source pin `126cb20122df832ea97f89d6bebb1db2b9c31b59` and per-project limits were **unchanged**. The previously registered Zephyr Kaggle source/job were not mutated. At postflight there were **zero Zephyr Modal `compute_jobs` or Workbench jobs**, and no Modal provider expenditure was caused by this registration. No GitHub Actions were triggered.

### Distinguish D1 authorization from runnable Modal access

The deployed Cloudflare Worker (`postmaster-v10-kaggle-autolaunch`, version `316c318e-a00a-4ea7-b9aa-585efb756a95` at last inspection) still intentionally **rejects non-CORTEX Modal jobs**:

- Its legacy `compute_jobs` Modal validator enforces `project_id='cortex-24b'`, an exact CORTEX source and a CPU canary payload.
- The separate Modal Workbench `compute_modal_workbench_jobs` validator also enforces `project_id='cortex-24b'` and accepts only its own baked CORTEX source tree.
- The existing secondary Modal Workbench URL identifies a **CORTEX** app, never a Zephyr code deployment.
- Thus changing `allow_modal` does **not** make a Zephyr Go test executable, and intentionally cannot be used to circumvent the existing source/isolation checks. No speculative endpoint or job ID was registered.

For a **real executable Zephyr Modal path**: deploy the separately reviewed `ci/modal/zephyr_cpu_lab.py` from an exact Zephyr Git checkout to the approved `andanotheroneandanotherone` secondary workspace, using **secondary-scoped Modal credentials**; assert workspace identity, content manifest, bounded one-CPU/2-GiB/240-second execution and spending limit **before** running. The existing `workflow_dispatch` workflow supports this only after `MODAL_SECONDARY_TOKEN_ID` and `MODAL_SECONDARY_TOKEN_SECRET` have been configured securely in Zephyr's GitHub Actions secrets. It is also possible to invoke `modal run` from an independently trusted local checkout with an authorized secondary Modal profile, **without GitHub Actions**. Never reuse the disabled primary token; never paste credentials into chat, repo files or issue comments.

If execution must happen **through the shared Cloudflare MCP**, first build and deploy a **Zephyr-only** source-pinned Modal app and a reviewed project-specific bridge/allowlist that checks its distinct app identity, SHA, verified workspace, provider-side cost quote, original Git source manifest and output evidence. Leave CORTEX Workbench app/dispatcher untouched. A D1 row by itself is **only administrative permission**, not a claim that the Modal SDK is already reachable through the bridge.

The experimental Zephyr mainnet #42 remains **NO-GO**; Go crypto regressions on one provider are not independent validator/key custody or cross-round finality proofs.

### Read-only D1 validation

```sql
SELECT project_id,github_repo,approved_sha,enabled,allow_internet,
       max_kaggle_gpu_seconds,allow_modal,max_modal_jobs
FROM compute_projects
WHERE project_id IN ('cortex-24b','zephyr-chain-v3-cpu','zephyr-chain-v3-modal');

SELECT job_id,state,provider,profile,source_path,approved_sha
FROM compute_jobs
WHERE project_id IN ('zephyr-chain-v3-cpu','zephyr-chain-v3-modal');

SELECT id,max_modal_jobs,max_kaggle_gpu_seconds,legacy_reserved_gpu_seconds
FROM compute_global_budget WHERE id=1;
```

## Preferred low-cost execution

- **GitHub standard public Actions:** exact Go 1.27 ML-DSA sign/verify, race, unit/fuzz, CI and reference-model tests. Public standard runner minutes are free under current GitHub policy; paid larger runners/GPU remain separate.
- **Kaggle CPU:** source-pinned single-file external Python checks. GPU budget remains 0 for Zephyr until a reviewed GPU implementation exists and quota admission is explicit.
- **Modal CPU:** dedicated multi-process/Go runtime only when secondary-scoped credentials, spending safeguards, bounded provenance and independent result evidence are ready.
- **Multi-host/independent custody:** not solved by this test control plane. A few Modal/Kaggle containers cannot be counted as genuinely independent validator signers or witnesses.

The mainnet #42 NO-GO gate, #211 independent-host requirements, #226 cross-round safety and #54/#55 witness custody stay OPEN.
