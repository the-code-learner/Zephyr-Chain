# Zephyr isolated Kaggle + Modal compute onboarding (2026-12-08)

Status: **Kaggle CPU registered and provider COMPLETED; exact output PASS not yet independently verified. Modal CPU app source prepared; secondary-scoped API tokens required.** Mainnet is still **NO-GO** (#42). This work tracks #252 and [draft PR #251](https://github.com/the-code-learner/Zephyr-Chain/pull/251).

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
- D1 reported `COMPLETE` after authenticating the provider status. **COMPLETE does not assert that the five Python tests passed**. Do not mark `CPU_PROOF_VERIFIED` without inspecting the actual run output and matching `approved_sha`, source path and tests.

The strict verifier lives at `ci/kaggle/verify_zephyr_cpu_log.py`; the read-only retrieval workflow is `.github/workflows/zephyr-kaggle-cpu-proof.yml`, using the existing `KAGGLE_API_TOKEN` GitHub secret (without printing or copying it). Kaggle CLI 2.2.5 is required for `kaggle kernels logs`. This proof workflow downloads provider evidence only; it **does not submit any new Kaggle job**.

For future Go source-exact Kaggle tests, design a reviewed offline source-bundle/adapter **before** claiming Go/PQ coverage. The five numeric Python checks are not consensus or ML-DSA verification.

## Modal — completely separate Zephyr app

CORTEX uses a SHA-baked Python/torchrun Workbench image. That image must not be changed, redeployed or borrowed for Zephyr tests.

Zephyr provides an **independent** `ci/modal/zephyr_cpu_lab.py` app named `zephyr-v3-cpu-regression`, with:
- Go 1.27.4 and Python 3.13 image layers, built from the **reviewed Zephyr checkout** rather than CORTEX;
- baked files and a canonical SHA-256 manifest checked both locally and on the remote container;
- `go vet`, offline `go test` ML-DSA and Python reference tests;
- exactly one CPU function invocation, 1 CPU, 2 GiB RAM, 240-second remote hard timeout, no GPU;
- no validator private keys, witness secrets or external network acceptance claims.

The GitHub workflow `.github/workflows/zephyr-modal-cpu.yml` uses standard public runners only for a thin source-pinned trigger, and **only** the following Zephyr-repository secrets:

- `MODAL_SECONDARY_TOKEN_ID`
- `MODAL_SECONDARY_TOKEN_SECRET`

**Required user connection before Modal execution:** create/authorize a Modal API token for the enabled `andanotheroneandanotherone` secondary workspace, then save these two secrets in **Zephyr-Chain → Settings → Secrets and variables → Actions**. Do not paste token values into issues, chat, shell logs or git. The already-present generic `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET` on Zephyr resolved to the **primary** workspace `the-code-learner`, which is disabled for this period. Preflight deliberately denied its use before any remote Modal job; never bypass it or change CORTEX's billing/workspace configuration to make it pass.

Source/workspace preflights run **before** Modal submission; require a verified credit balance and provider-side spend limit as well as explicit fixed timeout. The GH workflow has bounded runtime and is not attached to every general push.

## Preferred low-cost execution

- **GitHub standard public Actions:** exact Go 1.27 ML-DSA sign/verify, race, unit/fuzz, CI and reference-model tests. Public standard runner minutes are free under current GitHub policy; paid larger runners/GPU remain separate.
- **Kaggle CPU:** source-pinned single-file external Python checks. GPU budget remains 0 for Zephyr until a reviewed GPU implementation exists and quota admission is explicit.
- **Modal CPU:** dedicated multi-process/Go runtime only when secondary-scoped credentials, spending safeguards, bounded provenance and independent result evidence are ready.
- **Multi-host/independent custody:** not solved by this test control plane. A few Modal/Kaggle containers cannot be counted as genuinely independent validator signers or witnesses.

The mainnet #42 NO-GO gate, #211 independent-host requirements, #226 cross-round safety and #54/#55 witness custody stay OPEN.
