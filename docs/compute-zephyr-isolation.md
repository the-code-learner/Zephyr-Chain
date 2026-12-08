# Zephyr isolated Kaggle + Modal compute onboarding (2026-12-08)

Status: **Kaggle CPU provider COMPLETED + independently verified PASS (5/5 tests, 7/7 verifier tests). Cloudflare Modal authorization for Zephyr enabled (1 concurrent legacy admission), but no Zephyr source-pinned Modal Workbench deployment yet. No Modal tokens are required or stored in the Zephyr repository.** Mainnet is still **NO-GO** (#42). This work tracks #252 and [draft PR #251](https://github.com/the-code-learner/Zephyr-Chain/pull/251).

## Isolation boundary (CORTEX and other projects)

This onboarding does **not** change the Postmaster Worker deployment, the CORTEX Modal Workbench image, any CORTEX source pin or project record, any Modal workspace settings, or any shared CPU/GPU budget. Cloudflare account credentials remain secret and are **not copied** into GitHub or this repository.

Only the independent Zephyr `compute_projects` row was created and later updated within the existing shared `JOBS_DB` D1 database:

| Field | Registered value |
|---|---|
| `project_id` | `zephyr-chain-v3-cpu` |
| `github_repo` | `the-code-learner/Zephyr-Chain` |
| `approved_sha` | `d43ae67197f11bdce15b205ed80f3758920f24ae` (current approved live-HTTP source; earlier immutable jobs retain their own older source pins) |
| `enabled` | `1` |
| `allow_internet` | `1` |
| `max_kaggle_gpu_seconds` | `0` |
| `allow_modal` | `1` |
| `max_modal_jobs` | `1` |

Original registration checks showed the then-existing **25 projects** unchanged. A later exact-row D1 update changed only Zephyr's `allow_modal: 0 -> 1` and `max_modal_jobs: 0 -> 1` after the user's explicit authorization. Independent readback verified **all other 27 project records** then present unchanged, and confirmed the global compute budget, both Modal workspaces and registered Modal Workbench apps unchanged. These limits **do not create or deploy** a Zephyr Modal application.

## 2026-12-08 Internet and cross-provider devnet preflight

**User-authorized, isolated D1 change:** only Zephyr's `compute_projects.allow_internet: 0 -> 1`. Every other project, CORTEX, global budget, Modal workspace and Workbench app remained unchanged on exact before/after readback. The Cloudflare dispatcher serializes this flag as `enableInternet: true` **for newly launched Zephyr Kaggle notebooks**, not for existing completed runs. It is not a public ingress route or a libp2p relay.

The pinned Kaggle CPU HTTPS preflight `ci/kaggle/zephyr_github_https_probe.py` at source SHA `715b40463d69b475ec853fcf8d0a474f5757a172`, job `zephyr-gh-kaggle-net-dec08a`, completed **PASS**, with authenticated Kaggle stdout independently checked by [GitHub verifier #48152536896](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48152536896) (8/8 local verifier tests). No GPU seconds were reserved. The proof covers Kaggle outbound HTTPS to GitHub's public REST API, not a simultaneous P2P session or QC.

An additional short-lived **simultaneous live HTTPS challenge/ACK** between a running GitHub-hosted server and Kaggle CPU has also **PASSed**, with both independently authenticated provider receipts correlated by [GitHub verifier #48153924700](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48153924700). The short-lived tunnel is now closed. This demonstrates application-level HTTPS communication across two hosts, **not** a Zephyr libp2p quorum, authenticated V2 network genesis, or PQ consensus. Full evidence is in [issue #253](https://github.com/the-code-learner/Zephyr-Chain/issues/253).\n\nThe code also includes a same-host `libp2p TCP` conformance test for future direct TCP/tunnel/rendezvous experiments. **No cross-provider validator QUIC/TCP path is yet established.** Detailed stages, key custody requirements and blocker assessment are in [cross-provider-devnet-rfc.md](cross-provider-devnet-rfc.md). Kaggle and GitHub hosted runners are ephemeral outbound endpoints; Modal may offer a controlled, **separate** TCP relay only after a SHA-reviewed Zephyr-specific deployment with quota admission. Do not treat physical-cloud separation as independent operator key custody.

## Kaggle CPU — bounded single-source test

The existing multi-repository Cloudflare Worker can fetch a reviewed **public single Python file** from the exact immutable Git SHA. It cannot execute an entire Go repo as a source-bound checkout. The first independent Zephyr source was `ci/kaggle/zephyr_offline_cpu_smoke.py` (5 offline numeric tests: expansion bounds, antirollback/object ownership, ML-DSA-65 byte arithmetic).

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

**No Modal tokens in Zephyr:** the previous token-dependent GitHub workflows (`zephyr-modal-cpu.yml` and `zephyr-modal-auth-preflight.yml`) were removed from the experimental branch. They are superseded by Cloudflare account-authenticated orchestration and must not be reintroduced without an explicit user request. Historical GitHub preflights found only generic primary-workspace tokens and did not launch a Modal job.

**Next operational gate:** create/deploy and verify a separately SHA-pinned Zephyr image/entrypoint on the already-authorized secondary workspace using the Cloudflare-side/Modal-side authenticated integration. The current Modal Workbench app is CORTEX-specific, pinned to a different source tree: setting `allow_modal=1` and `max_modal_jobs=1` permits the Zephyr project at admission level but does NOT authorize borrowing or altering that Workbench, nor prove Zephyr jobs can run. Require independent app identity, exact source and manifest SHA, credential isolation, budget quote, timeout, provider receipt and validated results before submitting any work. The original CORTEX Workbench app and shared quotas remain unchanged.

## Preferred low-cost execution

- **GitHub standard public Actions:** exact Go 1.27 ML-DSA sign/verify, race, unit/fuzz, CI and reference-model tests. Public standard runner minutes are free under current GitHub policy; paid larger runners/GPU remain separate.
- **Kaggle CPU:** source-pinned single-file external Python checks. GPU budget remains 0 for Zephyr until a reviewed GPU implementation exists and quota admission is explicit.
- **Modal CPU:** launch only through the existing account-authorized Cloudflare/Modal control plane after an independently registered and reviewed Zephyr-only app, spending safeguards, bounded provenance and independent result evidence are ready. **No Zephyr repository secrets.**
- **Multi-host/independent custody:** not solved by this test control plane. A few Modal/Kaggle containers cannot be counted as genuinely independent validator signers or witnesses.

The mainnet #42 NO-GO gate, #211 independent-host requirements, #226 cross-round safety and #54/#55 witness custody stay OPEN.
