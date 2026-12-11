# Zephyr Chain — repository, open-PR and issue triage audit

**Baseline:** protected `main` SHA `6d75e9078526a81191c883554879769bb7dc5df2`.
**Survey:** 11 December 2026 (Europe/Rome). **Public mainnet: NO-GO.**

## Exact repository inventory

The live GitHub recursive `main` tree returned **785 Git tree entries,
709 regular tracked blobs** (not truncated). The tracked baseline includes:

| Area | Tracked files | Scope |
| --- | ---: | --- |
| `internal/` | 469 | execution, protocol, consensus, P2P, transport, states, custody/witnesses |
| `cmd/` | 25 | node, devnet labs, provider and read-only audits |
| `v3/` | 34 | Go1.27 PQ source-only module, FIPS204, canonical roots, signed phases, ZTA3/ZGM3/ZGC3 |
| `.github/` | 32 | 31 Actions workflows plus repository metadata |
| `docs/` | 66 | roadmap, release gates, historical evidence and cryptographic threat boundaries |
| `scripts/` | 36 | tests, release evidence, performance and local lab tooling |
| `ci/` | 18 | source-pinned development infrastructure |
| `apps/` | 18 | browser wallet, still ECDSA P-256 |
| `mobile/` | 2 | Citizen mobile scaffolding |
| Root, assets and module manifests | 9 | policy, root Go modules and manifest |

By extension, **527 Go files** include 258 non-test Go files and
269 `_test.go` files; the root module is Go 1.26.6 and the *separate*
V3 PQ module uses Go 1.27.0. Other files include Python, JS/TS, Vue,
YAML, Markdown, HTML, shell, SQL and exact package locks.

The Security Regression workflow now runs
`scripts/audit_repo_security.py` over **every tracked checkout path**,
hashing all file bytes with SHA-256, producing a downloadable
`zephyr-source-boundary-inventory` JSON artifact with category totals
and file-level hashes. It scans executable sources for *risk indicators*,
enforces no direct classical ECDSA/Ed25519/RSA imports or signing in
non-test V3 Go source, refuses `InsecureSkipVerify: true` there and
fails closed if the V2 mainnet launchguard or release NO-GO marker is
removed. Adversarial unit tests accompany these checks.

**Interpretation:** a complete tracked-path static inventory and
selected manual code inspections are **NOT** a complete semantic audit
of every source line, executable, transitive dependency, runtime
configuration or infrastructure. Static searches have false positives
and false negatives. The artifact hashes establish what was scanned,
not code safety, operator independence or supply-chain integrity.

## All eight open PRs reviewed

| PR | State / base | Review decision |
| --- | --- | --- |
| [#251](https://github.com/the-code-learner/Zephyr-Chain/pull/251) | Draft / behind `main`, 94 files, +13,407/-14 | **Do not bulk-merge.** Contains old experimental `experiments/pq-go127`, 27+ workflow/compute additions and modified V2 network tooling overlapping current canonical `v3/pq-go127`. Review/cherry-pick remaining useful isolated work after comparing against main; no duplicate consensus stacks. |
| [#270](https://github.com/the-code-learner/Zephyr-Chain/pull/270) | Draft / base `feature/250-pq-dynamic-sharding-foundation`, 8 files | **Keep isolated.** Zephyr-only Fly WSS transport preflight, Docker source, negative tests. The intermediate-base chain must be reconciled before any main integration. No Fly resource modification in this audit. |
| [#272](https://github.com/the-code-learner/Zephyr-Chain/pull/272) | Draft / base `feature/251-fly-isolated-wss-lab-20261209`, 4 files | **Keep isolated.** V2 signed GitHub↔Fly two-height lab; verify exact source, dependencies, networking and cleanup before cherry-picking only useful source-only material. This is P-256 V2 development evidence, not V3/PQ mainnet. |
| [#163](https://github.com/the-code-learner/Zephyr-Chain/pull/163) | Ready / behind `main` | Small Vue 3.5.44→3.5.45 runtime patch; candidate **only** after fresh resolved lockfile and wallet build/TypeScript checks. |
| [#246](https://github.com/the-code-learner/Zephyr-Chain/pull/246) | Ready / behind `main` | Small `@vitejs/plugin-vue` 6.0.10→6.0.11; stage with fresh wallet build. |
| [#247](https://github.com/the-code-learner/Zephyr-Chain/pull/247) | Ready / behind `main` | Small PostCSS 8.5.32→8.5.33; stage with lockfile+build. |
| [#248](https://github.com/the-code-learner/Zephyr-Chain/pull/248) | Ready / behind `main` | Vite 8.3.5→8.3.8 modifies lockfile/transitive packages; verify Node compatibility and all wallet security/build checks, not auto-merge blindly. |
| [#164](https://github.com/the-code-learner/Zephyr-Chain/pull/164) | Ready / behind `main` | **Hold:** Tailwind 3.4→4.3 is a major API/config migration; current `apps/wallet/postcss.config.cjs` registers `tailwindcss` directly. Upgrade needs `@tailwindcss/postcss`, validated CSS/UI rendering and an explicit tested migration. |

No stale experimental branch is treated as mainnet readiness.
Five wallet upgrade PRs share an old lockfile baseline; merging
several without re-resolving dependencies is unsafe.

## All 18 open issues: priority and disposition

| Priority | Issues | Disposition |
| --- | --- | --- |
| Release / cryptography **P0** | [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42), [#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284), [#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292) | **OPEN / NO-GO**. V2 uses P-256/Ed25519 in production-shaped source paths; source-only FIPS204 tests cannot replace PQ wallet, witnesses, beacon or all-hop authenticated TLS. |
| Trust / BFT / custody **P0** | [#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298), [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290), [#211](https://github.com/the-code-learner/Zephyr-Chain/issues/211), [#226](https://github.com/the-code-learner/Zephyr-Chain/issues/226) | **OPEN.** Off-line 3/4 signed genesis and phase-only account execution pass CI; real operator custody, remote nonrollbackable global signing fence, safe BFT rounds and independently authenticated genesis ceremony still missing. V2 protected signing guard already disallows same-height different-target rounds; this audit closes an additional **unguarded in-memory** gap only. |
| Witness / cross-provider / bounded state **P0** | [#54](https://github.com/the-code-learner/Zephyr-Chain/issues/54), [#55](https://github.com/the-code-learner/Zephyr-Chain/issues/55), [#280](https://github.com/the-code-learner/Zephyr-Chain/issues/280), [#205](https://github.com/the-code-learner/Zephyr-Chain/issues/205), [#208](https://github.com/the-code-learner/Zephyr-Chain/issues/208) | **OPEN.** Real operators, multi-host failover and independently attested cryptographic receipts are not replaced by a single GitHub runner or mocked remote CAS. Full signed block-size and release-dossier evidence remains acceptance-bound. |
| Development capacity / scale **P1** | [#252](https://github.com/the-code-learner/Zephyr-Chain/issues/252), [#229](https://github.com/the-code-learner/Zephyr-Chain/issues/229), [#221](https://github.com/the-code-learner/Zephyr-Chain/issues/221), [#128](https://github.com/the-code-learner/Zephyr-Chain/issues/128), [#92](https://github.com/the-code-learner/Zephyr-Chain/issues/92) | **OPEN** until clean live compute isolation, fairness/fanout and stress evidence exists. No unsupported 1M TPS claims. |
| Research architecture | [#250](https://github.com/the-code-learner/Zephyr-Chain/issues/250) | Dynamic sharding/Citizen compute proposal. **Do not enable** without QC-finalized cross-shard safety, proofs, metrics and authorization. |

## Direct code audit findings and new hardening

1. **Cross-round V2 in-memory signature conflict:** `internal/v2/node/service.go`
   previously cached signed votes per `(height, round)`, while its
   unprotected `NewService` lab path had no same-height target lock.
   A changed round could authorize a different header with the same
   local P-256 validator key. Patch now locks the signed target across
   rounds, checks the exact next height and preserves idempotent same
   target retries. Dedicated real-signature adversarial test plus
   repeated race CI. **Restart/backup independence is NOT provided**;
   protected production-shaped V2 paths must still use the durable guard.
2. **Ambiguous V3/production names:** `launchgate.Check` previously
   handled only hyphen-separated `v3` chain-id tokens. The V2 entrypoint
   could accept dotted/underscored variants such as
   `zephyr_v3_lab`; it now rejects whole `v3` tokens across standard
   separators and split `main_net`/`pro_duction` production aliases.
   Regression matrix covers both refusal and legitimate V2 devnets.
   **Operator-provided names remain labels, NOT authenticated network
   identity**; the launch guard must never be treated as mainnet approval.
3. **V3 is source-only and separate:** `v3/pq-go127` is not wired into
   `cmd/node`, the browser wallet or live cross-provider validator
   runtime. Mainnet is blocked by #284/#290/#298 regardless of
   successful ML-DSA source tests.
4. **HTTPS policy boundary:** `internal/security/pqtls` checks TLS1.3,
   X25519MLKEM768 and disallows P-256 certificates in verified chains.
   **Hybrid KEM does not prove PQ server identity**. The previously
   measured Cloudflare workers.dev P-256 leaf/intermediate in #292
   remains P0. No DNS/Workers/zone change is done.
5. **Wallet custody:** `apps/wallet/src/lib/wallet.ts` currently
   generates/export-signs ECDSA P-256 private keys and encrypts the
   browser-stored backup with PBKDF2/AES-GCM. This is a dev wallet,
   not PQ production custody. Tailwind/Vue lock changes are separate
   from this mainnet signing gap.

## Verified CI and release decision

Previous V3 source-only protected merge [#299](https://github.com/the-code-learner/Zephyr-Chain/pull/299),
`main` `6d75e9078526a81191c883554879769bb7dc5df2`, has
**4/4 completed/success postmerge workflows**:
CI `48671393554`, V2 Lab `48671393631`, V2 Security Regression
`48671393673`, and V3 PQ ML-DSA-65 `48671393634`.

This review's new source tests, full-tree inventory and CI gate must
pass **their own protected exact-head checks** before integration.
The work never changes CORTEX, Cloudflare account/Worker, DNS,
Fly deployments, billing, production secrets or independent operators.
Public-mainnet declaration remains **NO-GO** even if every CI job passes.
