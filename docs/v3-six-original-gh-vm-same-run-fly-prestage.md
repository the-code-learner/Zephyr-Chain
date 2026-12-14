# V3 — same-run six original GH VM H1→H2 artifact pre-stage for Fly

**14 December 2026 · P0 #327 / #290 / #298 / #42 · MAINNET NO-GO**

## Motivation

The six original GH Linux VM source-lab H1→H2 execution evidence in
[PR #416](https://github.com/the-code-learner/Zephyr-Chain/pull/416)
is now a complete public signed packet (original ML-DSA-65
four-validator boot, actual signed H1 wallet execution, same keys in
empty-body H2, original scheduled H1/H2 proposers, authentic
3/4 PREVOTE/PRECOMMIT QCs and four H2 polka witnesses). The
receiver's separately signed H0/H1/H2 admin trust enrollment
[PR #418](https://github.com/the-code-learner/Zephyr-Chain/pull/418)
and GH outbound research-mode strict preflight
[PR #419](https://github.com/the-code-learner/Zephyr-Chain/pull/419)
**MUST** match the original signed public GH source SHA, run and
attempt. Copying an artifact from a DIFFERENT GitHub workflow run
would violate that immutable signed context and be rejected.

## Reusable, non-billable six-host source stage

The original `.github/workflows/v3-gh-original-executed-conditional.yml`
now has a `workflow_call` trigger, preserving its original six VM jobs
and all exact original local signer keys and phases. Its concurrency key
includes `github.workflow`, so a separate GH→Fly caller will not
cancel an unrelated original source-only run solely because both used
`main`.

The existing `v3-gh-fly-direct.yml` gains a manual boolean
`prepare_executed_h2_source_only` (default **false**). To invoke the
source-only stage, dispatch the GH→Fly workflow on protected `main`
with `prepare_executed_h2_source_only=true`,
`launch_fly=false`, and `conditional_two_phase=false`.

The job reuses the entire **six-original-GH-VM H1→H2 workflow in
the caller's SAME GitHub run ID and attempt**. Then a seventh
GitHub job downloads ONLY the sixth source verifier's own short-lived
public artifact and checks the exact `GITHUB_SHA`, `GITHUB_RUN_ID`,
`GITHUB_RUN_ATTEMPT`, H1 signed wallet body, all four original
boots, H2 zero-body and four original H2 phase messages/witnesses.
The seventh verifier no longer stops at JSON shape: Go 1.27
re-executes the original signed H1 wallet transfer, verifies all four
real original ML-DSA-65 boot and phase signatures, the scheduled
H1/H2 proposers, exact 3/4 PREVOTE/PRECOMMIT QCs and polka witnesses,
and the empty H2 state continuity. It checks the source/run/attempt
synthetic H0 network and deterministic parent digest. It hashes the
verified public packet, emits a bounded public verification report
with explicitly **false** independent genesis, independent
operators, direct peer TLS, executed finality and mainnet flags,
and prints no private seeds.

**This is a source-lab cryptographic replay, not an operator trust pin.**
The seventh VM's H0 account snapshot and tip targets come from the
public GH report, so they are not independently governed or enrolled.

Most importantly, this stage does **not** create any Fly app,
Machine, shared public IPv4, private WireGuard peer or controller
request. The source-only reusable job and seventh verifier have
`contents: read`, `actions: read` and **no GitHub OIDC
`id-token: write` authority**.

A fail-closed dispatch gate rejects any attempt to combine the
new source-only flag with `launch_fly=true` or the prior
`conditional_two_phase=true`. The five existing old original
source jobs, plus the old real Fly launch job, all explicitly
require `prepare_executed_h2_source_only != true`. Existing
previous GH→Fly source-only PREVOTE/conditional PRECOMMIT live
path remains unchanged for its original explicit dispatch.

## Reproduction & limitations

The original protected-main manual flag remains unchanged. A
**new separate non-billable** workflow
`.github/workflows/v3-gh-h2-seven-runner-source-only.yml` also
calls the same reusable six-GitHub-VM source stage on selected PRs,
main pushes, or direct manual dispatch, then performs the seventh
VM's full signed verification. This makes the previously only
statically checked `workflow_call` integration executable in CI
without launching Fly. The GitHub Actions token has only
`contents: read`, `actions: read`; no job has
`id-token: write`, Fly token, D1 mutation or Cloudflare controller
access. All artifacts are same-run and short retention.

No physical Fly launch is requested. Existing source regression
`node --test ci/cloudflare/zephyr-v3-gh-fly-direct.test.mjs`
continues to assert every paid Fly gate and immutable source binding.
An independent Go 1.27 CLI
`exec-h2-verify-gh-fly-public` refuses forged H1 wallet payload,
forged original H1/H2 PRECOMMIT, forged H2 witness, H2 2/4,
foreign H0/parent, source-run replay, malformed/foreign file
paths and tries again with authentic source-only evidence.
Actual workflow execution, not the mere existence of its YAML,
must succeed before the new seven-VM gate is considered tested.

For an actual physical GH↔Fly executed-H2 experiment, a
separate reviewed, explicit OIDC administrative enrollment flow
must provision a genuinely separately authenticated operator
ML-DSA public-key trust fingerprint and signed H0/H1/H2 pin
envelope to the Fly Go **`serve-executed-h2`** process **before**
it listens; a strict same-run original source-only six-host
packet must be forwarded by GH **`probe-proxy-executed-h2`**.
The present deployed Zephyr-only Cloudflare controller/broker
still pins the old `-mode=serve` command, and must not be bypassed
with ad hoc code or copying the private Fly token.

This is strong *original software key* source-lab evidence, **not
direct routed four-host validator consensus**: GitHub Actions
artifacts relay the messages. It proves neither 2/4 physical WAN
partition recovery nor independent operator governance, global
nonrollbackable custody/HSM, production post-quantum public HTTPS,
full multi-round BFT or mainnet readiness. H2 has no transfer
body, no mint or TPS. V3 alone is the future production chain;
**MAINNET NO-GO**.
