# Zephyr V3 — one-use conditional PRECOMMIT original-GitHub↔Fly 6PN readback retry

**13 December 2026 | physical research-only WAN acceptance | Mainnet NO-GO**

## The actual prior failure — do not report the PRECOMMIT as received

[Real GitHub→Fly workflow #49151377073](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49151377073) on main `4ba968d5410f0bb1ccd5ba8fd85228a987465628`:
four actual original GitHub-hosted VM ML-DSA-65 signers, fifth independent 3/4 PREVOTE polka coordinator and sixth same-original-key conditional PRECOMMIT verifier all completed successfully. The protected GH sender independently checked the full 3/4 PREVOTE + four signed polka acknowledgments + 3/4 PRECOMMIT bundle and OIDC/6PN preflight. The isolated controller created its original-run Fly **app** but refused BEFORE VM/IP: `ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED`, HTTP 503. It independently verified exact-app deletion HTTP 404. This was **not a GH→Fly PRECOMMIT exchange**.

## Narrow source change and live isolated Worker

PR [#399](https://github.com/the-code-learner/Zephyr-Chain/pull/399) merged `be480df77b26ac476384762ce17bf63a81403144` with green CI. The only modified live Cloudflare Worker is `zephyr-v3-fly-controller`. The current deployment API reports a 100% rollout of a source-exact script from the merged commit, preserving exactly two prior bindings: `FLY_SHARED_INTERNAL` → `postmaster-v10-kaggle-autolaunch` and `FLY_V3_DB`. Do not modify Postmaster, CORTEX, shared secrets, accounts, DNS or cloudflare routes.

The controller retries only separately authenticated, **read-only**, exact source/run/attempt/nonce 6PN after-create membership snapshots (maximum four checks; 0, 250, 750, 1750 ms); it does not retry POST /app, public IP, Machine, peer provisioning or token. All four failed checks trigger exact-owned cleanup and verified provider HTTP 404 before Machine. A positive readback must still verify the complete original private 6PN scoped app/organization/foreign-app and WireGuard-peer roster. New finite public error-class metadata is restricted to allowlisted nonsecret enums. Delayed inventory is a hypothesis, not a confirmed diagnosis of the first real failure.

## Exact one-use permission for this retry

This PR changes ONLY the consumed `one-shot-original-four-runner-conditional-fly-dispatch` in the existing workflow to an **entirely new**, exact protected-main merge proof. The guarded push must match exactly:

- Repository `the-code-learner/Zephyr-Chain`, event `push`, ref `refs/heads/main`, `context.sha` and main HEAD equal, merged PR **#400**.
- Exact squash commit title `test(v3): original four GH conditional PRECOMMIT Fly 6PN retry (#400)`.
- Unique atomic Git ref reservation `refs/tags/zephyr-v3-four-gh-conditional-precommit-real-fly-once-pr400` BEFORE dispatch, so reruns and concurrent jobs cannot silently allocate a second Fly app.
- Exact already-tested `.github/workflows/v3-gh-fly-direct.yml` at `main` with `launch_fly:true,conditional_two_phase:true`.

No paid Machine on PR/push other than that protected one-shot. Four original GH VM keys stay local to their original runners; fifth coordinator and sixth verifier produce only public signatures. The original source-bound GH sender must endorse the full canonical bundle over **inner end-to-end TLS1.3/X25519MLKEM768**, with independently signed original Fly Go witness, both QC digests verified and exact-app cleanup HTTP 404. The outer Fly shared IPv4 is free; short-lived Fly VM usage can cost a small amount under the previously authorized $5/month budget. User was informed in-chat before dispatch.

## Gating and evidence

Before merge: original controller and broker hostile regressions, shell, Go1.27 sourceguard/race tests, CodeQL, required CI, V2 regression and ready-event CI **must all be green**. The protected one-shot may fail closed due to unexpected provider inventory even after retries. On failure publish only source-scoped nonsecret reason, whether VM/IP was allocated, and provider deletion 404 status; never print Fly tokens/keys, org global IDs, private networking, other projects or raw provider payloads.

After this one physical attempt, retire the consumed dispatch job by source-only PR. **No production BFT finality or executed block**, authenticated validator-genesis roster, independent hardware-backed antirollback custody, H1/H2 Byzantine restart, public post-quantum WebPKI or mainnet GO. Zephyr future production protocol is **V3 only**; P0 issues #42, #290, #327 remain open.
