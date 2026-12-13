# Zephyr V3 — no WAN PRECOMMIT without executed candidate and protected signing intent

**13 December 2026 | P0 #290 / #327 | source-only · MAINNET NO-GO**

## Context

The earlier genuine original [GH↔Fly data exchange](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49132307106) verified one signed ML-DSA PREVOTE and an independent WITNESS across separate inner and Fly Proxy TLS sessions. PR #392 added an original-GitHub-requester key pin. PR #393 added a pinned 3/4 PREVOTE certificate and original-sender channel receipt verifier, with genuine *single-host local* hybrid-TLS tests. None of those inputs, on its own, authorizes a PRECOMMIT.

## New source-only gate

`ExperimentalVerifiedCandidateSigner.SignWANPinnedVerifiedPrecommit` is a narrow bridge between a fully authenticated incoming certificate and the **existing execution-backed protected-journal signing path**.

It refuses to return any PRECOMMIT signature unless **all** conditions hold:

1. The local signer identity, network, epoch, height, round, executed-candidate hash and old-roster root agree with the locally pinned WAN receipt and authenticated signed proposal. The complete candidate and the WAN roster must be identical.
2. The candidate's **proposer ML-DSA signature, scheduled signer, parent ancestry, signed transfer body and deterministic post-execution state root** independently verify using `VerifyPinnedExperimentalCandidateForPrevote`. The untrusted peer cannot provide its own parent/trust pins.
3. The inbound PREVOTE QC contains authentic canonical signatures from at least 3/4 independently trusted equal-power keys, and a separately enrolled sender produced a `PurposeWitness` bound to the exact QC, receiver challenge and live **inner** TLS1.3/X25519MLKEM768 exporter.
4. The *original* ML-DSA private signer already has a protected, locally reserved PREVOTE for the **same height, round and target** in its authoritative journal. No independently checked PREVOTE reservation means **no PRECOMMIT**, regardless of how mathematically valid the remote QC appears.
5. The existing `ExperimentalVerifiedCandidateJournal` performs provider-side CAS on the complete next state, rechecking its **independently held original parent, roster and ledger pins**, then the signer reloads and confirms the durable intent before signing. An already committed same-or-older round is explicitly refused to prevent duplicate PRECOMMIT issuance even with another valid copy of the QC.

Adversarial tests sign real FIPS204 fixture PREVOTEs and channel receipts, then reject: a valid 3/4 QC without previously protected local PREVOTE, only 2/4, forged/changed sender identity, exporter/nonce replay, missing/tampered receipt, changed old-roster/round/epoch/height/target, modified executed accounts/body, wrong proposer round, cancellation, duplicate same-round PRECOMMIT and concurrent repeat attempts. A successful test must advance the journal revision exactly once and produce a genuine cryptographically verified `PurposePrecommit` signature on the **executed** target.

```bash
cd v3/pq-go127
go test ./pqwire -run '^TestWAN' -count=1 -v
go test -race ./pqwire -run '^TestWAN' -count=2
```

## Limitations and next real-network gate

The fixtures generate four private keys within one CI job, and the protected provider is a **mutex mock**. Its journal has no remote antirollback custody, independently controlled signer operator, snapshot-resistant monotonic floor or trusted production genesis. The four signatures are cryptographically real, but not four independent physical validators.

**No physical provider-distinct 3/4 QC is exchanged by this PR. No new Fly app, network route, VM, Cloudflare Worker, Postmaster/CORTEX handler, secret, domain, production wallet or live ledger is changed.** The next WAN test must operate independently pre-enrolled source-pinned signers with real original-host network packets and provider-controlled monotonic commit intent; it must prove no-quorum refusal, crash/recovery and independently executed H1/H2 state. Neither this single-host lab nor a green GitHub workflow is itself Byzantine finality.

Only V3 may replace V2 in future public production. Mainnet remains NO-GO.
