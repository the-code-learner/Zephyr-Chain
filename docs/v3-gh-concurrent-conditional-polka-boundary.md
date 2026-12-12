# V3 real concurrent GitHub-hosted original-key PREVOTE → verified polka → PRECOMMIT

**12 December 2026 | P0 #327 / #290 | research-only, mainnet NO-GO**

This is an isolated source-only test of **real scheduling and message causality**
between original GitHub Actions VM jobs. It supersedes the earlier *static*
precomputed source-only PREVOTE/PRECOMMIT artifact experiment in strength,
but does **not** close the live Byzantine-consensus, independently authenticated
WAN transport or production key-custody requirements.

## What actually runs

1. **Four different GitHub-hosted Linux runner jobs** start concurrently.
   Each generates its own genuine disposable FIPS 204 ML-DSA-65 private key
   and signs a source SHA / workflow run ID / attempt / network / phase /
   height / round / target-bound `ZPQ3` PREVOTE and separately signed
   original Linux VM boot-ID receipt. Each job uploads only its
   **public receipt**, *while its own VM job remains running*.
2. Each runner temporarily retains its original ML-DSA **seed in a
   0600-exclusive local-only file under that runner's `RUNNER_TEMP`**.
   No private key appears in GitHub artifacts, other jobs, logs,
   Cloudflare, committed files, the final report or wallet. This is
   disposable software key storage — **not** a hardware-backed or
   remotely nonrollbackable global signing floor. The job deletes its
   local seed after signing.
3. **A fifth concurrently running GitHub VM** uses the GitHub Actions
   artifact API to wait for all four **published-before-job-finish**
   source-bound receipts. It independently verifies real ML-DSA PREVOTE,
   signed host witnesses, distinct original boot IDs and keys,
   reconstructs the full self-assembled committee and checks
   **2/4 cannot be promoted**. It builds a canonical genuine
   **3/4 `ZPC3` PREVOTE QC**, then uploads that polka and the four public
   receipts *while the original four signers are still active*.
4. Each original runner job polls the same run for that polka,
   downloads it, reconstructs the four distinct public identities,
   independently verifies every original signature and the 3/4
   canonical PREVOTE certificate against the exact run-scoped
   network/target/roster before releasing any PRECOMMIT evidence.
   It signs **both** its own conditional PRECOMMIT and a separate
   **ML-DSA PurposeWitness binding the SHA256 of the precise accepted
   PREVOTE QC**. A local exclusive reservation marker refuses duplicate
   PRECOMMIT requests without file-system tampering.
5. The original jobs publish only public PRECOMMIT and QC-witness
   evidence; **a sixth independent GitHub verifier VM** starts when all
   original jobs and the coordinator finish. It verifies all four
   PRECOMMIT keys match the four original host PREVOTE and signed-boot
   keys, all four QC digest witnesses are genuine and same-key, authentic
   three-of-four **PREVOTE and PRECOMMIT QCs** verify, and two-of-four
   cannot form either quorum.
6. Negative tests reject wrong source/run/attempt, mismatched host key,
   untrusted or duplicated roster, absent/reflected/corrupted polka,
   only 2/4 original real votes, modified target, missing or tampered
   witness and replayed/precommitted private-key files. All workflow
   public reports explicitly contain `mainnet_authorized: false`.

## What it does *not* prove

- The transport is the **GitHub artifact control plane** (Actions REST
  polling and upload/download), **not direct peer-to-peer or
  mutually ML-DSA exporter-authenticated TLS 1.3** between GitHub VMs.
- The roster and common static challenge are self-assembled by a single
  GitHub-controlled CI owner. No externally trust-pinned genesis,
  live scheduled-proposer round state, execution-verified block,
  independently committed account state, network partition healing or
  untrusted block execution occurs in these jobs.
- A signed QC digest witness proves a validator key signed the exact
  QC digest. It does not by itself prove a remotely attested execution
  of the verifier. That inference comes only from reproducible
  SHA-pinned CI source code and runner process behavior.
- All VMs belong to **one GitHub infrastructure operator**.
  Each disposable software seed can be rolled back if an attacker
  controls the host; the local exclusive marker is not a shared
  durable monotonic fence.
- Published artifacts are visible to maintainers and to CI readers:
  they contain **NO private seeds**, bearer tokens, authenticated wallet
  credentials or production signing material.
- This is not a live consensus daemon, decentralized WAN devnet,
  public quantum-safe HTTPS/WebPKI, independent validators operated
  by different organizations, or mainnet GO. The only intended future
  production protocol is **V3**; V2 remains devnet-only.

## How to verify

[GitHub Actions workflow](../.github/workflows/v3-gh-concurrent-conditional-polka.yml)
is opt-in through the exact source changes, public PRs, pushes to
`main`, and manual dispatch. The first real workflow must complete
successfully (all **six** jobs, matrix 4+1+1) on an exact commit; merely
building the Go unit tests is not enough to claim separate runners
observed a live polka.

```bash
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-runner-evidence -timeout=5m
```

The test helper is intentionally separate from production code. **Release:
MAINNET NO-GO.** No Fly.io costs, new Cloudflare Worker/D1, CORTEX,
DNS, separate production wallet, mainnet validator or V2 activation
are involved.
