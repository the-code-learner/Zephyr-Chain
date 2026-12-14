# V3 original GitHub validator H1→H2 public evidence: exact GH→Fly transport artifact

**14 December 2026 · P0 #327 / #290 / #298 / #42 · MAINNET NO-GO**

## The first real deployment prerequisite

The existing six independently scheduled GitHub-hosted Linux VMs have
original local FIPS204 ML-DSA-65 keys: four original VM validators retain
their own private keys across executed H1 and H2, a fifth VM checks source
synthetic genesis/execution/quorum, and a sixth independent VM recomputes
underquorum 2/4, full H1 signed wallet-transfer execution, H2 zero-body
state continuity and original signed 3/4 PREVOTE/PRECOMMIT QCs.

Previously that sixth VM published a **detailed source-lab report** rather
than the exact canonical public `pqwire.GHRunnerExecutedTwoHeightBundle`
expected by the separate opt-in GH↔Fly `OriginalExecutedTwoHeight`
TLS application packet. A future remote receiver cannot safely trust
a GH coordinator's "verified H2" Boolean or arbitrary JSON transformation.

The new `exec-h2-export-gh-fly` CLI is invoked **on the sixth real VM
after its own original signer H1/H2 verification**. It reads one
exact-run, exact-name, non-symlink source-lab report; strictly refuses
ambiguous/multidocument/oversized JSON, mismatched source SHA, run or
attempt and all positive claims of independent genesis, independent
operators, real physical WAN transport, BFT finality or mainnet. It
extracts the source-only original signed H1/H2 body and **independently
calls `pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight`**. It
re-executes H1 signed wallet state, checks four real original-key boot
claims, both proposer signatures and both phase QCs, reconstructs exact
same H1→H2 state/roster/parent and verifies all four original H2 phase
witnesses. It also checks the H1/H2 roots and hashes against the source
report, not as external trust. If any verification fails, **no public
success artifact** is written.

Only an exclusive 0600 public canonical `H1/H2/H2Prevotes/H2PrevoteQC/
H2Precommits/H2PrecommitQC/H2PolkaWitnesses` bundle of at most 512 KiB
is uploaded as part of the existing short-retention
`v3-original-four-GH-executed-H1-H2-same-key-public-proof`
GitHub Actions artifact. The GH-only original validator seeds, original
wallet transfer private key, operator authority private key, Fly
credential, and TLS requester private seed never enter the artifact.
A malicious H1/H2 source report cannot self-certify its own external
operator trust by adding a positive Boolean.

## How to reproduce

```sh
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-runner-evidence \
  -run '^TestExecutedLiveFourOriginalKeysReexecuteBeforeBlockPREVOTEAndConditionalPRECOMMIT$' \
  -timeout=5m
```

The test produces a source-only signed synthetic H1/H2 proof, uses the
exact CLI `exec-h2-export-gh-fly`, rereads the public packet, then
proves that forged original H1 proposer target, H2 original PRECOMMIT,
insufficient H2 2/4 signers, false independent genesis/physical WAN
claims, cross-run source SHA, false H1/H2 public hashes or H2 state
root all fail without creating the public artifact. The real GH workflow
exports the same public wire packet after all six independently
scheduled jobs have completed the required source-only checks.

## Trust boundary and next blocker

**This is NOT a deployed GH↔Fly H1→H2 transport test.** The separately
OIDC-authenticated controller/owner must approve and install a
source/run/attempt-scoped signed operator H0/H1/H2 enrollment on Fly
**BEFORE** its inner TLS listener is started. The receiver MUST
independently authenticate the operator fingerprint from its admin
control plane, never from this public artifact or a network peer; the
signed enrollment must also remain distinct from all four validator
keys. A GitHub-issued synthetic H0 root is NOT independently governed
genesis. The current Fly `-mode serve` and existing launch workflow
remain unchanged, and no Fly Machine, Cloudflare Worker, private shared
broker, token, DNS, production signer, CORTEX or V2 activation is
modified here.

The future production protocol is **V3 only**. Real two-provider
original-key routing, two-of-four network partition/rejoin, globally
monotonic post-crash signer custody, independently governed operators
and genesis, PQ public identity/WebPKI and genuine multi-round BFT
liveness/finality are still P0 blockers; **MAINNET NO-GO**.
