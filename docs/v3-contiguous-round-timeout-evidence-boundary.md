# V3 contiguous ML-DSA-65 timeout-QC sequence — source-only security boundary

**12 December 2026 · P0 #290 / #327 · Mainnet NO-GO**

`pqwire.VerifyPinnedExperimentalRoundTimeoutSequence` checks a **bounded
consecutive sequence** of real FIPS 204 ML-DSA-65 `ZTC3` round timeout
certificates. For example, the claimed conservative advance from round 2 to
round 5 requires genuine independently verified >2/3 weighted timeout QCs
for rounds **2, 3 and 4**, in that order. A valid QC for round 4 alone
does not authorize omission of rounds 2 and 3. Round-specific signatures
bind the exact same independently authenticated parent checkpoint, parent
account-state root, network, epoch, height and active roster root.

The verifier rejects missing, duplicated, reordered, replayed and forged
round evidence; wrong parent/state or voting-power pins; missing threshold,
phase substitution and classical-length signatures. Before expensive
cryptography it caps a single proof at **16 rounds** and **4,096 total
individual ML-DSA signatures**. It refuses arithmetic overflow and empty
or backward transitions. Each individual certificate is reverified using
the already existing `VerifyPinnedExperimentalRoundTimeoutCertificate`.

The input parent checkpoint, state root, roster and initial round MUST come
from an external independent authenticated trust/fencing authority. Copying
them from a peer's claimed certificate is not verification. This helper
returns only success/failure; it neither runs nor enables a BFT state
machine and it does NOT change any signing lock. A timeout quorum is not
proof that time actually elapsed, that a proposer was authorized, or that
the next round is safe to finalize.

**Explicitly unproven:** live PREVOTE→PRECOMMIT across WAN peers; authenticated
hybrid X25519MLKEM768 transport with mutual exporter-bound ML-DSA;
Byzantine safe locked/unlocked rounds; persistent remote nonrollbackable
signer custody; genuine inter-operator failures/recovery; independently
pinned production genesis; public PQ HTTPS server identity; or an externally
audited mainnet. No network, Fly.io, Cloudflare Worker, DNS, production
validator or V2 runtime is activated by this change.

Reproduction after checkout of the exact PR commit, using Go 1.27.4:

```sh
cd v3/pq-go127
go test -race -count=2 ./pqwire -run 'TestV3RoundTimeoutSequence' -timeout=4m
```

This is a non-waivable source-only **round-change evidence precondition**,
not a closed P0 release gate. Zephyr retains **one future production
protocol: V3 replacing V2**. Mainnet is **NO-GO**.
