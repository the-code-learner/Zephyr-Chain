# Four hybrid-TLS local V3 signers: atomic ML-DSA timeout catch-up

**12 December 2026 | P0 #290 / #327 | research-only, mainnet NO-GO**

This source-only regression upgrades the existing **four actual operating-system
process** experiment (one GitHub machine) with a deliberately conservative
catch-up path for a validator that missed several round-change certificates.
All four PIDs generate and hold independent ephemeral FIPS 204 ML-DSA-65
voting keys. The test controller must establish a fresh mutual application
ML-DSA identity challenge, both exporter-bound role attestations and strict
TLS 1.3 `X25519MLKEM768` before each RPC. The disposable x509 certificates
remain **classical test certificates**, not publicly deployed PQ WebPKI.

### Test sequence

1. Provision the same exact local parent checkpoint, account-state root and
   power-weighted four-validator roster in all four independent PIDs. The
   original validation keys are never sent back to the controller.
2. Three PIDs sign genuine `PurposeRoundTimeout` evidence in each of
   rounds **0, 1 and 2**. A real separate 3/4 `ZTC3` certificate is built
   for every round; 2/4 cannot qualify. Each active signer advances one
   round on its *own* authenticated certificate.
3. The fourth original PID stays at round **0** and never signs a future
   round. Its new `/verified/enter-round-batch` test-only endpoint accepts
   exactly the ordered three QCs, re-verifies all FIPS204 signatures against
   its **own configured** parent/state/roster and advances the local round
   from **0 to 3 atomically**.
4. Adversarial requests with a missing middle QC, duplicate/reordered or
   altered signed timeout, only 2/4 signers, old/future round floor or an
   empty/wrong-sized batch are rejected. The fourth process's round stays 0
   and its signing-journal revision stays 1 on every refusal. An identical
   batch replay after success is also rejected.
5. The recovered original process then authenticates on **fresh TLS
   sessions**, PREVOTEs a real scheduled-proposer ML-DSA block whose ordered
   user-signed transfer is executed, independently receives a 3/4 PREVOTE
   QC, and PRECOMMITs only after verifying that QC. The 3/4 block
   PREVOTE/PRECOMMIT certificates and executed checkpoint replay verify.

### Security boundaries

- This verifies a fully received **contiguous signed timeout lineage**; it
  does not measure genuine elapsed timeout, include a real pacemaker or
  prove safe unlock of any existing validator lock. The conservative lock
  algorithm cannot unlock an already precommitted different block.
- The round high-water counter and the signing-key software custody are
  **volatile, one-host test state**. A host/process restart can lose the
  counter; external nonrollbackable global signing floors and original-key
  recovery remain unimplemented.
- A central lab controller owns every configuration and parent pin. It is
  NOT independently distributed genesis, authenticated WAN peer membership,
  independent signer administration, or Byzantine operator fault recovery.
- Cloudflare, Fly.io, CORTEX, DNS, production validators, wallet and
  mainnet are not deployed or changed by this PR. V2 remains devnet-only;
  the only future production protocol is **V3**.
- A successful Go race test proves only this local behavior. It cannot
  close any of #290, #327, #298, #284, #292, #302 or mainnet #42.

Reproduce on the exact PR commit with Go 1.27.4:

```sh
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-lab-signer \
  -run '^TestV3HybridFourPIDBatchTimeoutCatchupAndExecutedVote$' \
  -timeout=5m
```

**Release decision remains MAINNET NO-GO.**
