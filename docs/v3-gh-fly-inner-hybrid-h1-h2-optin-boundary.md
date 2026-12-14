# Zephyr V3 — opt-in original four-GH-key executed H1→H2 over INNER hybrid TLS

**14 December 2026 — P0 #290 / #327 / #298 / #292 / #42 — MAINNET NO-GO**

## Motivation

The six separate GitHub runner jobs already produced a source-lab signed
H1 wallet-transfer block and H2 same-key empty-body continuity, with four
original ML-DSA-65 identities, original scheduled proposers, real
PREVOTE/PRECOMMIT QCs and independently verified underquorum 2/4. The
standalone `pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight` replays
the exact H0→H1→H2 public evidence when **six trust commitments** are
independently authenticated. Previously the GH↔Fly inner-hybrid TLS
research receiver supported at most an executed H1 packet and could not
authenticate the entire two-height bundle as a single signed channel
transcript.

This change adds an **opt-in research-only** H1→H2 packet to the
`zephyr-v3-gh-fly-direct` Go receiver and to its source-only sender
helper. A new `OriginalExecutedTwoHeight` transport field is mutually
exclusive with historical PREVOTE-only, nonexecuted conditional PRECOMMIT,
and executed-H1-only packets. The remote Go TLS receiver insists on
`RequireGHRunnerPolka && RequireExecutedProof && RequireExecutedH2`,
a pinned GitHub sender ML-DSA public-key digest, and the complete
separately provisioned H0 checkpoint/H0 state root/H1 hash/H1 state
root/H2 hash/H2 state root. Missing pin or a **forced downgrade to H1**
fails before signing the remote response.

The remote Go receiver independently re-executes the original signed H1
wallet transfer and verifies same original four-boot-signed keys, signed
proposers at both heights, complete H1/H2 quorum certificates, original
H2 PREVOTEs/PRECOMMITs and polka witnesses. The entire canonical H1+H2
public packet is bound with a domain-specific SHA-256 digest to an
original GH sender ML-DSA signature, a per-connection nonce and the
actual **inner TLS 1.3/X25519MLKEM768 exporter**; the independently
generated original Fly signer returns a source-scoped ML-DSA witness
over that exact transcript. Both sides explicitly compare H1/H2
block hashes, state roots and four QC digests. The source-only
`readOriginalExecutedTwoHeightFile` rejects oversized public
evidence, symlinks, duplicate/unknown JSON keys, trailing documents,
UTF-8 ambiguity and all missing external trust pins.

## Reproducible tests

```sh
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-gh-fly-direct -run '^TestV3GHFlyExecutedH1H2' -timeout=5m
go test -race -count=2 ./cmd/zephyr-v3-runner-evidence -timeout=6m
```

The hybrid-TLS test opens a REAL local TCP socket and independently
negotiates TLS 1.3 with hybrid **X25519MLKEM768**. Four distinct real
FIPS-204 original software keys generate signed H1 and H2 phase
packets. The test verifies successful two-height authentication and
remote ML-DSA witness, and rejects wrong trust pins, forged wallet,
wrong proposer, replaced signer, underquorum 2/4 QC, reflected
PRECOMMIT/PREVOTE, changed ancestry/roster, fake H2 transfer,
bad witnesses, wrong exporter, wrong GH transport key, source
packet downgrade, mixed proofs and production advertisement.

## Explicit nonclaims

**The deployment/production-shaped Fly `-mode serve` CLI and
existing GitHub workflow remain unchanged and do NOT enable
`RequireExecutedH2`, do not download/source external pins from GH
artifacts and do not allocate a new Fly app.** The socket integration
test is a local end-to-end *TLS protocol test*, NOT physical GH↔Fly
H1→H2 transport evidence, network partition, independent operators,
HSM-backed global nonrollbackable custody or production BFT finality.
GitHub Actions source-lab pins remain synthetic. H2 has no transfer
body, so it is not evidence of mint, two paid transfers or TPS.
The lab x509 cert is classical and is NOT post-quantum WebPKI.

A future, separately reviewed **explicitly authorized** physical
GH↔Fly trial must provision real independently authenticated immutable
trust anchors for all six pins and a controlled source+run-specific
H1→H2 packet, retain the original independent GH keys on their
own runner VMs, re-verify the remote signed report and remove the
owned Fly Machine/app with independently confirmed provider HTTP 404.
Cloudflare remains administration-only, never peer data transport.
No V2 production activation or shared CORTEX/Postmaster changes.
The only future production chain is V3, still **MAINNET NO-GO**.
