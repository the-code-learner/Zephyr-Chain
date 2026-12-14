# V3 H0→H1→H2 off-path operator ML-DSA-65 pin enrollment (source-only)

**14 December 2026 · P0 #290 / #327 / #298 / #292 / #42 · MAINNET NO-GO**

## Motivation

Original independent GitHub VM signers already produce authenticated
H1 and H2 scheduled-proposer blocks, original-key FIPS 204 PREVOTE and
PRECOMMIT 3/4 QCs, H1 re-execution and same-key H2 continuity.
The prior opt-in GH↔Fly INNER TLS1.3/X25519MLKEM768 H1/H2 receiver
[PR #414](/the-code-learner/Zephyr-Chain/pull/414) properly requires
separately authenticated H0 checkpoint and H0/H1/H2 roots, but the
test-only `scope` could still be populated with six arbitrary pins
by a caller without an operator-authority signature. No production
shape may infer independent trust from the untrusted signed H1/H2 bundle.

This change supplies the missing **source-only cryptographically
authenticated off-path enrollment primitive**. It does NOT provision
a Fly Machine, activate the physical receiver or create a production
validator registry.

## Protocol

`signedOperatorTwoHeightPins` contains an immutable typed canonical
public `operatorTwoHeightPinValues` and an independent issuer's
ML-DSA-65 FIPS 204 witness on:

- Protocol identifier and domain-separated, canonical SHA-256 digest.
- Exact GitHub **source SHA, run ID and attempt**.
- Exact SHA-256 of the separately enrolled GH transport ML-DSA public key.
- The independently selected original H0 checkpoint: network ID,
  zero height/epoch, H0 hash and original four-key committee root.
- Independently selected H0 account-state root.
- Independently selected H1 block hash **and executed account-state root**.
- Independently selected H2 block hash **and executed account-state root**.

The signing domain, phase, height and round are fixed separately from
block consensus, so an ordinary H1/H2 PREVOTE, PRECOMMIT, peer WITNESS or
TLS response cannot masquerade as an operator enrollment. The wire is
signed using `pqwire.SignExperimental` with `PurposeWitness`,
source-scoped transport network, height 2, epoch/round zero and the
domain-separated digest. The signer sends only its **PUBLIC** key and
signature. It never sends any operator seed, GH validator seed or token.

`enrollOriginalTwoHeightOperatorPins` requires the receiver to supply
**the expected operator key fingerprint as a distinct, out-of-band
argument** from provider-authenticated immutable configuration; it
MUST NOT use the received packet's public-key fingerprint as its own
trusted authority. It checks full FIPS 204 verification, signed
source/run/attempt/GH requester identity, all six H0/H1/H2 pins,
nonzero roots, H2 empty-body continuity and independent operator key
separation from the GH transport requester. A verified packet atomically
populates a fresh source-run scope and sets a private
`OperatorPinEnrollmentVerified` admission flag.

The full remote `verifyOriginalExecutedTwoHeightBridgeProof` now
**refuses** unsigned H1/H2 scopes, absent/foreign operator fingerprint
or request-key self-authorization; the operator signing key must also
be distinct from each of the four original GitHub validator public
keys in the *actual* received H1 signed boot roster. The independent
`pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight` still verifies
the entire original executed H1 and H2 quorums and scheduled proposer.
The inner hybrid TLS signed transcript and Fly ML-DSA response binding
remain unchanged, including nonce, session exporter and all H1/H2 QCs.

## Test evidence and exact limits

The research test generates a separate ML-DSA operator key and pins its
fingerprint as **a distinct function input**, not as a peer-provided
claim. It tests a real signed enrollment; missing key, altered H0
committee root, H1 account root or H2 block hash, changed GH sender,
different source SHA/run/attempt, forged operator signature/public
key, missing H0 state, H2 discontinuity, repeated enrollment, unknown
protocol and GH sender self-authorization all fail. Existing local
real-TCP hybrid-TLS H1/H2 integration tests now **first perform this
signed enrollment** and refuse absent/forged issuer setup before any
Fly-signed success response. The full GitHub CI and dedicated
Go1.27 race tests cover both paths.

```sh
cd v3/pq-go127
go test -race -v -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyOffpathMLDSA' -timeout=5m
go test -race -v -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyExecutedH1H2' -timeout=5m
```

**Critical boundary:** the signer in these tests is an independent
**software test key**, not an independently governed production genesis
authority, immutable external key registry or hardware-controlled key.
This new primitive does not deliver a live enrollment file to Fly and
does not authenticate the fingerprint's *real-world provenance*; the
higher-level controller must obtain and pin that value under separate
policy before it can call this function. The deployed Fly
`-mode serve` CLI still **never enables** full H1/H2 acceptance, and
existing GitHub workflow dispatch cannot set the new flag. No Fly
Machine, Cloudflare Worker, CORTEX, shared Postmaster broker/secret,
DNS, production signer or V2 activation changes are made.

Actual four-host routed WAN consensus, real 2/4 network partition and
rejoin, globally exclusive post-crash monotonic remote signer CAS/HSM,
production PQ certificate issuance, independent genesis governance
and Byzantine-safe BFT timeouts/unlock/finality remain unproven P0
blockers. H2 has an empty signed body. **V3 is the only future
production protocol; mainnet NO-GO**.
