# Zephyr V3 — pinned WAN PREVOTE polka and inner-TLS receipt (SOURCE-ONLY)

**13 December 2026 | P0 #327/#290 | MAINNET NO-GO**

## Source-only acceptance rule after the first real GH↔Fly data exchange

The actual original [GitHub↔Fly run #49132307106](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49132307106)
demonstrated two physical provider hosts exchanging a single ML-DSA-65
PREVOTE and independent signed WITNESS over the Fly shared IPv4 outer
TLS and the **separate original-PID end-to-end TLS1.3/X25519MLKEM768**
inner channel. The [#392 signer admission hardening](../v3/pq-go127/cmd/zephyr-v3-gh-fly-direct/peer_pin.go)
enrolled the original GH signing key before Fly started.

These results DO NOT prove a two-phase BFT commit, candidate execution
or a QC from independently custodied validators. A WAN relay must not
convert a peer-provided collection of signatures into PRECOMMIT
authorization merely because each signature is mathematically valid.

New [source-only adapter](../v3/pq-go127/pqwire/wan_prevote_polka.go)
`ExperimentalWANFourSignerPin`,
`ExperimentalWANPrevoteReceiptTarget` and
`VerifyPinnedExperimentalWANPrevoteReceipt` provide a **necessary
verification-only** gate before integrating authenticated polkas with
the actual original-host transport.

A bounded remote polka is accepted only when:

- **Exactly four externally pre-authorized distinct ML-DSA-65
  validator public keys** have equal voting power 1; the old
  independently pinned network+epoch roster root exactly matches the
  canonical key/power commitment. No self-reported committee, dynamic
  root copied from the packet, V2 ECDSA or ad hoc 2/4 weighted power.
- At least **three genuine original signer PREVOTE signatures** are
  canonical, indexed, unique and correctly bound to **the pinned
  network, epoch, executed-candidate target, height, round and
  roster root**. PRECOMMIT, generic Vote and unrelated purpose
  signatures cannot substitute for PREVOTE. No precommit is signed
  by this adapter.
- The transport sender is itself a trusted member of that same roster,
  with a **separately independently enrolled expected ML-DSA public
  key**. A mathematically correct WITNESS from another member or a
  freshly invented key is not enough.
- The original sender's signed `PurposeWitness` commits to the
  **entire canonical QC wire**, exactly one local challenge, exact
  **INNER** TLS exporter (not the Fly Proxy outer exporter), network,
  epoch, height, round, target, root and pinned public key. Swapping
  a four-signature QC for a three-signature one invalidates the signed
  receipt even if both QCs verify individually.
- Oversize, malformed or trailing-byte inputs are rejected before
  expensive signature work. No peer can force an unbounded-size QC
  verification. This source-only adapter checks cryptographic and
  channel-binding evidence only, not a durable one-use replay ledger.

## Reproducible tests

```bash
cd v3/pq-go127
go test ./pqwire -run '^TestWAN' -count=1 -v
go test -race ./pqwire -run '^TestWAN' -count=2
go test -race ./cmd/zephyr-v3-gh-fly-direct -run '^TestV3WANPolka' -count=2
```

A separate [original inner-TLS channel test](../v3/pq-go127/cmd/zephyr-v3-gh-fly-direct/wan_polka_tls_test.go)
additionally opens a real local TCP socket with the same strict original
TLS1.3/X25519MLKEM768 channel configuration used by the GitHub↔Fly
research peer. The receiving side issues a **fresh challenge** after
handshake; the other side sends the complete 3/4 FIPS204 QC and a
separate sender-signed receipt tied to that exact negotiated **inner**
exporter. The receiving side independently verifies the roster and
pinned sender. Negative sessions carry valid signatures from the
wrong sender, a different TLS exporter, a replayed challenge or
only two PREVOTEs. All are refused. Both test processes remain
**inside one CI runner**; this does not create four physical hosts or
a new actual Fly interaction.

All positive tests sign genuine ML-DSA-65 votes with four distinct
temporary software keys. Negative tests reject two-of-four PREVOTEs,
PRECOMMIT-as-PREVOTE, forged/changed signatures and framing, a second
valid ML-DSA key masquerading as the original sender, alternate inner
TLS export/nonce, changed target/round/height/epoch/network/roster,
untrusted voting powers and malformed certificate sizes.

## Release boundary

This adapter is **not deployed as a Fly Machine listener, not a new
GitHub↔Fly network test, and not a production consensus path**.
The test roster and candidate target are local fixtures, not a real
independently signed genesis or independently executed block; the
adapter does not accept a peer-provided roster as authoritative.

The next WAN step is to have independently running, **original-key**
GH/Fly signers produce authentic votes, establish externally
authenticated committee roots and executed candidate pins on each
signer, then transmit the verified QC on the already proven original
hybrid-TLS link. PRECOMMIT must be signed only through
`ExperimentalVerifiedCandidateSigner` with an **externally fenced,
nonrollbackable, protected** journal and safe lock/round rules.
There must be no coordinator-created fake validator votes, synthetic
finality, protocol V2 fallback, or advertised mainnet GO. Separate
operator domains, trusted PQ public TLS identity, independent HSM
custody, safe Byzantine partition recovery and mainnet release
sign-offs remain outstanding.

**No new Fly Machine, payment, Worker, CORTEX, token, domain, wallet or
other provider resource is created by these source-only tests.**
