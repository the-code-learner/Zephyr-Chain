# First **real V3 multi-process TCP phase quorum** laboratory

**11 December 2026 | separate OS processes, one GitHub host | MAINNET NO-GO**

For Zephyr's explicit single-active-protocol replacement [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302),
this patch creates the first standalone **V3 FIPS204 ML-DSA-65**
network signer executable, not an extension of V2 and not a
second production blockchain. Runtime:
`v3/pq-go127/cmd/zephyr-v3-lab-signer`.

Unlike earlier offline V3 quorum fixtures, the integration test
launches **four separate OS processes**, each creating and retaining
its own distinct ephemeral ML-DSA private key **in that process only**.
They accept authenticated-by-signature V3 phase requests over actual
`127.0.0.1` TCP/HTTP sockets, not in-process mocks. The coordinator
uses four discovered public keys to calculate one canonical committee,
generates a **research-only 3/4-authority threshold genesis** and
independently recomputes the signed H0 account and roster roots.
Each child accepts the complete exact committee only once, then
enforces local conservative PREVOTE/PRECOMMIT lock intents under a
mutex, verifying a genuine phase-specific old-roster PREVOTE quorum
**before** producing its PRECOMMIT signature.

The integration script kills the **fourth process** after
configuration. The remaining three independent OS PIDs produce
real signed H1 PREVOTE and PRECOMMIT messages through TCP; the
coordinator builds genuine canonical 3/4 `ZPC3` QCs, validates
real signed threshold genesis H0 and uses the existing
`VerifyPinnedExperimentalPhaseOnlyExecutedChain` to check the
exact executed H1 state. The independently supplied expected tip
and state root must match the signed evidence; a nil-block body has
an explicit nonzero committed empty-transfers root.

Adversarial controls ensure that **2/4 cannot certify a phase**,
an unconfigured signer cannot vote, a P-256 sized validator identity
cannot configure the network, an early PRECOMMIT without genuine
matching PREVOTE QC is refused, same-height different-target
PREVOTEs are refused even at later rounds after precommit,
PREVOTE-as-PRECOMMIT is rejected, a forged tip/state pin is rejected,
and public/non-loopback listening is refused.

### Execution

From `v3/pq-go127`, after Go1.27.4 setup:

```bash
go build ./cmd/zephyr-v3-lab-signer
go test -race -count=2 ./cmd/zephyr-v3-lab-signer -run '^TestV3' -timeout=6m
```

Running the executable **only** accepts
`-ephemeral-loopback-only`; it creates one validator key in its own
process, listens on an ephemeral localhost port, and prints a
public-only JSON identity/port line. It has no production mode,
mainnet/cutover flag, file-persisted private key, mint/faucet,
V2 signatures, general-purpose public listener or TLS listener.

### Exact unresolved trust/safety gaps

**This is NOT a real independent-provider devnet**. The four PIDs
all run on one GitHub VM in test; the coordinator collects identities
from untrusted bootstrap and constructs its own council of ephemeral
software keys. There is NO authenticated genesis/pin distribution
or production key custody, antirollback signer floor, HSM, mutually
authenticated transport, PQ TLS server leaf or certificate chain.
The HTTP loopback transport is explicitly unencrypted and MUST
never be deployed on a WAN or via a port-forward to a public listener.

This lab shows cryptographically signed **network-transmitted two-phase
QCs under an intentionally conservative local lock**, not a full
distributed BFT algorithm. It does NOT implement a correct proposal/
leader/timeout protocol, nil votes, safe unlocking, dynamic roster
reconfiguration on live peers, persistent replay protection,
network partitions or recovery after a restarted validator reuses
a key. A restart changes identity, so old funds cannot be safely
controlled here. 3/4 software test keys do not prove independent
ownership or quorums across external providers.

For real mainnet we still need independently operated >=3 hosts,
V3-aware authenticated transport/identity and full TLS policy
[#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292),
a rigorously reviewed BFT runtime
[#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
globally nonrollbackable remote pre-sign storage
[#211](https://github.com/the-code-learner/Zephyr-Chain/issues/211),
independent threshold genesis ceremony
[#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298)
and safe exclusive V2→V3 activation
[#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302).

**Public mainnet: NO-GO.** No CORTEX, Cloudflare/Fly, DNS,
provider credential or real-asset changes in this patch.
