# ZPH3 / ZPA3: V3 FIPS204 peer identity boundary (source-only)

**11 December 2026 | strictly V3-only | NO mainnet authorization**

Zephyr's single-future-protocol replacement [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302)
requires peer identities that do not depend on V2 P-256 or Ed25519.
This patch provides source-only **application-layer cryptographic
mutual identity evidence** using NIST FIPS 204 ML-DSA-65
(`crypto/mldsa` in the nested Go 1.27 module).

## Protocol

`ExperimentalPeerRequest` is a bounded, canonical fixed-width
`ZPH3` request. It signs exact **network**, **epoch**,
**externally pinned active-roster root**, full requester ML-DSA
public key, full *specifically intended* responder ML-DSA public
key and a **fresh 256-bit CSPRNG nonce** with the
`zephyr/v3/peer-auth/request/1` signature context.

`ExperimentalPeerAnswer` is a `ZPA3` response. Before signing,
the respondent verifies the request's genuine FIPS204 signature,
committee membership and *independently expected responder key*
and pinned network/epoch/roster root. It signs the **entire
signed request** plus an independently CSPRNG-generated response
nonce with DIFFERENT
`zephyr/v3/peer-auth/answer/1` context. This prevents
reflection and signatures from consensus PREVOTE, PRECOMMIT,
wallet/witness or generic votes becoming peer-identity proofs.

The caller then verifies BOTH ML-DSA-65 identities and exact
byte-for-byte match to its **own outstanding request**,
including its fresh nonce, signature and independently expected
responder identity and active-roster pin. A valid answer to
some **other** fresh request is refused, even if signed by the
correct responder.

`ExperimentalPeerRequestSize` and
`ExperimentalPeerAnswerSize` strictly bound both fixed-width
binary formats. Parsers refuse wrong magic/version, short/extra
bytes, invalid key lengths, zero nonces, duplicate identities,
classical-size signatures and malformed public keys.
Canonical parse→marshal is guaranteed. Full verification
with pinned roster and real signature checks is mandatory
after parsing, before any networking decision.

## Additional bounded, race-safe in-process nonce consumption

`NewExperimentalPeerSessionCache` is an optional **lab-only**
request issuer and single-use answer verifier. It creates a signed
random requester challenge locally, retains a **deep copy** of the
exact signed bytes under a mutex (at most **32** outstanding challenges,
TTL **up to two minutes**) and removes the expected signed challenge
**atomically BEFORE performing response cryptographic verification**.
Exactly **one** of multiple concurrent replayed responses can pass;
a forged or wrong-roster answer consumes the challenge too, forcing
an entirely fresh re-challenge. Expired challenges are rejected and
pruned when new challenges are issued. The plaintext process heap is
NOT a trusted permanent journal. A process restart, restored VM
snapshot or malicious operator can reset the whole cache. Production
must replace this with a globally nonrollbackable operator-identity
session floor, authenticated TLS channel binding and correct incident
handling. This improves local replay tests but does NOT satisfy #211.

## Responder-side reservation-before-sign (source only)

A separate optional adapter, `SignExperimentalPeerAnswerReserved`, now
cryptographically verifies the complete signed requester challenge against
an independently expected network/epoch/roster and responder key BEFORE
using `ExperimentalPeerResponderReservation` to atomically reserve a
SHA-256 digest of the *entire* signed request under a dedicated replay domain.
A denied, duplicated or failing reservation never signs a response. An
uncertain signer result burns the reservation; it is never reverted.

The accompanying **bounded test-only RAM journal** holds at most 64
signed-request digests, never evicts a previous request while its PID lives,
and refuses new requests when full. This deliberately avoids any unsafe
time-based eviction: the ZPH3 request format contains no authenticated
expiry timestamp, so an attacker could otherwise replay a once-valid
signature after a TTL expires. Concurrency tests prove exactly one
response for 20 parallel attempts using the same real ML-DSA request.
Forged or wrong-roster requests cannot poison the reservation store.

**This is not a production anti-replay service**. A process restart, VM
snapshot/rollback, alternate replica or signer without exclusive fenced
key custody can resurrect spent requests. The reservation interface does
not supply such custody or an authenticated TLS channel. Real remote,
globally nonrollbackable one-time storage and session channel binding
remain P0 #211/#292; mainnet NO-GO.

## Integration test coverage

Go 1.27.4 tests create four real, separate FIPS204 signing keys,
construct an independently pinned **weighted committee root**,
sign mutually bound handshake requests and responses with two
different keys, then exercise canonical binary wire and
cryptographic verification.

Hostile tests include wrong trusted network/epoch/roster,
altered power, a different valid roster member impersonating
the expected respondent, entirely outsider ML-DSA keys, request
and answer nonce substitution, old answer replay on a
different outstanding challenge, reflected signatures,
genuine PREVOTE signature misuse, swapped public keys,
changed commitments, truncation/trailing bytes and forged but
well-sized ML-DSA signatures.

## Non-negotiable remaining work

**Not yet a network handshake.** This change is the
cryptographically authenticated *evidence format and verifier*.
It does NOT connect to the disposable four-process network
lab in [#305](https://github.com/the-code-learner/Zephyr-Chain/pull/305)
in this PR. No live peer attestations, telemetry or CI V3
multi-provider proof is claimed.

**Not all-hop PQ-authenticated TLS.** The protocol does not
encrypt traffic, authenticate HTTPS leaf/issuer certificates,
bind an authenticated TLS exporter or prevent transparent live
relay/forwarding attacks. P-256 certificate leaf/CA migration
and origin/tunnel trust review are still P0
[#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292).
Do not use this signed payload as a substitute for real TLS,
key exchange, encryption or secure channel binding.

**No durable replay defence.** A verifier MUST keep track of
fresh outstanding nonce issuance, use-once acceptance,
expiration and a globally monotonic remote storage floor
before using identity evidence for a real validator
session. The helper is deliberately stateless; replay
against the SAME outstanding nonce is not excluded.
Crash-safe antirollback, HSM custody and BFT finality
remain P0 [#211](https://github.com/the-code-learner/Zephyr-Chain/issues/211)
and [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290).

**No independently provisioned trust roots.** The expected
roster root/key MUST be authenticated from independently
approved genesis/QC ancestry, not copied from the object
being verified. This helper does not establish genesis
distribution, rotation/revocation, 3 separate real
operators or nonrollbackable release attestation
[#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298).

No V2 fallback, no CORTEX, Cloudflare/Fly, production
deployment, DNS, minting or real funds. Mainnet **NO-GO**.
