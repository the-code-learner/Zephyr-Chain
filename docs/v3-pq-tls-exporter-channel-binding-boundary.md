# Source-only V3 ML-DSA-65 channel attestations over hybrid TLS exporter

**11 December 2026 — research-only, NOT a deployed TLS/P2P service.**
The eventual production protocol is V3 only, with one-way V2 retirement
still gated by #302 and all mainnet release P0 controls OPEN.

This Go1.27 V3-only `pqwire` adapter composes already reviewed
canonical signed `ZPH3/ZPA3` peer requests/answers (#306) with
strict TLS1.3 `X25519MLKEM768` hybrid key exchange (#313):

1. A separate caller must independently verify the exact
   network/epoch/active roster root and expected responder ML-DSA key.
   The original request contains a fresh 256-bit requester nonce and
   the authenticated answer contains a separate responder nonce.
2. On their actual same TLS connection, the requester and responder
   independently obtain the **32-byte TLS keying material exporter**
   after checking exact negotiated `CurveID=X25519MLKEM768`, ALPN,
   TLS1.3 and expected independently trusted x509 chain.
3. Both separately create ML-DSA-65 signatures of an explicit,
   domain-separated SHA-256 digest that includes the **full signed
   canonical request, full signed canonical answer, separate role,
   and LOCAL TLS exporter**, with independent ML-DSA requester and
   responder signing contexts. Only the signatures travel; the
   TLS exporter secret is NOT transmitted.
4. The verifier checks the original exact request/answer ML-DSA
   provenance against its own trusted roster pins, compares BOTH
   channel attestation signatures with its own local exporter and
   refuses wrong peer, changed network/roster, reflected role,
   forged response, empty exporter or an exporter from a DIFFERENT
   TLS session.

An additional Go1.27 race test creates a **real localhost TLS1.3
hybrid X25519MLKEM768 connection**, compares the independently
derived exporter from both TLS endpoints, signs the exact ZPH3/ZPA3
transcript with two genuine ML-DSA65 private keys and verifies the
two role-separated attestations. It rejects a deliberately changed
exporter, simulating a MITM relay to a different TLS session.

## Real TLS-protected cross-process signed identity (independent OS key ownership)

The additional `TestV3PeerChannelLiveTwoPIDTLS13HybridMLDSAAndCrossConnectionRelayRefusal`
launches a **genuine separate Linux OS child PID** with a distinct
ephemeral ML-DSA-65 private key held only in that PID; the parent test
owns a separately generated ML-DSA-65 requester key. The only test
bootstrap material crossing the inherited local process pipe is the
child's PUBLIC ML-DSA key, its self-signed classical TEST TLS
certificate and an IPv4 loopback endpoint. No ML-DSA private key or TLS
exporter is sent through the pipe or network.

The parent and child establish an actual TLS1.3
`X25519MLKEM768` connection, verify the expected hybrid key exchange
and research ALPN and independently compute their **own** TLS
exporters. Dedicated source-level client/server wrappers take the
actual `*tls.Conn` rather than a peer-supplied exporter, check the
completed locally negotiated TLS1.3 hybrid session and derive the
exporter internally. Client-role signing and verification also require
a verified classical test x509 chain and expected DNS identity; server
role verification authenticates the remote requester via pinned ML-DSA
proofs, not an assumed client x509 certificate. Over that live encrypted connection the child validates
the parent-signed canonical `ZPH3` request, atomically reserves its
digest before signing `ZPA3`, and signs a responder-only FIPS204
attestation over the full transcript and the CHILD'S TLS exporter.
The parent consumes its exact issued challenge, verifies the responder
and channel attestation against its independently obtained TLS
exporter, signs the requester role and sends that signature back.
The child verifies BOTH signatures against its own exporter before
acknowledging the mutual peer identity.

A **second real TLS1.3 connection** is then established. Both the
parent and the child must reject replay of the FIRST connection's
otherwise valid signed transcript and dual attestation, using the
freshly negotiated second connection TLS exporter. Neither test
success nor the challenge cache is a durable remote anti-rollback
guarantee. This experiment runs only on localhost on ONE GitHub VM.

A separate **real TLS1.3 negative handshake** uses a correctly
validated classical X.509 test certificate but negotiates pure
`X25519`, not `X25519MLKEM768`. The client-side live-`*tls.Conn`
adapter MUST refuse both ML-DSA signing and dual-proof verification:
successfully validating a classical certificate cannot waive the
actual post-quantum key-agreement group.

The mandatory branch-protected `CI` runs this separate-PID
test twice with the Go1.27 race detector, in addition to the full
Go1.27 V3 test suite. This closes a source-level gap between
"in-memory post-handshake proof" and real child-to-parent socket
interoperability. It is not a deployed secure WAN transport,
independently authenticated genesis ceremony, physical operator
decentralization or production WebPKI PQ identity. **NO-GO.**

## Limits

**This is NOT quantum-safe public HTTPS server authentication.**
The disposable test TLS certificate is short-lived, self-signed and
CLASSICALLY authenticated using Ed25519. The public Cloudflare
workers.dev HTTPS leaf/issuing CA were observed to rely on classical
P-256; no provider-side WebPKI identity replacement is proven or
deployed. The lower-level pure cryptographic source helper still accepts
exporter bytes for unit testing, but the new role-specific TLS adapter
requires a real local completed `*tls.Conn` and derives the exporter
itself. A future runtime MUST guarantee all ZPH3/ZPA3 wire frames and
both attestations travel on THAT connection, and MUST independently
provision trusted genesis and ML-DSA roster pins. The classical test
x509 chain is not a PQ WebPKI replacement. Trusting pins
downloaded from an unauthenticated peer invalidates all claims.

The two attestations are not a persistent nonce-use-once journal:
an authenticated TLS connection alone does not ensure durable
replay protection, exclusive key custody, full peer membership,
BFT PREVOTE/PRECOMMIT safety, crash recovery or network operator
independence. The code is not connected to the public edge or
a WAN listener; no CORTEX, Cloudflare/Fly, DNS, production identities
or activation changes are made. #292/#284/#211/#290/#302 remain
OPEN. **MAINNET NO-GO.**
