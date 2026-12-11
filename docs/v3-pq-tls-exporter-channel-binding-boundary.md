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

## Limits

**This is NOT quantum-safe public HTTPS server authentication.**
The disposable test TLS certificate is short-lived, self-signed and
CLASSICALLY authenticated using Ed25519. The public Cloudflare
workers.dev HTTPS leaf/issuing CA were observed to rely on classical
P-256; no provider-side WebPKI identity replacement is proven or
deployed. The code accepts an exporter argument supplied by its caller;
a real runtime must *enforce* that it was obtained locally from the
correct verified TLS connection and that the verifier owns valid
independently provisioned ML-DSA root/peer trust. Trusting pins
downloaded from an unauthenticated peer invalidates all claims.

The two attestations are not a persistent nonce-use-once journal:
an authenticated TLS connection alone does not ensure durable
replay protection, exclusive key custody, full peer membership,
BFT PREVOTE/PRECOMMIT safety, crash recovery or network operator
independence. The code is not connected to the public edge or
a WAN listener; no CORTEX, Cloudflare/Fly, DNS, production identities
or activation changes are made. #292/#284/#211/#290/#302 remain
OPEN. **MAINNET NO-GO.**
