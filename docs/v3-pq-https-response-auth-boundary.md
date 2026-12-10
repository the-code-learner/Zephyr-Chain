# Zephyr V3 — post-quantum application response proof over HTTPS

**P0 / SOURCE-ONLY / MAINNET NO-GO.** Scope: Zephyr V3 HTTP responses;
does not modify Cloudflare, Fly.io, CORTEX, DNS, edge certificates, keys or
production networks. Parent gates: [#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
and the [V3 runtime #290](https://github.com/the-code-learner/Zephyr-Chain/issues/290).

## Why TLS 1.3 and X25519MLKEM768 do not solve P-256 certificate risk

The [2 December 2026 NSA/ONCD/CISA statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
calls for accelerated migration while saying the disclosed mathematical
advances do **not** presently constitute an immediate widespread threat.
The [5 December OpenAI/Anthropic statement](https://openai.com/index/joint-statement-recent-advances-cryptography/)
does not identify a usable practical P-256 exploit and says NIST PQ standards
are not implicated. Neither claim licenses classical signing in Zephyr V3.

The independently recorded Zephyr Worker
`zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev` still had an
ECDSA P-256 **leaf AND WE1 issuing intermediate CA** in the verified
[10 Dec live TLS handshake](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48572852552).
TLS 1.3 and hybrid `X25519MLKEM768` were negotiated, but **post-quantum
server authentication was not established**. The pre-existing strict
`internal/security/pqtls` policy rightly rejects these public certificates.
Google intends to stop trusting ECDSA P-256 **CA** keys on 15 March 2027;
this browser policy is about CA keys, whereas Zephyr's own conservative V3
policy additionally rejects P-256 leaf keys.

[Cloudflare's Dec 2026 status matrix](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/)
states that visitor-to-edge key agreement supports X25519MLKEM768, while
post-quantum certificate signatures on that segment are **planned**.
[Cloudflare origin guidance](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/)
supports ML-DSA via Authenticated Origin Pulls and Custom Origin Trust Store
only on the separate edge-to-origin segment; it explicitly warns that
verifiers accepting classical CAs leave a downgrade path. Cloudflare's
origin support **must not be misreported as public browser TLS PQ identity**.
Do not rotate managed `workers.dev` certificates by modifying Worker code.

Read-only Cloudflare account inventory on 2026-12-10 showed the dedicated
Zephyr Worker present, but no available zones or custom Worker domains:
there is currently **no Zephyr-specific customer-controlled hostname
and certificate chain to rotate in this account**. Operator/provider
certificate remediation remains an external release blocker.

## Application-layer proof — what the new source actually implements

Isolated Go 1.27 `v3/pq-go127/pqwire/https_response.go` adds a new
**purpose-specific** `PurposeHTTPSResponse` (ML-DSA-65 FIPS 204) that
cannot substitute for consensus votes, witnesses or roster transitions.

1. An independently configured client pins the expected **raw 1952-byte
   ML-DSA-65 server public key** out-of-band from an authenticated deployment
   / genesis / operator ceremony. The endpoint must not supply its own
   authorization key. The key must not live unprotected in a Worker.
2. The client calls `NewExperimentalHTTPSChallenge` to obtain a 32-byte
   `crypto/rand` nonce, binding exact lower-case DNS name, canonical
   GET route (no encoded paths or query strings), network ID, epoch, height.
3. An **independent authorized signing service** signs a body digest
   incorporating a context/version domain, exact hostname, route, fresh
   challenge, network, epoch, height, status 200, complete response size
   and SHA-256 body digest. The response is bounded at 1 MiB. The ML-DSA
   signing key is not generated or deployed by this patch.
4. The client checks its own exact challenge, the complete received bytes,
   the expected trusted key and the ML-DSA verification. Changing the body,
   signer, DNS authority, route, signed context, height, epoch or nonce,
   replaying against a fresh challenge or substituting an authentic witness
   / validator signature all fail closed.

The protocol is restricted to *one complete application GET/200 response*.
It does not cover arbitrary HTTP verbs, headers, redirects, HTTP caching,
request integrity, live operator custody or TLS key establishment. The
request nonce must be fresh and retained client-side until verification;
the signer must not expose an unauthenticated arbitrary-body signing oracle.
Signed HTTP evidence must be verified before trusting or processing the body.

**Crucial limit:** An ML-DSA response proof can provide **additional
application-payload authenticity/integrity against response forgery**, once
both trusted keys and signer are actually deployed. It does NOT repair a
classically signed public TLS certificate, encrypt traffic, stop a live
relay/availability attack, prevent an attacker from seeing secrets,
or make a non-validated ledger state root final. A live TLS and peer
identity deployment, signed serving path, and independent production
end-to-end PQ authentication are separately required; the current artifact
is strictly source-only with REAL signed test fixtures.

## Required next deployment work and no-go gates

- Confirm exact operator-owned Zephyr DNS zone/custom hostname, CA issuance
  path, certificate rotation and independent live TLS 1.3 + hybrid handshake
  audit. Check **every** certificate CA/public key on **every** verified
  chain; no P-256 leaf or CA under strict V3 policy.
- Obtain provider-supported quantum-resistant public edge authentication,
  or publish and independently review an explicit application-level signing
  architecture with key custody, browser/mobile validation and strict
  end-to-end TLS policy. Do **not** represent P-384/RSA CA substitution
  as post-quantum authentication: it only addresses P-256-specific policy
  and compatibility, not the longer-term public-key quantum risk.
- Implement secure signed-response serving, deterministic request/challenge
  transport, rate limiting, HTTP no-store/nonredirect controls and remotely
  fenced ML-DSA private-key custody; integrate an independently provisioned
  client key pin into actual V3 clients. No CORTEX/shared Cloudflare mutation.
- Distinctly prove browser-to-edge, edge-to-origin, witness/operator,
  libp2p/QUIC and wallet signature paths. Cloudflare internal network is
  a separate responsibility. Old V2 Ed25519/P-256 objects remain lab-only.
- Maintain accurate policy profiles: **Zephyr's ML-DSA-65 and
  X25519MLKEM768 are not an NSA CNSA 2.0 compliant suite**; the NSA-oriented
  [CNSA 2.0 TLS draft](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-07)
  specifies **ML-DSA-87** and **ML-KEM-1024** (as well as other constraints).
  An applicable CNSA/NSS deployment would require a separately audited,
  supported algorithm profile, never a falsely branded compliance label.
- Independently prove QC-finalized execution-backed historical validator
  ancestry and mainnet release assurance under [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290);
  a signed HTTPS response does not imply ledger consensus.

Tests generate real ML-DSA-65 keys and verify binary round trips,
non-reusable challenge nonces, wrong pinned keys, host/route/epoch/height
mutations, body modification/size limits, forbidden statuses, classical
HTTP redirect acceptance, cross-context signature substitution and bounded
fuzz on the canonical response digest. GitHub V3 PQ CI on Go 1.27.4 is the
source acceptance gate. **MAINNET NO-GO** remains non-negotiable.
