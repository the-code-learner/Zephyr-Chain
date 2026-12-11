# Experimental V3 TLS 1.3 hybrid key exchange (NOT mainnet)

**11 December 2026 | Source-only Go 1.27 laboratory | MAINNET NO-GO**

Research-only Go `pqwire.NewExperimentalV3HybridTLSClientConfig`
sets TLS 1.3 as both minimum and maximum, explicitly allows ONLY
`tls.X25519MLKEM768` (the standardized X25519 + ML-KEM-768
hybrid key exchange, RFC 10024), pins a nonempty independent x509
trust pool and exact server DNS hostname, and requires a distinct
Zephyr research ALPN. There is NO P-256, SecP256r1MLKEM768 or
classical X25519-only key agreement fallback in its allowed groups.

Unlike merely asserting a desired `tls.Config`, the policy's
`VerifyConnection` uses the negotiated Go 1.27
`tls.ConnectionState.CurveID`, TLS version, ALPN and ordinary verified
X.509 chain. Resume sessions are rejected. A separate post-handshake
helper exports 32 bytes of per-channel TLS exporter keying material
only if the exact TLS 1.3 hybrid group and ALPN were negotiated.

CI runs **a REAL localhost TLS handshake** with genuine hybrid key
exchange and confirms both ends derive identical exporter bytes.
Negative tests reject classical-only servers and synthetic or actual
downgrade configurations. The source is built/vetted/race-tested under
the mandatory existing branch-protected Go 1.27 CI job.

## What this does NOT prove

**The test TLS server signs its short-lived x509 certificate using
Ed25519: this is CLASSICAL authentication and exists ONLY in
`*_test.go`.** The code does not claim that ML-KEM key exchange alone
secures TLS certificate authentication. The public Cloudflare edge
leaf/issuing CA were observed to rely on classical P-256; #292
remains OPEN, and the repository does not control that public CA.
An attacker with the ability to forge trusted classical certificate
signatures could still impersonate an endpoint even though the
session uses a PQ/hybrid key exchange.

The TLS exporter has not yet been included in a separate
domain-separated ML-DSA signed peer challenge, and there is no
production approval for authenticated transport. A normal X.509
verified chain in this experiment is **not** an independent PQ
trust anchor. No public socket is used or authorized, no TLS
configuration is deployed, no Cloudflare/Fly/DNS/CORTEX changes.
The separate V3 direct peer-auth tests use **plaintext loopback**
HTTP and cannot be considered TLS-secure because of this module.
A full remote nonrollbackable operator custody and correctly
implemented BFT consensus protocol are also missing (#211/#290/#298).

See the Go 1.27 `crypto/tls` documentation for
`Config.CurvePreferences` and `ConnectionState.CurveID`,
and IETF RFC 10024 for X25519MLKEM768.
**V3 is the only future production protocol; mainnet NO-GO.**
