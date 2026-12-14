# Zephyr V3 — isolated real Cloudflare FIPS204 capability probe

**14 December 2026 | P0 #327 #298 | research only; MAINNET NO-GO**

The Go-signed receipt verification function is isolated in
`ci/cloudflare/zephyr-v3-h2-attestation-verifier.mjs`: it imports no
controller, broker, network or database code. The administrative attested
gate reuses it with independently configured pins and authenticated B OIDC.

The temporary capability module
`ci/cloudflare/zephyr-v3-h2-native-runtime-probe.mjs` exposes a factory,
not an operational Worker entry point. An isolated disposable Worker may
import only those two modules, enable `webcrypto_modern_algorithms`, and
instantiate the factory with a fixed absolute expiration. No bindings,
credentials, D1, operator private keys, Fly operation, signing or external
network access are needed. It has a bounded 16 KiB POST body and accepts
only the synthetic test A/B scopes (SHA a×40, runs 12345/67890, attempt 1,
the fixed lab receipt timestamp). It checks the actual Go ML-DSA-65
signature and rejects signature and signed-payload mutations. The response
binds the request hash and never grants launch or mainnet authorization.

For the laboratory vector ONLY, the test derives public key fingerprints
from the synthetic fixture. This is intentionally not independent custody
or production enrollment. Never install this diagnostic factory in the
operational controller, never use self-derived pins for real authorization.

The existing Go→Node interoperability test also tests the diagnostic
factory locally. Its optional `ZEPHYR_V3_H2_RUNTIME_PROBE_URL` variable
enables a genuine remote test from an authorized GH runner; the URL must
be the exact isolated Zephyr diagnostic hostname pattern on the designated
workers.dev subdomain. No tokens or provider credentials are needed.
The diagnostic Worker is to be deleted immediately after evidence is
recorded. An absent/unsupported remote runtime is not proof of success.
No permanent remote probe dependency is introduced into mandatory main CI.

This tests native FIPS204 runtime interoperability, NOT live D1 CAS,
independent verifier/operator custody, physical H2 execution or WAN BFT.
