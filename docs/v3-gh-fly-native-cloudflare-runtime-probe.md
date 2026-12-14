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
factory locally. For the one-off real runtime trial, a temporary
same-repository PR job sent the fixed-shape PUBLIC synthetic Go receipt
to the dedicated diagnostic Worker, with no tokens or provider credentials.
The exact temporary test and endpoint scope are preserved in the reviewed
historical probe commit linked below. The remote client and its CI
configuration were removed after the successful trial and Worker deletion
to eliminate persistent file-to-network data flow and any future accidental
transmission. The reusable pure verifier and bounded laboratory factory
remain available; a future isolated remote trial requires a separately
reviewed, explicitly scoped temporary client.

This tests native FIPS204 runtime interoperability, NOT live D1 CAS,
independent verifier/operator custody, physical H2 execution or WAN BFT.

## Recorded real Cloudflare runtime evidence — 14 December 2026

[PR #435](https://github.com/the-code-learner/Zephyr-Chain/pull/435),
reviewed probe source commit `43a6441b51ed3c5cf0f8bfab61fcae502ef8552f`,
[GitHub Actions run 49400534715](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49400534715/job/152048810745).

At 21:47:08 UTC, the original GH runner sent the public synthetic receipt
produced by the real Go 1.27 FIPS204 signer to the separate Cloudflare
runtime. The response verified the genuine ML-DSA-65 signature, rejected
the mutated signature AND signed receipt payload, confirmed 1952-byte
public key and 3309-byte signature sizes, and matched the exact request
SHA-256:

`f456dfb0c9a7b5b5632f8b505142d9d499bb65849f3004a86a2c042b7ffbdd12`

The log records `REMOTE_FIPS204_LAB_PASS` and **10/10 tests passed**.
The Worker had the same `2026-12-11` compatibility date as the
Zephyr controller, `webcrypto_modern_algorithms` enabled, **zero
bindings**, and an enforced 30-minute request expiry. Its only modules
were the exact pure verifier and laboratory factory from that commit,
plus an isolated entrypoint. Cloudflare API deletion succeeded; the
subsequent inventory confirmed the probe absent and the production
Zephyr controller still present. The one-off PR environment pointing to
that deleted Worker has been removed. The temporary network client was also removed after CodeQL identified
the file-to-network data flow. Mandatory local tests and the pure
laboratory factory remain reusable.

**Conclusion:** real Cloudflare ML-DSA-65 Web Crypto can verify the exact
Go signature/receipt contract. This closes the isolated native-runtime
compatibility question, not production admission: the live controller
flag/route and D1 remain unchanged. No real B OIDC or independent
operator/verifier custody, physical H1→H2, Fly API call or BFT finality
is asserted by this laboratory run. Mainnet NO-GO.
