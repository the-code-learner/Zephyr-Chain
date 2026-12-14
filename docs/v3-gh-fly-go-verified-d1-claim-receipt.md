# Zephyr V3 — real Go FIPS 204 verification to D1 claim receipt (source-only)

**14 December 2026 | P0 #298 #327 #290 #42 | MAINNET NO-GO**

## Purpose

The future GH source-run A → GH deployment-run B Fly controller must
atomically claim the externally approved, signed B permit **only after**
cryptographically authenticating the complete original H1/H2 consensus
execution under independently governed operator pins and matching B OIDC.

The source-only Go1.27 function
`verifyProviderH2AndBuildD1ClaimReceipt` in
`v3/pq-go127/cmd/zephyr-v3-gh-fly-direct/operator_h2_verified_d1_receipt.go`
performs the **actual FIPS204 verification** through the existing
`parseProviderTwoScopeH2Admission` before constructing a 14-field
`h2ProviderD1ClaimReceipt`. It includes:

- original A SHA/run/attempt and independently pinned requester key,
- intended distinct B SHA/run/attempt and independently pinned requester key,
- independent operator ML-DSA-65 public key fingerprint,
- SHA-256 of exactly the authenticated source operator enrollment,
  canonically verified original six-VM H1/H2 packet and signed B permit,
- strict signed B validity start/end.

The verifier rejects any untrusted original H1/H2 wallet transfer,
invalid four-original-validator boot identities, malformed or
underquorum PREVOTE/PRECOMMIT QCs, H2 state rollback, forged or stale
operator signature, changed requester, foreign deployment run or expiry.
The output contains no operator seed, GH validator seed, JWT or Fly token.

The JSON field names deliberately match the source-only
`ci/cloudflare/zephyr-v3-h2-oidc-claim-source.mjs` adapter, which
separately verifies GitHub-issued B OIDC and will eventually use the
isolated Zephyr-only D1 immutable one-use permit claim schema.
Full Go tests with **real synthetic ML-DSA-65 signing** validate
the exact 14 receipt fields and JSON names, plus adversarial refusals.

## Security boundary

**A cryptographically valid Go-generated JSON receipt is NOT itself a
cryptographically authenticated cross-process attestation.** Copying
it via an untrusted public request could permit forgeries.
No untrusted HTTP caller, CI workflow artifact, or loose
`verified:true` may become a verifier authority.

This PR deliberately adds **no Go CLI, network listener, verified-service
channel, production trust anchor, Fly Machine, Cloudflare Worker route,
D1 migration, secret or billing.** A real independent provider-side Go
verifier must securely deliver this verified result to the administrative
JWT-verifying worker (for example via a narrowly authenticated private
service with separately governed credentials), and B's exact OIDC
run/attempt/requester must remain pinned. D1 must atomically consume
each B permit once before any paid resource write. Privileged DB
rollback, independent custody, WAN BFT faults and PQ production WebPKI
remain P0.

```bash
cd v3/pq-go127
GOTOOLCHAIN=local go test -race -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyTwoScope' -timeout=5m
```

All cryptographic tests use laboratory-owned ephemeral keys, not a
real independent genesis operator. MAINNET **NO-GO**.


## 14 December 2026 — real Go1.27 FIPS204 → JavaScript D1 CAS contract test

Previous tests validated the Go verified receipt and the JavaScript
D1 adapter **separately**, with a synthetic hardcoded JavaScript
receipt. The additional cross-runtime CI step in
`.github/workflows/v3-gh-fly-direct.yml` now performs both in order:

1. On the *same* original GitHub Actions runner, the real Go1.27
   `TestV3GHFlyTwoScopeIndependentOperatorOriginalH1H2SourceAndLaterDeployment`
   generates ephemeral ML-DSA-65 operator, source, and distinct
   deployment-requester keys. It authenticates all original H1/H2
   signed execution, offline operator H0/H1/H2 enrollment and signed B
   permit using the **actual Go FIPS 204 verifier**.
2. **Only after success**, the test writes an exact 14-field public
   D1 claim receipt to a previously absent, fixed-name
   `RUNNER_TEMP/zephyr-v3-h2-go-verified-public-receipt.json`
   using mode `0600` and exclusive creation, only when run by
   this repository in GitHub Actions with an explicit fixture flag.
   No seed, JWT, Fly token, private operator key or original signed
   bundle is written.
3. The next Node test
   `ci/cloudflare/zephyr-v3-h2-go-receipt-interop.test.mjs`
   checks the exact **real Go-produced** canonical JSON field names
   and values, uses a separately signed synthetic GitHub **RS256
   deployment B OIDC JWT** and the existing actual JWT/JWKS
   authentication routine, and exercises the D1 claim adapter,
   binding all fifteen SQL fields and enforcing one-use concurrent
   acknowledgement. Attack tests reject foreign B OIDC run/attempt,
   changed requester fingerprint, expired permit and client time.
   The fixture is always removed at end of the job.

**Critical additional pin:** the JavaScript admission constructor
now requires a nonzero, canonical
`independentlyPinnedDeploymentRequesterSHA256` that must differ
from both the source A requester and operator authority. The FIPS 204
receipt's B requester hash MUST equal this value. This pin must be
enrolled by the trusted provider independently of the public
permit, packet and HTTP request; B's valid OIDC proves the GH run
but **does not authenticate its ephemeral ML-DSA transport key**.
The independent Go verifier callback receives the B pin as a trusted
configuration parameter. Tests prove that an attacker supplying a
different valid public B fingerprint cannot make the D1 insert occur.

**Scope and remaining mainnet NO-GO:** This proves **cross-language
wire/schema compatibility** with a genuinely verified Go FIPS204
record, not an authenticated Go→Cloudflare production channel.
The test obtains the pinned A/B hashes from its *own laboratory
fixture* and uses a mock injection at the JavaScript boundary.
That is appropriate for CI interoperability but MUST NOT be copied
into a live controller as operator trust. There is still no deployed
Go verifier service, deployed H2 D1 table/route, authenticated
independent operator enrollment, physical H2 execution on Fly, or
mainnet approval. No Fly credential is needed in GitHub and no
Cloudflare Worker carries the peer-to-peer consensus data plane.
