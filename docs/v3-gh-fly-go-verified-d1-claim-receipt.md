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
