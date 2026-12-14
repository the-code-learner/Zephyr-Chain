# Zephyr V3 — fail-closed provider-side H1→H2 server entry (research only)

**14 December 2026 · P0 #327 / #290 / #298 / #292 / #42 · MAINNET NO-GO**

## Current fail-closed status (14 December 2026)

**This document preserves the earlier source-run-only H2 laboratory
design; it is no longer an executable H2 CLI deployment recipe.**
After introducing independent signed run A → run B permits, the old
`-mode=serve-executed-h2` CLI is **intentionally denied before any
TLS listener**, even when the previous source-only H0/H1/H2 operator
enrollment and experiment flag are valid. A separate signed deployment
B authorization plus provider OIDC and atomic single-use permit CAS
must be enforced, and the runtime must separate A's consensus network
from B's transport identity. The internal `runServerWithOperatorEnrollment`
test helper remains research-only. The Cloudflare controller/broker still
launch only `-mode=serve` and do not enable H2.

The provider's new `parseProviderTwoScopeH2Admission` checks the public
source envelope, full original signed H1/H2 packet and separate B
ML-DSA permit cryptographically under separately pinned identities.
**It does not perform CAS or launch a Machine**; no production GO
is implied. See
[v3-gh-fly-distinct-source-deployment-operator-permit.md](v3-gh-fly-distinct-source-deployment-operator-permit.md).

## The exact gap

The opt-in inner TLS receiver already verifies four original GH runner
ML-DSA-65 identities, source-only original signed H1 wallet execution,
H2 empty-body continuity, both genuine 3/4 phase QCs, H2 witnesses
and the actual inner TLS1.3/X25519MLKEM768 channel exporter. It
requires a separately pinned ML-DSA operator signature over the
H0/H1/H2 state/hash commitments, as implemented in PR #415.

The existing Fly Machine command, `-mode=serve`, **intentionally
does not enable** executed H1/H2 reception. The missing step was a
separate Go entry that verifies provider-admin H0/H1/H2 enrollment
**before** creating any public TLS listener, without silently
changing the existing command or trusting the source report.

## Historical research-only source-run implementation (now CLI-disabled)

`-mode=serve-executed-h2` requires all original exact-run Fly lab
variables plus the following separately supplied private
administrator configuration:

- `ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY=1` — an explicit research-only
  startup flag, never defaulted by the existing Fly broker.
- `ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256` — an independently governed,
  already trusted lowercase SHA-256 digest of the *operator's FIPS204
  public key*. Must come from a separately authenticated provider
  trust configuration, **not** from an untrusted signed H1/H2 packet,
  GitHub public artifact or the public key in the enrollment itself.
- `ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64` — strict standard-base64
  canonical JSON public `signedOperatorTwoHeightPins` containing the
  operator's ML-DSA-65 signature, public key and H0/H1/H2 commitments.

The provider Go code parses the exact, bounded <=16KiB signed
attestation, rejects duplicate or unknown keys (even nested JSON),
invalid UTF8, noncanonical base64 and extra documents, source/run/
attempt mismatch, GH requester mismatch, tampered original roster,
bad original H0 genesis/state or H1/H2 hash/state and wrong signature.
First the independently OIDC-provisioned GH requester digest is
extracted from the **source-enrolled research-only TLS X.509 cert URI**.
Then the operator fingerprint is checked against the trusted out-of-
band input and the actual ML-DSA-65 operator signature is verified
over domain-separated source SHA/run/attempt, requester digest and
all six H0/H1/H2 pins. Only then is a fresh H2-enabled receiver
scope atomically created. This happens **before `net.Listen`**. The
subsequent GH original H1/H2 public packet is separately replayed
and re-executed by the existing independently pinned verifier;
a remote GitHub sender cannot substitute its own authority.

The historical `-mode=serve` remains unchanged and refuses
administrator H2 variables rather than interpreting them or falling
back silently. The new mode cannot be reached through the current
`ci/cloudflare/zephyr-v3-fly-controller.mjs`,
`zephyr-v3-shared-fly-broker.mjs` or
`.github/workflows/v3-gh-fly-direct.yml` launch: their pinned Fly
Machine still runs **exactly `-mode=serve`**, not H2.

## Tests

```sh
cd v3/pq-go127
go test -race -v -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyProvider' -timeout=5m
go test -race -v -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyExecutedH1H2' -timeout=5m
```

All existing real local TCP inner TLS H1/H2 tests now exercise the same
strict provider-admin decoder before the listener starts. Negative
regressions cover unpinned/uppercase/foreign authority digest,
duplicate/unknown JSON keys, malformed or oversized base64, source
replay, forged run/attempt/requester, absent experiment flag, legacy
serve H2 refusal and no valid preenrolled certificate. The entire
package race suite and Go sourceguard continue to apply.

## Still unimplemented by this change

This is **a private Go provider-side entry**, not an authorized
Cloudflare/Fly deployment, an operator key generated by a governed
independent authority, an HSM-backed signer, a physical multi-host
quorum or public production proof. The actual separately governed
operator trust key fingerprint **has not been provisioned** to the
Fly controller or broker, and the new mode is NOT a valid entry
point for production until a separate reviewed provider-authenticated
trust distribution policy exists. Copying an operator fingerprint
from the received enrollment into the expected provider config
would defeat the purpose of the check.

The sixth GH VM public H1/H2 export from PR #416 is a source-lab
synthetic-genesis prerequisite, not self-authenticating Fly trust.
No direct GH↔Fly executed-H2 physical trial is claimed here.
Cloudflare administration-only, GitHub artifact relay for validators,
H2 empty-body and classical research-only outer WebPKI remain. There
is no independent 4-host routed BFT finality, 2/4 physical WAN
partition/rejoin, persistent remote monotonic custody or mainnet GO.
No Fly Machine, Cloudflare Worker, private shared broker/CORTEX,
DNS, Postmaster secret, production signer or V2 production change.
**V3 alone is the future production protocol; MAINNET NO-GO.**
