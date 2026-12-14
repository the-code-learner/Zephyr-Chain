# Zephyr V3 — offline Go FIPS204 attestation, native Worker ML-DSA-65 verification

**14 December 2026 | P0 #298 #327 #290 #292 #42 | MAINNET NO-GO**

## Architecture

Cloudflare documents native ML-DSA-65 Web Crypto import/verify support behind the
`webcrypto_modern_algorithms` compatibility flag (announced October 1, 2026):
https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/
and https://developers.cloudflare.com/workers/runtime-apis/web-crypto/.

Rather than deploy an always-on Go verifier or trust a JSON boolean from GitHub,
a separately administered **offline Go verifier** can reexecute the full original
H1/H2 proof and sign an authenticated, short-lived receipt. Its ML-DSA-65 key is
distinct from the operator, A/B requester and original validator keys. The
verifier's SHA-256 public-key fingerprint must be enrolled out of band in the
controller. Independent custody is still an external governance prerequisite.

The new source-only Go CLI `-mode=offline-verifier-attest-h2` requires the exact
independently reviewed A/B configuration used by the existing offline operator
signer, signed source enrollment, complete original H1/H2 packet, signed B
permit, independently pinned verifier fingerprint and preexisting private seed.
It compares the signed permit against the reviewed record, runs the existing real
Go FIPS204 admission verifier, rejects verifier-key aliases to original validators,
and only then loads the verifier key. It refuses to run with CI/GITHUB_ACTIONS
set, never generates keys, never opens a network connection, never signs arbitrary
receipt JSON, and exports only a signed public attestation in a new 0600 file.

Use a separately administered local host, private 0700 directory and five
distinct 0600 files. The reviewed JSON follows
[v3-gh-fly-offline-independent-deployment-operator-signing.md](v3-gh-fly-offline-independent-deployment-operator-signing.md).
The verifier must authenticate source, B requester, operator, reviewed code and
its own key provenance independently rather than trusting a GitHub artifact.

```bash
cd /path/to/verified/Zephyr-Chain/v3/pq-go127
go run ./cmd/zephyr-v3-gh-fly-direct \
  -mode=offline-verifier-attest-h2 \
  -sha=REVIEWED_SHA -run=DEPLOYMENT_B_RUN -attempt=DEPLOYMENT_B_ATTEMPT \
  -approval-file=/private/verifier/deployment-approved.json \
  -source-enrollment-file=/private/verifier/source-operator-approved.json \
  -polka-file=/private/verifier/original-public-h1-h2-bundle.json \
  -permit-file=/private/verifier/public-B-run-ml-dsa-signed-permit.json \
  -verifier-key-file=/private/verifier/verifier.seed \
  -verifier-sha256=INDEPENDENTLY_PINNED_VERIFIER_KEY_SHA256 \
  -out=/private/verifier/public-attestation.json
```

## Wire contract and refusal

The public envelope contains protocol, issuedUnix, the exact 14 receipt fields,
canonical base64 raw verifier public key (1952 bytes) and signature (3309 bytes).
The pure ML-DSA-65 signature with empty context covers a fixed-order JSON array:
domain protocol, issuedUnix, verifier fingerprint, and every receipt field in
the order implemented by `h2GoAttestationMessage`. The string values are ASCII
hex/decimal and times are integer Unix seconds. No key or receipt is self-pinned.

The isolated `createResearchOnlyH2AttestedClaimGate` uses actual Web Crypto
ML-DSA-65 importKey(raw-public) and verify; **no external caller-supplied
verification callback** is accepted by this factory. Its provider-owned pin must
be nonzero and distinct from operator and A/B requester pins. The signed
attestation is verified against the actual signed GitHub B JWT, before the
existing one-shot D1 adapter can attempt an insert. Initial attestation age is
limited to 210 seconds (90s total admission budget gives maximum 300s at final
CAS), with 30 seconds of early skew. The actual JWT/permit validity, identity
checks and one-use CAS remain mandatory. Unsupported Web Crypto fails closed.

The same GitHub CI job creates a signed PUBLIC attestation with an ephemeral
lab-only Go ML-DSA-65 key after real FIPS204 verification, and checks it with
native Node 24 Web Crypto (not a fake signature or Go-result callback). Tests
reject altered digests, timestamps, signature, key, wrong B JWT, unsigned
receipts and eight-way duplicate claims; the 0600 fixtures are cleaned up.
Both the plain-receipt schema interoperability test and actual SQLite CAS tests
remain. CI-only synthetic keys do not establish external custody.

## Remaining blockers

This is **source-only**: no compatibility flag change, Worker deployment,
H2 endpoint, D1 migration, Fly launch or credential change. A successful Node
test verifies native Web Crypto interoperability, not the live deployed
Cloudflare runtime. The real provider must configure independent trust pins and
validate the actual runtime capability before any route is enabled. No permanent
Go service or new Fly credential in GitHub is necessary. Cloudflare remains
administrative only; actual V3 peer data plane and wallet consensus are separate.
Independent operator/verifier custody, real B-run enrollment, durable external
antirollback, separate A/B runtime scopes and executed WAN BFT remain required.

## Follow-up — isolated real Cloudflare runtime verified (#435)

The native Go→Cloudflare Web Crypto laboratory signature test now passed on a
real zero-binding, temporary Worker (10/10 tests, signature and payload
mutations rejected). See [recorded run and exact request hash](v3-gh-fly-native-cloudflare-runtime-probe.md).
The probe was deleted and the production Worker remains unchanged. This
supersedes only the unresolved *runtime compatibility* question above; all
independent custody, B identity, D1, real WAN and mainnet gates remain open.
