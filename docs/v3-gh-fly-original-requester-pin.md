# V3 GH↔Fly original requester-key admission pin (research only)

**13 December 2026 · P0 #327/#290 · MAINNET NO-GO**

## Security problem in the earlier positive two-provider proof

The original GH↔Fly nested TLS research run #49132307106 proved that the
original Fly Go process verified an authentic FIPS204 ML-DSA PREVOTE carried
over two independent hybrid TLS sessions. However, the Fly server accepted
**any mathematically valid ML-DSA key**, even though the GitHub run ID,
source SHA and attempt are public information. An unrelated TCP client
could generate its own ML-DSA key and a valid signed PREVOTE on a fresh
inner TLS exporter. The original GitHub job still would not accept that
third party's witness as its own receipt, but the publicly accessible
research server could wrongly answer the attacker's vote or terminate
before the genuine GitHub client. A valid signature alone is not
authenticated membership or origin.

## One-run fail-closed change

1. **Before Fly app or Machine creation**, the original protected-main
   GitHub Actions VM creates one exclusive 0600 local ML-DSA-65 private
   seed, which is **never** transmitted to Cloudflare, Fly, artifacts or
   git. Duplicate issuance fails instead of replacing that seed.
2. The SHA256 digest of **only the public ML-DSA key** is placed into a
   canonical URI subjectAltName of the same original-run ephemeral x509
   test certificate already sent to the isolated Fly controller by the
   existing signed GitHub OIDC control plane.
3. The actual Fly server must decode the unambiguous single canonical
   URI SAN and pin that expected original GitHub public-key digest
   **before opening the listener**. On every incoming signed PREVOTE it
   compares that pin with the message's ML-DSA public key and only then
   verifies the signature, exact network, height, round, source/run,
   nonce and **inner** TLS exporter. An unknown but perfectly valid
   signer no longer obtains a WITNESS.
4. The GitHub client reloads its own original 0600 seed and independently
   verifies it matches the previously provisioned certificate pin before
   initiating the remote TLS handshake. It does not generate an
   interchangeable signing key after Fly starts. All seed files and
   disposable cert material are deleted in the workflow's always step.
5. The public report gains
   `OriginalGHMLDSAKeyPinnedBeforeFlyStart:true` only after a genuine
   original-run nested hybrid TLS/PREVOTE/WITNESS exchange. The GitHub
   workflow requires the flag. Unit tests cover wrong but cryptographically
   valid peer keys, ambiguous/missing/changed SAN pin and duplicate
   original-run seed issuance.

This reuses the established **Cloudflare administration-only** model:
the broker forwards no block, vote or application TCP payload. Its
Fly scope, API allowlist, existing token and Postmaster/CORTEX resources
are not altered. No new Fly resource or payment is needed to test the
source change in CI. A further paid real two-host run still requires
protected-main manual authorisation and provider-backed cleanup.

## Unresolved release blockers

The certificate remains temporary **classical Ed25519 x509** provisioned
by GitHub through the broker, not public post-quantum WebPKI or an
independently trusted identity ceremony. The original key is an ephemeral
runner software key, not HSM-backed or globally antirollback. The
positive WAN exchange is one signed PREVOTE and independent WITNESS, NOT
three-of-four executed PREVOTE/PRECOMMIT QC, secure lock/round logic,
fault recovery, sovereign operators or mainnet finality. This research
admission pin is an **additional necessary control**, never an upgrade
of the mainnet release decision. Only V3 is the intended future
production protocol; mainnet remains NO-GO.
