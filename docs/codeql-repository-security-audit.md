# Zephyr CodeQL security-extended scan: scope and limitations

**11 December 2026 | audit infrastructure only | MAINNET NO-GO**

A dedicated workflow `.github/workflows/codeql-security.yml` runs
GitHub's CodeQL **security-extended** queries on four explicit language
databases: Go, JavaScript/TypeScript (wallet/Citizen), Python
(automation, verification and compute labs), and GitHub Actions
(workflow supply chain). PR and main pushes trigger scans, as does a
weekly scheduled main scan.

## Both Go modules must be covered

A Go matrix job uses Go **1.27.4**, initializes CodeQL with a
**manual build** mode and performs two separately instrumented builds:

- `go build ./...` at the repository root, whose `go.mod` declares
  Go 1.26.6 (existing V1/V2 node/consensus and command tree).
- `(cd v3/pq-go127 && go build ./...)` for the *separate* Go1.27
  standard-library FIPS204 ML-DSA-65 source module.

This explicitly avoids silently omitting V3 from Go extraction
because it is a nested module. Verify the CodeQL per-language
analysis report and build log before claiming a successful scan.
The source module is still OFFLINE research only.

JavaScript/TypeScript, Python and GitHub Actions are interpreted and
use `build-mode: none`. Build or lint success of the wallet is
verified by **separate** CI, not by CodeQL alone. CodeQL uploads
analysis to GitHub code-scanning, which may require repository
configuration and the granted `security-events: write` token; if the
server rejects uploads, mark the scan **FAILED/NOT VERIFIED**,
do not hide the failure or claim to have enabled code scanning.

## Security promises we explicitly do not make

CodeQL is a static security query engine. A green run means the
chosen queries completed and the server accepted the results.
It does NOT prove absence of exploitable bugs, cryptographic strength,
Byzantine consensus safety, remotely nonrollbackable global signing
key custody, external trust/Genesis ceremony, PQ server identity/TLS,
or any mainnet-ready state. Review all surfaced alerts and their
suppression decisions manually; no bulk dismissal without remediation.

This workflow uses only GitHub public repository runners and has
**no** external provider credentials, Fly/Modal/Kaggle/Cloudflare
resource mutation, billing changes, DNS operations, secrets
publication or CORTEX dependencies.

The companion full-tree SHA-256 inventory and fail-closed classical
signature/launchguard regression lives in draft
[PR #300](https://github.com/the-code-learner/Zephyr-Chain/pull/300).
For release blockers see issues
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42),
[#284](https://github.com/the-code-learner/Zephyr-Chain/issues/284),
[#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#292](https://github.com/the-code-learner/Zephyr-Chain/issues/292)
and [#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298).

**NO-GO remains mandatory.**
