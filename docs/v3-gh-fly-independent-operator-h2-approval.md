# Zephyr V3 — independently operated H0/H1/H2 signing ceremony (research-only)

**14 December 2026 | P0 #298 / #327 / #290 | no mainnet GO.**

The real GitHub source-run six-VM H1→H2 laboratory packet already carries
four original ML-DSA-65 signers, separate H1/H2 PREVOTE/PRECOMMIT QCs,
one H1 signed wallet transfer and an empty H2 body. A Fly verifier
**must not import the packet's H0/H1/H2 hashes as its own trusted pins**.
The GitHub evidence and CI-created accounts are NOT an independently
governed public genesis or production signing custody.

This adds a narrow, **OFFLINE ONLY**, auditable approval mechanism for
a genuinely separate human-operated authority. No Cloudflare Worker,
Fly VM, domain, GitHub workflow, secret or D1 table is changed by
running it. The operator private key is never passed in a GitHub
artifact, request, environment variable or Fly machine payload.

## Human approval inputs

The independent operator must obtain and separately cross-check the
following **public values**, from verifiable independent records,
before approving anything:

- The exact protected source SHA, original GitHub Actions run ID and
  attempt; the original GH requester **transport public key fingerprint**
  from an authenticated channel **other than the received packet**.
- H0 block hash, H0 roster commitment and H0 state root from a
  **separately governed approved checkpoint** (not simply a GH job).
  For this experiment the consensus network is derived from the exact
  original GH source SHA/run/attempt, distinct from GH↔Fly TLS transport.
  A synthetic GH H0 remains synthetic even after someone signs it.
- Recomputed H1 block/state roots after verifying the **full signed
  wallet transfer** against the approved H0/accounts, both original
  PREVOTE/PRECOMMIT >2/3 quorums, and the same original four signers.
- Recomputed H2 block and state roots, confirming the separate H2
  proposal and full ML-DSA QCs. This strictly source-only experiment
  requires zero H2 transfers, so H2 state root **equals** H1 state root.

Prepare a JSON file in a **0700 operator-owned directory**, with 0600
permissions; fields are **exactly** the PascalCase names below.
Every hash is a 64-digit lowercase hexadecimal string; the template
below uses human-readable placeholders and cannot be signed unchanged.

```json
{
  "Protocol": "zephyr/v3/gh-fly/offline-operator-reviewed-H0-H1-H2/1",
  "SourceSHA": "PASTE_EXACT_40_DIGIT_GIT_SHA",
  "RunID": "PASTE_EXACT_ORIGINAL_RUN_ID",
  "Attempt": "1",
  "GHRequesterSHA256": "PASTE_64_HEX_PUBLIC_TRANSPORT_REQUESTER_PIN",
  "H0BlockHash": "PASTE_64_HEX_APPROVED_H0_BLOCK",
  "H0RosterRoot": "PASTE_64_HEX_APPROVED_H0_ROSTER",
  "H0StateRoot": "PASTE_64_HEX_APPROVED_H0_STATE",
  "H1BlockHash": "PASTE_64_HEX_REEXECUTED_H1",
  "H1StateRoot": "PASTE_64_HEX_REEXECUTED_H1_STATE",
  "H2BlockHash": "PASTE_64_HEX_REEXECUTED_H2",
  "H2StateRoot": "PASTE_64_HEX_REEXECUTED_H2_STATE_IDENTICAL_TO_H1_STATE"
}
```

The signer derives the **consensus** H0 network from the exact
source-run domain rather than accepting caller-selected network bytes.
Height=0 and epoch=0 are fixed. It rejects zero roots, H1=H2 hashes,
H2 state changes, case/hex variants, extra or duplicated JSON fields,
cross-run approvals and an operator key identical to the requester.
The signer does not itself verify that the human really established
governance or independent checkpoint ownership.

**Mandatory second input:** the complete publicly signed six-original-GH-VM
`original-gh-fly-executed-h1-h2-public-bundle.json` must be copied into
the **same 0700 operator-owned directory** as a **0600 regular file**.
The filename may not be a symlink, another approval/key input or the
output. Its H0/H1/H2 values are **UNTRUSTED EVIDENCE** and must never be
promoted to independent trust pins. The operator must first establish
the expected H0/H1/H2 values independently as specified above.

**Before opening the operator's private key**, the Go 1.27 CLI now
strictly parses the source packet (bounded to 512 KiB with no duplicate
JSON properties, extra fields or trailing documents), verifies the
original H1 signed transfer and four original ML-DSA-65 boots, proposer
and PREVOTE/PRECOMMIT QCs, H2 zero-body ancestry and state continuity,
and checks every resulting digest **against the separately reviewed
values**. A genuine packet for a foreign source-run, a signed vote
tamper or a real cryptographic QC for unapproved H0/H1/H2 is rejected
**without signing anything**. The second verification uses the exact
remote Fly original-key admission function before public output.

## Key handling and offline execution

Use a **pre-existing independent ML-DSA-65 private key** in the raw
Go 1.27 `mldsa.PrivateKey.Bytes()` format. This key is owned and
generated outside GH runners, Cloudflare and Fly, on a separately
administered host. The current research CLI accepts an
owner-only local 0600 file; it is **NOT an HSM**, not remotely
nonrollbackable custody and not suitable as a production authority
without replacing local seed storage with governed key custody.

Example on that isolated workstation (after independently verifying
the source checkout and the trusted input):

```bash
umask 077
mkdir -m 700 -p "$HOME/zephyr-v3-operator"
# operator-secret.mldsa65: PRE-EXISTING externally generated operator seed.
# operator-approved.json: human-reviewed 0600 public values above.
# original-gh-fly-executed-h1-h2-public-bundle.json: FULL public original
# six-VM signed source artifact copied here for verification, NOT trusted
# as H0/H1/H2 authority.
chmod 600 "$HOME/zephyr-v3-operator/"{operator-secret.mldsa65,operator-approved.json,original-gh-fly-executed-h1-h2-public-bundle.json}

cd /path/to/verified/Zephyr-Chain/v3/pq-go127
GITHUB_ACTIONS= CI= go run ./cmd/zephyr-v3-gh-fly-direct \
  -mode=offline-operator-sign-h2 \
  -sha=EXACT_SOURCE_SHA -run=EXACT_RUN_ID -attempt=EXACT_ATTEMPT \
  -approval-file="$HOME/zephyr-v3-operator/operator-approved.json" \
  -polka-file="$HOME/zephyr-v3-operator/original-gh-fly-executed-h1-h2-public-bundle.json" \
  -operator-key-file="$HOME/zephyr-v3-operator/operator-secret.mldsa65" \
  -out="$HOME/zephyr-v3-operator/public-signed-H0-H1-H2.json"
```

The tool prints **only** the independently held operator public key's
SHA-256 fingerprint. The JSON output contains only the approved values,
the ML-DSA-65 public key and a genuine source/transport-domain
`PurposeWitness` signature on the exact commitment. It uses
create-exclusive output + fsync, never silently overwrites a previous
approval, and refuses symlinked/unowned/weak-permission inputs and CI
execution. It internally re-runs the same Go trust enrollment verifier
as the Fly server, including all original H1/H2 signatures and
the authorized executed state, **before writing the public envelope**.

**Important trust separation:** The operator public-key fingerprint
must be pinned independently in the **Fly provider's trusted ADMIN
configuration** (not selected from the JSON packet or supplied by the
GitHub job). The *public* signed envelope may then be transported as
strict standard base64 via `ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64`;
the provider-side `ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256` must derive
from that **pre-existing independent anchor**, not be copied from the
public envelope. The Go Fly entrypoint enforces both pins and the exact
GH SHA/run/attempt before opening a listener.

The existing deployed Zephyr V3 Fly controller intentionally launches
`-mode=serve`, NOT `-mode=serve-executed-h2`. This offline
ceremony **does not enable the H2 Fly deployment**, add a permissive
fallback, spend money or claim a successful GH↔Fly H2 physical run.
A separate reviewed, provider-pinned opt-in administration path is
required for the next physical experiment, without touching CORTEX
or the shared Fly broker's unrelated routes.

**Two-stage source/deployment identity blocker:** The original six-VM
packet is bound to the first GitHub `source SHA/run/attempt`, while
an operator review and signature must occur *after* that packet exists.
A later GH deployment job has a different run ID and ephemeral
requester key. The current GH↔Fly `scope` uses one run identity
for both original consensus and transport, so simply switching a
Fly Machine to `serve-executed-h2` or copying a public operator
envelope into a fresh GH run is incorrect and MUST remain refused.
The next GH↔Fly work must add an authenticated, explicit dual-scope
source/deployment protocol, separately pin both identities and
maintain the exact already-reviewed operator authority. No mutable
`main` ref, self-derived fingerprint or synthetic CI operator key
can substitute for this separation.

## Reproducible tests and remaining release blockers

```bash
cd v3/pq-go127
GOTOOLCHAIN=local go test -race -count=2 \
  ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyOfflineOperatorH2' -timeout=5m
```

The test uses disposable synthetic private keys and fixtures **only
within the Go unit test**. It proves parser/custody rules, complete original H1/H2
cryptographic execution and genuine FIPS 204 signatures; it does not prove a separate operator actually
approved the synthetic checkpoint. Remaining P0 blockers include a
trusted independently authorized genesis ceremony, physical GH↔Fly
H1→H2 verified over two-provider application TLS, multiple
independently operated actual validator keys, remotely nonrollbackable
signing floors, real quorum partitions/rejoin and PQ-authenticated
production WebPKI. **MAINNET NO-GO.**
