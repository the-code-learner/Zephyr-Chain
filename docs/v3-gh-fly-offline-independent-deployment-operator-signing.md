# Zephyr V3 — independently operated OFFLINE approval for a later GH→Fly deployment run

**14 December 2026 | P0 #298 #327 #290 #292 #42 | MAINNET NO-GO**

## Purpose

The first FIPS 204 operator approval authorizes original six-GitHub-VM
H1→H2 source **run A**. The intended *physical* GitHub→Fly transport
must originate from a separate, later **run B** with its own immutable
GitHub OIDC identity and fresh private ML-DSA-65 transport signer.

PR #425 implemented a **source-only** cryptographic two-run verifier
but no way for a real separately administered human to issue the
second signed operator permit. The research-only Go CLI mode
`-mode=offline-operator-sign-deployment` now performs that ceremony
without giving any operator secret to GitHub, Cloudflare or Fly.

This signer **does not claim independently governed genesis by itself**.
The operator must personally cross-check source and deployment identity,
public requester key fingerprints and original source checkpoint trust
with independent records rather than simply copying them from a GH
artifact. A maliciously authored reviewed JSON may still contain
genuinely signed but independently unapproved source information.

## Human-controlled inputs and exact bindings

On a separately operated Linux workstation, prepare a directory with
exact `0700` permissions. Place four preexisting `0600` regular files:

1. `deployment-approved.json`: the independently reviewed JSON below.
2. `source-operator-approved.json`: the **existing, already signed**
   original H0/H1/H2 public `signedOperatorTwoHeightPins` file from the
   first operator ceremony, **including its exact bytes**.
3. `original-gh-fly-executed-h1-h2-public-bundle.json`: the **complete**
   public original six-VM signed source packet. It is UNTRUSTED evidence,
   not an authority anchor.
4. `operator-secret.mldsa65`: the **preexisting** operator-private
   `mldsa.MLDSA65()` seed file, as originally created externally. Never
   place it in any GH artifact, Cloudflare Worker secret, Fly VM or request.

`deployment-approved.json` must have precisely these fields and no
unknown or duplicate fields. All key and packet digests are 64-digit
**lowercase SHA-256 hexadecimal**; the sample placeholders are
intentionally not valid:

```json
{
  "Protocol": "zephyr/v3/gh-fly/offline-reviewed-source-to-deployment/1",
  "SourceSHA": "PASTE_EXACT_REVIEWED_40_HEX_GIT_SHA",
  "SourceRun": "PASTE_ORIGINAL_SIX_GH_VM_RUN_ID_A",
  "SourceAttempt": "1",
  "SourceRequesterSHA256": "PASTE_64_HEX_INDEPENDENTLY_AUTHENTICATED_ORIGINAL_GH_REQUESTER",
  "DeploymentSHA": "PASTE_SAME_EXACT_40_HEX_GIT_SHA_AS_SOURCE",
  "DeploymentRun": "PASTE_NEW_MAIN_WORKFLOW_OIDC_RUN_B_ID",
  "DeploymentAttempt": "1",
  "DeploymentRequesterSHA256": "PASTE_64_HEX_SEPARATELY_ENROLLED_NEW_RUN_B_TRANSPORT_KEY",
  "SourceOperatorEnvelopeSHA256": "PASTE_64_HEX_SHA256_OF_EXACT_SOURCE_OPERATOR_ENROLLMENT_FILE_BYTES",
  "SourceOriginalPacketSHA256": "PASTE_64_HEX_SHA256_OF_CANONICAL_JSON_OF_ORIGINAL_SIX_GH_VM_H1_H2_BUNDLE",
  "OperatorAuthoritySHA256": "PASTE_64_HEX_EXTERNALLY_PINNED_OPERATOR_ML_DSA65_PUBLIC_KEY",
  "ValidFromUnix": 1800000000,
  "ValidUntilUnix": 1800000600
}
```

Actual validity times must be intentionally approved for the **real**
deployment run B. They are integer Unix seconds and cannot be over
20 minutes apart; expired or more than 30 seconds in the future are
refused. The source and deployment commit SHA must be **identical**
by design: changes to reviewed binaries need a new independently
reviewed code-upgrade proof. The A and B run IDs must be different.
Both requester fingerprints must be distinct from each other and
the operator public key. The B transport fingerprint may not be any
of the original four validators.

**Hashing nuance:** `SourceOperatorEnvelopeSHA256` hashes the
**exact bytes** of the original signed public enrollment, including
an optional newline written by the previous CLI. The original source
packet digest is SHA-256 of the **canonical JSON** reserialized by
Go `json.Marshal` of the strictly decoded full packet; any alternate
whitespace in the downloaded source artifact is ignored only for this
canonical original-packet digest. The signer reserializes the authentic
packet and refuses a mismatch with the *independently reviewed* digest.

Before reading the private key, the signer rejects malformed, weakly
permissioned, missing, symlinked or oversized input files; re-verifies
the original operator public FIPS 204 `PurposeWitness` under the
independently approved `OperatorAuthoritySHA256`; reexecutes the H1
signed wallet transfer and verifies all four original ML-DSA boots,
H1/H2 scheduled proposer signatures, both original 3-of-4
PREVOTE/PRECOMMIT QCs, H2 zero-body lineage and all independently
approved H0/H1/H2 state roots. It then verifies the existing operator
seed matches the **first** source enrollment public key and the
separately approved key fingerprint, signs a second operator
`PurposeWitness` in the **run B transport domain**, and re-verifies
the full two-run admission function before exporting only the public
signed permit. Output is exclusive-create `0600` and fsynced.

## Execute on the isolated operator host

This intentionally requires an authenticated B OIDC run to be known
*before* approval. A human must obtain and compare run B's exact OIDC
run/attempt, main SHA and new requester fingerprint via authenticated
records. No GH job can be permitted to generate the operator signature.

```bash
umask 077
operator_dir="$HOME/zephyr-v3-independent-operator"
mkdir -p -m 700 "$operator_dir"
chmod 700 "$operator_dir"
chmod 600 "$operator_dir/"{deployment-approved.json,source-operator-approved.json,original-gh-fly-executed-h1-h2-public-bundle.json,operator-secret.mldsa65}

cd /path/to/independently-verified/Zephyr-Chain/v3/pq-go127
GITHUB_ACTIONS= CI= go run ./cmd/zephyr-v3-gh-fly-direct \
  -mode=offline-operator-sign-deployment \
  -sha=EXACT_RUN_B_GIT_SHA -run=EXACT_RUN_B_ID -attempt=EXACT_RUN_B_ATTEMPT \
  -approval-file="$operator_dir/deployment-approved.json" \
  -source-enrollment-file="$operator_dir/source-operator-approved.json" \
  -polka-file="$operator_dir/original-gh-fly-executed-h1-h2-public-bundle.json" \
  -operator-key-file="$operator_dir/operator-secret.mldsa65" \
  -out="$operator_dir/public-B-run-ml-dsa-signed-permit.json"
```

Output to stdout is **only the public operator key's SHA-256
fingerprint**. The exported JSON includes the exact permit bindings,
public ML-DSA-65 key and a genuine signature, **never** operator seed
bytes. It is valid only for the exact separately approved B run,
requester key and short time interval. No auto-rewrite of existing
approval outputs; corrupted or stale input fails closed.

### What remains blocked

This offline signer plus the dual-run Go verifier do **not** make a
physical Fly deployment safe. The provider-side Zephyr-only controller
must still verify genuine GitHub OIDC B claims, read an independently
pinned operator authority, authenticate both signed public envelopes,
and atomically fence or consume each exact B permit through durable
single-use compare-and-swap **before any billable Fly API write**.
The current controller still launches the reviewed legacy
`-mode=serve`, NOT `serve-executed-h2`. These boundaries must not be
relaxed or unilaterally bridged with GH self-approval. A reusable,
time-valid permit is **NOT** a replay-proof authorization without
provider CAS.

No physical Fly H1→H2 run, independent governance, distributed WAN BFT,
remote nonrollbackable validator custody, PQ WebPKI or mainnet GO
results from this signing ceremony. Cloudflare, shared brokers,
CORTEX, V2 mainnet, DNS and Fly resources remain untouched.

### CI evidence

```bash
cd v3/pq-go127
GOTOOLCHAIN=local go test -race -count=2 \
  ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlyOfflineTwoScopeH2' -timeout=5m
```

The test generates disposable synthetic ML-DSA-65 keys solely in the
test process, checks that the actual CLI produces a genuine permit
accepted by the existing two-run verifier, and proves no permit is
written for changed GH scope/identity, foreign operator, stale/future
approvals, altered original proof, symlinks, key-permission failures,
duplicate JSON, same-file aliases or CI execution.
