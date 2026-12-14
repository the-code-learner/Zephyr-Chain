# Zephyr V3 — fail-closed original H1→H2 outbound GH↔Fly verifier

**14 December 2026 · P0 #327 / #290 / #298 / #42 · MAINNET NO-GO**

## Source-to-physical bridge

The sixth GitHub Linux VM in [PR #416](https://github.com/the-code-learner/Zephyr-Chain/pull/416)
now exports `original-gh-fly-executed-h1-h2-public-bundle.json`, containing the
complete original signed public H1 wallet-transfer block, H2 zero-body
same-key continuity, both genuine original four-validator signed phase
quorums, H2 witnesses and signed original proposer commitments.

PR #418 supplied the **inbound Fly Go** `-mode=serve-executed-h2`
research-only entry that verifies an independently pinned operator
ML-DSA-65 enrollment for all six H0/H1/H2 commitments **before**
opening its own TLS listener. The original deployed Fly `-mode=serve`
never enables this mode.

This change provides the opposite **outbound GH client** entry:

- `-mode=verify-executed-h2`: a strict source/run/attempt-scoped,
  no-network, no-Fly preflight. It reads the public packet only at the
  fixed `$GITHUB_WORKSPACE/public/original-gh-fly-executed-h1-h2-public-bundle.json`
  path, on a protected GitHub-hosted Linux workflow_dispatch run,
  using the same original locally created 0600-only GH requester
  ML-DSA-65 transport signer seed.
- `-mode=probe-proxy-executed-h2`: after that same strict preflight,
  establishes the **OUTER Fly shared-IPv4 WebPKI TLS** and then the
  separately pinned end-to-end **INNER TLS1.3/X25519MLKEM768**, signs
  the whole canonical H1/H2 packet with the actual GH ML-DSA-65
  requester, a per-channel nonce and the negotiated INNER TLS
  exporter, then requires the Go Fly receiver's independently signed
  ML-DSA-65 response over all original H1/H2 QC hashes and state
  commitments. The public JSON report is exclusive 0600.
  It cannot silently fall back to source-only PREVOTE, H1-only
  executed evidence or the older conditional H1 packet.

Both modes require all of:

1. Exact protected **GitHub Actions workflow_dispatch, main branch,
   repository, source SHA, run ID and attempt**; separate local
   original requester ML-DSA private key (no key in artifact).
2. Research-only administrator flag
   `ZEPHYR_V3_DIRECT_H2_EXPERIMENT_ONLY=1`.
3. Separately provisioned trusted operator fingerprint
   `ZEPHYR_V3_DIRECT_OPERATOR_PIN_SHA256` and signed public
   `ZEPHYR_V3_DIRECT_SIGNED_ENROLLMENT_B64`, checked with
   actual FIPS204 ML-DSA-65 signature in a domain distinct
   from the original validator consensus. **The expected authority
   fingerprint cannot originate from the public GH artifact,
   the peer packet or the signed enrollment itself.**
4. All six externally authenticated original H0 checkpoint/H0 account
   state/H1 block/state/H2 block/state pins; source/run/attempt and
   actual GH requester public fingerprint; operator distinct from
   all original GH validator and GH transport keys.
5. Exact canonical original H1/H2 packet under 512KiB, no symlinks,
   unknown or duplicated JSON, wrong source-run, forged original
   proposer, PREVOTE, PRECOMMIT, witness, QC, transfer, account state,
   parent continuity or unexpected H2 body. Original signed H1
   wallet transfer is **re-executed before touching Fly**.

## GitHub test

```sh
cd v3/pq-go127
go test -race -v -count=2 ./cmd/zephyr-v3-gh-fly-direct \
  -run '^TestV3GHFlySixOriginalGHVMsH1H2' -timeout=5m
```

The test builds genuine original four-key signed H1/H2, signs
separate test ML-DSA operator enrollment and provisions an original GH
0600-only requester key. Positive preflight checks both signed
heights without dialing Fly; negative tests reject an absent or foreign
operator pin, missing opt-in, malformed enrollment, GitHub event/repo
mismatch, corrupted original H2 PRECOMMIT, wrong packet path, foreign
requester private signer and source SHA replay. The full existing
source-only GH↔Fly race suite and Go sourceguard also apply.

## Explicit nonclaims

**No physical executed-H2 GH↔Fly connection is launched or claimed
by this PR.** Neither the repository's existing GH↔Fly workflow
nor the Cloudflare V3 controller/privately bound Fly broker has been
updated to provision H2 administrative trust. Those still deploy only
`-mode=serve`; a separately reviewed, explicitly authorized
source-run-scoped Fly Machine startup and independent public authority
enrollment are needed before the outbound probe can be run on two
physical providers. The software-test issuer is NOT independent
governance. GH artifacts remain a relay, not direct peer consensus.
No actual multi-validator routed WAN 2/4 physical outage/rejoin, remote
nonrollbackable monotonic signing-intent storage, full Byzantine BFT,
independent operators, production PQ X.509, mint or TPS. H2 body empty.
No Fly bill, Cloudflare Worker update, Postmaster/CORTEX/shared secret
or V2 production change. V3 alone remains the future production
protocol; **MAINNET NO-GO**.
