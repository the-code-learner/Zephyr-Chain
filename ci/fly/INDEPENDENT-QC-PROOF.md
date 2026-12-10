# Independent third-runner V2 certificate verification

The **original GitHub ↔ Fly** signed-finality lab ran on
[GitHub Actions 48416791470](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48416791470),
exact source commit `67dbe861eb21e21f5773a6caafd7034132dfe93b`.
The original nonsecret public server artifact has ID `16340003246`,
SHA-256 archive digest `0340ce80b32b7690c1625a00856663746d5858cc6cd2a7dd926aba5aa11d6448`,
and automatic expiration **2026-12-16**. Never substitute a later artifact
or a mutable ref for this evidence.

The workflow `zephyr-github-fly-independent-qc-verify.yml` runs on a separate
GitHub Actions runner. It checks GitHub's immutable run metadata and artifact
digest; downloads only the named public artifact; pins the exact original
source, run, nonce and WSS PeerID; rebuilds the Go verifier from that source;
and rechecks *both* cryptographically signed V2 blocks, their parent hash,
2/2 certificate quorum, and no-quorum refusal. Hostile mutations (one-vote
minority QC, changed parent, changed signed vote, forged run SHA) must fail.

This is a third *verification execution*, **not** a third validator, third
provider, or a separately administered operator. The original Cloudflare
Worker v172 continues to own any Fly credentials and all provider lifecycle
operations; this GitHub workflow has **no Fly credential**, creates no Fly
Machine, and does not change CORTEX. Once the source artifact expires, an
independent re-run is blocked unless the original public signed evidence
is preserved elsewhere with verifiable provenance. Mainnet remains NO-GO.

## Permanent evidence record

The original archive was downloaded through the authenticated GitHub
artifact API and its **binary** SHA-256 independently matched:
`0340ce80b32b7690c1625a00856663746d5858cc6cd2a7dd926aba5aa11d6448`.
The original uncompressed, 8109-byte `server.json` has SHA-256:
`ef25269eba01d03a483cd8d1b109e4e1c69cf1e62ddb85fa5bfb55f1246d86df`.
It contains only public P-256 voting keys, real V2 certificate signatures,
header commitments, validator roster, and lab-scoped provenance; no
private keys or Fly credentials.

The independent [GitHub Actions verification and archive run #48437296562](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48437296562)
completed **SUCCESS**: it reverified the two real signed QC heights,
rejected all four hostile mutations, and its separately permission-scoped
archive job stored **that byte-identical JSON** under
`docs/evidence/zephyr-github-fly-v2-finality-48416791470.json`
on this review branch, preserving the original signed evidence even after
the GitHub Actions artifact expires. Repository file content was fetched and
confirmed to retain both real V2 certificate vote arrays and the exact
original run/SHA/nonce challenge. The archive job explicitly refuses to mutate
`main` or to overwrite an existing proof file; its `contents:write`
permission is job-scoped and the first verification job remains read-only.
An artifact archive is public scientific evidence, NOT operational
mainnet state or validator private signing material.
