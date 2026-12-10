# P0: four actual separate GitHub runner VMs — live V2 signed QC

This is a **NEW live multi-VM laboratory**, not a production blockchain, a
mainnet proposal or a security audit. It extends the existing, independently
successful **two-runner × two-signers** tests to **four GitHub runner VMs × one
P-256 signing process each**, plus one unkeyed live observer on runner `d`.

The test requires:
- Four separate GitHub-hosted VM kernel boot fingerprints, separately hashed,
  all distinct; public copies do not disclose the raw boot IDs.
- The canonical shared 4-validator genesis assembled from independently
  generated **public** keys. Exactly one real protected signing key/journal is
  used per runner. The existing generic fixture creates spare unused keys
  locally; these are neither started nor uploaded.
- Four live V2 signer OS processes with pinned network/validator roots and
  authenticated libp2p Noise over five independently provisioned temporary
  WSS reverse tunnels. Relay SSH ED25519 host fingerprint is pinned.
- A fifth peer, an observer with **no** signing key; all 4 validators verify
  the same genuine QC at heights one and two, with >=3/4 P-256 votes.
- A separate **fifth GitHub Actions runner** independently checks public
  provenance, all four boot fingerprints, non-voting observer, the same
  signed finalized hash, certified height-two parent linkage and signatures.
  It MUST reject forged minority and altered vote signatures.
- The protected keys, journals, process logs and temp roots remain only
  on the individual validator runner and are removed after the test. Only
  public genesis, hashes, QC certificates and source/run-pinned rendezvous
  are eligible for artifacts.

Hard evidence boundary: four **VMs** under a **single GitHub provider and
organization**, not four independent administrators or physically owned
operators. A distinct kernel fingerprint is not independent hardware
custody, remote monotonic witness, proof of no equivocation under colluding
admins, or audit of multi-round Byzantine fault recovery. The SSH WSS relay
provides ephemeral ingress and is not direct native public QUIC. The
workflow tests 2 heights only; P0 network partition, real host outage,
persistent signer restart and independent Fly/GitHub provider quorum remain
open. GitHub/Fly 2/2 **two-provider** signed V2 history (already proven and
archived on main) cannot be multiplied into a **four-provider** result.

All control remains in GitHub; **this workflow does not use or change the
shared Cloudflare Worker**, CORTEX, Fly app/Machine, Kaggle or Modal, and
requests no provider secrets.

Run: `.github/workflows/v2-four-gh-runner-signed-qc.yml`.
Follow-ups: add two-VM loss-of-quorum and identical signer restart
(without creating cross-signer shared custody), then extend provider-aware
transport to independently administered Fly/GitHub hosts and true
external monotonic checkpoint witnesses. Mainnet #42 remains **NO-GO**.
