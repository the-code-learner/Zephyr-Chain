# Live-proven GitHub–Fly V2 Go lab driver on main

This package was originally promoted byte-for-byte from the **real two-provider
signed V2 consensus driver** that produced the immutable signed public
artifact [GitHub run 48416791470](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48416791470),
source commit `67dbe861eb21e21f5773a6caafd7034132dfe93b`.

The historical source Git blob hashes at that immutable run (still available
at the pinned original commit, *not* falsely attributed to later hardening) are:

- `cmd/v2-cross-provider-fly-finality/main.go` — `ce9f07ba5cc8cca673514d7356f7d6010d7f06b0`
- `cmd/v2-cross-provider-fly-finality/main_test.go` — `d8f98c099227e0eaa21702e59ef075fd09fe00dc`

PR #274 copied only those exact historical files to a **main-derived branch**,
with no experimental V3 PQ/sharding commits, Worker module deployment or
provider credentials. The subsequent PR #275 tightens **public proof JSON
canonicality** in the independent CLI: duplicate keys, unknown fields,
noncanonical escapes and trailing bytes are rejected before certificate
verification. It tests the byte-identical historical public artifact from
PR #273, so the historical production-lab source remains inspectable while
the newer verifier source is explicitly different. Tests start two actual
signer processes through authenticated libp2p WSS and verify signed
`Runtime.Commit` V2 GlobalHeaders. These are **one-host regressions**, not
new cross-provider consensus evidence.

The separate [permanent public signed V2 evidence](https://github.com/the-code-learner/Zephyr-Chain/blob/main/docs/evidence/zephyr-github-fly-v2-finality-48416791470.json)
and offline independent cryptographic verifier from protected PR #273
remain the authoritative historical GitHub↔Fly two-host proof.

Not included in this promotion: Cloudflare Fly orchestration, temporary
GitHub tunnel workflow, production validator signer keys, persistent
multi-provider devnet, 4+ independently operated physical validator
hosts, multi-round certified Byzantine fault recovery or mainnet GO.
Those tasks remain tracked in P0 #211/#252 and release gate #42.
