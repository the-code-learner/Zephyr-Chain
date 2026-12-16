# Research: original-run peer and exact-route lifecycle (NO Fly)

The historical [V3 run 49160035105](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/49160035105) established GH–Fly hybrid TLS and ML-DSA verification through the public Fly Proxy, including signed two-phase quorum verification on Fly; see [the exact historical report](v3-gh-fly-original-two-phase-real-wan-proof-20261213.md). That was not the isolated private 6PN route and did not prove executed BFT or independent validator custody.

This source-only lifecycle composes the existing original-run material review, explicit one-shot mutation transport and exact /128 peer contract. It requires the caller to supply the independent public-only Go verifier and an owned local kernel route adapter. A matching material review is not an authorization; the existing private broker gates each mutation. No automatic dispatch, new binding, provider credential, operator seed, or private WireGuard key is introduced.

| Phase | Boundary |
|---|---|
| Review | Exact original public material and independently pinned digest |
| Launch | Confirm Machine configuration only, not readiness |
| Operator scope | Bounded 120-second rendezvous; exact source, run, attempt, nonce and numeric IPv6 endpoint; caller MUST actually verify signed ML-DSA enrollment using the offline Go executable |
| Peer | Original public key, independently verified provider receipt, only the pinned floor /128 |
| Local route | Owned adapter checks kernel route readback; not a handshake or application proof |
| Cleanup | Delete owned interface, revoke exact peer, confirm absence, then delete exact app; at most one write per operation and one read-only reconciliation |

The test exercises the real mutation transport with fixture HTTPS responses and mocked verifier and local-route adapters. It exercises refused or cancelled scope, ambiguous writes, partial local configuration, local teardown uncertainty and peer/app cleanup fences. This does **not** establish cryptographic scope verification in this orchestration, real kernel setup, a WAN connection, Fly guest readiness, independent operators, executed BFT, or mainnet authorization. Do not wire this into a paid/live workflow until the real independently pinned Go verifier and locally owned WireGuard adapter are connected, tested under cancellation, and reviewed. Their calls must be bounded and must not perform background mutations after returning. No production deployment or Fly operation is performed by this change.
