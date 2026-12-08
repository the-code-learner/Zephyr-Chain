# RFC: cross-provider Zephyr V2 lab devnet (GitHub Actions + Kaggle + Modal)

Status: **experimental staging, no public mainnet and no cross-provider BFT/QC claimed**. Tracks #252, #211, #226 and the [mainnet NO-GO gate #42](https://github.com/the-code-learner/Zephyr-Chain/issues/42). Changes stay on draft PR #251.

## Actual network assumptions, verified from source

- Existing `cmd/v2-lab-validator` provides a **lab-only** P-256 signer, pinned NetworkID/validator root, explicit `-listen` multiaddr and `-peers` pinned by identity. The normal same-host fixture uses `127.0.0.1/udp/.../quic-v1` and **must not** be mistaken for remotely routable addresses.
- `internal/v2/network/p2p/node.go` calls `libp2p.New` with configured listen multiaddrs; explicit `/ip4/127.0.0.1/tcp/0` is possible using standard libp2p TCP transports. The regression `TestTCPNodesCommunicateOverExplicitLoopbackTransport` checks this on one host. It does **not** prove Cloudflare, Kaggle or Modal can forward this transport.
- GitHub standard hosted runners and Kaggle are **ephemeral outbound clients**, not reliably publicly reachable inbound peers. Both require a rendezvous/relay or a provider-exposed listener for cross-provider connections.
- Modal's published tunnels support public TCP/HTTPS; **do not claim UDP/QUIC forwarding** through such a tunnel. If using Modal as a hub, test ordinary libp2p TCP and pinned PeerIDs, or separately develop a correct UDP overlay. A Modal tunnel must not become an unauthenticated validator control API.
- Cloudflare `compute_projects.allow_internet=1` is forwarded as Kaggle notebook `enableInternet: true` **for new jobs** via `kagglePayload` in the shared dispatcher. This is only outbound Internet for that notebook, **not** an inbound firewall/NAT opening, P2P bridge, a general Cloudflare route, or permission to launch unreviewed sources.
- The current shared Cloudflare Modal Workbench image is CORTEX-only. Even though Zephyr now has `allow_modal=1` and `max_modal_jobs=1`, it **cannot** run Zephyr Go code there safely until a separate reviewed, SHA-pinned Zephyr image and entrypoint are deployed. Do not edit or reuse CORTEX's Workbench.
- The experimental V3 ML-DSA-65 module is not integrated into consensus. **Any distributed V2 lab QC is classical P-256**, not a PQ mainnet claim.

## Stage A: non-secret cross-provider HTTPS Internet probe (running)

New `ci/kaggle/zephyr_github_https_probe.py` is a Cloudflare immutable-sha-approved, **single-file** Kaggle CPU notebook. It makes two bounded **anonymous** HTTPS GETs to:
1. The public GitHub REST API for the exact approved Zephyr Git commit; require exact SHA.
2. A public, already successful GitHub Actions V3 test run, ID `48139022400`; require pinned run SHA `3d0d82ed64ff1675fc393aca16332de285763c8e`, status `completed` and conclusion `success`.

The receipt explicitly says `https_egress_verified=true` only if both GETs succeed. It explicitly says `github_actions_live_peer_verified=false`, `udp_quic_peer_to_peer_verified=false` and `consensus_qc_verified=false`.

- Cloudflare project `zephyr-chain-v3-cpu`: Internet explicitly enabled; GPU quota **0**; Modal admission at most 1; independent project/source SHA. New job `zephyr-gh-kaggle-net-dec08a` (`kaggle`, `cpu`, `timeout_seconds=300`, GPU=0) was queued with exact source SHA `715b40463d69b475ec853fcf8d0a474f5757a172`.
- `.github/workflows/zephyr-cross-provider-preflight.yml` runs offline security/unit tests with free public standard GitHub runners. Its PASS is not a Kaggle network PASS.
- Provider `COMPLETE` alone is not test PASS. Require separate authenticated Kaggle stdout-log verification, matching exact source SHA and positive receipt, as demonstrated for the preceding Kaggle CPU admission run. If Kaggle denies Internet, classify as network **BLOCKED**, not protocol **PASS**.

## Stage A2: live two-sided GitHub Actions ↔ Kaggle HTTPS challenge — verified PASS (2026-12-08)

This narrowly scoped result extends Stage A's public GitHub API egress probe. It demonstrates that a Kaggle CPU notebook reached a **simultaneously running** GitHub-hosted ephemeral HTTP challenge service through a Cloudflare Quick Tunnel, and that both provider-produced ACK receipts agree. It is not a libp2p/TCP/QUIC peer connection.

- Ephemeral GitHub runner [workflow #48153437224](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48153437224) **completed SUCCESS**, pinned GitHub source `fd9156868f3eb8a77d444cd3c7837eb95e75bdd2`, stored ACK artifact `zephyr-live-http-receipt-48153437224` (GitHub artifact ID `16211568604`). The short-lived tunnel was stopped with the job; no validator keys or RPC were exposed.
- Kaggle CPU notebook `mcp-zephyr-live-http-2hosts-dec08a` executed immutable source `ci/kaggle/zephyr_live_runner_https_probe.py`, pin `d43ae67197f11bdce15b205ed80f3758920f24ae`. Provider stdout was independently fetched by the verifier using the preexisting authenticated Kaggle CLI. No Kaggle GPU and no Modal job were used in this experiment.
- [Independent receipt-verifier workflow #48153924700](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48153924700) at verifier branch head `5a2083a79e2c6c26d7604b339fc22e8f5b40a7da` **completed SUCCESS**. Five offline adversarial correlator regressions passed, and the two authenticated provider receipts matched exact source SHA, run SHA, run ID and nonce/proof hashes. The output was `ZEPHYR_TWO_SIDED_LIVE_HTTPS_PROOF_V1`, `status=PASS`.
- Kaggle authenticated log SHA-256: `95083059be37ff1450df8634f51217e97af52d40143c5991ba329bb93a926867`. GitHub ACK canonical JSON SHA-256: `2808c37e813fefcfb269238fa13169d8453465089d683f1df7d5e295e10ac9a4`. Nonce SHA-256: `90722b3f9b993c2d04b2815f914e6a4a545573e5e13ee29487459b2253e6303a`.
- **Acceptance boundary:** `simultaneous_cross_provider_http_only_no_libp2p_no_bft`. This is not a verified cross-provider libp2p session, signed >2/3 finality, independent custody/operator certification, latency benchmark or mainnet GO. The HTTPS challenge itself has a publicly derivable ACK, so the PASS explicitly requires *both* authenticated logs/artifacts; a GitHub server-side acknowledgement alone is not adequate.
- Follow-up local hardening limits the server's concurrent request budget atomically and rejects ambiguous duplicate JSON keys; these tests are a subsequent source revision and **not** retroactively attributed to the completed live run.

## Stage B0: signed V2 finality over genuine libp2p TCP processes — PASS (one GitHub host, 2026-12-08)

**Why this matters:** a Cloudflare HTTPS tunnel does not forward libp2p raw TCP. Before attempting Modal's separate source-pinned TCP relay, the actual V2 validator, observer and external certificate verifier must work over the same transport intended for the future multi-provider lab.

- `scripts/v2-lab-qc-smoke.py --transport tcp` now explicitly starts independent lab-only V2 P-256 validator **OS processes** and a nonvoting observer on **loopback TCP**. The previously tested QUIC path remains the default; neither transport is silently substituted for the other.
- Each process uses a separate ephemeral fixture signing key, private data directory and persistent signing journal; consensus and roster roots are verified against the pinned genesis. TCP peers are identified by their actual libp2p `/p2p/<PeerID>` addresses, not anonymous endpoints.
- The lab requires **both** heights 1 and 2 to finalize the **same header** on all 4/7 voting processes and separately on the nonvoting observer. It exports signed certificate snapshots, which a **different executable** `cmd/v2-lab-qc-verify` independently checks for both heights. The verifier must reject an intentionally wrong NetworkID anchor.
- [Push workflow #48156116729](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48156116729) and [PR workflow #48156135232](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48156135232) both **COMPLETED/SUCCESS** at exact head `d6d137efa311216f92f5caa405b13fd49419011c`: 4/4- and 7/7-validator test matrices passed including the independent verifier and wrong-network negative control. Four dedicated offline tests reject mislabeled TCP/QUIC endpoints, non-loopback TCP and missing peer identity.
- Workflow push evidence artifacts: `v2-tcp-signed-qc-4-d6d137efa311216f92f5caa405b13fd49419011c-1` (ID `16214750026`), `v2-tcp-signed-qc-7-d6d137efa311216f92f5caa405b13fd49419011c-1` (ID `16212069985`). Both include public signed certificates, external verifier output and explicit `physicalHostCount=1`, `independentOperators=false`, `crossProviderP2P=false` provenance; ephemeral private keys are removed and never uploaded.
- **Hard boundary:** separate OS processes on a single GitHub-hosted VM are NOT separate hosts or independently administered operators. TCP loopback is NOT an Internet-reachable Modal relay or a GitHub↔Kaggle libp2p session. This advances the *transport readiness* of V2, not the physical custody, BFT multi-round unlock, witness freshness or public mainnet gates.

## Stage B: cross-provider TCP/consensus connection (not yet run)

1. Deploy a **new Zephyr-only ephemeral TCP relay/bootnode** on Modal's enabled secondary workspace via the existing Cloudflare-side/Modal-side authorized provider integration. Do **not** put provider credentials in this public GitHub repository. Require app identity, immutable source/manifest SHA, no cross-project borrowing, runtime/parallelism ceilings and a prechecked cost reserve.
2. Establish two authenticated, **outbound TCP** connections to the relay: a short-lived GitHub Actions client and a Kaggle CPU client with Internet. The relay is a **transport-only** node and must never carry voting power or custody validators' keys. Use exact trusted PeerIDs, NetworkID and bounded protocol frames; reject replay, invalid peer, wrong network and excessive traffic.
3. Prove a challenge-response exchange in both directions while the two clients are simultaneously live. Record remote provider and source SHA, independently measured latency/disconnect behavior and peer identity. Classify as **CROSS-PROVIDER TRANSPORT**, not yet BFT. Never assume a public port is safely exposed until TCP connectivity and ACL/protocol limits are verified.
4. Only after transport proof, orchestrate an ephemeral **V2 lab** with genuine nodes on physically separate cloud hosts, independently generated validator keys (never publish or ship keys across GitHub/Kaggle/Modal), one reproducible genesis from independently pinned public keys, root commitments and monotonic signing journal per host. Produce signed >2/3 finality at heights 1 and 2, verify on a separate observer, crash/restart/partition fault injection and fail closed on missed quorum. Do not count separately managed containers on one provider as independent operators or post-quantum validator custody.
5. After V2 signed QC works, repeat in isolated experimental V3 **only after real PQ consensus integration** (currently not implemented).

## Rejection and accounting rules

- No ingress into GitHub/Kaggle from arbitrary public peers. No anonymous or unrestricted validator APIs; no secrets, private validator keys or unreviewed repo access tokens in notebook source, environment, stdout logs or GitHub artifacts.
- No direct Cloudflare Worker modification that changes CORTEX, existing D1 projects, shared GPU or Modal workspace budgets. New Zephyr relay app must have a separate name and source pin.
- Every run needs exact source SHA and key/roster roots, provider identities, request timeout, duration, bounded data, cost/cpu and evidence hashes. No throughput estimates represented as measured finalized TPS.
- Stop and clean up ephemeral relay promptly. Public internet probes should contact allowlisted GitHub API addresses only; all test submission remains explicit.
- Mainnet stays **NO-GO** until independent infrastructure, operator custody, adversarial BFT safety, witness monotonicity and release gates are satisfied.
