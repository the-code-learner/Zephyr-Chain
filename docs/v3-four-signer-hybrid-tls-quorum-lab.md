# Source-only V3 four-process hybrid TLS PREVOTE/PRECOMMIT QC lab

**11 December 2026 — research-only; mainnet NO-GO.**

The next integration test `TestV3FourRealHybridTLSProcessesThreeOfFourExecutedTwoPhaseQCAndSIGKILL`
reuses the existing canonical Go1.27 FIPS204 ML-DSA-65 signed
PREVOTE/PRECOMMIT evidence and independent 3-of-4 genesis pinning. It
runs FOUR genuine separate Linux OS subprocesses, each generating and
retaining its **own ML-DSA-65 validator private key** and a separate
disposable **classically Ed25519-signed x509 test server key**.

Compared with the older four-signer **plaintext local TCP** test
(#305), each signed V3 voting request and reply now travels over a
**fresh actually negotiated TLS1.3 `X25519MLKEM768` connection**.
The parent test independently verifies the real TLS1.3 curve ID,
pinned research ALPN and a per-child explicit test x509 certificate,
and then verifies the canonical signed FIPS204 vote against that
process's separately pinned ML-DSA roster public key. The server
handler also fails closed if the actual accepted connection's
exporter rejects the negotiated hybrid key exchange.

The research TLS ALPN (`zephyr-v3-pq-peer-research/1`) is
**not** the standard `http/1.1` or `h2` ALPN. To avoid a false
negotiation fallback, the disposable child uses a bounded,
single-request HTTP/1.1-formatted payload **inside** the already
negotiated and revalidated custom-ALPN TLS connection. This is
application framing only, not a second TLS/HTTP handshake or a
general-purpose internet HTTP server. The child rejects non-hybrid,
non-POST, incomplete, unbounded and multi-request sessions.

The frame parser now hard-limits **all raw bytes** on the TLS connection
to **1 MiB JSON body + 16 KiB HTTP headers**, including a separate
4 KiB maximum header line. Its previous `maxLabRequestBytes+16<<10`
expression was evaluated as `(maxLabRequestBytes+16)<<10` in Go,
making the raw byte limit approximately **1 GiB** rather than 1 MiB
plus 16 KiB. It also refuses request bodies with missing/zero
`Content-Length`, oversized declared lengths, chunked transfer
encoding, non-POST methods, non-HTTP/1.1 versions, and missing
`Connection: close`. Malformed or oversized frames are closed before
being dispatched to the disposable signer. A real client test additionally negotiates genuine hybrid TLS, sends a
rejected PREVOTE followed by a pipelined one-shot signer configuration
in one connection, proves the connection closes after the first response,
and configures the signer successfully only on a fresh TLS connection.
These strict restrictions are **lab-only** hardening, not a general
HTTPS parser or proof of independent operator authorization.

The exact test sequence is:

1. Generate and locally pin a four-identity validator roster and a
   **distinct signed 3-of-4 FIPS204 genesis authority** with a pinned
   initial executed state root.
2. Each child configures its roster only once and returns the
   locally recomputed root over an authenticated hybrid TLS socket.
   The child never sends its voting private key to the parent.
3. Before any PREVOTE QC, a PRECOMMIT request over actual hybrid TLS
   is rejected. Then genuinely SIGKILL and reap the fourth process
   and verify its numerical loopback port cannot accept a connection.
4. Collect exactly three authenticated **PREVOTE FIPS204 signatures**
   from three surviving OS PIDs over real, separately verified TLS
   sessions. Reject 2/4 as insufficient, then build exact 3/4 ZPC3
   PREVOTE QC over canonical block H1/R2.
5. Reject a conflicting H1/R2 PREVOTE after vote-state reservation.
   Carry the exact authentic PREVOTE QC over new hybrid TLS sessions
   to the three surviving processes. Each validates it through its
   own state guard before signing PRECOMMIT. Reject 2/4 and accept
   3/4 genuine PRECOMMIT QC.
6. Verify full H1 block header, hash ancestry, 3/4 genesis signature
   authority, execution state root, both phase certificate domains,
   committee root and exact pinned tip via the existing executed
   phase-only chain verifier. Reject phase reflection
   (PREVOTE substituted as PRECOMMIT), and reject post-precommit
   conflicting new-round signing intent.

The branch-protected mandatory aggregate **CI** explicitly runs this
four-PID/hybrid TLS/QC test with the Go1.27 race detector. The complete
V3 source suite, AST no-classical signer/legacy TLS source policy,
separate crypto fuzz and full V2 Security Regression remain gates.

## Security scope — nonwaivable NO-GO

This is **ONE GitHub runner, ONE local test coordinator and FOUR local
processes**, NOT four independently owned physical machines.
The per-child classical **TEST** x509 certificate is bootstrapped
over a parent-controlled local pipe, NOT authenticated public PQ WebPKI.
Its classical x509 signature is NOT quantum-safe public HTTPS server
identity, and it does not replace the publicly observed P-256
`workers.dev` HTTPS trust chain (#292).

This network test proves TLS hybrid transport **plus per-vote ML-DSA
signature provenance and threshold H1**, NOT ML-DSA mutual TLS-exporter
identity attestations on every voting connection. The separate
two-PID handshake from #315 proves those peer attestations, but it is
not integrated with this four-process HTTP vote API. Signing
permissions in this laboratory are locally configured and handlers
are not remotely authorized against a real independently deployed
genesis trust store. All signers keep only volatile lock state.
SIGKILL loses the fourth private key and its lock: no process restart
with the same key is tested, no persistent HSM/CAS anti-rollback
guarantee exists.

There is NO real WAN routing, independent host fault domain, remote
operator federation, partition safety, multiheight BFT round-change
or externally audited cryptographic release. Only an **executed
single-height, phase-only local evidence verifier** is exercised.
The V3 runtime and single-chain V2→V3 transition controls #290,
#298, #284, #302 and #42 remain OPEN. No V2 production activation or
two competing active chains; NO CORTEX, Cloudflare, DNS, Fly.io,
Kaggle/Modal, keys or provider-resource changes.

**MAINNET NO-GO.**
