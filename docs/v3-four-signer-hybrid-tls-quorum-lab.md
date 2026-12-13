# Source-only V3 four-process hybrid TLS PREVOTE/PRECOMMIT QC lab
## 11 December 2026 — rejection-body reset regression (source-only)

Post-merge `main` V3 Go1.27 race run
[48865284101](https://github.com/the-code-learner/Zephyr-Chain/actions/runs/48865284101)
failed at the **intentionally forbidden** `/configure` endpoint when a
properly refused hybrid-TLS HTTP response header was followed by an early
connection reset during the test client's error-body read. This is a
**test-only response-framing race**, not evidence that the endpoint
accepted a vote or that post-quantum signatures failed.

The strict one-shot client must not read the body of a **non-200** response;
it returns the real refusal code, never a successful signature. A `200`
response still MUST provide a complete, bounded body: a reset, truncated
body or oversized reply fails the test. A deterministic test constructs
both real refusal status + reset-on-read body and forged successful 200
+ reset-on-read/oversized cases. This does **not** retry requests or
weaken TLS, ZPH3/ZPA3 mutual authentication, FIPS204, scheduled proposer,
executed-state QC verification or mainnet release criteria.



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

The four-process test now integrates **actual two-way TLS-exporter-
bound FIPS204 ML-DSA-65 identity attestations on each voting and
configuration connection**, using the same proven channel-binding
primitives as the separate two-PID handshake from #315. Before any
HTTP-formatted vote frame is accepted, the client validates pinned
classical TEST x509 and the actual negotiated TLS 1.3 hybrid group,
then initiates signed ZPH3 challenge with a fresh 256-bit nonce.
The responder must be the exact child validator key, verifies the
requester's separately pre-enrolled source-only controller key,
atomically reserves the challenge in a bounded in-RAM journal before
issuing signed ZPA3 answer, and signs a responder-only digest of the
actual locally derived TLS exporter and both nonce-bearing messages.
The requester independently checks the answer, consumes its
outstanding nonce, signs a distinct requester-role TLS-exporter proof
and verifies both attestations. The responder verifies both proofs
using its **own** exporter on that very session, then grants a
single-byte admission acknowledgement. **Only then** can one
bounded HTTP vote/configuration frame reach a handler. Bare HTTP
on verified TLS, old challenge replay, cross-connection reuse of a
previous requester signature, responder-role reflection and
pipelined second HTTP request are negative test cases.

Each process accepts its temporary controller PUBLIC key only from a
parent-created local startup environment, never from untrusted
network-provided roster material. The parent test coordinator still
owns all these controller private keys, provisions the entire genesis
and validator roster and is a single trust/fault domain. Controller
admission uses a distinct fixed laboratory network/epoch namespace;
it is **not** genesis-QC-authorized operator enrollment or independent
production governance. The challenge journal is limited to 64
one-use entries and disappears on crash/restart; private voter keys
remain disposable in process RAM. Signing permissions in this
laboratory are NOT backed by nonrollbackable operator custody, and
the classical disposable x509 server identity does not establish
post-quantum public HTTPS authentication.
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

## Follow-up: verification in each real hybrid-TLS signer PID, H1 and H2

The opt-in test `TestV3FourHybridPIDsVerifyExecutedProposalAndFenceTwoHeights`
closes a specific **network/runtime-admission** gap in the earlier
one-height test. The earlier `/prevote` endpoint accepts a raw
coordinator-supplied target hash. That earlier endpoint remains only
for adversarial historical regression and is **never dispatched** in
the new `ZEPHYR_V3_HYBRID_VERIFIED_ONLY=1` test-child mode.

Each of FOUR genuinely distinct child PIDs starts with a private
FIPS204 ML-DSA-65 key and authenticates EVERY request with the
existing mutually signed **ZPH3/ZPA3 + TLS-exporter-bound** handshake
on a freshly negotiated TLS1.3/X25519MLKEM768 session. The test
coordinator constructs a genuinely signed **3/4-authority threshold
genesis** and provisionally enrolls the independently checked H0
checkpoint, active roster and complete account snapshot into each
child **exactly once**.

The new strictly test-only `/verified/propose`,
`/verified/prevote`, `/verified/precommit` and
`/verified/advance` endpoints operate over these same real
network sessions. The child:

- For a PROPOSAL checks its OWN pinned parent, signer eligibility
  by deterministic active-roster/height/round schedule, exact
  ordered ML-DSA transfer signatures and fully executed state root.
  It reserves a local one-proposal-per-round target before issuing
  its genuine ML-DSA `PurposeProposal` signature.
- For both PREVOTE and PRECOMMIT calls the **verified-only** #322
  V3 signer: verify the scheduled real signed proposal, independently
  authenticate current parent and execution state, re-execute all
  transfers, verify phase-specific 3/4 PREVOTE certificate for
  PRECOMMIT, and reserve the complete ZSJ3 revision atomically
  in each child before signing ML-DSA. No raw target-only signing
  path exists in this verified test mode.
- For H→H+1 checks independently the complete H two-phase QCs,
  executed account state and old locked target before atomically
  replacing the H parent/root/accounts and advancing the SAME
  hash-chained ZSJ3 signer revision stream. It refuses roster
  changes; no peer-provided checkpoint may overwrite its pinned
  parent without the independently checked phase proof.

A real SIGKILL removes the fourth PID. The remaining 3/4 execute
a genuine signed account transfer at H1, obtain a scheduled
PROPOSAL, then three distinct PREVOTE and PRECOMMIT signatures
over real hybrid TLS. The three children advance independently to
H2. They execute a **different signed transfer** at H2 against the
previously checked H1 account state, obtain a new scheduled
PROPOSAL, form new 3/4 FIPS204 phase quorums, check the exact H0→H2
executed ancestry and advance each surviving signer to H3 on
**journal revision 7 without genesis or signer reset**.

Hostile tests refuse the exposed older /prevote and /configure
paths in verified-only mode, a signed proposal over a fabricated
executed root, falsified parent root, forged proposer signature,
PRECOMMIT lacking PREVOTE QC, insufficient 2/4 precommit quorum,
snapshot-replayed H0 accounts, H1 signed proposal replayed after
H2, configuration replay and H1-finality proof replayed after H3.

**Evidence boundary:** four OS processes on a single GitHub Actions
host are independent *processes and software keys*, **NOT four
physically independent validators or custody operators**.
Enrolling H0 via an authenticated test controller is NOT out-of-band
independent public genesis trust; each child's journal is protected
by a mutex in RAM, not remote nonrollbackable storage/HSM.
These H1 and H2 candidate certificates satisfy the *offline*
executed-phase verifier; they DO NOT prove a full live safe BFT
pacemaker, nil-vote/validRound unlock, byzantine finality under
partitions, distributed checkpoint agreement, WAL safety after
crash or independent operator governance. The fourth killed key
is not recovered. Public TLS certificates remain classical
test x509; #292 HTTPS/P-256 remains open.

No deployment, CORTEX, Cloudflare, Fly, DNS or provider-resource
changes. V3 alone is the intended future production chain;
V2 remains regression-only pending decommission. **Mainnet NO-GO.**

## Follow-up: signed ML-DSA timeout quorum before round changes (11 Dec 2026)

A new V3 research-only canonical `ZTC3` round timeout certificate
(`pqwire/round_timeout_certificate.go`) provides a **distinct,
fixed-width FIPS204 ML-DSA-65 `PurposeRoundTimeout` signature
domain**, separate from proposer `PurposeProposal` and both phase
voting signatures. The timeout signed target commits to the
independently trusted previous checkpoint and account root, active
committee root/network/epoch, exact next height and timed-out round.
It is not a nil vote, finality witness or validRound unlock.

`BuildExperimentalRoundTimeoutCertificate` validates strictly
**more than two thirds of independently authenticated weighted
validator power** with exact distinct canonical indices and genuine
FIPS204 signatures before building bounded `ZTC3`. Both binary parse
and pinned verifier reject truncation, cross-protocol `ZPC3/ZQC3`,
wrong round/height/epoch/network/parent/state root/power/committee,
reused indices, forged signatures and classical-sized evidence.
A genuinely signed PREVOTE with the same digest is **not** a signed
timeout because the ML-DSA signing contexts differ.

The verified-only real four-PID TLS lab now uses new test-only
`/verified/timeout` and `/verified/enter-round` endpoints. Each
child signs its active round's independent **real FIPS204 timeout
attestation over the already mutually ML-DSA-authenticated hybrid
TLS1.3/X25519MLKEM768 channel**. The parent obtains a genuine
3-of-4 round timeout quorum, and each child independently checks
the proof against its OWN pinned parent, parent state and roster
before it may admit scheduled PROPOSAL or fenced PREVOTE/PRECOMMIT
for the next round. The per-child proof-aware CAS separately
refuses candidate rounds other than its current, verified round.
The test refuses 2-of-4 timeout signatures, forged timeout target,
replayed old round certificate and stale timeout after advancing.

The full signed proposal + executed transaction + PREVOTE/PRECOMMIT
sequence is still tested at both H1 and H2, after the genuinely
certified transition from round 0 to a selected live proposer round.
H1→H2→H3 height CAS resets the *lab-only* current round to zero,
preserving the ZSJ3 voting revision stream and independent
account-state pins; old height or timeout replay cannot reset it.

**IMPORTANT unresolved P0**: source-only timeouts are **not tied to a
protected wall clock**, quorum formation does NOT prove that a
timeout really elapsed or that peers can communicate under a
partition. The test controller can request timeouts from any
admitted lab participant without implementing a Byzantine pacemaker.
The round highwater and timeout intent are only protected by a
single-PID in-RAM mutex and are NOT durably recorded in globally
nonrollbackable ZSJ3 storage or protected HSM custody.
The recovered 3/4 lab participants remain in one physical host;
the test has no nil votes, safe lock/unlock/validRound/polka,
cross-epoch handover or independent operators. An authentic
ZTC3 timeout NEVER releases a non-nil PRECOMMIT lock; the previous
conservative refusal remains. This is a prerequisite for, **not
a proof of**, full BFT liveness/safety or mainnet readiness.

No V2 production activation or parallel networks, no changes
to CORTEX, Cloudflare, Fly.io, DNS or existing infrastructure.
Only V3 proceeds toward future mainnet; #42 stays NO-GO.

## 14 December 2026 — real 2-of-4 Linux process outage and original-key rejoin (still one host)

The new Linux-only `TestV3HybridTLS2of4StoppedNoQCRecoveredSameKeyH1H2` reuses the established **four distinct original ML-DSA-65 private identities**, their separately certified **3-of-4 FIPS204 source-lab genesis**, explicitly pinned executed H0 state, scheduled-proposer signature, and real mutually exporter-bound `TLS1.3/X25519MLKEM768` sessions. No validator private key crosses the child→controller boundary.

- After all live processes independently check the appropriate authentic timeout QCs and executed H1 proposal, the fourth independent PID is already **SIGKILLed**. The parent then **SIGSTOPs a second genuinely keyed Linux PID**, checking `/proc/PID/status` has the kernel `T (stopped)` state. Exactly two originally enrolled processes remain available to answer new hybrid TLS challenges.
- Both available signers return genuine ML-DSA PREVOTEs over two new authenticated hybrid TLS sessions. Even though both signatures are cryptographically correct, **2/4 cannot construct a weighted PREVOTE QC**, neither available signer can produce an authorized PRECOMMIT without >2/3 original PREVOTE proof, and neither advances its locally fenced height.
- After this fail-closed interval the stopped process receives **SIGCONT**, verified against the **same Linux PID, original in-memory ML-DSA key and locally pinned ancestry**; it proves fresh TLS-exporter-bound identity on its next authenticated request. The two already spent PREVOTEs are **reused as evidence**, not signed twice. The resumed original process contributes the actual third vote, enabling a fresh **3/4 PREVOTE QC** and subsequently three genuine PRECOMMITS. All surviving original validators independently verify the H1 wallet execution, then execute a different signed H2 transfer under the continuous H1→H2 account roots and reach H3.
- The GitHub V3 PQ Go1.27 workflow has a separately visible **race-detector gate** for this exact attack sequence, in addition to the complete package regression.

**Limitations cannot be waived:** this is a controlled same-GitHub-host *process-availability* experiment. SIGSTOP is **not a real routed WAN network partition**, and SIGCONT is **not recovery of a dead validator's persistent private-key custody**. The journal for these research hybrid TLS child PIDs is still in process memory; this test does not bind it to the separate Linux disk WAL or an external monotonic operator. It does not establish a pacemaker, Byzantine safe unlock, independent public genesis or production PQ HTTPS. #327/#290/#298/#42 remain OPEN and mainnet stays **NO-GO**. No Fly, Cloudflare, CORTEX, shared secret, public DNS or V2 runtime was modified.
