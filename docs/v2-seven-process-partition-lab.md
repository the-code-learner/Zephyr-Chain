# V2 seven-process minority-loss and rejoin laboratory

**Scope:** same GitHub-hosted runner; seven independently keyed V2 OS validator processes over libp2p QUIC, one unkeyed observer. This experiment does **not** establish multi-host independence, real provider/ISP partition behavior, production performance, or rollback-resistant key custody.

The `V2 4-7 Process Signed QC Lab` workflow runs a distinct *ephemeral* seven-validator fixture after its existing two-height certified finality and intentionally corrupt-history observer test. The partition fixture keeps all P-256 private keys, genesis, world state and signing journals in a private runner temp root excluded from all artifacts. First, it forms a signed height-one QC with seven validators and verifies that every validator and the nonvoting observer finalized the same header.

The local **read-only owner-only Unix socket** exposes the actual round-zero scheduled proposer; the orchestrator chooses three *different* validators to terminate via `SIGKILL`, leaving the scheduled proposer among four survivors. The next `/propose` must return `ErrNoQuorum` (5 of 7 required) and every survivor plus the observer must stay at certified height one. **The test must not pass merely because the proposer is offline**. After termination, the harness removes only stale 0600 test-control sockets in the private fixture directories, never the signing journals; it restarts the three processes with their original P-256 signing keys, durable journal and certified world state. The harness checks certified recovery at height one, repins all current libp2p peer IDs, reconnects seven validators and the unkeyed observer, and retries the same height-two signing target. All seven validators plus the observer must then commit the same height-two certificate with at least five valid votes.

Artifacts retain only process/peer identities, exact code revision, header hashes, phase outcomes and nonsecret stderr diagnostics. This is a deliberately adversarial **single-host minority-offline** scenario; it does not yet prove packet-loss/reordering tolerance, cross-runner network recovery, replay protection against cloned signer keys, or full multi-round BFT unlocking. #211, #226, #229 and mainnet #42 remain open until their remaining acceptance requirements are satisfied.

## Offline independent runner QC evidence gate

The signed-QC GitHub workflow now has a dependent 4/7-validator **artifact-verifier
job on a separate ephemeral GitHub-hosted runner**. The production job creates
and uploads a strictly allowlisted *public genesis* with the QC snapshots,
explicitly excluding all signing-key DER files, private signer journals, data
directories and the private fixture manifest. The downstream job checks the
source SHA, run ID and distinct producer/verifier job identities, records
host fingerprints only as diagnostics (GitHub may reuse generic hostnames),
rebuilds the independent Go verifier from the checked-out SHA, and
revalidates both signed heights. It must independently reject a mutated
signature, a below-quorum certificate, and a mismatched pinned header hash.
Each downstream verification uploads a nonsecret SHA-256 evidence report.

This improves replayable **cross-runner offline QC verification** only.
It is **not live cross-runner QUIC communication**, proof of different
physical operators/providers or networks, HSM or rollback-resistant custody,
or a production TPS/mainnet GO test. The next acceptance step for #211
requires actual simultaneous validator peers on separately reachable hosts,
authenticated connectivity, packet-level fault injection and operator/custody
independence.

## Isolated Docker network-namespace V2 QUIC laboratory

`V2 Docker Namespace Signed QC` runs the **actual** `cmd/v2-lab-validator`
binary inside **four separate unprivileged Docker containers** with a fifth
keyless `cmd/v2-observer` container. Each container has its own Linux network
namespace and a distinct Docker bridge IPv4 address. All peers connect using
explicit full `/p2p/<PeerID>`-pinned, non-loopback QUIC multiaddrs;
anonymous addresses are rejected. The controller never exposes the
`/propose` or `/connect` test-only driver on TCP: only the owner-local
bind-mounted Unix socket can invoke it.

Every validator's random ephemeral DER signing key, signing journal and
certified state live on a **separate private bind-mounted directory**. No
container can read another container's signing-key volume, the Docker bridge
is `--internal` with no published ports, and containers have read-only root
filesystems, all Linux capabilities dropped, `no-new-privileges`, bounded
memory/PIDs and nonroot users. The test finalizes **two consecutive empty
blocks** with at least 3/4 signed votes, checks each validator and the
nonvoting observer for identical signed-QC height/hash, and publishes only
public genesis and full QC snapshots. A separate verifier rebuild checks both
cryptographic proofs, rejects tampered vote signatures, below-quorum
certificates and mismatched pinned block hashes. Evidence records distinct
network namespace IDs, Docker bridge addresses, signed QC header hashes,
exact source SHA and public Docker image digest. The harness stops and removes
the containers and internal Docker bridge on success/failure.

**Scope is still ONE shared GitHub runner, Linux kernel, Docker daemon and
operator**, with virtual networking rather than physically independent
validator hosts or separately administered signing custody. This does not
prove external packet-loss/ISP partition resilience, rollback protection,
full multi-round unlocking, actual cross-runner live QUIC, nonempty
transaction throughput or mainnet readiness. Issue #211 and mainnet #42
remain P0 OPEN. The preexisting seven-process kill/rejoin test runs on
loopback and remains a different, complementary acceptance tranche.

## Experimental live network across two GitHub runner VMs

`V2 Live Two-Runner Signed QC Lab` pairs TWO concurrent GitHub Actions
jobs. Each runner exclusively generates and holds two ephemeral P-256
signing keys and protected signer journals. They exchange **public
validator keys only** using same-run artifacts, build and independently
pin a common four-validator genesis, and run two real validator OS
processes each. Runner B also runs a keyless observer.

Because GitHub-hosted runners do not directly accept inbound traffic,
temporary credential-free SSH reverse tunnels (tunnl.gg) expose only
libp2p WebSocket listener ports; **never** the Unix control plane.
Nodes dial independently pinned `/p2p/<PeerID>` authenticated
`/dns4/.../tcp/443/wss` addresses. A 3/4 signed QC with two
validators per runner mathematically requires votes from BOTH runner
groups. The two jobs require matching finalized headers at heights
1 and 2, checked observer state and distinct Linux boot-ID hashes.
A third GitHub runner independently validates the exported signed QCs,
rejecting forged signatures and deficient quorum. Only public genesis,
pins, peer identities, snapshots and runner-kernel hash fingerprints
are exported; keys and journals are removed on cleanup.

**Safety scope:** The workflow must succeed to establish ANY live
cross-runner result; it fails closed if tunnels, connections, quorum
or independent verification do not work. The WAN leg uses Cloudflare
WSS relay, **not direct QUIC**. Two different runner VM kernels do
not establish independent physical hardware, provider/operator
administration or rollback-resistant key custody. This lab uses
empty blocks only, with no production minting/TPS or adversarial WAN
partition recovery. #211 and #42 remain OPEN, mainnet NO-GO.

The first Cloudflare Quick Tunnel approach failed HTTP 429 on a GitHub runner. The lab has switched to the open-source anonymized SSH/HTTPS tunnel with the relay's published ED25519 SSH host-key fingerprint pinned in CI; this is still an external single relay dependency, not an operator-independent private mesh. Full live QC success is required before any cross-runner finality claim.

## Live cross-runner SIGKILL / minority quorum / signed recovery tranche

The V2 two-runner CI laboratory now extends the existing **two signed-QC
heights** with a controlled third-height failure/recovery acceptance case:
after both runner VMs independently certify height 2, the controller kills
**one real V2 validator OS process on each runner using SIGKILL**. The
scheduled height-3 proposer is kept alive on its own VM, along with one
validator on the other VM. Each runner proves its local validator remained
on the height-2 certified hash; the scheduled proposer MUST explicitly
reject height 3 with HTTP 503 `insufficient signed QC quorum` because
only 2/4 signer processes remain. The test synchronizes the no-quorum
evidence from BOTH jobs **before** allowing either restart.

Each killed signer then starts again from its original private state,
original durable signing journal and original P-256 key **on the same
runner VM**. It must replay verified height-2 certified history, preserve
its original pinned libp2p peer identity, and return a **503** status that
explicitly distinguishes locally replayed history from a fresh live QC.
Once both revived nodes re-authenticate against the four original pinned
PeerIDs and both runner groups confirm the rejoin, height 3 MUST be
freshly signed with >2/3 voting power, converging at both independently
running GitHub VM groups and the keyless observer.

The independent third-runner verifier checks public fault sequencing,
the unique scheduled-proposer rejection, recovery status, identities,
distinct kernel boot fingerprints, identical 3 certified hashes, three
actual signed QCs, plus signature forgery and underquorum negative cases.
It never receives private DER keys, signing journals or the Unix
lab-control sockets.

**No physical decentralization claim.** The forced fault is SIGKILL of
one validator on each *virtual machine*, not real loss of a host/provider
or a hostile WAN partition. The nodes use a centralized third-party
SSH/WSS relay, not end-to-end QUIC. The local recovered QC history alone
is not externally witnessed fresh, and independent physical operators
and hardware custody remain unevidenced. This remains a CI devnet-only
test; #211/#42 remain P0 OPEN and mainnet NO-GO.

## Live full VM validator-group outage (not physical host reboot)

After the previously proved height-3 two-runner single-process SIGKILL
and protected-journal recovery, the multi-runner workflow adds **a second
and stronger fault**. Both runner VMs independently determine the
scheduled proposer for height 4. The *other* runner then SIGKILLs
**BOTH** of its real V2 validator OS processes, eliminating **100% of
the signing capacity on that VM**. The scheduled proposer remains live
on the surviving VM, holding only 2/4 total validator keys; it must
explicitly return HTTP 503 `insufficient signed QC quorum`.
A same-run public artifact synchronization barrier prevents **any**
signer restart until both VMs independently confirm this nonfinality.

The validator-less VM stays live as a GitHub Actions job so it can
prove its two owner-local Unix control sockets are unreachable. The
SSH/WSS relay and unkeyed observer, if on that VM, remain running;
these do not count as validator keys. Both signer processes then
restart using their **original nonexported P-256 DER keys**, unchanged
durable signing journals, existing certified history and original pinned
libp2p identities. They must replay previous QC-certified height 3
but return an explicit HTTP 503 rather than misrepresent recovery as a
fresh live QC. Both runner groups reauthenticate against the original
four PeerIDs over live tunneled WSS. After a second full barrier they
must finalize and independently converge on a **NEW signed 3/4 QC at
height 4**, with the nonvoting remote observer confirming it.

A third independent GitHub runner verifies all FOUR certified QC
snapshots against the same genesis and pins, all public staged fault
evidence, unique proposer/no-quorum rejection, recovery provenance
and tampered/underquorum negative proof cases. Private signing keys,
signer journals, control socket paths and PID identities never leave
their owner VM.

**Strict claim boundary:** losing every signer *process* on one GitHub
hosted runner VM **does not equal loss of the underlying VM or physical
host**. This harness keeps that GitHub job and its private signer files
alive to restart processes. It cannot prove surviving provider-level
outages, independent physical providers/operators, rollback-resistant
remote key custody, physically adversarial WAN partitions or native
cross-host QUIC. The external SSH/WSS relay remains centralized.
#211/#42 remain OPEN and production mainnet remains NO-GO.

## Live cross-VM network-path cut while ALL signer processes remain alive

The next stage of the same two-runner devnet CI deliberately interrupts
the **actual active SSH reverse-tunnel processes** that carry authenticated
libp2p WSS streams between the two independent GitHub hosted VM kernels.
It does NOT stop any of the four validator OS processes, change their
signer journals, destroy an observer, modify the genesis or rotate keys.

After four independently verified real 3/4 signed-QC block heights and
the previous crash/recovery scenarios, both runner jobs record
unidentifying SHA-256 runtime-process start anchors for their own TWO
live validators, still on QC-certified height 4. They also determine
which VM hosts the scheduled height-5 proposer. Each runner verifies
the identity and exact local port of its own owner-created SSH relay
processes (two on runner A, three on runner B), pinned server SSH
host key and GitHub-run private PID inventory BEFORE safely SIGKILLing
**ONLY those five transport relay processes**. At a public-artifact
barrier BOTH runners must attest zero remaining live relay processes,
the SAME two validator-process anchors, and unchanged certified tip.
The still-live scheduled proposer MUST return HTTP 503 with
`insufficient signed QC quorum`; all four validator processes are
alive, yet only their local 2/4 peers are reachable. No node may
claim height 5 QC during this cut.

ONLY once BOTH jobs publish signed-quorum-refusal evidence may they
re-create fresh, SSH-host-fingerprint-pinned, outbound WSS ingress
tunnels. They exchange NEW ephemeral public relay hostnames, requiring
the EXACT original libp2p PeerIDs, genesis, validator root, private
signer process anchors and original local listener identity. Each
validator reconnects to freshly published remote WSS endpoints and
a second public barrier demands complete restored connectivity
before the next proposal. Genuine 3/4 signed QC height 5 is then
finalized and converges independently on both runner VM groups and
the nonvoting observer. A separate THIRD runner checks ALL five QC
signatures/expected hashes and public staged fault evidence, plus
forged-signature and underquorum negative controls.

**Scope:** This proves a CI-mediated temporary *application WAN data
path* cut/heal for live signed consensus without signer restarts;
it does NOT prove arbitrary Internet partitions, BGP/cloud network
failure, independently operated physical hardware/provider, removal
of the centralized external tunnl.gg relay, remote rollback-proof
custody, or native direct QUIC. The SSH forwarding relay is a single
third-party operator. The validator keys in this lab remain ephemeral
and are not production signers. #211 and #42 remain P0 OPEN,
production mainnet stays NO-GO; no minting or measured production TPS.
