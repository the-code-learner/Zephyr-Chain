# V3 provider independence — P0 release boundary

**Decision, 15 December 2026:** production Zephyr V3 nodes, validators, ledger,
consensus, peer transport, wallet Citizen, transaction admission and wallet
checkpoint verification must operate independently of Cloudflare D1,
Cloudflare Workers, GitHub Actions/OIDC and Fly.io. Providers may host ordinary
nodes or supply optional infrastructure; they cannot be mandatory protocol
authorities, signing coordinators, bootstrap roots of trust, wallet state
services, or data-plane relays.

| Layer | Portable production requirement | Present research status |
| --- | --- | --- |
| Consensus and execution | Independently operated V3 nodes; deterministic replicated state, cryptographic consensus and authenticated genesis | Bounded Go proofs and laboratory signers, not full production BFT |
| Wallet Citizen | Local keys and verified state/proofs; authenticated chain-derived trust; user-controlled storage and recovery | Offline proof verification and local fenced Linux store; experimental compact council certificates and local exact floor pins do not establish production finality/freshness |
| Validator anti-equivocation | Durable protected signing state; independent trust/custody and recovery, no mandatory SaaS | Fenced journal and CAS research; operator-controlled antirollback design remains P0 |
| Peer networking | Direct authenticated peer transport, independent of provider identity | Real hybrid TLS loopback/PID experiments and prior bounded WAN research; full executed WAN BFT remains open |
| Administrative test infrastructure | Optional, isolated, replaceable | D1 atomic enrollment/claim/CAS probes and GitHub/Fly control-plane experiments only |

D1 in the compact-wallet remote CAS research (#455) is a test of monotonic
record updates and Go/native WebCrypto interoperability, **not an approved
wallet service**. A separately authenticated floor in the current research
API is a prerequisite, not a production design selecting a central operator
or remote database. Production freshness, finality and rollback recovery
must be based on an independently reviewed protocol/locally protected
trust model, with no compulsory provider, remote verifier or council
checkpoint service. Experimental threshold checkpoints are not yet signed
consensus state roots. Do not silently make them authoritative.

D1 in the GH/Fly admission research (#447/#458) is administrative one-shot
deployment bookkeeping only. The GH OIDC identity and B permit/responder
grant authorize a *disposable infrastructure experiment*, not admission
to the public P2P network or membership of a consensus roster. Keep such
code isolated from portable packages. Fly API credentials remain outside
GitHub repository/secrets/actions. No changes to shared infrastructure.

## Enforceable acceptance gate

A dedicated CI job installs the pinned Go toolchain, then uses a new Linux
network namespace with only loopback, no default route and no external
interfaces. Runs as the ordinary runner user, with an empty environment
except local build paths/toolchain and explicit offline settings. The
module has no third-party dependency requirements today. The dependency
gate checks the selected portable package transitive import graph
against standard library and an explicit allowlist of local portable
packages, rejecting any external module or administrative command.
Negative fixtures verify the dependency checker rejects unexpected
packages. The gate builds and runs the actual portable cryptographic
core, read-only verifier and peer/signer labs within that namespace.
No provider credentials, external DNS/HTTP, module downloads or shared
database are needed by those tests. GitHub only supplies the CI machine
and initial toolchain/checkout. A pass establishes this limited
dependency/functional boundary, not the existence of a production node,
wallet, finality, persistent external antirollback service, or
provider-independent WAN test.

Next P0: replace research-only centralized floor assumptions with a
reviewed portable chain/checkpoint verification and protected local
signing-state design; run real multi-host consensus under loss,
partition, restart and independently held operator identities. Require
a self-hosted run independent of GitHub/Fly/Cloudflare before public
release. V2 remains isolated nonproduction reference; V3 is the sole
production target. Mainnet **NO-GO**.
