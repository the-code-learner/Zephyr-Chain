# V3 exact executed-H1 signed trust-pin admission (source-only)

Four distinct exact values are required before the Fly Go experimental receiver
can accept an original GH executed-H1 packet: H0 checkpoint (including network
and roster), H0 account-state root, H1 account-state root, **H1 block hash**.
A matching account root does not authenticate a particular block commitment.

The `admitSignedExecutedH1Anchors` research helper verifies separately signed,
role-separated FIPS204 ML-DSA-65 parent and tip anchors against TWO
**independently preprovisioned, authenticated** pinned authority public keys,
exact commitments, network/height and role. Authorities must use different
keys; signed tip and parent must agree on network, roster and epoch; fixed
H0→H1 height and no early roster activation. Existing pins are not overwritten.
The usual verifier still independently re-executes the full original signed
wallet transfer and checks scheduled proposer, four original boots, all phase
votes, both indexed 3/4 QCs, polka witnesses and exact final state/hash.

**Trust precondition:** the two authority keys, exact hashes and metadata must
be authenticated OUT OF BAND before any untrusted GH proof arrives. A sender
that self-signs two anchors and supplies matching pins has demonstrated NO
independent authority, operators or custody. Software keys, source-lab funds
and ephemeral GH validators do not constitute a governed public genesis.

**Deployment boundary:** physical Fly `-mode serve` is unchanged. This helper
is NOT called by the Fly CLI, which still disables executed-H1 deployment.
No new Fly Machine, Cloudflare Worker, secret or DNS was used. This is not H2,
globally fenced BFT signing, partition recovery, independent operators,
post-quantum public HTTPS identity, mint, TPS measurement or mainnet GO.
Future production remains V3 only. Parent blockers [#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290),
[#327](https://github.com/the-code-learner/Zephyr-Chain/issues/327),
[#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42) stay OPEN.
