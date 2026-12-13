# Zephyr V3 — exact original-run WireGuard peer revocation source contract

**Source-only; no provider mutation, no Fly spending, no CORTEX edit.**
The fixed mutation spec in
ci/cloudflare/zephyr-v3-fly-6pn-private-contract.mjs
is based on Fly's published GraphQL input schema (superfly/fly-go,
schema.graphql, AddWireGuardPeerInput / RemoveWireGuardPeerInput):

- Original-run WireGuard peer creation takes an explicitly scoped
  organizationId (GraphQL **global** ID, not numeric REST ID),
  exact source/run/attempt/nonce-derived name and isolated network,
  original GitHub-generated canonical 32-byte public key, and fixed region.
  No private key can be sent in the GraphQL request.
- **CRITICAL wire-protocol role distinction:** In the *input* of
  `addWireGuardPeer`, `pubkey` is the original GitHub-generated **client**
  WireGuard public key. In the *response* of that mutation, `pubkey` is
  the Fly **gateway/server** public key; the Fly-generated peer configuration
  installs that returned key as `[Peer] PublicKey`, not as the client
  `[Interface]` key. Before this correction, the source-only receipt
  validator INCORRECTLY demanded equality between these two different
  roles. Any actual WireGuard client would have needed the provider's
  distinct gateway key for an authenticated UDP handshake.
- `verifyPrivatePeerReceipt` now validates a **distinct**, nonzero,
  canonical 32-byte Fly gateway key, the original GH client key as an
  *input* only, the exact custom 6PN network and syntactically valid
  assigned `fdaa:` IPv6 + Fly gateway DNS. The mutation receipt is still
  NOT an independent proof of the provider's saved client key: the
  second read-only `organization.wireGuardPeers.nodes[].pubkey` is
  the original GH-generated CLIENT key and must match that instead.
  A provider echo of the original GH key in the mutation's *server*
  key field now causes explicit NO-GO.
- The source-only `exactPrivatePeerClientWireGuardParameters` helper
  can produce local client configuration **without a private key**:
  assigned `fdaa:` /120 address, the actual returned server public key,
  Fly gateway `:51820`, and only the assigned network's /48 IPv6
  route. It deliberately refuses any default internet route or response
  with extra provider fields. It is not proof of a real tunnel and no
  generated WireGuard config is published to GitHub artifacts.
- **Historical D1-compatible exact app name:** the live controller
  uses `zephyr-v3-fly-<run-tail10>-<nonce8>` for originally owned app
  deletion. The research-only helper had previously invented a longer
  SHA/attempt-bound name *different* from the actually deployed broker.
  It now matches the live D1 app spelling, while the **peer and custom
  network** still use SHA12/run10/attempt6/nonce16. CI cross-checks both
  derivations directly against the deployed controller source.

- **Removal** has only organizationId and **peer name** as binding
  fields. It **does not accept an original public key or network** as
  a guard. A caller-supplied arbitrary name might delete an unrelated
  organization's CORTEX peer, so the removal constructor derives name
  only from an immutable, validated original-run Zephyr V3 plan.
  Never expose a general GraphQL proxy, caller query or alternate name.
- A GraphQL remove receipt can confirm only the exact organization
  object shape, not that the peer has disappeared. That receipt alone
  always reports peer-absence proof **false**.
- A separate COMPLETE provider inventory MUST be authenticated and
  fetched AFTER remove. Every record must contain
  **name, network AND canonical public key**. Require exact total count,
  no cursor, canonical unique names and keys, HTTP 200, no renamed
  original GH public key, no original name on a foreign network and
  **no other peer still occupying the run's custom 6PN**. This prevents
  treating CORTEX's presence on an unrelated network as a collision,
  but rejects any CORTEX peer sharing the Zephyr-only custom network.
  After deleting the original app, additionally require independent
  exact app GET HTTP404. Never infer cleanup from a mutation success
  or a single peer count.

These are deliberately pure constructors and validators. They receive
explicit mock provider evidence in CI but do **not** make real Fly API
requests. Validation does not authenticate a provider response or
guarantee freshness on its own. Use inside the original protected-main
GitHub OIDC workflow and narrow private Postmaster broker only after
the full source/run/nonce/D1 transactional lifecycle is separately
implemented, deployed, and verified. Do not copy the existing Fly
credential from Postmaster or mutate its unrelated CORTEX handlers,
bindings or Durable Object identity.

**Critical blocked remote test:** Fly's account must authorize
isolated-network peer creation. A future explicitly manually authorized
workflow_dispatch launch_fly=true must generate a runner-only key, obtain
exact original-run app + peer permission, read back independent saved peer
name/network/key, prove GH-Fly WireGuard UDP, prove exporter-bound
mutual ML-DSA-65 over TLS1.3 X25519MLKEM768, then remove the exact
peer, independently verify complete peer absence and app HTTP404.
All ambiguous responses must leave an auditable NO-GO state; never
assume ephemeral auto-expiry is revocation. Independently operated
validator key custody/BFT is still unproven.

**Production must be V3 only, with legacy V2 regressions only.
MAINNET NO-GO.**

### Protocol references and security limit

Fly's published GraphQL schema (`superfly/fly-go/schema.graphql`) exposes
`AddWireGuardPeerInput.pubkey` and
`AddWireGuardPeerPayload.pubkey`, both identically spelled. The
community's documented `addWireGuardPeer` API usage and resulting
WireGuard configuration clarify their **different meanings**:
https://community.fly.io/t/create-app-add-wireguard-peer-via-api/1646
and the custom-network example:
https://community.fly.io/t/wireguard-peer-on-custom-network/18382

The live Fly **global GraphQL organization ID** prerequisite was
independently proven and merged in PR #378. We have **not** submitted
either mutation to real Fly, generated a production WireGuard key,
connected GitHub to Fly via UDP, or demonstrated long-lived multi-host
validator custody. The new source-only parameters MUST NOT be sent to
CORTEX or treated as a route to Fly's shared/default organization
network. Use only a future manual source/run-bound V3 isolated-network
lab. **MAINNET NO-GO.**
