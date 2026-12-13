# V3 Fly 6PN — signed original-run saved CLIENT peer readback (read-only)

**State: source-only; zero provider peer mutations, NO mainnet authorization.**

The next real Zephyr V3 GitHub → Fly private WireGuard experiment needs
three different public-key facts:

1. The GH runner generates the **client** WireGuard private key in
   ephemeral root/runner-only storage, never in the Cloudflare Worker.
   It submits only its canonical, nonzero 32-byte **client public key**
   to Fly's eventual GraphQL AddWireGuardPeerInput.pubkey.
2. The response to addWireGuardPeer contains the DIFFERENT **gateway
   public key** as AddWireGuardPeerPayload.pubkey, required under the
   client configuration's [Peer] PublicKey. The response is not proof
   that Fly persisted the submitted client key.
3. Independently fetched Fly organization.wireGuardPeers.nodes[].pubkey
   must contain the **ORIGINAL GH client public key**, paired with the
   exact original-run peer name and custom network. A gateway key in
   this saved CLIENT inventory is a failure, not a match.

The V3-only isolated controller now provides a source-only
POST /_zephyr/v3/fly/v1/peer-readonly endpoint with exact body fields
sourceSHA, runID, runAttempt, nonce, client_pubkey, phase.
For direct-TCP manual work it also requires the already pinned mode,
cert_b64 and key_b64 identity context. Only one of these phases
is accepted:

- **before-add**: the exact owned app must be the sole member of its
  isolated custom 6PN; no peer may share the target network, original
  scoped peer name OR GH public key in the complete Fly inventory.
- **after-add**: the only target must have EXACT
  name=zephyr-v3-wg-(source12-run10-attempt6-nonce16),
  network=zephyr-v3-6pn-(same scope) and
  pubkey=(original GH client key), with no other same-network member.
- **after-remove**: the complete Fly peer inventory must again show
  no original name, network peer or original GH client key.
  A remove-mutation receipt alone will never satisfy this gate.

All three phases require the original signed GitHub Actions
workflow_dispatch OIDC identity on protected main, pinned repo ID,
SHA, run, attempt and nonce. The **separately pinned main-push
network-readonly workflow cannot call this endpoint**, nor can a PR or
a forged token. The existing dedicated D1 original-run job must be
RUNNING (with exact proven app create, Machine create, Machine ID and
unexpired deadline). No such job means HTTP 404/409 and zero provider
requests. The existing protected original-run workflow's explicit
launch_fly=true gate remains necessary for *any* resource creation.

The controller privately sends the signed immutable context and
original GH **public** key to the existing CORTEX-safe broker. The broker
runs only FIXED REST app/GraphQL org+peer reads and independently
cross-checks the exact Fly GraphQL global organization ID and
**complete** app/peer roster, including unrelated CORTEX records.
Unrelated CORTEX peers in their own network are permitted;
foreign members on the exact Zephyr custom 6PN, renamed original keys,
duplicate keys, incomplete/truncated count, mutated peer name or
wrong client key are 503 NO-GO. Only sanitized booleans return:
never an inventory, org global ID, gateway key, private address, client
key, app name, token or raw GraphQL error body.

**Limitations:** readback proves consistency of provider-reported state
at query time, NOT the GH key's private-key custody, freshness across
replicas, quorum, WebPKI/PQ transport, live UDP handshake, actual
GitHub/Fly physical separation, capability to add/remove a peer, safe
revocation, or network isolation against races between reads.
The new code does not execute addWireGuardPeer or
removeWireGuardPeer and does not change the D1 schema. It adds
zero writes to the original Postmaster/CORTEX Worker routes.

**Next required work:** add a D1-fenced, one-shot original-run peer
mutation with canonical GH public key stored before submission; fixed
Fly GraphQL mutation and independent after-add readback; use the
distinct Fly gateway key for an actual GitHub ↔ Fly kernel WireGuard
handshake with authenticated V3 hybrid TLS, then independently revoke
the exact peer and verify after-remove plus exact-app GET HTTP404.
No mutation is authorized by this source-only gate.

V3 must be the sole future production version; V2 remains
reference/regression only. **MAINNET NO-GO.**


## Explicitly gated GH manual live pre-add step (still no peer creation)

The pre-existing original protected-main GitHub Actions workflow
.github/workflows/v3-fly-machine-source.yml has an explicit manual
workflow_dispatch input launch_fly=true. When someone authorizes it,
the normal, existing D1-fenced workflow can create its ONE Zephyr-only
Fly source-smoke app and VM. Immediately after the controller confirms
that original resource, a new **read-only** step now:

1. Installs the standard WireGuard key-generation utility on the
   genuine original GH-hosted runner, creates ONE ephemeral client
   private key with umask 077 and derives its canonical public key.
   The private key never crosses the runner, Cloudflare or Fly.
2. Invokes scripts/v3-gh-fly-peer-readonly.sh before-add with the
   original nonce and that public key. The script independently
   obtains a signed GitHub OIDC token for the exact run, requires
   complete provider vacancy and matching D1 RUNNING ownership,
   verifies a sanitized receipt and refuses all raw provider material.
3. On success OR failure, the workflow's pre-existing **always**
   exact-app cleanup still requires independent Fly HTTP404 before
   success is reported. The final **always** step deletes the exact
   runner-local WireGuard private key, public key and sanitized receipt
   with an absence check. Existing unrelated keys or routes are
   untouched. No WireGuard interface, gateway, public IP, or provider
   WireGuard peer is ever created by this new step.

This manual step does not run on PR/push. It **does not authorize or
perform Fly app/VM creation by itself**; that remains controlled by the
original manual launch_fly=true gate and the existing job-scoped D1
one-active constraint. Until that separate original manual workflow
is actually invoked and succeeds, the new before-add test is only
source+mock verified, not a physical GH↔Fly network test.

**MAINNET NO-GO.**
