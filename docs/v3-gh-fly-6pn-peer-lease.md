# Zephyr V3 — original GitHub-run Fly 6PN WireGuard peer lease

## Dedicated D1 lease, original-run identity and revocation boundary

A *separate, additive, not-yet-deployed* migration is at
`ci/cloudflare/zephyr-v3-fly-wg-peer-lease-d1.sql`, with real SQLite
regression tests at `ci/cloudflare/test_zephyr_v3_wg_peer_lease.py`.
This targets ONLY the dedicated `FLY_V3_DB` database that already contains
`zephyr_v3_fly_jobs`: never apply it to a CORTEX/Postmaster database,
shared Durable Object, unrelated Cloudflare Worker or a V2 schema.

Every lease is keyed to the exact original OIDC-backed source SHA,
GitHub run/attempt, nonce, existing RUNNING Fly app job, original GH
WireGuard **public** key, and deterministic original-run custom network
and peer names. The original GH private WireGuard key MUST stay only in
the original runner and may never enter the database, provider body,
artifact or Cloudflare logs. An additive partial unique index admits
at most **one non-revoked lease across all concurrent runs**; another
unique constraint refuses reuse of a previous GH public key even
AFTER that run is revoked. Neither database resets nor retrying the
same workflow can silently reinitialize an original-run lease.

The strictly increasing irreversible sequence is:

`RESERVED → ADD_UNCERTAIN → ACTIVE → REVOKE_PENDING → REVOKED`

When provider add results are ambiguous, the alternate mandatory path is
`ADD_UNCERTAIN → REVOKE_PENDING → REVOKED`. D1 triggers enforce
single-revision transitions, immutable original-run identity and short
**admission** deadlines. Even after an admission lease expires, it MUST
remain possible to transition to `REVOKE_PENDING` and `REVOKED` after
an arbitrarily delayed provider recovery: expiry never abandons a peer
or falsely allows a new paid run. Both `CLEANUP_PENDING` and `CLEANED` on the parent Fly app
job are denied while ANY non-revoked peer lease survives. This prevents
an administrative cleanup path from marking an app safely deleted
while a 6PN client credential may still exist. Exact provider readback
timestamps and original gateway/public key are persisted only after
a verified admission; removal is a separate verified lifecycle event.

**IMPORTANT:** D1 timestamps and state flags by themselves are NOT
authenticated Fly inventory: a future provider-aware controller MUST
prove original GitHub OIDC, a one-shot addWireGuardPeer,
two independently retrieved organization identity pins, complete
provider peer inventory keyed by the original GH client public key,
the difference between the returned Fly gateway key and saved GH
client key, exact isolated network membership, and eventually a
real WireGuard+TLS transcript. It MUST reserve the D1 uncertain state
BEFORE any mutation and prove absence by provider readback BEFORE
recording REVOKED and deleting the app. A service-binding origin fence
must prevent callers bypassing the D1 lease by hitting the shared
broker directly. The migration and offline SQLite tests deliberately
make NO Fly API calls, provision NO peer or VM and do NOT change
the deployed Zephyr controller, shared Postmaster/CORTEX Worker or
Cloudflare D1. Passing the test is NEVER mainnet authorization.

For historical source smoke jobs with no peer leases, the original
D1 schema, host safety and provider cleanup remain untouched.
The new table must be applied and the entire public+private broker
path separately audited/deployed before this functionality is usable;
do not infer Fly-WAN readiness from the existence of the table.
