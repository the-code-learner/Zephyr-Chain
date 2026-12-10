-- Zephyr-only additive rendezvous for an opt-in GitHub Actions OIDC -> Fly VM lab.
-- Does NOT modify CORTEX tables, secret bindings, Worker modules or existing
-- compute_zephyr_fly_mixed_v1 leases. Requires authenticated CF D1 install.
CREATE TABLE IF NOT EXISTS compute_zephyr_fly_mixed_rendezvous_v1 (
  id TEXT PRIMARY KEY NOT NULL
    CHECK(length(id)=32 AND id LIKE 'zephyr-v2-mixed-%'),
  relay_host TEXT NOT NULL
    CHECK(length(relay_host) BETWEEN 15 AND 90 AND relay_host LIKE '%.tunnl.gg'),
  source_sha TEXT NOT NULL CHECK(length(source_sha)=40),
  nonce TEXT NOT NULL CHECK(length(nonce)=32),
  run_id INTEGER NOT NULL CHECK(run_id>0),
  run_attempt INTEGER NOT NULL CHECK(run_attempt>0 AND run_attempt<100000),
  requested_ms INTEGER NOT NULL CHECK(requested_ms>0),
  expires_ms INTEGER NOT NULL CHECK(expires_ms>0),
  completed_ms INTEGER,
  state TEXT NOT NULL DEFAULT 'PREPARED'
    CHECK(state IN ('PREPARED','RUNNING','CLEANUP_PENDING','CLEANED','FAILED_CLEANED')),
  FOREIGN KEY(id) REFERENCES compute_zephyr_fly_mixed_v1(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_zephyr_fly_mixed_rendezvous_run
 ON compute_zephyr_fly_mixed_rendezvous_v1(run_id,run_attempt);

-- Separate kill-switch; only the authenticated Cloudflare API operator may
-- pin this to the actual live Worker version AFTER safe additive deployment.
-- ZERO rows means external GitHub OIDC launches are denied by default.
CREATE TABLE IF NOT EXISTS compute_zephyr_fly_mixed_controller_gate_v1 (
  id INTEGER PRIMARY KEY NOT NULL CHECK(id=1),
  approved_version TEXT NOT NULL CHECK(length(approved_version)=36),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
  approved_ms INTEGER NOT NULL CHECK(approved_ms>0)
);

-- Enforce ONE Fly Machine launch lease account-wide for this Zephyr-only
-- experiment, even across concurrently admitted distinct GitHub runs.
-- Ephemeral VM cleanup (CLEANED) automatically releases this unique slot.
CREATE UNIQUE INDEX IF NOT EXISTS idx_zephyr_fly_mixed_one_active_vm
 ON compute_zephyr_fly_mixed_v1 ((1))
 WHERE state IN ('QUEUED','CREATING_APP','APP_CREATED','RUNNING','CLEANUP_PENDING');
