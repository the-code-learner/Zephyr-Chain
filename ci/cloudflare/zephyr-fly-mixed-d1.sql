-- Zephyr-only strict D1 lease for a future 3-GitHub + 1-Fly live V2 signer.
-- NOT a CORTEX schema migration; no changes to any existing D1 tables.
-- This creates NO jobs and does not launch a Fly Machine. Worker not deployed.
CREATE TABLE IF NOT EXISTS compute_zephyr_fly_mixed_v1 (
  id TEXT PRIMARY KEY NOT NULL
    CHECK(length(id)=32 AND id LIKE 'zephyr-v2-mixed-%'),
  state TEXT NOT NULL DEFAULT 'QUEUED'
    CHECK(state IN ('PREPARED','QUEUED','CREATING_APP','APP_CREATED',
                    'RUNNING','CLEANUP_PENDING','CLEANED','FAILED_CLEANED',
                    'CREATE_APP_CONFLICT','CREATE_APP_UNCERTAIN')),
  source_sha TEXT NOT NULL CHECK(length(source_sha)=40),
  run_id INTEGER NOT NULL CHECK(run_id>0),
  run_attempt INTEGER NOT NULL CHECK(run_attempt>0 AND run_attempt<100000),
  nonce TEXT NOT NULL CHECK(length(nonce)=32),
  app_name TEXT NOT NULL UNIQUE
    CHECK(app_name LIKE 'zephyr-v2-mixed-%' AND length(app_name)<=63),
  region TEXT NOT NULL CHECK(length(region)=3),
  worker_version TEXT NOT NULL CHECK(length(worker_version)=36),
  trial_count INTEGER NOT NULL DEFAULT 0 CHECK(trial_count IN (0,1)),
  create_app_http INTEGER,
  create_machine_http INTEGER,
  machine_id TEXT CHECK(machine_id IS NULL OR length(machine_id) BETWEEN 10 AND 36),
  machine_state TEXT,
  created_ms INTEGER NOT NULL CHECK(created_ms>0),
  started_ms INTEGER,
  expires_ms INTEGER NOT NULL CHECK(expires_ms>0),
  last_checked_ms INTEGER,
  finished_ms INTEGER,
  destroy_app_http INTEGER,
  cleanup_check_http INTEGER,
  error_class TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_zephyr_fly_mixed_run_attempt
  ON compute_zephyr_fly_mixed_v1(run_id,run_attempt);
CREATE INDEX IF NOT EXISTS idx_zephyr_fly_mixed_state_expiry
  ON compute_zephyr_fly_mixed_v1(state,expires_ms);
