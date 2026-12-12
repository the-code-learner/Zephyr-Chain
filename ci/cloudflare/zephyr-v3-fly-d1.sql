-- Dedicated Zephyr V3 Fly source-only lab. NEVER apply to CORTEX/JOBS_DB.
-- Only this standalone V3 controller gets this D1 database.
CREATE TABLE IF NOT EXISTS zephyr_v3_fly_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  source_sha TEXT NOT NULL CHECK(length(source_sha)=40),
  run_id TEXT NOT NULL,
  attempt TEXT NOT NULL,
  nonce TEXT NOT NULL CHECK(length(nonce)=32),
  app_name TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN
    ('CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED','RUNNING',
     'CLEANUP_PENDING','CLEANED')),
  created_ms INTEGER NOT NULL,
  deadline_ms INTEGER NOT NULL,
  checked_ms INTEGER,
  create_app_http INTEGER,
  create_machine_http INTEGER,
  machine_id TEXT,
  machine_state TEXT,
  exit_code INTEGER,
  destroy_app_http INTEGER,
  cleanup_http INTEGER
);
-- One active Fly app across concurrent GitHub run/attempt/nonce invocations.
-- Ambiguous app creation intentionally blocks further launches until reviewed.
CREATE UNIQUE INDEX IF NOT EXISTS zephyr_v3_one_active
  ON zephyr_v3_fly_jobs ((1))
  WHERE state IN ('CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED',
                  'RUNNING','CLEANUP_PENDING');
CREATE INDEX IF NOT EXISTS zephyr_v3_cleanup_by_deadline
  ON zephyr_v3_fly_jobs(state,deadline_ms);
