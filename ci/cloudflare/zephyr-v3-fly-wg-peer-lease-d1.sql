-- ADDITIVE migration for the dedicated Zephyr V3 Fly D1 database ONLY.
-- NEVER apply to CORTEX, Postmaster, JOBS_DB, V2 state or any other binding.
-- The lease admission window expires; the revocation obligation NEVER does.
-- This is an administrative one-peer-per-original-run lease fence, NOT
-- authorization for a Fly mutation, proof of Fly inventory, BFT signer CAS,
-- or a post-quantum production identity.
--
-- D1 guards a single pending original GitHub-run client key across retries,
-- VM restarts and other CI runs; ADD_UNCERTAIN must be recorded BEFORE the
-- first GraphQL addWireGuardPeer attempt. An uncertain reply can ONLY move
-- toward revocation, never back to a fresh independent attempt. The caller
-- must independently authenticate Fly readbacks and revoke on all failures.
CREATE TABLE IF NOT EXISTS zephyr_v3_fly_wg_peer_leases (
  lease_id TEXT PRIMARY KEY NOT NULL,
  app_job_id TEXT NOT NULL UNIQUE,
  source_sha TEXT NOT NULL
    CHECK(length(source_sha)=40 AND source_sha NOT GLOB '*[^0-9a-f]*'),
  run_id TEXT NOT NULL CHECK(length(run_id) BETWEEN 1 AND 18
    AND run_id GLOB '[1-9]*' AND run_id NOT GLOB '*[^0-9]*'),
  run_attempt TEXT NOT NULL CHECK(length(run_attempt) BETWEEN 1 AND 18
    AND run_attempt GLOB '[1-9]*' AND run_attempt NOT GLOB '*[^0-9]*'),
  nonce TEXT NOT NULL CHECK(length(nonce)=32
    AND nonce NOT GLOB '*[^0-9a-f]*'),
  -- SQLite can prefilter exact canonical base64 spelling and nonzero keys,
  -- but only the authenticated GH/provider verification can prove that
  -- these 32 bytes are an actual WireGuard client identity.
  client_pubkey TEXT NOT NULL UNIQUE CHECK(
    length(client_pubkey)=44 AND substr(client_pubkey,44,1)='=' AND
    substr(client_pubkey,1,43) NOT GLOB '*[^A-Za-z0-9+/]*' AND
    client_pubkey!='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='),
  network TEXT NOT NULL,
  peer_name TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN
    ('RESERVED','ADD_UNCERTAIN','ACTIVE','REVOKE_PENDING','REVOKED')),
  revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 16),
  created_ms INTEGER NOT NULL CHECK(created_ms>0),
  deadline_ms INTEGER NOT NULL,
  last_phase_ms INTEGER NOT NULL,
  active_readback_ms INTEGER,
  removed_readback_ms INTEGER,
  gateway_pubkey TEXT CHECK(gateway_pubkey IS NULL OR
    (length(gateway_pubkey)=44 AND
      substr(gateway_pubkey,44,1)='=' AND
      substr(gateway_pubkey,1,43) NOT GLOB '*[^A-Za-z0-9+/]*' AND
      gateway_pubkey!='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' AND
      gateway_pubkey!=client_pubkey)),
  CHECK(lease_id=app_job_id),
  CHECK(app_job_id=run_id||'-'||run_attempt||'-'||substr(nonce,1,16)),
  CHECK(network='zephyr-v3-6pn-'||substr(source_sha,1,12)||'-'||
    substr(run_id,-10)||'-'||substr(run_attempt,-6)||'-'||substr(nonce,1,16)),
  CHECK(peer_name='zephyr-v3-wg-'||substr(source_sha,1,12)||'-'||
    substr(run_id,-10)||'-'||substr(run_attempt,-6)||'-'||substr(nonce,1,16)),
  CHECK(deadline_ms>created_ms AND deadline_ms-created_ms<=720000),
  -- A deadline stops NEW peer admissions, never emergency revoke:
  -- revoking an ambiguous/outstanding Fly peer after TTL is REQUIRED to
  -- avoid a permanently stranded provider key and stuck D1 account.
  CHECK(last_phase_ms>=created_ms AND
    (state IN ('REVOKE_PENDING','REVOKED') OR last_phase_ms<=deadline_ms)),
  CHECK(
    (state IN ('RESERVED','ADD_UNCERTAIN') AND
      gateway_pubkey IS NULL AND active_readback_ms IS NULL AND
      removed_readback_ms IS NULL) OR
    (state='ACTIVE' AND gateway_pubkey IS NOT NULL AND
      active_readback_ms IS NOT NULL AND removed_readback_ms IS NULL) OR
    (state='REVOKE_PENDING' AND removed_readback_ms IS NULL) OR
    (state='REVOKED' AND removed_readback_ms IS NOT NULL)
  ),
  FOREIGN KEY(app_job_id) REFERENCES zephyr_v3_fly_jobs(id) ON DELETE RESTRICT
);

-- Exactly ONE non-revoked original-run Fly peer lease in this Zephyr-only D1
-- account, including ambiguous ADD_UNCERTAIN and failed REVOKE_PENDING.
-- The old source-smoke Fly app constraint remains independently enforced.
CREATE UNIQUE INDEX IF NOT EXISTS zephyr_v3_fly_wg_one_nonrevoked
  ON zephyr_v3_fly_wg_peer_leases ((1))
  WHERE state!='REVOKED';

CREATE INDEX IF NOT EXISTS zephyr_v3_fly_wg_lease_deadlines
  ON zephyr_v3_fly_wg_peer_leases(state,deadline_ms);

-- Do not depend on SQLite PRAGMA foreign_keys: explicitly prove an
-- already RUNNING, exact-run, source/nonce-owned original Zephyr app job.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_fly_wg_only_original_running
BEFORE INSERT ON zephyr_v3_fly_wg_peer_leases
BEGIN
  SELECT CASE WHEN NEW.state!='RESERVED' OR NEW.revision!=1 OR
    NEW.last_phase_ms!=NEW.created_ms OR
    NEW.gateway_pubkey IS NOT NULL OR
    NEW.active_readback_ms IS NOT NULL OR
    NEW.removed_readback_ms IS NOT NULL OR
    (SELECT COUNT(*) FROM zephyr_v3_fly_jobs WHERE
      id=NEW.app_job_id AND state='RUNNING' AND
      source_sha=NEW.source_sha AND run_id=NEW.run_id AND
      attempt=NEW.run_attempt AND nonce=NEW.nonce AND
      deadline_ms>=NEW.deadline_ms AND created_ms<=NEW.created_ms
    )!=1
  THEN RAISE(ABORT,'V3_WG_NO_GO_NO_EXACT_RUNNING_SOURCE_JOB') END;
END;

-- Immutable original GitHub source/run identity, original client key, custom
-- network/peer names, short TTL and creation pin. Never transfer a lease to
-- a new user, another CORTEX app, or a later GitHub run by UPDATE.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_fly_wg_immutable_identity
BEFORE UPDATE ON zephyr_v3_fly_wg_peer_leases
WHEN NEW.lease_id IS NOT OLD.lease_id OR
     NEW.app_job_id IS NOT OLD.app_job_id OR
     NEW.source_sha IS NOT OLD.source_sha OR
     NEW.run_id IS NOT OLD.run_id OR
     NEW.run_attempt IS NOT OLD.run_attempt OR
     NEW.nonce IS NOT OLD.nonce OR
     NEW.client_pubkey IS NOT OLD.client_pubkey OR
     NEW.network IS NOT OLD.network OR
     NEW.peer_name IS NOT OLD.peer_name OR
     NEW.created_ms IS NOT OLD.created_ms OR
     NEW.deadline_ms IS NOT OLD.deadline_ms
BEGIN
  SELECT RAISE(ABORT,'V3_WG_NO_GO_IMMUTABLE_ORIGINAL_CLIENT_IDENTITY');
END;

CREATE TRIGGER IF NOT EXISTS zephyr_v3_fly_wg_monotonic_transition
BEFORE UPDATE ON zephyr_v3_fly_wg_peer_leases
WHEN NEW.revision!=OLD.revision+1 OR
     NEW.last_phase_ms<OLD.last_phase_ms OR
     NOT (
       (OLD.state='RESERVED' AND NEW.state='ADD_UNCERTAIN') OR
       (OLD.state='ADD_UNCERTAIN' AND NEW.state='ACTIVE') OR
       (OLD.state='ADD_UNCERTAIN' AND NEW.state='REVOKE_PENDING') OR
       (OLD.state='ACTIVE' AND NEW.state='REVOKE_PENDING') OR
       (OLD.state='REVOKE_PENDING' AND NEW.state='REVOKED')
     ) OR
     (NEW.gateway_pubkey IS NOT OLD.gateway_pubkey AND
       NOT (OLD.state='ADD_UNCERTAIN' AND NEW.state='ACTIVE')) OR
     (NEW.active_readback_ms IS NOT OLD.active_readback_ms AND
       NOT (OLD.state='ADD_UNCERTAIN' AND NEW.state='ACTIVE')) OR
     (NEW.removed_readback_ms IS NOT OLD.removed_readback_ms AND
       NOT (OLD.state='REVOKE_PENDING' AND NEW.state='REVOKED')) OR
     (NEW.state='ACTIVE' AND
       (NEW.active_readback_ms<NEW.last_phase_ms OR
        NEW.active_readback_ms>NEW.deadline_ms)) OR
     (NEW.state='REVOKED' AND
       (NEW.removed_readback_ms<NEW.last_phase_ms OR
        (NEW.active_readback_ms IS NOT NULL AND
         NEW.removed_readback_ms<NEW.active_readback_ms)))
BEGIN
  SELECT RAISE(ABORT,'V3_WG_NO_GO_NONMONOTONIC_OR_UNVERIFIED_TRANSITION');
END;

-- Never delete the high-water audit lease or "re-arm" a revoked original
-- GH client with the same workflow identity. New independent CI runs can
-- create a NEW lease only AFTER the prior one reached REVOKED.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_fly_wg_no_delete
BEFORE DELETE ON zephyr_v3_fly_wg_peer_leases
BEGIN
  SELECT RAISE(ABORT,'V3_WG_NO_GO_LEASE_AUDIT_MUST_SURVIVE');
END;

-- A provider-cleanup path must not even START parent-app cleanup while
-- its EXACT original GH client may still hold a Fly WireGuard peer.
-- Existing source-smoke never inserts a peer lease, so remains unchanged.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_fly_wg_revoke_before_app_cleanup
BEFORE UPDATE OF state ON zephyr_v3_fly_jobs
WHEN NEW.state IN ('CLEANUP_PENDING','CLEANED') AND
  EXISTS (SELECT 1 FROM zephyr_v3_fly_wg_peer_leases
          WHERE app_job_id=OLD.id AND state!='REVOKED')
BEGIN
  SELECT RAISE(ABORT,'V3_WG_NO_GO_REVOKE_PEER_BEFORE_APP_CLEANUP');
END;
