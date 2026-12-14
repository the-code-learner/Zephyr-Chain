-- Zephyr V3 research-only SOURCE CONTRACT for future provider-side admission.
-- This is NOT a deployed Cloudflare migration and must ONLY be considered
-- for the dedicated FLY_V3_DB, NEVER the shared Postmaster/CORTEX D1.
-- The signed ML-DSA-65 permit, B GitHub-issued OIDC and independent operator
-- trust anchor MUST be authenticated elsewhere, before invoking this INSERT.
-- A successful INSERT is a one-use reservation, NOT Fly launch authorization.
CREATE TABLE IF NOT EXISTS zephyr_v3_h2_deployment_permit_claims (
  permit_sha256 TEXT PRIMARY KEY NOT NULL
    CHECK(length(permit_sha256)=64 AND permit_sha256 NOT GLOB '*[^0-9a-f]*'),
  source_sha TEXT NOT NULL
    CHECK(length(source_sha)=40 AND source_sha NOT GLOB '*[^0-9a-f]*'),
  source_run TEXT NOT NULL
    CHECK(length(source_run) BETWEEN 1 AND 18 AND
      source_run NOT GLOB '*[^0-9]*' AND substr(source_run,1,1)!='0'),
  source_attempt TEXT NOT NULL
    CHECK(length(source_attempt) BETWEEN 1 AND 18 AND
      source_attempt NOT GLOB '*[^0-9]*' AND substr(source_attempt,1,1)!='0'),
  source_requester_sha256 TEXT NOT NULL
    CHECK(length(source_requester_sha256)=64 AND source_requester_sha256 NOT GLOB '*[^0-9a-f]*'),
  deployment_sha TEXT NOT NULL
    CHECK(length(deployment_sha)=40 AND deployment_sha NOT GLOB '*[^0-9a-f]*'),
  deployment_run TEXT NOT NULL
    CHECK(length(deployment_run) BETWEEN 1 AND 18 AND
      deployment_run NOT GLOB '*[^0-9]*' AND substr(deployment_run,1,1)!='0'),
  deployment_attempt TEXT NOT NULL
    CHECK(length(deployment_attempt) BETWEEN 1 AND 18 AND
      deployment_attempt NOT GLOB '*[^0-9]*' AND substr(deployment_attempt,1,1)!='0'),
  deployment_requester_sha256 TEXT NOT NULL
    CHECK(length(deployment_requester_sha256)=64 AND deployment_requester_sha256 NOT GLOB '*[^0-9a-f]*'),
  operator_authority_sha256 TEXT NOT NULL
    CHECK(length(operator_authority_sha256)=64 AND operator_authority_sha256 NOT GLOB '*[^0-9a-f]*'),
  source_enrollment_sha256 TEXT NOT NULL
    CHECK(length(source_enrollment_sha256)=64 AND source_enrollment_sha256 NOT GLOB '*[^0-9a-f]*'),
  source_packet_sha256 TEXT NOT NULL
    CHECK(length(source_packet_sha256)=64 AND source_packet_sha256 NOT GLOB '*[^0-9a-f]*'),
  valid_from_unix INTEGER NOT NULL CHECK(typeof(valid_from_unix)='integer' AND valid_from_unix>0),
  valid_until_unix INTEGER NOT NULL CHECK(typeof(valid_until_unix)='integer'),
  claimed_unix INTEGER NOT NULL CHECK(typeof(claimed_unix)='integer'),
  CHECK(source_sha=deployment_sha AND source_run!=deployment_run),
  CHECK(source_requester_sha256!=deployment_requester_sha256),
  CHECK(operator_authority_sha256!=source_requester_sha256 AND
        operator_authority_sha256!=deployment_requester_sha256),
  CHECK(valid_until_unix-valid_from_unix BETWEEN 1 AND 1200),
  CHECK(claimed_unix>=valid_from_unix-30 AND claimed_unix<valid_until_unix)
);
-- Prevent freshly signed second permits from reopening the same B OIDC run.
-- Source scope differs from B even when the code SHA is identical.
CREATE UNIQUE INDEX IF NOT EXISTS zephyr_v3_h2_one_claim_per_deployment_run
  ON zephyr_v3_h2_deployment_permit_claims
     (deployment_sha,deployment_run,deployment_attempt);
-- SQLite REPLACE resolves UNIQUE conflicts by internally deleting an old
-- row, which can bypass DELETE triggers when recursive_triggers is OFF.
-- This was reproduced on a disposable real Cloudflare D1 database.
-- Refuse BOTH occupied identities before any conflict-resolution strategy
-- can change the stored claim. RAISE(IGNORE) deliberately preserves the
-- existing gate's one-shot changes=0 acknowledgement on a replay.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_claim_no_replace
  BEFORE INSERT ON zephyr_v3_h2_deployment_permit_claims
  WHEN EXISTS (
    SELECT 1 FROM zephyr_v3_h2_deployment_permit_claims AS existing
    WHERE existing.permit_sha256=NEW.permit_sha256
       OR (existing.deployment_sha=NEW.deployment_sha AND
           existing.deployment_run=NEW.deployment_run AND
           existing.deployment_attempt=NEW.deployment_attempt)
  )
  BEGIN SELECT RAISE(IGNORE); END;
-- These triggers forbid a normal SQL caller from resetting or deleting a
-- used claim; account-level DB restore or privileged schema mutation remains
-- an external governance/antirollback concern, NOT a proved HSM property.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_claim_no_update
  BEFORE UPDATE ON zephyr_v3_h2_deployment_permit_claims
  BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_H2_CLAIM_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_claim_no_delete
  BEFORE DELETE ON zephyr_v3_h2_deployment_permit_claims
  BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_H2_CLAIM_IMMUTABLE'); END;
