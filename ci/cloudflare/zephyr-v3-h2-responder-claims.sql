-- SOURCE ONLY. Install only after original claim and enrollment schemas in
-- a dedicated disposable research DB. Never a migration of a live controller.
CREATE TABLE IF NOT EXISTS zephyr_v3_h2_responder_bound_claims (
  permit_sha256 TEXT PRIMARY KEY NOT NULL,
  source_sha TEXT NOT NULL, source_run TEXT NOT NULL, source_attempt TEXT NOT NULL,
  source_requester_sha256 TEXT NOT NULL, deployment_sha TEXT NOT NULL,
  deployment_run TEXT NOT NULL, deployment_attempt TEXT NOT NULL,
  deployment_requester_sha256 TEXT NOT NULL, operator_authority_sha256 TEXT NOT NULL,
  source_enrollment_sha256 TEXT NOT NULL, source_packet_sha256 TEXT NOT NULL,
  valid_from_unix INTEGER NOT NULL, valid_until_unix INTEGER NOT NULL, claimed_unix INTEGER NOT NULL,
  responder_sha256 TEXT NOT NULL CHECK(length(responder_sha256)=64 AND responder_sha256 NOT GLOB '*[^0-9a-f]*' AND responder_sha256!=printf('%064d',0)),
  responder_grant_sha256 TEXT NOT NULL UNIQUE CHECK(length(responder_grant_sha256)=64 AND responder_grant_sha256 NOT GLOB '*[^0-9a-f]*' AND responder_grant_sha256!=printf('%064d',0)),
  grant_from_unix INTEGER NOT NULL, grant_until_unix INTEGER NOT NULL,
  UNIQUE(deployment_sha,deployment_run,deployment_attempt),
  CHECK(responder_sha256 NOT IN (source_requester_sha256,deployment_requester_sha256,operator_authority_sha256)),
  CHECK(grant_from_unix>=valid_from_unix AND grant_until_unix<=valid_until_unix AND grant_until_unix>grant_from_unix),
  CHECK(claimed_unix>=grant_from_unix AND claimed_unix<grant_until_unix)
) STRICT;
-- Even INSERT OR REPLACE cannot reopen an occupied permit/run/grant.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_responder_claim_no_replace
 BEFORE INSERT ON zephyr_v3_h2_responder_bound_claims
 WHEN EXISTS (SELECT 1 FROM zephyr_v3_h2_deployment_permit_claims AS p WHERE
   p.permit_sha256=NEW.permit_sha256 OR
   (p.deployment_sha=NEW.deployment_sha AND p.deployment_run=NEW.deployment_run AND p.deployment_attempt=NEW.deployment_attempt))
 OR EXISTS (SELECT 1 FROM zephyr_v3_h2_responder_bound_claims AS g WHERE
   g.responder_grant_sha256=NEW.responder_grant_sha256 OR g.permit_sha256=NEW.permit_sha256 OR
   (g.deployment_sha=NEW.deployment_sha AND g.deployment_run=NEW.deployment_run AND g.deployment_attempt=NEW.deployment_attempt))
 BEGIN SELECT RAISE(IGNORE); END;
-- Both records commit or neither does. The original immutable table
-- remains the shared uniqueness fence, including older source-only claims.
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_responder_claim_reserve_original
 AFTER INSERT ON zephyr_v3_h2_responder_bound_claims
 BEGIN
   INSERT INTO zephyr_v3_h2_deployment_permit_claims (permit_sha256,source_sha,source_run,source_attempt,source_requester_sha256,deployment_sha,deployment_run,deployment_attempt,deployment_requester_sha256,operator_authority_sha256,source_enrollment_sha256,source_packet_sha256,valid_from_unix,valid_until_unix,claimed_unix)
   VALUES (NEW.permit_sha256,NEW.source_sha,NEW.source_run,NEW.source_attempt,NEW.source_requester_sha256,NEW.deployment_sha,NEW.deployment_run,NEW.deployment_attempt,NEW.deployment_requester_sha256,NEW.operator_authority_sha256,NEW.source_enrollment_sha256,NEW.source_packet_sha256,NEW.valid_from_unix,NEW.valid_until_unix,NEW.claimed_unix);
   SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'ZEPHYR_V3_H2_ORIGINAL_CLAIM_NOT_RESERVED') END;
 END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_responder_claim_no_update
 BEFORE UPDATE ON zephyr_v3_h2_responder_bound_claims
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_H2_RESPONDER_CLAIM_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_h2_responder_claim_no_delete
 BEFORE DELETE ON zephyr_v3_h2_responder_bound_claims
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_H2_RESPONDER_CLAIM_IMMUTABLE'); END;
