-- SOURCE-ONLY, LAB-ONLY candidate requester enrollment. Never an operational candidate.
-- Never apply to shared Postmaster/CORTEX. No trust-pin or launch authority.
CREATE TABLE IF NOT EXISTS zephyr_v3_b_lab_challenges (
  challenge TEXT PRIMARY KEY NOT NULL CHECK(length(challenge)=64 AND challenge NOT GLOB '*[^0-9a-f]*' AND challenge!=printf('%064d',0)),
  sha TEXT NOT NULL CHECK(length(sha)=40 AND sha NOT GLOB '*[^0-9a-f]*'),
  run TEXT NOT NULL CHECK(length(run) BETWEEN 1 AND 18 AND run NOT GLOB '*[^0-9]*' AND substr(run,1,1)!='0'),
  attempt TEXT NOT NULL CHECK(length(attempt) BETWEEN 1 AND 18 AND attempt NOT GLOB '*[^0-9]*' AND substr(attempt,1,1)!='0'),
  issued_unix INTEGER NOT NULL CHECK(typeof(issued_unix)='integer' AND issued_unix>0),
  expires_unix INTEGER NOT NULL CHECK(typeof(expires_unix)='integer' AND expires_unix-issued_unix=300),
  UNIQUE(run,attempt)
);
CREATE TABLE IF NOT EXISTS zephyr_v3_b_lab_challenge_consumptions (
  challenge TEXT PRIMARY KEY NOT NULL REFERENCES zephyr_v3_b_lab_challenges(challenge),
  requester_sha256 TEXT UNIQUE NOT NULL CHECK(length(requester_sha256)=64 AND requester_sha256 NOT GLOB '*[^0-9a-f]*' AND requester_sha256!=printf('%064d',0)),
  consumed_unix INTEGER NOT NULL CHECK(typeof(consumed_unix)='integer' AND consumed_unix>0),
  oidc_expires_unix INTEGER NOT NULL CHECK(typeof(oidc_expires_unix)='integer' AND consumed_unix<oidc_expires_unix)
);
-- REPLACE must not implicitly delete previously committed rows, even
-- with recursive_triggers disabled (see #436).
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_challenge_no_replace
 BEFORE INSERT ON zephyr_v3_b_lab_challenges
 WHEN EXISTS(SELECT 1 FROM zephyr_v3_b_lab_challenges
   WHERE challenge=NEW.challenge OR (run=NEW.run AND attempt=NEW.attempt))
 BEGIN SELECT RAISE(IGNORE); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_consume_no_replace
 BEFORE INSERT ON zephyr_v3_b_lab_challenge_consumptions
 WHEN EXISTS(SELECT 1 FROM zephyr_v3_b_lab_challenge_consumptions
   WHERE challenge=NEW.challenge OR requester_sha256=NEW.requester_sha256)
 BEGIN SELECT RAISE(IGNORE); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_consume_valid_time
 BEFORE INSERT ON zephyr_v3_b_lab_challenge_consumptions
 WHEN NOT EXISTS(SELECT 1 FROM zephyr_v3_b_lab_challenges
   WHERE challenge=NEW.challenge AND NEW.consumed_unix>=issued_unix
     AND NEW.consumed_unix<expires_unix AND unixepoch()>=issued_unix
     AND unixepoch()<expires_unix AND NEW.consumed_unix=unixepoch()
     AND unixepoch()<NEW.oidc_expires_unix)
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_B_CHALLENGE_EXPIRED_OR_UNKNOWN'); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_challenge_no_update
 BEFORE UPDATE ON zephyr_v3_b_lab_challenges
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_B_CHALLENGE_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_challenge_no_delete
 BEFORE DELETE ON zephyr_v3_b_lab_challenges
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_B_CHALLENGE_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_consume_no_update
 BEFORE UPDATE ON zephyr_v3_b_lab_challenge_consumptions
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_B_CHALLENGE_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS zephyr_v3_b_lab_consume_no_delete
 BEFORE DELETE ON zephyr_v3_b_lab_challenge_consumptions
 BEGIN SELECT RAISE(ABORT,'ZEPHYR_V3_B_CHALLENGE_IMMUTABLE'); END;
