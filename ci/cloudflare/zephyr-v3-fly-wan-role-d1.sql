-- Apply exactly once, only to the dedicated administrative Zephyr Fly DB.
-- Existing source jobs remain legacy; no upgrade of a running job to WAN.
-- Do not apply to a blockchain, CORTEX or shared jobs database.
ALTER TABLE zephyr_v3_fly_jobs ADD COLUMN lab_role TEXT NOT NULL DEFAULT 'legacy-source'
 CHECK(lab_role IN ('legacy-source','wan-floor'));
CREATE TRIGGER zephyr_v3_fly_job_immutable_role_scope
BEFORE UPDATE ON zephyr_v3_fly_jobs
WHEN NEW.lab_role IS NOT OLD.lab_role OR NEW.id IS NOT OLD.id OR
 NEW.source_sha IS NOT OLD.source_sha OR NEW.run_id IS NOT OLD.run_id OR
 NEW.attempt IS NOT OLD.attempt OR NEW.nonce IS NOT OLD.nonce OR
 NEW.app_name IS NOT OLD.app_name OR NEW.created_ms IS NOT OLD.created_ms OR
 NEW.deadline_ms IS NOT OLD.deadline_ms
BEGIN
 SELECT RAISE(ABORT,'V3_FLY_IMMUTABLE_JOB_ROLE_SCOPE');
END;
CREATE TRIGGER zephyr_v3_fly_wan_job_no_delete
BEFORE DELETE ON zephyr_v3_fly_jobs
WHEN OLD.lab_role='wan-floor'
BEGIN
 SELECT RAISE(ABORT,'V3_FLY_WAN_JOB_AUDIT_MUST_SURVIVE');
END;
CREATE TRIGGER zephyr_v3_fly_wan_lease_requires_role
BEFORE INSERT ON zephyr_v3_fly_wg_peer_leases
WHEN NOT EXISTS (
 SELECT 1 FROM zephyr_v3_fly_jobs p WHERE p.id=NEW.app_job_id
 AND p.lab_role='wan-floor' AND p.state='RUNNING'
 AND p.create_app_http=201 AND p.create_machine_http IN (200,201)
 AND p.machine_id IS NOT NULL AND length(p.machine_id) BETWEEN 10 AND 36
 AND p.machine_id NOT GLOB '*[^0-9a-f]*')
BEGIN
 SELECT RAISE(ABORT,'V3_FLY_WAN_ROLE_OR_MACHINE_NOT_PROVEN');
END;
