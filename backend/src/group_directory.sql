-- The outbox belongs to the PostgreSQL transaction which changes entitlement.
-- Deliberately no group FK: null-GID retirements and their revision fence outlive group deletion.
CREATE TABLE IF NOT EXISTS directory_group_jobs (
 group_id BIGINT PRIMARY KEY CHECK (group_id > 0),
 revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
 status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','applied','failed')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
 next_try TIMESTAMPTZ NOT NULL DEFAULT now(),
 prepared_hash BYTEA CHECK (octet_length(prepared_hash)=32),
 expires_recheck_on DATE,
 applied_revision BIGINT CHECK (applied_revision > 0 AND applied_revision <= revision),
 applied_gid BIGINT,
 applied_at TIMESTAMPTZ,
 last_failure TEXT CHECK (last_failure IN ('unavailable','directory_conflict','unexpected_receipt','member_limit'))
);
CREATE INDEX IF NOT EXISTS directory_group_jobs_due ON directory_group_jobs(next_try,group_id) WHERE status <> 'applied';
CREATE INDEX IF NOT EXISTS directory_group_jobs_expiring ON directory_group_jobs(expires_recheck_on,group_id) WHERE expires_recheck_on IS NOT NULL;
CREATE OR REPLACE FUNCTION queue_directory_group(n BIGINT) RETURNS void LANGUAGE sql AS $$
 INSERT INTO directory_group_jobs(group_id) VALUES(n)
 ON CONFLICT(group_id) DO UPDATE SET
  revision=directory_group_jobs.revision+1,status='pending',attempts=0,
  next_try=now(),prepared_hash=NULL,expires_recheck_on=NULL,last_failure=NULL
$$;
CREATE OR REPLACE FUNCTION queue_directory_group_record() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  IF OLD.posix_gid IS NOT NULL THEN PERFORM queue_directory_group(OLD.id); END IF;
 ELSIF TG_OP='INSERT' THEN
  IF NEW.posix_gid IS NOT NULL THEN PERFORM queue_directory_group(NEW.id); END IF;
 ELSIF OLD.posix_gid IS DISTINCT FROM NEW.posix_gid THEN
  PERFORM queue_directory_group(NEW.id);
 END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS directory_group_record_changed ON resource_groups;
CREATE TRIGGER directory_group_record_changed AFTER INSERT OR UPDATE OF posix_gid OR DELETE ON resource_groups
 FOR EACH ROW EXECUTE FUNCTION queue_directory_group_record();

CREATE OR REPLACE FUNCTION queue_directory_group_edge() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE old_group BIGINT; new_group BIGINT; n BIGINT;
BEGIN
 IF TG_OP<>'INSERT' THEN old_group:=OLD.group_id; END IF;
 IF TG_OP<>'DELETE' THEN new_group:=NEW.group_id; END IF;
 FOR n IN SELECT id FROM resource_groups
   WHERE posix_gid IS NOT NULL AND (id=old_group OR id=new_group) ORDER BY id
 LOOP PERFORM queue_directory_group(n); END LOOP;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS directory_group_membership_changed ON group_members;
CREATE TRIGGER directory_group_membership_changed AFTER INSERT OR UPDATE OR DELETE ON group_members
 FOR EACH ROW EXECUTE FUNCTION queue_directory_group_edge();
DROP TRIGGER IF EXISTS directory_group_scope_changed ON group_departments;
CREATE TRIGGER directory_group_scope_changed AFTER INSERT OR UPDATE OR DELETE ON group_departments
 FOR EACH ROW EXECUTE FUNCTION queue_directory_group_edge();

CREATE OR REPLACE FUNCTION queue_directory_group_member_account() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
 IF (OLD.username,OLD.uid_number,OLD.role,OLD.department_id,OLD.state,OLD.expires_on,OLD.directory_managed,OLD.migrated)
  IS DISTINCT FROM
    (NEW.username,NEW.uid_number,NEW.role,NEW.department_id,NEW.state,NEW.expires_on,NEW.directory_managed,NEW.migrated)
 THEN
  FOR n IN SELECT g.id FROM resource_groups g JOIN group_members m ON m.group_id=g.id
    WHERE m.user_id=NEW.id AND g.posix_gid IS NOT NULL ORDER BY g.id
  LOOP PERFORM queue_directory_group(n); END LOOP;
 END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS directory_group_member_account_changed ON users;
CREATE TRIGGER directory_group_member_account_changed
 AFTER UPDATE OF username,uid_number,role,department_id,state,expires_on,directory_managed,migrated ON users
 FOR EACH ROW EXECUTE FUNCTION queue_directory_group_member_account();

-- First upgrade backs up currently configured requests, but restarting never overwrites a queue or acknowledgement.
INSERT INTO directory_group_jobs(group_id)
 SELECT id FROM resource_groups WHERE posix_gid IS NOT NULL
 ON CONFLICT(group_id) DO NOTHING;

-- Empty payload, delivered only after the authoritative change commits.
CREATE OR REPLACE FUNCTION wake_directory_group_job() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (OLD.status,OLD.next_try,OLD.expires_recheck_on)
     IS NOT DISTINCT FROM (NEW.status,NEW.next_try,NEW.expires_recheck_on) THEN
   RETURN NEW;
  END IF;
 END IF;
 PERFORM pg_notify('lab_directory_groups','');
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS directory_group_job_wake ON directory_group_jobs;
CREATE TRIGGER directory_group_job_wake
 AFTER INSERT OR UPDATE OF status,next_try,expires_recheck_on ON directory_group_jobs
 FOR EACH ROW EXECUTE FUNCTION wake_directory_group_job();
