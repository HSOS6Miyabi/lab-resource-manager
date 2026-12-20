\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE lab_app;
SET LOCAL statement_timeout='45s';
CREATE FUNCTION pg_temp.require(ok boolean,label text) RETURNS text LANGUAGE plpgsql AS $$
BEGIN IF ok IS DISTINCT FROM true THEN RAISE EXCEPTION 'typed audit assertion failed: %',label; END IF; RETURN label; END $$;
SELECT pg_temp.require((SELECT atttypid='smallint'::regtype AND attnotnull FROM pg_attribute
   WHERE attrelid='audit'::regclass AND attname='action_code' AND NOT attisdropped)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='audit'::regclass AND attname='action' AND NOT attisdropped),
 'native_application_fresh_audit_uses_one_smallint_not_repeated_text');
SELECT pg_temp.require(EXISTS(SELECT 1 FROM audit a JOIN audit_action_labels c ON c.code=a.action_code
 WHERE c.label='auth.login' AND a.actor_id=(SELECT id FROM users WHERE username='imageqa')),
 'existing_real_HTTP_password_login_wrote_exact_typed_audit');
SELECT pg_temp.require(NOT has_table_privilege('lab_provider','audit_actions_readable','SELECT')
 AND NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='audit_actions_readable'
 AND column_name IN('actor_id','target','source_ip','client'))
 AND (SELECT reloptions @> ARRAY['security_invoker=true'] FROM pg_class WHERE oid='audit_actions_readable'::regclass),
 'readable_db_projection_has_invoker_permissions_no_personal_fields');
-- Test historical shape in this one disposable transaction. Restore the exact
-- legacy scope view while adding the duplicated strings for migration.
ALTER TABLE audit ADD COLUMN action text;
UPDATE audit a SET action=l.label FROM audit_action_labels l WHERE l.code=a.action_code;
ALTER TABLE audit ALTER COLUMN action SET NOT NULL;
CREATE OR REPLACE VIEW audit_history AS
 SELECT a.id,coalesce(e.occurred_at,a.occurred_at) AS occurred_at,a.actor_id,a.action,a.target,a.department_id,
        coalesce(e.occurrences,1::bigint) AS occurrences,coalesce(e.first_occurred_at,a.occurred_at) AS first_occurred_at,
        coalesce(e.source_ip,a.source_ip) AS source_ip,coalesce(e.client,a.client) AS client
 FROM audit a LEFT JOIN resource_login_events e ON e.id=a.login_event_id
 WHERE (a.login_event_id IS NOT NULL OR a.action NOT IN ('host.pam.allowed','host.pam.denied','auth.login','auth.passkey.login','sso.login'))
   AND (e.source IS DISTINCT FROM 'pam' OR e.user_id IS NULL)
 UNION ALL
 SELECT a.id,p.occurred_at,a.actor_id,a.action,a.target,a.department_id,p.occurrences,p.first_occurred_at,
        coalesce(e.source_ip,a.source_ip),coalesce(e.client,a.client)
 FROM pam_activity p JOIN audit a ON a.login_event_id=p.id JOIN resource_login_events e ON e.id=p.id
 UNION ALL
 SELECT max(id),max(occurred_at),actor_id,action,target,department_id,count(*),min(occurred_at),source_ip,client
 FROM audit WHERE login_event_id IS NULL AND action IN ('host.pam.allowed','host.pam.denied','auth.login','auth.passkey.login','sso.login')
 GROUP BY actor_id,action,target,department_id,source_ip,client,date_bin('5 minutes',occurred_at,timestamptz '2000-01-01 00:00:00+00');
DROP VIEW public.audit_actions_readable;
ALTER TABLE public.audit DROP COLUMN action_code;
CREATE INDEX IF NOT EXISTS resource_login_pam_legacy_retention
 ON audit(occurred_at,id) WHERE action IN ('host.pam.allowed','host.pam.denied');
-- Preserve the department at event time. No later user move reattributes historical audit.
CREATE OR REPLACE FUNCTION audit_department() RETURNS trigger LANGUAGE plpgsql AS $legacy_audit_department$ DECLARE n BIGINT; BEGIN
 IF NEW.department_id IS NOT NULL THEN RETURN NEW;END IF;
 IF NEW.target~'^[0-9]{1,18}
 VALUES ('2025-07-15T03:02:00Z',NULL,'fixture.旧动作','fixture.legacy',NULL,'2001:db8::85'),
        ('2025-07-15T03:03:00Z',NULL,'fixture.旧动作','fixture.legacy2','synthetic',NULL),
        ('2025-07-15T03:12:00Z',NULL,'host.pam.denied','fixture.aggregate',NULL,NULL),
        ('2025-07-15T03:12:01Z',NULL,'host.pam.denied','fixture.aggregate',NULL,NULL);
CREATE TEMP TABLE old_action_rows ON COMMIT DROP AS SELECT id,occurred_at,actor_id,action,target,department_id,login_event_id,source_ip,client FROM audit;
CREATE TEMP TABLE old_audit_history ON COMMIT DROP AS SELECT * FROM audit_history;
CREATE TEMP TABLE old_audit_keys ON COMMIT DROP AS SELECT * FROM audit_event_keys;
 THEN
  n:=NEW.target::bigint;
  IF NEW.action LIKE 'application.%' OR NEW.action LIKE 'renewal.%' THEN SELECT department_id INTO NEW.department_id FROM applications WHERE id=n;
  ELSIF NEW.action LIKE 'user.%' THEN SELECT lab_membership(role,department_id) INTO NEW.department_id FROM users WHERE id=n;
  ELSIF NEW.action LIKE 'lab.%' THEN SELECT department_id INTO NEW.department_id FROM labs WHERE id=n;
  ELSIF NEW.action LIKE 'group.%' THEN SELECT department_id INTO NEW.department_id FROM resource_groups WHERE id=n;
  ELSIF NEW.action LIKE 'resource.%' OR NEW.action LIKE 'host.%' THEN SELECT CASE WHEN count(*)=1 THEN min(department_id) END INTO NEW.department_id FROM resource_departments WHERE resource_id=n;
  END IF;
 END IF;
 IF NEW.department_id IS NULL AND NEW.actor_id IS NOT NULL THEN SELECT lab_membership(role,department_id) INTO NEW.department_id FROM users WHERE id=NEW.actor_id;END IF;
 RETURN NEW;END $legacy_audit_department$;
DROP TRIGGER IF EXISTS audit_department ON audit;
CREATE TRIGGER audit_department BEFORE INSERT ON audit FOR EACH ROW EXECUTE FUNCTION audit_department();
INSERT INTO audit(occurred_at,actor_id,action,target,client,source_ip)
 VALUES ('2025-07-15T03:02:00Z',NULL,'fixture.旧动作','fixture.legacy',NULL,'2001:db8::85'),
        ('2025-07-15T03:03:00Z',NULL,'fixture.旧动作','fixture.legacy2','synthetic',NULL),
        ('2025-07-15T03:12:00Z',NULL,'host.pam.denied','fixture.aggregate',NULL,NULL),
        ('2025-07-15T03:12:01Z',NULL,'host.pam.denied','fixture.aggregate',NULL,NULL);
CREATE TEMP TABLE old_action_rows ON COMMIT DROP AS SELECT id,occurred_at,actor_id,action,target,department_id,login_event_id,source_ip,client FROM audit;
CREATE TEMP TABLE old_audit_history ON COMMIT DROP AS SELECT * FROM audit_history;
CREATE TEMP TABLE old_audit_keys ON COMMIT DROP AS SELECT * FROM audit_event_keys;
CREATE TEMP TABLE audit_chunk_files_before ON COMMIT DROP AS
 SELECT format('%I.%I',chunk_schema,chunk_name) AS name,pg_relation_filenode(format('%I.%I',chunk_schema,chunk_name)::regclass) AS inode
 FROM timescaledb_information.chunks WHERE hypertable_schema='public' AND hypertable_name='audit';

CREATE TEMP TABLE audit_storage_perf(variant text,op text,n integer,ms double precision) ON COMMIT DROP;
CREATE FUNCTION pg_temp.audit_storage_sample(variant text)
RETURNS void LANGUAGE plpgsql AS $audit_perf$
DECLARE i integer; at_time timestamptz; t timestamptz; actor bigint; ids bigint[]; seen bigint;
BEGIN
 SELECT id INTO STRICT actor FROM users WHERE username='imageqa';
 FOR i IN 1..145 LOOP
  at_time:='2025-09-19T10:00:00Z'::timestamptz + make_interval(secs=>i*30);
  t:=clock_timestamp();
  IF variant='old' THEN
    WITH added AS (
      INSERT INTO audit(occurred_at,actor_id,action,target,source_ip)
      SELECT at_time,actor,CASE WHEN n<4 THEN 'auth.login' WHEN n<7 THEN 'host.pam.allowed'
           ELSE 'fixture.event' END,'synthetic','2001:db8::86'::inet
      FROM generate_series(1,8) AS s(n) RETURNING id
    ) SELECT array_agg(id) INTO ids FROM added;
  ELSE
    WITH added AS (
      INSERT INTO audit(occurred_at,actor_id,action_code,target,source_ip)
      SELECT at_time,actor,public.audit_action_code(CASE WHEN n<4 THEN 'auth.login' WHEN n<7 THEN 'host.pam.allowed'
           ELSE 'fixture.event' END),'synthetic','2001:db8::86'::inet
      FROM generate_series(1,8) AS s(n) RETURNING id
    ) SELECT array_agg(id) INTO ids FROM added;
  END IF;
  INSERT INTO audit_storage_perf VALUES(variant,'audit_write_batch_8',i,1000*extract(epoch FROM clock_timestamp()-t));

  t:=clock_timestamp();
  SELECT count(*) INTO seen FROM (
    SELECT id, action FROM audit_history
    WHERE actor_id=actor AND occurred_at>=at_time AND occurred_at<at_time+interval '20 second'
      AND action IN ('auth.login','host.pam.allowed','fixture.event')
    ORDER BY occurred_at DESC,id DESC LIMIT 40) scoped;
  IF seen<>4 THEN RAISE EXCEPTION 'synthetic scoped audit report lost label parity (%)',seen; END IF;
  INSERT INTO audit_storage_perf VALUES(variant,'actor_time_label_report',i,1000*extract(epoch FROM clock_timestamp()-t));

  t:=clock_timestamp();
  IF variant='old' THEN
    DELETE FROM audit WHERE id=ANY(ids)
      AND action IN ('host.pam.allowed','host.pam.denied');
  ELSE
    DELETE FROM audit WHERE id=ANY(ids) AND action_code IN (1,2);
  END IF;
  GET DIAGNOSTICS seen=ROW_COUNT;
  IF seen<>3 THEN RAISE EXCEPTION 'synthetic audit retention selected different rows'; END IF;
  INSERT INTO audit_storage_perf VALUES(variant,'targeted_audit_retention_batch_3',i,1000*extract(epoch FROM clock_timestamp()-t));
  DELETE FROM audit WHERE id=ANY(ids);
 END LOOP;
END
$audit_perf$;
SELECT pg_temp.audit_storage_sample('old');
