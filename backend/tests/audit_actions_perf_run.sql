\set ON_ERROR_STOP on
SET ROLE lab_app;
SET statement_timeout='100s';
BEGIN;
CREATE TEMP TABLE audit_perf_trial (op text, iteration int, ms double precision) ON COMMIT DROP;
CREATE FUNCTION pg_temp.native_action_trial(typed boolean)
RETURNS void LANGUAGE plpgsql AS $audit_abba$
DECLARE i int; t timestamptz; at_time timestamptz; actor bigint; dep bigint; rid bigint;
        ids bigint[]; receipts bigint[]; seen bigint; linked bigint; seeded bigint; plan jsonb;
BEGIN
 SELECT id,department_id INTO STRICT actor,dep FROM users WHERE username='audit_fixture_1';
 SELECT id INTO STRICT rid FROM resources WHERE name='Synthetic audit ABBA host';
 IF dep IS NULL OR NOT EXISTS (SELECT 1 FROM resource_departments WHERE resource_id=rid AND department_id=dep) THEN
   RAISE EXCEPTION 'synthetic actor and host do not have the same bound department';
 END IF;
 SELECT count(*) INTO seeded FROM audit a JOIN resource_login_events e ON e.id=a.login_event_id
 WHERE e.user_id=actor AND a.department_id=dep;
 IF seeded<>3000 THEN RAISE EXCEPTION 'expected all 3000 seeded receipt scopes, got %',seeded; END IF;
 FOR i IN 1..145 LOOP
   at_time := '2025-06-10T00:00:00Z'::timestamptz + make_interval(secs=>i*45);
   t := clock_timestamp();
   IF typed THEN
     WITH added AS (
       INSERT INTO audit(occurred_at,actor_id,action_code,target,source_ip)
       SELECT at_time,actor,public.audit_action_code('auth.login'),'synthetic','2001:db8::85'::inet
       FROM generate_series(1,8) RETURNING id
     ) SELECT array_agg(id) INTO ids FROM added;
   ELSE
     WITH added AS (
       INSERT INTO audit(occurred_at,actor_id,action,target,source_ip)
       SELECT at_time,actor,'auth.login','synthetic','2001:db8::85'::inet
       FROM generate_series(1,8) RETURNING id
     ) SELECT array_agg(id) INTO ids FROM added;
   END IF;
   IF cardinality(ids)<>8 THEN RAISE EXCEPTION 'portal write parity failed'; END IF;
   INSERT INTO audit_perf_trial VALUES('portal_write_8',i,1000*extract(epoch FROM clock_timestamp()-t));

   t := clock_timestamp();
   WITH added AS (
     INSERT INTO resource_login_events(occurred_at,user_id,username,user_department_id,resource_id,resource_name,resource_kind,
      source,kind,result,service,event_id,recorded_at,source_ip)
     SELECT at_time,actor,'audit_fixture_1',dep,rid,'Synthetic audit ABBA host','server','pam',
      CASE WHEN n%4=0 THEN 'session' ELSE 'authentication' END,
      CASE WHEN n%4=0 THEN 'success' ELSE 'allowed' END,'sshd',
      CASE WHEN n%4=0 THEN 'synthetic-typed-audit-write-'||i||'-'||n END,at_time,'2001:db8::86'
     FROM generate_series(1,8) s(n) RETURNING id
   ) SELECT array_agg(id) INTO receipts FROM added;
   INSERT INTO audit_perf_trial VALUES('real_receipt_and_audit_write_8',i,1000*extract(epoch FROM clock_timestamp()-t));
   SELECT count(*),count(*) FILTER(WHERE a.department_id=dep)
     INTO linked,seen FROM audit a WHERE a.login_event_id=ANY(receipts);
   IF cardinality(receipts) IS DISTINCT FROM 8 OR linked<>8 OR seen<>8 THEN
     RAISE EXCEPTION 'native raw-to-audit binding: receipts %, linked %, right department %',
       cardinality(receipts),linked,seen;
   END IF;

   t := clock_timestamp();
   SELECT count(*) INTO seen FROM (
     SELECT a.id,a.action FROM audit_history a JOIN users u ON a.actor_id=u.id
     WHERE u.id=actor AND a.department_id=dep AND u.department_id=dep
       AND a.occurred_at>='2025-05-04T00:00:00Z' AND a.occurred_at<'2025-05-05T00:00:00Z'
       AND a.action IN ('auth.login','auth.passkey.login','sso.login')
     ORDER BY a.occurred_at DESC,a.id DESC LIMIT 40
   ) scoped;
   IF seen<>40 THEN RAISE EXCEPTION 'scoped audit report expected 40, got %',seen; END IF;
   INSERT INTO audit_perf_trial VALUES('scoped_portal_label_report_40',i,1000*extract(epoch FROM clock_timestamp()-t));

   -- Populate older low-signal audit rows without a raw receipt. Expired
   -- linked rows in the seed must survive: the production predicate joins
   -- against the existing raw receipt, not its original audit timestamp.
   IF typed THEN
     INSERT INTO audit(occurred_at,actor_id,action_code,target)
       SELECT at_time,actor,x,rid::text FROM unnest(ARRAY[1,1,2]::smallint[]) t(x);
   ELSE
     INSERT INTO audit(occurred_at,actor_id,action,target)
       SELECT at_time,actor,x,rid::text FROM unnest(ARRAY['host.pam.allowed','host.pam.allowed','host.pam.denied']) t(x);
   END IF;
   t := clock_timestamp();
   IF typed THEN
     WITH picked AS (
       SELECT a.id FROM audit a WHERE a.action_code IN (1,2)
         AND a.occurred_at < statement_timestamp() - make_interval(days => (SELECT days FROM resource_login_retention WHERE id=1))
         AND (a.login_event_id IS NULL OR (SELECT true FROM resource_login_events e WHERE e.id=a.login_event_id) IS NULL)
       ORDER BY a.occurred_at,a.id LIMIT 2000 FOR UPDATE OF a SKIP LOCKED)
     DELETE FROM audit WHERE id IN(SELECT id FROM picked);
   ELSE
     WITH picked AS (
       SELECT a.id FROM audit a WHERE a.action IN ('host.pam.allowed','host.pam.denied')
         AND a.occurred_at < statement_timestamp() - make_interval(days => (SELECT days FROM resource_login_retention WHERE id=1))
         AND (a.login_event_id IS NULL OR (SELECT true FROM resource_login_events e WHERE e.id=a.login_event_id) IS NULL)
       ORDER BY a.occurred_at,a.id LIMIT 2000 FOR UPDATE OF a SKIP LOCKED)
     DELETE FROM audit WHERE id IN(SELECT id FROM picked);
   END IF;
   GET DIAGNOSTICS seen=ROW_COUNT;
   IF seen<>3 THEN RAISE EXCEPTION 'native retention should delete three unlinked rows only, got %',seen; END IF;
   INSERT INTO audit_perf_trial VALUES('production_legacy_retention_3',i,1000*extract(epoch FROM clock_timestamp()-t));
   -- Reset only this synthetic batch after measuring the production predicate.
   DELETE FROM audit WHERE id=ANY(ids) OR login_event_id=ANY(receipts);
   DELETE FROM resource_login_events WHERE id=ANY(receipts);
 END LOOP;
 EXECUTE $report_plan$
  EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON)
  SELECT a.id,a.action FROM audit_history a JOIN users u ON a.actor_id=u.id
  WHERE u.id=$1 AND a.department_id=$2 AND u.department_id=$2
    AND a.occurred_at>='2025-05-04T00:00:00Z' AND a.occurred_at<'2025-05-05T00:00:00Z'
    AND a.action IN ('auth.login','auth.passkey.login','sso.login')
  ORDER BY a.occurred_at DESC,a.id DESC LIMIT 40
 $report_plan$ INTO plan USING actor,dep;
 RAISE NOTICE 'report explain actual_rows=% shared_hit=% shared_read=% nodes=%',
   plan->0->'Plan'->>'Actual Rows',plan->0->'Plan'->>'Shared Hit Blocks',plan->0->'Plan'->>'Shared Read Blocks',
   (SELECT string_agg(DISTINCT node #>> '{}',',') FROM jsonb_path_query(plan,'$.**."Node Type"') q(node));
END
$audit_abba$;
SELECT pg_temp.native_action_trial(:'typed');
SELECT op,max(ms) FILTER(WHERE iteration=1)::numeric(12,4) AS fresh_ms,
 count(*) FILTER(WHERE iteration>25) AS warm_samples,
 round((percentile_cont(.5) WITHIN GROUP (ORDER BY ms) FILTER(WHERE iteration>25))::numeric,4) AS warm_p50_ms,
 round((percentile_cont(.95) WITHIN GROUP (ORDER BY ms) FILTER(WHERE iteration>25))::numeric,4) AS warm_p95_ms
FROM audit_perf_trial GROUP BY op ORDER BY op;
ROLLBACK;
