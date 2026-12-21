-- Isolated plan-only fixture; exact original view definitions are installed by the review workflow.
-- No new index, no app session, no authorization change, no real users or network.
BEGIN;
SET LOCAL TIME ZONE 'UTC';
DO $$
BEGIN
 IF current_database() <> 'lrm_wvm_log_view_plan_b54c276'
    OR (SELECT count(*) FROM timescaledb_information.hypertables
        WHERE hypertable_schema='public' AND hypertable_name IN ('audit','resource_login_events'))<>2
    OR EXISTS(SELECT 1 FROM resource_login_events) OR EXISTS(SELECT 1 FROM audit) THEN
   RAISE EXCEPTION 'exact empty disposable log fixture required';
 END IF;
END $$;
INSERT INTO departments(id,name) SELECT 98000+g,'synthetic-department-'||g FROM generate_series(1,3) g;
INSERT INTO users(id,username,real_name,role,state,department_id,resource_log_scope_since)
 SELECT 98100+g,'synthetic-user-'||g,'Synthetic fixture','member','active',98001+(g%3),'2001-01-01 00:00:00Z'::timestamptz FROM generate_series(1,128) g;
INSERT INTO resources(id,name,kind)
 SELECT 98300+g,'synthetic-resource-'||g,CASE WHEN g<=64 THEN 'server' ELSE 'application' END FROM generate_series(1,128) g;
-- Mostly raw, ordinary application authorization observations over 12 weeks,
-- plus a smaller known PAM rollup population and old portal history.
INSERT INTO resource_login_events(recorded_at,occurred_at,user_id,username,user_department_id,resource_id,resource_name,resource_kind,
 source,kind,result,service,source_ip,client)
 SELECT stamp,stamp,98101+(g%128),'synthetic-user-'||(1+g%128),98001+((1+g%128)%3),
 98365+(g%64),'synthetic-resource-'||(65+g%64),'application',
 'sso_gate','authorization',CASE WHEN g%7=0 THEN 'denied' ELSE 'allowed' END,'sso_gate',
 CASE WHEN g%19=0 THEN NULL ELSE ('2001:db8::'||to_hex(1+g%2048))::inet END,'synthetic'
 FROM (SELECT g,date_trunc('week',now())-((g%84)+1)*interval '1 day'+(g%4)*interval '1 hour' AS stamp FROM generate_series(1,20000) g) seeded;
INSERT INTO resource_login_events(recorded_at,occurred_at,user_id,username,user_department_id,resource_id,resource_name,resource_kind,
 source,kind,result,service,source_ip,event_id,client)
 SELECT stamp,stamp,98101+(g%128),'synthetic-user-'||(1+g%128),98001+((1+g%128)%3),
 98301+(g%64),'synthetic-resource-'||(1+g%64),'server','pam','session','success','sshd',
 ('2001:db8::'||to_hex(1+g%2048))::inet,'synthetic-receipt-'||g,'synthetic'
 FROM (SELECT g,date_trunc('week',now())-((g%84)+1)*interval '1 day'+(g%4)*interval '1 hour' AS stamp FROM generate_series(1,256) g) seeded;
INSERT INTO audit(occurred_at,actor_id,action,target,department_id,source_ip,client)
 SELECT date_trunc('week',now())-((g%84)+1)*interval '1 day',98101+(g%128),'auth.login','synthetic',
 98001+((1+g%128)%3),('2001:db8::'||to_hex(1+g%2048))::inet,'synthetic'
 FROM generate_series(1,256) g;
-- Assert full original view is present and includes each relevant branch.
DO $$
DECLARE raw_count bigint; rollup_count bigint; portal_count bigint;
BEGIN
 SELECT count(*) INTO raw_count FROM resource_history WHERE source='sso_gate';
 SELECT count(*) INTO rollup_count FROM resource_history WHERE source='pam';
 SELECT count(*) INTO portal_count FROM audit_history WHERE action='auth.login';
 IF raw_count<>20000 OR rollup_count=0 OR portal_count=0 THEN RAISE EXCEPTION 'whole-view fixture missing branch'; END IF;
 RAISE NOTICE 'fixture raw=% pam=% portal=%',raw_count,rollup_count,portal_count;
END $$;
ANALYZE resource_login_events;
ANALYZE audit;
ANALYZE pam_rollups;

-- Exact resource_history and portal-history union, production-style filtered/picked
-- materialization and pagination. Scope here is only a fixed synthetic label;
-- this is an execution-plan fixture, not an authorization or HTTP test.
CREATE FUNCTION pg_temp.fixture_plan(label text, where_sql text, days int) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q text; p jsonb; n jsonb; start_at timestamptz := date_trunc('week',now()) - days*interval '1 day';
end_at timestamptz := date_trunc('week',now());
BEGIN
 q := format($query$
 WITH history AS NOT MATERIALIZED (
  SELECT * FROM resource_history WHERE occurred_at >= %L::timestamptz AND occurred_at <= %L::timestamptz
  UNION ALL SELECT -a.id,a.occurred_at,u.id,u.username,a.department_id,
   CASE WHEN a.first_occurred_at>=u.resource_log_scope_since THEN u.lab_id END,NULL::bigint,
   '资源中心','portal','portal','login','success',a.action,a.source_ip,a.occurrences,a.first_occurred_at,a.client
  FROM audit_history a JOIN users u ON u.id=a.actor_id
  WHERE a.action IN ('auth.login','auth.passkey.login','sso.login')
    AND a.occurred_at>=now()-make_interval(days=>(SELECT days FROM resource_login_retention WHERE id=1))
    AND a.occurred_at >= %L::timestamptz AND a.occurred_at <= %L::timestamptz
 ), filtered AS MATERIALIZED (SELECT e.id,e.occurred_at AS sort_key FROM history e WHERE %s),
 picked AS (SELECT id,sort_key FROM filtered ORDER BY sort_key DESC NULLS LAST,id DESC LIMIT 50 OFFSET 0)
 SELECT jsonb_build_object('items',COALESCE((
   SELECT jsonb_agg(jsonb_build_object(
     'id',e.id,'occurred_at',e.occurred_at,'occurrences',e.occurrences,
     'first_occurred_at',coalesce(e.first_occurred_at,e.occurred_at),'user_id',e.user_id,'username',e.username,
     'real_name',(SELECT person.real_name FROM users person WHERE person.id=e.user_id),
     'has_avatar',false,'resource_id',e.resource_id,'resource_name',e.resource_name,
     'resource_kind',e.resource_kind,'source',e.source,'kind',e.kind,'result',e.result,
     'service',e.service,'source_ip',host(e.source_ip),'client',e.client
   ) ORDER BY p.sort_key DESC NULLS LAST,p.id DESC) FROM picked p JOIN history e ON e.id=p.id),'[]'::jsonb),
   'total',(SELECT count(*) FROM filtered))
 $query$,start_at,end_at,start_at,end_at,where_sql);
 EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) '||q INTO p;
 WITH RECURSIVE nodes(v) AS (
  SELECT p->0->'Plan'
  UNION ALL SELECT child FROM nodes CROSS JOIN LATERAL jsonb_array_elements(COALESCE(v->'Plans','[]'::jsonb)) child
 )
 SELECT jsonb_build_object('node_count',count(*),
   'scan_groups',COALESCE(jsonb_agg(jsonb_build_object('type',v->>'Node Type',
       'relation',v->>'Relation Name','index',v->>'Index Name','loops',v->'Actual Loops',
       'rows',v->'Actual Rows','removed',v->'Rows Removed by Filter',
       'hit',v->'Shared Hit Blocks','read',v->'Shared Read Blocks'))
       FILTER(WHERE v ? 'Relation Name' OR v ? 'Index Name' ),'[]'::jsonb))
 INTO n FROM nodes;
 RETURN jsonb_build_object('case',label,'days',days,'execution_ms',p->0->'Execution Time',
  'planning_ms',p->0->'Planning Time','root_hits',p->0->'Plan'->'Shared Hit Blocks',
  'root_reads',p->0->'Plan'->'Shared Read Blocks','plan',n);
END $$;
SELECT pg_temp.fixture_plan('global-default','true',7);
SELECT pg_temp.fixture_plan('resource-date','e.resource_id=98365',7);
SELECT pg_temp.fixture_plan('ip-date','e.source_ip=''2001:db8::2''::inet',7);
SELECT pg_temp.fixture_plan('resource-wide','e.resource_id=98365',84);
SELECT pg_temp.fixture_plan('ip-wide','e.source_ip=''2001:db8::2''::inet',84);
SELECT pg_temp.fixture_plan('personal-date','e.user_id=98101',7);
SELECT pg_temp.fixture_plan('department-date','e.user_department_id=98002',7);
SELECT pg_temp.fixture_plan('resource-kind-result','e.resource_id=98365 AND e.kind=''authorization'' AND e.result=''denied''',7);
ROLLBACK;