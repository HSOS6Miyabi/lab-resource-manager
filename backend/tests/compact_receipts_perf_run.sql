\set ON_ERROR_STOP on
SET ROLE lab_app;
BEGIN;
SET LOCAL statement_timeout='60s';
-- New psql session per cloned DB. First 25 are warmup; first sample is
-- separately reported but not represented as machine/OS cold.
SELECT id AS uid FROM users WHERE username='compact_fixture_user' \gset
SELECT id AS rid FROM resources WHERE name='Synthetic compact mirror host' \gset
CREATE TEMP TABLE compact_perf(variant text,operation text,sample integer,ms double precision) ON COMMIT DROP;
CREATE FUNCTION pg_temp.run_compact_perf(variant text,actor_id bigint,resource bigint)
RETURNS void LANGUAGE plpgsql AS $perf$
DECLARE i integer; now_one timestamptz; start_time timestamptz; sample_day timestamptz;
        ids bigint[]; event_key text; observed bigint;
BEGIN
  FOR i IN 1..145 LOOP
    sample_day:='2025-11-02T10:00:00Z'::timestamptz + make_interval(secs=>i*10);
    event_key:='synthetic-performance-'||variant||'-'||i::text;
    start_time:=clock_timestamp();
    WITH written AS (
      INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,
        source,kind,result,service,event_id,recorded_at)
      SELECT sample_day+make_interval(secs=>n),actor_id,'compact_fixture_user',resource,
        'Synthetic compact mirror host','server','pam',
        CASE WHEN n=1 THEN 'session' ELSE 'authentication' END,
        CASE WHEN n=1 THEN 'success' ELSE 'allowed' END,'sshd',
        CASE WHEN n=1 THEN event_key END,sample_day
      FROM generate_series(1,12) AS g(n) RETURNING id
    ) SELECT array_agg(id) INTO ids FROM written;
    now_one:=clock_timestamp();
    INSERT INTO compact_perf VALUES(variant,'receipt_write_batch_12',i,1000*extract(epoch FROM now_one-start_time));

    start_time:=clock_timestamp();
    INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,
      source,kind,result,service,event_id,recorded_at)
    VALUES(sample_day+interval '3 months',actor_id,'compact_fixture_user',resource,
      'Synthetic compact mirror host','server','pam','session','success','sshd',event_key,
      sample_day+interval '3 months');
    GET DIAGNOSTICS observed=ROW_COUNT;
    now_one:=clock_timestamp();
    IF observed<>0 THEN RAISE EXCEPTION 'performance fixture replay was not deduplicated'; END IF;
    INSERT INTO compact_perf VALUES(variant,'cross_chunk_replay',i,1000*extract(epoch FROM now_one-start_time));

    start_time:=clock_timestamp();
    SELECT count(*) INTO observed FROM resource_history
      WHERE user_id=actor_id AND resource_id=resource AND occurred_at>=sample_day AND occurred_at<sample_day+interval '30 seconds';
    now_one:=clock_timestamp();
    IF observed<1 THEN RAISE EXCEPTION 'performance fixture filters lost current actor receipts'; END IF;
    INSERT INTO compact_perf VALUES(variant,'actor_resource_time_report',i,1000*extract(epoch FROM now_one-start_time));

    start_time:=clock_timestamp();
    -- Same delete order as the normal retention transaction.
    DELETE FROM audit WHERE login_event_id=ANY(ids);
    DELETE FROM resource_login_events WHERE id=ANY(ids);
    GET DIAGNOSTICS observed=ROW_COUNT;
    now_one:=clock_timestamp();
    IF observed<>12 THEN RAISE EXCEPTION 'performance fixture did not delete all receipts'; END IF;
    INSERT INTO compact_perf VALUES(variant,'receipt_delete_batch_12',i,1000*extract(epoch FROM now_one-start_time));
  END LOOP;
END
$perf$;
SELECT pg_temp.run_compact_perf(:'variant',:uid,:rid);
SELECT current_database(),variant,operation,round(ms::numeric,4) AS fresh_session_ms
 FROM compact_perf WHERE sample=1 ORDER BY operation;
SELECT current_database(),variant,operation,count(*),
 round(percentile_cont(.5) WITHIN GROUP (ORDER BY ms)::numeric,4) AS p50_ms,
 round(percentile_cont(.95) WITHIN GROUP (ORDER BY ms)::numeric,4) AS p95_ms
 FROM compact_perf WHERE sample>25 GROUP BY variant,operation ORDER BY operation;
ROLLBACK;
