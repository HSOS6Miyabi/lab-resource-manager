\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE lab_app;
SELECT set_config('statement_timeout','35s',true);
CREATE FUNCTION pg_temp.require(ok boolean,label text) RETURNS text LANGUAGE plpgsql AS $$
BEGIN IF ok IS DISTINCT FROM true THEN RAISE EXCEPTION 'compact receipt assertion failed: %',label; END IF; RETURN label; END $$;
SELECT pg_temp.require(
  (SELECT atttypid='public.lrm_login_source'::regtype FROM pg_attribute
   WHERE attrelid='login_event_keys'::regclass AND attname='source' AND NOT attisdropped)
  AND (SELECT count(*)=2 FROM timescaledb_information.hypertables WHERE hypertable_schema='public'
       AND hypertable_name IN ('audit','resource_login_events')), 'fresh_ready_api_installed_real_compact_timescale_schema');
SELECT pg_temp.require(
  (SELECT reloptions @> ARRAY['security_invoker=true'] FROM pg_class WHERE oid='login_event_keys_readable'::regclass)
   AND NOT has_table_privilege('lab_provider','login_event_keys_readable','SELECT')
   AND (SELECT is_updatable='NO' FROM information_schema.views WHERE table_schema='public' AND table_name='login_event_keys_readable')
   AND NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public'
       AND table_name='login_event_keys_readable' AND column_name='event_id'),
   'readable_view_is_invoker_only_does_not_disclose_opaque_key');
INSERT INTO users(username,real_name) VALUES('compact_fixture_user','Synthetic compact receipt actor') RETURNING id AS uid \gset
INSERT INTO resources(name,kind) VALUES('Synthetic compact mirror host','server') RETURNING id AS rid \gset
INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,event_id)
VALUES ('2025-05-10T00:00:00Z',:uid,'compact_fixture_user',:rid,'Synthetic compact mirror host','server','pam','session','success','sshd','ci-compact-key'),
       ('2025-05-10T00:00:01Z',:uid,'compact_fixture_user',:rid,'Synthetic compact mirror host','server','pam','authentication','allowed','sshd',NULL);
SELECT pg_temp.require((SELECT count(*)=2 FROM login_event_keys k JOIN resource_login_events l USING(id)
  WHERE l.resource_id=:rid AND ((l.event_id IS NULL AND k.resource_id IS NULL AND k.source IS NULL)
    OR (l.event_id IS NOT NULL AND k.resource_id=:rid AND k.source='pam' AND k.event_id=l.event_id))),
  'new_native_trigger_reserves_both_ids_but_only_stores_replay_tuple_once');
CREATE TEMP TABLE compact_raw_before ON COMMIT DROP AS SELECT * FROM resource_login_events WHERE resource_id=:rid;
CREATE TEMP TABLE compact_audit_before ON COMMIT DROP AS SELECT * FROM audit_event_keys;
CREATE TEMP TABLE compact_keys_before ON COMMIT DROP AS SELECT id,resource_id,source::text AS source,event_id FROM login_event_keys;
-- Recreate the exact 75d0 key column shape in this same disposable transaction.
-- Base hypertables, existing global indices and audit linkage remain real.
DROP VIEW public.login_event_keys_readable;
ALTER TABLE public.login_event_keys DROP CONSTRAINT login_event_keys_replay_shape,
 ALTER COLUMN source TYPE text USING source::text;
UPDATE public.login_event_keys k SET resource_id=l.resource_id,source=l.source
 FROM public.resource_login_events l WHERE l.id=k.id AND k.event_id IS NULL;
ALTER TABLE public.login_event_keys ALTER COLUMN resource_id SET NOT NULL,ALTER COLUMN source SET NOT NULL;
CREATE OR REPLACE FUNCTION public.reserve_login_key() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    DELETE FROM public.login_event_keys WHERE id=OLD.id;
    RETURN OLD;
  ELSIF TG_OP='UPDATE' THEN
    IF (NEW.id,NEW.recorded_at) IS DISTINCT FROM (OLD.id,OLD.recorded_at) THEN
      RAISE EXCEPTION 'Login receipt identity is immutable';
    END IF;
    UPDATE public.login_event_keys SET resource_id=NEW.resource_id,source=NEW.source,event_id=NEW.event_id WHERE id=OLD.id;
  ELSE
    INSERT INTO public.login_event_keys VALUES(NEW.id,NEW.resource_id,NEW.source,NEW.event_id)
      ON CONFLICT(resource_id,source,event_id) WHERE event_id IS NOT NULL DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;
  RETURN NEW;
END $$;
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
SELECT pg_temp.run_compact_perf('old',:uid,:rid);
