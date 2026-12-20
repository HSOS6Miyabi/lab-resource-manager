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
