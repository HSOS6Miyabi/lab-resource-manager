-- Keep a stable, storage-compact source type. Do not encode opaque event identifiers.
DO $login_source_type$
DECLARE labels text[];
BEGIN
  IF to_regtype('public.lrm_login_source') IS NULL THEN
    CREATE TYPE public.lrm_login_source AS ENUM ('pam','sso_gate');
  END IF;
  SELECT array_agg(enumlabel::text ORDER BY enumsortorder) INTO labels
    FROM pg_enum WHERE enumtypid='public.lrm_login_source'::regtype;
  IF labels IS DISTINCT FROM ARRAY['pam','sso_gate']::text[] THEN
    RAISE EXCEPTION 'Unexpected login source type';
  END IF;
END
$login_source_type$;

-- Run as the owner of the two log tables inside the schema transaction.
DO $migration$
DECLARE
  n int;
  ddl text;
  saved text[];
BEGIN
  SELECT count(*) INTO n FROM timescaledb_information.hypertables
    WHERE hypertable_schema='public' AND hypertable_name IN ('audit','resource_login_events');
  IF n=2 THEN
    IF to_regclass('public.audit_event_keys') IS NULL OR to_regclass('public.login_event_keys') IS NULL THEN
      RAISE EXCEPTION 'Log key tables are missing';
    END IF;
    RETURN;
  END IF;
  IF n<>0 THEN RAISE EXCEPTION 'Incomplete log hypertable migration'; END IF;
  LOCK TABLE public.resource_login_events,public.audit IN ACCESS EXCLUSIVE MODE;
  -- Backfill without firing receipt, scope or aggregate triggers on historical rows.
  SELECT array_agg(pg_get_triggerdef(oid) ORDER BY tgname) INTO saved FROM pg_trigger
    WHERE tgrelid IN ('public.audit'::regclass,'public.resource_login_events'::regclass) AND NOT tgisinternal;
  FOR ddl IN SELECT format('DROP TRIGGER %I ON %s',tgname,tgrelid::regclass) FROM pg_trigger
      WHERE tgrelid IN ('public.audit'::regclass,'public.resource_login_events'::regclass) AND NOT tgisinternal
  LOOP EXECUTE ddl; END LOOP;

  CREATE TABLE public.login_event_keys (
    id bigint PRIMARY KEY, resource_id bigint, source public.lrm_login_source, event_id text,
    CONSTRAINT login_event_keys_replay_shape CHECK (
      (event_id IS NULL AND resource_id IS NULL AND source IS NULL)
      OR (event_id IS NOT NULL AND resource_id IS NOT NULL AND source IS NOT NULL))
  );
  CREATE TABLE public.audit_event_keys (id bigint PRIMARY KEY,login_event_id bigint);
  INSERT INTO public.login_event_keys(id,resource_id,source,event_id)
    SELECT id,CASE WHEN event_id IS NOT NULL THEN resource_id END,
      CASE WHEN event_id IS NOT NULL THEN source::text::public.lrm_login_source END,event_id
      FROM public.resource_login_events;
  INSERT INTO public.audit_event_keys SELECT id,login_event_id FROM public.audit;

  ALTER TABLE public.audit ALTER COLUMN occurred_at SET NOT NULL, DROP CONSTRAINT audit_pkey;
  ALTER TABLE public.resource_login_events DROP CONSTRAINT resource_login_events_pkey, ADD COLUMN recorded_at timestamptz;
  UPDATE public.resource_login_events SET recorded_at=coalesce(first_occurred_at,occurred_at);
  ALTER TABLE public.resource_login_events ALTER COLUMN recorded_at SET NOT NULL,
    ALTER COLUMN recorded_at SET DEFAULT statement_timestamp();
  DROP INDEX IF EXISTS public.audit_login_event,public.resource_login_event_replay;
  CREATE UNIQUE INDEX audit_login_event ON public.audit_event_keys(login_event_id) WHERE login_event_id IS NOT NULL;
  CREATE UNIQUE INDEX resource_login_event_replay ON public.login_event_keys(resource_id,source,event_id) WHERE event_id IS NOT NULL;
  ALTER TABLE public.audit ADD PRIMARY KEY(id,occurred_at);
  ALTER TABLE public.resource_login_events ADD PRIMARY KEY(id,recorded_at);
  CREATE INDEX audit_receipt_lookup ON public.audit(login_event_id) WHERE login_event_id IS NOT NULL;
  PERFORM create_hypertable('public.audit',by_range('occurred_at',interval '7 days'),migrate_data=>true,create_default_indexes=>false);
  PERFORM create_hypertable('public.resource_login_events',by_range('recorded_at',interval '7 days'),migrate_data=>true);
  FOREACH ddl IN ARRAY coalesce(saved,ARRAY[]::text[]) LOOP EXECUTE ddl; END LOOP;
END
$migration$;

-- Upgrade the already-hypertabled layout once. Acquire the raw writer lock
-- before touching its mirror; never backfill through log triggers or chunks.
DO $compact_receipt_keys$
DECLARE source_type oid; prior_lock_timeout text;
BEGIN
  SELECT atttypid INTO source_type FROM pg_attribute
    WHERE attrelid='public.login_event_keys'::regclass AND attname='source' AND NOT attisdropped;
  IF source_type='text'::regtype THEN
    prior_lock_timeout := current_setting('lock_timeout');
    PERFORM set_config('lock_timeout','8s',true);
    LOCK TABLE public.resource_login_events IN SHARE ROW EXCLUSIVE MODE;
    ALTER TABLE public.login_event_keys
      ALTER COLUMN resource_id DROP NOT NULL,
      ALTER COLUMN source DROP NOT NULL,
      ALTER COLUMN resource_id TYPE bigint USING CASE WHEN event_id IS NOT NULL THEN resource_id END,
      ALTER COLUMN source TYPE public.lrm_login_source
        USING CASE WHEN event_id IS NOT NULL THEN source::public.lrm_login_source END,
      ADD CONSTRAINT login_event_keys_replay_shape CHECK (
        (event_id IS NULL AND resource_id IS NULL AND source IS NULL)
        OR (event_id IS NOT NULL AND resource_id IS NOT NULL AND source IS NOT NULL));
    PERFORM set_config('lock_timeout',prior_lock_timeout,true);
  ELSIF source_type IS DISTINCT FROM 'public.lrm_login_source'::regtype THEN
    RAISE EXCEPTION 'Unexpected login receipt source column type';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
      WHERE conrelid='public.login_event_keys'::regclass AND conname='login_event_keys_replay_shape'
      AND contype='c' AND convalidated) THEN
    RAISE EXCEPTION 'Login receipt replay shape constraint is missing';
  END IF;
END
$compact_receipt_keys$;

-- Labels and shape only. Do not expose opaque event IDs or grant new readers.
CREATE OR REPLACE VIEW public.login_event_keys_readable WITH (security_invoker=true) AS
  SELECT id, resource_id, source::text AS source_label, event_id IS NOT NULL AS replay_keyed
  FROM public.login_event_keys OFFSET 0;
REVOKE ALL ON public.login_event_keys_readable FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.reserve_login_key() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    DELETE FROM public.login_event_keys WHERE id=OLD.id;
    RETURN OLD;
  ELSIF TG_OP='UPDATE' THEN
    IF (NEW.id,NEW.recorded_at) IS DISTINCT FROM (OLD.id,OLD.recorded_at) THEN
      RAISE EXCEPTION 'Login receipt identity is immutable';
    END IF;
    UPDATE public.login_event_keys SET
      resource_id=CASE WHEN NEW.event_id IS NOT NULL THEN NEW.resource_id END,
      source=CASE WHEN NEW.event_id IS NOT NULL THEN NEW.source::text::public.lrm_login_source END,
      event_id=NEW.event_id WHERE id=OLD.id;
  ELSE
    INSERT INTO public.login_event_keys(id,resource_id,source,event_id)
      VALUES(NEW.id,CASE WHEN NEW.event_id IS NOT NULL THEN NEW.resource_id END,
        CASE WHEN NEW.event_id IS NOT NULL THEN NEW.source::text::public.lrm_login_source END,NEW.event_id)
      ON CONFLICT(resource_id,source,event_id) WHERE event_id IS NOT NULL DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION public.reserve_audit_key() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    DELETE FROM public.audit_event_keys WHERE id=OLD.id;
    RETURN OLD;
  ELSIF TG_OP='UPDATE' THEN
    IF (NEW.id,NEW.occurred_at) IS DISTINCT FROM (OLD.id,OLD.occurred_at) THEN
      RAISE EXCEPTION 'Audit identity is immutable';
    END IF;
    UPDATE public.audit_event_keys SET login_event_id=NEW.login_event_id WHERE id=OLD.id;
  ELSE
    INSERT INTO public.audit_event_keys VALUES(NEW.id,NEW.login_event_id);
  END IF;
  RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION public.clear_log_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME='audit' THEN TRUNCATE public.audit_event_keys;
  ELSE TRUNCATE public.login_event_keys; END IF;
  RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER reserve_login_key BEFORE INSERT OR UPDATE OF id,recorded_at,resource_id,source,event_id
 ON public.resource_login_events FOR EACH ROW EXECUTE FUNCTION public.reserve_login_key();
CREATE OR REPLACE TRIGGER release_login_key AFTER DELETE ON public.resource_login_events
 FOR EACH ROW EXECUTE FUNCTION public.reserve_login_key();
CREATE OR REPLACE TRIGGER reserve_audit_key BEFORE INSERT OR UPDATE OF id,occurred_at,login_event_id
 ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reserve_audit_key();
CREATE OR REPLACE TRIGGER release_audit_key AFTER DELETE ON public.audit
 FOR EACH ROW EXECUTE FUNCTION public.reserve_audit_key();
CREATE OR REPLACE TRIGGER clear_audit_keys AFTER TRUNCATE ON public.audit
 FOR EACH STATEMENT EXECUTE FUNCTION public.clear_log_keys();
CREATE OR REPLACE TRIGGER clear_login_keys AFTER TRUNCATE ON public.resource_login_events
 FOR EACH STATEMENT EXECUTE FUNCTION public.clear_log_keys();
