\set ON_ERROR_STOP on
SET ROLE lab_app;
BEGIN;
-- Only run on a disposable matched clone, never the Compose app's lab DB.
DO $test_db_check$
BEGIN
 IF current_database() !~ '^lab_perf_a[12]$' THEN RAISE EXCEPTION 'Unexpected receipt test database'; END IF;
END
$test_db_check$;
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
COMMIT;
