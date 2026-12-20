CREATE TABLE IF NOT EXISTS service_settings(name TEXT PRIMARY KEY, sealed BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS service_stores(id BIGSERIAL PRIMARY KEY, sealed BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS service_objects(
 id UUID PRIMARY KEY, owner_user BIGINT REFERENCES users(id),resource_id BIGINT REFERENCES resources(id),
 profile_id BIGINT REFERENCES service_stores(id) NOT NULL,name TEXT NOT NULL,nbytes INTEGER NOT NULL CHECK(nbytes>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), CHECK ((owner_user IS NULL)<>(resource_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS service_avatar_unique ON service_objects(owner_user) WHERE owner_user IS NOT NULL;
CREATE INDEX IF NOT EXISTS service_objects_resource ON service_objects(resource_id);
CREATE INDEX IF NOT EXISTS service_objects_resource_page ON service_objects(resource_id,created_at,id)
    WHERE resource_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS service_tokens (
 digest BYTEA PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id), purpose TEXT NOT NULL,
 address TEXT NOT NULL, prior_email TEXT NOT NULL, until TIMESTAMPTZ NOT NULL, made TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE(user_id,purpose)
);
CREATE TABLE IF NOT EXISTS service_events (
 event_key TEXT PRIMARY KEY,user_id BIGINT REFERENCES users(id),address TEXT NOT NULL,kind TEXT NOT NULL,
 sealed BYTEA,stage TEXT NOT NULL,until TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS service_events_pending ON service_events(stage,until);
CREATE INDEX IF NOT EXISTS service_events_user_kind ON service_events(user_id,kind,created_at DESC);
CREATE INDEX IF NOT EXISTS service_events_queue ON service_events(created_at) WHERE stage='pending';
CREATE INDEX IF NOT EXISTS service_events_retention ON service_events(created_at) WHERE sealed IS NULL;
CREATE TABLE IF NOT EXISTS service_gc(id UUID PRIMARY KEY,profile_id BIGINT NOT NULL REFERENCES service_stores(id), created_at TIMESTAMPTZ NOT NULL DEFAULT now());
-- Durable retry/lease queue; no listener trigger on claim/finish, so a worker
-- cannot create its own notification loop. Existing queued objects are due.
ALTER TABLE service_gc ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE service_gc ADD COLUMN IF NOT EXISTS lease_token uuid;
ALTER TABLE service_gc ADD COLUMN IF NOT EXISTS attempts smallint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS service_gc_due ON service_gc(next_attempt_at,created_at,id);
CREATE OR REPLACE FUNCTION public.wake_service_gc()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $service_gc_wake$
BEGIN
 IF EXISTS(SELECT FROM added_gc) THEN
  PERFORM pg_notify('lab_service_gc','');
 END IF;
 RETURN NULL;
END
$service_gc_wake$;
CREATE OR REPLACE TRIGGER service_gc_wake
 AFTER INSERT ON service_gc REFERENCING NEW TABLE AS added_gc FOR EACH STATEMENT
 EXECUTE FUNCTION public.wake_service_gc();

CREATE TABLE IF NOT EXISTS service_application_emails(application_id BIGINT PRIMARY KEY REFERENCES applications(id),address TEXT NOT NULL,verified_at TIMESTAMPTZ NOT NULL);
-- Keep each completed verification fact, not any obsolete challenge digest
-- or expiry. Pending legacy challenges are reissued statelessly.
DO $mail_verification_no_challenge$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.service_application_emails'::regclass
  AND attname='digest' AND NOT attisdropped) THEN
  DELETE FROM public.service_application_emails WHERE verified_at IS NULL;
  ALTER TABLE public.service_application_emails ALTER COLUMN verified_at SET NOT NULL,
    DROP COLUMN digest,DROP COLUMN until;
 END IF;
 -- The reset writer/consumer keep their original digest, expiry and sender.
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.service_tokens'::regclass
    AND conname='service_tokens_reset_only' AND convalidated AND contype='c') THEN
   DELETE FROM public.service_tokens WHERE purpose<>'reset';
   ALTER TABLE public.service_tokens ADD CONSTRAINT service_tokens_reset_only CHECK(purpose='reset');
 END IF;
END
$mail_verification_no_challenge$;
ALTER TABLE service_events ADD COLUMN IF NOT EXISTS application_id BIGINT REFERENCES applications(id);

ALTER TABLE users ADD COLUMN IF NOT EXISTS email_revision bigint NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION advance_email_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.email IS DISTINCT FROM OLD.email OR NEW.email_verified IS DISTINCT FROM OLD.email_verified OR NEW.state IS DISTINCT FROM OLD.state THEN
   NEW.email_revision := OLD.email_revision + 1;
 END IF;
 RETURN NEW;
END$$;
CREATE OR REPLACE TRIGGER advance_email_revision BEFORE UPDATE OF email,email_verified,state ON users
FOR EACH ROW EXECUTE FUNCTION advance_email_revision();

ALTER TABLE service_objects ADD COLUMN IF NOT EXISTS avatar_jpeg bytea;
ALTER TABLE service_objects ADD COLUMN IF NOT EXISTS photo_synced_at timestamptz;
ALTER TABLE service_objects ADD COLUMN IF NOT EXISTS photo_retry timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS pending_portraits ON service_objects(photo_retry) WHERE owner_user IS NOT NULL AND photo_synced_at IS NULL;
CREATE INDEX IF NOT EXISTS pending_portrait_repairs ON service_objects(photo_retry)
 WHERE owner_user IS NOT NULL AND avatar_jpeg IS NULL;

-- Empty payloads are coalesced per transaction and emitted only after commit.
CREATE OR REPLACE FUNCTION wake_directory_portraits_object() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.owner_user IS NULL OR (NEW.avatar_jpeg IS NOT NULL AND NEW.photo_synced_at IS NOT NULL) THEN
   RETURN NEW;
 END IF;
 IF TG_OP = 'INSERT' THEN
   PERFORM pg_notify('lab_directory_portraits', '');
 ELSIF NEW.owner_user IS DISTINCT FROM OLD.owner_user
    OR NEW.photo_retry IS DISTINCT FROM OLD.photo_retry
    OR (NEW.avatar_jpeg IS NULL) IS DISTINCT FROM (OLD.avatar_jpeg IS NULL)
    OR (NEW.photo_synced_at IS NULL) IS DISTINCT FROM (OLD.photo_synced_at IS NULL) THEN
   -- Another replica must see advancing leases even if the current worker exits after its claim.
   PERFORM pg_notify('lab_directory_portraits', '');
 END IF;
 RETURN NEW;
END$$;
CREATE OR REPLACE TRIGGER wake_directory_portraits_object
AFTER INSERT OR UPDATE OF owner_user,avatar_jpeg,photo_synced_at,photo_retry ON service_objects
FOR EACH ROW EXECUTE FUNCTION wake_directory_portraits_object();

CREATE OR REPLACE FUNCTION wake_directory_portraits_user() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.state='active' AND (NEW.migrated OR NEW.directory_managed) AND NEW.uid_number>=1000) IS TRUE
    AND (OLD.state='active' AND (OLD.migrated OR OLD.directory_managed) AND OLD.uid_number>=1000) IS NOT TRUE
    AND EXISTS (SELECT 1 FROM service_objects o
                WHERE o.owner_user=NEW.id AND o.avatar_jpeg IS NOT NULL AND o.photo_synced_at IS NULL) THEN
   PERFORM pg_notify('lab_directory_portraits', '');
 END IF;
 RETURN NEW;
END$$;
CREATE OR REPLACE TRIGGER wake_directory_portraits_user
AFTER UPDATE OF state,migrated,directory_managed,uid_number ON users
FOR EACH ROW EXECUTE FUNCTION wake_directory_portraits_user();
