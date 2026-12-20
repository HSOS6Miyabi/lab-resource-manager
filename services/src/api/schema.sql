CREATE TABLE IF NOT EXISTS service_settings(name TEXT PRIMARY KEY, sealed BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS service_stores(id BIGSERIAL PRIMARY KEY, sealed BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS service_objects(
 id UUID PRIMARY KEY, owner_user BIGINT REFERENCES users(id),resource_id BIGINT REFERENCES resources(id),
 profile_id BIGINT REFERENCES service_stores(id) NOT NULL,name TEXT NOT NULL,nbytes INTEGER NOT NULL CHECK(nbytes>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), CHECK ((owner_user IS NULL)<>(resource_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS service_avatar_unique ON service_objects(owner_user) WHERE owner_user IS NOT NULL;
CREATE INDEX IF NOT EXISTS service_objects_resource ON service_objects(resource_id);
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

CREATE TABLE IF NOT EXISTS service_application_emails(application_id BIGINT PRIMARY KEY REFERENCES applications(id),address TEXT NOT NULL, digest BYTEA UNIQUE,until TIMESTAMPTZ NOT NULL,verified_at TIMESTAMPTZ);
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
