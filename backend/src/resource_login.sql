-- Changes to real membership/association create fresh visibility boundaries.
-- A report may arrive after either changed; never infer its former scope.
ALTER TABLE users ADD COLUMN IF NOT EXISTS resource_log_scope_since TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp();
ALTER TABLE resource_departments ADD COLUMN IF NOT EXISTS resource_log_associated_since TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp();
CREATE OR REPLACE FUNCTION stamp_resource_login_scope() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.role IS DISTINCT FROM NEW.role
    OR lab_membership(OLD.role,OLD.department_id) IS DISTINCT FROM lab_membership(NEW.role,NEW.department_id)
    OR OLD.lab_id IS DISTINCT FROM NEW.lab_id THEN
  NEW.resource_log_scope_since:=statement_timestamp();
 END IF;
 RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS stamp_resource_login_scope ON users;
CREATE TRIGGER stamp_resource_login_scope BEFORE UPDATE OF role,department_id,lab_id ON users
FOR EACH ROW EXECUTE FUNCTION stamp_resource_login_scope();

CREATE TABLE IF NOT EXISTS resource_login_retention (
    id INT PRIMARY KEY CHECK (id=1),
    days INT NOT NULL DEFAULT 90 CHECK (days BETWEEN 1 AND 3650)
);
INSERT INTO resource_login_retention(id) VALUES (1) ON CONFLICT DO NOTHING;

-- IDs and names are historical snapshots, not cascading foreign keys.
-- Host reports are always bound to authoritative resource and account rows.
CREATE TABLE IF NOT EXISTS resource_login_events (
    id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    user_id BIGINT,
    username TEXT,
    user_department_id BIGINT,
    user_lab_id BIGINT,
    resource_id BIGINT NOT NULL,
    resource_name TEXT NOT NULL,
    resource_kind TEXT NOT NULL CHECK (resource_kind IN ('server','application')),
    source TEXT NOT NULL CHECK (source IN ('pam','sso_gate')),
    kind TEXT NOT NULL CHECK (kind IN ('session','authentication','authorization')),
    result TEXT NOT NULL CHECK (result IN ('success','allowed','denied')),
    service TEXT NOT NULL,
    source_ip INET,
    event_id TEXT,
    CHECK ((kind='session') = (result='success')),
    CHECK ((kind='session') = (event_id IS NOT NULL)),
    CHECK ((user_id IS NULL) = (username IS NULL)),
    CHECK (kind<>'session' OR (user_id IS NOT NULL AND source='pam'))
);
CREATE UNIQUE INDEX IF NOT EXISTS resource_login_event_replay
 ON resource_login_events(resource_id,source,event_id) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS resource_login_by_time
 ON resource_login_events(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_by_user
 ON resource_login_events(user_id,occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_by_department
 ON resource_login_events(user_department_id,occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_by_lab
 ON resource_login_events(user_department_id,user_lab_id,occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_pam_legacy_retention
 ON audit(occurred_at,id) WHERE action IN ('host.pam.allowed','host.pam.denied');
