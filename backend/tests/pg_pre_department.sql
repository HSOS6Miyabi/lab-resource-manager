CREATE TABLE IF NOT EXISTS labs(id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE,active BOOLEAN NOT NULL DEFAULT true);
CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT, email TEXT, real_name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('admin','member')), state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','disabled','deleted')), lab_id BIGINT REFERENCES labs(id), student_level TEXT, expires_on DATE, shell TEXT, uid_number BIGINT UNIQUE CHECK(uid_number BETWEEN 1 AND 4294967294), gid_number BIGINT CHECK(gid_number BETWEEN 1 AND 4294967294), home_directory TEXT, migrated BOOLEAN NOT NULL DEFAULT false, email_verified BOOLEAN NOT NULL DEFAULT false, password_changed BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique ON users (lower(email)) WHERE state<>'deleted';
CREATE SEQUENCE IF NOT EXISTS lab_uid_numbers MINVALUE 1000000 MAXVALUE 4294967294 START 1000000;
CREATE TABLE IF NOT EXISTS settings(id INT PRIMARY KEY CHECK (id=1), default_shell TEXT NOT NULL DEFAULT '/bin/bash', shells JSONB NOT NULL DEFAULT '["/bin/bash","/bin/sh"]');
INSERT INTO settings(id) VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS sessions(token_digest BYTEA PRIMARY KEY,user_id BIGINT REFERENCES users(id) NOT NULL, expires_at TIMESTAMPTZ NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS applications(id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN('new','renewal')),owner_id BIGINT REFERENCES users(id),snapshot JSONB NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected')), decision_reason TEXT, submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),decided_at TIMESTAMPTZ,decided_by BIGINT REFERENCES users(id));
CREATE UNIQUE INDEX IF NOT EXISTS app_one_renew ON applications(owner_id) WHERE status='pending' AND kind='renewal';
CREATE UNIQUE INDEX IF NOT EXISTS app_one_new ON applications(lower(snapshot->>'email')) WHERE status='pending' AND kind='new';
CREATE OR REPLACE FUNCTION keep_application_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF OLD.snapshot IS DISTINCT FROM NEW.snapshot OR OLD.kind IS DISTINCT FROM NEW.kind OR OLD.submitted_at IS DISTINCT FROM NEW.submitted_at OR (OLD.owner_id IS NOT NULL AND OLD.owner_id IS DISTINCT FROM NEW.owner_id) OR OLD.status<>'pending' THEN RAISE EXCEPTION 'immutable application' USING ERRCODE='23514'; END IF; RETURN NEW; END $$;
DROP TRIGGER IF EXISTS app_immutable ON applications;
CREATE TRIGGER app_immutable BEFORE UPDATE ON applications FOR EACH ROW EXECUTE FUNCTION keep_application_snapshot();
CREATE TABLE IF NOT EXISTS resource_groups(id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL UNIQUE,description TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS resources(id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN('server','application')),description TEXT NOT NULL DEFAULT '',instructions TEXT NOT NULL DEFAULT '',url TEXT NOT NULL DEFAULT '',active BOOLEAN NOT NULL DEFAULT true);
CREATE TABLE IF NOT EXISTS group_members(user_id BIGINT NOT NULL REFERENCES users(id),group_id BIGINT NOT NULL REFERENCES resource_groups(id) ON DELETE CASCADE,PRIMARY KEY(user_id,group_id));
CREATE TABLE IF NOT EXISTS user_grants(user_id BIGINT NOT NULL REFERENCES users(id),resource_id BIGINT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,PRIMARY KEY(user_id,resource_id));
CREATE TABLE IF NOT EXISTS group_grants(group_id BIGINT NOT NULL REFERENCES resource_groups(id) ON DELETE CASCADE,resource_id BIGINT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,PRIMARY KEY(group_id,resource_id));
CREATE OR REPLACE VIEW effective_grants AS SELECT user_id,resource_id FROM user_grants UNION SELECT m.user_id,g.resource_id FROM group_members m JOIN group_grants g USING(group_id);
CREATE TABLE IF NOT EXISTS host_keys(resource_id BIGINT PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE, token_digest BYTEA NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS ssh_keys(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),label TEXT NOT NULL,public_key TEXT NOT NULL,UNIQUE(user_id,public_key));
CREATE TABLE IF NOT EXISTS audit(id BIGSERIAL PRIMARY KEY,occurred_at TIMESTAMPTZ DEFAULT now(),actor_id BIGINT REFERENCES users(id),action TEXT NOT NULL,target TEXT NOT NULL);
ALTER TABLE users ALTER COLUMN email DROP NOT NULL; ALTER TABLE users ADD COLUMN IF NOT EXISTS student_number TEXT; ALTER TABLE users ADD COLUMN IF NOT EXISTS enrollment_year INTEGER CHECK(enrollment_year BETWEEN 1000 AND 9999);
ALTER TABLE users ADD COLUMN IF NOT EXISTS directory_managed BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS directory_state TEXT NOT NULL DEFAULT 'not_configured';
ALTER TABLE users ADD COLUMN IF NOT EXISTS smb_state TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE users ADD COLUMN IF NOT EXISTS directory_retry_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS directory_plans(plan_id TEXT PRIMARY KEY,source_id TEXT NOT NULL,requester BIGINT REFERENCES users(id) NOT NULL, expires_at TIMESTAMPTZ NOT NULL,state TEXT NOT NULL DEFAULT 'pending');
CREATE TABLE IF NOT EXISTS directory_groups(gid_number BIGINT PRIMARY KEY,name TEXT NOT NULL UNIQUE,member_uids JSONB NOT NULL DEFAULT '[]');

CREATE TABLE IF NOT EXISTS grant_events(id BIGSERIAL PRIMARY KEY, created_at TIMESTAMPTZ DEFAULT now(), kind TEXT NOT NULL, target TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS group_grants_by_resource ON group_grants(resource_id,group_id);
CREATE INDEX IF NOT EXISTS user_grants_by_resource ON user_grants(resource_id,user_id);
CREATE INDEX IF NOT EXISTS group_members_by_group ON group_members(group_id,user_id);
CREATE INDEX IF NOT EXISTS apps_owner_page ON applications(owner_id,id DESC);
CREATE INDEX IF NOT EXISTS apps_status_page ON applications(status,id DESC);
CREATE INDEX IF NOT EXISTS audit_actor_page ON audit(actor_id,id DESC);
CREATE INDEX IF NOT EXISTS users_expiry_active ON users(expires_on,id) WHERE state='active';
CREATE INDEX IF NOT EXISTS ssh_keys_by_user ON ssh_keys(user_id,id);


ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_epoch BIGINT NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION bump_credential_version() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF OLD.password_hash IS DISTINCT FROM NEW.password_hash OR OLD.state IS DISTINCT FROM NEW.state THEN
  NEW.auth_epoch=GREATEST(NEW.auth_epoch,OLD.auth_epoch+1);
 END IF;
 RETURN NEW; END $$;
DROP TRIGGER IF EXISTS users_auth_epoch ON users;
CREATE TRIGGER users_auth_epoch BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION bump_credential_version();
CREATE OR REPLACE FUNCTION allocate_lab_identity() RETURNS BIGINT LANGUAGE plpgsql AS $$ DECLARE n BIGINT; BEGIN
 LOOP
  n:=nextval('lab_uid_numbers');
  EXIT WHEN NOT EXISTS(SELECT 1 FROM users WHERE uid_number=n OR gid_number=n)
        AND NOT EXISTS(SELECT 1 FROM directory_groups WHERE gid_number=n);
 END LOOP;RETURN n;END $$;
CREATE INDEX IF NOT EXISTS users_gid ON users(gid_number);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);


-- One durable, coalescing profile-sync queue. Transfer only SSH public keys and the effective shell.
CREATE TABLE IF NOT EXISTS directory_key_shadow(user_id BIGINT PRIMARY KEY REFERENCES users(id), ssh_public_keys JSONB, verified_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS directory_profile_jobs(user_id BIGINT PRIMARY KEY REFERENCES users(id), revision BIGINT NOT NULL DEFAULT 1,status TEXT NOT NULL DEFAULT 'pending',next_try TIMESTAMPTZ NOT NULL DEFAULT now(),lease_until TIMESTAMPTZ,applied_at TIMESTAMPTZ);
CREATE INDEX IF NOT EXISTS directory_jobs_ready ON directory_profile_jobs(next_try,user_id) WHERE status='pending';
CREATE OR REPLACE FUNCTION enqueue_directory_profile(n BIGINT) RETURNS void LANGUAGE sql AS $$
 INSERT INTO directory_profile_jobs(user_id) SELECT id FROM users WHERE id=n AND directory_managed AND state='active'
 ON CONFLICT(user_id) DO UPDATE SET revision=directory_profile_jobs.revision+1,status='pending',next_try=now();
$$;
CREATE OR REPLACE FUNCTION queue_dir_user() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.directory_managed AND (OLD.shell IS DISTINCT FROM NEW.shell OR NOT OLD.directory_managed) THEN PERFORM enqueue_directory_profile(NEW.id);END IF;RETURN NULL; END $$;
DROP TRIGGER IF EXISTS directory_user_changed ON users;
CREATE TRIGGER directory_user_changed AFTER UPDATE OF shell,directory_managed ON users FOR EACH ROW EXECUTE FUNCTION queue_dir_user();
CREATE OR REPLACE FUNCTION queue_dir_key() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN PERFORM enqueue_directory_profile(OLD.user_id);ELSE PERFORM enqueue_directory_profile(NEW.user_id);END IF;RETURN NULL;END $$;
DROP TRIGGER IF EXISTS directory_keys_changed ON ssh_keys;
CREATE TRIGGER directory_keys_changed AFTER INSERT OR DELETE ON ssh_keys FOR EACH ROW EXECUTE FUNCTION queue_dir_key();
CREATE OR REPLACE FUNCTION queue_default_shell() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.default_shell IS DISTINCT FROM OLD.default_shell THEN
 INSERT INTO directory_profile_jobs(user_id) SELECT id FROM users WHERE shell IS NULL AND directory_managed AND state='active'
 ON CONFLICT(user_id) DO UPDATE SET revision=directory_profile_jobs.revision+1,status='pending',next_try=now();
 END IF;RETURN NULL;END $$;
DROP TRIGGER IF EXISTS directory_default_changed ON settings;
CREATE TRIGGER directory_default_changed AFTER UPDATE OF default_shell ON settings FOR EACH ROW EXECUTE FUNCTION queue_default_shell();

CREATE OR REPLACE VIEW public_users AS SELECT u.id,u.username,u.email,u.real_name,u.role,u.state,u.lab_id,u.student_level,u.expires_on,u.shell,COALESCE(u.shell,s.default_shell) AS effective_shell,u.uid_number,u.gid_number,u.home_directory,u.migrated,u.email_verified,(u.migrated AND NOT u.password_changed) AS suggest_password_change,u.created_at,u.student_number,u.enrollment_year,u.directory_managed,u.directory_state,u.smb_state,COALESCE(j.status,CASE WHEN u.directory_managed THEN 'unchanged' ELSE 'not_applicable' END) AS directory_profile_sync,j.applied_at AS directory_profile_applied_at FROM users u CROSS JOIN settings s LEFT JOIN directory_profile_jobs j ON j.user_id=u.id WHERE s.id=1;

CREATE UNIQUE INDEX IF NOT EXISTS users_login_casefold ON users(lower(username));


