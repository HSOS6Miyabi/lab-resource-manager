CREATE TABLE IF NOT EXISTS labs(id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE,active BOOLEAN NOT NULL DEFAULT true);
ALTER TABLE labs ADD COLUMN IF NOT EXISTS display_order INTEGER NOT NULL DEFAULT 100 CHECK(display_order BETWEEN 0 AND 999999);
CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT, email TEXT, real_name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('admin','member')), state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','disabled','deleted')), lab_id BIGINT REFERENCES labs(id), student_level TEXT, expires_on DATE, shell TEXT, uid_number BIGINT UNIQUE CHECK(uid_number BETWEEN 1 AND 4294967294), gid_number BIGINT CHECK(gid_number BETWEEN 1 AND 4294967294), home_directory TEXT, migrated BOOLEAN NOT NULL DEFAULT false, email_verified BOOLEAN NOT NULL DEFAULT false, password_changed BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
ALTER TABLE users ADD COLUMN IF NOT EXISTS directory_contact_only boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique ON users (lower(email)) WHERE state<>'deleted';
CREATE SEQUENCE IF NOT EXISTS lab_uid_numbers MINVALUE 1000000 MAXVALUE 4294967294 START 1000000;
CREATE TABLE IF NOT EXISTS settings(id INT PRIMARY KEY CHECK (id=1), default_shell TEXT NOT NULL DEFAULT '/bin/bash', shells JSONB NOT NULL DEFAULT '["/bin/bash","/bin/sh"]');
INSERT INTO settings(id) VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS sessions(token_digest BYTEA PRIMARY KEY,user_id BIGINT REFERENCES users(id) NOT NULL, expires_at TIMESTAMPTZ NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS applications(id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN('new','renewal')),owner_id BIGINT REFERENCES users(id),snapshot JSONB NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected')), decision_reason TEXT, submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),decided_at TIMESTAMPTZ,decided_by BIGINT REFERENCES users(id));
-- SQL NULL means no recorded decision (pending or legacy). An object with
-- expires_on:null is an explicit unlimited decision and remains immutable.
ALTER TABLE applications ADD COLUMN IF NOT EXISTS decision_term JSONB;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS email_confirmation_issued_at TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS app_one_renew ON applications(owner_id) WHERE status='pending' AND kind='renewal';
CREATE UNIQUE INDEX IF NOT EXISTS app_one_new ON applications(lower(snapshot->>'email')) WHERE status='pending' AND kind='new';
CREATE OR REPLACE FUNCTION keep_application_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF OLD.snapshot IS DISTINCT FROM NEW.snapshot OR OLD.email_confirmation_issued_at IS DISTINCT FROM NEW.email_confirmation_issued_at OR OLD.kind IS DISTINCT FROM NEW.kind OR OLD.submitted_at IS DISTINCT FROM NEW.submitted_at OR (OLD.owner_id IS NOT NULL AND OLD.owner_id IS DISTINCT FROM NEW.owner_id) OR OLD.status<>'pending' THEN RAISE EXCEPTION 'immutable application' USING ERRCODE='23514'; END IF; RETURN NEW; END $$;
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

ALTER TABLE directory_groups ADD COLUMN IF NOT EXISTS provenance TEXT NOT NULL DEFAULT 'imported';
-- Old portal accounts were allocated in the high-number private UID/GID range.
-- Restore that private group only, never infer a missing imported or colliding group.
INSERT INTO directory_groups(gid_number,name,member_uids,provenance)
SELECT gid_number, 'lab-u-'||gid_number,'[]','portal' FROM users
WHERE NOT migrated AND state<>'deleted' AND uid_number=gid_number AND uid_number>=1000000
ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS directory_group_member_names ON directory_groups USING GIN(member_uids);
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
CREATE TABLE IF NOT EXISTS portal_term_recovery_sessions(
    token_digest BYTEA PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    site_key TEXT NOT NULL, auth_epoch BIGINT NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
    UNIQUE(user_id, site_key)
);
CREATE INDEX IF NOT EXISTS portal_term_recovery_sessions_expires_idx ON portal_term_recovery_sessions(expires_at);
-- A prior lease without a captured version is not accepted.
ALTER TABLE portal_term_recovery_sessions ADD COLUMN IF NOT EXISTS term_recovery_epoch BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS term_recovery_epoch BIGINT NOT NULL DEFAULT 0;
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
        AND NOT EXISTS(SELECT 1 FROM directory_groups WHERE gid_number=n OR name='lab-u-'||n);
 END LOOP;RETURN n;END $$;
CREATE INDEX IF NOT EXISTS users_gid ON users(gid_number);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS site_key TEXT;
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


-- Additive organizational partition; not a lab, authorization group or resource.
CREATE TABLE IF NOT EXISTS departments(id BIGSERIAL PRIMARY KEY,name TEXT NOT NULL UNIQUE,description TEXT NOT NULL DEFAULT '',created_at TIMESTAMPTZ NOT NULL DEFAULT now());
ALTER TABLE departments ADD COLUMN IF NOT EXISTS display_order INTEGER NOT NULL DEFAULT 100 CHECK(display_order BETWEEN 0 AND 999999);
ALTER TABLE users ADD COLUMN IF NOT EXISTS department_id BIGINT REFERENCES departments(id) ON DELETE RESTRICT;

DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='users'::regclass AND conname='users_department_role_v2') THEN
  ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
  ALTER TABLE users ADD CONSTRAINT users_role_check CHECK(role IN('member','department_admin','admin'));
  ALTER TABLE users DROP CONSTRAINT IF EXISTS users_department_role;
 ALTER TABLE users ADD CONSTRAINT users_department_role_v2 CHECK(role<>'department_admin' OR department_id IS NOT NULL);
 END IF;END $$;
-- One physical, role-tagged column: global role uses it only as a UI filter.
CREATE OR REPLACE FUNCTION lab_membership(r text,d bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$ SELECT CASE WHEN r<>'admin' THEN d END $$;
DO $$BEGIN IF EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='users' AND column_name='preferred_department_id') THEN EXECUTE 'UPDATE users SET department_id=COALESCE(preferred_department_id,department_id) WHERE role=''admin'''; END IF;END$$;
CREATE INDEX IF NOT EXISTS users_department_id ON users(department_id,id);
ALTER TABLE users ADD COLUMN IF NOT EXISTS contact_email_verified_at timestamptz;
CREATE OR REPLACE FUNCTION clear_contact_verification() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF lower(OLD.email) IS DISTINCT FROM lower(NEW.email) OR NEW.state='deleted' THEN
   NEW.contact_email_verified_at := NULL;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER clear_contact_verification BEFORE UPDATE OF email,state ON users
FOR EACH ROW EXECUTE FUNCTION clear_contact_verification();
CREATE OR REPLACE VIEW public_users AS SELECT u.id,u.username,u.email,u.real_name,u.role,u.state,u.lab_id,u.student_level,u.expires_on,u.shell,COALESCE(u.shell,s.default_shell) AS effective_shell,u.uid_number,u.gid_number,u.home_directory,u.migrated,u.email_verified,(u.migrated AND NOT u.password_changed) AS suggest_password_change,u.created_at,u.student_number,u.enrollment_year,u.directory_managed,u.directory_state,u.smb_state,COALESCE(j.status,CASE WHEN u.directory_managed THEN 'unchanged' ELSE 'not_applicable' END) AS directory_profile_sync,j.applied_at AS directory_profile_applied_at,lab_membership(u.role,u.department_id) AS department_id,CASE WHEN u.role<>'admin' THEN d.name END AS department_name,CASE WHEN u.role='admin' THEN u.department_id END AS preferred_department_id FROM users u CROSS JOIN settings s LEFT JOIN directory_profile_jobs j ON j.user_id=u.id LEFT JOIN departments d ON d.id=u.department_id WHERE s.id=1;

ALTER TABLE users DROP COLUMN IF EXISTS preferred_department_id;
CREATE UNIQUE INDEX IF NOT EXISTS users_login_casefold ON users(lower(username));


ALTER TABLE labs ADD COLUMN IF NOT EXISTS department_id BIGINT REFERENCES departments(id);
CREATE TABLE IF NOT EXISTS resource_departments(resource_id BIGINT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,department_id BIGINT NOT NULL REFERENCES departments(id),PRIMARY KEY(resource_id,department_id));
DO $$ BEGIN IF EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='resources' AND column_name='department_id') THEN EXECUTE 'INSERT INTO resource_departments(resource_id,department_id) SELECT id,department_id FROM resources WHERE department_id IS NOT NULL ON CONFLICT DO NOTHING'; END IF;END $$;
ALTER TABLE resources DROP COLUMN IF EXISTS department_id;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS linux_home_template TEXT;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS samba_domain_sid TEXT;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS samba_rid_base BIGINT NOT NULL DEFAULT 1000;
ALTER TABLE resources ADD COLUMN IF NOT EXISTS linux_home_template TEXT;
ALTER TABLE resources ADD COLUMN IF NOT EXISTS hidden BOOLEAN NOT NULL DEFAULT false;
CREATE OR REPLACE VIEW public_resources AS SELECT r.id,r.name,r.kind,r.description,r.instructions,r.url,r.active,ARRAY(SELECT rd.department_id FROM resource_departments rd WHERE rd.resource_id=r.id ORDER BY rd.department_id) AS department_ids,r.linux_home_template,CASE WHEN r.kind='server' THEN COALESCE(r.linux_home_template,(SELECT linux_home_template FROM settings WHERE id=1)) END AS effective_linux_home_template,r.hidden FROM resources r;
ALTER TABLE resource_groups ADD COLUMN IF NOT EXISTS department_id BIGINT REFERENCES departments(id);
ALTER TABLE applications ADD COLUMN IF NOT EXISTS department_id BIGINT REFERENCES departments(id);
ALTER TABLE audit ADD COLUMN IF NOT EXISTS department_id BIGINT REFERENCES departments(id);
CREATE INDEX IF NOT EXISTS labs_by_department ON labs(department_id,id);
CREATE INDEX IF NOT EXISTS groups_by_department ON resource_groups(department_id,id);
CREATE INDEX IF NOT EXISTS resources_scope_index ON resource_departments(department_id,resource_id);
CREATE INDEX IF NOT EXISTS applications_by_department ON applications(department_id,status,id);
CREATE INDEX IF NOT EXISTS audit_by_department ON audit(department_id,id);
-- Preserve the department at event time. No later user move reattributes historical audit.
CREATE OR REPLACE FUNCTION audit_department() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE n BIGINT; BEGIN
 IF NEW.department_id IS NOT NULL THEN RETURN NEW;END IF;
 IF NEW.target~'^[0-9]{1,18}$' THEN
  n:=NEW.target::bigint;
  IF NEW.action LIKE 'application.%' OR NEW.action LIKE 'renewal.%' THEN SELECT department_id INTO NEW.department_id FROM applications WHERE id=n;
  ELSIF NEW.action LIKE 'user.%' THEN SELECT lab_membership(role,department_id) INTO NEW.department_id FROM users WHERE id=n;
  ELSIF NEW.action LIKE 'lab.%' THEN SELECT department_id INTO NEW.department_id FROM labs WHERE id=n;
  ELSIF NEW.action LIKE 'group.%' THEN SELECT department_id INTO NEW.department_id FROM resource_groups WHERE id=n;
  ELSIF NEW.action LIKE 'resource.%' OR NEW.action LIKE 'host.%' THEN SELECT CASE WHEN count(*)=1 THEN min(department_id) END INTO NEW.department_id FROM resource_departments WHERE resource_id=n;
  END IF;
 END IF;
 IF NEW.department_id IS NULL AND NEW.actor_id IS NOT NULL THEN SELECT lab_membership(role,department_id) INTO NEW.department_id FROM users WHERE id=NEW.actor_id;END IF;
 RETURN NEW;END $$;
DROP TRIGGER IF EXISTS audit_department ON audit;
CREATE TRIGGER audit_department BEFORE INSERT ON audit FOR EACH ROW EXECUTE FUNCTION audit_department();

CREATE TABLE IF NOT EXISTS invitations(id BIGSERIAL PRIMARY KEY,digest BYTEA UNIQUE NOT NULL,department_id BIGINT NOT NULL REFERENCES departments(id),created_by BIGINT NOT NULL REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),expires_at TIMESTAMPTZ NOT NULL,revoked_at TIMESTAMPTZ,uses INTEGER NOT NULL DEFAULT 0 CHECK(uses>=0));
CREATE INDEX IF NOT EXISTS invitations_department ON invitations(department_id,id);
CREATE OR REPLACE VIEW public_invitations AS SELECT i.id,i.department_id,d.name department_name,i.created_at,i.created_by,i.expires_at,i.revoked_at,i.uses,CASE WHEN i.revoked_at IS NOT NULL THEN 'revoked' WHEN i.expires_at<=now() THEN 'expired' ELSE 'active' END status FROM invitations i JOIN departments d ON d.id=i.department_id;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS invitation_id BIGINT;
ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_invitation_id_fkey;
ALTER TABLE invitations ADD COLUMN IF NOT EXISTS sealed_link BYTEA;
ALTER TABLE invitations ALTER COLUMN expires_at DROP NOT NULL;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS avatar_policy TEXT NOT NULL DEFAULT 'none'
 CHECK (avatar_policy IN ('none','recommended','required'));
ALTER TABLE settings ADD COLUMN IF NOT EXISTS invite_email_policy TEXT NOT NULL DEFAULT 'self'
 CHECK (invite_email_policy IN ('self','approval','before','required'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_revision bigint NOT NULL DEFAULT 0;
-- Only a submitted application stores its business verification timestamp.
-- This is not a secret or per-link issuance row. Keep one-use even after a
-- pending application becomes decided, without blocking a newly issued proof.
CREATE UNIQUE INDEX IF NOT EXISTS applications_one_mail_assertion ON applications
 (invitation_id,lower(snapshot->>'email'),email_confirmation_issued_at)
 WHERE email_confirmation_issued_at IS NOT NULL;
DO $mail_assertion_shape$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.applications'::regclass
    AND conname='applications_mail_assertion_shape' AND contype='c' AND convalidated) THEN
   ALTER TABLE public.applications ADD CONSTRAINT applications_mail_assertion_shape CHECK(
     email_confirmation_issued_at IS NULL OR (
       kind='new' AND invitation_id IS NOT NULL AND (snapshot->>'email') IS NOT NULL
       AND (snapshot->>'email_policy') IS NOT DISTINCT FROM 'before'));
 END IF;
END
$mail_assertion_shape$;
ALTER TABLE applications DROP COLUMN IF EXISTS email_receipt;
CREATE OR REPLACE FUNCTION pin_application_department() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF OLD.department_id IS DISTINCT FROM NEW.department_id OR OLD.invitation_id IS DISTINCT FROM NEW.invitation_id THEN RAISE EXCEPTION 'immutable application scope' USING ERRCODE='23514'; END IF;RETURN NEW;END$$;
DROP TRIGGER IF EXISTS immutable_application_department ON applications;
CREATE TRIGGER immutable_application_department BEFORE UPDATE OF department_id,invitation_id ON applications FOR EACH ROW EXECUTE FUNCTION pin_application_department();

-- A whitelist association does not grant access by itself. Both a grant edge and eligibility must hold.
CREATE OR REPLACE FUNCTION resource_in_department(r bigint,d bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
SELECT CASE WHEN d IS NULL THEN NOT EXISTS(SELECT 1 FROM resource_departments WHERE resource_id=r)
 ELSE EXISTS(SELECT 1 FROM resource_departments WHERE resource_id=r AND department_id=d) END $$;
CREATE OR REPLACE VIEW effective_grants AS
 SELECT ug.user_id,ug.resource_id FROM user_grants ug JOIN users u ON u.id=ug.user_id WHERE resource_in_department(ug.resource_id,lab_membership(u.role,u.department_id))
 UNION SELECT gm.user_id,gg.resource_id FROM group_members gm JOIN users u ON gm.user_id=u.id JOIN resource_groups g ON g.id=gm.group_id JOIN group_grants gg ON gg.group_id=g.id WHERE g.department_id IS NOT DISTINCT FROM lab_membership(u.role,u.department_id) AND resource_in_department(gg.resource_id,g.department_id);

-- Keep the department which justified each grant. NULL is an explicit nondepartmental origin,
-- never a wildcard. Migration runs once; do not recompute history on every restart.
DO $$BEGIN
 IF NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='user_grants' AND column_name='origin_department_id') THEN
  ALTER TABLE user_grants ADD COLUMN origin_department_id BIGINT REFERENCES departments(id);
  UPDATE user_grants g SET origin_department_id=lab_membership(u.role,u.department_id) FROM users u WHERE g.user_id=u.id;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='group_grants' AND column_name='origin_department_id') THEN
  ALTER TABLE group_grants ADD COLUMN origin_department_id BIGINT REFERENCES departments(id);
  UPDATE group_grants g SET origin_department_id=rg.department_id FROM resource_groups rg WHERE g.group_id=rg.id;
 END IF;END $$;
CREATE OR REPLACE FUNCTION stamp_grant_origin() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_TABLE_NAME='user_grants' THEN SELECT lab_membership(u.role,u.department_id) INTO NEW.origin_department_id FROM users u WHERE u.id=NEW.user_id; ELSE SELECT rg.department_id INTO NEW.origin_department_id FROM resource_groups rg WHERE rg.id=NEW.group_id;END IF;
 RETURN NEW;END $$;
DROP TRIGGER IF EXISTS stamp_user_grant ON user_grants;CREATE TRIGGER stamp_user_grant BEFORE INSERT ON user_grants FOR EACH ROW EXECUTE FUNCTION stamp_grant_origin();
DROP TRIGGER IF EXISTS stamp_group_grant ON group_grants;CREATE TRIGGER stamp_group_grant BEFORE INSERT ON group_grants FOR EACH ROW EXECUTE FUNCTION stamp_grant_origin();
CREATE OR REPLACE VIEW effective_grants AS SELECT ug.user_id,ug.resource_id FROM user_grants ug JOIN users u ON u.id=ug.user_id WHERE ug.origin_department_id IS NOT DISTINCT FROM lab_membership(u.role,u.department_id) AND resource_in_department(ug.resource_id,ug.origin_department_id)
UNION SELECT gm.user_id,gg.resource_id FROM group_members gm JOIN users u ON gm.user_id=u.id JOIN resource_groups g ON g.id=gm.group_id JOIN group_grants gg ON gg.group_id=g.id WHERE g.department_id IS NOT DISTINCT FROM lab_membership(u.role,u.department_id) AND gg.origin_department_id IS NOT DISTINCT FROM g.department_id AND resource_in_department(gg.resource_id,gg.origin_department_id);

-- Migrate sole-department permission groups to an actual many-to-many relation.
-- Empty scopes are historical only; API never creates them.
CREATE TABLE IF NOT EXISTS group_departments(
 group_id BIGINT NOT NULL REFERENCES resource_groups(id) ON DELETE CASCADE,
 department_id BIGINT NOT NULL REFERENCES departments(id),
 PRIMARY KEY(group_id,department_id)
);
CREATE INDEX IF NOT EXISTS group_departments_scope ON group_departments(department_id,group_id);
CREATE INDEX IF NOT EXISTS group_members_by_group ON group_members(group_id,user_id);
INSERT INTO group_departments(group_id,department_id)
 SELECT id,department_id FROM resource_groups WHERE department_id IS NOT NULL ON CONFLICT DO NOTHING;
ALTER TABLE resource_groups ADD COLUMN IF NOT EXISTS posix_gid BIGINT UNIQUE REFERENCES directory_groups(gid_number)
 CHECK(posix_gid BETWEEN 1000 AND 4294967294 AND posix_gid<>65534);

CREATE TABLE IF NOT EXISTS directory_group_imports (
    gid_number bigint PRIMARY KEY REFERENCES directory_groups(gid_number) ON UPDATE CASCADE,
    group_id bigint NOT NULL UNIQUE REFERENCES resource_groups(id) ON DELETE CASCADE,
    source_name text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT now()
);

DO $$ BEGIN
 IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='directory_group_imports'::regclass AND conname='directory_group_imports_gid_number_fkey' AND confupdtype='a') THEN
 ALTER TABLE directory_group_imports DROP CONSTRAINT directory_group_imports_gid_number_fkey,
 ADD FOREIGN KEY (gid_number) REFERENCES directory_groups(gid_number) ON UPDATE CASCADE;
 END IF;
END $$;
CREATE TABLE IF NOT EXISTS directory_source_profiles (
    user_id bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    dn text NOT NULL UNIQUE,
    attributes jsonb NOT NULL CHECK (jsonb_typeof(attributes)='object')
);

CREATE OR REPLACE FUNCTION resource_available_to_group(r bigint,g bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN EXISTS(SELECT 1 FROM group_departments gd WHERE gd.group_id=g)
 THEN NOT EXISTS(SELECT 1 FROM group_departments gd WHERE gd.group_id=g AND NOT resource_in_department(r,gd.department_id))
 ELSE resource_in_department(r,NULL) END $$;

CREATE OR REPLACE VIEW public_resource_groups AS
 SELECT g.id,g.name,g.description,g.department_id,g.posix_gid,
 ARRAY(SELECT gd.department_id FROM group_departments gd WHERE gd.group_id=g.id ORDER BY gd.department_id) AS department_ids,
 ARRAY(SELECT d.name FROM group_departments gd JOIN departments d ON d.id=gd.department_id WHERE gd.group_id=g.id ORDER BY gd.department_id) AS department_names,
 (SELECT string_agg(d.name, ', ' ORDER BY gd.department_id) FROM group_departments gd JOIN departments d ON d.id=gd.department_id WHERE gd.group_id=g.id) AS department_name
 FROM resource_groups g;
CREATE OR REPLACE VIEW group_resource_access AS
 SELECT gm.user_id,gg.resource_id,gm.group_id FROM group_members gm
 JOIN users u ON u.id=gm.user_id JOIN group_grants gg ON gg.group_id=gm.group_id
 WHERE u.role<>'admin' AND u.state<>'deleted'
 AND (EXISTS(SELECT 1 FROM group_departments gd WHERE gd.group_id=gm.group_id AND gd.department_id=u.department_id)
      OR (u.department_id IS NULL AND NOT EXISTS(SELECT 1 FROM group_departments gd WHERE gd.group_id=gm.group_id)))
 AND NOT EXISTS (
   SELECT 1 FROM group_departments scope
   WHERE scope.group_id=gg.group_id AND NOT EXISTS (
     SELECT 1 FROM resource_departments rd
     WHERE rd.resource_id=gg.resource_id AND rd.department_id=scope.department_id))
 AND (u.department_id IS NOT NULL OR NOT EXISTS (
   SELECT 1 FROM resource_departments rd WHERE rd.resource_id=gg.resource_id));
ALTER TABLE users ADD COLUMN IF NOT EXISTS require_verified_email boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS terminal_resource_links (
 application_id bigint PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 server_id bigint NOT NULL REFERENCES resources(id) ON DELETE RESTRICT,
 CHECK (application_id <> server_id)
);
CREATE TABLE IF NOT EXISTS oidc_resource_clients (
 application_id bigint PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 claim_name text NOT NULL DEFAULT 'resource_ids' CHECK (claim_name ~ '^resource_[a-z0-9_]{1,48}$' AND claim_name <> 'resource_admin')
);
CREATE TABLE IF NOT EXISTS oidc_resource_members (
 application_id bigint NOT NULL REFERENCES oidc_resource_clients ON DELETE CASCADE,
 resource_id bigint NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
 PRIMARY KEY(application_id,resource_id), CHECK (application_id <> resource_id)
);
CREATE OR REPLACE VIEW effective_grants AS
WITH base AS NOT MATERIALIZED (
 SELECT ug.user_id,ug.resource_id FROM user_grants ug JOIN users u ON u.id=ug.user_id
 WHERE (NOT u.require_verified_email OR u.email_verified) AND ug.origin_department_id IS NOT DISTINCT FROM lab_membership(u.role,u.department_id) AND resource_in_department(ug.resource_id,ug.origin_department_id)
 UNION SELECT ga.user_id,ga.resource_id FROM group_resource_access ga JOIN users u ON u.id=ga.user_id
 WHERE NOT u.require_verified_email OR u.email_verified
 UNION SELECT u.id,r.id FROM users u CROSS JOIN resources r
 WHERE u.role='admin' AND u.state='active' AND r.active
   AND (NOT u.require_verified_email OR u.email_verified)
   AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
)
SELECT b.user_id,b.resource_id FROM base b
WHERE NOT EXISTS (SELECT 1 FROM terminal_resource_links l WHERE l.application_id=b.resource_id)
 AND NOT EXISTS (SELECT 1 FROM oidc_resource_clients c WHERE c.application_id=b.resource_id)
UNION
SELECT b.user_id,m.application_id FROM base b
JOIN oidc_resource_members m ON m.resource_id=b.resource_id
JOIN resources member ON member.id=m.resource_id AND member.kind='server' AND member.active
JOIN resources client ON client.id=m.application_id AND client.kind='application' AND client.active
UNION
SELECT b.user_id,l.application_id FROM base b
JOIN terminal_resource_links l ON l.server_id=b.resource_id
JOIN resources host ON host.id=l.server_id AND host.kind='server' AND host.active
JOIN resources app ON app.id=l.application_id AND app.kind='application' AND app.active;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS approved_profile jsonb;
DO $$
BEGIN
 IF to_regclass('public.provider_catalog_grants') IS NULL THEN
   CREATE VIEW public.provider_catalog_grants AS SELECT NULL::bigint AS user_id,NULL::bigint AS resource_id WHERE false;
 END IF;
END $$;

CREATE TABLE IF NOT EXISTS directory_link_jobs(
 kind text NOT NULL CHECK(kind IN ('user','group')),
 entity_id bigint NOT NULL,
 next_try timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(kind,entity_id)
);
CREATE OR REPLACE FUNCTION enqueue_directory_link() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k text; n bigint;
BEGIN
 IF TG_TABLE_NAME='users' THEN
   IF NOT (NEW.directory_managed OR NEW.migrated) OR NEW.state='deleted' THEN RETURN NEW; END IF;
   IF TG_OP='UPDATE' AND (NEW.real_name,NEW.student_level,NEW.directory_managed,NEW.migrated)
      IS NOT DISTINCT FROM (OLD.real_name,OLD.student_level,OLD.directory_managed,OLD.migrated) THEN RETURN NEW; END IF;
   k:='user'; n:=NEW.id;
 ELSIF TG_TABLE_NAME='directory_group_imports' THEN
   k:='group'; n:=NEW.group_id;
 ELSE
   IF (NEW.name,NEW.description) IS NOT DISTINCT FROM (OLD.name,OLD.description)
      OR NOT EXISTS(SELECT 1 FROM directory_group_imports WHERE group_id=NEW.id) THEN RETURN NEW; END IF;
   k:='group'; n:=NEW.id;
 END IF;
 INSERT INTO directory_link_jobs(kind,entity_id) VALUES(k,n)
 ON CONFLICT(kind,entity_id) DO UPDATE SET next_try=now();
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER directory_link_user AFTER INSERT OR UPDATE OF real_name,student_level,directory_managed,migrated
 ON users FOR EACH ROW EXECUTE FUNCTION enqueue_directory_link();
CREATE OR REPLACE TRIGGER directory_link_group AFTER UPDATE OF name,description
 ON resource_groups FOR EACH ROW EXECUTE FUNCTION enqueue_directory_link();
CREATE OR REPLACE TRIGGER directory_link_import AFTER INSERT OR UPDATE OF group_id,gid_number
 ON directory_group_imports FOR EACH ROW EXECUTE FUNCTION enqueue_directory_link();

CREATE TABLE IF NOT EXISTS portal_api_keys(
 id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 label text NOT NULL, token_digest bytea UNIQUE NOT NULL, site_key text NOT NULL,
 auth_epoch bigint NOT NULL, identity_epoch bigint NOT NULL, scopes text[] NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS portal_api_keys_owner ON portal_api_keys(user_id,expires_at);
CREATE OR REPLACE FUNCTION public.revoke_role_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM portal_api_keys WHERE user_id=OLD.id;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER portal_role_keys AFTER UPDATE ON public.users
FOR EACH ROW WHEN ((OLD.role,OLD.department_id,OLD.lab_id) IS DISTINCT FROM (NEW.role,NEW.department_id,NEW.lab_id))
EXECUTE FUNCTION public.revoke_role_keys();

-- Only recovery sessions recognize this version; leave auth_epoch semantics untouched.
CREATE OR REPLACE FUNCTION public.bump_term_recovery_epoch()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  NEW.term_recovery_epoch := GREATEST(NEW.term_recovery_epoch, OLD.term_recovery_epoch + 1);
  RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER portal_term_recovery_identity_changed BEFORE UPDATE ON public.users
FOR EACH ROW WHEN (
  (OLD.expires_on,OLD.state,OLD.username,OLD.email,OLD.email_verified,OLD.require_verified_email,
   OLD.password_hash,OLD.migrated,OLD.directory_managed) IS DISTINCT FROM
  (NEW.expires_on,NEW.state,NEW.username,NEW.email,NEW.email_verified,NEW.require_verified_email,
   NEW.password_hash,NEW.migrated,NEW.directory_managed)
) EXECUTE FUNCTION public.bump_term_recovery_epoch();

CREATE TABLE IF NOT EXISTS login_protection_policy (
    id integer PRIMARY KEY CHECK (id=1),
    revision bigint NOT NULL DEFAULT 1,
    policy jsonb NOT NULL
);
