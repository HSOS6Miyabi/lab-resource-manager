DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='users'::regclass AND conname='users_lab_role_v3') THEN
  ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
  ALTER TABLE users ADD CONSTRAINT users_role_check CHECK(role IN('member','lab_admin','department_admin','admin'));
  ALTER TABLE users ADD CONSTRAINT users_lab_role_v3 CHECK(role<>'lab_admin' OR (department_id IS NOT NULL AND lab_id IS NOT NULL));
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS users_actual_lab_idx ON users(department_id,lab_id,id) WHERE state<>'deleted';
CREATE INDEX IF NOT EXISTS applications_submitted_lab_idx ON applications(department_id,(snapshot->'lab_id'),id);
CREATE OR REPLACE FUNCTION revoke_lab_admin_on_membership_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.role='lab_admin' AND NEW.role='lab_admin' AND (NEW.lab_id IS DISTINCT FROM OLD.lab_id OR NEW.department_id IS DISTINCT FROM OLD.department_id) THEN
  NEW.role := 'member';
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS revoke_lab_admin_on_membership_change ON users;
CREATE TRIGGER revoke_lab_admin_on_membership_change BEFORE UPDATE OF lab_id,department_id ON users FOR EACH ROW EXECUTE FUNCTION revoke_lab_admin_on_membership_change();
CREATE OR REPLACE FUNCTION revoke_lab_admin_on_lab_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT NEW.active OR NEW.department_id IS DISTINCT FROM OLD.department_id THEN
  UPDATE users SET role='member' WHERE lab_id=OLD.id AND role='lab_admin';
 END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS revoke_lab_admin_on_lab_change ON labs;
CREATE TRIGGER revoke_lab_admin_on_lab_change AFTER UPDATE OF active,department_id ON labs FOR EACH ROW EXECUTE FUNCTION revoke_lab_admin_on_lab_change();
ALTER TABLE invitations ADD COLUMN IF NOT EXISTS lab_id BIGINT REFERENCES labs(id);
CREATE INDEX IF NOT EXISTS invitations_lab_idx ON invitations(department_id,lab_id,id);
