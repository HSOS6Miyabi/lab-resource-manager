CREATE TABLE IF NOT EXISTS directory_source_profiles (
    user_id bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    dn text NOT NULL UNIQUE,
    attributes jsonb NOT NULL CHECK (jsonb_typeof(attributes)='object')
);
CREATE TABLE IF NOT EXISTS directory_shared_contacts (
    user_id bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    address text NOT NULL
);
REVOKE ALL ON directory_source_profiles,directory_shared_contacts FROM PUBLIC;
ALTER TABLE users ADD COLUMN IF NOT EXISTS directory_contact_only boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION classify_directory_contact() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.directory_contact_only := false;
    IF NEW.email IS NOT NULL AND EXISTS (
        SELECT FROM directory_shared_contacts WHERE lower(address)=lower(NEW.email)
    ) THEN
        IF NEW.email_verified OR NOT NEW.migrated OR NOT NEW.directory_managed OR NOT EXISTS (
            SELECT FROM directory_shared_contacts
            WHERE user_id=NEW.id AND lower(address)=lower(NEW.email)
        ) THEN
            RAISE EXCEPTION 'Address reserved for directory contact' USING ERRCODE='23505';
        END IF;
        NEW.directory_contact_only := true;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER classify_directory_contact
BEFORE INSERT OR UPDATE OF email,email_verified,directory_contact_only,migrated,directory_managed ON users
FOR EACH ROW EXECUTE FUNCTION classify_directory_contact();
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_indexes WHERE schemaname=current_schema()
                   AND indexname='users_email_unique' AND indexdef LIKE '%directory_contact_only%') THEN
        CREATE UNIQUE INDEX users_primary_email_unique ON users(lower(email))
            WHERE state<>'deleted' AND NOT directory_contact_only;
        DROP INDEX users_email_unique;
        ALTER INDEX users_primary_email_unique RENAME TO users_email_unique;
    END IF;
END $$;
