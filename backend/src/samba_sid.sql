CREATE OR REPLACE FUNCTION canonical_samba_domain_sid(value text)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT AS $$
 SELECT CASE WHEN value ~ '^S-1-5-21-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$'
 THEN value <> 'S-1-5-21-0-0-0'
  AND split_part(value,'-',5)::bigint <= 4294967295
  AND split_part(value,'-',6)::bigint <= 4294967295
  AND split_part(value,'-',7)::bigint <= 4294967295
 ELSE false END
$$;

CREATE TABLE IF NOT EXISTS samba_sid_profile(
 id SMALLINT PRIMARY KEY CHECK(id=1),
 prefix TEXT NOT NULL CHECK(canonical_samba_domain_sid(prefix)),
 locked_at TIMESTAMPTZ
);

CREATE OR REPLACE FUNCTION prevent_locked_samba_sid_rewrite()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.locked_at IS NOT NULL THEN
  IF TG_OP='DELETE' THEN
   RAISE EXCEPTION 'locked_samba_sid' USING ERRCODE='23514';
  ELSIF NEW.prefix IS DISTINCT FROM OLD.prefix OR NEW.locked_at IS DISTINCT FROM OLD.locked_at THEN
   RAISE EXCEPTION 'locked_samba_sid' USING ERRCODE='23514';
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS samba_sid_write_fence ON samba_sid_profile;
CREATE TRIGGER samba_sid_write_fence BEFORE UPDATE OR DELETE ON samba_sid_profile
FOR EACH ROW EXECUTE FUNCTION prevent_locked_samba_sid_rewrite();

CREATE OR REPLACE FUNCTION pin_samba_sid_prefix(expected text)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 UPDATE samba_sid_profile SET locked_at=COALESCE(locked_at,statement_timestamp())
 WHERE id=1 AND prefix=expected;
 RETURN FOUND;
END
$$;

-- Keep the legacy settings field readable by older clients.
UPDATE samba_sid_profile p SET prefix=s.samba_domain_sid
FROM settings s WHERE s.id=p.id AND p.locked_at IS NULL
 AND canonical_samba_domain_sid(s.samba_domain_sid) AND p.prefix<>s.samba_domain_sid;

CREATE OR REPLACE FUNCTION mirror_samba_sid_prefix()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE settings SET samba_domain_sid=NEW.prefix WHERE id=NEW.id
 AND samba_domain_sid IS DISTINCT FROM NEW.prefix;
 RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS samba_sid_settings_mirror ON samba_sid_profile;
CREATE TRIGGER samba_sid_settings_mirror AFTER INSERT OR UPDATE OF prefix ON samba_sid_profile
FOR EACH ROW EXECUTE FUNCTION mirror_samba_sid_prefix();

UPDATE settings s SET samba_domain_sid=p.prefix FROM samba_sid_profile p
 WHERE s.id=p.id AND s.samba_domain_sid IS DISTINCT FROM p.prefix;

CREATE OR REPLACE FUNCTION check_samba_sid_mirror()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM samba_sid_profile WHERE id=NEW.id AND prefix IS DISTINCT FROM NEW.samba_domain_sid) THEN
  RAISE EXCEPTION 'samba_sid_mismatch' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS samba_sid_settings_check ON settings;
CREATE TRIGGER samba_sid_settings_check BEFORE UPDATE OF samba_domain_sid ON settings
FOR EACH ROW EXECUTE FUNCTION check_samba_sid_mirror();
