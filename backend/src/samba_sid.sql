-- This setting defines the namespace for future portal-managed SIDs only.
-- Existing directory / Samba identities belong to their original authority.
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

-- A future managed Samba issuer must first confirm the exact prefix against
-- the real directory/Samba authority, then commit this fence before any
-- external SID issuance. A stale expected prefix cannot lock a newer setting.
-- Not a substitute for publishing a Samba domain or verifying SMB login.
CREATE OR REPLACE FUNCTION pin_samba_sid_prefix(expected text)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 UPDATE samba_sid_profile SET locked_at=COALESCE(locked_at,statement_timestamp())
 WHERE id=1 AND prefix=expected;
 RETURN FOUND;
END
$$;
