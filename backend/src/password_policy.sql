-- Local portal password-age policy, applied by backend startup (main.rs).
-- Exact baseline d7bfebe51916d713a6b8f4644bc062f259bee9fd.
-- LDAP-managed identities remain directory-authoritative; this local view excludes them.
ALTER TABLE public.settings
 ADD COLUMN IF NOT EXISTS password_max_age_days integer CHECK(password_max_age_days BETWEEN 1 AND 999999),
 ADD COLUMN IF NOT EXISTS password_policy_since timestamptz;
ALTER TABLE public.users
 ADD COLUMN IF NOT EXISTS password_last_changed_at timestamptz,
 ADD COLUMN IF NOT EXISTS password_force_change boolean NOT NULL DEFAULT false,
 ADD COLUMN IF NOT EXISTS password_age_override_days integer CHECK(password_age_override_days BETWEEN 0 AND 999999),
 ADD COLUMN IF NOT EXISTS password_age_override_since timestamptz;

-- Old rows deliberately retain NULL actual change timestamps, not created_at.
-- NULL global policy = disabled; NULL account override = inherit; 0 = explicitly disabled.
-- On explicit first activation use a real policy start time as the grace basis
-- only for credentials whose actual creation/change timestamp is unknown.
CREATE OR REPLACE FUNCTION public.stamp_portal_password_global_policy()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
 IF NEW.password_max_age_days IS NULL THEN
   NEW.password_policy_since:=NULL;
 ELSIF TG_OP='INSERT' THEN
   NEW.password_policy_since:=statement_timestamp();
 ELSIF OLD.password_max_age_days IS NULL THEN
   NEW.password_policy_since:=statement_timestamp();
 ELSE
   NEW.password_policy_since:=OLD.password_policy_since;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER portal_password_global_policy_stamp
 BEFORE INSERT OR UPDATE OF password_max_age_days,password_policy_since ON public.settings
 FOR EACH ROW EXECUTE FUNCTION public.stamp_portal_password_global_policy();

CREATE OR REPLACE FUNCTION public.stamp_portal_password_credential()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
 IF NEW.password_age_override_days IS NULL OR NEW.password_age_override_days=0 THEN
   NEW.password_age_override_since:=NULL;
 ELSIF TG_OP='INSERT' THEN
   NEW.password_age_override_since:=statement_timestamp();
 ELSIF OLD.password_age_override_days IS NULL OR OLD.password_age_override_days=0 THEN
   NEW.password_age_override_since:=statement_timestamp();
 ELSE
   NEW.password_age_override_since:=OLD.password_age_override_since;
 END IF;
 IF NOT NEW.migrated AND NOT NEW.directory_managed AND NEW.password_hash IS NOT NULL THEN
   IF TG_OP='INSERT' THEN
     NEW.password_last_changed_at:=statement_timestamp();
   ELSIF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
     NEW.password_last_changed_at:=statement_timestamp();
   END IF;
 END IF;
 -- No automatic clearing of explicit force flag upon admin provisioning/reset:
 -- successful authorized self-change or verified password recovery does that.
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER portal_password_credential_stamp
 BEFORE INSERT OR UPDATE OF password_hash,password_age_override_days,password_age_override_since ON public.users
 FOR EACH ROW EXECUTE FUNCTION public.stamp_portal_password_credential();

-- Pure policy predicate, independently testable with an injected observation time.
-- Days are fixed 24h elapsed UTC intervals, independent of SQL session DST.
CREATE OR REPLACE FUNCTION public.portal_password_policy_eval(
 p_force boolean,p_last_set timestamptz,p_global_days integer,p_global_since timestamptz,
 p_override_days integer,p_override_since timestamptz,p_observed_at timestamptz
) RETURNS TABLE(password_change_required boolean,password_expires_at timestamptz,password_change_reason text)
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public AS $$
 WITH config AS (
  SELECT coalesce(p_override_days,p_global_days) AS max_days,
      coalesce(p_last_set,CASE WHEN p_override_days IS NULL THEN p_global_since ELSE p_override_since END) AS basis
 ), deadline AS (
  SELECT max_days,basis,
   CASE WHEN max_days>0 AND basis IS NOT NULL THEN basis+make_interval(secs=>max_days::double precision*86400) END AS until
  FROM config
 )
 SELECT CASE
   WHEN coalesce(p_force,false) THEN true
   WHEN max_days>0 AND (basis IS NULL OR p_observed_at IS NULL OR p_observed_at>=until) THEN true
   ELSE false END,
  until,
  CASE WHEN coalesce(p_force,false) THEN 'required'
       WHEN max_days>0 AND (basis IS NULL OR p_observed_at IS NULL) THEN 'required'
       WHEN max_days>0 AND p_observed_at>=until THEN 'expired'
       ELSE NULL END
 FROM deadline;
$$;
-- Do not treat absence from this local-only view as directory authorization.
-- Directory-managed password status requires separately verified provider policy.
CREATE OR REPLACE TRIGGER portal_term_recovery_password_policy_changed BEFORE UPDATE ON public.users
FOR EACH ROW WHEN (
  (OLD.password_force_change,OLD.password_age_override_days,OLD.password_last_changed_at,OLD.password_age_override_since)
  IS DISTINCT FROM
  (NEW.password_force_change,NEW.password_age_override_days,NEW.password_last_changed_at,NEW.password_age_override_since)
) EXECUTE FUNCTION public.bump_term_recovery_epoch();

CREATE OR REPLACE VIEW public.portal_local_password_status AS
 SELECT u.id,p.password_change_required,p.password_expires_at,p.password_change_reason
 FROM public.users u CROSS JOIN public.settings s
 CROSS JOIN LATERAL public.portal_password_policy_eval(
   u.password_force_change,u.password_last_changed_at,s.password_max_age_days,s.password_policy_since,
   u.password_age_override_days,u.password_age_override_since,statement_timestamp()) p
 WHERE s.id=1 AND NOT u.migrated AND NOT u.directory_managed AND u.password_hash IS NOT NULL;
