BEGIN;
CREATE TABLE IF NOT EXISTS provider_state (
  model text NOT NULL, id text NOT NULL, body jsonb NOT NULL,
  expires timestamptz NOT NULL, consumed timestamptz,
  PRIMARY KEY (model,id)
);
CREATE INDEX IF NOT EXISTS provider_expiry ON provider_state(expires);
CREATE INDEX IF NOT EXISTS provider_grant ON provider_state((body->>'grantId'));
CREATE INDEX IF NOT EXISTS provider_uid ON provider_state((body->>'uid'));
CREATE TABLE IF NOT EXISTS provider_admin_grants (
  user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resource_id bigint NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  issuer text NOT NULL, client_id text NOT NULL, subject text NOT NULL,
  bound_username text NOT NULL, confirmed_saml_email text,
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(user_id,resource_id)
);
REVOKE ALL ON provider_admin_grants FROM PUBLIC,lab_provider;
-- Registry covers only the provider's reserved subject namespace, never passwords or directory data.
DO $portal_subject_migration$
DECLARE
  had_fallback boolean := EXISTS(SELECT 1 FROM pg_attribute
    WHERE attrelid='public.users'::regclass AND attname='portal_subject' AND NOT attisdropped);
  first_install boolean := to_regclass('public.provider_portal_subjects') IS NULL;
BEGIN
  ALTER TABLE public.users ADD COLUMN IF NOT EXISTS portal_subject uuid NOT NULL DEFAULT gen_random_uuid();
  CREATE TABLE IF NOT EXISTS public.provider_portal_subjects (
    issuer text NOT NULL,
    user_id bigint REFERENCES public.users(id) ON DELETE SET NULL,
    subject text NOT NULL CHECK (subject ~ '^portal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    kind text NOT NULL CHECK (kind IN ('fallback','directory')),
    PRIMARY KEY (issuer,subject)
  );
  CREATE UNIQUE INDEX IF NOT EXISTS provider_portal_fallback_actor
    ON public.provider_portal_subjects(issuer,user_id) WHERE kind='fallback';
  IF first_install THEN
    INSERT INTO public.provider_portal_subjects(issuer,user_id,subject,kind)
    SELECT issuer,user_id,subject,'directory' FROM public.oidc_subject_link
    WHERE subject ~ '^portal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
  END IF;
  IF first_install AND had_fallback THEN
    -- Old providers could issue these exact deterministic subjects. Preserve
    -- still-unlinked admins' candidates; never infer a history for linked users.
    INSERT INTO public.provider_portal_subjects(issuer,user_id,subject,kind)
    SELECT i.issuer,u.id,'portal:'||u.portal_subject::text,'fallback'
    FROM (
      SELECT DISTINCT c.issuer
      FROM public.sso_imported_client c JOIN public.resources r ON r.id=c.resource_id
      WHERE c.protocol='oidc' AND r.kind='application' AND r.active
    ) i CROSS JOIN public.users u
    WHERE u.role='admin' AND u.state='active'
      AND (NOT u.require_verified_email OR u.email_verified)
      AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
      AND NOT EXISTS(SELECT 1 FROM public.oidc_subject_link l WHERE l.issuer=i.issuer
        AND (l.user_id=u.id OR l.subject='portal:'||u.portal_subject::text));
  END IF;
END
$portal_subject_migration$;
ALTER TABLE public.provider_portal_subjects OWNER TO lab_app;
REVOKE ALL ON public.provider_portal_subjects FROM PUBLIC,lab_provider;

-- Application subjects are stable even when an external sign-in link changes.
DO $account_ids$
BEGIN
  IF to_regclass('public.provider_account_ids') IS NULL THEN
    CREATE TABLE public.provider_account_ids (
      issuer text NOT NULL,
      user_id bigint REFERENCES public.users(id) ON DELETE SET NULL,
      subject text NOT NULL,
      PRIMARY KEY (issuer,subject),
      UNIQUE (issuer,user_id)
    );
    INSERT INTO public.provider_account_ids(issuer,user_id,subject)
    SELECT l.issuer,l.user_id,l.subject FROM public.oidc_subject_link l
    WHERE EXISTS (SELECT 1 FROM public.sso_imported_client c WHERE c.issuer=l.issuer);
  END IF;
END
$account_ids$;
ALTER TABLE public.provider_account_ids OWNER TO lab_app;
REVOKE ALL ON public.provider_account_ids FROM PUBLIC,lab_provider;

CREATE OR REPLACE FUNCTION public.reserve_provider_portal_subject(
  app bigint, i text, client_key text, actor bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
  name text;
BEGIN
  -- Don't select a new subject from an intentionally older transaction snapshot.
  IF current_setting('transaction_isolation') <> 'read committed' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('provider-portal-actor',i,actor)::text,0));
  SELECT 'portal:'||u.portal_subject::text INTO name
  FROM public.users u JOIN public.sso_imported_client c ON c.resource_id=app
  JOIN public.resources r ON r.id=c.resource_id
  WHERE u.id=actor AND u.state='active' AND c.issuer=i AND c.client_id=client_key
    AND c.protocol='oidc' AND r.kind='application' AND r.active
    AND (NOT u.require_verified_email OR u.email_verified)
    AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM public.portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required)
    AND EXISTS(SELECT 1 FROM public.effective_grants g WHERE g.user_id=u.id AND g.resource_id=r.id)
    AND NOT EXISTS(SELECT 1 FROM public.provider_portal_subjects p
      WHERE p.issuer=i AND p.user_id=u.id AND p.kind='fallback');
  IF name IS NULL OR EXISTS(SELECT 1 FROM public.provider_account_ids l
    WHERE l.issuer=i AND (l.user_id=actor OR l.subject=name))
  THEN RETURN; END IF;
  INSERT INTO public.provider_portal_subjects(issuer,user_id,subject,kind)
  VALUES(i,actor,name,'fallback') ON CONFLICT (issuer,subject) DO NOTHING;
END
$$;
ALTER FUNCTION public.reserve_provider_portal_subject(bigint,text,text,bigint) OWNER TO lab_app;
REVOKE ALL ON FUNCTION public.reserve_provider_portal_subject(bigint,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reserve_provider_portal_subject(bigint,text,text,bigint) TO lab_provider;

CREATE OR REPLACE FUNCTION public.guard_provider_portal_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
  before_actor bigint;
  after_actor bigint;
  lock_key bigint;
  reserved integer;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    before_actor := hashtextextended(jsonb_build_array('provider-portal-actor',OLD.issuer,OLD.user_id)::text,0);
  END IF;
  IF TG_OP <> 'DELETE' THEN
    after_actor := hashtextextended(jsonb_build_array('provider-portal-actor',NEW.issuer,NEW.user_id)::text,0);
  END IF;
  FOR lock_key IN SELECT DISTINCT k FROM unnest(ARRAY[before_actor,after_actor]) AS t(k) WHERE k IS NOT NULL ORDER BY k
  LOOP
    PERFORM pg_advisory_xact_lock(lock_key);
  END LOOP;
  IF TG_OP <> 'INSERT' THEN
    IF TG_OP='DELETE' OR (OLD.issuer,OLD.subject,OLD.user_id)
      IS DISTINCT FROM (NEW.issuer,NEW.subject,NEW.user_id) THEN
      DELETE FROM public.provider_portal_subjects
      WHERE issuer=OLD.issuer AND subject=OLD.subject AND user_id=OLD.user_id AND kind='directory';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  END IF;
  IF NEW.subject ~ '^portal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    -- This is an atomic shared key even when both writers run concurrently.
    INSERT INTO public.provider_portal_subjects AS p(issuer,user_id,subject,kind)
    VALUES(NEW.issuer,NEW.user_id,NEW.subject,'directory')
    ON CONFLICT (issuer,subject) DO UPDATE SET user_id=p.user_id
      WHERE p.user_id=EXCLUDED.user_id
    RETURNING 1 INTO reserved;
    IF reserved IS NULL THEN
      RAISE EXCEPTION 'provider subject is reserved for a different portal identity' USING ERRCODE='23505';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION public.guard_provider_portal_link() OWNER TO lab_app;
REVOKE ALL ON FUNCTION public.guard_provider_portal_link() FROM PUBLIC,lab_provider;
DROP TRIGGER IF EXISTS provider_portal_link_guard ON public.oidc_subject_link;
CREATE TRIGGER provider_portal_link_guard
BEFORE INSERT OR UPDATE OF issuer,subject,user_id OR DELETE ON public.oidc_subject_link
FOR EACH ROW EXECUTE FUNCTION public.guard_provider_portal_link();
CREATE OR REPLACE VIEW provider_accounts WITH (security_barrier=true) AS
 SELECT DISTINCT c.resource_id,c.client_id,l.issuer,l.subject,u.id AS user_id,
   u.username,u.real_name,
   CASE WHEN NOT u.directory_contact_only THEN u.email
        WHEN c.protocol='saml' AND a.confirmed_saml_email=u.email THEN u.email
   END AS email,u.email_verified,u.uid_number,
   (SELECT 'data:image/jpeg;base64,'||replace(encode(o.avatar_jpeg,'base64'),chr(10),'')
    FROM service_objects o WHERE o.owner_user=u.id) AS picture
 FROM sso_imported_client c
 JOIN resources r ON r.id=c.resource_id AND r.active AND r.kind='application'
 JOIN effective_grants g ON g.resource_id=r.id
 JOIN users u ON u.id=g.user_id
 LEFT JOIN provider_portal_subjects pinned ON pinned.issuer=c.issuer AND pinned.user_id=u.id AND pinned.kind='fallback'
 JOIN LATERAL (
   SELECT link.issuer,link.subject FROM provider_account_ids link
   WHERE link.issuer=c.issuer AND link.user_id=u.id
     AND NOT (c.protocol='oidc' AND pinned.subject IS NOT NULL)
   UNION ALL
   SELECT c.issuer,pinned.subject
   WHERE c.protocol='oidc' AND pinned.subject IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM provider_account_ids link
       WHERE link.issuer=c.issuer AND link.subject=pinned.subject AND link.user_id IS DISTINCT FROM u.id)
   UNION ALL
   SELECT c.issuer,'portal:'||u.portal_subject::text
   WHERE c.protocol='saml' AND u.portal_subject IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM provider_portal_subjects occupied
       WHERE occupied.issuer=c.issuer AND occupied.subject='portal:'||u.portal_subject::text
         AND occupied.user_id IS DISTINCT FROM u.id)
     AND NOT EXISTS (
     SELECT 1 FROM provider_account_ids link WHERE link.issuer=c.issuer AND link.user_id=u.id)
     AND NOT EXISTS (
     SELECT 1 FROM provider_account_ids link WHERE link.issuer=c.issuer AND link.subject='portal:'||u.portal_subject::text)
 ) l ON true
 LEFT JOIN provider_admin_grants a ON a.user_id=u.id AND a.resource_id=c.resource_id
   AND a.client_id=c.client_id AND a.issuer=c.issuer AND a.subject=l.subject
   AND a.bound_username=u.username AND u.role='admin'
 WHERE u.state='active' AND (NOT u.require_verified_email OR u.email_verified)
   AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM public.portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required);
GRANT SELECT ON provider_accounts TO lab_provider;
CREATE OR REPLACE VIEW provider_resource_claims WITH (security_barrier=true) AS
 SELECT c.application_id, g.user_id, c.claim_name,
        array_agg(DISTINCT m.resource_id::text ORDER BY m.resource_id::text) AS resource_ids,
        u.role='admin' AS resource_admin
 FROM oidc_resource_clients c
 JOIN oidc_resource_members m USING(application_id)
 JOIN resources r ON r.id=m.resource_id AND r.active AND r.kind='server'
 JOIN effective_grants g ON g.resource_id=r.id
 JOIN users u ON u.id=g.user_id
 GROUP BY c.application_id,g.user_id,c.claim_name,u.role;
GRANT SELECT ON provider_resource_claims TO lab_provider;
GRANT SELECT(claim_name) ON oidc_resource_clients TO lab_provider;
CREATE OR REPLACE VIEW public.provider_subject_grants WITH (security_barrier=true) AS
 SELECT resource_id,issuer,subject,user_id FROM public.provider_accounts;
GRANT SELECT ON public.provider_subject_grants TO lab_app;
CREATE OR REPLACE VIEW provider_catalog_grants WITH (security_barrier=true) AS
 SELECT user_id,resource_id FROM provider_accounts;
GRANT SELECT ON provider_catalog_grants TO lab_app;
GRANT SELECT(group_id,department_id) ON group_departments TO lab_provider;
GRANT SELECT(resource_id,department_id) ON resource_departments TO lab_provider;
GRANT SELECT,INSERT,UPDATE,DELETE ON provider_state TO lab_provider;
GRANT SELECT,INSERT,UPDATE ON sso_provider_inventory TO lab_provider;
CREATE TABLE IF NOT EXISTS provider_overrides (
 resource_id bigint PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 issuer text NOT NULL, revision integer NOT NULL, payload bytea NOT NULL
);
DO $provider_binary_payload$
DECLARE old_type oid; former_lock_timeout text;
BEGIN
  SELECT atttypid INTO old_type FROM pg_attribute WHERE attrelid='public.provider_overrides'::regclass
    AND attname='payload' AND NOT attisdropped;
  IF old_type='text'::regtype THEN
    former_lock_timeout := current_setting('lock_timeout');
    PERFORM set_config('lock_timeout','8s',true);
    LOCK TABLE public.provider_overrides IN ACCESS EXCLUSIVE MODE;
    -- New rows were always canonical Node base64. Refuse junk rather than
    -- quietly normalizing a stored credential or dropping an affected row.
    IF EXISTS(SELECT 1 FROM public.provider_overrides
          WHERE replace(encode(decode(payload,'base64'),'base64'),chr(10),'')<>payload
          OR octet_length(decode(payload,'base64'))<28) THEN
      RAISE EXCEPTION 'Invalid stored provider ciphertext encoding';
    END IF;
    ALTER TABLE public.provider_overrides
      ALTER COLUMN payload TYPE bytea USING decode(payload,'base64');
    PERFORM set_config('lock_timeout',former_lock_timeout,true);
  ELSIF old_type IS DISTINCT FROM 'bytea'::regtype THEN
    RAISE EXCEPTION 'Unexpected provider ciphertext column type';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.provider_overrides'::regclass
      AND conname='provider_overrides_payload_shape' AND convalidated AND contype='c') THEN
    ALTER TABLE public.provider_overrides ADD CONSTRAINT provider_overrides_payload_shape CHECK(octet_length(payload)>=28);
  END IF;
END
$provider_binary_payload$;

CREATE OR REPLACE VIEW public.provider_override_storage_readable WITH (security_invoker=true) AS
 SELECT resource_id,revision,octet_length(payload) AS stored_bytes FROM public.provider_overrides OFFSET 0;
REVOKE ALL ON public.provider_override_storage_readable FROM PUBLIC,lab_provider;

CREATE TABLE IF NOT EXISTS provider_changes (
 changed_at timestamptz NOT NULL DEFAULT now(), actor_id bigint NOT NULL,
 resource_id bigint NOT NULL, action text NOT NULL, revision integer NOT NULL
);
REVOKE ALL ON provider_overrides,provider_changes FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON provider_overrides TO lab_provider;
GRANT INSERT ON provider_changes TO lab_provider;
GRANT SELECT(resource_id,issuer,client_id), INSERT(resource_id,issuer,client_id,protocol,callback_url,secret_verified),
 UPDATE(client_id,protocol,callback_url,secret_verified,verified_at) ON sso_imported_client TO lab_provider;
CREATE OR REPLACE FUNCTION public.record_application_login(app bigint,account bigint,protocol text,permitted boolean,origin_ip inet,client_agent text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
 INSERT INTO public.resource_login_events(user_id,username,user_department_id,user_lab_id,
    resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,client)
 SELECT u.id,u.username,public.lab_membership(u.role,u.department_id),u.lab_id,r.id,r.name,r.kind,
    'sso_gate','authentication',CASE WHEN permitted THEN 'allowed' ELSE 'denied' END,protocol,origin_ip,left(client_agent,384)
 FROM public.resources r CROSS JOIN public.users u
 WHERE r.id=app AND r.kind='application' AND u.id=account AND protocol IN ('oidc','oauth2','saml')
   AND EXISTS(SELECT 1 FROM public.sso_imported_client c WHERE c.resource_id=r.id)
$$;
ALTER FUNCTION public.record_application_login(bigint,bigint,text,boolean,inet,text) OWNER TO lab_app;
REVOKE ALL ON FUNCTION public.record_application_login(bigint,bigint,text,boolean,inet,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_application_login(bigint,bigint,text,boolean,inet,text) TO lab_provider;
CREATE OR REPLACE VIEW public.provider_password_policy_ready AS SELECT true AS ready;
GRANT SELECT ON public.provider_password_policy_ready TO lab_app,lab_provider;
COMMIT;
