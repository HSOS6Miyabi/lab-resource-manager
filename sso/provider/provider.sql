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
ALTER TABLE users ADD COLUMN IF NOT EXISTS portal_subject uuid NOT NULL DEFAULT gen_random_uuid();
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
 JOIN LATERAL (
   SELECT link.issuer,link.subject FROM oidc_subject_link link
   WHERE link.issuer=c.issuer AND link.user_id=u.id
   UNION ALL
   SELECT c.issuer,'portal:'||u.portal_subject::text
   WHERE u.role='admin' AND NOT EXISTS (
     SELECT 1 FROM oidc_subject_link link WHERE link.issuer=c.issuer AND link.user_id=u.id)
     AND NOT EXISTS (
     SELECT 1 FROM oidc_subject_link link WHERE link.issuer=c.issuer AND link.subject='portal:'||u.portal_subject::text)
 ) l ON true
 LEFT JOIN provider_admin_grants a ON a.user_id=u.id AND a.resource_id=c.resource_id
   AND a.client_id=c.client_id AND a.issuer=c.issuer AND a.subject=l.subject
   AND a.bound_username=u.username AND u.role='admin'
 WHERE u.state='active' AND (NOT u.require_verified_email OR u.email_verified)
   AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date);
GRANT SELECT ON provider_accounts TO lab_provider;
CREATE OR REPLACE VIEW provider_catalog_grants WITH (security_barrier=true) AS
 SELECT user_id,resource_id FROM provider_accounts;
GRANT SELECT ON provider_catalog_grants TO lab_app;
GRANT SELECT(group_id,department_id) ON group_departments TO lab_provider;
GRANT SELECT(resource_id,department_id) ON resource_departments TO lab_provider;
GRANT SELECT,INSERT,UPDATE,DELETE ON provider_state TO lab_provider;
GRANT SELECT,INSERT,UPDATE ON sso_provider_inventory TO lab_provider;
CREATE TABLE IF NOT EXISTS provider_overrides (
 resource_id bigint PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 issuer text NOT NULL, revision integer NOT NULL, payload text NOT NULL
);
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
COMMIT;
