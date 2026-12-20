BEGIN;
CREATE TABLE IF NOT EXISTS provider_state (
  model text NOT NULL, id text NOT NULL, body jsonb NOT NULL,
  expires timestamptz NOT NULL, consumed timestamptz,
  PRIMARY KEY (model,id)
);
CREATE INDEX IF NOT EXISTS provider_expiry ON provider_state(expires);
CREATE INDEX IF NOT EXISTS provider_grant ON provider_state((body->>'grantId'));
CREATE INDEX IF NOT EXISTS provider_uid ON provider_state((body->>'uid'));
CREATE OR REPLACE VIEW provider_accounts WITH (security_barrier=true) AS
 SELECT DISTINCT c.resource_id,c.client_id,l.issuer,l.subject,u.id AS user_id,
   u.username,u.real_name,CASE WHEN u.directory_contact_only THEN NULL ELSE u.email END AS email,u.email_verified,u.uid_number
 FROM sso_imported_client c
 JOIN resources r ON r.id=c.resource_id AND r.active AND r.kind='application'
 JOIN effective_grants g ON g.resource_id=r.id
 JOIN users u ON u.id=g.user_id
 JOIN oidc_subject_link l ON l.user_id=u.id AND l.issuer=c.issuer
 WHERE u.state='active'
   AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date);
GRANT SELECT ON provider_accounts TO lab_provider;
GRANT SELECT,INSERT,UPDATE,DELETE ON provider_state TO lab_provider;
COMMIT;
