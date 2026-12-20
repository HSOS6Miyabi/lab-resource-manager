CREATE TABLE IF NOT EXISTS oidc_provider (
 id integer PRIMARY KEY CHECK(id=1), enabled boolean NOT NULL DEFAULT false,
 issuer text NOT NULL DEFAULT '', client_id text NOT NULL DEFAULT '', client_secret_cipher bytea,
 generation bigint NOT NULL DEFAULT 0
);
INSERT INTO oidc_provider(id) VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS oidc_login_flow (
 state_hash bytea PRIMARY KEY, browser_hash bytea NOT NULL, nonce text NOT NULL, verifier text NOT NULL,
 generation bigint NOT NULL, expires_at timestamptz NOT NULL, site_key text NOT NULL DEFAULT ''
);
-- Existing unbound five-minute flows cannot be resumed at any public profile.
ALTER TABLE oidc_login_flow ADD COLUMN IF NOT EXISTS site_key text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS oidc_flow_expiry ON oidc_login_flow(expires_at);
CREATE TABLE IF NOT EXISTS oidc_subject_link (
 id bigserial PRIMARY KEY, issuer text NOT NULL, subject text NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
 user_id bigint NOT NULL REFERENCES users(id), UNIQUE(issuer,subject)
);
CREATE INDEX IF NOT EXISTS oidc_subject_user ON oidc_subject_link(user_id);
-- This credential only authorizes the named relying application to ask about its own grants.
CREATE TABLE IF NOT EXISTS sso_app_gate (
 resource_id bigint PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 token_hash bytea NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS sso_broker_admin (
 id int PRIMARY KEY CHECK(id=1), issuer text NOT NULL, enabled boolean NOT NULL,
 service_client_id text NOT NULL, secret_cipher bytea, generation bigint NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sso_broker_registration (
 resource_id bigint NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
 issuer text NOT NULL, protocol text NOT NULL, client_id text NOT NULL,
 request_hash bytea NOT NULL, owner_marker text NOT NULL, pending_cipher bytea,
 registered boolean NOT NULL DEFAULT false, PRIMARY KEY(resource_id,issuer,protocol)
);
CREATE TABLE IF NOT EXISTS sso_imported_client (
 resource_id bigint NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
 issuer text NOT NULL, protocol text NOT NULL CHECK(protocol IN ('oidc','saml')),
 client_id text NOT NULL, callback_url text NOT NULL,
 secret_verified boolean NOT NULL CHECK(secret_verified=(protocol='oidc')),
 verified_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(resource_id,issuer), UNIQUE(issuer,client_id)
);
ALTER TABLE sso_imported_client ADD COLUMN IF NOT EXISTS provider_uuid text;
CREATE UNIQUE INDEX IF NOT EXISTS sso_client_provider_id ON sso_imported_client(issuer,provider_uuid);
ALTER TABLE sso_imported_client ADD COLUMN IF NOT EXISTS imported boolean NOT NULL DEFAULT true;

-- Read-only legacy source tables stay intact. Applied inventories are immutable
-- evidence; these tables are not read by authentication or authorization.
CREATE TABLE IF NOT EXISTS sso_legacy_migration (
 source_issuer text PRIMARY KEY,
 baseline jsonb NOT NULL,
 source_manifest jsonb,
 source_receipt jsonb,
 source_fingerprint text,
 staged_at timestamptz NOT NULL DEFAULT now(),
 applied_at timestamptz,
 CHECK ((source_manifest IS NULL)=(source_fingerprint IS NULL)),
 CHECK ((source_receipt IS NULL)=(source_fingerprint IS NULL)),
 CHECK ((applied_at IS NULL)=(source_fingerprint IS NULL))
);
CREATE TABLE IF NOT EXISTS sso_legacy_replacement_proof (
 issuer text NOT NULL, generation bigint NOT NULL,
 resource_id bigint NOT NULL CHECK(resource_id>=0),
 subject text NOT NULL, user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 seen_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(issuer,generation,resource_id,subject,user_id)
);

-- Count limits include a sentinel. Rust rejects over-limit snapshots instead of
-- archiving a truncated set. The grant projection is restricted to mapped apps.
CREATE OR REPLACE FUNCTION sso_legacy_local_inventory(source text) RETURNS jsonb
LANGUAGE sql STABLE AS $$
WITH clients AS MATERIALIZED (
 SELECT resource_id,protocol,client_id,callback_url,provider_uuid,NULL::text AS owner_tag_sha256,true AS registered
 FROM sso_imported_client WHERE issuer=source
 UNION ALL
 SELECT resource_id,protocol,client_id,NULL::text,NULL::text,encode(sha256(convert_to(owner_marker, 'UTF8')),'hex'),registered
 FROM sso_broker_registration WHERE issuer=source
), c AS (
 SELECT * FROM clients ORDER BY resource_id,protocol,client_id,provider_uuid,callback_url,owner_tag_sha256,registered LIMIT 769
), l AS (
 SELECT subject,user_id FROM oidc_subject_link WHERE issuer=source ORDER BY subject,user_id LIMIT 4001
), g AS (
 SELECT DISTINCT e.resource_id,e.user_id FROM effective_grants e
 WHERE EXISTS(SELECT 1 FROM clients c WHERE c.resource_id=e.resource_id)
 ORDER BY e.resource_id,e.user_id LIMIT 20001
), rg AS (
 SELECT resource_id,group_id,origin_department_id FROM group_grants e
 WHERE EXISTS(SELECT 1 FROM clients c WHERE c.resource_id=e.resource_id)
 ORDER BY e.resource_id,e.group_id LIMIT 20001
), rm AS (
 SELECT user_id,group_id FROM group_members e
 WHERE EXISTS(SELECT 1 FROM rg WHERE rg.group_id=e.group_id)
 ORDER BY e.user_id,e.group_id LIMIT 20001
), ug AS (
 SELECT resource_id,user_id,origin_department_id FROM user_grants e
 WHERE EXISTS(SELECT 1 FROM clients c WHERE c.resource_id=e.resource_id)
 ORDER BY e.resource_id,e.user_id LIMIT 20001
), ur AS (
 SELECT id AS user_id,role,state,department_id,lab_id,expires_on FROM users
 WHERE id IN (SELECT user_id FROM l UNION SELECT user_id FROM g UNION SELECT user_id FROM rm UNION SELECT user_id FROM ug)
 ORDER BY id LIMIT 20001
), gs AS (
 SELECT g.group_id,g.department_id FROM group_departments g WHERE EXISTS(SELECT 1 FROM rg WHERE rg.group_id=g.group_id)
 ORDER BY g.group_id,g.department_id LIMIT 20001
), rs AS (
 SELECT d.resource_id,d.department_id FROM resource_departments d WHERE EXISTS(SELECT 1 FROM clients c WHERE c.resource_id=d.resource_id)
 ORDER BY d.resource_id,d.department_id LIMIT 20001
), objects AS (
 SELECT r.id AS resource_id,r.kind,r.active FROM resources r WHERE EXISTS(SELECT 1 FROM clients c WHERE c.resource_id=r.id)
 ORDER BY r.id LIMIT 769
), gate AS (
 SELECT resource_id FROM sso_app_gate WHERE resource_id IN (SELECT resource_id FROM clients)
 ORDER BY resource_id LIMIT 769
)
SELECT jsonb_build_object(
 'identities',COALESCE((SELECT jsonb_agg(to_jsonb(l) ORDER BY subject,user_id) FROM l),'[]'::jsonb),
 'clients',COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY resource_id,protocol,client_id,provider_uuid,callback_url,owner_tag_sha256,registered) FROM c),'[]'::jsonb),
 'grants',COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY resource_id,user_id) FROM g),'[]'::jsonb),
 'direct_grants',COALESCE((SELECT jsonb_agg(to_jsonb(ug) ORDER BY resource_id,user_id) FROM ug),'[]'::jsonb),
 'group_grants',COALESCE((SELECT jsonb_agg(to_jsonb(rg) ORDER BY resource_id,group_id) FROM rg),'[]'::jsonb),
 'group_members',COALESCE((SELECT jsonb_agg(to_jsonb(rm) ORDER BY user_id,group_id) FROM rm),'[]'::jsonb),
 'users',COALESCE((SELECT jsonb_agg(to_jsonb(ur) ORDER BY user_id) FROM ur),'[]'::jsonb),
 'group_scopes',COALESCE((SELECT jsonb_agg(to_jsonb(gs) ORDER BY group_id,department_id) FROM gs),'[]'::jsonb),
 'resource_scopes',COALESCE((SELECT jsonb_agg(to_jsonb(rs) ORDER BY resource_id,department_id) FROM rs),'[]'::jsonb),
 'resources',COALESCE((SELECT jsonb_agg(to_jsonb(objects) ORDER BY resource_id) FROM objects),'[]'::jsonb),
 'gate_resources',COALESCE((SELECT jsonb_agg(resource_id ORDER BY resource_id) FROM gate),'[]'::jsonb)
)
$$;

-- One short-lived outstanding check per resource. Tokens and client secrets
-- never enter this table. The bearer is verified from sso_app_gate on each step.
CREATE TABLE IF NOT EXISTS sso_legacy_application_flow (
 resource_id bigint PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 source_issuer text NOT NULL REFERENCES sso_legacy_migration(source_issuer),
 source_fingerprint text NOT NULL, issuer text NOT NULL, generation bigint NOT NULL,
 client_id text NOT NULL, callback_url text NOT NULL,
 state_hash bytea NOT NULL UNIQUE, nonce text NOT NULL, verifier text NOT NULL,
 gate_hash bytea NOT NULL,
 expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS sso_legacy_verified_application (
 source_issuer text NOT NULL REFERENCES sso_legacy_migration(source_issuer),
 source_fingerprint text NOT NULL, issuer text NOT NULL, generation bigint NOT NULL,
 resource_id bigint NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
 client_id text NOT NULL, callback_url text NOT NULL, subject text NOT NULL,
 user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 gate_hash bytea NOT NULL, verified_at timestamptz NOT NULL,
 PRIMARY KEY(source_issuer,issuer,generation,resource_id),
 UNIQUE(issuer,generation,client_id)
);
CREATE TABLE IF NOT EXISTS sso_provider_inventory (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  reported_at timestamptz NOT NULL DEFAULT now(),
  clients jsonb NOT NULL CHECK (jsonb_typeof(clients)='array')
);
