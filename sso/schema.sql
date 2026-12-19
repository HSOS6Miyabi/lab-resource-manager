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
