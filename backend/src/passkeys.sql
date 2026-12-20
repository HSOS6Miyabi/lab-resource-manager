
-- WebAuthn keeps only public credentials; short-lived ceremony state is server-only.
CREATE TABLE IF NOT EXISTS portal_passkey_handle (
  user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rp_id text NOT NULL, user_handle text NOT NULL UNIQUE,
  PRIMARY KEY(user_id,rp_id)
);
CREATE TABLE IF NOT EXISTS portal_passkey (
  id bigserial PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rp_id text NOT NULL,
  credential_id bytea NOT NULL,
  credential jsonb NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  verified_counter bigint NOT NULL DEFAULT 0 CHECK (verified_counter BETWEEN 0 AND 4294967295),
  UNIQUE(rp_id,credential_id)
);
CREATE INDEX IF NOT EXISTS portal_passkey_owner_rp ON portal_passkey(user_id,rp_id);
CREATE TABLE IF NOT EXISTS portal_passkey_flow (
  flow_digest bytea PRIMARY KEY,
  binding bytea NOT NULL,
  purpose text NOT NULL CHECK(purpose IN ('login','register')),
  site_key text NOT NULL,
  rp_id text NOT NULL,
  user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  auth_epoch bigint NOT NULL,
  private_state jsonb NOT NULL,
  label text,
  expires_at timestamptz NOT NULL,
  UNIQUE(binding,purpose,site_key)
);
ALTER TABLE portal_passkey_flow ALTER COLUMN user_id DROP NOT NULL;
CREATE INDEX IF NOT EXISTS portal_passkey_flow_expiry ON portal_passkey_flow(expires_at);
CREATE TABLE IF NOT EXISTS portal_passkey_session_proof (
  session_digest bytea PRIMARY KEY REFERENCES sessions(token_digest) ON DELETE CASCADE,
  auth_epoch bigint NOT NULL,
  verified_at timestamptz NOT NULL DEFAULT now()
);
