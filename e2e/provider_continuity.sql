
-- This script is loaded only into the disposable CI Compose database.
\set ON_ERROR_STOP on
INSERT INTO users(username,real_name,role,state)
VALUES ('continuity_alice','Synthetic A','admin','active'),('continuity_bea','Synthetic B','admin','active');
INSERT INTO resources(name,kind,active) VALUES ('provider_continuity_ci','application',true);
INSERT INTO sso_imported_client(resource_id,issuer,protocol,client_id,callback_url,secret_verified)
SELECT id,'https://issuer.example.test/realms/lab','oidc','continuity','https://rp.example.test/callback',true
FROM resources WHERE name='provider_continuity_ci';
INSERT INTO oidc_subject_link(issuer,subject,user_id)
SELECT 'https://issuer.example.test/realms/lab','synthetic-existing-directory-bea',id
FROM users WHERE username='continuity_bea';

CREATE TABLE provider_ci_expected AS
SELECT resource_id,user_id,username,subject
FROM provider_accounts WHERE client_id='continuity' AND username IN ('continuity_alice','continuity_bea');
GRANT SELECT ON provider_ci_expected TO lab_provider_ci;
GRANT INSERT (issuer,subject,user_id) ON oidc_subject_link TO lab_provider_ci;
GRANT USAGE ON SEQUENCE oidc_subject_link_id_seq TO lab_provider_ci;
