-- Disposable Compose database only: exercise the installed provider account
-- view and OIDC reservation function with a real group-granted ordinary user.
\set ON_ERROR_STOP on
BEGIN;
INSERT INTO users(username,real_name,role,state)
VALUES ('provider_group_member_ci','Synthetic Group Member','member','active');
INSERT INTO resources(name,kind,active)
VALUES ('provider_group_reserve_ci','application',true);
INSERT INTO resource_groups(name,description,department_id)
VALUES ('provider_group_reserve_ci','',NULL);
INSERT INTO group_members(user_id,group_id)
SELECT u.id,g.id FROM users u CROSS JOIN resource_groups g
WHERE u.username='provider_group_member_ci' AND g.name='provider_group_reserve_ci';
INSERT INTO group_grants(group_id,resource_id)
SELECT g.id,r.id FROM resource_groups g CROSS JOIN resources r
WHERE g.name='provider_group_reserve_ci' AND r.name='provider_group_reserve_ci';
INSERT INTO sso_imported_client(resource_id,issuer,protocol,client_id,callback_url,secret_verified)
SELECT r.id,'https://provider-group.example.test/oidc','oidc','provider-group-oidc-ci',
       'https://provider-group-rp.example.test/oidc/callback',true
FROM resources r WHERE r.name='provider_group_reserve_ci';
INSERT INTO sso_imported_client(resource_id,issuer,protocol,client_id,callback_url,secret_verified)
SELECT r.id,'https://provider-group.example.test/saml','saml','provider-group-saml-ci',
       'https://provider-group-rp.example.test/saml/acs',false
FROM resources r WHERE r.name='provider_group_reserve_ci';

SELECT count(*)=0 AS ok FROM oidc_subject_link l JOIN users u ON u.id=l.user_id
WHERE u.username='provider_group_member_ci';
\gset
\if :ok
\else
DO $$ BEGIN RAISE EXCEPTION 'ordinary group member unexpectedly has an OIDC subject link'; END $$;
\endif
SELECT id AS provider_group_member_id FROM users WHERE username='provider_group_member_ci';
\gset
SELECT id AS provider_group_resource_id FROM resources WHERE name='provider_group_reserve_ci';
\gset

SET ROLE lab_provider;
SELECT count(*)=1 AS ok FROM provider_accounts
WHERE client_id='provider-group-saml-ci' AND username='provider_group_member_ci'
  AND subject LIKE 'portal:%';
\gset
\if :ok
\else
DO $$ BEGIN RAISE EXCEPTION 'SAML account lookup did not expose the group-granted ordinary member'; END $$;
\endif

SELECT count(*)=0 AS ok FROM provider_accounts
WHERE client_id='provider-group-oidc-ci' AND username='provider_group_member_ci';
\gset
\if :ok
\else
DO $$ BEGIN RAISE EXCEPTION 'OIDC account was visible before portal-subject reservation'; END $$;
\endif

SELECT public.reserve_provider_portal_subject(:provider_group_resource_id,
       'https://provider-group.example.test/oidc','provider-group-oidc-ci',:provider_group_member_id);
SELECT count(*)=1 AS ok FROM provider_accounts
WHERE client_id='provider-group-oidc-ci' AND username='provider_group_member_ci'
  AND subject LIKE 'portal:%';
\gset
\if :ok
\else
DO $$ BEGIN RAISE EXCEPTION 'OIDC subject reservation failed for the group-granted ordinary member'; END $$;
\endif
RESET ROLE;

DELETE FROM group_grants gg USING resource_groups g,resources r
WHERE gg.group_id=g.id AND gg.resource_id=r.id
  AND g.name='provider_group_reserve_ci' AND r.name='provider_group_reserve_ci';
SET ROLE lab_provider;
SELECT count(*)=0 AS ok FROM provider_accounts
WHERE client_id='provider-group-saml-ci' AND username='provider_group_member_ci';
\gset
\if :ok
\else
DO $$ BEGIN RAISE EXCEPTION 'SAML account remained available after group grant revocation'; END $$;
\endif
SELECT count(*)=0 AS ok FROM provider_accounts
WHERE client_id='provider-group-oidc-ci' AND username='provider_group_member_ci';
\gset
\if :ok
\else
DO $$ BEGIN RAISE EXCEPTION 'OIDC account remained available after group grant revocation'; END $$;
\endif
RESET ROLE;
ROLLBACK;
\echo 'PASS: real SAML/OIDC provider account lookup follows ordinary group grants and their revocation.'
