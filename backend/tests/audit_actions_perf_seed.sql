\set ON_ERROR_STOP on
SET ROLE lab_app;
SET statement_timeout='45s';
INSERT INTO departments(name) VALUES('Synthetic audit ABBA one') RETURNING id AS dep_one \gset
INSERT INTO departments(name) VALUES('Synthetic audit ABBA two') RETURNING id AS dep_two \gset
INSERT INTO users(username,real_name,department_id,resource_log_scope_since)
VALUES ('audit_fixture_1','Synthetic actor one',:dep_one,'2024-01-01T00:00:00Z'),
       ('audit_fixture_2','Synthetic actor two',:dep_two,'2024-01-01T00:00:00Z');
INSERT INTO resources(name,kind) VALUES('Synthetic audit ABBA host','server') RETURNING id AS rid \gset
INSERT INTO resource_departments(resource_id,department_id,resource_log_associated_since)
VALUES(:rid,:dep_one,'2024-01-01T00:00:00Z');
INSERT INTO resource_login_events(occurred_at,user_id,username,user_department_id,resource_id,resource_name,resource_kind,
 source,kind,result,service,event_id,recorded_at,source_ip)
SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),
 u.id,u.username,u.department_id,:rid,'Synthetic audit ABBA host','server','pam',
 CASE WHEN n%12=0 THEN 'session' ELSE 'authentication' END,
 CASE WHEN n%12=0 THEN 'success' ELSE 'allowed' END,'sshd',
 CASE WHEN n%12=0 THEN 'synthetic-typed-audit-receipt-'||n END,
 '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),'2001:db8::86'
FROM generate_series(1,3000) g(n) JOIN users u ON u.username='audit_fixture_1';
\if :typed
 INSERT INTO audit(occurred_at,actor_id,action_code,target,source_ip)
 SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),
  u.id,public.audit_action_code(CASE WHEN n%5=0 THEN 'auth.passkey.login' ELSE 'auth.login' END),
  'synthetic', '2001:db8::85'
 FROM generate_series(1,2400) g(n) JOIN users u ON u.username=CASE WHEN n%7=0 THEN 'audit_fixture_2' ELSE 'audit_fixture_1' END;
\else
 INSERT INTO audit(occurred_at,actor_id,action,target,source_ip)
 SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),
  u.id,CASE WHEN n%5=0 THEN 'auth.passkey.login' ELSE 'auth.login' END,
  'synthetic', '2001:db8::85'
 FROM generate_series(1,2400) g(n) JOIN users u ON u.username=CASE WHEN n%7=0 THEN 'audit_fixture_2' ELSE 'audit_fixture_1' END;
\endif
ANALYZE public.audit;
ANALYZE public.audit_event_keys;
ANALYZE public.resource_login_events;
ANALYZE public.pam_rollups;
