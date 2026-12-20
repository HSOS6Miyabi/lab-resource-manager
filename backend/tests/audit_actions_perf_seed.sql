\set ON_ERROR_STOP on
SET ROLE lab_app;
SET statement_timeout='45s';
INSERT INTO departments(name) VALUES('Synthetic audit ABBA one'),('Synthetic audit ABBA two');
INSERT INTO users(username,real_name,department_id,resource_log_scope_since)
SELECT 'audit_fixture_'||id,'Synthetic actor',id,'2024-01-01T00:00:00Z' FROM departments ORDER BY id;
INSERT INTO resources(name,kind) VALUES('Synthetic audit ABBA host','server') RETURNING id AS rid \gset
INSERT INTO resource_departments(resource_id,department_id,resource_log_associated_since)
SELECT :rid,min(id),'2024-01-01T00:00:00Z' FROM departments;
INSERT INTO resource_login_events(occurred_at,user_id,username,user_department_id,resource_id,resource_name,resource_kind,
 source,kind,result,service,event_id,recorded_at,source_ip)
SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),
 u.id,u.username,u.department_id,:rid,'Synthetic audit ABBA host','server','pam',
 CASE WHEN n%12=0 THEN 'session' ELSE 'authentication' END,
 CASE WHEN n%12=0 THEN 'success' ELSE 'allowed' END,'sshd',
 CASE WHEN n%12=0 THEN 'synthetic-typed-audit-receipt-'||n END,
 '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),'2001:db8::86'
FROM generate_series(1,3000) g(n) JOIN users u ON u.id=1;
\if :typed
 INSERT INTO audit(occurred_at,actor_id,action_code,target,source_ip)
 SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),
  u.id,public.audit_action_code(CASE WHEN n%5=0 THEN 'auth.passkey.login' ELSE 'auth.login' END),
  'synthetic', '2001:db8::85'
 FROM generate_series(1,2400) g(n) JOIN users u ON u.id=CASE WHEN n%7=0 THEN 2 ELSE 1 END;
\else
 INSERT INTO audit(occurred_at,actor_id,action,target,source_ip)
 SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*600),
  u.id,CASE WHEN n%5=0 THEN 'auth.passkey.login' ELSE 'auth.login' END,
  'synthetic', '2001:db8::85'
 FROM generate_series(1,2400) g(n) JOIN users u ON u.id=CASE WHEN n%7=0 THEN 2 ELSE 1 END;
\endif
ANALYZE public.audit;
ANALYZE public.audit_event_keys;
ANALYZE public.resource_login_events;
ANALYZE public.pam_rollups;
