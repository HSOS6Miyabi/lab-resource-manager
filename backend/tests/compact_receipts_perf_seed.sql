\set ON_ERROR_STOP on
SET ROLE lab_app;
INSERT INTO users(username,real_name) VALUES('compact_fixture_user','Synthetic compact receipt performance actor') RETURNING id AS uid \gset
INSERT INTO resources(name,kind) VALUES('Synthetic compact mirror host','server') RETURNING id AS rid \gset
-- Both representations get exactly the same persisted synthetic source rows,
-- keyed skew and historical statistics before one DB is used per trial.
INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,
 source,kind,result,service,event_id,recorded_at)
SELECT '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*20),
 :uid,'compact_fixture_user',:rid,'Synthetic compact mirror host','server','pam',
 CASE WHEN n%12=0 THEN 'session' ELSE 'authentication' END,
 CASE WHEN n%12=0 THEN 'success' ELSE 'allowed' END,'sshd',
 CASE WHEN n%12=0 THEN 'synthetic-seed-replay-'||n END,
 '2025-05-01T00:00:00Z'::timestamptz+make_interval(secs=>n*20)
FROM generate_series(1,3000) g(n);
ANALYZE public.resource_login_events;
ANALYZE public.audit;
ANALYZE public.pam_rollups;
