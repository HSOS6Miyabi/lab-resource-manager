-- Disposable PostgreSQL fixture, only. All rows roll back.
BEGIN;
DO $$ BEGIN
 IF current_database() !~ '^lrm_wvm_[a-z0-9_]+$' THEN RAISE EXCEPTION 'disposable fixture DB required'; END IF;
END $$;
INSERT INTO departments(id,name) VALUES (97001,'pam-fixture-d1'),(97002,'pam-fixture-d2');
INSERT INTO labs(id,name,department_id) VALUES (97101,'pam-fixture-l1',97001),(97102,'pam-fixture-l2',97001);
INSERT INTO users(id,username,real_name,role,state,lab_id,department_id,resource_log_scope_since) VALUES
 (97201,'pam_fixture_a','Synthetic PAM A','member','active',97101,97001,'2001-01-01 00:00:00Z'),
 (97202,'pam_fixture_b','Synthetic PAM B','member','active',97101,97001,'2001-01-01 00:00:00Z');
INSERT INTO resources(id,name,kind) VALUES (97301,'pam-fixture-a','server'),(97302,'pam-fixture-b','server'),(97303,'pam-fixture-c','server');
INSERT INTO resource_departments(resource_id,department_id,resource_log_associated_since)
 SELECT id,97001,'2001-01-01 00:00:00Z' FROM resources WHERE id BETWEEN 97301 AND 97303;
CREATE TEMP TABLE scope_timeline AS SELECT statement_timestamp() AS mark;
INSERT INTO resource_login_events(occurred_at,user_id,username,user_department_id,user_lab_id,
 resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,client)
 SELECT mark+make_interval(secs=>s),u.id,u.username,97001,97101,r.id,r.name,'server','pam',
 'session','success','sshd','192.0.2.31','pam-scope-'||u.id||'-'||s,'Synthetic scope test'
 FROM scope_timeline CROSS JOIN (VALUES(-25),(25)) delta(s)
 JOIN users u ON u.id IN (97201,97202) JOIN resources r ON r.id BETWEEN 97301 AND 97303;
CREATE TEMP VIEW scope_exact AS
 SELECT id,occurred_at,first_occurred_at,occurrences FROM pam_recomputed WHERE user_id IN(97201,97202);
CREATE TEMP VIEW scope_effective AS
 SELECT p.id,p.occurred_at,p.first_occurred_at,p.occurrences FROM pam_activity p
 JOIN resource_login_events e ON e.id=p.id WHERE e.user_id IN(97201,97202);
CREATE FUNCTION pg_temp.assert_scope(phase text, expected bigint) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
 IF EXISTS((TABLE scope_exact EXCEPT ALL TABLE scope_effective) UNION ALL (TABLE scope_effective EXCEPT ALL TABLE scope_exact)) THEN
   RAISE EXCEPTION 'scope projection differs from raw reference: %',phase;
 END IF;
 SELECT count(*) INTO n FROM scope_effective;
 IF n<>expected THEN RAISE EXCEPTION 'Unexpected projection for %: % vs %',phase,n,expected; END IF;
 RETURN jsonb_build_object('phase',phase,'rows',n,'equal',true);
END $$;

SELECT pg_temp.assert_scope('healthy all pairs',6);
SAVEPOINT before_disabled;
UPDATE users SET state='disabled' WHERE id=97201;
SELECT pg_temp.assert_scope('disabled only does not alter historical fact grouping',6);
DO $$ BEGIN
 IF EXISTS (SELECT FROM resource_history e CROSS JOIN (SELECT id FROM users
    WHERE id=97201 AND state='active') viewer WHERE e.user_id=viewer.id) THEN
   RAISE EXCEPTION 'own active-viewer predicate lost';
 END IF;
END $$;
ROLLBACK TO SAVEPOINT before_disabled;
SAVEPOINT before_membership;
UPDATE users SET lab_id=97102 WHERE id=97201;
SELECT pg_temp.assert_scope('same department membership edit splits exactly this actor across three hosts without a receipt',9);
DO $$ BEGIN
 IF (SELECT count(*) FROM pam_rollups WHERE user_id=97201)<>3
   OR (SELECT count(*) FROM scope_effective p JOIN resource_login_events e ON e.id=p.id WHERE e.user_id=97202)<>3 THEN
  RAISE EXCEPTION 'unchanged cache/other actor controls failed';
 END IF;
END $$;
ROLLBACK TO SAVEPOINT before_membership;
DELETE FROM resource_departments WHERE resource_id=97301 AND department_id=97001;
SELECT pg_temp.assert_scope('association removal without receipt',6);
INSERT INTO resource_departments(resource_id,department_id) VALUES (97301,97001);
SELECT pg_temp.assert_scope('re-attached host splits each affected pair without receipt',8);

-- Retain the same resource association guard used for department history.
-- Only the post-association interval is visible; this is a SQL predicate
-- comparison, not a claim of authenticated HTTP test coverage.
DO $$
DECLARE current_rows bigint; authoritative_rows bigint;
BEGIN
 SELECT count(*) INTO current_rows FROM resource_history e
 JOIN resource_departments rd ON rd.resource_id=e.resource_id AND rd.department_id=97001
 WHERE e.resource_id=97301 AND e.user_department_id=rd.department_id
 AND rd.resource_log_associated_since<=coalesce(e.first_occurred_at,e.occurred_at)
 AND EXISTS(SELECT FROM users u WHERE u.id=e.user_id AND u.department_id=rd.department_id AND u.role<>'admin' AND u.state<>'deleted');
 SELECT count(*) INTO authoritative_rows FROM pam_recomputed e
 JOIN resource_login_events raw ON raw.id=e.id
 JOIN resource_departments rd ON rd.resource_id=e.resource_id AND rd.department_id=97001
 WHERE e.resource_id=97301 AND raw.user_department_id=rd.department_id
 AND rd.resource_log_associated_since<=coalesce(e.first_occurred_at,e.occurred_at)
 AND EXISTS(SELECT FROM users u WHERE u.id=e.user_id AND u.department_id=rd.department_id AND u.role<>'admin' AND u.state<>'deleted');
 IF current_rows<>2 OR current_rows<>authoritative_rows THEN RAISE EXCEPTION 'department visibility differs'; END IF;
 IF EXISTS (
  (SELECT id,occurrences FROM scope_effective ORDER BY occurred_at DESC,id DESC LIMIT 3 OFFSET 2)
  EXCEPT ALL
  (SELECT id,occurrences FROM scope_exact ORDER BY occurred_at DESC,id DESC LIMIT 3 OFFSET 2)
 ) THEN RAISE EXCEPTION 'page/order differs'; END IF;
END $$;
INSERT INTO resource_login_events(occurred_at,user_id,username,user_department_id,user_lab_id,
 resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,client)
 SELECT mark+interval '30 seconds',97201,'pam_fixture_a',97001,97101,97301,'pam-fixture-a',
 'server','pam','session','success','sshd','192.0.2.31','pam-scope-next','Synthetic scope test' FROM scope_timeline;
SELECT pg_temp.assert_scope('one real same-pair receipt repairs only its own cache, no timer',8);
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM pam_rollup_pair_state b JOIN pam_scope_revisions v ON v.scope_kind=2 AND v.scope_id=b.resource_id
  WHERE b.resource_id=97301 AND b.user_id=97201 AND b.resource_generation=v.generation)
 OR EXISTS(SELECT FROM pam_rollup_pair_state b JOIN pam_scope_revisions v ON v.scope_kind=2 AND v.scope_id=b.resource_id
  WHERE b.resource_id=97301 AND b.user_id=97202 AND b.resource_generation=v.generation) THEN
  RAISE EXCEPTION 'scope repair was not isolated to incoming pair';
 END IF;
END $$;

-- Mixed statement: one replay ignored by the raw uniqueness constraint, plus
-- one new receipt for a stale pair and one for a healthy pair.
INSERT INTO resource_login_events(occurred_at,user_id,username,user_department_id,user_lab_id,
 resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,client)
 SELECT mark+make_interval(secs=>s),97202,'pam_fixture_b',97001,97101,h,r.name,
 'server','pam','session','success','sshd','192.0.2.31',k,'Synthetic scope test'
 FROM scope_timeline CROSS JOIN (VALUES
  (97301,25,'pam-scope-97202-25'),(97301,31,'pam-bulk-new-stale'),(97302,32,'pam-bulk-new-healthy')
 ) incoming(h,s,k) JOIN resources r ON r.id=h
 ON CONFLICT DO NOTHING;
SELECT pg_temp.assert_scope('bulk healthy and stale pairs with ignored replay',8);
DO $$ BEGIN
 IF (SELECT count(*) FROM resource_login_events WHERE user_id IN(97201,97202))<>15
 OR EXISTS(
   SELECT FROM pam_rollup_pair_state b JOIN pam_scope_revisions v ON v.scope_kind=2 AND v.scope_id=b.resource_id
   WHERE b.resource_id=97301 AND b.user_id IN(97201,97202) AND b.resource_generation<>v.generation
 ) THEN RAISE EXCEPTION 'duplicate consumed or stale pair basis survived mixed batch'; END IF;
END $$;
UPDATE resource_login_events SET occurrences=occurrences+1
 WHERE event_id IN('pam-bulk-new-stale','pam-bulk-new-healthy');
SELECT pg_temp.assert_scope('multi-pair update uses exact per-pair summaries',8);
ROLLBACK;
