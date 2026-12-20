-- Run only against a disposable TimescaleDB fixture database.
BEGIN;
SET LOCAL TIME ZONE 'UTC';

DO $$
BEGIN
 IF current_database() !~ '^lrm_wvm_[a-z0-9_]+$' THEN
  RAISE EXCEPTION 'disposable fixture DB required';
 END IF;
 IF (SELECT count(*) FROM timescaledb_information.hypertables
     WHERE hypertable_schema='public' AND hypertable_name IN ('audit','resource_login_events'))<>2 THEN
  RAISE EXCEPTION 'audit and resource_login_events must both be hypertables';
 END IF;
END $$;

INSERT INTO users(id,username,real_name,role,state,resource_log_scope_since)
VALUES (98001,'timescale_fixture_user','Synthetic Timescale User','member','active','2001-01-01 00:00:00Z');
INSERT INTO resources(id,name,kind)
VALUES (98002,'timescale-fixture-server','server');

DO $$
DECLARE
 earlier timestamptz := date_trunc('week',now())-interval '14 days'+interval '1 second';
 later timestamptz := date_trunc('week',now())+interval '1 second';
 receipt_id bigint;
 duplicate_id bigint;
 receipt_audit_id bigint;
 replay_id bigint;
 check_id bigint;
 check_audit_id bigint;
 observed bigint;
BEGIN
 -- A PAM session receipt is unique per resource, source and event ID,
 -- irrespective of the time partition receiving a replay.
 INSERT INTO resource_login_events
  (recorded_at,occurred_at,user_id,username,resource_id,resource_name,resource_kind,
   source,kind,result,service,source_ip,event_id,client)
 VALUES (earlier,earlier,98001,'timescale_fixture_user',98002,'timescale-fixture-server','server',
         'pam','session','success','sshd','192.0.2.42','timescale-fixture-session','PAM/sshd')
 ON CONFLICT DO NOTHING RETURNING id INTO receipt_id;
 IF receipt_id IS NULL THEN RAISE EXCEPTION 'initial session receipt was not inserted'; END IF;
 SELECT id INTO STRICT receipt_audit_id FROM audit WHERE login_event_id=receipt_id;

 INSERT INTO resource_login_events
  (recorded_at,occurred_at,user_id,username,resource_id,resource_name,resource_kind,
   source,kind,result,service,source_ip,event_id,client)
 VALUES (later,later,98001,'timescale_fixture_user',98002,'timescale-fixture-server','server',
         'pam','session','success','sshd','192.0.2.42','timescale-fixture-session','PAM/sshd')
 ON CONFLICT DO NOTHING RETURNING id INTO duplicate_id;
 IF duplicate_id IS NOT NULL
    OR (SELECT count(*) FROM resource_login_events WHERE resource_id=98002
        AND source='pam' AND event_id='timescale-fixture-session')<>1
    OR (SELECT count(*) FROM audit WHERE login_event_id=receipt_id)<>1 THEN
  RAISE EXCEPTION 'cross-period session replay was not deduplicated';
 END IF;

 -- Reusing an existing row ID in another time partition must fail even
 -- when its other values and replay key are different.
 BEGIN
  INSERT INTO audit(id,occurred_at,action_code,target)
  VALUES (receipt_audit_id,later,public.audit_action_code('timescale.fixture'),'different-audit');
  RAISE EXCEPTION 'duplicate audit ID was accepted';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;
 BEGIN
  INSERT INTO resource_login_events
   (id,recorded_at,occurred_at,user_id,username,resource_id,resource_name,resource_kind,
    source,kind,result,service,source_ip,event_id,client)
  VALUES (receipt_id,later,later,98001,'timescale_fixture_user',98002,'timescale-fixture-server','server',
          'pam','session','success','sshd','192.0.2.42','timescale-fixture-other-session','PAM/sshd');
  RAISE EXCEPTION 'duplicate resource login ID was accepted';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;

 -- A coalesced PAM check can move to a later week while retaining its
 -- original start and count, with one linked audit record.
 INSERT INTO resource_login_events
  (recorded_at,occurred_at,first_occurred_at,user_id,username,resource_id,resource_name,resource_kind,
   source,kind,result,service,source_ip,client)
 VALUES (earlier,earlier,earlier,98001,'timescale_fixture_user',98002,'timescale-fixture-server','server',
         'pam','authorization','allowed','sshd','192.0.2.42','PAM/sshd')
 RETURNING id INTO check_id;
 SELECT id INTO STRICT check_audit_id FROM audit WHERE login_event_id=check_id;
 UPDATE resource_login_events SET occurrences=occurrences+1,occurred_at=later
 WHERE id=check_id;
 SELECT occurrences INTO STRICT observed FROM resource_login_events
 WHERE id=check_id AND recorded_at=earlier AND occurred_at=later AND first_occurred_at=earlier;
 IF observed<>2 OR (SELECT count(*) FROM audit WHERE login_event_id=check_id)<>1
    OR NOT EXISTS (SELECT FROM audit_history WHERE id=check_audit_id
                   AND occurred_at=later AND first_occurred_at=earlier AND occurrences=2)
    OR NOT EXISTS (SELECT FROM pam_activity WHERE id=check_id
                   AND occurred_at=later AND first_occurred_at=earlier AND occurrences=2) THEN
  RAISE EXCEPTION 'cross-week PAM check update lost its count or audit association';
 END IF;

 -- Removing the receipt releases its replay key for a later receipt.
 DELETE FROM resource_login_events WHERE id=receipt_id;
 INSERT INTO resource_login_events
  (recorded_at,occurred_at,user_id,username,resource_id,resource_name,resource_kind,
   source,kind,result,service,source_ip,event_id,client)
 VALUES (later,later,98001,'timescale_fixture_user',98002,'timescale-fixture-server','server',
         'pam','session','success','sshd','192.0.2.42','timescale-fixture-session','PAM/sshd')
 ON CONFLICT DO NOTHING RETURNING id INTO replay_id;
 IF replay_id IS NULL OR replay_id=receipt_id
    OR (SELECT count(*) FROM resource_login_events WHERE resource_id=98002
        AND source='pam' AND event_id='timescale-fixture-session')<>1
    OR (SELECT count(*) FROM audit WHERE login_event_id=replay_id)<>1 THEN
  RAISE EXCEPTION 'session replay key was not released after deletion';
 END IF;
END $$;

ROLLBACK;
