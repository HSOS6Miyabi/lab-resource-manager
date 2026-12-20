BEGIN;
CREATE TEMP TABLE test_actor AS SELECT id,username FROM users WHERE state='active' LIMIT 1;
DO $$
DECLARE row_id bigint; n int; offset_seconds int; actor test_actor%ROWTYPE;
BEGIN
 SELECT * INTO STRICT actor FROM test_actor;
 FOREACH offset_seconds IN ARRAY ARRAY[0,600,300,901,1250,920,1100,100,350,1950,1600,1800] LOOP
   INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,event_id,client)
   VALUES (now()+make_interval(secs=>offset_seconds),actor.id,actor.username,-92,'test','server','pam','session','success','sshd','192.0.2.7',offset_seconds::text,'PAM/sshd');
   IF EXISTS ((TABLE pam_rollups EXCEPT ALL TABLE pam_recomputed) UNION ALL (TABLE pam_recomputed EXCEPT ALL TABLE pam_rollups)) THEN
     RAISE EXCEPTION 'interval drift at %',offset_seconds;
   END IF;
 END LOOP;
 INSERT INTO resource_login_events(occurred_at,first_occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,client)
 VALUES (now(),now(),actor.id,actor.username,-92,'test','server','pam','authorization','allowed','sshd','192.0.2.7','PAM/sshd') RETURNING id INTO row_id;
 UPDATE resource_login_events SET occurrences=occurrences+1,occurred_at=now()+interval '1 minute' WHERE id=row_id;
 UPDATE resource_login_events SET occurrences=occurrences+1,first_occurred_at=now()-interval '1 second' WHERE id=row_id;
 SELECT occurrences INTO STRICT n FROM audit_history WHERE id=(SELECT id FROM audit WHERE login_event_id=row_id);
 IF n<>3 THEN RAISE EXCEPTION 'check count %',n; END IF;
 DELETE FROM resource_login_events WHERE resource_id=-92 AND event_id IN ('300','350','600','0');
 IF EXISTS ((TABLE pam_rollups EXCEPT ALL TABLE pam_recomputed) UNION ALL (TABLE pam_recomputed EXCEPT ALL TABLE pam_rollups)) THEN
   RAISE EXCEPTION 'cleanup drift';
 END IF;
END $$;
ROLLBACK;
