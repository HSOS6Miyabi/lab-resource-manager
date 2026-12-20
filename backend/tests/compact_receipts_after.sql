SELECT pg_temp.require(NOT EXISTS((SELECT id,resource_id,source::text,event_id FROM login_event_keys
 EXCEPT ALL TABLE compact_keys_before) UNION ALL (TABLE compact_keys_before EXCEPT ALL
 SELECT id,resource_id,source::text,event_id FROM login_event_keys)), '75d0_existing_rows_roundtrip_losslessly_and_payload_removed');
SELECT pg_temp.require(NOT EXISTS((SELECT * FROM resource_login_events WHERE resource_id=:rid
 EXCEPT ALL TABLE compact_raw_before) UNION ALL (TABLE compact_raw_before EXCEPT ALL
 SELECT * FROM resource_login_events WHERE resource_id=:rid)), 'typed_mirror_migration_does_not_rewrite_receipts');
SELECT pg_temp.require(NOT EXISTS((TABLE audit_event_keys EXCEPT ALL TABLE compact_audit_before)
 UNION ALL (TABLE compact_audit_before EXCEPT ALL TABLE audit_event_keys)), 'typed_mirror_migration_does_not_rewrite_audit_keys');
SELECT pg_temp.require((SELECT count(*)=2 FROM pg_index
 WHERE indrelid='login_event_keys'::regclass AND indisunique AND indislive AND indisready AND indisvalid),
 'exact_global_primary_and_partial_replay_indices_remain_valid');
INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,event_id)
VALUES ('2025-07-10T00:00:00Z',:uid,'compact_fixture_user',:rid,'Synthetic compact mirror host','server','pam','session','success','sshd','ci-compact-key');
SELECT pg_temp.require((SELECT count(*)=1 FROM resource_login_events WHERE event_id='ci-compact-key'),
 'same_replay_across_time_chunks_still_creates_one_receipt');
SELECT id AS eid FROM resource_login_events WHERE event_id='ci-compact-key' \gset
UPDATE resource_login_events SET event_id=NULL,kind='authentication',result='allowed' WHERE id=:eid;
SELECT pg_temp.require((SELECT source IS NULL AND resource_id IS NULL AND event_id IS NULL FROM login_event_keys WHERE id=:eid),
 'updating_to_unkeyed_clears_redundant_mirror_payload');
UPDATE resource_login_events SET event_id='ci-compact-new-key',kind='session',result='success' WHERE id=:eid;
SELECT pg_temp.require((SELECT source='pam' AND resource_id=:rid AND event_id='ci-compact-new-key' FROM login_event_keys WHERE id=:eid),
 'updating_to_keyed_restores_unique_mirror_tuple');
-- The existing retention semantics delete linked audit before the raw row.
DELETE FROM audit WHERE login_event_id=:eid;
DELETE FROM resource_login_events WHERE id=:eid;
SELECT pg_temp.require(NOT EXISTS(SELECT FROM login_event_keys WHERE id=:eid), 'retention_delete_releases_mirror_id');
INSERT INTO resource_login_events(occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,event_id)
VALUES ('2025-07-10T00:00:00Z',:uid,'compact_fixture_user',:rid,'Synthetic compact mirror host','server','pam','session','success','sshd','ci-compact-new-key');
SELECT pg_temp.require((SELECT count(*)=1 FROM resource_login_events WHERE event_id='ci-compact-new-key'),
 'exact_replay_can_be_inserted_after_real_retention_delete');
SELECT pg_temp.run_compact_perf('new',:uid,:rid);

SELECT variant,operation,count(*) AS samples,
 round(percentile_cont(.5) WITHIN GROUP (ORDER BY ms)::numeric,4) AS median_ms,
 round(percentile_cont(.95) WITHIN GROUP (ORDER BY ms)::numeric,4) AS p95_ms
 FROM compact_perf WHERE sample>25 GROUP BY variant,operation ORDER BY operation,variant;
