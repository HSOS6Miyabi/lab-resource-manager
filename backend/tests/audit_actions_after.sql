SELECT pg_temp.require(NOT EXISTS(
  (SELECT a.id,a.occurred_at,a.actor_id,l.label,a.target,a.department_id,a.login_event_id,a.source_ip,a.client
   FROM audit a JOIN audit_action_labels l ON l.code=a.action_code EXCEPT ALL TABLE old_action_rows)
  UNION ALL (TABLE old_action_rows EXCEPT ALL
   SELECT a.id,a.occurred_at,a.actor_id,l.label,a.target,a.department_id,a.login_event_id,a.source_ip,a.client
   FROM audit a JOIN audit_action_labels l ON l.code=a.action_code)),
 'exact_all_old_values_IP_scope_timestamp_links_and_opaque_labels_preserved');
SELECT pg_temp.require(NOT EXISTS((TABLE audit_history EXCEPT ALL TABLE old_audit_history)
 UNION ALL (TABLE old_audit_history EXCEPT ALL TABLE audit_history)),
 'old_scoped_history_projection_exact_including_condensation_IPs_nulls');
SELECT pg_temp.require(NOT EXISTS((TABLE audit_event_keys EXCEPT ALL TABLE old_audit_keys)
 UNION ALL (TABLE old_audit_keys EXCEPT ALL TABLE audit_event_keys)), 'audit_global_identity_keys_unchanged');
SELECT pg_temp.require((SELECT count(*)=1 FROM audit_action_labels WHERE label='fixture.旧动作')
 AND (SELECT occurrences=2 AND action='host.pam.denied' FROM audit_history WHERE target='fixture.aggregate')
 AND (SELECT pg_get_expr(indpred,indrelid) LIKE '%action_code%' FROM pg_index
       WHERE indexrelid='audit_pam_legacy_retention_by_code'::regclass AND indisvalid),
 'duplicates_interned_and_numeric_retention_index_matches_legacy_condensation');
SELECT pg_temp.require(public.audit_action_code('host.pam.allowed')=1
 AND public.audit_action_code('fixture.旧动作')=public.audit_action_code('fixture.旧动作'),
 'canonical_action_codes_fixed_and_custom_label_stable');
SELECT pg_temp.require(
  count(*)=5 AND bool_and(public.audit_action_code(label)=code),
  'all_canonical_fast_codes_match_the_real_label_dictionary')
FROM public.audit_action_labels WHERE code BETWEEN 1 AND 5;
SELECT pg_temp.require(EXISTS(SELECT FROM audit_chunk_files_before)
 AND NOT EXISTS (SELECT FROM audit_chunk_files_before WHERE inode=pg_relation_filenode(name::regclass)),
 'actual_existing_Timescale_audit_chunks_rewrote_storage');
INSERT INTO departments(name) VALUES('Synthetic action scope') RETURNING id AS typed_dept \gset
INSERT INTO resources(name,kind) VALUES('Synthetic audit scoped resource','server') RETURNING id AS scoped_resource \gset
INSERT INTO resource_departments(resource_id,department_id) VALUES(:scoped_resource,:typed_dept);
INSERT INTO audit(action_code,target) VALUES(public.audit_action_code('resource.created'),:'scoped_resource') RETURNING id AS scoped_audit \gset
SELECT pg_temp.require((SELECT department_id=:typed_dept FROM audit WHERE id=:scoped_audit),
 'new_typed_action_preserves_target_derived_department_at_write');
DO $invalid$
BEGIN
  BEGIN
    INSERT INTO audit(action_code,target) VALUES(32767,'synthetic unknown action must reject');
    RAISE EXCEPTION 'unknown action id was accepted';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
END
$invalid$;
INSERT INTO audit(action_code,target) VALUES(public.audit_action_code('fixture.旧动作'),'fixture.after');
SELECT pg_temp.require((SELECT action='fixture.旧动作' FROM audit_actions_readable r JOIN audit a USING(id) WHERE a.target='fixture.after'),
 'new_write_resolves_same_label_in_readable_view');

SELECT pg_temp.audit_storage_sample('new');
SELECT variant,op,count(*) AS samples,round(percentile_cont(.5) WITHIN GROUP (ORDER BY ms)::numeric,4) AS p50_ms,
 round(percentile_cont(.95) WITHIN GROUP (ORDER BY ms)::numeric,4) AS p95_ms
 FROM audit_storage_perf WHERE n>25 GROUP BY variant,op ORDER BY op,variant;
