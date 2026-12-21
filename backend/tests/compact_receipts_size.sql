-- Equal primary and partial unique indexes; four synthetic skew distributions.
SET LOCAL statement_timeout='90s';
DO $bench$
DECLARE p integer; old_total bigint; new_total bigint; old_heap bigint; new_heap bigint; old_index bigint; new_index bigint;
BEGIN
 FOREACH p IN ARRAY ARRAY[1,10,50,100] LOOP
   CREATE TEMP TABLE mirror_before(id bigint PRIMARY KEY,resource_id bigint NOT NULL,source text NOT NULL,event_id text);
   CREATE UNIQUE INDEX ON mirror_before(resource_id,source,event_id) WHERE event_id IS NOT NULL;
   CREATE TEMP TABLE mirror_after(id bigint PRIMARY KEY,resource_id bigint,source public.lrm_login_source,event_id text);
   CREATE UNIQUE INDEX ON mirror_after(resource_id,source,event_id) WHERE event_id IS NOT NULL;
   INSERT INTO mirror_before SELECT n,CASE WHEN n%3=0 THEN 1 ELSE n%300+1 END,
       CASE WHEN n%3=0 THEN 'sso_gate' ELSE 'pam' END,
       CASE WHEN n%100<p THEN 'synthetic-replay-'||lpad(n::text,32,'Z') END FROM generate_series(1,50000) s(n);
   INSERT INTO mirror_after SELECT id,CASE WHEN event_id IS NOT NULL THEN resource_id END,
      CASE WHEN event_id IS NOT NULL THEN source::public.lrm_login_source END,event_id FROM mirror_before ORDER BY id;
   SELECT pg_total_relation_size('mirror_before'),pg_relation_size('mirror_before'),pg_indexes_size('mirror_before')
     INTO old_total,old_heap,old_index;
   SELECT pg_total_relation_size('mirror_after'),pg_relation_size('mirror_after'),pg_indexes_size('mirror_after')
     INTO new_total,new_heap,new_index;
   RAISE NOTICE 'compact_receipts rows=50000 keyed_pct=% total_before=% total_after=% heap_before=% heap_after=% indexes_before=% indexes_after=% savings_pct=%',
      p,old_total,new_total,old_heap,new_heap,old_index,new_index,round((1-new_total::numeric/old_total)*100,2);
   DROP TABLE mirror_after,mirror_before;
 END LOOP;
END
$bench$;
ROLLBACK;
