SELECT pg_temp.require((SELECT count(*)=1 FROM audit_action_labels WHERE label='fixture.旧动作'),
 'second_startup_preserves_dictionary_values');
SET LOCAL statement_timeout='90s';
DO $bench$
DECLARE rawsize bigint; codedsize bigint; catalogsize bigint; oldheap bigint; newheap bigint;
BEGIN
 CREATE TEMP TABLE audit_before_measure(id bigint PRIMARY KEY,occurred timestamptz,actor bigint,action text NOT NULL);
 CREATE TEMP TABLE audit_after_measure(id bigint PRIMARY KEY,occurred timestamptz,actor bigint,action_code smallint NOT NULL);
 CREATE TEMP TABLE labels_measure(code smallint PRIMARY KEY,label text NOT NULL UNIQUE);
 INSERT INTO labels_measure SELECT code,label FROM audit_action_labels;
 INSERT INTO audit_before_measure SELECT n,now(),n%1000,
   CASE WHEN n%100<50 THEN 'host.pam.allowed' WHEN n%100<65 THEN 'host.pam.denied' WHEN n%100<90
   THEN 'auth.passkey.login' ELSE 'fixture.旧动作' END FROM generate_series(1,120000) s(n);
 INSERT INTO audit_after_measure SELECT b.id,b.occurred,b.actor,l.code FROM audit_before_measure b JOIN labels_measure l ON l.label=b.action ORDER BY b.id;
 SELECT pg_total_relation_size('audit_before_measure'),pg_relation_size('audit_before_measure') INTO rawsize,oldheap;
 SELECT pg_total_relation_size('audit_after_measure'),pg_relation_size('audit_after_measure') INTO codedsize,newheap;
 SELECT pg_total_relation_size('labels_measure') INTO catalogsize;
 RAISE NOTICE 'audit_action_storage rows=120000 before_total=% after_rows=% shared_labels=% before_heap=% after_heap=% savings_pct=%',
    rawsize,codedsize,catalogsize,oldheap,newheap,round((1-(codedsize+catalogsize)::numeric/rawsize)*100,2);
END
$bench$;
ROLLBACK;
