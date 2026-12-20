-- The API may create this index only for a fresh/empty resources table.
-- Nonempty installations must use deploy/prebuild-resource-catalog-index.psql.
DO $catalog_index$
DECLARE
    table_oid oid := 'resources'::regclass;
    schema_name text;
    index_oid oid;
BEGIN
    SELECT n.nspname INTO STRICT schema_name
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
    WHERE c.oid=table_oid;
    index_oid := pg_catalog.to_regclass(pg_catalog.format('%I.resources_kind_active_id',schema_name));
    IF index_oid IS NULL THEN
        IF EXISTS(SELECT 1 FROM resources) THEN
            RAISE EXCEPTION 'resources_kind_active_id is missing on a nonempty resources table; run the DBA concurrent prebuild before starting the API';
        END IF;
        CREATE INDEX IF NOT EXISTS resources_kind_active_id ON resources(kind,active,id DESC);
        index_oid := pg_catalog.to_regclass(pg_catalog.format('%I.resources_kind_active_id',schema_name));
    END IF;
    IF NOT EXISTS(
        SELECT 1
        FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
        JOIN pg_catalog.pg_am am ON am.oid=c.relam
        WHERE i.indexrelid=index_oid AND i.indrelid=table_oid
          AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique
          AND am.amname='btree' AND i.indpred IS NULL AND i.indexprs IS NULL
          AND i.indnkeyatts=3 AND i.indnatts=3
          AND pg_catalog.pg_get_indexdef(index_oid,1,false)='kind'
          AND pg_catalog.pg_get_indexdef(index_oid,2,false)='active'
          AND pg_catalog.pg_get_indexdef(index_oid,3,false)='id'
          AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=3
    ) THEN
        RAISE EXCEPTION 'resources_kind_active_id exists but is invalid or does not match (kind,active,id DESC); DBA review required before starting the API';
    END IF;
END
$catalog_index$;
