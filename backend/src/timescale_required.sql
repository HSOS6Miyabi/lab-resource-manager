-- Application SQL relies on TimescaleDB hypertable transition tables (2.18).
-- Require the extension in this database and active preload in this server.
SELECT EXISTS(
  SELECT 1
  FROM pg_catalog.pg_extension
  WHERE extname='timescaledb'
    AND CASE WHEN extversion ~ '^2\.[0-9]{1,3}\.[0-9]{1,3}$'
             THEN split_part(extversion,'.',2)::integer >= 18
             ELSE false END
) AND EXISTS(
  SELECT 1 FROM unnest(string_to_array(current_setting('shared_preload_libraries'),',')) AS lib(name)
  WHERE btrim(lib.name,' "')='timescaledb'
) AS supported;
