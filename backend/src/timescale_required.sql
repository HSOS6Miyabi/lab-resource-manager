-- Application SQL relies on TimescaleDB hypertable transition tables (2.18).
-- Require the extension in this database and active preload in this server.
-- The Timescale loader registers the integer worker setting at postmaster
-- startup. Unlike shared_preload_libraries, pg_settings exposes this row to
-- ordinary application roles. A client GUC placeholder is not a postmaster
-- integer setting. Nothing here requires pg_read_all_settings.
SELECT EXISTS(
  SELECT 1
  FROM pg_catalog.pg_extension
  WHERE extname='timescaledb'
    AND CASE WHEN extversion ~ '^2\.[0-9]{1,3}\.[0-9]{1,3}$'
             THEN split_part(extversion,'.',2)::integer >= 18
             ELSE false END
) AND EXISTS(
  SELECT 1
  FROM pg_catalog.pg_settings
  WHERE name='timescaledb.max_background_workers'
    AND context='postmaster'
    AND vartype='integer'
) AS supported;
