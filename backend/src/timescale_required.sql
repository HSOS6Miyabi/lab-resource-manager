SELECT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_extension
    WHERE extname = 'timescaledb'
      AND CASE WHEN extversion ~ '^2\.[0-9]{1,3}\.[0-9]{1,3}$'
               THEN split_part(extversion, '.', 2)::integer >= 13
               ELSE false
          END
);
