-- Exercise the same UTC calendar-date checks used for portal login, verified
-- email recovery and expiry reminders. Only run on a disposable PostgreSQL DB.
\set ON_ERROR_STOP on
BEGIN;

DO $test$
DECLARE
    scenario record;
    utc_day date;
    allowed text[];
    due text[];
BEGIN
    FOR scenario IN
        SELECT * FROM (VALUES
            ('Asia/Shanghai', TIMESTAMPTZ '2026-12-19 23:59:59.999999+00', DATE '2026-12-19', DATE '2026-12-20'),
            ('America/Los_Angeles', TIMESTAMPTZ '2026-12-20 00:00:00+00', DATE '2026-12-20', DATE '2026-12-19'),
            ('UTC', TIMESTAMPTZ '2026-12-20 00:00:00+00', DATE '2026-12-20', DATE '2026-12-20')
        ) AS samples(zone_name, instant, expected_utc, expected_local)
    LOOP
        PERFORM set_config('TimeZone', scenario.zone_name, true);
        IF scenario.instant::date IS DISTINCT FROM scenario.expected_local THEN
            RAISE EXCEPTION 'Fixture did not switch session date for %', scenario.zone_name;
        END IF;
        -- The fixed instant stands in for now() to exercise exact UTC midnight.
        utc_day := (scenario.instant AT TIME ZONE 'UTC')::date;
        IF utc_day IS DISTINCT FROM scenario.expected_utc THEN
            RAISE EXCEPTION 'UTC account date changed with TimeZone %', scenario.zone_name;
        END IF;

        SELECT
            array_agg(label ORDER BY ordinal)
                FILTER (WHERE expires_on IS NULL OR expires_on >= utc_day),
            array_agg(label ORDER BY ordinal)
                FILTER (WHERE expires_on BETWEEN utc_day AND utc_day + 7)
        INTO allowed, due
        FROM (VALUES
            (1, 'expired', scenario.expected_utc - 1),
            (2, 'today', scenario.expected_utc),
            (3, 'on_day_seven', scenario.expected_utc + 7),
            (4, 'after_day_seven', scenario.expected_utc + 8),
            (5, 'unlimited', NULL::date)
        ) AS accounts(ordinal, label, expires_on);
        IF allowed IS DISTINCT FROM ARRAY['today', 'on_day_seven', 'after_day_seven', 'unlimited'] THEN
            RAISE EXCEPTION 'Unexpected availability in TimeZone %: %', scenario.zone_name, allowed;
        END IF;
        IF due IS DISTINCT FROM ARRAY['today', 'on_day_seven'] THEN
            RAISE EXCEPTION 'Unexpected reminder window in TimeZone %: %', scenario.zone_name, due;
        END IF;
    END LOOP;
END;
$test$;

ROLLBACK;
