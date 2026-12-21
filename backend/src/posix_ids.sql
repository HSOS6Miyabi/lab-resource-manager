-- The portal's existing administrative graph lock orders all identity writers
-- before resource/user row locks. Do not mutate the legacy sequence with setval.
SELECT pg_advisory_xact_lock(6810379);

-- Native NSS supports UID/primary GID only through 2,000,000,000.
-- Historical, manifest and import numbers below retain the full stored range.
CREATE TABLE IF NOT EXISTS lab_posix_cursors (
    id integer PRIMARY KEY CHECK (id = 1),
    uid_next bigint CHECK (uid_next BETWEEN 1000 AND 2000000000),
    gid_next bigint CHECK (gid_next BETWEEN 1000 AND 2000000000),
    legacy_through bigint NOT NULL CHECK (legacy_through BETWEEN 999999 AND 4294967294)
);
CREATE TABLE IF NOT EXISTS lab_posix_used_numbers (
    kind text NOT NULL CHECK (kind IN ('uid', 'gid')),
    number bigint NOT NULL CHECK (number BETWEEN 1000 AND 4294967294),
    PRIMARY KEY (kind, number)
);

-- Legacy generated a UID and usually used the same GID. Conservatively reserve
-- the whole issued legacy range, including vanished rows and sequence gaps.
-- Record a newly advanced legacy range if an operator rolled back and upgraded again.
INSERT INTO lab_posix_cursors(id, uid_next, gid_next, legacy_through)
SELECT 1, CASE WHEN n < 2000000000 THEN n + 1 END,
          CASE WHEN n < 2000000000 THEN n + 1 END, n
FROM (SELECT CASE WHEN is_called THEN last_value ELSE 999999 END AS n
      FROM lab_uid_numbers) AS legacy
ON CONFLICT (id) DO UPDATE SET legacy_through = excluded.legacy_through
WHERE lab_posix_cursors.legacy_through < excluded.legacy_through;

-- If a pre-release fixture stored an unsupported next value, render it
-- exhausted. Do not rewrite old identities, the sequence or the used ledger.
UPDATE lab_posix_cursors
SET uid_next = CASE WHEN uid_next > 2000000000 THEN NULL ELSE uid_next END,
    gid_next = CASE WHEN gid_next > 2000000000 THEN NULL ELSE gid_next END
WHERE uid_next > 2000000000 OR gid_next > 2000000000;

INSERT INTO lab_posix_used_numbers(kind, number)
SELECT 'uid', uid_number FROM users WHERE uid_number BETWEEN 1000 AND 4294967294
UNION
SELECT 'gid', gid_number FROM users WHERE gid_number BETWEEN 1000 AND 4294967294
UNION
SELECT 'gid', gid_number FROM directory_groups WHERE gid_number BETWEEN 1000 AND 4294967294
UNION
SELECT 'gid', applied_gid FROM directory_group_jobs WHERE applied_gid BETWEEN 1000 AND 4294967294
ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION remember_lab_posix_number(p_kind text, p_number bigint)
RETURNS void LANGUAGE sql AS $$
    INSERT INTO lab_posix_used_numbers(kind, number)
    SELECT p_kind, p_number WHERE p_number BETWEEN 1000 AND 4294967294
    ON CONFLICT DO NOTHING;
$$;

CREATE OR REPLACE FUNCTION remember_lab_posix_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        IF TG_TABLE_NAME = 'users' THEN
            PERFORM remember_lab_posix_number('uid', OLD.uid_number);
        END IF;
        PERFORM remember_lab_posix_number('gid', OLD.gid_number);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        IF TG_TABLE_NAME = 'users' THEN
            PERFORM remember_lab_posix_number('uid', NEW.uid_number);
        END IF;
        PERFORM remember_lab_posix_number('gid', NEW.gid_number);
    END IF;
    RETURN NULL; -- AFTER trigger
END;
$$;

CREATE OR REPLACE TRIGGER remember_lab_posix_user
AFTER INSERT OR DELETE OR UPDATE OF uid_number, gid_number ON users
FOR EACH ROW EXECUTE FUNCTION remember_lab_posix_owner();
CREATE OR REPLACE TRIGGER remember_lab_posix_group
AFTER INSERT OR DELETE OR UPDATE OF gid_number ON directory_groups
FOR EACH ROW EXECUTE FUNCTION remember_lab_posix_owner();

CREATE OR REPLACE FUNCTION next_lab_posix_number(p_kind text, p_start bigint)
RETURNS bigint LANGUAGE plpgsql STABLE STRICT AS $$
DECLARE
    n bigint := p_start;
    legacy_end bigint;
BEGIN
    IF p_kind NOT IN ('uid', 'gid') OR n < 1000 THEN
        RAISE EXCEPTION 'invalid POSIX cursor' USING ERRCODE = '22023';
    END IF;
    SELECT legacy_through INTO STRICT legacy_end FROM lab_posix_cursors WHERE id = 1;
    WHILE n <= 2000000000 LOOP
        IF n = 65534 THEN
            n := n + 1;
        ELSIF n BETWEEN 1000000 AND legacy_end THEN
            n := legacy_end + 1;
        ELSIF EXISTS (
            SELECT 1 FROM lab_posix_used_numbers WHERE kind = p_kind AND number = n
        ) OR (p_kind = 'gid' AND EXISTS (
            -- An imported group may already hold the deterministic private group name.
            SELECT 1 FROM directory_groups WHERE name = 'lab-u-' || n
        )) THEN
            n := n + 1;
        ELSE
            RETURN n;
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION allocate_lab_posix_number(p_kind text)
RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    wanted bigint;
    n bigint;
    following bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(6810379);
    IF p_kind NOT IN ('uid', 'gid') OR p_kind IS NULL THEN
        RAISE EXCEPTION 'invalid POSIX identity kind' USING ERRCODE = '22023';
    END IF;
    SELECT CASE p_kind WHEN 'uid' THEN uid_next ELSE gid_next END
    INTO STRICT wanted FROM lab_posix_cursors WHERE id = 1 FOR UPDATE;
    n := next_lab_posix_number(p_kind, wanted);
    IF n IS NULL THEN
        RETURN NULL;
    END IF;
    -- The caller must create the user/group in this transaction. A failed
    -- approval or account write rolls back the reservation and the cursor.
    PERFORM remember_lab_posix_number(p_kind, n);
    following := next_lab_posix_number(p_kind, n + 1);
    IF p_kind = 'uid' THEN
        UPDATE lab_posix_cursors SET uid_next = following WHERE id = 1;
    ELSE
        UPDATE lab_posix_cursors SET gid_next = following WHERE id = 1;
    END IF;
    RETURN n;
END;
$$;

-- Automatic UID only, for the already scoped department approval transaction.
-- Do not call allocate_lab_posix_number from that path: its exclusive graph
-- lock would upgrade the held shared lock. Keep its legacy contract unchanged.
CREATE OR REPLACE FUNCTION allocate_lab_department_uid()
RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    wanted bigint;
    n bigint;
BEGIN
    PERFORM pg_advisory_xact_lock_shared(6810379);
    SELECT uid_next INTO STRICT wanted FROM lab_posix_cursors WHERE id=1 FOR UPDATE;
    n := next_lab_posix_number('uid', wanted);
    IF n IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM remember_lab_posix_number('uid', n);
    UPDATE lab_posix_cursors SET uid_next=next_lab_posix_number('uid', n + 1) WHERE id=1;
    RETURN n;
END;
$$;

CREATE OR REPLACE FUNCTION read_lab_posix_cursors()
RETURNS TABLE(next_uid bigint, next_gid bigint) LANGUAGE sql STABLE AS $$
    SELECT next_lab_posix_number('uid', uid_next), next_lab_posix_number('gid', gid_next)
    FROM lab_posix_cursors WHERE id = 1;
$$;

CREATE OR REPLACE FUNCTION set_lab_posix_cursors(p_uid bigint, p_gid bigint)
RETURNS TABLE(next_uid bigint, next_gid bigint) LANGUAGE plpgsql AS $$
DECLARE
    u bigint;
    g bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(6810379);
    IF p_uid IS NULL OR p_gid IS NULL
       OR p_uid NOT BETWEEN 1000 AND 2000000000
       OR p_gid NOT BETWEEN 1000 AND 2000000000 THEN
        RAISE EXCEPTION 'invalid POSIX cursor' USING ERRCODE = '22023';
    END IF;
    -- Resolve both before updating either, so exhaustion leaves both intact.
    u := next_lab_posix_number('uid', p_uid);
    g := next_lab_posix_number('gid', p_gid);
    IF u IS NULL OR g IS NULL THEN
        RETURN QUERY SELECT u, g;
        RETURN;
    END IF;
    UPDATE lab_posix_cursors SET uid_next = u, gid_next = g WHERE id = 1;
    RETURN QUERY SELECT u, g;
END;
$$;
