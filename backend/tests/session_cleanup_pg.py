#!/usr/bin/env python3
"""Run exact production cleanup SQL on synthetic rows in a rollback-only temp table.

Requires psql and LAB_SESSION_CLEANUP_TEST_URL for a disposable loopback database.
No permanent schema, data, or role changes; never use a production database.
"""
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

url = os.environ["LAB_SESSION_CLEANUP_TEST_URL"]
parts = urlsplit(url)
if (
    parts.scheme not in {"postgres", "postgresql"}
    or parts.hostname not in {"localhost", "127.0.0.1", "::1"}
    or parts.query
    or parts.fragment
):
    raise SystemExit("Expected a disposable loopback PostgreSQL URL without query parameters.")

query = (Path(__file__).resolve().parents[1] / "src" / "session_cleanup.sql").read_text()
sql = """BEGIN;
CREATE TEMP TABLE sessions (
  token_digest bytea PRIMARY KEY,
  user_id bigint NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
INSERT INTO sessions
SELECT decode(lpad(to_hex(i),64,'0'),'hex'),1, now()-make_interval(secs => 10000-i)
FROM generate_series(1, 2505) i;
INSERT INTO sessions
SELECT decode(lpad(to_hex(i),64,'0'),'hex'),2, now()+interval '12 hours'
FROM generate_series(9001, 9004) i;
""" + "PREPARE expire_session_batch(bigint) AS\n" + query.strip() + ";\n" + """
EXECUTE expire_session_batch(1000);
DO $$ BEGIN
  IF (SELECT count(*) FROM sessions WHERE user_id=1)<>1505
    OR (SELECT count(*) FROM sessions WHERE user_id=2)<>4
    OR EXISTS(SELECT 1 FROM sessions WHERE token_digest=decode(lpad(to_hex(1000),64,'0'),'hex'))
    OR NOT EXISTS(SELECT 1 FROM sessions WHERE token_digest=decode(lpad(to_hex(1001),64,'0'),'hex'))
  THEN RAISE EXCEPTION 'First batch must delete only its 1000 oldest expired rows'; END IF;
END $$;
EXECUTE expire_session_batch(1000);
EXECUTE expire_session_batch(1000);
EXECUTE expire_session_batch(1000);
DO $$ BEGIN
  IF (SELECT count(*) FROM sessions)<>4 OR EXISTS(SELECT 1 FROM sessions WHERE user_id<>2)
  THEN RAISE EXCEPTION 'Remaining expired rows were not drained or active sessions were affected'; END IF;
END $$;
ROLLBACK;
"""
subprocess.run(
    ["psql", "-X", "--set=ON_ERROR_STOP=1", f"--dbname={url}"],
    input=sql,
    text=True,
    check=True,
)
print("PASS: expired sessions are cleaned oldest-first, bounded, and never include live sessions")
