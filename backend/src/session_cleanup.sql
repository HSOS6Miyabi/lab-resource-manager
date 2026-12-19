WITH picked AS (
    SELECT token_digest
    FROM sessions
    WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at
    LIMIT $1
    FOR UPDATE SKIP LOCKED
)
DELETE FROM sessions AS s
USING picked
WHERE s.token_digest = picked.token_digest
