//! Bound physical expiry cleanup; session validation still checks expires_at on every request.
use sqlx::PgPool;
use std::time::Duration;

const BATCH_SIZE: i64 = 1000;
const MAX_BATCHES_PER_TICK: usize = 4;

async fn delete_batch(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL statement_timeout = '2s'")
        .execute(&mut *tx)
        .await?;
    let deleted = sqlx::query(include_str!("session_cleanup.sql"))
        .bind(BATCH_SIZE)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let expired_passkey_flows = sqlx::query(
        "WITH expired AS (SELECT flow_digest FROM portal_passkey_flow WHERE expires_at<=now()
                           ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED)
         DELETE FROM portal_passkey_flow f USING expired e WHERE f.flow_digest=e.flow_digest",
    )
    .bind(BATCH_SIZE)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let expired_term_sessions = sqlx::query(
        "WITH expired AS (SELECT token_digest FROM portal_term_recovery_sessions WHERE expires_at<=now()
                           ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED)
         DELETE FROM portal_term_recovery_sessions s USING expired e WHERE s.token_digest=e.token_digest",
    ).bind(BATCH_SIZE).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(deleted.max(expired_passkey_flows).max(expired_term_sessions))
}

pub fn start(pool: PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            for _ in 0..MAX_BATCHES_PER_TICK {
                match tokio::time::timeout(Duration::from_secs(4), delete_batch(&pool)).await {
                    Ok(Ok(n)) if n == BATCH_SIZE as u64 => {}
                    Ok(Ok(_)) => break,
                    _ => {
                        crate::diagnostics::warn("Periodic session expiry cleanup deferred");
                        break;
                    }
                }
            }
        }
    });
}
