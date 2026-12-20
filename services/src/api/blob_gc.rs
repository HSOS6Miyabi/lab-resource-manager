use std::time::Duration;

use uuid::Uuid;

use super::{db, BlobKey, ServiceState};

pub const BLOB_GC_WAKE_CHANNEL: &str = "lab_service_gc";
const DELETE_BUDGET: Duration = Duration::from_secs(55);

/// One durable lease per object; do not hold a DB transaction across file/S3 I/O.
/// If shutdown cancels an operation, expiry recovers it; a stale lease cannot
/// update a more recent claim. Delete is idempotent for both supported stores.
pub async fn blob_gc_one(s: &ServiceState) -> crate::Result<bool> {
    let lease = Uuid::new_v4();
    let work: Option<(Uuid, i64, i16)> = sqlx::query_as(
        "WITH due AS (
           SELECT id FROM service_gc WHERE next_attempt_at<=now()
           ORDER BY next_attempt_at,created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
         )
         UPDATE service_gc g SET lease_token=$1,next_attempt_at=now()+interval '90 seconds',
                                    attempts=LEAST(g.attempts+1,12)::smallint
         FROM due WHERE g.id=due.id RETURNING g.id,g.profile_id,g.attempts",
    )
    .bind(lease)
    .fetch_optional(&s.pool)
    .await
    .map_err(db)?;
    let Some((id, profile, attempts)) = work else { return Ok(false) };
    let deleted = tokio::time::timeout(DELETE_BUDGET, async {
        s.store_by(profile).await?.delete(BlobKey::from_uuid(id)).await
    })
    .await;
    if matches!(deleted, Ok(Ok(()))) {
        sqlx::query("DELETE FROM service_gc WHERE id=$1 AND lease_token=$2")
            .bind(id)
            .bind(lease)
            .execute(&s.pool)
            .await
            .map_err(db)?;
    } else {
        let delay = (15_i32 << u32::try_from(attempts.saturating_sub(1)).unwrap_or(0).min(6)).min(900);
        sqlx::query(
            "UPDATE service_gc SET lease_token=NULL,next_attempt_at=now()+$3::integer*interval '1 second'
             WHERE id=$1 AND lease_token=$2",
        )
        .bind(id)
        .bind(lease)
        .bind(delay)
        .execute(&s.pool)
        .await
        .map_err(db)?;
        // Do not print store endpoints, profiles, object names, or remote error bodies.
        eprintln!("Blob cleanup deferred");
    }
    Ok(true)
}

/// Runtime workers wait forever on LISTEN if this returns None.
pub async fn blob_gc_next_due_ms(s: &ServiceState) -> crate::Result<Option<i64>> {
    sqlx::query_scalar(
        "SELECT (SELECT ceil(extract(epoch FROM (GREATEST(next_attempt_at,now())-now()))*1000)::bigint
                 FROM service_gc ORDER BY next_attempt_at,created_at,id LIMIT 1)",
    )
    .fetch_one(&s.pool)
    .await
    .map_err(db)
}

/// Explicit finite drain for native callers. The long-lived API owns the event worker.
pub async fn blob_gc_tick(s: &ServiceState) -> crate::Result<()> {
    for _ in 0..20 {
        if !blob_gc_one(s).await? {
            break;
        }
    }
    Ok(())
}
