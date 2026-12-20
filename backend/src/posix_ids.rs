//! Global settings for the next automatically allocated POSIX UID and GID.
use crate::{core::*, management};
use axum::{extract::State, http::HeaderMap, Json};
use serde::Deserialize;
use serde_json::json;

const MIN_ID: i64 = 1000;
// The Linux NSS publisher and reader both enforce this ceiling
// for UID and primary GID (identity/src/nss_wire.rs::system_id).
const MAX_ID: i64 = 2_000_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorInput {
    next_uid: i64,
    next_gid: i64,
}

fn exhausted() -> Error {
    Error::new(409, "posix_id_exhausted", "找不到可用的 POSIX UID 或 GID")
}

pub async fn allocate(tx: &mut Tx<'_>, kind: &'static str) -> Result<i64, Error> {
    sqlx::query_scalar::<_, Option<i64>>("SELECT allocate_lab_posix_number($1)")
        .bind(kind)
        .fetch_one(&mut **tx)
        .await?
        .ok_or_else(exhausted)
}

pub async fn allocate_department_uid(tx: &mut Tx<'_>) -> Result<i64, Error> {
    sqlx::query_scalar::<_, Option<i64>>("SELECT allocate_lab_department_uid()")
        .fetch_one(&mut **tx)
        .await?
        .ok_or_else(exhausted)
}
pub async fn get(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let (uid, gid): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT * FROM read_lab_posix_cursors()")
            .fetch_one(&s.pool)
            .await?;
    Ok(Json(json!({"next_uid": uid, "next_gid": gid})))
}

pub async fn put(State(s): State<App>, h: HeaderMap, Json(q): Json<CursorInput>) -> R {
    let scope = management_scope(&s, &h).await?;
    if !matches!(scope, ManagementScope::Global(_)) {
        return Err(Error::forbidden());
    }
    if !(MIN_ID..=MAX_ID).contains(&q.next_uid) || !(MIN_ID..=MAX_ID).contains(&q.next_gid) {
        return Err(Error::bad("自动分配的 POSIX UID 和 GID 必须是 1000 至 2000000000 的整数"));
    }

    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    management::check_actor(&mut tx, scope).await?;
    let (uid, gid): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT * FROM set_lab_posix_cursors($1, $2)")
            .bind(q.next_uid)
            .bind(q.next_gid)
            .fetch_one(&mut *tx)
            .await?;
    let (Some(uid), Some(gid)) = (uid, gid) else {
        return Err(exhausted());
    };
    audit(
        &mut tx,
        Some(scope.actor()),
        "settings.posix_id_cursors_updated",
        format!("uid={uid},gid={gid}"),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"next_uid": uid, "next_gid": gid})))
}
