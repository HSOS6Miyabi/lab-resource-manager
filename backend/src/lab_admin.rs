use crate::core::*;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use serde_json::Value;

pub async fn lock_actor(tx: &mut Tx<'_>, who: i64, dept: i64, lab: i64) -> Result<(), Error> {
    let allowed: Option<i64> = sqlx::query_scalar(
        "SELECT u.id FROM users u JOIN labs l ON l.id=u.lab_id AND l.department_id=u.department_id AND l.active WHERE u.id=$1 AND u.department_id=$2 AND u.lab_id=$3 AND u.role='lab_admin' AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required) FOR SHARE OF u,l")
        .bind(who).bind(dept).bind(lab).fetch_optional(&mut **tx).await?;
    if allowed.is_none() {
        return Err(Error::forbidden());
    }
    Ok(())
}

/// Read guard also revalidates the decision owner when no transaction is held.
pub async fn decision_seed(
    s: &App,
    scope: ManagementScope,
    id: i64,
    pending_only: bool,
) -> Result<(String, String), Error> {
    let (actor, lab) = scope
        .lab()
        .map_or((None, None), |l| (Some(scope.actor()), Some(l)));
    sqlx::query_as("SELECT coalesce(a.snapshot->>'real_name',''),a.kind FROM applications a
      WHERE a.id=$1 AND (NOT $2 OR a.status='pending') AND ($3::bigint IS NULL OR a.department_id=$3)
      AND ($4::bigint IS NULL OR (a.snapshot->'lab_id'=to_jsonb($4)
        AND EXISTS(SELECT 1 FROM users u JOIN labs l ON l.id=u.lab_id AND l.department_id=u.department_id AND l.active
          WHERE u.id=$5 AND u.role='lab_admin' AND u.lab_id=$4 AND u.department_id=$3 AND u.state='active'
          AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date))
        AND a.owner_id IS DISTINCT FROM $5 AND
        (a.kind='new' OR EXISTS(SELECT 1 FROM users target WHERE target.id=a.owner_id
          AND target.department_id=$3 AND target.lab_id=$4 AND target.role='member' AND target.state<>'deleted'))))")
        .bind(id).bind(pending_only).bind(scope.department()).bind(lab).bind(actor)
        .fetch_optional(&s.pool).await?.ok_or_else(Error::missing)
}

pub async fn lock_application(
    tx: &mut Tx<'_>,
    actor: i64,
    dept: i64,
    lab: i64,
    id: i64,
) -> Result<(), Error> {
    let app:Option<(String,Option<i64>)>=sqlx::query_as(
        "SELECT kind,owner_id FROM applications WHERE id=$1 AND department_id=$2 AND snapshot->'lab_id'=to_jsonb($3::bigint) AND owner_id IS DISTINCT FROM $4 FOR UPDATE")
        .bind(id).bind(dept).bind(lab).bind(actor).fetch_optional(&mut **tx).await?;
    let (kind, owner) = app.ok_or_else(Error::missing)?;
    if kind == "renewal" {
        lock_member(tx, dept, lab, owner.ok_or_else(Error::missing)?).await?;
    }
    Ok(())
}

pub async fn lock_member(tx: &mut Tx<'_>, dept: i64, lab: i64, id: i64) -> Result<String, Error> {
    sqlx::query_scalar("SELECT state FROM users WHERE id=$1 AND department_id=$2 AND lab_id=$3 AND role='member' AND state<>'deleted' FOR UPDATE")
        .bind(id).bind(dept).bind(lab).fetch_optional(&mut **tx).await?.ok_or_else(Error::missing)
}

pub async fn assign(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let upper = management_scope(&s, &h).await?;
    if upper.lab().is_some() {
        return Err(Error::forbidden());
    }
    let enabled = v
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("enabled"))
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::bad("请明确设置是否为课题组管理员"))?;
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, upper).await?;
    let dep = crate::management::target(&mut tx, upper, "users", id).await?;
    let (role, state, lab): (String, String, Option<i64>) =
        sqlx::query_as("SELECT role,state,lab_id FROM users WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if !["member", "lab_admin"].contains(&role.as_str()) || state == "deleted" {
        return Err(Error::forbidden());
    }
    let next = if enabled {
        let (Some(d), Some(l)) = (dep, lab) else {
            return Err(Error::bad("请先给成员分配所属部门内的课题组"));
        };
        let active: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM labs WHERE id=$1 AND department_id=$2 AND active FOR SHARE",
        )
        .bind(l)
        .bind(d)
        .fetch_optional(&mut *tx)
        .await?;
        if active.is_none() || state != "active" {
            return Err(Error::bad("账号及所属课题组须启用"));
        }
        "lab_admin"
    } else {
        "member"
    };
    if next != role {
        sqlx::query("UPDATE users SET role=$1 WHERE id=$2")
            .bind(next)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            Some(upper.actor()),
            if enabled {
                "lab.admin.assigned"
            } else {
                "lab.admin.revoked"
            },
            id,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(ok())
}
