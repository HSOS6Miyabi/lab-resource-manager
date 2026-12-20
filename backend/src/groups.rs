use crate::{admin::department_input, core::*, management};
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use serde_json::{json, Value};

pub async fn ldap_status(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
) -> R {
    administrator(&s, &h).await?;
    let status: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
           'state', CASE
             WHEN g.posix_gid IS NULL AND j.group_id IS NULL THEN 'not_requested'
             WHEN NOT $2::boolean THEN 'disabled'
             WHEN j.group_id IS NULL OR j.status='pending'
               OR (j.expires_recheck_on <= (now() AT TIME ZONE 'UTC')::date) THEN 'pending'
             WHEN j.status='failed' THEN 'failed'
             WHEN j.status='applied' AND j.applied_revision=j.revision
               AND j.applied_gid IS NOT DISTINCT FROM g.posix_gid
               THEN CASE WHEN g.posix_gid IS NULL THEN 'retired' ELSE 'applied' END
             ELSE 'pending' END,
           'applied_at',j.applied_at)
         FROM resource_groups g LEFT JOIN directory_group_jobs j ON j.group_id=g.id
         WHERE g.id=$1",
    )
    .bind(id)
    .bind(crate::group_directory::enabled())
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(Error::missing)?;
    Ok(Json(status))
}

// Group scope, membership, host eligibility and GID reservations change in
// short, infrequent administration transactions. Serialize graph mutations
// before acquiring row locks so cross-direction revocation is atomic.
pub async fn graph_lock(tx: &mut Tx<'_>) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(6810379)")
        .execute(&mut **tx)
        .await?;
    Ok(())
}
// The established single-key graph lock still excludes imports, identity/cursor
// edits, moves and shared-group/resource writers. A full-width department row
// serializes only the proven department-local operations with each other.
// Lock mode does not block ordinary foreign-key KEY SHARE on departments.
pub async fn department_graph_lock(tx: &mut Tx<'_>, department: i64) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared(6810379)")
        .execute(&mut **tx)
        .await?;
    sqlx::query_scalar::<_, i64>("SELECT id FROM departments WHERE id=$1 FOR NO KEY UPDATE")
        .bind(department)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(Error::forbidden)?;
    Ok(())
}
fn departments(
    scope: ManagementScope,
    v: &Value,
    existing: &[i64],
    creating: bool,
) -> Result<Vec<i64>, Error> {
    if v.get("department_ids").is_some() && v.get("department_id").is_some() {
        return Err(Error::bad("请只提交一组部门"));
    }
    let requested = if v.get("department_ids").is_some() {
        Some(ids(v, "department_ids")?)
    } else if v.get("department_id").is_some() {
        Some(department_input(v)?.into_iter().collect())
    } else {
        None
    };
    if let Some(d) = scope.department() {
        if !creating && existing != [d] || requested.is_some_and(|x| x != [d]) {
            return Err(Error::forbidden());
        }
        return Ok(vec![d]);
    }
    match requested {
        Some(x) if !x.is_empty() => Ok(x),
        None if !creating => Ok(existing.to_vec()),
        _ => Err(Error::bad("权限组至少应选择一个所属部门")),
    }
}
async fn current_departments(tx: &mut Tx<'_>, id: i64) -> Result<Vec<i64>, Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT department_id FROM group_departments WHERE group_id=$1 ORDER BY department_id",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await?)
}
async fn posix_gid(
    tx: &mut Tx<'_>,
    scope: ManagementScope,
    id: i64,
    value: Option<&Value>,
) -> Result<(), Error> {
    let Some(value) = value else { return Ok(()) };
    if scope.department().is_some() {
        return Err(Error::forbidden());
    }
    let gid = match value {
        Value::Null => None,
        v => Some(
            v.as_i64()
                .filter(|n| (1000..=4294967294).contains(n) && *n != 65534)
                .ok_or_else(|| {
                    Error::bad("POSIX GID 必须是 1000 至 4294967294 的整数，且不能为 65534")
                })?,
        ),
    };
    let old: Option<i64> = sqlx::query_scalar("SELECT posix_gid FROM resource_groups WHERE id=$1")
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
    if gid == old {
        return Ok(());
    }
    if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM directory_group_imports WHERE group_id=$1)").bind(id).fetch_one(&mut **tx).await? {
        return Err(Error::conflict("请在 LDAP 属性中修改目录组编号"));
    }
    if gid.is_some() && current_departments(tx, id).await?.is_empty() {
        return Err(Error::bad("设置 POSIX GID 前须指定权限组所属部门"));
    }
    let label = format!("lab-g-{id}");
    // The directory group registry is shared with migrated groups and the
    // portal's private primary groups. Reserve GIDs in that existing registry.
    if let Some(old) = old {
        sqlx::query("UPDATE resource_groups SET posix_gid=NULL WHERE id=$1")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("DELETE FROM directory_groups WHERE gid_number=$1 AND provenance='resource_group' AND name=$2")
            .bind(old).bind(&label).execute(&mut **tx).await?;
    }
    if let Some(gid) = gid {
        let inserted: Option<i64> = sqlx::query_scalar(
            "INSERT INTO directory_groups(gid_number,name,provenance)
            SELECT $1,$2,'resource_group' WHERE NOT EXISTS(SELECT 1 FROM users WHERE gid_number=$1)
            ON CONFLICT DO NOTHING RETURNING gid_number",
        )
        .bind(gid)
        .bind(&label)
        .fetch_optional(&mut **tx)
        .await?;
        if inserted.is_none() {
            return Err(Error::conflict(
                "该 POSIX GID 或组名已被现有目录组、主组或权限组占用",
            ));
        }
        sqlx::query("UPDATE resource_groups SET posix_gid=$2 WHERE id=$1")
            .bind(id)
            .bind(gid)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
async fn persist_scope(tx: &mut Tx<'_>, id: i64, wanted: &[i64]) -> Result<(), Error> {
    sqlx::query(
        "DELETE FROM group_departments WHERE group_id=$1 AND NOT department_id=ANY($2::bigint[])",
    )
    .bind(id)
    .bind(wanted)
    .execute(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO group_departments(group_id,department_id) SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING")
        .bind(id).bind(wanted).execute(&mut **tx).await?;
    sqlx::query("UPDATE resource_groups SET department_id=$2 WHERE id=$1")
        .bind(id)
        .bind(if wanted.len() == 1 {
            wanted.first().copied()
        } else {
            None
        })
        .execute(&mut **tx)
        .await?;
    // A later re-add of a department must not resurrect old authorization.
    sqlx::query("DELETE FROM group_members m USING users u WHERE u.id=m.user_id AND m.group_id=$1
        AND (u.role='admin' OR u.state='deleted' OR NOT COALESCE(u.department_id=ANY($2::bigint[]),false))")
        .bind(id).bind(wanted).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM group_grants gg WHERE gg.group_id=$1 AND NOT resource_available_to_group(gg.resource_id,gg.group_id)")
        .bind(id).execute(&mut **tx).await?;
    Ok(())
}
async fn replace_group(tx: &mut Tx<'_>, scope:ManagementScope, id: i64, dep: &[i64], v: &Value) -> Result<(), Error> {
    if v.get("user_ids").is_some() {
        let users = ids(v, "user_ids")?;
        let allowed:Vec<i64> = sqlx::query_scalar("SELECT u.id FROM users u WHERE u.id=ANY($1::bigint[])
            AND u.role<>'admin' AND u.state<>'deleted' AND ($4::bigint IS NULL OR (u.lab_id=$4 AND u.role='member'))
            AND (u.department_id=ANY($2::bigint[]) OR ($4::bigint IS NULL AND u.department_id IS NULL
             AND EXISTS(SELECT 1 FROM group_members m WHERE m.group_id=$3 AND m.user_id=u.id))) FOR SHARE")
            .bind(&users).bind(dep).bind(id).bind(scope.lab()).fetch_all(&mut **tx).await?;
        if allowed.len() != users.len() {
            return Err(Error::forbidden());
        }
        sqlx::query("DELETE FROM group_members m USING users u WHERE m.group_id=$1 AND m.user_id=u.id
            AND NOT (m.user_id=ANY($4::bigint[]))
            AND ($2::bigint IS NULL OR (u.lab_id=$2 AND u.department_id=$3 AND u.role='member'))")
            .bind(id).bind(scope.lab()).bind(scope.department()).bind(&users)
            .execute(&mut **tx)
            .await?;
        sqlx::query("INSERT INTO group_members(group_id,user_id) SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING")
            .bind(id)
            .bind(users)
            .execute(&mut **tx)
            .await?;
    }
    if v.get("resource_ids").is_some() {
        let resources = ids(v, "resource_ids")?;
        let allowed:Vec<i64> = sqlx::query_scalar("SELECT r.id FROM resources r WHERE r.id=ANY($1::bigint[])
            AND resource_available_to_group(r.id,$2)
            AND (cardinality($3::bigint[])>0 OR EXISTS(SELECT 1 FROM group_grants gg WHERE gg.group_id=$2 AND gg.resource_id=r.id)) FOR SHARE")
            .bind(&resources).bind(id).bind(dep).fetch_all(&mut **tx).await?;
        if allowed.len() != resources.len() {
            return Err(Error::forbidden());
        }
        sqlx::query("DELETE FROM group_grants WHERE group_id=$1")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "INSERT INTO group_grants(group_id,resource_id) SELECT $1,unnest($2::bigint[])",
        )
        .bind(id)
        .bind(resources)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}
pub async fn create(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    let dep = departments(scope, &v, &[], true)?;
    let mut tx = s.pool.begin().await?;
    graph_lock(&mut tx).await?;
    management::check_actor(&mut tx, scope).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO resource_groups(name,description) VALUES($1,$2) RETURNING id",
    )
    .bind(txt(&v, "name", 160)?)
    .bind(v["description"].as_str().unwrap_or(""))
    .fetch_one(&mut *tx)
    .await?;
    persist_scope(&mut tx, id, &dep).await?;
    posix_gid(&mut tx, scope, id, v.get("posix_gid")).await?;
    replace_group(&mut tx, scope, id, &dep, &v).await?;
    audit(&mut tx, Some(scope.actor()), "group.created", id).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}
pub async fn patch(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    graph_lock(&mut tx).await?;
    management::check_actor(&mut tx, scope).await?;
    management::target(&mut tx, scope, "resource_groups", id).await?;
    let original = current_departments(&mut tx, id).await?;
    let dep = departments(scope, &v, &original, false)?;
    if original != dep {
        persist_scope(&mut tx, id, &dep).await?;
    }
    sqlx::query("UPDATE resource_groups SET name=COALESCE($1,name),description=COALESCE($2,description) WHERE id=$3")
        .bind(v.get("name").map(|_|txt(&v,"name",160)).transpose()?).bind(v["description"].as_str()).bind(id)
        .execute(&mut *tx).await?;
    posix_gid(&mut tx, scope, id, v.get("posix_gid")).await?;
    replace_group(&mut tx, scope, id, &dep, &v).await?;
    audit(&mut tx, Some(scope.actor()), "group.updated", id).await?;
    if v.get("directory").is_some() && scope.department().is_some() {
        return Err(Error::forbidden());
    }
    if v.get("directory").is_some() || v.get("name").is_some() || v.get("description").is_some() {
        crate::directory_editor::edit_group(&mut tx,id,scope.actor(),v.get("directory")).await?;
    }
    tx.commit().await?;
    Ok(ok())
}
pub async fn delete(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let scope = management_scope(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    graph_lock(&mut tx).await?;
    management::check_actor(&mut tx, scope).await?;
    management::target(&mut tx, scope, "resource_groups", id).await?;
    let gid: Option<i64> =
        sqlx::query_scalar("DELETE FROM resource_groups WHERE id=$1 RETURNING posix_gid")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if let Some(gid) = gid {
        sqlx::query("DELETE FROM directory_groups WHERE gid_number=$1 AND provenance='resource_group' AND name=$2")
            .bind(gid).bind(format!("lab-g-{id}")).execute(&mut *tx).await?;
    }
    audit(&mut tx, Some(scope.actor()), "group.deleted", id).await?;
    tx.commit().await?;
    Ok(ok())
}
