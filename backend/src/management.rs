// Department management policy. Never derive a caller's role or scope from JSON or OIDC claims.
use crate::{admin::department_input, core::*};
use serde_json::Value;
pub async fn check_actor(tx: &mut Tx<'_>, scope: ManagementScope) -> Result<(), Error> {
    if let ManagementScope::Lab{actor,department,lab}=scope {
        return crate::lab_admin::lock_actor(tx,actor,department,lab).await;
    }
    let expected = if scope.department().is_some() {
        "department_admin"
    } else {
        "admin"
    };
    let a:Option<i64>=sqlx::query_scalar("SELECT id FROM users WHERE id=$1 AND role=$2 AND lab_membership(role,department_id) IS NOT DISTINCT FROM $3 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=users.id AND pp.password_change_required) FOR SHARE").bind(scope.actor()).bind(expected).bind(scope.department()).fetch_optional(&mut **tx).await?;
    if a.is_none() {
        return Err(Error::forbidden());
    }
    Ok(())
}
pub async fn target(
    tx: &mut Tx<'_>,
    scope: ManagementScope,
    table: &'static str,
    id: i64,
) -> Result<Option<i64>, Error> {
    if let ManagementScope::Lab{actor,department,lab}=scope {
        if table=="applications" {
            crate::lab_admin::lock_application(tx,actor,department,lab,id).await?;
            return Ok(Some(department));
        }
        if table=="users" {
            crate::lab_admin::lock_member(tx,department,lab,id).await?;
            return Ok(Some(department));
        }
    }
    if ![
        "users",
        "applications",
        "resource_groups",
        "resources",
        "labs",
    ]
    .contains(&table)
    {
        return Err(Error::internal());
    }
    if table == "resources" {
        let row:Option<i64>=sqlx::query_scalar("SELECT id FROM resources WHERE id=$1 AND ($2::bigint IS NULL OR resource_in_department(id,$2)) FOR UPDATE").bind(id).bind(scope.department()).fetch_optional(&mut **tx).await?;
        if row.is_none() {
            return Err(Error::missing());
        }
        if scope.department().is_some() {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM resource_departments WHERE resource_id=$1",
            )
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
            if n != 1 {
                return Err(Error::forbidden());
            }
        }
        return Ok(scope.department());
    }
    let column = if table == "users" {
        "lab_membership(role,department_id)"
    } else {
        "department_id"
    };
    let sql=format!("SELECT {column} FROM {table} WHERE id=$1 AND ($2::bigint IS NULL OR {column}=$2) FOR UPDATE");
    let dep = sqlx::query_scalar(&sql)
        .bind(id)
        .bind(scope.department())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(Error::missing)?;
    Ok(dep)
}
pub fn new_dep(scope: ManagementScope, v: &Value) -> Result<Option<i64>, Error> {
    match scope.department() {
        Some(d) => {
            if v.get("department_id").is_some() {
                return Err(Error::forbidden());
            }
            Ok(Some(d))
        }
        None => department_input(v),
    }
}
pub async fn refs(
    tx: &mut Tx<'_>,
    dep: Option<i64>,
    v: &Value,
    fields: &[(&str, &str)],
) -> Result<(), Error> {
    for (key, table) in fields {
        if !["users", "resource_groups", "resources", "labs"].contains(table) {
            return Err(Error::internal());
        }
        let ids = ids(v, key)?;
        if ids.is_empty() {
            continue;
        }
        if *table == "resources" {
            let locked: Vec<i64> =
                sqlx::query_scalar("SELECT id FROM resources WHERE id=ANY($1::bigint[]) FOR SHARE")
                    .bind(&ids)
                    .fetch_all(&mut **tx)
                    .await?;
            if locked.len() != ids.len() {
                return Err(Error::forbidden());
            }
            let rows:Vec<i64>=sqlx::query_scalar("SELECT id FROM resources WHERE id=ANY($1::bigint[]) AND resource_in_department(id,$2) FOR SHARE").bind(&ids).bind(dep).fetch_all(&mut **tx).await?;
            if rows.len() != ids.len() {
                return Err(Error::forbidden());
            }
            continue;
        }
        let column = if *table == "users" {
            "lab_membership(role,department_id)"
        } else {
            "department_id"
        };
        let sql=format!("SELECT id FROM {table} WHERE id=ANY($1::bigint[]) AND {column} IS NOT DISTINCT FROM $2 FOR SHARE");
        if sqlx::query_scalar::<_, i64>(&sql)
            .bind(&ids)
            .bind(dep)
            .fetch_all(&mut **tx)
            .await?
            .len()
            != ids.len()
        {
            return Err(Error::forbidden());
        }
    }
    Ok(())
}

pub async fn resource_departments(
    tx: &mut Tx<'_>,
    scope: ManagementScope,
    v: &Value,
    id: i64,
    on_create: bool,
) -> Result<(), Error> {
    let supplied = v.get("department_ids").is_some() || v.get("department_id").is_some();
    if !on_create && !supplied {
        return Ok(());
    }
    if v.get("department_ids").is_some() && v.get("department_id").is_some() {
        return Err(Error::bad("请只提交一组部门"));
    }
    let req = if v.get("department_ids").is_some() {
        ids(v, "department_ids")?
    } else {
        department_input(v)?.into_iter().collect()
    };
    let deps = match scope.department() {
        Some(d) => {
            if !on_create || supplied && req != vec![d] {
                return Err(Error::forbidden());
            }
            vec![d]
        }
        None => req,
    };
    sqlx::query("DELETE FROM resource_departments WHERE resource_id=$1 AND NOT(department_id=ANY($2::bigint[]))").bind(id).bind(&deps).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO resource_departments(resource_id,department_id) SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING").bind(id).bind(deps).execute(&mut **tx).await?;
    // Removal revokes disallowed edges now; re-adding a department cannot resurrect old grants.
    sqlx::query("DELETE FROM user_grants ug WHERE ug.resource_id=$1 AND NOT resource_in_department(ug.resource_id,ug.origin_department_id)").bind(id).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM group_grants gg WHERE gg.resource_id=$1 AND NOT resource_available_to_group(gg.resource_id,gg.group_id)").bind(id).execute(&mut **tx).await?;
    Ok(())
}
