use crate::{
    accounts::{check_shell, expiration},
    core::*,
    directory_editor as editor,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use chrono::NaiveDate;
use serde_json::{json, Value};
pub async fn defaults(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let scope = management_scope(&s, &h).await?;
    let (n,k) = crate::lab_admin::decision_seed(&s,scope,id,true).await?;
    Ok(Json(if k == "new" {
        let mut base = suggest_name(&n);
        if base.is_empty() {
            base = "member".into()
        };
        let candidate:String=sqlx::query_scalar("WITH RECURSIVE candidates(n,name) AS (SELECT 1::bigint,$1::text UNION ALL SELECT c.n+1,left($1::text,64-length((c.n+1)::text))||(c.n+1)::text FROM candidates c WHERE EXISTS(SELECT 1 FROM users u WHERE lower(u.username)=c.name)) SELECT c.name FROM candidates c WHERE NOT EXISTS(SELECT 1 FROM users u WHERE lower(u.username)=c.name) LIMIT 1").bind(base).fetch_one(&s.pool).await?;
        json!({"username":candidate,"password":suggest_password()})
    } else {
        json!({"kind":"renewal"})
    }))
}
async fn replace_user_grants(
    tx: &mut Tx<'_>, scope: ManagementScope, force_clear: bool, user: i64, v: &Value,
) -> Result<(), Error> {
    let (dep,role): (Option<i64>,String) = sqlx::query_as(
        "SELECT lab_membership(role,department_id),role FROM users WHERE id=$1 FOR UPDATE",
    ).bind(user).fetch_one(&mut **tx).await?;
    if dep.is_none() && role != "member" && !ids(v, "resource_ids")?.is_empty() {
        return Err(Error::forbidden());
    }
    crate::management::refs(tx,dep,v,&[("resource_ids","resources")]).await?;
    if v.get("group_ids").is_some() {
        let groups = ids(v, "group_ids")?;
        if !groups.is_empty() {
            let checked:Vec<i64> = sqlx::query_scalar("SELECT g.id FROM resource_groups g
                WHERE g.id=ANY($1::bigint[])
                AND (($2::bigint IS NOT NULL AND EXISTS(SELECT 1 FROM group_departments dg WHERE dg.group_id=g.id AND dg.department_id=$2))
                    OR ($2::bigint IS NULL AND NOT EXISTS(SELECT 1 FROM group_departments dg WHERE dg.group_id=g.id)
                        AND EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=g.id AND gm.user_id=$3)))
                AND ($4::bigint IS NULL OR g.department_id=$4)
                FOR SHARE")
                .bind(&groups).bind(dep).bind(user).bind(scope.department()).fetch_all(&mut **tx).await?;
            if checked.len()!=groups.len() || role=="admin" {return Err(Error::forbidden());}
        }
        // A department admin rewriting a user's own group assignments cannot
        // remove memberships in shared groups managed solely by global admins.
        sqlx::query("DELETE FROM group_members m USING resource_groups g WHERE m.group_id=g.id AND m.user_id=$1
            AND ($2::bool OR $3::bigint IS NULL OR g.department_id=$3)")
            .bind(user).bind(force_clear).bind(scope.department()).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO group_members(user_id,group_id) SELECT $1,unnest($2::bigint[])")
            .bind(user).bind(groups).execute(&mut **tx).await?;
    }
    if v.get("resource_ids").is_some() {
        let res = ids(v, "resource_ids")?;
        sqlx::query("DELETE FROM user_grants WHERE user_id=$1").bind(user).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO user_grants(user_id,resource_id) SELECT $1,unnest($2::bigint[])")
            .bind(user).bind(res).execute(&mut **tx).await?;
    }
    Ok(())
}
async fn new_member(tx: &mut Tx<'_>, v: &Value, n: &str, pw: String, directory: Option<&Value>, department_uid: bool) -> Result<i64, Error> {
    if !valid_username(n) {
        return Err(Error::bad(
            "用户名应由小写拉丁字母、数字、点、下划线或连字符组成",
        ));
    }
    let e = txt(v, "email", 254)?;
    if !email(e) {
        return Err(Error::bad("邮箱格式无效"));
    }
    let real = txt(v, "real_name", 200)?;
    if !v["student_level"].is_null()
        && !v["student_level"].as_str().is_some_and(|level| crate::accounts::LEVELS.contains(&level))
    {
        return Err(Error::bad("学生类别无效"));
    }
    let ext = if v["expires_on"].is_null() {
        None
    } else {
        Some(expiration(v)?)
    };
    let attrs=directory.map(|d| &d["changes"]).unwrap_or(&Value::Null);
    let uid = match editor::number(attrs,"uidNumber")? {
        Some(n) if (10000..=2_000_000_000).contains(&n) && n!=65534 => n,
        Some(_) => return Err(Error::bad("UID 必须在 10000 到 2000000000 之间，且不能为 65534")),
        None if department_uid => crate::posix_ids::allocate_department_uid(tx).await?,
        None => crate::posix_ids::allocate(tx, "uid").await?,
    };
    let gid = if directory.is_some() {
        let gid=editor::number(attrs,"gidNumber")?;
        sqlx::query_scalar::<_,i64>("SELECT gid_number FROM directory_groups WHERE provenance='imported' AND CASE WHEN $1::bigint IS NULL THEN name='users' ELSE gid_number=$1 END FOR SHARE")
            .bind(gid).fetch_optional(&mut **tx).await?.ok_or_else(||Error::bad("请选择已有的 LDAP 主组"))?
    } else {
        let gid = crate::posix_ids::allocate(tx, "gid").await?;
        sqlx::query("INSERT INTO directory_groups(gid_number,name,provenance) VALUES($1,$2,'portal')")
            .bind(gid).bind(format!("lab-u-{gid}")).execute(&mut **tx).await?;
        gid
    };
    let global: Option<String> =
        sqlx::query_scalar("SELECT linux_home_template FROM settings WHERE id=1")
            .fetch_one(&mut **tx)
            .await?;
    let home = crate::homes::effective(None, global.as_deref(), None, n)
        .ok_or_else(Error::internal)?
        .0;
    let (sn, ey) = crate::accounts::student_meta(v)?;
    Ok(sqlx::query_scalar("INSERT INTO users(username,password_hash,email,real_name,lab_id,student_level,expires_on,uid_number,gid_number,home_directory,student_number,enrollment_year) VALUES($1,$2,lower($3),$4,$5,$6,$7,$8,$12,$9,$10,$11) RETURNING id").bind(n).bind(pw).bind(e).bind(real).bind(v["lab_id"].as_i64()).bind(v["student_level"].as_str()).bind(ext).bind(uid).bind(home).bind(sn).bind(ey).bind(gid).fetch_one(&mut **tx).await?)
}
pub async fn approve(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    approve_scoped(s, scope, id, v).await
}
pub(crate) async fn approve_scoped(s:App, scope:ManagementScope, id:i64, v:Value) -> R {
    let who = scope.actor();
    let (_,kind) = crate::lab_admin::decision_seed(&s,scope,id,false).await?;
    if v.get("department_id").is_some() || v.get("role").is_some() {
        return Err(Error::forbidden());
    }
    let pw = if kind == "new" {
        let p = secret(&v, "password")?;
        check_pass(p)?;
        Some(hash(&s, p.into()).await?)
    } else {
        None
    };
    // The request cannot choose its department, role or UID. The graph and
    // identity writers keep exclusive ordering; the locked row and scope
    // checks below are still authoritative for this approval.
    let department_lane = match scope {
        ManagementScope::Department { department, .. } if kind == "new" && editor::enabled() => Some(department),
        _ => None,
    };
    let mut tx = s.pool.begin().await?;
    if let Some(department) = department_lane {
        crate::groups::department_graph_lock(&mut tx, department).await?;
    } else {
        crate::groups::graph_lock(&mut tx).await?;
    }
    crate::management::check_actor(&mut tx, scope).await?;
    let owned = crate::management::target(&mut tx, scope, "applications", id).await?;
    let initial_hash = pw.clone();
    let (k, owner, form, status): (String, Option<i64>, Value, String) = sqlx::query_as(
        "SELECT kind,owner_id,snapshot,status FROM applications WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if status != "pending" {
        return Err(Error::conflict("这条申请已审批"));
    }
    if department_lane.is_some() && (k != "new" || owner.is_some() || owned != department_lane) {
        return Err(Error::conflict("申请已变化，请重新加载"));
    }
    // The submitted snapshot stays immutable. A present override, including
    // JSON null, is an explicit approval decision, not client-side authority.
    let explicit_term = v.get("expires_on").is_some();
    let until = crate::accounts::requested_term(if explicit_term { &v } else { &form })?;
    let policy=form["email_policy"].as_str().unwrap_or("self").to_owned();
    let mut corrected=form.clone();
    corrected["expires_on"]=json!(until);
    if let Some(profile)=v.get("profile") {
        let fields=profile.as_object().ok_or_else(||Error::bad("申请资料无效"))?;
        for (key,value) in fields {
            if !matches!(key.as_str(),"real_name"|"email"|"student_level"|"student_number"|"enrollment_year"|"lab_id"|"reason") {
                return Err(Error::bad("申请资料包含未知字段"));
            }
            corrected[key.as_str()]=value.clone();
        }
        if scope.lab().is_some() && corrected["lab_id"].as_i64()!=scope.lab() {return Err(Error::forbidden());}
        corrected=crate::accounts::snapshot(&mut tx,&corrected,owned).await?;
    }
    let changed_address=corrected["email"]!=form["email"];
    let form=corrected;
    let automatic = k == "new" && editor::enabled();
    let defaults = json!({"changes":{}});
    if automatic {
        sqlx::query("SELECT pg_advisory_xact_lock(73452029)").execute(&mut *tx).await?;
    }
    let uid = if k == "new" {
        let mut approved = form.clone();
        approved["expires_on"] = json!(until);
        let new_id = new_member(&mut tx, &approved, txt(&v, "username", 64)?, pw.unwrap(), automatic.then_some(&defaults), department_lane.is_some()).await?;
        sqlx::query("UPDATE users SET department_id=$1,email_verified=$3,require_verified_email=$4 WHERE id=$2")
            .bind(owned)
            .bind(new_id)
            .bind(policy=="approval" || (policy=="before" && !changed_address))
            .bind(policy=="required" || (policy=="before" && changed_address))
            .execute(&mut *tx)
            .await?;
        new_id
    } else {
        let uid = owner.ok_or_else(Error::internal)?;
        // Lab scope rechecked and locked the ordinary owner in lock_application.
        if scope.lab().is_none() {
            let actual = crate::management::target(&mut tx, scope, "users", uid).await?;
            if actual != owned {
                return Err(Error::conflict("账号部门已变，需重新提交续期申请"));
            }
        }
        let old: (Option<NaiveDate>, String) =
            sqlx::query_as("SELECT expires_on,state FROM users WHERE id=$1 FOR UPDATE")
                .bind(uid)
                .fetch_one(&mut *tx)
                .await?;
        if old.1 != "active" || old.0.zip(until).is_some_and(|(o, u)| o >= u) {
            return Err(Error::conflict(
                "续期日须晚于原到期日，且账号未被管理员停用",
            ));
        }
        if changed_address {
            sqlx::query("UPDATE users SET email=lower($2),email_verified=false WHERE id=$1 AND lower(email) IS DISTINCT FROM lower($2)")
                .bind(uid).bind(form["email"].as_str()).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM sessions WHERE user_id=$1").bind(uid).execute(&mut *tx).await?;
        }
        let (sn, ey) = crate::accounts::student_meta(&form)?;
        sqlx::query("UPDATE users SET real_name=$1,lab_id=$2,student_level=$3,expires_on=$4,student_number=$6,enrollment_year=$7 WHERE id=$5").bind(form["real_name"].as_str()).bind(form["lab_id"].as_i64()).bind(form["student_level"].as_str()).bind(until).bind(uid).bind(sn).bind(ey).execute(&mut *tx).await?;
        uid
    };
    replace_user_grants(&mut tx, scope, false, uid, &v).await?;
    sqlx::query("UPDATE applications SET owner_id=$1,status='approved',decided_at=now(),decided_by=$2,decision_term=$4,approved_profile=$5 WHERE id=$3").bind(uid).bind(who).bind(id).bind(json!({"expires_on":until})).bind(&form).execute(&mut *tx).await?;
    audit(&mut tx, Some(who), "application.approved", id).await?;
    if automatic {
        editor::create(&mut tx, uid, &defaults, secret(&v, "password")?).await?;
    } else if k != "new" && editor::enabled() {
        let req=editor::lock_user(&mut tx,uid).await?;
        editor::sync_profile(&mut tx,uid,req,&json!({"real_name":true,"student_number":true,"student_level":true,"enrollment_year":true,"expires_on":true})).await?;
    }
    tx.commit().await?;
    let directory_status = if automatic {
        "provisioned"
    } else if kind == "new" {
        crate::directory::provision_if_configured(
            &s,
            uid,
            secret(&v, "password")?,
            initial_hash.as_deref(),
        )
        .await
    } else {
        "unchanged"
    };
    let delivery = if kind == "new" {
        crate::extensions::initial_mail(&s, id, uid, secret(&v, "password")?).await
    } else {
        crate::extensions::notify(&s, id, true).await;
        "not_applicable"
    };
    Ok(Json(
        json!({"ok":true,"id":id,"user_id":uid,"status":"approved","mail_status":delivery,"directory_status":directory_status}),
    ))
}
pub async fn reject(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    reject_scoped(s, scope, id, v).await
}
pub(crate) async fn reject_scoped(s:App, scope:ManagementScope, id:i64, v:Value) -> R {
    let who = scope.actor();
    let reason = txt(&v, "reason", 3000)?;
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, scope).await?;
    crate::management::target(&mut tx, scope, "applications", id).await?;
    let n=sqlx::query("UPDATE applications SET status='rejected',decision_reason=$1,decided_at=now(),decided_by=$2 WHERE id=$3 AND status='pending'").bind(reason).bind(who).bind(id).execute(&mut *tx).await?.rows_affected();
    if n != 1 {
        return Err(Error::conflict("申请不存在或已审批"));
    }
    audit(&mut tx, Some(who), "application.rejected", id).await?;
    tx.commit().await?;
    crate::extensions::notify(&s, id, true).await;
    Ok(ok())
}
pub async fn create_user(State(s): State<App>, h: HeaderMap, Json(mut v): J) -> R {
    if !v.is_object() {return Err(Error::bad("账号信息格式无效"));}
    let scope = management_scope(&s, &h).await?;
    if let Some(only_lab)=scope.lab() {
        if v.get("lab_id").is_some_and(|value|!value.is_null() && value.as_i64()!=Some(only_lab)) {return Err(Error::forbidden());}
        v["lab_id"]=json!(only_lab);
    }
    let who = scope.actor();
    let p = zeroize::Zeroizing::new(secret(&v, "password")?.to_owned());
    check_pass(&p)?;
    let directory=v.get("directory");
    if scope.department().is_some() && (directory.is_some() || v.get("shell").is_some() || v.get("ssh_public_keys").is_some()) {return Err(Error::forbidden())}
    if directory.is_some() && !editor::enabled(){return Err(Error::bad("尚未启用 LDAP 用户创建"))}
    let shell_value=json!({"shell":directory.map(|d|&d["changes"]["loginShell"]).unwrap_or(&v["shell"])});
    let shell=check_shell(&s,&shell_value).await?;
    let pw = hash(&s, p.as_str().to_owned()).await?;
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    if scope.department().is_some() && v.get("email_verified").is_some() {return Err(Error::forbidden());}
    let role = v["role"].as_str().unwrap_or("member");
    let state = v["state"].as_str().unwrap_or("active");
    if !["admin", "department_admin", "lab_admin", "member"].contains(&role)
        || !["active", "disabled"].contains(&state)
    {
        return Err(Error::bad("角色或账号状态无效"));
    }
    let department = crate::management::new_dep(scope, &v)?;
    if role == "admin" && department.is_some() {
        return Err(Error::bad("全局管理员不属于部门"));
    }
    let lab = match v.get("lab_id") {
        Some(Value::Null) | None => None,
        Some(x) => Some(
            x.as_i64()
                .filter(|x| *x > 0)
                .ok_or_else(|| Error::bad("课题组编号无效"))?,
        ),
    };
    if let Some(l) = lab {
        let department = department.ok_or_else(|| Error::bad("请先选择用户所属部门"))?;
        let good:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM labs WHERE id=$1 AND active AND department_id IS NOT DISTINCT FROM $2)").bind(l).bind(department).fetch_one(&mut *tx).await?;
        if !good {
            return Err(Error::bad("课题组与所属部门不一致"));
        }
    }
    if scope.department().is_some() && role != "member" {
        return Err(Error::forbidden());
    }
    if role == "lab_admin" && (lab.is_none() || state != "active") {
        return Err(Error::bad("请为课题组管理员选择启用的账号和所属课题组"));
    }
    let defaults = json!({"changes":{"sshPublicKey":v.get("ssh_public_keys").cloned().unwrap_or_else(||json!([]))}});
    let directory = directory.or_else(|| editor::enabled().then_some(&defaults));
    if directory.is_some(){
        if state!="active" {return Err(Error::bad("新建 LDAP 账号时请选择已启用"))}
        sqlx::query("SELECT pg_advisory_xact_lock(73452029)").execute(&mut *tx).await?;
    }
    let id = new_member(&mut tx, &v, txt(&v, "username", 64)?, pw.clone(),directory,false).await?;
    sqlx::query("UPDATE users SET role=$1,state=$2,department_id=$4,shell=$5,email_verified=$6 WHERE id=$3")
        .bind(role)
        .bind(state)
        .bind(id)
        .bind(department)
        .bind(shell)
        .bind(v["email_verified"].as_bool().unwrap_or(false))
        .execute(&mut *tx)
        .await?;
    replace_user_grants(&mut tx, scope, false, id, &v).await?;
    audit(&mut tx, Some(who), "user.created", id).await?;
    if role == "lab_admin" {
        audit(&mut tx, Some(who), "lab.admin.assigned", id).await?;
    }
    if let Some(d)=directory {editor::create(&mut tx,id,d,&p).await?;}
    else if let Some(keys)=v.get("ssh_public_keys"){editor::local_keys(&mut tx,id,keys).await?;}
    tx.commit().await?;
    if directory.is_none(){crate::directory::provision_if_configured(&s, id, &p, Some(&pw)).await;}
    Ok(Json(user_json(&s, id).await?))
}
#[cfg(feature = "services")]
pub async fn user_avatar(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> Result<axum::response::Response, Error> {
    if actor(&s, &h).await?.0 != id {
        let _ = user_detail(State(s.clone()), h, Path(id)).await?;
    }
    Ok(lab_services::api::authorized_avatar(&s.svc, id).await)
}

#[cfg(feature = "services")]
async fn lock_avatar_target(tx: &mut Tx<'_>, scope: ManagementScope, target: i64) -> Result<(), Error> {
    crate::groups::graph_lock(tx).await?;
    crate::management::check_actor(tx, scope).await?;
    crate::management::target(tx, scope, "users", target).await?;
    let (role, state): (String, String) = sqlx::query_as(
        "SELECT role,state FROM users WHERE id=$1 FOR UPDATE",
    ).bind(target).fetch_one(&mut **tx).await?;
    if state == "deleted" { return Err(Error::missing()); }
    if scope.department().is_some() && role != "member" { return Err(Error::forbidden()); }
    Ok(())
}

#[cfg(feature = "services")]
pub async fn user_avatar_put(
    State(s): State<App>, Path(target): Path<i64>, req: axum::extract::Request,
) -> Result<Response, Error> {
    let scope = management_scope(&s, req.headers()).await?;
    // Deny unauthorized scopes before aggregating/decoding the uploaded image.
    // Recheck under the same transaction as the storage replacement after the upload.
    let mut tx = s.pool.begin().await?;
    lock_avatar_target(&mut tx, scope, target).await?;
    tx.rollback().await?;
    let (parts, body) = req.into_parts();
    Ok(lab_services::api::authorized_avatar_put(&s.svc, target, parts.headers, body,
        move |tx| -> lab_services::api::AvatarAuthorizationFuture<'_> {
            Box::pin(async move {
                lock_avatar_target(tx, scope, target).await.map_err(Error::into_response)?;
                audit(tx, Some(scope.actor()), "user.avatar_updated", target)
                    .await.map_err(Error::into_response)?;
                Ok(())
            })
        }).await)
}

pub async fn user_detail(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let scope = management_scope(&s, &h).await?;
    let j:Value=sqlx::query_scalar("SELECT to_jsonb(p)||jsonb_build_object('group_ids',ARRAY(SELECT m.group_id FROM group_members m JOIN resource_groups g ON g.id=m.group_id WHERE m.user_id=p.id AND ($2::bigint IS NULL OR g.department_id=$2)),'resource_ids',ARRAY(SELECT resource_id FROM user_grants WHERE user_id=p.id)) FROM public_users p WHERE p.id=$1 AND ($2::bigint IS NULL OR p.department_id=$2) AND ($3::bigint IS NULL OR (p.lab_id=$3 AND p.role='member' AND p.state<>'deleted' AND EXISTS(SELECT 1 FROM users admin JOIN labs l ON l.id=admin.lab_id AND l.department_id=admin.department_id AND l.active WHERE admin.id=$4 AND admin.role='lab_admin' AND admin.lab_id=$3 AND admin.department_id=$2 AND admin.state='active' AND (admin.expires_on IS NULL OR admin.expires_on>=(now() AT TIME ZONE 'UTC')::date))))").bind(id).bind(scope.department()).bind(scope.lab()).bind(scope.actor()).fetch_one(&s.pool).await?;
    Ok(Json(j))
}
pub async fn patch_user(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    let who = scope.actor();
    if scope.department().is_some() && (v.get("department_id").is_some() || v.get("role").is_some())
    {
        return Err(Error::forbidden());
    }
    if let Some(lab)=scope.lab() {
        if v.get("lab_id").is_some_and(|v|v.as_i64()!=Some(lab)) {return Err(Error::forbidden());}
    }
    let role = v.get("role").map(|_| txt(&v, "role", 32)).transpose()?;
    if role.is_some_and(|r| !["admin", "department_admin", "lab_admin", "member"].contains(&r)) {
        return Err(Error::bad("角色无效"));
    }
    let state = v.get("state").map(|_| txt(&v, "state", 16)).transpose()?;
    if state.is_some_and(|x| !["active", "disabled"].contains(&x)) {
        return Err(Error::bad("账号状态无效"));
    }
    let name = v
        .get("real_name")
        .map(|_| txt(&v, "real_name", 200))
        .transpose()?;
    let mail = v.get("email").map(|_| txt(&v, "email", 254)).transpose()?;
    if mail.is_some_and(|x| !email(x)) {
        return Err(Error::bad("邮箱格式无效"));
    }
    if let Some(d)=v.get("directory") {
        if scope.department().is_some() || v.get("shell").is_some(){return Err(Error::forbidden())}
        check_shell(&s,&json!({"shell":d["changes"]["loginShell"]})).await?;
    }
    let shell = check_shell(&s, &v).await?;
    let expires = if v["expires_on"].is_null() {
        None
    } else {
        Some(expiration(&v)?)
    };
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    let directory=if v.get("directory").is_some() || (editor::enabled() && editor::profile_changed(&v)){Some(editor::lock_user(&mut tx,id).await?)}else{None};
    let owned = crate::management::target(&mut tx, scope, "users", id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(993324)")
        .execute(&mut *tx)
        .await?;
    let old: (String, String, Option<String>,Option<i64>) =
        sqlx::query_as("SELECT role,state,email,lab_membership(role,department_id) FROM users WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if old.1 == "deleted" {
        return Err(Error::missing());
    }
    if who == id
        && (role.is_some_and(|r| r != "admin") || state == Some("disabled") || expires.is_some())
    {
        return Err(Error::conflict("不能停用、降权或限制当前管理员账号"));
    }
    let department = department_input(&v)?;
    let new_role = role.unwrap_or(&old.0);
    let crossing_global = (old.0 == "admin") != (new_role == "admin");
    let dept_changes = v.get("department_id").is_some() || crossing_global;
    if new_role == "admin" && department.is_some() {
        return Err(Error::bad(
            "全局管理员没有所属部门；默认显示部门须使用本人偏好设置",
        ));
    }
    if old.0 == "admin" && new_role == "department_admin" && department.is_none() {
        return Err(Error::bad("角色转换必须明确选择所属部门"));
    }
    if scope.department().is_some() && old.0 != "member" {
        return Err(Error::forbidden());
    }
    if dept_changes && (owned != department || crossing_global) {
        replace_user_grants(&mut tx, scope, true, id, &json!({"resource_ids":[],"group_ids":[]})).await?;
        sqlx::query("UPDATE users SET lab_id=NULL WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    let promote = role == Some("lab_admin") && old.0 != "lab_admin";
    let initial_role = match role {
        Some("lab_admin") if promote => Some("member"),
        Some("lab_admin") => None,
        other => other,
    };
    sqlx::query("UPDATE users SET role=COALESCE($1,role), state=COALESCE($2,state),real_name=COALESCE($3,real_name),email_verified=CASE WHEN $4::text IS NOT NULL AND lower($4) IS DISTINCT FROM lower(email) THEN false ELSE email_verified END,email=COALESCE(lower($4),email),shell=CASE WHEN $5 THEN $6 ELSE shell END,expires_on=CASE WHEN $7 THEN $8 ELSE expires_on END,department_id=CASE WHEN $10 THEN $11 ELSE department_id END WHERE id=$9").bind(initial_role).bind(state).bind(name).bind(mail).bind(v.get("shell").is_some()).bind(shell).bind(v.get("expires_on").is_some()).bind(expires).bind(id).bind(dept_changes).bind(department).execute(&mut *tx).await?;
    let (sn, ey) = crate::accounts::student_meta(&v)?;
    let lab = match v.get("lab_id") {
        Some(Value::Null) | None => None,
        Some(x) => Some(
            x.as_i64()
                .filter(|x| *x > 0)
                .ok_or_else(|| Error::bad("课题组编号无效"))?,
        ),
    };
    if let Some(l) = lab {
        let dest = (if dept_changes { department } else { owned })
            .ok_or_else(|| Error::bad("请先选择用户所属部门"))?;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM labs WHERE id=$1 AND active AND department_id IS NOT DISTINCT FROM $2)",
        )
        .bind(l).bind(dest)
        .fetch_one(&mut *tx)
        .await?
        {
            return Err(Error::bad("请选择用户所属部门内启用的课题组"));
        }
    }
    let lvl = match v.get("student_level") {
        Some(Value::Null) | None => None,
        Some(x) => Some(
            x.as_str()
                .filter(|x| crate::accounts::LEVELS.contains(x))
                .ok_or_else(|| Error::bad("学生类别无效"))?,
        ),
    };
    sqlx::query("UPDATE users SET student_number=CASE WHEN $1 THEN $2 ELSE student_number END,enrollment_year=CASE WHEN $3 THEN $4 ELSE enrollment_year END,lab_id=CASE WHEN $5 THEN $6 ELSE lab_id END,student_level=CASE WHEN $7 THEN $8 ELSE student_level END WHERE id=$9").bind(v.get("student_number").is_some()).bind(sn).bind(v.get("enrollment_year").is_some()).bind(ey).bind(v.get("lab_id").is_some()).bind(lab).bind(v.get("student_level").is_some()).bind(lvl).bind(id).execute(&mut *tx).await?;
    if let Some(verified)=v.get("email_verified") {
        if scope.department().is_some() {return Err(Error::forbidden());}
        let verified=verified.as_bool().ok_or_else(||Error::bad("邮箱验证状态无效"))?;
        let result=sqlx::query("UPDATE users SET email_verified=$2,email_revision=email_revision+1 WHERE id=$1 AND (NOT $2 OR email IS NOT NULL)")
            .bind(id).bind(verified).execute(&mut *tx).await?;
        if result.rows_affected()!=1 {return Err(Error::bad("请先设置邮箱"));}
        #[cfg(feature="services")]
        {
            sqlx::query("DELETE FROM service_tokens WHERE user_id=$1").bind(id).execute(&mut *tx).await?;
        }
        audit(&mut tx,Some(who),if verified {"user.email_verified"}else{"user.email_unverified"},id).await?;
    }
    if promote {
        let changed = sqlx::query(
            "UPDATE users u SET role='lab_admin' FROM labs l
             WHERE u.id=$1 AND u.state='active' AND l.id=u.lab_id
             AND l.active AND l.department_id=u.department_id"
        ).bind(id).execute(&mut *tx).await?.rows_affected();
        if changed != 1 {
            return Err(Error::bad("请启用账号，并选择所属部门内已启用的课题组"));
        }
        audit(&mut tx, Some(who), "lab.admin.assigned", id).await?;
    }
    let revoked = old.0 == "lab_admin" && sqlx::query_scalar::<_,bool>(
        "SELECT role <> 'lab_admin' FROM users WHERE id=$1"
    ).bind(id).fetch_one(&mut *tx).await?;
    if revoked {
        audit(&mut tx, Some(who), "lab.admin.revoked", id).await?;
    }
    if revoked || (v.get("department_id").is_some() && old.3 != department)
        || role.is_some_and(|r| r != old.0)
        || state.is_some_and(|u| u != old.1)
        || mail.is_some_and(|m| !old.2.as_ref().is_some_and(|m0| m0.eq_ignore_ascii_case(m)))
    {
        sqlx::query("DELETE FROM sessions WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    replace_user_grants(&mut tx, scope, false, id, &v).await?;
    ensure_admin(&mut tx).await?;
    audit(&mut tx, Some(who), "user.updated", id).await?;
    if let Some(req)=directory {
        if req["managed"]==true && v.get("directory").is_none() {
            editor::sync_profile(&mut tx,id,req,&v).await?;
        } else if v.get("directory").is_some() {
            editor::update(&mut tx,id,who,req,&v).await?;
        }
    }
    tx.commit().await?;
    Ok(Json(user_json(&s, id).await?))
}
pub async fn delete_user(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let scope = management_scope(&s, &h).await?;
    let who = scope.actor();
    if who == id {
        return Err(Error::conflict("不能删除当前管理员账号"));
    }
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    let directory=editor::lock_user(&mut tx,id).await?;
    crate::management::target(&mut tx, scope, "users", id).await?;
    if directory["managed"]==true && scope.department().is_some(){return Err(Error::forbidden())}
    if scope.department().is_some() {
        let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if role != "member" {
            return Err(Error::forbidden());
        }
    }
    sqlx::query("SELECT pg_advisory_xact_lock(993324)")
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query(
        "UPDATE users SET state='deleted',password_hash=NULL WHERE id=$1 AND state<>'deleted'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Err(Error::missing());
    }
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    replace_user_grants(&mut tx, scope, true, id, &json!({"resource_ids":[],"group_ids":[]})).await?;
    ensure_admin(&mut tx).await?;
    audit(&mut tx, Some(who), "user.deleted", id).await?;
    editor::remove(directory).await?;
    tx.commit().await?;
    Ok(ok())
}
// A department-lane write cannot take away an existing entitlement. A
// revocation (or stale origin) uses the original exclusive transaction.
async fn department_grants_are_additive(
    tx: &mut Tx<'_>, department: i64, user: i64, v: &Value,
) -> Result<bool, Error> {
    let resources = v.get("resource_ids").map(|_| ids(v, "resource_ids")).transpose()?;
    let groups = v.get("group_ids").map(|_| ids(v, "group_ids")).transpose()?;
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND role='member'
            AND state='active' AND department_id=$4)
          AND ($2::bigint[] IS NULL OR NOT EXISTS(SELECT 1 FROM user_grants ug WHERE ug.user_id=$1
             AND (ug.origin_department_id IS DISTINCT FROM $4 OR NOT(ug.resource_id=ANY($2)))))
          AND ($3::bigint[] IS NULL OR NOT EXISTS(SELECT 1 FROM group_members gm
             JOIN resource_groups g ON g.id=gm.group_id WHERE gm.user_id=$1 AND g.department_id=$4
             AND NOT(gm.group_id=ANY($3))))")
        .bind(user).bind(resources).bind(groups).bind(department)
        .fetch_one(&mut **tx).await?)
}
async fn user_grants_tx(s: &App, scope: ManagementScope, id: i64, v: &Value, department_lane: Option<i64>)
    -> Result<bool, Error>
{
    let who = scope.actor();
    let mut tx = s.pool.begin().await?;
    if let Some(department) = department_lane {
        crate::groups::department_graph_lock(&mut tx, department).await?;
    } else {
        crate::groups::graph_lock(&mut tx).await?;
    }
    crate::management::check_actor(&mut tx, scope).await?;
    crate::management::target(&mut tx, scope, "users", id).await?;
    if scope.department().is_some() {
        let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if role != "member" {
            return Err(Error::forbidden());
        }
    }
    sqlx::query("SELECT 1 FROM users WHERE id=$1 AND state<>'deleted' FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(department) = department_lane {
        if !department_grants_are_additive(&mut tx, department, id, v).await? {
            // Release every shared/row lock before asking for the global
            // exclusive lock. There have been no writes in this transaction.
            tx.rollback().await?;
            return Ok(false);
        }
    }
    replace_user_grants(&mut tx, scope, false, id, v).await?;
    audit(&mut tx, Some(who), "user.grants_updated", id).await?;
    tx.commit().await?;
    Ok(true)
}
pub async fn user_grants(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    if let ManagementScope::Department { department, .. } = scope {
        if user_grants_tx(&s, scope, id, &v, Some(department)).await? {
            return Ok(ok());
        }
    }
    user_grants_tx(&s, scope, id, &v, None).await?;
    Ok(ok())
}
fn display_order(v: &Value) -> Result<Option<i32>, Error> {
    v.get("display_order").map(|n| {
        n.as_i64().filter(|n| (0..=999999).contains(n))
            .map(|n| n as i32)
            .ok_or_else(|| Error::bad("显示顺序须为 0 到 999999 之间的整数"))
    }).transpose()
}

pub async fn create_lab(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    let who = scope.actor();
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, scope).await?;
    let dep = crate::management::new_dep(scope, &v)?
        .ok_or_else(|| Error::bad("请选择课题组所属部门"))?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO labs(name,active,department_id,display_order) VALUES($1,$2,$3,$4) RETURNING id",
    )
    .bind(txt(&v, "name", 160)?)
    .bind(v["active"].as_bool().unwrap_or(true))
    .bind(dep)
    .bind(display_order(&v)?.unwrap_or(100))
    .fetch_one(&mut *tx)
    .await?;
    audit(&mut tx, Some(who), "lab.created", id).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}
pub async fn patch_lab(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    let who = scope.actor();
    if v.get("department_id").is_some() {
        return Err(Error::bad("资源、组或课题组的所属部门不能从编辑表单更改"));
    }
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, scope).await?;
    if scope.lab().is_some_and(|lab| lab != id) {
        return Err(Error::forbidden());
    }
    crate::management::target(&mut tx, scope, "labs", id).await?;
    sqlx::query("UPDATE labs SET name=COALESCE($1,name),active=COALESCE($2,active),display_order=COALESCE($4,display_order) WHERE id=$3 RETURNING id").bind(v.get("name").map(|_|txt(&v,"name",160)).transpose()?).bind(v["active"].as_bool()).bind(id).bind(display_order(&v)?).fetch_one(&mut *tx).await?;
    audit(&mut tx, Some(who), "lab.updated", id).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn delete_lab(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let scope = management_scope(&s, &h).await?;
    if scope.lab().is_some() {
        return Err(Error::forbidden());
    }
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    crate::management::target(&mut tx, scope, "labs", id).await?;
    let (members, invites, pending): (bool, bool, bool) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM users WHERE lab_id=$1),
                EXISTS(SELECT 1 FROM invitations WHERE lab_id=$1),
                EXISTS(SELECT 1 FROM applications WHERE status='pending' AND snapshot->'lab_id'=to_jsonb($1::bigint))"
    ).bind(id).fetch_one(&mut *tx).await?;
    if members {
        return Err(Error::conflict("仍有账号关联此课题组，请先调整成员归属或停用课题组"));
    }
    if invites {
        return Err(Error::conflict("此课题组有关联的邀请记录，请使用停用开关"));
    }
    if pending {
        return Err(Error::conflict("此课题组还有待审批的申请，请先处理申请"));
    }
    audit(&mut tx, Some(scope.actor()), "lab.deleted", id).await?;
    sqlx::query("DELETE FROM labs WHERE id=$1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(ok())
}
fn safe_url(v: &Value) -> Result<Option<&str>, Error> {
    match v.get("url") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x))
            if x.is_empty()
                || ((x.starts_with("https://") || x.starts_with("http://"))
                    && x.len() <= 2048
                    && !x.chars().any(char::is_control)) =>
        {
            Ok(Some(x))
        }
        _ => Err(Error::bad("链接需要使用 HTTP 或 HTTPS")),
    }
}
fn terminal_url(origin: &str, url: &str) -> bool {
    url.strip_prefix(origin)
        .and_then(|p| p.strip_prefix("/webmux/"))
        .and_then(|p| p.strip_suffix('/'))
        .is_some_and(|slug| !slug.is_empty() && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

pub async fn terminal_applications(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',a.id,'name',a.name,'active',a.active,'url',a.url,'server_id',l.server_id)
         FROM resources a LEFT JOIN terminal_resource_links l ON l.application_id=a.id
         WHERE a.kind='application' ORDER BY a.name,a.id"
    ).fetch_all(&s.pool).await?;
    let items: Vec<_> = rows.into_iter().filter(|a| !a["server_id"].is_null() ||
        terminal_url(&s.sites.primary().origin, a["url"].as_str().unwrap_or_default())).collect();
    Ok(Json(json!({"items":items})))
}

async fn save_terminal(tx: &mut Tx<'_>, id: i64, v: &Value, origin: &str) -> Result<(), Error> {
    let Some(change) = v.get("terminal_binding") else { return Ok(()) };
    let parse = |key: &str| match change.get(key) {
        Some(Value::Null) => Ok(None),
        Some(n) if n.as_i64().is_some_and(|i| i > 0) => Ok(n.as_i64()),
        _ => Err(Error::bad("WebMux 应用编号无效")),
    };
    let previous = parse("previous")?;
    let next = parse("application_id")?;
    let server: bool = sqlx::query_scalar("SELECT kind='server' FROM resources WHERE id=$1")
        .bind(id).fetch_one(&mut **tx).await?;
    if !server { return Err(Error::bad("只有服务器可以关联 WebMux 应用")); }
    let current: Vec<i64> = sqlx::query_scalar("SELECT application_id FROM terminal_resource_links WHERE server_id=$1 FOR UPDATE")
        .bind(id).fetch_all(&mut **tx).await?;
    if current.as_slice() != previous.as_slice() {
        return Err(Error::conflict("WebMux 关联已变更，请刷新后重试"));
    }
    if previous == next { return Ok(()); }
    if let Some(app) = next {
        let url: Option<String> = sqlx::query_scalar("SELECT COALESCE(url,'') FROM resources WHERE id=$1 AND kind='application' AND active FOR UPDATE")
            .bind(app).fetch_optional(&mut **tx).await?;
        if !url.is_some_and(|u| terminal_url(origin, &u)) {
            return Err(Error::bad("请选择已启用且地址有效的 WebMux 应用"));
        }
    }
    sqlx::query("DELETE FROM terminal_resource_links WHERE server_id=$1")
        .bind(id).execute(&mut **tx).await?;
    if let Some(app) = next {
        let result = sqlx::query("INSERT INTO terminal_resource_links(application_id,server_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(app).bind(id).execute(&mut **tx).await?;
        if result.rows_affected() != 1 { return Err(Error::conflict("该应用已关联其他服务器")); }
    }
    Ok(())
}

async fn save_server_home(tx: &mut Tx<'_>, id: i64, v: &Value) -> Result<(), Error> {
    if let Some(t) = v.get("linux_home_template") {
        let tpl = crate::homes::template(t)?;
        let ok = sqlx::query(
            "UPDATE resources SET linux_home_template=$1 WHERE id=$2 AND kind='server'",
        )
        .bind(tpl)
        .bind(id)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if ok != 1 {
            return Err(Error::bad("只有服务器资源可以设置 Linux 家目录"));
        }
    }
    Ok(())
}
async fn save_visibility(tx: &mut Tx<'_>, id: i64, v: &Value) -> Result<(), Error> {
    if let Some(value) = v.get("hidden") {
        let hidden = value.as_bool().ok_or_else(|| Error::bad("应用隐藏状态无效"))?;
        sqlx::query("UPDATE resources SET hidden=$1 WHERE id=$2 AND kind='application' RETURNING id")
            .bind(hidden).bind(id).fetch_one(&mut **tx).await?;
    }
    Ok(())
}

pub async fn create_resource(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let scope = management_scope(&s, &h).await?;
    if scope.department().is_some() {
        return Err(Error::forbidden());
    }
    let who = scope.actor();
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    let k = txt(&v, "kind", 20)?;
    if !["application", "server"].contains(&k) {
        return Err(Error::bad("资源类型无效"));
    }
    let id:i64=sqlx::query_scalar("INSERT INTO resources(name,kind,description,instructions,url,active) VALUES($1,$2,$3,$4,$5,$6) RETURNING id").bind(txt(&v,"name",160)?).bind(k).bind(v["description"].as_str().unwrap_or("")).bind(v["instructions"].as_str().unwrap_or("")).bind(safe_url(&v)?.unwrap_or("")).bind(v["active"].as_bool().unwrap_or(true)).fetch_one(&mut *tx).await?;
    save_server_home(&mut tx, id, &v).await?;
    save_terminal(&mut tx, id, &v, &s.sites.primary().origin).await?;
    save_visibility(&mut tx, id, &v).await?;
    crate::management::resource_departments(&mut tx, scope, &v, id, true).await?;
    audit(&mut tx, Some(who), "resource.created", id).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}
pub async fn patch_resource(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
    Json(v): J,
) -> R {
    let scope = management_scope(&s, &h).await?;
    if scope.department().is_some() {
        return Err(Error::forbidden());
    }
    let who = scope.actor();
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    crate::management::target(&mut tx, scope, "resources", id).await?;
    if let Some(kind) = v["kind"].as_str() {
        let old: String = sqlx::query_scalar("SELECT kind FROM resources WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if old != kind {
            return Err(Error::bad("资源类型创建后不可修改"));
        }
    }
    sqlx::query("UPDATE resources SET name=COALESCE($1,name),description=COALESCE($2,description),instructions=COALESCE($3,instructions),url=COALESCE($4,url),active=COALESCE($5,active) WHERE id=$6 RETURNING id").bind(v.get("name").map(|_|txt(&v,"name",160)).transpose()?).bind(v["description"].as_str()).bind(v["instructions"].as_str()).bind(safe_url(&v)?).bind(v["active"].as_bool()).bind(id).fetch_one(&mut *tx).await?;
    save_server_home(&mut tx, id, &v).await?;
    save_terminal(&mut tx, id, &v, &s.sites.primary().origin).await?;
    save_visibility(&mut tx, id, &v).await?;
    crate::management::resource_departments(&mut tx, scope, &v, id, false).await?;
    audit(&mut tx, Some(who), "resource.updated", id).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn delete_resource(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let scope = management_scope(&s, &h).await?;
    if scope.department().is_some() {
        return Err(Error::forbidden());
    }
    let who = scope.actor();
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx, scope).await?;
    crate::management::target(&mut tx, scope, "resources", id).await?;
    sqlx::query("DELETE FROM resources WHERE id=$1 RETURNING id")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    audit(&mut tx, Some(who), "resource.deleted", id).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn settings(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    Ok(Json(
        sqlx::query_scalar("SELECT (to_jsonb(a)-'id')||jsonb_build_object('effective_linux_home_template',a.linux_home_template,'directory_create',$1::bool,'default_gid',(SELECT gid_number FROM directory_groups WHERE name='users' AND provenance='imported')) FROM settings a WHERE id=1").bind(editor::enabled())
            .fetch_one(&s.pool)
            .await?,
    ))
}
pub async fn member_options(State(s): State<App>, h: HeaderMap) -> R {
    actor(&s, &h).await?;
    Ok(Json(sqlx::query_scalar("SELECT jsonb_build_object('shells',shells,'default_shell',default_shell,'avatar_policy',avatar_policy) FROM settings WHERE id=1").fetch_one(&s.pool).await?))
}
pub async fn patch_avatar_policy(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let policy = v.get("avatar_policy").and_then(Value::as_str)
        .filter(|p| matches!(*p, "none" | "recommended" | "required"))
        .ok_or_else(|| Error::bad("请选择头像策略"))?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE settings SET avatar_policy=$1 WHERE id=1")
        .bind(policy).execute(&mut *tx).await?;
    audit(&mut tx, Some(who), "settings.avatar_policy_updated", 1).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn patch_settings(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    if matches!(v["invite_email_policy"].as_str(), Some("required" | "before")) {
        #[cfg(feature = "services")]
        let ready = s.svc.email_verification_ready().await.map_err(|_| Error::internal())?;
        #[cfg(not(feature = "services"))]
        let ready = false;
        if !ready {
            return Err(Error::bad("请先配置 SMTP，并在通知设置中启用邮箱验证。"));
        }
    }
    let mut tx = s.pool.begin().await?;
    let (mut a, mut default): (Value, String) =
        sqlx::query_as("SELECT shells,default_shell FROM settings WHERE id=1 FOR UPDATE")
            .fetch_one(&mut *tx)
            .await?;
    if let Some(x) = v.get("shells") {
        a = x.clone()
    }
    if let Some(x) = v.get("default_shell") {
        default = x
            .as_str()
            .ok_or_else(|| Error::bad("默认 Shell 无效"))?
            .to_owned()
    }
    let arr = a
        .as_array()
        .filter(|x| !x.is_empty() && x.len() <= 32)
        .ok_or_else(|| Error::bad("请配置可用 Shell 列表"))?;
    if !arr.iter().all(|x| {
        x.as_str().is_some_and(|s| {
            s.starts_with('/')
                && s.len() <= 200
                && !s.contains("..")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        })
    }) || !arr.iter().any(|x| x.as_str() == Some(&default))
    {
        return Err(Error::bad("默认值须为允许的绝对 Shell 路径"));
    }
    if let Some(value) = v.get("samba_domain_sid") {
        let current: String = sqlx::query_scalar("SELECT prefix FROM samba_sid_profile WHERE id=1")
            .fetch_one(&mut *tx).await?;
        if value.as_str().map(str::trim) != Some(current.as_str()) {
            return Err(Error::conflict("请在身份服务设置中修改 Samba 域 SID 前缀"));
        }
    }
    if let Some(value) = v.get("invite_email_policy") {
        let policy=value.as_str().filter(|p|matches!(*p,"approval"|"before"|"self"|"required")).ok_or_else(||Error::bad("请选择邮箱验证方式"))?;
        sqlx::query("UPDATE settings SET invite_email_policy=$1 WHERE id=1").bind(policy).execute(&mut *tx).await?;
    }
    if let Some(value) = v.get("samba_rid_base") {
        let base = value.as_i64().filter(|n| (1000..=294967294).contains(n) && n % 2 == 0)
            .ok_or_else(|| Error::bad("RID 起始值须为 1000 至 294967294 之间的偶数"))?;
        sqlx::query("UPDATE settings SET samba_rid_base=$1 WHERE id=1")
            .bind(base).execute(&mut *tx).await?;
    }
    if let Some(val) = v.get("linux_home_template") {
        let ht = crate::homes::template(val)?;
        sqlx::query("UPDATE settings SET linux_home_template=$1 WHERE id=1")
            .bind(ht)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, Some(who), "settings.home_updated", 1).await?;
    }
    sqlx::query("UPDATE settings SET shells=$1,default_shell=$2 WHERE id=1")
        .bind(&a)
        .bind(default)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE users SET shell=NULL WHERE shell IS NOT NULL AND NOT($1::jsonb ? shell)")
        .bind(a)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(who), "settings.shell_updated", 1).await?;
    tx.commit().await?;
    Ok(ok())
}
// The current bearer remains digest-only. The row version is only an
// optimistic concurrency tag to prevent stale confirmations from another tab.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceTokenConfirmation {
    confirm_name: Option<String>,
    expected_version: Option<String>,
}

pub(crate) fn check_resource_token_confirmation(
    body: &Bytes,
    name: &str,
    version: Option<&str>,
) -> Result<(), Error> {
    let input: ResourceTokenConfirmation = if body.len() > 4096 {
        return Err(Error::new(400, "invalid_resource_token_request", "令牌请求格式无效"));
    } else if body.iter().all(|b| b.is_ascii_whitespace()) {
        ResourceTokenConfirmation::default()
    } else {
        serde_json::from_slice(body)
            .map_err(|_| Error::new(400, "invalid_resource_token_request", "令牌请求格式无效"))?
    };
    let stale = || Error::new(
        409,
        "resource_token_state_changed",
        "令牌状态已变化，请重新读取资源状态后再确认",
    );
    if let Some(current) = version {
        if input.confirm_name.as_deref() != Some(name) {
            return Err(Error::new(
                409,
                "resource_token_confirmation_required",
                "更换令牌会中断旧凭据，请输入资源当前完整名称确认",
            ));
        }
        if input.expected_version.as_deref() != Some(current) {
            return Err(stale());
        }
    } else if input.confirm_name.is_some() || input.expected_version.is_some() {
        return Err(stale());
    }
    Ok(())
}

pub(crate) fn resource_token_no_store(payload: Value) -> Response {
    let mut response = Json(payload).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub async fn host_token_status(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    administrator(&s, &h).await?;
    let (name, active, version): (String, bool, Option<String>) = sqlx::query_as(
        "SELECT r.name,r.active,k.xmin::text FROM resources r
           LEFT JOIN host_keys k ON k.resource_id=r.id
           WHERE r.id=$1 AND r.kind='server'",
    )
    .bind(id)
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(Error::missing)?;
    Ok(resource_token_no_store(json!({
        "name":name,"active":active,"configured":version.is_some(),"version":version
    })))
}

pub async fn host_token(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, Error> {
    let scope = management_scope(&s, &h).await?;
    if scope.department().is_some() {
        return Err(Error::forbidden());
    }
    let who = scope.actor();
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, scope).await?;
    crate::management::target(&mut tx, scope, "resources", id).await?;
    let name: String = sqlx::query_scalar(
        "SELECT name FROM resources WHERE id=$1 AND kind='server' AND active FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    // Read in a separate statement after the resource lock to see any rotation
    // that committed while this request waited for the lock.
    let version: Option<String> =
        sqlx::query_scalar("SELECT xmin::text FROM host_keys WHERE resource_id=$1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    check_resource_token_confirmation(&body, &name, version.as_deref())?;
    let t = token();
    sqlx::query("INSERT INTO host_keys(resource_id,token_digest) VALUES($1,$2) ON CONFLICT(resource_id) DO UPDATE SET token_digest=EXCLUDED.token_digest").bind(id).bind(digest(&t)).execute(&mut *tx).await?;
    audit(&mut tx, Some(who), "host.token_rotated", id).await?;
    tx.commit().await?;
    Ok(resource_token_no_store(json!({"resource_id":id,"token":t})))
}
pub async fn host_grants(State(s): State<App>, h: HeaderMap) -> R {
    let t = h
        .get("authorization")
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.strip_prefix("Bearer "))
        .filter(|x| x.len() == 64)
        .ok_or_else(Error::unauth)?;
    let (id,server_home,global_home):(i64,Option<String>,Option<String>)=sqlx::query_as("SELECT r.id,r.linux_home_template,(SELECT linux_home_template FROM settings WHERE id=1) FROM resources r JOIN host_keys k ON k.resource_id=r.id WHERE r.active AND r.kind='server' AND k.token_digest=$1").bind(digest(t)).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    let issued = chrono::Utc::now();
    let next_day = issued.date_naive().succ_opt().and_then(|d| d.and_hms_opt(0,0,0)).ok_or_else(Error::internal)?.and_utc();
    let mut deadline = issued + chrono::Duration::seconds(60);
    if deadline >= next_day && sqlx::query_scalar::<_,bool>(
        "SELECT EXISTS(SELECT 1 FROM effective_grants g JOIN users u ON u.id=g.user_id
         WHERE g.resource_id=$1 AND u.expires_on=$2 AND u.uid_number IS NOT NULL AND u.gid_number IS NOT NULL)"
    ).bind(id).bind(issued.date_naive()).fetch_one(&s.pool).await? {
        deadline = next_day;
    }
    let rows: Vec<Value> = sqlx::query_scalar(include_str!("host_grants.sql")).bind(id).fetch_all(&s.pool).await?;
    let users: Vec<Value> = rows
        .into_iter()
        .filter_map(|mut r| {
            let u = r["username"].as_str()?;
            let (path, source) = crate::homes::effective(
                server_home.as_deref(),
                global_home.as_deref(),
                r["directory_home"].as_str(),
                u,
            )?;
            r["home_directory"] = json!(path);
            r["home_source"] = json!(source);
            Some(r)
        })
        .collect();
    Ok(Json(
        json!({"resource_id":id,"home_policy":server_home.as_ref().or(global_home.as_ref()),"users":users,"expires_at":deadline.to_rfc3339()}),
    ))
}

async fn ensure_admin(tx: &mut Tx<'_>) -> Result<(), Error> {
    let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE role='admin' AND state='active' AND expires_on IS NULL)").fetch_one(&mut **tx).await?;
    if !ok {
        Err(Error::conflict("必须保留一名有效且无到期日的管理员"))
    } else {
        Ok(())
    }
}

pub fn department_input(v: &Value) -> Result<Option<i64>, Error> {
    match v.get("department_id") {
        None | Some(Value::Null) => Ok(None),
        Some(d) => Ok(Some(
            d.as_i64()
                .filter(|i| *i > 0)
                .ok_or_else(|| Error::bad("部门编号无效"))?,
        )),
    }
}
pub async fn create_department(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    let id: i64 =
        sqlx::query_scalar("INSERT INTO departments(name,description,display_order) VALUES($1,$2,$3) RETURNING id")
            .bind(txt(&v, "name", 160)?)
            .bind(v["description"].as_str().unwrap_or(""))
            .bind(display_order(&v)?.unwrap_or(100))
            .fetch_one(&mut *tx)
            .await?;
    audit(&mut tx, Some(who), "department.created", id).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}
pub async fn patch_department(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
    Json(v): J,
) -> R {
    let who = administrator(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE departments SET name=COALESCE($1,name),description=COALESCE($2,description),display_order=COALESCE($4,display_order) WHERE id=$3 RETURNING id").bind(v.get("name").map(|_|txt(&v,"name",160)).transpose()?).bind(v["description"].as_str()).bind(id).bind(display_order(&v)?).fetch_one(&mut *tx).await?;
    audit(&mut tx, Some(who), "department.updated", id).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn delete_department(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let who = administrator(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE users SET department_id=NULL WHERE role='admin' AND department_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let removed = sqlx::query("DELETE FROM departments WHERE id=$1 RETURNING id")
        .bind(id)
        .fetch_one(&mut *tx)
        .await;
    if matches!(&removed,Err(sqlx::Error::Database(err)) if err.is_foreign_key_violation() || err.code().as_deref()==Some("23001")) {
        return Err(Error::conflict("部门内仍有成员或数据，不能直接删除"));
    }
    removed?;
    audit(&mut tx, Some(who), "department.deleted", id).await?;
    tx.commit().await?;
    Ok(ok())
}
