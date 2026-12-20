use crate::core::*;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use serde_json::{json, Value};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

fn unavailable() -> Error {
    Error::new(
        502,
        "directory",
        "无法完成目录操作，请重新读取目录属性并检查服务状态",
    )
}
async fn ldap(req: Value) -> Result<Value, Error> {
    let data = serde_json::to_vec(&req).map_err(|_| Error::internal())?;
    let output = tokio::time::timeout(Duration::from_secs(12), async move {
        let mut child = Command::new("/usr/bin/python3")
            .args(["-IB", "/usr/local/lib/directory_editor.py"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        child.stdin.take().unwrap().write_all(&data).await?;
        child.wait_with_output().await
    })
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    if !output.status.success() {
        return Err(unavailable());
    }
    let result: Value = serde_json::from_slice(&output.stdout).map_err(|_| unavailable())?;
    match result["error"].as_str() {
        Some("primary") => Err(Error::conflict("仍有用户使用该主组，请先调整用户的主组")),
        Some("conflict") => Err(Error::conflict(
            "目录记录已变化、编号重复或主组不存在，请重新加载并检查编号",
        )),
        Some("policy") => Err(Error::bad("目录策略不允许此项更改")),
        Some("invalid") => Err(Error::bad("请检查目录属性的格式和必填项")),
        Some(_) => Err(unavailable()),
        None => Ok(result),
    }
}
#[cfg(feature = "services")]
pub async fn photo_next_due_ms(s: &App) -> Result<Option<i64>, Error> {
    if !enabled() {
        return Ok(None);
    }
    Ok(sqlx::query_scalar(
        "SELECT (SELECT ceil(extract(epoch FROM (GREATEST(o.photo_retry, now()) - now())) * 1000)::bigint
           FROM service_objects o JOIN users u ON u.id=o.owner_user
           WHERE o.owner_user IS NOT NULL AND o.photo_synced_at IS NULL AND o.avatar_jpeg IS NOT NULL
           AND u.state='active' AND (u.migrated OR u.directory_managed) AND u.uid_number>=1000
           ORDER BY o.photo_retry LIMIT 1)",
    )
    .fetch_one(&s.pool)
    .await?)
}

#[cfg(feature="services")]
pub async fn photo_tick(s:&App)->Result<bool,Error>{
    if !enabled(){return Ok(false);}
    let mut tx=s.pool.begin().await?;
    let candidate:Option<(String,Value)>=sqlx::query_as(
        "SELECT o.id::text,jsonb_build_object('kind','user','op','photo','name',u.username,'number',u.uid_number,
         'uuid',p.attributes->'entryuuid'->>0,'jpeg',encode(o.avatar_jpeg,'hex'))
         FROM service_objects o JOIN users u ON u.id=o.owner_user
         LEFT JOIN directory_source_profiles p ON p.user_id=u.id
         WHERE o.owner_user IS NOT NULL AND o.photo_synced_at IS NULL AND o.avatar_jpeg IS NOT NULL
         AND o.photo_retry<=now() AND u.state='active' AND (u.migrated OR u.directory_managed) AND u.uid_number>=1000
         ORDER BY o.photo_retry LIMIT 1 FOR UPDATE OF o SKIP LOCKED")
        .fetch_optional(&mut *tx).await?;
    let Some((id, req)) = candidate else {
        tx.commit().await?;
        return Ok(false);
    };
    let applied=ldap(req).await.is_ok_and(|res|res["ok"]==true);
    sqlx::query("UPDATE service_objects SET photo_synced_at=CASE WHEN $2 THEN now() END,photo_retry=now()+interval '5 minutes' WHERE id=$1::text::uuid")
        .bind(id).bind(applied).execute(&mut *tx).await?;
    tx.commit().await?;
    if !applied {eprintln!("LDAP avatar synchronization deferred");}
    Ok(true)
}

pub async fn sync_login_profile(
    name: &str, uid: i64, shell: &str, keys: &[String], expected: &Value, uuid: Option<&str>,
) -> Result<Value, Error> {
    if uid < 1000 || !shell.starts_with('/') || keys.len() > 100 {
        return Err(Error::conflict("目录登录属性无效"));
    }
    for key in keys {
        crate::accounts::canonical_key(key)?;
    }
    ldap(json!({
        "op":"sync_login", "kind":"user", "name":name, "number":uid, "uuid":uuid,
        "shell":shell, "keys":keys, "expected":expected
    })).await
}

pub async fn groups(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('name',name,'gid',gid_number) FROM directory_groups WHERE provenance='imported' ORDER BY lower(name)").fetch_all(&s.pool).await?;
    Ok(Json(json!({"items":items})))
}
async fn target(tx: &mut Tx<'_>, id: i64, group: bool) -> Result<Value, Error> {
    let sql = if group {
        "SELECT jsonb_build_object('kind','group','op','read','name',name,'number',gid_number) FROM directory_groups WHERE gid_number=$1 AND provenance='imported' FOR UPDATE"
    } else {
        "SELECT jsonb_build_object('kind','user','op','read','name',username,'number',uid_number,'managed',migrated OR directory_managed,'uuid',(SELECT attributes->'entryuuid'->>0 FROM directory_source_profiles WHERE user_id=u.id),'version',u.xmin::text,'keys',ARRAY(SELECT public_key FROM ssh_keys WHERE user_id=u.id ORDER BY id)) FROM users u WHERE id=$1 AND state<>'deleted' FOR UPDATE"
    };
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(Error::missing)
}
async fn read(s: App, h: HeaderMap, id: i64, group: bool) -> R {
    administrator(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    let row = target(&mut tx, id, group).await?;
    tx.commit().await?;
    if row["managed"] == false {
        return Ok(Json(
            json!({"name":row["name"],"revision":row["version"],"fields":{"sshPublicKey":row["keys"]}}),
        ));
    }
    let mut result = ldap(row).await?;
    if !group {
        result["shells"] = sqlx::query_scalar("SELECT shells FROM settings WHERE id=1")
            .fetch_one(&s.pool)
            .await?;
    }
    Ok(Json(result))
}
pub async fn user(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    read(s, h, id, false).await
}
pub async fn group(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    read(s, h, id, true).await
}
pub async fn save_user(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    save(s, h, id, v, false, false).await
}
pub async fn save_group(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    save(s, h, id, v, true, false).await
}
pub async fn reset(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    save(s, h, id, v, false, true).await
}
pub fn number(v: &Value, k: &str) -> Result<Option<i64>, Error> {
    v.get(k)
        .map(|x| {
            x.as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|n| (1..=4294967294).contains(n))
                .ok_or_else(|| Error::bad("请输入有效的 POSIX 编号"))
        })
        .transpose()
}
async fn save(s: App, h: HeaderMap, id: i64, v: Value, group: bool, password: bool) -> R {
    let who = administrator(&s, &h).await?;
    throttle(&s, format!("directory-edit:{who}"), 60, 300)?;
    let rev = secret(&v, "revision")?;
    let mut changes = v["changes"].clone();
    if !password && changes.as_object().is_none_or(|o| o.is_empty()) {
        return Err(Error::bad("未指定需要修改的属性"));
    }
    if !password && !group && changes.get("loginShell").is_some() {
        crate::accounts::check_shell(&s, &json!({"shell": changes["loginShell"]})).await?;
    }
    let mut tx = s.pool.begin().await?;
    if !password && (changes.get("uidNumber").is_some() || changes.get("gidNumber").is_some()) {
        // Match the ordering used by member creation and directory imports.
        crate::groups::graph_lock(&mut tx).await?;
    }
    sqlx::query("SELECT pg_advisory_xact_lock(73452029)")
        .execute(&mut *tx)
        .await?;
    let mut req = target(&mut tx, id, group).await?;
    let managed = req["managed"] != false;
    if !managed && req["version"] != rev {
        return Err(Error::conflict("账号已更改，请重新加载"));
    }
    req["revision"] = json!(rev);
    if password {
        let p = secret(&v, "new_password")?;
        check_pass(p)?;
        if managed {
            req["op"] = json!("password");
            req["password"] = json!(p);
            sqlx::query(
                "UPDATE users SET password_changed=true,auth_epoch=auth_epoch+1,smb_state='unverified' WHERE id=$1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
        } else {
            let encoded = hash(&s, p.to_owned()).await?;
            sqlx::query("UPDATE users SET password_hash=$2,password_changed=true,auth_epoch=auth_epoch+1 WHERE id=$1").bind(id).bind(encoded).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM sessions WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, Some(who), "user.password.reset", id).await?;
    } else if group {
        if let Some(gid) = number(&changes, "gidNumber")? {
            if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM users WHERE gid_number=$1)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?
            {
                return Err(Error::conflict("该组仍是用户的主组"));
            }
            sqlx::query("UPDATE directory_groups SET gid_number=$2 WHERE gid_number=$1")
                .bind(id)
                .bind(gid)
                .execute(&mut *tx)
                .await?;
        }
        audit(
            &mut tx,
            Some(who),
            "directory.group.updated",
            req["name"].as_str().unwrap(),
        )
        .await?;
    } else {
        if !managed
            && changes
                .as_object()
                .unwrap()
                .keys()
                .any(|k| k != "sshPublicKey")
        {
            return Err(Error::bad("本地账号没有 LDAP 属性"));
        }
        apply_profile(&mut tx, id, managed, &mut changes).await?;
        audit(&mut tx, Some(who), "user.directory.updated", id).await?;
    }
    if managed {
        if !password {
            req["changes"] = changes;
            req["op"] = json!("write");
        }
        ldap(req).await?;
    }
    tx.commit().await?;
    Ok(ok())
}

pub async fn edit_group(tx:&mut Tx<'_>,group:i64,who:i64,v:Option<&Value>)->Result<(),Error> {
    let linked: Option<(i64,String,String)> = sqlx::query_as(
        "SELECT i.gid_number,g.name,g.description FROM directory_group_imports i
         JOIN resource_groups g ON g.id=i.group_id WHERE i.group_id=$1 FOR UPDATE OF i"
    ).bind(group).fetch_optional(&mut **tx).await?;
    let Some((id,name,description)) = linked else {
        return if v.is_none() { Ok(()) } else { Err(Error::bad("该用户组没有关联目录")) };
    };
    sqlx::query("SELECT pg_advisory_xact_lock(73452029)").execute(&mut **tx).await?;
    let mut req=target(tx,id,true).await?;
    let (rev,changes) = if let Some(input) = v {
        if !input["changes"].is_object() { return Err(Error::bad("目录属性无效")); }
        (json!(secret(input,"revision")?), input["changes"].clone())
    } else {
        let current = ldap(req.clone()).await?;
        (current["revision"].clone(), json!({}))
    };
    req["profile"]=json!({"displayName":name,"description":description});
    if let Some(gid)=number(&changes,"gidNumber")? {
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM users WHERE gid_number=$1)").bind(id).fetch_one(&mut **tx).await? {
            return Err(Error::conflict("该组仍是用户的主组"));
        }
        sqlx::query("UPDATE directory_groups SET gid_number=$2 WHERE gid_number=$1").bind(id).bind(gid).execute(&mut **tx).await?;
    }
    audit(tx,Some(who),"directory.group.updated",req["name"].as_str().ok_or_else(Error::internal)?).await?;
    req["revision"]=json!(rev);
    req["op"]=json!("write");
    req["changes"]=changes.clone();
    ldap(req).await?;
    Ok(())
}
pub fn enabled() -> bool {
    std::env::var("LAB_DIRECTORY_USER_LIFECYCLE").as_deref() == Ok("enabled")
}

// A future link retry has one database-derived deadline. An empty queue
// yields NULL and the worker sleeps until a committed notification.
pub async fn link_next_due_ms(s: &App) -> Result<Option<i64>, Error> {
    Ok(sqlx::query_scalar(
        "SELECT ceil(extract(epoch FROM (min(next_try)-clock_timestamp()))*1000)::bigint
         FROM directory_link_jobs",
    ).fetch_one(&s.pool).await?)
}

pub async fn link_tick(s: &App) -> Result<bool, Error> {
    let mut tx = s.pool.begin().await?;
    let job: Option<(String,i64)> = sqlx::query_as(
        "SELECT kind,entity_id FROM directory_link_jobs WHERE next_try<=now()
         ORDER BY next_try LIMIT 1 FOR UPDATE SKIP LOCKED"
    ).fetch_optional(&mut *tx).await?;
    let Some((kind, id)) = job else {
        tx.commit().await?;
        return Ok(false);
    };
    let sql = if kind == "user" {
        "SELECT jsonb_build_object('kind','user','op','profile','name',u.username,'number',u.uid_number,
         'uuid',p.attributes->'entryuuid'->>0,'profile',jsonb_build_object('displayName',u.real_name,
         'student_level',coalesce(u.student_level,''))) FROM users u
         LEFT JOIN directory_source_profiles p ON p.user_id=u.id
         WHERE u.id=$1 AND (u.directory_managed OR u.migrated) AND u.state<>'deleted'"
    } else {
        "SELECT jsonb_build_object('kind','group','op','profile','name',d.name,'number',i.gid_number,
         'profile',jsonb_build_object('displayName',g.name,'description',g.description))
         FROM directory_group_imports i JOIN resource_groups g ON g.id=i.group_id
         JOIN directory_groups d ON d.gid_number=i.gid_number WHERE g.id=$1"
    };
    let req: Option<Value> = sqlx::query_scalar(sql).bind(id).fetch_optional(&mut *tx).await?;
    let applied = match req {
        Some(v) => ldap(v).await.is_ok_and(|r| r["ok"]==true),
        None => true,
    };
    let done = if applied {
        "DELETE FROM directory_link_jobs WHERE kind=$1 AND entity_id=$2"
    } else {
        eprintln!("Directory profile update deferred for {kind} {id}");
        "UPDATE directory_link_jobs SET next_try=now()+interval '1 minute' WHERE kind=$1 AND entity_id=$2"
    };
    sqlx::query(done).bind(kind).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(true)
}
async fn store_keys(
    tx: &mut Tx<'_>,
    id: i64,
    managed: bool,
    changes: &mut Value,
) -> Result<(), Error> {
    if let Some(keys) = changes.get("sshPublicKey") {
        let keys = keys
            .as_array()
            .filter(|a| a.len() <= 100)
            .ok_or_else(|| Error::bad("公钥列表无效"))?;
        let mut clean = Vec::new();
        for key in keys {
            let k = crate::accounts::canonical_key(key.as_str().unwrap_or(""))?;
            if !clean.contains(&k) {
                clean.push(k)
            }
        }
        sqlx::query("DELETE FROM ssh_keys WHERE user_id=$1 AND NOT(public_key=ANY($2))")
            .bind(id)
            .bind(&clean)
            .execute(&mut **tx)
            .await?;
        sqlx::query("INSERT INTO ssh_keys(user_id,label,public_key) SELECT $1,'管理员设置',unnest($2::text[]) ON CONFLICT DO NOTHING").bind(id).bind(&clean).execute(&mut **tx).await?;
        changes["sshPublicKey"] = json!(clean);
        if managed {
            sqlx::query("INSERT INTO directory_key_shadow(user_id,ssh_public_keys,verified_at) VALUES($1,$2,now()) ON CONFLICT(user_id) DO UPDATE SET ssh_public_keys=excluded.ssh_public_keys,verified_at=now()")
                    .bind(id).bind(&changes["sshPublicKey"]).execute(&mut **tx).await?;
        }
    }

    Ok(())
}
async fn apply_profile(
    tx: &mut Tx<'_>,
    id: i64,
    managed: bool,
    changes: &mut Value,
) -> Result<(), Error> {
    store_keys(tx, id, managed, changes).await?;
    sqlx::query("UPDATE users SET uid_number=coalesce($2,uid_number),gid_number=coalesce($3,gid_number),home_directory=coalesce($4,home_directory),shell=coalesce($5,shell) WHERE id=$1").bind(id).bind(number(&changes,"uidNumber")?).bind(number(&changes,"gidNumber")?).bind(changes["homeDirectory"].as_str()).bind(changes["loginShell"].as_str()).execute(&mut **tx).await?;

    Ok(())
}
pub async fn lock_user(tx: &mut Tx<'_>, id: i64) -> Result<Value, Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(73452029)")
        .execute(&mut **tx)
        .await?;
    target(tx, id, false).await
}
pub fn profile_changed(v: &Value) -> bool {
    [
        "real_name",
        "email",
        "student_number",
        "student_level",
        "enrollment_year",
        "expires_on",
        "state",
        "shell",
    ]
    .iter()
    .any(|k| v.get(*k).is_some())
}
async fn profile(tx: &mut Tx<'_>, id: i64, input: Option<&Value>) -> Result<Value, Error> {
    let row: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('real_name',real_name,'email',email,'student_number',student_number,'student_level',student_level,
         'enrollment_year',enrollment_year::text,'expires_on',coalesce((expires_on-date '1970-01-01'+1)::text,'-1'),
         'state',state,'shell',effective_shell) FROM public_users WHERE id=$1"
    ).bind(id).fetch_one(&mut **tx).await?;
    let mut out = json!({});
    for (src, dst) in [
        ("real_name", "displayName"),
        ("email", "mail"),
        ("student_number", "employeeNumber"),
        ("student_level", "student_level"),
        ("enrollment_year", "departmentNumber"),
        ("expires_on", "shadowExpire"),
        ("state", "state"),
        ("shell", "loginShell"),
    ] {
        if input.map_or(true, |v| {
            v.get(src).is_some() || (src == "expires_on" && v.get("state").is_some())
        }) {
            out[dst] = json!(row[src].as_str().unwrap_or(""));
        }
    }
    if out.get("shadowExpire").is_some() && row["state"] == "disabled" {
        out["shadowExpire"] = json!("1");
    }
    Ok(out)
}
pub async fn sync_profile(
    tx: &mut Tx<'_>,
    id: i64,
    mut req: Value,
    input: &Value,
) -> Result<(), Error> {
    if req["managed"] == true {
        req["profile"] = profile(tx, id, Some(input)).await?;
        req["op"] = json!("profile");
        ldap(req).await?;
    }
    Ok(())
}
pub async fn update(
    tx: &mut Tx<'_>,
    id: i64,
    who: i64,
    mut req: Value,
    input: &Value,
) -> Result<(), Error> {
    let v = &input["directory"];
    let rev = secret(v, "revision")?;
    let mut changes = v["changes"].clone();
    let fields = changes
        .as_object()
        .filter(|x| !x.is_empty())
        .ok_or_else(|| Error::bad("目录属性无效"))?;
    let managed = req["managed"] == true;
    if !managed {
        if fields.keys().any(|k| k != "sshPublicKey") {
            return Err(Error::bad("本地账号没有 LDAP 属性"));
        }
        if req["version"] != rev {
            return Err(Error::conflict("账号已更改，请重新加载"));
        }
    }
    apply_profile(tx, id, managed, &mut changes).await?;
    audit(tx, Some(who), "user.directory.updated", id).await?;
    if managed {
        req["op"] = json!("write");
        req["changes"] = changes;
        req["revision"] = json!(rev);
        req["profile"] = profile(tx, id, Some(input)).await?;
        ldap(req).await?;
    }
    Ok(())
}
pub async fn remove(mut req: Value) -> Result<(), Error> {
    if req["managed"] == true {
        if !enabled() {
            return Err(Error::conflict("尚未配置 LDAP 用户删除权限"));
        }
        req["op"] = json!("delete");
        ldap(req).await?;
    }
    Ok(())
}
pub async fn create(
    tx: &mut Tx<'_>,
    id: i64,
    details: &Value,
    password: &str,
) -> Result<(), Error> {
    let mut changes = details["changes"].clone();
    if !changes.is_object() {
        return Err(Error::bad("目录属性无效"));
    }
    let (name,real,email,uid,gid,home,shell):(String,String,String,i64,i64,String,String)=sqlx::query_as("SELECT username,real_name,email,uid_number,gid_number,home_directory,effective_shell FROM public_users WHERE id=$1").bind(id).fetch_one(&mut **tx).await?;
    if name == "root" || name == "dsm-reader" {
        return Err(Error::bad("保留账号名称不可用"));
    }
    changes["uidNumber"] = json!(uid.to_string());
    changes["gidNumber"] = json!(gid.to_string());
    changes["loginShell"] = json!(shell);
    if let Some(path) = changes.get("homeDirectory").and_then(Value::as_str) {
        if !path.ends_with(&format!("/{name}"))
            || crate::homes::effective(None, None, Some(path), &name).is_none()
        {
            return Err(Error::bad("主目录须为以用户名结尾的有效绝对路径"));
        }
    } else {
        changes["homeDirectory"] = json!(home);
    }
    for key in ["sn", "displayName"] {
        if changes.get(key).is_none() {
            changes[key] = json!(real);
        }
    }
    if changes.get("sshPublicKey").is_none() {
        changes["sshPublicKey"] = json!([]);
    }
    store_keys(tx, id, true, &mut changes).await?;
    sqlx::query("UPDATE users SET home_directory=$2,directory_managed=true,directory_state='provisioned',smb_state='initialized',password_hash=NULL WHERE id=$1")
        .bind(id).bind(changes["homeDirectory"].as_str()).execute(&mut **tx).await?;
    let (domain, rid_base): (Option<String>, i64) =
        sqlx::query_as("SELECT p.prefix,s.samba_rid_base FROM samba_sid_profile p JOIN settings s USING(id) WHERE p.id=1 FOR UPDATE OF p")
            .fetch_one(&mut **tx)
            .await?;
    let initial = profile(tx, id, None).await?;
    let created = ldap(json!({"op":"create","profile":initial,"domain_sid":domain,"rid_base":rid_base,"kind":"user","name":name,"number":uid,"real_name":real,"email":email,"password":password,"changes":changes})).await?;
    let pinned: bool = sqlx::query_scalar("SELECT pin_samba_sid_prefix($1)")
        .bind(domain.as_deref()).fetch_one(&mut **tx).await?;
    if !pinned || created["smb"] != "initialized" {
        return Err(unavailable());
    }
    Ok(())
}
pub async fn local_keys(tx: &mut Tx<'_>, id: i64, keys: &Value) -> Result<(), Error> {
    store_keys(tx, id, false, &mut json!({"sshPublicKey":keys})).await
}
