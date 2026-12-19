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
fn number(v: &Value, k: &str) -> Result<Option<i64>, Error> {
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
                "UPDATE users SET password_changed=true,auth_epoch=auth_epoch+1 WHERE id=$1",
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
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO ssh_keys(user_id,label,public_key) SELECT $1,'管理员设置',unnest($2::text[]) ON CONFLICT DO NOTHING").bind(id).bind(&clean).execute(&mut *tx).await?;
            changes["sshPublicKey"] = json!(clean);
            if managed {
                sqlx::query("INSERT INTO directory_key_shadow(user_id,ssh_public_keys,verified_at) VALUES($1,$2,now()) ON CONFLICT(user_id) DO UPDATE SET ssh_public_keys=excluded.ssh_public_keys,verified_at=now()")
                    .bind(id).bind(&changes["sshPublicKey"]).execute(&mut *tx).await?;
            }
        }
        sqlx::query("UPDATE users SET uid_number=coalesce($2,uid_number),gid_number=coalesce($3,gid_number),home_directory=coalesce($4,home_directory),shell=coalesce($5,shell) WHERE id=$1").bind(id).bind(number(&changes,"uidNumber")?).bind(number(&changes,"gidNumber")?).bind(changes["homeDirectory"].as_str()).bind(changes["loginShell"].as_str()).execute(&mut *tx).await?;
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
