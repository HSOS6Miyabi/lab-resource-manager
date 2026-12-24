use crate::core::*;
use axum::{extract::State, http::HeaderMap, Json};
use reqwest::{redirect::Policy, Client};
use serde_json::{json, Value};
use std::time::Duration;
fn unavailable() -> Error {
    Error::new(503, "directory_offline", "目录接入服务未启用或不可用")
}
async fn internal_token(env_key: &str) -> Result<String, Error> {
    let p = std::env::var(env_key).map_err(|_| unavailable())?;
    let secret = tokio::fs::read_to_string(p)
        .await
        .map_err(|_| unavailable())?;
    let t = secret.trim();
    if t.len() < 32 || t.len() > 512 {
        return Err(unavailable());
    }
    Ok(t.into())
}
fn client() -> Result<Client, Error> {
    #[cfg(unix)]
    {
        let socket = std::env::var("LAB_IDENTITY_SOCKET").map_err(|_| unavailable())?;
        if !socket.starts_with('/') {
            return Err(unavailable());
        }
        Client::builder()
            .unix_socket(std::path::PathBuf::from(socket))
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(25))
            .build()
            .map_err(|_| unavailable())
    }
    #[cfg(not(unix))]
    {
        Err(unavailable())
    }
}
async fn request(path: &str, body: Value) -> Result<Value, Error> {
    authorized_request(path, body, "LAB_IDENTITY_TOKEN_FILE").await
}
async fn authorized_request(path: &str, body: Value, token_name: &str) -> Result<Value, Error> {
    let t = internal_token(token_name).await?;
    let resp = client()?
        .post(format!("http://localhost/v1/{path}"))
        .bearer_auth(t)
        .json(&body)
        .send()
        .await
        .map_err(|_| unavailable())?;
    if resp.status().as_u16() == 401 {
        return Err(Error::unauth());
    }
    if path == "bind" && resp.status().as_u16() == 403 {
        return Err(Error::new(403,"directory_password_change_required","请先更新目录密码"));
    }
    if path == "change-password" && resp.status().as_u16() == 422 {
        return Err(Error::bad("新密码不符合目录密码策略，请更换后重试"));
    }
    if !resp.status().is_success() {
        return Err(if resp.status().is_server_error() {
            unavailable()
        } else {
            Error::conflict("目录操作被拒绝，请检查预检结果")
        });
    }
    let mut resp = resp;
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| unavailable())? {
        if bytes.len() + chunk.len() > 3 * 1024 * 1024 {
            return Err(Error::bad("目录响应超过允许范围"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if v["ok"] != true {
        return Err(unavailable());
    }
    Ok(v)
}
/// A revision-fenced group call cannot use HTTP/TCP or follow a redirect.
pub(crate) async fn group_sync(body: Vec<u8>) -> Result<Vec<u8>, Error> {
    let t = internal_token("LAB_IDENTITY_TOKEN_FILE").await?;
    let mut resp = client()?
        .post("http://localhost/v1/group-sync")
        .bearer_auth(t)
        .header("content-type", "application/json")
        .timeout(Duration::from_secs(20))
        .body(body)
        .send()
        .await
        .map_err(|_| unavailable())?;
    if resp.status().as_u16() == 409 {
        return Err(Error::conflict("目录权限组状态冲突"));
    }
    if resp.status().as_u16() != 200 {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| unavailable())? {
        if bytes.len() + chunk.len() > 2048 {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub async fn verify_login(username: &str, password: &str) -> Result<bool, Error> {
    match request("bind", json!({"username":username,"password":password})).await {
        Ok(_) => Ok(true),
        Err(e) if e.0.as_u16() == 401 => Ok(false),
        Err(e) => Err(e),
    }
}
async fn inspect(tx: &mut Tx<'_>, v: &Value, write: bool) -> Result<(), Error> {
    let users = v["users"]
        .as_array()
        .filter(|a| a.len() <= 10000)
        .ok_or_else(|| Error::bad("目录返回的账号清单无效"))?;
    let groups = v["groups"]
        .as_array()
        .ok_or_else(|| Error::bad("目录返回的组清单无效"))?;
    for u in users {
        let username = txt(u, "username", 128)?;
        let uid = u["uid_number"]
            .as_i64()
            .filter(|x| (1..=4294967294).contains(x))
            .ok_or_else(|| Error::bad("UID 超出范围"))?;
        let gid = u["gid_number"]
            .as_i64()
            .filter(|x| (1..=4294967294).contains(x))
            .ok_or_else(|| Error::bad("GID 超出范围"))?;
        if sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM directory_groups WHERE gid_number=$1 AND provenance='resource_group')",
        )
        .bind(gid)
        .fetch_one(&mut **tx)
        .await?
        {
            return Err(Error::conflict("导入账号主组 GID 与门户权限组冲突"));
        }
        let mail = u["email"].as_str().filter(|x| !x.is_empty());
        if mail.is_some_and(|x| !email(x)) {
            return Err(Error::bad("目录邮箱格式无效"));
        }
        let conflicting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE (uid_number=$1 OR lower(username)=lower($2) OR (lower(email)=lower($3) AND state<>'deleted')) AND NOT (migrated AND username=$2 AND uid_number=$1 AND state='active'))").bind(uid).bind(username).bind(mail).fetch_one(&mut **tx).await?;
        if conflicting {
            return Err(Error::conflict("目录中的用户名、UID 或邮箱与现有账号冲突"));
        }
        if write {
            let inserted:Option<i64>=sqlx::query_scalar("INSERT INTO users(username,uid_number,gid_number,real_name,email,shell,home_directory,migrated,directory_managed,directory_state) VALUES($1,$2,$3,$4,$5,$6,$7,true,true,\'imported\') ON CONFLICT(username) DO NOTHING RETURNING id").bind(username).bind(uid).bind(gid).bind(u["real_name"].as_str().unwrap_or(username)).bind(mail).bind(u["shell"].as_str()).bind(u["home_directory"].as_str()).fetch_optional(&mut **tx).await?;
            if let Some(id) = inserted {
                if let Some(keys) = u["ssh_public_keys"].as_array().filter(|a| a.len() <= 256) {
                    let complete = keys.iter().all(|v| {
                        v.as_str()
                            .is_some_and(|k| crate::accounts::canonical_key(k).is_ok())
                    });
                    for k in keys
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|k| crate::accounts::canonical_key(k).is_ok())
                    {
                        sqlx::query("INSERT INTO ssh_keys(user_id,label,public_key) VALUES($1,'目录导入',$2) ON CONFLICT DO NOTHING").bind(id).bind(k).execute(&mut **tx).await?;
                    }
                    if complete {
                        sqlx::query("INSERT INTO directory_key_shadow(user_id,ssh_public_keys,verified_at) VALUES($1,$2,now()) ON CONFLICT DO NOTHING").bind(id).bind(&u["ssh_public_keys"]).execute(&mut **tx).await?;
                    }
                }
            }
        }
    }
    for g in groups {
        let name = txt(g, "name", 180)?;
        let gid = g["gid_number"]
            .as_i64()
            .ok_or_else(|| Error::bad("目录组 GID 无效"))?;
        let conflict:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM directory_groups WHERE (gid_number=$1 OR name=$2) AND (provenance='resource_group' OR NOT (gid_number=$1 AND name=$2)))").bind(gid).bind(name).fetch_one(&mut **tx).await?;
        if conflict {
            return Err(Error::conflict("目录组名称或 GID 冲突"));
        }
        if write {
            sqlx::query("INSERT INTO directory_groups(gid_number,name,member_uids) VALUES($1,$2,$3) ON CONFLICT(gid_number) DO NOTHING").bind(gid).bind(name).bind(g.get("member_uids").cloned().unwrap_or_else(||json!([]))).execute(&mut **tx).await?;
        }
    }
    Ok(())
}
pub async fn preflight(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let source = txt(&v, "source_id", 100)?;
    if !source
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err(Error::bad("请选择有效的来源标识"));
    }
    let data = request("preflight", json!({"source_id":source})).await?;
    let plan = txt(&data, "plan_id", 200)?;
    let mut tx = s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    inspect(&mut tx, &data["manifest"], false).await?;
    sqlx::query("INSERT INTO directory_plans(plan_id,source_id,requester,expires_at) VALUES($1,$2,$3,now()+interval '5 minutes') ON CONFLICT DO NOTHING").bind(plan).bind(source).bind(who).execute(&mut *tx).await?;
    audit(&mut tx, Some(who), "directory.preflight", source).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"ok":true,"plan_id":plan,"summary":data["summary"],"expires_in":300,"apply_enabled":data["apply_enabled"]}),
    ))
}
pub async fn apply(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let plan = txt(&v, "plan_id", 200)?;
    let mut tx = s.pool.begin().await?;
    let take=sqlx::query("UPDATE directory_plans SET state='applying' WHERE plan_id=$1 AND requester=$2 AND state='pending' AND expires_at>now()").bind(plan).bind(who).execute(&mut *tx).await?.rows_affected();
    if take != 1 {
        return Err(Error::conflict("导入计划无效、已使用或已过期"));
    }
    audit(&mut tx, Some(who), "directory.apply.started", plan).await?;
    tx.commit().await?;
    // The remote transaction and PostgreSQL do not share a commit boundary. Any uncertain
    // outcome, including a successful LDAP commit followed by a PG conflict, needs review.
    let outcome: R = async {
        let mut tx = s.pool.begin().await?;
        // The same lock guards managed GID reservations and prevents a
        // concurrent new reservation between LDAP apply and SQL import.
        crate::groups::graph_lock(&mut tx).await?;
        let data = request("apply", json!({"plan_id":plan})).await?;
        inspect(&mut tx, &data["manifest"], true).await?;
        sqlx::query("UPDATE directory_plans SET state='complete' WHERE plan_id=$1")
            .bind(plan)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, Some(who), "directory.applied", plan).await?;
        tx.commit().await?;
        Ok(Json(json!({"ok":true,"summary":data["summary"]})))
    }
    .await;
    if outcome.is_err() {
        let mut tx = s.pool.begin().await?;
        sqlx::query(
            "UPDATE directory_plans SET state='needs_review' WHERE plan_id=$1 AND state='applying'",
        )
        .bind(plan)
        .execute(&mut *tx)
        .await?;
        audit(&mut tx, Some(who), "directory.apply.needs_review", plan).await?;
        tx.commit().await?;
    }
    outcome
}

pub async fn change_password(username: &str, old: &str, new: &str) -> Result<&'static str, Error> {
    let result = request(
        "change-password",
        json!({"username":username,"current_password":old,"new_password":new}),
    )
    .await?;
    Ok(if result["smb_sync"] == "provider_managed_not_verified" {
        "provider_managed_not_verified"
    } else {
        "unverified"
    })
}

pub async fn provision_if_configured(
    s: &App,
    id: i64,
    password: &str,
    expected_hash: Option<&str>,
) -> &'static str {
    if std::env::var_os("LAB_IDENTITY_SOCKET").is_none() {
        return "not_configured";
    }
    let Some(phc) = expected_hash else {
        return "unchanged";
    };
    // Serialize this account's credential transition with local resets. At most two DB
    // connections may be held during bounded provisioning; never queue an interactive login.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let Ok(_slot) = SLOTS.try_acquire() else {
        return "pending";
    };
    let Ok(mut tx) = s.pool.begin().await else {
        return "pending";
    };
    // Preserve the local policy authority until LDAP's corresponding policy is verified.
    // Serialize global policy activation with this credential-source transition.
    match sqlx::query_scalar::<_,bool>("SELECT password_max_age_days IS NULL FROM settings WHERE id=1 FOR SHARE").fetch_one(&mut *tx).await {
        Ok(true)=>{},
        Ok(false)=>return "policy_transfer_required",
        Err(_)=>return "pending",
    }
    let next=sqlx::query_scalar::<_,Value>("UPDATE users u SET directory_state='pending',directory_retry_at=now()+interval '5 minutes' WHERE id=$1 AND password_hash=$2 AND NOT migrated AND NOT directory_managed AND NOT password_force_change AND password_age_override_days IS NULL AND state='active' AND uid_number IS NOT NULL AND (directory_retry_at IS NULL OR directory_retry_at<now()) RETURNING jsonb_build_object('id',u.id,'username',u.username,'uid_number',u.uid_number,'gid_number',u.gid_number,'real_name',u.real_name,'email',u.email,'home_directory',u.home_directory,'shell',COALESCE(u.shell,(SELECT default_shell FROM settings WHERE id=1)))").bind(id).bind(phc).fetch_optional(&mut *tx).await;
    let Ok(Some(mut body)) = next else {
        return "unchanged";
    };
    let account_name = body["username"].as_str().unwrap_or("").to_string();
    let gid = body["gid_number"].as_i64();
    body["initial_password"] = json!(password);
    let mut out = "pending";
    if let Ok(v) = request("provision", body).await {
        if v["posix"] == "provisioned" {
            let Some(gid) = gid else { return "pending" };
            if v["primary_group"]["gid_number"].as_i64() != Some(gid)
                || v["primary_group"]["name"].as_str() != Some(format!("lab-u-{gid}").as_str())
            {
                return "pending";
            }
            let verified=sqlx::query("UPDATE directory_groups SET provenance='provisioned' WHERE gid_number=$1 AND name=$2 AND provenance IN ('portal','provisioned')").bind(gid).bind(format!("lab-u-{gid}")).execute(&mut *tx).await;
            if !matches!(verified,Ok(ref r) if r.rows_affected()==1) {
                return "pending";
            }
            let reported = v["home_directory"].as_str();
            if reported.is_some_and(|p| {
                p.is_empty()
                    || crate::homes::effective(None, None, Some(p), &account_name).is_none()
            }) {
                return "pending";
            }
            let smb = if v["smb"] == "verified" {
                "verified"
            } else {
                "unverified"
            };
            if sqlx::query("INSERT INTO directory_key_shadow(user_id,ssh_public_keys,verified_at) VALUES($1,'[]',now()) ON CONFLICT DO NOTHING").bind(id).execute(&mut *tx).await.is_err(){return "pending"}
            if sqlx::query("UPDATE users SET directory_state='provisioned',directory_managed=true,smb_state=$1,password_hash=NULL,home_directory=COALESCE($3,home_directory) WHERE id=$2").bind(smb).bind(id).bind(reported).execute(&mut *tx).await.is_ok(){out="provisioned"}
        }
    }
    if tx.commit().await.is_ok() {
        out
    } else {
        "pending"
    }
}

// Report milliseconds against the database clock, not the worker's wall
// clock. A claimed row is due only after both its retry time and lease.
pub async fn profile_next_due_ms(s: &App) -> Result<Option<i64>, Error> {
    Ok(sqlx::query_scalar(
        "SELECT ceil(extract(epoch FROM (min(GREATEST(j.next_try,j.lease_until))-clock_timestamp()))*1000)::bigint
         FROM directory_profile_jobs j JOIN users u ON u.id=j.user_id
         WHERE j.status='pending' AND u.state='active' AND u.directory_managed",
    ).fetch_one(&s.pool).await?)
}

pub async fn profile_tick(s: &App) -> Result<bool, Error> {
    let mut tx = s.pool.begin().await?;
    let claim:Option<(i64,i64)>=sqlx::query_as("WITH pick AS (SELECT j.user_id FROM directory_profile_jobs j JOIN users u ON u.id=j.user_id WHERE u.state='active' AND u.directory_managed AND j.status='pending' AND j.next_try<=now() AND (j.lease_until IS NULL OR j.lease_until<now()) ORDER BY j.next_try,j.user_id LIMIT 1 FOR UPDATE OF j SKIP LOCKED) UPDATE directory_profile_jobs j SET lease_until=now()+interval '60 seconds' FROM pick WHERE j.user_id=pick.user_id RETURNING j.user_id,j.revision").fetch_optional(&mut *tx).await?;
    let Some((id, rev)) = claim else {
        tx.commit().await?;
        return Ok(false);
    };
    let (name,uid,shell,keys,baseline):(String,i64,String,Vec<String>,Option<Value>)=sqlx::query_as("SELECT p.username,p.uid_number,p.effective_shell,ARRAY(SELECT public_key FROM ssh_keys WHERE user_id=p.id ORDER BY id),b.ssh_public_keys FROM public_users p LEFT JOIN directory_key_shadow b ON b.user_id=p.id WHERE p.id=$1").bind(id).fetch_one(&mut *tx).await?;
    let uuid: Option<String> = sqlx::query_scalar(
        "SELECT attributes->'entryuuid'->>0 FROM directory_source_profiles WHERE user_id=$1"
    ).bind(id).fetch_optional(&mut *tx).await?.flatten();
    tx.commit().await?;
    let (state, success) = if let Some(baseline) = baseline {
        let result = if crate::directory_editor::enabled() {
            match crate::accounts::check_shell(s, &json!({"shell":shell})).await {
                Ok(Some(_)) => crate::directory_editor::sync_login_profile(
                    &name, uid, &shell, &keys, &baseline, uuid.as_deref()
                ).await,
                _ => Err(Error::conflict("请检查允许使用的登录 Shell")),
            }
        } else {
            request("profile-sync",json!({"username":name,"uid_number":uid,"shell":shell,"expected_ssh_public_keys":baseline,"ssh_public_keys":&keys})).await
        };
        match result {
  Ok(v) if v["shell"]=="applied"&&v["ssh_public_keys"]=="applied"=>("applied",true),
  Err(e) if e.0.as_u16()==409=>("needs_review",false),_=>("pending",false)}
    } else {
        ("needs_review", false)
    };
    let mut end = s.pool.begin().await?;
    if success {
        sqlx::query(
            "UPDATE directory_key_shadow SET ssh_public_keys=$1,verified_at=now() WHERE user_id=$2",
        )
        .bind(json!(keys))
        .bind(id)
        .execute(&mut *end)
        .await?;
    }
    sqlx::query("UPDATE directory_profile_jobs SET status=CASE WHEN revision=$1 THEN $2 ELSE 'pending' END,lease_until=NULL,next_try=CASE WHEN revision=$1 THEN now()+interval '5 minutes' ELSE now() END,applied_at=CASE WHEN $3 THEN now() ELSE applied_at END WHERE user_id=$4").bind(rev).bind(state).bind(success).bind(id).execute(&mut *end).await?;
    end.commit().await?;
    Ok(true)
}

#[cfg(feature = "services")]
pub struct Recovery;
#[cfg(feature = "services")]
impl lab_services::api::DirectoryReset for Recovery {
    fn enabled<'a>(&'a self) -> lab_services::api::DirectoryResetFuture<'a, bool> {
        Box::pin(async {
            matches!(authorized_request("recovery-capability",json!({}),"LAB_IDENTITY_RECOVERY_TOKEN_FILE").await,Ok(v) if v["configured"]==true)
        })
    }
    fn apply<'a>(
        &'a self,
        username: &'a str,
        uid_number: i64,
        password: &'a str,
    ) -> lab_services::api::DirectoryResetFuture<'a, bool> {
        Box::pin(async move {
            matches!(authorized_request("reset-password",json!({"username":username,"uid_number":uid_number,"password":password}),"LAB_IDENTITY_RECOVERY_TOKEN_FILE").await,Ok(v) if v["ldap"]=="applied")
        })
    }
}
