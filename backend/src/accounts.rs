use crate::{core::*, sites::Site};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{NaiveDate, Utc};
use serde_json::{json, Value};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
pub async fn setup_status(State(s): State<App>) -> R {
    let a: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)")
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(json!({"initialized":a})))
}
pub async fn setup(
    State(s): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(v): J,
) -> R {
    throttle(&s, format!("setup:{}", ip.ip()), 20, 900)?;
    let bootstrap = txt(&v, "bootstrap_token", 512)?;
    if !bool::from(digest(bootstrap).as_slice().ct_eq(s.bootstrap.as_slice()))
        || bootstrap.len() < 32
    {
        return Err(Error::forbidden());
    }
    let name = txt(&v, "real_name", 200)?;
    let user = txt(&v, "username", 64)?;
    let mail = txt(&v, "email", 254)?;
    let p = secret(&v, "password")?;
    if !valid_username(user) || !email(mail) {
        return Err(Error::bad("用户名或邮箱格式不正确"));
    }
    check_pass(p)?;
    let pw = hash(&s, p.into()).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(1523402)")
        .execute(&mut *tx)
        .await?;
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users)")
        .fetch_one(&mut *tx)
        .await?
    {
        return Err(Error::conflict("系统已初始化"));
    }
    let id:i64=sqlx::query_scalar("INSERT INTO users(username,password_hash,email,real_name,role) VALUES($1,$2,lower($3),$4,'admin') RETURNING id").bind(user).bind(pw).bind(mail).bind(name).fetch_one(&mut *tx).await?;
    audit(&mut tx, Some(id), "setup.completed", id).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn login(
    State(s): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(v): J,
) -> Result<Response, Error> {
    let username = txt(&v, "username", 128)?.to_owned();
    let pass = v
        .get("password")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 200)
        .ok_or_else(Error::unauth)?
        .to_owned();
    throttle(&s, format!("login:{}", ip.ip()), 180, 60)?;
    throttle(
        &s,
        format!("login-name:{}", hex::encode(digest(&username))),
        30,
        300,
    )?;
    let u:Option<(i64,Option<String>,bool,i64)>=sqlx::query_as("SELECT id,password_hash,(migrated OR directory_managed),auth_epoch FROM users WHERE username=$1 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)").bind(&username).fetch_optional(&s.pool).await?;
    let h = u
        .as_ref()
        .and_then(|u| u.1.clone())
        .unwrap_or_else(|| s.dummy_hash.as_ref().clone());
    let maybe_provision =
        if u.as_ref().is_some_and(|x| !x.2) && std::env::var_os("LAB_IDENTITY_SOCKET").is_some() {
            Some(zeroize::Zeroizing::new(pass.clone()))
        } else {
            None
        };
    let valid = if u.as_ref().is_some_and(|x| x.2) {
        crate::directory::verify_login(&username, &pass).await?
    } else {
        verify(&s, pass, h).await?
    };
    let Some((id, expected_hash, _, epoch)) = u else {
        return Err(Error::unauth());
    };
    if !valid {
        return Err(Error::unauth());
    }
    let t = token();
    let mut tx = s.pool.begin().await?;
    let still:Option<i64>=sqlx::query_scalar("SELECT id FROM users WHERE id=$1 AND auth_epoch=$2 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date) FOR SHARE").bind(id).bind(epoch).fetch_optional(&mut *tx).await?;
    if still.is_none() {
        return Err(Error::unauth());
    }
    sqlx::query("DELETE FROM sessions WHERE expires_at <= now()")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO sessions(token_digest,user_id,expires_at,site_key) VALUES($1,$2,now()+interval '12 hours',$3)")
        .bind(digest(&t))
        .bind(id)
        .bind(site.key())
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(id), "auth.login", id).await?;
    tx.commit().await?;
    if let Some(p) = maybe_provision {
        crate::directory::provision_if_configured(&s, id, &p, expected_hash.as_deref()).await;
    }
    let mut r = Json(user_json(&s, id).await?).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&s, &site, &t).parse().unwrap(),
    );
    Ok(r)
}
pub fn session_cookie(_s: &App, site: &Site, token: &str) -> String {
    format!(
        "{}={}; Max-Age={}; Path={}; SameSite=Strict; HttpOnly{}",
        site.cookie_name(),
        token,
        if token.is_empty() { 0 } else { 43200 },
        site.cookie_path(),
        if site.secure() { "; Secure" } else { "" }
    )
}
pub async fn logout(
    State(s): State<App>,
    Extension(site): Extension<Site>,
    h: HeaderMap,
) -> Result<Response, Error> {
    if let Some(t) = cookie_token(&h, site.cookie_name()) {
        sqlx::query("DELETE FROM sessions WHERE token_digest=$1 AND (site_key=$2 OR ($3 AND site_key IS NULL))")
            .bind(digest(t)).bind(site.key()).bind(s.sites.legacy_root())
            .execute(&s.pool).await?;
    }
    let mut r = ok().into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&s, &site, "").parse().unwrap(),
    );
    Ok(r)
}
pub async fn me(State(s): State<App>, h: HeaderMap) -> R {
    let (id, _) = actor(&s, &h).await?;
    Ok(Json(user_json(&s, id).await?))
}
pub async fn profile(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let (id, _) = actor(&s, &h).await?;
    if v.as_object().is_none_or(|obj| {
        obj.is_empty()
            || obj
                .keys()
                .any(|x| !["real_name", "shell"].contains(&x.as_str()))
    }) {
        return Err(Error::bad(
            "此接口只可修改真实姓名和登录 Shell，邮箱需单独验证",
        ));
    }
    let name = v
        .get("real_name")
        .map(|_| txt(&v, "real_name", 200))
        .transpose()?;
    let shell = check_shell(&s, &v).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE users SET real_name=COALESCE($1,real_name),shell=CASE WHEN $2 THEN $3 ELSE shell END WHERE id=$4").bind(name).bind(v.get("shell").is_some()).bind(shell).bind(id).execute(&mut *tx).await?;
    audit(&mut tx, Some(id), "profile.updated", id).await?;
    tx.commit().await?;
    Ok(Json(user_json(&s, id).await?))
}
pub async fn check_shell<'a>(s: &App, v: &'a Value) -> Result<Option<&'a str>, Error> {
    match v.get("shell") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) if x.is_empty() => Ok(None),
        Some(Value::String(x)) => {
            let ok: bool = sqlx::query_scalar("SELECT shells ? $1 FROM settings WHERE id=1")
                .bind(x)
                .fetch_one(&s.pool)
                .await?;
            if !ok {
                return Err(Error::bad("请选择已允许的登录 Shell"));
            }
            Ok(Some(x.as_str()))
        }
        _ => Err(Error::bad("Shell 无效")),
    }
}
pub async fn password(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let (id, _) = actor(&s, &h).await?;
    throttle(&s, format!("pw:{id}"), 15, 900)?;
    let old = secret(&v, "current_password")?;
    let p = secret(&v, "new_password")?;
    check_pass(p)?;
    let (current, migrated, username): (Option<String>, bool, String) = sqlx::query_as(
        "SELECT password_hash,(migrated OR directory_managed),username FROM users WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&s.pool)
    .await?;
    if migrated {
        crate::directory::change_password(&username, old, p).await?;
        let mut tx = s.pool.begin().await?;
        sqlx::query("UPDATE users SET password_changed=true,auth_epoch=auth_epoch+1 WHERE id=$1 AND (migrated OR directory_managed)").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM sessions WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, Some(id), "directory.password_changed", id).await?;
        tx.commit().await?;
        return Ok(ok());
    }
    let Some(current) = current else {
        return Err(Error::bad("该账号需通过来源目录验证"));
    };
    if !verify(&s, old.into(), current.clone()).await? {
        return Err(Error::forbidden());
    }
    let new = hash(&s, p.into()).await?;
    let mut tx = s.pool.begin().await?;
    let n = sqlx::query(
        "UPDATE users SET password_hash=$1,password_changed=true WHERE id=$2 AND password_hash=$3",
    )
    .bind(new)
    .bind(id)
    .bind(current)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Err(Error::conflict("密码已被修改，请重新登录"));
    }
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(id), "auth.password_changed", id).await?;
    tx.commit().await?;
    Ok(ok())
}
pub fn expiration(v: &Value) -> Result<NaiveDate, Error> {
    let d = NaiveDate::parse_from_str(txt(v, "expires_on", 10)?, "%Y-%m-%d")
        .map_err(|_| Error::bad("预计使用时长必须是有效日期"))?;
    if d < Utc::now().date_naive() {
        return Err(Error::bad("预计使用时长不能早于今天"));
    }
    Ok(d)
}
pub fn student_meta(v: &Value) -> Result<(Option<&str>, Option<i32>), Error> {
    let n = match v.get("student_number") {
        None | Some(Value::Null) => None,
        Some(Value::String(n)) if n.len() <= 120 && !n.chars().any(char::is_control) => {
            Some(n.as_str())
        }
        _ => return Err(Error::bad("学号须为文本")),
    };
    let y = match v.get("enrollment_year") {
        None | Some(Value::Null) => None,
        Some(y) => Some(
            y.as_i64()
                .filter(|y| (1000..=9999).contains(y))
                .ok_or_else(|| Error::bad("入学年份为四位整数"))? as i32,
        ),
    };
    Ok((n, y))
}
async fn snapshot(s: &App, v: &Value) -> Result<Value, Error> {
    let real = txt(v, "real_name", 200)?;
    let mail = txt(v, "email", 254)?;
    if !email(mail) {
        return Err(Error::bad("邮箱格式无效"));
    }
    let level = txt(v, "student_level", 20)?;
    if !["undergraduate", "graduate"].contains(&level) {
        return Err(Error::bad("请选择本科生或研究生"));
    }
    let lab = v["lab_id"]
        .as_i64()
        .ok_or_else(|| Error::bad("请选择课题组"))?;
    let name: String = sqlx::query_scalar("SELECT name FROM labs WHERE id=$1 AND active")
        .bind(lab)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(|| Error::bad("课题组选项已停用"))?;
    let (number, year) = student_meta(v)?;
    Ok(
        json!({"student_number":number,"enrollment_year":year,"real_name":real,"email":mail.to_lowercase(),"student_level":level,"lab_id":lab,"lab_name":name,"expires_on":expiration(v)?,"reason":txt(v,"reason",6000)?}),
    )
}
pub async fn apply(
    State(s): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(v): J,
) -> R {
    throttle(&s, format!("application:{}", ip.ip()), 40, 3600)?;
    if v.get("department_id").is_some() || v.get("department_name").is_some() {
        return Err(Error::bad("部门由邀请确定，不可填写"));
    }
    let mut tx = s.pool.begin().await?;
    let (invite, dep, name, _) =
        crate::invitations::checked(&mut tx, v["invite_token"].as_str()).await?;
    let mut form = snapshot(&s, &v).await?;
    let lab_id = form["lab_id"].as_i64().ok_or_else(Error::internal)?;
    let _: i64 = sqlx::query_scalar(
        "SELECT id FROM labs WHERE id=$1 AND active AND department_id=$2 FOR SHARE",
    )
    .bind(lab_id)
    .bind(dep)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| Error::bad("请选择本部门课题组"))?;
    form["department_id"] = json!(dep);
    form["department_name"] = json!(name);
    let id:Option<i64>=sqlx::query_scalar("INSERT INTO applications(kind,snapshot,department_id,invitation_id) VALUES('new',$1,$2,$3) ON CONFLICT DO NOTHING RETURNING id").bind(form).bind(dep).bind(invite).fetch_optional(&mut *tx).await?;
    if id.is_some() {
        sqlx::query("UPDATE invitations SET uses=uses+1 WHERE id=$1")
            .bind(invite)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(id) = id {
        audit(&mut tx, None, "application.submitted", id).await?
    }
    tx.commit().await?;
    if let Some(a) = id {
        crate::extensions::notify(&s, a, false).await;
    }
    Ok(Json(json!({"ok":true,"status":"submitted"})))
}
pub async fn renew(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let (id, _) = actor(&s, &h).await?;
    if v.get("department_id").is_some() || v.get("invite_token").is_some() {
        return Err(Error::bad("延期不能变更部门"));
    }
    let mut form = snapshot(&s, &v).await?;
    let mut tx = s.pool.begin().await?;
    let (dep,name):(Option<i64>,Option<String>)=sqlx::query_as("SELECT lab_membership(u.role,u.department_id),d.name FROM users u LEFT JOIN departments d ON d.id=lab_membership(u.role,u.department_id) WHERE u.id=$1 FOR SHARE OF u").bind(id).fetch_one(&mut *tx).await?;
    let _:i64=sqlx::query_scalar("SELECT id FROM labs WHERE id=$1 AND active AND department_id IS NOT DISTINCT FROM $2 FOR SHARE").bind(form["lab_id"].as_i64()).bind(dep).fetch_optional(&mut *tx).await?.ok_or_else(||Error::bad("请选择本部门课题组"))?;
    form["department_id"] = json!(dep);
    form["department_name"] = json!(name);
    let a:i64=sqlx::query_scalar("INSERT INTO applications(kind,owner_id,snapshot,department_id) VALUES('renewal',$1,$2,$3) RETURNING id").bind(id).bind(form).bind(dep).fetch_one(&mut *tx).await?;
    audit(&mut tx, Some(id), "renewal.submitted", a).await?;
    tx.commit().await?;
    crate::extensions::notify(&s, a, false).await;
    Ok(Json(json!({"id":a,"status":"pending"})))
}
pub async fn keys(State(s): State<App>, h: HeaderMap) -> R {
    let (id, _) = actor(&s, &h).await?;
    Ok(list(
        sqlx::query_scalar(
            "SELECT to_jsonb(k)-'user_id' FROM ssh_keys k WHERE user_id=$1 ORDER BY id",
        )
        .bind(id)
        .fetch_all(&s.pool)
        .await?,
    ))
}
pub async fn add_key(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let (id, _) = actor(&s, &h).await?;
    let label = txt(&v, "label", 160)?;
    let key = txt(&v, "public_key", 8192)?;
    let canonical = canonical_key(key)?;
    let mut tx = s.pool.begin().await?;
    let kid: i64 = sqlx::query_scalar(
        "INSERT INTO ssh_keys(user_id,label,public_key) VALUES($1,$2,$3) RETURNING id",
    )
    .bind(id)
    .bind(label)
    .bind(canonical)
    .fetch_one(&mut *tx)
    .await?;
    audit(&mut tx, Some(id), "ssh_key.added", kid).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":kid})))
}
pub async fn del_key(State(s): State<App>, h: HeaderMap, Path(k): Path<i64>) -> R {
    let (id, _) = actor(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    let n = sqlx::query("DELETE FROM ssh_keys WHERE user_id=$1 AND id=$2")
        .bind(id)
        .bind(k)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(Error::missing());
    }
    audit(&mut tx, Some(id), "ssh_key.deleted", k).await?;
    tx.commit().await?;
    Ok(ok())
}

pub fn canonical_key(key: &str) -> Result<String, Error> {
    if key.len() > 8192 || key.chars().any(char::is_control) {
        return Err(Error::bad("公钥格式无效"));
    }
    if key.contains(['\n', '\r'])
        || ![
            "ssh-ed25519 ",
            "ssh-rsa ",
            "ecdsa-sha2-nistp256 ",
            "ecdsa-sha2-nistp384 ",
            "ecdsa-sha2-nistp521 ",
            "sk-ssh-ed25519@openssh.com ",
            "sk-ecdsa-sha2-nistp256@openssh.com ",
        ]
        .iter()
        .any(|p| key.starts_with(p))
    {
        return Err(Error::bad(
            "请粘贴单行 OpenSSH 公钥，不要提交私钥或命令选项",
        ));
    }
    let parsed =
        ssh_key::PublicKey::from_openssh(key).map_err(|_| Error::bad("OpenSSH 公钥格式无效"))?;
    let canonical = parsed
        .to_openssh()
        .map_err(|_| Error::bad("公钥格式无效"))?;
    Ok(canonical)
}
