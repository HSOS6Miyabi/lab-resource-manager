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
type Identity = (i64, String, Option<String>, bool, i64);
type VerifiedLogin = (Identity, Option<zeroize::Zeroizing<String>>, Option<i64>);

fn login_input(v: &Value) -> Result<(&str, String), Error> {
    // Keep the username field for old clients. Only the new email branch is
    // case-insensitive; existing directory usernames keep their exact spelling.
    let identifier = txt(v, "username", 254).map_err(|_| Error::unauth())?;
    let pass = v
        .get("password")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 200)
        .ok_or_else(Error::unauth)?
        .to_owned();

    Ok((identifier, pass))
}

async fn verify_portal_credentials(
    s: &App, ip: SocketAddr, identifier: &str, pass: String, term_recovery: bool, require_directory_reset: bool,
) -> Result<VerifiedLogin, Error> {
    let by_email = identifier.contains('@');
    check_login_ip(s, ip)?;
    throttle(s, format!("login:{}", ip.ip()), 180, 60)?;
    // Exact original ordinary lookup predicates; the recovery cohort ends
    // here unless it passes the same identity proof and a separate session gate.
    let (u, recovery_epoch) = if term_recovery {
        let identity_sql = if by_email {
            "SELECT id,username,password_hash,(migrated OR directory_managed),auth_epoch,term_recovery_epoch FROM users WHERE lower(email)=lower($1) AND NOT directory_contact_only AND state='active' AND expires_on < (now() AT TIME ZONE 'UTC')::date"
        } else {
            "SELECT id,username,password_hash,(migrated OR directory_managed),auth_epoch,term_recovery_epoch FROM users WHERE username=$1 AND state='active' AND expires_on < (now() AT TIME ZONE 'UTC')::date"
        };
        type RenewalIdentity = (i64, String, Option<String>, bool, i64, i64);
        let row: Option<RenewalIdentity> = sqlx::query_as(identity_sql)
            .bind(identifier).fetch_optional(&s.pool).await?;
        match row {
            Some((id, name, hash, directory, epoch, recovery)) => (Some((id, name, hash, directory, epoch)), Some(recovery)),
            None => (None, None),
        }
    } else {
        let identity_sql = if by_email {
            "SELECT id,username,password_hash,(migrated OR directory_managed),auth_epoch FROM users WHERE lower(email)=lower($1) AND NOT directory_contact_only AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)"
        } else {
            "SELECT id,username,password_hash,(migrated OR directory_managed),auth_epoch FROM users WHERE username=$1 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)"
        };
        let ordinary: Option<Identity> = sqlx::query_as(identity_sql)
            .bind(identifier).fetch_optional(&s.pool).await?;
        (ordinary, None)
    };
    // Successful lookups share the same login budget across both spellings.
    let missing_key;
    let throttle_key = if let Some((_, name, _, _, _)) = &u {
        name.as_str()
    } else if by_email {
        missing_key = identifier.to_lowercase();
        missing_key.as_str()
    } else {
        identifier
    };
    throttle(
        s,
        format!("login-name:{}", hex::encode(digest(throttle_key))),
        30,
        300,
    )?;
    let h = u
        .as_ref()
        .and_then(|u| u.2.clone())
        .unwrap_or_else(|| s.dummy_hash.as_ref().clone());
    let maybe_provision =
        if !term_recovery && u.as_ref().is_some_and(|x| !x.3) && std::env::var_os("LAB_IDENTITY_SOCKET").is_some() {
            Some(zeroize::Zeroizing::new(pass.clone()))
        } else {
            None
        };
    let valid = if let Some((_, name, _, true, _)) = &u {
        let result = crate::directory::verify_login(name, &pass).await;
        if let Err(e) = &result {
            if e.1 == "directory_password_change_required" {
                if require_directory_reset {
                    return Ok((u.ok_or_else(Error::unauth)?, None, recovery_epoch));
                }
                return Err(result.unwrap_err());
            }
        }
        if by_email && !matches!(&result, Ok(true)) {
            // Do not reveal an address's association with LDAP when bind is
            // rejected or the directory is offline. Username login keeps its
            // existing directory-outage diagnostic.
            let _ = verify(s, pass, s.dummy_hash.as_ref().clone()).await?;
            false
        } else {
            result?
        }
    } else {
        verify(s, pass, h).await?
    };
    let Some(identity) = u else {
        return Err(login_failure(s, ip, Error::unauth()));
    };
    if !valid {
        return Err(login_failure(s, ip, Error::unauth()));
    }
    if require_directory_reset {
        return Err(Error::unauth());
    }

    Ok((identity, maybe_provision, recovery_epoch))
}

pub fn session_seconds(remember_me: bool) -> i32 {
    if remember_me { 30 * 24 * 3600 } else { 12 * 3600 }
}

pub async fn login(
    State(s): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(v): J,
) -> Result<Response, Error> {

    let (identifier, pass) = login_input(&v)?;
    let lifetime = session_seconds(v["remember_me"] == true);
    let by_email = identifier.contains('@');
    let ((id, _, expected_hash, _, epoch), maybe_provision, _) =
        verify_portal_credentials(&s, ip, identifier, pass, false, false).await?;
    let t = token();
    let mut tx = s.pool.begin().await?;
    // Recheck the alias under the same row lock that protects session
    // creation: a verification/address change can race password checking.
    let still:Option<i64>=sqlx::query_scalar("SELECT id FROM users WHERE id=$1 AND auth_epoch=$2 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date) AND ($3::text IS NULL OR (NOT directory_contact_only AND lower(email)=lower($3))) FOR SHARE")
        .bind(id).bind(epoch).bind(by_email.then_some(identifier)).fetch_optional(&mut *tx).await?;
    if still.is_none() {
        return Err(Error::unauth());
    }
    sqlx::query("INSERT INTO sessions(token_digest,user_id,expires_at,site_key) VALUES($1,$2,now()+make_interval(secs => $4::int),$3)")
        .bind(digest(&t))
        .bind(id)
        .bind(site.key())
        .bind(lifetime)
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
        session_cookie(&site, &t, lifetime).parse().unwrap(),
    );
    Ok(r)
}
pub fn session_cookie(site: &Site, token: &str, lifetime: i32) -> String {
    format!(
        "{}={}; Max-Age={}; Path={}; SameSite=Strict; HttpOnly{}",
        site.cookie_name(),
        token,
        lifetime,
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
        session_cookie(&site, "", 0).parse().unwrap(),
    );
    Ok(r)
}
pub async fn me(State(s): State<App>, h: HeaderMap) -> R {
    let (id, _, _, _) = session_actor(&s, &h).await?;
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
    let directory = if name.is_some() && crate::directory_editor::enabled() {
        Some(crate::directory_editor::lock_user(&mut tx,id).await?)
    } else { None };
    sqlx::query("UPDATE users SET real_name=COALESCE($1,real_name),shell=CASE WHEN $2 THEN $3 ELSE shell END WHERE id=$4").bind(name).bind(v.get("shell").is_some()).bind(shell).bind(id).execute(&mut *tx).await?;
    audit(&mut tx, Some(id), "profile.updated", id).await?;
    if let Some(req) = directory {
        crate::directory_editor::sync_profile(&mut tx,id,req,&json!({"real_name":true})).await?;
    }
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
pub async fn directory_reset(
    State(s): State<App>, ConnectInfo(ip): ConnectInfo<SocketAddr>, Json(v): J,
) -> R {
    let identifier = txt(&v,"username",254)?;
    let old = secret(&v,"current_password")?;
    let p = secret(&v,"new_password")?;
    check_pass(p)?;
    if old == p { return Err(Error::bad("新密码必须与当前密码不同")); }
    let expired = v["term_recovery"] == true;
    let ((id, username, _, _, _), _, _) =
        verify_portal_credentials(&s, ip, identifier, old.to_owned(), expired, true).await?;
    throttle(&s, format!("pw:{id}"), 15, 900)?;
    update_directory_password(&s, id, &username, old, p).await
}

async fn update_directory_password(s: &App, id: i64, username: &str, old: &str, p: &str) -> R {
    let smb = crate::directory::change_password(username, old, p).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE users SET password_changed=true,auth_epoch=auth_epoch+1,smb_state=$2 WHERE id=$1 AND (migrated OR directory_managed)").bind(id).bind(smb).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(id), "directory.password_changed", id).await?;
    tx.commit().await?;
    Ok(ok())
}

pub async fn password(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    // An authenticated restricted portal session may only complete its own password change.
    let (id, _, email_pending, password_pending) = session_actor(&s, &h).await?;
    if email_pending && !password_pending { return Err(Error::forbidden()); }
    throttle(&s, format!("pw:{id}"), 15, 900)?;
    let old = secret(&v, "current_password")?;
    let p = secret(&v, "new_password")?;
    check_pass(p)?;
    if old==p { return Err(Error::bad("新密码必须与当前密码不同")); }
    let (current, migrated, username): (Option<String>, bool, String) = sqlx::query_as(
        "SELECT password_hash,(migrated OR directory_managed),username FROM users WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&s.pool)
    .await?;
    if migrated {
        return update_directory_password(&s, id, &username, old, p).await;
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
        "UPDATE users SET password_hash=$1,password_changed=true,password_force_change=false WHERE id=$2 AND password_hash=$3 AND NOT migrated AND NOT directory_managed AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)",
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
/// Application terms must be chosen explicitly. JSON null is unlimited; a
/// missing field is an incomplete form, never an implicit lifetime account.
pub fn requested_term(v: &Value) -> Result<Option<NaiveDate>, Error> {
    match v.get("expires_on") {
        None => Err(Error::bad("请选择预计使用时长或不限期")),
        Some(Value::Null) => Ok(None),
        Some(_) => expiration(v).map(Some),
    }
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
pub(crate) const LEVELS: &[&str] = &["undergraduate", "graduate", "teacher", "contractor", "other"];
pub(crate) async fn snapshot(tx: &mut Tx<'_>, v: &Value, department: Option<i64>) -> Result<Value, Error> {
    let real = txt(v, "real_name", 200)?;
    let mail = txt(v, "email", 254)?;
    if !email(mail) {
        return Err(Error::bad("邮箱格式无效"));
    }
    let level = txt(v, "student_level", 20)?;
    if !LEVELS.contains(&level) {
        return Err(Error::bad("请选择学生类别"));
    }
    let lab = match (department, v.get("lab_id")) {
        (None, None | Some(Value::Null)) => None,
        (None, _) => return Err(Error::bad("没有所属部门，不能选择课题组")),
        (Some(_), Some(l)) => Some(
            l.as_i64()
                .filter(|id| *id > 0)
                .ok_or_else(|| Error::bad("请选择本部门课题组"))?,
        ),
        (Some(_), None) => return Err(Error::bad("请选择本部门课题组")),
    };
    let name = if let Some(lab) = lab {
        let name: String = sqlx::query_scalar(
            "SELECT name FROM labs WHERE id=$1 AND active AND department_id=$2 FOR SHARE",
        )
        .bind(lab)
        .bind(department)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| Error::bad("请选择本部门启用的课题组"))?;
        Some(name)
    } else {
        None
    };
    let (number, year) = student_meta(v)?;
    Ok(
        json!({"student_number":number,"enrollment_year":year,"real_name":real,"email":mail.to_lowercase(),"student_level":level,"lab_id":lab,"lab_name":name,"expires_on":requested_term(v)?,"reason":txt(v,"reason",6000)?}),
    )
}
pub async fn apply(
    State(s): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(mut v): J,
) -> R {
    if !v.is_object() {return Err(Error::bad("申请信息格式无效"));}
    throttle(&s, format!("application:{}", ip.ip()), 40, 3600)?;
    if v.get("department_id").is_some() || v.get("department_name").is_some() {
        return Err(Error::bad("部门由邀请确定，不可填写"));
    }
    let mut tx = s.pool.begin().await?;
    let (invite, dep, name, _, lab) =
        crate::invitations::checked(&mut tx, v["invite_token"].as_str()).await?;
    if let Some(lab)=lab {
        if v.get("lab_id").is_some_and(|value|!value.is_null() && value.as_i64()!=Some(lab)){return Err(Error::forbidden());}
        v["lab_id"]=json!(lab);
    }
    let mut form = snapshot(&mut tx, &v, Some(dep)).await?;
    let policy:String=sqlx::query_scalar("SELECT invite_email_policy FROM settings WHERE id=1").fetch_one(&mut *tx).await?;
    let confirmation_issued_at:Option<chrono::DateTime<chrono::Utc>>=if policy=="before" {
        #[cfg(feature="services")]
        {
            let proof=s.svc.email_proof(txt(&v,"email_proof",2048)?).ok()
                .filter(|p|p.purpose=="invite" && p.id==invite && Some(p.address.as_str())==form["email"].as_str())
                .ok_or_else(||Error::bad("请重新验证此邀请所用的邮箱"))?;
            proof.invite_issued_at()
        }
        #[cfg(not(feature="services"))]
        return Err(Error::bad("邮件服务未启用"));
    } else {None};
    form["email_policy"]=json!(policy);
    form["department_id"] = json!(dep);
    form["department_name"] = json!(name);
    let id:Option<i64>=sqlx::query_scalar("INSERT INTO applications(kind,snapshot,department_id,invitation_id,email_confirmation_issued_at) VALUES('new',$1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING id").bind(&form).bind(dep).bind(invite).bind(&confirmation_issued_at).fetch_optional(&mut *tx).await?;
    if id.is_none() && confirmation_issued_at.is_some() && sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM applications WHERE invitation_id=$1 AND lower(snapshot->>'email')=$2 AND email_confirmation_issued_at=$3)").bind(invite).bind(form["email"].as_str()).bind(&confirmation_issued_at).fetch_one(&mut *tx).await? {
        return Err(Error::bad("此邮箱验证链接已用于提交申请"));
    }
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
    submit_renewal(s, id, v, None).await
}

async fn submit_renewal(s: App, id: i64, mut v: Value, recovery: Option<(Vec<u8>, String)>) -> R {
    if v.get("department_id").is_some() || v.get("invite_token").is_some() {
        return Err(Error::bad("延期不能变更部门"));
    }
    let mut tx = s.pool.begin().await?;
    let restricted = recovery.is_some();
    if let Some((token_digest, site_key)) = recovery {
        let mut snapshot_fields = sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_object('real_name',u.real_name,'email',u.email,'student_level',u.student_level,
                                      'lab_id',u.lab_id,'student_number',u.student_number,'enrollment_year',u.enrollment_year)
             FROM portal_term_recovery_sessions k JOIN users u ON u.id=k.user_id
             WHERE k.token_digest=$1 AND k.site_key=$2 AND u.id=$3 AND k.expires_at>now()
             AND u.auth_epoch=k.auth_epoch AND u.term_recovery_epoch=k.term_recovery_epoch AND u.state='active'
             AND u.expires_on < (now() AT TIME ZONE 'UTC')::date
             AND (NOT u.require_verified_email OR u.email_verified)
             AND NOT EXISTS(SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND p.password_change_required)
             FOR SHARE OF u,k",
        ).bind(token_digest).bind(site_key).bind(id).fetch_optional(&mut *tx).await?.ok_or_else(Error::unauth)?;
        let request = v.as_object().ok_or_else(|| Error::bad("延期申请格式无效"))?;
        if request.len() != 2 || !request.contains_key("reason") || !request.contains_key("expires_on") {
            return Err(Error::bad("仅可填写延期原因和申请期限"));
        }
        snapshot_fields["reason"] = request["reason"].clone();
        snapshot_fields["expires_on"] = request["expires_on"].clone();
        if snapshot_fields["lab_id"].is_null() { snapshot_fields.as_object_mut().unwrap().remove("lab_id"); }
        v = snapshot_fields;
    }
    let (dep,name):(Option<i64>,Option<String>)=sqlx::query_as("SELECT lab_membership(u.role,u.department_id),d.name FROM users u LEFT JOIN departments d ON d.id=lab_membership(u.role,u.department_id) WHERE u.id=$1 FOR SHARE OF u").bind(id).fetch_one(&mut *tx).await?;
    let mut form = if restricted {
        // Preserve existing directory records even when optional profile fields were never supplied.
        v["expires_on"] = json!(requested_term(&v)?);
        v["reason"] = json!(txt(&v, "reason", 6000)?);
        v["lab_name"] = json!(sqlx::query_scalar::<_,String>(
            "SELECT name FROM labs WHERE id=$1 AND department_id=$2")
            .bind(v["lab_id"].as_i64()).bind(dep).fetch_optional(&mut *tx).await?);
        v
    } else {
        snapshot(&mut tx, &v, dep).await?
    };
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

// Recovery is a separate protocol: its cookie and table are never used by actor(),
// provider sessions or resource access. No ordinary token is issued here.
fn term_cookie(site: &Site, value: &str) -> String {
    format!("{}_term={}; Max-Age={}; Path={}api/v1/account-term; SameSite=Strict; HttpOnly{}",
        site.cookie_name(), value, if value.is_empty() { 0 } else { 900 },
        site.cookie_path(), if site.secure() { "; Secure" } else { "" })
}

pub(crate) fn term_response(site: &Site, data: Value, cookie: Option<&str>) -> Response {
    let mut response = Json(data).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    if let Some(value) = cookie {
        response.headers_mut().insert(header::SET_COOKIE, term_cookie(site, value).parse().unwrap());
    }
    response
}

pub async fn term_login(
    State(s): State<App>, Extension(site): Extension<Site>, ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(v): J,
) -> Result<Response, Error> {
    let (identifier, pass) = login_input(&v)?;
    let ((id, _, _, _, epoch), _, recovery_epoch) = verify_portal_credentials(&s, ip, identifier, pass, true, false).await?;
    let recovery_epoch = recovery_epoch.ok_or_else(Error::unauth)?;
    let mut tx = s.pool.begin().await?;
    let (expiry, t) = issue_term_session(&mut tx, &site, id, epoch, recovery_epoch,
        TermIdentityProof::Password { email: identifier.contains('@').then_some(identifier) }).await?;
    tx.commit().await?;
    Ok(term_response(&site, json!({"expires_on": expiry, "status":"expired"}), Some(&t)))
}

pub(crate) enum TermIdentityProof<'a> {
    Password { email: Option<&'a str> },
    Passkey,
}

/// Call only after authoritative proof of identity. Recheck the restricted
/// policy under the same transaction as its caller's credential verification.
pub(crate) async fn issue_term_session(
    tx: &mut Tx<'_>, site: &Site, id: i64, epoch: i64, recovery_epoch: i64,
    proof: TermIdentityProof<'_>,
) -> Result<(String, String), Error> {
    let (email_identifier, passkey_proof) = match proof {
        TermIdentityProof::Password { email } => (email, false),
        TermIdentityProof::Passkey => (None, true),
    };
    let expiry: String = sqlx::query_scalar(
        "SELECT u.expires_on::text FROM users u WHERE u.id=$1 AND u.auth_epoch=$2 AND u.term_recovery_epoch=$4
         AND u.state='active' AND u.expires_on < (now() AT TIME ZONE 'UTC')::date
         AND ($3::text IS NULL OR (NOT u.directory_contact_only AND lower(u.email)=lower($3)))
         AND (NOT u.require_verified_email OR u.email_verified)
         AND NOT EXISTS(SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND p.password_change_required)
         AND (NOT $5::boolean OR (
             NOT u.migrated AND NOT u.directory_managed
             AND (u.password_hash IS NULL OR EXISTS(
                 SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND NOT p.password_change_required
             ))
         ))
         FOR SHARE OF u",
    ).bind(id).bind(epoch).bind(email_identifier).bind(recovery_epoch).bind(passkey_proof)
     .fetch_optional(&mut **tx).await?.ok_or_else(Error::unauth)?;
    let t = token();
    sqlx::query("INSERT INTO portal_term_recovery_sessions(token_digest,user_id,site_key,auth_epoch,term_recovery_epoch,expires_at)
                 VALUES($1,$2,$3,$4,$5,now()+interval '15 minutes')
                 ON CONFLICT(user_id,site_key) DO UPDATE SET token_digest=excluded.token_digest,
                 auth_epoch=excluded.auth_epoch,term_recovery_epoch=excluded.term_recovery_epoch,expires_at=excluded.expires_at")
        .bind(digest(&t)).bind(id).bind(site.key()).bind(epoch).bind(recovery_epoch).execute(&mut **tx).await?;
    audit(tx, Some(id), "auth.account_term_recovery", id).await?;
    Ok((expiry, t))
}

async fn term_identity(s: &App, h: &HeaderMap) -> Result<(Site, Vec<u8>, i64, String), Error> {
    let site = s.sites.resolve(h).ok_or_else(Error::forbidden)?.clone();
    let name = format!("{}_term", site.cookie_name());
    let key = digest(cookie_token(h, &name).ok_or_else(Error::unauth)?);
    let (id, expiry): (i64, String) = sqlx::query_as(
        "SELECT u.id,u.expires_on::text FROM portal_term_recovery_sessions k JOIN users u ON u.id=k.user_id
         WHERE k.token_digest=$1 AND k.site_key=$2 AND k.expires_at>now()
         AND u.auth_epoch=k.auth_epoch AND u.term_recovery_epoch=k.term_recovery_epoch AND u.state='active'
         AND u.expires_on < (now() AT TIME ZONE 'UTC')::date
         AND (NOT u.require_verified_email OR u.email_verified)
         AND NOT EXISTS(SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND p.password_change_required)",
    ).bind(&key).bind(site.key()).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    Ok((site,key,id,expiry))
}

pub async fn term_status(State(s): State<App>, h: HeaderMap) -> Result<Response, Error> {
    let (site, _, _, expiry) = term_identity(&s, &h).await?;
    Ok(term_response(&site, json!({"expires_on":expiry,"status":"expired"}), None))
}

// Separate additive, read-only view. Never grant an ordinary portal session,
// accept a caller-supplied owner ID, or expose application snapshots/reasons.
pub async fn term_renewals(State(s): State<App>, h: HeaderMap) -> Result<Response, Error> {
    let (site, key, id, _) = term_identity(&s, &h).await?;
    // Recheck the very same restricted session at the data read. Use the
    // existing owner/id index and stable recent-ID order; pending is computed
    // across the owner's own renewals even if it is older than the visible 20.
    let data: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'pending', EXISTS(SELECT 1 FROM applications a
                              WHERE a.owner_id=u.id AND a.kind='renewal' AND a.status='pending'),
            'items', COALESCE((
                SELECT jsonb_agg(q.item ORDER BY q.id DESC)
                FROM (
                    SELECT a.id, jsonb_build_object(
                        'id', a.id::text, 'status', a.status, 'submitted_at', a.submitted_at,
                        'decided_at', a.decided_at,
                        'requested_term_recorded', COALESCE((jsonb_typeof(a.snapshot->'expires_on')='null' OR (jsonb_typeof(a.snapshot->'expires_on')='string' AND (a.snapshot->>'expires_on') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')),false),
                        'requested_expires_on', CASE WHEN (jsonb_typeof(a.snapshot->'expires_on')='null' OR (jsonb_typeof(a.snapshot->'expires_on')='string' AND (a.snapshot->>'expires_on') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')) THEN a.snapshot->'expires_on' END,
                        'decision_term_recorded', a.status='approved' AND COALESCE((jsonb_typeof(a.decision_term->'expires_on')='null' OR (jsonb_typeof(a.decision_term->'expires_on')='string' AND (a.decision_term->>'expires_on') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')),false),
                        'decision_expires_on', CASE WHEN a.status='approved' AND (jsonb_typeof(a.decision_term->'expires_on')='null' OR (jsonb_typeof(a.decision_term->'expires_on')='string' AND (a.decision_term->>'expires_on') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$')) THEN a.decision_term->'expires_on' END
                    ) AS item
                    FROM applications a
                    WHERE a.owner_id=u.id AND a.kind='renewal'
                    ORDER BY a.id DESC LIMIT 20
                ) q
            ), '[]'::jsonb))
         FROM portal_term_recovery_sessions k JOIN users u ON u.id=k.user_id
         WHERE k.token_digest=$1 AND k.site_key=$2 AND u.id=$3 AND k.expires_at>now()
         AND u.auth_epoch=k.auth_epoch AND u.term_recovery_epoch=k.term_recovery_epoch AND u.state='active'
         AND u.expires_on < (now() AT TIME ZONE 'UTC')::date
         AND (NOT u.require_verified_email OR u.email_verified)
         AND NOT EXISTS(SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND p.password_change_required)",
    ).bind(key).bind(site.key()).bind(id).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    Ok(term_response(&site, data, None))
}

pub async fn term_renew(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let (site, key, id, _) = term_identity(&s, &h).await?;
    submit_renewal(s, id, v, Some((key, site.key()))).await
}

pub async fn term_logout(State(s): State<App>, Extension(site): Extension<Site>, h: HeaderMap) -> Result<Response, Error> {
    let name = format!("{}_term",site.cookie_name());
    if let Some(t) = cookie_token(&h, &name) {
        sqlx::query("DELETE FROM portal_term_recovery_sessions WHERE token_digest=$1 AND site_key=$2")
            .bind(digest(t)).bind(site.key()).execute(&s.pool).await?;
    }
    Ok(term_response(&site, json!({"ok":true}), Some("")))
}

#[cfg(test)]
mod term_session_tests {
    use super::*;
    #[test]
    fn recovery_cookie_is_isolated_from_normal_cookie_scope() {
        let sites = crate::sites::Sites::config("https://fixture.example.invalid", "/lab", "[]", true).unwrap();
        let site = sites.primary();
        let cookie = term_cookie(site, "temporary");
        assert!(cookie.starts_with(&format!("{}_term=", site.cookie_name())));
        assert!(cookie.contains("Path=/lab/api/v1/account-term;"));
        assert!(cookie.contains("Max-Age=900; Path=") && cookie.contains("SameSite=Strict"));
        assert!(cookie.ends_with("HttpOnly; Secure"));
        assert!(term_cookie(site, "").contains("Max-Age=0"));
    }
}
