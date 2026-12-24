use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use pinyin::ToPinyin;
use rand::{rngs::OsRng, seq::SliceRandom, Rng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[derive(Clone)]
pub struct App {
    pub pool: PgPool,
    #[cfg(feature = "services")]
    pub svc: lab_services::api::ServiceState,
    pub bootstrap: Arc<Vec<u8>>,
    pub sites: crate::sites::Sites,
    #[cfg(feature = "sso")]
    pub secure: bool,
    pub(crate) protection: Arc<Mutex<crate::login_protection::Protection>>,
    pub(crate) lim: Arc<Mutex<crate::traffic_limit::Limiter>>,
    pub hash_slots: Arc<tokio::sync::Semaphore>,
    pub dummy_hash: Arc<String>,
}
pub type J = Json<Value>;
pub type R = Result<J, Error>;
pub type Tx<'a> = Transaction<'a, Postgres>;
#[derive(Debug)]
pub struct Error(pub StatusCode, pub &'static str, pub &'static str, Option<u64>);
impl Error {
    pub fn new(s: u16, c: &'static str, m: &'static str) -> Self {
        Self(StatusCode::from_u16(s).unwrap(), c, m, None)
    }
    pub fn bad(m: &'static str) -> Self {
        Self::new(422, "invalid", m)
    }
    pub fn unauth() -> Self {
        Self::new(401, "unauthenticated", "请先登录或重新登录")
    }
    pub fn forbidden() -> Self {
        Self::new(403, "forbidden", "无权执行此操作")
    }
    pub fn missing() -> Self {
        Self::new(404, "not_found", "记录不存在")
    }
    pub fn conflict(m: &'static str) -> Self {
        Self::new(409, "conflict", m)
    }
    pub fn internal() -> Self {
        Self::new(500, "internal", "操作未完成，请稍后重试")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut error = json!({"code":self.1,"message":self.2});
        if let Some(seconds) = self.3 {
            error["retry_after"] = json!(seconds);
        }
        let mut response = (self.0, Json(json!({"error":error}))).into_response();
        if let Some(seconds) = self.3 {
            response.headers_mut().insert(axum::http::header::RETRY_AFTER, seconds.into());
        }
        response
    }
}
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        match e {
            sqlx::Error::RowNotFound => Self::missing(),
            sqlx::Error::Database(ref db)
                if db.is_unique_violation()
                    && matches!(
                        db.constraint(),
                        Some("users_login_casefold" | "users_username_key")
                    ) =>
            {
                Self::new(
                    409,
                    "username_taken",
                    "此用户名不可用，请刷新建议或选择其他名称",
                )
            }
            sqlx::Error::Database(ref db) if db.is_unique_violation() => {
                Self::conflict("记录重复，请检查用户名、邮箱或待审申请")
            }
            sqlx::Error::Database(ref db)
                if db.is_foreign_key_violation() || db.is_check_violation() =>
            {
                Self::bad("关联数据不存在或无效")
            }
            _ => Self::internal(),
        }
    }
}
pub fn token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
pub fn digest(t: &str) -> Vec<u8> {
    Sha256::digest(t.as_bytes()).to_vec()
}
pub fn hash_sync(p: &str) -> Result<String, Error> {
    Argon2::default()
        .hash_password(p.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|x| x.to_string())
        .map_err(|_| Error::internal())
}
pub async fn hash(s: &App, p: String) -> Result<String, Error> {
    let permit = s
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::new(429, "busy", "请稍后重试"))?;
    tokio::task::spawn_blocking(move || {
        let _p = permit;
        let p = zeroize::Zeroizing::new(p);
        hash_sync(&p)
    })
    .await
    .map_err(|_| Error::internal())?
}
pub async fn verify(s: &App, p: String, h: String) -> Result<bool, Error> {
    let permit = s
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::new(429, "busy", "请稍后重试"))?;
    tokio::task::spawn_blocking(move || {
        let _p = permit;
        let p = zeroize::Zeroizing::new(p);
        PasswordHash::new(&h).ok().is_some_and(|parsed| {
            Argon2::default()
                .verify_password(p.as_bytes(), &parsed)
                .is_ok()
        })
    })
    .await
    .map_err(|_| Error::internal())
}
pub fn suggest_password() -> String {
    let sets: [&[u8]; 4] = [
        b"ABCDEFGHJKLMNPQRSTUVWXYZ",
        b"abcdefghijkmnopqrstuvwxyz",
        b"23456789",
        b"!@#$%&*+-=?",
    ];
    let all = sets.concat();
    let mut rng = OsRng;
    let mut v: Vec<u8> = sets.iter().map(|s| s[rng.gen_range(0..s.len())]).collect();
    v.extend((0..8).map(|_| all[rng.gen_range(0..all.len())]));
    v.shuffle(&mut rng);
    String::from_utf8(v).unwrap()
}
pub fn suggest_name(n: &str) -> String {
    let mut out = String::new();
    for c in n.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if c.is_whitespace() || c == '_' {
            if !out.ends_with('_') {
                out.push('_');
            }
        } else if let Some(p) = c.to_pinyin() {
            out.push_str(p.plain());
        }
    }
    out.trim_matches('_').chars().take(60).collect()
}
pub fn valid_username(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        && n.as_bytes()[0].is_ascii_alphanumeric()
}
pub fn check_pass(p: &str) -> Result<(), Error> {
    if !(12..=200).contains(&p.len())
        || !p.chars().any(|c| c.is_ascii_lowercase())
        || !p.chars().any(|c| c.is_ascii_uppercase())
        || !p.chars().any(|c| c.is_ascii_digit())
        || !p.chars().any(|c| c.is_ascii_punctuation())
    {
        return Err(Error::bad("密码至少 12 位并包含大小写字母、数字和符号"));
    }
    Ok(())
}
pub fn secret<'a>(v: &'a Value, k: &str) -> Result<&'a str, Error> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 200 && !s.chars().any(char::is_control))
        .ok_or_else(|| Error::bad("密码不能为空或过长"))
}
pub fn txt<'a>(v: &'a Value, k: &str, max: usize) -> Result<&'a str, Error> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|a| !a.is_empty() && a.len() <= max && !a.contains('\0'))
        .ok_or_else(|| Error::bad("缺少必填字段或内容过长"))
}
pub fn email(s: &str) -> bool {
    let Some((l, d)) = s.split_once('@') else {
        return false;
    };
    !l.is_empty()
        && d.contains('.')
        && !d.contains('@')
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        && s.len() <= 254
}
pub fn ids(v: &Value, k: &str) -> Result<Vec<i64>, Error> {
    let Some(a) = v.get(k) else { return Ok(vec![]) };
    let ar = a
        .as_array()
        .filter(|l| l.len() <= 2000)
        .ok_or_else(|| Error::bad("资源列表无效"))?;
    let mut n = ar
        .iter()
        .map(|n| {
            n.as_i64()
                .filter(|i| *i > 0)
                .ok_or_else(|| Error::bad("资源标识无效"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    n.sort();
    n.dedup();
    Ok(n)
}
pub fn list(v: Vec<Value>) -> J {
    Json(json!({"items":v}))
}
pub fn ok() -> J {
    Json(json!({"ok":true}))
}
pub fn cookie_token<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut matches = h
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(k, _)| *k == name);
    let (_, t) = matches.next()?;
    (matches.next().is_none()
        && t.len() == 64
        && t.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(t)
}
pub async fn actor(s: &App, h: &HeaderMap) -> Result<(i64, String), Error> {
    let (id,role,pending,password_pending)=session_actor(s,h).await?;
    if password_pending {return Err(crate::password_policy::required_error());}
    if pending {return Err(Error::forbidden());}
    Ok((id,role))
}
pub async fn session_actor(s: &App, h: &HeaderMap) -> Result<(i64, String, bool, bool), Error> {
    let site = s.sites.resolve(h).ok_or_else(Error::forbidden)?;
    let t = cookie_token(h, site.cookie_name()).ok_or_else(Error::unauth)?;
    sqlx::query_as("SELECT u.id,u.role,u.require_verified_email AND NOT u.email_verified,COALESCE((SELECT p.password_change_required FROM portal_local_password_status p WHERE p.id=u.id),false) FROM sessions k JOIN users u ON u.id=k.user_id WHERE k.token_digest=$1 AND (k.site_key=$2 OR ($3 AND k.site_key IS NULL)) AND k.expires_at>now() AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)").bind(digest(t)).bind(site.key()).bind(s.sites.legacy_root()).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)
}
pub async fn administrator(s: &App, h: &HeaderMap) -> Result<i64, Error> {
    let (a, r) = actor(s, h).await?;
    if r == "admin" {
        Ok(a)
    } else {
        Err(Error::forbidden())
    }
}
pub fn session_user_sql() -> &'static str {
    if cfg!(feature = "services") {
        "SELECT to_jsonb(p)||jsonb_build_object('verification_required',(SELECT require_verified_email AND NOT email_verified FROM users WHERE id=p.id),'has_avatar',EXISTS(SELECT 1 FROM service_objects av WHERE av.owner_user=p.id),'contact_email_verified',EXISTS(SELECT 1 FROM users u WHERE u.id=p.id AND u.contact_email_verified_at IS NOT NULL))||COALESCE((SELECT to_jsonb(pw)-'id' FROM portal_local_password_status pw WHERE pw.id=p.id),jsonb_build_object('password_change_required',false,'password_expires_at',NULL,'password_change_reason',NULL)) FROM public_users p WHERE id=$1"
    } else {
        "SELECT to_jsonb(p)||jsonb_build_object('verification_required',(SELECT require_verified_email AND NOT email_verified FROM users WHERE id=p.id),'contact_email_verified',EXISTS(SELECT 1 FROM users u WHERE u.id=p.id AND u.contact_email_verified_at IS NOT NULL))||COALESCE((SELECT to_jsonb(pw)-'id' FROM portal_local_password_status pw WHERE pw.id=p.id),jsonb_build_object('password_change_required',false,'password_expires_at',NULL,'password_change_reason',NULL)) FROM public_users p WHERE id=$1"
    }
}
pub async fn user_json(s: &App, id: i64) -> Result<Value, Error> {
    Ok(sqlx::query_scalar(session_user_sql()).bind(id).fetch_one(&s.pool).await?)
}
pub async fn audit(
    tx: &mut Tx<'_>,
    who: Option<i64>,
    action: &str,
    target: impl ToString,
) -> Result<(), Error> {
    let (ip,agent)=crate::client::request_client();
    sqlx::query("INSERT INTO audit(actor_id,action,target,source_ip,client) VALUES($1,$2,$3,$4::text::inet,$5)")
        .bind(who)
        .bind(action)
        .bind(target.to_string())
        .bind(ip).bind(agent).execute(&mut **tx)
        .await?;
    Ok(())
}
pub fn check_login_ip(s: &App, ip: std::net::SocketAddr) -> Result<(), Error> {
    if let Some(seconds) = s.protection.lock().map_err(|_| Error::internal())?.retry_after(ip.ip(), Instant::now()) {
        return Err(Error(StatusCode::TOO_MANY_REQUESTS, "login_blocked",
            "此 IP 的登录失败次数过多，已暂时封禁。", Some(seconds)));
    }
    Ok(())
}

pub fn login_failure(s: &App, ip: std::net::SocketAddr, error: Error) -> Error {
    if let Ok(mut limiter) = s.protection.lock() {
        limiter.failed_login(ip.ip(), Instant::now());
    }
    check_login_ip(s, ip).err().unwrap_or(error)
}

pub fn throttle(s: &App, key: String, max: usize, seconds: u64) -> Result<(), Error> {
    let mut limiter = s.lim.lock().map_err(|_| Error::internal())?;
    if !limiter.allow(key, max, Duration::from_secs(seconds), Instant::now()) {
        return Err(Error::new(429, "rate_limited", "请求太频繁"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(suggest_name("李田所"), "litiansuo");
        assert_eq!(suggest_name(" Jane  Doe "), "jane_doe");
    }
    #[test]
    fn pass() {
        for _ in 0..128 {
            let p = suggest_password();
            assert_eq!(p.len(), 12);
            assert!(check_pass(&p).is_ok());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementScope {
    Global(i64),
    Department { actor: i64, department: i64 },
    Lab { actor: i64, department: i64, lab: i64 },
}
impl ManagementScope {
    pub fn actor(self) -> i64 {
        match self {
            Self::Global(id) => id,
            Self::Department { actor, .. } | Self::Lab { actor, .. } => actor,
        }
    }
    pub fn department(self) -> Option<i64> {
        match self {
            Self::Global(_) => None,
            Self::Department { department, .. } | Self::Lab { department, .. } => Some(department),
        }
    }
    pub fn lab(self) -> Option<i64> {
        match self {
            Self::Lab { lab, .. } => Some(lab),
            _ => None,
        }
    }
}
/// Fail closed: global is an explicit role, never a NULL department. Scope is freshly read from
/// the database for this session, never from request payload, group membership or OIDC claims.
pub async fn management_scope(s: &App, h: &HeaderMap) -> Result<ManagementScope, Error> {
    let site = s.sites.resolve(h).ok_or_else(Error::forbidden)?;
    let t = cookie_token(h, site.cookie_name()).ok_or_else(Error::unauth)?;
    let (id,role,dep,lab):(i64,String,Option<i64>,Option<i64>)=sqlx::query_as("SELECT u.id,u.role,u.department_id,l.id FROM sessions k JOIN users u ON u.id=k.user_id LEFT JOIN labs l ON l.id=u.lab_id AND l.department_id=u.department_id AND l.active WHERE (u.email_verified OR NOT u.require_verified_email) AND k.token_digest=$1 AND (k.site_key=$2 OR ($3 AND k.site_key IS NULL)) AND k.expires_at>now() AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date)").bind(digest(t)).bind(site.key()).bind(s.sites.legacy_root()).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    scope_for(id, &role, dep, lab)
}
pub(crate) fn scope_for(id:i64, role:&str, dep:Option<i64>, lab:Option<i64>) -> Result<ManagementScope,Error> {
    match (role, dep, lab) {
        ("admin", _, _) => Ok(ManagementScope::Global(id)),
        ("lab_admin",Some(department),Some(lab))=>Ok(ManagementScope::Lab{actor:id,department,lab}),
        ("department_admin", Some(d), _) => Ok(ManagementScope::Department {
            actor: id,
            department: d,
        }),
        _ => Err(Error::forbidden()),
    }
}
