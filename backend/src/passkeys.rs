//! Standard WebAuthn registration and discoverable portal login.
use crate::{accounts, core::*, sites::Site};
use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, DefaultBodyLimit, Path, State},
    http::{header, HeaderMap},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use webauthn_rs::prelude::*;

const LIMIT: i64 = 20;
const BODY_LIMIT: usize = 64 * 1024;
const REGISTER: &str = "register";
const LOGIN: &str = "login";

#[derive(Clone, Copy)]
enum LoginPurpose {
    Portal,
    TermRecovery,
}

impl LoginPurpose {
    fn restricted(self) -> bool {
        matches!(self, Self::TermRecovery)
    }

    fn binding(self, token: &str) -> Vec<u8> {
        match self {
            Self::Portal => digest(token),
            Self::TermRecovery => digest(&format!("account-term-passkey:{token}")),
        }
    }

    fn browser_cookie(self, site: &Site) -> String {
        let base = browser_name(site);
        match self {
            Self::Portal => base,
            Self::TermRecovery => format!("{base}_term"),
        }
    }
}
type H = Result<Response, Error>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    name: Option<String>,
    password: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finalize<C> {
    flow_id: String,
    credential: C,
    #[serde(default)]
    remember_me: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizeRegistration {
    flow_id: String,
    credential: RegisterPublicKeyCredential,
    name: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    password: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sorting {
    order: Option<String>,
}

type Flow = (Option<i64>, i64, Value, Option<String>);

fn json_body<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, Error> {
    input.map(|Json(v)| v).map_err(|err| {
        if err.status().as_u16() == 413 {
            Error::new(413, "too_large", "通行密钥请求超过大小限制")
        } else {
            Error::bad("通行密钥请求格式无效")
        }
    })
}
fn require_site(site: &Site, headers: Option<&HeaderMap>) -> Result<(String, Webauthn), Error> {
    if !site.secure() {
        return Err(Error::missing());
    }
    if headers.is_some_and(|h| {
        let mut o = h.get_all(header::ORIGIN).iter();
        o.next().and_then(|v| v.to_str().ok()) != Some(site.origin.as_str()) || o.next().is_some()
    }) {
        return Err(Error::forbidden());
    }
    let origin = Url::parse(&site.origin).map_err(|_| Error::internal())?;
    let rp = origin.host_str().ok_or_else(Error::internal)?.to_owned();
    let service = WebauthnBuilder::new(&rp, &origin)
        .map_err(|_| Error::internal())?
        .rp_name("Lab Resource Manager")
        .build()
        .map_err(|_| Error::internal())?;
    Ok((rp, service))
}
fn named(name: String) -> Result<String, Error> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err(Error::bad("请输入 1 至 60 字的通行密钥名称"));
    }
    Ok(name.to_owned())
}
fn explicit_name(name: Option<String>) -> Result<Option<String>, Error> {
    name.filter(|value| !value.trim().is_empty())
        .map(named)
        .transpose()
}

fn suggested_name(headers: &HeaderMap) -> String {
    const FALLBACK: &str = "此设备的通行密钥";
    let mut values = headers.get_all(header::USER_AGENT).iter();
    let Some(ua) = values.next().and_then(|value| value.to_str().ok()) else {
        return FALLBACK.into();
    };
    if values.next().is_some() || ua.len() > 512 || ua.bytes().any(|b| !(b' '..=b'~').contains(&b))
    {
        return FALLBACK.into();
    }
    // Display hint only; never fingerprint, echo, or store the original header.
    let platform = if ["iPhone", "iPad", "iPod"]
        .iter()
        .any(|token| ua.contains(token))
    {
        Some("iOS")
    } else if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("CrOS") {
        Some("ChromeOS")
    } else if ua.contains("Windows NT ") {
        Some("Windows")
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        Some("macOS")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    let browser = if ["Edg/", "EdgA/", "EdgiOS/"]
        .iter()
        .any(|token| ua.contains(token))
    {
        Some("Edge")
    } else if ua.contains("OPR/") || ua.contains("Opera/") {
        Some("Opera")
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        Some("Firefox")
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        Some("Chrome")
    } else if ua.contains("Version/") && ua.contains("Safari/") {
        Some("Safari")
    } else {
        None
    };
    match (platform, browser) {
        (Some(platform), Some(browser)) => format!("{platform} · {browser} 通行密钥"),
        (Some(label), None) | (None, Some(label)) => format!("{label} 通行密钥"),
        (None, None) => FALLBACK.into(),
    }
}

fn ceremony_name(explicit: Option<String>, remembered: Option<String>) -> Result<String, Error> {
    explicit_name(explicit)?
        .or(remembered)
        .ok_or_else(Error::internal)
}

fn valid_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn browser_name(site: &Site) -> String {
    format!("lab_passkey_{}", &hex::encode(digest(&site.key()))[..16])
}
fn cannot_verify() -> Error {
    Error::new(
        401,
        "passkey_not_verified",
        "通行密钥验证未通过，请重新开始",
    )
}
fn reauthorization() -> Error {
    Error::new(
        403,
        "passkey_reauthentication_required",
        "请重新验证当前登录方式",
    )
}
async fn principal(app: &App, h: &HeaderMap, site: &Site) -> Result<(i64, Vec<u8>), Error> {
    let (id, _) = actor(app, h).await?;
    let t = cookie_token(h, site.cookie_name()).ok_or_else(Error::unauth)?;
    let pin = digest(t);
    let live = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM sessions
        WHERE token_digest=$1 AND user_id=$2 AND site_key=$3 AND expires_at>now())",
    )
    .bind(&pin)
    .bind(id)
    .bind(site.key())
    .fetch_one(&app.pool)
    .await?;
    if !live {
        return Err(Error::unauth());
    }
    Ok((id, pin))
}
async fn active_session(tx: &mut Tx<'_>, site: &Site, id: i64, pin: &[u8]) -> Result<bool, Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT user_id FROM sessions
        WHERE token_digest=$1 AND user_id=$2 AND site_key=$3 AND expires_at>now() FOR SHARE",
    )
    .bind(pin)
    .bind(id)
    .bind(site.key())
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}
async fn snapshot_user(
    app: &App,
    id: i64,
) -> Result<(i64, String, String, Option<String>, bool), Error> {
    sqlx::query_as("SELECT auth_epoch,username,real_name,password_hash,(migrated OR directory_managed)
        FROM users WHERE id=$1 AND state='active' AND (expires_on IS NULL OR expires_on >= (now() AT TIME ZONE 'UTC')::date)")
        .bind(id).fetch_optional(&app.pool).await?.ok_or_else(Error::unauth)
}
async fn manage_authority(
    app: &App,
    id: i64,
    session: &[u8],
    password: Option<String>,
    ip: SocketAddr,
) -> Result<(i64, bool, String, String), Error> {
    let (epoch, username, display, hash, directory) = snapshot_user(app, id).await?;
    if let Some(password) = password {
        throttle(app, format!("passkey-manage:{}:{}", id, ip.ip()), 12, 300)?;
        if password.is_empty() || password.len() > 200 {
            return Err(reauthorization());
        }
        let valid = if directory {
            matches!(
                crate::directory::verify_login(&username, &password).await,
                Ok(true)
            )
        } else if let Some(hash) = hash {
            verify(app, password, hash).await?
        } else {
            false
        };
        if !valid {
            return Err(reauthorization());
        }
        return Ok((epoch, true, username, display));
    }
    let fresh = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
        SELECT 1 FROM portal_passkey_session_proof WHERE session_digest=$1 AND auth_epoch=$2
        AND verified_at>now()-interval '5 minutes')",
    )
    .bind(session)
    .bind(epoch)
    .fetch_one(&app.pool)
    .await?;
    if !fresh {
        return Err(reauthorization());
    }
    Ok((epoch, false, username, display))
}
async fn locked_user(tx: &mut Tx<'_>, id: i64, epoch: i64) -> Result<bool, Error> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT id FROM users WHERE id=$1 AND auth_epoch=$2 AND state='active'
        AND (expires_on IS NULL OR expires_on >= (now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=users.id AND pp.password_change_required) FOR UPDATE",
    )
    .bind(id)
    .bind(epoch)
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}
async fn stored_credentials(app: &App, id: i64, rp: &str) -> Result<Vec<Passkey>, Error> {
    let rows = sqlx::query_scalar::<_, Value>(
        "SELECT credential FROM portal_passkey
        WHERE user_id=$1 AND rp_id=$2 ORDER BY id LIMIT 21",
    )
    .bind(id)
    .bind(rp)
    .fetch_all(&app.pool)
    .await?;
    if rows.len() > LIMIT as usize {
        return Err(Error::internal());
    }
    rows.into_iter()
        .map(|v| serde_json::from_value(v).map_err(|_| Error::internal()))
        .collect()
}
async fn save_flow(
    app: &App,
    flow_id: &str,
    binding: &[u8],
    purpose: &str,
    site: &Site,
    rp: &str,
    user: Option<i64>,
    epoch: i64,
    state: Value,
    label: Option<&str>,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO portal_passkey_flow
         (flow_digest,binding,purpose,site_key,rp_id,user_id,auth_epoch,private_state,label,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,now()+interval '2 minutes')
         ON CONFLICT(binding,purpose,site_key) DO UPDATE SET flow_digest=EXCLUDED.flow_digest,
          rp_id=EXCLUDED.rp_id,user_id=EXCLUDED.user_id,auth_epoch=EXCLUDED.auth_epoch,
          private_state=EXCLUDED.private_state,label=EXCLUDED.label,expires_at=EXCLUDED.expires_at")
        .bind(digest(flow_id)).bind(binding).bind(purpose).bind(site.key()).bind(rp)
        .bind(user).bind(epoch).bind(state).bind(label).execute(&app.pool).await?;
    Ok(())
}
async fn take_flow(
    app: &App,
    flow_id: &str,
    binding: &[u8],
    purpose: &str,
    site: &Site,
    rp: &str,
    owner: Option<i64>,
) -> Result<Flow, Error> {
    if !valid_token(flow_id) {
        return Err(cannot_verify());
    }
    sqlx::query_as(
        "DELETE FROM portal_passkey_flow WHERE flow_digest=$1 AND binding=$2
       AND purpose=$3 AND site_key=$4 AND rp_id=$5 AND expires_at>now()
       AND ($6::bigint IS NULL OR user_id=$6) RETURNING user_id,auth_epoch,private_state,label",
    )
    .bind(digest(flow_id))
    .bind(binding)
    .bind(purpose)
    .bind(site.key())
    .bind(rp)
    .bind(owner)
    .fetch_optional(&app.pool)
    .await?
    .ok_or_else(cannot_verify)
}
async fn begin_login(
    Extension(purpose): Extension<LoginPurpose>,
    State(app): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    input: Result<Json<Login>, JsonRejection>,
) -> H {
    let (rp, service) = require_site(&site, Some(&headers))?;
    throttle(&app, format!("passkey-login:{}", ip.ip()), 120, 60)?;
    let Login { username } = json_body(input)?;
    let hint = username.as_deref().map(str::trim).filter(|v| !v.is_empty());
    if hint.is_some_and(|v| v.len() > 254 || v.chars().any(char::is_control)) {
        return Err(cannot_verify());
    }
    let (mut options, state) = service
        .start_discoverable_authentication()
        .map_err(|_| Error::internal())?;
    options.mediation = None;
    let flow_id = token();
    let browser = purpose.browser_cookie(&site);
    let bound = cookie_token(&headers, &browser)
        .filter(|s| valid_token(s))
        .map(str::to_owned)
        .unwrap_or_else(token);
    save_flow(
        &app,
        &flow_id,
        &purpose.binding(&bound),
        LOGIN,
        &site,
        &rp,
        None,
        0,
        serde_json::to_value(state).map_err(|_| Error::internal())?,
        hint,
    )
    .await?;
    let mut message = serde_json::to_value(options).map_err(|_| Error::internal())?;
    message["flow_id"] = json!(flow_id);
    let mut res = Json(message).into_response();
    let cookie = format!(
        "{}={}; Path={}; Max-Age=180; Secure; HttpOnly; SameSite=Strict",
        browser,
        bound,
        site.cookie_path()
    );
    res.headers_mut().insert(
        header::SET_COOKIE,
        cookie.parse().map_err(|_| Error::internal())?,
    );
    Ok(res)
}
async fn finish_login(
    Extension(purpose): Extension<LoginPurpose>,
    State(app): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    input: Result<Json<Finalize<PublicKeyCredential>>, JsonRejection>,
) -> H {
    let (rp, service) = require_site(&site, Some(&headers))?;
    throttle(&app, format!("passkey-login-finish:{}", ip.ip()), 120, 60)?;
    let Finalize {
        flow_id,
        credential,
        remember_me,
    } = json_body(input)?;
    let browser = purpose.browser_cookie(&site);
    let bound = cookie_token(&headers, &browser)
        .filter(|s| valid_token(s))
        .ok_or_else(cannot_verify)?;
    let (owner, _, state, hint) =
        take_flow(&app, &flow_id, &purpose.binding(bound), LOGIN, &site, &rp, None).await?;
    if owner.is_some() {
        return Err(cannot_verify());
    }
    let state: DiscoverableAuthentication =
        serde_json::from_value(state).map_err(|_| cannot_verify())?;
    let (handle, raw_id) = service
        .identify_discoverable_authentication(&credential)
        .map_err(|_| cannot_verify())?;
    let mut tx = app.pool.begin().await?;
    let (id, epoch, term_epoch) = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT u.id,u.auth_epoch,u.term_recovery_epoch FROM portal_passkey_handle h
         JOIN users u ON u.id=h.user_id
         WHERE h.rp_id=$1 AND h.user_handle=$2 AND ($3::text IS NULL OR u.username=$3)
           AND u.state='active' AND ($4 OR u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
         FOR UPDATE OF u",
    )
    .bind(&rp)
    .bind(handle.to_string())
    .bind(hint)
    .bind(purpose.restricted())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(cannot_verify)?;
    let (saved, counter) = sqlx::query_as::<_, (Value, i64)>(
        "SELECT credential,verified_counter FROM portal_passkey
        WHERE user_id=$1 AND rp_id=$2 AND credential_id=$3 FOR UPDATE",
    )
    .bind(id)
    .bind(&rp)
    .bind(raw_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(cannot_verify)?;
    let mut key: Passkey = serde_json::from_value(saved).map_err(|_| Error::internal())?;
    let proof = service
        .finish_discoverable_authentication_v2(&credential, state, &key)
        .map_err(|_| cannot_verify())?;
    if !proof.user_verified() || proof.cred_id() != key.cred_id() {
        return Err(cannot_verify());
    }
    // Check the latest locked counter as independent valid challenges may finish concurrently.
    let observed = i64::from(proof.counter());
    if observed > 0 && counter > 0 && observed <= counter {
        return Err(cannot_verify());
    }
    if key.update_credential(&proof).is_none() {
        return Err(cannot_verify());
    }
    sqlx::query("UPDATE portal_passkey SET credential=$1,last_used_at=clock_timestamp(),verified_counter=greatest(verified_counter,$5)
      WHERE user_id=$2 AND rp_id=$3 AND credential_id=$4")
        .bind(serde_json::to_value(key).map_err(|_|Error::internal())?).bind(id).bind(&rp).bind(raw_id).bind(observed)
        .execute(&mut *tx).await?;
    if purpose.restricted() {
        let (expiry, value) =
            accounts::issue_term_session(
                &mut tx, &site, id, epoch, term_epoch, accounts::TermIdentityProof::Passkey,
            ).await?;
        tx.commit().await?;
        return Ok(accounts::term_response(
            &site, json!({"expires_on": expiry, "status": "expired"}), Some(&value),
        ));
    }
    let t = token();
    let lifetime = accounts::session_seconds(remember_me);
    let pin = digest(&t);
    sqlx::query(
        "INSERT INTO sessions(token_digest,user_id,expires_at,site_key)
      VALUES($1,$2,now()+make_interval(secs => $4::int),$3)",
    )
    .bind(&pin)
    .bind(id)
    .bind(site.key())
    .bind(lifetime)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO portal_passkey_session_proof(session_digest,auth_epoch) VALUES($1,$2)",
    )
    .bind(&pin)
    .bind(epoch)
    .execute(&mut *tx)
    .await?;
    let user = sqlx::query_scalar::<_, Value>("SELECT to_jsonb(p)||COALESCE((SELECT to_jsonb(pw)-'id' FROM portal_local_password_status pw WHERE pw.id=p.id),jsonb_build_object('password_change_required',false,'password_expires_at',NULL,'password_change_reason',NULL)) FROM public_users p WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    audit(&mut tx, Some(id), "auth.passkey.login", id).await?;
    tx.commit().await?;
    let mut response = Json(user).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        accounts::session_cookie(&site, &t, lifetime)
            .parse()
            .map_err(|_| Error::internal())?,
    );
    Ok(response)
}
async fn begin_register(
    State(app): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    input: Result<Json<Register>, JsonRejection>,
) -> R {
    let (rp, service) = require_site(&site, Some(&headers))?;
    let (id, pin) = principal(&app, &headers, &site).await?;
    let Register { name, password } = json_body(input)?;
    let suggested = suggested_name(&headers);
    let name = ceremony_name(name, Some(suggested.clone()))?;
    throttle(&app, format!("passkey-register:{}", id), 20, 300)?;
    let (epoch, _, username, display) = manage_authority(&app, id, &pin, password, ip).await?;
    let creds = stored_credentials(&app, id, &rp).await?;
    if creds.len() >= LIMIT as usize {
        return Err(Error::new(
            409,
            "passkey_limit",
            "已达到此站的通行密钥数量上限",
        ));
    }
    let handle = sqlx::query_scalar::<_, String>(
        "INSERT INTO portal_passkey_handle(user_id,rp_id,user_handle)
        VALUES($1,$2,$3) ON CONFLICT(user_id,rp_id)
        DO UPDATE SET user_handle=portal_passkey_handle.user_handle RETURNING user_handle",
    )
    .bind(id)
    .bind(&rp)
    .bind(Uuid::new_v4().to_string())
    .fetch_one(&app.pool)
    .await?;
    let (options, state) = service
        .start_passkey_registration(
            Uuid::parse_str(&handle).map_err(|_| Error::internal())?,
            &username,
            &display,
            Some(creds.iter().map(|c| c.cred_id().clone()).collect()),
        )
        .map_err(|_| Error::internal())?;
    let mut message = serde_json::to_value(options).map_err(|_| Error::internal())?;
    let selection = message["publicKey"]["authenticatorSelection"]
        .as_object_mut()
        .ok_or_else(Error::internal)?;
    selection.insert("residentKey".into(), json!("required"));
    selection.insert("requireResidentKey".into(), json!(true));
    let flow_id = token();
    save_flow(
        &app,
        &flow_id,
        &pin,
        REGISTER,
        &site,
        &rp,
        Some(id),
        epoch,
        serde_json::to_value(state).map_err(|_| Error::internal())?,
        Some(&name),
    )
    .await?;
    message["flow_id"] = json!(flow_id);
    message["suggested_name"] = json!(suggested);
    Ok(Json(message))
}
async fn finish_register(
    State(app): State<App>,
    Extension(site): Extension<Site>,
    headers: HeaderMap,
    input: Result<Json<FinalizeRegistration>, JsonRejection>,
) -> R {
    let (rp, service) = require_site(&site, Some(&headers))?;
    let (id, pin) = principal(&app, &headers, &site).await?;
    let FinalizeRegistration {
        flow_id,
        credential,
        name,
    } = json_body(input)?;
    let name = explicit_name(name)?;
    let (_, epoch, state, label) =
        take_flow(&app, &flow_id, &pin, REGISTER, &site, &rp, Some(id)).await?;
    let state: PasskeyRegistration =
        serde_json::from_value(state).map_err(|_| Error::internal())?;
    let key = service
        .finish_passkey_registration(&credential, &state)
        .map_err(|_| cannot_verify())?;
    let mut tx = app.pool.begin().await?;
    if !locked_user(&mut tx, id, epoch).await? || !active_session(&mut tx, &site, id, &pin).await? {
        return Err(cannot_verify());
    }
    let n = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM portal_passkey WHERE user_id=$1 AND rp_id=$2",
    )
    .bind(id)
    .bind(&rp)
    .fetch_one(&mut *tx)
    .await?;
    if n >= LIMIT {
        return Err(Error::new(
            409,
            "passkey_limit",
            "已达到此站的通行密钥数量上限",
        ));
    }
    let raw_id = key.cred_id().as_ref() as &[u8];
    let record:Option<Value>=sqlx::query_scalar("INSERT INTO portal_passkey(user_id,rp_id,credential_id,credential,name)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(rp_id,credential_id) DO NOTHING RETURNING
        jsonb_build_object('id',id,'name',name,'created_at',created_at,'last_used_at',last_used_at)")
        .bind(id).bind(&rp).bind(raw_id).bind(serde_json::to_value(key.clone()).map_err(|_|Error::internal())?)
        .bind(ceremony_name(name, label)?).fetch_optional(&mut *tx).await?;
    let record =
        record.ok_or_else(|| Error::new(409, "passkey_duplicate", "这把通行密钥已登记"))?;
    audit(&mut tx, Some(id), "auth.passkey.register", id).await?;
    tx.commit().await?;
    Ok(Json(record))
}
async fn list(
    State(app): State<App>,
    Extension(site): Extension<Site>,
    headers: HeaderMap,
    axum::extract::Query(sort): axum::extract::Query<Sorting>,
) -> R {
    let (rp, _) = require_site(&site, None)?;
    let (id, _) = principal(&app, &headers, &site).await?;
    let asc = match sort.order.as_deref() {
        None | Some("desc") => false,
        Some("asc") => true,
        _ => return Err(Error::bad("无效的排序方式")),
    };
    let values = sqlx::query_scalar::<_, Value>(
        "SELECT
      jsonb_build_object('id',id,'name',name,'created_at',created_at,'last_used_at',last_used_at)
      FROM portal_passkey WHERE user_id=$1 AND rp_id=$2 ORDER BY
      CASE WHEN $3 THEN last_used_at END ASC NULLS LAST,
      CASE WHEN NOT $3 THEN last_used_at END DESC NULLS LAST,created_at DESC,id DESC",
    )
    .bind(id)
    .bind(rp)
    .bind(asc)
    .fetch_all(&app.pool)
    .await?;
    Ok(Json(
        json!({"passkeys": values, "suggested_name": suggested_name(&headers)}),
    ))
}
async fn rename(
    State(app): State<App>,
    Extension(site): Extension<Site>,
    Path(key): Path<i64>,
    headers: HeaderMap,
    input: Result<Json<Rename>, JsonRejection>,
) -> R {
    let (rp, _) = require_site(&site, Some(&headers))?;
    let (id, pin) = principal(&app, &headers, &site).await?;
    let name = named(json_body(input)?.name)?;
    let (epoch, _, _, _, _) = snapshot_user(&app, id).await?;
    let mut tx = app.pool.begin().await?;
    if !locked_user(&mut tx, id, epoch).await? || !active_session(&mut tx, &site, id, &pin).await? {
        return Err(Error::unauth());
    }
    let row = sqlx::query_scalar::<_, Value>(
        "UPDATE portal_passkey SET name=$1
      WHERE id=$2 AND user_id=$3 AND rp_id=$4 RETURNING
      jsonb_build_object('id',id,'name',name,'created_at',created_at,'last_used_at',last_used_at)",
    )
    .bind(name)
    .bind(key)
    .bind(id)
    .bind(rp)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    audit(&mut tx, Some(id), "auth.passkey.rename", key).await?;
    tx.commit().await?;
    Ok(Json(row))
}
async fn remove(
    State(app): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Path(key): Path<i64>,
    headers: HeaderMap,
    input: Result<Json<Remove>, JsonRejection>,
) -> R {
    let (rp, _) = require_site(&site, Some(&headers))?;
    let (id, pin) = principal(&app, &headers, &site).await?;
    let (epoch, password_proven, _, _) =
        manage_authority(&app, id, &pin, json_body(input)?.password, ip).await?;
    let mut tx = app.pool.begin().await?;
    if !locked_user(&mut tx, id, epoch).await? || !active_session(&mut tx, &site, id, &pin).await? {
        return Err(Error::unauth());
    }
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM portal_passkey WHERE id=$1 AND user_id=$2 AND rp_id=$3)",
    )
    .bind(key)
    .bind(id)
    .bind(&rp)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(Error::missing());
    }
    let keep = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM portal_passkey WHERE id<>$1 AND user_id=$2 AND rp_id=$3",
    )
    .bind(key)
    .bind(id)
    .bind(&rp)
    .fetch_one(&mut *tx)
    .await?;
    if keep == 0 && !password_proven {
        return Err(Error::new(
            409,
            "last_sign_in_method",
            "这是此站最后一把通行密钥。请先添加另一把，或验证仍可用的登录密码",
        ));
    }
    sqlx::query("DELETE FROM portal_passkey WHERE id=$1 AND user_id=$2 AND rp_id=$3")
        .bind(key)
        .bind(id)
        .bind(&rp)
        .execute(&mut *tx)
        .await?;
    // Revocation must also invalidate existing continuation sessions. This is
    // conservative: it revokes this user's password-created term sessions too.
    // The existing locked_user lock serializes issuance and deletion.
    sqlx::query("DELETE FROM portal_term_recovery_sessions WHERE user_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(id), "auth.passkey.delete", key).await?;
    tx.commit().await?;
    Ok(ok())
}

pub fn routes() -> Router<App> {
    Router::new()
        .route("/auth/passkey/options", post(begin_login).layer(Extension(LoginPurpose::Portal)))
        .route("/auth/passkey/verify", post(finish_login).layer(Extension(LoginPurpose::Portal)))
        .route("/account-term/passkey/options", post(begin_login).layer(Extension(LoginPurpose::TermRecovery)))
        .route("/account-term/passkey/verify", post(finish_login).layer(Extension(LoginPurpose::TermRecovery)))
        .route("/me/passkeys", get(list))
        .route("/me/passkeys/register/options", post(begin_register))
        .route("/me/passkeys/register/verify", post(finish_register))
        .route("/me/passkeys/{id}", patch(rename).merge(delete(remove)))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

#[cfg(test)]
mod suggested_name_tests {
    use super::*;

    fn ua(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, value.parse().unwrap());
        headers
    }

    #[test]
    fn recognizes_only_known_device_and_browser_labels() {
        for (agent, expected) in [
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/100.200 Safari/999", "Windows · Chrome 通行密钥"),
            ("Mozilla/5.0 (Windows NT 10.0) Chrome/100 Safari/222 Edg/333", "Windows · Edge 通行密钥"),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/666", "iOS · Safari 通行密钥"),
            ("Mozilla/5.0 (Linux; Android 13; fixture-device) Chrome/105 Mobile Safari/777", "Android · Chrome 通行密钥"),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/17.1 Safari/666", "macOS · Safari 通行密钥"),
            ("Mozilla/5.0 (X11; CrOS x86_64) Chrome/101 Safari/111", "ChromeOS · Chrome 通行密钥"),
            ("Mozilla/5.0 (X11; Linux x86_64) Firefox/122", "Linux · Firefox 通行密钥"),
        ] {
            assert_eq!(suggested_name(&ua(agent)), expected);
        }
    }

    #[test]
    fn absent_unknown_duplicate_and_oversized_headers_fall_back() {
        let mut duplicate = ua("Mozilla/5.0 (Windows NT 10.0) Chrome/123");
        duplicate.append(
            header::USER_AGENT,
            "synthetic unrecognized".parse().unwrap(),
        );
        for headers in [
            HeaderMap::new(),
            ua("synthetic unknown agent identifier which never gets echoed"),
            ua(&format!("{} Windows NT 9.9 Chrome/999", "X".repeat(513))),
            duplicate,
        ] {
            assert_eq!(suggested_name(&headers), "此设备的通行密钥");
        }
    }

    #[test]
    fn login_session_duration_follows_passkey_choice() {
        let sites = crate::sites::Sites::config("https://localhost:18443", "/", "[]", true).unwrap();
        for (choice, expected) in [(None, 43200), (Some(false), 43200), (Some(true), 2592000)] {
            let mut input = json!({"flow_id":"test","credential":{}});
            if let Some(value) = choice {
                input["remember_me"] = json!(value);
            }
            let req = serde_json::from_value::<Finalize<Value>>(input).unwrap();
            let seconds = accounts::session_seconds(req.remember_me);
            assert_eq!(seconds, expected);
            let cookie = accounts::session_cookie(sites.primary(), "fixture", seconds);
            assert!(cookie.contains(&format!("; Max-Age={expected};")));
            assert!(cookie.contains("SameSite=Strict; HttpOnly; Secure"));
        }
    }

    #[test]
    fn term_recovery_ceremonies_cannot_share_normal_browser_binding() {
        for token in ["a", "test-only-longer-browser-token"] {
            assert_eq!(LoginPurpose::Portal.binding(token), digest(token));
            assert_ne!(LoginPurpose::Portal.binding(token), LoginPurpose::TermRecovery.binding(token));
        }
        assert!(!LoginPurpose::Portal.restricted());
        assert!(LoginPurpose::TermRecovery.restricted());
    }

    #[test]
    fn term_recovery_requires_exact_https_and_issues_only_the_scoped_cookie() {
        let origin = "https://localhost:18443";
        for base in ["/", "/fixture/lab"] {
            let sites = crate::sites::Sites::config(origin, base, "[]", true).unwrap();
            let site = sites.primary();
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, origin.parse().unwrap());
            assert_eq!(require_site(site, Some(&headers)).unwrap().0, "localhost");
            headers.append(header::ORIGIN, origin.parse().unwrap());
            assert!(require_site(site, Some(&headers)).is_err());
            headers.insert(header::ORIGIN, "https://localhost:18444".parse().unwrap());
            assert!(require_site(site, Some(&headers)).is_err());

            let resp = accounts::term_response(site, json!({"status":"expired"}), Some("fixture"));
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
            let mut issued = resp.headers().get_all(header::SET_COOKIE).iter();
            let cookie = issued.next().unwrap().to_str().unwrap();
            assert!(issued.next().is_none());
            assert!(cookie.starts_with(&format!("{}_term=fixture;", site.cookie_name())));
            assert!(cookie.contains(&format!("; Path={}api/v1/account-term;", site.cookie_path())));
            for attribute in ["; Max-Age=900", "; SameSite=Strict", "; HttpOnly", "; Secure"] {
                assert!(cookie.contains(attribute));
            }
        }
        let plain = crate::sites::Sites::config("http://localhost:18443", "/", "[]", false).unwrap();
        assert!(require_site(plain.primary(), None).is_err());
    }

    #[test]
    fn optional_name_does_not_replace_an_explicit_name_or_change_login_shape() {
        let hint = "Windows · Chrome 通行密钥".to_owned();
        for omitted in [None, Some(String::new()), Some("  \t".to_owned())] {
            assert_eq!(ceremony_name(omitted, Some(hint.clone())).unwrap(), hint);
        }
        assert_eq!(
            ceremony_name(Some("  自己取名  ".into()), Some(hint)).unwrap(),
            "自己取名"
        );
        assert_eq!(
            ceremony_name(None, Some("先前输入".into())).unwrap(),
            "先前输入"
        );
        assert!(ceremony_name(Some("测试\n名称".into()), Some("安全默认".into())).is_err());
        assert!(ceremony_name(Some("a".repeat(61)), Some("安全默认".into())).is_err());
        assert!(serde_json::from_value::<Finalize<Value>>(json!({
            "flow_id":"test","credential":null,"name":"should still be rejected for login"
        }))
        .is_err());
    }
}
