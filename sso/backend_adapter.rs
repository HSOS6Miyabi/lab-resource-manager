//! Axum adapter included by the control plane; never exposes provider client secrets to browsers.
#[path = "legacy_migration.rs"]
mod legacy_migration;
#[path = "legacy_application.rs"]
mod legacy_application;
pub use legacy_migration::bootstrap as bootstrap_legacy_migration;
use crate::{
    admin::{check_resource_token_confirmation, resource_token_no_store},
    core::*,
    sites::Site,
};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use reqwest::Url;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

fn provider_err(e: lab_sso::Failure) -> Error {
    match e {
        lab_sso::Failure::Configuration => Error::bad("OIDC 配置无效：生产环境须使用 HTTPS"),
        lab_sso::Failure::Provider => {
            Error::new(502, "oidc_provider", "无法连接已配置的身份提供方")
        }
        lab_sso::Failure::Authentication => Error::unauth(),
    }
}
fn unconfigured() -> Error {
    Error::new(503, "sso_off", "单点登录未启用")
}
/// The verified profile is inserted by the global guard, never from forwarding headers here.
const CALLBACK_PATH: &str = "api/v1/auth/oidc/callback";
fn callback_url(site: &Site) -> String {
    format!("{}{}", site.root_url(), CALLBACK_PATH)
}
// Compare only exact portal-owned entries at each configured deployment origin.
// A provider hosted at a different path on the same origin is still external.
fn is_portal_oidc_target(target: &Url, sites: &[Site]) -> bool {
    let origin = target.origin().ascii_serialization();
    let path = target.path().trim_end_matches('/');
    sites.iter().any(|site| {
        if origin != site.origin {
            return false;
        }
        matches!(
            path.strip_prefix(site.base_path.as_str()),
            Some(
                "" | "/index.html"
                    | "/login"
                    | "/api/v1/auth/login"
                    | "/api/v1/auth/oidc/status"
                    | "/api/v1/auth/oidc/start"
                    | "/api/v1/auth/oidc/callback"
            )
        )
    })
}
fn cookie(site: &Site) -> String {
    let name = match (site.secure(), site.base_path.is_empty()) {
        (true, true) => "__Host-lab_oidc",
        (true, false) => "__Secure-lab_oidc",
        _ => "lab_oidc_dev",
    };
    // Also disambiguate multiple nested prefixes on a single public origin.
    format!("{name}-{}", hex::encode(&digest(&site.key())[..16]))
}
fn mkcookie(site: &Site, v: &str, age: u64) -> String {
    format!(
        "{}={v}; Max-Age={age}; Path={}; SameSite=Lax; HttpOnly{}",
        cookie(site),
        site.cookie_path(),
        if site.secure() { "; Secure" } else { "" }
    )
}
// Local validation only: the login page never performs provider discovery.
async fn login_provider(s: &App, site: &Site) -> Result<Option<(lab_sso::Config, i64, String)>, Error> {
    let row: Option<(String, String, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT issuer,client_id,client_secret_cipher,generation FROM oidc_provider
          WHERE id=1 AND enabled AND client_secret_cipher IS NOT NULL",
    )
    .fetch_optional(&s.pool)
    .await?;
    let Some((issuer, client_id, cipher, generation)) = row else {
        return Ok(None);
    };
    let Ok(target) = Url::parse(&issuer) else {
        return Ok(None);
    };
    if is_portal_oidc_target(&target, s.sites.all()) {
        return Ok(None);
    }
    let Some(host) = target.host_str().map(str::to_owned) else {
        return Ok(None);
    };
    let Ok(secret) = s.svc.open_sso_secret(&cipher) else {
        return Ok(None);
    };
    let cfg = lab_sso::Config {
        issuer,
        client_id,
        client_secret: secret.to_string(),
        redirect_uri: callback_url(site),
        dev_loopback: !site.secure(),
    };
    Ok(cfg.check().ok().map(|()| (cfg, generation, host)))
}
async fn config(s: &App, site: &Site) -> Result<(lab_sso::Config, i64), Error> {
    login_provider(s, site)
        .await?
        .map(|(cfg, generation, _)| (cfg, generation))
        .ok_or_else(unconfigured)
}
async fn status(State(s): State<App>, Extension(site): Extension<Site>) -> R {
    let host = login_provider(&s, &site).await?.map(|(_, _, host)| host);
    Ok(Json(json!({"enabled":host.is_some(),"provider_host":host})))
}
async fn start(
    State(s): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
) -> Result<Response, Error> {
    throttle(&s, format!("oidc-start:{}", ip.ip()), 60, 60)?;
    let (cfg, gen) = config(&s, &site).await?;
    let flow = lab_sso::start(&cfg).await.map_err(provider_err)?;
    let target = Url::parse(&flow.location).map_err(|_| provider_err(lab_sso::Failure::Provider))?;
    if is_portal_oidc_target(&target, s.sites.all()) {
        return Err(Error::new(502, "oidc_provider", "身份服务的授权地址指向本门户"));
    }
    let b = token();
    let mut tx = s.pool.begin().await?;
    sqlx::query("DELETE FROM oidc_login_flow WHERE expires_at<=now()")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO oidc_login_flow(state_hash,browser_hash,nonce,verifier,generation,site_key,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '5 minutes')").bind(digest(&flow.state)).bind(digest(&b)).bind(flow.nonce).bind(flow.verifier).bind(gen).bind(site.key()).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut r = Redirect::to(&flow.location).into_response();
    r.headers_mut().append(
        header::SET_COOKIE,
        mkcookie(&site, &b, 300)
            .parse()
            .map_err(|_| Error::internal())?,
    );
    r.headers_mut()
        .insert("referrer-policy", "no-referrer".parse().unwrap());
    Ok(r)
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}
async fn callback(
    State(s): State<App>,
    Extension(site): Extension<Site>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Query(q): Query<Callback>,
) -> Result<Response, Error> {
    throttle(&s, format!("oidc-callback:{}", ip.ip()), 120, 60)?;
    let cookie_name = cookie(&site);
    let b = cookie_token(&h, &cookie_name).ok_or_else(Error::unauth)?;
    if q.state.is_empty() || q.state.len() > 512 {
        return Err(Error::unauth());
    }
    let (nonce,verifier,gen):(String,String,i64)=sqlx::query_as("DELETE FROM oidc_login_flow WHERE state_hash=$1 AND browser_hash=$2 AND site_key=$3 AND expires_at>now() RETURNING nonce,verifier,generation").bind(digest(&q.state)).bind(digest(b)).bind(site.key()).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    let (c, current) = config(&s, &site).await?;
    if current != gen || q.iss.as_ref().is_some_and(|iss| iss != &c.issuer) || q.error.is_some() {
        return Err(Error::unauth());
    }
    let verified = lab_sso::finish(&c, q.code.ok_or_else(Error::unauth)?, nonce, verifier)
        .await
        .map_err(provider_err)?;
    let mut tx = s.pool.begin().await?;
    let (id,observed_at):(i64,chrono::DateTime<chrono::Utc>)=sqlx::query_as("SELECT u.id,statement_timestamp() FROM oidc_subject_link l JOIN users u ON u.id=l.user_id JOIN oidc_provider p ON p.id=1 AND p.enabled AND p.issuer=l.issuer WHERE l.issuer=$1 AND l.subject=$2 AND p.generation=$3 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date) FOR SHARE OF u,l,p").bind(&verified.issuer).bind(&verified.subject).bind(gen).fetch_optional(&mut *tx).await?.ok_or_else(Error::forbidden)?;
    let t = token();
    sqlx::query("INSERT INTO sessions(token_digest,user_id,expires_at,site_key) VALUES($1,$2,now()+interval '12 hours',$3)").bind(digest(&t)).bind(id).bind(site.key()).execute(&mut *tx).await?;
    audit(&mut tx, Some(id), "sso.login", id).await?;
    tx.commit().await?;
    legacy_migration::record_proof(&s.pool,&verified.issuer,gen,0,&verified.subject,id,observed_at).await;
    let mut r = Redirect::to(&site.root_url()).into_response();
    r.headers_mut()
        .insert("referrer-policy", "no-referrer".parse().unwrap());
    r.headers_mut()
        .append(header::SET_COOKIE, mkcookie(&site, "", 0).parse().unwrap());
    r.headers_mut().append(
        header::SET_COOKIE,
        crate::accounts::session_cookie(&site, &t, crate::accounts::session_seconds(false)).parse().map_err(|_| Error::internal())?,
    );
    Ok(r)
}
async fn get_cfg(State(s): State<App>, Extension(site): Extension<Site>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let (e,i,c,set):(bool,String,String,bool)=sqlx::query_as("SELECT enabled,issuer,client_id,client_secret_cipher IS NOT NULL FROM oidc_provider WHERE id=1").fetch_one(&s.pool).await?;
    Ok(Json(
        json!({"enabled":e,"issuer":i,"client_id":c,"client_secret_set":set,"redirect_uri":callback_url(&site),"redirect_uris":s.sites.all().iter().map(callback_url).collect::<Vec<_>>()}),
    ))
}
async fn set_cfg(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let a = administrator(&s, &h).await?;
    let enabled = v["enabled"]
        .as_bool()
        .ok_or_else(|| Error::bad("需指定是否启用"))?;
    let mut tx = s.pool.begin().await?;
    let (old_id, old_client, old_cipher): (String, String, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT issuer,client_id,client_secret_cipher FROM oidc_provider WHERE id=1 FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let issuer = v["issuer"].as_str().unwrap_or(&old_id).trim();
    let client = v["client_id"].as_str().unwrap_or(&old_client).trim();
    if issuer.len() > 2048 || client.len() > 256 {
        return Err(Error::bad("OIDC 设置超出长度限制"));
    }
    let different = issuer != old_id || client != old_client;
    let raw = v["client_secret"].as_str().filter(|s| !s.is_empty());
    if raw.is_some_and(|v| v.len() > 4096) {
        return Err(Error::bad("密钥过长"));
    }
    let cipher = if let Some(p) = raw {
        Some(s.svc.seal_sso_secret(p).map_err(|_| Error::internal())?)
    } else if different {
        None
    } else {
        old_cipher
    };
    if enabled && cipher.is_none() {
        return Err(Error::bad("更换身份提供方或客户端后，请重新填写密钥"));
    }
    if enabled {
        if Url::parse(issuer).is_ok_and(|target| is_portal_oidc_target(&target, s.sites.all())) {
            return Err(Error::bad("不能将本门户的登录地址设为外部身份服务"));
        }
        for site in s.sites.all() {
            lab_sso::Config {
                issuer: issuer.into(),
                client_id: client.into(),
                client_secret: "configured".into(),
                redirect_uri: callback_url(site),
                dev_loopback: !site.secure(),
            }
            .check()
            .map_err(provider_err)?;
        }
    }
    sqlx::query("UPDATE oidc_provider SET issuer=$1,client_id=$2,client_secret_cipher=$3,enabled=$4,generation=generation+1 WHERE id=1").bind(issuer).bind(client).bind(cipher).bind(enabled).execute(&mut *tx).await?;
    audit(&mut tx, Some(a), "sso.config.updated", "provider").await?;
    tx.commit().await?;
    Ok(ok())
}
async fn add_link(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let a = administrator(&s, &h).await?;
    let user = v["user_id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| Error::bad("需选择用户"))?;
    let subject = v["subject"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
        .ok_or_else(|| Error::bad("需填写身份提供方的稳定 subject，而不是邮箱"))?;
    let mut tx = s.pool.begin().await?;
    let issuer: String =
        sqlx::query_scalar("SELECT issuer FROM oidc_provider WHERE id=1 AND issuer<>'' FOR SHARE")
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(unconfigured)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO oidc_subject_link(issuer,subject,user_id) VALUES($1,$2,$3) RETURNING id",
    )
    .bind(issuer)
    .bind(subject)
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    audit(&mut tx, Some(a), "sso.link.created", id).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}
async fn del_link(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let a = administrator(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    let user: i64 =
        sqlx::query_scalar("DELETE FROM oidc_subject_link WHERE id=$1 RETURNING user_id")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(a), "sso.link.removed", id).await?;
    tx.commit().await?;
    Ok(ok())
}
/// An application is trusted to check its own signed assertion/token, then to query only *its own* grant.
async fn app_token(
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
    let name: String = sqlx::query_scalar(
        "SELECT name FROM resources WHERE id=$1 AND active AND kind='application' FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    let version: Option<String> =
        sqlx::query_scalar("SELECT xmin::text FROM sso_app_gate WHERE resource_id=$1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    check_resource_token_confirmation(&body, &name, version.as_deref())?;
    let token = token();
    sqlx::query("INSERT INTO sso_app_gate(resource_id,token_hash) VALUES($1,$2) ON CONFLICT(resource_id) DO UPDATE SET token_hash=excluded.token_hash").bind(id).bind(digest(&token)).execute(&mut *tx).await?;
    audit(&mut tx, Some(who), "sso.app.gate.rotated", id).await?;
    tx.commit().await?;
    Ok(resource_token_no_store(json!({"token":token,"resource_id":id})))
}
async fn app_check(
    State(s): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(v): J,
) -> R {
    throttle(&s, format!("sso-check:{}", ip.ip()), 1200, 60)?;
    let t = h
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 64)
        .ok_or_else(Error::unauth)?;
    let issuer = txt(&v, "issuer", 2048)?;
    let sub = v["subject"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .ok_or_else(Error::forbidden)?;
    let decision:Option<(i64,Option<i64>,bool,Option<i64>,chrono::DateTime<chrono::Utc>)>=sqlx::query_as(
        "SELECT r.id,l.user_id,EXISTS(SELECT 1 FROM effective_grants g JOIN users u ON u.id=g.user_id
           WHERE g.resource_id=r.id AND u.id=l.user_id AND u.state='active'
            AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required)),
         (SELECT generation FROM oidc_provider p WHERE p.id=1 AND p.enabled AND p.issuer=$2),statement_timestamp()
         FROM sso_app_gate k JOIN resources r ON r.id=k.resource_id AND r.kind='application' AND r.active
         LEFT JOIN oidc_subject_link l ON l.issuer=$2 AND l.subject=$3
           AND EXISTS(SELECT 1 FROM oidc_provider p WHERE p.id=1 AND p.enabled AND p.issuer=l.issuer)
         WHERE k.token_hash=$1")
        .bind(digest(t)).bind(issuer).bind(sub).fetch_optional(&s.pool).await?;
    let Some((resource,user,granted,generation,observed_at))=decision else {return Err(Error::forbidden());};
    crate::resource_login::record_check(&s,crate::resource_login::CheckKind::SsoGate,user,resource,granted,None);
    if !granted {
        return Err(Error::forbidden());
    }
    if let (Some(user),Some(generation))=(user,generation) {
        legacy_migration::record_proof(&s.pool,issuer,generation,resource,sub,user,observed_at).await;
    }
    Ok(Json(json!({"allowed":true})))
}
/// Receipts from this database, not a live assertion by the application or IdP.
async fn integration_status(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> Result<Response, Error> {
    let admin_id = administrator(&s, &h).await?;
    let status: serde_json::Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
          'admin_id',$2::bigint,'gate_issued',g.resource_id IS NOT NULL,
          'name',r.name,'active',r.active,'version',g.xmin::text,
          'reported_at',i.reported_at,
          'provider_current',coalesce(i.reported_at>now()-interval '90 seconds',false),
          'provider_client',(SELECT jsonb_build_object(
            'protocol',v->>'protocol','client_id',v->>'client_id','issuer',v->>'issuer',
            'callbacks',v->'callbacks','secret_configured',v->'secret_configured')
            FROM jsonb_array_elements(i.clients) v WHERE v->>'resource_id'=r.id::text LIMIT 1),
          'imported_client',(SELECT jsonb_build_object(
            'protocol',c.protocol,'client_id',c.client_id,'callback_url',c.callback_url,
            'issuer',c.issuer,'imported',c.imported,'verified_at',c.verified_at,
            'secret_verified',c.secret_verified)
            FROM sso_imported_client c WHERE c.resource_id=r.id AND c.imported),
          'registration_receipts','[]'::jsonb,'client_management',true)
         FROM resources r LEFT JOIN sso_app_gate g ON g.resource_id=r.id
         LEFT JOIN sso_provider_inventory i ON i.singleton
         WHERE r.id=$1 AND r.kind='application'",
    ).bind(id).bind(admin_id).fetch_optional(&s.pool).await?.ok_or_else(Error::missing)?;
    Ok(resource_token_no_store(status))
}
/// Reverse proxies may gate ordinary same-origin browser requests by sending the portal cookie
/// and a private resource-scoped server credential. Never forward that credential to upstream.
async fn gateway_check(State(s): State<App>, h: HeaderMap) -> Result<Response, Error> {
    let (id, _) = actor(&s, &h).await?;
    let bearer = h
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 64)
        .ok_or_else(Error::forbidden)?;
    let name:Option<String>=sqlx::query_scalar("SELECT u.username FROM sso_app_gate k JOIN resources r ON r.id=k.resource_id AND r.kind='application' AND r.active JOIN effective_grants g ON g.resource_id=r.id JOIN users u ON u.id=g.user_id AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required) WHERE k.token_hash=$1 AND u.id=$2")
 .bind(digest(bearer)).bind(id).fetch_optional(&s.pool).await?;
    let name = name.ok_or_else(Error::forbidden)?;
    let mut out = axum::http::StatusCode::NO_CONTENT.into_response();
    out.headers_mut()
        .insert("x-lab-user", name.parse().map_err(|_| Error::internal())?);
    Ok(out)
}
async fn callback_privacy(mut response: Response) -> Response {
    // Apply on rejection as well as successful redirects. Even a failed callback
    // can have a short-lived authorization code in the request URL.
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
pub fn routes() -> Router<App> {
    Router::new()
        .route("/auth/oidc/status", get(status))
        .route("/auth/oidc/start", get(start))
        .route(
            "/auth/oidc/callback",
            get(callback).layer(axum::middleware::map_response(callback_privacy)),
        )
        .route("/admin/sso/config", get(get_cfg).put(set_cfg))
        .merge(legacy_migration::routes())
        .merge(legacy_application::routes())
        .route("/admin/sso/apps/{id}/status", get(integration_status))
        .route(
            "/admin/sso/links",
            get(crate::listing::list_sso_links).post(add_link),
        )
        .route("/admin/sso/links/{id}", axum::routing::delete(del_link))
        .route("/admin/sso/apps/{id}/gate-token", post(app_token))
        .route("/sso/grants/check", post(app_check))
        .route("/sso/gateway/authorize", get(gateway_check))
}

#[cfg(test)]
mod portal_oidc_target_tests {
    use super::*;
    use crate::sites::Sites;

    #[test]
    fn rejects_portal_entries_across_the_active_site_allowlist() {
        let sites = Sites::config(
            "https://portal.example.invalid",
            "/",
            r#"[{"origin":"https://portal.example.invalid","base_path":"/lab"},
                 {"origin":"https://another.example.invalid","base_path":"/team/lab"}]"#,
            true,
        )
        .unwrap();
        for location in [
            "https://portal.example.invalid",
            "https://portal.example.invalid/#/login",
            "https://portal.example.invalid:443/index.html",
            "https://portal.example.invalid/api/v1/auth/login",
            "https://portal.example.invalid/lab/",
            "https://portal.example.invalid/lab/login",
            "https://portal.example.invalid/lab/api/v1/auth/oidc/start?check=example",
            "https://another.example.invalid/team/lab/",
            "https://another.example.invalid/team/lab/api/v1/auth/oidc/callback",
        ] {
            assert!(is_portal_oidc_target(&Url::parse(location).unwrap(), sites.all()));
        }
    }

    #[test]
    fn leaves_independent_same_origin_paths_and_other_origins_available() {
        let sites = Sites::config(
            "https://portal.example.invalid",
            "/lab",
            r#"[{"origin":"https://another.example.invalid","base_path":"/team"}]"#,
            true,
        )
        .unwrap();
        for location in [
            "https://idp.example.invalid/",
            "https://idp.example.invalid/login",
            "https://portal.example.invalid/identity/realms/lab",
            "https://portal.example.invalid/lab/identity/authorize",
            "https://portal.example.invalid/lab-login",
            "https://portal.example.invalid:8443/lab/",
            "https://another.example.invalid/team-idp/login",
        ] {
            assert!(!is_portal_oidc_target(&Url::parse(location).unwrap(), sites.all()));
        }
    }
}
