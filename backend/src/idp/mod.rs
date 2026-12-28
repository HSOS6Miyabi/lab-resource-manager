mod config;
mod oidc;
mod saml;
mod ssh;
use crate::core::{actor, administrator, cookie_token, user_json, App};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, RawQuery, State},
    http::{HeaderMap, Method, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as URL64},
    Engine,
};
use rsa::{pkcs8::DecodePrivateKey, traits::PublicKeyParts, RsaPrivateKey};
use serde_json::{json, Value as V};
use sqlx::PgPool;
use std::{collections::HashMap, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use url::Url;
type Idp = Arc<Provider>;
type Res = Result<Response, Fail>;
type Params = HashMap<String, String>;
struct Provider {
    app: App,
    db: PgPool,
    issuer: String,
    origin: String,
    host: String,
    key: RsaPrivateKey,
    kid: String,
    clients: tokio::sync::RwLock<HashMap<i64, V>>,
    config_key: Vec<u8>,
    dir: String,
    cert: String,
    terminal: ssh::Terminal,
    signers: tokio::sync::Semaphore,
}
#[derive(Debug)]
struct Fail(u16, &'static str);
const BAD: Fail = Fail(400, "invalid_request");
const NO: Fail = Fail(403, "access_denied");
const OLD: Fail = Fail(410, "expired_request");
const ERR: Fail = Fail(503, "temporarily_unavailable");
impl From<sqlx::Error> for Fail {
    fn from(e: sqlx::Error) -> Self {
        eprintln!(
            "idp database error {:?}",
            e.as_database_error().and_then(|x| x.code())
        );
        ERR
    }
}
impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        let code = StatusCode::from_u16(self.0).unwrap();
        if matches!(self.0, 403 | 410 | 503) {
            let message = match self.0 {
                403 => "请核对登录账号和应用权限。如需授权，请联系管理员。",
                410 => "登录请求已过期或已使用。请重新连接 SSH 或从应用重新发起登录。",
                _ => "暂时无法验证身份，请稍后重试。",
            };
            return (code,Html(format!(r#"<html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>实验室资源中心</title><style>body{{display:grid;place-items:center;background:#edf5fa;color:#172e46;font:16px/1.8 system-ui}}main{{max-width:28rem;padding:3rem;background:white;border-radius:22px;box-shadow:0 14px 60px #1232}}a,b{{color:#07657d}}</style><main><b>实验室资源中心 · {}</b><h1>未能完成登录</h1><p>{message}</p><a href="/">返回资源中心</a></main></html>"#,self.0))).into_response();
        }
        (code, Json(json!({"error":self.1}))).into_response()
    }
}
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn rnd() -> String {
    URL64.encode(rand::random::<[u8; 32]>())
}
fn eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn strv<'a>(v: &'a V, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn hdr<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|x| x.to_str().ok()).unwrap_or("")
}
fn param<'a>(p: &'a Params, k: &str) -> &'a str {
    p.get(k).map(String::as_str).unwrap_or("")
}
fn params(data: &[u8]) -> Result<Params, Fail> {
    let mut p = Params::new();
    for (k, v) in url::form_urlencoded::parse(data) {
        if p.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(BAD);
        }
    }
    Ok(p)
}
fn flow(
    p: &Provider,
    payload: V,
    ssh: Option<String>,
) -> Result<(String, String, Response, V), Fail> {
    let id = uuid::Uuid::new_v4().to_string();
    let binding = rnd();
    let mut url = Url::parse(&p.origin).map_err(|_| ERR)?;
    let mut hash = format!("/login?flow={id}");
    if let Some(label) = ssh {
        hash.push_str("&ssh=");
        hash.extend(url::form_urlencoded::byte_serialize(label.as_bytes()));
    }
    url.set_fragment(Some(&hash));
    let mut r = Redirect::to(url.as_str()).into_response();
    r.headers_mut().insert("set-cookie",format!("lab_flow_{id}={binding}; HttpOnly; Secure; SameSite=Lax; Path=/realms/lab/resume/{id}; Max-Age=300").parse().unwrap());
    Ok((id, binding, r, payload))
}
impl Provider {
    async fn find(&self, id: &str) -> Result<V, Fail> {
        self.clients
            .read()
            .await
            .values()
            .find(|c| c["client_id"] == id && c["enabled"] != false)
            .cloned()
            .ok_or(BAD)
    }
    async fn store(&self, model: &str, key: &str, data: V, seconds: i32) -> Result<(), Fail> {
        if sqlx::query("insert into provider_state(model,id,body,expires) values($1,$2,$3,now()+make_interval(secs=>$4::int)) on conflict do nothing").bind(model).bind(key).bind(data).bind(seconds).execute(&self.db).await?.rows_affected()!=1{return Err(OLD)}
        Ok(())
    }
    async fn load(&self, model: &str, id: &str, take: bool) -> Result<V, Fail> {
        let sql = if take {
            "update provider_state set consumed=now() where model=$1 and id=$2 and expires>now() and consumed is null returning body"
        } else {
            "select body from provider_state where model=$1 and id=$2 and expires>now() and consumed is null"
        };
        sqlx::query_scalar(sql)
            .bind(model)
            .bind(id)
            .fetch_optional(&self.db)
            .await?
            .ok_or(OLD)
    }
    async fn login(&self, data: V) -> Res {
        let (id, binding, r, data) = flow(self, data, None)?;
        self.store(
            "RustLogin",
            &id,
            json!({"binding":binding,"data":data}),
            300,
        )
        .await?;
        Ok(r)
    }
    async fn account(&self, c: &V, id: i64, reserve: bool) -> Result<V, Fail> {
        let rid = c["resource_id"].as_i64().ok_or(ERR)?;
        if reserve {
            sqlx::query("select public.reserve_provider_portal_subject($1,$2,$3,$4)")
                .bind(rid)
                .bind(&self.issuer)
                .bind(strv(c, "client_id"))
                .bind(id)
                .execute(&self.db)
                .await?;
        }
        sqlx::query_scalar("select to_jsonb(a)||jsonb_build_object('claim',rc.claim_name,'ids',rc.resource_ids,'admin',rc.resource_admin) from provider_accounts a left join provider_resource_claims rc on rc.application_id=a.resource_id and rc.user_id=a.user_id where a.resource_id=$1 and a.issuer=$2 and a.client_id=$3 and a.user_id=$4").bind(rid).bind(&self.issuer).bind(strv(c,"client_id")).bind(id).fetch_optional(&self.db).await?.ok_or(NO)
    }
    async fn log(&self, c: &V, id: i64, protocol: &str, ok: bool, ip: &str, ua: &str) {
        if sqlx::query(
            "select public.record_application_login($1,$2,$3,$4,nullif($5::text,'')::inet,$6)",
        )
        .bind(c["resource_id"].as_i64())
        .bind(id)
        .bind(protocol)
        .bind(ok)
        .bind(ip)
        .bind(ua.chars().take(384).collect::<String>())
        .execute(&self.db)
        .await
        .is_err()
        {
            eprintln!("application login audit failed")
        }
    }
}
async fn resume(State(p): State<Idp>, Path(id): Path<String>, h: HeaderMap, m: Method) -> Res {
    if m == Method::HEAD {
        return Ok(StatusCode::OK.into_response());
    }
    uuid::Uuid::parse_str(&id).map_err(|_| BAD)?;
    let name = format!("lab_flow_{id}");
    let cookie = hdr(&h, "cookie")
        .split(';')
        .find_map(|x| {
            x.trim()
                .split_once('=')
                .filter(|(k, _)| *k == name)
                .map(|x| x.1)
        })
        .ok_or(OLD)?;
    let uid = actor(&p.app, &h).await.map_err(|_| NO)?.0;
    if let Some(r) = ssh::finish(&p, &h, &id, cookie, uid).await? {
        return Ok(r);
    }
    let saved = p.load("RustLogin", &id, false).await?;
    if !eq(cookie, strv(&saved, "binding")) {
        return Err(OLD);
    }
    let v = p.load("RustLogin", &id, true).await?;
    let data = &v["data"];
    if data["saml"] == true {
        saml::issue(&p, &h, data, uid).await
    } else {
        oidc::authorize(
            &p,
            &h,
            serde_json::from_value(data.clone()).map_err(|_| BAD)?,
            Some(uid),
        )
        .await
    }
}
pub async fn routes(app: &App) -> Result<Router, Box<dyn std::error::Error>> {
    let Ok(dir) = std::env::var("LAB_PROVIDER_DIR") else {
        return Ok(Router::new());
    };
    let p = config::init(app, &dir).await?;
    let check = p.clone();
    let routes = Router::new()
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/protocol/openid-connect/certs", get(oidc::certs))
        .route(
            "/protocol/openid-connect/auth",
            get(oidc::auth).post(oidc::auth),
        )
        .route("/protocol/openid-connect/token", post(oidc::token))
        .route(
            "/protocol/openid-connect/token/introspect",
            post(oidc::introspect),
        )
        .route("/protocol/openid-connect/revoke", post(oidc::revoke))
        .route(
            "/protocol/openid-connect/logout",
            get(oidc::logout).post(oidc::logout),
        )
        .route(
            "/protocol/openid-connect/userinfo",
            get(oidc::info).post(oidc::info),
        )
        .route("/protocol/saml", get(saml::login).post(saml::login))
        .route("/protocol/saml/descriptor", get(saml::metadata))
        .route("/manage/{id}", post(config::manage))
        .route("/resume/{id}", get(resume))
        .nest("/ssh", ssh::routes())
        .layer(DefaultBodyLimit::max(81920))
        .layer(axum::middleware::from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| {
                let p = check.clone();
                async move {
                    if hdr(req.headers(), "host") != p.host {
                        return BAD.into_response();
                    }
                    req.headers_mut()
                        .insert("x-lab-public-base-path", "/".parse().unwrap());
                    let mut r = next.run(req).await;
                    for (k, v) in [
                        ("cache-control", "no-store"),
                        ("referrer-policy", "no-referrer"),
                        ("x-frame-options", "DENY"),
                        ("x-content-type-options", "nosniff"),
                    ] {
                        r.headers_mut().insert(k, v.parse().unwrap());
                    }
                    r
                }
            },
        ))
        .with_state(p);
    Ok(Router::new().nest("/realms/lab", routes))
}
