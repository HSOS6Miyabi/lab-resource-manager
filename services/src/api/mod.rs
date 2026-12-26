//! Add-on routes mounted under /api/v1. Caller attaches a validated Actor extension
//! on authenticated requests and the same origin/CSRF policy used by core handlers.
mod account;
mod application_mail;
mod blob_gc;
mod media;
mod verification;

/// The caller must authorize access to the target user's profile.
pub async fn authorized_avatar(s: &ServiceState, user_id: i64) -> Response {
    media::avatar_for(s, user_id).await.into_response()
}

/// Host authorization is evaluated again inside the exact replacement
/// transaction. The callback must lock the authorized actor and target and
/// record any required audit entry; no user identity comes from the body.
pub type AvatarAuthorizationFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Response>> + Send + 'a>>;

pub async fn authorized_avatar_put<F>(
    s: &ServiceState, user_id: i64, headers: axum::http::HeaderMap,
    body: axum::body::Body, authorize: F,
) -> Response
where
    F: for<'a> FnOnce(&'a mut sqlx::Transaction<'static, sqlx::Postgres>) -> AvatarAuthorizationFuture<'a> + Send,
{
    media::admin_avatar_put(s, user_id, headers, body, authorize).await
}
use crate::{
    BlobKey, Mailer, NotificationPrefs, ServiceError, SmtpConfig, StorageConfig, Store, Template,
    DEFAULT_MAX_BLOB, MAX_AVATAR_BYTES,
};
pub use account::{
    initial_after_approval, mail_maintenance_tick, maintenance_tick, notification_event,
    MailEvent,
};
pub use blob_gc::{blob_gc_next_due_ms, blob_gc_one, blob_gc_tick, BLOB_GC_WAKE_CHANNEL};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::{path::PathBuf, sync::Arc};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;
#[derive(Clone, Copy)]
pub struct Actor {
    pub user_id: i64,
    pub is_admin: bool,
}
/// Port for the authenticated, opt-in directory password-reset service. No external endpoint is implied.
pub type DirectoryResetFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
pub trait DirectoryReset: Send + Sync {
    /// True only when an explicitly configured restricted directory reset role is available.
    fn enabled<'a>(&'a self) -> DirectoryResetFuture<'a, bool>;
    /// Must verify both the username and numeric UID. Return true only after the directory
    /// has actually applied the password to that same identity. Never persist/log passwords.
    fn apply<'a>(
        &'a self,
        username: &'a str,
        uid_number: i64,
        password: &'a str,
    ) -> DirectoryResetFuture<'a, bool>;
}
#[derive(Clone)]
pub struct ServiceState {
    directory_reset: Option<Arc<dyn DirectoryReset>>,
    blob_cache: Arc<
        tokio::sync::RwLock<
            std::collections::HashMap<i64, (Vec<u8>, Arc<Store>, std::time::Instant)>,
        >,
    >,
    smtp_cache: Arc<tokio::sync::RwLock<Option<(Vec<u8>, Arc<Mailer>)>>>,
    pool: PgPool,
    master: Arc<Zeroizing<[u8; 32]>>,
    origin: String,
    root: PathBuf,
}
impl ServiceState {
    pub fn new(
        pool: PgPool,
        key: &[u8],
        public_origin: String,
        root: PathBuf,
    ) -> crate::Result<Self> {
        let key: [u8; 32] = key.try_into().map_err(|_| ServiceError::Config)?;
        let u = Url::parse(&public_origin).map_err(|_| ServiceError::Config)?;
        if u.host_str().is_none()
            || !matches!(u.scheme(), "http" | "https")
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || !root.is_absolute()
        {
            return Err(ServiceError::Config);
        }
        let normalized = u.to_string();
        let path = u.path().strip_suffix('/').unwrap_or(u.path());
        if path.len() > 160
            || (!path.is_empty()
                && !path.split('/').skip(1).all(|part| {
                    part.bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphanumeric())
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                }))
            || normalized.strip_suffix('/').unwrap_or(&normalized)
                != public_origin.strip_suffix('/').unwrap_or(&public_origin)
        {
            return Err(ServiceError::Config);
        }
        Ok(Self {
            directory_reset: None,
            blob_cache: Arc::default(),
            smtp_cache: Arc::default(),
            pool,
            master: Arc::new(Zeroizing::new(key)),
            origin: normalized.trim_end_matches('/').to_owned(),
            root,
        })
    }
    /// Explicitly inject the trusted in-process bridge to the socket-authenticated directory service.
    pub fn with_directory_reset(mut self, port: Arc<dyn DirectoryReset>) -> Self {
        self.directory_reset = Some(port);
        self
    }
    pub async fn migrate(&self) -> crate::Result<()> {
        // This library also exposes its migration entry point to native
        // callers. It must not create service state on a plain database.
        let supported: bool = sqlx::query_scalar(include_str!("../../../backend/src/timescale_required.sql"))
            .fetch_one(&self.pool).await.map_err(db)?;
        if !supported { return Err(ServiceError::Config); }
        sqlx::raw_sql(include_str!("schema.sql"))
            .execute(&self.pool)
            .await
            .map_err(|_| ServiceError::Database)?;
        // Establish default current local store once, under a transaction lock.
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query("SELECT pg_advisory_xact_lock(71093627)")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        if sqlx::query("SELECT name FROM service_settings WHERE name='storage'")
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .is_none()
        {
            let cfg = serde_json::to_value(StorageConfig::Local {
                root: self.root.clone(),
            })
            .map_err(|_| ServiceError::Config)?;
            let sealed = self.seal("store", &cfg)?;
            let id: i64 =
                sqlx::query_scalar("INSERT INTO service_stores(sealed) VALUES ($1) RETURNING id")
                    .bind(sealed)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            sqlx::query("INSERT INTO service_settings(name,sealed) VALUES ('storage',$1)")
                .bind(self.seal("storage", &json!(id))?)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        Ok(())
    }
    pub fn seal_invitation(&self, id: i64, value: &Value) -> crate::Result<Vec<u8>> {
        self.seal(&format!("invitation:{id}"), value)
    }
    pub fn open_invitation(&self, id: i64, data: &[u8]) -> crate::Result<Value> {
        self.open(&format!("invitation:{id}"), data)
    }
    pub fn seal_sso_secret(&self, data: &str) -> crate::Result<Vec<u8>> {
        self.seal("sso.client_secret.v1", &data)
    }
    pub fn open_sso_secret(&self, data: &[u8]) -> crate::Result<Zeroizing<String>> {
        Ok(Zeroizing::new(self.open("sso.client_secret.v1", data)?))
    }
    fn seal<T: Serialize>(&self, purpose: &str, data: &T) -> crate::Result<Vec<u8>> {
        let raw = Zeroizing::new(serde_json::to_vec(data).map_err(|_| ServiceError::Config)?);
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let c = XChaCha20Poly1305::new_from_slice(&self.master[..])
            .map_err(|_| ServiceError::Config)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(
            &c.encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &raw,
                    aad: purpose.as_bytes(),
                },
            )
            .map_err(|_| ServiceError::Config)?,
        );
        Ok(out)
    }
    fn open<T: serde::de::DeserializeOwned>(&self, purpose: &str, data: &[u8]) -> crate::Result<T> {
        if data.len() < 40 {
            return Err(ServiceError::Config);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&self.master[..])
            .map_err(|_| ServiceError::Config)?;
        let raw = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&data[..24]),
                    Payload {
                        msg: &data[24..],
                        aad: purpose.as_bytes(),
                    },
                )
                .map_err(|_| ServiceError::Config)?,
        );
        serde_json::from_slice(&raw).map_err(|_| ServiceError::Config)
    }
    async fn setting<T: serde::de::DeserializeOwned>(&self, k: &str) -> crate::Result<Option<T>> {
        let v: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT sealed FROM service_settings WHERE name=$1")
                .bind(k)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        v.map(|v| self.open(k, &v)).transpose()
    }
    async fn save(&self, k: &str, v: &Value) -> crate::Result<()> {
        sqlx::query("INSERT INTO service_settings(name,sealed) VALUES ($1,$2) ON CONFLICT(name) DO UPDATE SET sealed=excluded.sealed").bind(k).bind(self.seal(k,v)?).execute(&self.pool).await.map_err(db)?;
        Ok(())
    }
    pub async fn email_verification_ready(&self) -> crate::Result<bool> {
        Ok(self.prefs().await?.email_verification && self.setting::<SmtpConfig>("smtp").await?.is_some())
    }
    async fn prefs(&self) -> crate::Result<NotificationPrefs> {
        Ok(self.setting("notifications").await?.unwrap_or_default())
    }
    async fn store_id(&self) -> crate::Result<i64> {
        self.setting("storage").await?.ok_or(ServiceError::Config)
    }
    async fn store_cfg(&self, id: i64) -> crate::Result<StorageConfig> {
        let v: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM service_stores WHERE id=$1")
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        self.open("store", &v)
    }
    async fn store_by(&self, id: i64) -> crate::Result<Arc<Store>> {
        let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM service_stores WHERE id=$1")
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        let now = std::time::Instant::now();
        {
            let c = self.blob_cache.read().await;
            if let Some((ver, store, last)) = c.get(&id) {
                if ver == &sealed && now.duration_since(*last).as_secs() < 300 {
                    return Ok(store.clone());
                }
            }
        }
        let store = Arc::new(Store::new(self.open("store", &sealed)?).await?);
        let mut c = self.blob_cache.write().await;
        if c.len() >= 16 && !c.contains_key(&id) {
            if let Some(victim) = c.iter().min_by_key(|(_, v)| v.2).map(|(k, _)| *k) {
                c.remove(&victim);
            }
        }
        c.insert(id, (sealed, store.clone(), now));
        Ok(store)
    }
    async fn mailer(&self) -> crate::Result<Arc<Mailer>> {
        let sealed: Vec<u8> =
            sqlx::query_scalar("SELECT sealed FROM service_settings WHERE name='smtp'")
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?
                .ok_or(ServiceError::Config)?;
        {
            let c = self.smtp_cache.read().await;
            if let Some((old, m)) = c.as_ref() {
                if old == &sealed {
                    return Ok(m.clone());
                }
            }
        }
        let m = Arc::new(Mailer::new(&self.open("smtp", &sealed)?)?);
        *self.smtp_cache.write().await = Some((sealed, m.clone()));
        Ok(m)
    }
}
fn db(_: sqlx::Error) -> ServiceError {
    ServiceError::Database
}
struct ApiErr(StatusCode, &'static str, &'static str);
impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({"error":{"code":self.1,"message":self.2}})),
        )
            .into_response()
    }
}
type A<T> = Result<T, ApiErr>;
type Out = A<Json<Value>>;
impl From<ServiceError> for ApiErr {
    fn from(e: ServiceError) -> Self {
        match e {
            ServiceError::Avatar => Self(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_avatar",
                "请选择有效且不大于 1024 像素的静态 AVIF 头像。",
            ),
            ServiceError::Size => Self(
                StatusCode::PAYLOAD_TOO_LARGE,
                "file_size",
                "文件大小不符合限制。",
            ),
            ServiceError::Address | ServiceError::Config => Self(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "请核对设置、地址或输入内容。",
            ),
            ServiceError::Disabled => {
                Self(StatusCode::CONFLICT, "disabled", "管理员没有启用此类邮件。")
            }
            _ => Self(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "操作未完成，请检查服务状态后再试。",
            ),
        }
    }
}
impl From<sqlx::Error> for ApiErr {
    fn from(_: sqlx::Error) -> Self {
        ServiceError::Database.into()
    }
}
fn bad() -> ApiErr {
    ApiErr(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid",
        "输入内容无效。",
    )
}
fn missing() -> ApiErr {
    ApiErr(StatusCode::NOT_FOUND, "not_found", "没有找到可访问的记录。")
}
fn actor(x: Option<Extension<Actor>>) -> A<Actor> {
    x.map(|x| x.0).ok_or(ApiErr(
        StatusCode::UNAUTHORIZED,
        "login_required",
        "请先登录。",
    ))
}
fn admin(x: Option<Extension<Actor>>) -> A<Actor> {
    let a = actor(x)?;
    if !a.is_admin {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            "admin_required",
            "需要管理员权限。",
        ));
    }
    Ok(a)
}
async fn audit(s: &ServiceState, a: i64, verb: &str, target: &str) -> A<()> {
    let (ip,agent)=crate::request_client();
    sqlx::query("INSERT INTO audit(actor_id,action,target,source_ip,client) VALUES($1,$2,$3,$4::text::inet,$5)")
        .bind(a)
        .bind(verb)
        .bind(target)
        .bind(ip).bind(agent).execute(&s.pool)
        .await?;
    Ok(())
}
fn redact(name: &str, mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        for k in ["password", "secret_key"] {
            if let Some(val) = o.remove(k) {
                o.insert(
                    format!("has_{k}"),
                    json!(val.as_str().is_some_and(|x| !x.is_empty())),
                );
            }
        }
    }
    if name == "smtp" && v.is_null() {
        return json!({"configured":false});
    }
    v
}
async fn read_setting(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(k): Path<String>,
) -> Out {
    admin(x)?;
    let v = match k.as_str() {
        "notifications" => json!(s.prefs().await?),
        "smtp" => s.setting::<Value>("smtp").await?.unwrap_or(Value::Null),
        "storage" => json!(s.store_cfg(s.store_id().await?).await?),
        _ => return Err(missing()),
    };
    Ok(Json(redact(&k, v)))
}
async fn change_setting(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(k): Path<String>,
    Json(mut v): Json<Value>,
) -> Out {
    let a = admin(x)?;
    if !v.is_object() {
        return Err(bad());
    }
    match k.as_str() {
        "notifications" => {
            let current = json!(s.prefs().await?);
            let mut merged = current.as_object().unwrap().clone();
            merged.extend(v.as_object().unwrap().clone());
            let p: NotificationPrefs = serde_json::from_value(json!(merged)).map_err(|_| bad())?;
            v = json!(p);
            s.save(&k, &v).await?
        }
        "smtp" => {
            if v.get("username")
                .and_then(Value::as_str)
                .is_some_and(|u| u.trim().is_empty())
            {
                v.as_object_mut().unwrap().remove("username");
            }
            let old = s.setting::<Value>("smtp").await?.unwrap_or(Value::Null);
            // Never reuse a secret when the destination or username changes.
            let same = old["host"] == v["host"]
                && old["username"] == v["username"]
                && old["mode"] == v["mode"]
                && old["port"] == v["port"];
            preserve(&mut v, &old, "password", same);
            let cfg: SmtpConfig = serde_json::from_value(v.clone()).map_err(|_| bad())?;
            Mailer::new(&cfg)?;
            s.save("smtp", &v).await?;
        }
        "storage" => {
            let old_id = s.store_id().await?;
            let old = json!(s.store_cfg(old_id).await?);
            let same = old["kind"] == v["kind"]
                && old["endpoint"] == v["endpoint"]
                && old["bucket"] == v["bucket"]
                && old["access_key"] == v["access_key"];
            preserve(&mut v, &old, "secret_key", same);
            let cfg: StorageConfig = serde_json::from_value(v.clone()).map_err(|_| bad())?;
            if let StorageConfig::Local { ref root } = cfg {
                if root != &s.root {
                    return Err(ApiErr(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "local_root",
                        "本地目录须使用已挂载的附件路径。",
                    ));
                }
            }
            Store::new(cfg).await?;
            let mut tx = s.pool.begin().await?;
            let encrypted: Vec<u8> = sqlx::query_scalar(
                "SELECT sealed FROM service_settings WHERE name='storage' FOR UPDATE",
            )
            .fetch_one(&mut *tx)
            .await?;
            if s.open::<i64>("storage", &encrypted)? != old_id {
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    "changed",
                    "存储配置刚被修改，请刷新后重试。",
                ));
            }
            let same_location = ["kind", "root", "endpoint", "bucket", "region"]
                .iter()
                .all(|&k| old[k] == v[k]);
            let id: i64 = if same_location {
                sqlx::query("UPDATE service_stores SET sealed=$1 WHERE id=$2")
                    .bind(s.seal("store", &v)?)
                    .bind(old_id)
                    .execute(&mut *tx)
                    .await?;
                old_id
            } else {
                sqlx::query_scalar("INSERT INTO service_stores(sealed) VALUES ($1) RETURNING id")
                    .bind(s.seal("store", &v)?)
                    .fetch_one(&mut *tx)
                    .await?
            };
            sqlx::query("UPDATE service_settings SET sealed=$1 WHERE name='storage'")
                .bind(s.seal("storage", &json!(id))?)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        _ => return Err(missing()),
    };
    audit(&s, a.user_id, "service.setting.changed", &k).await?;
    Ok(Json(redact(&k, v)))
}
fn preserve(v: &mut Value, old: &Value, key: &str, same: bool) {
    if let Some(m) = v.as_object_mut() {
        m.remove(&format!("has_{key}"));
        m.remove("configured");
        if m.get(key).and_then(Value::as_str).unwrap_or("").is_empty() {
            m.remove(key);
            if same {
                if let Some(val) = old.get(key) {
                    m.insert(key.to_string(), val.clone());
                }
            }
        }
    }
}
async fn service_test(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(k): Path<String>,
    Json(obj): Json<Value>,
) -> Out {
    let a = admin(x)?;
    match k.as_str() {
        "storage" => s.store_by(s.store_id().await?).await?.test().await?,
        "smtp" => {
            let cfg: SmtpConfig = s.setting("smtp").await?.ok_or(ServiceError::Config)?;
            let to = obj["to"].as_str().ok_or_else(bad)?;
            Mailer::new(&cfg)?
                .send(&s.prefs().await?, Template::Test, to)
                .await?;
        }
        _ => return Err(missing()),
    };
    audit(&s, a.user_id, "service.test", &k).await?;
    Ok(Json(json!({"ok":true})))
}
pub fn router(s: ServiceState) -> Router {
    Router::new()
        .route(
            "/admin/applications/{id}/notification",
            get(account::notification_state),
        )
        .route(
            "/admin/applications/{id}/notification/retry",
            post(account::retry_notification),
        )
        .route(
            "/admin/settings/{name}",
            get(read_setting).put(change_setting),
        )
        .route("/admin/settings/{name}/test", post(service_test))
        .route(
            "/me/avatar",
            get(media::avatar_get)
                .put(media::avatar_put)
                .layer(DefaultBodyLimit::max(MAX_AVATAR_BYTES))
                .layer(axum::middleware::from_fn(media::media_gate)),
        )
        .route(
            "/resources/{id}/attachments",
            get(media::list)
                .post(media::upload)
                .layer(DefaultBodyLimit::max(DEFAULT_MAX_BLOB))
                .layer(axum::middleware::from_fn(media::media_gate)),
        )
        .route(
            "/attachments/{id}",
            get(media::download)
                .delete(media::delete)
                .layer(axum::middleware::from_fn(media::media_gate)),
        )
        .route("/me/email", post(account::change_email))
        .route("/auth/verify-email", post(account::verify))
        .route("/auth/forgot-password", post(account::forgot))
        .route("/auth/reset-password", post(account::reset))
        .route("/public/mail-capabilities", get(account::capabilities))
        .with_state(s)
}
