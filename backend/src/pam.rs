//! Native host verifier. Only the dedicated rustls listener below exposes these routes.
//! Never trusts forwarded headers, password hashes supplied by hosts or browser sessions.
use crate::core::*;
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::HeaderMap,
    middleware,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    },
    TlsAcceptor,
};
use zeroize::Zeroizing;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    username: String,
    uid_number: i64,
    gid_number: i64,
    password: Option<String>,
}
fn denied() -> Error {
    Error::new(401, "host_authentication_failed", "身份或资源授权无效")
}
fn offline() -> Error {
    Error::new(
        503,
        "host_authentication_unavailable",
        "暂时无法验证，请稍后重试",
    )
}
async fn record(s: &App, actor: Option<i64>, rid: i64, ok: bool) -> Result<(), Error> {
    let mut tx = s.pool.begin().await.map_err(|_| offline())?;
    audit(
        &mut tx,
        actor,
        if ok {
            "host.pam.allowed"
        } else {
            "host.pam.denied"
        },
        rid,
    )
    .await
    .map_err(|_| offline())?;
    tx.commit().await.map_err(|_| offline())
}
async fn auth(
    State(s): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(q): Json<Credentials>,
) -> R {
    check(&s, addr, &h, q, true).await
}
async fn account(
    State(s): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(q): Json<Credentials>,
) -> R {
    check(&s, addr, &h, q, false).await
}
async fn check(s: &App, addr: SocketAddr, h: &HeaderMap, mut q: Credentials, auth: bool) -> R {
    throttle(s, format!("pam:peer:{}", addr.ip()), 300, 60)?;
    let t = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|x| x.strip_prefix("Bearer "))
        .filter(|x| x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(denied)?;
    let hd = digest(t);
    let rid:i64=sqlx::query_scalar("SELECT r.id FROM resources r JOIN host_keys k ON k.resource_id=r.id WHERE k.token_digest=$1 AND r.active AND r.kind='server'").bind(&hd).fetch_optional(&s.pool).await.map_err(|_|offline())?.ok_or_else(denied)?;
    throttle(s, format!("pam:host:{rid}"), 240, 60)?;
    if !crate::homes::valid_user(&q.username)
        || !(1..=4_294_967_294).contains(&q.uid_number)
        || !(1..=4_294_967_294).contains(&q.gid_number)
    {
        return Err(denied());
    }
    throttle(
        s,
        format!(
            "pam:{}:{rid}:{}",
            if auth { "auth" } else { "account" },
            hex::encode(digest(&q.username))
        ),
        if auth { 20 } else { 100 },
        60,
    )?;
    let p = Zeroizing::new(q.password.take().unwrap_or_default());
    if auth && (p.is_empty() || p.len() > 1024 || p.contains('\0')) || !auth && !p.is_empty() {
        return Err(denied());
    }
    let candidate:Option<(i64,i64,bool,Option<String>)>=sqlx::query_as("SELECT u.id,u.auth_epoch,(u.migrated OR u.directory_managed),u.password_hash FROM users u JOIN effective_grants g ON g.user_id=u.id WHERE g.resource_id=$1 AND u.username=$2 AND u.uid_number=$3 AND u.gid_number=$4 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)").bind(rid).bind(&q.username).bind(q.uid_number).bind(q.gid_number).fetch_optional(&s.pool).await.map_err(|_|offline())?;
    let Some((id, epoch, managed, phc)) = candidate else {
        if auth {
            let _ = verify(s, p.to_string(), (*s.dummy_hash).clone()).await?;
        }
        record(s, None, rid, false).await?;
        return Err(denied());
    };
    if auth {
        let ok = if managed {
            crate::directory::verify_login(&q.username, &p)
                .await
                .map_err(|_| offline())?
        } else {
            let exists = phc.is_some();
            verify(
                s,
                p.to_string(),
                phc.unwrap_or_else(|| (*s.dummy_hash).clone()),
            )
            .await?
                && exists
        };
        if !ok {
            record(s, None, rid, false).await?;
            return Err(denied());
        }
    }
    // A grant, host credential or password may have changed during the asynchronous verify.
    let still:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN effective_grants g ON g.user_id=u.id JOIN resources r ON r.id=g.resource_id JOIN host_keys k ON k.resource_id=r.id WHERE u.id=$1 AND u.auth_epoch=$2 AND r.id=$3 AND r.active AND r.kind='server' AND k.token_digest=$4 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date) AND u.username=$5 AND u.uid_number=$6 AND u.gid_number=$7)").bind(id).bind(epoch).bind(rid).bind(&hd).bind(&q.username).bind(q.uid_number).bind(q.gid_number).fetch_one(&s.pool).await.map_err(|_|offline())?;
    record(s, if still { Some(id) } else { None }, rid, still).await?;
    if !still {
        return Err(denied());
    }
    Ok(Json(if auth {
        json!({"ok":true,"user_id":id,"resource_id":rid,"credential_epoch":epoch})
    } else {
        json!({"ok":true})
    }))
}
pub async fn start(s: App) -> Result<(), Box<dyn std::error::Error>> {
    let bind = env::var_os("LAB_PAM_HTTPS_BIND");
    if bind.is_none() {
        if env::var_os("LAB_PAM_TLS_CERT_FILE").is_some()
            || env::var_os("LAB_PAM_TLS_KEY_FILE").is_some()
        {
            return Err("LAB_PAM_HTTPS_BIND is required with PAM TLS files".into());
        }
        return Ok(());
    }
    let certs = CertificateDer::pem_file_iter(PathBuf::from(env::var("LAB_PAM_TLS_CERT_FILE")?))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(PathBuf::from(env::var("LAB_PAM_TLS_KEY_FILE")?))?;
    // Same explicit, standards-based TLS backend as this build's existing clients.
    // Do not depend on a process-global provider that may change with feature unification.
    // No claim of a post-quantum key exchange is made for the ring distribution.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let tls = TlsAcceptor::from(Arc::new(cfg));
    let listener =
        tokio::net::TcpListener::bind(bind.unwrap().to_str().ok_or("invalid TLS listen address")?)
            .await?;
    let api = Router::new()
        .route("/api/v1/host/pam/auth", post(auth))
        .route("/api/v1/host/pam/account", post(account))
        .route("/api/v1/host/grants", get(crate::admin::host_grants))
        .fallback(|| async { Error::missing() })
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(s.clone(), crate::guard))
        .with_state(s);
    let slots = Arc::new(tokio::sync::Semaphore::new(128));
    tokio::spawn(async move {
        loop {
            let Ok(permit) = slots.clone().acquire_owned().await else {
                break;
            };
            let (stream, addr) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }
            };
            let tls = tls.clone();
            let svc = api.clone().layer(Extension(ConnectInfo(addr)));
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await
                else {
                    return;
                };
                let service = hyper_util::service::TowerToHyperService::new(svc);
                let io = hyper_util::rt::TokioIo::new(stream);
                let _ = tokio::time::timeout(
                    Duration::from_secs(45),
                    hyper::server::conn::http1::Builder::new()
                        .max_headers(32)
                        .serve_connection(io, service),
                )
                .await;
            });
        }
    });
    Ok(())
}
