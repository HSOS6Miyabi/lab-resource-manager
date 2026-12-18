//! Native host verifier. Only the dedicated rustls listener below exposes these routes.
//! Never trusts forwarded headers, password hashes supplied by hosts or browser sessions.
use crate::core::*;
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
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
use tower_http::compression::{
    predicate::{Predicate, SizeAbove},
    CompressionLayer, CompressionLevel,
};
use zeroize::Zeroizing;

const TLS_CONNECTIONS: usize = 128;
const ACTIVE_REQUESTS: usize = 128;
const HTTP2_STREAMS_PER_CONNECTION: u32 = 8;
const HEADER_BYTES: u32 = 16 * 1024;
const HEADER_FIELDS: usize = 32;
const REQUEST_BODY_BYTES: usize = 8 * 1024;
const TLS_HANDSHAKE_BUDGET: Duration = Duration::from_secs(5);
const CONNECTION_BUDGET: Duration = Duration::from_secs(45);

async fn host_request_limits(req: Request, next: Next) -> Response {
    let bytes: usize = req
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
        .sum();
    if req.headers().len() > HEADER_FIELDS
        || bytes.saturating_add(req.uri().path_and_query().map_or(0, |u| u.as_str().len()))
            > HEADER_BYTES as usize
    {
        return Error::new(431, "host_headers_too_large", "请求头过大").into_response();
    }
    // Multiplexing must not increase aggregate in-flight handler work above
    // the old HTTP/1 connection budget. Existing per-host and credential
    // limits still run inside the handlers.
    static REQUESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(ACTIVE_REQUESTS);
    let Ok(_permit) = REQUESTS.try_acquire() else {
        return Error::new(503, "host_busy", "主机接口繁忙，请稍后重试").into_response();
    };
    next.run(req).await
}

async fn roster_headers(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.entry(header::VARY)
        .or_insert(HeaderValue::from_static("Accept-Encoding"));
    response
}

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
    let phase = if auth {
        crate::resource_login::CheckKind::PamAuth
    } else {
        crate::resource_login::CheckKind::PamAccount
    };
    let p = Zeroizing::new(q.password.take().unwrap_or_default());
    if auth && (p.is_empty() || p.len() > 1024 || p.contains('\0')) || !auth && !p.is_empty() {
        return Err(denied());
    }
    let candidate:Option<(i64,i64,bool,Option<String>)>=sqlx::query_as("SELECT u.id,u.auth_epoch,(u.migrated OR u.directory_managed),u.password_hash FROM users u JOIN effective_grants g ON g.user_id=u.id WHERE g.resource_id=$1 AND u.username=$2 AND u.uid_number=$3 AND u.gid_number=$4 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)").bind(rid).bind(&q.username).bind(q.uid_number).bind(q.gid_number).fetch_optional(&s.pool).await.map_err(|_|offline())?;
    let Some((id, epoch, managed, phc)) = candidate else {
        if auth {
            let _ = verify(s, p.to_string(), (*s.dummy_hash).clone()).await?;
        }
        crate::resource_login::record_check(s, phase, None, rid, false);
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
            crate::resource_login::record_check(s, phase, Some(id), rid, false);
            return Err(denied());
        }
    }
    // A grant, host credential or password may have changed during the asynchronous verify.
    let still:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN effective_grants g ON g.user_id=u.id JOIN resources r ON r.id=g.resource_id JOIN host_keys k ON k.resource_id=r.id WHERE u.id=$1 AND u.auth_epoch=$2 AND r.id=$3 AND r.active AND r.kind='server' AND k.token_digest=$4 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date) AND u.username=$5 AND u.uid_number=$6 AND u.gid_number=$7)").bind(id).bind(epoch).bind(rid).bind(&hd).bind(&q.username).bind(q.uid_number).bind(q.gid_number).fetch_one(&s.pool).await.map_err(|_|offline())?;
    crate::resource_login::record_check(s, phase, Some(id), rid, still);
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
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(cfg));
    let listener =
        tokio::net::TcpListener::bind(bind.unwrap().to_str().ok_or("invalid TLS listen address")?)
            .await?;
    let api = Router::new()
        .route("/api/v1/host/pam/auth", post(auth))
        .route("/api/v1/host/pam/account", post(account))
        .route(
            "/api/v1/host/pam/login-events",
            post(crate::resource_login::host_event),
        )
        .route(
            "/api/v1/host/grants",
            get(crate::admin::host_grants)
                // Only this trusted bulk GET may use HTTP content coding.
                // Password/auth/account/session routes are never compressed.
                .layer(
                    CompressionLayer::new()
                        .quality(CompressionLevel::Fastest)
                        .compress_when(SizeAbove::new(1024).and(
                            |status: StatusCode,
                             _: axum::http::Version,
                             _: &HeaderMap,
                             _: &axum::http::Extensions| {
                                status.is_success()
                            },
                        )),
                )
                .layer(middleware::map_response(roster_headers)),
        )
        .fallback(|| async { Error::missing() })
        .layer(DefaultBodyLimit::max(REQUEST_BODY_BYTES))
        .layer(middleware::from_fn(crate::host_guard))
        .layer(middleware::from_fn(host_request_limits))
        .with_state(s);
    let slots = Arc::new(tokio::sync::Semaphore::new(TLS_CONNECTIONS));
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
                    tokio::time::timeout(TLS_HANDSHAKE_BUDGET, tls.accept(stream)).await
                else {
                    return;
                };
                // Choose the protocol solely from authenticated TLS ALPN.
                // Legacy clients without ALPN still use HTTP/1.1. There is no
                // protocol sniffing or cleartext HTTP/2 upgrade path.
                let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                let service = hyper_util::service::TowerToHyperService::new(svc);
                let io = hyper_util::rt::TokioIo::new(stream);
                if h2 {
                    let mut builder = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    builder
                        .max_concurrent_streams(HTTP2_STREAMS_PER_CONNECTION)
                        .max_pending_accept_reset_streams(16)
                        .max_header_list_size(HEADER_BYTES)
                        .initial_stream_window_size(16 * 1024)
                        .initial_connection_window_size(128 * 1024)
                        .max_send_buf_size(32 * 1024);
                    let _ = tokio::time::timeout(
                        CONNECTION_BUDGET,
                        builder.serve_connection(io, service),
                    )
                    .await;
                } else {
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder.max_headers(HEADER_FIELDS).max_buf_size(32 * 1024);
                    let _ = tokio::time::timeout(
                        CONNECTION_BUDGET,
                        builder.serve_connection(io, service),
                    )
                    .await;
                }
            });
        }
    });
    Ok(())
}
