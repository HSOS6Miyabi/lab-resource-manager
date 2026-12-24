//! Host authentication and authorization on the main API router.
use crate::core::*;
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::{net::SocketAddr, time::Duration};
use tower_http::compression::{
    predicate::{Predicate, SizeAbove},
    CompressionLayer, CompressionLevel,
};
use zeroize::Zeroizing;

const ACTIVE_REQUESTS: usize = 128;
const HEADER_BYTES: u32 = 16 * 1024;
const HEADER_FIELDS: usize = 32;
const REQUEST_BODY_BYTES: usize = 8 * 1024;
const REQUEST_BUDGET: Duration = Duration::from_secs(45);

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
    static REQUESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(ACTIVE_REQUESTS);
    let Ok(_permit) = REQUESTS.try_acquire() else {
        return Error::new(503, "host_busy", "主机接口繁忙，请稍后重试").into_response();
    };
    match tokio::time::timeout(REQUEST_BUDGET, next.run(req)).await {
        Ok(response) => response,
        Err(_) => offline().into_response(),
    }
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
    source_ip: Option<std::net::IpAddr>,
    service: Option<String>,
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

// Keep the centrally managed member range aligned with the host PAM client.
const MIN_MEMBER_UID: i64 = 1000;
const MAX_POSIX_ID: i64 = u32::MAX as i64 - 1;

fn valid_member_identity(username: &str, uid_number: i64, gid_number: i64) -> bool {
    username != "root"
        && crate::homes::valid_user(username)
        && (MIN_MEMBER_UID..=MAX_POSIX_ID).contains(&uid_number)
        && (1..=MAX_POSIX_ID).contains(&gid_number)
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
    if !valid_member_identity(&q.username, q.uid_number, q.gid_number) {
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
    let origin = Some((q.source_ip, q.service.as_deref().filter(|v|crate::resource_login::valid_service(v)).unwrap_or("pam")));
    let phase = if auth {
        crate::resource_login::CheckKind::PamAuth
    } else {
        crate::resource_login::CheckKind::PamAccount
    };
    let p = Zeroizing::new(q.password.take().unwrap_or_default());
    if auth && (p.is_empty() || p.len() > 1024 || p.contains('\0')) || !auth && !p.is_empty() {
        return Err(denied());
    }
    let candidate:Option<(i64,i64,bool,Option<String>)>=sqlx::query_as("SELECT u.id,u.auth_epoch,(u.migrated OR u.directory_managed),u.password_hash FROM users u JOIN LATERAL (SELECT 1 FROM effective_grants g WHERE g.user_id=u.id AND g.resource_id=$1 LIMIT 1) grant_check ON true WHERE u.username=$2 AND u.uid_number=$3 AND u.gid_number=$4 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required)").bind(rid).bind(&q.username).bind(q.uid_number).bind(q.gid_number).fetch_optional(&s.pool).await.map_err(|_|offline())?;
    let Some((id, epoch, managed, phc)) = candidate else {
        if auth {
            let _ = verify(s, p.to_string(), (*s.dummy_hash).clone()).await?;
        }
        crate::resource_login::record_check(s, phase, None, rid, false, origin);
        return Err(denied());
    };
    if auth {
        let ok = if managed {
            crate::directory::verify_login(&q.username, &p)
                .await
                .or_else(|e| if e.1 == "directory_password_change_required" { Ok(false) } else { Err(offline()) })?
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
            crate::resource_login::record_check(s, phase, Some(id), rid, false, origin);
            return Err(denied());
        }
    }
    // A grant, host credential or password may have changed during the asynchronous verify.
    let still:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN effective_grants g ON g.user_id=u.id JOIN resources r ON r.id=g.resource_id JOIN host_keys k ON k.resource_id=r.id WHERE u.id=$1 AND u.auth_epoch=$2 AND r.id=$3 AND r.active AND r.kind='server' AND k.token_digest=$4 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required) AND u.username=$5 AND u.uid_number=$6 AND u.gid_number=$7)").bind(id).bind(epoch).bind(rid).bind(&hd).bind(&q.username).bind(q.uid_number).bind(q.gid_number).fetch_one(&s.pool).await.map_err(|_|offline())?;
    crate::resource_login::record_check(s, phase, Some(id), rid, still, origin);
    if !still {
        return Err(denied());
    }
    Ok(Json(if auth {
        json!({"ok":true,"user_id":id,"resource_id":rid,"credential_epoch":epoch})
    } else {
        json!({"ok":true})
    }))
}
pub fn routes() -> Router<App> {
    Router::new()
        .route("/host/pam/auth", post(auth))
        .route("/host/pam/login-protection", post(crate::login_protection::sync))
        .route("/host/pam/account", post(account))
        .route(
            "/host/pam/login-events",
            post(crate::resource_login::host_event),
        )
        .route(
            "/host/grants",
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
        .layer(DefaultBodyLimit::max(REQUEST_BODY_BYTES))
        .layer(middleware::from_fn(crate::host_guard))
        .layer(middleware::from_fn(host_request_limits))
}

#[cfg(test)]
mod tests {
    use super::valid_member_identity;

    #[test]
    fn admits_normal_members_and_inclusive_posix_limits() {
        assert!(valid_member_identity("lab_member", 1000, 1));
        assert!(valid_member_identity("student", 1200, 1300));
        assert!(valid_member_identity("lab_member", 4_294_967_294, 4_294_967_294));
    }

    #[test]
    fn rejects_reserved_and_out_of_range_uids() {
        for uid in [i64::MIN, -1, 0, 1, 999, 4_294_967_295, i64::MAX] {
            assert!(!valid_member_identity("lab_member", uid, 1200));
        }
    }

    #[test]
    fn rejects_reserved_and_out_of_range_gids() {
        for gid in [i64::MIN, -1, 0, 4_294_967_295, i64::MAX] {
            assert!(!valid_member_identity("lab_member", 1200, gid));
        }
    }

    #[test]
    fn rejects_root_and_malformed_names_even_with_member_numbers() {
        for name in ["root", "", "../lab_member", "lab/member"] {
            assert!(!valid_member_identity(name, 1200, 1200));
        }
    }
}
