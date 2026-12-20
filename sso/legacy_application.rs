//! Verify a replacement OIDC application on its actual registered callback.
use super::{legacy_migration::Receipt, provider_err};
use crate::{core::*, sites::Site};
use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, DefaultBodyLimit, State},
    http::{header, HeaderMap},
    routing::post,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    client_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    state: String,
    code: String,
    client_secret: String,
}

fn bad_flow() -> Error {
    Error::new(409, "legacy_application_check_unavailable", "应用尚未完成可信的替代接入检查")
}
fn body<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, Error> {
    input.map(|Json(v)| v).map_err(|err| {
        if err.status().as_u16() == 413 {
            Error::new(413, "too_large", "应用验证请求超过限制")
        } else {
            Error::bad("应用验证请求格式无效")
        }
    })
}
fn gate(h: &HeaderMap) -> Result<&str, Error> {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(Error::unauth)
}
fn supported_app(receipt: Receipt, resource: i64) -> Result<String, Error> {
    let mut rows = receipt.clients.into_iter().filter(|app| app.resource_id == resource);
    let row = rows.next().ok_or_else(bad_flow)?;
    if rows.next().is_some() || row.protocol != "oidc" || row.callbacks.len() != 1 {
        return Err(bad_flow());
    }
    let callback = row.callbacks.into_iter().next().ok_or_else(bad_flow)?;
    let uri = reqwest::Url::parse(&callback).map_err(|_| bad_flow())?;
    if uri.scheme() != "https" || uri.host().is_none() || !uri.username().is_empty()
        || uri.password().is_some() || uri.query().is_some() || uri.fragment().is_some()
    {
        return Err(bad_flow());
    }
    Ok(callback)
}

async fn start(
    State(app): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Extension(site): Extension<Site>,
    h: HeaderMap,
    input: Result<Json<Begin>, JsonRejection>,
) -> R {
    if !site.secure() {
        return Err(Error::missing());
    }
    throttle(&app, format!("legacy-application-start:{}", ip.ip()), 30, 60)?;
    let credential = digest(gate(&h)?);
    let Begin { client_id } = body(input)?;
    if client_id.is_empty() || client_id.len() > 256 || client_id.chars().any(char::is_control) {
        return Err(Error::bad("应用客户端标识无效"));
    }
    let record: Option<(i64, String, String, serde_json::Value, String, i64)> = sqlx::query_as(
        "SELECT r.id,m.source_issuer,m.source_fingerprint,m.source_receipt,p.issuer,p.generation
           FROM sso_app_gate k JOIN resources r ON r.id=k.resource_id AND r.active AND r.kind='application'
           JOIN oidc_provider p ON p.id=1 AND p.enabled AND p.client_secret_cipher IS NOT NULL
           CROSS JOIN sso_legacy_migration m
          WHERE k.token_hash=$1 AND p.client_id<>$2 AND m.applied_at IS NOT NULL AND p.issuer<>m.source_issuer
            AND (SELECT count(*) FROM sso_legacy_migration)=1
            AND m.baseline=sso_legacy_local_inventory(m.source_issuer)")
        .bind(&credential).bind(&client_id).fetch_optional(&app.pool).await?;
    let (resource, source, fingerprint, archived, issuer, generation) = record.ok_or_else(bad_flow)?;
    let callback = supported_app(serde_json::from_value(archived).map_err(|_| Error::internal())?, resource)?;
    let cfg = lab_sso::Config {
        issuer: issuer.clone(), client_id: client_id.clone(),
        // Authorization endpoint does not use client authentication. Only the
        // owner's application sends its credential for the code exchange.
        client_secret: "not-used-at-authorization-endpoint".into(),
        redirect_uri: callback.clone(), dev_loopback: cfg!(test),
    };
    let flow = lab_sso::start(&cfg).await.map_err(provider_err)?;
    let saved = sqlx::query(
        "INSERT INTO sso_legacy_application_flow(resource_id,source_issuer,source_fingerprint,issuer,generation,
                 client_id,callback_url,state_hash,nonce,verifier,gate_hash,expires_at)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now()+interval '5 minutes'
          WHERE EXISTS(SELECT 1 FROM sso_app_gate WHERE resource_id=$1 AND token_hash=$11)
            AND EXISTS(SELECT 1 FROM oidc_provider WHERE id=1 AND enabled AND issuer=$4 AND generation=$5 AND client_id<>$6)
         ON CONFLICT(resource_id) DO UPDATE SET source_issuer=EXCLUDED.source_issuer,
            source_fingerprint=EXCLUDED.source_fingerprint,issuer=EXCLUDED.issuer,generation=EXCLUDED.generation,
            client_id=EXCLUDED.client_id,callback_url=EXCLUDED.callback_url,state_hash=EXCLUDED.state_hash,
            nonce=EXCLUDED.nonce,verifier=EXCLUDED.verifier,gate_hash=EXCLUDED.gate_hash,expires_at=EXCLUDED.expires_at
          WHERE sso_legacy_application_flow.expires_at<=now()
             OR sso_legacy_application_flow.gate_hash<>EXCLUDED.gate_hash
             OR sso_legacy_application_flow.issuer<>EXCLUDED.issuer
             OR sso_legacy_application_flow.generation<>EXCLUDED.generation")
        .bind(resource).bind(source).bind(fingerprint).bind(issuer).bind(generation)
        .bind(client_id).bind(&callback).bind(digest(&flow.state)).bind(flow.nonce).bind(flow.verifier)
        .bind(&credential).execute(&app.pool).await?.rows_affected();
    if saved != 1 {
        return Err(bad_flow());
    }
    Ok(Json(json!({"authorization_url":flow.location,"state":flow.state,
                   "redirect_uri":callback,"expires_in":300})))
}

async fn finish(
    State(app): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Extension(site): Extension<Site>,
    h: HeaderMap,
    input: Result<Json<Complete>, JsonRejection>,
) -> R {
    if !site.secure() {
        return Err(Error::missing());
    }
    throttle(&app, format!("legacy-application-finish:{}", ip.ip()), 60, 60)?;
    let credential = digest(gate(&h)?);
    let Complete { state, code, client_secret } = body(input)?;
    if !(16..=160).contains(&state.len()) || code.is_empty() || code.len()>4096
        || client_secret.is_empty() || client_secret.len()>4096
    {
        return Err(bad_flow());
    }
    let record: Option<(i64,String,String,String,i64,String,String,String,String,DateTime<Utc>)> =
        sqlx::query_as(
        "DELETE FROM sso_legacy_application_flow f USING sso_app_gate k,oidc_provider p
          WHERE f.state_hash=$1 AND k.token_hash=$2 AND f.gate_hash=$2 AND k.resource_id=f.resource_id
            AND p.id=1 AND p.enabled AND p.issuer=f.issuer AND p.generation=f.generation
            AND p.client_id<>f.client_id AND f.expires_at>now()
          RETURNING f.resource_id,f.source_issuer,f.source_fingerprint,f.issuer,f.generation,
            f.client_id,f.callback_url,f.nonce,f.verifier,f.expires_at")
        .bind(digest(&state)).bind(&credential).fetch_optional(&app.pool).await?;
    let (resource, source, fingerprint, issuer, generation, client_id, callback, nonce, verifier, expiry) =
        record.ok_or_else(bad_flow)?;
    // No credentials or provider response are stored. The one-time pending
    // row was already consumed, including on rejected provider exchanges.
    let cfg = lab_sso::Config { issuer:issuer.clone(),client_id:client_id.clone(),client_secret,
        redirect_uri:callback.clone(),dev_loopback:cfg!(test) };
    let verified = lab_sso::finish(&cfg, code, nonce, verifier).await.map_err(provider_err)?;
    if verified.issuer != issuer { return Err(bad_flow()); }
    let mut tx = app.pool.begin().await?;
    let saved = sqlx::query(
        "INSERT INTO sso_legacy_verified_application(source_issuer,source_fingerprint,issuer,generation,
             resource_id,client_id,callback_url,subject,user_id,gate_hash,verified_at)
         SELECT $1,$2,$3,$4,$5,$6,$7,l.subject,l.user_id,k.token_hash,statement_timestamp()
           FROM sso_legacy_migration m
           JOIN oidc_provider p ON p.id=1 AND p.enabled AND p.client_secret_cipher IS NOT NULL
           JOIN resources r ON r.id=$5 AND r.active AND r.kind='application'
           JOIN sso_app_gate k ON k.resource_id=r.id AND k.token_hash=$10
           JOIN oidc_subject_link l ON l.issuer=p.issuer AND l.subject=$8
           JOIN users u ON u.id=l.user_id AND u.state='active'
             AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
           JOIN effective_grants g ON g.resource_id=r.id AND g.user_id=u.id
          WHERE m.source_issuer=$1 AND m.source_fingerprint=$2 AND m.applied_at IS NOT NULL
            AND p.issuer=$3 AND p.generation=$4 AND p.client_id<>$6 AND p.issuer<>m.source_issuer
            AND $9>statement_timestamp() AND (SELECT count(*) FROM sso_legacy_migration)=1
            AND m.baseline=sso_legacy_local_inventory(m.source_issuer)
          FOR SHARE OF p,r,k,l,u
         ON CONFLICT(source_issuer,issuer,generation,resource_id) DO UPDATE
            SET client_id=EXCLUDED.client_id,callback_url=EXCLUDED.callback_url,
             subject=EXCLUDED.subject,user_id=EXCLUDED.user_id,gate_hash=EXCLUDED.gate_hash,verified_at=EXCLUDED.verified_at")
        .bind(source).bind(fingerprint).bind(issuer).bind(generation).bind(resource)
        .bind(client_id).bind(callback).bind(verified.subject).bind(expiry).bind(&credential)
        .execute(&mut *tx).await.map_err(|err| {
            if err.as_database_error().is_some_and(|db| db.is_unique_violation()) {
                bad_flow()
            } else { Error::from(err) }
        })?.rows_affected();
    if saved != 1 { return Err(bad_flow()); }
    audit(&mut tx,None,"sso.legacy.application_verified",resource).await?;
    tx.commit().await?;
    Ok(Json(json!({"verified":true,"resource_id":resource})))
}

pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/sso/legacy-application-check/start", post(start))
        .route("/sso/legacy-application-check/finish", post(finish))
        .layer(DefaultBodyLimit::max(9_000))
}
