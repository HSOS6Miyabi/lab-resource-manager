mod accounts;
mod session_cleanup;
mod passkeys;
mod admin;
mod core;
mod client;
mod directory;
mod directory_editor;
mod extensions;
mod groups;
#[cfg(feature = "sso")]
#[path = "../../sso/backend_adapter.rs"]
mod federation;
mod homes;
mod invitations;
mod lab_admin;
mod listing;
mod management;
mod pam;
mod posix_ids;
mod sites;
mod samba_sid;
mod resource_login;
mod group_directory;
#[cfg(feature = "services")]
mod service_maintenance;
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use core::*;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use std::{env, sync::Arc, time::Duration};
async fn guard(State(s): State<App>, mut req: Request, next: Next) -> Response {
    let Some(site) = s.sites.resolve(req.headers()).cloned() else {
        return Error::new(421, "unrecognized_public_site", "入口地址未配置").into_response();
    };
    req.extensions_mut().insert(site.clone());
    request_guard(req, next, Some(&site.origin)).await
}
async fn host_guard(req: Request, next: Next) -> Response {
    if req.method() == axum::http::Method::POST
        && !req.extensions().get::<sites::Site>().is_some_and(sites::Site::secure)
    {
        return Error::missing().into_response();
    }
    request_guard(req, next, None).await
}
async fn request_guard(req: Request, next: Next, origin: Option<&str>) -> Response {
    let unsafe_method = !matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );
    if unsafe_method {
        let h = req.headers();
        let mut origins = h.get_all("origin").iter();
        if origins
            .next()
            .is_some_and(|v| origin.is_none() || v.to_str().ok() != origin)
            || origins.next().is_some()
            || h.get("sec-fetch-site").is_some_and(|v| v == "cross-site")
        {
            return Err::<(), _>(Error::forbidden()).into_response();
        }
        if !h
            .get("content-type")
            .and_then(|x| x.to_str().ok())
            .is_some_and(|x| {
                x.split(';').next() == Some("application/json")
                    || (req.uri().path().ends_with("/avatar") && x == "image/avif")
                    || (req.uri().path().ends_with("/attachments")
                        && x == "application/octet-stream")
            })
        {
            return Error::new(415, "content_type", "不支持的请求格式").into_response();
        }
    }
    let mut res = next.run(req).await;
    if [400, 405, 413, 415, 422].contains(&res.status().as_u16())
        && !res
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json"))
    {
        res = match res.status().as_u16() {
            413 => Error::new(413, "too_large", "文件或请求内容过大"),
            405 => Error::new(405, "method_not_allowed", "不支持此操作"),
            415 => Error::new(415, "content_type", "请求格式不受支持"),
            _ => Error::new(422, "invalid", "请求字段或格式有误，请检查后重试"),
        }
        .into_response();
    }
    res.headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    res.headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    res
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .min_connections(1)
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(7))
        .connect(&url)
        .await?;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(12239472)")
        .execute(&mut *tx)
        .await?;
    // Order startup schema locks after the existing administrative writer lock.
    sqlx::query("SELECT pg_advisory_xact_lock(6810379)")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("passkeys.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("group_directory.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("posix_ids.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("lab_admin.sql"))
        .execute(&mut *tx)
        .await?;
    #[cfg(feature = "sso")]
    sqlx::raw_sql(include_str!("../../sso/schema.sql"))
        .execute(&mut *tx)
        .await?;
    samba_sid::migrate(&mut tx).await?;
    sqlx::raw_sql(include_str!("resource_login.sql")).execute(&mut *tx).await?;
    tx.commit().await?;
    #[cfg(feature = "sso")]
    if !matches!(
        tokio::time::timeout(Duration::from_secs(8),federation::bootstrap_legacy_migration(&pool)).await,
        Ok(Ok(()))
    ) {
        eprintln!("Legacy provider migration requires administrator attention; existing configuration is unchanged");
    }
    let secret = env::var("LAB_BOOTSTRAP_TOKEN_FILE")
        .ok()
        .map(std::fs::read_to_string)
        .transpose()?
        .or_else(|| env::var("LAB_BOOTSTRAP_TOKEN").ok())
        .unwrap_or_default()
        .trim()
        .to_owned();
    if !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users)")
        .fetch_one(&pool)
        .await?
        && secret.len() < 32
    {
        return Err("首次启动需设置不少于32字节的初始化令牌文件".into());
    }
    let require_https = env::var("LAB_COOKIE_SECURE").as_deref() != Ok("false");
    let origin = env::var("PUBLIC_ORIGIN").unwrap_or_else(|_| {
        if require_https {
            "https://localhost:8080".to_owned()
        } else {
            "http://localhost:8080".to_owned()
        }
    });
    let sites = sites::Sites::config(
        &origin,
        &env::var("PUBLIC_BASE_PATH").unwrap_or_default(),
        &env::var("PUBLIC_SITES").unwrap_or_else(|_| "[]".into()),
        require_https,
    )?;
    #[cfg(feature = "services")]
    let svc = {
        let k = std::fs::read(env::var("LAB_MASTER_KEY_FILE")?)?;
        let key = if k.len() == 32 {
            k
        } else {
            hex::decode(std::str::from_utf8(&k)?.trim())?
        };
        let svc = lab_services::api::ServiceState::new(
            pool.clone(),
            &key,
            sites.primary().root_url(),
            env::var("LAB_STORAGE_ROOT")
                .unwrap_or_else(|_| "/var/lib/lab/blobs".into())
                .into(),
        )?;
        let svc = svc.with_directory_reset(Arc::new(directory::Recovery));
        svc.migrate().await?;
        svc
    };
    let s = App {
        pool,
        #[cfg(feature = "services")]
        svc,
        bootstrap: Arc::new(digest(&secret)),
        #[cfg(feature = "sso")]
        secure: require_https,
        sites,
        lim: Default::default(),
        hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        dummy_hash: Arc::new(hash_sync(&token()).unwrap()),
    };
    if std::env::var_os("LAB_IDENTITY_SOCKET").is_some() {
        let da = s.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            loop {
                tick.tick().await;
                for _ in 0..8 {
                    if !matches!(directory::profile_tick(&da).await, Ok(true)) {
                        break;
                    }
                }
            }
        });
    }
    #[cfg(feature="services")]
    {
        let photos=s.clone();
        tokio::spawn(async move {
            let mut tick=tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                for _ in 0..8 {
                    let converted=photos.svc.backfill_portrait().await.unwrap_or(false);
                    let synced=directory_editor::photo_tick(&photos).await.unwrap_or(false);
                    if !converted && !synced {break;}
                }
            }
        });
    }
    if directory_editor::enabled() {
        let links=s.clone();
        tokio::spawn(async move {
            let mut tick=tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                for _ in 0..16 {
                    if !matches!(directory_editor::link_tick(&links).await,Ok(true)) { break; }
                }
            }
        });
    }
    group_directory::start(s.clone());
    resource_login::start(s.pool.clone());
    session_cleanup::start(s.pool.clone());
    let api = Router::new()
        .route("/setup", get(accounts::setup_status).post(accounts::setup))
        .route("/auth/login", post(accounts::login))
        .route("/auth/logout", post(accounts::logout))
        .route("/public/invitations/email", post(invitations::verify_address))
        .route("/public/invitations/resolve", post(invitations::resolve))
        .route(
            "/admin/invitations",
            get(listing::invitations).post(invitations::create),
        )
        .route(
            "/admin/invitations/{id}",
            axum::routing::delete(invitations::revoke),
        )
        .route(
            "/me/preferences",
            axum::routing::patch(invitations::preference),
        )
        .route("/me/labs", get(invitations::member_labs))
        .route("/applications", post(accounts::apply))
        .route("/me", get(accounts::me).patch(accounts::profile))
        .route("/me/password", post(accounts::password))
        .route("/me/resources", get(listing::member_resources))
        .route("/me/applications", get(listing::member_apps))
        .route("/me/renewals", post(accounts::renew))
        .route("/me/ssh-keys", get(accounts::keys).post(accounts::add_key))
        .route(
            "/me/ssh-keys/{id}",
            axum::routing::delete(accounts::del_key),
        )
        .route("/admin/applications", get(listing::applications))
        .route(
            "/admin/users/{id}/lab-administrator",
            axum::routing::put(lab_admin::assign),
        )
        .route("/admin/applications/{id}/defaults", get(admin::defaults))
        .route("/admin/applications/{id}/approve", post(admin::approve))
        .route("/admin/applications/{id}/reject", post(admin::reject))
        .route("/admin/users/{id}/directory", get(directory_editor::user).put(directory_editor::save_user))
        .route("/admin/users/{id}/reset-password", post(directory_editor::reset))
        .route("/admin/directory/groups", get(directory_editor::groups))
        .route("/admin/directory/groups/{id}", get(directory_editor::group).put(directory_editor::save_group))
        .route("/admin/users", get(listing::users).post(admin::create_user))
        .route(
            "/admin/users/{id}",
            get(admin::user_detail)
                .patch(admin::patch_user)
                .delete(admin::delete_user),
        )
        .route(
            "/admin/users/{id}/grants",
            axum::routing::put(admin::user_grants),
        )
        .route(
            "/admin/resources",
            get(listing::resources).post(admin::create_resource),
        )
        .route(
            "/admin/resources/{id}",
            axum::routing::patch(admin::patch_resource).delete(admin::delete_resource),
        )
        .route(
            "/admin/resources/{id}/host-token",
            get(admin::host_token_status).post(admin::host_token),
        )
        .merge(pam::routes())
        .route(
            "/admin/departments",
            get(listing::departments).post(admin::create_department),
        )
        .route(
            "/admin/departments/{id}",
            axum::routing::patch(admin::patch_department).delete(admin::delete_department),
        )
        .route("/admin/labs", get(listing::labs).post(admin::create_lab))
        .route(
            "/admin/labs/{id}",
            axum::routing::patch(admin::patch_lab).delete(admin::delete_lab),
        )
        .route(
            "/admin/groups",
            get(listing::groups).post(groups::create),
        )
        .route(
            "/admin/groups/{id}",
            axum::routing::patch(groups::patch).delete(groups::delete),
        )
        .route("/admin/groups/{id}/ldap-status", get(groups::ldap_status))
        .route(
            "/admin/groups/{id}/grants",
            axum::routing::put(groups::patch),
        )
        .route(
            "/admin/settings",
            get(admin::settings).patch(admin::patch_settings),
        )
        .route("/admin/system/samba-sid", get(samba_sid::read).put(samba_sid::edit))
        .route("/admin/audit", get(listing::audit_events))
        .route("/me/resource-login-logs",get(resource_login::mine))
        .route("/admin/resource-login-logs",get(resource_login::manage))
        .route("/admin/settings/resource-login-retention",get(resource_login::retention_get).put(resource_login::retention_put))
        .route("/admin/settings/posix-id-cursors", get(posix_ids::get).put(posix_ids::put))
        .route("/me/options", get(admin::member_options))
        .route("/admin/directory/preflight", post(directory::preflight))
        .route("/admin/directory/apply", post(directory::apply))
        .fallback(|| async { Error::missing() });
    #[cfg(feature = "services")]
    let api = api.route("/admin/users/{id}/avatar", get(admin::user_avatar));
    let api = api.merge(passkeys::routes());
    #[cfg(feature = "sso")]
    let api = api.merge(federation::routes());
    let api = api.with_state(s.clone()).merge(extensions::routes(&s));
    let api = api
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(middleware::from_fn_with_state(s.clone(), guard));
    let app = Router::new()
        .route(
            "/healthz",
            get(|State(s): State<App>| async move {
                sqlx::query("SELECT 1")
                    .execute(&s.pool)
                    .await
                    .map(|_| Json(json!({"status":"ok"})))
                    .map_err(Error::from)
            }),
        )
        .with_state(s.clone())
        .nest("/api/v1", api)
        .layer(axum::middleware::from_fn(client::capture));
    client::load_geo();
    let listener = tokio::net::TcpListener::bind(
        env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
    )
    .await?;
    #[cfg(feature = "services")]
    let mut maintenance = service_maintenance::start(&s.svc);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await;
    #[cfg(feature = "services")]
    maintenance.shutdown().await;
    server?;
    Ok(())
}
