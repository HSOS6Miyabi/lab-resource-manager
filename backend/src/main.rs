mod idp;
mod accounts;
mod automation;
mod password_policy;
mod session_cleanup;
mod passkeys;
mod admin;
mod core;
mod client;
mod directory;
mod diagnostics;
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
mod log_window;
mod login_protection;
mod management;
mod pam;
mod posix_ids;
mod sites;
mod samba_sid;
mod resource_login;
mod group_directory;
mod sync_wake;
mod traffic_limit;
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
    crate::diagnostics::start();
    let url = env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .min_connections(1)
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(7))
        .connect(&url)
        .await?;
    let compatible_timescale = sqlx::query_scalar::<_, bool>(include_str!("timescale_required.sql"))
        .fetch_one(&pool)
        .await?;
    if !compatible_timescale {
        return Err("站点数据库须安装 TimescaleDB 2.18 或更新的 2.x 版本，并在 PostgreSQL 启动时预加载；请先由数据库管理员完成迁移".into());
    }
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
    sqlx::raw_sql(include_str!("password_policy.sql")).execute(&mut *tx).await?;
    sqlx::raw_sql(include_str!("resource_catalog_index.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("passkeys.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("group_directory.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(include_str!("directory_wake.sql"))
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
    sqlx::raw_sql(include_str!("log_hypertables.sql")).execute(&mut *tx).await?;
    tx.commit().await?;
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
    let protection = login_protection::Protection::load(&pool).await
        .map_err(|_| "无法读取登录防护策略")?;
    let s = App {
        protection: Arc::new(std::sync::Mutex::new(protection)),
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
    let mut wake_channels = Vec::with_capacity(5);
    if std::env::var_os("LAB_IDENTITY_SOCKET").is_some() {
        wake_channels.push("lab_directory_profile");
    }
    if directory_editor::enabled() {
        wake_channels.push("lab_directory_links");
    }
    if group_directory::enabled() {
        wake_channels.push(group_directory::WAKE_CHANNEL);
    }
    #[cfg(feature = "services")]
    {
        wake_channels.push("lab_directory_portraits");
        wake_channels.push(lab_services::api::BLOB_GC_WAKE_CHANNEL);
    }
    let mut wakes = sync_wake::channels(&s.pool, &wake_channels);
    if let Some(wake) = wakes.remove("lab_directory_profile") {
        let app = s.clone();
        let clock = s.clone();
        tokio::spawn(sync_wake::run_worker(
            wake, "LDAP login profile", 8,
            move || { let app = app.clone(); async move { directory::profile_tick(&app).await } },
            move || { let clock = clock.clone(); async move { directory::profile_next_due_ms(&clock).await } },
        ));
    }
    if let Some(wake) = wakes.remove("lab_directory_links") {
        let app = s.clone();
        let clock = s.clone();
        tokio::spawn(sync_wake::run_worker(
            wake, "LDAP links", 16,
            move || { let app = app.clone(); async move { directory_editor::link_tick(&app).await } },
            move || { let clock = clock.clone(); async move { directory_editor::link_next_due_ms(&clock).await } },
        ));
    }
    #[cfg(feature = "services")]
    if let Some(wake) = wakes.remove("lab_directory_portraits") {
        if directory_editor::enabled() {
            let app = s.clone();
            let clock = s.clone();
            tokio::spawn(sync_wake::run_worker(
                wake.clone(), "LDAP photo", 8,
                move || { let app = app.clone(); async move { directory_editor::photo_tick(&app).await } },
                move || { let clock = clock.clone(); async move { directory_editor::photo_next_due_ms(&clock).await } },
            ));
        }
        let app = s.clone();
        let clock = s.clone();
        tokio::spawn(sync_wake::run_worker(
            wake, "portrait repair", 8,
            move || { let app = app.clone(); async move { app.svc.backfill_portrait().await } },
            move || { let clock = clock.clone(); async move { clock.svc.backfill_portrait_next_due_ms().await } },
        ));
    }
    if let Some(wake) = wakes.remove(group_directory::WAKE_CHANNEL) {
        group_directory::start(s.clone(), wake);
    }
    resource_login::start(s.pool.clone());
    session_cleanup::start(s.pool.clone());
    let api = Router::new()
        .route("/setup", get(accounts::setup_status).post(accounts::setup))
        .route("/auth/login", post(accounts::login))
        .route("/auth/directory-reset", post(accounts::directory_reset))
        .route("/account-term/login", post(accounts::term_login))
        .route("/account-term/status", get(accounts::term_status))
        .route("/account-term/renewals", get(accounts::term_renewals))
        .route("/account-term/renew", post(accounts::term_renew))
        .route("/account-term/logout", post(accounts::term_logout))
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
        .route("/admin/settings/login-protection", get(login_protection::get).put(login_protection::put))
        .route("/admin/settings/login-protection/release", post(login_protection::release))
        .route("/admin/settings/password-policy", get(password_policy::read_global).put(password_policy::write_global))
        .route("/admin/users/{id}/password-policy", get(password_policy::read_user).put(password_policy::write_user))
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
            "/admin/terminal-applications", get(admin::terminal_applications),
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
        .route("/admin/settings/avatar-policy", axum::routing::patch(admin::patch_avatar_policy))
        .route("/admin/directory/preflight", post(directory::preflight))
        .route("/admin/directory/apply", post(directory::apply))
        .fallback(|| async { Error::missing() });
    #[cfg(feature = "services")]
    let api = api.route("/admin/users/{id}/avatar", get(admin::user_avatar).put(admin::user_avatar_put));
    let api = api.merge(passkeys::routes()).merge(automation::routes());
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
        .merge(idp::routes(&s).await?).nest("/api/v1", api)
        .layer(axum::middleware::from_fn(client::capture));
    client::load_geo();
    let bind = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    #[cfg(feature = "services")]
    let mut maintenance = service_maintenance::start(
        &s.svc, wakes.remove(lab_services::api::BLOB_GC_WAKE_CHANNEL),
    );
    let server = async move {
        #[cfg(unix)]
        if let Some(path) = bind.strip_prefix("unix:") {
            let listener = bind_unix(std::path::Path::new(path)).await?;
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            let app = app.layer(axum::Extension(axum::extract::ConnectInfo(peer)));
            return axum::serve(listener, app).await;
        }
        let listener = tokio::net::TcpListener::bind(bind).await?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
    }
    .await;
    #[cfg(feature = "services")]
    maintenance.shutdown().await;
    server?;
    Ok(())
}

#[cfg(unix)]
async fn bind_unix(path: &std::path::Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::fs;
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    if !path.is_absolute() {
        return Err(Error::new(ErrorKind::InvalidInput, "expected absolute socket path"));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            match UnixStream::connect(path).await {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => fs::remove_file(path)?,
                Err(e) => return Err(e),
                Ok(_) => return Err(Error::new(ErrorKind::AddrInUse, "socket already active")),
            }
        }
        Ok(_) => return Err(Error::new(ErrorKind::AlreadyExists, "expected socket")),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}
