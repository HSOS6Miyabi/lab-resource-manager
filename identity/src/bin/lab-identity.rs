use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ldap3::{exop::PasswordModify, LdapConnAsync, LdapConnSettings};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::{
    collections::HashMap,
    env,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use zeroize::Zeroize;
#[path = "../ldif_native.rs"]
#[allow(dead_code)] // borrowed planner helpers are also used by the standalone test harness
mod ldif_native;
#[derive(Clone)]
struct Config {
    token_hash: [u8; 32],
    stage: PathBuf,
    target: PathBuf,
    base: String,
    bind_dn: Option<String>,
    pwfile: Option<String>,
    ca: Option<String>,
    uri: Option<String>,
}
impl Config {
    fn enabled(&self) -> bool {
        self.uri.is_some() && self.bind_dn.is_some() && self.ca.is_some() && self.pwfile.is_some()
    }
}
struct Plan {
    source: String,
    seal: String,
    deadline: Instant,
}
struct App {
    cfg: Config,
    plans: Mutex<HashMap<String, Plan>>,
    busy: Arc<Semaphore>,
    binds: Semaphore,
}
type S = Arc<App>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    source_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply {
    plan_id: String,
}
fn valid_id(x: &str) -> bool {
    !x.is_empty()
        && x.len() <= 64
        && x.as_bytes()[0].is_ascii_alphanumeric()
        && x.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn auth(s: &App, h: &HeaderMap) -> bool {
    let v = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let digest = Sha256::digest(v.as_bytes());
    !v.is_empty() && bool::from(s.cfg.token_hash.ct_eq(digest.as_slice()))
}
fn resp(code: StatusCode, v: Value) -> Response {
    (code, [("Cache-Control", "no-store")], Json(v)).into_response()
}
fn err(st: StatusCode, code: &str) -> Response {
    resp(st, json!({"ok":false,"error":code}))
}
fn protected(s: &App, h: &HeaderMap) -> Option<Response> {
    if auth(s, h) {
        None
    } else {
        Some(err(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}
async fn staged_import(
    c: &Config,
    id: &str,
    seal: Option<&str>,
    permit: OwnedSemaphorePermit,
) -> Result<Value, Response> {
    if !valid_id(id) {
        return Err(err(StatusCode::BAD_REQUEST, "invalid_source_id"));
    }
    if seal.is_some() && !c.enabled() {
        return Err(err(StatusCode::CONFLICT, "apply_not_configured"));
    }
    let source = c.stage.join(format!("{id}.ldif"));
    let target = c.target.clone();
    let base = c.base.clone();
    let users = env::var("LAB_IDENTITY_USERS_DN").unwrap_or_else(|_| format!("cn=users,{base}"));
    let roots = env::var("LAB_IDENTITY_ALLOWED_HOME_ROOTS").unwrap_or_else(|_| "/home".to_string());
    let seal_owned = seal.map(str::to_string);
    // Parse bounded regular files and build reports off the runtime workers.
    // Retain the sole permit until work finishes; no timeouts to spawn concurrent
    // orphan blocking jobs from subsequent HTTP requests.
    let (mut value, rows, _permit) = tokio::task::spawn_blocking(move || {
        let _held = permit;
        let plan = ldif_native::preflight(&ldif_native::Options {
            source: &source,
            target_snapshot: Some(&target),
            base_dn: &base,
            users_dn: Some(&users),
            allowed_home_roots: &roots,
            expected_seal: seal_owned.as_deref(),
            require_verifiers: seal_owned.is_some(),
        })?;
        let report = plan.dry_run_json(true, seal_owned.is_none())?;
        let v: Value = serde_json::from_slice(&report).map_err(|_| ldif_native::Fault {
            code: "manifest_unavailable",
            record: 0,
        })?;
        let rows = if seal_owned.is_some() {
            plan.entries()
                .map(|e| LdapStageEntry {
                    dn: e.dn().to_string(),
                    attrs: e
                        .allowed_attributes()
                        .map(|(k, v)| (k.to_string(), v.into_iter().map(|x| x.to_vec()).collect()))
                        .collect(),
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok::<_, ldif_native::Fault>((v, rows, _held))
    })
    .await
    .map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "planner_unavailable"))?
    .map_err(|e| resp(StatusCode::UNPROCESSABLE_ENTITY, e.json()))?;
    if seal.is_some() {
        let count = match timeout(Duration::from_secs(120), native_import(c, &rows)).await {
            Ok(Ok(n)) => n,
            Ok(Err(code)) => return Err(err(StatusCode::UNPROCESSABLE_ENTITY, code)),
            Err(_) => {
                return Err(err(
                    StatusCode::GATEWAY_TIMEOUT,
                    "job_outcome_unknown_recheck_target",
                ))
            }
        };
        value["mode"] = json!("committed");
        value["verified_adds"] = json!(count);
    }
    Ok(value)
}
async fn preview(State(s): State<S>, h: HeaderMap, Json(params): Json<Preview>) -> Response {
    if let Some(r) = protected(&s, &h) {
        return r;
    }
    let permit = match s.busy.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return err(StatusCode::TOO_MANY_REQUESTS, "busy"),
    };
    let v = match staged_import(&s.cfg, &params.source_id, None, permit).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let seal = match v["internal_seal"].as_str() {
        Some(v) if v.len() == 64 => v.to_owned(),
        _ => return err(StatusCode::BAD_GATEWAY, "bad_plan"),
    };
    let mut map = s.plans.lock().await;
    map.retain(|_, p| p.deadline > Instant::now());
    if map.len() >= 256 {
        return err(StatusCode::TOO_MANY_REQUESTS, "too_many_plans");
    }
    let mut key = [0u8; 24];
    OsRng.fill_bytes(&mut key);
    let id = hex::encode(key);
    map.insert(
        id.clone(),
        Plan {
            source: params.source_id,
            seal,
            deadline: Instant::now() + Duration::from_secs(300),
        },
    );
    let incomplete = v["warnings"]
        .as_object()
        .map(|w| w.keys().any(|k| k.starts_with("missing_")))
        .unwrap_or(true);
    resp(
        StatusCode::OK,
        json!({"ok":true,"plan_id":id,"expires_in":300,"summary":{"adds":v["adds"],"counts":v["counts"],"warnings":v["warnings"]},"apply_enabled":s.cfg.enabled()&&!incomplete,"manifest":v["manifest"]}),
    )
}
async fn apply(State(s): State<S>, h: HeaderMap, Json(params): Json<Apply>) -> Response {
    if let Some(r) = protected(&s, &h) {
        return r;
    }
    if !s.cfg.enabled() {
        return err(StatusCode::CONFLICT, "apply_not_configured");
    }
    let permit = match s.busy.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return err(StatusCode::TOO_MANY_REQUESTS, "busy"),
    };
    let plan = s.plans.lock().await.remove(&params.plan_id);
    let p = match plan {
        Some(p) if p.deadline > Instant::now() => p,
        _ => return err(StatusCode::CONFLICT, "plan_expired_or_consumed"),
    };
    let v = match staged_import(&s.cfg, &p.source, Some(&p.seal), permit).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    resp(
        StatusCode::OK,
        json!({"ok":true,"summary":{"adds":v["adds"],"counts":v["counts"],"warnings":v["warnings"]},"manifest":v["manifest"]}),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bind {
    username: String,
    password: String,
}
impl Drop for Bind {
    fn drop(&mut self) {
        self.password.zeroize()
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    username: String,
    current_password: String,
    new_password: String,
}
impl Drop for Change {
    fn drop(&mut self) {
        self.current_password.zeroize();
        self.new_password.zeroize()
    }
}
fn valid_user(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && (s.as_bytes()[0].is_ascii_alphanumeric() || s.as_bytes()[0] == b'_')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.$-".contains(&c))
}
const PASSWORD_POLICY: &str = "1.3.6.1.4.1.42.2.27.8.5.1";

// OpenLDAP encodes a short SEQUENCE of optional warning [0] and error [1].
fn password_control(value: &[u8]) -> Result<bool, LError> {
    let [0x30, len, body @ ..] = value else { return Err(LError::Down) };
    let mut rest = body;
    if *len as usize != rest.len() { return Err(LError::Down); }
    let mut required = false;
    if let [0xa0, size, tag, n, tail @ ..] = rest {
        if !matches!(tag, 0x80 | 0x81) || !(1..=4).contains(n) || *size != *n + 2 || tail.len() < *n as usize {
            return Err(LError::Down);
        }
        required = *tag == 0x81;
        rest = &tail[*n as usize..];
    }
    match rest {
        [] => Ok(required),
        [0x81, 1, 0 | 2] => Ok(true),
        _ => Err(LError::Denied),
    }
}

enum LError {
    ChangeRequired,
    Denied,
    Down,
    Unconfigured,
    Policy,
}
async fn connect_directory(c: &Config) -> Result<ldap3::Ldap, LError> {
    let uri = c.uri.as_ref().ok_or(LError::Unconfigured)?;
    if uri == "ldapi://%2Frun%2Flab-ldapi%2Fdirectory.sock" {
        let (conn, ldap) = timeout(Duration::from_secs(4), LdapConnAsync::new(uri))
            .await.map_err(|_| LError::Down)?.map_err(|_| LError::Down)?;
        ldap3::drive!(conn);
        return Ok(ldap);
    }
    let url = reqwest::Url::parse(uri).map_err(|_| LError::Unconfigured)?;
    if url.scheme() != "ldaps"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        #[cfg(test)]
        eprintln!("synthetic bad config: LDAP endpoint");
        return Err(LError::Unconfigured);
    }
    let mut tls = native_tls::TlsConnector::builder();
    tls.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
    if let Some(path) = &c.ca {
        let pem = tokio::fs::read(path)
            .await
            .map_err(|_| LError::Unconfigured)?;
        let cert = native_tls::Certificate::from_pem(&pem).map_err(|_| LError::Unconfigured)?;
        tls.add_root_certificate(cert);
    }
    let connector = tls.build().map_err(|_| LError::Unconfigured)?;
    let settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(4))
        .set_connector(connector);
    let (conn, ldap) = LdapConnAsync::with_settings(settings, uri)
        .await
        .map_err(|_e| {
            #[cfg(test)]
            eprintln!("synthetic transport stage: {}", _e);
            LError::Down
        })?;
    ldap3::drive!(conn);
    Ok(ldap)
}
async fn ldap_auth(c: &Config, user: &str, pw: &str, new: Option<&str>) -> Result<(), LError> {
    if !valid_user(user) || pw.is_empty() || pw.len() > 1024 || pw.contains('\0') {
        return Err(LError::Denied);
    }
    if new.is_some_and(|n| n.len() < 12 || n.len() > 1024 || n.contains('\0')) {
        return Err(LError::Policy);
    }
    let mut ldap = connect_directory(c).await?;
    let suffix =
        env::var("LAB_IDENTITY_USERS_DN").unwrap_or_else(|_| format!("cn=users,{}", c.base));
    let dn = format!("uid={user},{suffix}"); // user format deliberately excludes DN metacharacters
    let result = ldap.with_controls(vec![ldap3::controls::RawControl {
        ctype: PASSWORD_POLICY.to_owned(), crit: false, val: None,
    }]).simple_bind(&dn, pw).await.map_err(|_e| {
        #[cfg(test)]
        eprintln!("synthetic bind stage: {}", _e);
        LError::Down
    })?;
    #[cfg(test)]
    eprintln!("synthetic bind LDAP rc: {}", result.rc);
    match result.rc {
        0 => {}
        32 | 48 | 49 => return Err(LError::Denied),
        _ => return Err(LError::Down),
    }
    for control in &result.ctrls {
        if control.1.ctype == PASSWORD_POLICY
            && password_control(control.1.val.as_deref().ok_or(LError::Down)?)?
            && new.is_none()
        {
            return Err(LError::ChangeRequired);
        }
    }
    if let Some(n) = new {
        let r = ldap
            .extended(PasswordModify {
                user_id: None,
                old_pass: Some(pw),
                new_pass: Some(n),
            })
            .await
            .map_err(|_| LError::Down)?;
        if [19, 50, 53].contains(&r.1.rc) {
            return Err(LError::Policy);
        }
        if r.1.rc != 0 {
            return Err(LError::Down);
        }
    }
    let _ = ldap.unbind().await;
    Ok(())
}
async fn creds(s: &App, h: &HeaderMap, u: &str, p: &str, n: Option<&str>) -> Response {
    if let Some(r) = protected(s, h) {
        return r;
    }
    let _permit = match s.binds.try_acquire() {
        Ok(p) => p,
        Err(_) => return err(StatusCode::TOO_MANY_REQUESTS, "busy"),
    };
    let mode = env::var("LAB_IDENTITY_PASSWORD_CHANGE_MODE").unwrap_or_default();
    if n.is_some() && !["ldap-only", "directory-managed-smb"].contains(&mode.as_str()) {
        return err(StatusCode::CONFLICT, "password_change_not_configured");
    }
    match timeout(Duration::from_secs(7), ldap_auth(&s.cfg, u, p, n)).await {
        Ok(Ok(())) => resp(
            StatusCode::OK,
            if n.is_some() {
                json!({"ok":true,"smb_sync":if mode=="ldap-only"{"not_configured"}else{"provider_managed_not_verified"}})
            } else {
                json!({"ok":true})
            },
        ),
        Ok(Err(LError::Denied)) => err(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        Ok(Err(LError::ChangeRequired)) => err(StatusCode::FORBIDDEN, "directory_password_change_required"),
        Ok(Err(LError::Policy)) => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "directory_password_policy",
        ),
        Ok(Err(LError::Unconfigured)) => {
            err(StatusCode::SERVICE_UNAVAILABLE, "directory_not_configured")
        }
        _ => err(StatusCode::SERVICE_UNAVAILABLE, "directory_unavailable"),
    }
}
async fn bind_user(State(s): State<S>, h: HeaderMap, Json(p): Json<Bind>) -> Response {
    creds(&s, &h, &p.username, &p.password, None).await
}
async fn change(State(s): State<S>, h: HeaderMap, Json(p): Json<Change>) -> Response {
    creds(
        &s,
        &h,
        &p.username,
        &p.current_password,
        Some(&p.new_password),
    )
    .await
}
include!("../provision.inc.rs");
include!("../reconcile.inc.rs");
include!("../group_sync.inc.rs");
include!("../native_ldap_apply.inc.rs");
fn var(k: &str, default: &str) -> String {
    env::var(k).unwrap_or_else(|_| default.into())
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: std::net::SocketAddr = var("LAB_IDENTITY_BIND", "127.0.0.1:39172").parse()?;
    if !bind.ip().is_loopback() {
        return Err("auxiliary listener must be loopback".into());
    }
    let token = env::var("LAB_IDENTITY_TOKEN")
        .ok()
        .or_else(|| {
            std::fs::read_to_string(var(
                "LAB_IDENTITY_TOKEN_FILE",
                "/run/secrets/lab_identity_token",
            ))
            .ok()
        })
        .ok_or("service secret not configured")?;
    if token.trim().len() < 32 {
        return Err("service secret too short".into());
    }
    let cfg = Config {
        token_hash: Sha256::digest(token.trim().as_bytes()).into(),
        stage: var("LAB_IDENTITY_STAGE", "/run/lab-identity/staged").into(),
        target: var(
            "LAB_IDENTITY_TARGET_SNAPSHOT",
            "/run/lab-identity/target.ldif",
        )
        .into(),
        base: env::var("LAB_IDENTITY_BASE")?,
        bind_dn: env::var("LAB_IDENTITY_BIND_DN").ok(),
        pwfile: env::var("LAB_IDENTITY_PASSWORD_FILE").ok(),
        ca: env::var("LAB_IDENTITY_CA").ok(),
        uri: env::var("LAB_IDENTITY_TARGET_URI").ok(),
    };
    let state = Arc::new(App {
        cfg,
        plans: Mutex::new(HashMap::new()),
        busy: Arc::new(Semaphore::new(1)),
        binds: Semaphore::new(8),
    });
    let app = Router::new()
        .route("/healthz", get(|| async { Json(json!({"ok":true})) }))
        .route("/v1/preflight", post(preview))
        .route("/v1/apply", post(apply))
        .layer(DefaultBodyLimit::max(2048))
        .with_state(state.clone());
    if let Ok(socket) = env::var("LAB_IDENTITY_SOCKET") {
        let path = std::path::Path::new(&socket);
        let parent = path.parent().ok_or("invalid socket dir")?;
        if std::fs::symlink_metadata(parent)?.permissions().mode() & 0o002 != 0 {
            return Err("IPC directory cannot be world-writable".into());
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                return Err("refusing to replace non-socket".into());
            }
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                return Err("IPC socket already in use".into());
            }
            std::fs::remove_file(path)?;
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        let ipc = app.clone().merge(
            Router::new()
                .route("/v1/bind", post(bind_user))
                .route("/v1/provision", post(provision))
                .route("/v1/change-password", post(change))
                .route("/v1/reset-password", post(recover))
                .route("/v1/recovery-capability", post(capability))
                .route("/v1/profile-sync", post(reconcile))
                .route("/v1/group-sync", post(group_sync))
                .layer(DefaultBodyLimit::max(65536))
                .with_state(state),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, ipc).await;
        });
    }
    axum::serve(tokio::net::TcpListener::bind(bind).await?, app).await?;
    Ok(())
}
#[test]
fn no_paths() {
    assert!(valid_id("audit_2026-a"));
    for n in ["", ".", "../dir", "/bin", "opt/test", "%2f", "a\nb"] {
        assert!(!valid_id(n));
    }
}
#[tokio::test]
#[ignore = "only against an isolated synthetic LDAPS harness, never production"]
async fn real_bind_and_change_handler() {
    let fixture = std::path::PathBuf::from(
        std::env::var("LAB_TEST_ONLY_SECRET_FILE").expect("synthetic fixture file"),
    );
    let raw: Value = serde_json::from_slice(&std::fs::read(fixture).unwrap()).unwrap();
    let uri = raw["uri"].as_str().unwrap();
    assert!(uri.starts_with("ldaps://127.0.0.1:"));
    let cfg = Config {
        token_hash: Sha256::digest(b"test-only-service-auth").into(),
        stage: "/nonexistent".into(),
        target: "/nonexistent".into(),
        base: "dc=lab,dc=example".into(),
        bind_dn: None,
        pwfile: None,
        ca: Some(raw["ca"].as_str().unwrap().into()),
        uri: Some(uri.into()),
    };
    let s = App {
        cfg,
        plans: Mutex::new(HashMap::new()),
        busy: Arc::new(Semaphore::new(1)),
        binds: Semaphore::new(8),
    };
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        "Bearer test-only-service-auth".parse().unwrap(),
    );
    let current = raw["old"].as_str().unwrap();
    let new = raw["new"].as_str().unwrap();
    assert_eq!(
        creds(&s, &h, "alice", current, None).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        creds(&s, &h, "alice", "synthetic_wrong", None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        creds(&s, &h, "nonexistent", current, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        creds(&s, &h, "alice", "synthetic_wrong", Some(new))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        creds(&s, &h, "alice", current, Some(new)).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        creds(&s, &h, "alice", current, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        creds(&s, &h, "alice", new, None).await.status(),
        StatusCode::OK
    );
    if let (Some(dn), Some(path)) = (
        std::env::var("LAB_IDENTITY_BIND_DN").ok(),
        std::env::var("LAB_IDENTITY_PASSWORD_FILE").ok(),
    ) {
        let mut settings = s.cfg.clone();
        settings.bind_dn = Some(dn);
        settings.pwfile = Some(path);
        let name = "nativefixture";
        let home = format!("/home/{name}");
        let mut record = LdapStageEntry {
            dn: format!("uid={name},cn=users,{}", settings.base),
            attrs: [
                ("objectclass", vec!["top", "inetOrgPerson", "posixAccount"]),
                ("cn", vec![name]),
                ("sn", vec![name]),
                ("uid", vec![name]),
                ("uidnumber", vec!["14999"]),
                ("gidnumber", vec!["14000"]),
                ("homedirectory", vec![&home]),
                ("loginshell", vec!["/bin/sh"]),
            ]
            .into_iter()
            .map(|(k, v)| {
                (
                    k.into(),
                    v.into_iter().map(|vv| vv.as_bytes().to_vec()).collect(),
                )
            })
            .collect(),
        };
        assert_eq!(native_import(&settings, &[record.clone()]).await, Ok(1));
        assert_eq!(
            native_import(&settings, &[record.clone()]).await,
            Err("destination_changed_or_conflict")
        );
        record.dn = format!("uid=othernative,cn=users,{}", settings.base);
        record
            .attrs
            .insert("uid".into(), vec![b"othernative".to_vec()]);
        assert_eq!(
            native_import(&settings, &[record]).await,
            Err("destination_changed_or_conflict")
        );
    }
    let p = Provision {
        id: json!("0000-test-person"),
        username: "newmember".into(),
        uid_number: 17005,
        gid_number: 17005,
        real_name: "Synthetic User".into(),
        email: "newmember@example.invalid".into(),
        shell: "/bin/sh".into(),
        initial_password: new.to_owned(),
        home_directory: Some("/home/newmember".into()),
    };
    let pv = prov_ldap(&s.cfg, &p)
        .await
        .ok()
        .expect("new POSIX account and private group should be created using delegated DN");
    assert_eq!(pv["posix"], "provisioned");
    assert_eq!(pv["smb"], "unverified");
    assert_eq!(pv["idempotent"], false);
    assert_eq!(pv["home_directory"], "/home/newmember");
    assert_eq!(
        creds(&s, &h, "newmember", new, None).await.status(),
        StatusCode::OK
    );
    let pp = Provision {
        id: p.id.clone(),
        username: p.username.clone(),
        uid_number: p.uid_number,
        gid_number: p.gid_number,
        real_name: p.real_name.clone(),
        email: p.email.clone(),
        shell: p.shell.clone(),
        initial_password: "synthetic-Different-ShouldNotReset1!".into(),
        home_directory: None,
    };
    assert_eq!(
        prov_ldap(&s.cfg, &pp).await.ok().unwrap()["idempotent"],
        true
    );
    assert_eq!(
        creds(&s, &h, "newmember", new, None).await.status(),
        StatusCode::OK
    );
    let mut clash = pp;
    clash.id = json!("conflict-id");
    assert!(matches!(
        prov_ldap(&s.cfg, &clash).await,
        Err(ProvError::Conflict)
    ));
    let keys: Vec<String> = serde_json::from_value(raw["keys"].clone()).unwrap();
    let mut profile = Profile {
        username: "alice".into(),
        uid_number: 14001,
        shell: "/bin/sh".into(),
        ssh_public_keys: vec![keys[0].clone()],
        expected_ssh_public_keys: Some(vec![]),
    };
    let receipt = do_profile(&s.cfg, &profile)
        .await
        .ok()
        .expect("initial shell/key sync");
    assert_eq!(receipt["ldap"], "applied");
    assert!(
        do_profile(&s.cfg, &profile).await.is_ok(),
        "retry equal state"
    );
    profile.ssh_public_keys = vec![keys[1].clone()];
    assert!(
        matches!(do_profile(&s.cfg, &profile).await, Err(ProvError::Conflict)),
        "stale baseline"
    );
    profile.expected_ssh_public_keys = Some(vec![keys[0].clone()]);
    assert!(
        do_profile(&s.cfg, &profile).await.is_ok(),
        "verified replacement"
    );
    profile.uid_number = 14900;
    assert!(matches!(
        do_profile(&s.cfg, &profile).await,
        Err(ProvError::Conflict)
    ));
    assert!(
        matches!(check_reset(&s, &h).await, Err(ProvError::Invalid)),
        "general bearer cannot reset"
    );
    h.insert(
        "authorization",
        format!(
            "Bearer {}",
            env::var("LAB_IDENTITY_RECOVERY_TOKEN").unwrap()
        )
        .parse()
        .unwrap(),
    );
    assert!(check_reset(&s, &h).await.is_ok());
    let mut reset = MailReset {
        username: "alice".into(),
        uid_number: 14900,
        password: raw["recovered"].as_str().unwrap().into(),
    };
    assert!(matches!(
        do_reset(&s.cfg, &reset).await,
        Err(ProvError::Conflict)
    ));
    reset.uid_number = 14001;
    assert_eq!(
        do_reset(&s.cfg, &reset)
            .await
            .ok()
            .expect("least privilege reset")["ldap"],
        "applied"
    );
    assert!(ldap_auth(&s.cfg, "alice", &reset.password, None)
        .await
        .is_ok());
    assert!(matches!(
        ldap_auth(&s.cfg, "alice", new, None).await,
        Err(LError::Denied)
    ));
}
