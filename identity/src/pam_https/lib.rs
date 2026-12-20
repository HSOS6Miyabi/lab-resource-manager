// Linux-PAM alternative for the password and fresh account checks on a
// managed host. Account/session NSS and home safety checks remain separate.
use libc::{c_char, c_int, c_void};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;
#[path = "../endpoint_failover.rs"]
mod endpoint_failover;
const CACHE_CONFIG: &str = "/etc/lab-resource-manager/host.json";
const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_AUTHINFO_UNAVAIL: c_int = 9;
const PAM_AUTHTOK: c_int = 6;
const PAM_SERVICE: c_int = 1;
type PamUser = unsafe extern "C" fn(*mut c_void, *mut *const c_char, *const c_char) -> c_int;
type PamToken =
    unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *const c_char) -> c_int;
type PamItem = unsafe extern "C" fn(*const c_void, c_int, *mut *const c_void) -> c_int;
struct PamLibrary(*mut c_void);
impl Drop for PamLibrary {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.0);
        }
    }
}
impl PamLibrary {
    fn load() -> Result<Self, c_int> {
        let p =
            unsafe { libc::dlopen(c"libpam.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
        if p.is_null() {
            Err(PAM_AUTHINFO_UNAVAIL)
        } else {
            Ok(Self(p))
        }
    }
    fn get(&self, name: &CStr) -> Result<*mut c_void, c_int> {
        let p = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        if p.is_null() {
            Err(PAM_AUTHINFO_UNAVAIL)
        } else {
            Ok(p)
        }
    }
}
#[derive(Deserialize)]
struct PamConfig {
    endpoint: String,
    #[serde(default)]
    fallback_endpoints: Vec<String>,
    token_file: PathBuf,
    pam_token_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    pam_service: Option<String>,
    #[serde(default)]
    pam_https_enabled: bool,
    #[serde(default = "default_on")]
    tty_diagnostics: bool,
}
fn default_on() -> bool {
    true
}
struct Ready {
    tty_diagnostics: bool,
    endpoints: Vec<Url>,
    token: Zeroizing<String>,
    client: Client,
    pam_service: String,
}
#[derive(Serialize)]
struct Proof<'a> {
    username: &'a str,
    service: &'a str,
    source_ip: Option<std::net::IpAddr>,
    uid_number: u32,
    gid_number: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}
#[derive(Deserialize)]
struct Reply {
    ok: bool,
}
fn valid_name(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 128
        && !user.eq_ignore_ascii_case("root")
        && (user.as_bytes()[0].is_ascii_alphanumeric() || user.starts_with('_'))
        && user
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
}
fn file(p: &Path, max: u64, owner: u32, secret: bool) -> Result<Vec<u8>, c_int> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
    let m = f.metadata().map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
    if !m.is_file()
        || m.uid() != owner
        || m.len() > max
        || (m.mode() & (if secret { 0o077 } else { 0o022 })) != 0
    {
        return Err(PAM_AUTHINFO_UNAVAIL);
    }
    let mut out = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
    if out.len() > max as usize {
        return Err(PAM_AUTHINFO_UNAVAIL);
    }
    Ok(out)
}
fn conf_path(argc: c_int, argv: *const *const c_char) -> Result<(PathBuf, u32), c_int> {
    if argc == 0 {
        let p = PathBuf::from(CACHE_CONFIG);
        let meta =
            std::fs::symlink_metadata(p.parent().unwrap()).map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        return Ok((p, 0));
    }
    // Never in the deployment build. Non-root only, protected process-local
    // fixture under /tmp. Does not affect real accounts, PAM policy or NSS.
    #[cfg(feature = "pam-fixture")]
    if argc == 1 && !argv.is_null() {
        let owner = unsafe { libc::geteuid() };
        if owner == 0 {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        let p = unsafe { CStr::from_ptr(*argv) }
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("fixture-config="))
            .map(PathBuf::from)
            .ok_or(PAM_AUTHINFO_UNAVAIL)?;
        if !p.file_name().is_some_and(|n| n == "host.json") {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        let dir = p.parent().ok_or(PAM_AUTHINFO_UNAVAIL)?;
        let meta = std::fs::symlink_metadata(dir).map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
        if dir.parent() != Some(Path::new("/tmp"))
            || !meta.is_dir()
            || meta.uid() != owner
            || meta.mode() & 0o077 != 0
        {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        return Ok((p, owner));
    }
    let _ = argv;
    Err(PAM_AUTHINFO_UNAVAIL)
}
impl Ready {
    fn load(path: &Path, owner: u32, authenticate: bool) -> Result<Self, c_int> {
        let c: PamConfig = serde_json::from_slice(&file(path, 16384, owner, false)?)
            .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
        if !c.pam_https_enabled {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        let endpoints = endpoint_failover::urls(
            &c.endpoint,
            &c.fallback_endpoints,
            if authenticate {
                "/api/v1/host/pam/auth"
            } else {
                "/api/v1/host/pam/account"
            },
        )
        .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
        let token = Zeroizing::new(
            String::from_utf8(file(
                c.pam_token_file.as_deref().unwrap_or(&c.token_file),
                2048,
                owner,
                true,
            )?)
            .map_err(|_| PAM_AUTHINFO_UNAVAIL)?,
        );
        if !(16..=512).contains(&token.trim().len())
            || !token
                .trim()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~+/=:-".contains(&b))
        {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        let mut builder = endpoint_failover::client();
        if let Some(ca) = c.ca_file {
            let cert = reqwest::Certificate::from_pem(&file(&ca, 65536, owner, false)?)
                .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
            builder = builder.add_root_certificate(cert);
        }
        Ok(Self {
            tty_diagnostics: c.tty_diagnostics,
            endpoints,
            token,
            client: builder.build().map_err(|_| PAM_AUTHINFO_UNAVAIL)?,
            pam_service: c.pam_service.unwrap_or_else(|| "sshd".into()),
        })
    }
    async fn check(&self, pr: &Proof<'_>, trace: &mut diagnostics::Trace) -> Result<(), c_int> {
        let mut res = endpoint_failover::send_observed(
            &self.endpoints,
            |u| {
                self.client
                    .post(u.clone())
                    .bearer_auth(self.token.trim())
                    .json(pr)
            },
            |i, attempt| trace.record(i, attempt),
        )
        .await
        .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
        if res.status().as_u16() == 401 || res.status().as_u16() == 403 {
            return Err(PAM_AUTH_ERR);
        }
        if res.status().as_u16() != 200
            || res.content_length().unwrap_or(0) > 1024
            || res
                .headers()
                .get("content-type")
                .and_then(|x| x.to_str().ok())
                .and_then(|x| x.split(';').next())
                != Some("application/json")
        {
            return Err(PAM_AUTHINFO_UNAVAIL);
        }
        let mut out = Vec::new();
        while let Some(x) = res.chunk().await.map_err(|_| PAM_AUTHINFO_UNAVAIL)? {
            if out.len() + x.len() > 1024 {
                return Err(PAM_AUTHINFO_UNAVAIL);
            }
            out.extend_from_slice(&x);
        }
        let reply: Reply = serde_json::from_slice(&out).map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
        if reply.ok {
            Ok(())
        } else {
            Err(PAM_AUTH_ERR)
        }
    }
}
async fn ids(name: &str) -> Result<(u32, u32), c_int> {
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new("/usr/bin/getent")
            .env_clear()
            .args(["passwd", name])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| PAM_AUTHINFO_UNAVAIL)?
    .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
    if !result.status.success() || result.stdout.len() > 8192 {
        return Err(PAM_AUTH_ERR);
    }
    let line = std::str::from_utf8(&result.stdout)
        .map_err(|_| PAM_AUTH_ERR)?
        .strip_suffix('\n')
        .ok_or(PAM_AUTH_ERR)?;
    let f: Vec<_> = line.split(':').collect();
    if line.contains('\n') || f.len() != 7 || f[0] != name {
        return Err(PAM_AUTH_ERR);
    }
    let uid = f[2].parse::<u32>().map_err(|_| PAM_AUTH_ERR)?;
    let gid = f[3].parse::<u32>().map_err(|_| PAM_AUTH_ERR)?;
    if uid < 1000 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
        return Err(PAM_AUTH_ERR);
    }
    Ok((uid, gid))
}
fn dispatch(
    pamh: *mut c_void,
    argc: c_int,
    argv: *const *const c_char,
    authenticate: bool,
    trace: &mut diagnostics::Trace,
) -> Result<(), c_int> {
    if pamh.is_null() {
        return Err(PAM_AUTHINFO_UNAVAIL);
    }
    let (path, owner) = conf_path(argc, argv)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| PAM_AUTHINFO_UNAVAIL)?;
    let _entered = rt.enter();
    let client = Ready::load(&path, owner, authenticate)?;
    let pam = PamLibrary::load()?;
    let user: PamUser = unsafe { std::mem::transmute(pam.get(c"pam_get_user")?) };
    let item: PamItem = unsafe { std::mem::transmute(pam.get(c"pam_get_item")?) };
    let mut service = std::ptr::null();
    if unsafe { item(pamh, PAM_SERVICE, &mut service) } != PAM_SUCCESS || service.is_null() {
        return Err(PAM_AUTHINFO_UNAVAIL);
    }
    if unsafe { CStr::from_ptr(service.cast()) }.to_bytes() != client.pam_service.as_bytes() {
        return Err(PAM_AUTHINFO_UNAVAIL);
    }
    let mut name = std::ptr::null();
    if unsafe { user(pamh, &mut name, std::ptr::null()) } != PAM_SUCCESS || name.is_null() {
        return Err(PAM_AUTH_ERR);
    }
    let name = unsafe { CStr::from_ptr(name) }
        .to_str()
        .map_err(|_| PAM_AUTH_ERR)?
        .to_owned();
    if !valid_name(&name) {
        return Err(PAM_AUTH_ERR);
    }
    trace.stage = "nss";
    let (uid, gid) = rt.block_on(ids(&name))?;
    trace.stage = "credential";
    let password = if authenticate {
        let get: PamToken = unsafe { std::mem::transmute(pam.get(c"pam_get_authtok")?) };
        let mut raw = std::ptr::null();
        if unsafe { get(pamh, PAM_AUTHTOK, &mut raw, std::ptr::null()) } != PAM_SUCCESS
            || raw.is_null()
        {
            return Err(PAM_AUTH_ERR);
        }
        let p = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .map_err(|_| PAM_AUTH_ERR)?;
        if p.is_empty() || p.len() > 1024 {
            return Err(PAM_AUTH_ERR);
        }
        Some(Zeroizing::new(p.to_owned()))
    } else {
        None
    };
    const PAM_RHOST: c_int = 4;
    let mut remote = std::ptr::null();
    let source_ip = if unsafe { item(pamh, PAM_RHOST, &mut remote) } == PAM_SUCCESS && !remote.is_null() {
        unsafe { CStr::from_ptr(remote.cast()) }.to_str().ok().and_then(|value|value.parse().ok())
    } else {
        None
    };
    trace.stage = "https";
    rt.block_on(client.check(
        &Proof {
            service: &client.pam_service,
            source_ip,
            username: &name,
            uid_number: uid,
            gid_number: gid,
            password: password.as_ref().map(|p| p.as_str()),
        },
        trace,
    ))?;
    if client.tty_diagnostics {
        trace.export(&pam, pamh, authenticate);
    }
    Ok(())
}
fn pam_result(
    pamh: *mut c_void,
    argc: c_int,
    argv: *const *const c_char,
    authenticate: bool,
) -> c_int {
    let mut trace = diagnostics::Trace::new();
    let answer = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(pamh, argc, argv, authenticate, &mut trace)
    })) {
        Ok(Ok(())) => PAM_SUCCESS,
        Ok(Err(rc)) => rc,
        _ => PAM_AUTHINFO_UNAVAIL,
    };
    if answer != PAM_SUCCESS {
        let _ = std::panic::catch_unwind(|| trace.log_failure(authenticate, answer));
    }
    #[cfg(feature = "pam-fixture")]
    FIXTURE_RC.with(|v| v.set(answer));
    answer
}
#[no_mangle]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut c_void,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    pam_result(pamh, argc, argv, true)
}
#[no_mangle]
pub extern "C" fn pam_sm_acct_mgmt(
    pamh: *mut c_void,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    pam_result(pamh, argc, argv, false)
}
// This module neither creates OS credentials nor touches Kerberos caches.
#[no_mangle]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(feature = "pam-fixture")]
thread_local! {static FIXTURE_RC:std::cell::Cell<c_int>=const { std::cell::Cell::new(-99) };}
#[cfg(feature = "pam-fixture")]
#[no_mangle]
pub extern "C" fn lab_pam_fixture_result() -> c_int {
    FIXTURE_RC.with(|v| v.replace(-99))
}

mod nss;

mod session;

mod diagnostics;
