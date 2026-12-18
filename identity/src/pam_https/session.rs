//! Optional PAM session observer. Never performs network I/O, NSS resolution,
//! disk persistence or password access in the login path.
use super::{valid_name, PamItem, PamLibrary, PAM_SERVICE, PAM_SUCCESS};
use libc::{c_char, c_int, c_void};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CStr,
    net::IpAddr,
    os::unix::net::UnixDatagram,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const PAM_USER: c_int = 2;
const PAM_RHOST: c_int = 4;
const SOCKET: &str = "/run/lab-login-logs/events.sock";
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionNote {
    pub username: String,
    pub service: String,
    pub occurred_unix_ms: u64,
    pub source_ip: Option<IpAddr>,
}
fn note(username: &str, service: &str, remote: Option<&str>) -> Option<SessionNote> {
    if !valid_name(username)
        || service.is_empty()
        || service.len() > 48
        || !service
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"_.-".contains(&x))
    {
        return None;
    }
    Some(SessionNote {
        username: username.into(),
        service: service.into(),
        occurred_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis()
            .try_into()
            .ok()?,
        source_ip: remote.and_then(|x| x.parse().ok()),
    })
}
fn send(dest: &Path, n: &SessionNote) -> std::io::Result<()> {
    let body = serde_json::to_vec(n).map_err(std::io::Error::other)?;
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.send_to(&body, dest)?;
    Ok(())
}
fn report(pamh: *mut c_void) -> Option<()> {
    if pamh.is_null() || unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let lib = PamLibrary::load().ok()?;
    let item: PamItem = unsafe { std::mem::transmute(lib.get(c"pam_get_item").ok()?) };
    let read = |slot| {
        let mut value = std::ptr::null();
        if unsafe { item(pamh, slot, &mut value) } != PAM_SUCCESS || value.is_null() {
            return None;
        }
        unsafe { CStr::from_ptr(value.cast()) }
            .to_str()
            .ok()
            .map(str::to_owned)
    };
    let n = note(
        &read(PAM_USER)?,
        &read(PAM_SERVICE)?,
        read(PAM_RHOST).as_deref(),
    )?;
    send(Path::new(SOCKET), &n).ok()
}

#[no_mangle]
pub extern "C" fn pam_sm_open_session(
    pamh: *mut c_void,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    if argc == 1
        && !argv.is_null()
        && !unsafe { *argv }.is_null()
        && unsafe { CStr::from_ptr(*argv) }.to_bytes() == b"tty-status-only"
    {
        let _ = std::panic::catch_unwind(|| super::diagnostics::session_ready(pamh));
        return PAM_SUCCESS;
    }
    let _ = std::panic::catch_unwind(|| report(pamh));
    PAM_SUCCESS // telemetry must never alter access decisions
}

#[no_mangle]
pub extern "C" fn pam_sm_close_session(
    _pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_raw_hostname_or_dangerous_fields() {
        assert!(note("root", "sshd", None).is_none());
        assert!(note("user", "ssh\n", None).is_none());
        let n = note("user_01", "sshd", Some("host.example")).unwrap();
        assert!(n.source_ip.is_none());
        let n = note("user", "sshd", Some("2001:db8::1")).unwrap();
        assert_eq!(n.source_ip.unwrap().to_string(), "2001:db8::1");
        assert!(send(Path::new("/nonexistent/lab-test.sock"), &n).is_err());
        assert_eq!(
            pam_sm_open_session(std::ptr::null_mut(), 0, 0, std::ptr::null()),
            PAM_SUCCESS
        );
    }
}
