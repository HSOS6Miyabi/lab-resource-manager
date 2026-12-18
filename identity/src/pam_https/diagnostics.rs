//! Never call a PAM conversation or write to terminal/file descriptors here:
//! sshd cannot yet distinguish a shell from an exec or subsystem request.
use super::{endpoint_failover::Attempt, PamLibrary, PAM_AUTH_ERR};
use libc::{c_char, c_int, c_void};
use std::{ffi::CString, os::unix::net::UnixDatagram, time::Instant};

fn code(a: Attempt) -> &'static str {
    match a {
        Attempt::None => "-",
        Attempt::Gateway(502) => "502",
        Attempt::Gateway(503) => "503",
        Attempt::Gateway(504) => "504",
        Attempt::Timeout => "timeout",
        Attempt::Network => "network",
        Attempt::Final => "reply",
        Attempt::Gateway(_) | Attempt::Protocol => "protocol",
    }
}
pub(super) struct Trace {
    started: Instant,
    attempts: [Attempt; 3],
    pub stage: &'static str,
}
impl Trace {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            attempts: [Attempt::None; 3],
            stage: "setup",
        }
    }
    pub fn record(&mut self, i: usize, a: Attempt) {
        if let Some(slot) = self.attempts.get_mut(i) {
            *slot = a;
        }
    }
    fn summary(&self) -> String {
        let [a, b, c] = self.attempts;
        format!(
            "{}:{}:{}:{}",
            code(a),
            code(b),
            code(c),
            self.started.elapsed().as_millis().min(999999)
        )
    }
    pub fn export(&self, lib: &PamLibrary, pamh: *mut c_void, auth: bool) {
        // Only ever called after the authoritative check succeeded. An inability
        // to set diagnostics must not turn successful authorization into denial.
        let key = if auth {
            "MOEPAM_AUTH"
        } else {
            "MOEPAM_ACCOUNT"
        };
        if let Ok(value) = CString::new(format!("{key}={}", self.summary())) {
            put(lib, pamh, value.as_ptr());
        }
    }
    pub fn log_failure(&self, auth: bool, rc: c_int) {
        // Local, nonblocking, best effort. Do not log identity, address, URL,
        // password, token, response body or error object.
        let Some(s) = UnixDatagram::unbound().ok() else {
            return;
        };
        if s.set_nonblocking(true).is_err() {
            return;
        }
        let phase = if auth {
            "authentication"
        } else {
            "authorization"
        };
        let outcome = if rc == PAM_AUTH_ERR {
            "denied"
        } else {
            "unavailable"
        };
        let msg = format!(
            "<84>MoePAM: [MoePAM] phase={phase} step={} result={outcome} attempts={}",
            self.stage,
            self.summary()
        );
        let _ = s.send_to(msg.as_bytes(), "/dev/log");
    }
}
fn put(lib: &PamLibrary, pamh: *mut c_void, value: *const c_char) {
    type Put = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    if let Ok(sym) = lib.get(c"pam_putenv") {
        let f: Put = unsafe { std::mem::transmute(sym) };
        let _ = unsafe { f(pamh, value) };
    }
}
// Configured AFTER required home/session policy in the dedicated PAM stack.
// No additional file/network read, independent of optional session telemetry.
pub(super) fn session_ready(pamh: *mut c_void) -> Option<()> {
    if pamh.is_null() {
        return None;
    }
    let lib = PamLibrary::load().ok()?;
    type Get = unsafe extern "C" fn(*mut c_void, *const c_char) -> *const c_char;
    let f: Get = unsafe { std::mem::transmute(lib.get(c"pam_getenv").ok()?) };
    if !unsafe { f(pamh, c"MOEPAM_ACCOUNT".as_ptr()) }.is_null() {
        put(&lib, pamh, c"MOEPAM_SESSION=ready".as_ptr());
    }
    Some(())
}
