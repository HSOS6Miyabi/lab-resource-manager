// Narrow glibc NSS provider. No HTTP, authentication, shadow data or ungranted
// accounts. All public rows originate in the validated host lease.
#[path = "../nss_snapshot.rs"]
mod snapshot;
#[path = "../nss_wire.rs"]
mod nss_wire;
use libc::{c_char, c_int, gid_t, uid_t};
use nss_wire::{ident, Member};
use snapshot::load;
use std::{collections::BTreeSet, ffi::CStr, sync::Mutex};
const SUCCESS: c_int = 1;
const MISSING: c_int = 0;
const UNAVAILABLE: c_int = -1;
const AGAIN: c_int = -2;
struct Buf {
    start: *mut u8,
    current: usize,
    max: usize,
}
impl Buf {
    unsafe fn push(&mut self, s: &str) -> Option<*mut c_char> {
        if s.contains('\0') || self.current.checked_add(s.len() + 1)? > self.max {
            return None;
        }
        let p = self.start.add(self.current);
        std::ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
        *p.add(s.len()) = 0;
        self.current += s.len() + 1;
        Some(p.cast())
    }
    unsafe fn pointer_array(&mut self, n: usize) -> Option<*mut *mut c_char> {
        let a = std::mem::align_of::<*mut c_char>();
        let skip = (a - (self.start.add(self.current) as usize) % a) % a;
        let base = self.current.checked_add(skip)?;
        let end = base.checked_add(n.checked_mul(std::mem::size_of::<*mut c_char>())?)?;
        if end > self.max {
            return None;
        }
        self.current = end;
        Some(self.start.add(base).cast())
    }
}
unsafe fn error(e: *mut c_int) -> c_int {
    if !e.is_null() {
        *e = libc::ERANGE;
    }
    AGAIN
}
unsafe fn user_entry(
    u: &Member,
    p: *mut libc::passwd,
    b: *mut c_char,
    l: usize,
    e: *mut c_int,
) -> c_int {
    if p.is_null() || b.is_null() {
        return UNAVAILABLE;
    }
    let mut buf = Buf {
        start: b.cast(),
        current: 0,
        max: l,
    };
    let (Some(name), Some(password), Some(home), Some(shell), Some(label)) = (
        buf.push(&u.name),
        buf.push("x"),
        buf.push(&u.home),
        buf.push(&u.shell),
        buf.push(""),
    ) else {
        return error(e);
    };
    *p = libc::passwd {
        pw_name: name,
        pw_passwd: password,
        pw_uid: u.uid,
        pw_gid: u.gid,
        pw_gecos: label,
        pw_dir: home,
        pw_shell: shell,
    };
    SUCCESS
}
unsafe fn group_entry(
    g: &(String, Vec<String>),
    gid: u32,
    p: *mut libc::group,
    b: *mut c_char,
    l: usize,
    e: *mut c_int,
) -> c_int {
    if p.is_null() || b.is_null() {
        return UNAVAILABLE;
    }
    let mut buf = Buf {
        start: b.cast(),
        current: 0,
        max: l,
    };
    let (Some(name), Some(password), Some(mem)) = (
        buf.push(&g.0),
        buf.push("x"),
        buf.pointer_array(g.1.len() + 1),
    ) else {
        return error(e);
    };
    for (i, x) in g.1.iter().enumerate() {
        let Some(s) = buf.push(x) else {
            return error(e);
        };
        *mem.add(i) = s;
    }
    *mem.add(g.1.len()) = std::ptr::null_mut();
    *p = libc::group {
        gr_name: name,
        gr_passwd: password,
        gr_gid: gid,
        gr_mem: mem,
    };
    SUCCESS
}
unsafe fn lookup<'a>(n: *const c_char) -> Option<&'a str> {
    if n.is_null() {
        return None;
    }
    let s = CStr::from_ptr(n).to_str().ok()?;
    ident(s).then_some(s)
}
fn guard(f: impl FnOnce() -> c_int) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(UNAVAILABLE)
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_getpwnam_r(
    n: *const c_char,
    p: *mut libc::passwd,
    b: *mut c_char,
    l: usize,
    e: *mut c_int,
) -> c_int {
    guard(|| {
        let Some(n) = lookup(n) else { return MISSING };
        let Some(c) = load() else { return MISSING };
        c.lease
            .members
            .iter()
            .find(|u| u.name == n)
            .map(|u| user_entry(u, p, b, l, e))
            .unwrap_or(MISSING)
    })
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_getpwuid_r(
    id: uid_t,
    p: *mut libc::passwd,
    b: *mut c_char,
    l: usize,
    e: *mut c_int,
) -> c_int {
    guard(|| {
        let Some(c) = load() else { return MISSING };
        c.lease
            .members
            .iter()
            .find(|u| u.uid == id)
            .map(|u| user_entry(u, p, b, l, e))
            .unwrap_or(MISSING)
    })
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_getgrnam_r(
    n: *const c_char,
    p: *mut libc::group,
    b: *mut c_char,
    l: usize,
    e: *mut c_int,
) -> c_int {
    guard(|| {
        let Some(n) = lookup(n) else { return MISSING };
        let Some(c) = load() else { return MISSING };
        c.groups
            .iter()
            .find(|(_, v)| v.0 == n)
            .map(|(id, g)| group_entry(g, *id, p, b, l, e))
            .unwrap_or(MISSING)
    })
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_getgrgid_r(
    id: gid_t,
    p: *mut libc::group,
    b: *mut c_char,
    l: usize,
    e: *mut c_int,
) -> c_int {
    guard(|| {
        let Some(c) = load() else { return MISSING };
        c.groups
            .get(&id)
            .map(|g| group_entry(g, id, p, b, l, e))
            .unwrap_or(MISSING)
    })
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_initgroups_dyn(
    n: *const c_char,
    primary: gid_t,
    start: *mut libc::c_long,
    size: *mut libc::c_long,
    arr: *mut *mut gid_t,
    limit: libc::c_long,
    e: *mut c_int,
) -> c_int {
    guard(|| {
        if start.is_null() || size.is_null() || arr.is_null() {
            return UNAVAILABLE;
        }
        let Some(n) = lookup(n) else { return MISSING };
        let Some(c) = load() else { return MISSING };
        let Some(u) = c
            .lease
            .members
            .iter()
            .find(|u| u.name == n && (u.gid == primary || primary == gid_t::MAX))
        else {
            return MISSING;
        };
        if *start < 0 || *size < *start || *size > 65536 || (*size > 0 && (*arr).is_null()) {
            return UNAVAILABLE;
        }
        for id in u
            .groups
            .iter()
            .map(|g| g.gid_number)
            .collect::<BTreeSet<_>>()
        {
            if id == primary
                || (*start > 0 && std::slice::from_raw_parts(*arr, *start as usize).contains(&id))
            {
                continue;
            }
            if limit > 0 && *start >= limit {
                break;
            }
            if *start == *size {
                let want = (*size * 2).clamp(16, 65536);
                let want = if limit > 0 { want.min(limit) } else { want };
                if want <= *size {
                    return error(e);
                }
                let renewed: *mut gid_t =
                    libc::realloc((*arr).cast(), want as usize * std::mem::size_of::<gid_t>())
                        .cast();
                if renewed.is_null() {
                    return error(e);
                }
                *arr = renewed;
                *size = want;
            }
            *(*arr).add(*start as usize) = id;
            *start += 1;
        }
        SUCCESS
    })
}

// Keep separate process-wide cursors. A short buffer must retry the same row.
static PASSWD_POS: Mutex<usize> = Mutex::new(0);
static GROUP_POS: Mutex<u32> = Mutex::new(0);

#[no_mangle]
pub extern "C" fn _nss_lab_setpwent(_: c_int) -> c_int {
    *PASSWD_POS.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    SUCCESS
}
#[no_mangle]
pub extern "C" fn _nss_lab_endpwent() -> c_int {
    _nss_lab_setpwent(0)
}
#[no_mangle]
pub extern "C" fn _nss_lab_setgrent(_: c_int) -> c_int {
    *GROUP_POS.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    SUCCESS
}
#[no_mangle]
pub extern "C" fn _nss_lab_endgrent() -> c_int {
    _nss_lab_setgrent(0)
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_getpwent_r(
    p: *mut libc::passwd, b: *mut c_char, l: usize, e: *mut c_int,
) -> c_int {
    guard(|| {
        let Some(c) = load() else { return MISSING };
        let mut pos = PASSWD_POS.lock().unwrap_or_else(|err| err.into_inner());
        let Some(user) = c.lease.members.get(*pos) else { return MISSING };
        let status = user_entry(user, p, b, l, e);
        if status == SUCCESS {
            *pos += 1;
        }
        status
    })
}
#[no_mangle]
pub unsafe extern "C" fn _nss_lab_getgrent_r(
    p: *mut libc::group, b: *mut c_char, l: usize, e: *mut c_int,
) -> c_int {
    guard(|| {
        let Some(c) = load() else { return MISSING };
        let mut pos = GROUP_POS.lock().unwrap_or_else(|err| err.into_inner());
        let Some((&id, group)) = c.groups.range(*pos..).next() else { return MISSING };
        let status = group_entry(group, id, p, b, l, e);
        if status == SUCCESS {
            *pos = id + 1;
        }
        status
    })
}
