// Narrow glibc NSS provider. No HTTP, authentication, shadow data or ungranted
// accounts. All public rows originate in the validated host lease.
#[path = "../nss_wire.rs"]
mod wire;
use libc::{c_char, c_int, gid_t, uid_t};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CStr,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};
use wire::*;
const SUCCESS: c_int = 1;
const MISSING: c_int = 0;
const UNAVAILABLE: c_int = -1;
const AGAIN: c_int = -2;
struct Cache {
    lease: Lease,
    groups: BTreeMap<u32, (String, Vec<String>)>,
}
type Key = [(u64, i64, i64, u64); 3];
static CACHED: LazyLock<Mutex<Option<(Key, Arc<Cache>)>>> = LazyLock::new(|| Mutex::new(None));
fn input() -> Option<(PathBuf, u32)> {
    #[cfg(feature = "pam-fixture")]
    if let Some(path) = std::env::var_os("LAB_NSS_FIXTURE_CACHE") {
        let p = PathBuf::from(path);
        let m = std::fs::symlink_metadata(p.parent()?).ok()?;
        let who = unsafe { libc::geteuid() };
        if who >= 1000
            && m.is_dir()
            && m.uid() == who
            && m.mode() & 0o077 == 0
            && p.parent()?.parent()? == Path::new("/tmp")
            && p.file_name()? == "lease.json"
        {
            return Some((p, who));
        }
        return None;
    }
    let p = Path::new("/etc/lab-resource-manager/host.json");
    let base = std::fs::symlink_metadata(p.parent()?).ok()?;
    if !base.is_dir() || base.uid() != 0 || base.mode() & 0o022 != 0 {
        return None;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 16384 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_reader(f.take(16385)).ok()?;
    if v["pam_https_enabled"] != true {
        return None;
    }
    let owner = u32::try_from(v["nss_cache_writer_uid"].as_u64()?).ok()?;
    if !system_id(owner) {
        return None;
    }
    Some((NSS_PATH.into(), owner))
}
fn local(path: &str) -> Option<(BTreeSet<String>, BTreeSet<u32>)> {
    let input = std::fs::File::open(path).ok()?;
    let mut rows = String::new();
    input
        .take(2 * 1024 * 1024 + 1)
        .read_to_string(&mut rows)
        .ok()?;
    if rows.len() > 2 * 1024 * 1024 {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for line in rows.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let f: Vec<_> = line.splitn(4, ':').collect();
        if f.len() < 3 {
            continue;
        }
        names.insert(f[0].into());
        if let Ok(n) = f[2].parse() {
            ids.insert(n);
        }
    }
    Some((names, ids))
}
fn unix_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 512
        && p[1..].split('/').all(|c| {
            !c.is_empty()
                && !matches!(c, "." | "..")
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
fn load() -> Option<Arc<Cache>> {
    let (path, owner) = input()?;
    let dir = std::fs::symlink_metadata(path.parent()?).ok()?;
    if !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o022 != 0 {
        return None;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o022 != 0 || m.len() > 4 * 1024 * 1024 {
        return None;
    }
    let version = |m: std::fs::Metadata| (m.ino(), m.ctime(), m.ctime_nsec(), m.len());
    let key = [
        version(m),
        version(std::fs::metadata("/etc/passwd").ok()?),
        version(std::fs::metadata("/etc/group").ok()?),
    ];
    let now = chrono::Utc::now().timestamp();
    let mut cache = CACHED.try_lock().ok();
    if let Some(Some((k, c))) = cache.as_deref() {
        if *k == key {
            return (c.lease.expires_at > now && c.lease.expires_at <= now + 300)
                .then(|| Arc::clone(c));
        }
    }
    let mut lease: Lease = serde_json::from_reader(f.take(4 * 1024 * 1024 + 1)).ok()?;
    if lease.members.len() > 20000 || lease.expires_at <= now || lease.expires_at > now + 300 {
        return None;
    }
    let (local_names, local_uids) = local("/etc/passwd")?;
    let (local_gnames, local_gids) = local("/etc/group")?;
    let mut users = BTreeSet::new();
    let mut uids = BTreeSet::new();
    let mut gn: BTreeMap<String, u32> = BTreeMap::new();
    let mut gn2: BTreeMap<u32, String> = BTreeMap::new();
    lease.members.retain_mut(|u| {
        if !ident(&u.name)
            || !system_id(u.uid)
            || !system_id(u.gid)
            || !unix_path(&u.home)
            || !unix_path(&u.shell)
            || !u.home.ends_with(&format!("/{}", u.name))
            || local_names.contains(&u.name)
            || local_uids.contains(&u.uid)
            || u.groups.len() > 256
        {
            return false;
        }
        u.groups.retain(|g| {
            ident(&g.name)
                && supp_gid(g.gid_number)
                && !local_gnames.contains(&g.name)
                && !local_gids.contains(&g.gid_number)
        });
        u.groups.iter().any(|g| g.gid_number == u.gid)
    });
    for u in &lease.members {
        if !users.insert(&u.name) || !uids.insert(u.uid) {
            return None;
        }
        for g in &u.groups {
            if gn
                .insert(g.name.clone(), g.gid_number)
                .is_some_and(|v| v != g.gid_number)
                || gn2
                    .insert(g.gid_number, g.name.clone())
                    .is_some_and(|v| v != g.name)
            {
                return None;
            }
        }
    }
    let mut groups = BTreeMap::<u32, (String, Vec<String>)>::new();
    for u in &lease.members {
        for g in &u.groups {
            let v = &mut groups
                .entry(g.gid_number)
                .or_insert_with(|| (g.name.clone(), vec![]))
                .1;
            if v.last() != Some(&u.name) {
                v.push(u.name.clone());
            }
        }
    }
    let v = Arc::new(Cache { lease, groups });
    if let Some(ref mut cache) = cache {
        **cache = Some((key, v.clone()));
    }
    Some(v)
}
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
