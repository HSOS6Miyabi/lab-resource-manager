// Both the NSS provider and the NSCD watcher use the same filtered lease.
use super::nss_wire::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};
pub(crate) struct Cache {
    pub(crate) lease: Lease,
    pub(crate) groups: BTreeMap<u32, (String, Vec<String>)>,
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
pub(crate) fn load() -> Option<Arc<Cache>> {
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
