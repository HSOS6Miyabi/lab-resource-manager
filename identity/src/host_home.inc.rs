// Host-local trust: administration may publish a desired path, but cannot
// expand the fixed prefixes this machine operator allowed on this machine.
const USER_SLOT: &str = "/{username}";
fn default_home_roots() -> Vec<String> {
    vec!["/home".to_owned()]
}
fn home_components(path: &str) -> Result<Vec<&str>, Any> {
    let s = path.strip_prefix('/').ok_or("home path must be absolute")?;
    if s.is_empty() || s.len() > 511 {
        return Err("invalid home path length".into());
    }
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 16 || parts.iter().any(|x| {
        x.is_empty() || x.len() > 128 || matches!(*x, "." | "..")
            || !x.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }) {
        return Err("unsafe home path".into());
    }
    // Never allow an override to plant directories in system or volatile
    // trees, even if mistakenly allowed in the host config. /var/lib may
    // legitimately contain a dedicated provisioning-managed storage root.
    if ["bin", "sbin", "boot", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sys", "tmp", "usr"]
        .contains(&parts[0]) || (parts[0] == "var" && parts.get(1).is_some_and(|x| ["tmp", "run", "lock", "log"].contains(x))) {
        return Err("forbidden system home root".into());
    }
    Ok(parts)
}
fn expanded(template: &str, user: &str) -> Result<String, Any> {
    let parent = template.strip_suffix(USER_SLOT).ok_or("unsupported home template")?;
    home_components(parent)?;
    // NSS identities permit '$' in usernames. Reject it for path enrollment
    // rather than introducing shell/config metacharacters to a path.
    if !username(user) || user.contains('$') {
        return Err("unsafe home name".into());
    }
    let value = format!("{parent}/{user}");
    home_components(&value)?;
    Ok(value)
}
fn home_path_allowed(path: &str, user: &str, roots: &[String]) -> Result<(), Any> {
    let parts = home_components(path)?;
    if parts.len() < 2 || parts.last() != Some(&user) || roots.is_empty() || roots.len() > 16 {
        return Err("not an exclusively owned user home".into());
    }
    for r in roots {
        home_components(r)?;
        if ["/var", "/mnt", "/opt", "/srv", "/media"].contains(&r.as_str()) {
            return Err("home allowlist prefix too broad".into());
        }
    }
    if !roots.iter().any(|r| path.strip_prefix(r).is_some_and(|p| p.starts_with('/'))) {
        return Err("home path outside host allowlist".into());
    }
    Ok(())
}
fn effective_home<'a>(policy: Option<&str>, u: &'a User, roots: &[String]) -> Result<&'a str, Any> {
    let dest = u.home_directory.as_deref().ok_or("home policy protocol required")?;
    match (policy, u.home_source.as_deref(), u.directory_home.as_deref()) {
        (Some(t), Some("server" | "global"), _) if expanded(t, &u.username)? == dest => {}
        (None, Some("directory"), Some(home)) if home == dest => {}
        (None, Some("default"), None) if expanded("/home/{username}", &u.username)? == dest => {}
        _ => return Err("host grant home disagrees with policy".into()),
    }
    home_path_allowed(dest, &u.username, roots)?;
    Ok(dest)
}
fn open_anchored(dir: &File, name: &str) -> std::io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let n = std::ffi::CString::new(name)?;
    // O_PATH works even for a user's 0700 home and never opens its contents.
    // O_DIRECTORY + O_NOFOLLOW reject symlinks and special files at every hop.
    let fd = unsafe {
        libc::openat(dir.as_raw_fd(), n.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a new, owned openat descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn trusted_parent(fd: &File, trusted_owner: u32) -> Result<(), Any> {
    let st = fd.metadata()?;
    if !st.is_dir() || st.uid() != trusted_owner || (st.mode() & 0o022) != 0 {
        return Err("home ancestor not owned by the host administrator or writable".into());
    }
    Ok(())
}
fn check_open_tree(mut dir: File, parts: &[&str], trusted_owner: u32, uid: u32, gid: u32) -> Result<bool, Any> {
    let (leaf, parents) = parts.split_last().ok_or("missing username component")?;
    trusted_parent(&dir, trusted_owner)?;
    for p in parents {
        let inner = open_anchored(&dir, p)?;
        trusted_parent(&inner, trusted_owner)?;
        dir = inner;
    }
    match open_anchored(&dir, leaf) {
        Ok(existing) => {
            let meta = existing.metadata()?;
            if meta.uid() != uid || meta.gid() != gid || (meta.mode() & 0o022) != 0 {
                return Err("existing home has unsafe owner or write permissions; no changes made".into());
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn check_home(path: &str, uid: u32, gid: u32) -> Result<bool, Any> {
    let root = OpenOptions::new().read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open("/")?;
    check_open_tree(root, &home_components(path)?, 0, uid, gid)
}
fn sssd_snippet(policy: Option<&str>, domain: &str, roots: &[String]) -> Result<String, Any> {
    if domain.is_empty() || domain.len() > 96 || !domain.bytes().all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x)) {
        return Err("invalid SSSD domain".into());
    }
    if let Some(t) = policy {
        let example = expanded(t, "lab_policy_probe")?;
        home_path_allowed(&example, "lab_policy_probe", roots)?;
        let root = t.strip_suffix(USER_SLOT).unwrap();
        Ok(format!("# Generated desired setting. Review and install on this host only.\n[domain/{domain}]\noverride_homedir = {root}/%u\n"))
    } else {
        Ok("# Directory home policy: remove the previously managed override fragment (if installed).\n".into())
    }
}
