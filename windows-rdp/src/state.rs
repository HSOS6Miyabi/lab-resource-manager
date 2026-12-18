use crate::sam::{wide, LocalMem};
use lab_rdp_host::{safe_name, Owned, R};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{
        Console::*,
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
    },
};
use zeroize::Zeroizing;
pub const ROOT: &str = r"C:\ProgramData\LabResourceManagerRdp";
fn trusted(s: PSID) -> bool {
    !s.is_null()
        && unsafe {
            IsValidSid(s) != 0
                && (IsWellKnownSid(s, WinBuiltinAdministratorsSid) != 0
                    || IsWellKnownSid(s, WinLocalSystemSid) != 0)
        }
}
pub fn guard(p: &Path) -> R<()> {
    let md = fs::symlink_metadata(p).map_err(|_| "protected state missing")?;
    if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("reparse point refused".into());
    }
    let mut sd = null_mut();
    let mut owner = null_mut();
    let mut acl = null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide(p.to_str().ok_or("invalid state path")?).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        )
    };
    let _sd = LocalMem(sd);
    if rc != 0 || acl.is_null() || !trusted(owner) || unsafe { IsValidAcl(acl) } == 0 {
        return Err("unsafe state owner or DACL".into());
    }
    for i in 0..unsafe { (*acl).AceCount } {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, i.into(), &mut ace) } == 0 {
            return Err("unreadable ACL".into());
        }
        let hdr = unsafe { &*ace.cast::<ACE_HEADER>() };
        match u32::from(hdr.AceType) {
            ACCESS_DENIED_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                let s =
                    unsafe { std::ptr::addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart) };
                if !trusted(s.cast()) {
                    return Err("state accessible to a non-administrator".into());
                }
            }
            _ => return Err("unsupported state access rule".into()),
        }
    }
    Ok(())
}
pub fn check_root() -> R<()> {
    let p = Path::new(ROOT);
    let parent = p.parent().ok_or("invalid root")?;
    if fs::symlink_metadata(parent)
        .map_err(|_| "ProgramData missing")?
        .file_attributes()
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        return Err("redirected ProgramData refused".into());
    }
    guard(p)
}
pub fn path(n: &str) -> PathBuf {
    Path::new(ROOT).join(n)
}
pub fn read(p: &Path, max: usize) -> R<Vec<u8>> {
    guard(p)?;
    let f = File::open(p).map_err(|_| "read denied")?;
    let mut b = vec![];
    f.take((max + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| "read failed")?;
    if b.len() > max {
        return Err("file too large".into());
    }
    Ok(b)
}
pub fn lock() -> R<File> {
    check_root()?;
    let p = path("sync.lock");
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&p)
        .map_err(|_| "cannot open lock")?;
    guard(&p)?;
    f.try_lock()
        .map_err(|_| "another sync/enrollment is active")?;
    Ok(f)
}
pub fn ledger() -> R<Vec<Owned>> {
    let mut result = vec![];
    let (mut names, mut ids, mut sids) = (HashSet::new(), HashSet::new(), HashSet::new());
    for entry in fs::read_dir(ROOT).map_err(|_| "read state directory failed")? {
        let p = entry.map_err(|_| "read failed")?.path();
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid state filename")?;
        if !name.starts_with("owned-") || !name.ends_with(".json") {
            continue;
        }
        let o: Owned =
            serde_json::from_slice(&read(&p, 8192)?).map_err(|_| "corrupt ownership record")?;
        if o.id <= 0
            || o.resource_id <= 0
            || o.epoch < 0
            || name != format!("owned-{}.json", o.id)
            || !safe_name(&o.name)
            || !names.insert(o.name.clone())
            || !ids.insert(o.id)
            || !sids.insert(o.sid.clone())
        {
            return Err("inconsistent ownership ledger".into());
        }
        result.push(o);
    }
    Ok(result)
}
pub fn save(o: &Owned, existing: bool) -> R<()> {
    let dst = path(&format!("owned-{}.json", o.id));
    if existing {
        guard(&dst)?
    }
    let tmp = path(&format!(".rdp-{}-{}.tmp", std::process::id(), o.id));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| "cannot create staged ownership record")?;
    guard(&tmp)?;
    f.write_all(&serde_json::to_vec(o).map_err(|_| "invalid ledger")?)
        .and_then(|_| f.sync_all())
        .map_err(|_| "ledger write failed")?;
    drop(f);
    let src = wide(tmp.to_str().ok_or("path error")?);
    let dst = wide(dst.to_str().ok_or("path error")?);
    if unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_WRITE_THROUGH
                | if existing {
                    MOVEFILE_REPLACE_EXISTING
                } else {
                    0
                },
        )
    } == 0
    {
        return Err("atomic ledger commit failed; account must remain disabled".into());
    }
    Ok(())
}
pub fn password() -> R<Zeroizing<String>> {
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut old = 0;
    if unsafe { GetConsoleMode(h, &mut old) } == 0
        || unsafe { SetConsoleMode(h, (old | ENABLE_LINE_INPUT) & !ENABLE_ECHO_INPUT) } == 0
    {
        return Err("local interactive console required, no pipe or CLI password".into());
    }
    struct Restore(HANDLE, u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.0, self.1);
            }
        }
    }
    let _restore = Restore(h, old);
    eprint!("Current lab password (never stored; verify and apply to this machine only): ");
    let mut b = Zeroizing::new(vec![0u16; 1026]);
    let mut n = 0;
    if unsafe { ReadConsoleW(h, b.as_mut_ptr().cast(), 1026, &mut n, null()) } == 0 {
        return Err("console read failed".into());
    }
    eprintln!();
    let slice = &b[..n as usize];
    if !slice.ends_with(&[10]) {
        return Err("incomplete input".into());
    }
    let s = slice
        .strip_suffix(&[13, 10])
        .or_else(|| slice.strip_suffix(&[10]))
        .unwrap();
    let pw = Zeroizing::new(String::from_utf16(s).map_err(|_| "invalid password text")?);
    if pw.is_empty() || pw.len() > 1024 || pw.contains('\0') {
        return Err("invalid password length".into());
    }
    Ok(pw)
}
