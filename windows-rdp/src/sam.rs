use lab_rdp_host::{group_name_from_win32, safe_name, Local, Owned, Sam, R};
use std::{
    ffi::c_void,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_MEMBER_IN_ALIAS, ERROR_MEMBER_NOT_IN_ALIAS},
    NetworkManagement::NetManagement::*,
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        *,
    },
};
use zeroize::Zeroizing;
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub fn error(s: &str, n: u32) -> String {
    format!("{s}: Win32 {n}")
}
fn ok(s: &str, n: u32) -> R<()> {
    if n == 0 {
        Ok(())
    } else {
        Err(error(s, n))
    }
}
struct Net(*mut u8);
impl Drop for Net {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                NetApiBufferFree(self.0.cast());
            }
        }
    }
}
pub struct LocalMem(pub *mut c_void);
impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
unsafe fn string(p: *const u16) -> R<String> {
    if p.is_null() {
        return Err("missing OS string".into());
    }
    let mut n = 0;
    while n < 4096 && unsafe { *p.add(n) } != 0 {
        n += 1
    }
    if n == 4096 {
        return Err("oversized OS string".into());
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(p, n) })
        .map_err(|_| "invalid OS string".into())
}
fn sidstr(s: PSID) -> R<String> {
    let mut p = null_mut();
    if unsafe { IsValidSid(s) } == 0 || unsafe { ConvertSidToStringSidW(s, &mut p) } == 0 {
        return Err("invalid SID".into());
    }
    let _hold = LocalMem(p.cast());
    unsafe { string(p) }
}
fn sid(s: &str) -> R<LocalMem> {
    let mut p = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(s).as_ptr(), &mut p) } == 0 {
        return Err("invalid SID".into());
    }
    Ok(LocalMem(p))
}
fn groupname(s: &str) -> R<String> {
    let p = sid(s)?;
    let mut n = 0;
    let mut d = 0;
    let mut kind = 0;
    unsafe {
        LookupAccountSidW(
            null(),
            p.0,
            null_mut(),
            &mut n,
            null_mut(),
            &mut d,
            &mut kind,
        );
    }
    if n == 0 || n > 512 || d > 512 {
        return Err("built-in group unavailable".into());
    }
    let mut name = vec![u16::MAX; n as usize];
    let mut dom = vec![0; d.max(1) as usize];
    if unsafe {
        LookupAccountSidW(
            null(),
            p.0,
            name.as_mut_ptr(),
            &mut n,
            dom.as_mut_ptr(),
            &mut d,
            &mut kind,
        )
    } == 0
        || kind != SidTypeAlias
    {
        return Err("invalid group identity".into());
    }
    group_name_from_win32(&name, n)
}
pub struct Native {
    rdp: String,
    users: String,
}
impl Native {
    pub fn new() -> R<Self> {
        let mut b = Net(null_mut());
        ok("server role", unsafe {
            NetServerGetInfo(null(), 101, &mut b.0)
        })?;
        let local = unsafe { &*b.0.cast::<SERVER_INFO_101>() };
        if local.sv101_type & (SV_TYPE_DOMAIN_CTRL | SV_TYPE_DOMAIN_BAKCTRL) != 0 {
            return Err("domain controllers are never managed".into());
        }
        Ok(Self {
            rdp: groupname("S-1-5-32-555")?,
            users: groupname("S-1-5-32-545")?,
        })
    }
    fn raw(&self, name: &str) -> R<Option<(Local, u32)>> {
        if !safe_name(name) {
            return Err("unsafe local account name".into());
        }
        let n = wide(name);
        let mut b = Net(null_mut());
        let rc = unsafe { NetUserGetInfo(null(), n.as_ptr(), 4, &mut b.0) };
        if rc == NERR_UserNotFound {
            return Ok(None);
        }
        ok("read local user", rc)?;
        let u = unsafe { &*b.0.cast::<USER_INFO_4>() };
        let id = sidstr(u.usri4_user_sid)?;
        let mut e = 0;
        let mut t = 0;
        let mut g = Net(null_mut());
        ok("read local groups", unsafe {
            NetUserGetLocalGroups(
                null(),
                n.as_ptr(),
                0,
                LG_INCLUDE_INDIRECT,
                &mut g.0,
                MAX_PREFERRED_LENGTH,
                &mut e,
                &mut t,
            )
        })?;
        if e != t || e > 65536 || e != 0 && g.0.is_null() {
            return Err("incomplete local groups".into());
        }
        let mut rdp = false;
        let mut dangerous = u.usri4_priv != USER_PRIV_USER
            || !id.starts_with("S-1-5-21-")
            || !id
                .rsplit('-')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|v| v >= 1000)
            || u.usri4_flags & UF_NORMAL_ACCOUNT == 0;
        for i in 0..e as usize {
            let gn =
                unsafe { string((*g.0.cast::<LOCALGROUP_USERS_INFO_0>().add(i)).lgrui0_name) }?;
            if gn == self.rdp {
                rdp = true
            } else if gn != self.users {
                dangerous = true
            }
        }
        Ok(Some((
            Local {
                sid: id,
                elevated: dangerous,
                enabled: u.usri4_flags & UF_ACCOUNTDISABLE == 0,
                rdp,
                expiry: u.usri4_acct_expires,
            },
            u.usri4_flags,
        )))
    }
    fn pinned(&self, o: &Owned) -> R<(Local, u32)> {
        self.raw(&o.name)?
            .filter(|(u, _)| u.sid == o.sid && !u.elevated)
            .ok_or_else(|| "local identity changed or account privileged; untouched".into())
    }
    pub fn create(&self, name: &str, pw: &str) -> R<Local> {
        if !safe_name(name) || self.lookup(name)?.is_some() {
            return Err("name not safe or already exists; no adoption".into());
        }
        let mut n = wide(name);
        let mut p = Zeroizing::new(wide(pw));
        let mut c = wide("Lab resource manager: managed standard account");
        let u = USER_INFO_1 {
            usri1_name: n.as_mut_ptr(),
            usri1_password: p.as_mut_ptr(),
            usri1_priv: USER_PRIV_USER,
            usri1_comment: c.as_mut_ptr(),
            usri1_flags: UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_ACCOUNTDISABLE,
            ..Default::default()
        };
        ok("create disabled account", unsafe {
            NetUserAdd(null(), 1, (&u as *const USER_INFO_1).cast(), null_mut())
        })?;
        self.lookup(name)?
            .filter(|a| !a.enabled && !a.elevated)
            .ok_or_else(|| "new account not confirmed; inspect before retry".into())
    }
    pub fn password(&self, o: &Owned, pw: &str) -> R<()> {
        let mut p = Zeroizing::new(wide(pw));
        let v = USER_INFO_1003 {
            usri1003_password: p.as_mut_ptr(),
        };
        self.pinned(o)?;
        set(&o.name, 1003, &v)
    }
}
fn set<T>(name: &str, level: u32, v: &T) -> R<()> {
    ok("set local account property", unsafe {
        NetUserSetInfo(
            null(),
            wide(name).as_ptr(),
            level,
            (v as *const T).cast(),
            null_mut(),
        )
    })
}
impl Sam for Native {
    fn lookup(&self, n: &str) -> R<Option<Local>> {
        Ok(self.raw(n)?.map(|(l, _)| l))
    }
    fn enabled(&self, o: &Owned, on: bool) -> R<()> {
        let (_, f) = self.pinned(o)?;
        set(
            &o.name,
            1008,
            &USER_INFO_1008 {
                usri1008_flags: if on {
                    f & !UF_ACCOUNTDISABLE
                } else {
                    f | UF_ACCOUNTDISABLE
                },
            },
        )
    }
    fn group(&self, o: &Owned, on: bool) -> R<()> {
        self.pinned(o)?;
        let s = sid(&o.sid)?;
        let g = wide(&self.rdp);
        let m = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: s.0 };
        let v = unsafe {
            if on {
                NetLocalGroupAddMembers(
                    null(),
                    g.as_ptr(),
                    0,
                    (&m as *const LOCALGROUP_MEMBERS_INFO_0).cast(),
                    1,
                )
            } else {
                NetLocalGroupDelMembers(
                    null(),
                    g.as_ptr(),
                    0,
                    (&m as *const LOCALGROUP_MEMBERS_INFO_0).cast(),
                    1,
                )
            }
        };
        if on && v == ERROR_MEMBER_IN_ALIAS || !on && v == ERROR_MEMBER_NOT_IN_ALIAS {
            Ok(())
        } else {
            ok("RDP group membership", v)
        }
    }
    fn expiry(&self, o: &Owned, until: u32) -> R<()> {
        self.pinned(o)?;
        set(
            &o.name,
            1017,
            &USER_INFO_1017 {
                usri1017_acct_expires: until,
            },
        )?;
        if self.pinned(o)?.0.expiry != until {
            return Err("Windows did not confirm exact lease expiry".into());
        }
        Ok(())
    }
}
