//! Pure reconciliation. Never adopt a local SAM account, even if its name matches.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
pub type R<T> = Result<T, String>;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Owned {
    pub resource_id: i64,
    pub id: i64,
    pub name: String,
    pub sid: String,
    pub epoch: i64,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Member {
    pub id: i64,
    pub username: String,
    pub uid_number: i64,
    pub gid_number: i64,
    pub credential_epoch: i64,
}
#[derive(Deserialize)]
struct Wire {
    resource_id: i64,
    expires_at: String,
    users: Vec<Member>,
}
pub struct Lease {
    rid: i64,
    pub until: u32,
    pub users: HashMap<i64, Member>,
}
pub fn safe_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 20
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|v| v.is_ascii_lowercase() || v.is_ascii_digit() || b"_-".contains(v))
        && !matches!(
            s,
            "administrator"
                | "guest"
                | "defaultaccount"
                | "wdagutilityaccount"
                | "krbtgt"
                | "system"
                | "localsystem"
                | "root"
                | "localservice"
                | "networkservice"
        )
}
impl Lease {
    pub fn parse(raw: &[u8], rid: i64, now: i64) -> R<Self> {
        if raw.len() > 4 * 1024 * 1024 {
            return Err("oversize grant".into());
        }
        let w: Wire = serde_json::from_slice(raw).map_err(|_| "invalid grant schema")?;
        let until = chrono::DateTime::parse_from_rfc3339(&w.expires_at)
            .map_err(|_| "invalid lease time")?
            .timestamp();
        if rid <= 0
            || rid != w.resource_id
            || until <= now
            || until > now.saturating_add(300)
            || until >= u32::MAX as i64
            || w.users.len() > 20000
        {
            return Err("wrong host or invalid lease".into());
        }
        let mut users = HashMap::new();
        let mut names = HashSet::new();
        for u in w.users {
            if u.id <= 0
                || u.username.is_empty()
                || !names.insert(u.username.to_ascii_lowercase())
                || u.credential_epoch < 0
                || users.insert(u.id, u).is_some()
            {
                return Err("invalid or ambiguous grant".into());
            }
        }
        Ok(Self {
            rid,
            until: until as u32,
            users,
        })
    }
    pub fn permits(&self, o: &Owned, now: i64) -> bool {
        i64::from(self.until) > now
            && i64::from(self.until) <= now.saturating_add(300)
            && self.rid == o.resource_id
            && self
                .users
                .get(&o.id)
                .is_some_and(|u| u.username == o.name && u.credential_epoch == o.epoch)
    }
}
#[derive(Clone)]
pub struct Local {
    pub sid: String,
    pub elevated: bool,
    pub enabled: bool,
    pub rdp: bool,
    pub expiry: u32,
}
pub trait Sam {
    fn lookup(&self, name: &str) -> R<Option<Local>>;
    fn enabled(&self, o: &Owned, on: bool) -> R<()>;
    fn group(&self, o: &Owned, member: bool) -> R<()>;
    fn expiry(&self, o: &Owned, unix: u32) -> R<()>;
}
/// Failing a change never results in enabling the account. An expired lease
/// also expires the OS account even if subsequent scheduled refreshes stop.
pub fn sync(s: &impl Sam, o: &Owned, lease: Option<&Lease>, now: i64) -> R<()> {
    if !safe_name(&o.name) || o.id <= 0 || o.resource_id <= 0 || o.sid.is_empty() {
        return Err("invalid ledger".into());
    }
    let Some(u) = s.lookup(&o.name)? else {
        return Err("owned SID absent; no takeover".into());
    };
    if u.sid != o.sid || u.elevated {
        return Err("ownership or privilege conflict; untouched".into());
    }
    if let Some(l) = lease.filter(|x| x.permits(o, now)) {
        if u.expiry != l.until {
            s.expiry(o, l.until)?
        }
        if !u.rdp {
            s.group(o, true)?
        }
        if !u.enabled {
            s.enabled(o, true)?
        }
    } else {
        let a = if u.enabled {
            s.enabled(o, false)
        } else {
            Ok(())
        };
        let b = if u.rdp { s.group(o, false) } else { Ok(()) };
        a.and(b)?
    }
    Ok(())
}
#[derive(Deserialize)]
pub struct Proof {
    pub ok: bool,
    pub user_id: i64,
    pub resource_id: i64,
    pub credential_epoch: i64,
}
pub fn verify_enrollment(lease: &Lease, proof: &Proof, user: &Member, now: i64) -> R<()> {
    if !proof.ok
        || !safe_name(&user.username)
        || proof.user_id != user.id
        || proof.resource_id != lease.rid
        || proof.credential_epoch != user.credential_epoch
        || !lease.users.get(&user.id).is_some_and(|u| {
            u.username == user.username && u.credential_epoch == user.credential_epoch
        })
        || i64::from(lease.until) <= now
    {
        return Err("authentication and grant did not match".into());
    }
    Ok(())
}
/// Decode the NUL-terminated alias written by Win32 without assuming whether
/// the API leaves cchName unchanged or includes the terminator in that count.
#[cfg(any(windows, test))]
pub fn group_name_from_win32(buf: &[u16], reported: u32) -> R<String> {
    let end = buf
        .iter()
        .position(|&x| x == 0)
        .filter(|&end| end > 0)
        .ok_or("empty or unterminated Windows group name")?;
    if ![end, end + 1, buf.len()].contains(&(reported as usize))
        || buf[..end].iter().any(|&c| c == u16::MAX || c < 32)
        || buf[end + 1..].iter().any(|&c| c != 0 && c != u16::MAX)
    {
        return Err("inconsistent or truncated Windows group name".into());
    }
    String::from_utf16(&buf[..end]).map_err(|_| "invalid Windows group name".into())
}
#[cfg(test)]
mod tests;
