use crate::{nss_snapshot, nss_wire::Lease, Any};
use std::{sync::Arc, time::Duration};
use tokio::{process::Command, time::timeout};

type Account = (String, u32, u32, String, String);
type Membership = (String, u32, Vec<(u32, String)>);

#[derive(Default)]
struct View {
    present: bool,
    passwd: Vec<Account>,
    group: Vec<Membership>,
}

impl View {
    fn from_lease(lease: Option<&Lease>) -> Self {
        let Some(lease) = lease else {
            return Self::default();
        };
        let mut members: Vec<_> = lease.members.iter().collect();
        members.sort_unstable_by_key(|u| &u.name);
        let mut view = Self {
            present: true,
            ..Self::default()
        };
        for u in members {
            view.passwd.push((
                u.name.clone(),
                u.uid,
                u.gid,
                u.home.clone(),
                u.shell.clone(),
            ));
            let mut groups: Vec<_> = u
                .groups
                .iter()
                .map(|g| (g.gid_number, g.name.clone()))
                .collect();
            groups.sort_unstable();
            groups.dedup();
            view.group.push((u.name.clone(), u.gid, groups));
        }
        view
    }
}

fn changes(old: Option<&View>, new: &View) -> (bool, bool) {
    match old {
        Some(v) if v.present == new.present => (v.passwd != new.passwd, v.group != new.group),
        _ => (true, true),
    }
}

async fn invalidate(db: &str, changed: bool) -> Result<(), Any> {
    if !changed {
        return Ok(());
    }
    let status = timeout(
        Duration::from_secs(3),
        Command::new("/usr/sbin/nscd")
            .args(["-i", db])
            .kill_on_drop(true)
            .status(),
    )
    .await??;
    if !status.success() {
        return Err(format!("NSCD invalidation failed for {db}").into());
    }
    eprintln!("Invalidated NSCD {db}");
    Ok(())
}

pub async fn watch() -> Result<(), Any> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("watch-nscd requires root".into());
    }
    let mut last = None;
    let mut applied = None;
    loop {
        // The NSS loader checks expiry even when the file is unchanged.
        let current = nss_snapshot::load();
        let same = match (&last, &current) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if applied.is_none() || !same {
            let view = View::from_lease(current.as_ref().map(|c| &c.lease));
            let (passwd, group) = changes(applied.as_ref(), &view);
            // Try both even if one fails. A service restart retries both.
            let (p, g) = tokio::join!(invalidate("passwd", passwd), invalidate("group", group));
            p?;
            g?;
            applied = Some(view);
            last = current;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
#[path = "nscd_tests.rs"]
mod tests;
