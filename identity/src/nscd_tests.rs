use super::{changes, View};
use crate::nss_wire::{Group, Lease, Member};

fn group(name: &str, gid_number: u32) -> Group {
    Group {
        name: name.into(),
        gid_number,
    }
}

fn lease() -> Lease {
    Lease {
        expires_at: 1_000,
        members: vec![
            Member {
                name: "alice".into(),
                uid: 2_001,
                gid: 3_000,
                home: "/home/alice".into(),
                shell: "/bin/sh".into(),
                groups: vec![group("staff", 3_000), group("research", 4_000)],
            },
            Member {
                name: "bob".into(),
                uid: 2_002,
                gid: 3_000,
                home: "/home/bob".into(),
                shell: "/bin/sh".into(),
                groups: vec![group("staff", 3_000)],
            },
        ],
    }
}

fn view(lease: &Lease) -> View {
    View::from_lease(Some(lease))
}

fn difference(old: &Lease, new: &Lease) -> (bool, bool) {
    changes(Some(&view(old)), &view(new))
}

#[test]
fn startup_clears_both_caches() {
    assert_eq!(changes(None, &view(&lease())), (true, true));
    assert_eq!(changes(None, &View::from_lease(None)), (true, true));
}

#[test]
fn missing_and_expired_leases_have_the_same_view() {
    // The snapshot loader supplies None when a lease has expired.
    let missing = View::from_lease(None);
    let expired = View::from_lease(None);
    assert_eq!(changes(Some(&missing), &expired), (false, false));
}

#[test]
fn disappearance_and_recovery_clear_both_caches() {
    let present = view(&lease());
    let missing = View::from_lease(None);
    assert_eq!(changes(Some(&present), &missing), (true, true));
    assert_eq!(changes(Some(&missing), &present), (true, true));
}

#[test]
fn renewal_and_reordering_do_not_clear_caches() {
    let old = lease();
    let mut new = lease();
    new.expires_at += 120;
    new.members.reverse();
    for member in &mut new.members {
        member.groups.reverse();
    }
    assert_eq!(difference(&old, &new), (false, false));
}

#[test]
fn adding_removing_and_renaming_users_clear_both_caches() {
    let old = lease();
    let mut added = lease();
    added.members.push(Member {
        name: "carol".into(),
        uid: 2_003,
        gid: 3_000,
        home: "/home/carol".into(),
        shell: "/bin/sh".into(),
        groups: vec![group("staff", 3_000)],
    });
    let mut removed = lease();
    removed.members.pop();
    let mut renamed = lease();
    renamed.members[0].name = "alicia".into();
    renamed.members[0].home = "/home/alicia".into();

    for new in [&added, &removed, &renamed] {
        assert_eq!(difference(&old, new), (true, true));
    }
}

#[test]
fn user_id_home_and_shell_changes_clear_only_passwd() {
    let old = lease();
    let mut uid = lease();
    uid.members[0].uid = 2_010;
    let mut home = lease();
    home.members[0].home = "/srv/home/alice".into();
    let mut shell = lease();
    shell.members[0].shell = "/bin/bash".into();

    for new in [&uid, &home, &shell] {
        assert_eq!(difference(&old, new), (true, false));
    }
}

#[test]
fn primary_group_id_changes_clear_both_caches() {
    let old = lease();
    let mut new = lease();
    new.members[0].gid = 4_000;
    assert_eq!(difference(&old, &new), (true, true));
}

#[test]
fn supplementary_group_changes_clear_only_group() {
    let old = lease();
    let mut added = lease();
    added.members[1].groups.push(group("operations", 5_000));
    let mut removed = lease();
    removed.members[0].groups.pop();
    let mut renamed = lease();
    renamed.members[0].groups[1].name = "engineering".into();
    let mut renumbered = lease();
    renumbered.members[0].groups[1].gid_number = 4_001;
    let mut membership = lease();
    membership.members[1].groups.push(group("research", 4_000));

    for new in [&added, &removed, &renamed, &renumbered, &membership] {
        assert_eq!(difference(&old, new), (false, true));
    }
}
