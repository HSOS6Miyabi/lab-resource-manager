use super::*;
use serde_json::{json, Value};
use std::cell::RefCell;
const NOW: i64 = 1_700_000_000;
fn m() -> Value {
    json!({"id":9,"username":"test_sheep","uid_number":10001,"gid_number":10001,"credential_epoch":3})
}
fn lease(users: Vec<Value>, rid: i64, sec: i64) -> R<Lease> {
    let ts = chrono::DateTime::from_timestamp(NOW + sec, 0)
        .unwrap()
        .to_rfc3339();
    Lease::parse(
        &serde_json::to_vec(&json!({"resource_id":rid,"users":users,"expires_at":ts})).unwrap(),
        41,
        NOW,
    )
}
fn owned() -> Owned {
    Owned {
        resource_id: 41,
        id: 9,
        name: "test_sheep".into(),
        sid: "S-1-5-21-1-2-3-1002".into(),
        epoch: 3,
    }
}
struct Fake {
    u: RefCell<Option<Local>>,
    ops: RefCell<Vec<&'static str>>,
    fail: Option<&'static str>,
}
impl Fake {
    fn new() -> Self {
        Self {
            u: RefCell::new(Some(Local {
                sid: owned().sid,
                elevated: false,
                enabled: false,
                rdp: false,
                expiry: 0,
            })),
            ops: Default::default(),
            fail: None,
        }
    }
    fn op(&self, n: &'static str, f: impl FnOnce(&mut Local)) -> R<()> {
        self.ops.borrow_mut().push(n);
        if self.fail == Some(n) {
            return Err("injected OS call failure".into());
        }
        f(self.u.borrow_mut().as_mut().unwrap());
        Ok(())
    }
}
impl Sam for Fake {
    fn lookup(&self, _: &str) -> R<Option<Local>> {
        Ok(self.u.borrow().clone())
    }
    fn enabled(&self, _: &Owned, v: bool) -> R<()> {
        self.op(if v { "enable" } else { "disable" }, |l| l.enabled = v)
    }
    fn group(&self, _: &Owned, v: bool) -> R<()> {
        self.op(if v { "grant" } else { "remove" }, |l| l.rdp = v)
    }
    fn expiry(&self, _: &Owned, v: u32) -> R<()> {
        self.op("bound", |l| l.expiry = v)
    }
}
#[test]
fn bound_before_enabling_and_idempotent() {
    let s = Fake::new();
    let l = lease(vec![m()], 41, 60).unwrap();
    sync(&s, &owned(), Some(&l), NOW).unwrap();
    sync(&s, &owned(), Some(&l), NOW + 1).unwrap();
    assert_eq!(*s.ops.borrow(), ["bound", "grant", "enable"])
}
#[test]
fn leaving_group_or_expiry_revokes_without_deleting_profile() {
    for exp in [true, false] {
        let s = Fake::new();
        let l = lease(vec![m()], 41, 60).unwrap();
        sync(&s, &owned(), Some(&l), NOW).unwrap();
        s.ops.borrow_mut().clear();
        let empty = lease(vec![], 41, 60).unwrap();
        sync(
            &s,
            &owned(),
            Some(if exp { &l } else { &empty }),
            if exp { NOW + 60 } else { NOW },
        )
        .unwrap();
        assert_eq!(*s.ops.borrow(), ["disable", "remove"]);
        assert!(s.u.borrow().is_some());
    }
}
#[test]
fn backend_failure_denies_existing_accounts() {
    let s = Fake::new();
    let l = lease(vec![m()], 41, 60).unwrap();
    sync(&s, &owned(), Some(&l), NOW).unwrap();
    sync(&s, &owned(), None, NOW + 1).unwrap();
    assert!(!s.u.borrow().as_ref().unwrap().enabled)
}
#[test]
fn password_epoch_bump_denies_until_rebind() {
    let s = Fake::new();
    let l = lease(vec![m()], 41, 60).unwrap();
    sync(&s, &owned(), Some(&l), NOW).unwrap();
    let mut u = m();
    u["credential_epoch"] = json!(4);
    let changed = lease(vec![u], 41, 60).unwrap();
    sync(&s, &owned(), Some(&changed), NOW + 1).unwrap();
    assert!(!s.u.borrow().as_ref().unwrap().enabled)
}
#[test]
fn mismatched_local_sid_and_privileged_never_mutated() {
    for privileged in [true, false] {
        let s = Fake::new();
        {
            let mut x = s.u.borrow_mut();
            let a = x.as_mut().unwrap();
            if privileged {
                a.elevated = true
            } else {
                a.sid = "some-other-account".into()
            }
        }
        assert!(sync(&s, &owned(), None, NOW).is_err());
        assert!(s.ops.borrow().is_empty())
    }
}
#[test]
fn missing_managed_user_never_created_by_sync() {
    let s = Fake::new();
    *s.u.borrow_mut() = None;
    let l = lease(vec![m()], 41, 60).unwrap();
    assert!(sync(&s, &owned(), Some(&l), NOW).is_err());
    assert!(s.ops.borrow().is_empty())
}
#[test]
fn no_grant_after_expiry_write_failure() {
    let mut s = Fake::new();
    s.fail = Some("bound");
    let l = lease(vec![m()], 41, 60).unwrap();
    assert!(sync(&s, &owned(), Some(&l), NOW).is_err());
    assert_eq!(*s.ops.borrow(), ["bound"]);
    assert!(!s.u.borrow().as_ref().unwrap().rdp)
}
#[test]
fn failed_disable_still_removes_membership() {
    let mut s = Fake::new();
    let l = lease(vec![m()], 41, 60).unwrap();
    sync(&s, &owned(), Some(&l), NOW).unwrap();
    s.ops.borrow_mut().clear();
    s.fail = Some("disable");
    assert!(sync(&s, &owned(), None, NOW + 1).is_err());
    assert_eq!(*s.ops.borrow(), ["disable", "remove"])
}
#[test]
fn rejects_duplicate_wrong_scope_expired_future_lease() {
    assert!(lease(vec![m(), m()], 41, 60).is_err());
    assert!(lease(vec![m()], 42, 60).is_err());
    for t in [0, -1, 301] {
        assert!(lease(vec![m()], 41, t).is_err())
    }
    let mut u = m();
    u["id"] = json!(10);
    u["username"] = json!("TEST_SHEEP");
    assert!(lease(vec![m(), u], 41, 60).is_err())
}
#[test]
fn username_id_resource_and_epoch_must_all_match() {
    let l = lease(vec![m()], 41, 60).unwrap();
    for (field, value) in [
        ("id", json!(11)),
        ("username", json!("other")),
        ("credential_epoch", json!(4)),
    ] {
        let mut m = m();
        m[field] = value;
        let a = lease(vec![m], 41, 60).unwrap();
        assert!(!a.permits(&owned(), NOW));
    }
    let mut o = owned();
    o.resource_id = 99;
    assert!(!l.permits(&o, NOW))
}
#[test]
fn enrollment_needs_fresh_verified_principal() {
    let l = lease(vec![m()], 41, 60).unwrap();
    let m = &l.users[&9];
    let mut p = Proof {
        ok: true,
        user_id: 9,
        credential_epoch: 3,
        resource_id: 41,
    };
    assert!(verify_enrollment(&l, &p, m, NOW).is_ok());
    assert!(verify_enrollment(&l, &p, m, NOW + 60).is_err());
    p.ok = false;
    assert!(verify_enrollment(&l, &p, m, NOW).is_err());
    p.ok = true;
    p.resource_id = 21;
    assert!(verify_enrollment(&l, &p, m, NOW).is_err());
    p.resource_id = 41;
    p.credential_epoch = 2;
    assert!(verify_enrollment(&l, &p, m, NOW).is_err());
    p.credential_epoch = 3;
    p.user_id = 3;
    assert!(verify_enrollment(&l, &p, m, NOW).is_err())
}
#[test]
fn no_silent_rename_or_unknown_epoch() {
    for n in [
        "",
        "a\\b",
        "admin*",
        "用户",
        "A",
        "longlonglonglongusername",
        "administrator",
        "system",
        "a b",
    ] {
        assert!(!safe_name(n), "{n}")
    }
    let mut u = m();
    u.as_object_mut().unwrap().remove("credential_epoch");
    assert!(lease(vec![u], 41, 60).is_err());
}

#[test]
fn win32_alias_is_localized_and_supports_both_length_conventions() {
    let expected = "远程桌面用户";
    let b: Vec<u16> = expected.encode_utf16().chain([0, u16::MAX]).collect();
    for length in [b.len() - 2, b.len() - 1, b.len()] {
        assert_eq!(group_name_from_win32(&b, length as u32).unwrap(), expected);
    }
}
#[test]
fn win32_alias_rejects_inconsistent_truncated_or_embedded_nul() {
    let a = b'A' as u16;
    for (b, n) in [
        (vec![], 0),
        (vec![0], 1),
        (vec![a], 1),
        (vec![a, u16::MAX], 2),
        (vec![a, 0, a, 0], 4),
        (vec![a, a, 0], 1),
        (vec![a, 0], 3),
        (vec![0xd800, 0], 2),
        (vec![a, 31, 0], 3),
    ] {
        assert!(group_name_from_win32(&b, n).is_err(), "{b:?}, {n}");
    }
}
