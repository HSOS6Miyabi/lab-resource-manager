use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
#[path = "../src/ldif_native.rs"]
#[allow(dead_code)]
mod ldif_native;
use ldif_native::{preflight, Options, Plan};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

const RAW: &str = include_str!("../fixtures/lab.example.ldif");
const BASE: &str = "dc=lab,dc=example";
const PARENT: &str = "cn=users,dc=lab,dc=example";
static NUMBER: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let target = std::env::temp_dir().join(format!(
            "lab-ldif-test-{}-{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&target).unwrap();
        Self(target)
    }
    fn path(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
    fn data(&self, n: &str, b: &[u8]) -> PathBuf {
        let p = self.path(n);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap()
            .write_all(b)
            .unwrap();
        p
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn options(source: &Path) -> Options<'_> {
    Options {
        source,
        target_snapshot: None,
        base_dn: BASE,
        users_dn: Some(PARENT),
        allowed_home_roots: "/home",
        expected_seal: None,
        require_verifiers: false,
    }
}
fn report(plan: &Plan, meta: bool, seal: bool) -> Value {
    serde_json::from_slice(&plan.dry_run_json(meta, seal).unwrap()).unwrap()
}

#[test]
fn fixture_counts_metadata_and_opaque_roundtrip() {
    let dir = Fixture::new();
    let path = dir.data("original", RAW.as_bytes());
    let p = preflight(&options(&path)).unwrap();
    assert_eq!(
        report(&p, false, false),
        json!({
           "ok":true,"adds":6,"mode":"dry_run",
           "counts":{"users":2,"groups":1,"ldap_verifiers":1,"smb_verifiers":1},
           "warnings":{"missing_ldap_verifier":1,"missing_smb_verifier":1}
        })
    );
    let public = p.dry_run_json(false, false).unwrap();
    assert!(!public.windows(5).any(|s| s == b"alice"));
    assert!(!public.windows(4).any(|s| s == b"SSHA"));
    let m = report(&p, true, true);
    assert_eq!(m["internal_seal"].as_str(), Some(p.seal()));
    assert_eq!(m["manifest"]["users"][0]["uid_number"], 14001);
    assert_eq!(
        m["manifest"]["groups"][0]["member_uids"],
        json!(["alice", "bo"])
    );
    assert_eq!(m["manifest"]["groups"][0]["member_dns"], json!([]));
    let payload = m.to_string();
    assert!(
        !payload.contains("SSHA") && !payload.contains("17EC") && !payload.contains("Password")
    );
    let mut wire = Vec::new();
    p.write_add_ldif(&mut wire).unwrap();
    assert!(wire.split(|b| *b == b'\n').all(|x| x.len() <= 76));
    let w = dir.data("wire", &wire);
    let w = preflight(&options(&w)).unwrap();
    assert_eq!(report(&p, true, false), report(&w, true, false));
    for (a, b) in p.entries().zip(w.entries()) {
        assert!(a.dn() == b.dn() && a.allowed_attributes().eq(b.allowed_attributes()));
    }
    let alice = p
        .entries()
        .find(|e| e.conflict_keys().uid == Some("alice"))
        .unwrap();
    assert!(alice.conflict_keys().samba_sid.is_some());
    assert_eq!(alice.conflict_keys().uid_number, Some("14001"));
}

#[test]
fn folding_crlf_base64_and_casefold() {
    let dir = Fixture::new();
    let raw = RAW.replace(
        "mail: bo@example.invalid",
        "mail:: Ym9AZXhhbXBs\n ZS5pbnZhbGlk",
    );
    let a = dir.data("plain", RAW.as_bytes());
    let b = dir.data("folded", raw.replace('\n', "\r\n").as_bytes());
    assert_eq!(
        report(&preflight(&options(&a)).unwrap(), true, false),
        report(&preflight(&options(&b)).unwrap(), true, false)
    );
    let src=format!("dn: {BASE}\nobjectClass: domain\ndc: lab\n\ndn:: {}\nobjectClass: organizationalUnit\nou: Straße\n\ndn: ou=STRASSE,{BASE}\nobjectClass: organizationalUnit\nou: STRASSE\n",BASE64.encode(format!("ou=Straße,{BASE}")));
    let path = dir.data("casefold", src.as_bytes());
    assert!(matches!(preflight(&options(&path)),Err(f) if f.code=="duplicate_dn" && f.record==3));
}

#[test]
fn reject_invalid_syntax_conflicts_and_verifiers() {
    let dir = Fixture::new();
    let cases = [
        (
            "uidNumber: 14002",
            "uidNumber: 14001",
            "duplicate_uidnumber",
        ),
        ("uid: bo", "uid: ALICE", "duplicate_uid"),
        ("333-1801", "333-1800", "duplicate_sambasid"),
        ("memberUid: bo", "memberUid: unknown", "memberuid_unknown"),
        (
            "uidNumber: 14002\ngidNumber: 14000",
            "uidNumber: 14002\ngidNumber: 14100",
            "primary_group_missing",
        ),
        (
            "{SSHA}",
            "not-a-verifier",
            "unsupported_or_cleartext_password",
        ),
        (
            "sambaNTPassword: 17EC",
            "sambaNTPassword: oops",
            "invalid_nt_verifier",
        ),
        (
            "uid: alice",
            "uid:< file:///DO-NOT-READ",
            "external_value_forbidden",
        ),
        (
            "uid: alice",
            "changetype: delete",
            "unsupported_change_or_control",
        ),
        (
            "uid: alice",
            "uid;language: alice",
            "bad_attribute_or_option",
        ),
        ("uid: alice", "uid:: ****", "invalid_base64"),
        (
            "uid: alice",
            "unknownPolicy: dummy",
            "attribute_mapping_required",
        ),
        (
            "uid: alice",
            "objectClass: extensibleObject\nuid: alice",
            "schema_mapping_required",
        ),
        (
            "uid=alice,cn=users,dc=lab",
            "uid=alice,cn=users,dc=other",
            "outside_base",
        ),
        (
            "homeDirectory: /home/alice",
            "homeDirectory: /home/../home/alice",
            "home_path_mapping_required",
        ),
        (
            "homeDirectory: /home/alice",
            "homeDirectory: /home/alice/",
            "home_path_mapping_required",
        ),
        (
            "homeDirectory: /home/alice",
            "homeDirectory: /home-other/alice",
            "home_path_mapping_required",
        ),
    ];
    for (i, (from, to, code)) in cases.iter().enumerate() {
        assert!(RAW.contains(from));
        let path = dir.data(&i.to_string(), RAW.replace(from, to).as_bytes());
        match preflight(&options(&path)) {
            Err(f) => assert_eq!(f.code, *code, "case {i}"),
            Ok(_) => panic!("unexpected successful preflight for {code}"),
        }
    }
    let a = dir.data("plain", RAW.as_bytes());
    let mut o = options(&a);
    o.target_snapshot = Some(&a);
    assert!(matches!(preflight(&o),Err(f) if f.code=="destination_dn_exists"));
    o.target_snapshot = None;
    o.require_verifiers = true;
    assert!(matches!(preflight(&o),Err(f) if f.code=="required_verifiers_missing"));
}

#[test]
fn input_files_and_limits_fail_closed() {
    let dir = Fixture::new();
    let p = dir.data("safe", RAW.as_bytes());
    let mut o = options(&p);
    assert!(preflight(&o).is_ok());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(preflight(&o),Err(f) if f.code=="input_must_be_private_regular_file"));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let other = dir.path("symlink");
    symlink(&p, &other).unwrap();
    o.source = &other;
    assert!(matches!(preflight(&o),Err(f) if f.code=="input_must_be_private_regular_file"));
    let hard = dir.path("hardlink");
    fs::hard_link(&p, &hard).unwrap();
    o.source = &p;
    assert!(matches!(preflight(&o),Err(f) if f.code=="input_must_be_private_regular_file"));
    let huge = dir.data("sparse", &[]);
    File::options()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    o.source = &huge;
    assert!(matches!(preflight(&o),Err(f) if f.code=="input_too_large"));
    let long = dir.data("line", &vec![b'x'; 1024 * 1024 + 1]);
    o.source = &long;
    assert!(matches!(preflight(&o),Err(f) if f.code=="line_too_large"));
    let r = format!("dn: {BASE}\n{}", "cn: x\n".repeat(2048));
    let record = dir.data("record", r.as_bytes());
    o.source = &record;
    assert!(matches!(preflight(&o),Err(f) if f.code=="too_many_attribute_values"));
}

#[test]
fn expected_seal_legacy_contract() {
    let dir = Fixture::new();
    let p = dir.data("src", RAW.as_bytes());
    let q = dir.data("old", b"");
    let mut opts = options(&p);
    // Recorded from the existing planner using the same synthetic fixture and empty target.
    let legacy = "80ee5ceeaf2e3c6433ee3821a62dbb27aead26e9bc6a6d12d7b71ca25d35c606";
    opts.expected_seal = Some(legacy);
    opts.target_snapshot = Some(&q);
    assert_eq!(preflight(&opts).unwrap().seal(), legacy);
    let changed = dir.data(
        "changed",
        format!("# even harmless raw changes invalidate a plan\n{RAW}").as_bytes(),
    );
    opts.source = &changed;
    assert!(matches!(preflight(&opts),Err(f) if f.code=="plan_inputs_changed"));
}

#[test]
fn cli_protocol_redacted_and_never_applies() {
    let dir = Fixture::new();
    let p = dir.data("safe", RAW.as_bytes());
    let bin = env!("CARGO_BIN_EXE_lab-ldif-preflight");
    let result = Command::new(bin)
        .env_remove("LAB_IDENTITY_ALLOWED_HOME_ROOTS")
        .arg("preflight")
        .args(["--base", BASE, "--source"])
        .arg(&p)
        .output()
        .unwrap();
    assert!(result.status.success() && result.stderr.is_empty());
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(
        stdout.contains("ldap_verifiers") && !stdout.contains("alice") && !stdout.contains("SSHA")
    );
    let result = Command::new(bin).arg("apply").output().unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["error"],
        "native_apply_not_available"
    );
}

#[test]
fn same_depth_order_and_new_entries_only() {
    let dir = Fixture::new();
    let containers = RAW.split("\n\n").take(4).collect::<Vec<_>>().join("\n\n");
    let o = dir.data("containers", containers.as_bytes());
    let p = dir.data("src", RAW.as_bytes());
    let mut opts = options(&p);
    opts.target_snapshot = Some(&o);
    let plan = preflight(&opts).unwrap();
    assert_eq!(
        report(&plan, false, false)["counts"]["unchanged_container"],
        3
    );
    let keys: Vec<_> = plan.entries().map(|e| e.dn()).collect();
    assert!(
        keys[0].starts_with("cn=research,")
            && keys[1].starts_with("uid=alice,")
            && keys[2].starts_with("uid=bo,")
    );
}
