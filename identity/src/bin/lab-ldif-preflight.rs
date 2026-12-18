#[path = "../ldif_native.rs"]
#[allow(dead_code)]
mod ldif_native;
use ldif_native::{preflight, Fault, Options};
use std::{
    collections::BTreeMap,
    env,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

fn bad(code: &'static str) -> Fault {
    Fault { code, record: 0 }
}
fn run(argv: impl Iterator<Item = String>) -> Result<Vec<u8>, Fault> {
    let mut args = argv;
    let mut vars = BTreeMap::new();
    let mut flags = BTreeMap::new();
    match args.next().as_deref() {
        Some("preflight") => (),
        Some("apply") => return Err(bad("native_apply_not_available")),
        _ => return Err(bad("invalid_arguments")),
    }
    while let Some(opt) = args.next() {
        match opt.as_str() {
            "--source" | "--target-snapshot" | "--base" | "--users-dn" | "--expected-seal" => {
                let v = args
                    .next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or(bad("invalid_arguments"))?;
                if vars.insert(opt, v).is_some() {
                    return Err(bad("invalid_arguments"));
                }
            }
            "--require-verifiers" | "--manifest" | "--internal-plan" => {
                if flags.insert(opt, true).is_some() {
                    return Err(bad("invalid_arguments"));
                }
            }
            _ => return Err(bad("invalid_arguments")),
        }
    }
    let required = |s| {
        vars.get(s)
            .filter(|v| !v.is_empty())
            .map(String::as_str)
            .ok_or(bad("invalid_arguments"))
    };
    let get = |s| vars.get(s).map(String::as_str);
    let roots = env::var("LAB_IDENTITY_ALLOWED_HOME_ROOTS").unwrap_or_else(|_| "/home".into());
    let p = preflight(&Options {
        source: Path::new(required("--source")?),
        target_snapshot: get("--target-snapshot").map(Path::new),
        base_dn: required("--base")?,
        users_dn: get("--users-dn"),
        allowed_home_roots: &roots,
        expected_seal: get("--expected-seal"),
        require_verifiers: flags.contains_key("--require-verifiers"),
    })?;
    p.dry_run_json(
        flags.contains_key("--manifest"),
        flags.contains_key("--internal-plan"),
    )
}
fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    let args = env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect::<Result<Vec<_>, _>>();
    let (value, exit) = match args
        .map_err(|_| bad("invalid_arguments"))
        .and_then(|a| run(a.into_iter()))
    {
        Ok(v) => (v, 0),
        Err(e) => (e.json().to_string().into_bytes(), 2),
    };
    let _ = stdout
        .write_all(&value)
        .and_then(|_| stdout.write_all(b"\n"));
    ExitCode::from(exit)
}
