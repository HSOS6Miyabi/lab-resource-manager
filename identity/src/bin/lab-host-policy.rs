// Linux host policy. Authentication errors never print grant content.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    collections::HashSet,
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{process::Command, time::timeout};
#[path = "../endpoint_failover.rs"]
mod endpoint_failover;
#[path = "../nscd.rs"]
mod nscd;
#[path = "../nss_snapshot.rs"]
mod nss_snapshot;
#[path = "../nss_wire.rs"]
mod nss_wire;
const CFG: &str = "/etc/lab-resource-manager/host.json";
const CACHE: &str = "/run/lab-resource-manager/grants.json";
const MAX: usize = 4 * 1024 * 1024;
const MAX_TTL: i64 = 300;
#[derive(Debug, Deserialize)]
struct Config {
    endpoint: String,
    #[serde(default)]
    fallback_endpoints: Vec<String>,
    resource_id: Value,
    token_file: PathBuf,
    ca_file: Option<PathBuf>,
    #[serde(default)]
    pam_service: Option<String>,
    #[serde(default = "default_home_roots")]
    home_roots: Vec<String>,
    #[serde(default)]
    nss_cache_writer_uid: Option<u32>,
    #[serde(default)]
    nss_group_aliases: std::collections::BTreeMap<u32, String>,
    #[serde(default)]
    pam_https_enabled: bool,
}
#[derive(Serialize, Deserialize, Clone)]
struct User {
    username: String,
    uid_number: Option<u32>,
    gid_number: Option<u32>,
    home_directory: Option<String>,
    directory_home: Option<String>,
    home_source: Option<String>,
    shell: Option<String>,
    #[serde(default)]
    unix_groups: Vec<nss_wire::Group>,
    #[serde(default)]
    ssh_public_keys: Vec<String>,
}
#[derive(Serialize, Deserialize)]
struct Grants {
    resource_id: Value,
    expires_at: String,
    home_policy: Option<String>,
    users: Vec<User>,
}
#[derive(Serialize, Deserialize)]
struct Cache {
    fetched_at: i64,
    data: Grants,
}
type Any = Box<dyn std::error::Error + Send + Sync>;
include!("../host_home.inc.rs");
fn read(p: &Path, max: usize, secret: bool) -> Result<Vec<u8>, Any> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.mode() & 0o022 != 0
        || (secret && m.mode() & 0o077 != 0)
        || m.len() > max as u64
    {
        return Err("unsafe input".into());
    }
    let mut b = Vec::new();
    f.take((max + 1) as u64).read_to_end(&mut b)?;
    if b.len() > max {
        return Err("oversize input".into());
    }
    Ok(b)
}
fn username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "root"
        && (s.as_bytes()[0].is_ascii_alphanumeric() || s.as_bytes()[0] == b'_')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.$-".contains(&c))
}
fn keyline(s: &str) -> Option<String> {
    if s.len() > 16384 || s.bytes().any(|c| c < 32 || c == 127) {
        return None;
    }
    let mut it = s.split_ascii_whitespace();
    let alg = it.next()?;
    let encoded = it.next()?;
    if ![
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ]
    .contains(&alg)
    {
        return None;
    }
    let raw = STANDARD.decode(encoded).ok()?;
    let n = u32::from_be_bytes(raw.get(..4)?.try_into().ok()?) as usize;
    if n > 128 || raw.get(4..4 + n)? != alg.as_bytes() || raw.len() <= 4 + n {
        return None;
    }
    let key = format!("{alg} {encoded}");
    ssh_key::PublicKey::from_openssh(&key).ok()?;
    Some(key)
}
fn validate(g: &Grants, resource: &Value, now: i64) -> Result<(), Any> {
    let until = DateTime::parse_from_rfc3339(&g.expires_at)?.timestamp();
    if g.resource_id != *resource
        || resource.is_null()
        || until <= now
        || until > now + MAX_TTL
        || g.users.len() > 20000
    {
        return Err("invalid lease".into());
    }
    if let Some(t) = &g.home_policy {
        expanded(t, "lab_policy_probe")?;
    }
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    for u in &g.users {
        if !username(&u.username) || !names.insert(&u.username) || u.ssh_public_keys.len() > 100 {
            return Err("invalid identity".into());
        }
        match (u.uid_number, u.gid_number) {
            (Some(a), Some(b))
                if a > 0 && a < u32::MAX && b > 0 && b < u32::MAX && ids.insert(a) => {}
            (None, None) => {}
            _ => return Err("invalid Unix identity".into()),
        }
    }
    Ok(())
}
async fn fetch(c: &Config) -> Result<Grants, Any> {
    let endpoints =
        endpoint_failover::urls(&c.endpoint, &c.fallback_endpoints, "/api/v1/host/grants")?;
    let tok = String::from_utf8(read(&c.token_file, 2048, true)?)?;
    if !(16..=512).contains(&tok.trim().len())
        || !tok
            .trim()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/=:-".contains(&c))
    {
        return Err("invalid token".into());
    }
    let mut builder = endpoint_failover::client();
    if let Some(p) = &c.ca_file {
        builder =
            builder.add_root_certificate(reqwest::Certificate::from_pem(&read(p, 65536, false)?)?)
    }
    let client = builder.build()?;
    let mut r = endpoint_failover::send(&endpoints, |u| {
        client.get(u.clone()).bearer_auth(tok.trim())
    })
    .await?;
    if r.status() != 200
        || r.headers()
            .get("content-type")
            .and_then(|x| x.to_str().ok())
            .and_then(|x| x.split(';').next())
            != Some("application/json")
        || r.content_length().unwrap_or(0) > MAX as u64
    {
        return Err("invalid response".into());
    }
    // reqwest yields decoded chunks: bound allocation independently of the
    // compressed Content-Length (or whether there was a length at all).
    let mut b = Vec::new();
    while let Some(c) = r.chunk().await? {
        if b.len() + c.len() > MAX {
            return Err("grants too large".into());
        }
        b.extend_from_slice(&c)
    }
    let g: Grants = serde_json::from_slice(&b)?;
    validate(&g, &c.resource_id, Utc::now().timestamp())?;
    Ok(g)
}
fn cache_write(p: &Path, c: &impl Serialize, mode: u32) -> Result<(), Any> {
    let mut rnd = [0u8; 12];
    OsRng.fill_bytes(&mut rnd);
    let dir = p.parent().ok_or("no directory")?;
    let tmp = dir.join(format!(".new-{}", hex::encode(rnd)));
    let res = (|| -> Result<(), Any> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&tmp)?;
        serde_json::to_writer(&mut f, &c)?;
        f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        f.flush()?;
        f.sync_all()?;
        fs::rename(&tmp, p)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
struct Nss {
    uid: u32,
    gid: u32,
    home: String,
}
fn parse_passwd(line: &str, name: &str) -> Result<Nss, Any> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    if line.contains('\n') {
        return Err("ambiguous identity".into());
    }
    let f: Vec<_> = line.split(':').collect();
    if f.len() != 7 || f[0] != name {
        return Err("name mismatch".into());
    }
    Ok(Nss {
        uid: f[2].parse()?,
        gid: f[3].parse()?,
        home: f[5].to_string(),
    })
}
async fn nss(name: &str) -> Result<Nss, Any> {
    if !username(name) {
        return Err("bad name".into());
    }
    let out = timeout(
        Duration::from_secs(3),
        Command::new("/usr/bin/getent")
            .kill_on_drop(true)
            .env_clear()
            .args(["passwd", name])
            .output(),
    )
    .await??;
    if !out.status.success() || out.stdout.len() > 8192 {
        return Err("no identity".into());
    }
    parse_passwd(std::str::from_utf8(&out.stdout)?, name)
}
fn publish_nss(conf: &Config, g: &Grants) -> Result<(), Any> {
    use nss_wire::*;
    let owner = conf.nss_cache_writer_uid.ok_or("no NSS writer")?;
    if !system_id(owner) || owner != unsafe { libc::geteuid() } {
        return Err("wrong NSS publishing service UID".into());
    }
    let path = Path::new(NSS_PATH);
    let dir = fs::symlink_metadata(path.parent().ok_or("wrong NSS directory")?)?;
    if !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o022 != 0 {
        return Err("NSS directory must be dedicated".into());
    }
    let mut members = vec![];
    for u in &g.users {
        let (Some(uid), Some(gid), Some(shell)) = (u.uid_number, u.gid_number, &u.shell) else {
            continue;
        };
        if !ident(&u.username)
            || !system_id(uid)
            || !system_id(gid)
            || !shell.starts_with('/')
            || shell.contains("..")
            || shell.len() > 128
            || !shell
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            || u.unix_groups.len() > 256
        {
            continue;
        }
        let Ok(home) = effective_home(g.home_policy.as_deref(), u, &conf.home_roots) else {
            continue;
        };
        let groups: Vec<_> = u
            .unix_groups
            .iter()
            .filter(|v| supp_gid(v.gid_number))
            .cloned()
            .map(|mut group| {
                if let Some(name) = conf.nss_group_aliases.get(&group.gid_number) {
                    group.name.clone_from(name);
                }
                group
            })
            .filter(|v| ident(&v.name))
            .collect();
        if groups.iter().filter(|g| g.gid_number == gid).count() != 1 {
            continue;
        }
        members.push(Member {
            name: u.username.clone(),
            uid,
            gid,
            home: home.into(),
            shell: shell.into(),
            groups,
        });
    }
    let n = Lease {
        expires_at: DateTime::parse_from_rfc3339(&g.expires_at)?.timestamp(),
        members,
    };
    if serde_json::to_vec(&n)?.len() > MAX {
        return Err("NSS lease too large".into());
    }
    cache_write(path, &n, 0o644)
}
fn select<'a>(
    cache: &'a Cache,
    resource: &Value,
    name: &str,
    id: (u32, u32),
    now: i64,
) -> Result<&'a User, Any> {
    validate(&cache.data, resource, now)?;
    if cache.fetched_at > now + 2 || cache.fetched_at < now - MAX_TTL || id.0 == 0 {
        return Err("bad cache".into());
    }
    cache
        .data
        .users
        .iter()
        .find(|u| u.username == name && u.uid_number == Some(id.0) && u.gid_number == Some(id.1))
        .ok_or_else(|| "denied".into())
}
fn cached() -> Result<Cache, Any> {
    Ok(serde_json::from_slice(&read(
        Path::new(CACHE),
        MAX,
        false,
    )?)?)
}
fn active(cache: &Cache, conf: &Config) -> Result<(), Any> {
    let now = Utc::now().timestamp();
    validate(&cache.data, &conf.resource_id, now)?;
    if cache.fetched_at > now + 2 || cache.fetched_at < now - MAX_TTL {
        return Err("stale host policy".into());
    }
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = run().await {
        if matches!(
            env::args().nth(1).as_deref(),
            Some("home-check" | "home-policy" | "watch-nscd")
        ) {
            eprintln!("{e}");
        }
        std::process::exit(1);
    }
}
async fn run() -> Result<(), Any> {
    if env::args().skip(1).eq(["watch-nscd"]) {
        return nscd::watch().await;
    }
    let conf: Config = serde_json::from_slice(&read(Path::new(CFG), 16384, false)?)?;
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["refresh"] => {
            let data = fetch(&conf).await?;
            if conf.pam_https_enabled && conf.nss_cache_writer_uid.is_some() {
                publish_nss(&conf, &data)?;
            }
            cache_write(
                Path::new(CACHE),
                &Cache {
                    fetched_at: Utc::now().timestamp(),
                    data,
                },
                0o640,
            )
        }
        ["home-policy", domain] => {
            let cache = cached()?;
            active(&cache, &conf)?;
            print!(
                "{}",
                sssd_snippet(cache.data.home_policy.as_deref(), domain, &conf.home_roots)?
            );
            Ok(())
        }
        ["pam-account"] | ["pam-session"] | ["keys", _] | ["home-check", _] => {
            let name = match args[0].as_str() {
                "keys" | "home-check" => args[1].clone(),
                action => {
                    if env::var("PAM_SERVICE").as_deref()
                        != Ok(conf.pam_service.as_deref().unwrap_or("sshd"))
                    {
                        return Err("wrong PAM service".into());
                    }
                    match (action, env::var("PAM_TYPE").as_deref()) {
                        ("pam-session", Ok("close_session")) => return Ok(()),
                        ("pam-session", Ok("open_session")) | ("pam-account", Ok("account")) => {}
                        _ => return Err("wrong PAM type".into()),
                    }
                    env::var("PAM_USER")?
                }
            };
            let who = nss(&name).await?;
            let cache = cached()?;
            let u = select(
                &cache,
                &conf.resource_id,
                &name,
                (who.uid, who.gid),
                Utc::now().timestamp(),
            )?;
            let expected = effective_home(cache.data.home_policy.as_deref(), u, &conf.home_roots)?;
            if who.home != expected {
                return Err(
                    "NSS home differs from configured host path; apply the verified SSSD policy"
                        .into(),
                );
            }
            let exists = check_home(expected, who.uid, who.gid)?;
            if args[0] == "home-check" {
                println!(
                    "home policy verified via NSS; {}",
                    if exists {
                        "existing directory preserved"
                    } else {
                        "first-login initialization pending"
                    }
                );
            }
            if args[0] == "keys" {
                for k in u.ssh_public_keys.iter().filter_map(|s| keyline(s)) {
                    println!("{k}")
                }
            }
            Ok(())
        }
        _ => Err("invalid action".into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn data() -> Cache {
        let now = Utc::now();
        Cache {
            fetched_at: now.timestamp(),
            data: Grants {
                resource_id: json!("h1"),
                expires_at: (now + chrono::Duration::seconds(55)).to_rfc3339(),
                home_policy: None,
                users: vec![User {
                    username: "alice".into(),
                    uid_number: Some(1501),
                    gid_number: Some(1500),
                    home_directory: Some("/home/alice".into()),
                    directory_home: Some("/home/alice".into()),
                    home_source: Some("directory".into()),
                    shell: Some("/bin/sh".into()),
                    unix_groups: vec![],
                    ssh_public_keys: vec![],
                }],
            },
        }
    }
    // Deliberately separate from offline-only unit runs. No host config or cache
    // gets installed; exercises the deployed roster client's fetch and lease validator.
    #[tokio::test]
    #[ignore = "requires loopback HTTPS, python3 and openssl"]
    async fn two_actual_tls_roster_replicas() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command as ChildCmd, Stdio};
        let mut fixture = ChildCmd::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/grants_replica.py"
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut commands = fixture.stdin.take().unwrap();
        let mut stream = BufReader::new(fixture.stdout.take().unwrap()).lines();
        let config: Config = serde_json::from_str(&stream.next().unwrap().unwrap()).unwrap();
        let mut configure = |command: &str| -> [u32; 2] {
            writeln!(commands, "{command}").unwrap();
            serde_json::from_str(&stream.next().unwrap().unwrap()).unwrap()
        };
        assert_eq!(configure("502 200 60"), [0, 0]);
        assert!(fetch(&config).await.is_ok());
        assert_eq!(configure("403 200 60"), [1, 1]);
        assert!(fetch(&config).await.is_err());
        assert_eq!(configure("502 200 -1"), [2, 1]); // denial was not retried
        assert!(fetch(&config).await.is_err());
        assert_eq!(configure("502 503 60"), [3, 2]); // stale lease was never usable
        assert!(fetch(&config).await.is_err());
        assert_eq!(configure("502 200 60 gzip"), [4, 3]);
        assert!(fetch(&config).await.is_ok());
        assert_eq!(configure("502 200 60 bomb"), [5, 4]);
        let err = fetch(&config)
            .await
            .err()
            .expect("oversized gzip must be rejected");
        assert_eq!(err.to_string(), "grants too large");
        assert_eq!(configure("502 200 60 bad"), [6, 5]);
        assert!(fetch(&config).await.is_err());
        assert_eq!(configure("200 200 60"), [7, 6]);
        drop(commands);
        assert!(fixture.wait().unwrap().success());
    }
    #[test]
    fn enforcement() {
        let mut c = data();
        let now = c.fetched_at;
        assert!(select(&c, &json!("h1"), "alice", (1501, 1500), now).is_ok());
        assert!(select(&c, &json!("h2"), "alice", (1501, 1500), now).is_err());
        assert!(select(&c, &json!("h1"), "alice", (1600, 1500), now).is_err());
        assert!(select(&c, &json!("h1"), "alice", (1501, 1500), now + 60).is_err());
        c.data.users.clear();
        assert!(select(&c, &json!("h1"), "alice", (1501, 1500), now).is_err());
    }
    #[test]
    fn sssd_and_wire_home_policy() {
        let mut c = data();
        let u = &mut c.data.users[0];
        let roots = vec!["/home".into(), "/srv/local-homes".into()];
        assert_eq!(effective_home(None, u, &roots).unwrap(), "/home/alice");
        let policy = Some("/srv/local-homes/{username}");
        for source in ["global", "server"] {
            u.home_source = Some(source.into());
            u.home_directory = Some("/srv/local-homes/alice".into());
            assert_eq!(
                effective_home(policy, u, &roots).unwrap(),
                "/srv/local-homes/alice"
            );
        }
        assert!(effective_home(policy, u, &["/home".into()]).is_err());
        u.home_directory = Some("/srv/local-homes/bob".into());
        assert!(effective_home(policy, u, &roots).is_err());
        assert_eq!(
            sssd_snippet(policy, "lab", &roots).unwrap().lines().last(),
            Some("override_homedir = /srv/local-homes/%u")
        );
        assert!(sssd_snippet(policy, "bad\n[sssd]", &roots).is_err());
        assert!(sssd_snippet(None, "lab", &roots).unwrap().starts_with("#"));
        for value in [
            "/{username}",
            "/home/../{username}",
            "/home//{username}",
            "/home/%U/{username}",
            "/root/homes/{username}",
            "/home/{username}/more",
        ] {
            assert!(expanded(value, "alice").is_err(), "{value}");
        }
        assert!(parse_passwd(
            "alice:x:1501:1500:Alice:/srv/local-homes/alice:/bin/sh",
            "alice"
        )
        .is_ok());
        assert!(parse_passwd(
            "alice:x:1501:1500:Alice:/home/alice:/bin/sh\nextra",
            "alice"
        )
        .is_err());
    }
    #[test]
    fn prereq_fs_walk_preserves_existing_safe_home() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = env::temp_dir().join(format!("lab-trusted-home-{}", rand::random::<u64>()));
        fs::create_dir(&temp).unwrap();
        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Temp(temp.clone());
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o755)).unwrap();
        let d = temp.join("homes");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        let meta = fs::metadata(&temp).unwrap();
        let check = |path: &[&str], id| {
            check_open_tree(File::open(&temp).unwrap(), path, meta.uid(), id, meta.gid())
        };
        assert!(!check(&["homes", "alice"], meta.uid()).unwrap());
        symlink(&d, temp.join("linked")).unwrap();
        assert!(check(&["linked", "alice"], meta.uid()).is_err());
        symlink(&temp, d.join("alice")).unwrap();
        assert!(check(&["homes", "alice"], meta.uid()).is_err());
        fs::remove_file(d.join("alice")).unwrap();
        let h = d.join("alice");
        fs::create_dir(&h).unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(0o700)).unwrap();
        let sentinel = h.join("contents");
        fs::write(&sentinel, b"untouched").unwrap();
        assert!(check(&["homes", "alice"], meta.uid()).unwrap());
        assert!(check(&["homes", "alice"], meta.uid() + 1).is_err());
        assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check(&["homes", "alice"], meta.uid()).is_err());
    }
    #[test]
    fn common_key() {
        let alg = b"ssh-ed25519";
        let mut b = vec![0, 0, 0, 11];
        b.extend(alg);
        b.extend([0, 0, 0, 32]);
        b.extend([1; 32]);
        let full = format!("ssh-ed25519 {}", STANDARD.encode(b));
        assert_eq!(keyline(&(full.clone() + " user")), Some(full.clone()));
        assert!(keyline(&("command=x ".to_owned() + &full)).is_none());
        assert!(keyline(&(full + "\nx")).is_none());
    }
}
