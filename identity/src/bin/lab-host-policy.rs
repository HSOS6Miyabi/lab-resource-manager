// Linux resource-level gate. Side effects are limited to replacing the scoped
// short-lived grant cache on "refresh". Auth errors never print grant content.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use reqwest::{Client, Url};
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
const CFG: &str = "/etc/lab-resource-manager/host.json";
const CACHE: &str = "/run/lab-resource-manager/grants.json";
const MAX: usize = 4 * 1024 * 1024;
const MAX_TTL: i64 = 300;
#[derive(Debug, Deserialize)]
struct Config {
    endpoint: String,
    resource_id: Value,
    token_file: PathBuf,
    ca_file: Option<PathBuf>,
    #[serde(default)]
    pam_service: Option<String>,
}
#[derive(Serialize, Deserialize, Clone)]
struct User {
    username: String,
    uid_number: Option<u32>,
    gid_number: Option<u32>,
    #[serde(default)]
    ssh_public_keys: Vec<String>,
}
#[derive(Serialize, Deserialize)]
struct Grants {
    resource_id: Value,
    expires_at: String,
    users: Vec<User>,
}
#[derive(Serialize, Deserialize)]
struct Cache {
    fetched_at: i64,
    data: Grants,
}
type Any = Box<dyn std::error::Error + Send + Sync>;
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
    let u = Url::parse(&c.endpoint)?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.host_str().is_none()
        || u.path() != "/api/v1/host/grants"
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("invalid URL".into());
    }
    let tok = String::from_utf8(read(&c.token_file, 2048, true)?)?;
    if !(16..=512).contains(&tok.trim().len())
        || !tok
            .trim()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~+/=:-".contains(&c))
    {
        return Err("invalid token".into());
    }
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .no_proxy();
    if let Some(p) = &c.ca_file {
        builder =
            builder.add_root_certificate(reqwest::Certificate::from_pem(&read(p, 65536, false)?)?)
    }
    let mut r = builder
        .build()?
        .get(u)
        .bearer_auth(tok.trim())
        .send()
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
fn cache_write(p: &Path, c: &Cache) -> Result<(), Any> {
    let mut rnd = [0u8; 12];
    OsRng.fill_bytes(&mut rnd);
    let dir = p.parent().ok_or("no directory")?;
    let tmp = dir.join(format!(".new-{}", hex::encode(rnd)));
    let res = (|| -> Result<(), Any> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o640)
            .open(&tmp)?;
        serde_json::to_writer(&mut f, &c)?;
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
async fn nss(name: &str) -> Result<(u32, u32), Any> {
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
    let raw = String::from_utf8(out.stdout)?;
    let line = raw.trim_end();
    if line.contains('\n') {
        return Err("ambiguous identity".into());
    }
    let f: Vec<_> = line.split(':').collect();
    if f.len() != 7 || f[0] != name {
        return Err("name mismatch".into());
    }
    Ok((f[2].parse()?, f[3].parse()?))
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
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if run().await.is_err() {
        std::process::exit(1);
    }
}
async fn run() -> Result<(), Any> {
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
            cache_write(
                Path::new(CACHE),
                &Cache {
                    fetched_at: Utc::now().timestamp(),
                    data,
                },
            )
        }
        ["pam-account"] | ["keys", _] => {
            let keys = args[0] == "keys";
            let name = if keys {
                args[1].clone()
            } else {
                if env::var("PAM_TYPE").as_deref() != Ok("account")
                    || env::var("PAM_SERVICE").as_deref()
                        != Ok(conf.pam_service.as_deref().unwrap_or("sshd"))
                {
                    return Err("wrong PAM service".into());
                }
                env::var("PAM_USER")?
            };
            let id = nss(&name).await?;
            let cache: Cache = serde_json::from_slice(&read(Path::new(CACHE), MAX, false)?)?;
            let u = select(&cache, &conf.resource_id, &name, id, Utc::now().timestamp())?;
            if keys {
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
                users: vec![User {
                    username: "alice".into(),
                    uid_number: Some(1501),
                    gid_number: Some(1500),
                    ssh_public_keys: vec![],
                }],
            },
        }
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
