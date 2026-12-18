//! Root-only PAM telemetry relay. Local socket and durable spool are private.
//! Never on the SSH authentication/session critical path.
use chrono::{DateTime, SecondsFormat, Utc};
use rand::{rngs::OsRng, RngCore};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs,
    io::Write,
    net::IpAddr,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::UnixDatagram, process::Command, sync::mpsc, time::timeout};
use zeroize::Zeroizing;

#[path = "../endpoint_failover.rs"]
mod endpoint_failover;

const RUNTIME: &str = "/run/lab-login-logs";
const STATE: &str = "/var/lib/lab-login-logs";
const CONFIG: &str = "/etc/lab-resource-manager/host.json";
const MAX_RECORDS: usize = 1024;
const RECORD_SIZE: usize = 1024;
const MAX_RETAIN_MS: i64 = 86_400_000;
type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Deserialize)]
struct Config {
    endpoint: String,
    #[serde(default)]
    fallback_endpoints: Vec<String>,
    token_file: PathBuf,
    pam_token_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    pam_service: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    username: String,
    service: String,
    occurred_unix_ms: u64,
    source_ip: Option<IpAddr>,
}

fn root_file(path: &Path, max: usize, secret: bool) -> Res<Vec<u8>> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & (if secret { 0o077 } else { 0o022 }) != 0
    {
        return Err("insecure configuration file".into());
    }
    let mut contents = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut contents)?;
    if contents.len() > max {
        return Err("configuration too large".into());
    }
    Ok(contents)
}

fn private_directory(path: &Path) -> Res<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err("insecure service directory".into());
    }
    Ok(())
}

fn valid_note(q: &Note, service: &str) -> bool {
    let bytes = q.username.as_bytes();
    let elapsed = Utc::now()
        .timestamp_millis()
        .saturating_sub(q.occurred_unix_ms.try_into().unwrap_or(i64::MAX));
    !bytes.is_empty()
        && bytes.len() <= 128
        && !q.username.eq_ignore_ascii_case("root")
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        && q.service == service
        && (-60_000..=MAX_RETAIN_MS).contains(&elapsed)
}

async fn host_ids(name: &str) -> Res<(u32, u32)> {
    let out = timeout(
        Duration::from_secs(3),
        Command::new("/usr/bin/getent")
            .env_clear()
            .args(["passwd", name])
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    let text = std::str::from_utf8(&out.stdout)?;
    let line = text.strip_suffix('\n').ok_or("missing identity")?;
    let fields: Vec<_> = line.split(':').collect();
    if !out.status.success()
        || line.len() > 8192
        || line.contains('\n')
        || fields.len() != 7
        || fields[0] != name
    {
        return Err("invalid identity".into());
    }
    let (uid, gid): (u32, u32) = (fields[2].parse()?, fields[3].parse()?);
    if !(1000..u32::MAX).contains(&uid) || !(1..u32::MAX).contains(&gid) {
        return Err("invalid identity".into());
    }
    Ok((uid, gid))
}

fn spool_dir(path: &Path) -> Res<Vec<PathBuf>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path)? {
        let e = entry?;
        let file_name = e.file_name();
        let Some(n) = file_name.to_str() else {
            continue;
        };
        if n.len() == 32
            && n.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && e.file_type()?.is_file()
        {
            names.push(e.path());
        }
    }
    Ok(names)
}

fn save(path: &Path, q: &Note) -> Res<()> {
    if spool_dir(path)?.len() >= MAX_RECORDS {
        return Err("spool capacity reached".into());
    }
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let name = hex::encode(nonce);
    let tmp = path.join(format!(".{name}.pending"));
    let res = (|| -> Res<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        serde_json::to_writer(&mut f, q)?;
        f.flush()?;
        f.sync_data()?;
        fs::hard_link(&tmp, path.join(name))?;
        fs::remove_file(&tmp)?;
        fs::File::open(path)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
fn target(c: &Config) -> Res<(Client, Vec<Url>)> {
    let urls = endpoint_failover::urls(
        &c.endpoint,
        &c.fallback_endpoints,
        "/api/v1/host/pam/login-events",
    )?;
    let mut b = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .dns_resolver(std::sync::Arc::new(endpoint_failover::Resolver))
        .connect_timeout(endpoint_failover::CONNECT)
        .timeout(Duration::from_secs(2));
    if let Some(ca) = &c.ca_file {
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&root_file(
            ca, 65536, false,
        )?)?);
    }
    Ok((b.build()?, urls))
}

async fn release(
    path: &Path,
    c: &Config,
    client: &Client,
    urls: &[Url],
    service: &str,
    cursor: &mut Option<PathBuf>,
) -> Res<()> {
    let mut files = spool_dir(path)?;
    files.sort_unstable();
    let pivot = cursor
        .as_ref()
        .map_or(0, |last| files.partition_point(|next| next <= last));
    let (earlier, later) = files.split_at(pivot);
    for f in later.iter().chain(earlier).take(16).cloned() {
        *cursor = Some(f.clone());
        let q: Note = match root_file(&f, RECORD_SIZE, true)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
        {
            Some(q) => q,
            None => {
                eprintln!("Discarded an invalid local resource-login record");
                fs::remove_file(f)?;
                continue;
            }
        };
        if !valid_note(&q, service) {
            fs::remove_file(f)?;
            continue;
        }
        let Ok((uid, gid)) = host_ids(&q.username).await else {
            // Directory/host lookup can recover, but a single unresolved
            // record must not block observations for other users.
            continue;
        };
        let occurred = DateTime::<Utc>::from_timestamp_millis(q.occurred_unix_ms.try_into()?)
            .ok_or("invalid timestamp")?
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let id = f
            .file_name()
            .and_then(|x| x.to_str())
            .ok_or("invalid local identity")?;
        let token = Zeroizing::new(String::from_utf8(root_file(
            c.pam_token_file.as_deref().unwrap_or(&c.token_file),
            2048,
            true,
        )?)?);
        let body = serde_json::json!({
            "event_id":id,"username":q.username,"uid_number":uid,"gid_number":gid,
            "occurred_at":occurred,"source_ip":q.source_ip,"service":q.service
        });
        let mut res = endpoint_failover::send(urls, |url| {
            client
                .post(url.clone())
                .bearer_auth(token.trim())
                .json(&body)
        })
        .await?;
        if res.status() == StatusCode::OK {
            let mut reply = Vec::new();
            while let Some(chunk) = res.chunk().await? {
                if reply.len() + chunk.len() > 1024 {
                    return Err("invalid collector response".into());
                }
                reply.extend_from_slice(&chunk);
            }
            let ack: serde_json::Value = serde_json::from_slice(&reply)?;
            if ack.get("ok").and_then(|v| v.as_bool()) != Some(true)
                || ack.get("duplicate").and_then(|v| v.as_bool()).is_none()
            {
                return Err("invalid collector receipt".into());
            }
            fs::remove_file(f)?;
        } else if matches!(
            res.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN
        ) {
            fs::remove_file(f)?;
            eprintln!("Discarded a rejected resource-login record");
        } else {
            return Err("resource-login service declined delivery; retaining queue".into());
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Res<()> {
    let runtime = Path::new(RUNTIME);
    let state = Path::new(STATE);
    private_directory(runtime)?;
    private_directory(state)?;
    // Reap only the relay's incomplete transactions left by a crash.
    for entry in fs::read_dir(state)? {
        let e = entry?;
        let name = e.file_name();
        if let Some(record) = name
            .to_str()
            .and_then(|n| n.strip_prefix('.'))
            .and_then(|n| n.strip_suffix(".pending"))
        {
            if record.len() == 32
                && record
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && e.file_type()?.is_file()
                && e.metadata()?.uid() == 0
            {
                fs::remove_file(e.path())?;
            }
        }
    }
    let c: Config = serde_json::from_slice(&root_file(Path::new(CONFIG), 16384, false)?)?;
    let service = c.pam_service.clone().unwrap_or_else(|| "sshd".into());
    let (client, urls) = target(&c)?;
    let socket_path = runtime.join("events.sock");
    if let Ok(m) = fs::symlink_metadata(&socket_path) {
        if !m.file_type().is_socket() || m.uid() != 0 {
            return Err("unsafe socket path".into());
        }
        fs::remove_file(&socket_path)?;
    }
    let socket = UnixDatagram::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
    let (send, mut receive) = mpsc::channel::<Note>(32);
    let intake = service.clone();
    tokio::spawn(async move {
        let mut body = [0u8; RECORD_SIZE + 1];
        loop {
            let Ok(n) = socket.recv(&mut body).await else {
                return;
            };
            if n > RECORD_SIZE {
                continue;
            }
            if let Ok(q) = serde_json::from_slice::<Note>(&body[..n]) {
                if valid_note(&q, &intake) && send.try_send(q).is_err() {
                    eprintln!("Resource-login queue saturated");
                }
            }
        }
    });
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Drain HTTP in a separate task: an unavailable central server cannot block
    // acceptance into the disk spool or a PAM session.
    tokio::spawn(async move {
        let mut cursor = None;
        loop {
            tick.tick().await;
            if release(state, &c, &client, &urls, &service, &mut cursor)
                .await
                .is_err()
            {
                eprintln!("Resource-login forwarding pending; queued records kept");
            }
        }
    });
    while let Some(q) = receive.recv().await {
        if save(state, &q).is_err() {
            eprintln!("Could not persist a resource-login record");
        }
    }
    Err("resource-login socket stopped".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stores_only_validated_event_with_private_permissions() {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!("lab-login-relay-test-{}", hex::encode(nonce)));
        fs::create_dir(&dir).unwrap();
        let q = Note {
            username: "sample_user".into(),
            service: "sshd".into(),
            occurred_unix_ms: Utc::now().timestamp_millis().try_into().unwrap(),
            source_ip: "192.0.2.10".parse().ok(),
        };
        assert!(valid_note(&q, "sshd"));
        assert!(!valid_note(&q, "local"));
        save(&dir, &q).unwrap();
        let files = spool_dir(&dir).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(fs::metadata(&files[0]).unwrap().mode() & 0o777, 0o600);
        let written = fs::read_to_string(&files[0]).unwrap();
        let read: Note = serde_json::from_str(&written).unwrap();
        assert_eq!(read.source_ip, q.source_ip);
        assert_eq!(read.username, q.username);
        assert!(!written.contains("password") && !written.contains("token"));
        fs::remove_file(&files[0]).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
