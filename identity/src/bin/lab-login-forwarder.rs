//! Root-only PAM telemetry relay. Local socket and durable spool are private.
//! Never on the SSH authentication/session critical path.
use chrono::{DateTime, SecondsFormat, Utc};
use rand::{rngs::OsRng, RngCore};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs,
    future::Future,
    io::Write,
    net::IpAddr,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::UnixDatagram, process::Command,
    sync::{mpsc, Notify},
    time::{sleep, timeout},
};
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
        && (q.service == service || q.service == "login")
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

fn save(path: &Path, q: &Note, published: &mut bool) -> Res<()> {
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
        *published = true;
        fs::remove_file(&tmp)?;
        fs::File::open(path)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
// Only blocking workers acquire this gate. A reader cannot see a new hard
// link before the writer completes its directory sync. After an uncertain
// write, require one successful directory sync before releasing any file.
#[derive(Default)]
struct SpoolGate {
    needs_sync: bool,
}
type Disk = Arc<Mutex<SpoolGate>>;

async fn on_disk<T: Send + 'static>(
    work: impl FnOnce() -> Res<T> + Send + 'static,
) -> Res<T> {
    tokio::task::spawn_blocking(work).await?
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Commit {
    Durable,
    NeedDirectorySync,
}
fn save_locked(gate: &Disk, state: &Path, note: &Note) -> Res<Commit> {
    let mut guard = gate.lock().map_err(|_| "spool gate unavailable")?;
    let mut published = false;
    match save(state, note, &mut published) {
        Ok(()) => {
            guard.needs_sync = false;
            Ok(Commit::Durable)
        }
        Err(_) if published => {
            // File data was synced, but the final link is visible without a
            // confirmed directory sync. Recovery must prove that before it
            // becomes eligible for delivery.
            guard.needs_sync = true;
            Ok(Commit::NeedDirectorySync)
        }
        Err(err) => Err(err),
    }
}

async fn committed_files(path: &Path, gate: &Disk) -> Res<Vec<PathBuf>> {
    let path = path.to_path_buf();
    let gate = Arc::clone(gate);
    on_disk(move || {
        let mut guard = gate.lock().map_err(|_| "spool gate unavailable")?;
        if guard.needs_sync {
            fs::File::open(&path)?.sync_all()?;
            guard.needs_sync = false;
        }
        let mut files = spool_dir(&path)?;
        files.sort_unstable();
        Ok(files)
    }).await
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Queue {
    Empty,
    Progress,
    Pending,
}

// There is exactly one delivery task. Its only wake when successfully
// observed empty is a durable commit. Transport errors do not wake early on
// each enqueue; the signal stays latched across the one-shot retry deadline.
async fn run_spool<Drain, Attempt>(
    committed: &Notify, repair: &Notify, mut drain: Drain,
    first_retry: Duration, max_retry: Duration,
) where
    Drain: FnMut(Option<PathBuf>) -> Attempt,
    Attempt: Future<Output = (Option<PathBuf>, Res<Queue>)>,
{
    let mut delay = first_retry;
    let mut cursor = None;
    loop {
        let (current, result) = drain(cursor).await;
        cursor = current;
        match result {
            Ok(Queue::Empty) => {
                delay = first_retry;
                tokio::select! {
                    _ = committed.notified() => {}
                    _ = repair.notified() => {}
                }
            }
            Ok(Queue::Progress) => {
                delay = first_retry;
                tokio::task::yield_now().await;
            }
            Ok(Queue::Pending) => {
                tokio::select! {
                    _ = committed.notified() => {}
                    _ = repair.notified() => {}
                    _ = sleep(delay) => { delay = (delay * 2).min(max_retry); }
                }
            }
            Err(_) => {
                eprintln!("Resource-login forwarding pending; queued records kept");
                sleep(delay).await;
                delay = (delay * 2).min(max_retry);
            }
        }
    }
}

fn target(c: &Config) -> Res<(Client, Vec<Url>)> {
    let urls = endpoint_failover::urls(
        &c.endpoint,
        &c.fallback_endpoints,
        "/api/v1/host/pam/login-events",
    )?;
    let mut b = endpoint_failover::client();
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
    gate: &Disk,
) -> Res<Queue> {
    let files = committed_files(path, gate).await?;
    let mut removed = 0;
    let pivot = cursor
        .as_ref()
        .map_or(0, |last| files.partition_point(|next| next <= last));
    let (earlier, later) = files.split_at(pivot);
    for f in later.iter().chain(earlier).take(16).cloned() {
        *cursor = Some(f.clone());
        let local = f.clone();
        let q: Option<Note> = on_disk(move || {
            Ok(root_file(&local, RECORD_SIZE, true)
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok()))
        }).await?;
        let Some(q) = q else {
            eprintln!("Discarded an invalid local resource-login record");
            tokio::fs::remove_file(&f).await?;
            removed += 1;
            continue;
        };
        if !valid_note(&q, service) {
            tokio::fs::remove_file(&f).await?;
            removed += 1;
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
        let token_path = c.pam_token_file.as_deref().unwrap_or(&c.token_file).to_path_buf();
        let token = on_disk(move || {
            Ok(Zeroizing::new(String::from_utf8(root_file(&token_path, 2048, true)?)?))
        }).await?;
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
            tokio::fs::remove_file(&f).await?;
            removed += 1;
        } else if matches!(
            res.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN
        ) {
            tokio::fs::remove_file(&f).await?;
            removed += 1;
            eprintln!("Discarded a rejected resource-login record");
        } else {
            return Err("resource-login service declined delivery; retaining queue".into());
        }
    }
    Ok(if removed == files.len() {
        Queue::Empty
    } else if removed > 0 {
        Queue::Progress
    } else {
        Queue::Pending
    })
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
    fs::File::open(state)?.sync_all()?;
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
    let intake_task = tokio::spawn(async move {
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
    let gate: Disk = Arc::default();
    let committed = Arc::new(Notify::new());
    let repair = Arc::new(Notify::new());
    let relay_gate = Arc::clone(&gate);
    let relay_signal = Arc::clone(&committed);
    let relay_repair = Arc::clone(&repair);
    let relay = tokio::spawn(async move {
        let c = Arc::new(c);
        let urls = Arc::new(urls);
        let service = Arc::new(service);
        run_spool(&relay_signal, &relay_repair, |mut cursor| {
            let (c, urls, service, gate, client) =
                (Arc::clone(&c), Arc::clone(&urls), Arc::clone(&service),
                 Arc::clone(&relay_gate), client.clone());
            async move {
                let result = release(state, &c, &client, &urls, &service, &mut cursor, &gate).await;
                (cursor, result)
            }
        }, Duration::from_secs(5), Duration::from_secs(30)).await;
    });
    while let Some(q) = receive.recv().await {
        let disk = Arc::clone(&gate);
        match on_disk(move || save_locked(&disk, state, &q)).await {
            Ok(Commit::Durable) => committed.notify_one(),
            Ok(Commit::NeedDirectorySync) => {
                eprintln!("Resource-login spool directory sync deferred");
                repair.notify_one();
            }
            Err(_) => eprintln!("Could not persist a resource-login record"),
        }
    }
    intake_task.abort();
    relay.abort();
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
        let mut published = false;
        save(&dir, &q, &mut published).unwrap();
        assert!(published);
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

    fn fake_note() -> Note {
        Note {
            username: "sample_user".into(), service: "sshd".into(),
            occurred_unix_ms: Utc::now().timestamp_millis().try_into().unwrap(),
            source_ip: "192.0.2.10".parse().ok(),
        }
    }

    fn scratch() -> PathBuf {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!("lab-forwarder-wake-{}", hex::encode(nonce)));
        fs::create_dir(&path).unwrap();
        path
    }

    #[tokio::test(flavor = "current_thread")]
    async fn empty_queue_waits_and_real_durable_save_wakes_one_scan() {
        let state = scratch();
        let (committed, repair) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let gate: Disk = Arc::default();
        let (publish, mut observed) = mpsc::unbounded_channel();
        let state_work = state.clone();
        let signals = (Arc::clone(&committed), Arc::clone(&repair));
        let gate_work = Arc::clone(&gate);
        let task = tokio::spawn(async move {
            run_spool(&signals.0, &signals.1, |cursor| {
                let (path, gate, sent) = (state_work.clone(), Arc::clone(&gate_work), publish.clone());
                async move {
                    let result: Res<Queue> = async {
                        let files = committed_files(&path, &gate).await?;
                        sent.send(files.len())?;
                        Ok(Queue::Empty)
                    }.await;
                    (cursor, result)
                }
            }, Duration::from_millis(25), Duration::from_millis(50)).await;
        });
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(0));
        assert!(timeout(Duration::from_millis(90), observed.recv()).await.is_err());
        let writer_state = state.clone();
        assert_eq!(on_disk(move || save_locked(&gate, &writer_state, &fake_note())).await.unwrap(), Commit::Durable);
        committed.notify_one();
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(1));
        assert!(timeout(Duration::from_millis(90), observed.recv()).await.is_err());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        for path in spool_dir(&state).unwrap() { fs::remove_file(path).unwrap(); }
        fs::remove_dir(&state).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn filesystem_failure_has_deadline_even_when_many_notices_arrive() {
        let parent = scratch();
        let state = parent.join("recover");
        let (committed, repair) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let signals = (Arc::clone(&committed), Arc::clone(&repair));
        let gate: Disk = Arc::default();
        let worker_path = state.clone();
        let (send, mut calls) = mpsc::unbounded_channel::<bool>();
        let task = tokio::spawn(async move {
            run_spool(&signals.0, &signals.1, |cursor| {
                let (path, gate, send) = (worker_path.clone(), Arc::clone(&gate), send.clone());
                async move {
                    let data = committed_files(&path, &gate).await;
                    let _ = send.send(data.is_ok());
                    (cursor, data.map(|_| Queue::Empty))
                }
            }, Duration::from_millis(300), Duration::from_millis(600)).await;
        });
        assert_eq!(timeout(Duration::from_secs(2), calls.recv()).await.unwrap(), Some(false));
        fs::create_dir(&state).unwrap();
        for _ in 0..100 { committed.notify_one(); }
        assert!(timeout(Duration::from_millis(75), calls.recv()).await.is_err());
        assert_eq!(timeout(Duration::from_secs(2), calls.recv()).await.unwrap(), Some(true));
        // Notifications coalesce and are not lost while the retry was active.
        assert_eq!(timeout(Duration::from_secs(2), calls.recv()).await.unwrap(), Some(true));
        assert!(timeout(Duration::from_millis(90), calls.recv()).await.is_err());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        fs::remove_dir(&state).unwrap();
        fs::remove_dir(&parent).unwrap();
    }

}
