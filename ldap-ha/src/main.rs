mod host;
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{ExitCode, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Semaphore, watch},
    time::{Instant, sleep, sleep_until, timeout},
};
use url::Url;
type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn var(k: &str, default: &str) -> String {
    env::var(k).unwrap_or_else(|_| default.into())
}
fn err(m: &str) -> io::Error {
    io::Error::other(m)
}
fn safe_base(s: &str) -> bool {
    s.len() < 255
        && !s.is_empty()
        && s.split(',').all(|x| {
            x.strip_prefix("dc=").is_some_and(|d| {
                !d.is_empty()
                    && d.len() <= 63
                    && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        })
}
fn addr(uri: &str) -> R<(String, u16)> {
    let u = Url::parse(uri)?;
    if u.scheme() != "ldaps"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !(u.path().is_empty() || u.path() == "/")
        || uri
            .bytes()
            .any(|c| c.is_ascii_whitespace() || c == b'"' || c == b'\\')
    {
        return Err(err("require explicit ldaps://host[:port]").into());
    }
    Ok((
        u.host_str()
            .ok_or(err("missing host"))?
            .trim_matches(['[', ']'])
            .into(),
        u.port().unwrap_or(636),
    ))
}
type Csns = BTreeMap<String, String>;
fn csns(raw: &[u8]) -> Option<Csns> {
    let mut result = Csns::new();
    for token in std::str::from_utf8(raw)
        .ok()?
        .lines()
        .filter_map(|l| l.strip_prefix("contextCSN: "))
    {
        let parts: Vec<&str> = token.split('#').collect();
        if parts.len() != 4 || parts[0].len() != 22 || !parts[0].is_ascii() {
            return None;
        }
        let d = parts[0].as_bytes();
        if !d[..14].iter().all(u8::is_ascii_digit)
            || d[14] != b'.'
            || !d[15..21].iter().all(u8::is_ascii_digit)
            || d[21] != b'Z'
        {
            return None;
        }
        for (v, n) in [(&parts[1], 6), (&parts[2], 3), (&parts[3], 6)] {
            if v.len() != n || !v.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
        }
        if result
            .insert(parts[2].to_lowercase(), token.to_lowercase())
            .is_some()
        {
            return None;
        }
    }
    (!result.is_empty()).then_some(result)
}
#[derive(Clone, Debug, PartialEq)]
enum State {
    Ok(Csns),
    Unreachable,
    Invalid,
}
#[derive(Clone, Debug)]
struct Lease {
    until: Option<Instant>,
    last: Option<Csns>,
    reason: &'static str,
}
impl Lease {
    fn new() -> Self {
        Self {
            until: None,
            last: None,
            reason: "not_verified",
        }
    }
    fn ready(&self, now: Instant) -> bool {
        self.until.is_some_and(|d| now < d)
    }
    fn update(&mut self, start: Instant, now: Instant, grace: Duration, p: State, r: State) {
        match (p, r) {
            (State::Ok(a), State::Ok(b)) if a == b => {
                self.until = Some(start + grace);
                self.last = Some(b);
                self.reason = "in_sync";
            }
            (State::Unreachable, State::Ok(b))
                if self.ready(now) && self.last.as_ref() == Some(&b) =>
            {
                self.reason = "bounded_outage"
            }
            (State::Ok(_), State::Ok(_)) => {
                *self = Self::new();
                self.reason = "watermark_mismatch";
            }
            _ => {
                *self = Self::new();
                self.reason = "unverified_or_stale";
            }
        }
    }
}
struct Config {
    primary: String,
    replica: String,
    dest: (String, u16),
    base: String,
    ca: String,
    cli: String,
    grace: Duration,
    poll: Duration,
}
async fn probe(uri: &str, c: &Config) -> State {
    let mut cmd = Command::new(&c.cli);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", "/nonexistent")
        .env("LDAPCONF", "/dev/null")
        .env("LDAPRC", "/dev/null")
        .env("LDAPTLS_REQCERT", "demand")
        .env("LDAPTLS_REQSAN", "demand")
        .env("LDAPTLS_CACERT", &c.ca);
    if let Ok(ld) = env::var("LD_LIBRARY_PATH") {
        cmd.env("LD_LIBRARY_PATH", ld);
    }
    cmd.args([
        "-LLL",
        "-o",
        "ldif-wrap=no",
        "-o",
        "nettimeout=2",
        "-l",
        "2",
        "-x",
        "-H",
        uri,
        "-s",
        "base",
        "-b",
        &c.base,
        "(objectClass=*)",
        "contextCSN",
    ])
    .stdin(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true);
    let Ok(Ok(output)) = timeout(Duration::from_secs(3), cmd.output()).await else {
        return State::Invalid;
    };
    if output.status.success() {
        return csns(&output.stdout).map_or(State::Invalid, State::Ok);
    }
    // Treat an LDAP refusal, bad CA or SSL name mismatch as invalid, not as evidence of an outage.
    if output.status.code() == Some(255) {
        if let Ok(address) = addr(uri) {
            if !matches!(
                timeout(Duration::from_secs(2), TcpStream::connect(address)).await,
                Ok(Ok(_))
            ) {
                return State::Unreachable;
            }
        }
    }
    State::Invalid
}
async fn poll(c: Arc<Config>, tx: watch::Sender<Lease>) -> R<()> {
    let mut lease = Lease::new();
    loop {
        let started = Instant::now();
        let (p, r) = tokio::join!(probe(&c.primary, &c), probe(&c.replica, &c));
        let old = lease.reason;

        lease.update(started, Instant::now(), c.grace, p, r);
        if old != lease.reason {
            eprintln!("replica gate: {}", lease.reason)
        }
        tx.send_replace(lease.clone());
        sleep(c.poll).await;
    }
}
async fn relay(mut incoming: TcpStream, dest: (String, u16), mut rx: watch::Receiver<Lease>) {
    if !rx.borrow().ready(Instant::now()) {
        return;
    }
    let Ok(Ok(mut upstream)) = timeout(Duration::from_secs(2), TcpStream::connect(dest)).await
    else {
        return;
    };
    let copy = copy_bidirectional(&mut incoming, &mut upstream);
    tokio::pin!(copy);
    loop {
        let Some(deadline) = rx.borrow_and_update().until else {
            return;
        };
        if Instant::now() >= deadline {
            return;
        }
        tokio::select! {biased; _=sleep_until(deadline)=>return, changed=rx.changed()=>{if changed.is_err(){return}}, _=&mut copy=>return}
    }
}
fn config() -> R<Config> {
    let primary = env::var("PRIMARY_URI")?;
    let replica = env::var("REPLICA_PROBE_URI")?;
    let dest = addr(&replica)?;
    if addr(&primary)? == dest {
        return Err(err("two distinct endpoints required").into());
    }
    let base = env::var("BASE_DN")?;
    if !safe_base(&base) {
        return Err(err("invalid domain suffix").into());
    }
    let g = var("GRACE_SECONDS", "30").parse::<u64>()?;
    let p = var("POLL_MS", "1000").parse::<u64>()?;
    if !(2..=120).contains(&g) || !(100..=5000).contains(&p) || p >= g * 1000 {
        return Err(err("invalid grace/poll").into());
    }
    Ok(Config {
        primary,
        replica,
        base,
        dest,
        ca: env::var("TLS_CA")?,
        cli: var("LDAPSEARCH", "/usr/bin/ldapsearch"),
        grace: Duration::from_secs(g),
        poll: Duration::from_millis(p),
    })
}
async fn gate() -> R<()> {
    let c = Arc::new(config()?);
    let entry = TcpListener::bind(var("GATE_ADDR", "0.0.0.0:1636")).await?;
    let health =
        TcpListener::bind(("127.0.0.1", var("HEALTH_PORT", "1638").parse::<u16>()?)).await?;
    let (t, r) = watch::channel(Lease::new());
    let mut task = tokio::spawn(poll(c.clone(), t));
    let cap = Arc::new(Semaphore::new(512));
    loop {
        tokio::select! { result=&mut task=>{result??;return Err(err("probe stopped").into())},
        accepted=entry.accept()=>{let(s,_)=accepted?;if r.borrow().ready(Instant::now()){if let Ok(permit)=cap.clone().try_acquire_owned(){let d=c.dest.clone();let q=r.clone();tokio::spawn(async move{let _hold=permit;relay(s,d,q).await;});}}},
        accepted=health.accept()=>{
            let (mut s, _) = accepted?;
            let status = {
                let lease = r.borrow();
                format!(
                    "{} {}\n",
                    if lease.ready(Instant::now()) { "ready" } else { "closed" },
                    lease.reason
                )
            };
            // Do not block the gate indefinitely on a caller that cannot read.
            let _ = timeout(Duration::from_millis(250), s.write_all(status.as_bytes())).await;
        }
        }
    }
}
async fn health() -> R<()> {
    let s = timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", var("HEALTH_PORT", "1638").parse::<u16>()?)),
    )
    .await??;
    let mut buf = Vec::new();
    timeout(Duration::from_secs(2), s.take(100).read_to_end(&mut buf)).await??;
    println!("{}", String::from_utf8_lossy(&buf).trim_end());
    if !buf
        .strip_suffix(b"\n")
        .and_then(|line| line.strip_prefix(b"ready "))
        .is_some_and(|reason| !reason.is_empty() && !reason.contains(&b'\n'))
    {
        return Err(err("replica unavailable").into());
    }
    Ok(())
}
fn readsecret(path: &str) -> R<String> {
    let s = fs::read_to_string(path)?;
    let s = s.trim_end_matches(['\n', '\r']);
    if !(32..=256).contains(&s.len())
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(err("replication secret: use 32-256 base64url/hex characters").into());
    }
    Ok(s.into())
}
fn pathenv(k: &str, def: &str) -> R<String> {
    let p = var(k, def);
    if !Path::new(&p).is_absolute()
        || !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
    {
        return Err(err("unsafe path in configuration").into());
    }
    Ok(p)
}
fn render(role: &str, path: &Path) -> R<()> {
    let base = env::var("BASE_DN")?;
    if !safe_base(&base) {
        return Err(err("BASE_DN must be a dc= DNS suffix").into());
    }
    let mut conf = include_str!("../templates/common.conf").replace("@BASE@", &base);
    for (key, k, d) in [
        ("@CERT@", "TLS_CERT", "/run/secrets/replica_cert"),
        ("@KEY@", "TLS_KEY", "/run/secrets/replica_key"),
        ("@CA@", "TLS_CA", "/run/secrets/ldap_ca"),
        ("@SCHEMAS@", "SCHEMA_PATH", "/etc/ldap/schema"),
        ("@MODS@", "MODULE_PATH", "/usr/lib/ldap"),
        ("@DATA@", "MDB_DIR", "/var/lib/ldap-ha"),
        ("@RUN@", "RUN_DIR", "/run/ldap-ha"),
    ] {
        conf = conf.replace(key, &pathenv(k, d)?);
    }
    let acl = include_str!("../templates/acl.conf").replace("@BASE@", &base);
    let extra = match role {
        "consumer" => {
            let uri = env::var("PRIMARY_URI")?;
            addr(&uri)?;
            let s = readsecret(&var("REPL_SECRET_FILE", "/run/secrets/repl_password"))?;
            include_str!("../templates/consumer.conf")
                .replace("@PRIMARY@", &uri)
                .replace("@REPL_SECRET@", &s)
                .replace("@CA@", &pathenv("TLS_CA", "/run/secrets/ldap_ca")?)
        }
        "provider" => {
            let hash = fs::read_to_string(env::var("PROVIDER_ROOT_HASH_FILE")?)?;
            let h = hash.trim();
            if !h.starts_with('{')
                || h.len() > 512
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"{}-_=+/$.".contains(&b))
            {
                return Err(err("invalid provider root verifier").into());
            }
            include_str!("../templates/provider.conf").replace("@ROOT_HASH@", h)
        }
        _ => return Err(err("choose consumer/provider").into()),
    };
    conf = conf
        .replace("@ROLE@", &extra)
        .replace("@ACL@", &acl)
        .replace("@BASE@", &base);
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(conf.as_bytes())?;
    Ok(())
}
async fn serve() -> R<()> {
    let cfg = Path::new("/run/ldap-ha/slapd.conf");
    render("consumer", cfg)?;
    let mut slapd = Command::new("/usr/sbin/slapd")
        .args([
            "-f",
            cfg.to_str().unwrap(),
            "-h",
            "ldaps://127.0.0.1:1637/",
            "-d",
            "0",
        ])
        .kill_on_drop(true)
        .spawn()?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let outcome = tokio::select! {r=slapd.wait()=>Err(err(&format!("slapd exited: {}",r?)).into()),r=gate()=>r,_=term.recv()=>Ok(()),_=tokio::signal::ctrl_c()=>Ok(())};
    if let Some(pid) = slapd.id() {
        // Signal only our unreaped, non-daemonized child; graceful MDB checkpoint
        // before fallback kill on a hung shutdown.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if timeout(Duration::from_secs(5), slapd.wait()).await.is_err() {
            let _ = slapd.kill().await;
        }
    }
    outcome
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let a: Vec<String> = env::args().collect();
    let result = match a.get(1).map(String::as_str) {
        Some("serve") => serve().await,
        Some("gate") => gate().await,
        Some("host-account") => host::run(&a[2..]).await,
        Some("health") => health().await,
        Some("render") if a.len() == 4 => render(&a[2], Path::new(&a[3])),
        _ => Err(err(
            "usage: lab-ldap-ha serve | gate | health | render provider|consumer NEW_FILE | host-account PRIMARY BACKUP BASE CA LOOKUP_SECRET SERVER_TAG LDAPSEARCH",
        )
        .into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lab-ldap-ha: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stamp(v: &str) -> Csns {
        csns(format!("contextCSN: 20261218111111.123456Z#{v}#001#000000\n").as_bytes()).unwrap()
    }
    #[test]
    fn rejects_invalid_csn() {
        assert!(csns(b"dn: dc=lab\n").is_none());
        assert!(csns(b"contextCSN: 0#0#0#0\n").is_none());
        assert!(csns(b"contextCSN: 20261218111111.123456Z#000000#001#000001\ncontextCSN: 20261218111111.123456Z#000000#001#000002\n").is_none());
    }
    #[test]
    fn primary_only_reissues_verified_lease() {
        let n = Instant::now();
        let g = Duration::from_secs(3);
        let a = stamp("000001");
        let b = stamp("000002");
        let mut l = Lease::new();
        assert!(!l.ready(n));
        l.update(n, n, g, State::Ok(a.clone()), State::Ok(a.clone()));
        assert!(l.ready(n));
        l.update(
            n + g / 2,
            n + g / 2,
            g,
            State::Unreachable,
            State::Ok(a.clone()),
        );
        assert_eq!(l.until, Some(n + g));
        assert!(!l.ready(n + g));
        l.update(n, n, g, State::Ok(a.clone()), State::Ok(b.clone()));
        assert!(!l.ready(n));
        l.update(n, n, g, State::Unreachable, State::Ok(a.clone()));
        assert!(!l.ready(n));
        l.update(n, n, g, State::Ok(a.clone()), State::Ok(a.clone()));
        l.update(n, n, g, State::Invalid, State::Ok(a));
        assert!(!l.ready(n));
    }
    #[test]
    fn validated_configuration() {
        assert!(safe_base("dc=lab,dc=example"));
        assert!(!safe_base("dc=lab\nreadonly off"));
        for bad in [
            "ldap://a",
            "ldaps://user:password@a",
            "ldaps://a?x",
            "ldaps://a/#x",
        ] {
            assert!(addr(bad).is_err());
        }
    }
}
