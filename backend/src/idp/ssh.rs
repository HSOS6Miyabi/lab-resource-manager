use super::*;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use tokio::{
    sync::{Mutex, Notify},
    time::Instant,
};
struct Attempt {
    cookie: String,
    previous: Vec<u8>,
}
struct Request {
    ticket: String,
    until: Instant,
    user: V,
    done: bool,
    notify: Arc<Notify>,
    flows: HashMap<String, Attempt>,
}
#[derive(Default)]
struct Pending {
    used: HashMap<String, Instant>,
    requests: HashMap<String, Request>,
}
impl Pending {
    fn prune(&mut self) {
        let t = Instant::now();
        self.used.retain(|_, end| *end > t);
        self.requests.retain(|_, s| s.until > t);
    }
}
pub struct Terminal {
    hosts: HashMap<String, String>,
    pending: Mutex<Pending>,
}
impl Terminal {
    pub fn new(hosts: HashMap<String, String>) -> Self {
        Self {
            hosts,
            pending: Mutex::default(),
        }
    }
}
pub fn routes() -> Router<Idp> {
    Router::new()
        .route("/start", post(start))
        .route("/poll", post(poll))
        .route("/{key}", get(open))
        .layer(DefaultBodyLimit::max(3072))
}
fn verify(pem: &str, msg: &str, sig: &str) -> Result<(), Fail> {
    let bytes = STANDARD
        .decode(
            pem.lines()
                .filter(|s| !s.starts_with('-'))
                .collect::<String>(),
        )
        .map_err(|_| NO)?;
    let prefix = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    let point = bytes.strip_prefix(prefix.as_slice()).ok_or(NO)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(msg.as_bytes(), &STANDARD.decode(sig).map_err(|_| NO)?)
        .map_err(|_| NO)
}
async fn start(State(p): State<Idp>, Json(v): Json<V>) -> Res {
    let msg = strv(&v, "message");
    let [host, name, uid, gid, ip, time, nonce]: [&str; 7] = msg
        .split('|')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| NO)?;
    let hosts = &p.terminal.hosts;
    if !hosts.contains_key(host)
        || name == "root"
        || !(1..=64).contains(&name.len())
        || name.starts_with(['.', '-'])
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || uid.parse::<u32>().unwrap_or(0) < 1000
        || gid.parse::<u32>().unwrap_or(0) == 0
        || ip.parse::<std::net::IpAddr>().is_err()
        || now().abs_diff(time.parse().map_err(|_| NO)?) > 30
        || nonce.len() != 64
        || !nonce.bytes().all(|x| x.is_ascii_hexdigit())
    {
        return Err(NO);
    }
    verify(&hosts[host], msg, strv(&v, "signature"))?;
    let mut m = p.terminal.pending.lock().await;
    m.prune();
    if m.used.contains_key(nonce) {
        return Err(NO);
    }
    if m.used.len() >= 2048 || m.requests.len() >= 512 {
        return Err(Fail(429, "slow_down"));
    }
    let state = URL64.encode(rand::random::<[u8; 24]>());
    let ticket = rnd();
    m.used
        .insert(nonce.into(), Instant::now() + Duration::from_secs(65));
    m.requests.insert(
        state.clone(),
        Request {
            ticket: ticket.clone(),
            until: Instant::now() + Duration::from_secs(95),
            user: json!({"host":host,"username":name,"uid":uid,"gid":gid,"ip":ip}),
            done: false,
            notify: Arc::new(Notify::new()),
            flows: HashMap::new(),
        },
    );
    Ok(Json(json!({"state":state,"ticket":ticket})).into_response())
}
async fn poll(State(p): State<Idp>, Json(v): Json<V>) -> Res {
    let state = strv(&v, "state");
    let mut m = p.terminal.pending.lock().await;
    m.prune();
    let s = m
        .requests
        .get(state)
        .filter(|s| eq(&s.ticket, strv(&v, "ticket")))
        .ok_or(OLD)?;
    if !s.done && v["wait"] == true {
        let wake = s.notify.clone();
        let until = s.until.min(Instant::now() + Duration::from_secs(12));
        drop(m);
        let _ = tokio::time::timeout_at(until, wake.notified()).await;
        m = p.terminal.pending.lock().await;
        m.prune();
    }
    if !m.requests.get(state).ok_or(OLD)?.done {
        return Ok((StatusCode::ACCEPTED, Json(json!({"ok":false}))).into_response());
    }
    let mut out = m.requests.remove(state).ok_or(OLD)?.user;
    out.as_object_mut().unwrap().remove("ip");
    out["ok"] = json!(true);
    Ok(Json(out).into_response())
}
async fn open(
    State(p): State<Idp>,
    Path(state): Path<String>,
    h: HeaderMap,
    method: Method,
) -> Res {
    let mut m = p.terminal.pending.lock().await;
    m.prune();
    let s = m.requests.get_mut(&state).filter(|s| !s.done).ok_or(OLD)?;
    if method == Method::HEAD {
        return Ok(StatusCode::OK.into_response());
    }
    if s.flows.len() >= 16 {
        return Err(Fail(429, "slow_down"));
    }
    let label = format!(
        "{}@{} ({})",
        strv(&s.user, "username"),
        strv(&s.user, "host"),
        strv(&s.user, "ip")
    );
    let (id, cookie, response, _) = flow(&p, V::Null, Some(label))?;
    let previous = crate::core::digest(cookie_token(&h, "lab_session").unwrap_or(""));
    s.flows.insert(id, Attempt { cookie, previous });
    Ok(response)
}
pub async fn finish(
    p: &Idp,
    h: &HeaderMap,
    id: &str,
    cookie: &str,
    uid: i64,
) -> Result<Option<Response>, Fail> {
    let state = {
        let mut m = p.terminal.pending.lock().await;
        m.prune();
        let Some((state, s)) = m.requests.iter().find(|(_, s)| s.flows.contains_key(id)) else {
            return Ok(None);
        };
        let a = &s.flows[id];
        if s.done
            || !eq(cookie, &a.cookie)
            || a.previous == crate::core::digest(cookie_token(h, "lab_session").ok_or(NO)?)
        {
            return Err(NO);
        }
        state.clone()
    };
    let u = user_json(&p.app, uid).await.map_err(|_| NO)?;
    let mut m = p.terminal.pending.lock().await;
    m.prune();
    let s = m.requests.get_mut(&state).filter(|s| !s.done).ok_or(OLD)?;
    if u["state"] != "active"
        || u["username"] != s.user["username"]
        || u["uid_number"].to_string() != strv(&s.user, "uid")
        || u["gid_number"].to_string() != strv(&s.user, "gid")
    {
        return Err(NO);
    }
    s.done = true;
    s.notify.notify_one();
    Ok(Some(Html("<meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>SSH 登录成功</title><main style='max-width:32rem;margin:12vh auto;padding:2rem;font:18px system-ui;color:#12576a'><h1>SSH 登录成功</h1>请回到终端。如果仍显示登录提示，请按回车键。</main>").into_response()))
}
