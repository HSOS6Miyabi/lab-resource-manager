use crate::{sam::Native, state};
use lab_rdp_host::{safe_name, sync, verify_enrollment, Lease, Member, Owned, Proof, Sam, R};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::{env, time::Duration};
use zeroize::Zeroizing;
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    resource_id: i64,
    origin: String,
}
struct Api {
    rid: i64,
    u: Url,
    cli: Client,
    token: Zeroizing<String>,
}
impl Api {
    fn init() -> R<Self> {
        let c: Config = serde_json::from_slice(&state::read(&state::path("host.json"), 8192)?)
            .map_err(|_| "invalid host config")?;
        let u = Url::parse(&c.origin).map_err(|_| "invalid origin")?;
        if c.resource_id <= 0
            || u.scheme() != "https"
            || u.host().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || u.path() != "/"
        {
            return Err("bare HTTPS origin required".into());
        }
        let token = Zeroizing::new(
            String::from_utf8(state::read(&state::path("token"), 128)?)
                .map_err(|_| "invalid host credential")?,
        );
        if token.trim().len() != 64 || !token.trim().bytes().all(|v| v.is_ascii_hexdigit()) {
            return Err("invalid host credential".into());
        }
        let cli = Client::builder()
            .https_only(true)
            .use_native_tls()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|_| "cannot initialize TLS")?;
        Ok(Self {
            rid: c.resource_id,
            u,
            cli,
            token,
        })
    }
    async fn get(&self) -> R<Lease> {
        let req = self.cli.get(self.u.join("/api/v1/host/grants").unwrap());
        let b = self.body(req, 4 * 1024 * 1024).await?;
        Lease::parse(&b, self.rid, now())
    }
    async fn proof(&self, m: &Member, pw: &str) -> R<Proof> {
        #[derive(Serialize)]
        struct Payload<'a> {
            username: &'a str,
            uid_number: i64,
            gid_number: i64,
            password: &'a str,
        }
        let req = self
            .cli
            .post(self.u.join("/api/v1/host/pam/auth").unwrap())
            .json(&Payload {
                username: &m.username,
                uid_number: m.uid_number,
                gid_number: m.gid_number,
                password: pw,
            });
        serde_json::from_slice(&self.body(req, 8192).await?)
            .map_err(|_| "invalid host proof".into())
    }
    async fn body(&self, r: reqwest::RequestBuilder, max: usize) -> R<Vec<u8>> {
        let mut resp = r
            .bearer_auth(self.token.trim())
            .send()
            .await
            .map_err(|_| "host verifier unavailable")?;
        if resp.status() != StatusCode::OK {
            return Err("host verifier denied or unavailable".into());
        }
        let mut data = vec![];
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| "host verifier read failed")?
        {
            if chunk.len() > max.saturating_sub(data.len()) {
                return Err("oversize host response".into());
            }
            data.extend_from_slice(&chunk)
        }
        Ok(data)
    }
}
async fn reconcile(native: &Native) -> R<()> {
    let _lock = state::lock()?;
    let rows = state::ledger()?;
    let lease = match Api::init() {
        Ok(a) => a.get().await,
        Err(e) => Err(e),
    };
    let mut errs = 0;
    for o in &rows {
        if let Err(e) = sync(native, o, lease.as_ref().ok(), now()) {
            eprintln!("managed record {}: {e}", o.id);
            errs += 1
        }
    }
    lease?;
    if errs > 0 {
        return Err(format!("{errs} managed records could not reconcile"));
    }
    Ok(())
}
async fn enroll(native: &Native, cmd: &str, name: &str) -> R<()> {
    if !safe_name(name) {
        return Err("invalid Windows account name (no silent rename)".into());
    }
    let _lock = state::lock()?;
    let ledger = state::ledger()?;
    let api = Api::init()?;
    let lease = api.get().await?;
    let m = lease
        .users
        .values()
        .find(|v| v.username == name)
        .ok_or("no active entitlement for this host")?;
    let old = ledger.iter().find(|o| o.id == m.id || o.name == name);
    match cmd {
        "enroll" if old.is_some() || native.lookup(name)?.is_some() => {
            return Err("existing principal; enrollment refused".into())
        }
        "rebind"
            if !old.is_some_and(|o| o.name == name && o.id == m.id && o.resource_id == api.rid) =>
        {
            return Err("no matching managed principal for rebind".into())
        }
        _ => {}
    }
    let pw = state::password()?;
    let proof = api.proof(m, &pw).await?;
    let fresh = api.get().await?;
    verify_enrollment(&fresh, &proof, m, now())?;
    let o = if let Some(old) = old {
        sync(native, old, None, now())?;
        native.password(old, &pw)?;
        Owned {
            epoch: proof.credential_epoch,
            ..old.clone()
        }
    } else {
        let u = native.create(name, &pw)?;
        Owned {
            resource_id: api.rid,
            id: m.id,
            name: name.to_owned(),
            sid: u.sid,
            epoch: proof.credential_epoch,
        }
    };
    drop(pw);
    state::save(&o, old.is_some())?;
    let current = api.get().await?;
    if !current.permits(&o, now()) {
        return Err("entitlement changed; account remains disabled".into());
    }
    sync(native, &o, Some(&current), now())
}
pub async fn run() -> R<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    match a.as_slice(){[cmd] if cmd=="sync"||cmd=="watch"=>{let s=Native::new()?;loop{let r=reconcile(&s).await;if cmd=="sync"{return r}if let Err(e)=r{eprintln!("refresh: {e}")}tokio::time::sleep(Duration::from_secs(15)).await}},
 [cmd,name] if cmd=="enroll"||cmd=="rebind"=>enroll(&Native::new()?,cmd,name).await,
 _=>Err("usage: lab-rdp-host sync | watch | enroll USER | rebind USER (no passwords as arguments)".into())}
}
