use crate::core::*;
use axum::{
    extract::{ConnectInfo, State},
    http::HeaderMap,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Rule {
    enabled: bool,
    window_minutes: u64,
    failures: u32,
    ban_minutes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    starts: Option<u32>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy {
    web: Rule,
    ssh: Rule,
    allowlist: Vec<IpAddr>,
}
impl Default for Policy {
    fn default() -> Self {
        let web = Rule {
            enabled: true,
            window_minutes: 5,
            failures: 15,
            ban_minutes: 15,
            starts: None,
        };
        Self {
            ssh: Rule {
                failures: 8,
                starts: Some(30),
                ..web.clone()
            },
            web,
            allowlist: vec![],
        }
    }
}
impl Policy {
    fn validate(&mut self) -> Result<(), Error> {
        for r in [&self.web, &self.ssh] {
            if !(1..=60).contains(&r.window_minutes)
                || !(1..=1440).contains(&r.ban_minutes)
                || !(1..=1000).contains(&r.failures)
            {
                return Err(Error::bad(
                    "统计时间须为 1 至 60 分钟，次数须为 1 至 1000，封禁时间须为 1 至 1440 分钟",
                ));
            }
        }
        if self.web.starts.is_some() || !matches!(self.ssh.starts, Some(1..=1000)) {
            return Err(Error::bad("SSH 二维码请求次数须为 1 至 1000"));
        }
        if self.allowlist.len() > 128 {
            return Err(Error::bad("白名单最多可添加 128 个 IP 地址"));
        }
        for ip in &mut self.allowlist {
            *ip = ip.to_canonical();
        }
        self.allowlist.sort_unstable();
        self.allowlist.dedup();
        Ok(())
    }
}

struct Window {
    start: Instant,
    hits: u32,
}
struct Ban {
    id: String,
    until: Instant,
    pending: bool,
}
struct Host {
    name: String,
    revision: i64,
    seen: Instant,
    bans: HashMap<IpAddr, Ban>,
    total: usize,
}
pub struct Protection {
    policy: Policy,
    revision: i64,
    failures: HashMap<IpAddr, Window>,
    bans: HashMap<IpAddr, Ban>,
    hosts: HashMap<i64, Host>,
    prune_at: Instant,
}
impl Protection {
    fn new(policy: Policy, revision: i64) -> Self {
        Self {
            policy,
            revision,
            failures: HashMap::new(),
            bans: HashMap::new(),
            hosts: HashMap::new(),
            prune_at: Instant::now(),
        }
    }
    pub async fn load(pool: &sqlx::PgPool) -> Result<Self, Error> {
        sqlx::query(
            "INSERT INTO login_protection_policy(id,policy) VALUES(1,$1) ON CONFLICT DO NOTHING",
        )
        .bind(json!(Policy::default()))
        .execute(pool)
        .await?;
        let (rev, value): (i64, Value) =
            sqlx::query_as("SELECT revision,policy FROM login_protection_policy WHERE id=1")
                .fetch_one(pool)
                .await?;
        let mut policy: Policy = serde_json::from_value(value).map_err(|_| Error::internal())?;
        policy.validate()?;
        Ok(Self::new(policy, rev))
    }
    fn apply(&mut self, policy: Policy, revision: i64) {
        if revision <= self.revision {
            return;
        }
        if policy.web != self.policy.web {
            self.failures.clear();
        }
        self.failures.retain(|ip, _| !policy.allowlist.contains(ip));
        self.bans
            .retain(|ip, _| policy.web.enabled && !policy.allowlist.contains(ip));
        self.policy = policy;
        self.revision = revision;
    }
    pub fn login_blocked(&self, ip: IpAddr, now: Instant) -> bool {
        self.retry_after(ip, now).is_some()
    }
    pub fn retry_after(&self, ip: IpAddr, now: Instant) -> Option<u64> {
        let until = self.bans.get(&ip.to_canonical())?.until;
        (until > now).then(|| (until - now).as_secs_f64().ceil() as u64)
    }
    pub fn failed_login(&mut self, ip: IpAddr, now: Instant) {
        let ip = ip.to_canonical();
        let rule = &self.policy.web;
        if !rule.enabled || self.policy.allowlist.contains(&ip) || self.login_blocked(ip, now) {
            return;
        }
        let duration = Duration::from_secs(rule.window_minutes * 60);
        if now >= self.prune_at {
            self.failures
                .retain(|_, w| now.saturating_duration_since(w.start) < duration);
            self.bans.retain(|_, b| b.until > now);
            self.prune_at = now + Duration::from_secs(30);
        }
        if self.failures.len() + self.bans.len() >= 10000 && !self.failures.contains_key(&ip) {
            return;
        }
        let w = self.failures.entry(ip).or_insert(Window {
            start: now,
            hits: 0,
        });
        if now.saturating_duration_since(w.start) >= duration {
            *w = Window {
                start: now,
                hits: 0,
            };
        }
        w.hits += 1;
        if w.hits >= rule.failures {
            self.failures.remove(&ip);
            self.bans.insert(
                ip,
                Ban {
                    id: format!("{:016x}", rand::random::<u64>()),
                    until: now + Duration::from_secs(rule.ban_minutes * 60),
                    pending: false,
                },
            );
        }
    }
    fn view(&self, now: Instant) -> Value {
        let mut bans = Vec::new();
        let mut collect = |host: i64, list: &HashMap<IpAddr, Ban>| {
            for (ip, b) in list {
                if b.until > now {
                    bans.push(json!({"host":host,"ip":ip,"id":b.id,"pending":b.pending,"remaining":(b.until-now).as_secs().max(1)}));
                }
            }
        };
        collect(0, &self.bans);
        let mut hosts = vec![];
        for (id, h) in &self.hosts {
            collect(*id, &h.bans);
            hosts.push(json!({"id":id,"name":h.name,"revision":h.revision,"age":now.saturating_duration_since(h.seen).as_secs(),"total":h.total}));
        }
        json!({"revision":self.revision,"policy":self.policy,"hosts":hosts,"bans":bans})
    }
}

pub async fn get(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let state = s.protection.lock().map_err(|_| Error::internal())?;
    Ok(Json(state.view(Instant::now())))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    revision: i64,
    policy: Policy,
}
pub async fn put(State(s): State<App>, h: HeaderMap, Json(mut input): Json<Update>) -> R {
    let actor = administrator(&s, &h).await?;
    input.policy.validate()?;
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, ManagementScope::Global(actor)).await?;
    let rev:i64=sqlx::query_scalar("UPDATE login_protection_policy SET policy=$1,revision=revision+1 WHERE id=1 AND revision=$2 RETURNING revision")
        .bind(json!(input.policy)).bind(input.revision).fetch_optional(&mut *tx).await?
        .ok_or_else(||Error::conflict("登录防护策略已更新，请重新加载后再保存"))?;
    audit(&mut tx, Some(actor), "settings.login_protection", rev).await?;
    tx.commit().await?;
    let mut state = s.protection.lock().map_err(|_| Error::internal())?;
    state.apply(input.policy, rev);
    Ok(Json(state.view(Instant::now())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    host: i64,
    ip: IpAddr,
    id: String,
}
impl Protection {
    fn matching(&mut self, q: &Release) -> Result<&mut Ban, Error> {
        let bans = if q.host == 0 {
            &mut self.bans
        } else {
            &mut self.hosts.get_mut(&q.host).ok_or_else(Error::missing)?.bans
        };
        bans.get_mut(&q.ip)
            .filter(|b| b.id == q.id && b.until > Instant::now())
            .ok_or_else(|| Error::conflict("封禁记录已变化，请刷新列表"))
    }
}
pub async fn release(State(s): State<App>, h: HeaderMap, Json(q): Json<Release>) -> R {
    let actor = administrator(&s, &h).await?;
    s.protection
        .lock()
        .map_err(|_| Error::internal())?
        .matching(&q)?;
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, ManagementScope::Global(actor)).await?;
    audit(
        &mut tx,
        Some(actor),
        "settings.login_release",
        format!(
            "{} / {}",
            if q.host == 0 {
                "网页".to_string()
            } else {
                format!("SSH #{}", q.host)
            },
            q.ip
        ),
    )
    .await?;
    tx.commit().await?;
    let mut state = s.protection.lock().map_err(|_| Error::internal())?;
    state.matching(&q)?.pending = true;
    if q.host == 0 {
        state.bans.remove(&q.ip);
    }
    Ok(Json(state.view(Instant::now())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    revision: i64,
    total: usize,
    bans: Vec<(IpAddr, String, u64)>,
}
impl Protection {
    fn update_host(
        &mut self,
        rid: i64,
        name: String,
        q: Report,
        now: Instant,
    ) -> Result<Value, Error> {
        if q.bans.len() > 64 || q.total < q.bans.len() || q.total > 8192 || q.revision < 0 {
            return Err(Error::bad("主机状态无效"));
        }
        let mut bans = HashMap::new();
        let mut release = HashSet::new();
        for (ip, id, seconds) in q.bans {
            if id.len() != 16
                || !id.bytes().all(|b| b.is_ascii_hexdigit())
                || !(1..=86400).contains(&seconds)
            {
                return Err(Error::bad("主机封禁记录无效"));
            }
            let ip = ip.to_canonical();
            let pending = self
                .hosts
                .get(&rid)
                .and_then(|h| h.bans.get(&ip))
                .is_some_and(|b| b.pending && b.id == id && b.until > now);
            if pending {
                release.insert(id.clone());
            }
            bans.insert(
                ip,
                Ban {
                    id,
                    until: now + Duration::from_secs(seconds),
                    pending,
                },
            );
        }
        self.hosts.insert(
            rid,
            Host {
                name,
                revision: q.revision,
                seen: now,
                bans,
                total: q.total,
            },
        );
        Ok(
            json!({"revision":self.revision,"ssh":self.policy.ssh,"allowlist":self.policy.allowlist,"release":release}),
        )
    }
}
pub async fn sync(
    State(s): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(q): Json<Report>,
) -> R {
    throttle(&s, format!("guard-peer:{}", addr.ip()), 300, 60)?;
    let t = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(Error::unauth)?;
    let (rid,name):(i64,String)=sqlx::query_as("SELECT r.id,r.name FROM resources r JOIN host_keys k ON k.resource_id=r.id WHERE k.token_digest=$1 AND r.active AND r.kind='server'")
        .bind(digest(t)).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    throttle(&s, format!("guard-host:{rid}"), 12, 60)?;
    let mut state = s.protection.lock().map_err(|_| Error::internal())?;
    Ok(Json(state.update_host(rid, name, q, Instant::now())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failures_are_canonical_and_expire() {
        let mut g = Protection::new(Policy::default(), 1);
        let ip = "192.0.2.1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..14 {
            g.failed_login(ip, now);
        }
        assert!(!g.login_blocked(ip, now));
        let last = now + Duration::from_secs(240);
        g.failed_login(ip, last);
        assert!(g.login_blocked(
            "::ffff:192.0.2.1".parse().unwrap(),
            last + Duration::from_secs(899)
        ));
        assert_eq!(g.retry_after(ip, last + Duration::from_millis(899100)), Some(1));
        assert_eq!(g.retry_after(ip, last + Duration::from_secs(900)), None);
        assert!(!g.login_blocked("192.0.2.2".parse().unwrap(), last));
    }
    #[test]
    fn custom_window_exemption_and_disable() {
        let mut p = Policy::default();
        p.web.failures = 2;
        p.web.window_minutes = 1;
        p.web.ban_minutes = 2;
        let mut g = Protection::new(p.clone(), 1);
        let ip = "2001:db8::1".parse().unwrap();
        let now = Instant::now();
        g.failed_login(ip, now);
        let later = now + Duration::from_secs(60);
        g.failed_login(ip, later);
        assert!(!g.login_blocked(ip, later));
        g.failed_login(ip, later);
        assert!(g.login_blocked(ip, later));
        assert!(!g.login_blocked(ip, later + Duration::from_secs(120)));
        p.allowlist.push(ip);
        g.apply(p.clone(), 2);
        for _ in 0..3 {
            g.failed_login(ip, later);
        }
        assert!(!g.login_blocked(ip, later));
        p.allowlist.clear();
        p.web.enabled = false;
        g.apply(p, 3);
        for _ in 0..3 {
            g.failed_login(ip, later);
        }
        assert!(!g.login_blocked(ip, later));
    }
    #[test]
    fn release_matches_host_and_current_ban_only() {
        let mut g = Protection::new(Policy::default(), 1);
        let ip = "192.0.2.2".parse().unwrap();
        let id = "abcdef1234567890";
        let report = |id: &str| Report {
            revision: 1,
            total: 1,
            bans: vec![(ip, id.to_string(), 900)],
        };
        let now = Instant::now();
        g.update_host(3, "a".into(), report(id), now).unwrap();
        let r = Release {
            host: 3,
            ip,
            id: id.into(),
        };
        g.matching(&r).unwrap().pending = true;
        for (host, ban, expected) in [(4, id, 0), (3, id, 1), (3, "abcdef1234567891", 0)] {
            let reply = g.update_host(host, "a".into(), report(ban), now).unwrap();
            assert_eq!(reply["release"].as_array().unwrap().len(), expected);
        }
        assert!(g.matching(&r).is_err());
    }
    #[test]
    fn invalid_policy_rejected() {
        let mut p = Policy::default();
        p.ssh.starts = Some(0);
        assert!(p.validate().is_err());
        p.ssh.starts = Some(10);
        p.web.ban_minutes = 1441;
        assert!(p.validate().is_err());
    }
}
