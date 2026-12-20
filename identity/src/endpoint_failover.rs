//! Only root-configured HTTPS replicas of the same authorization authority.
//! A valid denial, TLS/identity error, redirect or malformed response is final.
use reqwest::{RequestBuilder, Response, Url};
use std::error::Error;
use std::io::ErrorKind;
use std::time::Duration;
use tokio::time::Instant;

const ATTEMPT: Duration = Duration::from_secs(2);
const TOTAL: Duration = Duration::from_secs(5);
// DNS, TCP and TLS all share the current attempt's deadline. Do not abort
// a healthy cold connection on a much shorter, independent setup timer.
pub(crate) const CONNECT: Duration = ATTEMPT;
const GRANTS: &str = "/api/v1/host/grants";

pub(crate) fn client() -> reqwest::ClientBuilder {
    use reqwest::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING};
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
    // HTTP/2 is negotiated by TLS ALPN. Keep HTTP/1.1 for older servers;
    // never negotiate h2c or replay authentication implicitly.
    reqwest::Client::builder()
        .default_headers(headers)
        .gzip(true)
        .brotli(true)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .dns_resolver(std::sync::Arc::new(Resolver))
        .connect_timeout(CONNECT)
        .retry(reqwest::retry::never())
}

pub(crate) fn urls(
    primary: &str,
    backups: &[String],
    path: &str,
) -> Result<Vec<Url>, &'static str> {
    if backups.len() > 2 {
        return Err("at most two backup endpoints are supported");
    }
    let mut urls = Vec::new();
    for raw in std::iter::once(primary).chain(backups.iter().map(String::as_str)) {
        let mut u = Url::parse(raw).map_err(|_| "invalid HTTPS endpoint")?;
        if u.scheme() != "https"
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err("expected trusted HTTPS grants endpoint");
        }
        let prefix = u.path().strip_suffix(GRANTS).ok_or("expected HTTPS grants path")?;
        if !prefix.is_empty() && prefix.split('/').skip(1).any(|part| {
            part.is_empty() || !part.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        }) {
            return Err("invalid site prefix");
        }
        u.set_path(&format!("{prefix}{path}"));
        if urls.contains(&u) {
            return Err("duplicate HTTPS endpoint");
        }
        urls.push(u);
    }
    Ok(urls)
}

// Resolving in a cancellable subprocess avoids waiting in PAM runtime shutdown
// for a libc getaddrinfo thread after the HTTPS deadline. A system NSS resolver,
// not a public DNS provider, remains authoritative for these configured hosts.
#[derive(Debug)]
struct DnsUnavailable;
impl std::fmt::Display for DnsUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("host resolution unavailable")
    }
}
impl Error for DnsUnavailable {}
pub(crate) struct Resolver;
impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            use std::net::{IpAddr, SocketAddr};
            use std::process::Stdio;
            use tokio::io::AsyncReadExt;
            let mut cmd = tokio::process::Command::new("/usr/bin/getent");
            cmd.args(["--", "ahosts", name.as_str()])
                .kill_on_drop(true)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut child = cmd.spawn()?;
            let mut data = Vec::new();
            child
                .stdout
                .take()
                .ok_or(DnsUnavailable)?
                .take(32769)
                .read_to_end(&mut data)
                .await?;
            if data.len() > 32768 || !child.wait().await?.success() {
                return Err(DnsUnavailable.into());
            }
            let mut addresses = Vec::new();
            for line in std::str::from_utf8(&data)?.lines() {
                let mut fields = line.split_ascii_whitespace();
                let ip = fields.next().and_then(|f| f.parse::<IpAddr>().ok());
                if let (Some(ip), Some("STREAM")) = (ip, fields.next()) {
                    let addr = SocketAddr::new(ip, 0);
                    if !addresses.contains(&addr) {
                        addresses.push(addr);
                    }
                }
            }
            if addresses.is_empty() {
                return Err(DnsUnavailable.into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
fn transient(e: &reqwest::Error) -> bool {
    if e.is_timeout() {
        return true;
    }
    // is_connect() also matches invalid certificates. Positively identify
    // transport errors; don't retry unknown TLS/protocol errors.
    let mut cause = e.source();
    while let Some(c) = cause {
        if c.is::<DnsUnavailable>() {
            return true;
        }
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::ConnectionReset
                    | ErrorKind::TimedOut
            ) {
                return true;
            }
        }
        cause = c.source();
    }
    false
}

/// Result codes only. No URL, response body or credential ever enters the trace.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Attempt {
    #[default]
    None,
    Gateway(u16),
    Timeout,
    Network,
    Final,
    Protocol,
}

#[allow(dead_code)] // bundled in binaries which don't present PAM diagnostics
pub(crate) async fn send(
    urls: &[Url],
    build: impl Fn(&Url) -> RequestBuilder,
) -> Result<Response, &'static str> {
    send_observed(urls, build, |_, _| {}).await
}
pub(crate) async fn send_observed(
    urls: &[Url],
    build: impl Fn(&Url) -> RequestBuilder,
    mut observe: impl FnMut(usize, Attempt),
) -> Result<Response, &'static str> {
    let deadline = Instant::now() + TOTAL;
    for (i, url) in urls.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        // RequestBuilder timeout includes body consumption after headers. Never
        // retry a received authoritative reply, even if its body stalls.
        match build(url).timeout(ATTEMPT.min(remaining)).send().await {
            Ok(r) if matches!(r.status().as_u16(), 502 | 503 | 504) => {
                observe(i, Attempt::Gateway(r.status().as_u16()))
            }
            Ok(r) => {
                observe(i, Attempt::Final);
                return Ok(r);
            }
            Err(e) if transient(&e) => observe(
                i,
                if e.is_timeout() {
                    Attempt::Timeout
                } else {
                    Attempt::Network
                },
            ),
            Err(_) => {
                observe(i, Attempt::Protocol);
                return Err("HTTPS authentication or protocol failure");
            }
        }
    }
    Err("no available HTTPS endpoint")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn genuine_dns_outage_is_transient_without_disabling_tls() {
        struct NoDns;
        impl reqwest::dns::Resolve for NoDns {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async { Err(DnsUnavailable.into()) })
            }
        }
        let err = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(NoDns))
            .build()
            .unwrap()
            .get("https://offline.invalid")
            .send()
            .await
            .unwrap_err();
        assert!(transient(&err));
    }
    #[test]
    fn validates_whole_config_before_any_io() {
        let p = "https://replica1.invalid/api/v1/host/grants";
        let b = "https://replica2.invalid/api/v1/host/grants";
        let parsed = urls(p, &[b.into()], "/api/v1/host/pam/account").unwrap();
        let mounted = urls("https://a.invalid/lab/api/v1/host/grants", &[b.into()], "/api/v1/host/pam/auth").unwrap();
        assert_eq!(mounted[0].path(), "/lab/api/v1/host/pam/auth");
        assert_eq!(mounted[1].path(), "/api/v1/host/pam/auth");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].path(), "/api/v1/host/pam/account");
        for bad in [
            "",
            p,
            "http://wrong.invalid/api/v1/host/grants",
            "https://token@example.invalid/api/v1/host/grants",
            "https://example.invalid/api/v1/host/grants?x=1",
            "https://example.invalid/api/v1/host/grants#host",
            "https://example.invalid/api/v1/elsewhere",
        ] {
            assert!(urls(p, &[bad.into()], GRANTS).is_err());
        }
        assert!(urls(p, &[b.into(), b.into(), b.into()], GRANTS).is_err());
    }
}
