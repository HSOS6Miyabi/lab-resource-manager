#[cfg(feature = "services")]
pub use lab_services::{request_client, REQUEST_CLIENT};
#[cfg(not(feature = "services"))]
mod local {
    tokio::task_local! {
        pub static REQUEST_CLIENT: (Option<String>, Option<String>);
    }
    pub fn request_client() -> (Option<String>, Option<String>) {
        REQUEST_CLIENT.try_with(Clone::clone).unwrap_or_default()
    }
}
use axum::{
    extract::{ConnectInfo, Request},
    middleware::Next,
    response::Response,
};
#[cfg(not(feature = "services"))]
pub use local::{request_client, REQUEST_CLIENT};
use maxminddb::{geoip2::City, Reader};
use serde_json::Value;
use std::{
    net::{IpAddr, SocketAddr},
    sync::OnceLock,
};

pub async fn capture(mut req: Request, next: Next) -> Response {
    static TRUST: OnceLock<bool> = OnceLock::new();
    let mut ip = None;
    if let Some(ConnectInfo(mut addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied()
    {
        if *TRUST.get_or_init(|| std::env::var("LAB_TRUST_XFF").as_deref() == Ok("true")) {
            if let Some(client) = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok()?.trim().parse::<IpAddr>().ok())
            {
                addr.set_ip(client);
                req.extensions_mut().insert(ConnectInfo(addr));
            }
        }
        ip = Some(addr.ip().to_canonical().to_string());
    }
    let agent = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().chars().take(384).collect::<String>())
        .filter(|v| !v.is_empty());
    REQUEST_CLIENT.scope((ip, agent), next.run(req)).await
}
static GEO: OnceLock<Option<Reader<Vec<u8>>>> = OnceLock::new();
pub fn load_geo() {
    GEO.get_or_init(|| {
        let path = std::env::var("LAB_GEOIP_DB").ok()?;
        match Reader::open_readfile(path) {
            Ok(db) => {
                eprintln!("GeoIP loaded: {}", db.metadata.database_type);
                Some(db)
            }
            Err(err) => {
                eprintln!("GeoIP unavailable: {err}");
                None
            }
        }
    });
}
fn region(ip: IpAddr) -> String {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return "本机".into();
    }
    if match ip {
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_link_local()
                || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
        }
        IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
    } {
        return "内网".into();
    }
    let Some(city) = GEO
        .get()
        .and_then(Option::as_ref)
        .and_then(|db| db.lookup::<City>(ip).ok())
    else {
        return "未知地区".into();
    };
    let mut labels = Vec::new();
    for names in [
        city.country.and_then(|c| c.names),
        city.subdivisions.and_then(|mut s| s.pop()?.names),
        city.city.and_then(|c| c.names),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(&label) = names.get("zh-CN").or_else(|| names.get("en")) {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
    }
    if labels.is_empty() {
        "未知地区".into()
    } else {
        labels.join(" · ")
    }
}
pub fn enrich(data: &mut Value) {
    if let Some(items) = data["items"].as_array_mut() {
        for row in items {
            if let Some(ip) = row["source_ip"].as_str().and_then(|s| s.parse().ok()) {
                row["region"] = Value::String(region(ip));
            }
        }
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn non_public() {
        for (ip, label) in [
            ("::1", "本机"),
            ("::ffff:10.0.0.1", "内网"),
            ("fd00::1", "内网"),
            ("100.64.0.1", "内网"),
        ] {
            assert_eq!(super::region(ip.parse().unwrap()), label);
        }
    }
}
