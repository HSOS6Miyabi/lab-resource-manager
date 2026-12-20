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
    use axum::{
        extract::{ConnectInfo, State},
        routing::get,
        Json, Router,
    };
    use serde_json::{json, Value};
    use std::{net::SocketAddr, process::Command, sync::Arc, time::Duration};
    use tokio::sync::Barrier;

    async fn observed_client(
        ConnectInfo(peer): ConnectInfo<SocketAddr>,
        State(barrier): State<Arc<Barrier>>,
    ) -> Json<Value> {
        let before = super::request_client();
        barrier.wait().await;
        tokio::task::yield_now().await;
        Json(json!({
            "peer": peer.ip().to_string(),
            "before": before,
            "after": super::request_client(),
        }))
    }

    #[test]
    fn trusted_forwarded_clients_are_request_scoped() {
        // Isolate the process-wide trust setting from other tests.
        if std::env::var_os("LAB_CLIENT_CAPTURE_TEST_CHILD").is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .env("LAB_CLIENT_CAPTURE_TEST_CHILD", "1")
                .env("LAB_TRUST_XFF", "true")
                .args([
                    "--exact",
                    "client::tests::trusted_forwarded_clients_are_request_scoped",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(15), async {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let app = Router::new()
                        .route("/", get(observed_client))
                        .with_state(Arc::new(Barrier::new(3)))
                        .layer(axum::middleware::from_fn(super::capture));
                    let server = tokio::spawn(async move {
                        axum::serve(
                            listener,
                            app.into_make_service_with_connect_info::<SocketAddr>(),
                        )
                        .await
                        .unwrap();
                    });
                    let client = reqwest::Client::builder().no_proxy().build().unwrap();
                    let url = format!("http://{address}/");
                    let first = client
                        .get(&url)
                        .header("x-forwarded-for", "198.51.100.7")
                        .header("user-agent", "  First agent  ")
                        .send();
                    let second = client
                        .get(&url)
                        .header("x-forwarded-for", "203.0.113.9")
                        .header("user-agent", "Second agent")
                        .send();
                    let fallback = client.get(&url).send();
                    let (first, second, fallback) = tokio::join!(first, second, fallback);
                    for (response, ip, agent) in [
                        (first, "198.51.100.7", Some("First agent")),
                        (second, "203.0.113.9", Some("Second agent")),
                        (fallback, "127.0.0.1", None),
                    ] {
                        let response: Value = response.unwrap().json().await.unwrap();
                        let expected = json!([ip, agent]);
                        assert_eq!(response["peer"], ip);
                        assert_eq!(response["before"], expected);
                        assert_eq!(response["after"], expected);
                    }
                    server.abort();
                })
                .await
                .expect("concurrent requests timed out");
            });
    }

    #[test]
    fn configured_city_database_resolves_public_ip() {
        if std::env::var_os("LAB_GEOIP_DB").is_none() {
            return;
        }
        super::load_geo();
        assert!(super::GEO.get().and_then(Option::as_ref).is_some());
        let region = super::region("8.8.8.8".parse().unwrap());
        assert_ne!(region, "未知地区");
        assert_ne!(region, "内网");
        assert_ne!(region, "本机");
    }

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
