//! Real loopback TLS with both ALPN protocols; never changes host configuration.
#[path = "../src/endpoint_failover.rs"]
mod endpoint_failover;
use axum::body::{to_bytes, Body};
use hyper::{server::conn, service::service_fn, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    convert::Infallible,
    path::PathBuf,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::net::TcpListener;
use tokio_rustls::{
    rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};

struct Pki(PathBuf);
impl Pki {
    fn new() -> Self {
        let tmp = std::env::temp_dir().join(format!("lab-wire-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&tmp).unwrap();
        let pki = Self(tmp);
        let run = |args: &[&str]| {
            let result = Command::new("openssl")
                .current_dir(&pki.0)
                .args(args)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "openssl: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Wire Fixture CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ]);
        run(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
        ]);
        std::fs::write(pki.0.join("ext"), "subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n").unwrap();
        run(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "03",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            "leaf.pem",
        ]);
        pki
    }
    fn config(&self) -> ServerConfig {
        ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(self.0.join("leaf.pem")).unwrap()],
            PrivateKeyDer::from_pem_file(self.0.join("leaf.key")).unwrap(),
        )
        .unwrap()
    }
    fn ca(&self) -> PathBuf {
        self.0.join("ca.pem")
    }
}
impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Trace = Arc<Mutex<Vec<(String, Version)>>>;
async fn replica(pki: &Pki, h2: bool, primary: bool) -> (String, Trace, Arc<AtomicUsize>) {
    let mut tls = pki.config();
    tls.alpn_protocols = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let accept = TlsAcceptor::from(Arc::new(tls));
    let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://{}/api/v1/host/grants",
        listen.local_addr().unwrap()
    );
    let traces: Trace = Arc::default();
    let connections: Arc<AtomicUsize> = Arc::default();
    let (seen, count) = (traces.clone(), connections.clone());
    tokio::spawn(async move {
        while let Ok((sock, _)) = listen.accept().await {
            let (accept, seen, count) = (accept.clone(), seen.clone(), count.clone());
            tokio::spawn(async move {
                let Ok(tls) = accept.accept(sock).await else {
                    return;
                };
                count.fetch_add(1, Ordering::Relaxed);
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                let io = TokioIo::new(tls);
                let svc = service_fn(move |r: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let version = r.version();
                        let path = r.uri().path().to_owned();
                        let headers = r.headers();
                        assert_eq!(headers["accept-encoding"], "gzip, br");
                        assert_eq!(headers["authorization"], "Bearer fixture-test-token");
                        assert!(!headers.contains_key("content-encoding"));
                        let body = to_bytes(Body::new(r.into_body()), 2048).await.unwrap();
                        if path.ends_with("/grants") {
                            assert!(body.is_empty());
                        } else {
                            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            assert_eq!(json["username"], "fixture_demo");
                        }
                        let status = if primary && path.ends_with("/grants") {
                            StatusCode::BAD_GATEWAY
                        } else {
                            StatusCode::OK
                        };
                        // Pre-encoded canonical {"ok":true} avoids coupling the
                        // client test to the compression encoder used in production.
                        let (coding, bytes) = if path.ends_with("/auth") {
                            ("br", hex::decode("0b05807b226f6b223a747275657d03").unwrap())
                        } else if path.ends_with("/login-events")
                            || (!primary && path.ends_with("/grants"))
                        {
                            ("gzip", hex::decode("1f8b0800000000000203ab56cacf56b22a292a4dad0500905fd4a70b000000").unwrap())
                        } else {
                            ("", b"{\"ok\":true}".to_vec())
                        };
                        let mut response = Response::builder()
                            .status(status)
                            .header("content-length", bytes.len());
                        if !coding.is_empty() {
                            response = response.header("content-encoding", coding);
                        }
                        seen.lock().unwrap().push((path, version));
                        Ok::<_, Infallible>(response.body(Body::from(bytes)).unwrap())
                    }
                });
                if h2 {
                    let _ = conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = conn::http1::Builder::new().serve_connection(io, svc).await;
                }
            });
        }
    });
    (url, traces, connections)
}

#[tokio::test]
async fn alpn_h2_with_http1_backup_and_wire_gzip_brotli() {
    let pki = Pki::new();
    let (head, first, a) = replica(&pki, true, true).await;
    let (tail, second, b) = replica(&pki, false, false).await;
    let ca = reqwest::Certificate::from_pem(&std::fs::read(pki.ca()).unwrap()).unwrap();
    let client = endpoint_failover::client()
        .add_root_certificate(ca)
        .build()
        .unwrap();
    let paths = [
        "/api/v1/host/pam/auth",
        "/api/v1/host/pam/account",
        "/api/v1/host/pam/login-events",
        "/api/v1/host/grants",
    ];
    assert!(client
        .get(head.clone())
        .bearer_auth("fixture-test-token")
        .build()
        .unwrap()
        .headers()[reqwest::header::AUTHORIZATION]
        .is_sensitive());
    for path in paths {
        let urls = endpoint_failover::urls(&head, std::slice::from_ref(&tail), path).unwrap();
        let response = endpoint_failover::send(&urls, |url| {
            let builder = if path.ends_with("/grants") {
                client.get(url.clone())
            } else {
                client
                    .post(url.clone())
                    .json(&serde_json::json!({"username":"fixture_demo"}))
            };
            builder.bearer_auth("fixture-test-token")
        })
        .await
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.version(),
            if path.ends_with("/grants") {
                Version::HTTP_11
            } else {
                Version::HTTP_2
            }
        );
        assert_eq!(&response.bytes().await.unwrap()[..], b"{\"ok\":true}");
    }
    // Same crypto controls/headers/decoders are active for direct HTTP/1.1 use.
    for path in &paths[..3] {
        let urls = endpoint_failover::urls(&tail, &[], path).unwrap();
        let res = endpoint_failover::send(&urls, |url| {
            client
                .post(url.clone())
                .bearer_auth("fixture-test-token")
                .json(&serde_json::json!({"username":"fixture_demo"}))
        })
        .await
        .unwrap();
        assert_eq!(res.version(), Version::HTTP_11);
        assert_eq!(&res.bytes().await.unwrap()[..], b"{\"ok\":true}");
    }
    assert_eq!(
        *first.lock().unwrap(),
        paths.map(|p| (p.to_owned(), Version::HTTP_2)).to_vec()
    );
    assert_eq!(
        *second.lock().unwrap(),
        [paths[3], paths[0], paths[1], paths[2]]
            .map(|p| (p.to_owned(), Version::HTTP_11))
            .to_vec()
    );
    assert_eq!(
        a.load(Ordering::Relaxed),
        1,
        "shared client should pool one HTTP/2 TLS connection"
    );
    assert_eq!(b.load(Ordering::Relaxed), 1);
}
