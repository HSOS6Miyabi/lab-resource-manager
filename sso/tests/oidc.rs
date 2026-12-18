use lab_sso::{finish, start, Config};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use url::Url;
struct Issuer(Child);
impl Drop for Issuer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn fixture(mode: &str) -> (Issuer, Config) {
    let mut c = Command::new("python3")
        .arg(format!("{}/tests/issuer.py", env!("CARGO_MANIFEST_DIR")))
        .arg(mode)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut s = String::new();
    BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut s)
        .unwrap();
    let issuer = s.trim().to_owned();
    assert!(!issuer.is_empty());
    let config = Config {
        redirect_uri: format!("{issuer}/local/callback"),
        issuer,
        client_id: "lab-rp".into(),
        client_secret: "test-only-secret".into(),
        dev_loopback: true,
    };
    (Issuer(c), config)
}
async fn flow(mode: &str, swap_verifier: bool) -> bool {
    let (_issuer, c) = fixture(mode);
    let started = start(&c).await.unwrap();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let a = client.get(&started.location).send().await.unwrap();
    assert_eq!(a.status(), 302);
    let callback = Url::parse(a.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let param = |name: &str| {
        callback
            .query_pairs()
            .find(|(k, _)| k == name)
            .unwrap()
            .1
            .into_owned()
    };
    assert_eq!(param("state"), started.state);
    let verified = finish(
        &c,
        param("code"),
        started.nonce,
        if swap_verifier {
            "A".repeat(64)
        } else {
            started.verifier
        },
    )
    .await;
    if let Ok(id) = verified {
        assert_eq!(id.issuer, c.issuer);
        assert_eq!(id.subject, "stable-synthetic-subject");
        true
    } else {
        false
    }
}
#[tokio::test]
async fn standards_flow() {
    assert!(flow("valid", false).await)
}
#[tokio::test]
async fn reject_invalid_identity_claims() {
    for m in [
        "wrong-aud",
        "expired",
        "wrong-issuer",
        "wrong-nonce",
        "unknown-key",
        "other-azp",
    ] {
        assert!(!flow(m, false).await, "{}", m)
    }
}
#[tokio::test]
async fn challenge_bound_to_verifier() {
    assert!(!flow("valid", true).await)
}
#[test]
fn production_never_uses_http() {
    let (_issuer, mut c) = fixture("valid");
    c.dev_loopback = false;
    assert!(c.check().is_err());
    c.dev_loopback = true;
    c.issuer = "http://example.invalid".into();
    assert!(c.check().is_err());
}
