use lab_sso::{broker, provision};
#[test]
fn explicit_realms_only_and_no_prod_http() {
    assert!(provision::validate_issuer(
        "https://sso.example/auth/realms/biology",
        false
    ));
    for bad in [
        "https://sso.example/realms/master",
        "https://sso.example/admin",
        "https://sso.example/realms/r%2Fother",
        "http://sso.example/realms/biology",
        "https://sso.example/realms/a?next=b",
        "http://127.0.0.1:8080/realms/fixture",
    ] {
        assert!(!provision::validate_issuer(bad, false));
    }
    assert!(provision::validate_issuer(
        "http://127.0.0.1:1234/realms/fixture",
        true
    ));
}
#[test]
fn bound_callback_and_resource_audience() {
    let secret = "x".repeat(64);
    let a = broker::registration(
        12,
        "RNA",
        "oauth2",
        "https://app.example/callback",
        None,
        None,
        &secret,
        false,
    )
    .unwrap();
    assert_eq!(a["clientId"], "lab-app-12");
    assert_eq!(a["implicitFlowEnabled"], false);
    assert_eq!(a["serviceAccountsEnabled"], false);
    assert_eq!(a["directAccessGrantsEnabled"], false);
    assert_eq!(
        a["protocolMappers"][0]["config"]["included.client.audience"],
        a["clientId"]
    );
    assert_eq!(a["attributes"]["pkce.code.challenge.method"], "S256");
    for url in [
        "https://app.example/*",
        "https://app.example/callback#fragment",
        "http://app.example/callback",
    ] {
        assert!(broker::registration(12, "X", "oidc", url, None, None, &secret, false).is_err());
    }
    assert!(broker::registration(
        12,
        "X",
        "saml",
        "https://app.example/acs",
        Some("https://app.example/metadata"),
        Some("-----BEGIN SYNTHETIC NONCERTIFICATE-----\nabc\n-----END SYNTHETIC NONCERTIFICATE-----"),
        &secret,
        false
    )
    .is_err());
}
