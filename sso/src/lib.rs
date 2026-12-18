//! Minimal confidential OIDC relying party; the protocol and JWS are handled by openidconnect.
//! Code verifier and nonce are server-side transaction secrets. Never log them or return to UI.
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, HttpRequest,
    HttpResponse, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, TokenResponse,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::{Host, Url};

#[derive(Error, Debug)]
pub enum Failure {
    #[error("invalid administrator OIDC configuration")]
    Configuration,
    #[error("identity provider unavailable or invalid response")]
    Provider,
    #[error("invalid OIDC response")]
    Authentication,
}
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    /// This allows *only literal loopback* HTTP for isolated local login, not LAN/plaintext deployments.
    pub dev_loopback: bool,
}
pub struct Start {
    pub location: String,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}
pub struct Identity {
    pub issuer: String,
    pub subject: String,
}
fn endpoint(s: &str, allow_loopback: bool) -> Result<Url, Failure> {
    let u = Url::parse(s).map_err(|_| Failure::Configuration)?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.query().is_some()
        || u.host().is_none()
    {
        return Err(Failure::Configuration);
    }
    let local = matches!(u.host(),Some(Host::Ipv4(a)) if a.is_loopback())
        || matches!(u.host(),Some(Host::Ipv6(a)) if a.is_loopback())
        || u.host_str() == Some("localhost");
    if u.scheme() != "https" && !(allow_loopback && local && u.scheme() == "http") {
        return Err(Failure::Configuration);
    }
    Ok(u)
}
impl Config {
    pub fn check(&self) -> Result<(), Failure> {
        endpoint(&self.issuer, self.dev_loopback)?;
        endpoint(&self.redirect_uri, self.dev_loopback)?;
        if self.client_id.is_empty()
            || self.client_id.len() > 256
            || self.client_secret.is_empty()
            || self.client_secret.len() > 4096
        {
            return Err(Failure::Configuration);
        }
        Ok(())
    }
}
fn http() -> Result<reqwest::Client, Failure> {
    // Share only the transport pool; never cache authentication tokens or authorization decisions.
    static HTTP: std::sync::OnceLock<Result<reqwest::Client, ()>> = std::sync::OnceLock::new();
    HTTP.get_or_init(|| {
        reqwest::Client::builder()
            .pool_max_idle_per_host(8)
            .pool_idle_timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| ())
    })
    .clone()
    .map_err(|_| Failure::Provider)
}
async fn limited(c: reqwest::Client, issuer: Url, r: HttpRequest) -> Result<HttpResponse, Failure> {
    let u = Url::parse(&r.uri().to_string()).map_err(|_| Failure::Provider)?;
    if u.origin() != issuer.origin()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(Failure::Provider);
    }
    let (parts, body) = r.into_parts();
    let mut response = c
        .request(parts.method, u)
        .headers(parts.headers)
        .body(body)
        .send()
        .await
        .map_err(|_| Failure::Provider)?;
    if response.content_length().unwrap_or(0) > 262144 || !response.status().is_success() {
        return Err(Failure::Provider);
    }
    let mut out = Vec::new();
    let status = response.status();
    let headers = response.headers().clone();
    while let Some(b) = response.chunk().await.map_err(|_| Failure::Provider)? {
        if b.len() > 262144 - out.len() {
            return Err(Failure::Provider);
        }
        out.extend_from_slice(&b);
    }
    let mut resp = HttpResponse::new(out);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    Ok(resp)
}
struct Transport {
    c: reqwest::Client,
    origin: Url,
}
impl<'a> openidconnect::AsyncHttpClient<'a> for Transport {
    type Error = Failure;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<HttpResponse, Failure>> + Send + 'static>,
    >;
    fn call(&'a self, r: HttpRequest) -> Self::Future {
        Box::pin(limited(self.c.clone(), self.origin.clone(), r))
    }
}
type Client = CoreClient<
    openidconnect::EndpointSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointMaybeSet,
    openidconnect::EndpointMaybeSet,
>;
async fn discover(config: &Config, c: &reqwest::Client, origin: &Url) -> Result<Client, Failure> {
    let hc = Transport {
        c: c.clone(),
        origin: origin.clone(),
    };
    let metadata = CoreProviderMetadata::discover_async(
        IssuerUrl::new(config.issuer.clone()).map_err(|_| Failure::Configuration)?,
        &hc,
    )
    .await
    .map_err(|_| Failure::Provider)?;
    for ep in [
        Some(metadata.authorization_endpoint().url()),
        metadata.token_endpoint().map(|t| t.url()),
        Some(metadata.jwks_uri().url()),
    ] {
        let ep = ep.ok_or(Failure::Provider)?;
        if ep.origin() != origin.origin()
            || ep.username() != ""
            || ep.password().is_some()
            || ep.fragment().is_some()
        {
            return Err(Failure::Provider);
        }
    }
    Ok(CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        Some(ClientSecret::new(config.client_secret.clone())),
    )
    .set_redirect_uri(
        RedirectUrl::new(config.redirect_uri.clone()).map_err(|_| Failure::Configuration)?,
    ))
}
pub async fn start(config: &Config) -> Result<Start, Failure> {
    config.check()?;
    let c = http()?;
    let origin = endpoint(&config.issuer, config.dev_loopback)?;
    let client = discover(config, &c, &origin).await?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (location, state, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge)
        .url();
    Ok(Start {
        location: location.to_string(),
        state: state.secret().clone(),
        nonce: nonce.secret().clone(),
        verifier: verifier.secret().clone(),
    })
}
/// Caller must already have atomically consumed a one-time, same-browser-bound state.
pub async fn finish(
    config: &Config,
    code: String,
    expected_nonce: String,
    verifier: String,
) -> Result<Identity, Failure> {
    config.check()?;
    if code.is_empty()
        || code.len() > 4096
        || expected_nonce.is_empty()
        || verifier.len() < 43
        || verifier.len() > 128
    {
        return Err(Failure::Authentication);
    }
    let c = http()?;
    let origin = endpoint(&config.issuer, config.dev_loopback)?;
    let client = discover(config, &c, &origin).await?;
    let hc = Transport { c, origin };
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|_| Failure::Provider)?
        .set_pkce_verifier(PkceCodeVerifier::new(verifier))
        .request_async(&hc)
        .await
        .map_err(|_| Failure::Authentication)?;
    let id = token.id_token().ok_or(Failure::Authentication)?;
    let checker = client
        .id_token_verifier()
        .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
    let claims = id
        .claims(&checker, &Nonce::new(expected_nonce))
        .map_err(|_| Failure::Authentication)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Authentication)?
        .as_secs() as i64;
    if claims
        .authorized_party()
        .is_some_and(|v| v.as_str() != config.client_id)
        || claims.issue_time().timestamp() > now + 60
        || claims.issue_time().timestamp() < now - 600
        || claims.subject().as_str().is_empty()
        || claims.subject().as_str().len() > 255
    {
        return Err(Failure::Authentication);
    }
    if let Some(expected) = claims.access_token_hash() {
        let actual = AccessTokenHash::from_token(
            token.access_token(),
            id.signing_alg().map_err(|_| Failure::Authentication)?,
            id.signing_key(&checker)
                .map_err(|_| Failure::Authentication)?,
        )
        .map_err(|_| Failure::Authentication)?;
        if &actual != expected {
            return Err(Failure::Authentication);
        }
    }
    Ok(Identity {
        issuer: claims.issuer().as_str().to_owned(),
        subject: claims.subject().as_str().to_owned(),
    })
}

pub mod broker;

pub mod provision;
