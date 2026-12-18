//! Optional administrator-initiated Keycloak service integration. Never mutates existing remote clients.
use crate::{endpoint, http};
use reqwest::{Response, StatusCode};
use serde_json::Value;
use url::Url;

#[derive(Debug, PartialEq)]
pub enum Error {
    Config,
    Permission,
    Conflict,
    Provider,
}
fn urls(issuer: &str, dev: bool) -> Result<(Url, Url), Error> {
    let mut u = endpoint(issuer, dev).map_err(|_| Error::Config)?;
    let path = u.path().to_owned();
    let (prefix, realm) = path.rsplit_once("/realms/").ok_or(Error::Config)?;
    // Deliberately exclude management/master realm, encoded paths, and ambiguous realm names.
    if realm.is_empty()
        || realm == "master"
        || realm == "."
        || realm == ".."
        || realm.len() > 100
        || !realm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || prefix.contains('%')
    {
        return Err(Error::Config);
    }
    let mut t = u.clone();
    t.set_path(&format!("{path}/protocol/openid-connect/token"));
    u.set_path(&format!("{path}/clients-registrations/default"));
    Ok((t, u))
}
pub fn validate_issuer(issuer: &str, dev: bool) -> bool {
    urls(issuer, dev).is_ok()
}
async fn read(mut r: Response, cap: usize) -> Result<Value, Error> {
    if r.content_length().unwrap_or(0) > cap as u64 {
        return Err(Error::Provider);
    }
    let mut d = Vec::new();
    while let Some(b) = r.chunk().await.map_err(|_| Error::Provider)? {
        if b.len() > cap - d.len() {
            return Err(Error::Provider);
        }
        d.extend_from_slice(&b)
    }
    serde_json::from_slice(&d).map_err(|_| Error::Provider)
}
fn rejection(s: StatusCode) -> Error {
    if s == 401 || s == 403 {
        Error::Permission
    } else {
        Error::Provider
    }
}
pub async fn create(
    issuer: &str,
    dev: bool,
    svc: &str,
    secret: &str,
    registration: &Value,
    owner: &str,
) -> Result<(), Error> {
    let (t, end) = urls(issuer, dev)?;
    let c = http().map_err(|_| Error::Provider)?;
    let token = c
        .post(t)
        .basic_auth(svc, Some(secret))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .map_err(|_| Error::Provider)?;
    if !token.status().is_success() {
        return Err(rejection(token.status()));
    }
    let token = read(token, 65536).await?;
    let at = token["access_token"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() < 60000)
        .ok_or(Error::Provider)?;
    let id = registration["clientId"].as_str().ok_or(Error::Config)?;
    let mut reg = registration.clone();
    reg["attributes"]["lab.management.owner"] = Value::String(owner.to_owned());
    let r = c
        .post(end.clone())
        .bearer_auth(at)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&reg).map_err(|_| Error::Config)?)
        .send()
        .await
        .map_err(|_| Error::Provider)?;
    if r.status() == StatusCode::CREATED {
        return Ok(());
    }
    let status = r.status();
    if status == StatusCode::BAD_REQUEST {
        // The 26.8 registration provider reports a duplicate as a 400, not 409.
        let problem = read(r, 8192).await?;
        if problem["error"].as_str() != Some("invalid_client_metadata")
            || problem["error_description"].as_str() != Some("Client Identifier in use")
        {
            return Err(Error::Config);
        }
    } else if status != StatusCode::CONFLICT {
        return Err(rejection(status));
    }
    // Reconcile only a previously attempted creation of this exact local record.
    // No PUT or DELETE route exists: never adopt somebody else's existing client.
    let mut lookup = end;
    lookup
        .path_segments_mut()
        .map_err(|_| Error::Config)?
        .push(id);
    let r = c
        .get(lookup)
        .bearer_auth(at)
        .send()
        .await
        .map_err(|_| Error::Provider)?;
    if !r.status().is_success() {
        return Err(Error::Conflict);
    }
    let v = read(r, 131072).await?;
    if v["clientId"].as_str() == Some(id)
        && v["attributes"]["lab.management.owner"].as_str() == Some(owner)
    {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}
