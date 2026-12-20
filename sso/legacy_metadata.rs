//! Non-secret, provider-neutral records derived from an explicitly authorized
//! Keycloak Admin export. This module never connects to an IdP or writes identity.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const FORMAT: &str = "keycloak-admin-metadata-v1";
pub const MAX_BYTES: usize = 512 * 1024;
pub const MAX_LINKS: usize = 4000;
pub const MAX_CLIENTS: usize = 768;
pub const MAX_GRANTS: usize = 20000;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub format: String,
    pub issuer: String,
    pub realm: String,
    pub users: Vec<User>,
    pub clients: Vec<Client>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User { pub id: String }

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Client {
    pub id: String,
    pub client_id: String,
    pub protocol: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub acs_url: Option<String>,
    #[serde(default)]
    pub owner_tag_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Inventory {
    pub identities: Vec<Link>,
    pub clients: Vec<Binding>,
    pub grants: Vec<Grant>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Link { pub subject: String, pub user_id: i64 }

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Binding {
    pub resource_id: i64,
    pub protocol: String,
    pub client_id: String,
    pub callback_url: Option<String>,
    pub provider_uuid: Option<String>,
    pub owner_tag_sha256: Option<String>,
    pub registered: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Grant { pub resource_id: i64, pub user_id: i64 }

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Receipt {
    pub identities: usize,
    pub clients: Vec<App>,
    pub unmatched_identities: usize,
    pub unmatched_clients: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct App {
    pub resource_id: i64,
    pub protocol: String,
    pub legacy_client_id: String,
    pub provider_uuid: String,
    pub callbacks: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict { InvalidSource, Limit, DuplicateIdentity, DuplicateClient, IdentityMismatch,
                    ClientMismatch, CallbackMismatch, RegistrationPending, InconsistentBinding }

fn clean(s: &str, n: usize) -> bool {
    !s.is_empty() && s.len() <= n && s.trim() == s && !s.chars().any(char::is_control)
}

fn https_url(s: &str) -> Option<reqwest::Url> {
    if !clean(s, 2048) || s.contains('*') || s.contains('\\') { return None; }
    let u = reqwest::Url::parse(s).ok()?;
    (u.scheme() == "https" && u.host_str().is_some() && u.username().is_empty()
      && u.password().is_none() && u.fragment().is_none()).then_some(u)
}

pub fn realm_of(issuer: &str) -> Option<&str> {
    let u = https_url(issuer)?;
    if u.query().is_some() || !issuer.ends_with(u.path()) { return None; }
    let (_, realm) = issuer.rsplit_once("/realms/")?;
    if !clean(realm,128) || realm.eq_ignore_ascii_case("master") || realm == "." || realm == ".."
       || !realm.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)) { return None; }
    Some(realm)
}

pub fn exact_callback(s: &str) -> bool {
    // Stored routing metadata never carries credentials or query parameters.
    https_url(s).is_some_and(|u| u.query().is_none() && u.as_str() == s)
}

pub fn safe_client_id(s:&str)->bool {
    if !clean(s,2048) {return false;}
    let lowercase=s.to_ascii_lowercase();
    if lowercase.starts_with("http:") || lowercase.starts_with("https:") {return exact_callback(s);}
    !s.contains("//") && !s.contains('?') && !s.contains('#')
}

pub fn prepare(mut snapshot: Snapshot, inventory: &Inventory) -> Result<(Snapshot, Receipt), Conflict> {
    if snapshot.format != FORMAT || realm_of(&snapshot.issuer) != Some(snapshot.realm.as_str()) {
        return Err(Conflict::InvalidSource);
    }
    if snapshot.users.len() > MAX_LINKS || snapshot.clients.len() > MAX_CLIENTS
        || inventory.identities.len() > MAX_LINKS || inventory.clients.len() > MAX_CLIENTS
        || inventory.grants.len() > MAX_GRANTS { return Err(Conflict::Limit); }
    snapshot.users.sort_by(|a,b| a.id.cmp(&b.id));
    snapshot.clients.sort_by(|a,b| a.client_id.cmp(&b.client_id));
    let mut users = BTreeSet::new();
    for user in &snapshot.users {
        if !clean(&user.id,255) || !users.insert(user.id.as_str()) { return Err(Conflict::DuplicateIdentity); }
    }
    let mut remote_ids = BTreeSet::new();
    for client in &mut snapshot.clients {
        if !clean(&client.id,255) || !safe_client_id(&client.client_id)
            || !matches!(client.protocol.as_str(),"openid-connect"|"saml")
            || client.redirect_uris.len()>16 || !remote_ids.insert(client.id.clone())
            || client.redirect_uris.iter().any(|v| !exact_callback(v))
            || client.acs_url.as_deref().is_some_and(|v| !exact_callback(v) || client.protocol!="saml")
            || client.owner_tag_sha256.as_ref().is_some_and(|v| v.len()!=64 || !v.bytes().all(|b| b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
        { return Err(Conflict::InvalidSource); }
        client.redirect_uris.sort();
        if client.redirect_uris.windows(2).any(|w| w[0] == w[1]) { return Err(Conflict::DuplicateClient); }
    }
    if snapshot.clients.windows(2).any(|w| w[0].client_id==w[1].client_id) {
        return Err(Conflict::DuplicateClient);
    }
    let clients: BTreeMap<_,_> = snapshot.clients.iter().map(|c|(c.client_id.as_str(),c)).collect();
    let mut known_users = BTreeSet::new();
    for link in &inventory.identities {
        if !users.contains(link.subject.as_str()) || !known_users.insert(link.subject.as_str()) {
            return Err(Conflict::IdentityMismatch);
        }
    }
    let mut apps: BTreeMap<&str,App> = BTreeMap::new();
    for local in &inventory.clients {
        if !local.registered { return Err(Conflict::RegistrationPending); }
        let external = clients.get(local.client_id.as_str()).ok_or(Conflict::ClientMismatch)?;
        let compatible = matches!((local.protocol.as_str(),external.protocol.as_str()),
            ("oidc","openid-connect") | ("oauth2","openid-connect") | ("saml","saml"));
        if !compatible || local.provider_uuid.as_ref().is_some_and(|id| id != &external.id)
            || local.owner_tag_sha256.as_ref().is_some_and(|d| external.owner_tag_sha256.as_ref()!=Some(d)) {
            return Err(Conflict::ClientMismatch);
        }
        let mut callbacks: BTreeSet<_> = external.redirect_uris.iter().cloned().collect();
        callbacks.extend(external.acs_url.iter().cloned());
        if callbacks.is_empty() || local.callback_url.as_ref().is_some_and(|url| !callbacks.contains(url)) {
            return Err(Conflict::CallbackMismatch);
        }
        let app = App { resource_id:local.resource_id, protocol:local.protocol.clone(),
            legacy_client_id:local.client_id.clone(), provider_uuid:external.id.clone(),
            callbacks:callbacks.into_iter().collect() };
        if let Some(prior) = apps.insert(local.client_id.as_str(),app.clone()) {
            if prior!=app { return Err(Conflict::InconsistentBinding); }
        }
    }
    let receipt = Receipt { identities:known_users.len(), unmatched_identities:users.len()-known_users.len(),
        unmatched_clients:clients.len()-apps.len(), clients:apps.into_values().collect() };
    Ok((snapshot,receipt))
}
