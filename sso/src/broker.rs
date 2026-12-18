//! Produce administrator-importable client registrations for Keycloak; no production API calls.
use crate::{endpoint, Failure};
use serde_json::{json, Value};
fn callback(v: &str, dev: bool) -> Result<(), Failure> {
    let url = endpoint(v, dev)?;
    if url.path() == "/" || v.len() > 2048 || v.contains('*') {
        return Err(Failure::Configuration);
    }
    Ok(())
}
pub fn registration(
    id: i64,
    label: &str,
    protocol: &str,
    callback_url: &str,
    sp_entity: Option<&str>,
    sp_cert: Option<&str>,
    secret: &str,
    dev: bool,
) -> Result<Value, Failure> {
    if id <= 0 || label.is_empty() || label.len() > 512 {
        return Err(Failure::Configuration);
    }
    callback(callback_url, dev)?;
    match protocol {
        "oidc" | "oauth2" => {
            if secret.len() < 32 {
                return Err(Failure::Configuration);
            }
            Ok(
                json!({"clientId":format!("lab-app-{id}"),"name":label,"enabled":true,"protocol":"openid-connect","publicClient":false,"clientAuthenticatorType":"client-secret","secret":secret,"redirectUris":[callback_url],"webOrigins":[],"standardFlowEnabled":true,"implicitFlowEnabled":false,"directAccessGrantsEnabled":false,"serviceAccountsEnabled":false,"fullScopeAllowed":false,"attributes":{"pkce.code.challenge.method":"S256","oauth2.device.authorization.grant.enabled":"false","post.logout.redirect.uris":""},"defaultClientScopes": ["basic"],"optionalClientScopes": [], "protocolMappers":[{"name":"lab-resource-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.client.audience":format!("lab-app-{id}"),"access.token.claim":"true","id.token.claim":"false","introspection.token.claim":"true"}}]}),
            )
        }
        "saml" => {
            let entity = sp_entity.ok_or(Failure::Configuration)?;
            endpoint(entity, dev)?;
            if entity.len() > 2048 || entity.contains('*') {
                return Err(Failure::Configuration);
            }
            let cert = sp_cert.ok_or(Failure::Configuration)?.trim();
            let cert = cert
                .strip_prefix("-----BEGIN CERTIFICATE-----")
                .and_then(|v| v.strip_suffix("-----END CERTIFICATE-----"))
                .ok_or(Failure::Configuration)?;
            let b64: String = cert.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if !(128..=16384).contains(&b64.len())
                || !b64
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
            {
                return Err(Failure::Configuration);
            }
            Ok(
                json!({"clientId":entity,"name":label,"enabled":true,"protocol":"saml","redirectUris":[callback_url],"baseUrl":callback_url,"fullScopeAllowed":false,
 "attributes":{"saml.assertion.signature":"true","saml.server.signature":"true","saml.client.signature":"true","saml.signature.algorithm":"RSA_SHA256","saml.signing.certificate":b64,"saml_name_id_format":"persistent","saml.force.name.id.format":"true","saml.force.post.binding":"true","saml_assertion_consumer_url_post":callback_url},
 "protocolMappers":[{"name":"lab-immutable-subject","protocol":"saml","protocolMapper":"saml-user-property-mapper","consentRequired":false,"config":{"user.attribute":"id","attribute.name":"lab_subject","attribute.nameformat":"Basic","friendly.name":"lab_subject"}}]}),
            )
        }
        _ => Err(Failure::Configuration),
    }
}
