#[path = "../legacy_metadata.rs"]
mod metadata;
use metadata::{prepare, realm_of, Binding, Conflict, Grant, Inventory, Link, Snapshot};
use serde_json::json;

const ISSUER:&str="https://retired.example.test/auth/realms/lab";
const CALLBACK:&str="https://app.example.test/login/callback";
const OWNER:&str="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn old()->Inventory {
    Inventory{identities:vec![Link{subject:"legacy-sub".into(),user_id:9}],
        clients:vec![Binding{resource_id:41,protocol:"oidc".into(),client_id:"lab-app-41".into(),
          callback_url:Some(CALLBACK.into()),provider_uuid:Some("legacy-client-uuid".into()),
          owner_tag_sha256:None,registered:true}],
        grants:vec![Grant{resource_id:41,user_id:9}]}
}
fn source()->Snapshot {
    serde_json::from_value(json!({"format":"keycloak-admin-metadata-v1","issuer":ISSUER,"realm":"lab",
       "users":[{"id":"legacy-sub"}],"clients":[{"id":"legacy-client-uuid","clientId":"lab-app-41",
          "protocol":"openid-connect","redirectUris":[CALLBACK]}]})).unwrap()
}
fn err(input:Snapshot,local:&Inventory)->Conflict { prepare(input,local).unwrap_err() }

#[test]
fn exact_issuer_and_https_paths() {
    assert_eq!(realm_of(ISSUER),Some("lab"));
    for invalid in ["https://identity.example/realms/master","https://u:p@identity.example/realms/lab",
        "http://identity.example/realms/lab","https://identity.example/realms/lab?q=t",
        "https://identity.example/realms/lab#wrong","https://identity.example/realms/a%2fb",
        "https://identity.example/realms/..","https://identity.example/realms/lab/"] {
        assert_eq!(realm_of(invalid),None, "{invalid}");
    }
    let mut input=source();input.realm="other-tenant".into();
    assert_eq!(err(input,&old()),Conflict::InvalidSource);
}
#[test]
fn matching_stable_subject_and_client_no_role_import() {
    let (manifest,receipt)=prepare(source(),&old()).unwrap();
    assert_eq!(manifest.issuer,ISSUER);
    assert_eq!(receipt.identities,1);
    assert_eq!(receipt.clients[0].resource_id,41);
    assert_eq!(receipt.clients[0].callbacks,[CALLBACK]);
    assert_eq!(receipt.unmatched_clients,0);
    assert_eq!(receipt.unmatched_identities,0);
    let mut mismatch=source();mismatch.users[0].id="different-user".into();
    assert_eq!(err(mismatch,&old()),Conflict::IdentityMismatch);
    let mut mismatch=source();mismatch.clients[0].id="same-name-new-object-id".into();
    assert_eq!(err(mismatch,&old()),Conflict::ClientMismatch);
}
#[test]
fn reject_callbacks_reassignment_and_pending_registration() {
    let mut input=source();input.clients[0].redirect_uris=["https://elsewhere.example/a".into()].to_vec();
    assert_eq!(err(input,&old()),Conflict::CallbackMismatch);
    let mut input=source();input.clients[0].redirect_uris=["https://app.example.test/*".into()].to_vec();
    assert_eq!(err(input,&old()),Conflict::InvalidSource);
    let mut db=old();db.clients[0].registered=false;
    assert_eq!(err(source(),&db),Conflict::RegistrationPending);
    let mut contradictory=old();let mut reused=contradictory.clients[0].clone();reused.resource_id=42;
    contradictory.clients.push(reused);
    assert_eq!(err(source(),&contradictory),Conflict::InconsistentBinding);
}
#[test]
fn check_legacy_owner_when_old_client_uuid_is_not_known() {
    let mut db=old();db.clients[0].owner_tag_sha256=Some(OWNER.into());
    db.clients[0].provider_uuid=None;
    let mut input=source();
    assert_eq!(err(input.clone(),&db),Conflict::ClientMismatch);
    input.clients[0].owner_tag_sha256=Some(OWNER.into());
    assert_eq!(prepare(input,&db).unwrap().1.clients[0].provider_uuid,"legacy-client-uuid");
}
#[test]
fn applications_unmapped_to_lrm_are_pending_not_adopted() {
    let mut input=source();
    input.users.push(metadata::User{id:"outside-portal-sub".into()});
    input.clients.push(metadata::Client{id:"foreign".into(),client_id:"not-our-app".into(),
        protocol:"saml".into(),redirect_uris:vec![],acs_url:None,owner_tag_sha256:None});
    let (_,r)=prepare(input,&old()).unwrap();
    assert_eq!(r.unmatched_identities,1);
    assert_eq!(r.unmatched_clients,1);
    assert_eq!(r.clients.len(),1);
}
#[test]
fn preserve_saml_acs_and_keep_oauth2_intent_separate() {
    let mut input=source();
    let mut db=old();db.clients[0].protocol="saml".into();
    input.clients[0].protocol="saml".into();
    input.clients[0].redirect_uris.clear();input.clients[0].acs_url=Some(CALLBACK.into());
    let r=prepare(input,&db).unwrap().1;
    assert_eq!(r.clients[0].protocol,"saml");
    assert_eq!(r.clients[0].callbacks,[CALLBACK]);
    db.clients[0].protocol="oauth2".into();
    assert_eq!(prepare(source(),&db).unwrap().1.clients[0].protocol,"oauth2");
}
#[test]
fn sensitive_or_noisy_export_fields_are_rejected_before_data_import() {
    for name in ["email","password","passwordHash","credentials","clientSecret","access_token","sessions","ownerMarker"] {
        let mut document=serde_json::to_value(source()).unwrap();
        document["users"][0][name]=json!("not-retained");
        assert!(serde_json::from_value::<Snapshot>(document).is_err(),"{name}");
        let mut document=serde_json::to_value(source()).unwrap();
        document["clients"][0][name]=json!("not-retained");
        assert!(serde_json::from_value::<Snapshot>(document).is_err(),"{name}");
    }
}
#[test]
fn repeated_identifiers_or_client_records_are_rejected() {
    let mut input=source();input.users.push(input.users[0].clone());
    assert_eq!(err(input,&old()),Conflict::DuplicateIdentity);
    let mut input=source();input.clients.push(input.clients[0].clone());
    assert_eq!(err(input,&old()),Conflict::InvalidSource);
}
