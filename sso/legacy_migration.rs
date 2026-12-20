//! Retirement of legacy, explicitly configured Keycloak integration. No network
//! access, provider change, password/session import, or container/database deletion.
use crate::core::*;
use axum::{extract::{rejection::JsonRejection, DefaultBodyLimit, State}, http::HeaderMap, routing::{get, post}, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{collections::BTreeSet, sync::atomic::{AtomicBool, Ordering}, time::Duration};
use tokio::io::AsyncReadExt;

#[path = "legacy_metadata.rs"]
mod metadata;
pub(super) use metadata::Receipt;
use metadata::{realm_of, Conflict, Inventory, Snapshot, MAX_BYTES, MAX_GRANTS};

static PROOFS_ENABLED: AtomicBool = AtomicBool::new(false);
static INVALID_LEGACY_MARKER: AtomicBool = AtomicBool::new(false);
static UNSAFE_LEGACY_INVENTORY: AtomicBool = AtomicBool::new(false);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply { snapshot: Snapshot, fingerprint: String }

fn conflict(error: Conflict) -> Error {
    let message=match error {
        Conflict::InvalidSource => "旧身份源、realm 或回调格式不受支持",
        Conflict::Limit => "旧实例元数据超出迁移限制，未改动旧数据",
        Conflict::DuplicateIdentity | Conflict::DuplicateClient => "旧导出存在重复稳定身份或客户端",
        Conflict::IdentityMismatch => "旧导出身份与现有 issuer/subject 绑定不一致",
        Conflict::ClientMismatch | Conflict::InconsistentBinding => "旧应用、客户端或协议绑定不一致",
        Conflict::CallbackMismatch => "旧应用回调或 ACS 与现有记录不一致",
        Conflict::RegistrationPending => "旧客户端有未完成或状态不明的注册，需先核对",
    };
    Error::new(409,"legacy_inventory_conflict",message)
}
fn drift() -> Error {
    Error::new(409,"legacy_inventory_changed","旧身份、应用或授权记录已变化，未覆盖已有迁移记录")
}
fn read_only_snapshot(raw: &Value) -> Result<Inventory,Error> {
    for k in ["direct_grants","group_grants","group_members","users","group_scopes","resource_scopes"] {
        if raw[k].as_array().ok_or_else(Error::internal)?.len()>MAX_GRANTS {
            return Err(conflict(Conflict::Limit));
        }
    }
    for k in ["resources","gate_resources"] {
        if raw[k].as_array().ok_or_else(Error::internal)?.len()>metadata::MAX_CLIENTS {
            return Err(conflict(Conflict::Limit));
        }
    }
    let inventory:Inventory=serde_json::from_value(raw.clone()).map_err(|_|Error::internal())?;
    if inventory.clients.iter().any(|c| !metadata::safe_client_id(&c.client_id)
        || c.callback_url.as_ref().is_some_and(|v|!metadata::exact_callback(v))) {
        return Err(Error::new(409,"legacy_inventory_unsupported","旧客户端记录包含不支持的标识或回调，未归档原值"));
    }
    Ok(inventory)
}
fn fingerprint(snapshot: &Snapshot,raw: &Value) -> Result<String,Error> {
    let canonical=serde_json::to_string(&(snapshot,raw)).map_err(|_|Error::internal())?;
    Ok(hex::encode(digest(&canonical)))
}
async fn local(tx:&mut Tx<'_>,issuer:&str) -> Result<Value,Error> {
    Ok(sqlx::query_scalar("SELECT sso_legacy_local_inventory($1)")
        .bind(issuer).fetch_one(&mut **tx).await?)
}
async fn stage_locked(tx:&mut Tx<'_>,issuer:&str,raw:&Value) -> Result<(),Error> {
    sqlx::query("INSERT INTO sso_legacy_migration(source_issuer,baseline)
                 VALUES($1,$2) ON CONFLICT(source_issuer) DO NOTHING")
        .bind(issuer).bind(raw).execute(&mut **tx).await?;
    Ok(())
}
async fn migration_tx(pool:&PgPool,write:bool)->Result<Tx<'_>,Error> {
    let mut tx=pool.begin().await?;
    sqlx::query(if write {"SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"}
                else {"SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"})
        .execute(&mut *tx).await?;
    if write && !sqlx::query_scalar::<_,bool>("SELECT pg_try_advisory_xact_lock(3412157341)")
        .fetch_one(&mut *tx).await? {
        return Err(Error::new(409,"legacy_migration_busy","旧身份数据迁移正在执行，请稍后核对"));
    }
    Ok(tx)
}
async fn observe_source(tx:&mut Tx<'_>,issuer:&str)->Result<bool,Error> {
    // The active configured realm is usable only with a matching explicit admin
    // snapshot; URL-looking generic providers are not auto-classified at startup.
    Ok(sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM sso_legacy_migration WHERE source_issuer=$1
        UNION ALL SELECT 1 FROM oidc_provider WHERE id=1 AND issuer=$1
        UNION ALL SELECT 1 FROM sso_broker_admin WHERE issuer=$1
        UNION ALL SELECT 1 FROM sso_broker_registration WHERE issuer=$1
        UNION ALL SELECT 1 FROM sso_imported_client WHERE issuer=$1 AND NOT imported)")
        .bind(issuer).fetch_one(&mut **tx).await?)
}
async fn inspect(tx:&mut Tx<'_>,snapshot:Snapshot) -> Result<(Snapshot,Receipt,Value,String),Error> {
    if realm_of(&snapshot.issuer)!=Some(snapshot.realm.as_str()) || !observe_source(tx,&snapshot.issuer).await? {
        return Err(Error::new(409,"legacy_source_unknown","旧实例尚未证实或不属于这套部署的明确 realm"));
    }
    let raw=local(tx,&snapshot.issuer).await?;
    let previous=sqlx::query_scalar::<_,Value>("SELECT baseline FROM sso_legacy_migration WHERE source_issuer=$1")
        .bind(&snapshot.issuer).fetch_optional(&mut **tx).await?;
    if previous.as_ref().is_some_and(|baseline|baseline!=&raw) { return Err(drift()); }
    let old=read_only_snapshot(&raw)?;
    let (snapshot,receipt)=metadata::prepare(snapshot,&old).map_err(conflict)?;
    let sig=fingerprint(&snapshot,&raw)?;
    Ok((snapshot,receipt,raw,sig))
}
async fn apply_inventory(pool:&PgPool, input:Snapshot, expected:Option<&str>, actor_id:Option<i64>)
    -> Result<Value,Error> {
    let mut tx=migration_tx(pool,true).await?;
    let (snapshot,receipt,raw,sig)=inspect(&mut tx,input).await?;
    if expected.is_some_and(|pin|pin!=sig.as_str()) { return Err(drift()); }
    stage_locked(&mut tx,&snapshot.issuer,&raw).await?;
    let (original,existing):(Value,Option<String>)=sqlx::query_as(
        "SELECT baseline,source_fingerprint FROM sso_legacy_migration WHERE source_issuer=$1 FOR UPDATE")
        .bind(&snapshot.issuer).fetch_one(&mut *tx).await?;
    if original!=raw || existing.as_ref().is_some_and(|old|old!=&sig) { return Err(drift()); }
    let unchanged=existing.is_some();
    if !unchanged {
        let manifest=serde_json::to_value(&snapshot).map_err(|_|Error::internal())?;
        let verified=serde_json::to_value(&receipt).map_err(|_|Error::internal())?;
        sqlx::query("UPDATE sso_legacy_migration SET source_manifest=$2,source_receipt=$3,
                     source_fingerprint=$4,applied_at=now() WHERE source_issuer=$1 AND source_fingerprint IS NULL")
            .bind(&snapshot.issuer).bind(manifest).bind(verified).bind(&sig).execute(&mut *tx).await?;
        // Verify the exact authorization and identity projection again before committing.
        if local(&mut tx,&snapshot.issuer).await?!=raw { return Err(drift()); }
        audit(&mut tx,actor_id,"sso.legacy.data_verified","legacy-provider").await?;
    }
    tx.commit().await?;
    PROOFS_ENABLED.store(true,Ordering::Relaxed);
    Ok(json!({"status":"needs_replacement","data_verified":true,"removal_ready":false,
              "unchanged":unchanged,"fingerprint":sig,
              "identities":receipt.identities,"clients":receipt.clients.len(),
              "unmatched_identities":receipt.unmatched_identities,"unmatched_clients":receipt.unmatched_clients}))
}
async fn current_configured_sources(pool:&PgPool) -> Result<BTreeSet<String>,Error> {
    let marked:Vec<String>=sqlx::query_scalar("SELECT issuer FROM
       (SELECT issuer FROM sso_broker_admin UNION SELECT issuer FROM sso_broker_registration
        UNION SELECT issuer FROM sso_imported_client WHERE NOT imported) m
       WHERE issuer<>'' ORDER BY issuer LIMIT 17").fetch_all(pool).await?;
    let mut markers=marked;
    if let Ok(issuer)=std::env::var("LAB_LEGACY_KEYCLOAK_ISSUER") {
        if !issuer.is_empty() { markers.push(issuer); }
    }
    if let Ok(issuer)=std::env::var("LAB_CLIENT_ISSUER") {
        if !issuer.is_empty() && sqlx::query_scalar::<_,bool>(
            "SELECT EXISTS(SELECT 1 FROM oidc_provider WHERE id=1 AND issuer=$1)")
            .bind(&issuer).fetch_one(pool).await? { markers.push(issuer); }
    }
    let invalid=markers.iter().any(|issuer|realm_of(issuer).is_none());
    INVALID_LEGACY_MARKER.store(invalid,Ordering::Relaxed);
    let sources:BTreeSet<String>=markers.into_iter().filter(|issuer|realm_of(issuer).is_some()).collect();
    if sources.len()>16 {
        INVALID_LEGACY_MARKER.store(true,Ordering::Relaxed);
        return Err(conflict(Conflict::Limit));
    }
    Ok(sources)
}

pub async fn bootstrap(pool:&PgPool)->Result<(),Error> {
    let sources=current_configured_sources(pool).await?;
    let configured=std::env::var_os("LAB_LEGACY_KEYCLOAK_METADATA_FILE");
    if !sources.is_empty() {
        let mut tx=migration_tx(pool,true).await?;
        for source in &sources {
            let baseline=local(&mut tx,source).await?;
            // Old records could contain a callback query. Do not copy it to a
            // new table, and never trim it or pretend equivalence.
            if read_only_snapshot(&baseline).is_err() {
                UNSAFE_LEGACY_INVENTORY.store(true,Ordering::Relaxed);
                continue;
            }
            stage_locked(&mut tx,source,&baseline).await?;
        }
        tx.commit().await?;
    }
    let has_applied=sqlx::query_scalar::<_,bool>(
        "SELECT EXISTS(SELECT 1 FROM sso_legacy_migration WHERE applied_at IS NOT NULL)")
        .fetch_one(pool).await?;
    PROOFS_ENABLED.store(has_applied,Ordering::Relaxed);
    if let Some(path)=configured {
        let info=tokio::fs::symlink_metadata(&path).await.map_err(|_|Error::bad("已指定的脱敏导出文件不可读取"))?;
        if !info.file_type().is_file() || info.len()>MAX_BYTES as u64 { return Err(conflict(Conflict::Limit)); }
        let mut handle=tokio::fs::File::open(path).await.map_err(|_|Error::bad("已指定的脱敏导出文件不可读取"))?;
        let mut body=Vec::new();
        (&mut handle).take((MAX_BYTES+1) as u64).read_to_end(&mut body).await.map_err(|_|Error::internal())?;
        if body.len()>MAX_BYTES { return Err(conflict(Conflict::Limit)); }
        let snapshot=serde_json::from_slice(&body).map_err(|_|Error::bad("已指定的脱敏导出结构不受支持"))?;
        apply_inventory(pool,snapshot,None,None).await?;
    }
    Ok(())
}

// Called only after the normal cryptographically verified OIDC callback or the
// existing resource-specific authenticated, allowed gate. Never stores tokens.
pub async fn record_proof(pool:&PgPool,issuer:&str,generation:i64,resource_id:i64,subject:&str,user_id:i64,
                          observed_at:chrono::DateTime<chrono::Utc>) {
    if !PROOFS_ENABLED.load(Ordering::Relaxed) { return; }
    // observed_at originates in the same database statement that authorized
    // the application/identity. A late response cannot prove a configuration
    // that was re-verified or applied after that decision.
    let record=sqlx::query("WITH snapshots AS (
       SELECT max(applied_at) AS applied FROM sso_legacy_migration
        WHERE applied_at IS NOT NULL AND source_issuer<>$1
     ), threshold AS (
       SELECT CASE WHEN $3=0 THEN applied ELSE greatest(applied,(
         SELECT verified_at FROM sso_imported_client
         WHERE issuer=$1 AND resource_id=$3 AND protocol='oidc' AND imported AND secret_verified
       )) END AS required_since FROM snapshots WHERE applied IS NOT NULL
       AND ($3=0 OR EXISTS(SELECT 1 FROM sso_imported_client
           WHERE issuer=$1 AND resource_id=$3 AND protocol='oidc' AND imported AND secret_verified))
     )
     INSERT INTO sso_legacy_replacement_proof(issuer,generation,resource_id,subject,user_id,seen_at)
       SELECT $1,$2,$3,$4,$5,$6 FROM threshold
       WHERE $6>=required_since AND $6<=statement_timestamp()
       AND EXISTS(SELECT 1 FROM oidc_provider WHERE id=1 AND enabled AND issuer=$1 AND generation=$2)
       AND EXISTS(SELECT 1 FROM oidc_subject_link l JOIN users u ON u.id=l.user_id
           WHERE l.issuer=$1 AND l.subject=$4 AND l.user_id=$5 AND u.state='active'
              AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date))
       AND ($3=0 OR EXISTS(SELECT 1 FROM effective_grants g
           JOIN resources r ON r.id=g.resource_id AND r.kind='application' AND r.active
           JOIN sso_app_gate k ON k.resource_id=r.id
           WHERE g.resource_id=$3 AND g.user_id=$5))
     ON CONFLICT(issuer,generation,resource_id,subject,user_id) DO UPDATE SET seen_at=EXCLUDED.seen_at
       WHERE $3>0 AND sso_legacy_replacement_proof.seen_at<(SELECT required_since FROM threshold)
         AND sso_legacy_replacement_proof.seen_at<EXCLUDED.seen_at")
        .bind(issuer).bind(generation).bind(resource_id).bind(subject).bind(user_id).bind(observed_at).execute(pool);
    let _=tokio::time::timeout(Duration::from_millis(350),record).await;
}
fn clean_json<T>(body:Result<Json<T>,JsonRejection>)->Result<T,Error> {
    // Do not surface extractor/Serde text with untrusted field names or values.
    body.map(|Json(value)|value).map_err(|e| {
        if e.status().as_u16()==413 {Error::new(413,"too_large","旧实例脱敏元数据超过大小限制")}
        else {Error::bad("旧实例脱敏元数据格式无效")}
    })
}
async fn preflight(State(s):State<App>,h:HeaderMap,body:Result<Json<Snapshot>,JsonRejection>)->R {
    administrator(&s,&h).await?;
    let snapshot=clean_json(body)?;
    let mut tx=migration_tx(&s.pool,false).await?;
    let (_,receipt,_,sig)=inspect(&mut tx,snapshot).await?;
    tx.commit().await?;
    Ok(Json(json!({"status":"preflight","data_verified":false,"removal_ready":false,
                   "fingerprint":sig,"identities":receipt.identities,"clients":receipt.clients.len(),
                   "unmatched_identities":receipt.unmatched_identities,"unmatched_clients":receipt.unmatched_clients})))
}
async fn apply(State(s):State<App>,h:HeaderMap,body:Result<Json<Apply>,JsonRejection>)->R {
    let who=administrator(&s,&h).await?;
    let input=clean_json(body)?;
    if input.fingerprint.len()!=64 || !input.fingerprint.bytes().all(|c|c.is_ascii_hexdigit()) {
        return Err(Error::bad("需先核对同一份旧实例导出"));
    }
    Ok(Json(apply_inventory(&s.pool,input.snapshot,Some(&input.fingerprint),Some(who)).await?))
}
fn report(status:&str,source:Option<&str>,verified:bool,counts:Value,blockers:Vec<&str>)->Value {
    json!({"detected":status!="not_detected","status":status,"source_issuer":source,
           "data_verified":verified,"removal_ready":status=="removal_ready",
           "counts":counts,"blockers":blockers})
}
fn counts(identities:usize,clients:usize,linked:i64,replaced:usize,missing_users:usize,missing_clients:usize)->Value {
    json!({"identities":identities,"clients":clients,"linked_replacement_identities":linked,
          "registered_replacement_clients":replaced,"unmatched_identities":missing_users,"unmatched_clients":missing_clients})
}
async fn status(State(s):State<App>,h:HeaderMap)->R {
    administrator(&s,&h).await?;
    let mut tx=migration_tx(&s.pool,false).await?;
    let response = status_snapshot(&mut tx).await?;
    tx.commit().await?;
    Ok(response)
}

async fn status_snapshot(tx: &mut Tx<'_>) -> R {
    let sources:Vec<(String,Value,Option<Value>,Option<chrono::DateTime<chrono::Utc>>)>=sqlx::query_as(
        "SELECT source_issuer,baseline,source_receipt,applied_at FROM sso_legacy_migration ORDER BY source_issuer LIMIT 17")
        .fetch_all(&mut **tx).await?;
    let zero=counts(0,0,0,0,0,0);
    if INVALID_LEGACY_MARKER.load(Ordering::Relaxed) {
        return Ok(Json(report("blocked",None,false,zero,vec!["legacy_source_marker_invalid"])));
    }
    if UNSAFE_LEGACY_INVENTORY.load(Ordering::Relaxed) {
        return Ok(Json(report("blocked",None,false,zero,vec!["legacy_inventory_unsupported"])));
    }
    if sources.is_empty() { return Ok(Json(report("not_detected",None,false,zero,vec![]))); }
    if sources.len()!=1 { return Ok(Json(report("blocked",None,false,zero,vec!["multiple_legacy_sources"]))); }
    let (source,baseline,saved,when)=&sources[0];
    let public_source=realm_of(source).map(|_|source.as_str());
    let current=local(tx,source).await?;
    let old=match read_only_snapshot(&current) {
        Ok(value)=>value,
        Err(_)=>return Ok(Json(report("blocked",public_source,false,zero,vec!["legacy_inventory_unsupported"]))),
    };
    let Some(saved)=saved else {
        let c=counts(old.identities.len(),old.clients.len(),0,0,0,0);
        let state=if baseline==&current && realm_of(source).is_some() {"awaiting_inventory"}else{"blocked"};
        let why=if state=="awaiting_inventory" {"official_metadata_required"}else{"legacy_source_or_inventory_changed"};
        return Ok(Json(report(state,public_source,false,c,vec![why])));
    };
    let receipt:Receipt=serde_json::from_value(saved.clone()).map_err(|_|Error::internal())?;
    let none=counts(receipt.identities,receipt.clients.len(),0,0,receipt.unmatched_identities,receipt.unmatched_clients);
    if baseline!=&current { return Ok(Json(report("blocked",public_source,false,none,vec!["legacy_inventory_changed"]))); }
    let applied=when.as_ref().ok_or_else(Error::internal)?;
    let (target,gen,enabled):(String,i64,bool)=sqlx::query_as("SELECT issuer,generation,enabled AND client_secret_cipher IS NOT NULL FROM oidc_provider WHERE id=1")
        .fetch_one(&mut **tx).await?;
    if !enabled || target==*source {
        return Ok(Json(report("needs_replacement",public_source,true,none,vec!["replacement_provider_not_active"])));
    }
    let mut blockers=Vec::new();
    if receipt.unmatched_identities>0 {blockers.push("unmatched_legacy_identities");}
    if receipt.unmatched_clients>0 {blockers.push("unmatched_legacy_clients");}
    let (required,linked,logged):(i64,i64,bool)=sqlx::query_as(
        "WITH u AS (SELECT DISTINCT l.user_id FROM oidc_subject_link l JOIN users u ON u.id=l.user_id
                   WHERE l.issuer=$1 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)),
         mapped AS (SELECT u.user_id,min(t.subject) AS subject FROM u JOIN oidc_subject_link t ON t.issuer=$2 AND t.user_id=u.user_id GROUP BY u.user_id HAVING count(*)=1)
         SELECT (SELECT count(*) FROM u),(SELECT count(*) FROM mapped),EXISTS(
            SELECT 1 FROM sso_legacy_replacement_proof p
            JOIN oidc_subject_link t ON t.issuer=p.issuer AND t.subject=p.subject AND t.user_id=p.user_id
            JOIN users known ON known.id=t.user_id AND known.state='active' AND
                (known.expires_on IS NULL OR known.expires_on >= (now() AT TIME ZONE 'UTC')::date)
            WHERE p.issuer=$2 AND generation=$3 AND resource_id=0 AND seen_at>=$4 AND
              (NOT EXISTS(SELECT 1 FROM u) OR EXISTS(SELECT 1 FROM mapped m WHERE m.user_id=p.user_id AND m.subject=p.subject)))")
        .bind(source).bind(&target).bind(gen).bind(applied).fetch_one(&mut **tx).await?;
    if linked!=required {blockers.push("replacement_identity_mapping_needed");}
    if !logged {blockers.push("replacement_login_not_verified");}
    // An ordinary gate check does not prove third-party SAML signature/ACS or
    // OAuth2 introspection. Multi-callback registrations cannot be proven
    // against the single callback in the current replacement table.
    let required_apps:Vec<Value>=receipt.clients.iter()
        .filter(|app| app.protocol=="oidc" && app.callbacks.len()==1)
        .map(|app| json!({"resource_id":app.resource_id,"callback_url":app.callbacks[0]})).collect();
    let replaced=sqlx::query_scalar::<_,i64>("SELECT count(*) FROM
        jsonb_to_recordset($1::jsonb) AS a(resource_id bigint,callback_url text)
        WHERE EXISTS(SELECT 1 FROM sso_legacy_verified_application p
             JOIN sso_legacy_migration m ON m.source_issuer=p.source_issuer AND m.source_fingerprint=p.source_fingerprint
             JOIN oidc_subject_link l ON l.issuer=p.issuer AND l.subject=p.subject AND l.user_id=p.user_id
             JOIN effective_grants g ON g.resource_id=p.resource_id AND g.user_id=p.user_id
             JOIN resources r ON r.id=p.resource_id AND r.active AND r.kind='application'
             JOIN sso_app_gate k ON k.resource_id=r.id AND k.token_hash=p.gate_hash
             JOIN users u ON u.id=g.user_id AND u.state='active' AND
                  (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
             WHERE p.resource_id=a.resource_id AND p.issuer=$2 AND p.source_issuer=$5
               AND p.callback_url=a.callback_url AND p.generation=$3 AND p.verified_at>=$4)")
        .bind(json!(required_apps)).bind(&target).bind(gen).bind(applied).bind(source).fetch_one(&mut **tx).await? as usize;
    if replaced!=receipt.clients.len() {blockers.push("replacement_application_checks_pending");}
    let state=if blockers.is_empty() {"removal_ready"}else{"needs_replacement"};
    let c=counts(receipt.identities,receipt.clients.len(),linked,replaced,receipt.unmatched_identities,receipt.unmatched_clients);
    Ok(Json(report(state,public_source,true,c,blockers)))
}

pub fn routes()->Router<App> {
    Router::new()
     .route("/admin/sso/legacy-migration",get(status))
     .route("/admin/sso/legacy-migration/preflight",post(preflight))
     .route("/admin/sso/legacy-migration/apply",post(apply))
     .layer(DefaultBodyLimit::max(MAX_BYTES))
}
