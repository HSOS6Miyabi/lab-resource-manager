use super::*;
use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::time::Duration;
#[derive(Deserialize)]
pub(super) struct EmailIn {
    email: String,
}
#[derive(Deserialize)]
pub(super) struct TokenIn {
    token: String,
}
#[derive(Deserialize)]
pub(super) struct ResetIn {
    token: String,
    password: String,
}
fn norm(v: &str) -> A<String> {
    let v = v.trim().to_lowercase();
    if v.len() > 254
        || v.contains(['\r', '\n', ',', ';', '<', '>'])
        || v.parse::<lettre::Address>().is_err()
    {
        return Err(bad());
    }
    Ok(v)
}
fn digest(token: &str) -> A<Vec<u8>> {
    if token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    Ok(Sha256::digest(token).to_vec())
}
pub(super) fn secret() -> Zeroizing<String> {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    Zeroizing::new(hex::encode(b))
}
fn pwok(p: &str) -> bool {
    p.len() >= 12
        && p.len() <= 200
        && !p.chars().any(char::is_control)
        && p.bytes().any(|b| b.is_ascii_lowercase())
        && p.bytes().any(|b| b.is_ascii_uppercase())
        && p.bytes().any(|b| b.is_ascii_digit())
        && p.bytes().any(|b| b.is_ascii_punctuation())
}
pub(super) async fn capabilities(State(s): State<ServiceState>) -> Out {
    let p = s.prefs().await?;
    let configured = s.setting::<Value>("smtp").await?.is_some();
    Ok(Json(
        json!({"email_verification":configured&&p.email_verification,"password_reset":configured&&p.password_reset}),
    ))
}
async fn issue(
    s: &ServiceState,
    uid: i64,
    kind: &str,
    address: &str,
    prior: &str,
) -> crate::Result<()> {
    let p = s.prefs().await?;
    if (kind == "reset" && !p.password_reset) || (kind != "reset" && !p.email_verification) {
        return Err(ServiceError::Disabled);
    }
    if kind!="reset" {
        let revision:i64=sqlx::query_scalar("SELECT email_revision FROM users WHERE id=$1 AND coalesce(email,'')=$2 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)")
            .bind(uid).bind(prior).fetch_one(&s.pool).await.map_err(db)?;
        return s.send_verification(if kind=="initial" {"initial"} else {"account"},uid,address,revision,Some(prior),&format!("{}/#verify_email=",s.origin)).await;
    }
    let cfg: SmtpConfig = s.setting("smtp").await?.ok_or(ServiceError::Config)?;
    let _ = Mailer::new(&cfg)?;
    let t = secret();
    let d = Sha256::digest(t.as_bytes()).to_vec();
    let key = format!("token:{uid}:{kind}:{}", Uuid::new_v4());
    let mut tx = s.pool.begin().await.map_err(db)?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(uid)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    // Persistent per-account/purpose cooldown, including across restarts/replicas.
    let rate:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM service_tokens WHERE user_id=$1 AND purpose=$2 AND made>now()-interval '60 seconds')").bind(uid).bind(kind).fetch_one(&mut *tx).await.map_err(db)?;
    if rate {
        return Ok(());
    }
    let limit:bool=sqlx::query_scalar("SELECT count(*)>=8 FROM service_events WHERE user_id=$1 AND kind=$2 AND created_at>now()-interval '1 day'").bind(uid).bind(kind).fetch_one(&mut *tx).await.map_err(db)?;
    if limit {
        return Ok(());
    }
    // Cancel pending mail for outdated token, store only digest except for short encrypted delivery envelope.
    sqlx::query("UPDATE service_events SET stage='superseded',sealed=NULL WHERE user_id=$1 AND kind=$2 AND stage='pending'").bind(uid).bind(kind).execute(&mut *tx).await.map_err(db)?;
    sqlx::query("INSERT INTO service_tokens(digest,user_id,purpose,address,prior_email,until) VALUES($1,$2,$3,$4,$5,now()+interval '20 minutes') ON CONFLICT(user_id,purpose) DO UPDATE SET digest=excluded.digest,address=excluded.address,prior_email=excluded.prior_email,until=excluded.until,made=now()")
 .bind(d).bind(uid).bind(kind).bind(address).bind(prior).execute(&mut *tx).await.map_err(db)?;
    let payload = s.seal(
        &key,
        &json!({"url":format!("{}/#reset_password={}",s.origin,t.as_str())}),
    )?;
    sqlx::query("INSERT INTO service_events(event_key,user_id,address,kind,sealed,stage,until) VALUES($1,$2,$3,$4,$5,'pending',now()+interval '20 minutes')").bind(&key).bind(uid).bind(address).bind(kind).bind(payload).execute(&mut *tx).await.map_err(db)?;
    tx.commit().await.map_err(db)?;
    kick(s, &key);
    Ok(())
}
pub(super) fn kick(s: &ServiceState, k: &str) {
    let s = s.clone();
    let k = k.to_string();
    tokio::spawn(async move {
        let _ = deliver(&s, &k).await;
    });
}
pub(super) async fn change_email(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Json(v): Json<EmailIn>,
) -> Out {
    let a = actor(x)?;
    let addr = norm(&v.email)?;
    let old: String = sqlx::query_scalar("SELECT COALESCE(email,'') FROM users WHERE id=$1 AND state='active'")
        .bind(a.user_id)
        .fetch_one(&s.pool)
        .await?;
    // Don't reject 'same' here: this also lets migrated users verify an existing address.
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id<>$1 AND lower(email)=$2 AND state<>'deleted')",
    )
    .bind(a.user_id)
    .bind(&addr)
    .fetch_one(&s.pool)
    .await?;
    if !duplicate {
        issue(&s, a.user_id, "email", &addr, &old).await?
    }
    Ok(Json(json!({"ok":true})))
}
pub(super) async fn forgot(State(s): State<ServiceState>, Json(v): Json<EmailIn>) -> Out {
    if !s.prefs().await?.password_reset {
        return Err(ServiceError::Disabled.into());
    }
    if s.setting::<Value>("smtp").await?.is_none() {
        return Err(ServiceError::Config.into());
    }
    let addr = norm(&v.email)?;
    let user=sqlx::query("SELECT id,email,(migrated OR directory_managed) AS managed FROM users WHERE lower(email)=$1 AND email_verified AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)").bind(&addr).fetch_optional(&s.pool).await?;
    if let Some(u) = user {
        let s = s.clone();
        let uid = u.get::<i64, _>("id");
        let email = u.get::<String, _>("email");
        let managed = u.get::<bool, _>("managed");
        tokio::spawn(async move {
            if managed && !can_reset_directory(&s).await {
                return;
            }
            let _ = issue(&s, uid, "reset", &email, &email).await;
        });
    }
    Ok(Json(
        json!({"ok":true,"message":"如果该邮箱可以找回账号，你会收到一封邮件。"}),
    ))
}
pub(super) async fn verify(State(s): State<ServiceState>, Json(v): Json<TokenIn>) -> Out {
    if !s.prefs().await?.email_verification {
        return Err(ServiceError::Disabled.into());
    }
    let proof=s.email_proof(&v.token).map_err(|_|bad())?;
    if proof.purpose=="application" {
        super::application_mail::confirm(&s,proof.id,&proof.address).await?;
        return Ok(Json(json!({"ok":true})));
    }
    if proof.purpose!="account" && proof.purpose!="initial" {return Err(bad());}
    let mut tx = s.pool.begin().await?;
    let uid=proof.id;
    let addr=proof.address;
    let prior=proof.previous_address.ok_or_else(bad)?;
    if proof.purpose=="initial" && addr!=prior {return Err(bad());}
    let n = sqlx::query(
        "UPDATE users SET email=$2,email_verified=true,email_revision=email_revision+1 WHERE id=$1 AND email_revision=$3 AND coalesce(email,'')=$4 AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS (SELECT 1 FROM users WHERE id<>$1 AND lower(email)=lower($2) AND state<>'deleted')",
    )
    .bind(uid)
    .bind(&addr)
    .bind(proof.revision)
    .bind(&prior)
    .execute(&mut *tx)
    .await
    .map_err(|_| bad())?;
    if n.rows_affected() != 1 {
        return Err(bad());
    }
    // A token issued to a formerly verified address must not survive an email change.
    sqlx::query("DELETE FROM service_tokens WHERE user_id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE service_events SET stage='superseded',sealed=NULL WHERE user_id=$1 AND address<>$2 AND stage IN ('pending','awaiting_verification')").bind(uid).bind(&addr).execute(&mut *tx).await?;
    let jobs:Vec<String>=sqlx::query_scalar("UPDATE service_events SET stage='pending' WHERE user_id=$1 AND lower(address)=lower($2) AND stage='awaiting_verification' AND until>now() RETURNING event_key").bind(uid).bind(&addr).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    for k in jobs {
        kick(&s, &k)
    }
    Ok(Json(json!({"ok":true})))
}
pub(super) async fn reset(State(s): State<ServiceState>, Json(mut v): Json<ResetIn>) -> Out {
    use argon2::password_hash::rand_core::OsRng as SaltRng;
    if !s.prefs().await?.password_reset {
        return Err(ServiceError::Disabled.into());
    }
    let d = digest(&v.token)?;
    if !pwok(&v.password) {
        return Err(bad());
    }
    // Check existence before spending CPU, recheck atomically before committing.
    let authority:Option<bool>=sqlx::query_scalar("SELECT (u.migrated OR u.directory_managed) FROM service_tokens t JOIN users u ON t.user_id=u.id WHERE t.digest=$1 AND t.purpose='reset' AND t.until>now() AND u.email_verified AND t.address=u.email AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date)").bind(&d).fetch_optional(&s.pool).await?;
    let pwd = Zeroizing::new(std::mem::take(&mut v.password));
    match authority {
        Some(true) => return reset_directory(&s, &d, &pwd).await,
        Some(false) => (),
        None => return Err(bad()),
    }
    static HASH: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = HASH
        .try_acquire()
        .map_err(|_| ApiErr(StatusCode::TOO_MANY_REQUESTS, "busy", "处理繁忙，请稍候。"))?;
    let ph = tokio::task::spawn_blocking(move || {
        let _p = permit;
        Argon2::default()
            .hash_password(pwd.as_bytes(), &SaltString::generate(&mut SaltRng))
            .map(|v| v.to_string())
    })
    .await
    .map_err(|_| bad())?
    .map_err(|_| bad())?;
    let mut tx = s.pool.begin().await?;
    let row=sqlx::query("DELETE FROM service_tokens WHERE digest=$1 AND until>now() AND purpose='reset' RETURNING user_id,address").bind(d).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
    let uid = row.get::<i64, _>("user_id");
    let a = row.get::<String, _>("address");
    let result=sqlx::query("UPDATE users SET password_hash=$2,password_changed=true WHERE id=$1 AND email=$3 AND email_verified AND NOT migrated AND NOT directory_managed AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)").bind(uid).bind(ph).bind(&a).execute(&mut *tx).await?;
    if result.rows_affected() != 1 {
        return Err(bad());
    }
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE service_events SET sealed=NULL,stage='superseded' WHERE user_id=$1 AND kind='initial_approval' AND stage IN('pending','awaiting_verification')").bind(uid).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true})))
}
async fn can_reset_directory(s: &ServiceState) -> bool {
    let Some(d) = s.directory_reset.as_ref() else {
        return false;
    };
    tokio::time::timeout(Duration::from_secs(5), d.enabled())
        .await
        .unwrap_or(false)
}
fn directory_unavailable() -> ApiErr {
    ApiErr(
        StatusCode::SERVICE_UNAVAILABLE,
        "directory_unavailable",
        "目录密码重置未获确认。不要反复提交，请联系管理员核对或重新申请链接。",
    )
}
async fn reset_directory(s: &ServiceState, d: &[u8], pwd: &str) -> Out {
    let port = s
        .directory_reset
        .as_ref()
        .ok_or_else(directory_unavailable)?;
    if !can_reset_directory(s).await {
        return Err(directory_unavailable());
    }
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _slot = SLOTS
        .try_acquire()
        .map_err(|_| ApiErr(StatusCode::TOO_MANY_REQUESTS, "busy", "处理繁忙，请稍候。"))?;
    // Consume the email proof BEFORE the external write; ambiguous UDS/LDAP replies must not replay a reset.
    let mut tx = s.pool.begin().await?;
    let r=sqlx::query("DELETE FROM service_tokens t USING users u WHERE t.user_id=u.id AND t.digest=$1 AND t.purpose='reset' AND t.until>now() AND u.email_verified AND u.email=t.address AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date) AND (u.migrated OR u.directory_managed) AND u.uid_number IS NOT NULL RETURNING t.user_id,t.address").bind(d).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
    let uid: i64 = r.get("user_id");
    let addr: String = r.get("address");
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE service_events SET sealed=NULL,stage='superseded' WHERE user_id=$1 AND kind='initial_approval' AND stage IN ('pending','awaiting_verification')").bind(uid).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut tx = s.pool.begin().await?;
    let u=sqlx::query("SELECT username,uid_number FROM users WHERE id=$1 AND email_verified AND email=$2 AND (migrated OR directory_managed) AND state='active' AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date) AND uid_number IS NOT NULL FOR UPDATE").bind(uid).bind(addr).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
    let name: String = u.get("username");
    let num: i64 = u.get("uid_number");
    let done = tokio::time::timeout(Duration::from_secs(27), port.apply(&name, num, pwd))
        .await
        .unwrap_or(false);
    // Invalidate pre-write LDAP login attempts too. A transport timeout can mean that
    // the directory applied the new password but our receipt was lost; do not report success.
    sqlx::query("UPDATE users SET auth_epoch=auth_epoch+1,smb_state='unverified',password_hash=NULL,password_changed=CASE WHEN $2 THEN true ELSE password_changed END WHERE id=$1")
        .bind(uid).bind(done)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id=$1")
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    let (ip,agent)=crate::request_client();
    sqlx::query("INSERT INTO audit(actor_id,action_code,target,source_ip,client) VALUES($1,public.audit_action_code($2::text),$3,$4::text::inet,$5)")
        .bind(uid)
        .bind(if done {
            "directory.password_recovery.applied"
        } else {
            "directory.password_recovery.unconfirmed"
        })
        .bind(uid.to_string())
        .bind(ip).bind(agent).execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if !done {
        return Err(directory_unavailable());
    }
    Ok(Json(json!({"ok":true})))
}
/// Only invoke after a successful, committed first account approval. Never returns a password.
pub async fn initial_after_approval(
    s: &ServiceState,
    application_id: i64,
    user_id: i64,
    initial_password: &str,
) -> crate::Result<()> {
    super::application_mail::apply_proof(s, application_id, user_id).await?;
    let p = s.prefs().await?;
    if !p.approval {
        return Err(ServiceError::Disabled);
    }
    let row=sqlx::query("SELECT u.username,u.email,u.email_verified FROM users u JOIN applications a ON a.owner_id=u.id WHERE a.id=$1 AND a.kind='new' AND a.status='approved' AND NOT u.migrated AND u.id=$2 AND u.state='active' AND NOT u.password_changed").bind(application_id).bind(user_id).fetch_optional(&s.pool).await.map_err(db)?.ok_or(ServiceError::Config)?;
    let username = row.get::<String, _>("username");
    let email = row.get::<String, _>("email");
    let verified = row.get::<bool, _>("email_verified");
    let key = format!("approval:{application_id}");
    let secret = if p.include_initial_password {
        initial_password
    } else {
        ""
    };
    let payload = s.seal(
        &key,
        &json!({"username":username,"initial_password":secret,"url":format!("{}/",s.origin)}),
    )?;
    let stage = if verified {
        "pending"
    } else if p.email_verification {
        "awaiting_verification"
    } else {
        "suppressed"
    };
    let inserted=sqlx::query("INSERT INTO service_events(event_key,user_id,address,kind,sealed,stage,until) VALUES($1,$2,$3,'initial_approval',$4,$5,now()+interval '24 hours') ON CONFLICT DO NOTHING").bind(&key).bind(user_id).bind(&email).bind(if stage=="suppressed"{None}else{Some(payload)}).bind(stage).execute(&s.pool).await.map_err(db)?;
    if inserted.rows_affected() == 0 {
        return Ok(());
    }
    if verified {
        kick(s, &key)
    } else if stage == "awaiting_verification" {
        issue(s, user_id, "initial", &email, &email).await?
    }
    Ok(())
}
pub enum MailEvent<'a> {
    Application { application_id: i64 },
    Decision { application_id: i64 },
    Expiry { user_id: i64, expires_on: &'a str },
}
/// Event arguments are row IDs, never caller-supplied destination addresses or messages.
pub async fn notification_event(s: &ServiceState, event: MailEvent<'_>) -> crate::Result<()> {
    let p = s.prefs().await?;
    let e = match event {
        MailEvent::Application { application_id } => {
            if p.email_verification {
                super::application_mail::request(s, application_id).await?;
            }
            if !p.new_application {
                return Ok(());
            }
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM applications WHERE id=$1)")
                    .bind(application_id)
                    .fetch_one(&s.pool)
                    .await
                    .map_err(db)?;
            if !exists {
                return Ok(());
            }
            let admins=sqlx::query("SELECT id,email FROM users WHERE role='admin' AND state='active' AND email_verified AND (expires_on IS NULL OR expires_on>=(now() AT TIME ZONE 'UTC')::date)").fetch_all(&s.pool).await.map_err(db)?;
            for a in admins {
                let uid: i64 = a.get("id");
                queue(
                    s,
                    &format!("new:{application_id}:{uid}"),
                    uid,
                    &a.get::<String, _>("email"),
                    "new_application",
                    json!({"url":s.origin}),
                )
                .await?
            }
            return Ok(());
        }
        MailEvent::Expiry {
            user_id,
            expires_on,
        } => {
            if !p.expiry {
                return Ok(());
            }
            let row=sqlx::query("SELECT email FROM users WHERE id=$1 AND state='active' AND email_verified AND expires_on::text=$2").bind(user_id).bind(expires_on).fetch_optional(&s.pool).await.map_err(db)?;
            if let Some(r) = row {
                queue(
                    s,
                    &format!("expires:{user_id}:{expires_on}"),
                    user_id,
                    &r.get::<String, _>("email"),
                    "expiry",
                    json!({"url":s.origin,"date":expires_on}),
                )
                .await?
            }
            return Ok(());
        }
        MailEvent::Decision { application_id } => application_id,
    };
    if p.decline {
        super::application_mail::decline(s, e).await?;
    }
    let row=sqlx::query("SELECT a.kind,a.status,a.decision_reason,u.id,u.email,u.expires_on::text AS enddate FROM applications a JOIN users u ON a.owner_id=u.id WHERE a.id=$1 AND a.status<>'pending' AND u.state='active' AND u.email_verified").bind(e).fetch_optional(&s.pool).await.map_err(db)?;
    if let Some(r) = row {
        let renewal = r.get::<String, _>("kind") == "renewal";
        let accepted = r.get::<String, _>("status") == "approved";
        if renewal && p.renewal || !renewal && !accepted && p.decline {
            queue(s,&format!("decision:{e}"),r.get("id"),&r.get::<String,_>("email"),if renewal{"renewal"}else{"decline"},
  json!({"url":s.origin,"date":r.get::<Option<String>,_>("enddate").unwrap_or_else(|| "不限期".into()),"accepted":accepted,"reason":r.get::<Option<String>,_>("decision_reason").unwrap_or_default()})).await?;
        }
    }
    Ok(())
}
async fn queue(
    s: &ServiceState,
    key: &str,
    uid: i64,
    to: &str,
    kind: &str,
    value: Value,
) -> crate::Result<()> {
    let n=sqlx::query("INSERT INTO service_events(event_key,user_id,address,kind,sealed,stage,until) VALUES($1,$2,$3,$4,$5,'pending',now()+interval '24 hours') ON CONFLICT DO NOTHING")
 .bind(key).bind(uid).bind(to).bind(kind).bind(s.seal(key,&value)?).execute(&s.pool).await.map_err(db)?;
    if n.rows_affected() == 1 {
        kick(s, key)
    }
    Ok(())
}
async fn deliver(s: &ServiceState, key: &str) -> crate::Result<()> {
    static SMTP: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let _slot = tokio::time::timeout(Duration::from_secs(3), SMTP.acquire())
        .await
        .map_err(|_| ServiceError::Delivery)?
        .map_err(|_| ServiceError::Delivery)?;
    let p = s.prefs().await?;
    let mailer = s.mailer().await?;
    // At most one SMTP handoff, even across restarts. Acknowledgement loss becomes
    // 'unconfirmed', never an automatic second initial-password send.
    let mut tx = s.pool.begin().await.map_err(db)?;
    let row=sqlx::query("SELECT e.kind,e.address,e.sealed,(u.expires_on IS NOT NULL AND e.event_key=('expires:'||u.id::text||':'||u.expires_on::text)) AS expiry_still_current,coalesce(u.email,'') AS email,coalesce(u.email_verified,false) AS email_verified,coalesce(u.password_changed,true) AS password_changed,a.status AS app_status,m.verified_at IS NOT NULL AS proof_verified,m.address AS proof_address FROM service_events e LEFT JOIN users u ON u.id=e.user_id LEFT JOIN applications a ON a.id=e.application_id LEFT JOIN service_application_emails m ON m.application_id=a.id WHERE e.event_key=$1 AND e.stage='pending' AND e.until>now() AND (u.state='active' OR (e.user_id IS NULL AND a.kind='new' AND lower(a.snapshot->>'email')=m.address)) FOR UPDATE OF e").bind(key).fetch_optional(&mut *tx).await.map_err(db)?;
    let Some(row) = row else { return Ok(()) };
    let addr = row.get::<String, _>("address");
    let kind = row.get::<String, _>("kind");
    let current = row.get::<String, _>("email");
    let verified = row.get::<bool, _>("email_verified");
    let allowed = match kind.as_str() {
        "application_verify" => {
            p.email_verification
                && row.get::<Option<String>, _>("app_status").as_deref() == Some("pending")
                && !row.get::<bool, _>("proof_verified")
                && row.get::<Option<String>, _>("proof_address").as_deref() == Some(addr.as_str())
        }
        "application_decline" => {
            p.decline
                && row.get::<Option<String>, _>("app_status").as_deref() == Some("rejected")
                && row.get::<bool, _>("proof_verified")
                && row.get::<Option<String>, _>("proof_address").as_deref() == Some(addr.as_str())
        }
        "reset" => p.password_reset && verified && addr == current,
        "email" => p.email_verification,
        "initial" => p.email_verification && addr == current,
        "initial_approval" => {
            p.approval && verified && addr == current && !row.get::<bool, _>("password_changed")
        }
        // A queued reminder for an old term must not be sent after a
        // finite account is renewed or made unlimited.
        "expiry" => p.expiry && verified && addr == current && row.get::<bool, _>("expiry_still_current"),
        "renewal" => p.renewal && verified && addr == current,
        "decline" => p.decline && verified && addr == current,
        "new_application" => p.new_application && verified && addr == current,
        _ => false,
    };
    let data = row.get::<Option<Vec<u8>>, _>("sealed");
    sqlx::query("UPDATE service_events SET stage=$2,sealed=NULL WHERE event_key=$1")
        .bind(key)
        .bind(if allowed { "claimed" } else { "suppressed" })
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    if !allowed {
        return Ok(());
    }
    let v: Value = s.open(key, &data.ok_or(ServiceError::Config)?)?;
    let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let url = field("url");
    let t = match kind.as_str() {
        "initial_approval" => Template::InitialApproval {
            username: field("username"),
            initial_password: field("initial_password"),
            login_url: url,
        },
        "application_verify" | "email" | "initial" => Template::VerifyEmail { url },
        "reset" => Template::ResetPassword { url },
        "new_application" => Template::NewApplication { url },
        "expiry" => Template::Expiry {
            expires_on: field("date"),
            url,
        },
        "renewal" => Template::Renewal {
            accepted: v["accepted"].as_bool().unwrap_or(false),
            expires_on: field("date"),
            url,
        },
        "application_decline" | "decline" => Template::Decline {
            reason: field("reason"),
            url,
        },
        _ => return Err(ServiceError::Config),
    };
    let status = mailer.send(&p, t, &addr).await;
    sqlx::query("UPDATE service_events SET stage=$2 WHERE event_key=$1")
        .bind(key)
        .bind(if status.is_ok() {
            "accepted"
        } else {
            "unconfirmed"
        })
        .execute(&s.pool)
        .await
        .map_err(db)?;
    status
}
pub async fn mail_maintenance_tick(s: &ServiceState) -> crate::Result<()> {
    sqlx::query("DELETE FROM service_tokens WHERE until<=now()")
        .execute(&s.pool)
        .await
        .map_err(db)?;
    sqlx::query("UPDATE service_events SET sealed=NULL,stage='expired' WHERE until<=now() AND stage IN('pending','awaiting_verification')").execute(&s.pool).await.map_err(db)?;
    sqlx::query(
        "DELETE FROM service_events WHERE created_at<now()-interval '90 days' AND sealed IS NULL",
    )
    .execute(&s.pool)
    .await
    .map_err(db)?;
    sqlx::query("UPDATE service_events e SET stage='pending' FROM users u WHERE e.user_id=u.id AND e.kind='initial_approval' AND e.stage='awaiting_verification' AND e.until>now() AND u.email_verified AND u.state='active' AND NOT u.password_changed AND lower(e.address)=lower(u.email)").execute(&s.pool).await.map_err(db)?;
    let p = s.prefs().await?;
    if p.expiry {
        let due=sqlx::query("SELECT id,expires_on::text AS d FROM users u WHERE state='active' AND email_verified AND expires_on BETWEEN (now() AT TIME ZONE 'UTC')::date AND (now() AT TIME ZONE 'UTC')::date+7 AND NOT EXISTS(SELECT 1 FROM service_events e WHERE e.event_key='expires:'||u.id::text||':'||u.expires_on::text) ORDER BY expires_on,id LIMIT 30").fetch_all(&s.pool).await.map_err(db)?;
        for r in due {
            notification_event(
                s,
                MailEvent::Expiry {
                    user_id: r.get("id"),
                    expires_on: r.get::<&str, _>("d"),
                },
            )
            .await?
        }
    }
    let jobs:Vec<String>=sqlx::query_scalar("SELECT event_key FROM service_events WHERE stage='pending' AND until>now() ORDER BY created_at LIMIT 24").fetch_all(&s.pool).await.map_err(db)?;
    for k in jobs {
        kick(s, &k)
    }
    Ok(())
}

pub async fn blob_gc_tick(s: &ServiceState) -> crate::Result<()> {
    let gc = sqlx::query("SELECT id,profile_id FROM service_gc ORDER BY created_at LIMIT 20")
        .fetch_all(&s.pool)
        .await
        .map_err(db)?;
    for r in gc {
        let id: Uuid = r.get("id");
        if s.store_by(r.get("profile_id"))
            .await?
            .delete(BlobKey::from_uuid(id))
            .await
            .is_ok()
        {
            sqlx::query("DELETE FROM service_gc WHERE id=$1")
                .bind(id)
                .execute(&s.pool)
                .await
                .map_err(db)?;
        }
    }
    Ok(())
}

pub async fn maintenance_tick(s: &ServiceState) -> crate::Result<()> {
    mail_maintenance_tick(s).await?;
    blob_gc_tick(s).await
}

/// Handoff result ("accepted") is acknowledgement by the configured SMTP relay,
/// not proof of final inbox delivery. No message body, token, or recipient exposed.
pub(super) async fn notification_state(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(id): Path<i64>,
) -> Out {
    admin(x)?;
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM applications WHERE id=$1")
        .bind(id)
        .fetch_optional(&s.pool)
        .await?;
    let k = kind.ok_or_else(missing)?;
    let keys = vec![format!("approval:{id}"), format!("decision:{id}")];
    let row=sqlx::query("SELECT kind,stage,created_at FROM service_events WHERE event_key=ANY($1) ORDER BY created_at DESC LIMIT 1").bind(keys).fetch_optional(&s.pool).await?;
    let p = s.prefs().await?;
    Ok(Json(match row {
        Some(r) => {
            json!({"kind":r.get::<String,_>("kind"),"stage":r.get::<String,_>("stage"),"created_at":r.get::<chrono::DateTime<chrono::Utc>,_>("created_at")})
        }
        None => {
            json!({"kind":k,"stage":if (k=="new"&&!p.approval)||(k=="renewal"&&!p.renewal){"disabled"}else{"not_queued"}})
        }
    }))
}

/// Only pending jobs and unverified mailbox challenges may be retried. An
/// uncertain SMTP submission cannot safely be repeated, especially a password.
pub(super) async fn retry_notification(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(id): Path<i64>,
) -> Out {
    let a = admin(x)?;
    let k = format!("approval:{id}");
    let row=sqlx::query("SELECT e.stage,e.address,e.user_id,u.email,u.email_verified FROM service_events e JOIN users u ON u.id=e.user_id WHERE e.event_key=$1 AND e.until>now() AND u.state='active' AND NOT u.migrated AND NOT u.password_changed").bind(&k).fetch_optional(&s.pool).await?.ok_or_else(missing)?;
    let stage: String = row.get("stage");
    let address: String = row.get("address");
    if !address.eq_ignore_ascii_case(row.get::<&str, _>("email")) {
        return Err(missing());
    }
    if stage == "awaiting_verification" && !row.get::<bool, _>("email_verified") {
        let uid: i64 = row.get("user_id");
        issue(&s, uid, "initial", &address, &address).await?;
    } else if stage == "pending" {
        kick(&s, &k)
    } else {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "not_retryable",
            "邮件可能已发出，不会重复发送初始密码。",
        ));
    }
    audit(&s, a.user_id, "notification.retry", &id.to_string()).await?;
    Ok(Json(json!({"ok":true})))
}
