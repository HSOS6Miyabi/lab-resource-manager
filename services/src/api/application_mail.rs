use super::account::{kick, secret};
use super::*;
use sha2::{Digest, Sha256};
/// Bind mailbox ownership to one immutable public application, not to a global address.
pub(super) async fn request(s: &ServiceState, id: i64) -> crate::Result<()> {
    if s.setting::<SmtpConfig>("smtp").await?.is_none() {
        return Ok(());
    }
    let mut tx = s.pool.begin().await.map_err(db)?;
    let addr:Option<String>=sqlx::query_scalar("SELECT lower(trim(snapshot->>'email')) FROM applications WHERE id=$1 AND kind='new' AND status='pending' AND coalesce(snapshot->>'email_policy','self') IN ('self','required')").bind(id).fetch_optional(&mut *tx).await.map_err(db)?.flatten();
    let Some(addr) = addr else { return Ok(()) };
    if addr.parse::<lettre::Address>().is_err() {
        return Ok(());
    }
    let token = secret();
    let digest = Sha256::digest(token.as_bytes()).to_vec();
    let changed=sqlx::query("INSERT INTO service_application_emails(application_id,address,digest,until) VALUES($1,$2,$3,now()+interval '24 hours') ON CONFLICT DO NOTHING").bind(id).bind(&addr).bind(digest).execute(&mut *tx).await.map_err(db)?;
    if changed.rows_affected() == 0 {
        return Ok(());
    }
    let k = format!("presubmit:{id}");
    let enc = s.seal(
        &k,
        &json!({"url":format!("{}/#verify_email={}",s.origin,token.as_str())}),
    )?;
    sqlx::query("INSERT INTO service_events(event_key,application_id,address,kind,sealed,stage,until)VALUES($1,$2,$3,'application_verify',$4,'pending',now()+interval '24 hours') ON CONFLICT DO NOTHING").bind(&k).bind(id).bind(&addr).bind(enc).execute(&mut *tx).await.map_err(db)?;
    tx.commit().await.map_err(db)?;
    kick(s, &k);
    Ok(())
}
pub(super) async fn confirm(s: &ServiceState, d: &[u8]) -> A<bool> {
    let mut tx = s.pool.begin().await?;
    let row=sqlx::query("UPDATE service_application_emails m SET verified_at=now(),digest=NULL FROM applications a WHERE a.id=m.application_id AND a.kind='new' AND a.status IN ('pending','approved') AND lower(a.snapshot->>'email')=m.address AND m.digest=$1 AND m.verified_at IS NULL AND m.until>now() RETURNING m.application_id,m.address,a.owner_id,a.status").bind(d).fetch_optional(&mut *tx).await?;
    let Some(r) = row else { return Ok(false) };
    let mut jobs = Vec::<String>::new();
    if let Some(uid) = r.get::<Option<i64>, _>("owner_id") {
        let addr = r.get::<String, _>("address");
        let upd=sqlx::query("UPDATE users SET email_verified=true WHERE id=$1 AND lower(email)=$2 AND state='active' AND NOT migrated").bind(uid).bind(&addr).execute(&mut *tx).await?;
        if upd.rows_affected() == 1 {
            sqlx::query("DELETE FROM service_tokens WHERE user_id=$1 AND purpose='initial'")
                .bind(uid)
                .execute(&mut *tx)
                .await?;
            jobs=sqlx::query_scalar("UPDATE service_events SET stage='pending' WHERE user_id=$1 AND kind='initial_approval' AND stage='awaiting_verification' AND lower(address)=$2 AND until>now() RETURNING event_key").bind(uid).bind(&addr).fetch_all(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    for k in jobs {
        kick(s, &k)
    }
    Ok(true)
}
pub(super) async fn apply_proof(s: &ServiceState, id: i64, uid: i64) -> crate::Result<()> {
    sqlx::query("UPDATE users u SET email_verified=true FROM applications a JOIN service_application_emails m ON m.application_id=a.id AND m.verified_at IS NOT NULL WHERE u.id=$2 AND a.id=$1 AND a.owner_id=u.id AND a.kind='new' AND a.status='approved' AND m.address=lower(u.email) AND m.address=lower(a.snapshot->>'email') AND NOT u.migrated AND NOT u.email_verified")
 .bind(id).bind(uid).execute(&s.pool).await.map_err(db)?;
    Ok(())
}
pub(super) async fn decline(s: &ServiceState, id: i64) -> crate::Result<()> {
    let r=sqlx::query("SELECT m.address,a.decision_reason FROM applications a JOIN service_application_emails m ON m.application_id=a.id AND m.verified_at IS NOT NULL WHERE a.id=$1 AND a.kind='new' AND a.status='rejected' AND a.owner_id IS NULL AND m.address=lower(a.snapshot->>'email')").bind(id).fetch_optional(&s.pool).await.map_err(db)?;
    if let Some(r) = r {
        let k = format!("decision:{id}");
        let enc=s.seal(&k,&json!({"url":s.origin,"reason":r.get::<Option<String>,_>("decision_reason").unwrap_or_default()}))?;
        let res=sqlx::query("INSERT INTO service_events(event_key,application_id,address,kind,sealed,stage,until)VALUES($1,$2,$3,'application_decline',$4,'pending',now()+interval '24 hours') ON CONFLICT DO NOTHING").bind(&k).bind(id).bind(r.get::<String,_>("address")).bind(enc).execute(&s.pool).await.map_err(db)?;
        if res.rows_affected() == 1 {
            kick(s, &k)
        }
    }
    Ok(())
}
