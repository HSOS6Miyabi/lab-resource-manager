use super::account::kick;
use super::*;
pub(super) async fn request(s: &ServiceState, id: i64) -> crate::Result<()> {
    if s.setting::<SmtpConfig>("smtp").await?.is_none() {return Ok(());}
    let addr:Option<String>=sqlx::query_scalar("SELECT lower(trim(snapshot->>'email')) FROM applications WHERE id=$1 AND kind='new' AND status='pending' AND coalesce(snapshot->>'email_policy','self') IN ('self','required')").bind(id).fetch_optional(&s.pool).await.map_err(db)?.flatten();
    let Some(addr)=addr else {return Ok(())};
    s.send_verification("application",id,&addr,0,&format!("{}/#verify_email=",s.origin)).await
}
pub(super) async fn confirm(s: &ServiceState, id:i64, addr:&str) -> A<()> {
    let mut tx = s.pool.begin().await?;
    let r=sqlx::query("SELECT owner_id FROM applications WHERE id=$1 AND kind='new' AND status IN ('pending','approved') AND lower(snapshot->>'email')=$2 FOR UPDATE")
        .bind(id).bind(addr).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
    let added=sqlx::query("INSERT INTO service_application_emails(application_id,address,until,verified_at) VALUES($1,$2,now(),now()) ON CONFLICT DO NOTHING")
        .bind(id).bind(addr).execute(&mut *tx).await?;
    if added.rows_affected()!=1 {return Err(bad());}
    let mut jobs = Vec::<String>::new();
    if let Some(uid) = r.get::<Option<i64>, _>("owner_id") {
        let upd=sqlx::query("UPDATE users SET email_verified=true WHERE id=$1 AND lower(email)=$2 AND state='active' AND NOT migrated AND email_revision=0 AND NOT email_verified").bind(uid).bind(addr).execute(&mut *tx).await?;
        if upd.rows_affected()!=1 {return Err(bad());}
        jobs=sqlx::query_scalar("UPDATE service_events SET stage='pending' WHERE user_id=$1 AND kind='initial_approval' AND stage='awaiting_verification' AND lower(address)=$2 AND until>now() RETURNING event_key").bind(uid).bind(addr).fetch_all(&mut *tx).await?;
    }
    tx.commit().await?;
    for k in jobs {kick(s,&k)}
    Ok(())
}
pub(super) async fn apply_proof(s: &ServiceState, id: i64, uid: i64) -> crate::Result<()> {
    sqlx::query("UPDATE users u SET email_verified=true FROM applications a JOIN service_application_emails m ON m.application_id=a.id AND m.verified_at IS NOT NULL WHERE u.id=$2 AND a.id=$1 AND a.owner_id=u.id AND a.kind='new' AND a.status='approved' AND m.address=lower(u.email) AND m.address=lower(a.snapshot->>'email') AND NOT u.migrated AND NOT u.email_verified AND u.email_revision=0")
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
