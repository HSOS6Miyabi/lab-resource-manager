//! Portal-native password policy. Directory-managed users have their own authority.
use crate::core::*;
use axum::{extract::{Path,State},http::HeaderMap,Json};
use serde_json::Value;

pub fn required_error()->Error {
    Error::new(403,"password_change_required","请先设置新密码")
}
fn parse_age(v:&Value,allow_zero:bool)->Result<Option<i32>,Error> {
    if v.is_null() { return Ok(None); }
    let min=if allow_zero {0}else{1};
    v.as_i64().filter(|n|(min..=999999).contains(n)).map(|n|Some(n as i32))
       .ok_or_else(||Error::bad("密码有效期必须为有效的天数或空值"))
}
async fn require_provider_migration(tx:&mut Tx<'_>)->Result<(),Error> {
    // Standalone provider migration is explicit and separate from API startup.
    let ready:bool=sqlx::query_scalar("SELECT to_regclass('public.provider_accounts') IS NULL OR to_regclass('public.provider_password_policy_ready') IS NOT NULL")
        .fetch_one(&mut **tx).await?;
    if !ready {return Err(Error::conflict("请先完成独立统一身份提供方的密码策略兼容迁移"));}
    Ok(())
}
pub async fn read_global(State(s):State<App>,h:HeaderMap)->R {
    administrator(&s,&h).await?;
    Ok(Json(sqlx::query_scalar("SELECT jsonb_build_object('password_max_age_days',password_max_age_days,'password_policy_since',password_policy_since) FROM settings WHERE id=1")
        .fetch_one(&s.pool).await?))
}
pub async fn write_global(State(s):State<App>,h:HeaderMap,Json(v):J)->R {
    let who=administrator(&s,&h).await?;
    let value=v.as_object().filter(|o|o.len()==1).and_then(|o|o.get("password_max_age_days"))
        .ok_or_else(||Error::bad("请明确选择密码有效期或不限期"))?;
    let days=parse_age(value,false)?;
    let mut tx=s.pool.begin().await?;
    // Match provisioning's settings->user lock order.
    sqlx::query("SELECT id FROM settings WHERE id=1 FOR UPDATE").fetch_one(&mut *tx).await?;
    crate::management::check_actor(&mut tx,ManagementScope::Global(who)).await?;
    if days.is_some(){require_provider_migration(&mut tx).await?;}
    sqlx::query("UPDATE settings SET password_max_age_days=$1 WHERE id=1 AND password_max_age_days IS DISTINCT FROM $1")
        .bind(days).execute(&mut *tx).await?;
    audit(&mut tx,Some(who),"settings.password_policy_updated",1).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn read_user(State(s):State<App>,h:HeaderMap,Path(id):Path<i64>)->R {
    administrator(&s,&h).await?;
    let data:Value=sqlx::query_scalar(
        "SELECT CASE WHEN u.migrated OR u.directory_managed THEN jsonb_build_object('policy_authority','ldap')
           WHEN u.password_hash IS NULL THEN jsonb_build_object('policy_authority','none')
           ELSE jsonb_build_object('policy_authority','local','password_force_change',u.password_force_change,
             'password_age_override_days',u.password_age_override_days,'password_last_changed_at',u.password_last_changed_at,
             'password_change_required',p.password_change_required,'password_expires_at',p.password_expires_at,
             'password_change_reason',p.password_change_reason) END
         FROM users u LEFT JOIN portal_local_password_status p ON p.id=u.id WHERE u.id=$1 AND u.state<>'deleted'")
        .bind(id).fetch_optional(&s.pool).await?.ok_or_else(Error::missing)?;
    Ok(Json(data))
}
pub async fn write_user(State(s):State<App>,h:HeaderMap,Path(id):Path<i64>,Json(v):J)->R {
    let who=administrator(&s,&h).await?;
    let obj=v.as_object().filter(|o|o.len()==2).ok_or_else(||Error::bad("请明确提交密码策略"))?;
    let force=obj.get("password_force_change").and_then(Value::as_bool).ok_or_else(||Error::bad("请选择是否要求修改密码"))?;
    let days=parse_age(obj.get("password_age_override_days").ok_or_else(||Error::bad("请选择密码期限或继承"))?,true)?;
    let mut tx=s.pool.begin().await?;
    crate::groups::graph_lock(&mut tx).await?;
    crate::management::check_actor(&mut tx,ManagementScope::Global(who)).await?;
    if force||days.is_some_and(|days|days>0){ require_provider_migration(&mut tx).await?; }
    let n=sqlx::query("UPDATE users SET password_force_change=$2,password_age_override_days=$3,
          auth_epoch=CASE WHEN password_force_change IS DISTINCT FROM $2 OR password_age_override_days IS DISTINCT FROM $3 THEN auth_epoch+1 ELSE auth_epoch END
          WHERE id=$1 AND state<>'deleted' AND NOT migrated AND NOT directory_managed AND password_hash IS NOT NULL")
        .bind(id).bind(force).bind(days).execute(&mut *tx).await?.rows_affected();
    if n!=1{return Err(Error::conflict("此账号需使用其目录密码策略，或没有本地密码"));}
    audit(&mut tx,Some(who),"user.password_policy_updated",id).await?;
    tx.commit().await?;
    Ok(ok())
}
