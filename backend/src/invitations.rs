use crate::{admin::department_input, core::*, management};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::HeaderMap,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::net::SocketAddr;
pub async fn create(
    State(s): State<App>,
    Extension(site): Extension<crate::sites::Site>,
    h: HeaderMap,
    Json(v): J,
) -> R {
    let sc = management_scope(&s, &h).await?;
    let dep = management::new_dep(sc, &v)?.ok_or_else(|| Error::bad("请选择邀请所属部门"))?;
    let expires = match (v.get("permanent"), v.get("valid_days")) {
        (Some(Value::Bool(true)), None) => None,
        (None | Some(Value::Bool(false)), days) => {
            let days = days.map_or(Some(7), Value::as_u64).filter(|d| *d > 0)
                .ok_or_else(|| Error::bad("有效天数应为正整数"))?;
            Some(Utc::now().checked_add_days(chrono::Days::new(days))
                .ok_or_else(|| Error::bad("到期日期超出可用范围，请选择永久有效"))?)
        }
        _ => return Err(Error::bad("请选择永久有效或指定有效天数")),
    };
    let mut tx = s.pool.begin().await?;
    management::check_actor(&mut tx, sc).await?;
    let name: String = sqlx::query_scalar("SELECT name FROM departments WHERE id=$1 FOR SHARE")
        .bind(dep)
        .fetch_one(&mut *tx)
        .await?;
    let t = token();
    let id:i64=sqlx::query_scalar("INSERT INTO invitations(digest,department_id,created_by,expires_at,lab_id) VALUES($1,$2,$3,$4,$5) RETURNING id").bind(digest(&t)).bind(dep).bind(sc.actor()).bind(expires).bind(sc.lab()).fetch_one(&mut *tx).await?;
    #[cfg(feature="services")]
    {
        let suggestions = v.get("suggestions").filter(|x| x.is_object() && x.to_string().len() <= 1024).cloned().unwrap_or(json!({}));
        let sealed = s.svc.seal_invitation(id, &json!({"token":t,"suggestions":suggestions})).map_err(|_|Error::internal())?;
        sqlx::query("UPDATE invitations SET sealed_link=$1 WHERE id=$2").bind(sealed).bind(id).execute(&mut *tx).await?;
    }
    let (ip,agent)=crate::client::request_client();
    sqlx::query("INSERT INTO audit(actor_id,action_code,target,department_id,source_ip,client) VALUES($1,public.audit_action_code('invitation.created'),$2,$3,$4::text::inet,$5)").bind(sc.actor()).bind(id.to_string()).bind(dep).bind(ip).bind(agent).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"token":t,"url":format!("{}#apply={}",site.root_url(),t),"department_id":dep,"department_name":name,"lab_id":sc.lab(),"expires_at":expires}),
    ))
}
pub async fn checked(
    tx: &mut Tx<'_>,
    t: Option<&str>,
) -> Result<(i64, i64, String, Option<DateTime<Utc>>, Option<i64>), Error> {
    let t = t
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| Error::new(403, "invite_required", "请使用管理员提供的邀请链接"))?;
    let row:Option<(i64,i64,String,Option<DateTime<Utc>>,bool,bool,Option<i64>)>=sqlx::query_as("SELECT i.id,i.department_id,d.name,i.expires_at,coalesce(i.expires_at<=now(),false),i.revoked_at IS NOT NULL,i.lab_id FROM invitations i JOIN departments d ON d.id=i.department_id WHERE i.digest=$1 FOR UPDATE OF i").bind(digest(t)).fetch_optional(&mut **tx).await?;
    let (id,d,n,e,expired,revoked,lab)=row.ok_or_else(||Error::new(410,"invite_invalid","邀请链接无效"))?;
    if revoked {return Err(Error::new(410,"invite_revoked","邀请链接已撤销"));}
    if expired {return Err(Error::new(410,"invite_expired","邀请链接已过期"));}
    if let Some(lab)=lab {
        let found:Option<i64>=sqlx::query_scalar("SELECT id FROM labs WHERE id=$1 AND department_id=$2 AND active FOR SHARE")
            .bind(lab).bind(d).fetch_optional(&mut **tx).await?;
        if found.is_none(){return Err(Error::new(410,"invite_lab_inactive","邀请所属课题组已停用或变更"));}
    }
    Ok((id,d,n,e,lab))

}
pub async fn resolve(
    State(s): State<App>,
    ConnectInfo(ip): ConnectInfo<SocketAddr>,
    Json(v): J,
) -> R {
    throttle(&s, format!("invite:{}", ip.ip()), 180, 60)?;
    let mut tx = s.pool.begin().await?;
    let policy:String=sqlx::query_scalar("SELECT invite_email_policy FROM settings WHERE id=1").fetch_one(&mut *tx).await?;
    let (id, dep, name, exp, lab) = checked(&mut tx, v["token"].as_str()).await?;
    let mut result=json!({"email_policy":policy,"department_id":dep,"department_name":name,"lab_id":lab,"expires_at":exp});
    #[cfg(feature="services")]
    if let Some(raw)=v["proof"].as_str() {
        let proof=s.svc.email_proof(raw).ok().filter(|p|p.purpose=="invite" && p.id==id)
            .ok_or_else(||Error::bad("邮箱验证链接已失效，请重新发送"))?;
        result["verified_email"]=json!(proof.address);
        let sealed:Option<Vec<u8>>=sqlx::query_scalar("SELECT sealed_link FROM invitations WHERE id=$1").bind(id).fetch_one(&mut *tx).await?;
        if let Some(data)=sealed {
            let saved=s.svc.open_invitation(id,&data).map_err(|_|Error::internal())?;
            result["suggestions"]=saved["suggestions"].clone();
        }
    }
    let labs:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'name',name) FROM labs WHERE active AND department_id=$1 AND ($2::bigint IS NULL OR id=$2) ORDER BY display_order,name,id").bind(dep).bind(lab).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    result["labs"]=json!(labs);
    Ok(Json(result))
}
pub async fn revoke(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let sc = management_scope(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    management::check_actor(&mut tx, sc).await?;
    let d:i64=sqlx::query_scalar("DELETE FROM invitations WHERE id=$1 AND ($2::bigint IS NULL OR department_id=$2) AND ($3::bigint IS NULL OR lab_id=$3) RETURNING department_id").bind(id).bind(sc.department()).bind(sc.lab()).fetch_one(&mut *tx).await?;
    let (ip,agent)=crate::client::request_client();
    sqlx::query("INSERT INTO audit(actor_id,action_code,target,department_id,source_ip,client) VALUES($1,public.audit_action_code('invitation.revoked'),$2,$3,$4::text::inet,$5)").bind(sc.actor()).bind(id.to_string()).bind(d).bind(ip).bind(agent).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(ok())
}
pub async fn preference(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let id = administrator(&s, &h).await?;
    if !v
        .as_object()
        .is_some_and(|o| o.len() == 1 && o.contains_key("preferred_department_id"))
    {
        return Err(Error::bad("仅可设置显示偏好"));
    }
    let d = department_input(&json!({"department_id":v["preferred_department_id"]}))?;
    sqlx::query("UPDATE users SET department_id=$1 WHERE id=$2 AND role='admin' RETURNING id")
        .bind(d)
        .bind(id)
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(user_json(&s, id).await?))
}
pub async fn member_labs(State(s): State<App>, h: HeaderMap) -> R {
    let (id, _) = actor(&s, &h).await?;
    let labs:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',l.id,'name',l.name) FROM labs l JOIN users u ON l.department_id = lab_membership(u.role,u.department_id) WHERE u.id=$1 AND l.active ORDER BY l.display_order,l.name,l.id").bind(id).fetch_all(&s.pool).await?;
    Ok(list(labs))
}

pub async fn verify_address(State(s):State<App>, Extension(site):Extension<crate::sites::Site>, ConnectInfo(ip):ConnectInfo<SocketAddr>, Json(v):J) -> R {

    let address=txt(&v,"email",254)?.to_lowercase();
    if !email(&address) || address.contains([',',';','<','>']) {return Err(Error::bad("邮箱格式无效"));}
    throttle(&s,format!("invite-email:{}",ip.ip()),40,600)?;
    let mut tx=s.pool.begin().await?;
    let (id,_,_,_,_)=checked(&mut tx,v["token"].as_str()).await?;
    let policy:String=sqlx::query_scalar("SELECT invite_email_policy FROM settings WHERE id=1").fetch_one(&mut *tx).await?;
    if policy!="before" {return Err(Error::conflict("验证方式已调整，请重新打开邀请链接"));}
    tx.commit().await?;
    throttle(&s,format!("invite-send:{address}"),5,3600)?;
    #[cfg(feature="services")]
    {
        let prefix=format!("{}#apply={}&proof=",site.root_url(),v["token"].as_str().unwrap_or_default());
        s.svc.send_verification("invite",id,&address,0,None,&prefix).await.map_err(|e|match e {
            lab_services::ServiceError::Disabled=>Error::new(429,"rate_limited","请稍后再发送验证邮件"),
            _=>Error::new(503,"mail_failed","验证邮件发送失败，请联系管理员检查邮件设置"),
        })?;
        Ok(ok())
    }
    #[cfg(not(feature="services"))]
    Err(Error::bad("邮件服务未启用"))
}
