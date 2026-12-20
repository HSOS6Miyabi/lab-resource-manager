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
    let days = v
        .get("valid_days")
        .map(|v| {
            v.as_i64()
                .filter(|d| (1..=90).contains(d))
                .ok_or_else(|| Error::bad("有效天数应为 1–90 天"))
        })
        .transpose()?
        .unwrap_or(7);
    let mut tx = s.pool.begin().await?;
    management::check_actor(&mut tx, sc).await?;
    let name: String = sqlx::query_scalar("SELECT name FROM departments WHERE id=$1 FOR SHARE")
        .bind(dep)
        .fetch_one(&mut *tx)
        .await?;
    let t = token();
    let(id,expires):(i64,DateTime<Utc>)=sqlx::query_as("INSERT INTO invitations(digest,department_id,created_by,expires_at,lab_id) VALUES($1,$2,$3,now()+$4::double precision*interval '1 day',$5) RETURNING id,expires_at").bind(digest(&t)).bind(dep).bind(sc.actor()).bind(days as f64).bind(sc.lab()).fetch_one(&mut *tx).await?;
    #[cfg(feature="services")]
    {
        let suggestions = v.get("suggestions").filter(|x| x.is_object() && x.to_string().len() <= 1024).cloned().unwrap_or(json!({}));
        let sealed = s.svc.seal_invitation(id, &json!({"token":t,"suggestions":suggestions})).map_err(|_|Error::internal())?;
        sqlx::query("UPDATE invitations SET sealed_link=$1 WHERE id=$2").bind(sealed).bind(id).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO audit(actor_id,action,target,department_id) VALUES($1,'invitation.created',$2,$3)").bind(sc.actor()).bind(id.to_string()).bind(dep).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"token":t,"url":format!("{}#apply={}",site.root_url(),t),"department_id":dep,"department_name":name,"lab_id":sc.lab(),"expires_at":expires}),
    ))
}
pub async fn checked(
    tx: &mut Tx<'_>,
    t: Option<&str>,
) -> Result<(i64, i64, String, DateTime<Utc>, Option<i64>), Error> {
    let t = t
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| Error::new(403, "invite_required", "请使用管理员提供的邀请链接"))?;
    let row:Option<(i64,i64,String,DateTime<Utc>,bool,bool,Option<i64>)>=sqlx::query_as("SELECT i.id,i.department_id,d.name,i.expires_at,i.expires_at<=now(),i.revoked_at IS NOT NULL,i.lab_id FROM invitations i JOIN departments d ON d.id=i.department_id WHERE i.digest=$1 FOR UPDATE OF i").bind(digest(t)).fetch_optional(&mut **tx).await?;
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
    let (_, dep, name, exp, lab) = checked(&mut tx, v["token"].as_str()).await?;
    let labs:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'name',name) FROM labs WHERE active AND department_id=$1 AND ($2::bigint IS NULL OR id=$2) ORDER BY display_order,name,id").bind(dep).bind(lab).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"email_policy":policy,"department_id":dep,"department_name":name,"lab_id":lab,"labs":labs,"expires_at":exp}),
    ))
}
pub async fn revoke(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    let sc = management_scope(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    management::check_actor(&mut tx, sc).await?;
    let d:i64=sqlx::query_scalar("DELETE FROM invitations WHERE id=$1 AND ($2::bigint IS NULL OR department_id=$2) AND ($3::bigint IS NULL OR lab_id=$3) RETURNING department_id").bind(id).bind(sc.department()).bind(sc.lab()).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO audit(actor_id,action,target,department_id) VALUES($1,'invitation.revoked',$2,$3)").bind(sc.actor()).bind(id.to_string()).bind(d).execute(&mut *tx).await?;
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

pub async fn verify_address(State(s):State<App>, ConnectInfo(ip):ConnectInfo<SocketAddr>, Json(v):J) -> R {
    use rand::Rng;
    let address=txt(&v,"email",254)?.to_lowercase();
    if !email(&address) || address.contains([',',';','<','>']) {return Err(Error::bad("邮箱格式无效"));}
    throttle(&s,format!("invite-email:{}",ip.ip()),40,600)?;
    let mut tx=s.pool.begin().await?;
    let (id,_,_,_,_)=checked(&mut tx,v["token"].as_str()).await?;
    let policy:String=sqlx::query_scalar("SELECT invite_email_policy FROM settings WHERE id=1").fetch_one(&mut *tx).await?;
    if policy!="before" {return Err(Error::conflict("验证方式已调整，请重新打开邀请链接"));}
    if let Some(code)=v["code"].as_str() {
        let valid:Option<bool>=sqlx::query_scalar(
            "UPDATE invitation_email_checks SET attempts=attempts+1 WHERE invitation_id=$1 AND address=$2
             AND proof IS NULL AND attempts<5 AND valid_until>now() RETURNING challenge=$3")
            .bind(id).bind(&address).bind(digest(code)).fetch_optional(&mut *tx).await?;
        if valid!=Some(true) {
            tx.commit().await?;
            return Err(Error::bad("验证码错误或已失效，请重试或重新发送"));
        }
        let proof=token();
        sqlx::query("UPDATE invitation_email_checks SET proof=$3,valid_until=now()+interval '1 hour' WHERE invitation_id=$1 AND address=$2")
            .bind(id).bind(&address).bind(digest(&proof)).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(Json(json!({"proof":proof,"email":address})));
    }
    throttle(&s,format!("invite-send:{address}"),5,3600)?;
    let code=format!("{:08}",rand::thread_rng().gen_range(0..100_000_000u32));
    let sent=sqlx::query("INSERT INTO invitation_email_checks(invitation_id,address,challenge,valid_until)
        VALUES($1,$2,$3,now()+interval '10 minutes') ON CONFLICT(invitation_id,address) DO UPDATE
        SET challenge=$3,proof=NULL,attempts=0,sent_at=now(),valid_until=excluded.valid_until
        WHERE invitation_email_checks.sent_at<now()-interval '60 seconds'")
        .bind(id).bind(&address).bind(digest(&code)).execute(&mut *tx).await?;
    if sent.rows_affected()==0 {return Err(Error::bad("请在 60 秒后重新发送"));}
    tx.commit().await?;
    #[cfg(feature="services")]
    {
        s.svc.send_invite_code(&address,&code).await.map_err(|_|Error::new(503,"mail_failed","验证码发送失败，请联系管理员检查邮件设置"))?;
        Ok(ok())
    }
    #[cfg(not(feature="services"))]
    Err(Error::bad("邮件服务未启用"))
}
