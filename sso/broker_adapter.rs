use super::*;
use lab_sso::provision;
use serde_json::Value;

/// Management credentials are write-only and bound to the exact active issuer.
pub(super) async fn settings(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let (issuer,enabled,id,set):(String,bool,String,bool)=sqlx::query_as("SELECT p.issuer,coalesce(b.enabled,false),coalesce(b.service_client_id,''),b.secret_cipher IS NOT NULL FROM oidc_provider p LEFT JOIN sso_broker_admin b ON b.id=1 AND b.issuer=p.issuer WHERE p.id=1").fetch_one(&s.pool).await?;
    Ok(Json(
        json!({"issuer":issuer,"enabled":enabled,"service_client_id":id,"secret_set":set}),
    ))
}
pub(super) async fn save_settings(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let on = v["enabled"]
        .as_bool()
        .ok_or_else(|| Error::bad("请指定是否启用代建"))?;
    let mut tx = s.pool.begin().await?;
    let (issuer, pe): (String, bool) =
        sqlx::query_as("SELECT issuer, enabled FROM oidc_provider WHERE id=1 FOR SHARE")
            .fetch_one(&mut *tx)
            .await?;
    if on && (!pe || !provision::validate_issuer(&issuer, !s.secure)) {
        return Err(Error::bad(
            "请先启用本 realm 的 Keycloak OIDC；不可使用 master realm",
        ));
    }
    let old: Option<(String, String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT issuer,service_client_id,secret_cipher FROM sso_broker_admin WHERE id=1 FOR UPDATE",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let id = v["service_client_id"].as_str().unwrap_or("").trim();
    if id.len() > 256 || id.chars().any(char::is_control) || (on && id.is_empty()) {
        return Err(Error::bad("需填写专用服务账户客户端 ID"));
    }
    let new = v["service_client_secret"]
        .as_str()
        .filter(|s| !s.is_empty());
    if new.is_some_and(|s| s.len() > 4096) {
        return Err(Error::bad("密钥过长"));
    }
    let cipher = if !on {
        None
    } else if let Some(raw) = new {
        Some(s.svc.seal_sso_secret(raw).map_err(|_| Error::internal())?)
    } else {
        old.and_then(|(oi, oc, ct)| if oi == issuer && oc == id { ct } else { None })
    };
    if on && cipher.is_none() {
        return Err(Error::bad("启用或切换客户端需填写密钥"));
    }
    sqlx::query("INSERT INTO sso_broker_admin(id,issuer,enabled,service_client_id,secret_cipher) VALUES(1,$1,$2,$3,$4) ON CONFLICT(id) DO UPDATE SET issuer=excluded.issuer, enabled=excluded.enabled,service_client_id=excluded.service_client_id,secret_cipher=excluded.secret_cipher,generation=sso_broker_admin.generation+1").bind(issuer).bind(on).bind(id).bind(cipher).execute(&mut *tx).await?;
    audit(
        &mut tx,
        Some(who),
        "sso.broker.configuration.changed",
        "realm",
    )
    .await?;
    tx.commit().await?;
    Ok(ok())
}
pub(super) async fn register(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
    Json(v): J,
) -> R {
    let who = administrator(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    let (issuer,sc,scipher,gen):(String,String,Vec<u8>,i64)=sqlx::query_as("SELECT b.issuer,b.service_client_id,b.secret_cipher,b.generation FROM sso_broker_admin b JOIN oidc_provider p ON p.id=1 AND p.enabled AND p.issuer=b.issuer WHERE b.id=1 AND b.enabled FOR SHARE").fetch_optional(&mut *tx).await?.ok_or_else(||Error::bad("请先启用身份提供方的客户端代建设置"))?;
    let name: String = sqlx::query_scalar(
        "SELECT name FROM resources WHERE id=$1 AND active AND kind='application' FOR SHARE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    let proto = txt(&v, "protocol", 16)?;
    let reg = lab_sso::broker::registration(
        id,
        &name,
        proto,
        txt(&v, "callback_url", 2048)?,
        v["entity_id"].as_str(),
        v["sp_certificate"].as_str(),
        &token(),
        !s.secure,
    )
    .map_err(|_| Error::bad("应用的协议、回调或签名证书无效"))?;
    let mut public = reg.clone();
    public
        .as_object_mut()
        .ok_or_else(Error::internal)?
        .remove("secret");
    let spec = digest(&public.to_string());
    let client = reg["clientId"].as_str().ok_or_else(Error::internal)?;
    let cipher = s
        .svc
        .seal_sso_secret(&reg.to_string())
        .map_err(|_| Error::internal())?;
    sqlx::query("INSERT INTO sso_broker_registration(resource_id,issuer,protocol,client_id,request_hash,owner_marker,pending_cipher) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING").bind(id).bind(&issuer).bind(proto).bind(client).bind(&spec).bind(token()).bind(cipher).execute(&mut *tx).await?;
    let (hash,owner,ct,done):(Vec<u8>,String,Option<Vec<u8>>,bool)=sqlx::query_as("SELECT request_hash,owner_marker,pending_cipher,registered FROM sso_broker_registration WHERE resource_id=$1 AND issuer=$2 AND protocol=$3 FOR UPDATE").bind(id).bind(&issuer).bind(proto).fetch_one(&mut *tx).await?;
    if hash != spec {
        return Err(Error::new(
            409,
            "broker_spec",
            "此资源已有不同注册配置；不会覆盖已有客户端",
        ));
    }
    if done {
        return Ok(Json(
            json!({"status":"already_registered","client_id":client}),
        ));
    }
    let ct = ct.ok_or_else(Error::internal)?;
    tx.commit().await?;
    let raw = s.svc.open_sso_secret(&ct).map_err(|_| Error::internal())?;
    let payload: Value = serde_json::from_str(&raw).map_err(|_| Error::internal())?;
    let secret = s
        .svc
        .open_sso_secret(&scipher)
        .map_err(|_| Error::internal())?;
    provision::create(&issuer, !s.secure, &sc, &secret, &payload, &owner)
        .await
        .map_err(|e| match e {
            provision::Error::Conflict => Error::new(
                409,
                "broker_conflict",
                "Keycloak 已有同名客户端或无法确认归属；未覆盖",
            ),
            provision::Error::Permission => Error::new(
                403,
                "broker_permission",
                "Keycloak 拒绝专用服务账户代建；检查服务角色以及已认证注册策略允许的协议映射",
            ),
            provision::Error::Config => {
                Error::bad("Keycloak realm 或注册参数不被接受，请核对回调、证书和注册策略")
            }
            provision::Error::Provider => Error::new(
                502,
                "broker_provider",
                "Keycloak 请求未确认；可安全重试同一配置",
            ),
        })?;
    let mut tx = s.pool.begin().await?;
    let current:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sso_broker_admin b JOIN oidc_provider p ON p.id=1 AND p.enabled AND p.issuer=b.issuer WHERE b.id=1 AND b.enabled AND b.generation=$1 AND b.issuer=$2)").bind(gen).bind(&issuer).fetch_one(&mut *tx).await?;
    if !current {
        return Err(Error::new(
            409,
            "broker_changed",
            "操作期间更改了提供方设置；远端可能已创建，未覆盖",
        ));
    }
    let n=sqlx::query("UPDATE sso_broker_registration SET registered=true,pending_cipher=NULL WHERE resource_id=$1 AND issuer=$2 AND protocol=$3 AND NOT registered").bind(id).bind(&issuer).bind(proto).execute(&mut *tx).await?.rows_affected();
    if n == 1 {
        audit(&mut tx, Some(who), "sso.broker.client.created", id).await?;
    }
    tx.commit().await?;
    let mut out = json!({"status":if n==1{"created"}else{"already_registered"},"client_id":client});
    if n == 1 {
        if let Some(secret) = payload["secret"].as_str() {
            out["client_secret"] = json!(secret)
        }
    }
    Ok(Json(out))
}
