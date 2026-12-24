use crate::{admin, core::*, listing};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::collections::HashMap;

const TOOLS: [(&str, &str); 4] = [
    ("resources", "列出本人可访问的资源与应用"),
    ("applications", "列出管理范围内的申请"),
    (
        "approve",
        "通过管理范围内的申请。新账号需提供用户名和初始密码",
    ),
    ("reject", "拒绝管理范围内的申请并记录原因"),
];

pub fn routes() -> Router<App> {
    Router::new()
        .route("/me/api-keys", get(keys).post(issue))
        .route("/me/api-keys/{id}", delete(revoke))
        .route("/automation/{tool}", post(invoke))
        .route("/openapi.json", get(spec))
        .route("/mcp", post(mcp))
}

async fn keys(State(s): State<App>, h: HeaderMap) -> R {
    let (id, _) = actor(&s, &h).await?;
    Ok(list(sqlx::query_scalar("SELECT jsonb_build_object('id',k.id,'name',k.label,'scopes',k.scopes,'expires_at',k.expires_at)
 FROM portal_api_keys k JOIN users u ON u.id=k.user_id WHERE k.user_id=$1 AND k.expires_at>now()
 AND k.auth_epoch=u.auth_epoch AND k.identity_epoch=u.term_recovery_epoch AND k.site_key=$2 ORDER BY k.id DESC")
 .bind(id).bind(s.sites.resolve(&h).ok_or_else(Error::forbidden)?.key()).fetch_all(&s.pool).await?))
}

async fn issue(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let (id, _) = actor(&s, &h).await?;
    let site = s.sites.resolve(&h).ok_or_else(Error::forbidden)?;
    let name = txt(&v, "name", 80)?;
    let days = v["days"]
        .as_i64()
        .filter(|n| (1..=90).contains(n))
        .ok_or_else(|| Error::bad("有效期为 1 至 90 天"))? as i32;
    let mut scopes: Vec<String> =
        serde_json::from_value(v["scopes"].clone()).map_err(|_| Error::bad("请选择权限"))?;
    scopes.sort();
    scopes.dedup();
    if scopes.is_empty() || scopes.iter().any(|k| !TOOLS.iter().any(|(n, _)| n == k)) {
        return Err(Error::bad("权限无效"));
    }
    let manage = if scopes.iter().any(|n| n != "resources") {
        Some(management_scope(&s, &h).await?)
    } else {
        None
    };
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(scope) = manage {
        crate::management::check_actor(&mut tx, scope).await?;
    }
    let secret = format!("lrm_{}", token());
    let kid:i32=sqlx::query_scalar("INSERT INTO portal_api_keys(user_id,label,token_digest,site_key,auth_epoch,identity_epoch,scopes,expires_at)
 SELECT u.id,$2,$3,$4,u.auth_epoch,u.term_recovery_epoch,$5,now()+make_interval(days=>$6)
 FROM users u JOIN sessions k ON k.user_id=u.id WHERE u.id=$1 AND k.token_digest=$7 AND k.expires_at>now()
 AND (k.site_key=$4 OR (k.site_key IS NULL AND $8)) AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date)
 AND (u.email_verified OR NOT u.require_verified_email)
 AND NOT EXISTS(SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND p.password_change_required)
 AND (SELECT count(*) FROM portal_api_keys WHERE user_id=$1 AND expires_at>now() AND auth_epoch=u.auth_epoch AND identity_epoch=u.term_recovery_epoch)<20 RETURNING id")
 .bind(id).bind(name).bind(digest(&secret)).bind(site.key()).bind(scopes).bind(days)
 .bind(digest(cookie_token(&h,site.cookie_name()).ok_or_else(Error::unauth)?)).bind(s.sites.legacy_root())
 .fetch_optional(&mut *tx).await?.ok_or_else(||Error::conflict("请检查登录状态或撤销多余密钥，每人最多 20 个"))?;
    audit(&mut tx, Some(id), "api.key.created", kid).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":kid,"key":secret})))
}
async fn revoke(State(s): State<App>, h: HeaderMap, Path(kid): Path<i32>) -> R {
    let (id, _) = actor(&s, &h).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("DELETE FROM portal_api_keys WHERE id=$1 AND user_id=$2 RETURNING id")
        .bind(kid)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    audit(&mut tx, Some(id), "api.key.revoked", kid).await?;
    tx.commit().await?;
    Ok(ok())
}

struct Access {
    user: i64,
    key: i32,
    scope: Option<ManagementScope>,
    tools: Vec<String>,
}
impl Access {
    fn allows(&self, n: &str) -> bool {
        self.tools.iter().any(|k| k == n) && (n == "resources" || self.scope.is_some())
    }
}
async fn access(s: &App, h: &HeaderMap) -> Result<Access, Error> {
    let site = s.sites.resolve(h).ok_or_else(Error::forbidden)?;
    let mut headers = h.get_all("authorization").iter();
    let raw = headers
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.starts_with("lrm_") && v.len() == 68 && headers.next().is_none())
        .ok_or_else(Error::unauth)?;
    let (key,user,role,dept,lab,tools):(i32,i64,String,Option<i64>,Option<i64>,Vec<String>)=sqlx::query_as(
 "SELECT k.id,u.id,u.role,u.department_id,l.id,k.scopes FROM portal_api_keys k JOIN users u ON u.id=k.user_id
 LEFT JOIN labs l ON l.id=u.lab_id AND l.department_id=u.department_id AND l.active
 WHERE k.token_digest=$1 AND k.site_key=$2 AND k.expires_at>now() AND k.auth_epoch=u.auth_epoch AND k.identity_epoch=u.term_recovery_epoch
 AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date)
 AND (u.email_verified OR NOT u.require_verified_email)
 AND NOT EXISTS(SELECT 1 FROM portal_local_password_status p WHERE p.id=u.id AND p.password_change_required)")
 .bind(digest(raw)).bind(site.key()).fetch_optional(&s.pool).await?.ok_or_else(Error::unauth)?;
    throttle(s, format!("automation:{user}"), 120, 60)?;
    Ok(Access {
        key,
        user,
        scope: scope_for(user, &role, dept, lab).ok(),
        tools,
    })
}
fn schema(name: &str) -> Value {
    let id = json!({"type":"integer","minimum":1});
    match name {
        "reject" => {
            json!({"type":"object","additionalProperties":false,"properties":{"id":id,"reason":{"type":"string"}},"required":["id","reason"]})
        }
        "approve" => {
            json!({"type":"object","additionalProperties":false,"properties":{"id":id,"username":{"type":"string"},"password":{"type":"string","writeOnly":true},"expires_on":{"type":["string","null"],"format":"date"},"resource_ids":{"type":"array","items":id},"group_ids":{"type":"array","items":id}},"required":["id"]})
        }
        _ => {
            json!({"type":"object","additionalProperties":false,"properties":{"page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":500},"q":{"type":"string"}}})
        }
    }
}
async fn execute(s: App, a: Access, name: &str, v: Value) -> R {
    if !a.allows(name) {
        return Err(Error::forbidden());
    }
    let obj = v.as_object().ok_or_else(|| Error::bad("参数无效"))?;
    let fields = schema(name);
    if obj.keys().any(|k| fields["properties"].get(k).is_none()) {
        return Err(Error::bad("包含未支持的参数"));
    }
    let mut tx = s.pool.begin().await?;
    audit(
        &mut tx,
        Some(a.user),
        "api.key.used",
        format!("{} / {}", a.key, name),
    )
    .await?;
    tx.commit().await?;
    if matches!(name, "resources" | "applications") {
        let mut params = HashMap::new();
        for (k, val) in obj {
            let text = if k == "q" {
                val.as_str().map(str::to_owned)
            } else {
                val.as_u64().map(|n| n.to_string())
            };
            params.insert(k.clone(), text.ok_or_else(|| Error::bad("查询条件无效"))?);
        }
        if name == "resources" {
            return listing::catalog(&s, a.user, params).await;
        }
        return listing::approvals(&s, a.scope.ok_or_else(Error::forbidden)?, params).await;
    }
    let scope = a.scope.ok_or_else(Error::forbidden)?;
    let id = v["id"]
        .as_i64()
        .filter(|i| *i > 0)
        .ok_or_else(|| Error::bad("申请编号无效"))?;
    match name {
        "approve" => admin::approve_scoped(s, scope, id, v).await,
        "reject" => admin::reject_scoped(s, scope, id, v).await,
        _ => Err(Error::missing()),
    }
}
async fn invoke(State(s): State<App>, h: HeaderMap, Path(name): Path<String>, Json(v): J) -> R {
    let a = access(&s, &h).await?;
    execute(s, a, &name, v).await
}
async fn spec(State(s): State<App>, h: HeaderMap) -> R {
    let site = s.sites.resolve(&h).ok_or_else(Error::forbidden)?;
    let mut paths = json!({});
    for (name, description) in TOOLS {
        paths[format!("/automation/{name}")] = json!({"post":{"operationId":name,"summary":description,"requestBody":{"required":true,"content":{"application/json":{"schema":schema(name)}}},"responses":{"200":{"description":"成功","content":{"application/json":{"schema":{"type":"object"}}}},"401":{"description":"密钥无效或已过期"},"403":{"description":"权限不足"}}}});
    }
    Ok(Json(
        json!({"openapi":"3.1.0","info":{"title":"实验室资源中心","version":"1.0"},"servers":[{"url":format!("{}api/v1",site.root_url())}],"paths":paths,"security":[{"personalKey":[]}],"components":{"securitySchemes":{"personalKey":{"type":"http","scheme":"bearer"}}}}),
    ))
}
async fn mcp(State(s): State<App>, h: HeaderMap, Json(v): J) -> Result<Response, Error> {
    let a = access(&s, &h).await?;
    let id = &v["id"];
    let error = |code: i32, message: &str| {
        Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
            .into_response()
    };
    if v["jsonrpc"] != "2.0" || !v["method"].is_string() {
        return Ok(error(-32600, "Invalid Request"));
    }
    if v.get("id").is_none() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    let result = match v["method"].as_str().unwrap() {
        "initialize" => {
            let version = match v["params"]["protocolVersion"].as_str() {
                Some(p @ ("2025-03-26" | "2025-06-18" | "2025-11-25")) => p,
                _ => "2025-06-18",
            };
            json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":{"name":"lab-resource-manager","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => {
            json!({"tools":TOOLS.iter().filter(|(n,_)|a.allows(n)).map(|(n,d)|json!({"name":n,"description":d,"inputSchema":schema(n),"annotations":{"readOnlyHint":matches!(*n,"resources"|"applications")}})).collect::<Vec<_>>()})
        }
        "tools/call" => {
            let Some(name) = v["params"]["name"].as_str() else {
                return Ok(error(-32602, "Invalid params"));
            };
            if !a.allows(name) {
                return Ok(error(-32602, "Tool unavailable"));
            }
            let args = v["params"].get("arguments").cloned().unwrap_or(json!({}));
            match execute(s, a, name, args).await {
                Ok(Json(data)) => {
                    json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data})
                }
                Err(e) => json!({"isError":true,"content":[{"type":"text","text":e.2}]}),
            }
        }
        _ => return Ok(error(-32601, "Method not found")),
    };
    Ok(Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response())
}
