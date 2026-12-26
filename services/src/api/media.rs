use super::*;
use axum::{
    body::Bytes,
    http::{header, HeaderMap, HeaderValue},
};
static UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
/// Reject before body aggregation. The middleware may only run *inside* the trusted
/// session-extension middleware; the request cannot supply its own Actor.
/// Bound accepted simultaneous image/upload pipelines so large bodies do not queue in RAM.
pub(super) async fn media_gate(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let who = req.extensions().get::<Actor>().copied().map(Extension);
    let m = req.method().clone();
    let check = if m == axum::http::Method::POST || m == axum::http::Method::DELETE {
        admin(who)
    } else {
        actor(who)
    };
    if let Err(e) = check {
        return e.into_response();
    }
    if m == axum::http::Method::POST || m == axum::http::Method::PUT {
        let Ok(_permit) = UPLOADS.try_acquire() else {
            return ApiErr(
                StatusCode::TOO_MANY_REQUESTS,
                "upload_busy",
                "上传任务已满，请稍候重试。",
            )
            .into_response();
        };
        let (parts, body) = req.into_parts();
        let limit = if m == axum::http::Method::PUT {
            MAX_AVATAR_BYTES
        } else {
            DEFAULT_MAX_BLOB
        };
        // Timeout the network upload, not a subsequent grant-checked DB/blob commit.
        let bytes = match tokio::time::timeout(
            std::time::Duration::from_secs(60),
            axum::body::to_bytes(body, limit),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(_)) => {
                return ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "size_or_stream",
                    "文件过大或上传中断，请检查文件后重试。",
                )
                .into_response()
            }
            Err(_) => {
                return ApiErr(
                    StatusCode::REQUEST_TIMEOUT,
                    "upload_timeout",
                    "上传超时，请重试。",
                )
                .into_response()
            }
        };
        return next
            .run(axum::extract::Request::from_parts(
                parts,
                axum::body::Body::from(bytes),
            ))
            .await;
    }
    next.run(req).await
}
#[derive(Deserialize)]
pub(super) struct NameQuery {
    pub name: String,
}
fn safe_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s == s.trim()
        && s.len() <= 220
        && !s.starts_with('.')
        && !s.contains(['\\', '/'])
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202A}'..='\u{202E}'|'\u{2066}'..='\u{2069}'))
}
async fn can(s: &ServiceState, a: Actor, id: i64) -> A<()> {
    let yes:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM resources r WHERE r.id=$2 AND r.active AND ($3 OR EXISTS(SELECT 1 FROM effective_grants g WHERE g.resource_id=r.id AND g.user_id=$1)))").bind(a.user_id).bind(id).bind(a.is_admin).fetch_one(&s.pool).await?;
    if yes {
        Ok(())
    } else {
        Err(missing())
    }
}
pub(super) async fn upload(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(id): Path<i64>,
    Query(q): Query<NameQuery>,
    data: Bytes,
) -> Out {
    let a = admin(x)?;
    can(&s, a, id).await?;
    if !safe_name(&q.name) {
        return Err(bad());
    }
    let profile = s.store_id().await?;
    let store = s.store_by(profile).await?;
    let len = data.len();
    let key = store.put(data).await?;
    let saved=sqlx::query("INSERT INTO service_objects(id,resource_id,profile_id,name,nbytes) SELECT $1,id,$3,$4,$5 FROM resources WHERE id=$2 AND active")
 .bind(key.as_uuid()).bind(id).bind(profile).bind(&q.name).bind(len as i32).execute(&s.pool).await;
    if !matches!(saved,Ok(ref r)if r.rows_affected()==1) {
        let _ = store.delete(key).await;
        return Err(missing());
    }
    audit(
        &s,
        a.user_id,
        "attachment.create",
        &key.as_uuid().to_string(),
    )
    .await?;
    Ok(Json(json!({"id":key.as_uuid(),"name":q.name,"nbytes":len})))
}
pub(super) async fn list(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(id): Path<i64>,
) -> Out {
    let a = actor(x)?;
    can(&s, a, id).await?;
    let rows=sqlx::query("SELECT o.id,o.name,o.nbytes FROM service_objects o JOIN resources r ON r.id=o.resource_id AND r.active WHERE r.id=$1 AND ($3 OR EXISTS(SELECT 1 FROM effective_grants g WHERE g.resource_id=r.id AND g.user_id=$2)) ORDER BY o.created_at,o.id LIMIT 1000").bind(id).bind(a.user_id).bind(a.is_admin).fetch_all(&s.pool).await?;
    let items=rows.iter().map(|r|json!({"id":r.get::<Uuid,_>("id"),"name":r.get::<String,_>("name"),"nbytes":r.get::<i32,_>("nbytes")})).collect::<Vec<_>>();
    Ok(Json(json!({"items":items})))
}
fn response(data: Bytes, mime: &'static str, file: Option<String>) -> A<Response> {
    let mut r = data.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    if let Some(n) = file {
        let mut v = String::new();
        for b in n.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                v.push(b as char)
            } else {
                v.push_str(&format!("%{b:02X}"))
            }
        }
        h.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_str(&format!(
                "attachment; filename=\"download\"; filename*=UTF-8''{v}"
            ))
            .map_err(|_| bad())?,
        );
    }
    Ok(r)
}
pub(super) async fn download(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(id): Path<Uuid>,
) -> A<Response> {
    let a = actor(x)?;
    let row=sqlx::query("SELECT r.id AS rid,o.name,o.profile_id FROM service_objects o JOIN resources r ON o.resource_id=r.id WHERE o.id=$1 AND r.active AND ($3 OR EXISTS(SELECT 1 FROM effective_grants g WHERE g.user_id=$2 AND g.resource_id=r.id))").bind(id).bind(a.user_id).bind(a.is_admin).fetch_optional(&s.pool).await?.ok_or_else(missing)?;
    let data = s
        .store_by(row.get("profile_id"))
        .await?
        .get(BlobKey::from_uuid(id))
        .await?;
    can(&s, a, row.get("rid")).await?;
    response(data, "application/octet-stream", Some(row.get("name")))
}
pub(super) async fn delete(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    Path(id): Path<Uuid>,
) -> Out {
    let a = admin(x)?;
    let mut tx = s.pool.begin().await?;
    let p: i64 = sqlx::query_scalar(
        "DELETE FROM service_objects WHERE id=$1 AND resource_id IS NOT NULL RETURNING profile_id",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(missing)?;
    sqlx::query("INSERT INTO service_gc(id,profile_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(id)
        .bind(p)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit(&s, a.user_id, "attachment.delete", &id.to_string()).await?;
    Ok(Json(json!({"ok":true})))
}
pub(super) async fn avatar_get(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
) -> A<Response> {
    let a = actor(x)?;
    avatar_for(&s, a.user_id).await
}

pub(super) async fn avatar_for(s: &ServiceState, id: i64) -> A<Response> {
    let row = sqlx::query("SELECT id,profile_id FROM service_objects WHERE owner_user=$1")
        .bind(id)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(missing)?;
    response(
        s.store_by(row.get("profile_id"))
            .await?
            .get(BlobKey::from_uuid(row.get("id")))
            .await?,
        "image/avif",
        None,
    )
}
pub(super) async fn avatar_put(
    State(s): State<ServiceState>,
    x: Option<Extension<Actor>>,
    headers: HeaderMap,
    data: Bytes,
) -> Response {
    let a = match actor(x) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    replace_avatar(&s, a.user_id, headers, data, "/api/v1/me/avatar".into(),
        |_| Box::pin(async { Ok(()) })).await
}

/// The host has performed its management-scope preflight before handing us
/// the request body. Use the same shared upload budget and network time bound
/// as the self-avatar route, then reauthorize in the replacement transaction.
pub(super) async fn admin_avatar_put<F>(
    s: &ServiceState, target: i64, headers: HeaderMap, body: axum::body::Body,
    authorize: F,
) -> Response
where
    F: for<'a> FnOnce(&'a mut sqlx::Transaction<'static, sqlx::Postgres>) -> AvatarAuthorizationFuture<'a> + Send,
{
    let Ok(_permit) = UPLOADS.try_acquire() else {
        return ApiErr(StatusCode::TOO_MANY_REQUESTS, "upload_busy",
            "上传任务已满，请稍候重试。").into_response();
    };
    let data = match tokio::time::timeout(std::time::Duration::from_secs(60),
        axum::body::to_bytes(body, MAX_AVATAR_BYTES)).await {
        Ok(Ok(data)) => data,
        Ok(Err(_)) => return ApiErr(StatusCode::PAYLOAD_TOO_LARGE, "size_or_stream",
            "文件过大或上传中断，请检查文件后重试。").into_response(),
        Err(_) => return ApiErr(StatusCode::REQUEST_TIMEOUT, "upload_timeout",
            "上传超时，请重试。").into_response(),
    };
    replace_avatar(s, target, headers, data,
        format!("/api/v1/admin/users/{target}/avatar"), authorize).await
}

async fn replace_avatar<F>(
    s: &ServiceState, target: i64, headers: HeaderMap, data: Bytes, url: String,
    authorize: F,
) -> Response
where
    F: for<'a> FnOnce(&'a mut sqlx::Transaction<'static, sqlx::Postgres>) -> AvatarAuthorizationFuture<'a> + Send,
{
    let result: Result<Json<Value>, Response> = async {
        if headers.get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or("").trim()) != Some("image/avif") {
            return Err(ApiErr(StatusCode::UNSUPPORTED_MEDIA_TYPE, "avif_only",
                "头像只接受 AVIF。").into_response());
        }
        let (info, jpeg) = crate::avatar_with_jpeg(&data).await
            .map_err(|e| ApiErr::from(e).into_response())?;
        let profile = s.store_id().await.map_err(|e| ApiErr::from(e).into_response())?;
        let store = s.store_by(profile).await.map_err(|e| ApiErr::from(e).into_response())?;
        let n = data.len();
        let key = store.put(data).await.map_err(|e| ApiErr::from(e).into_response())?;
        let saved: Result<(), Response> = async {
            let mut tx = s.pool.begin().await.map_err(|e| ApiErr::from(e).into_response())?;
            authorize(&mut tx).await?;
            sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE").bind(target)
                .fetch_one(&mut *tx).await.map_err(|e| ApiErr::from(e).into_response())?;
            if let Some(r) = sqlx::query("DELETE FROM service_objects WHERE owner_user=$1 RETURNING id,profile_id")
                .bind(target).fetch_optional(&mut *tx).await.map_err(|e| ApiErr::from(e).into_response())? {
                sqlx::query("INSERT INTO service_gc(id,profile_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
                    .bind(r.get::<Uuid,_>("id")).bind(r.get::<i64,_>("profile_id"))
                    .execute(&mut *tx).await.map_err(|e| ApiErr::from(e).into_response())?;
            }
            sqlx::query("INSERT INTO service_objects(id,owner_user,profile_id,name,nbytes,avatar_jpeg) VALUES($1,$2,$3,'avatar.avif',$4,$5)")
                .bind(key.as_uuid()).bind(target).bind(profile).bind(n as i32).bind(jpeg)
                .execute(&mut *tx).await.map_err(|e| ApiErr::from(e).into_response())?;
            tx.commit().await.map_err(|e| ApiErr::from(e).into_response())
        }.await;
        if let Err(e) = saved {
            let _ = store.delete(key).await;
            return Err(e);
        }
        Ok(Json(json!({"ok":true,"url":url,"width":info.width,"height":info.height,"nbytes":n})))
    }.await;
    result.into_response()
}

impl ServiceState {
    /// The lease or retry deadline for runnable repair work; no timer if empty.
    pub async fn backfill_portrait_next_due_ms(&self) -> crate::Result<Option<i64>> {
        sqlx::query_scalar(
            "SELECT (SELECT ceil(extract(epoch FROM (GREATEST(photo_retry, now()) - now())) * 1000)::bigint
               FROM service_objects WHERE owner_user IS NOT NULL AND avatar_jpeg IS NULL
               ORDER BY photo_retry LIMIT 1)",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)
    }

    pub async fn backfill_portrait(&self)->crate::Result<bool>{
        let candidate:Option<(Uuid,i64)>=sqlx::query_as("UPDATE service_objects SET photo_retry=now()+interval '5 minutes' WHERE id=(SELECT id FROM service_objects WHERE owner_user IS NOT NULL AND avatar_jpeg IS NULL AND photo_retry<=now() ORDER BY photo_retry LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id,profile_id")
            .fetch_optional(&self.pool).await.map_err(db)?;
        let Some((id,store))=candidate else{return Ok(false)};
        let bytes=self.store_by(store).await?.get(BlobKey::from_uuid(id)).await?;
        let (_,jpeg)=crate::avatar_with_jpeg(&bytes).await?;
        sqlx::query("UPDATE service_objects SET avatar_jpeg=$2,photo_retry=now() WHERE id=$1")
            .bind(id).bind(jpeg).execute(&self.pool).await.map_err(db)?;
        Ok(true)
    }
}
