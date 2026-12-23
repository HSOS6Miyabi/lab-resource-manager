//! Typed resource login receipts. Never persists supplied credentials or request bodies.
use crate::core::*;
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap},
    Json,
};
use chrono::{DateTime, Duration as CalendarDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::sync::Semaphore;

const FIELDS: &[&str] = &[
    "id",
    "occurred_at",
    "occurrences",
    "user_id",
    "username",
    "resource_id",
    "resource_name",
    "resource_kind",
    "source",
    "kind",
    "result",
    "service",
    "source_ip",
    "client",
];
pub(crate) fn valid_service(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEvent {
    event_id: String,
    username: String,
    uid_number: i64,
    gid_number: i64,
    service: String,
    occurred_at: DateTime<Utc>,
    source_ip: Option<IpAddr>,
}

fn valid_event_id(s: &str) -> bool {
    if !matches!(s.len(), 32 | 36) {
        return false;
    }
    s.bytes().enumerate().all(|(i, byte)| {
        if s.len() == 36 && [8, 13, 18, 23].contains(&i) {
            byte == b'-'
        } else {
            byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
        }
    })
}

pub async fn host_event(
    State(s): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(v): Json<HostEvent>,
) -> R {
    throttle(&s, format!("resource-login:peer:{}", peer.ip()), 1200, 60)?;
    let token = h
        .get(header::AUTHORIZATION)
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.strip_prefix("Bearer "))
        .filter(|x| x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(Error::unauth)?;
    let key = digest(token);
    let now = Utc::now();
    if !valid_event_id(&v.event_id)
        || !crate::homes::valid_user(&v.username)
        || !(1..=4_294_967_294).contains(&v.uid_number)
        || !(1..=4_294_967_294).contains(&v.gid_number)
        || !valid_service(&v.service)
        || ["pam", "sso_gate"].contains(&v.service.as_str())
        || v.occurred_at < now - CalendarDuration::hours(24)
        || v.occurred_at > now + CalendarDuration::seconds(60)
    {
        return Err(Error::bad("登录事件格式或时间无效"));
    }
    static HOST_WRITES: Semaphore = Semaphore::const_new(4);
    let _permit = HOST_WRITES
        .try_acquire()
        .map_err(|_| Error::new(429, "busy", "请稍后重试"))?;
    let resource: i64 = sqlx::query_scalar(
        "SELECT r.id FROM host_keys k JOIN resources r ON r.id=k.resource_id
         WHERE k.token_digest=$1 AND r.active AND r.kind='server'",
    )
    .bind(&key)
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(Error::unauth)?;
    throttle(&s, format!("resource-login:host:{resource}"), 600, 60)?;
    // The credential establishes the host, not the user. The local reporting
    // service attests that PAM opened a session. We check the exact stored
    // username and POSIX identity; never trust claimed departments, privileges
    // or resource ID. Do not discard a real session if a grant was just removed.
    let (eligible, inserted): (bool,bool) = sqlx::query_as(
        "WITH source AS MATERIALIZED (
            SELECT u.id AS uid,u.username,
              CASE WHEN u.resource_log_scope_since <= $6::timestamptz THEN lab_membership(u.role,u.department_id) END AS dep,
              CASE WHEN u.resource_log_scope_since <= $6::timestamptz THEN u.lab_id END AS lab_id,
              r.id AS rid,r.name,r.kind
            FROM users u CROSS JOIN resources r JOIN host_keys k ON k.resource_id=r.id
            WHERE r.id=$1 AND k.token_digest=$2 AND r.active AND r.kind='server'
              AND u.username=$3 AND u.uid_number=$4 AND u.gid_number=$5
              AND u.state<>'deleted' AND u.created_at <= $6::timestamptz
        ), receipt AS (
            INSERT INTO resource_login_events
             (occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name,resource_kind,
              source,kind,result,service,source_ip,event_id,client)
            SELECT $6,uid,username,dep,lab_id,rid,name,kind,'pam','session','success',$7,$8::text::inet,$9,'PAM/'||$7
            FROM source WHERE true ON CONFLICT DO NOTHING RETURNING id
        ) SELECT EXISTS(SELECT 1 FROM source), EXISTS(SELECT 1 FROM receipt)"
    ).bind(resource).bind(&key).bind(&v.username).bind(v.uid_number).bind(v.gid_number)
        .bind(v.occurred_at).bind(&v.service).bind(v.source_ip.map(|ip|ip.to_string()))
        .bind(v.event_id.replace('-', "")).fetch_one(&s.pool).await?;
    if !eligible {
        return Err(Error::forbidden());
    }
    Ok(Json(json!({"ok":true,"duplicate":!inserted})))
}

#[derive(Clone, Copy)]
pub enum CheckKind {
    PamAuth,
    PamAccount,
    SsoGate,
}

// Login checks never wait for the log; bounded work prevents a storage
// interruption or abusive hosts from creating an unbounded async queue.
pub fn record_check(s: &App, kind: CheckKind, user: Option<i64>, resource: i64, allowed: bool, pam: Option<(Option<IpAddr>, &str)>) {
    static SLOTS: Semaphore = Semaphore::const_new(4);
    let Ok(permit) = SLOTS.try_acquire() else {
        crate::diagnostics::resource_check_skipped();
        return;
    };
    let pool = s.pool.clone();
    let pam_service = pam.map(|(_,service)| service.to_owned());
    let (ip, client) = match pam {
        Some((ip,service)) => (ip.map(|v|v.to_canonical().to_string()),Some(format!("PAM/{service}"))),
        None => crate::client::request_client(),
    };
    let occurred_at = Utc::now();
    tokio::spawn(async move {
        let _permit = permit;
        let (source, phase, service) = match kind {
            CheckKind::PamAuth => ("pam", "authentication", "pam"),
            CheckKind::PamAccount => ("pam", "authorization", "pam"),
            CheckKind::SsoGate => ("sso_gate", "authorization", "sso_gate"),
        };
        let service = pam_service.as_deref().unwrap_or(service);
        let result = if allowed { "allowed" } else { "denied" };
        let operation = async {
            let mut tx = pool.begin().await?;
            if source=="pam" && user.is_some() {
                sqlx::query("SELECT pg_advisory_xact_lock(73249,($1::bigint % 2147483647)::int)")
                    .bind(resource).execute(&mut *tx).await?;
                let updated=sqlx::query("UPDATE resource_login_events e SET occurrences=e.occurrences+1,
                    first_occurred_at=least(coalesce(e.first_occurred_at,e.occurred_at),$5),
                    occurred_at=greatest(e.occurred_at,$5)
                    WHERE e.id=(SELECT h.id FROM resource_login_events h
                     JOIN users u ON u.id=h.user_id JOIN resources r ON r.id=h.resource_id
                     WHERE h.resource_id=$1 AND h.user_id=$2 AND h.kind=$3 AND h.result=$4
                       AND h.first_occurred_at IS NOT NULL AND h.source='pam' AND h.event_id IS NULL AND h.service=$8 AND h.source_ip IS NOT DISTINCT FROM $6::text::inet AND h.client IS NOT DISTINCT FROM $7
                       AND h.username=u.username AND h.resource_name=r.name AND h.resource_kind=r.kind
                       AND h.user_department_id IS NOT DISTINCT FROM lab_membership(u.role,u.department_id)
                       AND h.user_lab_id IS NOT DISTINCT FROM u.lab_id
                       AND h.occurred_at >= $5::timestamptz-interval '5 minutes'
                       AND coalesce(h.first_occurred_at,h.occurred_at)>$5::timestamptz-interval '5 minutes'
                       AND least(coalesce(h.first_occurred_at,h.occurred_at),$5)>=u.resource_log_scope_since
                       AND NOT EXISTS(SELECT 1 FROM resource_departments rd WHERE rd.resource_id=h.resource_id
                           AND rd.department_id=h.user_department_id AND rd.resource_log_associated_since>least(coalesce(h.first_occurred_at,h.occurred_at),$5))
                     ORDER BY h.occurred_at DESC,h.id DESC LIMIT 1 FOR UPDATE OF h)")
                    .bind(resource).bind(user).bind(phase).bind(result).bind(occurred_at).bind(&ip).bind(&client).bind(service)
                    .execute(&mut *tx).await?;
                if updated.rows_affected()==1 {return tx.commit().await;}
            }
            sqlx::query("INSERT INTO resource_login_events
                (occurred_at,first_occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip,client)
                SELECT $7,$7,u.id,u.username,
                  CASE WHEN u.resource_log_scope_since <= $7::timestamptz THEN lab_membership(u.role,u.department_id) END,
                  CASE WHEN u.resource_log_scope_since <= $7::timestamptz THEN u.lab_id END,
                  r.id,r.name,r.kind,$2,$3,$4,$5,$8::text::inet,$9
                FROM resources r LEFT JOIN users u ON u.id=$6 WHERE r.id=$1")
                .bind(resource).bind(source).bind(phase).bind(result).bind(service).bind(user).bind(occurred_at).bind(&ip).bind(&client)
                .execute(&mut *tx).await?;
            tx.commit().await
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(2), operation).await,
            Ok(Ok(()))
        ) {
            crate::diagnostics::warn("Resource login check log write failed");
        }
    });
}

enum Scope {
    Mine(i64),
    Administrator(ManagementScope),
}
type Filters = HashMap<String, String>;

pub async fn mine(State(s): State<App>, h: HeaderMap, Query(filters): Query<Filters>) -> R {
    listing(&s, &h, Scope::Mine(actor(&s, &h).await?.0), filters).await
}
pub async fn manage(State(s): State<App>, h: HeaderMap, Query(filters): Query<Filters>) -> R {
    listing(
        &s,
        &h,
        Scope::Administrator(management_scope(&s, &h).await?),
        filters,
    )
    .await
}

async fn listing(s: &App, h: &HeaderMap, scope: Scope, filters: Filters) -> R {
    if filters.len() > 22 {
        return Err(Error::bad("筛选项过多"));
    }
    let parse = |key: &str, default: i64, max: i64| -> Result<i64, Error> {
        filters
            .get(key)
            .map(|s| {
                s.parse::<i64>()
                    .ok()
                    .filter(|n| (1..=max).contains(n))
                    .ok_or_else(|| Error::bad("页码或分页大小无效"))
            })
            .unwrap_or(Ok(default))
    };
    let page = parse("page", 1, 100_000)?;
    let page_size = parse("page_size", 50, 200)?;
    let sort = filters
        .get("sort")
        .map(String::as_str)
        .unwrap_or("occurred_at");
    if !FIELDS.contains(&sort) {
        return Err(Error::bad("不支持此排序字段"));
    }
    let order = match filters.get("order").map(String::as_str).unwrap_or("desc") {
        "asc" => " ASC NULLS LAST",
        "desc" => " DESC NULLS LAST",
        _ => return Err(Error::bad("排序方向无效")),
    };
    let window = crate::log_window::LogWindow::parse(&filters, Utc::now())?;
    let site = s.sites.resolve(h).ok_or_else(Error::forbidden)?;
    let session = cookie_token(h, site.cookie_name()).ok_or_else(Error::unauth)?;
    let mut query = QueryBuilder::<Postgres>::new(
        "WITH viewer AS MATERIALIZED (
      SELECT u.id,u.role,u.department_id,u.lab_id FROM users u JOIN sessions k ON k.user_id=u.id
      WHERE k.token_digest=",
    );
    query.push_bind(digest(session)).push(" AND (k.site_key=")
      .push_bind(site.key()).push(" OR (").push_bind(s.sites.legacy_root())
      .push(" AND k.site_key IS NULL)) AND k.expires_at>now()
      AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date) AND NOT EXISTS(SELECT 1 FROM portal_local_password_status pp WHERE pp.id=u.id AND pp.password_change_required)");
    match scope {
        Scope::Mine(uid) => {
            query.push(" AND u.id=").push_bind(uid);
        }
        Scope::Administrator(sc) => {
            query.push(" AND u.id=").push_bind(sc.actor());
            if let Some(dep) = sc.department() {
                query.push(" AND u.department_id=").push_bind(dep);
                if let Some(lab) = sc.lab() {
                    query.push(" AND u.role='lab_admin' AND u.lab_id=").push_bind(lab)
                      .push(" AND EXISTS(SELECT 1 FROM labs l WHERE l.id=u.lab_id AND l.department_id=u.department_id AND l.active)");
                } else {
                    query.push(" AND u.role='department_admin'");
                }
            } else {
                query.push(" AND u.role='admin'");
            }
        }
    }
    query.push("), history AS NOT MATERIALIZED (SELECT * FROM resource_history WHERE occurred_at>=")
      .push_bind(window.from).push(" AND occurred_at<=").push_bind(window.to);
    query.push(" UNION ALL SELECT -a.id,a.occurred_at,u.id,u.username,a.department_id,
            CASE WHEN a.first_occurred_at>=u.resource_log_scope_since THEN u.lab_id END,NULL::bigint,
            '资源中心','portal','portal','login','success',a.action,a.source_ip,a.occurrences,a.first_occurred_at,a.client
            FROM audit_history a JOIN users u ON u.id=a.actor_id
            WHERE a.action IN ('auth.login','auth.passkey.login','sso.login')
              AND a.occurred_at>=now()-make_interval(days=>(SELECT days FROM resource_login_retention WHERE id=1))
              AND a.occurred_at>=").push_bind(window.from).push(" AND a.occurred_at<=").push_bind(window.to);
    query
        .push("), filtered AS MATERIALIZED (SELECT e.id,e.")
        .push(sort)
        .push(" AS sort_key FROM history e CROSS JOIN viewer v WHERE true");
    match scope {
        Scope::Mine(_) => {
            query.push(" AND e.user_id=v.id");
        }
        Scope::Administrator(sc) if sc.department().is_some() => {
            query.push(" AND e.user_department_id=v.department_id
              AND (e.source='portal' OR EXISTS(SELECT 1 FROM resource_departments rd WHERE rd.resource_id=e.resource_id AND rd.department_id=v.department_id AND rd.resource_log_associated_since<=coalesce(e.first_occurred_at,e.occurred_at)))
              AND EXISTS(SELECT 1 FROM users u WHERE u.id=e.user_id AND u.department_id=v.department_id AND u.state<>'deleted'");
            if sc.lab().is_some() {
                query.push(" AND e.user_lab_id=v.lab_id AND u.lab_id=v.lab_id AND u.role='member'");
            } else {
                query.push(" AND u.role<>'admin'");
            }
            query.push(")");
        }
        Scope::Administrator(_) => {}
    }
    let mut filter_order: Vec<_> = filters.iter().collect();
    filter_order.sort_unstable_by(|a,b| a.0.cmp(b.0));
    for (key, value) in filter_order {
        if ["page", "page_size", "sort", "order", "q"].contains(&key.as_str()) {
            continue;
        }
        if value.len() > 200 {
            return Err(Error::bad("筛选条件过长"));
        }
        let field = key.strip_prefix("filter.").unwrap_or_default();
        match field {
            "from" | "to" => { /* Already scoped in both history branches. */ }
            "min_occurrences" => {
                let n=value.parse::<i64>().ok().filter(|x|*x>0).ok_or_else(||Error::bad("请输入正整数次数"))?;
                query.push(" AND e.occurrences>=").push_bind(n);
            }
            "id" | "user_id" | "resource_id" => {
                let id = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| Error::bad("编号无效"))?;
                // The public filter takes a positive receipt ID. Historical portal
                // rows are projected under its negative alias; keep both exact.
                if field=="id" {
                    query.push(" AND e.id IN (").push_bind(id).push(",").push_bind(-id).push(")");
                }
                else {query.push(" AND e.").push(field).push("=").push_bind(id);}
            }
            "username" | "resource_name" => {
                query
                    .push(" AND strpos(lower(e.")
                    .push(field)
                    .push("),lower(")
                    .push_bind(value.clone())
                    .push("))>0");
            }
            "source_ip" => {
                let ip = value
                    .parse::<IpAddr>()
                    .map_err(|_| Error::bad("来源 IP 无效"))?;
                query
                    .push(" AND e.source_ip=")
                    .push_bind(ip.to_string())
                    .push("::inet");
            }
            "service" => {
                if !valid_service(value) {
                    return Err(Error::bad("服务名格式无效"));
                }
                query.push(" AND e.service=").push_bind(value.clone());
            }
            "source" | "kind" | "result" | "resource_kind" => {
                let options = match field {
                    "source" => &["pam", "sso_gate","portal","oidc","saml","oauth2"][..],
                    "kind" => &["session", "authentication", "authorization","login","issued"][..],
                    "result" => &["success", "allowed", "denied"][..],
                    "resource_kind" => &["server", "application","portal"][..],
                    _ => unreachable!("validated enum field"),
                };
                if !options.contains(&value.as_str()) {
                    return Err(Error::bad("不支持此筛选值"));
                }
                query
                    .push(" AND e.")
                    .push(field)
                    .push("=")
                    .push_bind(value.clone());
            }
            _ => return Err(Error::bad("不支持此筛选字段")),
        }
    }
    if let Some(value) = filters.get("q").filter(|v| !v.trim().is_empty()) {
        if value.len() > 200 {
            return Err(Error::bad("搜索词过长"));
        }
        for word in value.split_whitespace().take(12) {
            query.push(" AND strpos(lower(concat_ws(' ',e.username,(SELECT real_name FROM users WHERE id=e.user_id),
             e.resource_name,e.service,e.source,e.kind,e.result,host(e.source_ip),e.client,
             CASE e.resource_kind WHEN 'server' THEN '服务器' WHEN 'application' THEN '应用程序' ELSE '门户' END,
             CASE e.service WHEN 'auth.login' THEN '账号密码' WHEN 'auth.passkey.login' THEN '通行密钥'
               WHEN 'sso.login' THEN '单点登录' WHEN 'pam' THEN 'Linux PAM 主机' WHEN 'sso_gate' THEN '应用授权网关' END,
             CASE e.kind WHEN 'session' THEN '会话已打开' WHEN 'authentication' THEN '身份认证'
               WHEN 'authorization' THEN '访问授权检查' WHEN 'issued' THEN '已签发' WHEN 'login' THEN '登录资源中心' END,
             CASE e.result WHEN 'allowed' THEN '已允许 认证通过' WHEN 'denied' THEN '已拒绝' ELSE '成功' END)),lower(")
             .push_bind(word.to_owned()).push("))>0");
        }
    }
    query.push("), picked AS (SELECT id,sort_key FROM filtered ORDER BY sort_key").push(order)
      .push(",id DESC LIMIT ").push_bind(page_size).push(" OFFSET ").push_bind((page-1)*page_size)
      .push(") SELECT jsonb_build_object('items',COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'id',e.id,'occurred_at',e.occurred_at,'occurrences',e.occurrences,'first_occurred_at',coalesce(e.first_occurred_at,e.occurred_at),'user_id',e.user_id,'username',e.username,
            'real_name',(SELECT person.real_name FROM users person WHERE person.id=e.user_id),
            'has_avatar',").push(if cfg!(feature="services") {
                "EXISTS(SELECT 1 FROM service_objects av WHERE av.owner_user=e.user_id)"
            } else { "false" }).push(",
            'resource_id',e.resource_id,'resource_name',e.resource_name,'resource_kind',e.resource_kind,
            'source',e.source,'kind',e.kind,'result',e.result,'service',e.service,'source_ip',host(e.source_ip),'client',e.client)
             ORDER BY p.sort_key").push(order).push(",p.id DESC)
        FROM picked p JOIN history e ON e.id=p.id),'[]'::jsonb),
        'total',(SELECT count(*) FROM filtered)) WHERE EXISTS(SELECT 1 FROM viewer)");
    let mut result: Value = query
        .build_query_scalar()
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(Error::forbidden)?;
    crate::client::enrich(&mut result);
    result["page"] = json!(page);
    result["page_size"] = json!(page_size);
    result["time_range"] = window.response();
    Ok(Json(result))
}

pub async fn retention_get(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let days: i32 = sqlx::query_scalar("SELECT days FROM resource_login_retention WHERE id=1")
        .fetch_one(&s.pool)
        .await?;
    Ok(Json(json!({"days":days,"retention_days":days})))
}
pub async fn retention_put(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let days = v
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get("days").or_else(|| map.get("retention_days")))
        .and_then(Value::as_i64)
        .filter(|n| (1..=3650).contains(n))
        .ok_or_else(|| Error::bad("登录日志保留天数须为 1 至 3650 的整数"))? as i32;
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, ManagementScope::Global(who)).await?;
    let changed =
        sqlx::query("UPDATE resource_login_retention SET days=$1 WHERE id=1 AND days<>$1")
            .bind(days)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if changed != 0 {
        audit(
            &mut tx,
            Some(who),
            "system.resource_login_retention.updated",
            1,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"days":days,"retention_days":days})))
}

async fn cleanup_once(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let expired = sqlx::query(
        "WITH picked AS (
      SELECT id FROM resource_login_events
      WHERE occurred_at < statement_timestamp() - make_interval(days => (
        SELECT days FROM resource_login_retention WHERE id=1
      )) ORDER BY occurred_at,id LIMIT 2000 FOR UPDATE SKIP LOCKED)
      DELETE FROM resource_login_events WHERE id IN(SELECT id FROM picked)",
    )
    .execute(pool)
    .await?
    .rows_affected();
    // A coalesced receipt can outlive its original linked audit timestamp.
    // Keep that anchor until the raw receipt has actually expired and been removed.
    let legacy = sqlx::query(
        "WITH picked AS (
      SELECT a.id FROM audit a WHERE a.action IN ('host.pam.allowed','host.pam.denied')
        AND a.occurred_at < statement_timestamp() - make_interval(days => (
          SELECT days FROM resource_login_retention WHERE id=1
        ))
        AND (a.login_event_id IS NULL OR (
          SELECT true FROM resource_login_events e WHERE e.id=a.login_event_id
        ) IS NULL)
      ORDER BY a.occurred_at,a.id LIMIT 2000 FOR UPDATE OF a SKIP LOCKED)
      DELETE FROM audit WHERE id IN(SELECT id FROM picked)",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(expired + legacy)
}
pub fn start(pool: sqlx::PgPool) {
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(Duration::from_secs(60));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            for _ in 0..5 {
                match tokio::time::timeout(Duration::from_secs(4), cleanup_once(&pool)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(_)) => {}
                    _ => {
                        crate::diagnostics::warn("Resource login retention deferred");
                        break;
                    }
                }
            }
        }
    });
}
