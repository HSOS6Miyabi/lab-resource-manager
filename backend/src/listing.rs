use crate::core::*;
use axum::{
    extract::{Query, State},
    http::HeaderMap,
    Json,
};
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder};
use std::collections::HashMap;
type Params = HashMap<String, String>;
#[derive(Clone, Copy)]
enum Dataset {
    Apps,
    MyApps,
    Users,
    Groups,
    Resources,
    MyResources,
    Labs,
    Departments,
    Invitations,
    Audit,
    #[cfg(feature = "sso")]
    SsoLinks,
}
const AF: &[&str] = &[
    "id",
    "kind",
    "status",
    "owner_id",
    "real_name",
    "email",
    "lab_id",
    "student_level",
    "student_number",
    "enrollment_year",
    "expires_on",
    "submitted_at",
    "decided_at",
    "department_id",
    "department_name",
];
const RF: &[&str] = &[
    "id",
    "name",
    "kind",
    "active",
    "description",
    "department_id",
];
const UF: &[&str] = &[
    "id",
    "username",
    "real_name",
    "email",
    "role",
    "state",
    "lab_id",
    "student_level",
    "student_number",
    "enrollment_year",
    "expires_on",
    "uid_number",
    "gid_number",
    "effective_shell",
    "lab_name",
    "department_id",
    "department_name",
];
impl Dataset {
    fn spec(self) -> (&'static str, &'static str, &'static [&'static str]) {
        match self{
 #[cfg(feature="sso")] Self::SsoLinks=>("oidc_subject_link","to_jsonb(t)",&["id","issuer","subject","user_id"]),
 Self::Invitations=>("public_invitations","to_jsonb(t)",&["id","department_id","department_name","created_at","created_by","expires_at","revoked_at","uses","status"]),
 Self::Departments=>("departments","to_jsonb(t)",&["id","name","description","created_at","display_order"]),
 Self::Apps=>("applications","to_jsonb(t)",AF),Self::MyApps=>("applications","to_jsonb(t)-'decided_by'",AF),

 Self::Users=>("(SELECT u.*,l.name AS lab_name FROM public_users u LEFT JOIN labs l ON l.id=u.lab_id)",
 #[cfg(feature = "services")]
 "to_jsonb(t)||jsonb_build_object('has_avatar',EXISTS(SELECT 1 FROM service_objects av WHERE av.owner_user=t.id))",
 #[cfg(not(feature = "services"))]
 "to_jsonb(t)",UF),Self::Groups=>("(SELECT g.*,i.gid_number AS directory_gid,coalesce(i.gid_number,g.posix_gid) AS effective_gid FROM public_resource_groups g LEFT JOIN directory_group_imports i ON i.group_id=g.id)","to_jsonb(t)||jsonb_build_object('user_ids',ARRAY(SELECT user_id FROM group_members m WHERE m.group_id=t.id ORDER BY user_id),'resource_ids',ARRAY(SELECT resource_id FROM group_grants g WHERE g.group_id=t.id ORDER BY resource_id))",&["id","name","description","department_id","department_name","posix_gid"]),
 Self::Resources|Self::MyResources=>("public_resources","to_jsonb(t)",RF),Self::Labs=>("labs","to_jsonb(t)",&["id","name","display_order","active","department_id","department_name"]),
 Self::Audit=>("audit_history",if cfg!(feature="services") {
   "to_jsonb(t)||jsonb_build_object('actor_has_avatar', t.actor_username IS NOT NULL AND EXISTS(SELECT 1 FROM service_objects av WHERE av.owner_user=t.actor_id))"
 } else { "to_jsonb(t)" },&["id","occurred_at","occurrences","actor_id","action","target","department_id","actor_display","actor_name","actor_username","action_label","target_name","target_kind","department_name","source_ip","service","client"])}
    }
    // Only call this after the field was checked against spec's static whitelist.
    fn col(self, k: &str) -> String {
        if k == "state" && matches!(self, Self::Users) {
            return "CASE WHEN t.state='active' AND t.expires_on < (now() AT TIME ZONE 'UTC')::date THEN 'expired' ELSE t.state END".into();
        }
        if k == "posix_gid" && matches!(self, Self::Groups) {return "t.effective_gid".into();}
        if k == "department_name" && matches!(self, Self::Apps | Self::MyApps) {
            return "(t.snapshot->>'department_name')".into();
        }
        if k == "department_name" && matches!(self, Self::Labs) {
            return "(SELECT name FROM departments dn WHERE dn.id=t.department_id)".into();
        }
        if matches!(self, Self::Resources | Self::MyResources) && k == "department_id" {
            return "t.department_ids[1]".into();
        }
        if matches!(self, Self::Apps | Self::MyApps)
            && [
                "email",
                "real_name",
                "student_number",
                "student_level",
                "enrollment_year",
                "lab_id",
                "expires_on",
            ]
            .contains(&k)
        {
            let cast = match k {
                "enrollment_year" | "lab_id" => "::bigint",
                "expires_on" => "::date",
                _ => "",
            };
            format!("(t.snapshot->>'{k}'){cast}")
        } else {
            format!("t.{k}")
        }
    }
}
async fn page(s: &App, d: Dataset, uid: Option<i64>, p: Params) -> R {
    scoped_page(s,d,uid,None,p).await
}
fn filter_resource_department(q: &mut QueryBuilder<'_, Postgres>, department: i64) {
    q.push(" AND EXISTS (SELECT 1 FROM resource_departments rd WHERE rd.resource_id=t.id AND rd.department_id=")
        .push_bind(department)
        .push(")");
}

async fn scoped_page(s:&App,d:Dataset,uid:Option<i64>,lab_scope:Option<(i64,i64)>,p:Params)->R {
    let (rel, base, fields) = d.spec();
    // Search, sort and filter the same association visible to the scoped administrator.
    let resource_department = if matches!(d, Dataset::Resources) { uid } else { None };
    let displayed_department = resource_department.map(|id| format!("{id}::bigint"));
    let row=match d{Dataset::Resources if uid.is_some()=>format!("(to_jsonb(t)-\x27department_ids\x27)||jsonb_build_object(\x27department_ids\x27,ARRAY[{}::bigint],\x27can_edit\x27,false)",uid.unwrap()),Dataset::Resources=>"to_jsonb(t)||jsonb_build_object(\x27can_edit\x27,true)".into(),Dataset::MyResources=>"to_jsonb(t)-\x27department_ids\x27".into(),Dataset::Groups if lab_scope.is_some()=>format!("({base}) || jsonb_build_object('user_ids',ARRAY(SELECT gm.user_id FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=t.id AND u.role='member' AND u.state<>'deleted' AND u.department_id=t.department_id AND u.lab_id={} ORDER BY gm.user_id))",lab_scope.unwrap().1),Dataset::Apps|Dataset::MyApps=>format!("({base})||jsonb_build_object('department_name',t.snapshot->>'department_name')"),Dataset::Labs=>format!("({base})||jsonb_build_object('department_name',(SELECT name FROM departments dl WHERE dl.id=t.department_id))"),_=>base.to_owned()};
    let row = match (d, lab_scope) {
        (Dataset::Labs, Some((_, lab))) => format!(
            "({row}) || jsonb_build_object('can_edit',t.id={lab})"
        ),
        (Dataset::Users, Some((_, lab))) => format!(
            "CASE WHEN t.lab_id={lab} AND t.role='member' THEN ({row}) || jsonb_build_object('can_edit',true) ELSE to_jsonb(t) || jsonb_build_object('can_edit',false,'has_avatar',false) END"
        ),
        _ => row,
    };
    let row = if matches!(d, Dataset::Users) {
        format!("({row}) || jsonb_build_object('effective_state',{})", d.col("state"))
    } else { row };
    let audit_window = if matches!(d, Dataset::Audit) {
        Some(crate::log_window::LogWindow::parse(&p, chrono::Utc::now())?)
    } else { None };
    let audit_projection;
    let projected = if matches!(d,Dataset::Audit) {
        audit_projection=include_str!("audit_display.sql").replace("GLOBAL_SCOPE",if uid.is_none() {"true"} else {"false"});
        audit_projection.as_str()
    } else { rel };
    let parse = |k: &str, def: i64, max: i64| -> Result<i64, Error> {
        p.get(k)
            .map(|v| {
                v.parse::<i64>()
                    .ok()
                    .filter(|n| (1..=max).contains(n))
                    .ok_or_else(|| Error::bad("页码或分页大小无效"))
            })
            .unwrap_or(Ok(def))
    };
    let n = parse("page", 1, 100_000)?;
    let lim = parse("page_size", 50, 500)?;
    let ordered = matches!(d, Dataset::Labs | Dataset::Departments);
    let direction = match p.get("order").map(String::as_str).unwrap_or(if ordered { "asc" } else { "desc" }) {
        "asc" => " ASC NULLS LAST",
        "desc" => " DESC NULLS LAST",
        _ => return Err(Error::bad("排序方向无效")),
    };
    let sort = p.get("sort").map(String::as_str).unwrap_or(if ordered { "display_order" } else { "id" });
    if !fields.contains(&sort) {
        return Err(Error::bad("不支持这个排序字段"));
    }
    if p.len() > 20 {
        return Err(Error::bad("筛选项过多"));
    }
    // Filter and count typed projection keys only; serialize the limited page, never the entire table.
    let mut q = QueryBuilder::<Postgres>::new("WITH filtered AS MATERIALIZED (SELECT t.id,");
    let sort_key = match (d, sort) {
        (Dataset::Labs, "display_order") => "ROW(t.display_order,t.name,t.id)".to_owned(),
        (Dataset::Users, "lab_name") => "(SELECT ROW(l.display_order,l.name,l.id) FROM labs l WHERE l.id=t.lab_id)".to_owned(),
        (Dataset::Resources, "department_id") => displayed_department.clone().unwrap_or_else(|| d.col(sort)),
        _ => d.col(sort),
    };
    q.push(sort_key)
        .push(" AS sk FROM ")
        .push(if matches!(d,Dataset::Audit) && (p.contains_key("q") ||
            !matches!(sort,"id"|"occurred_at") || p.keys().any(|k|k.starts_with("filter.") && !matches!(k.as_str(),"filter.department_id"|"filter.from"|"filter.to"))) {
            projected
        } else { rel })
        .push(" t WHERE true");
    if let Some(window) = audit_window {
        q.push(" AND t.occurred_at>=").push_bind(window.from)
            .push(" AND t.occurred_at<=").push_bind(window.to);
    }
    if matches!(
        d,
        Dataset::Users
            | Dataset::Groups
            | Dataset::Apps
            | Dataset::Labs
            | Dataset::Audit
            | Dataset::Invitations
    ) {
        if let Some(dep) = uid {
            q.push(" AND t.department_id=").push_bind(dep);
        }
    }
    if let Some((actor, lab))=lab_scope {
        q.push(" AND EXISTS(SELECT 1 FROM users u JOIN labs l ON l.id=u.lab_id AND l.department_id=u.department_id AND l.active WHERE u.id=")
            .push_bind(actor).push(" AND u.lab_id=").push_bind(lab)
            .push(" AND u.department_id=").push_bind(uid).push(" AND u.role='lab_admin' AND u.state='active' AND (u.expires_on IS NULL OR u.expires_on>=(now() AT TIME ZONE 'UTC')::date))");
        match d {
            Dataset::Apps => {
                q.push(" AND t.snapshot->'lab_id'=to_jsonb(").push_bind(lab).push("::bigint)")
                .push(" AND t.owner_id IS DISTINCT FROM ").push_bind(actor)
                .push(" AND (t.kind='new' OR EXISTS(SELECT 1 FROM users target WHERE target.id=t.owner_id AND target.department_id=t.department_id AND target.lab_id=").push_bind(lab)
                .push(" AND target.role='member' AND target.state<>'deleted'))");
            }
            Dataset::Audit => {
                // Avoid exposing numeric targets from other labs via department-wide audit.
                q.push(" AND t.actor_id=").push_bind(actor).push(" AND (
                   t.action IN ('group.created','group.updated','group.deleted','lab.created','lab.updated','invitation.created','invitation.revoked')
                   OR (t.action IN ('user.created','user.updated','user.avatar_updated','user.deleted','user.grants_updated')
                       AND EXISTS(SELECT 1 FROM users target WHERE target.id::text=t.target AND target.lab_id=").push_bind(lab)
                   .push(" AND target.department_id=t.department_id AND target.role='member'))
                   OR (t.action IN ('application.approved','application.rejected')
                       AND EXISTS(SELECT 1 FROM applications app WHERE app.id::text=t.target AND app.department_id=t.department_id
                        AND app.snapshot->'lab_id'=to_jsonb(").push_bind(lab)
                   .push("::bigint) AND (app.owner_id IS NULL OR EXISTS(SELECT 1 FROM users target WHERE target.id=app.owner_id AND target.lab_id=").push_bind(lab)
                   .push(" AND target.department_id=t.department_id AND target.role='member')))))");
            }
            Dataset::Invitations => {q.push(" AND EXISTS(SELECT 1 FROM invitations iv WHERE iv.id=t.id AND iv.lab_id=").push_bind(lab).push(")");}
            _ => {}
        }
    }
    if matches!(d, Dataset::Resources) {
        if let Some(dept) = uid {
            filter_resource_department(&mut q, dept);
        }
    }
    match d {
        Dataset::Users => {
            q.push(" AND t.state<>'deleted'");
        }
        Dataset::MyApps => {
            q.push(" AND t.owner_id=")
                .push_bind(uid.ok_or_else(Error::unauth)?);
        }
        Dataset::MyResources => {
            let actor_id = uid.ok_or_else(Error::unauth)?;
            if p.get("show_hidden").is_some_and(|v| v == "true") {
                q.push(" AND (NOT t.hidden OR EXISTS(SELECT 1 FROM users viewer WHERE viewer.id=")
                    .push_bind(actor_id)
                    .push(" AND viewer.role IN ('admin','department_admin','lab_admin')))");
            } else {
                q.push(" AND NOT t.hidden");
            }
            // The provider catalog only adds explicit grants for global admins;
            // other provider grants already require effective_grants (provider.sql).
            // Read the role in this statement, not from a previously cached session.
            q.push(" AND t.active AND EXISTS(SELECT 1 FROM (
                SELECT user_id,resource_id FROM effective_grants
                UNION ALL SELECT user_id,resource_id FROM provider_catalog_grants
                WHERE EXISTS(SELECT 1 FROM users provider_actor WHERE provider_actor.id=")
                .push_bind(actor_id)
                .push(" AND provider_actor.role='admin')
                ) e WHERE e.resource_id=t.id AND e.user_id=")
                .push_bind(actor_id)
                .push(")");
        }
        _ => {}
    }
    let mut filter_order: Vec<_> = p.iter().collect();
    if audit_window.is_some() {
        filter_order.sort_unstable_by(|a,b| a.0.cmp(b.0));
    }
    for (k, v) in filter_order {
        if matches!(d, Dataset::MyResources) && k == "show_hidden" { continue; }
        if ["page", "page_size", "sort", "order", "q"].contains(&k.as_str()) {
            continue;
        }
        if matches!(d,Dataset::Audit) {
            match k.as_str() {
                "filter.from"|"filter.to"=>continue,
                "filter.min_occurrences"=>{
                    let n=v.parse::<i64>().ok().filter(|x|*x>0).ok_or_else(||Error::bad("请输入正整数次数"))?;
                    q.push(" AND t.occurrences>=").push_bind(n);
                    continue;
                }
                "filter.category"=>{
                    q.push(match v.as_str() {
                        "portal"=>" AND t.action IN ('auth.login','auth.passkey.login','sso.login')",
                        "pam"=>" AND t.action LIKE 'host.pam.%'",
                        "session"=>" AND t.action='host.session.open'",
                        "oidc"=>" AND t.action LIKE 'app.oidc.%'",
                        "oauth2"=>" AND t.action LIKE 'app.oauth2.%'",
                        "saml"=>" AND t.action LIKE 'app.saml.%'",
                        "gate"=>" AND t.action LIKE 'app.check.%'",
                        "admin"=>" AND t.action NOT IN ('auth.login','auth.passkey.login','sso.login','host.session.open') AND t.action NOT LIKE 'host.pam.%' AND t.action NOT LIKE 'app.%'",
                        _=>return Err(Error::bad("操作类别无效")),
                    });
                    continue;
                }
                _=>{}
            }
        }
        if k=="filter.ids" && matches!(d, Dataset::Users|Dataset::Groups|Dataset::Resources) {
            let ids=v.split(',').map(|id|id.parse::<i64>().ok().filter(|n|*n>0)
                .ok_or_else(||Error::bad("对象编号无效"))).collect::<Result<Vec<_>,_>>()?;
            if ids.len()>200 {return Err(Error::bad("选择项过多"));}
            q.push(" AND t.id=ANY(").push_bind(ids).push("::bigint[])");
            continue;
        }
        if k == "filter.department_ids" && matches!(d, Dataset::Users|Dataset::Resources) {
            let deps=v.split(',').map(|id| id.parse::<i64>().ok().filter(|x| *x>0)
                .ok_or_else(|| Error::bad("部门编号无效"))).collect::<Result<Vec<_>,_>>()?;
            if deps.len()>2000 {return Err(Error::bad("部门筛选项过多"));}
            if matches!(d,Dataset::Users) {
                q.push(" AND t.role<>'admin' AND t.department_id=ANY(").push_bind(deps).push("::bigint[])");
            } else if let Some(own) = resource_department {
                if deps.iter().any(|&department| department != own) {
                    q.push(" AND FALSE");
                }
            } else {
                // Check the intersection via the existing department/resource index.
                // DISTINCT preserves array containment semantics for repeated IDs.
                q.push(" AND t.id IN (WITH wanted AS MATERIALIZED (SELECT DISTINCT unnest(")
                    .push_bind(deps)
                    .push("::bigint[]) AS department_id) SELECT rd.resource_id FROM wanted
                           JOIN resource_departments rd USING(department_id)
                           GROUP BY rd.resource_id HAVING count(*)=(SELECT count(*) FROM wanted))");
            }
            continue;
        }
        let field = k
            .strip_prefix("filter.")
            .filter(|f| fields.contains(f))
            .ok_or_else(|| Error::bad("不支持这个筛选字段"))?;
        if v.len() > 200 {
            return Err(Error::bad("筛选条件过长"));
        }
        if field == "lab_id" && v == "unassigned" && matches!(d, Dataset::Users) {
            q.push(" AND t.lab_id IS NULL");
            continue;
        }
        if field == "department_id" && v == "global_admin" && matches!(d, Dataset::Users) {
            q.push(" AND t.role='admin'");
            continue;
        }
        if field == "department_id" && v == "unassigned" {
            if resource_department.is_some() {
                q.push(" AND FALSE");
                continue;
            }
            if matches!(d, Dataset::Resources | Dataset::MyResources | Dataset::Groups) {
                q.push(" AND cardinality(t.department_ids)=0");
            } else if matches!(d, Dataset::Users) {
                q.push(" AND t.department_id IS NULL AND t.role<>'admin'");
            } else {
                q.push(" AND t.department_id IS NULL");
            }
            continue;
        }
        if field == "department_id" && matches!(d, Dataset::Resources | Dataset::MyResources | Dataset::Groups) {
            let z = v.parse::<i64>().map_err(|_| Error::bad("部门编号无效"))?;
            if matches!(d, Dataset::Resources | Dataset::MyResources) {
                if let Some(own) = resource_department {
                    if z != own {
                        q.push(" AND FALSE");
                    }
                } else {
                    filter_resource_department(&mut q, z);
                }
            } else {
                q.push(" AND ").push_bind(z).push("=ANY(t.department_ids)");
            }
            continue;
        }
        let col = d.col(field);
        if [
            "name",
            "real_name",
            "username",
            "email",
            "description",
            "target",
            "effective_shell", "actor_display", "actor_name", "actor_username", "action_label", "target_name", "target_kind",
            "department_name", "lab_name",
        ]
        .contains(&field)
        {
            q.push(" AND strpos(lower(coalesce(")
                .push(col)
                .push(",'')),lower(")
                .push_bind(v.clone())
                .push("))>0");
        } else if [
            "id",
            "department_id",
            "user_id",
            "created_by",
            "uses",
            "owner_id",
            "actor_id",
            "lab_id",
            "enrollment_year",
            "uid_number",
            "gid_number",
            "posix_gid",
        ]
        .contains(&field)
        {
            let value = v
                .parse::<i64>()
                .map_err(|_| Error::bad("此筛选字段需要数字"))?;
            q.push(" AND ").push(col).push("=").push_bind(value);
        } else if field == "active" {
            let value = v
                .parse::<bool>()
                .map_err(|_| Error::bad("active 需要 true 或 false"))?;
            q.push(" AND ").push(col).push("=").push_bind(value);
        } else if field == "expires_on" {
            let date = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d")
                .map_err(|_| Error::bad("日期格式应为 YYYY-MM-DD"))?;
            q.push(" AND ").push(col).push("=").push_bind(date);
        } else {
            q.push(" AND (")
                .push(col)
                .push(")::text=")
                .push_bind(v.clone());
        }
    }
    if let Some(t) = p.get("q").filter(|t| !t.is_empty()) {
        if t.len() > 200 {
            return Err(Error::bad("搜索词过长"));
        }
        if matches!(d,Dataset::Audit) {
            for word in t.split_whitespace().take(12) {
                q.push(" AND strpos(lower(concat_ws(' ',t.actor_display,t.action,t.action_label,t.target_kind,t.target_name,t.target,t.department_name,t.source_ip,t.service,t.client,
                 CASE WHEN t.action LIKE 'host.pam.%' THEN 'Linux PAM' WHEN t.action IN ('auth.login','auth.passkey.login','sso.login') THEN '资源中心 门户 本人账号' END)),lower(")
                    .push_bind(word.to_owned()).push("))>0");
            }
        } else {
        q.push(" AND (");
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                q.push(" OR ");
            }
            let col = if *field == "department_id" {
                displayed_department.clone().unwrap_or_else(|| d.col(field))
            } else {
                d.col(field)
            };
            q.push("strpos(lower(coalesce((")
                .push(col)
                .push(")::text,'')),lower(")
                .push_bind(t.clone())
                .push("))>0");
        }
        q.push(")");
        }
    }
    q.push("), picked AS (SELECT id,sk FROM filtered ORDER BY sk")
        .push(direction)
        .push(",id DESC LIMIT ")
        .push_bind(lim)
        .push(" OFFSET ")
        .push_bind((n - 1) * lim)
        .push(") SELECT jsonb_build_object('items',COALESCE((SELECT jsonb_agg((")
        .push(row)
        .push(") ORDER BY p.sk")
        .push(direction)
        .push(",p.id DESC) FROM picked p JOIN ")
        .push(projected)
        .push(" t ON t.id=p.id");
    if let Some(window) = audit_window {
        q.push(" AND t.occurred_at>=").push_bind(window.from)
            .push(" AND t.occurred_at<=").push_bind(window.to);
    }
    q.push("),'[]'::jsonb),'total',(SELECT count(*) FROM filtered))");
    let mut data: Value = q.build_query_scalar().fetch_one(&s.pool).await?;
    if let Some(window) = audit_window {
        crate::client::enrich(&mut data);
        data["time_range"] = window.response();
    }
    data["page"] = json!(n);
    data["page_size"] = json!(lim);
    Ok(Json(data))
}
macro_rules! adm {
    ($f:ident,$d:ident) => {
        pub async fn $f(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>) -> R {
            administrator(&s, &h).await?;
            page(&s, Dataset::$d, None, p).await
        }
    };
}
macro_rules! scoped {
    ($f:ident,$d:ident) => {
        pub async fn $f(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>) -> R {
            let scope = management_scope(&s, &h).await?;
            scoped_page(&s,Dataset::$d,scope.department(),scope.lab().map(|l|(scope.actor(),l)),p).await
        }
    };
}
pub async fn applications(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>)->R {
    let scope=management_scope(&s,&h).await?;
    approvals(&s,scope,p).await
}
pub(crate) async fn approvals(s:&App,scope:ManagementScope,p:Params)->R {
    scoped_page(s,Dataset::Apps,scope.department(),scope.lab().map(|l|(scope.actor(),l)),p).await
}
pub async fn invitations(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>,
    axum::Extension(site): axum::Extension<crate::sites::Site>) -> R {
    let scope = management_scope(&s, &h).await?;
    let Json(mut page) = scoped_page(&s,Dataset::Invitations,scope.department(),scope.lab().map(|l|(scope.actor(),l)),p).await?;
    #[cfg(feature="services")]
    if let Some(items) = page["items"].as_array_mut() {
        let ids: Vec<i64> = items.iter().filter_map(|r|r["id"].as_i64()).collect();
        let links:Vec<(i64,Vec<u8>)> = sqlx::query_as("SELECT id,sealed_link FROM invitations WHERE id=ANY($1) AND sealed_link IS NOT NULL AND revoked_at IS NULL")
            .bind(ids).fetch_all(&s.pool).await?;
        let links:HashMap<_,_>=links.into_iter().collect();
        for item in items {
            let Some(id)=item["id"].as_i64() else {continue};
            if let Some(data)=links.get(&id) {
                let link=s.svc.open_invitation(id,data).map_err(|_|Error::internal())?;
                item["url"]=json!(format!("{}#apply={}",site.root_url(),link["token"].as_str().ok_or_else(Error::internal)?));
                item["suggestions"]=link["suggestions"].clone();
            }
        }
    }
    Ok(Json(page))
}
scoped!(users, Users);
adm!(departments, Departments);
scoped!(groups, Groups);
pub async fn resources(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>) -> R {
    let scope = management_scope(&s, &h).await?;
    let page = scoped_page(&s, Dataset::Resources, scope.department(), scope.lab().map(|l| (scope.actor(), l)), p).await?;
    with_terminals(&s, scope.actor(), page).await
}

async fn with_terminals(s: &App, actor: i64, mut page: Json<Value>) -> R {
    let Some(items) = page.0["items"].as_array_mut() else { return Ok(page) };
    let ids: Vec<i64> = items.iter()
        .filter(|item| item["kind"] == "server" && item["active"] == true)
        .filter_map(|item| item["id"].as_i64()).collect();
    if ids.is_empty() { return Ok(page); }
    let links: Vec<(i64, String)> = sqlx::query_as(
        "SELECT DISTINCT ON (l.server_id) l.server_id, app.url
         FROM terminal_resource_links l
         JOIN resources app ON app.id=l.application_id AND app.active AND app.kind='application'
         JOIN effective_grants g ON g.resource_id=app.id AND g.user_id=$1
         WHERE l.server_id=ANY($2) AND app.url IS NOT NULL
         ORDER BY l.server_id, app.id"
    ).bind(actor).bind(&ids).fetch_all(&s.pool).await?;
    let links: HashMap<_, _> = links.into_iter().collect();
    for item in items {
        if let Some(url) = item["id"].as_i64().and_then(|id| links.get(&id)) {
            item["terminal_url"] = json!(url);
        }
    }
    Ok(page)
}
scoped!(labs, Labs);
scoped!(audit_events, Audit);
#[cfg(feature = "sso")]
adm!(list_sso_links, SsoLinks);
pub async fn member_resources(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>) -> R {
    let (id, _) = actor(&s, &h).await?;
    catalog(&s,id,p).await
}
pub(crate) async fn catalog(s:&App,id:i64,p:Params)->R {
    let result = page(s, Dataset::MyResources, Some(id), p).await?;
    with_terminals(s, id, result).await
}
pub async fn member_apps(State(s): State<App>, h: HeaderMap, Query(p): Query<Params>) -> R {
    let (id, _) = actor(&s, &h).await?;
    page(&s, Dataset::MyApps, Some(id), p).await
}
