use super::*;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
fn crypt(
    key: &[u8],
    issuer: &str,
    id: i64,
    rev: i32,
    input: &[u8],
    seal: bool,
) -> Result<Vec<u8>, Fail> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| ERR)?);
    let aad = Aad::from(json!([issuer, id, rev]).to_string().into_bytes());
    if seal {
        let iv = rand::random::<[u8; 12]>();
        let mut buf = input.to_vec();
        let tag = key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(iv), aad, &mut buf)
            .map_err(|_| ERR)?;
        Ok([iv.as_slice(), tag.as_ref(), &buf].concat())
    } else {
        if input.len() < 28 {
            return Err(ERR);
        }
        let mut buf = [&input[28..], &input[12..28]].concat();
        Ok(key
            .open_in_place(
                Nonce::try_assume_unique_for_key(&input[..12]).map_err(|_| ERR)?,
                aad,
                &mut buf,
            )
            .map_err(|_| ERR)?
            .to_vec())
    }
}
fn describe(c: &V, issuer: &str) -> V {
    let mut out = c.clone();
    out.as_object_mut().unwrap().retain(|k, _| {
        matches!(
            k.as_str(),
            "resource_id"
                | "client_id"
                | "protocol"
                | "callbacks"
                | "method"
                | "enabled"
                | "revision"
        )
    });
    out["issuer"] = json!(issuer);
    out["secret_configured"] = json!(!strv(c, "secret").is_empty());
    if out["revision"].is_null() {
        out["revision"] = json!(0)
    }
    if out["enabled"].is_null() {
        out["enabled"] = json!(true)
    }
    if out["callbacks"].is_null() {
        out["callbacks"] = json!([c["callback_url"]])
    }
    if out["method"].is_null() {
        out["method"] = json!("client_secret_basic")
    }
    out
}
async fn report(p: &Provider) -> Result<(), Fail> {
    let map = p.clients.read().await;
    let items: Vec<_> = map
        .values()
        .filter(|c| c["enabled"] != false)
        .map(|c| describe(c, &p.issuer))
        .collect();
    sqlx::query("insert into sso_provider_inventory(singleton,reported_at,clients) values(true,now(),$1) on conflict(singleton) do update set reported_at=now(),clients=excluded.clients").bind(json!(items)).execute(&p.db).await?;
    Ok(())
}
pub async fn init(app: &App, dir: &str) -> Result<Idp, Box<dyn std::error::Error>> {
    let read = |k: &str| std::fs::read_to_string(format!("{dir}/{k}")).map(|s| s.trim().to_owned());
    let issuer = std::env::var("LAB_ISSUER")?;
    let url = Url::parse(&issuer)?;
    if url.scheme() != "https"
        || url.path() != "/realms/lab"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("invalid issuer".into());
    }
    let origin = url.origin().ascii_serialization();
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect_with(
            sqlx::postgres::PgConnectOptions::new()
                .socket(std::env::var("LAB_PG_SOCKET")?)
                .database(&std::env::var("PGDATABASE")?)
                .username("lab_provider")
                .password(&read("database")?),
        )
        .await?;
    let key = RsaPrivateKey::from_pkcs8_pem(&read("oidc.key")?)?;
    let config_key = std::fs::read(format!("{dir}/config.key"))?;
    let mut clients = HashMap::new();
    for c in serde_json::from_str::<Vec<V>>(&read("clients.json")?)? {
        clients.insert(c["resource_id"].as_i64().ok_or("invalid seed")?, c);
    }
    for (id, rev, bytes) in sqlx::query_as::<_, (i64, i32, Vec<u8>)>(
        "select resource_id,revision,payload from provider_overrides where issuer=$1",
    )
    .bind(&issuer)
    .fetch_all(&db)
    .await?
    {
        let data = crypt(&config_key, &issuer, id, rev, &bytes, false)
            .map_err(|_| "invalid client configuration")?;
        let c: V = serde_json::from_slice(&data)?;
        if c["resource_id"] != id || c["revision"] != rev {
            return Err("client revision mismatch".into());
        }
        clients.insert(id, c);
    }
    let hosts = if std::path::Path::new(dir).join("ssh-hosts.json").exists() {
        serde_json::from_str(&read("ssh-hosts.json")?)?
    } else {
        HashMap::new()
    };
    let p = Arc::new(Provider {
        app: app.clone(),
        db,
        issuer,
        host: origin[8..].to_string(),
        origin,
        key,
        kid: read("kid")?,
        dir: dir.to_string(),
        config_key,
        clients: tokio::sync::RwLock::new(clients),
        cert: read("saml.crt")?
            .lines()
            .filter(|s| !s.starts_with('-'))
            .collect(),
        terminal: ssh::Terminal::new(hosts),
        signers: tokio::sync::Semaphore::new(8),
    });
    report(&p).await.map_err(|_| "inventory unavailable")?;
    let b = p.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if report(&b).await.is_err() {
                eprintln!("inventory refresh failed")
            }
            let _ = sqlx::query("delete from provider_state where expires<now()")
                .execute(&b.db)
                .await;
        }
    });
    Ok(p)
}
fn validate(v: &V, old: &V, id: i64, rev: i32) -> Result<V, Fail> {
    let client = strv(v, "client_id");
    let proto = strv(v, "protocol");
    let callbacks = v["callbacks"].as_array().ok_or(BAD)?;
    if !matches!(proto, "saml" | "oidc")
        || !v["enabled"].is_boolean()
        || !(1..=512).contains(&client.len())
        || !client
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>\"'\\".contains(&b))
        || callbacks.is_empty()
        || callbacks.len() > if proto == "oidc" { 32 } else { 1 }
    {
        return Err(BAD);
    }
    for (n, cb) in callbacks.iter().enumerate() {
        let s = cb.as_str().ok_or(BAD)?;
        let url = Url::parse(s).map_err(|_| BAD)?;
        if !s.starts_with("https://")
            || s.len() > 2048
            || !url.username().is_empty()
            || url.password().is_some()
            || s.contains(['*', '#', '\\', '<', '>', '"'])
            || s.chars().any(|x| x.is_whitespace() || x.is_control())
            || callbacks[..n].contains(cb)
        {
            return Err(BAD);
        }
    }
    let mut c = json!({"resource_id":id,"revision":rev,"client_id":client,"protocol":proto,"enabled":v["enabled"],"callbacks":callbacks,"callback_url":callbacks[0]});
    if proto == "oidc" {
        if !matches!(
            strv(v, "method"),
            "client_secret_post" | "client_secret_basic"
        ) {
            return Err(BAD);
        }
        let mut secret = strv(v, "secret");
        if secret.is_empty() {
            secret = strv(old, "secret")
        } else if !(32..=512).contains(&secret.len())
            || !secret.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(BAD);
        }
        if secret.is_empty() {
            return Err(BAD);
        }
        c["secret"] = json!(secret);
        c["method"] = v["method"].clone();
        for k in ["directory_domain", "directory_username"] {
            c[k] = old[k].clone()
        }
    }
    Ok(c)
}
pub async fn manage(
    State(p): State<Idp>,
    Path(id): Path<i64>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Res {
    if hdr(&h, "origin") != p.origin {
        return Err(NO);
    }
    let uid = administrator(&p.app, &h).await.map_err(|_| NO)?;
    if !sqlx::query_scalar::<_, bool>(
        "select exists(select 1 from resources where id=$1 and kind='application')",
    )
    .bind(id)
    .fetch_one(&p.app.pool)
    .await?
    {
        return Err(BAD);
    }
    let mut map = p.clients.write().await;
    let old = map.get(&id).cloned().unwrap_or(V::Null);
    let mut rev = old["revision"].as_i64().unwrap_or(0) as i32;
    let action = strv(&v, "action");
    if action == "read" {
        return Ok(Json(if old.is_null() {
            json!({"issuer":p.issuer,"revision":0,"enabled":false})
        } else {
            describe(&old, &p.issuer)
        })
        .into_response());
    }
    let conflict = Fail(409, "配置已变更或客户端 ID 重复，请重新加载");
    if v["revision"] != rev {
        return Err(conflict);
    }
    let mut tx = p.db.begin().await?;
    let mut saved = None;
    let result = match action {
        "copy" if old["secret"].is_string() => json!({"secret":old["secret"]}),
        "save" => {
            rev += 1;
            let c = validate(&v, &old, id, rev)
                .map_err(|_| Fail(400, "请检查客户端 ID、回调地址和密钥格式"))?;
            if map
                .iter()
                .any(|(k, o)| *k != id && o["client_id"] == c["client_id"])
            {
                return Err(conflict);
            }
            let bytes = crypt(
                &p.config_key,
                &p.issuer,
                id,
                rev,
                c.to_string().as_bytes(),
                true,
            )?;
            if sqlx::query("insert into provider_overrides(resource_id,issuer,revision,payload) values($1,$2,$3,$4) on conflict(resource_id) do update set revision=excluded.revision,payload=excluded.payload where provider_overrides.revision=excluded.revision-1 and provider_overrides.issuer=excluded.issuer").bind(id).bind(&p.issuer).bind(rev).bind(bytes).execute(&mut *tx).await?.rows_affected()!=1{return Err(conflict)}
            sqlx::query("insert into sso_imported_client(resource_id,issuer,client_id,protocol,callback_url,secret_verified) values($1,$2,$3,$4,$5,$6) on conflict(resource_id,issuer) do update set client_id=$3,protocol=$4,callback_url=$5,secret_verified=$6,verified_at=now()").bind(id).bind(&p.issuer).bind(strv(&c,"client_id")).bind(strv(&c,"protocol")).bind(strv(&c,"callback_url")).bind(c["protocol"]=="oidc").execute(&mut *tx).await?;
            let out = describe(&c, &p.issuer);
            saved = Some(c);
            out
        }
        _ => return Err(BAD),
    };
    sqlx::query(
        "insert into provider_changes(actor_id,resource_id,action,revision) values($1,$2,$3,$4)",
    )
    .bind(uid)
    .bind(id)
    .bind(action)
    .bind(rev)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if let Some(c) = saved {
        map.insert(id, c);
        drop(map);
        report(&p).await?
    }
    Ok(Json(result).into_response())
}
