use super::*;
use reqwest::{Client, Url};
use serde_json::Value;

const ADMIN: &str = "http://broker:8080/admin/realms/lab/clients";
fn provider() -> Error {
    Error::new(
        502,
        "client_provider",
        "无法核对 Keycloak 配置，请刷新后重试",
    )
}
fn conflict() -> Error {
    Error::new(
        409,
        "client_changed",
        "客户端 ID 已存在或配置已变化，请重新打开接入配置",
    )
}
struct Remote {
    http: Client,
    auth: String,
}
impl Remote {
    async fn connect() -> Result<Self, Error> {
        let key = tokio::fs::read_to_string("/run/secrets/client_manager")
            .await
            .map_err(|_| provider())?;
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(6))
            .build()
            .map_err(|_| provider())?;
        let response = http
            .post("http://broker:8080/realms/lab/protocol/openid-connect/token")
            .form(&[
                ("client_id", "lab-client-manager"),
                ("client_secret", key.trim()),
                ("grant_type", "client_credentials"),
            ])
            .send()
            .await
            .map_err(|_| provider())?
            .error_for_status()
            .map_err(|_| provider())?;
        let auth = response.json::<Value>().await.map_err(|_| provider())?["access_token"]
            .as_str()
            .ok_or_else(provider)?
            .to_owned();
        Ok(Self { http, auth })
    }
    async fn read(&self, path: &str) -> Result<Value, Error> {
        self.http
            .get(format!("{ADMIN}/{path}"))
            .bearer_auth(&self.auth)
            .send()
            .await
            .map_err(|_| provider())?
            .error_for_status()
            .map_err(|_| provider())?
            .json()
            .await
            .map_err(|_| provider())
    }
    async fn write(&self, uid: &str, data: &Value) -> Result<(), Error> {
        let r = self
            .http
            .put(format!("{ADMIN}/{uid}"))
            .bearer_auth(&self.auth)
            .json(data)
            .send()
            .await
            .map_err(|_| provider())?;
        match r.status().as_u16() {
            204 | 200 => Ok(()),
            409 => Err(conflict()),
            400 => Err(Error::bad("请检查客户端 ID、地址和密钥格式")),
            _ => Err(provider()),
        }
    }
}
fn urls(v: &Value, origins: bool) -> Result<Vec<String>, Error> {
    let bad = || {
        Error::bad(
            "请填写完整的 HTTPS 地址，每行一个，不可使用通配符。来源地址仅填写协议、主机和端口。",
        )
    };
    let list = v
        .as_array()
        .filter(|l| l.len() <= 32 && (origins || !l.is_empty()))
        .ok_or_else(bad)?;
    let mut result = Vec::new();
    for value in list {
        let raw = value.as_str().ok_or_else(bad)?;
        let u = Url::parse(raw).map_err(|_| bad())?;
        if raw.len() > 2048
            || raw.contains(['*', '\\'])
            || raw.chars().any(|c| c.is_whitespace() || c.is_control())
            || !raw.starts_with("https://")
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.fragment().is_some()
            || (origins && (u.path() != "/" || u.query().is_some()))
        {
            return Err(bad());
        }
        let item = if origins {
            u.origin().ascii_serialization()
        } else {
            raw.to_owned()
        };
        if !result.contains(&item) {
            result.push(item);
        }
    }
    Ok(result)
}
fn view(raw: &Value, issuer: &str, proto: &str, revision: &str) -> Value {
    json!({"issuer":issuer,"revision":revision,"protocol":proto,"name":raw["name"],"description":raw["description"],
        "client_id":raw["clientId"],"callbacks":raw["redirectUris"],"origins":raw["webOrigins"],
        "enabled":raw["enabled"],"base_url":raw["baseUrl"],"certificate":raw["attributes"]["saml.signing.certificate"]})
}
fn patch(v: &Value, proto: &str) -> Result<Value, Error> {
    let cid = txt(v, "client_id", 255)?;
    if cid.chars().any(|c| c.is_control() || c.is_whitespace()) || cid.contains(['*', '\\']) {
        return Err(Error::bad("客户端 ID 不可包含空白或通配符"));
    }
    let callbacks = urls(&v["callbacks"], false)?;
    let base = v["base_url"].as_str().unwrap_or("");
    if !base.is_empty() {
        urls(&json!([base]), false)?;
    }
    let desc = v["description"].as_str().unwrap_or("");
    if desc.len() > 2048 {
        return Err(Error::bad("应用说明过长"));
    }
    let mut data = json!({"clientId":cid,"name":txt(v,"name",255)?,"enabled":v["enabled"].as_bool().ok_or_else(||Error::bad("请指定启用状态"))?,
        "description":desc,"baseUrl":base,"redirectUris":callbacks});
    if proto == "oidc" {
        data["webOrigins"] = json!(urls(&v["origins"], true)?);
        if let Some(key) = v["client_secret"].as_str().filter(|s| !s.is_empty()) {
            if !(16..=255).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Error::bad("新密钥须包含 16 至 255 个可见 ASCII 字符"));
            }
            data["secret"] = json!(key);
        }
    } else if !v["client_secret"].is_null() {
        return Err(Error::bad("SAML 不使用客户端密钥"));
    }
    Ok(data)
}
enum Operation {
    Read,
    Copy,
    Save(Value),
}
async fn run(s: App, h: HeaderMap, id: i64, op: Operation) -> R {
    let who = administrator(&s, &h).await?;
    throttle(&s, format!("client-admin:{who}"), 90, 60)?;
    let mut tx = s.pool.begin().await?;
    let issuer = std::env::var("LAB_CLIENT_ISSUER").map_err(|_| provider())?;
    let (uid,cid,proto,rev):(String,String,String,String)=sqlx::query_as(
        "SELECT c.provider_uuid,c.client_id,c.protocol,c.verified_at::text FROM sso_imported_client c
         JOIN resources r ON r.id=c.resource_id AND r.kind='application'
         JOIN oidc_provider p ON p.id=1 AND p.issuer=c.issuer
         WHERE c.resource_id=$1 AND c.issuer=$2 AND c.provider_uuid IS NOT NULL FOR UPDATE OF c")
         .bind(id).bind(&issuer).fetch_optional(&mut *tx).await?.ok_or_else(Error::missing)?;
    if uid.len() != 36 || !uid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(conflict());
    }
    let remote = Remote::connect().await?;
    let old = remote.read(&uid).await?;
    let saml = proto == "saml";
    if old["id"] != uid
        || old["clientId"] != cid
        || old["protocol"] != if saml { "saml" } else { "openid-connect" }
        || old["serviceAccountsEnabled"] == true
        || old["publicClient"] == true
    {
        return Err(conflict());
    }
    let result = match op {
        Operation::Read => view(&old, &issuer, &proto, &rev),
        Operation::Copy => {
            if saml {
                return Err(Error::bad("SAML 不使用客户端密钥"));
            }
            let secret = remote.read(&format!("{uid}/client-secret")).await?;
            let key = secret["value"]
                .as_str()
                .filter(|k| !k.is_empty())
                .ok_or_else(provider)?;
            audit(&mut tx, Some(who), "sso.client.secret.read", id).await?;
            json!({"client_secret":key})
        }
        Operation::Save(v) => {
            if v["revision"] != rev || v["protocol"] != proto {
                return Err(conflict());
            }
            let mut data = patch(&v, &proto)?;
            if saml {
                data["attributes"] = old["attributes"].clone();
                data["attributes"]["saml_assertion_consumer_url_post"] =
                    data["redirectUris"][0].clone();
                if let Some(cert) = v["certificate"].as_str().filter(|s| !s.trim().is_empty()) {
                    let raw: String = cert
                        .replace("-----BEGIN CERTIFICATE-----", "")
                        .replace("-----END CERTIFICATE-----", "")
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    if !(128..=16384).contains(&raw.len())
                        || !raw
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c))
                    {
                        return Err(Error::bad("请填写 PEM 格式的签名公认证书"));
                    }
                    data["attributes"]["saml.signing.certificate"] = json!(raw);
                    data["attributes"]["saml.client.signature"] = json!("true");
                }
            }
            let new_id = data["clientId"].as_str().ok_or_else(provider)?;
            let cb = data["redirectUris"][0].as_str().ok_or_else(provider)?;
            let revision:String=sqlx::query_scalar("UPDATE sso_imported_client SET client_id=$1,callback_url=$2,verified_at=clock_timestamp()
              WHERE resource_id=$3 AND issuer=$4 RETURNING verified_at::text").bind(new_id).bind(cb).bind(id).bind(&issuer)
              .fetch_one(&mut *tx).await.map_err(|_|conflict())?;
            audit(&mut tx, Some(who), "sso.client.updated", id).await?;
            remote.write(&uid, &data).await?;
            let mut updated = old;
            updated
                .as_object_mut()
                .ok_or_else(provider)?
                .extend(data.as_object().ok_or_else(provider)?.clone());
            view(&updated, &issuer, &proto, &revision)
        }
    };
    tx.commit().await?;
    Ok(Json(result))
}
pub(super) async fn read(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>) -> R {
    run(s, h, id, Operation::Read).await
}
pub(super) async fn copy(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(_): J) -> R {
    run(s, h, id, Operation::Copy).await
}
pub(super) async fn save(State(s): State<App>, h: HeaderMap, Path(id): Path<i64>, Json(v): J) -> R {
    run(s, h, id, Operation::Save(v)).await
}

pub(super) async fn create(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<i64>,
    Json(v): J,
) -> R {
    let who = administrator(&s, &h).await?;
    throttle(&s, format!("client-create:{who}"), 20, 60)?;
    let issuer = std::env::var("LAB_CLIENT_ISSUER").map_err(|_| provider())?;
    let mut tx = s.pool.begin().await?;
    let name: String = sqlx::query_scalar(
        "SELECT name FROM resources WHERE id=$1 AND kind='application' AND active
        AND EXISTS(SELECT 1 FROM oidc_provider WHERE id=1 AND issuer=$2 AND enabled) FOR UPDATE",
    )
    .bind(id)
    .bind(&issuer)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    let proto = txt(&v, "protocol", 16)?;
    let cb = txt(&v, "callback_url", 2048)?;
    urls(&json!([cb]), false)?;
    let mut spec = lab_sso::broker::registration(
        id,
        &name,
        proto,
        cb,
        v["entity_id"].as_str(),
        v["sp_certificate"].as_str(),
        &token(),
        false,
    )
    .map_err(|_| Error::bad("请核对协议、回调路径和签名证书"))?;
    let saml = proto == "saml";
    let cid = spec["clientId"].as_str().ok_or_else(provider)?.to_owned();
    let added=sqlx::query("INSERT INTO sso_imported_client(resource_id,issuer,protocol,client_id,callback_url,secret_verified,imported)
        VALUES($1,$2,$3,$4,$5,$6,false) ON CONFLICT DO NOTHING")
        .bind(id).bind(&issuer).bind(if saml {"saml"}else{"oidc"}).bind(&cid).bind(cb).bind(!saml)
        .execute(&mut *tx).await?.rows_affected();
    if added != 1 {
        return Err(conflict());
    }
    audit(&mut tx, Some(who), "sso.client.created", id).await?;
    let remote = Remote::connect().await?;
    spec["attributes"]["lab.resource.id"] = json!(id.to_string());
    let res = remote
        .http
        .post(ADMIN)
        .bearer_auth(&remote.auth)
        .json(&spec)
        .send()
        .await
        .map_err(|_| provider())?;
    if res.status() == 409 {
        return Err(conflict());
    }
    if res.status() != 201 {
        return Err(provider());
    }
    let uid = res
        .headers()
        .get(header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.rsplit('/').next())
        .filter(|s| s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        .ok_or_else(provider)?;
    sqlx::query(
        "UPDATE sso_imported_client SET provider_uuid=$1 WHERE resource_id=$2 AND issuer=$3",
    )
    .bind(uid)
    .bind(id)
    .bind(&issuer)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"status":"created","client_id":cid})))
}
