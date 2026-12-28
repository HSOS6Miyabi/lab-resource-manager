use super::*;
use rsa::{
    pkcs1v15::SigningKey,
    signature::{RandomizedSigner, SignatureEncoding},
};
use sha2::{Digest, Sha256};
const INVALID: Fail = Fail(400, "invalid_grant");
const CLIENT: Fail = Fail(401, "invalid_client");
const TOKEN: Fail = Fail(401, "invalid_token");
pub async fn discovery(State(p): State<Idp>) -> Json<V> {
    let b = format!("{}/protocol/openid-connect", p.issuer);
    let mut claims = vec![
        "sub",
        "email",
        "email_verified",
        "name",
        "family_name",
        "given_name",
        "preferred_username",
        "picture",
        "dsm_username",
        "resource_admin",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    if let Ok(names) =
        sqlx::query_scalar::<_, String>("select distinct claim_name from oidc_resource_clients")
            .fetch_all(&p.db)
            .await
    {
        claims.extend(names)
    }
    Json(
        json!({"issuer":p.issuer,"authorization_endpoint":format!("{b}/auth"),"token_endpoint":format!("{b}/token"),"jwks_uri":format!("{b}/certs"),"userinfo_endpoint":format!("{b}/userinfo"),"introspection_endpoint":format!("{b}/token/introspect"),"revocation_endpoint":format!("{b}/revoke"),"end_session_endpoint":format!("{b}/logout"),"response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code","refresh_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"],"code_challenge_methods_supported":["S256"],"scopes_supported":["openid","profile","email","offline_access"],"claims_supported":claims}),
    )
}
pub async fn certs(State(p): State<Idp>) -> Json<V> {
    Json(
        json!({"keys":[{"alg":"RS256","kty":"RSA","use":"sig","kid":p.kid,"n":URL64.encode(p.key.n().to_bytes_be()),"e":URL64.encode(p.key.e().to_bytes_be())}]}),
    )
}
pub async fn auth(
    State(p): State<Idp>,
    h: HeaderMap,
    m: Method,
    RawQuery(q): RawQuery,
    b: Bytes,
) -> Res {
    let a = if m == Method::GET {
        params(q.as_deref().unwrap_or("").as_bytes())?
    } else {
        form(&h, &b)?
    };
    let id = if param(&a, "prompt").split_whitespace().any(|x| x == "login")
        || param(&a, "max_age") == "0"
    {
        None
    } else {
        actor(&p.app, &h).await.ok().map(|x| x.0)
    };
    authorize(&p, &h, a, id).await
}
fn scope(data: &V, k: &str) -> bool {
    strv(data, "scope").split_ascii_whitespace().any(|s| s == k)
}
fn revision(c: &V) -> i64 {
    c["revision"].as_i64().unwrap_or(0)
}
pub async fn authorize(p: &Idp, h: &HeaderMap, a: Params, id: Option<i64>) -> Res {
    let c = p.find(param(&a, "client_id")).await?;
    let callback = param(&a, "redirect_uri");
    if c["protocol"] != "oidc"
        || !c["callbacks"]
            .as_array()
            .map_or(c["callback_url"] == callback, |arr| {
                arr.iter().any(|v| v == callback)
            })
        || param(&a, "response_type") != "code"
        || !matches!(param(&a, "response_mode"), "" | "query")
        || a.contains_key("request")
        || a.contains_key("request_uri")
    {
        return Err(BAD);
    }
    let challenge = param(&a, "code_challenge");
    if !challenge.is_empty() || a.contains_key("code_challenge_method") {
        if param(&a, "code_challenge_method") != "S256"
            || challenge.len() != 43
            || URL64.decode(challenge).is_err()
        {
            return Err(BAD);
        }
    }
    let mut url = Url::parse(callback).map_err(|_| BAD)?;
    if let Some(state) = a.get("state") {
        url.query_pairs_mut().append_pair("state", state);
    }
    let Some(uid) = id else {
        if param(&a, "prompt") == "none" {
            url.query_pairs_mut().append_pair("error", "login_required");
            return Ok(Redirect::to(url.as_str()).into_response());
        }
        return p.login(json!(a)).await;
    };
    let scopes = param(&a, "scope")
        .split_ascii_whitespace()
        .filter(|x| matches!(*x, "openid" | "profile" | "email" | "offline_access"))
        .collect::<Vec<_>>()
        .join(" ");
    let ip = hdr(h, "x-forwarded-for");
    let agent = hdr(h, "user-agent");
    let user = match p.account(&c, uid, true).await {
        Ok(u) => u,
        Err(e) => {
            p.log(
                &c,
                uid,
                if scopes.contains("openid") {
                    "oidc"
                } else {
                    "oauth2"
                },
                false,
                ip,
                agent,
            )
            .await;
            return Err(e);
        }
    };
    let code = rnd();
    let data = json!({"uid":uid,"sub":user["subject"],"client_id":c["client_id"],"rid":c["resource_id"],"revision":revision(&c),"scope":scopes,"nonce":a.get("nonce"),"redirect_uri":callback,"challenge":challenge,"auth_time":now(),"ip":ip,"agent":agent.chars().take(384).collect::<String>()});
    p.store("RustCode", &key(&code), data, 90).await?;
    url.query_pairs_mut().append_pair("code", &code);
    Ok(Redirect::to(url.as_str()).into_response())
}
fn key(t: &str) -> String {
    URL64.encode(Sha256::digest(t.as_bytes()))
}
fn form(h: &HeaderMap, b: &Bytes) -> Result<Params, Fail> {
    if hdr(h, "content-type").split(';').next() != Some("application/x-www-form-urlencoded") {
        return Err(BAD);
    }
    params(b)
}
async fn client(p: &Idp, h: &HeaderMap, a: &Params) -> Result<V, Fail> {
    let header = hdr(h, "authorization");
    let decoded;
    let (id, secret, method) = if let Some(v) = header.strip_prefix("Basic ") {
        if a.contains_key("client_secret") {
            return Err(CLIENT);
        }
        decoded = String::from_utf8(STANDARD.decode(v).map_err(|_| CLIENT)?).map_err(|_| CLIENT)?;
        let (id, secret) = decoded.split_once(':').ok_or(CLIENT)?;
        if a.get("client_id").is_some_and(|s| s != id) {
            return Err(CLIENT);
        }
        (id, secret, "client_secret_basic")
    } else if header.is_empty() {
        (
            param(a, "client_id"),
            param(a, "client_secret"),
            "client_secret_post",
        )
    } else {
        return Err(CLIENT);
    };
    let c = p.find(id).await.map_err(|_| CLIENT)?;
    if c["protocol"] != "oidc"
        || c["method"].as_str().unwrap_or("client_secret_basic") != method
        || secret.is_empty()
        || !eq(secret, strv(&c, "secret"))
    {
        return Err(CLIENT);
    }
    Ok(c)
}
async fn valid(p: &Idp, c: &V, d: &V) -> Result<V, Fail> {
    if c["client_id"] != d["client_id"]
        || c["resource_id"] != d["rid"]
        || d["revision"] != revision(c)
    {
        return Err(INVALID);
    }
    let user = p
        .account(c, d["uid"].as_i64().ok_or(INVALID)?, false)
        .await?;
    if user["subject"] != d["sub"] {
        return Err(INVALID);
    }
    Ok(user)
}
fn claims(c: &V, d: &V, u: &V) -> V {
    let mut out = json!({"sub":u["subject"]});
    if scope(d, "profile") {
        out["name"] = u["real_name"].clone();
        out["given_name"] = u["username"].clone();
        out["preferred_username"] = json!(strv(u, "username").to_lowercase());
        out["family_name"] = json!(u["uid_number"].to_string());
        if u["picture"].is_string() {
            out["picture"] = u["picture"].clone()
        }
        if let Some(k) = u["claim"].as_str() {
            out[k] = u["ids"].clone();
            out["resource_admin"] = u["admin"].clone()
        }
    }
    if c["directory_username"] == true {
        let name = strv(u, "username");
        let domain = strv(c, "directory_domain");
        out["dsm_username"] = json!(if domain.is_empty() {
            name.to_owned()
        } else {
            format!("{name}@{domain}")
        });
    }
    if scope(d, "email") {
        if u["email"].is_string() {
            out["email"] = u["email"].clone()
        }
        out["email_verified"] = u["email_verified"].clone()
    }
    out
}
async fn sign(p: &Idp, body: V) -> Result<String, Fail> {
    let _guard = p.signers.try_acquire().map_err(|_| ERR)?;
    let input = format!(
        "{}.{}",
        URL64.encode(json!({"alg":"RS256","kid":p.kid,"typ":"JWT"}).to_string()),
        URL64.encode(body.to_string())
    );
    let key = p.key.clone();
    tokio::task::spawn_blocking(move || {
        let sig = SigningKey::<Sha256>::new(key)
            .try_sign_with_rng(&mut rand::rngs::OsRng, input.as_bytes())
            .map_err(|_| ERR)?;
        Ok(format!("{input}.{}", URL64.encode(sig.to_bytes())))
    })
    .await
    .map_err(|_| ERR)?
}
pub async fn token(State(p): State<Idp>, h: HeaderMap, b: Bytes) -> Res {
    let a = form(&h, &b)?;
    let c = client(&p, &h, &a).await?;
    let (model, t) = match param(&a, "grant_type") {
        "authorization_code" => ("RustCode", param(&a, "code")),
        "refresh_token" => ("RustRefresh", param(&a, "refresh_token")),
        _ => return Err(Fail(400, "unsupported_grant_type")),
    };
    let d = p.load(model, &key(t), false).await.map_err(|_| INVALID)?;
    if model == "RustCode" {
        if d["redirect_uri"] != param(&a, "redirect_uri") {
            return Err(INVALID);
        }
        let verifier = param(&a, "code_verifier");
        if d["challenge"] != ""
            && (!(43..=128).contains(&verifier.len()) || !eq(strv(&d, "challenge"), &key(verifier)))
        {
            return Err(INVALID);
        }
    }
    let user = valid(&p, &c, &d).await?;
    p.load(model, &key(t), true).await.map_err(|_| INVALID)?;
    let access = rnd();
    let mut out =
        json!({"access_token":access,"token_type":"Bearer","expires_in":3600,"scope":d["scope"]});
    if scope(&d, "openid") {
        let mut body = claims(&c, &d, &user);
        // Large portraits are returned by UserInfo.
        body.as_object_mut().unwrap().remove("picture");
        let ts = now();
        for(k,v)in json!({"iss":p.issuer,"aud":d["client_id"],"iat":ts,"exp":ts+3600,"auth_time":d["auth_time"],"at_hash":URL64.encode(&Sha256::digest(access.as_bytes())[..16])}).as_object().unwrap(){body[k]=v.clone()}
        if d["nonce"].is_string() {
            body["nonce"] = d["nonce"].clone()
        }
        out["id_token"] = json!(sign(&p, body).await?);
    }
    let mut data = d.clone();
    data["exp"] = json!(now() + 3600);
    p.store("RustAccess", &key(&access), data, 3600).await?;
    if scope(&d, "offline_access") {
        let refresh = rnd();
        let mut data = d.clone();
        data["exp"] = json!(now() + 1209600);
        p.store("RustRefresh", &key(&refresh), data, 1209600)
            .await?;
        out["refresh_token"] = json!(refresh)
    }
    if model == "RustCode" {
        p.log(
            &c,
            d["uid"].as_i64().ok_or(ERR)?,
            if scope(&d, "openid") {
                "oidc"
            } else {
                "oauth2"
            },
            true,
            strv(&d, "ip"),
            strv(&d, "agent"),
        )
        .await
    }
    Ok(Json(out).into_response())
}
pub async fn info(State(p): State<Idp>, h: HeaderMap, b: Bytes) -> Res {
    let a = if b.is_empty() {
        Params::new()
    } else {
        form(&h, &b)?
    };
    let token = hdr(&h, "authorization")
        .strip_prefix("Bearer ")
        .unwrap_or_else(|| param(&a, "access_token"));
    let d = p
        .load("RustAccess", &key(token), false)
        .await
        .map_err(|_| TOKEN)?;
    let c = p.find(strv(&d, "client_id")).await.map_err(|_| TOKEN)?;
    let u = valid(&p, &c, &d).await.map_err(|_| TOKEN)?;
    Ok(Json(claims(&c, &d, &u)).into_response())
}
async fn inspect(p: &Idp, h: &HeaderMap, b: &Bytes, revoke: bool) -> Res {
    let a = form(h, b)?;
    let c = client(p, h, &a).await?;
    let id = key(param(&a, "token"));
    for model in ["RustAccess", "RustRefresh"] {
        if let Ok(d) = p.load(model, &id, false).await {
            if d["client_id"] != c["client_id"] {
                break;
            }
            if revoke {
                p.load(model, &id, true).await?;
                break;
            }
            if valid(p, &c, &d).await.is_ok() {
                return Ok(Json(json!({"active":true,"client_id":d["client_id"],"sub":d["sub"],"exp":d["exp"],"scope":d["scope"],"iss":p.issuer})).into_response());
            }
        }
    }
    if revoke {
        Ok(StatusCode::OK.into_response())
    } else {
        Ok(Json(json!({"active":false})).into_response())
    }
}
pub async fn revoke(State(p): State<Idp>, h: HeaderMap, b: Bytes) -> Res {
    inspect(&p, &h, &b, true).await
}
pub async fn introspect(State(p): State<Idp>, h: HeaderMap, b: Bytes) -> Res {
    inspect(&p, &h, &b, false).await
}
pub async fn logout(State(p): State<Idp>, h: HeaderMap, m: Method) -> Res {
    if m == Method::GET {
        return Ok(Html("<meta charset=utf-8><title>退出登录</title><form method=post><button>退出资源中心</button></form>").into_response());
    }
    if hdr(&h, "origin") != p.origin {
        return Err(NO);
    }
    let site = p.app.sites.resolve(&h).ok_or(NO)?.clone();
    let result = crate::accounts::logout(State(p.app.clone()), axum::Extension(site), h)
        .await
        .map_err(|_| ERR)?;
    let mut response = Redirect::to("/#/login").into_response();
    if let Some(cookie) = result.headers().get("set-cookie") {
        response.headers_mut().insert("set-cookie", cookie.clone());
    }
    Ok(response)
}
