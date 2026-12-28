use super::*;
use std::io::Read;
use tokio::io::AsyncWriteExt;
const NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const A: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
fn esc(x: &str) -> String {
    x.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
pub async fn metadata(State(p): State<Idp>) -> Response {
    let issuer = esc(&p.issuer);
    let cert = &p.cert;
    ([("content-type","application/xml")],format!(r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer}"><IDPSSODescriptor protocolSupportEnumeration="{NS}" WantAuthnRequestsSigned="false"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><NameIDFormat>{FORMAT}</NameIDFormat><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{issuer}/protocol/saml"/><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{issuer}/protocol/saml"/></IDPSSODescriptor></EntityDescriptor>"#)).into_response()
}
pub async fn login(
    State(p): State<Idp>,
    h: HeaderMap,
    m: Method,
    RawQuery(q): RawQuery,
    b: Bytes,
) -> Res {
    let a = if m == Method::GET {
        params(q.as_deref().unwrap_or("").as_bytes())?
    } else {
        params(&b)?
    };
    let relay = param(&a, "RelayState");
    if relay.len() > 2048 || a.contains_key("Signature") || a.contains_key("SigAlg") {
        return Err(BAD);
    }
    let raw = STANDARD.decode(param(&a, "SAMLRequest")).map_err(|_| BAD)?;
    let mut xml = String::new();
    if m == Method::GET {
        flate2::read::DeflateDecoder::new(&raw[..])
            .take(65537)
            .read_to_string(&mut xml)
            .map_err(|_| BAD)?;
    } else {
        xml = String::from_utf8(raw).map_err(|_| BAD)?
    }
    if xml.len() > 65536 || xml.contains("<!DOCTYPE") {
        return Err(BAD);
    }
    let doc = roxmltree::Document::parse(&xml).map_err(|_| BAD)?;
    let r = doc.root_element();
    let req = r.attribute("ID").ok_or(BAD)?;
    let ts = chrono::DateTime::parse_from_rfc3339(r.attribute("IssueInstant").ok_or(BAD)?)
        .map_err(|_| BAD)?
        .timestamp();
    if !r.has_tag_name((NS, "AuthnRequest"))
        || r.attribute("Version") != Some("2.0")
        || r.attribute("Destination") != Some(format!("{}/protocol/saml", p.issuer).as_str())
        || req.is_empty()
        || req.len() > 256
        || now().abs_diff(ts) > 300
        || r.descendants()
            .any(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature")))
    {
        return Err(BAD);
    }
    let mut issuers = r.children().filter(|n| n.has_tag_name((A, "Issuer")));
    let entity = issuers.next().and_then(|n| n.text()).ok_or(BAD)?;
    let c = p.find(entity).await?;
    if issuers.next().is_some()
        || c["protocol"] != "saml"
        || r.attribute("AssertionConsumerServiceURL")
            .is_some_and(|x| x != strv(&c, "callback_url"))
    {
        return Err(BAD);
    }
    let data =
        json!({"saml":true,"client":entity,"request":req,"relay":relay,"acs":c["callback_url"]});
    match actor(&p.app, &h).await {
        Ok((id, _)) => issue(&p, &h, &data, id).await,
        Err(_) => p.login(data).await,
    }
}
fn signature(id: &str) -> String {
    format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>"##
    )
}
async fn sign(p: &Provider, xml: Vec<u8>, id: &str) -> Result<Vec<u8>, Fail> {
    use std::process::Stdio;
    let mut child = tokio::process::Command::new("xmlsec1")
        .args([
            "--sign",
            "--enabled-reference-uris",
            "same-doc",
            "--privkey-pem",
            &format!("{}/saml.key,{}/saml.crt", p.dir, p.dir),
            "--id-attr:ID",
            "Assertion",
            "--id-attr:ID",
            "Response",
            "--node-id",
            id,
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ERR)?;
    let mut stdin = child.stdin.take().ok_or(ERR)?;
    let output = tokio::time::timeout(Duration::from_secs(5), async move {
        stdin.write_all(&xml).await?;
        drop(stdin);
        child.wait_with_output().await
    })
    .await
    .map_err(|_| ERR)?
    .map_err(|_| ERR)?;
    if !output.status.success() {
        return Err(ERR);
    }
    Ok(output.stdout)
}
pub async fn issue(p: &Idp, h: &HeaderMap, data: &V, uid: i64) -> Res {
    let c = p.find(strv(data, "client")).await?;
    if c["protocol"] != "saml" || data["acs"] != c["callback_url"] {
        return Err(NO);
    }
    let ip = hdr(h, "x-forwarded-for");
    let agent = hdr(h, "user-agent");
    let u = match p.account(&c, uid, false).await {
        Ok(u) if !strv(&u, "email").is_empty() => u,
        _ => {
            p.log(&c, uid, "saml", false, ip, agent).await;
            return Err(NO);
        }
    };
    let _guard = p.signers.try_acquire().map_err(|_| ERR)?;
    p.store("SAMLRequest", strv(data, "request"), json!({}), 660)
        .await?;
    let time = |offset| {
        (chrono::Utc::now() + chrono::Duration::seconds(offset))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    let (ts, start, end) = (time(0), time(-30), time(180));
    let issuer = esc(&p.issuer);
    let acs = esc(strv(data, "acs"));
    let audience = esc(strv(data, "client"));
    let request = esc(strv(data, "request"));
    let name = esc(strv(&u, "username"));
    let id = format!("_{}", rnd());
    let a = format!("_{}", rnd());
    let mut attrs = String::new();
    for (k, v) in [
        ("mail", strv(&u, "email")),
        ("givenName", strv(&u, "username")),
        ("sn", &u["uid_number"].to_string()),
        ("picture", strv(&u, "picture")),
    ] {
        if !v.is_empty() {
            attrs.push_str(&format!(r#"<saml:Attribute Name="{k}"><saml:AttributeValue>{}</saml:AttributeValue></saml:Attribute>"#,esc(v)))
        }
    }
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="{NS}" xmlns:saml="{A}" ID="{id}" Version="2.0" IssueInstant="{ts}" Destination="{acs}" InResponseTo="{request}"><saml:Issuer>{issuer}</saml:Issuer>{}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="{a}" Version="2.0" IssueInstant="{ts}"><saml:Issuer>{issuer}</saml:Issuer>{}<saml:Subject><saml:NameID Format="{FORMAT}">{name}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{acs}" InResponseTo="{request}" NotOnOrAfter="{end}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{start}" NotOnOrAfter="{end}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{ts}" SessionIndex="{a}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attrs}</saml:AttributeStatement></saml:Assertion></samlp:Response>"#,
        signature(&id),
        signature(&a)
    );
    let signed = sign(p, sign(p, xml.into_bytes(), &a).await?, &id).await?;
    let nonce = rnd();
    let relay = esc(strv(data, "relay"));
    let assertion = STANDARD.encode(signed);
    let mut response=Html(format!(r#"<meta charset="utf-8"><form method="post" action="{acs}"><input type="hidden" name="SAMLResponse" value="{assertion}"><input type="hidden" name="RelayState" value="{relay}"><noscript><button>继续登录</button></noscript></form><script nonce="{nonce}">document.forms[0].submit()</script>"#)).into_response();
    let origin = Url::parse(strv(data, "acs"))
        .map_err(|_| ERR)?
        .origin()
        .ascii_serialization();
    response.headers_mut().insert("content-security-policy",format!("default-src 'none'; form-action {origin}; script-src 'nonce-{nonce}'; frame-ancestors 'none'").parse().map_err(|_|ERR)?);
    p.log(&c, uid, "saml", true, ip, agent).await;
    Ok(response)
}
