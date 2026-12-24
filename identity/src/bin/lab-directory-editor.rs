const USER: &[&str] = &[
    "uidNumber",
    "gidNumber",
    "homeDirectory",
    "loginShell",
    "gecos",
    "sambaSID",
    "sambaPrimaryGroupSID",
    "sambaHomePath",
    "sshPublicKey",
    "displayName",
    "sn",
    "givenName",
    "telephoneNumber",
    "mobile",
    "title",
    "postalAddress",
    "employeeType",
    "description",
    "homePhone",
    "apple-birthday",
    "sambaHomeDrive",
    "sambaProfilePath",
    "sambaLogonScript",
    "shadowMin",
    "shadowMax",
    "shadowWarning",
    "shadowInactive",
];
const STATUS: &[&str] = &[
    "employeeNumber",
    "departmentNumber",
    "uid",
    "cn",
    "mail",
    "entryUUID",
    "objectClass",
    "memberOf",
    "apple-generateduid",
    "authAuthority",
    "sambaAcctFlags",
    "sambaPwdLastSet",
    "sambaPwdCanChange",
    "sambaPwdMustChange",
    "sambaLogonTime",
    "sambaLogoffTime",
    "sambaKickoffTime",
    "shadowExpire",
    "shadowLastChange",
    "shadowFlag",
    "pwdChangedTime",
    "pwdAccountLockedTime",
    "pwdPolicySubentry",
    "createTimestamp",
    "modifyTimestamp",
];
const GROUP: &[&str] = &[
    "gidNumber",
    "sambaSID",
    "sambaGroupType",
    "description",
    "displayName",
];
const REQUIRED: &[&str] = &[
    "uidNumber",
    "gidNumber",
    "homeDirectory",
    "sn",
    "loginShell",
    "sambaSID",
    "sambaGroupType",
];
const SURNAMES: &str = "欧阳 歐陽 司马 司馬 上官 诸葛 諸葛 司徒 司空 夏侯 皇甫 尉迟 尉遲 公孙 公孫
慕容 令狐 东方 東方 独孤 獨孤 端木 南宫 南宮 轩辕 軒轅 宇文 长孙 長孫
闻人 聞人 司寇 澹台 公羊 仲孙 仲孫 钟离 鍾離 申屠 百里 东郭 東郭 西门 西門
左丘 梁丘 公冶 濮阳 濮陽 太史 万俟 萬俟 赫连 赫連 闾丘 閭丘 鲜于 鮮于";

use ldap3::{
    controls::{Assertion, RawControl},
    exop::PasswordModify,
    ldap_escape, Ldap, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry,
};
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::{self, Read},
    time::Duration,
};
type R<T> = Result<T, &'static str>;
type Fields = Map<String, Value>;
type Attrs = HashMap<String, Vec<String>>;
const INVALID: &str = "invalid";
const CONFLICT: &str = "conflict";
const DOWN: &str = "directory";
fn text<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v[k].as_str().ok_or(INVALID)
}
fn vals<'a>(a: &'a Attrs, k: &str) -> &'a [String] {
    a.get(&k.to_ascii_lowercase())
        .map(Vec::as_slice)
        .unwrap_or_default()
}
fn first<'a>(a: &'a Attrs, k: &str) -> &'a str {
    vals(a, k).first().map(String::as_str).unwrap_or_default()
}
fn entries(v: &Value) -> R<HashSet<String>> {
    let a = v.as_array().filter(|a| a.len() <= 100).ok_or(INVALID)?;
    a.iter()
        .map(|s| {
            s.as_str()
                .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
                .map(str::to_owned)
                .ok_or(INVALID)
        })
        .collect()
}
fn check(rc: u32) -> R<()> {
    match rc {
        0 => Ok(()),
        122 | 68 | 32 | 20 => Err(CONFLICT),
        21 | 65 => Err(INVALID),
        19 => Err("policy"),
        _ => Err(DOWN),
    }
}
fn guard(rev: &str) -> RawControl {
    let mut a = Assertion::new(format!("(entryCSN={})", ldap_escape(rev)));
    a.crit = true;
    a
}
async fn connect(uri: &str, dn: &str, password: &str) -> R<Ldap> {
    if password.is_empty() {
        return Err(DOWN);
    }
    let mut settings = LdapConnSettings::new().set_conn_timeout(Duration::from_secs(4));
    if uri.starts_with("ldaps://") {
        let pem = fs::read("/run/directory-ca.pem").map_err(|_| DOWN)?;
        let cert = native_tls::Certificate::from_pem(&pem).map_err(|_| DOWN)?;
        let tls = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .add_root_certificate(cert)
            .build()
            .map_err(|_| DOWN)?;
        settings = settings.set_connector(tls);
    } else if uri != "ldapi://%2Frun%2Flab-ldapi%2Fdirectory.sock" {
        return Err(DOWN);
    }
    let (conn, mut c) = LdapConnAsync::with_settings(settings, uri)
        .await
        .map_err(|_| DOWN)?;
    ldap3::drive!(conn);
    check(c.simple_bind(dn, password).await.map_err(|_| DOWN)?.rc)?;
    Ok(c)
}
async fn search(
    c: &mut Ldap,
    base: &str,
    scope: Scope,
    filter: &str,
    keys: &[&str],
) -> R<Vec<SearchEntry>> {
    let res = c
        .search(base, scope, filter, keys.to_vec())
        .await
        .map_err(|_| DOWN)?;
    check(res.1.rc)?;
    Ok(res.0.into_iter().map(SearchEntry::construct).collect())
}
async fn count(c: &mut Ldap, base: &str, scope: Scope, filter: String) -> R<usize> {
    Ok(search(c, base, scope, &filter, &["1.1"]).await?.len())
}
fn unique(mut rows: Vec<SearchEntry>) -> R<(String, Attrs)> {
    if rows.len() != 1 {
        return Err(CONFLICT);
    }
    let e = rows.pop().unwrap();
    if !e.bin_attrs.is_empty() {
        return Err(CONFLICT);
    }
    Ok((
        e.dn,
        e.attrs
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect(),
    ))
}
fn name_fields(name: &str) -> R<Fields> {
    let display = name.trim();
    if display.is_empty() {
        return Err(INVALID);
    }
    let parts: Vec<_> = display.split_whitespace().collect();
    let compact = parts.concat();
    let (family, given) = if compact
        .chars()
        .all(|c| matches!(c,'㐀'..='鿿'|'\u{20000}'..='\u{2ffff}'))
    {
        let two: String = compact.chars().take(2).collect();
        let n = if compact.chars().count() > 2 && SURNAMES.split_whitespace().any(|s| s == two) {
            2
        } else {
            1
        };
        (
            compact.chars().take(n).collect(),
            compact.chars().skip(n).collect(),
        )
    } else if let Some((s, g)) = display.split_once(',') {
        (s.trim().to_string(), g.trim().to_string())
    } else {
        let mut i = parts.len() - 1;
        while i > 1
            && matches!(
                parts[i - 1].to_lowercase().as_str(),
                "de" | "da" | "del" | "van" | "von" | "der" | "la" | "di" | "dos" | "den"
            )
        {
            i -= 1
        }
        (parts[i..].join(" "), parts[..i].join(" "))
    };
    Ok(Fields::from_iter([
        (
            "sn".into(),
            json!(if family.is_empty() { display } else { &family }),
        ),
        ("givenName".into(), json!(given)),
        ("displayName".into(), json!(display)),
    ]))
}
fn profile(req: &Value, a: &Attrs) -> R<Fields> {
    let mut p = req
        .get("profile")
        .map(|v| v.as_object().cloned().ok_or(INVALID))
        .transpose()?
        .unwrap_or_default();
    let state = p.remove("state");
    if let Some(level) = p.remove("student_level").filter(|v| !v.is_null()) {
        p.insert(
            "employeeType".into(),
            json!(match level.as_str().ok_or(INVALID)? {
                "undergraduate" => "本科生",
                "graduate" => "研究生",
                "teacher" => "教师",
                "contractor" => "外包人员",
                "other" => "其他",
                "" => "",
                _ => return Err(INVALID),
            }),
        );
    }
    if p.keys().any(|k| {
        !matches!(
            k.as_str(),
            "displayName"
                | "mail"
                | "employeeNumber"
                | "departmentNumber"
                | "shadowExpire"
                | "loginShell"
                | "employeeType"
        )
    }) {
        return Err(INVALID);
    }
    if let Some(v) = p.get("displayName") {
        let name = v.as_str().ok_or(INVALID)?.to_owned();
        if first(a, "gecos") == first(a, "displayName") {
            p.insert("gecos".into(), json!(name.replace(':', " ")));
        }
        p.extend(name_fields(&name)?);
    }
    let flags = first(a, "sambaAcctFlags");
    if !flags.is_empty()
        && matches!(
            state.as_ref().and_then(Value::as_str),
            Some("disabled" | "active")
        )
    {
        let bits = flags
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c == b' ' || c.is_ascii_uppercase()))
            .ok_or(CONFLICT)?;
        let mut bits = bits.trim().replace('D', "");
        if state.as_ref().unwrap() == "disabled" {
            bits.insert(0, 'D');
            p.insert("shadowExpire".into(), json!("1"));
        }
        p.insert("sambaAcctFlags".into(), json!(format!("[{bits:<11}]")));
    }
    Ok(p)
}
fn number(v: &str) -> R<u32> {
    let n = v.parse::<u32>().map_err(|_| INVALID)?;
    if n == 0 || n == 65534 || n == u32::MAX || n.to_string() != v {
        return Err(INVALID);
    }
    Ok(n)
}
fn sid(v: &str) -> R<(&str, u32)> {
    let (domain, rid) = v.rsplit_once('-').ok_or(INVALID)?;
    if domain != "S-1-5-32" {
        let mut fields = domain.strip_prefix("S-1-5-21-").ok_or(INVALID)?.split('-');
        for _ in 0..3 {
            let s = fields.next().ok_or(INVALID)?;
            if !s.bytes().all(|c| c.is_ascii_digit()) || s.parse::<u32>().is_err() {
                return Err(INVALID);
            }
        }
        if fields.next().is_some() {
            return Err(INVALID);
        }
    }
    if !rid.bytes().all(|c| c.is_ascii_digit()) {
        return Err(INVALID);
    }
    Ok((domain, rid.parse().map_err(|_| INVALID)?))
}
async fn samba(
    c: &mut Ldap,
    base: &str,
    a: &Attrs,
    m: &mut Fields,
    create: Option<&Value>,
) -> R<()> {
    let gid = m
        .get("gidNumber")
        .map(|v| v.as_str().ok_or(INVALID))
        .transpose()?
        .unwrap_or(first(a, "gidNumber"));
    let gid = number(gid)?;
    if create.is_some() && gid < 1000 {
        return Err(INVALID);
    }
    let (_, g) = unique(
        search(
            c,
            base,
            Scope::Subtree,
            &format!("(&(objectClass=posixGroup)(objectClass=sambaGroupMapping)(gidNumber={gid}))"),
            &["sambaSID"],
        )
        .await?,
    )?;
    let primary = first(&g, "sambaSID");
    let (domain, _) = sid(primary)?;
    if m.get("sambaPrimaryGroupSID").is_some_and(|s| s != primary) {
        return Err(CONFLICT);
    }
    m.insert("sambaPrimaryGroupSID".into(), json!(primary));
    if let Some(req) = create {
        if domain == "S-1-5-32" || req["domain_sid"].as_str().is_some_and(|s| s != domain) {
            return Err(CONFLICT);
        }
        let start = req["rid_base"].as_u64().unwrap_or(1000);
        if !(1000..=294967294).contains(&start) || start % 2 != 0 {
            return Err(INVALID);
        }
        let rid = start + 2 * u64::from(number(m["uidNumber"].as_str().ok_or(INVALID)?)?);
        m.entry("sambaSID")
            .or_insert(json!(format!("{domain}-{rid}")));
    }
    let account = m
        .get("sambaSID")
        .map(|v| v.as_str().ok_or(INVALID))
        .transpose()?
        .unwrap_or(first(a, "sambaSID"));
    if !account.is_empty() && sid(account)?.0 != domain {
        return Err(CONFLICT);
    }
    Ok(())
}

fn shadow(a: &Attrs, m: &Fields) -> R<()> {
    let keys = ["shadowMin", "shadowMax", "shadowWarning", "shadowInactive"];
    if !keys.iter().any(|k| m.contains_key(*k)) {
        return Ok(());
    }
    let mut limits = [-1; 4];
    for (i, k) in keys.iter().enumerate() {
        let v = m
            .get(*k)
            .map(|s| s.as_str().ok_or(INVALID))
            .transpose()?
            .unwrap_or(first(a, k));
        if !matches!(v, "" | "-1") {
            if v.len() > 6 || !v.bytes().all(|c| c.is_ascii_digit()) {
                return Err(INVALID);
            }
            limits[i] = v.parse().map_err(|_| INVALID)?;
        }
    }
    if limits[1] >= 0 && limits[0] > limits[1] {
        return Err(INVALID);
    }
    Ok(())
}
async fn modifications(
    c: &mut Ldap,
    base: &str,
    group: bool,
    a: &Attrs,
    m: &Fields,
) -> R<Vec<Mod<String>>> {
    let mut mods = vec![];
    let mut extra = HashSet::new();
    let has = |cls: &str| {
        vals(a, "objectClass")
            .iter()
            .any(|v| v.eq_ignore_ascii_case(cls))
    };
    if group {
        if !has("sambaGroupMapping")
            && (m.contains_key("sambaSID") || m.contains_key("sambaGroupType"))
        {
            if ["sambaSID", "sambaGroupType"].iter().any(|k| {
                m.get(*k)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .is_empty()
            }) {
                return Err(INVALID);
            }
            extra.insert("sambaGroupMapping".into());
        }
    } else {
        shadow(a, m)?;
        if !has("ldapPublicKey")
            && m.get("sshPublicKey")
                .and_then(Value::as_array)
                .is_some_and(|v| !v.is_empty())
        {
            extra.insert("ldapPublicKey".into());
        }
        if !has("sambaSamAccount") && m.get("sambaSID").is_some_and(|v| v != "") {
            extra.insert("sambaSamAccount".into());
        }
        if !a.is_empty() && !has("apple-user") && m.get("apple-birthday").is_some_and(|v| v != "") {
            extra.insert("apple-user".into());
        }
    }
    if !extra.is_empty() {
        mods.push(Mod::Add("objectClass".into(), extra))
    }
    for (key, v) in m {
        let k = key.as_str();
        let old = vals(a, k);
        if k == "sshPublicKey" {
            let next = entries(v)?;
            if old.iter().cloned().collect::<HashSet<_>>() != next {
                mods.push(Mod::Replace(key.clone(), next))
            }
            continue;
        }
        let s = v.as_str().ok_or(INVALID)?;
        if s.chars().count() > 1024
            || s.chars()
                .any(|ch| ch < ' ' && !(group && k == "description" && "\r\n\t".contains(ch)))
            || (s.is_empty() && REQUIRED.contains(&k))
        {
            return Err(INVALID);
        }
        if old.len() > 1 {
            return Err(CONFLICT);
        }
        if s == first(a, k) {
            continue;
        }
        match k {
            "uidNumber" | "gidNumber" => {
                let n = number(s)?;
                if group || k == "uidNumber" {
                    let root = if group {
                        base.to_string()
                    } else {
                        format!("cn=users,{base}")
                    };
                    if n < 1000
                        || count(
                            c,
                            &root,
                            if group {
                                Scope::Subtree
                            } else {
                                Scope::OneLevel
                            },
                            format!("({k}={n})"),
                        )
                        .await?
                            > 0
                    {
                        return Err(CONFLICT);
                    }
                } else if count(
                    c,
                    base,
                    Scope::Subtree,
                    format!("(&(objectClass=posixGroup)(gidNumber={n}))"),
                )
                .await?
                    != 1
                {
                    return Err(CONFLICT);
                }
            }
            "sambaGroupType" if !matches!(s, "2" | "4" | "5") => return Err(INVALID),
            "sambaSID" | "sambaPrimaryGroupSID" if !s.is_empty() => {
                let (_, rid) = sid(s)?;
                if k == "sambaSID" {
                    if rid < 1000
                        || count(c, base, Scope::Subtree, format!("(sambaSID={s})")).await? > 0
                    {
                        return Err(CONFLICT);
                    }
                } else if count(
                    c,
                    base,
                    Scope::Subtree,
                    format!("(&(objectClass=posixGroup)(sambaSID={s}))"),
                )
                .await?
                    != 1
                {
                    return Err(CONFLICT);
                }
            }
            "homeDirectory"
                if !s.starts_with('/')
                    || s == "/"
                    || s.split('/').any(|v| v == "..")
                    || s.contains(':') =>
            {
                return Err(INVALID)
            }
            "loginShell" | "gecos" if s.contains(':') => return Err(INVALID),
            _ => {}
        }
        if group && matches!(k, "gidNumber" | "sambaSID") && !old.is_empty() {
            let attr = if k == "gidNumber" {
                k
            } else {
                "sambaPrimaryGroupSID"
            };
            if count(
                c,
                &format!("cn=users,{base}"),
                Scope::OneLevel,
                format!("({attr}={})", ldap_escape(old[0].as_str())),
            )
            .await?
                > 0
            {
                return Err("primary");
            }
        }
        mods.push(Mod::Replace(
            key.clone(),
            if s.is_empty() {
                HashSet::new()
            } else {
                HashSet::from([s.to_owned()])
            },
        ));
    }
    Ok(mods)
}
async fn password(c: &mut Ldap, dn: &str, pw: &str) -> R<()> {
    if pw.is_empty() {
        return Err(INVALID);
    }
    check(
        c.extended(PasswordModify {
            user_id: Some(dn),
            old_pass: None,
            new_pass: Some(pw),
        })
        .await
        .map_err(|_| DOWN)?
        .1
        .rc,
    )
}
async fn initialize(c: &mut Ldap, uri: &str, dn: &str, pw: &str, m: &Fields) -> R<()> {
    password(c, dn, pw).await?;
    let mut user = connect(uri, dn, pw).await?;
    let keys = [
        "uidNumber",
        "gidNumber",
        "homeDirectory",
        "loginShell",
        "sambaSID",
        "sambaPrimaryGroupSID",
        "sambaPwdLastSet",
        "sambaAcctFlags",
    ];
    let (_, read) = unique(
        search(
            &mut user,
            dn,
            Scope::Base,
            "(objectClass=sambaSamAccount)",
            &keys,
        )
        .await?,
    )?;
    if keys[..6].iter().any(|k| m[*k] != first(&read, k))
        || first(&read, "sambaPwdLastSet").parse::<i64>().unwrap_or(0) <= 0
        || !first(&read, "sambaAcctFlags").contains('U')
    {
        return Err(CONFLICT);
    }
    Ok(())
}

async fn create(c: &mut Ldap, uri: &str, base: &str, r: &Value) -> R<Value> {
    let name = text(r, "name")?;
    let real = text(r, "real_name")?;
    let pw = text(r, "password")?;
    if name.is_empty()
        || name.len() > 64
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
    {
        return Err(INVALID);
    }
    let root = format!("cn=users,{base}");
    if count(c, &root, Scope::OneLevel, format!("(uid={name})")).await? > 0 {
        return Err(CONFLICT);
    }
    let dn = format!("uid={name},{root}");
    let mut m = r["changes"].as_object().cloned().ok_or(INVALID)?;
    if m.keys().any(|k| !USER.contains(&k.as_str())) {
        return Err(INVALID);
    }
    m.extend(name_fields(real)?);
    m.remove("employeeType");
    if m.get("uidNumber") != Some(&json!(r["number"].to_string()))
        || [
            "loginShell",
            "uidNumber",
            "gidNumber",
            "homeDirectory",
            "sn",
        ]
        .iter()
        .any(|k| {
            m.get(*k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .is_empty()
        })
    {
        return Err(INVALID);
    }
    m.entry("gecos").or_insert(json!(real.replace(':', " ")));
    for (k, v) in [
        ("shadowMin", "0"),
        ("shadowMax", "99999"),
        ("shadowWarning", "7"),
        ("shadowInactive", "0"),
    ] {
        m.entry(k).or_insert(json!(v));
    }
    let empty = Attrs::new();
    samba(c, base, &empty, &mut m, Some(r)).await?;
    let mods = modifications(c, base, false, &empty, &m).await?;
    let mut entry: HashMap<String, HashSet<String>> = HashMap::new();
    let mut bytes = rand::random::<[u8; 16]>();
    bytes[6] = bytes[6] & 15 | 64;
    bytes[8] = bytes[8] & 63 | 128;
    let h = hex::encode_upper(bytes);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    );
    for (k, v) in [
        ("apple-generateduid", uuid.as_str()),
        ("authAuthority", ";basic;"),
        ("shadowExpire", "-1"),
        ("shadowFlag", "0"),
        ("sambaAcctFlags", "[U          ]"),
        ("uid", name),
        ("cn", real),
        ("mail", text(r, "email")?),
    ] {
        entry.insert(k.into(), HashSet::from([v.to_owned()]));
    }
    entry.insert(
        "objectClass".into(),
        [
            "inetOrgPerson",
            "posixAccount",
            "shadowAccount",
            "sambaIdmapEntry",
            "apple-user",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    for md in mods {
        if let Mod::Add(k, v) | Mod::Replace(k, v) = md {
            if !v.is_empty() {
                entry.entry(k).or_default().extend(v);
            }
        }
    }
    for (k, v) in profile(r, &empty)? {
        if matches!(
            k.as_str(),
            "departmentNumber" | "employeeNumber" | "shadowExpire" | "employeeType"
        ) && v != ""
        {
            entry.insert(k, HashSet::from([v.as_str().ok_or(INVALID)?.to_owned()]));
        }
    }
    check(
        c.add(&dn, entry.into_iter().collect())
            .await
            .map_err(|_| DOWN)?
            .rc,
    )?;
    if let Err(e) = initialize(c, uri, &dn, pw, &m).await {
        let mut owned = Assertion::new(format!("(apple-generateduid={uuid})"));
        owned.crit = true;
        check(
            c.with_controls(vec![owned])
                .delete(&dn)
                .await
                .map_err(|_| DOWN)?
                .rc,
        )?;
        return Err(e);
    }
    Ok(json!({"ok":true,"smb":"initialized"}))
}
fn read(name: &str, dn: &str, rev: &str, a: &Attrs, group: bool) -> Value {
    let mut fields = json!({});
    let mut status = json!({});
    for &k in if group {
        &["cn", "memberUid", "member", "objectClass"][..]
    } else {
        STATUS
    } {
        status[k] = json!(vals(a, k))
    }
    for &k in if group { GROUP } else { USER } {
        let data = vals(a, k);
        if k == "sshPublicKey" {
            fields[k] = json!(data)
        } else if data.len() > 1 {
            status[k] = json!(data)
        } else {
            fields[k] = json!(first(a, k))
        }
    }
    json!({"name":name,"dn":dn,"revision":rev,"fields":fields,"status":status})
}
async fn execute(r: &Value) -> R<Value> {
    let base = env::var("LAB_IDENTITY_BASE").map_err(|_| DOWN)?;
    let uri = env::var("LAB_IDENTITY_TARGET_URI").map_err(|_| DOWN)?;
    let pw = zeroize::Zeroizing::new(
        fs::read_to_string("/run/secrets/directory_editor").map_err(|_| DOWN)?,
    );
    let c = &mut connect(&uri, "cn=editor,dc=directory-editor", pw.trim()).await?;
    let group = match text(r, "kind")? {
        "user" => false,
        "group" => true,
        _ => return Err(INVALID),
    };
    let name = text(r, "name")?;
    let op = text(r, "op")?;
    if !group && matches!(name.to_ascii_lowercase().as_str(), "root" | "dsm-reader") {
        return Err(CONFLICT);
    }
    if !group && op == "create" {
        return create(c, &uri, &base, r).await;
    }
    let (key, num, scope, root, allowed) = if group {
        ("cn", "gidNumber", Scope::Subtree, base.clone(), GROUP)
    } else {
        (
            "uid",
            "uidNumber",
            Scope::OneLevel,
            format!("cn=users,{base}"),
            USER,
        )
    };
    let filter = format!(
        "(&({key}={})({num}={}))",
        ldap_escape(name),
        r["number"].as_u64().ok_or(INVALID)?
    );
    let mut keys = allowed.to_vec();
    keys.extend(["entryCSN", "entryUUID", key, "objectClass"]);
    if group {
        keys.extend(["member", "memberUid"])
    } else {
        keys.extend_from_slice(STATUS)
    }
    keys.sort_unstable();
    keys.dedup();
    let (dn, a) = unique(search(c, &root, scope, &filter, &keys).await?)?;
    let rev = first(&a, "entryCSN");
    if rev.is_empty()
        || first(&a, key) != name
        || r["uuid"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && id != first(&a, "entryUUID"))
    {
        return Err(CONFLICT);
    }
    let ok = json!({"ok":true});
    let mut changes = match op {
        "read" => return Ok(read(name, &dn, rev, &a, group)),
        "delete" if !group => {
            check(
                c.with_controls(vec![guard(rev)])
                    .delete(&dn)
                    .await
                    .map_err(|_| DOWN)?
                    .rc,
            )?;
            return Ok(ok);
        }
        "photo" if !group => {
            let jpeg = hex::decode(text(r, "jpeg")?).map_err(|_| INVALID)?;
            if !(5..=32768).contains(&jpeg.len())
                || !jpeg.starts_with(&[255, 216])
                || !jpeg.ends_with(&[255, 217])
            {
                return Err(INVALID);
            }
            check(
                c.with_controls(vec![guard(rev)])
                    .modify(
                        &dn,
                        vec![Mod::Replace(
                            b"jpegPhoto".to_vec(),
                            HashSet::from([jpeg.clone()]),
                        )],
                    )
                    .await
                    .map_err(|_| DOWN)?
                    .rc,
            )?;
            let rows = search(c, &dn, Scope::Base, "(objectClass=*)", &["jpegPhoto"]).await?;
            if rows.len() != 1
                || !rows[0].bin_attrs.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("jpegPhoto") && v.len() == 1 && v[0] == jpeg
                })
            {
                return Err(CONFLICT);
            }
            return Ok(ok);
        }
        "sync_login" if !group => {
            let current: HashSet<_> = vals(&a, "sshPublicKey").iter().cloned().collect();
            if current != entries(&r["keys"])? && current != entries(&r["expected"])? {
                return Err(CONFLICT);
            }
            json!({"loginShell":r["shell"],"sshPublicKey":r["keys"]})
                .as_object()
                .unwrap()
                .clone()
        }
        "profile" => Fields::new(),
        "write" | "password" => {
            if r["revision"] != rev {
                return Err(CONFLICT);
            }
            if op == "password" && !group {
                password(c, &dn, text(r, "password")?).await?;
                return Ok(ok);
            }
            if op != "write" {
                return Err(INVALID);
            }
            r["changes"].as_object().cloned().ok_or(INVALID)?
        }
        _ => return Err(INVALID),
    };
    if changes.keys().any(|k| {
        !allowed.contains(&k.as_str())
            || if group {
                matches!(k.as_str(), "description" | "displayName")
            } else {
                matches!(
                    k.as_str(),
                    "sn" | "givenName" | "displayName" | "employeeType"
                )
            }
    }) {
        return Err(INVALID);
    }
    if group {
        if let Some(p) = r.get("profile") {
            let p = p.as_object().ok_or(INVALID)?;
            if p.len() != 2 || !p.contains_key("displayName") || !p.contains_key("description") {
                return Err(INVALID);
            }
            changes.extend(p.clone());
        }
    } else {
        if ["gidNumber", "sambaPrimaryGroupSID", "sambaSID"]
            .iter()
            .any(|k| changes.contains_key(*k))
        {
            samba(c, &base, &a, &mut changes, None).await?
        }
        changes.extend(profile(r, &a)?);
    }
    let mods = modifications(c, &base, group, &a, &changes).await?;
    if !mods.is_empty() {
        check(
            c.with_controls(vec![guard(rev)])
                .modify(&dn, mods)
                .await
                .map_err(|_| DOWN)?
                .rc,
        )?
    }
    if op == "sync_login" {
        let (_, after) = unique(
            search(
                c,
                &dn,
                Scope::Base,
                &filter,
                &["loginShell", "sshPublicKey", "entryUUID"],
            )
            .await?,
        )?;
        if first(&after, "entryUUID") != first(&a, "entryUUID")
            || r["shell"] != first(&after, "loginShell")
            || vals(&after, "sshPublicKey")
                .iter()
                .cloned()
                .collect::<HashSet<_>>()
                != entries(&r["keys"])?
        {
            return Err(CONFLICT);
        }
        return Ok(json!({"ok":true,"shell":"applied","ssh_public_keys":"applied"}));
    }
    Ok(ok)
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let req = serde_json::from_reader(io::stdin().take(2 * 1024 * 1024));
    let result = match req {
        Ok(r) => execute(&r).await,
        Err(_) => Err(INVALID),
    };
    println!("{}", result.unwrap_or_else(|err| json!({"error":err})));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directory_names() {
        for (display, surname, given) in [
            ("张斌", "张", "斌"),
            ("欧阳明", "欧阳", "明"),
            ("Alice Mary Smith", "Smith", "Alice Mary"),
            ("Ludwig van Beethoven", "van Beethoven", "Ludwig"),
            ("Smith, Jane", "Smith", "Jane"),
            ("Jiahui", "Jiahui", ""),
        ] {
            let fields = name_fields(display).unwrap();
            assert_eq!(fields["sn"], surname);
            assert_eq!(fields["givenName"], given);
            assert_eq!(fields["displayName"], display);
        }
    }
    #[test]
    fn directory_limits() {
        for invalid in ["0", "65534", "02", "4294967295", "-1"] {
            assert!(number(invalid).is_err());
        }
        assert_eq!(number("10050"), Ok(10050));
        assert_eq!(sid("S-1-5-21-12345-12345-12345-22100").unwrap().1, 22100);
        assert!(sid("S-1-5-21-12345-22100").is_err());
        let attrs = Attrs::from_iter([("shadowmax".into(), vec!["10".into()])]);
        assert!(shadow(
            &attrs,
            &Fields::from_iter([("shadowMin".into(), json!("11"))])
        )
        .is_err());
    }
}
