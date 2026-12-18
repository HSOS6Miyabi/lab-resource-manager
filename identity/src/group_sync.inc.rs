// UDS-only portal POSIX projection. A non-posix revision entry and the owned
// group are committed together; retries or old jobs cannot resurrect access.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PosixGroupUpdate {
    group_id: i64,
    revision: i64,
    #[serde(deserialize_with = "explicit_gid")]
    gid_number: Option<u32>,
    members: Vec<PosixGroupMember>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PosixGroupMember {
    username: String,
    uid_number: u32,
}
fn explicit_gid<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    Option::<u32>::deserialize(d)
}
fn posix_group_id(id: u32) -> bool {
    (1000..=u32::MAX - 1).contains(&id) && id != 65534
}
fn group_entry_matches(entry: &ldap3::SearchEntry, class: &str, cn: &str) -> bool {
    pvalues(entry, "objectClass")
        .iter()
        .any(|x| x.eq_ignore_ascii_case(class))
        && pvalues(entry, "cn") == [cn]
}
async fn scoped_group(cfg: &Config) -> Result<(ldap3::Ldap, String), ProvError> {
    let branch =
        env::var("LAB_IDENTITY_GROUP_CONTAINER_DN").map_err(|_| ProvError::Unconfigured)?;
    let actor = env::var("LAB_IDENTITY_GROUP_DN").map_err(|_| ProvError::Unconfigured)?;
    let b = branch.to_ascii_lowercase();
    let a = actor.to_ascii_lowercase();
    let primary = env::var("LAB_IDENTITY_GROUPS_DN")
        .unwrap_or_else(|_| format!("cn=groups,{}", cfg.base))
        .to_ascii_lowercase();
    // Require a dedicated, explicitly named branch, below the configured
    // suffix; the existing user's primary-group container is never writable.
    if !b.starts_with("ou=")
        || !b.ends_with(&format!(",{}", cfg.base.to_ascii_lowercase()))
        || !b
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_=,.".contains(&v))
        || b == primary
        || primary.ends_with(&format!(",{b}"))
        || a == b
        || a.ends_with(&format!(",{b}"))
        || env::var("LAB_IDENTITY_PROFILE_DN").is_ok_and(|v| v.eq_ignore_ascii_case(&actor))
    {
        return Err(ProvError::Unconfigured);
    }
    Ok((scoped_conn(cfg, "GROUP").await?, branch))
}
async fn read_group_entry(
    l: &mut ldap3::Ldap,
    dn: &str,
) -> Result<Option<ldap3::SearchEntry>, ProvError> {
    let ldap3::SearchResult(mut rows, r) = l
        .search(
            dn,
            ldap3::Scope::Base,
            "(objectClass=*)",
            vec!["objectClass", "cn", "gidNumber", "memberUid", "description"],
        )
        .await
        .map_err(|_| ProvError::Down)?;
    if r.rc == 32 {
        return Ok(None);
    }
    if r.rc != 0 || rows.len() != 1 {
        return Err(ProvError::Down);
    }
    Ok(rows.pop().map(ldap3::SearchEntry::construct))
}
fn group_is_owned(e: &ldap3::SearchEntry, cn: &str, owner: &str) -> bool {
    group_entry_matches(e, "posixGroup", cn) && pvalues(e, "description") == [owner]
}
fn group_contents(
    entry: Option<&ldap3::SearchEntry>,
    gid: Option<u32>,
    users: &HashSet<String>,
) -> bool {
    match (entry, gid) {
        (None, None) => true,
        (Some(e), Some(id)) => {
            pvalues(e, "gidNumber") == [id.to_string()]
                && pvalues(e, "memberUid").into_iter().collect::<HashSet<_>>() == *users
        }
        _ => false,
    }
}
async fn check_group_members(
    l: &mut ldap3::Ldap,
    cfg: &Config,
    members: &[PosixGroupMember],
) -> Result<(), ProvError> {
    // Bulk scoped lookups; never interpolate untrusted text or ask LDAP for
    // password/Samba attributes. An LDAP identity is pinned by both uid fields.
    let suffix =
        env::var("LAB_IDENTITY_USERS_DN").unwrap_or_else(|_| format!("cn=users,{}", cfg.base));
    for batch in members.chunks(32) {
        let mut filter = String::from("(&(objectClass=posixAccount)(|");
        for m in batch {
            filter.push_str("(&");
            filter.push_str(&ldap_filt("uid", m.username.as_bytes()));
            filter.push_str(&ldap_filt("uidNumber", m.uid_number.to_string().as_bytes()));
            filter.push(')');
        }
        filter.push_str("))");
        let (rows, _) = l
            .search(
                &suffix,
                ldap3::Scope::OneLevel,
                &filter,
                vec!["uid", "uidNumber"],
            )
            .await
            .map_err(|_| ProvError::Down)?
            .success()
            .map_err(|_| ProvError::Down)?;
        if rows.len() != batch.len() {
            return Err(ProvError::Conflict);
        }
        let mut seen = HashSet::new();
        for e in rows.into_iter().map(ldap3::SearchEntry::construct) {
            let uid = pvalues(&e, "uid");
            let number = pvalues(&e, "uidNumber");
            if uid.len() != 1
                || number.len() != 1
                || !seen.insert(uid[0].clone())
                || !batch.iter().any(|m| {
                    m.username == uid[0]
                        && m.uid_number.to_string() == number[0]
                        && e.dn
                            .eq_ignore_ascii_case(&format!("uid={},{}", m.username, suffix))
                })
            {
                return Err(ProvError::Conflict);
            }
        }
    }
    Ok(())
}
async fn posix_sync(cfg: &Config, p: &PosixGroupUpdate) -> Result<Value, ProvError> {
    use ldap3::{controls::RawControl, exop::StartTxn, Mod, Scope};
    if p.group_id <= 0
        || p.revision <= 0
        || p.gid_number.is_some_and(|g| !posix_group_id(g))
        || p.members.len() > 1000
        || (p.gid_number.is_none() && !p.members.is_empty())
    {
        return Err(ProvError::Invalid);
    }
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    let mut order: Vec<_> = p.members.iter().collect();
    order.sort_by(|a, b| a.username.cmp(&b.username));
    let mut digest = Sha256::new();
    digest.update(p.gid_number.unwrap_or_default().to_be_bytes());
    for m in order {
        if !valid_user(&m.username)
            || m.username.eq_ignore_ascii_case("root")
            || !posix_group_id(m.uid_number)
            || !names.insert(m.username.to_ascii_lowercase())
            || !ids.insert(m.uid_number)
        {
            return Err(ProvError::Invalid);
        }
        digest.update(m.username.as_bytes());
        digest.update([0]);
        digest.update(m.uid_number.to_be_bytes());
    }
    let members: HashSet<String> = p.members.iter().map(|m| m.username.clone()).collect();
    let (mut l, branch) = scoped_group(cfg).await?;
    let cn = format!("lab-g-{}", p.group_id);
    let owner = format!("LabResourceManager:POSIX-group:{}", p.group_id);
    let checkpoint_cn = format!("lab-g-revision-{}", p.group_id);
    let prefix = format!("LabResourceManager:POSIX-revision:{}:", p.group_id);
    let stamp = format!("{prefix}{}:{}", p.revision, hex::encode(digest.finalize()));
    let dn = format!("cn={cn},{branch}");
    let ledger_dn = format!("cn={checkpoint_cn},{branch}");
    let existing = read_group_entry(&mut l, &dn).await?;
    let ledger = read_group_entry(&mut l, &ledger_dn).await?;
    if existing
        .as_ref()
        .is_some_and(|e| !group_is_owned(e, &cn, &owner))
        || (existing.is_some() && ledger.is_none())
    {
        return Err(ProvError::Conflict);
    }
    let receipt = || json!({"ok":true,"ldap":"applied","group_id":p.group_id,"revision":p.revision,"gid_number":p.gid_number});
    if let Some(ref e) = ledger {
        if !group_entry_matches(e, "organizationalRole", &checkpoint_cn)
            || pvalues(e, "objectClass")
                .iter()
                .any(|c| c.eq_ignore_ascii_case("posixGroup"))
        {
            return Err(ProvError::Conflict);
        }
        let prev = pvalues(e, "description");
        let (revision, hash) = prev
            .first()
            .filter(|_| prev.len() == 1)
            .and_then(|m| m.strip_prefix(&prefix))
            .and_then(|s| s.split_once(':'))
            .ok_or(ProvError::Conflict)?;
        let revision = revision
            .parse::<i64>()
            .ok()
            .filter(|r| *r > 0)
            .ok_or(ProvError::Conflict)?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || revision > p.revision
        {
            return Err(ProvError::Conflict);
        }
        if revision == p.revision {
            if prev != [stamp] || !group_contents(existing.as_ref(), p.gid_number, &members) {
                return Err(ProvError::Conflict);
            }
            let _ = l.unbind().await;
            return Ok(receipt());
        }
    }
    let old_gid = existing
        .as_ref()
        .map(|e| {
            let x = pvalues(e, "gidNumber");
            x.first()
                .filter(|_| x.len() == 1)
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|n| posix_group_id(*n))
                .ok_or(ProvError::Conflict)
        })
        .transpose()?;
    let mut filter = format!("(|(&(objectClass=posixGroup)(cn={cn}))");
    for n in [old_gid, p.gid_number].into_iter().flatten() {
        // Check both named POSIX groups and users who already use the number
        // as primary. Never disturb a real user's primary group.
        filter.push_str(&format!(
            "(&(|(objectClass=posixGroup)(objectClass=posixAccount))(gidNumber={n}))"
        ));
    }
    filter.push(')');
    let (rows, _) = l
        .search(&cfg.base, Scope::Subtree, &filter, vec!["1.1"])
        .await
        .map_err(|_| ProvError::Down)?
        .success()
        .map_err(|_| ProvError::Down)?;
    if rows
        .into_iter()
        .map(ldap3::SearchEntry::construct)
        .any(|r| !r.dn.eq_ignore_ascii_case(&dn))
    {
        return Err(ProvError::Conflict);
    }
    check_group_members(&mut l, cfg, &p.members).await?;

    let started = l.extended(StartTxn).await.map_err(|_| ProvError::Down)?;
    // OpenLDAP may represent the transaction identifier as an empty octet string.
    if started.1.rc != 0 {
        return Err(ProvError::Down);
    }
    let txn = started
        .0
        .val
        .filter(|v| v.len() <= 512)
        .ok_or(ProvError::Down)?;
    let control = || RawControl {
        ctype: "1.3.6.1.1.21.2".to_owned(),
        crit: true,
        val: Some(txn.clone()),
    };
    let group = match (existing.as_ref(), p.gid_number) {
        (None, None) => None,
        (Some(_), None) => Some(l.with_controls(control()).delete(&dn).await),
        (None, Some(n)) => {
            let mut row = attrs(vec![
                ("objectClass", vs(&["top", "posixGroup"])),
                ("cn", vs(&[&cn])),
                ("gidNumber", vec![n.to_string()]),
                ("description", vs(&[&owner])),
            ]);
            if !members.is_empty() {
                row.push(("memberUid".into(), members.clone()));
            }
            Some(l.with_controls(control()).add(&dn, row).await)
        }
        (Some(_), Some(n)) => Some(
            l.with_controls(control())
                .modify(
                    &dn,
                    vec![
                        Mod::Replace("gidNumber".to_owned(), one(&n.to_string())),
                        Mod::Replace("memberUid".to_owned(), members.clone()),
                    ],
                )
                .await,
        ),
    };
    if !group
        .as_ref()
        .is_none_or(|r| r.as_ref().is_ok_and(|x| x.rc == 0))
    {
        let _ = l.extended(ldap_end_txn(&txn, false)).await;
        return Err(ProvError::Partial);
    }
    let revision = if ledger.is_none() {
        l.with_controls(control())
            .add(
                &ledger_dn,
                attrs(vec![
                    ("objectClass", vs(&["top", "organizationalRole"])),
                    ("cn", vs(&[&checkpoint_cn])),
                    ("description", vs(&[&stamp])),
                ]),
            )
            .await
    } else {
        l.with_controls(control())
            .modify(
                &ledger_dn,
                vec![
                    Mod::Delete(
                        "description".to_string(),
                        one(&pvalues(ledger.as_ref().unwrap(), "description")[0]),
                    ),
                    Mod::Add("description".to_string(), one(&stamp)),
                ],
            )
            .await
    };
    if !revision.is_ok_and(|v| v.rc == 0) {
        let _ = l.extended(ldap_end_txn(&txn, false)).await;
        return Err(ProvError::Partial);
    }
    let result = l
        .extended(ldap_end_txn(&txn, true))
        .await
        .map_err(|_| ProvError::Partial)?;
    if result.1.rc != 0 {
        return Err(ProvError::Partial);
    }
    let after = read_group_entry(&mut l, &dn).await?;
    let fence = read_group_entry(&mut l, &ledger_dn)
        .await?
        .ok_or(ProvError::Partial)?;
    if !group_contents(after.as_ref(), p.gid_number, &members)
        || after
            .as_ref()
            .is_some_and(|e| !group_is_owned(e, &cn, &owner))
        || !group_entry_matches(&fence, "organizationalRole", &checkpoint_cn)
        || pvalues(&fence, "description") != [stamp]
    {
        return Err(ProvError::Partial);
    }
    let _ = l.unbind().await;
    Ok(receipt())
}
async fn group_sync(State(s): State<S>, h: HeaderMap, Json(p): Json<PosixGroupUpdate>) -> Response {
    if let Some(r) = protected(&s, &h) {
        return r;
    }
    let _permit = match s.busy.try_acquire() {
        Ok(p) => p,
        Err(_) => return err(StatusCode::TOO_MANY_REQUESTS, "busy"),
    };
    match timeout(Duration::from_secs(16), posix_sync(&s.cfg, &p)).await {
        Ok(Ok(v)) => resp(StatusCode::OK, v),
        Ok(Err(ProvError::Invalid)) => err(StatusCode::UNPROCESSABLE_ENTITY, "invalid_group_sync"),
        Ok(Err(ProvError::Conflict)) => err(StatusCode::CONFLICT, "group_ownership_conflict"),
        Ok(Err(ProvError::Unconfigured)) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "group_writer_not_configured",
        ),
        Ok(Err(ProvError::Down)) => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "directory_transaction_unavailable",
        ),
        _ => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "group_sync_reconcile_required",
        ),
    }
}

#[test]
fn posix_group_input_required_gid() {
    assert!(serde_json::from_value::<PosixGroupUpdate>(
        json!({"group_id":1,"revision":2,"members":[]})
    )
    .is_err());
    assert!(serde_json::from_value::<PosixGroupUpdate>(
        json!({"group_id":1,"revision":2,"gid_number":null,"members":[]})
    )
    .unwrap()
    .gid_number
    .is_none());
    assert!(!posix_group_id(65534));
    assert!(posix_group_id(u32::MAX - 1));
}
#[tokio::test]
#[ignore = "requires the real synthetic loopback slapd fixture from tests/group_sync_ldap.py"]
async fn real_posix_group_projection() {
    use axum::body::to_bytes;
    let uri = env::var("LAB_TEST_POSIX_GROUP_URI").unwrap();
    assert!(uri.starts_with("ldaps://127.0.0.1:"));
    let cfg = Config {
        token_hash: Sha256::digest(b"synthetic-group-test-bearer-token").into(),
        stage: "/nonexistent".into(),
        target: "/nonexistent".into(),
        base: "dc=lab,dc=example".into(),
        bind_dn: None,
        pwfile: None,
        ca: Some(env::var("LAB_TEST_POSIX_GROUP_CA").unwrap()),
        uri: Some(uri),
    };
    let app = Arc::new(App {
        cfg: cfg.clone(),
        plans: Mutex::new(HashMap::new()),
        busy: Arc::new(Semaphore::new(1)),
        binds: Semaphore::new(1),
    });
    let request = |id, rev, gid, users: Vec<(&str, u32)>| PosixGroupUpdate {
        group_id: id,
        revision: rev,
        gid_number: gid,
        members: users
            .into_iter()
            .map(|(n, uid)| PosixGroupMember {
                username: n.to_string(),
                uid_number: uid,
            })
            .collect(),
    };
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        "Bearer synthetic-group-test-bearer-token".parse().unwrap(),
    );
    assert_eq!(
        group_sync(
            State(app.clone()),
            HeaderMap::new(),
            Json(request(77, 1, Some(37001), vec![]))
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let submit = |r| group_sync(State(app.clone()), h.clone(), Json(r));
    async fn status(r: Response, expect: StatusCode) {
        let seen = r.status();
        if seen != expect {
            let bytes = to_bytes(r.into_body(), 1024).await.unwrap();
            panic!(
                "synthetic group handler: {seen} != {expect}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }
    status(
        submit(request(77, 1, Some(65534), vec![])).await,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    status(
        submit(request(77, 1, Some(37001), vec![("alice", 14002)])).await,
        StatusCode::CONFLICT,
    )
    .await;
    status(
        submit(request(77, 1, Some(14000), vec![("alice", 14001)])).await,
        StatusCode::CONFLICT,
    )
    .await; // imported group
    status(
        submit(request(77, 1, Some(14200), vec![])).await,
        StatusCode::CONFLICT,
    )
    .await; // orphan primary gid
    status(
        submit(request(88, 1, Some(37005), vec![])).await,
        StatusCode::CONFLICT,
    )
    .await; // unowned exact CN
    status(
        submit(request(
            77,
            1,
            Some(37001),
            vec![("alice", 14001), ("bob", 14002)],
        ))
        .await,
        StatusCode::OK,
    )
    .await;
    status(
        submit(request(
            77,
            1,
            Some(37001),
            vec![("bob", 14002), ("alice", 14001)],
        ))
        .await,
        StatusCode::OK,
    )
    .await;
    status(
        submit(request(77, 1, Some(37001), vec![("bob", 14002)])).await,
        StatusCode::CONFLICT,
    )
    .await;
    let (mut ldap, branch) = scoped_group(&cfg).await.ok().expect("scoped test writer");
    let dn = format!("cn=lab-g-77,{branch}");
    let read = read_group_entry(&mut ldap, &dn)
        .await
        .ok()
        .flatten()
        .expect("named group exists");
    assert_eq!(pvalues(&read, "gidNumber"), ["37001"]);
    assert_eq!(
        pvalues(&read, "memberUid")
            .into_iter()
            .collect::<HashSet<_>>(),
        ["alice".into(), "bob".into()].into_iter().collect()
    );
    let receipt = submit(request(77, 2, Some(3400000001), vec![("bob", 14002)])).await;
    assert_eq!(receipt.status(), StatusCode::OK);
    let decoded: Value =
        serde_json::from_slice(&to_bytes(receipt.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(
        decoded,
        json!({"ok":true,"ldap":"applied","group_id":77,"revision":2,"gid_number":3400000001u32})
    );
    let read = read_group_entry(&mut ldap, &dn)
        .await
        .ok()
        .flatten()
        .expect("renumbered group exists");
    assert_eq!(pvalues(&read, "gidNumber"), ["3400000001"]);
    assert_eq!(pvalues(&read, "memberUid"), ["bob"]);
    let (_, alice) = pinned_entry(&mut ldap, &cfg, "alice", 14001, &["uidNumber", "gidNumber"])
        .await
        .ok()
        .unwrap();
    assert_eq!(pvalues(&alice, "gidNumber"), ["14000"]);
    status(
        submit(request(77, 3, Some(3400000001), vec![])).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        pvalues(
            &read_group_entry(&mut ldap, &dn)
                .await
                .ok()
                .flatten()
                .unwrap(),
            "memberUid"
        )
        .len(),
        0
    );
    status(submit(request(77, 4, None, vec![])).await, StatusCode::OK).await;
    assert!(read_group_entry(&mut ldap, &dn)
        .await
        .ok()
        .is_some_and(|e| e.is_none()));
    let ledger = read_group_entry(&mut ldap, &format!("cn=lab-g-revision-77,{branch}"))
        .await
        .ok()
        .flatten()
        .unwrap();
    assert!(!pvalues(&ledger, "objectClass")
        .iter()
        .any(|s| s.eq_ignore_ascii_case("posixGroup")));
    status(submit(request(77, 4, None, vec![])).await, StatusCode::OK).await;
    status(
        submit(request(77, 3, Some(3400000001), vec![])).await,
        StatusCode::CONFLICT,
    )
    .await;
    status(
        submit(request(77, 5, Some(37001), vec![("alice", 14001)])).await,
        StatusCode::OK,
    )
    .await;
    let _ = ldap.unbind().await;
    println!("PASS: real LDAPS managed GID/uid pinned members, separate primary, ownership, collisions, revocation, revision idempotency and no stale resurrection.");
}
