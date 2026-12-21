//! Run only with e2e/with-postgres.sh in an empty, disposable PostgreSQL database.
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use lab_services::api::{initial_after_approval, router, Actor, ServiceState};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;
async fn call(
    r: &Router,
    m: &str,
    path: &str,
    a: Option<Actor>,
    body: Body,
    ct: &str,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method(m)
        .uri(path)
        .header("content-type", ct)
        .body(body)
        .unwrap();
    if let Some(a) = a {
        req.extensions_mut().insert(a);
    }
    let res = r.clone().oneshot(req).await.unwrap();
    let status = res.status();
    (
        status,
        to_bytes(res.into_body(), 32 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
}
async fn j(r: &Router, m: &str, path: &str, a: Option<Actor>, v: Value) -> (StatusCode, Value) {
    let (c, b) = call(r, m, path, a, Body::from(v.to_string()), "application/json").await;
    (c, serde_json::from_slice(&b).unwrap_or(Value::Null))
}
async fn capture() -> (u16, tokio::sync::mpsc::Receiver<String>) {
    let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::channel(12);
    tokio::spawn(async move {
        while let Ok((conn, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let (r, mut w) = conn.into_split();
                let mut r = BufReader::new(r);
                let mut line = String::new();
                let mut data = String::new();
                let mut sending = false;
                if w.write_all(b"220 test.invalid ESMTP\r\n").await.is_err() {
                    return;
                }
                loop {
                    line.clear();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if sending && line != ".\r\n" {
                        data.push_str(&line);
                        continue;
                    }
                    let reply = if sending {
                        sending = false;
                        let _ = tx.send(std::mem::take(&mut data)).await;
                        "250 queued\r\n"
                    } else if line.to_ascii_uppercase() == "DATA\r\n" {
                        sending = true;
                        "354 proceed\r\n"
                    } else if line.to_ascii_uppercase() == "QUIT\r\n" {
                        let _ = w.write_all(b"221 bye\r\n").await;
                        return;
                    } else {
                        "250 test.invalid\r\n"
                    };
                    if w.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, rx)
}
fn body(msg: &str) -> String {
    let m = mailparse::parse_mail(msg.as_bytes()).unwrap();
    m.subparts[0].get_body().unwrap()
}
fn token(msg: &str, tag: &str) -> String {
    body(msg)
        .split(&format!("#{tag}="))
        .nth(1)
        .unwrap()
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect()
}
async fn next(rx: &mut tokio::sync::mpsc::Receiver<String>) -> String {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
}
#[tokio::test]
#[ignore = "requires e2e/with-postgres.sh isolated fixture"]
async fn private_media_and_credential_mail() {
    assert_eq!(
        std::env::var("LAB_E2E_EPHEMERAL").as_deref(),
        Ok("1"),
        "refusing non-fixture PostgreSQL"
    );
    let pg = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("../../backend/src/schema.sql"))
        .execute(&pg)
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("../../backend/src/password_policy.sql")).execute(&pg).await.unwrap();
    let d = tempfile::tempdir().unwrap();
    let s = ServiceState::new(
        pg.clone(),
        &[35u8; 32],
        "https://lab.example.invalid".into(),
        d.path().into(),
    )
    .unwrap();
    s.migrate().await.unwrap();
    let r = router(s.clone());
    let ad = Actor {
        user_id: 1,
        is_admin: true,
    };
    let member = Actor {
        user_id: 2,
        is_admin: false,
    };
    let outsider = Actor {
        user_id: 3,
        is_admin: false,
    };
    sqlx::query("INSERT INTO users(id,username,email,real_name,role,email_verified) VALUES(1,'admin','admin@example.invalid','Synthetic Controller','admin',true),(2,'member','member@example.invalid','Synthetic Member','member',false),(3,'outsider','outsider@example.invalid','Synthetic Other','member',true)").execute(&pg).await.unwrap();
    sqlx::query("INSERT INTO resources(id,name,kind) VALUES(55,'Synthetic server','server')")
        .execute(&pg)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_grants(user_id,resource_id) VALUES(2,55)")
        .execute(&pg)
        .await
        .unwrap();
    let (port, mut rx) = capture().await;
    let smtp = json!({"host":"127.0.0.1","port":port,"from":"portal@example.invalid","mode":"local_capture","username":"","password":""});
    assert_eq!(
        j(
            &r,
            "PUT",
            "/admin/settings/smtp",
            Some(member),
            smtp.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        j(&r, "PUT", "/admin/settings/smtp", Some(ad), smtp).await.0,
        StatusCode::OK
    );
    let read = j(&r, "GET", "/admin/settings/smtp", Some(ad), Value::Null)
        .await
        .1;
    assert!(read.get("password").is_none());
    assert_eq!(
        j(
            &r,
            "POST",
            "/admin/settings/storage/test",
            Some(ad),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (st, obj) = call(
        &r,
        "POST",
        "/resources/55/attachments?name=sample.txt",
        Some(ad),
        Body::from("synthetic content"),
        "application/octet-stream",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let blob: Value = serde_json::from_slice(&obj).unwrap();
    let path = format!("/attachments/{}", blob["id"].as_str().unwrap());
    assert_eq!(
        call(&r, "GET", &path, None, Body::empty(), "").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&r, "GET", &path, Some(outsider), Body::empty(), "")
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&r, "GET", &path, Some(member), Body::empty(), "")
            .await
            .1,
        b"synthetic content"
    );
    sqlx::query("DELETE FROM user_grants WHERE user_id=2 AND resource_id=55")
        .execute(&pg)
        .await
        .unwrap();
    assert_eq!(
        call(&r, "GET", &path, Some(member), Body::empty(), "")
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&r, "DELETE", &path, Some(ad), Body::empty(), "")
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &r,
            "PUT",
            "/me/avatar",
            Some(member),
            Body::from("bad"),
            "image/avif"
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    sqlx::query("INSERT INTO applications(id,kind,owner_id,snapshot,status)VALUES(88,'new',2,'{}','approved')").execute(&pg).await.unwrap();
    let pw = "Synthetic!123456";
    initial_after_approval(&s, 88, 2, pw).await.unwrap();
    let msg = next(&mut rx).await;
    let t = token(&msg, "verify_email");
    let initial_proof=s.email_proof(&t).expect("real initial email yields a valid signed proof");
    assert_eq!(initial_proof.purpose, "initial");
    assert_eq!(initial_proof.id, 2);
    assert_eq!(initial_proof.previous_address.as_deref(), Some("member@example.invalid"));
    assert!(initial_proof.invite_issued_at().is_none());
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM service_tokens WHERE user_id=2")
        .fetch_one(&pg).await.unwrap(),0);
    assert!(!body(&msg).contains(pw));
    let row = sqlx::query("SELECT sealed,stage FROM service_events WHERE event_key='approval:88'")
        .fetch_one(&pg)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("stage"), "awaiting_verification");
    assert!(!row
        .get::<Vec<u8>, _>("sealed")
        .windows(pw.len())
        .any(|v| v == pw.as_bytes()));
    assert_eq!(
        j(&r, "POST", "/auth/verify-email", None, json!({"token":t}))
            .await
            .0,
        StatusCode::OK
    );
    let msg = next(&mut rx).await;
    assert!(body(&msg).contains(pw));
    assert!(body(&msg).contains("member"));
    initial_after_approval(&s, 88, 2, pw).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(200), rx.recv())
        .await
        .is_err());
    assert_ne!(
        j(&r, "POST", "/auth/verify-email", None, json!({"token":t}))
            .await
            .0,
        StatusCode::OK
    );
    sqlx::query("UPDATE users SET password_force_change=true WHERE id=2").execute(&pg).await.unwrap();
    let old_session = vec![1u8; 32];
    sqlx::query(
        "INSERT INTO sessions(token_digest,user_id,expires_at)VALUES($1,2,now()+interval '1 hour')",
    )
    .bind(old_session)
    .execute(&pg)
    .await
    .unwrap();
    assert_eq!(
        j(
            &r,
            "POST",
            "/auth/forgot-password",
            None,
            json!({"email":"member@example.invalid"})
        )
        .await
        .0,
        StatusCode::OK
    );
    let msg = next(&mut rx).await;
    let rt = token(&msg, "reset_password");
    assert_eq!(rt.len(), 64);
    let payload = json!({"token":rt,"password":"Synthetic!234567"});
    assert_eq!(
        j(&r, "POST", "/auth/reset-password", None, payload.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_ne!(
        j(&r, "POST", "/auth/reset-password", None, payload).await.0,
        StatusCode::OK
    );
    assert!(sqlx::query_scalar::<_,bool>("SELECT NOT password_force_change AND password_last_changed_at IS NOT NULL FROM users WHERE id=2").fetch_one(&pg).await.unwrap());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sessions WHERE user_id=2")
            .fetch_one(&pg)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        j(
            &r,
            "POST",
            "/me/email",
            Some(member),
            json!({"email":"changed@example.invalid"})
        )
        .await
        .0,
        StatusCode::OK
    );
    let msg = next(&mut rx).await;
    let et = token(&msg, "verify_email");
    let change_proof=s.email_proof(&et).expect("real account mail yields valid bound proof");
    assert_eq!(change_proof.purpose,"account");
    assert_eq!(change_proof.id,2);
    assert_eq!(change_proof.address,"changed@example.invalid");
    assert_eq!(change_proof.previous_address.as_deref(),Some("member@example.invalid"));
    assert!(change_proof.invite_issued_at().is_none());
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM service_tokens WHERE user_id=2")
        .fetch_one(&pg).await.unwrap(),0);
    assert_eq!(
        j(&r, "POST", "/auth/verify-email", None, json!({"token":et}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT email FROM users WHERE id=2")
            .fetch_one(&pg)
            .await
            .unwrap(),
        "changed@example.invalid"
    );
    assert_eq!(
        j(
            &r,
            "PUT",
            "/admin/settings/notifications",
            Some(ad),
            json!({"password_reset":false})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        j(
            &r,
            "POST",
            "/auth/forgot-password",
            None,
            json!({"email":"changed@example.invalid"})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    // Invitation delivery doesn't need/persist a token row. The auth endpoint
    // must not consume a proof minted for the invite submission workflow.
    s.send_verification("invite",197,"new-invite@example.invalid",0,None,
        "http://127.0.0.1/#verify_email=").await.unwrap();
    let invite = token(&next(&mut rx).await, "verify_email");
    let proof=s.email_proof(&invite).expect("synthetic SMTP-delivered invite proof");
    assert_eq!(proof.id,197);
    assert_eq!(proof.purpose,"invite");
    assert_eq!(proof.address,"new-invite@example.invalid");
    assert!(proof.invite_issued_at().is_some());
    assert!(proof.previous_address.is_none());
    assert_ne!(j(&r,"POST","/auth/verify-email",None,json!({"token":invite})).await.0,StatusCode::OK);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM service_tokens WHERE purpose<>'reset'")
        .fetch_one(&pg).await.unwrap(),0);
    assert!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM information_schema.columns
       WHERE table_schema='public' AND table_name='service_application_emails' AND column_name IN('digest','until'))")
       .fetch_one(&pg).await.unwrap());

    // Real anonymous verification before approval: no account exists at challenge time.
    use lab_services::api::{notification_event, MailEvent};
    assert_eq!(
        j(
            &r,
            "PUT",
            "/admin/settings/notifications",
            Some(ad),
            json!({"new_application":false})
        )
        .await
        .0,
        StatusCode::OK
    );
    sqlx::query("INSERT INTO applications(id,kind,snapshot)VALUES(90,'new',jsonb_build_object('email','preverified@example.invalid'))").execute(&pg).await.unwrap();
    notification_event(&s, MailEvent::Application { application_id: 90 })
        .await
        .unwrap();
    let pv = next(&mut rx).await;
    let tok = token(&pv, "verify_email");
    let application_proof=s.email_proof(&tok).expect("real application mail yields bound proof");
    assert_eq!(application_proof.purpose,"application");
    assert_eq!(application_proof.id,90);
    assert!(application_proof.previous_address.is_none());
    assert!(application_proof.invite_issued_at().is_none());
    assert_eq!(
        j(&r, "POST", "/auth/verify-email", None, json!({"token":tok}))
            .await
            .0,
        StatusCode::OK
    );
    assert_ne!(
        j(&r, "POST", "/auth/verify-email", None, json!({"token":tok}))
            .await
            .0,
        StatusCode::OK
    );
    sqlx::query("INSERT INTO users(id,username,email,real_name,state)VALUES(4,'preverified','preverified@example.invalid','Synthetic Preverified','active')").execute(&pg).await.unwrap();
    sqlx::query("UPDATE applications SET owner_id=4,status='approved' WHERE id=90")
        .execute(&pg)
        .await
        .unwrap();
    let test_pw = "Another-Synthetic!123";
    initial_after_approval(&s, 90, 4, test_pw).await.unwrap();
    let normal = next(&mut rx).await;
    assert!(body(&normal).contains(test_pw));
    assert!(!body(&normal).contains("#verify_email="));
    let verified: bool = sqlx::query_scalar("SELECT email_verified FROM users WHERE id=4")
        .fetch_one(&pg)
        .await
        .unwrap();
    assert!(verified);
    assert_eq!(
        j(
            &r,
            "POST",
            "/admin/applications/90/notification/retry",
            Some(ad),
            json!({})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Imported accounts only reset through an explicit restricted directory adapter.
    // This is an in-process contract fixture; real LDAP integration is independently exercised by identity.
    struct Bridge(std::sync::atomic::AtomicBool);
    impl lab_services::api::DirectoryReset for Bridge {
        fn enabled<'a>(&'a self) -> lab_services::api::DirectoryResetFuture<'a, bool> {
            Box::pin(async { true })
        }
        fn apply<'a>(
            &'a self,
            user: &'a str,
            num: i64,
            password: &'a str,
        ) -> lab_services::api::DirectoryResetFuture<'a, bool> {
            Box::pin(async move {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                user == "external" && num == 10101 && password == "SyntheticDirectory!123"
            })
        }
    }
    sqlx::query("INSERT INTO users(id,username,email,real_name,role,migrated,directory_managed,email_verified,uid_number)VALUES(6,'external','external@example.invalid','Synthetic import','member',true,true,true,10101)").execute(&pg).await.unwrap();
    assert_eq!(
        j(
            &r,
            "PUT",
            "/admin/settings/notifications",
            Some(ad),
            json!({"password_reset":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        j(
            &r,
            "POST",
            "/auth/forgot-password",
            None,
            json!({"email":"external@example.invalid"})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(tokio::time::timeout(Duration::from_millis(150), rx.recv())
        .await
        .is_err());
    let bridge = std::sync::Arc::new(Bridge(std::sync::atomic::AtomicBool::new(false)));
    let dr = router(s.clone().with_directory_reset(bridge.clone()));
    for ok in [false, true] {
        assert_eq!(
            j(
                &dr,
                "POST",
                "/auth/forgot-password",
                None,
                json!({"email":"external@example.invalid"})
            )
            .await
            .0,
            StatusCode::OK
        );
        let t = token(&next(&mut rx).await, "reset_password");
        let input =
            json!({"token":t,"password":if ok{"SyntheticDirectory!123"}else{"Other-Password!123"}});
        assert_eq!(
            j(&dr, "POST", "/auth/reset-password", None, input.clone())
                .await
                .0,
            if ok {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            }
        );
        assert_ne!(
            j(&dr, "POST", "/auth/reset-password", None, input).await.0,
            StatusCode::OK
        );
        let res = sqlx::query("SELECT password_hash,password_changed FROM users WHERE id=6")
            .fetch_one(&pg)
            .await
            .unwrap();
        assert!(res.get::<Option<String>, _>("password_hash").is_none());
        assert_eq!(res.get::<bool, _>("password_changed"), ok);
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT auth_epoch FROM users WHERE id=6")
            .fetch_one(&pg)
            .await
            .unwrap(),
        2
    );
    assert!(bridge.0.load(std::sync::atomic::Ordering::SeqCst));
    println!("service integration PASS: PG ephemeral; media ACL/grant removal; verified mailbox then initial one-shot; token replay denied; session revocation; email change; toggle off. Local file data plane: {}",lab_services::local_io_backend().await);
}
