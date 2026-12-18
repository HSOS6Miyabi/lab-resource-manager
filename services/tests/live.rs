use bytes::Bytes;
use lab_services::*;
use std::process::Command;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[tokio::test]
async fn local_private_round_trip_and_limits() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StorageConfig::Local {
        root: dir.path().to_owned(),
    };
    let store = Store::with_limit(cfg, 8).await.unwrap();
    let k = store.put(Bytes::from_static(b"ABCDEFGH")).await.unwrap();
    assert_eq!(store.get(k).await.unwrap(), Bytes::from_static(b"ABCDEFGH"));
    assert!(matches!(
        store.put(Bytes::from_static(b"abcdefghi")).await,
        Err(ServiceError::Size)
    ));
    store.delete(k).await.unwrap();
    store.delete(k).await.unwrap();
    assert!(store.get(k).await.is_err());
}
#[tokio::test]
async fn avif_requires_real_decoded_still() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.avif");
    let result = Command::new("ffmpeg")
        .args([
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=teal:s=96x64",
            "-frames:v",
            "1",
            "-c:v",
            "libaom-av1",
            "-cpu-used",
            "8",
            "-still-picture",
            "1",
            "-threads",
            "1",
        ])
        .arg(&path)
        .status()
        .unwrap();
    assert!(result.success());
    let data = std::fs::read(path).unwrap();
    assert_eq!(
        validate_avatar(&data).await.unwrap(),
        AvatarInfo {
            width: 96,
            height: 64
        }
    );
    let mut pretend = data.clone();
    let i = pretend.windows(4).position(|b| b == b"ispe").unwrap();
    pretend[i + 8..i + 12].copy_from_slice(&8192u32.to_be_bytes());
    assert!(matches!(
        validate_avatar(&pretend).await,
        Err(ServiceError::Avatar)
    ));
    assert!(validate_avatar(&data[..32]).await.is_err());
    assert!(validate_avatar(b"not a real avatar").await.is_err());
    let m = data.windows(4).position(|b| b == b"mdat").unwrap();
    let mut corrupt = data.clone();
    corrupt[m + 4..].fill(0);
    assert!(validate_avatar(&corrupt).await.is_err());
}
#[tokio::test]
async fn real_smtp_to_isolated_local_capture() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (c, _) = listener.accept().await.unwrap();
        let (r, mut w) = c.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"220 localhost ESMTP synthetic\r\n")
            .await
            .unwrap();
        let mut started = false;
        let mut data = String::new();
        let mut rcpt = false;
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            if started {
                if line == ".\r\n" {
                    w.write_all(b"250 queued\r\n").await.unwrap();
                    break;
                }
                data.push_str(&line);
                continue;
            }
            let l = line.to_ascii_uppercase();
            let reply = if l.starts_with("EHLO") {
                "250 localhost\r\n"
            } else if l.starts_with("MAIL FROM:") {
                "250 ok\r\n"
            } else if l.starts_with("RCPT TO:") {
                rcpt = l.contains("SYNTHETIC@EXAMPLE.INVALID");
                "250 ok\r\n"
            } else if l == "DATA\r\n" {
                started = true;
                "354 go\r\n"
            } else {
                "250 ok\r\n"
            };
            w.write_all(reply.as_bytes()).await.unwrap()
        }
        (rcpt, data)
    });
    let cfg = SmtpConfig {
        host: "127.0.0.1".into(),
        port,
        mode: SmtpMode::LocalCapture,
        from: "lab@example.invalid".into(),
        username: None,
        password: None,
    };
    let prefs = NotificationPrefs::default();
    send_mail(
        &cfg,
        &prefs,
        Template::InitialApproval {
            username: "testmember",
            initial_password: "SYNTHETIC!123p",
            login_url: "https://lab.example.invalid",
        },
        "synthetic@example.invalid",
    )
    .await
    .unwrap();
    let (rcpt, data) = task.await.unwrap();
    assert!(rcpt);
    assert!(data.to_lowercase().contains("multipart/alternative"));
    assert!(data.contains("testmember"));
    assert!(data.contains("SYNTHETIC!123p"));
}
