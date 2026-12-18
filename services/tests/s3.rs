//! Run through tests/with-s3.cjs in a synthetic local fixture only.
use bytes::Bytes;
use lab_services::{StorageConfig, Store};
#[tokio::test]
#[ignore = "requires own loopback S3rver"]
async fn custom_path_style_roundtrip() {
    let endpoint = std::env::var("LAB_E2E_S3_ENDPOINT").unwrap();
    assert!(
        endpoint.starts_with("http://127.0.0.1:"),
        "refusing non-fixture endpoint"
    );
    let s = Store::new(StorageConfig::S3 {
        endpoint: endpoint.clone(),
        bucket: "fixture".into(),
        region: "us-east-1".into(),
        access_key: "S3RVER".into(),
        secret_key: "S3RVER".into(),
        path_style: true,
        allow_http: true,
    })
    .await
    .unwrap();
    let content = Bytes::from_static(b"opaque-private-object-synthetic-2");
    let k = s.put(content.clone()).await.unwrap();
    assert_eq!(s.get(k).await.unwrap(), content);
    s.delete(k).await.unwrap();
    assert!(s.get(k).await.is_err());
    s.test().await.unwrap();
    assert!(Store::new(StorageConfig::S3 {
        endpoint,
        bucket: "fixture".into(),
        region: "us-east-1".into(),
        access_key: "S3RVER".into(),
        secret_key: "S3RVER".into(),
        path_style: true,
        allow_http: false
    })
    .await
    .is_err());
    println!("S3-compatible HTTP, SigV4 path-style custom endpoint: put, get, delete and connectivity test passed (isolated S3rver).")
}
