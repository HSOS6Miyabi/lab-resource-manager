use crate::{Result, ServiceError as E};
use bytes::Bytes;
use futures_util::StreamExt;
use object_store::{aws::AmazonS3Builder, path::Path as ObjectPath, ObjectStore};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use url::Url;
use uuid::Uuid;

pub async fn local_io_backend() -> &'static str {
    #[cfg(target_os = "linux")]
    if crate::uring::get().await.is_some() {
        return "io_uring";
    }
    "tokio_filesystem_pool"
}
pub const DEFAULT_MAX_BLOB: usize = 16 * 1024 * 1024;
pub const MAX_BLOB: usize = 64 * 1024 * 1024;
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageConfig {
    Local {
        root: PathBuf,
    },
    S3 {
        endpoint: String,
        bucket: String,
        region: String,
        access_key: String,
        secret_key: String,
        #[serde(default = "enabled")]
        path_style: bool,
        #[serde(default)]
        allow_http: bool,
    },
}
fn enabled() -> bool {
    true
}
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct BlobKey(Uuid);
impl BlobKey {
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
    pub fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }
}
enum Driver {
    Local(PathBuf),
    S3(Arc<dyn ObjectStore>),
}
pub struct Store {
    backend: Driver,
    limit: usize,
}
impl Store {
    pub async fn new(cfg: StorageConfig) -> Result<Self> {
        Self::with_limit(cfg, DEFAULT_MAX_BLOB).await
    }
    pub async fn with_limit(cfg: StorageConfig, limit: usize) -> Result<Self> {
        if limit == 0 || limit > MAX_BLOB {
            return Err(E::Size);
        }
        let backend = match cfg {
            StorageConfig::Local { root } => {
                if !root.is_absolute() {
                    return Err(E::Config);
                }
                tokio::fs::create_dir_all(&root)
                    .await
                    .map_err(|_| E::Storage)?;
                Driver::Local(
                    tokio::fs::canonicalize(root)
                        .await
                        .map_err(|_| E::Storage)?,
                )
            }
            StorageConfig::S3 {
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
                path_style,
                allow_http,
            } => {
                let url = Url::parse(&endpoint).map_err(|_| E::Config)?;
                if (url.scheme() != "https" && !(allow_http && url.scheme() == "http"))
                    || url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                    || bucket.is_empty()
                    || region.is_empty()
                    || access_key.is_empty()
                    || secret_key.is_empty()
                {
                    return Err(E::Config);
                }
                let s = AmazonS3Builder::new()
                    .with_endpoint(endpoint)
                    .with_bucket_name(bucket)
                    .with_region(region)
                    .with_access_key_id(access_key)
                    .with_secret_access_key(secret_key)
                    .with_allow_http(allow_http)
                    .with_virtual_hosted_style_request(!path_style)
                    .build()
                    .map_err(|_| E::Config)?;
                Driver::S3(Arc::new(s))
            }
        };
        Ok(Self { backend, limit })
    }
    // Keys are service-generated UUIDs, never user filenames or resource identifiers.
    // The backend must authorize via the owning database row before every read/deletion.
    pub async fn put(&self, data: Bytes) -> Result<BlobKey> {
        if data.is_empty() || data.len() > self.limit {
            return Err(E::Size);
        }
        let key = BlobKey(Uuid::new_v4());
        let name = key.0.simple().to_string();
        match &self.backend {
            Driver::Local(p) => {
                let path = p.join(&name);
                #[cfg(target_os = "linux")]
                if let Some(r) = crate::uring::get().await {
                    r.write(path, data).await?;
                    return Ok(key);
                }
                let mut opts = tokio::fs::OpenOptions::new();
                opts.create_new(true).write(true);
                #[cfg(unix)]
                {
                    opts.mode(0o600);
                }
                let mut f = opts.open(&path).await.map_err(|_| E::Storage)?;
                if let Err(_) = async {
                    f.write_all(&data).await?;
                    f.sync_all().await
                }
                .await
                {
                    drop(f);
                    let _ = tokio::fs::remove_file(path).await;
                    return Err(E::Storage);
                }
            }
            Driver::S3(s) => {
                timeout(
                    Duration::from_secs(45),
                    s.put(&ObjectPath::from(format!("private/{name}")), data.into()),
                )
                .await
                .map_err(|_| E::Storage)?
                .map_err(|_| E::Storage)?;
            }
        };
        Ok(key)
    }
    pub async fn get(&self, key: BlobKey) -> Result<Bytes> {
        let name = key.0.simple().to_string();
        match &self.backend {
            Driver::Local(p) => {
                #[cfg(target_os = "linux")]
                if let Some(r) = crate::uring::get().await {
                    return r.read(p.join(name), self.limit).await;
                }
                let f = tokio::fs::File::open(p.join(name))
                    .await
                    .map_err(|_| E::Storage)?;
                let mut data = Vec::new();
                f.take((self.limit + 1) as u64)
                    .read_to_end(&mut data)
                    .await
                    .map_err(|_| E::Storage)?;
                if data.len() > self.limit {
                    return Err(E::Size);
                }
                Ok(data.into())
            }
            Driver::S3(s) => timeout(Duration::from_secs(45), async {
                let result = s
                    .get(&ObjectPath::from(format!("private/{name}")))
                    .await
                    .map_err(|_| E::Storage)?;
                if result.meta.size > self.limit {
                    return Err(E::Size);
                }
                let mut data = Vec::with_capacity(result.meta.size);
                let mut stream = result.into_stream();
                while let Some(b) = stream.next().await {
                    let b = b.map_err(|_| E::Storage)?;
                    if b.len() > self.limit - data.len() {
                        return Err(E::Size);
                    }
                    data.extend_from_slice(&b);
                }
                Ok(Bytes::from(data))
            })
            .await
            .map_err(|_| E::Storage)?,
        }
    }
    pub async fn delete(&self, key: BlobKey) -> Result<()> {
        let name = key.0.simple().to_string();
        match &self.backend {
            Driver::Local(p) => {
                #[cfg(target_os = "linux")]
                if let Some(r) = crate::uring::get().await {
                    return r.delete(p.join(name)).await;
                }
                match tokio::fs::remove_file(p.join(name)).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(_) => Err(E::Storage),
                }
            }
            Driver::S3(s) => timeout(
                Duration::from_secs(45),
                s.delete(&ObjectPath::from(format!("private/{name}"))),
            )
            .await
            .map_err(|_| E::Storage)?
            .map_err(|_| E::Storage),
        }
    }
    pub async fn test(&self) -> Result<()> {
        let b = Bytes::from_static(b"private-storage-test");
        let k = self.put(b.clone()).await?;
        let result = self.get(k).await;
        let cleanup = self.delete(k).await;
        if result? != b {
            return Err(E::Storage);
        }
        cleanup
    }
}
