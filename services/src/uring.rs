//! Linux-only private file data plane. One bounded ring executor, max four
//! active operations and four queued. Kernel/OCI seccomp may reject setup; do
//! not change seccomp or host sysctls. Ordinary Tokio fs then remains usable.
use crate::{Result, ServiceError as E};
use bytes::Bytes;
use std::{os::unix::fs::OpenOptionsExt, path::PathBuf, sync::Arc};
use tokio::sync::{mpsc, oneshot, OnceCell, Semaphore};
use tokio_uring::fs::File;
enum Job {
    Read(PathBuf, usize, oneshot::Sender<Result<Bytes>>),
    Write(PathBuf, Bytes, oneshot::Sender<Result<()>>),
    Delete(PathBuf, oneshot::Sender<Result<()>>),
}
pub(crate) struct Ring(mpsc::Sender<Job>);
static DRIVER: OnceCell<Option<Ring>> = OnceCell::const_new();
pub(crate) async fn get() -> Option<&'static Ring> {
    DRIVER
        .get_or_init(|| async {
            let (tx, mut rx) = mpsc::channel(4);
            let (init, ready) = oneshot::channel::<bool>();
            let thread = std::thread::Builder::new()
                .name("lab-blob-uring".into())
                .spawn(move || {
                    let rt = match tokio_uring::Runtime::new(tokio_uring::builder().entries(64)) {
                        Ok(r) => r,
                        Err(_) => {
                            let _ = init.send(false);
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let _ = init.send(true);
                        let permits = Arc::new(Semaphore::new(4));
                        while let Some(job) = rx.recv().await {
                            let Ok(permit) = permits.clone().acquire_owned().await else {
                                break;
                            };
                            tokio_uring::spawn(async move {
                                let _p = permit;
                                match job {
                                    Job::Read(p, limit, t) => {
                                        let _ = t.send(read(p, limit).await);
                                    }
                                    Job::Write(p, b, t) => {
                                        let _ = t.send(write(p, b).await);
                                    }
                                    Job::Delete(p, t) => {
                                        let r = match tokio_uring::fs::remove_file(p).await {
                                            Ok(()) => Ok(()),
                                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                                Ok(())
                                            }
                                            Err(_) => Err(E::Storage),
                                        };
                                        let _ = t.send(r);
                                    }
                                }
                            });
                        }
                    });
                });
            if thread.is_ok() && ready.await.unwrap_or(false) {
                Some(Ring(tx))
            } else {
                None
            }
        })
        .await
        .as_ref()
}
async fn read(p: PathBuf, limit: usize) -> Result<Bytes> {
    let f = File::open(p).await.map_err(|_| E::Storage)?;
    let result = async {
        let mut out = Vec::new();
        let mut buffer = vec![0u8; 128 * 1024];
        loop {
            let (r, b) = f.read_at(buffer, out.len() as u64).await;
            let n = r.map_err(|_| E::Storage)?;
            if n == 0 {
                break;
            }
            if n > limit - out.len() {
                return Err(E::Size);
            }
            out.extend_from_slice(&b[..n]);
            buffer = b;
        }
        Ok(Bytes::from(out))
    }
    .await;
    let closed = f.close().await;
    closed.map_err(|_| E::Storage)?;
    result
}
async fn write(p: PathBuf, data: Bytes) -> Result<()> {
    let f = tokio_uring::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .await
        .map_err(|_| E::Storage)?;
    let (written, _) = f.write_all_at(data, 0).await;
    let valid = written.is_ok() && f.sync_all().await.is_ok();
    let closed = f.close().await;
    if !valid || closed.is_err() {
        let _ = tokio_uring::fs::remove_file(&p).await;
        return Err(E::Storage);
    }
    Ok(())
}
impl Ring {
    pub(crate) async fn read(&self, p: PathBuf, n: usize) -> Result<Bytes> {
        let (tx, rx) = oneshot::channel();
        self.0
            .try_send(Job::Read(p, n, tx))
            .map_err(|_| E::Storage)?;
        rx.await.map_err(|_| E::Storage)?
    }
    pub(crate) async fn write(&self, p: PathBuf, b: Bytes) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.0
            .try_send(Job::Write(p, b, tx))
            .map_err(|_| E::Storage)?;
        rx.await.map_err(|_| E::Storage)?
    }
    pub(crate) async fn delete(&self, p: PathBuf) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.0
            .try_send(Job::Delete(p, tx))
            .map_err(|_| E::Storage)?;
        rx.await.map_err(|_| E::Storage)?
    }
}
