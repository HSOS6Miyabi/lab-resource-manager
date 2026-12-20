//! AVIF still-image verification and compact directory portraits.
//! Strict small-avatar subset. Metadata gate limits size before invoking any decoder.
use crate::{Result, ServiceError as E};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::Semaphore, time::timeout};
pub const MAX_AVATAR_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_AVATAR_SIDE: u32 = 1024;
static DECODERS: Semaphore = Semaphore::const_new(2);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvatarInfo {
    pub width: u32,
    pub height: u32,
}
fn container(data: &[u8]) -> Result<()> {
    if data.len() < 32 || data.len() > MAX_AVATAR_BYTES {
        return Err(E::Avatar);
    }
    let mut brand = false;
    let mut sizes = 0;
    let mut mdat = false;
    let mut n = 0;
    fn boxes(
        mut s: &[u8],
        level: u8,
        brand: &mut bool,
        sizes: &mut usize,
        mdat: &mut bool,
        n: &mut usize,
    ) -> Result<()> {
        while !s.is_empty() {
            if s.len() < 8 || *n >= 1024 {
                return Err(E::Avatar);
            }
            *n += 1;
            let len = u32::from_be_bytes(s[..4].try_into().unwrap()) as usize;
            if len < 8 || len > s.len() {
                return Err(E::Avatar);
            }
            let kind = &s[4..8];
            let p = &s[8..len];
            let childlevel = level + 1;
            match (level, kind) {
                (0, b"ftyp") => {
                    if *brand || p.len() < 8 || (p.len() - 8) % 4 != 0 {
                        return Err(E::Avatar);
                    }
                    let mut brands = p[..4].chunks_exact(4).chain(p[8..].chunks_exact(4));
                    if brands.clone().any(|v| v == b"avis") || !brands.any(|v| v == b"avif") {
                        return Err(E::Avatar);
                    }
                    *brand = true;
                }
                (0, b"moov") => return Err(E::Avatar),
                (0, b"mdat") => *mdat |= !p.is_empty(),
                (0, b"meta") => {
                    if p.len() < 4 {
                        return Err(E::Avatar);
                    }
                    boxes(&p[4..], childlevel, brand, sizes, mdat, n)?
                }
                (1, b"iprp") | (2, b"ipco") => boxes(p, childlevel, brand, sizes, mdat, n)?,
                (3, b"ispe") => {
                    if p.len() != 12 {
                        return Err(E::Avatar);
                    }
                    let w = u32::from_be_bytes(p[4..8].try_into().unwrap());
                    let h = u32::from_be_bytes(p[8..12].try_into().unwrap());
                    if w == 0 || h == 0 || w > MAX_AVATAR_SIDE || h > MAX_AVATAR_SIDE {
                        return Err(E::Avatar);
                    }
                    *sizes += 1
                }
                _ => {}
            }
            s = &s[len..];
        }
        Ok(())
    }
    boxes(data, 0, &mut brand, &mut sizes, &mut mdat, &mut n)?;
    if !brand || sizes == 0 || !mdat {
        return Err(E::Avatar);
    }
    Ok(())
}
async fn run(binary: &str, args: &[&str], data: &[u8]) -> Result<Vec<u8>> {
    let mut p = Command::new(binary)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| E::Validator)?;
    let mut input = p.stdin.take().ok_or(E::Validator)?;
    // Concurrent input and wait: no deadlock when a decoder rejects header bytes early.
    timeout(Duration::from_secs(5), async {
        let write = async move {
            let _ = input.write_all(data).await;
            let _ = input.shutdown().await;
        };
        let (_, o) = tokio::join!(write, p.wait_with_output());
        let o = o.map_err(|_| E::Validator)?;
        if !o.status.success() || o.stdout.len() > 32768 {
            return Err(E::Avatar);
        }
        Ok(o.stdout)
    })
    .await
    .map_err(|_| E::Validator)?
}
pub async fn validate_avatar(bytes: &[u8]) -> Result<AvatarInfo> {
    avatar_with_jpeg(bytes).await.map(|(info, _)| info)
}
pub async fn avatar_with_jpeg(bytes: &[u8]) -> Result<(AvatarInfo, Vec<u8>)> {
    container(bytes)?;
    let _slot = timeout(Duration::from_secs(3), DECODERS.acquire())
        .await
        .map_err(|_| E::Validator)?
        .map_err(|_| E::Validator)?;
    let result = run(
        "ffprobe",
        &[
            "-v",
            "error",
            "-max_alloc",
            "33554432",
            "-probesize",
            "2097152",
            "-analyzeduration",
            "0",
            "-protocol_whitelist",
            "pipe",
            "-f",
            "mov",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,width,height",
            "-of",
            "json",
            "-i",
            "pipe:0",
        ],
        bytes,
    )
    .await?;
    let doc: serde_json::Value = serde_json::from_slice(&result).map_err(|_| E::Avatar)?;
    let a = doc["streams"]
        .as_array()
        .filter(|a| a.len() == 1)
        .ok_or(E::Avatar)?;
    let s = &a[0];
    let w = s["width"].as_u64().ok_or(E::Avatar)?;
    let h = s["height"].as_u64().ok_or(E::Avatar)?;
    if s["codec_name"] != "av1"
        || w == 0
        || h == 0
        || w > MAX_AVATAR_SIDE as u64
        || h > MAX_AVATAR_SIDE as u64
    {
        return Err(E::Avatar);
    }
    let jpeg = run(
        "ffmpeg",
        &[
            "-nostdin",
            "-v",
            "error",
            "-xerror",
            "-max_alloc",
            "33554432",
            "-protocol_whitelist",
            "pipe",
            "-threads",
            "1",
            "-max_pixels",
            "1048576",
            "-f",
            "mov",
            "-i",
            "pipe:0",
            "-map",
            "0:v:0",
            "-frames:v",
            "1",
            "-an",
            "-sn",
            "-dn",
            "-vf",
            "scale=128:128:force_original_aspect_ratio=decrease:force_divisible_by=2",
            "-threads",
            "1",
            "-c:v",
            "mjpeg",
            "-pix_fmt",
            "yuvj420p",
            "-q:v",
            "10",
            "-f",
            "image2pipe",
            "pipe:1",
        ],
        bytes,
    )
    .await?;
    if !jpeg.starts_with(&[0xff, 0xd8]) || !jpeg.ends_with(&[0xff, 0xd9]) {
        return Err(E::Avatar);
    }
    Ok((
        AvatarInfo {
            width: w as u32,
            height: h as u32,
        },
        jpeg,
    ))
}
