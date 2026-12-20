use super::*;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::Instant,
};

#[derive(Serialize, Deserialize)]
pub struct Proof {
    pub purpose: String,
    pub id: i64,
    pub address: String,
    pub revision: i64,
    pub receipt: Uuid,
    until: i64,
}

fn reserve(key: String) -> crate::Result<()> {
    static LIMITS: LazyLock<Mutex<HashMap<String, Vec<Instant>>>> = LazyLock::new(Default::default);
    let mut limits = LIMITS.lock().map_err(|_| ServiceError::Delivery)?;
    if limits.len() >= 10000 {
        limits.retain(|_, v| v.last().is_some_and(|t| t.elapsed().as_secs() < 86400));
        if limits.len() >= 10000 && !limits.contains_key(&key) {
            return Err(ServiceError::Delivery);
        }
    }
    let times = limits.entry(key).or_default();
    times.retain(|t| t.elapsed().as_secs() < 86400);
    if times.len() >= 8 || times.last().is_some_and(|t| t.elapsed().as_secs() < 60) {
        return Err(ServiceError::Disabled);
    }
    times.push(Instant::now());
    Ok(())
}

impl ServiceState {
    fn mail_mac(&self) -> Hmac<Sha256> {
        let mut derive = <Hmac<Sha256> as Mac>::new_from_slice(&self.master[..]).expect("HMAC key");
        derive.update(b"lab.mail.signature.v1");
        <Hmac<Sha256> as Mac>::new_from_slice(&derive.finalize().into_bytes()).expect("HMAC key")
    }
    pub fn email_proof(&self, token: &str) -> crate::Result<Proof> {
        if token.len() > 2048 || token.len() < 146 {
            return Err(ServiceError::Address);
        }
        let raw = hex::decode(token).map_err(|_| ServiceError::Address)?;
        let (body, tag) = raw.split_at(raw.len() - 32);
        let mut mac = self.mail_mac();
        mac.update(body);
        mac.verify_slice(tag).map_err(|_| ServiceError::Address)?;
        let proof: Proof = self.open("lab.email.v1", body)?;
        if proof.until <= chrono::Utc::now().timestamp() {
            return Err(ServiceError::Address);
        }
        Ok(proof)
    }
    pub async fn send_verification(
        &self,
        purpose: &str,
        id: i64,
        address: &str,
        revision: i64,
        prefix: &str,
    ) -> crate::Result<()> {
        let cfg: SmtpConfig = self.setting("smtp").await?.ok_or(ServiceError::Config)?;
        let prefs = self.prefs().await?;
        let invite = purpose == "invite";
        if !invite && !prefs.email_verification {
            return Err(ServiceError::Disabled);
        }
        if !invite {
            reserve(format!("{purpose}:{id}"))?;
        }
        reserve(format!("{purpose}:mail:{}", address.to_lowercase()))?;
        let mut data = self.seal(
            "lab.email.v1",
            &Proof {
                purpose: purpose.into(),
                id,
                address: address.into(),
                revision,
                receipt: Uuid::new_v4(),
                until: chrono::Utc::now().timestamp() + 86400,
            },
        )?;
        let mut mac = self.mail_mac();
        mac.update(&data);
        data.extend_from_slice(&mac.finalize().into_bytes());
        let url = format!("{prefix}{}", hex::encode(data));
        let template = if invite {
            Template::InviteLink { url: &url }
        } else {
            Template::VerifyEmail { url: &url }
        };
        Mailer::new(&cfg)?.send(&prefs, template, address).await
    }
}
