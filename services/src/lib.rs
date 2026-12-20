//! Private blob storage, validated AVIF avatars, and typed transactional mail.
//! No implicit network discovery, cloud credentials, logging or public object URLs.
pub mod api;
mod avatar;
mod mail;
mod storage;
#[cfg(target_os = "linux")]
mod uring;
pub use avatar::*;
pub use mail::*;
pub use storage::*;
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("database operation failed")]
    Database,
    #[error("invalid service configuration")]
    Config,
    #[error("upload size not accepted")]
    Size,
    #[error("blob operation failed")]
    Storage,
    #[error("invalid or unsupported avatar")]
    Avatar,
    #[error("avatar validation unavailable")]
    Validator,
    #[error("email delivery failed; disposition may be uncertain")]
    Delivery,
    #[error("notification disabled")]
    Disabled,
    #[error("invalid email address or link")]
    Address,
}
pub type Result<T> = std::result::Result<T, ServiceError>;

tokio::task_local! {
    pub static REQUEST_CLIENT: (Option<String>, Option<String>);
}
pub fn request_client() -> (Option<String>, Option<String>) {
    REQUEST_CLIENT.try_with(Clone::clone).unwrap_or_default()
}
