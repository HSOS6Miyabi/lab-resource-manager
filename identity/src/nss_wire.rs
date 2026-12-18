use serde::{Deserialize, Serialize};
pub const NSS_PATH: &str = "/run/lab-resource-manager-nss/lease.json";
#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct Group {
    pub name: String,
    pub gid_number: u32,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub groups: Vec<Group>,
}
#[derive(Serialize, Deserialize)]
pub struct Lease {
    pub expires_at: i64,
    pub members: Vec<Member>,
}
pub fn ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.eq_ignore_ascii_case("root")
        && (name.as_bytes()[0].is_ascii_alphanumeric() || name.starts_with('_'))
        && name
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
}
pub fn system_id(id: u32) -> bool {
    (1000..=2_000_000_000).contains(&id)
}
// Native gid_t supports the full POSIX range except reserved IDs.
pub fn supp_gid(id: u32) -> bool {
    (1000..=u32::MAX - 1).contains(&id) && id != 65534
}
