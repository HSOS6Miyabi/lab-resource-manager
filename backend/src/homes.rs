//! Derive desired Linux homes only. Never opens, creates, changes ownership or moves directories.
use crate::core::Error;
use serde_json::Value;
fn component(x: &str) -> bool {
    !x.is_empty()
        && x != "."
        && x != ".."
        && x.len() <= 255
        && x.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-$".contains(&b))
}
fn base(x: &str) -> bool {
    if x.len() > 900
        || !x.starts_with('/')
        || x.ends_with('/')
        || !x.split('/').skip(1).all(component)
    {
        return false;
    }
    let first = x.split('/').nth(1).unwrap_or("");
    [
        "home", "homes", "srv", "mnt", "data", "storage", "export", "exports",
    ]
    .contains(&first)
        || first
            .strip_prefix("volume")
            .is_some_and(|s| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()))
}
pub fn template(v: &Value) -> Result<Option<String>, Error> {
    match v {
        Value::Null => Ok(None),
        Value::String(t) if t.trim().is_empty() => Ok(None),
        Value::String(t) => {
            let t = t.trim();
            let root = t
                .strip_suffix("/{username}")
                .or_else(|| t.strip_suffix("/%u"))
                .unwrap_or(t.trim_end_matches('/'));
            if !base(root) {
                return Err(Error::bad("请输入安全的绝对家目录根路径，如 /srv/lab-homes；占位符只可出现在末尾 /{username}"));
            }
            Ok(Some(format!("{root}/{{username}}")))
        }
        _ => Err(Error::bad("家目录模板无效")),
    }
}
pub fn valid_user(u: &str) -> bool {
    u.len() <= 128
        && component(u)
        && u.as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}
pub fn expanded(t: &str, u: &str) -> Option<String> {
    let root = t.strip_suffix("/{username}")?;
    if !base(root) || !valid_user(u) {
        return None;
    }
    Some(format!("{root}/{u}"))
}
pub fn effective(
    server: Option<&str>,
    global: Option<&str>,
    directory: Option<&str>,
    u: &str,
) -> Option<(String, &'static str)> {
    if !valid_user(u) {
        return None;
    }
    if let Some(t) = server {
        return expanded(t, u).map(|p| (p, "server"));
    }
    if let Some(t) = global {
        return expanded(t, u).map(|p| (p, "global"));
    }
    if let Some(d) = directory.filter(|d| !d.is_empty()) {
        if d.len() > 1000
            || !d.starts_with('/')
            || d.split('/').skip(1).count() < 2
            || !d.split('/').skip(1).all(component)
        {
            return None;
        }
        let first = d.split('/').nth(1)?;
        if [
            "root", "etc", "bin", "sbin", "proc", "sys", "dev", "tmp", "usr", "run", "boot", "lib",
            "lib64",
        ]
        .contains(&first)
        {
            return None;
        }
        return Some((d.into(), "directory"));
    }
    Some((format!("/home/{u}"), "default"))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn paths() {
        for t in [
            "/etc",
            "/",
            "/tmp/users",
            "/srv/../etc",
            "/srv/{username}/other",
            "/srv//bad",
            "relative",
            "/srv/%u/subdir",
        ] {
            assert!(template(&json!(t)).is_err(), "{t}")
        }
        assert_eq!(
            template(&json!("/srv/labs/%u")).unwrap().as_deref(),
            Some("/srv/labs/{username}")
        );
        assert_eq!(
            effective(
                Some("/data/{username}"),
                Some("/srv/global/{username}"),
                Some("/volume1/homes/u"),
                "u"
            )
            .unwrap()
            .0,
            "/data/u"
        );
        assert_eq!(
            effective(None, None, Some("/volume1/homes/u"), "u")
                .unwrap()
                .1,
            "directory"
        );
        assert!(effective(None, None, Some("/etc/secret"), "u").is_none());
        assert!(expanded("/srv/{username}", "../root").is_none());
    }
}
