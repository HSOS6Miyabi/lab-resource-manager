//! Resolve public deployment context from a fixed allowlist behind the private, trusted ingress.
//! HTTP's Origin header is verified separately and never used to select the site.
use axum::http::{header, HeaderMap};
use reqwest::Url;
use serde::Deserialize;

pub const BASE_HEADER: &str = "x-lab-public-base-path";
#[derive(Clone, Debug)]
pub struct Site {
    pub origin: String,
    pub base_path: String,
    authority: String,
    secure: bool,
    cookie_name: String,
}
#[derive(Clone)]
pub struct Sites {
    allowed: Vec<Site>,
    legacy_root: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdditionalSite {
    origin: String,
    #[serde(default)]
    base_path: String,
}
fn path_is_safe(path: &str) -> bool {
    path.len() <= 160
        && path.starts_with('/')
        && path[1..].split('/').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
}
impl Site {
    fn new(origin: &str, path: &str, secure: bool) -> Result<Self, &'static str> {
        let origin = origin.strip_suffix('/').unwrap_or(origin);
        let u = Url::parse(origin).map_err(|_| "invalid public origin")?;
        if !matches!(u.scheme(), "https" | "http")
            || (secure && u.scheme() != "https")
            || u.origin().ascii_serialization() != origin
            || u.host_str().is_none()
            || origin.len() > 254
        {
            return Err("public origin must be canonical scheme + authority (HTTPS in production)");
        }
        let authority = origin
            .split_once("://")
            .ok_or("invalid public authority")?
            .1
            .into();
        let base_path = if matches!(path, "" | "/") {
            String::new()
        } else {
            let p = path.strip_suffix('/').unwrap_or(path);
            if !path_is_safe(p) {
                return Err("invalid public base path");
            }
            p.to_owned()
        };
        let cookie_name = if base_path.is_empty() {
            "lab_session".into()
        } else {
            // On a single host with both root and nested entrances, browser cookies
            // for the root may be present at both; distinct names avoid ambiguity.
            format!(
                "lab_session_{}",
                &hex::encode(crate::core::digest(&base_path))[..16]
            )
        };
        Ok(Self {
            origin: origin.into(),
            base_path,
            authority,
            secure: u.scheme() == "https",
            cookie_name,
        })
    }
    pub fn key(&self) -> String {
        format!("{}{}", self.origin, self.base_path)
    }
    pub fn cookie_path(&self) -> String {
        format!("{}/", self.base_path)
    }
    pub fn root_url(&self) -> String {
        format!("{}/", self.key())
    }
    pub fn cookie_name(&self) -> &str {
        &self.cookie_name
    }
    pub fn secure(&self) -> bool {
        self.secure
    }
}
impl Sites {
    pub fn config(
        origin: &str,
        path: &str,
        additional: &str,
        secure: bool,
    ) -> Result<Self, &'static str> {
        if additional.len() > 8192 {
            return Err("PUBLIC_SITES is too large");
        }
        let specs: Vec<AdditionalSite> =
            serde_json::from_str(additional).map_err(|_| "invalid PUBLIC_SITES array")?;
        if specs.len() > 15 {
            return Err("at most 16 public entrances are permitted");
        }
        let mut allowed = vec![Site::new(origin, path, secure)?];
        for spec in specs {
            let site = Site::new(&spec.origin, &spec.base_path, secure)?;
            if allowed
                .iter()
                .any(|s| s.authority == site.authority && s.base_path == site.base_path)
            {
                return Err("duplicate public authority and base path");
            }
            allowed.push(site);
        }
        let legacy_root = allowed.len() == 1 && allowed[0].base_path.is_empty();
        Ok(Self {
            allowed,
            legacy_root,
        })
    }
    pub fn primary(&self) -> &Site {
        &self.allowed[0]
    }
    #[cfg(feature = "sso")]
    pub fn all(&self) -> &[Site] {
        &self.allowed
    }
    pub fn legacy_root(&self) -> bool {
        self.legacy_root
    }
    pub fn resolve(&self, h: &HeaderMap) -> Option<&Site> {
        let mut hosts = h.get_all(header::HOST).iter();
        let host = hosts.next()?.to_str().ok()?;
        if hosts.next().is_some() {
            return None;
        }
        let mut paths = h.get_all(BASE_HEADER).iter();
        let path = match paths.next() {
            Some(v) => match v.to_str().ok()? {
                "/" => "",
                p if path_is_safe(p) => p,
                _ => return None,
            },
            None if self.legacy_root => "",
            _ => return None,
        };
        if paths.next().is_some() {
            return None;
        }
        self.allowed
            .iter()
            .find(|s| s.authority.eq_ignore_ascii_case(host) && s.base_path == path)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permits_only_exact_profiles() {
        for p in [
            "/.", "/a/..", "/a//", "/a//b", "//a", "/a%2fb", "/a?", "/a;b", "/é", "/", "",
        ] {
            assert_eq!(
                Site::new("https://a.example", p, true).is_ok(),
                matches!(p, "/" | "")
            );
        }
        for o in [
            "https://a.example#frag",
            "https://a.example/path",
            "https://a.example?a=1",
            "https://u@a.example",
            "https://a.example:443",
            "http://a.example",
        ] {
            assert!(Site::new(o, "", true).is_err(), "{o}");
        }
        assert!(Sites::config(
            "https://a.example",
            "/lab",
            r#"[{"origin":"https://a.example","base_path":"/lab/"}]"#,
            true
        )
        .is_err());
        let sites = Sites::config(
            "https://a.example",
            "/lab/",
            r#"[{"origin":"https://b.example"}]"#,
            true,
        )
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert("host", "a.example".parse().unwrap());
        assert!(sites.resolve(&h).is_none());
        h.insert(BASE_HEADER, "/lab".parse().unwrap());
        assert_eq!(
            sites.resolve(&h).unwrap().root_url(),
            "https://a.example/lab/"
        );
        h.insert("host", "b.example".parse().unwrap());
        assert!(sites.resolve(&h).is_none());
        h.insert(BASE_HEADER, "/".parse().unwrap());
        assert_eq!(sites.resolve(&h).unwrap().root_url(), "https://b.example/");
        h.append(BASE_HEADER, "/lab".parse().unwrap());
        assert!(sites.resolve(&h).is_none());
    }
}
