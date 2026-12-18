//! Optional PAM account check for SSSD offline/public-key paths. It handles no user password.
//! All connection options are literal arguments from root-owned PAM configuration, never
//! PAM environment. Only PAM_USER and PAM_TYPE are accepted from PAM.
use super::*;
use std::os::unix::fs::PermissionsExt;

#[derive(PartialEq, Debug)]
enum Access {
    Allow,
    Deny,
    NoRoute,
}
async fn check(uri: &str, argv: &[String], user: &str) -> Access {
    let Ok(address) = addr(uri) else {
        return Access::Deny;
    };
    // No route to a nominated endpoint is the ONLY reason to try the second one.
    if !matches!(
        timeout(Duration::from_secs(2), TcpStream::connect(&address)).await,
        Ok(Ok(_))
    ) {
        return Access::NoRoute;
    }
    let base = &argv[2];
    let ca = &argv[3];
    let secret = &argv[4];
    let resource = &argv[5];
    let tool = &argv[6];
    let filter = format!(
        "(&(objectClass=posixAccount)(uid={user})(description=lrmEnabled)(description={resource})(!(pwdAccountLockedTime=*)))"
    );
    let dn = format!("cn=nss-lookup,{base}");
    let mut cmd = Command::new(tool);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .env("LDAPCONF", "/dev/null")
        .env("LDAPRC", "/dev/null")
        .env("LDAPTLS_REQSAN", "demand")
        .env("LDAPTLS_REQCERT", "demand")
        .env("LDAPTLS_CACERT", ca)
        .args([
            "-LLL",
            "-o",
            "ldif-wrap=no",
            "-o",
            "nettimeout=2",
            "-l",
            "2",
            "-z",
            "2",
            "-x",
            "-H",
            uri,
            "-D",
            &dn,
            "-y",
            secret,
            "-b",
            base,
            &filter,
            "uid",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let Ok(Ok(output)) = timeout(Duration::from_secs(4), cmd.output()).await else {
        return Access::Deny;
    };
    if !output.status.success() {
        return Access::Deny;
    }
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return Access::Deny;
    };
    let mut rows = text.lines().filter_map(|l| l.strip_prefix("uid: "));
    if rows.next() == Some(user) && rows.next().is_none() {
        Access::Allow
    } else {
        Access::Deny
    }
}
pub(super) async fn run(args: &[String]) -> R<()> {
    if args.len() != 7 || env::var("PAM_TYPE").as_deref() != Ok("account") {
        return Err(err("account phase and 7 configured arguments required").into());
    }
    let user = env::var("PAM_USER")?;
    if !safe_base(&args[2])
        || !matches!(user.as_bytes().first(), Some(b'a'..=b'z' | b'_'))
        || user.len() > 32
        || !user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
        || args[5].is_empty()
        || args[5].len() > 128
        || !args[5]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        || ![&args[3], &args[4], &args[6]]
            .into_iter()
            .all(|p| Path::new(p).is_absolute())
        || fs::metadata(&args[4])?.permissions().mode() & 0o077 != 0
    {
        return Err(err("invalid host policy or lookup secret permissions").into());
    }
    let a = match check(&args[0], args, &user).await {
        Access::NoRoute => check(&args[1], args, &user).await,
        other => other,
    };
    if a == Access::Allow {
        Ok(())
    } else {
        Err(err("server login not authorized online").into())
    }
}
