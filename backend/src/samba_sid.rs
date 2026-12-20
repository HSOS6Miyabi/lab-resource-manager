use crate::core::*;
use axum::{extract::State, http::HeaderMap, Json};
use rand::{rngs::OsRng, RngCore};
use serde_json::json;

fn valid_prefix(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut fields = suffix.split('-');
    let mut part = || {
        let part = fields.next()?;
        if part.is_empty()
            || part.len() > 10
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        part.parse::<u32>().ok()
    };
    let (Some(a), Some(b), Some(c)) = (part(), part(), part()) else {
        return false;
    };
    (a | b | c) != 0 && fields.next().is_none()
}

pub async fn migrate(tx: &mut Tx<'_>) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(include_str!("samba_sid.sql"))
        .execute(&mut **tx)
        .await?;
    let present: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM samba_sid_profile WHERE id=1)")
            .fetch_one(&mut **tx)
            .await?;
    if !present {
        let random = || loop {
            let n = OsRng.next_u32();
            if n != 0 {
                break n;
            }
        };
        let prefix = format!("S-1-5-21-{}-{}-{}", random(), random(), random());
        sqlx::query(
            "INSERT INTO samba_sid_profile(id,prefix) SELECT 1,CASE WHEN canonical_samba_domain_sid(samba_domain_sid) THEN samba_domain_sid ELSE $1 END FROM settings WHERE id=1 ON CONFLICT(id) DO NOTHING",
        )
        .bind(prefix)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub async fn read(State(s): State<App>, h: HeaderMap) -> R {
    administrator(&s, &h).await?;
    let (prefix, locked): (String, bool) =
        sqlx::query_as("SELECT prefix,locked_at IS NOT NULL FROM samba_sid_profile WHERE id=1")
            .fetch_one(&s.pool)
            .await?;
    Ok(Json(json!({"prefix":prefix,"locked":locked})))
}

pub async fn edit(State(s): State<App>, h: HeaderMap, Json(v): J) -> R {
    let who = administrator(&s, &h).await?;
    let prefix = v
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("prefix"))
        .and_then(|x| x.as_str())
        .filter(|x| x.len() <= 41 && valid_prefix(x))
        .ok_or_else(|| {
            Error::bad(
                "请输入 S-1-5-21-A-B-C，三个编号须为规范的无符号 32 位十进制整数且不得全为零",
            )
        })?;
    let mut tx = s.pool.begin().await?;
    crate::management::check_actor(&mut tx, ManagementScope::Global(who)).await?;
    let (old, locked): (String, bool) = sqlx::query_as(
        "SELECT prefix,locked_at IS NOT NULL FROM samba_sid_profile WHERE id=1 FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    if prefix != old {
        if locked {
            return Err(Error::conflict("此 Samba SID 前缀已锁定，不能更改"));
        }
        sqlx::query("UPDATE samba_sid_profile SET prefix=$1 WHERE id=1")
            .bind(prefix)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, Some(who), "system.samba_sid.updated", 1).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"prefix":prefix,"locked":locked})))
}

#[cfg(test)]
mod tests {
    use super::valid_prefix;
    #[test]
    fn exact_canonical_bounds() {
        for valid in ["S-1-5-21-0-1-4294967295", "S-1-5-21-4294967295-4294967294-4294967293"] {
            assert!(valid_prefix(valid));
        }
        for invalid in [
            "S-1-5-21-0-0-0",
            "S-1-5-21-1-2-4294967296",
            "S-1-5-21-1-2-99-100",
            " S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3\n",
            "S-1-5-21-01-2-3",
            "S-1-5-21-1-+2-3",
            "S-1-5-21-1-２-3",
            "s-1-5-21-1-2-3",
        ] {
            assert!(!valid_prefix(invalid), "{invalid:?}");
        }
    }
}
