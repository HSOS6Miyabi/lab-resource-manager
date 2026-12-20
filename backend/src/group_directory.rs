//! Persistent, revision-fenced projection of resource groups onto the opt-in LDAP adapter.
use crate::{core::*, directory};
use axum::http::StatusCode;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::future::Future;
#[cfg(test)]
use std::time::Duration;

const MAX_MEMBERS: i32 = 1000;
const MAX_REQUEST: usize = 65_536;

#[derive(Serialize)]
struct Member {
    username: String,
    uid_number: i64,
}

#[derive(Serialize)]
struct Desired {
    gid_number: Option<i64>,
    members: Vec<Member>,
}

#[derive(Serialize)]
struct Wire<'a> {
    group_id: i64,
    revision: i64,
    #[serde(flatten)]
    desired: &'a Desired,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    ok: bool,
    ldap: String,
    group_id: i64,
    revision: i64,
    // Required in JSON even for a tombstone; null and a missing key are different.
    gid_number: Value,
}

impl Receipt {
    fn confirm(self, id: i64, rev: i64, gid: Option<i64>) -> bool {
        self.ok
            && self.ldap == "applied"
            && self.group_id == id
            && self.revision == rev
            && match gid {
                Some(gid) => self.gid_number.as_i64() == Some(gid),
                None => self.gid_number.is_null(),
            }
    }
}

impl Desired {
    fn hash(&self) -> Vec<u8> {
        Sha256::digest(serde_json::to_vec(self).expect("static serializable fields")).to_vec()
    }
}

pub fn enabled() -> bool {
    std::env::var("LAB_IDENTITY_GROUP_SYNC_ENABLED").as_deref() == Ok("true")
        && std::env::var_os("LAB_IDENTITY_SOCKET").is_some()
        && std::env::var_os("LAB_IDENTITY_TOKEN_FILE").is_some()
}

pub(crate) const WAKE_CHANNEL: &str = "lab_directory_groups";

pub fn start(state: App, wake: tokio::sync::watch::Receiver<u64>) {
    let work = state.pool.clone();
    let deadlines = state.pool;
    tokio::spawn(crate::sync_wake::run_worker(
        wake,
        "LDAP group",
        8,
        move || {
            let work = work.clone();
            async move { reconcile_with(&work, directory::group_sync).await }
        },
        move || {
            let deadlines = deadlines.clone();
            async move { next_due_ms(&deadlines).await }
        },
    ));
}

async fn next_due_ms(pool: &sqlx::PgPool) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH due AS (SELECT min(at) AS at FROM (
             SELECT next_try AS at FROM directory_group_jobs WHERE status<>'applied'
             UNION ALL
             SELECT expires_recheck_on::timestamp AT TIME ZONE 'UTC' AS at
             FROM directory_group_jobs WHERE expires_recheck_on IS NOT NULL
         ) candidates)
         SELECT CASE WHEN at IS NULL THEN NULL ELSE
             GREATEST(0, ceil(EXTRACT(epoch FROM (at-clock_timestamp()))*1000))::bigint
         END FROM due",
    )
    .fetch_one(pool)
    .await
}

/// Snapshot eligible LDAP-backed identities only. An unprovisioned portal
/// account must not stall revocation for a whole group. Its provisioning
/// transition enqueues another revision. Never change user's primary GID.
async fn desired(tx: &mut Tx<'_>, group_id: i64) -> Result<(Desired, Option<NaiveDate>), Error> {
    let gid_number: Option<i64> =
        sqlx::query_scalar("SELECT posix_gid FROM resource_groups WHERE id=$1")
            .bind(group_id)
            .fetch_optional(&mut **tx)
            .await?
            .flatten();
    if gid_number.is_none() {
        return Ok((
            Desired {
                gid_number,
                members: Vec::new(),
            },
            None,
        ));
    }
    let rows: Vec<(String, i64, Option<NaiveDate>)> = sqlx::query_as(
        "SELECT u.username,u.uid_number,u.expires_on+1
         FROM group_members m JOIN users u ON u.id=m.user_id
         WHERE m.group_id=$1 AND u.state='active' AND u.role<>'admin'
          AND (u.directory_managed OR u.migrated)
          AND u.uid_number BETWEEN 1000 AND 4294967294 AND u.uid_number<>65534
          AND u.username ~ '^[a-zA-Z0-9_][a-zA-Z0-9_.$-]{0,127}$' AND lower(u.username)<>'root'
          AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
          AND (EXISTS(SELECT 1 FROM group_departments d
                      WHERE d.group_id=m.group_id AND d.department_id=u.department_id)
            OR (u.department_id IS NULL AND NOT EXISTS(SELECT 1 FROM group_departments d
                                                        WHERE d.group_id=m.group_id)))
         ORDER BY u.id LIMIT 1001",
    )
    .bind(group_id)
    .fetch_all(&mut **tx)
    .await?;
    let next_expiry = rows.iter().filter_map(|r| r.2).min();
    let members = rows
        .into_iter()
        .map(|(username, uid_number, _)| Member {
            username,
            uid_number,
        })
        .collect();
    Ok((
        Desired {
            gid_number,
            members,
        },
        next_expiry,
    ))
}

async fn failure(tx: &mut Tx<'_>, id: i64, reason: &str) -> Result<(), Error> {
    sqlx::query(
        "UPDATE directory_group_jobs SET status='failed',last_failure=$2,
         next_try=now()+make_interval(secs=>LEAST(300, 5*(1<<LEAST(attempts,6)))+(group_id%7)::int),
         attempts=LEAST(attempts+1,30) WHERE group_id=$1",
    )
    .bind(id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn reconcile_with<Fut>(
    pool: &sqlx::PgPool,
    send: impl FnOnce(Vec<u8>) -> Fut,
) -> Result<bool, Error>
where
    Fut: Future<Output = Result<Vec<u8>, Error>>,
{
    // An idle tick does not need an explicit transaction or row locks.
    // The locked claim below still rechecks eligibility if a job is ready.
    let has_work: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM directory_group_jobs
         WHERE (status<>'applied' AND next_try<=now()) OR
               (expires_recheck_on<=(now() AT TIME ZONE 'UTC')::date))",
    )
    .fetch_one(pool)
    .await?;
    if !has_work {
        return Ok(false);
    }

    // Phase 1: persist the exact desired digest before a call can reach LDAP.
    // A crash after LDAP commit but before acknowledgement cannot cause a
    // different snapshot to be retried under the same revision.
    let mut tx = pool.begin().await?;
    let job: Option<(i64, i64, Option<Vec<u8>>, bool)> = sqlx::query_as(
        "SELECT group_id,revision,prepared_hash,COALESCE(expires_recheck_on<=(now() AT TIME ZONE 'UTC')::date,false)
         FROM directory_group_jobs WHERE (status<>'applied' AND next_try<=now()) OR
           (expires_recheck_on<=(now() AT TIME ZONE 'UTC')::date)
         ORDER BY (expires_recheck_on IS NULL OR expires_recheck_on>(now() AT TIME ZONE 'UTC')::date),
                  next_try,group_id LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, mut rev, prepared, expiry_due)) = job else {
        tx.commit().await?;
        return Ok(false);
    };
    let (snapshot, next_expiry) = desired(&mut tx, id).await?;
    let hash = snapshot.hash();
    let superseded = prepared.as_ref().is_some_and(|prior| prior != &hash);
    if superseded {
        rev += 1;
    }
    if prepared.is_none() || expiry_due || superseded {
        sqlx::query(
            "UPDATE directory_group_jobs SET revision=$2,prepared_hash=$3,expires_recheck_on=$4,
             status=CASE WHEN $5 THEN 'pending' ELSE status END,
             attempts=CASE WHEN $5 THEN 0 ELSE attempts END,
             next_try=CASE WHEN $5 THEN now() ELSE next_try END,
             last_failure=CASE WHEN $5 THEN NULL ELSE last_failure END
             WHERE group_id=$1",
        )
        .bind(id)
        .bind(rev)
        .bind(&hash)
        .bind(next_expiry)
        .bind(superseded)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    // Phase 2: hold only this outbox tuple's lock (not user/group rows) across
    // the bounded UDS request. A concurrent relevant mutation cannot commit
    // its trigger while an older revision is being sent. Native revision
    // fencing also covers transport timeouts whose commits were uncertain.
    let mut tx = pool.begin().await?;
    let ready: Option<i64> = sqlx::query_scalar(
        "SELECT group_id FROM directory_group_jobs WHERE group_id=$1 AND revision=$2
         AND prepared_hash=$3 AND status<>'applied' AND next_try<=now()
         AND (expires_recheck_on IS NULL OR expires_recheck_on>(now() AT TIME ZONE 'UTC')::date)
         FOR UPDATE SKIP LOCKED",
    )
    .bind(id)
    .bind(rev)
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    if ready.is_none() {
        tx.commit().await?;
        return Ok(true);
    }
    let wire = serde_json::to_vec(&Wire {
        group_id: id,
        revision: rev,
        desired: &snapshot,
    })
    .expect("static serializable fields");
    let reason = if snapshot.members.len() > MAX_MEMBERS as usize || wire.len() > MAX_REQUEST {
        Some("member_limit")
    } else {
        match send(wire).await {
            Ok(bytes) if receipt(&bytes, id, rev, snapshot.gid_number) => None,
            Ok(_) => Some("unexpected_receipt"),
            Err(e) if e.0 == StatusCode::CONFLICT => Some("directory_conflict"),
            Err(_) => Some("unavailable"),
        }
    };
    if let Some(reason) = reason {
        failure(&mut tx, id, reason).await?;
    } else {
        sqlx::query(
            "UPDATE directory_group_jobs SET status='applied',applied_revision=revision,applied_gid=$2,
              applied_at=now(),last_failure=NULL,attempts=0 WHERE group_id=$1",
        )
        .bind(id).bind(snapshot.gid_number).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(true)
}

fn receipt(raw: &[u8], id: i64, rev: i64, gid: Option<i64>) -> bool {
    serde_json::from_slice::<Receipt>(raw).is_ok_and(|r| r.confirm(id, rev, gid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_success_receipts_are_accepted() {
        let good = br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2,"gid_number":1234}"#;
        assert!(receipt(good, 7, 2, Some(1234)));
        assert!(!receipt(good, 7, 3, Some(1234)));
        assert!(!receipt(good, 8, 2, Some(1234)));
        assert!(!receipt(good, 7, 2, None));
        let removed =
            br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2,"gid_number":null}"#;
        assert!(receipt(removed, 7, 2, None));
        for bad in [
            br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2}"#.as_slice(),
            br#"{"ok":true,"ldap":"done","group_id":7,"revision":2,"gid_number":null}"#,
            br#"{"ok":false,"ldap":"applied","group_id":7,"revision":2,"gid_number":null}"#,
            br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2,"gid_number":null,"other":1}"#,
            br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2,"gid_number":null,"gid_number":null}"#,
            br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2.0,"gid_number":null}"#,
            br#"{"ok":true,"ldap":"applied","group_id":7,"revision":2,"gid_number":"1234"}"#,
        ] {
            assert!(!receipt(bad, 7, 2, None));
            assert!(!receipt(bad, 7, 2, Some(1234)));
        }
    }
}

#[cfg(test)]
mod postgres_acceptance {
    use super::*;
    use sqlx::PgPool;
    use std::sync::{Arc, Mutex};

    async fn sql(db: &PgPool, stmt: &str) {
        sqlx::raw_sql(stmt).execute(db).await.unwrap();
    }

    async fn job(db: &PgPool) -> Value {
        sqlx::query_scalar("SELECT to_jsonb(j) FROM directory_group_jobs j WHERE group_id=9")
            .fetch_one(db)
            .await
            .unwrap()
    }

    async fn retry_now(db: &PgPool) {
        sql(
            db,
            "UPDATE directory_group_jobs SET next_try=now() WHERE group_id=9",
        )
        .await;
    }

    fn reply(q: &Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "ok": true, "ldap": "applied", "group_id":q["group_id"],
            "revision":q["revision"],"gid_number":q["gid_number"]
        }))
        .unwrap()
    }

    async fn take(db: &PgPool) -> Value {
        let captured = Mutex::new(None);
        let captured_ref = &captured;
        let sent = reconcile_with(db, |req| async move {
            let q: Value = serde_json::from_slice(&req).unwrap();
            let out = reply(&q);
            *captured_ref.lock().unwrap() = Some(q);
            Ok(out)
        })
        .await
        .unwrap();
        assert!(sent);
        captured.into_inner().unwrap().expect("adapter invoked")
    }

    #[tokio::test]
    #[ignore = "requires a dedicated disposable TimescaleDB database named lab_idle_reconcile"]
    async fn idle_reconcile_avoids_rollback() {
        assert_eq!(std::env::var("LAB_E2E_EPHEMERAL").unwrap(), "1");
        let url = std::env::var("DATABASE_URL").unwrap();
        let checked = reqwest::Url::parse(&url).unwrap();
        assert_eq!(checked.host_str(), Some("127.0.0.1"));
        assert_eq!(checked.path(), "/lab_idle_reconcile");
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1).connect(&url).await.unwrap();
        sql(&db, "CREATE TABLE directory_group_jobs (
              group_id bigint PRIMARY KEY, revision bigint NOT NULL, prepared_hash bytea,
              status text NOT NULL, next_try timestamptz NOT NULL, expires_recheck_on date)").await;

        async fn rollback_count(db: &PgPool) -> i64 {
            sql(db, "SELECT pg_stat_force_next_flush()").await;
            sqlx::query_scalar(
                "SELECT xact_rollback FROM pg_stat_database WHERE datname=current_database()",
            ).fetch_one(db).await.unwrap()
        }

        // Reproduce the previous SQLx drop behavior on a genuinely empty queue.
        let before = rollback_count(&db).await;
        for _ in 0..20 {
            let mut tx = db.begin().await.unwrap();
            let empty: Option<i64> = sqlx::query_scalar(
                "SELECT group_id FROM directory_group_jobs LIMIT 1 FOR UPDATE SKIP LOCKED",
            ).fetch_optional(&mut *tx).await.unwrap();
            assert!(empty.is_none());
        }
        let after_old = rollback_count(&db).await;
        assert_eq!(after_old - before, 20, "implicit rollback must be measurable");
        for _ in 0..20 {
            assert!(!reconcile_with(&db, |_| async { panic!("idle queue must not invoke LDAP") })
                .await.unwrap());
        }
        assert_eq!(rollback_count(&db).await, after_old, "idle ticks are not failed transactions");
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL; run via e2e/with-postgres.sh"]
    async fn real_pg_reconcile() {
        assert_eq!(std::env::var("LAB_E2E_EPHEMERAL").unwrap(), "1");
        let url = std::env::var("DATABASE_URL").unwrap();
        let checked = reqwest::Url::parse(&url).unwrap();
        assert_eq!(checked.host_str(), Some("127.0.0.1"));
        assert_eq!(checked.path(), "/lab_acceptance");
        let db = PgPool::connect(&url).await.unwrap();
        sql(&db, include_str!("schema.sql")).await;
        sql(&db, include_str!("group_directory.sql")).await;
        sql(&db, "INSERT INTO departments(id,name) VALUES(31,'Fixture A'),(32,'Fixture B');
                  INSERT INTO directory_groups(gid_number,name,provenance) VALUES(880001,'lab-g-9','resource_group');
                  INSERT INTO resource_groups(id,name,posix_gid) VALUES(9,'Fixture group',880001);
                  INSERT INTO group_departments(group_id,department_id) VALUES(9,31),(9,32);
                  INSERT INTO users(id,username,real_name,uid_number,gid_number,department_id,migrated,directory_managed)
                    VALUES (51,'alpha','Fixture',800201,800201,31,true,true),
                           (52,'beta','Fixture',800203,800203,31,false,false),
                           (53,'gamma','Fixture',800205,800205,31,true,true),
                           (54,'root','Fixture',800207,800207,31,true,true),
                           (55,'local','Fixture',65534,65534,31,true,true);
                  INSERT INTO group_members(group_id,user_id) VALUES (9,51),(9,52),(9,53),(9,54),(9,55);
                  UPDATE users SET state='disabled' WHERE id=53;").await;
        let first = job(&db).await;
        assert_eq!(first["status"], "pending");
        let mut tx = db.begin().await.unwrap();
        sqlx::query("DELETE FROM group_members WHERE group_id=9")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(
            job(&db).await,
            first,
            "membership and queue roll back atomically"
        );

        let sent = Arc::new(Mutex::new(Vec::new()));
        let sent_ref = &sent;
        assert!(reconcile_with(&db, |req| async move {
            let q: Value = serde_json::from_slice(&req).unwrap();
            let mut wrong: Value = serde_json::from_slice(&reply(&q)).unwrap();
            wrong["unrecognized_receipt"] = Value::Bool(true);
            sent_ref.lock().unwrap().push(q);
            Ok(serde_json::to_vec(&wrong).unwrap())
        })
        .await
        .unwrap());
        let failed = job(&db).await;
        assert_eq!(failed["status"], "failed");
        assert_eq!(failed["last_failure"], "unexpected_receipt");
        assert_eq!(failed["attempts"], 1);
        assert!(failed["applied_revision"].is_null());
        assert!(failed["prepared_hash"].is_string());
        assert_eq!(
            sent.lock().unwrap()[0]["members"],
            serde_json::json!([{"username":"alpha","uid_number":800201}])
        );
        assert!(
            !reconcile_with(&db, |_| async { panic!("must honor retry backoff") })
                .await
                .unwrap()
        );

        db.close().await;
        let db = PgPool::connect(&url).await.unwrap();
        // Simulate startup migration re-running against the same committed database.
        sql(&db, include_str!("schema.sql")).await;
        sql(&db, include_str!("group_directory.sql")).await;
        assert_eq!(job(&db).await, failed);
        retry_now(&db).await;
        assert_eq!(take(&db).await, sent.lock().unwrap()[0]);
        let applied = job(&db).await;
        assert_eq!(applied["applied_revision"], failed["revision"]);
        assert_eq!(applied["applied_gid"], 880001);
        assert!(
            !reconcile_with(&db, |_| async { panic!("success must deduplicate") })
                .await
                .unwrap()
        );
        println!("PASS: transaction rollback, eligibility filter, invalid acknowledgement, persisted backoff and exact restart retry");

        sql(&db, "UPDATE users SET directory_managed=true WHERE id=52").await;
        let before_blocked_write = job(&db).await;
        let (started, mut start_recv) = tokio::sync::oneshot::channel();
        let (finish, finish_recv) = tokio::sync::oneshot::channel();
        let during = db.clone();
        let worker = tokio::spawn(async move {
            reconcile_with(&during, |req| async move {
                let q: Value = serde_json::from_slice(&req).unwrap();
                assert_eq!(q["members"].as_array().unwrap().len(), 2);
                started.send(()).unwrap();
                finish_recv.await.unwrap();
                Ok(reply(&q))
            })
            .await
            .unwrap()
        });
        tokio::time::timeout(Duration::from_secs(3), &mut start_recv)
            .await
            .unwrap()
            .unwrap();
        let writer = db.clone();
        let mut mutate = tokio::spawn(async move {
            sql(&writer, "UPDATE users SET state='disabled' WHERE id=52").await;
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(250), &mut mutate)
                .await
                .is_err(),
            "same group cannot commit a newer revision while old is in flight"
        );
        // An unrelated graph row is not waiting for this LDAP round trip.
        tokio::time::timeout(
            Duration::from_secs(1),
            sql(
                &db,
                "UPDATE users SET real_name='Fixture independent' WHERE id=55",
            ),
        )
        .await
        .unwrap();
        finish.send(()).unwrap();
        assert!(worker.await.unwrap());
        mutate.await.unwrap();
        let advanced = job(&db).await;
        assert_eq!(advanced["status"], "pending");
        assert_eq!(
            advanced["applied_revision"],
            before_blocked_write["revision"]
        );
        assert!(
            advanced["revision"].as_i64().unwrap() > advanced["applied_revision"].as_i64().unwrap()
        );
        assert_eq!(take(&db).await["members"].as_array().unwrap().len(), 1);
        println!("PASS: later LDAP provisioning, overlapping mutation serialization and disabled account revocation");

        // Scope restriction, transfer, and expiry each produce a fresh desired snapshot.
        sql(
            &db,
            "UPDATE users SET department_id=32 WHERE id=51;
                 DELETE FROM group_departments WHERE group_id=9 AND department_id=32",
        )
        .await;
        assert_eq!(take(&db).await["members"], serde_json::json!([]));
        sql(&db,"UPDATE users SET department_id=31,expires_on=(now() AT TIME ZONE 'UTC')::date WHERE id=51").await;
        assert_eq!(take(&db).await["members"].as_array().unwrap().len(), 1);
        let scheduled = job(&db).await;
        assert!(scheduled["expires_recheck_on"].is_string());
        sql(&db,"ALTER TABLE users DISABLE TRIGGER directory_group_member_account_changed;
                 UPDATE users SET expires_on=(now() AT TIME ZONE 'UTC')::date-1 WHERE id=51;
                 ALTER TABLE users ENABLE TRIGGER directory_group_member_account_changed;
                 UPDATE directory_group_jobs SET expires_recheck_on=(now() AT TIME ZONE 'UTC')::date WHERE group_id=9").await;
        let expired = take(&db).await;
        assert!(expired["revision"].as_i64().unwrap() > scheduled["revision"].as_i64().unwrap());
        assert_eq!(expired["members"], serde_json::json!([]));
        sql(&db, "UPDATE users SET expires_on=NULL WHERE id=51").await;
        assert_eq!(take(&db).await["members"].as_array().unwrap().len(), 1);
        sql(&db, "UPDATE users SET state='deleted' WHERE id=51").await;
        assert_eq!(take(&db).await["members"], serde_json::json!([]));
        let primary: i64 = sqlx::query_scalar("SELECT gid_number FROM users WHERE id=51")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(primary, 800201);
        println!("PASS: department/scope, passive UTC expiry, delete and unchanged primary GID");

        sql(&db, "INSERT INTO directory_groups(gid_number,name,provenance) VALUES(880002,'lab-g-fixture-move','resource_group');
                  UPDATE resource_groups SET posix_gid=880002 WHERE id=9").await;
        assert_eq!(take(&db).await["gid_number"], 880002);
        // Drive the strict request bound. There is no partial write and no fake applied state.
        sql(&db, "INSERT INTO users(id,username,real_name,uid_number,gid_number,department_id,migrated,directory_managed)
                   SELECT n,'fixture'||n,'Fixture',n,n,31,true,true FROM generate_series(800300,801300) n;
                  INSERT INTO group_members(group_id,user_id)
                   SELECT 9,n FROM generate_series(800300,801300) n").await;
        assert!(reconcile_with(&db, |_| async {
            panic!("oversized snapshot must never send")
        })
        .await
        .unwrap());
        assert_eq!(job(&db).await["last_failure"], "member_limit");
        sql(&db, "DELETE FROM resource_groups WHERE id=9").await;
        let retire = take(&db).await;
        assert!(retire["gid_number"].is_null());
        assert_eq!(retire["members"], serde_json::json!([]));
        let tombstone = job(&db).await;
        assert_eq!(tombstone["status"], "applied");
        assert_eq!(tombstone["revision"], tombstone["applied_revision"]);
        sql(&db, include_str!("group_directory.sql")).await;
        assert_eq!(job(&db).await, tombstone);
        println!("PASS: GID change, bounds without partial projection, deletion tombstone across startup");
    }
}
