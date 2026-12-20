use sqlx::{PgPool, postgres::PgListener};
use std::{collections::HashMap, future::Future, time::Duration};
use tokio::sync::watch;

fn wake(sender: &watch::Sender<u64>) {
    sender.send_modify(|version| *version = version.wrapping_add(1));
}

/// One dedicated LISTEN connection for all enabled directory workers. The
/// durable queues, never the notifications, are the source of truth.
pub(crate) fn channels(
    pool: &PgPool,
    names: &[&'static str],
) -> HashMap<&'static str, watch::Receiver<u64>> {
    let mut senders = HashMap::new();
    let mut receivers = HashMap::new();
    for &name in names {
        let (tx, rx) = watch::channel(0);
        senders.insert(name, tx);
        receivers.insert(name, rx);
    }
    if senders.is_empty() {
        return receivers;
    }
    let pool = pool.clone();
    tokio::spawn(async move {
        let mut backoff = Duration::from_millis(250);
        while !pool.is_closed() {
            let disconnected = async {
                let mut listener = PgListener::connect_with(&pool).await?;
                // Re-arm ourselves so the rescan below is always after LISTEN.
                listener.eager_reconnect(false);
                listener.listen_all(senders.keys().copied()).await?;
                for sender in senders.values() {
                    wake(sender);
                }
                backoff = Duration::from_millis(250);
                while let Some(event) = listener.try_recv().await? {
                    if let Some(sender) = senders.get(event.channel()) {
                        wake(sender);
                    }
                }
                Ok::<(), sqlx::Error>(())
            }
            .await;
            if pool.is_closed() || matches!(disconnected, Err(sqlx::Error::PoolClosed)) {
                break;
            }
            // This timer is only a retry for a disconnected listener.
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(15));
        }
    });
    receivers
}

/// Drain on committed notifications, connection recovery, or the next known
/// deadline. With no due row and no notification there is no timer and no SQL.
pub(crate) async fn run_worker<Run, RunFuture, RunError, Due, DueFuture, DueError>(
    mut changes: watch::Receiver<u64>,
    label: &'static str,
    batch: usize,
    mut run_one: Run,
    mut next_due_ms: Due,
) where
    Run: FnMut() -> RunFuture,
    RunFuture: Future<Output = Result<bool, RunError>>,
    Due: FnMut() -> DueFuture,
    DueFuture: Future<Output = Result<Option<i64>, DueError>>,
{
    // Wait until LISTEN is armed; a commit during the drain remains pending.
    if changes.changed().await.is_err() {
        return;
    }
    const MIN_DELAY_MS: u64 = 50;
    const BACKOFF_LIMIT_MS: u64 = 15_000;
    let mut blocked_ms = 250;
    loop {
        changes.borrow_and_update();
        let mut made_progress = false;
        let mut failed = false;
        for _ in 0..batch.max(1) {
            match run_one().await {
                Ok(true) => made_progress = true,
                Ok(false) => break,
                Err(_) => {
                    failed = true;
                    eprintln!("directory worker {label}: operation deferred");
                    break;
                }
            }
        }
        if made_progress {
            blocked_ms = 250;
        }
        // A failed attempt can already have persisted its retry/lease.
        // Read the authoritative deadline before applying an error backoff.
        let delay = match next_due_ms().await {
            Ok(None) => {
                blocked_ms = 250;
                None
            }
            Ok(Some(ms)) if ms > 0 => {
                blocked_ms = 250;
                Some((ms as u64).max(MIN_DELAY_MS))
            }
            Ok(Some(_)) if made_progress && !failed => Some(MIN_DELAY_MS),
            // A known due row is blocked, or the database call itself failed.
            Ok(Some(_)) | Err(_) => {
                let delay = blocked_ms;
                blocked_ms = (blocked_ms * 2).min(BACKOFF_LIMIT_MS);
                Some(delay)
            }
        };
        let alive = if let Some(delay) = delay {
            tokio::select! {
                outcome = changes.changed() => {
                    blocked_ms = 250;
                    outcome.is_ok()
                }
                _ = tokio::time::sleep(Duration::from_millis(delay)) => true,
            }
        } else {
            changes.changed().await.is_ok()
        };
        if !alive {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{sync::mpsc, time::timeout};

    #[tokio::test]
    async fn idle_waits_for_notifications() {
        let (tx, rx) = watch::channel(0);
        let (visits, mut observed) = mpsc::unbounded_channel();
        let worker = tokio::spawn(run_worker(
            rx,
            "fixture",
            2,
            move || {
                let _ = visits.send(());
                async { Ok::<bool, ()>(false) }
            },
            || async { Ok::<Option<i64>, ()>(None) },
        ));
        assert!(timeout(Duration::from_millis(90), observed.recv()).await.is_err());
        wake(&tx);
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(()));
        assert!(timeout(Duration::from_millis(300), observed.recv()).await.is_err());
        wake(&tx);
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(()));
        drop(tx);
        timeout(Duration::from_secs(2), worker).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn known_deadline_fires_once_without_polling() {
        let (tx, rx) = watch::channel(0);
        let (visits, mut observed) = mpsc::unbounded_channel();
        let mut due = Some(90_i64);
        let worker = tokio::spawn(run_worker(
            rx,
            "deadline fixture",
            1,
            move || {
                let _ = visits.send(());
                async { Ok::<bool, ()>(false) }
            },
            move || {
                let value = due.take();
                async move { Ok::<Option<i64>, ()>(value) }
            },
        ));
        wake(&tx);
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(()));
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(()));
        assert!(timeout(Duration::from_millis(250), observed.recv()).await.is_err());
        drop(tx);
        timeout(Duration::from_secs(2), worker).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn failure_uses_persisted_deadline() {
        let (tx, rx) = watch::channel(0);
        let (visits, mut observed) = mpsc::unbounded_channel();
        let mut due = Some(520_i64);
        let worker = tokio::spawn(run_worker(
            rx,
            "failure deadline fixture",
            1,
            move || {
                let _ = visits.send(());
                async { Err::<bool, ()>(()) }
            },
            move || {
                let value = due.take();
                async move { Ok::<Option<i64>, ()>(value) }
            },
        ));
        wake(&tx);
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(()));
        assert!(timeout(Duration::from_millis(400), observed.recv()).await.is_err());
        assert_eq!(timeout(Duration::from_secs(2), observed.recv()).await.unwrap(), Some(()));
        assert!(timeout(Duration::from_millis(350), observed.recv()).await.is_err());
        drop(tx);
        timeout(Duration::from_secs(2), worker).await.unwrap().unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a dedicated disposable TimescaleDB database named lab_wake_fixture"]
    async fn real_commit_and_reconnect_wake() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        assert_eq!(std::env::var("LAB_E2E_EPHEMERAL").unwrap(), "1");
        let url = std::env::var("DATABASE_URL").unwrap();
        let checked = reqwest::Url::parse(&url).unwrap();
        assert_eq!(checked.host_str(), Some("127.0.0.1"));
        assert_eq!(checked.path(), "/lab_wake_fixture");
        let pool = sqlx::postgres::PgPoolOptions::new().max_connections(4)
            .connect(&url).await.unwrap();
        sqlx::raw_sql("CREATE TABLE wake_fixture_jobs(id bigint PRIMARY KEY);
            CREATE FUNCTION wake_fixture_job() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_notify('lab_directory_wake_fixture',''); RETURN NEW; END $$;
            CREATE TRIGGER wake_fixture_job AFTER INSERT ON wake_fixture_jobs
            FOR EACH ROW EXECUTE FUNCTION wake_fixture_job();")
            .execute(&pool).await.unwrap();
        const NAME: &str = "lab_directory_wake_fixture";
        let wake_rx = channels(&pool, &[NAME]).remove(NAME).unwrap();
        let mut armed = wake_rx.clone();
        timeout(Duration::from_secs(3), armed.changed()).await.unwrap().unwrap();
        let (events, mut received) = mpsc::unbounded_channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let probe = attempts.clone();
        let work = pool.clone();
        let worker = tokio::spawn(run_worker(
            wake_rx, "real fixture", 1,
            move || {
                let (work, events, probe) = (work.clone(), events.clone(), probe.clone());
                async move {
                    let id: Option<i64> = sqlx::query_scalar(
                        "DELETE FROM wake_fixture_jobs WHERE id=(SELECT min(id) FROM wake_fixture_jobs)
                         RETURNING id"
                    ).fetch_optional(&work).await?;
                    probe.fetch_add(1, Ordering::SeqCst);
                    if let Some(id) = id {
                        let _ = events.send(id);
                    }
                    Ok::<bool, sqlx::Error>(id.is_some())
                }
            },
            || async { Ok::<Option<i64>, ()>(None) },
        ));

        let mut rolled_back = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO wake_fixture_jobs VALUES(9)")
            .execute(&mut *rolled_back).await.unwrap();
        rolled_back.rollback().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let idle_attempts = attempts.load(Ordering::SeqCst);
        assert_eq!(idle_attempts, 1, "the initial durable queue scan runs once");
        assert!(timeout(Duration::from_millis(350), received.recv()).await.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), idle_attempts,
            "rollback sends no wake and the empty queue is not polled");

        sqlx::query("INSERT INTO wake_fixture_jobs VALUES(11)").execute(&pool).await.unwrap();
        assert_eq!(timeout(Duration::from_secs(3), received.recv()).await.unwrap(), Some(11));

        let pid: i32 = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity WHERE datname=current_database()
             AND query LIKE 'LISTEN %lab_directory_wake_fixture%' AND pid<>pg_backend_pid()",
        ).fetch_one(&pool).await.unwrap();
        assert!(sqlx::query_scalar::<_,bool>("SELECT pg_terminate_backend($1)")
            .bind(pid).fetch_one(&pool).await.unwrap());
        // This work must be drained even if notification delivery raced the disconnect.
        sqlx::query("INSERT INTO wake_fixture_jobs VALUES(12)").execute(&pool).await.unwrap();
        assert_eq!(timeout(Duration::from_secs(6), received.recv()).await.unwrap(), Some(12));
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM wake_fixture_jobs")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(remaining, 0);
        worker.abort();
        pool.close().await;
    }

}
