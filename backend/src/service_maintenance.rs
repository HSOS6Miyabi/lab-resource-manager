use lab_services::api::{blob_gc_next_due_ms, blob_gc_one, mail_maintenance_tick, ServiceState};
use std::{future::Future, time::Duration};
use tokio::{task::JoinSet, time::MissedTickBehavior};

pub(super) fn start(state: &ServiceState, blob_wake: Option<tokio::sync::watch::Receiver<u64>>) -> JoinSet<()> {
    let mail = state.clone();
    let blobs = state.clone();
    let period = Duration::from_secs(60);
    let blob_clock = state.clone();
    spawn_lanes(
        periodic(period, "Periodic mail maintenance deferred", move || {
            let state = mail.clone();
            async move { mail_maintenance_tick(&state).await }
        }),
        async move {
            if let Some(wake) = blob_wake {
                crate::sync_wake::run_worker(
                    wake, "blob cleanup", 16,
                    move || { let state = blobs.clone(); async move { blob_gc_one(&state).await } },
                    move || { let state = blob_clock.clone(); async move { blob_gc_next_due_ms(&state).await } },
                ).await;
            }
        },
    )
}

fn spawn_lanes(
    mail: impl Future<Output = ()> + Send + 'static,
    blobs: impl Future<Output = ()> + Send + 'static,
) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    tasks.spawn(mail);
    tasks.spawn(blobs);
    tasks
}

async fn periodic<F, Fut, E>(period: Duration, failure: &'static str, mut tick: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let mut timer = tokio::time::interval(period);
    // First tick remains immediate. Work durably queued in SQL waits for the
    // next regular poll instead of emitting a burst of missed ticks.
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        if tick().await.is_err() {
            crate::diagnostics::warn(failure);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    };
    use tokio::sync::{mpsc, Notify};

    struct GcInFlight(Arc<AtomicUsize>);

    impl Drop for GcInFlight {
        fn drop(&mut self) {
            self.0.fetch_sub(1, SeqCst);
        }
    }

    #[tokio::test]
    async fn slow_blob_gc_does_not_delay_mail_or_overlap_and_shuts_down() {
        let cadence = Duration::from_millis(20);
        let (mail_tx, mut mail_rx) = mpsc::unbounded_channel();
        let (blob_tx, mut blob_rx) = mpsc::unbounded_channel();
        let barrier = Arc::new(Notify::new());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let blob_barrier = barrier.clone();
        let blob_count = in_flight.clone();
        let mut workers = spawn_lanes(
            periodic(cadence, "test mail deferred", move || {
                let tx = mail_tx.clone();
                async move { tx.send(()).map_err(|_| ()) }
            }),
            periodic(cadence, "test cleanup deferred", move || {
                let tx = blob_tx.clone();
                let barrier = blob_barrier.clone();
                let count = blob_count.clone();
                async move {
                    assert_eq!(count.fetch_add(1, SeqCst), 0);
                    let _in_flight = GcInFlight(count);
                    let _ = tx.send(());
                    barrier.notified().await;
                    Ok::<_, ()>(())
                }
            }),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(blob_rx.recv().await, Some(()));
            // Ignore any notification preceding the first GC start, then
            // require two more while GC is still blocked.
            while mail_rx.try_recv().is_ok() {}
            for _ in 0..2 {
                assert_eq!(mail_rx.recv().await, Some(()));
            }
            assert_eq!(in_flight.load(SeqCst), 1);
            assert!(matches!(blob_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
            barrier.notify_one();
            assert_eq!(blob_rx.recv().await, Some(()));
            assert_eq!(in_flight.load(SeqCst), 1);
        })
        .await
        .unwrap();
        workers.shutdown().await;
        assert_eq!(in_flight.load(SeqCst), 0);
    }
}
