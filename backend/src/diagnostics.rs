//! Bounded, best-effort diagnostics. This is never a sink for durable audit,
//! login receipts or security state, and accepts only code-owned static labels.
use std::{
    io::{self, Write},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        Arc, OnceLock,
    },
    thread::{self, JoinHandle},
};

const CAPACITY: usize = 64;
static SINK: OnceLock<Option<Sink>> = OnceLock::new();

#[derive(Clone, Copy)]
enum Event {
    Warning(&'static str),
    Worker(&'static str),
    ResourceCheckSkipped,
}

struct Sink {
    tx: SyncSender<Event>,
    dropped: Arc<AtomicU64>,
    resource_checks_skipped: Arc<AtomicU64>,
}

impl Sink {
    fn start<W: Write + Send + 'static>(
        mut stderr: W, capacity: usize,
    ) -> io::Result<(Self, JoinHandle<()>)> {
        let (tx, rx) = mpsc::sync_channel::<Event>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let lost = dropped.clone();
        let resource_checks_skipped = Arc::new(AtomicU64::new(0));
        let skipped_checks = resource_checks_skipped.clone();
        let writer = thread::Builder::new().name("lab-diagnostics".into()).spawn(move || {
            while let Ok(event) = rx.recv() {
                let missed = lost.swap(0, Ordering::Relaxed);
                if missed > 0 {
                    let _ = writeln!(&mut stderr, "Lab diagnostics skipped {missed} messages while the sink was busy");
                }
                let skipped = skipped_checks.swap(0, Ordering::Relaxed);
                if skipped > 0 {
                    let _ = writeln!(&mut stderr, "Resource login check log: omitted {skipped} diagnostic records while capacity was busy");
                }
                match event {
                    Event::Warning(message) => { let _ = writeln!(&mut stderr, "{message}"); }
                    Event::Worker(label) => { let _ = writeln!(&mut stderr, "Lab worker {label}: operation deferred"); }
                    Event::ResourceCheckSkipped => {}
                }
            }
        })?;
        Ok((Self { tx, dropped, resource_checks_skipped }, writer))
    }

    fn resource_check_skipped(&self) {
        // The first pending observation wakes an idle writer. If the bounded
        // sink is already full, an existing event will drain this counter.
        if self.resource_checks_skipped.fetch_add(1, Ordering::Relaxed) == 0 {
            let _ = self.tx.try_send(Event::ResourceCheckSkipped);
        }
    }

    fn send(&self, event: Event) {
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.tx.try_send(event) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Initialize at process startup, not from a request on the Tokio executor.
pub(crate) fn start() {
    SINK.get_or_init(|| Sink::start(io::stderr(), CAPACITY).ok().map(|(sink, _writer)| sink));
}

pub(crate) fn warn(message: &'static str) {
    if let Some(sink) = SINK.get().and_then(Option::as_ref) {
        sink.send(Event::Warning(message));
    }
}
/// Count ordinary best-effort diagnostics that were already omitted at capacity.
/// Never called for durable audit, host receipts or authorization decisions.
pub(crate) fn resource_check_skipped() {
    if let Some(sink) = SINK.get().and_then(Option::as_ref) {
        sink.resource_check_skipped();
    }
}

pub(crate) fn warn_worker(label: &'static str) {
    if let Some(sink) = SINK.get().and_then(Option::as_ref) {
        sink.send(Event::Worker(label));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::{Mutex,mpsc::Receiver,mpsc::Sender}, time::Duration};

    struct Slow {
        signal: Option<Sender<()>>,
        resume: Receiver<()>,
        out: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Slow {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if let Some(signal)=self.signal.take() {
                let _=signal.send(());
                if self.resume.recv_timeout(Duration::from_secs(4)).is_err() {
                    return Err(io::Error::other("test fixture timeout"));
                }
            }
            self.out.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    #[test]
    fn capacity_omissions_are_coalesced_without_waiting_or_losing_the_count() {
        let (entered, entered_rx)=mpsc::channel();
        let (resume, resume_rx)=mpsc::channel();
        let out=Arc::new(Mutex::new(Vec::new()));
        let (sink, writer)=Sink::start(Slow {signal:Some(entered),resume:resume_rx,out:out.clone()},2).unwrap();
        let sink=Arc::new(sink);
        sink.send(Event::Warning("warmup"));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..2 { sink.send(Event::Worker("synthetic")); }
        let (completed, done)=mpsc::channel();
        let mut threads=Vec::new();
        for _ in 0..4 {
            let sink=sink.clone();
            let completed=completed.clone();
            threads.push(thread::spawn(move || {
                for _ in 0..256 {sink.resource_check_skipped();}
                completed.send(()).unwrap();
            }));
        }
        let nonblocking=(0..4).all(|_|done.recv_timeout(Duration::from_secs(1)).is_ok());
        let count=sink.resource_checks_skipped.load(Ordering::Relaxed);
        assert_eq!(sink.dropped.load(Ordering::Relaxed),0);
        let _=resume.send(());
        for th in threads {th.join().unwrap();}
        drop(sink);
        writer.join().unwrap();
        assert!(nonblocking);
        assert_eq!(count,1024);
        let output=String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert_eq!(output.matches("Resource login check log: omitted 1024 diagnostic records").count(),1);
        assert_eq!(output.matches("synthetic: operation deferred").count(),2);
    }

    #[test]
    fn capacity_omission_wakes_an_idle_writer() {
        let out=Arc::new(Mutex::new(Vec::new()));
        let (_, resume_rx)=mpsc::channel();
        let (sink, writer)=Sink::start(Slow {signal:None,resume:resume_rx,out:out.clone()},2).unwrap();
        sink.resource_check_skipped();
        drop(sink);
        writer.join().unwrap();
        let output=String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert_eq!(output.matches("Resource login check log: omitted 1 diagnostic records").count(),1);
    }

    #[test]
    fn four_producers_never_wait_for_a_blocked_writer() {
        let (entered, entered_rx)=mpsc::channel();
        let (resume, resume_rx)=mpsc::channel();
        let out=Arc::new(Mutex::new(Vec::new()));
        let (sink, writer)=Sink::start(Slow {signal:Some(entered),resume:resume_rx,out:out.clone()},8).unwrap();
        let sink=Arc::new(sink);
        sink.send(Event::Warning("warmup"));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (completed, done)=mpsc::channel();
        let mut threads=Vec::new();
        for _ in 0..4 {
            let sink=sink.clone();
            let completed=completed.clone();
            threads.push(thread::spawn(move || {
                for _ in 0..256 {sink.send(Event::Worker("synthetic"));}
                completed.send(()).unwrap();
            }));
        }
        let nonblocking=(0..4).all(|_|done.recv_timeout(Duration::from_secs(1)).is_ok());
        let observed_dropped=sink.dropped.load(Ordering::Relaxed);
        let _=resume.send(());
        for th in threads {th.join().unwrap();}
        drop(sink);
        writer.join().unwrap();
        assert!(nonblocking);
        assert_eq!(observed_dropped,4*256-8);
        let output=String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert!(output.contains("skipped 1016 messages"));
        assert_eq!(output.matches("synthetic: operation deferred").count(),8);
    }
}
