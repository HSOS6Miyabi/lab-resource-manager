//! Source-only event wake model for a future host-policy subscription.
//!
//! This is not production code and is deliberately not imported by the
//! host-policy binary. It schedules one-shot snapshot reads only. It never
//! accepts a roster, grants access, extends a lease, or persists anything.
//! The caller must establish the authenticated subscription BEFORE connected(),
//! validate any snapshot with the existing host-policy checks, and close the
//! stream on error. No timer or periodic read is represented here.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    epoch: u64,
    sequence: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WakeModel {
    epoch: u64,
    connected: bool,
    sequence: u64,
    in_flight: Option<Request>,
    dirty: bool,
}

impl WakeModel {
    fn request(&mut self) -> Option<Request> {
        if !self.connected || self.in_flight.is_some() || !self.dirty {
            return None;
        }
        self.dirty = false;
        self.sequence = self.sequence.checked_add(1).expect("request sequence exhausted");
        let request = Request { epoch: self.epoch, sequence: self.sequence };
        self.in_flight = Some(request);
        Some(request)
    }

    // Called only after the subscription is armed. Initial and reconnect
    // snapshots are authoritative one-shot reads, never timer-driven reads.
    fn connected(&mut self) -> Option<Request> {
        self.disconnected();
        self.epoch = self.epoch.checked_add(1).expect("connection epoch exhausted");
        self.connected = true;
        self.dirty = true;
        self.request()
    }

    // Events are invalidation signals, never authority or roster contents.
    fn changed(&mut self, epoch: u64) -> Option<Request> {
        if !self.connected || epoch != self.epoch {
            return None;
        }
        self.dirty = true;
        self.request()
    }

    fn finished(&mut self, request: Request, successful: bool) -> Option<Request> {
        if !self.connected || self.in_flight != Some(request) {
            return None;
        }
        if !successful {
            self.disconnected();
            return None;
        }
        self.in_flight = None;
        self.request()
    }

    fn disconnected(&mut self) {
        self.connected = false;
        self.in_flight = None;
        self.dirty = false;
    }
}

#[test]
fn idle_does_not_schedule_additional_snapshot() {
    let mut model = WakeModel::default();
    assert_eq!(model.request(), None);
    let request = model.connected().unwrap();
    assert_eq!(model.finished(request, true), None);
    assert_eq!(model.request(), None);
}

#[test]
fn concurrent_events_coalesce_into_one_followup() {
    let mut model = WakeModel::default();
    let request = model.connected().unwrap();
    for _ in 0..10_000 {
        assert_eq!(model.changed(request.epoch), None);
    }
    let next = model.finished(request, true).unwrap();
    assert_ne!(request, next);
    // A duplicate old completion must not release the active request.
    assert_eq!(model.finished(request, true), None);
    assert_eq!(model.finished(next, true), None);
    assert_eq!(model.request(), None);
}

#[test]
fn event_after_idle_schedules_once() {
    let mut model = WakeModel::default();
    let request = model.connected().unwrap();
    assert_eq!(model.finished(request, true), None);
    let next = model.changed(request.epoch).unwrap();
    assert_ne!(request, next);
    assert_eq!(model.finished(next, true), None);
}

#[test]
fn reconnect_ignores_old_connection_events_and_completions() {
    let mut model = WakeModel::default();
    let previous = model.connected().unwrap();
    model.disconnected();
    assert_eq!(model.changed(previous.epoch), None);
    let current = model.connected().unwrap();
    assert_ne!(previous.epoch, current.epoch);
    assert_eq!(model.finished(previous, true), None);
    assert_eq!(model.changed(previous.epoch), None);
    assert_eq!(model.finished(current, true), None);
}

#[test]
fn errors_do_not_schedule_automatic_repeated_reads() {
    let mut model = WakeModel::default();
    let previous = model.connected().unwrap();
    assert_eq!(model.changed(previous.epoch), None);
    assert_eq!(model.finished(previous, false), None);
    assert_eq!(model.request(), None);
    let current = model.connected().unwrap();
    assert_ne!(previous.epoch, current.epoch);
    assert_eq!(model.finished(current, true), None);
}
