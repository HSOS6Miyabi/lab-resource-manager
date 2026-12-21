//! Source-only event wake model for a future host-policy subscription.
//!
//! This is not production code and is deliberately not imported by the
//! host-policy binary. It schedules one-shot snapshot reads only. It never
//! accepts a roster, grants access, extends a lease, or persists anything.
//! The caller must establish the authenticated subscription BEFORE connected(),
//! validate any snapshot with the existing host-policy checks, and close the
//! stream on error. No timer or periodic read is represented here.

#[derive(Debug, Default, PartialEq, Eq)]
struct WakeModel {
    epoch: u64,
    connected: bool,
    in_flight: bool,
    dirty: bool,
}

impl WakeModel {
    fn request(&mut self) -> Option<u64> {
        if !self.connected || self.in_flight || !self.dirty {
            return None;
        }
        self.dirty = false;
        self.in_flight = true;
        Some(self.epoch)
    }

    // Called only after the subscription is armed. Initial and reconnect
    // snapshots are authoritative one-shot reads, never timer-driven reads.
    fn connected(&mut self) -> Option<u64> {
        self.disconnected();
        self.epoch = self.epoch.checked_add(1).expect("connection epoch exhausted");
        self.connected = true;
        self.dirty = true;
        self.request()
    }

    // Events are invalidation signals, never authority or roster contents.
    fn changed(&mut self, epoch: u64) -> Option<u64> {
        if !self.connected || epoch != self.epoch {
            return None;
        }
        self.dirty = true;
        self.request()
    }

    fn finished(&mut self, epoch: u64, successful: bool) -> Option<u64> {
        if !self.connected || epoch != self.epoch || !self.in_flight {
            return None;
        }
        if !successful {
            self.disconnected();
            return None;
        }
        self.in_flight = false;
        self.request()
    }

    fn disconnected(&mut self) {
        self.connected = false;
        self.in_flight = false;
        self.dirty = false;
    }
}

#[test]
fn idle_does_not_schedule_additional_snapshot() {
    let mut model = WakeModel::default();
    assert_eq!(model.request(), None);
    let epoch = model.connected().unwrap();
    assert_eq!(model.finished(epoch, true), None);
    assert_eq!(model.request(), None);
}

#[test]
fn concurrent_events_coalesce_into_one_followup() {
    let mut model = WakeModel::default();
    let epoch = model.connected().unwrap();
    for _ in 0..10_000 {
        assert_eq!(model.changed(epoch), None);
    }
    assert_eq!(model.finished(epoch, true), Some(epoch));
    assert_eq!(model.finished(epoch, true), None);
    assert_eq!(model.request(), None);
}

#[test]
fn event_after_idle_schedules_once() {
    let mut model = WakeModel::default();
    let epoch = model.connected().unwrap();
    assert_eq!(model.finished(epoch, true), None);
    assert_eq!(model.changed(epoch), Some(epoch));
    assert_eq!(model.finished(epoch, true), None);
}

#[test]
fn reconnect_ignores_old_connection_events_and_completions() {
    let mut model = WakeModel::default();
    let previous = model.connected().unwrap();
    model.disconnected();
    assert_eq!(model.changed(previous), None);
    let current = model.connected().unwrap();
    assert_ne!(previous, current);
    assert_eq!(model.finished(previous, true), None);
    assert_eq!(model.changed(previous), None);
    assert_eq!(model.finished(current, true), None);
}

#[test]
fn errors_do_not_schedule_automatic_repeated_reads() {
    let mut model = WakeModel::default();
    let previous = model.connected().unwrap();
    assert_eq!(model.changed(previous), None);
    assert_eq!(model.finished(previous, false), None);
    assert_eq!(model.request(), None);
    let current = model.connected().unwrap();
    assert_ne!(previous, current);
    assert_eq!(model.finished(current, true), None);
}
