//! Memory-bounded request windows; no full-map pruning under the shared lock.
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

const CAPACITY: usize = 10_001;
const PRUNE_BUDGET: usize = 32;
const MINIMUM_MEMORY: Duration = Duration::from_secs(900);

#[derive(Clone, Copy)]
struct Bucket {
    start: Instant,
    expires: Instant,
    hits: usize,
}

#[derive(Default)]
pub(crate) struct Limiter {
    buckets: HashMap<Arc<str>, Bucket>,
    deadlines: BinaryHeap<Reverse<(Instant, Arc<str>)>>,
}

impl Limiter {
    pub(crate) fn login_blocked(&self, ip: std::net::IpAddr, now: Instant) -> bool {
        self.buckets.get(format!("failed-login:{}", ip.to_canonical()).as_str())
            .is_some_and(|bucket| bucket.hits >= 15 && now < bucket.expires)
    }

    pub(crate) fn failed_login(&mut self, ip: std::net::IpAddr, now: Instant) {
        if self.login_blocked(ip, now) { return; }
        let key = format!("failed-login:{}", ip.to_canonical());
        if self.allow(key.clone(), 15, Duration::from_secs(300), now) {
            if let Some(bucket) = self.buckets.get_mut(key.as_str()) {
                if bucket.hits == 15 {
                    bucket.expires = now + Duration::from_secs(900);
                }
            }
        }
    }

    pub(crate) fn allow(
        &mut self, key: String, limit: usize, window: Duration, now: Instant,
    ) -> bool {
        if let Some(bucket) = self.buckets.get_mut(key.as_str()) {
            if now.saturating_duration_since(bucket.start) >= window {
                bucket.start = now;
                bucket.expires = now + MINIMUM_MEMORY.max(window);
                bucket.hits = 0;
            }
            if bucket.hits >= limit {
                return false;
            }
            bucket.hits += 1;
            return true;
        }
        if self.buckets.len() >= CAPACITY {
            self.prune_for_new_key(now);
            // Substantial churn may consume the bounded prune budget. Never
            // evict an active bucket to admit someone new or bypass that limit.
            if self.buckets.len() >= CAPACITY {
                return false;
            }
        }
        if limit == 0 {
            return false;
        }
        let expires = now + MINIMUM_MEMORY.max(window);
        let key: Arc<str> = key.into();
        self.deadlines.push(Reverse((expires, key.clone())));
        self.buckets.insert(key, Bucket { start: now, expires, hits: 1 });
        true
    }

    fn prune_for_new_key(&mut self, now: Instant) {
        for _ in 0..PRUNE_BUDGET {
            match self.deadlines.peek() {
                Some(Reverse((expires, _))) if *expires <= now => {}
                _ => return,
            }
            let Some(Reverse((_, key))) = self.deadlines.pop() else { return };
            let Some(bucket) = self.buckets.get(key.as_ref()) else { continue };
            if bucket.expires <= now {
                self.buckets.remove(key.as_ref());
                return;
            }
            // One lazily rescheduled marker per key, even after repeated resets.
            self.deadlines.push(Reverse((bucket.expires, key)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::{Barrier, Mutex}, thread};
    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn failed_login_window_and_ban_expiry() {
        let mut rates = Limiter::default();
        let now = Instant::now();
        let ip = "192.0.2.1".parse().unwrap();
        for _ in 0..14 { rates.failed_login(ip, now); }
        assert!(!rates.login_blocked(ip, now));
        let last = now + 4 * MINUTE;
        rates.failed_login(ip, last);
        assert!(rates.login_blocked("::ffff:192.0.2.1".parse().unwrap(), last + 14 * MINUTE));
        assert!(!rates.login_blocked("192.0.2.2".parse().unwrap(), last));
        assert!(!rates.login_blocked(ip, last + 15 * MINUTE));
        rates.failed_login(ip, last + 15 * MINUTE);
        assert!(!rates.login_blocked(ip, last + 15 * MINUTE));
    }

    #[test]
    fn boundary_and_exact_per_key_count() {
        let now = Instant::now();
        let mut rates = Limiter::default();
        for i in 0..6 {
            assert_eq!(rates.allow("key".into(), 3, MINUTE, now), i < 3);
        }
        assert!(rates.allow("other".into(), 3, MINUTE, now));
        assert!(!rates.allow("key".into(), 3, MINUTE, now+Duration::from_secs(59)));
        assert!(rates.allow("key".into(), 3, MINUTE, now+MINUTE));
        assert_eq!(rates.buckets.len(), rates.deadlines.len());
    }

    #[test]
    fn full_table_keeps_a_live_hour_window_and_evicts_only_durable_expiry() {
        let now = Instant::now();
        let mut rates = Limiter::default();
        let hour = Duration::from_secs(3600);
        assert!(rates.allow("invite-hour".into(), 1, hour, now));
        for id in 1..CAPACITY {
            assert!(rates.allow(id.to_string(), 5, MINUTE, now));
        }
        assert!(!rates.allow("new-key".into(), 1, hour, now+MINUTE));
        let after_quarter_hour=now+MINIMUM_MEMORY;
        assert!(rates.allow("new-key".into(), 1, hour, after_quarter_hour));
        assert!(!rates.allow("invite-hour".into(), 1, hour, after_quarter_hour));
        assert!(rates.allow("invite-hour".into(), 1, hour, now+hour));
        assert_eq!(rates.buckets.len(), CAPACITY);
        assert_eq!(rates.buckets.len(), rates.deadlines.len());
    }

    #[test]
    fn hot_hits_do_not_grow_heap_and_refreshed_marker_is_not_evicted() {
        let now = Instant::now();
        let mut rates = Limiter::default();
        for id in 0..CAPACITY {
            assert!(rates.allow(format!("k:{id:05}"), 1, MINUTE, now));
        }
        assert!(rates.allow("k:00000".into(), 1, MINUTE, now+MINUTE));
        assert!(rates.allow("new".into(), 1, MINUTE, now+MINIMUM_MEMORY));
        assert!(rates.buckets.contains_key("k:00000"));
        assert_eq!(rates.buckets.len(), rates.deadlines.len());
    }

    #[test]
    fn one_live_account_key_is_shared_under_concurrency() {
        let state=Arc::new(Mutex::new(Limiter::default()));
        let start=Arc::new(Barrier::new(8));
        let now=Instant::now();
        let tests=(0..8).map(|_|{
            let state=state.clone();
            let start=start.clone();
            thread::spawn(move ||{
                start.wait();
                (0..40).filter(|_|state.lock().unwrap().allow("one".to_owned(),32,MINUTE,now)).count()
            })
        }).collect::<Vec<_>>();
        assert_eq!(tests.into_iter().map(|j|j.join().unwrap()).sum::<usize>(),32);
    }

    #[test]
    fn synthetic_full_table_hot_request_cost() {
        use std::hint::black_box;
        let now=Instant::now();
        let mut rates=Limiter::default();
        let mut old=HashMap::new();
        for id in 0..CAPACITY {
            let key=format!("synthetic:{id:05}");
            assert!(rates.allow(key.clone(), usize::MAX, MINUTE, now));
            old.insert(key, (now,1_usize));
        }
        let key="synthetic:00000";
        let mut before=Vec::new();
        let mut after=Vec::new();
        let mut sample=|legacy_first: bool| {
            for use_old in [legacy_first,!legacy_first] {
                for _ in 0..512 {
                    let start=Instant::now();
                    if use_old {
                        // Same full-table maintenance and existing hit as the
                        // previous implementation, using only local fake keys.
                        if old.len()>10_000 {
                            old.retain(|_,(t,_)| now.saturating_duration_since(*t)<MINIMUM_MEMORY);
                        }
                        let v=old.get_mut(key).unwrap();
                        v.1+=1;
                        black_box(v.1);
                        before.push(start.elapsed().as_nanos());
                    } else {
                        assert!(black_box(rates.allow(key.to_owned(),usize::MAX,MINUTE,now)));
                        after.push(start.elapsed().as_nanos());
                    }
                }
            }
        };
        for order in [true,false,false,true] {
            sample(order);
        }
        let p95=|values:&mut Vec<u128>|{
            values.sort_unstable();
            values[values.len()*95/100]
        };
        eprintln!("synthetic limiter full table: legacy p95={}ns indexed p95={}ns each_n={}",
            p95(&mut before),p95(&mut after),before.len());
        assert_eq!(rates.buckets.len(),CAPACITY);
    }

}
