//! Rate limits: per caller, per (caller, tool), and per tool across callers
//! (overlay `rate_limit`). A refused call is a `RATE_LIMITED` isError result —
//! a continuation prompt with a retry-after, not a protocol error — and never
//! reaches the upstream, the breaker, or the usage prior.
//!
//! What a bucket allows is in `limit_core`, and is proved (`proofs/`). This is
//! the map of them. Time is passed in explicitly so tests control the clock.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use crate::config::Limit;
use crate::limit_core::{self as core, Taken};
use crate::sync::lock;

/// Bound on distinct buckets (callers × tools). Past it, those that are full
/// again are dropped, which loses nothing; if that isn't enough, everything is
/// — a brief over-admission beats unbounded memory from a caller flood.
const MAX_BUCKETS: usize = 10_000;

const NS_PER_S: u64 = 1_000_000_000;

pub(super) struct Buckets {
    start: Instant,
    inner: Mutex<HashMap<String, (core::Bucket, core::Limit)>>,
}

impl Default for Buckets {
    fn default() -> Self {
        Buckets { start: Instant::now(), inner: Mutex::default() }
    }
}

/// `calls` may be spent at once, and as many come back in every `per_s`.
fn in_ns(limit: Limit) -> core::Limit {
    core::Limit { calls: limit.calls.max(1), per_ns: limit.per_s.max(1).saturating_mul(NS_PER_S) }
}

impl Buckets {
    fn ns(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.start).as_nanos()).unwrap_or(u64::MAX)
    }

    /// Spend one call from bucket `key` under `limit`. `Ok` to proceed, or
    /// `Err(seconds)` until the next call would fit.
    pub(super) fn take(&self, key: &str, limit: Limit, now: Instant) -> Result<(), u64> {
        let now = self.ns(now);
        let mut map = lock(&self.inner);
        if map.len() >= MAX_BUCKETS && !map.contains_key(key) {
            map.retain(|_, (b, l)| !b.idle(l, now));
            if map.len() >= MAX_BUCKETS {
                map.clear();
            }
        }
        let (bucket, limit) = map.entry(key.to_string()).or_insert_with(|| (core::Bucket::new(now), in_ns(limit)));
        match bucket.take(limit, now) {
            Taken::Yes => Ok(()),
            Taken::Wait(ns) => Err(u64::try_from(ns.div_ceil(u128::from(NS_PER_S))).unwrap_or(u64::MAX).max(1)),
        }
    }

    /// Put one call back (capped at capacity) — a call refused by a later
    /// limit must not stay charged to the ones that already admitted it.
    pub(super) fn refund(&self, key: &str, now: Instant) {
        let now = self.ns(now);
        if let Some((bucket, limit)) = lock(&self.inner).get_mut(key) {
            bucket.refund(limit, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn lim(calls: u32, per_s: u64) -> Limit {
        Limit { calls, per_s }
    }

    #[test]
    fn burst_then_refuse_then_refill() {
        let b = Buckets::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(b.take("k", lim(3, 60), t0), Ok(()));
        }
        let retry = b.take("k", lim(3, 60), t0).unwrap_err();
        assert!((1..=20).contains(&retry), "one token refills in 20s, got {retry}");
        // 20s later exactly one call fits again
        let t1 = t0 + Duration::from_secs(20);
        assert_eq!(b.take("k", lim(3, 60), t1), Ok(()));
        assert!(b.take("k", lim(3, 60), t1).is_err());
        // a long idle refills to capacity, never beyond
        let t2 = t1 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert_eq!(b.take("k", lim(3, 60), t2), Ok(()));
        }
        assert!(b.take("k", lim(3, 60), t2).is_err());
    }

    #[test]
    fn buckets_are_independent_per_key() {
        let b = Buckets::default();
        let now = Instant::now();
        assert_eq!(b.take("caller:a", lim(1, 60), now), Ok(()));
        assert!(b.take("caller:a", lim(1, 60), now).is_err());
        assert_eq!(b.take("caller:b", lim(1, 60), now), Ok(()), "b is unaffected by a's exhaustion");
    }

    #[test]
    fn a_refund_restores_exactly_one_call() {
        let b = Buckets::default();
        let now = Instant::now();
        assert_eq!(b.take("k", lim(1, 60), now), Ok(()));
        assert!(b.take("k", lim(1, 60), now).is_err(), "budget spent");
        b.refund("k", now);
        assert_eq!(b.take("k", lim(1, 60), now), Ok(()), "the refunded call is available again");
        // refunds never exceed the burst capacity
        for _ in 0..5 {
            b.refund("k", now);
        }
        assert_eq!(b.take("k", lim(1, 60), now), Ok(()));
        assert!(b.take("k", lim(1, 60), now).is_err(), "capacity is still 1");
        // refunding a bucket that was never taken from is a no-op, not a credit
        b.refund("never-seen", now);
        assert_eq!(b.take("never-seen", lim(1, 60), now), Ok(()));
        assert!(b.take("never-seen", lim(1, 60), now).is_err());
    }

    #[test]
    fn zero_and_degenerate_limits_do_not_panic() {
        let b = Buckets::default();
        let now = Instant::now();
        // calls: 0 is treated as 1; per_s: 0 as 1
        assert_eq!(b.take("k", lim(0, 0), now), Ok(()));
        assert!(b.take("k", lim(0, 0), now).is_err());
    }

    #[test]
    fn a_flood_of_callers_does_not_reset_a_long_limit() {
        let b = Buckets::default();
        let t0 = Instant::now();
        assert_eq!(b.take("slow", lim(1, 7200), t0), Ok(()));
        for i in 1..MAX_BUCKETS {
            let _ = b.take(&format!("k{i}"), lim(1, 60), t0);
        }
        // Not used for twenty minutes, but nowhere near paid back. The others
        // are, so they are the ones to go.
        let later = t0 + Duration::from_secs(1200);
        assert_eq!(b.take("one more", lim(1, 60), later), Ok(()));
        assert_eq!(lock(&b.inner).len(), 2);
        assert!(b.take("slow", lim(1, 7200), later).is_err());
    }

    #[test]
    fn times_out_of_order_pay_nothing_back_twice() {
        let b = Buckets::default();
        let t0 = Instant::now();
        let (t1, t2) = (t0 + Duration::from_secs(1), t0 + Duration::from_secs(60));
        for _ in 0..60 {
            assert_eq!(b.take("k", lim(60, 60), t0), Ok(()));
        }
        // Overlapping calls ask with times that go back and forth.
        let through = (0..200).filter(|i| b.take("k", lim(60, 60), if i % 2 == 0 { t2 } else { t1 }).is_ok()).count();
        assert_eq!(through, 60, "one minute pays for sixty calls");
    }
}
