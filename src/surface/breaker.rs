//! Per-tool circuit breaker: closed → open (cooldown) → half-open (one probe)
//! → closed/open. The structural fix for identical-retry loops (design law 6's
//! founding failure: an agent re-calling a tool that errors the same way every
//! time). State-machine semantics and test spec mined from ContextForge's
//! `circuit_breaker` plugin (consecutive-failure subset — the error-rate
//! window was dropped as unmeasured complexity).
//!
//! What it decides is in `breaker_core`, and is proved (`proofs/`). Time is
//! passed in explicitly (`now: Instant`) so tests control the clock — no
//! sleeps, no flakes.

use std::time::Instant;

use crate::breaker_core as core;
use crate::config::Breaker;

/// What `check` tells the dispatcher to do with this call.
#[derive(Debug, PartialEq)]
pub(super) enum Decision {
    /// Proceed. `probe: true` means this is THE half-open probe call — its
    /// outcome decides whether the breaker closes or re-opens.
    Allow { probe: bool },
    /// Refuse locally: the breaker is open (or a probe is already in flight).
    Block { failures: u32, retry_in_s: u64 },
}

/// Per-tool breaker state (owned by `Surface`, keyed by tool id).
pub(super) struct BreakerState {
    start: Instant,
    core: core::Breaker,
}

impl Default for BreakerState {
    fn default() -> Self {
        BreakerState { start: Instant::now(), core: core::Breaker::new() }
    }
}

impl BreakerState {
    fn ms(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.start).as_millis()).unwrap_or(u64::MAX)
    }

    /// Gate a call. Mutates state only to claim the half-open probe slot.
    pub(super) fn check(&mut self, now: Instant) -> Decision {
        let now = self.ms(now);
        match self.core.check(now) {
            core::Decision::Allow => Decision::Allow { probe: false },
            core::Decision::Probe => Decision::Allow { probe: true },
            core::Decision::Block => {
                let left_ms = self.core.open_until.unwrap_or(now).saturating_sub(now);
                Decision::Block { failures: self.core.failures, retry_in_s: (left_ms / 1000).max(1) }
            }
        }
    }

    /// The probe that `check` let through was never sent: let another go.
    pub(super) fn abandon_probe(&mut self) {
        self.core.abandon_probe();
    }

    /// Record a call's outcome. A success closes the breaker outright; a
    /// failure counts toward the threshold — and a FAILED PROBE re-opens
    /// immediately for another full cooldown (no need to re-accumulate).
    pub(super) fn on_result(&mut self, cfg: &Breaker, is_error: bool, was_probe: bool, now: Instant) {
        let now = self.ms(now);
        self.core.result(cfg.consecutive_failures, cfg.cooldown_s.saturating_mul(1000), is_error, was_probe, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const STALE_PROBE_AFTER: Duration = Duration::from_millis(core::PROBE_LOST_AFTER);

    fn cfg(failures: u32, cooldown_s: u64) -> Breaker {
        Breaker { consecutive_failures: failures, cooldown_s }
    }

    fn probe(d: Decision) -> bool {
        match d {
            Decision::Allow { probe } => probe,
            Decision::Block { .. } => panic!("expected Allow, got {d:?}"),
        }
    }

    #[test]
    fn allows_requests_when_closed() {
        let mut s = BreakerState::default();
        let now = Instant::now();
        assert_eq!(s.check(now), Decision::Allow { probe: false });
    }

    #[test]
    fn trips_only_at_the_consecutive_threshold() {
        let (mut s, c, now) = (BreakerState::default(), cfg(3, 60), Instant::now());
        for _ in 0..2 {
            assert!(!probe(s.check(now)));
            s.on_result(&c, true, false, now);
        }
        // two failures: still closed
        assert_eq!(s.check(now), Decision::Allow { probe: false });
        s.on_result(&c, true, false, now); // third trips it
        assert!(matches!(s.check(now), Decision::Block { failures: 3, .. }));
    }

    #[test]
    fn success_resets_the_consecutive_count() {
        let (mut s, c, now) = (BreakerState::default(), cfg(3, 60), Instant::now());
        s.on_result(&c, true, false, now);
        s.on_result(&c, true, false, now);
        s.on_result(&c, false, false, now); // success wipes the streak
        s.on_result(&c, true, false, now);
        s.on_result(&c, true, false, now);
        assert_eq!(s.check(now), Decision::Allow { probe: false }, "2 < threshold after reset");
    }

    #[test]
    fn blocks_requests_when_open_and_reports_cooldown() {
        let (mut s, c, now) = (BreakerState::default(), cfg(1, 60), Instant::now());
        s.on_result(&c, true, false, now);
        match s.check(now + Duration::from_secs(10)) {
            Decision::Block { failures, retry_in_s } => {
                assert_eq!(failures, 1);
                assert!((49..=50).contains(&retry_in_s), "remaining cooldown, got {retry_in_s}");
            }
            other => panic!("expected Block, got {other:?}"),
        }
    }

    #[test]
    fn closes_on_successful_probe() {
        let (mut s, c, now) = (BreakerState::default(), cfg(1, 60), Instant::now());
        s.on_result(&c, true, false, now); // trip
        let later = now + Duration::from_secs(61);
        assert!(probe(s.check(later)), "cooldown elapsed → half-open probe");
        s.on_result(&c, false, true, later);
        assert_eq!(s.check(later), Decision::Allow { probe: false }, "closed again");
    }

    #[test]
    fn reopens_for_a_full_cooldown_on_failed_probe() {
        let (mut s, c, now) = (BreakerState::default(), cfg(3, 60), Instant::now());
        for _ in 0..3 {
            s.on_result(&c, true, false, now);
        }
        let later = now + Duration::from_secs(61);
        assert!(probe(s.check(later)));
        s.on_result(&c, true, true, later); // probe fails → reopen immediately
        assert!(matches!(s.check(later + Duration::from_secs(30)), Decision::Block { .. }));
        // in-flight flag was cleared: after ANOTHER cooldown a new probe is allowed
        assert!(probe(s.check(later + Duration::from_secs(61))));
    }

    #[test]
    fn blocks_concurrent_probes_during_half_open() {
        let (mut s, c, now) = (BreakerState::default(), cfg(1, 60), Instant::now());
        s.on_result(&c, true, false, now);
        let later = now + Duration::from_secs(61);
        assert!(probe(s.check(later)), "first caller claims the probe slot");
        assert!(
            matches!(s.check(later), Decision::Block { retry_in_s: 1, .. }),
            "second caller must not double-probe"
        );
    }

    #[test]
    fn stale_probe_is_reclaimed_not_honored_forever() {
        let (mut s, c, now) = (BreakerState::default(), cfg(1, 60), Instant::now());
        s.on_result(&c, true, false, now); // trip
        let half_open = now + Duration::from_secs(61);
        assert!(probe(s.check(half_open)), "probe claimed");
        // ...but its on_result never arrives (request task cancelled).
        // Shortly after: still blocked (a live probe is never preempted).
        let soon = half_open + Duration::from_secs(30);
        assert!(matches!(s.check(soon), Decision::Block { .. }));
        // Past the stale window: the slot is reclaimed by a NEW probe instead
        // of blocking every caller forever.
        let much_later = half_open + STALE_PROBE_AFTER + Duration::from_secs(1);
        assert!(probe(s.check(much_later)), "stale probe slot reclaimed");
    }
}
