//! One tool's circuit breaker. Proved: `proofs/breaker` compiles this very file
//! and translates it to Lean. Times are milliseconds on any one clock.

// Written out, because the translation has no model of `saturating_add`.
#![allow(clippy::implicit_saturating_add)]

/// A probe that never reported back, because its call was dropped, stops
/// counting after this long. Above the longest a call can take.
pub const PROBE_LOST_AFTER: u64 = 180_000;

pub struct Breaker {
    /// Failures in a row.
    pub failures: u32,
    /// Nothing goes out before this time. `None`: closed.
    pub open_until: Option<u64>,
    /// When the probe that is out now went out.
    pub probe: Option<u64>,
}

pub enum Decision {
    Allow,
    /// Allow, as the one call that finds out whether the tool works again.
    Probe,
    Block,
}

impl Breaker {
    pub fn new() -> Breaker {
        Breaker { failures: 0, open_until: None, probe: None }
    }

    /// May a call go out at `now`?
    pub fn check(&mut self, now: u64) -> Decision {
        let until = match self.open_until {
            None => return Decision::Allow,
            Some(until) => until,
        };
        if now < until {
            return Decision::Block;
        }
        if let Some(sent) = self.probe {
            if now < sent || now - sent < PROBE_LOST_AFTER {
                return Decision::Block;
            }
        }
        self.probe = Some(now);
        Decision::Probe
    }

    /// The probe was never sent: let another go.
    pub fn abandon_probe(&mut self) {
        self.probe = None;
    }

    /// A call is over. It opens after `most` failures in a row, or when a probe
    /// fails, for `cooldown`. Any success closes it.
    pub fn result(&mut self, most: u32, cooldown: u64, failed: bool, was_probe: bool, now: u64) {
        if was_probe {
            self.probe = None;
        }
        if !failed {
            self.failures = 0;
            self.open_until = None;
            return;
        }
        if self.failures < u32::MAX {
            self.failures += 1;
        }
        if was_probe || self.failures >= most {
            let until = if cooldown > u64::MAX - now { u64::MAX } else { now + cooldown };
            self.open_until = Some(until);
        }
    }
}
