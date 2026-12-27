//! One rate limit's bucket. Proved: `proofs/limits` compiles this very file and
//! translates it to Lean. Whole numbers only, so nothing is lost to rounding.
//!
//! A call costs `per_ns`, and `calls` of it are paid back every nanosecond, so
//! a full period pays for `calls` calls. At most that much may be owed.

// Written out, because the translation has no model of the methods that do these.
#![allow(clippy::implicit_saturating_sub, clippy::manual_div_ceil)]

/// `calls` calls in every `per_ns` nanoseconds. Neither may be 0.
pub struct Limit {
    pub calls: u32,
    pub per_ns: u64,
}

pub struct Bucket {
    owed: u128,
    /// The latest time it was used.
    at: u64,
}

pub enum Taken {
    Yes,
    /// Not before this many nanoseconds have gone by.
    Wait(u128),
}

/// What is still owed at `now`.
fn owed_at(bucket: &Bucket, limit: &Limit, now: u64) -> u128 {
    if now <= bucket.at {
        return bucket.owed; // calls overlap, so times can come out of order
    }
    let elapsed = now - bucket.at;
    if elapsed >= limit.per_ns {
        return 0;
    }
    let paid = elapsed as u128 * limit.calls as u128;
    if paid >= bucket.owed {
        0
    } else {
        bucket.owed - paid
    }
}

fn later(a: u64, b: u64) -> u64 {
    if a < b {
        b
    } else {
        a
    }
}

impl Bucket {
    pub fn new(now: u64) -> Bucket {
        Bucket { owed: 0, at: now }
    }

    /// Spend one call, if there is one to spend.
    pub fn take(&mut self, limit: &Limit, now: u64) -> Taken {
        let owed = owed_at(self, limit, now);
        self.at = later(self.at, now);
        self.owed = owed;
        let cost = limit.per_ns as u128;
        let most = cost * limit.calls as u128;
        if owed + cost <= most {
            self.owed = owed + cost;
            return Taken::Yes;
        }
        let over = owed + cost - most;
        let calls = limit.calls as u128;
        Taken::Wait((over + (calls - 1)) / calls)
    }

    /// Give one call back.
    pub fn refund(&mut self, limit: &Limit, now: u64) {
        let owed = owed_at(self, limit, now);
        self.at = later(self.at, now);
        let cost = limit.per_ns as u128;
        self.owed = if owed > cost { owed - cost } else { 0 };
    }

    /// Is nothing owed any more, so that a new bucket would do as well?
    pub fn idle(&self, limit: &Limit, now: u64) -> bool {
        owed_at(self, limit, now) == 0
    }
}
