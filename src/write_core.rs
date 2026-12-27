//! Which writes may not be sent again yet: those sent whose outcome nobody
//! knows. Proved: `proofs/writes` compiles this very file and translates it to
//! Lean. Plain loops, which is what the translation handles.
//!
//! A write is held from the moment before it is sent. Only a known outcome
//! releases it early, so a call that is dropped, cancelled or forgotten stays
//! held, with nothing to remember to do.

/// A write that was sent, and until when its like may not be.
struct Sent {
    key: [u8; 32],
    number: u64,
    until: u64,
}

pub struct Writes {
    held: Vec<Sent>,
    next: u64,
}

pub enum Answer {
    /// Send it, and [`Writes::settle`] this number once its outcome is known.
    Send(u64),
    /// The same write was sent, and may have happened. Held until this time.
    Held(u64),
    /// Too many are held to keep track of another.
    Full,
}

fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Those still held at `now`.
fn unexpired(held: &[Sent], now: u64) -> Vec<Sent> {
    let mut kept = Vec::new();
    let mut i = 0;
    while i < held.len() {
        if now < held[i].until {
            kept.push(Sent { key: held[i].key, number: held[i].number, until: held[i].until });
        }
        i += 1;
    }
    kept
}

/// All but write `number`.
fn without(held: &[Sent], number: u64) -> Vec<Sent> {
    let mut kept = Vec::new();
    let mut i = 0;
    while i < held.len() {
        if held[i].number != number {
            kept.push(Sent { key: held[i].key, number: held[i].number, until: held[i].until });
        }
        i += 1;
    }
    kept
}

/// Until when the write `key` is held, if it is.
fn find(held: &[Sent], key: &[u8; 32]) -> Option<u64> {
    let mut i = 0;
    while i < held.len() {
        if same(&held[i].key, key) {
            return Some(held[i].until);
        }
        i += 1;
    }
    None
}

impl Writes {
    pub fn new() -> Writes {
        Writes { held: Vec::new(), next: 0 }
    }

    /// May the write `key` be sent at `now`? If so it is held for `hold` from
    /// now on. At most `room` are held at once.
    pub fn begin(&mut self, key: [u8; 32], now: u64, hold: u64, room: usize) -> Answer {
        self.held = unexpired(&self.held, now);
        if let Some(until) = find(&self.held, &key) {
            return Answer::Held(until);
        }
        if self.held.len() >= room || self.next == u64::MAX || hold > u64::MAX - now {
            return Answer::Full;
        }
        let number = self.next;
        self.held.push(Sent { key, number, until: now + hold });
        self.next = number + 1;
        Answer::Send(number)
    }

    /// The outcome of write `number` is known: it happened, or it didn't.
    pub fn settle(&mut self, number: u64) {
        self.held = without(&self.held, number);
    }
}
