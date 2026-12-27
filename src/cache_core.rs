//! The read cache: which answers may be given again. Proved: `proofs/cache`
//! compiles this very file and translates it to Lean.
//!
//! A read asks [`Cache::began`] before it goes out, and hands what it got to
//! [`Cache::put`] with its answer. If a write to the same upstream ended in
//! between, the answer may be from before the write, and isn't kept.

#![allow(clippy::too_many_arguments)]

struct Entry<T> {
    key: [u8; 32],
    upstream: usize,
    /// When it was put here.
    at: u64,
    value: T,
}

pub struct Cache<T> {
    /// Oldest first.
    entries: Vec<Entry<T>>,
    /// For each upstream, how many writes to it have ended.
    writes: Vec<u64>,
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

/// Entries put at `at` are good for `ttl`.
fn fresh(at: u64, now: u64, ttl: u64) -> bool {
    now < at || now - at < ttl
}

/// Turn the order around.
fn reversed<T>(mut entries: Vec<Entry<T>>) -> Vec<Entry<T>> {
    let mut out = Vec::new();
    while let Some(e) = entries.pop() {
        out.push(e);
    }
    out
}

/// All but those of `upstream`, last first. Empties `entries`.
fn of_others<T>(entries: &mut Vec<Entry<T>>, upstream: usize) -> Vec<Entry<T>> {
    let mut out = Vec::new();
    while let Some(e) = entries.pop() {
        if e.upstream != upstream {
            out.push(e);
        }
    }
    out
}

/// Those still good, without `key`, last first. Empties `entries`.
fn good<T>(entries: &mut Vec<Entry<T>>, key: &[u8; 32], now: u64, ttl: u64) -> Vec<Entry<T>> {
    let mut out = Vec::new();
    while let Some(e) = entries.pop() {
        if fresh(e.at, now, ttl) && !same(&e.key, key) {
            out.push(e);
        }
    }
    out
}

impl<T> Cache<T> {
    /// For upstreams `0..upstreams`.
    pub fn new(upstreams: usize) -> Cache<T> {
        let mut writes = Vec::new();
        let mut i = 0;
        while i < upstreams {
            writes.push(0);
            i += 1;
        }
        Cache { entries: Vec::new(), writes }
    }

    /// A read of `upstream` is about to go out. Keep this for [`Cache::put`].
    pub fn began(&self, upstream: usize) -> u64 {
        if upstream < self.writes.len() {
            self.writes[upstream]
        } else {
            u64::MAX
        }
    }

    /// The answer to the read `key`, if there is one that is still good.
    pub fn get(&self, key: &[u8; 32], now: u64, ttl: u64) -> Option<&T> {
        let mut i = 0;
        while i < self.entries.len() {
            if same(&self.entries[i].key, key) && fresh(self.entries[i].at, now, ttl) {
                return Some(&self.entries[i].value);
            }
            i += 1;
        }
        None
    }

    /// Keep the answer to the read `key` of `upstream`, which `began` when it
    /// says, unless a write has ended since. At most `room` are kept.
    pub fn put(&mut self, key: [u8; 32], upstream: usize, began: u64, now: u64, ttl: u64, room: usize, value: T) {
        if began == u64::MAX || began != self.began(upstream) || room == 0 {
            return;
        }
        let mut kept = good(&mut self.entries, &key, now, ttl);
        if kept.len() >= room {
            kept.pop(); // the oldest
        }
        let mut entries = reversed(kept);
        entries.push(Entry { key, upstream, at: now, value });
        self.entries = entries;
    }

    /// A write to `upstream` is over, or was given up on.
    pub fn wrote(&mut self, upstream: usize) {
        if upstream < self.writes.len() && self.writes[upstream] < u64::MAX {
            self.writes[upstream] += 1;
        }
        self.entries = reversed(of_others(&mut self.entries, upstream));
    }
}
