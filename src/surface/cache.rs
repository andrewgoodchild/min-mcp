//! Idempotent-read cache policy: what may be cached, and write-through
//! invalidation. Which answers may be given again is in `cache_core`, and is
//! proved (`proofs/`).

use super::sending::CallKey;
use super::*;

/// Read-cache size bound (entries, not bytes — text results are already capped,
/// and one with a large file in it isn't kept).
pub(super) const READ_CACHE_MAX_ENTRIES: usize = 512;

/// The most base64 a cached result may carry. An attached file can be megabytes,
/// and 512 of those would be gigabytes.
const READ_CACHE_MAX_BINARY: usize = 256 * 1024;

/// How much base64 a result's image, audio and resource blocks hold.
fn binary_len(result: &Value) -> usize {
    let blocks = result.get("content").and_then(Value::as_array);
    let data = |b: &Value| b.get("data").or_else(|| b.pointer("/resource/blob")).and_then(Value::as_str).map_or(0, str::len);
    blocks.into_iter().flatten().map(data).sum()
}

/// Canonical cache-key form of a call's arguments: object keys sorted
/// recursively, so `{"a":1,"b":2}` and `{"b":2,"a":1}` — the same call — hit
/// the same entry. (serde_json's `preserve_order` keeps insertion order, which
/// would otherwise split identical calls across spurious keys; mined from
/// ContextForge's `cached_tool_result`, which sorts keys for exactly this.)
pub(crate) fn canonical_args(v: &Value) -> String {
    fn write_canon(v: &Value, out: &mut String) {
        match v {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap_or_default());
                    out.push(':');
                    write_canon(&map[*k], out);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canon(item, out);
                }
                out.push(']');
            }
            scalar => out.push_str(&serde_json::to_string(scalar).unwrap_or_default()),
        }
    }
    let mut out = String::new();
    write_canon(v, &mut out);
    out
}

/// Drops an upstream's cached reads when it goes out of scope. Held across a
/// write, so they go even if the caller hangs up mid-call and the write commits
/// with nobody waiting for it.
pub(super) struct BustOnDrop<'a>(pub(super) &'a Surface, pub(super) usize);

impl Drop for BustOnDrop<'_> {
    fn drop(&mut self) {
        self.0.bust_upstream_cache(self.1);
    }
}

impl Surface {
    fn cache_ttl_ms(&self) -> u64 {
        self.config.read_cache_ttl_s.saturating_mul(1000)
    }

    /// The answer to the read `key`, if it can be given again.
    pub(super) fn cached(&self, key: &CallKey) -> Option<Value> {
        lock(&self.read_cache).get(key, self.uptime_ms(), self.cache_ttl_ms()).cloned()
    }

    /// To be asked before a read of upstream `idx` goes out, for `cache_read`.
    pub(super) fn read_began(&self, idx: usize) -> u64 {
        lock(&self.read_cache).began(idx)
    }

    /// Keep the answer to a read that `began` when it says.
    pub(super) fn cache_read(&self, key: CallKey, idx: usize, began: u64, result: &Value) {
        if binary_len(result) > READ_CACHE_MAX_BINARY {
            return;
        }
        let mut cache = lock(&self.read_cache);
        let now = self.uptime_ms();
        cache.put(key, idx, began, now, self.cache_ttl_ms(), READ_CACHE_MAX_ENTRIES, result.clone());
    }

    /// Drop every cached read belonging to upstream `idx` (write-through
    /// coherence: a write through this proxy must not leave stale reads behind).
    pub(super) fn bust_upstream_cache(&self, idx: usize) {
        lock(&self.read_cache).wrote(idx);
    }

    /// May this tool's results be served from the read cache? Overlay
    /// `cacheable` overrides; otherwise only an upstream read-only signal
    /// qualifies. Never when caching is disabled (ttl 0).
    pub(super) fn cache_allowed(&self, tool_id: &str, read_only: Option<bool>) -> bool {
        if self.config.read_cache_ttl_s == 0 {
            return false;
        }
        match self.config.overlay_for(tool_id).and_then(|o| o.cacheable) {
            Some(c) => c,
            None => read_only == Some(true),
        }
    }
}
