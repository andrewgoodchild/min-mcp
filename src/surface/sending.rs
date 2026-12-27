//! The last checks before a call goes to an upstream, and what is kept of it.

use super::*;
use crate::backend::Reach;
use crate::gate_core::{permit, Cleared, Permit};
use crate::write_core::Answer;

/// How many writes with an unknown outcome are remembered. Past it further
/// writes are refused: forgetting one could let it be sent twice.
const HELD_WRITES_MAX: usize = 10_000;

pub(super) type CallKey = [u8; 32];

/// Which call this is: the tool and the arguments as they go upstream. A
/// digest, because injected secrets are among them.
pub(super) fn call_key(tool_id: &str, args: &Value) -> CallKey {
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    h.update(&(tool_id.len() as u64).to_le_bytes());
    h.update(tool_id.as_bytes());
    h.update(canonical_args(args).as_bytes());
    let mut key = [0; 32];
    key.copy_from_slice(h.finish().as_ref());
    key
}

/// A call on its way to an upstream. Dropped without [`Surface::sent`], as when
/// a client hangs up, a write stays held: nobody knows what came of it.
pub(super) struct Sending(Option<u64>);

type ToSend<'a> = (Permit<&'a Arc<ToolDef>>, Sending);

impl Surface {
    pub(super) fn uptime_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// To be asked right before every call to an upstream, with nothing awaited
    /// in between. `Err` is the result to return instead of sending, and what is
    /// known of the write: a held one may have been done by the call before it.
    ///
    /// `t.read_only` and not an overlay's `cacheable: true`: a write must not be
    /// repeated on the strength of a caching option.
    pub(super) fn before_send<'a>(
        &self,
        caller: &Caller,
        cleared: &'a Cleared<Arc<ToolDef>>,
        args: &Value,
        args_mac: Option<&str>,
    ) -> Result<ToSend<'a>, (Value, Reach)> {
        let t = cleared.tool();
        let tool_id = t.id();
        let read_only = t.read_only == Some(true);
        let hold_ms = self.config.lost_write_hold_s.saturating_mul(1000);
        let mut number = None;
        if hold_ms > 0 && !read_only {
            let key = call_key(tool_id, args);
            let (answer, now) = {
                let mut writes = lock(&self.writes);
                let now = self.uptime_ms(); // under the lock, so it never goes back
                (writes.begin(key, now, hold_ms, HELD_WRITES_MAX), now)
            };
            number = match answer {
                Answer::Send(n) => Some(n),
                Answer::Held(until) => {
                    let s = until.saturating_sub(now).div_ceil(1000);
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "held_for_s": s}));
                    return Err((text_result(
                        format!(
                            "WRITE_IN_DOUBT: this same call to {tool_id} was already sent, and what came of it is not \
                             known: it is still running, or its answer was lost. It may have taken effect, so it was \
                             not sent again. Check with a read whether it did. The same call is refused for \
                             another ~{s}s; one with other arguments is not."
                        ),
                        true,
                    ), Reach::NoAnswer));
                }
                Answer::Full => {
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "full": true}));
                    return Err((text_result(
                        format!(
                            "WRITES_IN_DOUBT: too many earlier writes have an unknown outcome to keep track of another, \
                             so {tool_id} was not called. Reads still work. Report this."
                        ),
                        true,
                    ), Reach::NotSent));
                }
            };
        }
        let mut logged = false;
        if self.config.log_before_send {
            let mut fields = json!({"tool_id": tool_id, "upstream": self.upstreams[t.upstream_idx].name()});
            if let Some(mac) = args_mac {
                fields["args_mac"] = json!(mac);
            }
            logged = self.log_line(caller, "send", fields);
        }
        let sending = Sending(number);
        match permit(&self.gate(), cleared.page(), read_only, number.is_some(), logged) {
            Some(p) => Ok((p, sending)),
            None => {
                self.sent(sending, Reach::NotSent);
                Err((text_result(
                    format!(
                        "AUDIT_UNAVAILABLE: the audit log could not be written, so {tool_id} was not called. \
                         Nothing was sent. Report this; retrying helps only once the log can be written again."
                    ),
                    true,
                ), Reach::NotSent))
            }
        }
    }

    /// The call is over, or never went out.
    pub(super) fn sent(&self, call: Sending, reach: Reach) {
        if let (Some(n), true) = (call.0, reach != Reach::NoAnswer) {
            lock(&self.writes).settle(n);
        }
    }
}
