//! The last checks before a call goes to an upstream, and what is kept of it.

use std::collections::HashSet;

use super::*;
use crate::backend::Reach;
use super::confirm::{About, What};
use crate::gate_core::{permit, Cleared, Permit};
use crate::write_core::{Answer, Writes};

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

/// The writes whose outcome isn't known.
pub(super) struct Held {
    writes: Writes,
    /// Those nobody is to be asked about: still running, so the answer may be a
    /// second away, or already answered with no. An agent that keeps trying
    /// must not wear a person down.
    dont_ask: HashSet<u64>,
}

impl Held {
    pub(super) fn new() -> Self {
        Held { writes: Writes::new(), dont_ask: HashSet::new() }
    }
}

/// A call on its way to an upstream. Dropped without [`Surface::sent`], as when
/// the client cancels it or hangs up, a write stays held: nobody knows what came of it.
pub(super) struct Sending<'a> {
    held: &'a Mutex<Held>,
    /// The number of a held write.
    number: Option<u64>,
    /// It was sent before, and somebody said to send it again.
    repeat: bool,
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        if let Some(n) = self.number {
            lock(self.held).dont_ask.remove(&n);
        }
    }
}

type ToSend<'a> = (Permit<&'a Arc<ToolDef>>, Sending<'a>);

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
    ///
    /// With `ask`, a held write may come with a question, and be sent on the
    /// strength of the answer to one.
    pub(super) fn before_send<'a>(
        &'a self,
        caller: &Caller,
        cleared: &'a Cleared<Arc<ToolDef>>,
        args: &Value,
        args_mac: Option<&str>,
        ask: Option<&Ask>,
    ) -> Result<ToSend<'a>, (Value, Reach)> {
        let t = cleared.tool();
        let tool_id = t.id();
        let read_only = t.read_only == Some(true);
        let hold_ms = self.config.lost_write_hold_s.saturating_mul(1000);
        let mut number = None;
        let mut repeat = None;
        if hold_ms > 0 && !read_only {
            let key = call_key(tool_id, args);
            let refuse = |text: String| Err((text_result(text, true), Reach::NoAnswer));
            if let Some(reply) = ask.and_then(|a| a.reply.as_ref()).filter(|r| r.about() == About::HeldWrite) {
                let about = self.state_key.number(caller, &key, reply, self.uptime_ms());
                let answer = match (about, reply.said) {
                    (None, _) => "invalid",
                    (_, Said::Yes) => "yes",
                    (_, Said::No) => "no",
                    (_, Said::Closed) => "closed",
                    (_, Said::Nothing) => "none",
                };
                self.log_event(caller, "write_confirm", json!({"tool_id": tool_id, "answer": answer}));
                match answer {
                    "yes" => repeat = about,
                    "no" | "closed" => {
                        if let (Some(n), Said::No) = (about, reply.said) {
                            lock(&self.writes).dont_ask.insert(n);
                        }
                        return refuse(format!(
                            "WRITE_NOT_REPEATED: this same call to {tool_id} was already sent and may have taken effect. \
                             The user was asked, and said not to send it again. Nothing was sent. Don't try again; \
                             check with a read whether it took effect, or ask the user what they want."
                        ));
                    }
                    "invalid" => {
                        return refuse(format!(
                            "CONFIRMATION_INVALID: the answer that came with this call to {tool_id} is too old, or isn't \
                             about this call. Nothing was sent. Make the call again without it."
                        ));
                    }
                    _ => {}
                }
            }
            let (answer, now, may_ask) = {
                let mut held = lock(&self.writes);
                let now = self.uptime_ms(); // under the lock, so it never goes back
                let answer = held.writes.begin(key, repeat, now, hold_ms, HELD_WRITES_MAX);
                let may_ask = match answer {
                    Answer::Send(n) => held.dont_ask.insert(n),
                    Answer::Held(_, n) => !held.dont_ask.contains(&n),
                    Answer::Gone | Answer::Full => false,
                };
                (answer, now, may_ask)
            };
            number = match answer {
                Answer::Send(n) => Some(n),
                Answer::Held(until, n) => {
                    let s = until.saturating_sub(now).div_ceil(1000);
                    let ask = ask.filter(|a| a.able && may_ask && self.config.lost_write_confirm);
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "held_for_s": s, "asked": ask.is_some()}));
                    if let Some(ask) = ask {
                        ask.ask(Question {
                            what: What::Again {
                                tool_id: tool_id.to_string(),
                                sent_s_ago: now.saturating_sub(until.saturating_sub(hold_ms)) / 1000,
                            },
                            state: self.state_key.state(About::HeldWrite, caller, &key, n, now),
                        });
                    }
                    return refuse(format!(
                        "WRITE_IN_DOUBT: this same call to {tool_id} was already sent, and what came of it is not \
                         known: it is still running, was cancelled, or its answer was lost. It may have taken effect, so it was \
                         not sent again. Check with a read whether it did. The same call is refused for \
                         another ~{s}s; one with other arguments is not."
                    ));
                }
                Answer::Gone => {
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "gone": true}));
                    return refuse(format!(
                        "CONFIRMATION_OUTDATED: the user said to send this call to {tool_id} again, but since they were \
                         asked, the one before was answered or stopped being held. Nothing was sent. Check with a read \
                         whether it took effect, and make the call again only if it didn't."
                    ));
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
            if repeat.is_some() {
                fields["repeat"] = json!(true);
            }
            logged = self.log_line(caller, "send", fields);
        }
        let sending = Sending { held: &self.writes, number, repeat: repeat.is_some() };
        match permit(&self.gate(), cleared.page(), read_only, number.is_some(), logged) {
            Some(p) => Ok((p, sending)),
            None => {
                self.sent(sending, &Ok((Value::Null, Reach::NotSent)));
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

    /// The call is over, or never went out. A repeat that didn't succeed says
    /// nothing of the write before it, which may still have happened, so that
    /// stays held in the repeat's place.
    pub(super) fn sent(&self, call: Sending<'_>, result: &Result<(Value, Reach)>) {
        let known = match result {
            Err(_) | Ok((_, Reach::NoAnswer)) => false,
            Ok((_, Reach::NotSent)) => !call.repeat,
            Ok((r, Reach::Answered)) => !call.repeat || r.get("isError").and_then(Value::as_bool) != Some(true),
        };
        if let (Some(n), true) = (call.number, known) {
            lock(&self.writes).writes.settle(n);
        }
    }
}
