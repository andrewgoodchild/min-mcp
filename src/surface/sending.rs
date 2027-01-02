//! The last checks before a call goes to an upstream, and what is kept of it.

use super::*;
use crate::backend::Reach;
use super::confirm::{About, What};
use super::writes::{Begun, SentWrites};
use crate::gate_core::{permit, Cleared, Permit};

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
/// the client cancels it or hangs up, a write stays held: nobody knows what came of it.
pub(super) struct Sending<'a> {
    writes: &'a Mutex<SentWrites>,
    /// A write that is kept track of, by its id.
    write: Option<String>,
    /// It was sent before, and somebody said to send it again.
    repeat: bool,
}

impl Sending<'_> {
    fn over(&mut self, result: Option<&Result<(Value, Reach)>>) {
        if let Some(id) = self.write.take() {
            lock(self.writes).over(&id, self.repeat, result);
        }
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        self.over(None);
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
        let holds = self.config.lost_write_hold_s > 0 && !read_only;
        let asks = self.config.overlay_for(tool_id).is_some_and(|o| o.confirm.is_some());
        let mut number = None;
        let mut write = None;
        let mut repeat = None;
        let refuse = |text: String| Err((text_result(text, true), Reach::NoAnswer));
        let key = call_key(tool_id, args);
        if holds {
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
                            lock(&self.writes).said_no(n);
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
        }
        if holds || (asks && !read_only) {
            let begun = lock(&self.writes).begin(tool_id, &key, asks, repeat);
            match begun {
                Ok(Begun::Send { id, number: n }) => (write, number) = (Some(id), n),
                Ok(Begun::Held { number: n, sent_s_ago, for_s: s, may_ask }) => {
                    let ask = ask.filter(|a| a.able && may_ask && self.config.lost_write_confirm);
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "held_for_s": s, "asked": ask.is_some()}));
                    if let Some(ask) = ask {
                        ask.ask(Question {
                            what: What::Again { tool_id: tool_id.to_string(), sent_s_ago },
                            state: self.state_key.state(About::HeldWrite, caller, &key, n, self.uptime_ms()),
                        });
                    }
                    return refuse(format!(
                        "WRITE_IN_DOUBT: this same call to {tool_id} was already sent, and what came of it is not \
                         known: it is still running, was cancelled, or its answer was lost. It may have taken effect, so it was \
                         not sent again. Check with a read whether it did. The same call is refused for \
                         another ~{s}s; one with other arguments is not."
                    ));
                }
                Ok(Begun::Gone) => {
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "gone": true}));
                    return refuse(format!(
                        "CONFIRMATION_OUTDATED: the user said to send this call to {tool_id} again, but since they were \
                         asked, the one before was answered or stopped being held. Nothing was sent. Check with a read \
                         whether it took effect, and make the call again only if it didn't."
                    ));
                }
                Ok(Begun::Full) => {
                    self.log_event(caller, "write_held", json!({"tool_id": tool_id, "full": true}));
                    return Err((text_result(
                        format!(
                            "WRITES_IN_DOUBT: too many earlier writes have an unknown outcome to keep track of another, \
                             so {tool_id} was not called. Reads still work. Report this."
                        ),
                        true,
                    ), Reach::NotSent));
                }
                // an earlier one may have gone through, for all anybody knows
                Err(e) => return Err((self.writes_unavailable(caller, tool_id, &e), Reach::NoAnswer)),
            }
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
        let sending = Sending { writes: &self.writes, write, repeat: repeat.is_some() };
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

    /// The call is over, or never went out.
    pub(super) fn sent(&self, mut call: Sending<'_>, result: &Result<(Value, Reach)>) {
        call.over(Some(result));
    }

    /// `sent_writes_file` can't be read or written.
    pub(super) fn writes_unavailable(&self, caller: &Caller, tool_id: &str, e: &anyhow::Error) -> Value {
        crate::log_error!("{tool_id} was not called: {e:#}");
        self.log_event(caller, "write_held", json!({"tool_id": tool_id, "file_error": true}));
        text_result(
            format!(
                "WRITES_FILE_UNAVAILABLE: the file that keeps track of the writes that were sent can't be used, so \
                 {tool_id} was not called: it might have been sent before. Nothing was sent now. Reads still work. Report this."
            ),
            true,
        )
    }
}
