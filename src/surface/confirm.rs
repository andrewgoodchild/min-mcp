//! Asking the person at the client before a call is sent: whether to send a
//! held write once more (`lost_write_confirm`), or to make the call at all (an
//! overlay's `confirm`).
//!
//! The question goes out with a state that says what it is about, and comes
//! back with the answer. The state is signed, for the client could change it:
//! it is good for one caller, one call and ten minutes. A signature can't be
//! used up, so that it is good for one call only is kept here for `confirm`,
//! and by [`crate::write_core`] for a held write.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use super::sending::{call_key, CallKey};
use super::*;
use crate::backend::Reach;
use crate::config::Confirm;

/// How long a question can be answered.
pub const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(600);

/// For how long the same call is refused, without asking, after a no. An agent
/// that keeps trying must not wear a person down.
const NO_LASTS_MS: u64 = 60_000;

/// How many answers are remembered, each for as long as it matters. Past it no
/// more are taken.
const ANSWERS_MAX: usize = 10_000;

/// For how long a question says that the same write was sent before.
const SENT_MATTERS_MS: u64 = 24 * 3_600_000;

/// How much a question shows of one argument, and of how many.
const SHOWN_VALUE_MAX: usize = 200;
const SHOWN_NAME_MAX: usize = 80;
const SHOWN_MAX: usize = 30;

/// What a client can do for the call it makes, and what it brought along.
pub struct Ask {
    /// Whoever makes the call has said yes already (`minmcp call --yes`).
    said_yes: bool,
    /// It can put a question to a person.
    pub(super) able: bool,
    /// It was asked before, and this is the call again.
    pub(super) reply: Option<Reply>,
    question: OnceLock<Question>,
}

pub struct Reply {
    pub state: String,
    pub said: Said,
}

/// What a question is about, and the first byte of what is signed for it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum About {
    HeldWrite = 1,
    Call = 2,
}

/// Starts the state of a question about a call.
const CALL_STATE: &str = "call.";

impl Reply {
    pub(super) fn about(&self) -> About {
        if self.state.starts_with(CALL_STATE) { About::Call } else { About::HeldWrite }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    Yes,
    No,
    /// The question was closed without an answer.
    Closed,
    /// No answer to this question among those that came.
    Nothing,
}

/// The call stopped: somebody has to say first if it is to be sent.
pub struct Question {
    pub what: What,
    pub state: String,
}

pub enum What {
    /// Send this write again? It was sent `sent_s_ago`, and may have happened.
    Again { tool_id: String, sent_s_ago: u64 },
    /// Make this call? The whole question.
    Call(String),
}

impl Ask {
    pub fn new(able: bool, reply: Option<Reply>) -> Self {
        Ask { said_yes: false, able, reply, question: OnceLock::new() }
    }

    /// Nobody to ask: who makes the call has said yes to it.
    pub fn yes() -> Self {
        Ask { said_yes: true, ..Ask::new(false, None) }
    }

    pub fn into_question(self) -> Option<Question> {
        self.question.into_inner()
    }

    pub(super) fn ask(&self, q: Question) {
        let _ = self.question.set(q); // a call asks once
    }
}

/// Signs the states. A new key for each process, as the held writes are its
/// own too: a state from another one is refused.
pub(super) struct StateKey(ring::hmac::Key);

impl StateKey {
    pub(super) fn new() -> Result<Self> {
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .map(StateKey)
            .map_err(|_| anyhow::anyhow!("the system has no random numbers to make a key from"))
    }

    fn text(about: About, caller: &Caller, key: &CallKey, number: u64, expires: u64) -> Vec<u8> {
        // the caller last: all before it is of fixed length
        [&[about as u8][..], &number.to_le_bytes(), &expires.to_le_bytes(), key, caller.rate_key().as_bytes()].concat()
    }

    /// The state for question or held write `number`, asked at `now`.
    pub(super) fn state(&self, about: About, caller: &Caller, key: &CallKey, number: u64, now: u64) -> String {
        let expires = now.saturating_add(ANSWER_WITHIN.as_millis() as u64);
        let tag = ring::hmac::sign(&self.0, &Self::text(about, caller, key, number, expires));
        let kind = if about == About::Call { CALL_STATE } else { "" };
        format!("{kind}{number}.{expires}.{}", crate::audit_chain::hex(tag.as_ref()))
    }

    /// The number in the state of `reply`, if it was made here for this caller
    /// and this call, and there is still time.
    pub(super) fn number(&self, caller: &Caller, key: &CallKey, reply: &Reply, now: u64) -> Option<u64> {
        let about = reply.about();
        let state = reply.state.strip_prefix(CALL_STATE).unwrap_or(&reply.state);
        let mut parts = state.splitn(3, '.');
        let number = parts.next()?.parse().ok()?;
        let expires = parts.next()?.parse().ok()?;
        let tag = unhex(parts.next()?)?;
        ring::hmac::verify(&self.0, &Self::text(about, caller, key, number, expires), &tag).ok()?;
        (now < expires).then_some(number)
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect();
    let digits = digits.filter(|d| d.len() % 2 == 0)?;
    Some(digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

/// What came of the questions about calls.
pub(super) struct Answers {
    /// Numbers the questions.
    next: AtomicU64,
    kept: Mutex<Kept>,
}

/// Each with the time from which it no longer matters.
#[derive(Default)]
struct Kept {
    /// The questions whose yes was used.
    used: HashMap<u64, u64>,
    /// The calls somebody said no to.
    no: HashMap<(String, CallKey), u64>,
    /// The writes that were sent, whoever sent them.
    sent: HashMap<CallKey, Sent>,
}

/// What is known of a write that was sent, perhaps more than once.
#[derive(Default)]
struct Sent {
    running: usize,
    last: u64,
    /// The one that says most, and when it was sent.
    came: Option<(Came, u64)>,
}

/// What came of a write. A later one says more: an error says nothing of the
/// write before it, which may have gone through.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Came {
    Error,
    NoAnswer,
    Done,
}

/// A write on its way. Dropped without [`Underway::over`], as when the client
/// cancels it, nobody knows what came of it.
pub(super) struct Underway<'a> {
    answers: &'a Answers,
    key: CallKey,
    at: u64,
    /// `None`: it never left.
    came: Option<Came>,
}

impl Underway<'_> {
    pub(super) fn over(mut self, result: &Result<(Value, Reach)>) {
        self.came = match result {
            Ok((_, Reach::NotSent)) => None,
            Err(_) | Ok((_, Reach::NoAnswer)) => Some(Came::NoAnswer),
            Ok((r, Reach::Answered)) if r.get("isError").and_then(Value::as_bool) == Some(true) => Some(Came::Error),
            Ok((_, Reach::Answered)) => Some(Came::Done),
        };
    }
}

impl Drop for Underway<'_> {
    fn drop(&mut self) {
        let sent = &mut lock(&self.answers.kept).sent;
        let Some(s) = sent.get_mut(&self.key) else { return };
        s.running -= 1;
        if let Some(came) = self.came {
            s.came = s.came.max(Some((came, self.at)));
        } else if s.running == 0 && s.came.is_none() {
            sent.remove(&self.key);
        }
    }
}

impl Answers {
    pub(super) fn new() -> Self {
        Answers { next: AtomicU64::new(0), kept: Mutex::default() }
    }

    /// Use the yes to question `n`. False if it was used before.
    fn use_up(&self, n: u64, now: u64) -> bool {
        let used = &mut lock(&self.kept).used;
        used.retain(|_, until| now < *until);
        // a question asked by now can't be answered any later than this
        used.len() < ANSWERS_MAX && used.insert(n, now.saturating_add(ANSWER_WITHIN.as_millis() as u64)).is_none()
    }

    fn refuse(&self, caller: &Caller, key: CallKey, now: u64) {
        let no = &mut lock(&self.kept).no;
        no.retain(|_, until| now < *until);
        if no.len() < ANSWERS_MAX {
            no.insert((caller.rate_key().to_string(), key), now.saturating_add(NO_LASTS_MS));
        }
    }

    fn refused(&self, caller: &Caller, key: CallKey, now: u64) -> bool {
        lock(&self.kept).no.get(&(caller.rate_key().to_string(), key)).is_some_and(|until| now < *until)
    }

    /// This write goes out at `now`.
    pub(super) fn sending(&self, key: CallKey, now: u64) -> Underway<'_> {
        let sent = &mut lock(&self.kept).sent;
        sent.retain(|_, s| s.running > 0 || now.saturating_sub(s.last) < SENT_MATTERS_MS);
        if sent.len() >= ANSWERS_MAX {
            // only a remark in a question depends on it, so the oldest may go
            let oldest = sent.iter().filter(|(_, s)| s.running == 0).min_by_key(|(_, s)| s.last).map(|(k, _)| *k);
            oldest.and_then(|k| sent.remove(&k));
        }
        let s = sent.entry(key).or_default();
        s.running += 1;
        s.last = now;
        Underway { answers: self, key, at: now, came: Some(Came::NoAnswer) }
    }

    /// What the person who is asked about this write should know of it: that it
    /// was sent before.
    fn sent_before(&self, key: &CallKey, now: u64) -> Option<String> {
        let kept = lock(&self.kept);
        let s = kept.sent.get(key).filter(|s| s.running > 0 || now.saturating_sub(s.last) < SENT_MATTERS_MS)?;
        let (at, what) = match s.came {
            Some((Came::Done, at)) => (at, "and went through. Yes does it again."),
            _ if s.running > 0 => (s.last, "and is still running. Yes may do it twice."),
            Some((Came::NoAnswer, at)) => (at, "and no clear answer came back, so it may have gone through. If it did, yes does it twice."),
            Some((Came::Error, at)) => (at, "and came back with an error."),
            None => return None,
        };
        Some(format!("This same call was already sent {} ago {what}", how_long(now.saturating_sub(at) / 1000)))
    }
}

impl Surface {
    /// Is there any tool the person at the client is asked about?
    pub fn confirms_calls(&self) -> bool {
        self.config.overlays.iter().any(|o| o.confirm.is_some())
    }

    /// Does this call have the yes that its overlay's `confirm` asks for? `Err`
    /// is the result to return instead of sending it, with the question left
    /// in `ask` if there is one. A yes is used up here, so this comes last
    /// before the call goes out. `args` are what goes out; `shown` is the same
    /// without the `hidden` fields, whose values the person isn't told.
    #[allow(clippy::too_many_arguments)] // internal call-path plumbing, one caller
    pub(super) fn confirmed(
        &self,
        caller: &Caller,
        t: &ToolDef,
        confirm: &Confirm,
        args: &Value,
        shown: &Value,
        hidden: &[&str],
        args_mac: Option<&str>,
        ask: Option<&Ask>,
    ) -> Result<(), Value> {
        let tool_id = t.id();
        let log = |answer: &str| {
            let mut fields = json!({"tool_id": tool_id, "answer": answer});
            if let Some(mac) = args_mac {
                fields["args_mac"] = json!(mac);
            }
            self.log_event(caller, "confirm", fields);
        };
        let refuse = |text: String| Err(text_result(text, true));
        if ask.is_some_and(|a| a.said_yes) {
            log("yes");
            return Ok(());
        }
        let key = call_key(tool_id, args);
        let now = self.uptime_ms();
        if let Some(reply) = ask.and_then(|a| a.reply.as_ref()) {
            let number = self.state_key.number(caller, &key, reply, now);
            match (reply.about(), number, reply.said) {
                // A yes or no to sending this very write again, which shows the
                // arguments too, will do: `before_send` goes by it, and sends
                // the write on a yes only and once.
                (About::HeldWrite, Some(_), Said::Yes | Said::No | Said::Closed)
                    if self.config.lost_write_hold_s > 0 && t.read_only != Some(true) =>
                {
                    return Ok(());
                }
                (About::HeldWrite, ..) | (About::Call, Some(_), Said::Nothing) => {}
                (About::Call, Some(n), Said::Yes) if self.answers.use_up(n, now) => {
                    log("yes");
                    return Ok(());
                }
                (About::Call, Some(_), Said::No | Said::Closed) => {
                    log(if reply.said == Said::No { "no" } else { "closed" });
                    self.answers.refuse(caller, key, now);
                    return refuse(declined(tool_id));
                }
                (About::Call, _, _) => {
                    log("invalid");
                    return refuse(format!(
                        "CONFIRMATION_INVALID: the answer that came with this call to {tool_id} is too old, was used \
                         before, or isn't about this call. Nothing was sent. Make the call again without it."
                    ));
                }
            }
        }
        if self.answers.refused(caller, key, now) {
            log("no_before");
            return refuse(declined(tool_id));
        }
        let Some(ask) = ask.filter(|a| a.able) else {
            log("cannot_ask");
            return refuse(format!(
                "CONFIRMATION_NEEDED: {tool_id} is only called once the user has said yes, and this client can't ask \
                 them. Nothing was sent. Don't try again; tell the user they have to do this another way."
            ));
        };
        log("asked");
        ask.ask(Question {
            what: What::Call(question(confirm, tool_id, self.answers.sent_before(&key, now).as_deref(), shown, hidden)),
            state: self.state_key.state(About::Call, caller, &key, self.answers.next.fetch_add(1, Ordering::Relaxed), now),
        });
        refuse(format!(
            "CONFIRMATION_NEEDED: {tool_id} is only called once the user has said yes. They were asked, and no answer \
             came. Nothing was sent. Ask the user what they want before you try again."
        ))
    }
}

fn declined(tool_id: &str) -> String {
    format!(
        "DECLINED: the user was asked about this call to {tool_id} and didn't agree to it. Nothing was sent. Don't try \
         again, with these arguments or others; ask the user what they want."
    )
}

pub(crate) fn how_long(s: u64) -> String {
    match s {
        0..=119 => format!("{s} seconds"),
        120..=7199 => format!("{} minutes", s / 60),
        _ => format!("{} hours", s / 3600),
    }
}

/// `text` as it can be shown to a person: nothing in it that would hide or
/// reorder text, and no more than `max` characters.
pub(crate) fn visible(text: &str, max: usize) -> String {
    let clean = |c: char| if crate::lint::is_hidden(c) || c.is_control() { '\u{fffd}' } else { c };
    let mut shown: String = text.chars().take(max).map(clean).collect();
    let all = text.chars().count();
    if all > max {
        shown.push_str(&format!("… (cut short: {all} characters in all)"));
    }
    shown
}

/// The question about a call: the operator's words, whether it was sent
/// `before`, then the arguments. The
/// agent chose those, names included, so they are JSON on a line each and
/// can't pass for anything else. What isn't shown is at least named.
fn question(confirm: &Confirm, tool_id: &str, before: Option<&str>, args: &Value, hidden: &[&str]) -> String {
    let mut all = Vec::new();
    leaves(args, &mut Vec::new(), &mut all);
    let line = |path: &[&str], v: &Value| format!("{}: {}", name(path), visible(&v.to_string(), SHOWN_VALUE_MAX));
    let wanted: Vec<Vec<&str>> = confirm.show.iter().map(|w| w.split('.').collect()).collect();
    let (show, mut rest): (Vec<_>, Vec<_>) =
        all.into_iter().partition(|(path, _)| wanted.is_empty() || wanted.iter().any(|w| path.starts_with(w)));
    let mut lines: Vec<String> = show.iter().take(SHOWN_MAX).map(|(path, v)| line(path, v)).collect();
    // what the operator wants shown and the call doesn't have
    lines.extend(wanted.iter().filter(|w| !show.iter().any(|(path, _)| path.starts_with(w))).map(|w| format!("{}: (not set)", name(w))));
    rest.extend(show.into_iter().skip(SHOWN_MAX));
    let mut named: Vec<String> = rest.iter().map(|(path, _)| name(path)).collect();
    named.extend(hidden.iter().map(|h| h.to_string()));
    if named.len() > SHOWN_MAX {
        let more = named.split_off(SHOWN_MAX).len();
        named.push(format!("and {more} more"));
    }
    let mut text = format!("{} ({tool_id})", confirm.message.trim());
    if let Some(before) = before {
        text.push_str(&format!("\n\n{before}"));
    }
    if !lines.is_empty() {
        text.push_str(&format!("\n\n{}", lines.join("\n")));
    }
    if !named.is_empty() {
        text.push_str(&format!("\n\nAlso sent: {}", named.join(", ")));
    }
    text
}

/// Every value in `v` that isn't an object with something in it, by its path.
fn leaves<'a>(v: &'a Value, path: &mut Vec<&'a str>, out: &mut Vec<(Vec<&'a str>, &'a Value)>) {
    match v.as_object() {
        Some(o) if !o.is_empty() => {
            for (k, v) in o {
                path.push(k);
                leaves(v, path, out);
                path.pop();
            }
        }
        Some(_) if path.is_empty() => {} // no arguments
        _ => out.push((path.clone(), v)),
    }
}

/// A path as text. A name that isn't a plain word is quoted, so that one with a
/// dot or a colon in it can't pass for another argument.
fn name(path: &[&str]) -> String {
    let plain = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_-$".contains(c));
    let part = |s: &&str| if plain(s) { s.to_string() } else { json!(s).to_string() };
    visible(&path.iter().map(part).collect::<Vec<_>>().join("."), SHOWN_NAME_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_is_good_for_one_caller_one_call_and_ten_minutes() {
        let k = StateKey::new().unwrap();
        let who = |s: &str| Caller::new(vec![], Some(s.into()));
        let number = |k: &StateKey, who: &Caller, key: &CallKey, state: &str, now: u64| {
            k.number(who, key, &Reply { state: state.into(), said: Said::Yes }, now)
        };
        let (ann, key) = (who("ann"), [7; 32]);
        for about in [About::HeldWrite, About::Call] {
            let state = k.state(about, &ann, &key, 5, 1000);
            assert_eq!(number(&k, &ann, &key, &state, 1000), Some(5));
            assert_eq!(number(&k, &ann, &key, &state, 600_999), Some(5));
            assert_eq!(number(&k, &ann, &key, &state, 601_000), None, "too late");
            assert_eq!(number(&k, &who("bob"), &key, &state, 1000), None, "another caller");
            assert_eq!(number(&k, &ann, &[8; 32], &state, 1000), None, "another call");
            assert_eq!(number(&StateKey::new().unwrap(), &ann, &key, &state, 1000), None, "another process");
            for (from, to) in [("5.", "6."), (".601000.", ".901000."), (".601000.", "."), (".", "")] {
                assert_eq!(number(&k, &ann, &key, &state.replacen(from, to, 1), 1000), None, "{from} to {to}");
            }
            for bad in ["", ".", "..", "call.", "5.601000.", "5.601000.é", &state[..state.len() - 1], &state[..state.len() - 2]] {
                assert_eq!(number(&k, &ann, &key, bad, 1000), None, "{bad:?}");
            }
        }
        // a yes to one kind of question is none to the other
        let held = k.state(About::HeldWrite, &ann, &key, 5, 1000);
        let call = k.state(About::Call, &ann, &key, 5, 1000);
        assert_eq!(number(&k, &ann, &key, &format!("call.{held}"), 1000), None);
        assert_eq!(number(&k, &ann, &key, call.strip_prefix("call.").unwrap(), 1000), None);
    }

    #[test]
    fn what_came_of_a_write_is_remembered_by_what_says_most() {
        let a = Answers::new();
        let (key, other) = ([7; 32], [8; 32]);
        let before = |now: u64| a.sent_before(&key, now).unwrap_or_default();
        let done = |e: bool| Ok((json!({"isError": e}), Reach::Answered));
        a.sending(key, 0).over(&Ok((Value::Null, Reach::NotSent)));
        assert_eq!(before(0), "", "it never left");
        a.sending(key, 1000).over(&done(true));
        assert_eq!(before(4000), "This same call was already sent 3 seconds ago and came back with an error.");
        drop(a.sending(key, 5000)); // cancelled
        let lost = "This same call was already sent 5 seconds ago and no clear answer came back, so it may have gone through. \
                    If it did, yes does it twice.";
        assert_eq!(before(10_000), lost);
        // neither an error nor one that never left says anything of the lost one
        a.sending(key, 9000).over(&done(true));
        a.sending(key, 9000).over(&Ok((Value::Null, Reach::NotSent)));
        assert_eq!(before(10_000), lost);
        let (one, two) = (a.sending(key, 10_000), a.sending(key, 11_000));
        two.over(&done(true));
        assert!(before(12_000).contains("is still running"), "{}", before(12_000));
        one.over(&done(false));
        a.sending(key, 20_000).over(&Err(anyhow::anyhow!("lost")));
        assert_eq!(before(310_000), "This same call was already sent 5 minutes ago and went through. Yes does it again.");
        assert!(a.sent_before(&other, 0).is_none());
        // a day after the last one it is no longer said, nor kept
        assert!(before(SENT_MATTERS_MS + 19_999).contains("24 hours") && before(SENT_MATTERS_MS + 20_000).is_empty());
        a.sending(other, SENT_MATTERS_MS + 20_000).over(&done(false));
        assert_eq!(lock(&a.kept).sent.len(), 1);
    }

    #[test]
    fn the_oldest_write_is_forgotten_when_there_are_too_many() {
        let a = Answers::new();
        let key = |n: usize| {
            let mut k = [0; 32];
            k[..8].copy_from_slice(&n.to_le_bytes());
            k
        };
        let running = a.sending(key(0), 0);
        for n in 1..=ANSWERS_MAX {
            a.sending(key(n), n as u64).over(&Ok((json!({}), Reach::Answered)));
        }
        let known = |n: usize| a.sent_before(&key(n), ANSWERS_MAX as u64).is_some();
        assert!(known(0) && !known(1) && known(2) && known(ANSWERS_MAX), "the one still running stays");
        drop(running);
    }

    fn asked(show: &[&str], args: Value, hidden: &[&str]) -> String {
        let c = Confirm { message: "Refund it?".into(), show: show.iter().map(|s| s.to_string()).collect() };
        question(&c, "api.refund", None, &args, hidden)
    }

    #[test]
    fn a_question_shows_what_is_asked_for_and_names_the_rest() {
        let args = json!({"body": {"charge": "ch_1", "amount": 5, "meta": {"a": [1, {"b": 2}], "e": {}}}, "path_params": {}});
        assert_eq!(
            asked(&[], args.clone(), &["body.account"]),
            "Refund it? (api.refund)\n\nbody.charge: \"ch_1\"\nbody.amount: 5\nbody.meta.a: [1,{\"b\":2}]\nbody.meta.e: {}\n\
             path_params: {}\n\nAlso sent: body.account"
        );
        assert_eq!(
            asked(&["body.amount", "body.am", "body.meta"], args, &[]),
            "Refund it? (api.refund)\n\nbody.amount: 5\nbody.meta.a: [1,{\"b\":2}]\nbody.meta.e: {}\nbody.am: (not set)\n\n\
             Also sent: body.charge, path_params"
        );
        assert_eq!(asked(&[], json!({}), &[]), "Refund it? (api.refund)");
    }

    #[test]
    fn an_argument_cannot_pass_for_another_or_hide() {
        // A made-up name that reads like the shown one, lines made to look like
        // others, hidden characters, and one argument among very many.
        let q = asked(
            &["body.amount"],
            json!({"body.amount": 1, "body": {"amount": 5000, "amount: 1\nbody.amount": 2, "to\u{202e}": 3}}),
            &[],
        );
        assert_eq!(
            q,
            "Refund it? (api.refund)\n\nbody.amount: 5000\n\n\
             Also sent: \"body.amount\", body.\"amount: 1\\nbody.amount\", body.\"to\u{fffd}\""
        );
        let q = asked(&[], json!({"note": format!("a\u{200b}\nAlso sent: nothing{}", "x".repeat(500))}), &[]);
        assert!(q.contains("note: \"a\u{fffd}\\nAlso sent: nothing") && q.ends_with("… (cut short: 524 characters in all)"), "{q}");
        assert_eq!(q.lines().count(), 3, "{q}");
        let many: Map<String, Value> = (0..100).map(|i| (format!("k{i}"), json!(i))).collect();
        let q = asked(&["k99"], Value::Object(many.clone()), &[]);
        assert!(q.contains("\n\nk99: 99\n\nAlso sent: k0, ") && q.ends_with("k29, and 69 more"), "{q}");
        let q = asked(&[], Value::Object(many), &[]);
        assert!(q.contains("\nk29: 29\n\nAlso sent: k30, ") && q.ends_with("k59, and 40 more"), "{q}");
    }
}
