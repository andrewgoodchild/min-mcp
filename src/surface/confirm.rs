//! Asking the person at the client whether to send a held write once more
//! (`lost_write_confirm`).
//!
//! The question goes out with a state that names the held write, and comes
//! back with the answer. The state is signed, for the client could change it:
//! it is good for one caller, one write and ten minutes. That it is good for
//! one repeat only is up to [`crate::write_core`], since a signature can't be
//! used up.

use std::sync::OnceLock;

use super::sending::CallKey;
use super::*;

/// How long a question can be answered.
pub const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(600);

/// What a client can do for the call it makes, and what it brought along.
pub struct Ask {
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
    pub tool_id: String,
    /// How long ago the write in doubt was sent.
    pub sent_s_ago: u64,
    pub state: String,
}

impl Ask {
    pub fn new(able: bool, reply: Option<Reply>) -> Self {
        Ask { able, reply, question: OnceLock::new() }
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

    fn text(caller: &Caller, key: &CallKey, number: u64, expires: u64) -> Vec<u8> {
        // the caller last: all before it is of fixed length
        [&number.to_le_bytes()[..], &expires.to_le_bytes(), key, caller.rate_key().as_bytes()].concat()
    }

    /// The state for a question about write `number`, asked at `now`.
    pub(super) fn state(&self, caller: &Caller, key: &CallKey, number: u64, now: u64) -> String {
        let expires = now.saturating_add(ANSWER_WITHIN.as_millis() as u64);
        let tag = ring::hmac::sign(&self.0, &Self::text(caller, key, number, expires));
        format!("{number}.{expires}.{}", crate::audit_chain::hex(tag.as_ref()))
    }

    /// The write that `state` is about, if it was made here for this caller and
    /// this call, and there is still time.
    pub(super) fn number(&self, caller: &Caller, key: &CallKey, state: &str, now: u64) -> Option<u64> {
        let mut parts = state.splitn(3, '.');
        let number = parts.next()?.parse().ok()?;
        let expires = parts.next()?.parse().ok()?;
        let tag = unhex(parts.next()?)?;
        ring::hmac::verify(&self.0, &Self::text(caller, key, number, expires), &tag).ok()?;
        (now < expires).then_some(number)
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect();
    let digits = digits.filter(|d| d.len() % 2 == 0)?;
    Some(digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_is_good_for_one_caller_one_call_and_ten_minutes() {
        let k = StateKey::new().unwrap();
        let who = |s: &str| Caller::new(vec![], Some(s.into()));
        let (ann, key) = (who("ann"), [7; 32]);
        let state = k.state(&ann, &key, 5, 1000);
        assert_eq!(k.number(&ann, &key, &state, 1000), Some(5));
        assert_eq!(k.number(&ann, &key, &state, 600_999), Some(5));
        assert_eq!(k.number(&ann, &key, &state, 601_000), None, "too late");
        assert_eq!(k.number(&who("bob"), &key, &state, 1000), None, "another caller");
        assert_eq!(k.number(&ann, &[8; 32], &state, 1000), None, "another call");
        assert_eq!(StateKey::new().unwrap().number(&ann, &key, &state, 1000), None, "another process");
        for (from, to) in [("5.", "6."), (".601000.", ".901000."), (".601000.", "."), (".", "")] {
            assert_eq!(k.number(&ann, &key, &state.replacen(from, to, 1), 1000), None, "{from} to {to}");
        }
        for bad in ["", ".", "..", "5.601000.", "5.601000.é", &state[..state.len() - 1], &state[..state.len() - 2]] {
            assert_eq!(k.number(&ann, &key, bad, 1000), None, "{bad:?}");
        }
    }
}
