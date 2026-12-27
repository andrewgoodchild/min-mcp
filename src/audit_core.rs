//! The part of the audit log that is proved: `proofs/audit` compiles this very
//! file and translates it to Lean. Bytes in, bytes out. What reads the clock,
//! the key, the file or JSON is in `audit_chain`, and is tested instead.
//!
//! Kept to plain loops over bytes, which is what the translation handles.

/// The keyed digest that signs a line, as 64 characters of lower-case hex.
pub trait Mac {
    fn tag(&self, text: &[u8]) -> [u8; 64];
}

/// Where a chain has got to: the next line's number, and the last line's tag.
pub struct Tip {
    pub seq: u64,
    pub prev: Vec<u8>,
}

/// The log as written so far, and what is still owed to the file.
///
/// `pending` is what makes a failed write harmless: a signed line is kept until
/// every byte of it is in the file, and nothing goes in ahead of it.
pub struct Log {
    pub tip: Tip,
    pub pending: Vec<u8>,
}

/// Between a line's text and its tag.
const BEFORE_TAG: [u8; 8] = *b",\"mac\":\"";
const TAG: usize = 64;
/// `,"mac":"` + tag + `"}`
const TAIL: usize = 74;
const SEPARATOR: u8 = 0x1f;

fn push_all(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

fn push_decimal(out: &mut Vec<u8>, n: u64) {
    if n >= 10 {
        push_decimal(out, n / 10);
    }
    out.push(b'0' + (n % 10) as u8);
}

fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// What a tag covers: the previous tag, the line's number, and its text, which
/// is `head` and a closing brace.
fn signed_text(prev: &[u8], seq: u64, head: &[u8]) -> Vec<u8> {
    let mut text = Vec::new();
    push_all(&mut text, prev);
    text.push(SEPARATOR);
    push_decimal(&mut text, seq);
    text.push(SEPARATOR);
    push_all(&mut text, head);
    text.push(b'}');
    text
}

/// The whole line whose text is `head` and a closing brace, at `tip`.
fn signed_line<M: Mac>(mac: &M, tip: &Tip, head: &[u8]) -> (Vec<u8>, Tip) {
    let tag = mac.tag(&signed_text(&tip.prev, tip.seq, head));
    let mut line = Vec::new();
    push_all(&mut line, head);
    push_all(&mut line, &BEFORE_TAG);
    push_all(&mut line, &tag);
    line.push(b'"');
    line.push(b'}');
    let mut prev = Vec::new();
    push_all(&mut prev, &tag);
    (line, Tip { seq: tip.seq + 1, prev })
}

/// Before the first line. `genesis` stands in for its missing predecessor.
pub fn genesis() -> Tip {
    let mut prev = Vec::new();
    push_all(&mut prev, b"genesis");
    Tip { seq: 1, prev }
}

/// Does `line` come next after `tip`? If so, the tip after it.
pub fn check<M: Mac>(mac: &M, tip: &Tip, line: &[u8]) -> Option<Tip> {
    if line.len() < TAIL || tip.seq == u64::MAX {
        return None;
    }
    let (expected, next) = signed_line(mac, tip, &line[..line.len() - TAIL]);
    if same(&expected, line) {
        Some(next)
    } else {
        None
    }
}

/// The tip after `line`, the last of a log being continued, whose number is `seq`.
pub fn resume(line: &[u8], seq: u64) -> Option<Tip> {
    if line.len() < TAIL || seq == u64::MAX {
        return None;
    }
    let tag = line.len() - TAG - 2;
    let mut prev = Vec::new();
    push_all(&mut prev, &line[tag..tag + TAG]);
    Some(Tip { seq: seq + 1, prev })
}

impl Log {
    /// Sign the line whose text is `body` and queue it. False, and no change,
    /// if `body` is not one line that ends in a brace.
    pub fn add<M: Mac>(&mut self, mac: &M, body: &[u8]) -> bool {
        if body.is_empty() || body[body.len() - 1] != b'}' || self.tip.seq == u64::MAX {
            return false;
        }
        let mut i = 0;
        while i < body.len() {
            if body[i] == b'\n' {
                return false;
            }
            i += 1;
        }
        let (line, next) = signed_line(mac, &self.tip, &body[..body.len() - 1]);
        push_all(&mut self.pending, &line);
        self.pending.push(b'\n');
        self.tip = next;
        true
    }

    /// Is every line that was added in the file, whole?
    pub fn saved(&self) -> bool {
        self.pending.is_empty()
    }

    /// The file took the first `n` bytes of `pending`.
    pub fn wrote(&mut self, n: usize) {
        let mut rest = Vec::new();
        if n < self.pending.len() {
            push_all(&mut rest, &self.pending[n..]);
        }
        self.pending = rest;
    }
}
