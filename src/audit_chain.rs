//! Tamper evidence for the audit stream.
//!
//! The audit log says who called what. On its own it is a text file: anyone who
//! can write to it can rewrite a line, or delete one, and nothing shows.
//!
//! A plain hash chain does NOT fix that. An attacker who can rewrite the file
//! can recompute every hash after the line they changed, and the chain still
//! verifies — it detects corruption, not tampering. Evidence requires something
//! the attacker does not have, so each line carries an **HMAC** under a key the
//! writer holds: `log_hmac_key`.
//!
//! Each line gets `seq` and `mac`, where the MAC covers the previous line's MAC
//! as well as this line's content. That chaining is what makes the two attacks
//! visible:
//!
//! - **Altering** a line changes its MAC, and because the next line's MAC
//!   covers it, every later line fails too. The break points at the first
//!   altered line.
//! - **Deleting** a line leaves a gap in `seq` and breaks the chain at the
//!   following line, so removing the record of one call is not quiet either.
//!
//! What signs and accepts lines is in `audit_core`, and is proved (`proofs/`).
//! This file is what surrounds it: the key, JSON, and the file itself.
//!
//! What it does not defend against: an attacker who has the KEY (they can forge
//! freely), or one who truncates the tail and stops — the remaining prefix is
//! internally consistent. Truncation is detectable only against an external
//! record of where the log had reached, which is what shipping lines to a SIEM
//! gives you. The key belongs somewhere the proxy can read and an intruder on
//! the log host cannot: `${vault:…}` or a mounted secret, not the config file.

use crate::audit_core::{self as core, Log, Mac};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{ErrorKind, Write};

/// The signing key, as the proved core uses it.
struct LineKey(ring::hmac::Key);

impl LineKey {
    fn new(secret: &str) -> Self {
        LineKey(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes()))
    }
}

impl Mac for LineKey {
    fn tag(&self, text: &[u8]) -> [u8; 64] {
        let mut tag = [0; 64];
        tag.copy_from_slice(hex(ring::hmac::sign(&self.0, text).as_ref()).as_bytes());
        tag
    }
}

/// Lines waiting for a sink that refuses them are kept up to this many bytes.
/// Past it a line is counted instead, and an `audit_gap` line says how many.
const MAX_PENDING: usize = 1024 * 1024;

/// A signed log being written.
pub struct Chain {
    key: LineKey,
    log: Log,
    lost: u64,
}

impl Chain {
    pub fn new(secret: &str) -> Self {
        Chain { key: LineKey::new(secret), log: Log { tip: core::genesis(), pending: Vec::new() }, lost: 0 }
    }

    /// Resume from a log this process is appending to.
    ///
    /// Without this a restart would start a second chain at seq 1 in the middle
    /// of the file, and verification would read that as tampering — the feature
    /// would cry wolf on every deploy.
    ///
    /// A last line that was cut short, because the process died or the disk
    /// filled while it was written, is removed: nothing can follow it otherwise.
    pub fn resume_from(&mut self, path: &str) -> Result<()> {
        let reading = || format!("reading the end of {path} to continue its chain");
        let mut last = match last_line(path) {
            Ok(Some(l)) => l,
            Ok(None) => return Ok(()),
            // No log yet. Any other failure is not "empty": starting again at 1
            // would write the false alarm this function exists to prevent.
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(reading),
        };
        // Only what is plainly the start of one of our lines: `log_file` may
        // point at something else by mistake, and that is not ours to cut.
        if !last.ended && last.text.starts_with(br#"{"ts_ms":"#) && serde_json::from_slice::<Value>(&last.text).is_err() {
            let before = last_line_before(path, last.start).with_context(reading)?;
            if let Some(b) = &before {
                tip_after(path, &b.text)?; // refuses, before anything is cut
            }
            std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|f| f.set_len(last.start))
                .with_context(|| format!("removing the unfinished last line of {path}"))?;
            crate::log_error!("{path}: its last line was cut short ({} bytes); removed it to continue the log", last.text.len());
            match before {
                Some(b) => last = b,
                None => return Ok(()),
            }
        }
        self.log.tip = tip_after(path, &last.text)?;
        // Whole, but for its line end: still owed to the file.
        self.log.pending = if last.ended { Vec::new() } else { b"\n".to_vec() };
        Ok(())
    }

    /// Sign `line`, and write it and whatever is still owed from before. `Ok`
    /// means the sink has all of it.
    ///
    /// On an error the line is kept, and goes out ahead of the next one: a line
    /// skipped would leave a gap that reads as tampering ever after.
    pub fn write(&mut self, line: Value, sink: &mut impl Write) -> std::io::Result<()> {
        let owed = self.flush(sink);
        if self.log.pending.len() > MAX_PENDING {
            self.lost += 1;
            return owed;
        }
        if self.lost > 0 {
            let gap = json!({"ts_ms": line.get("ts_ms"), "event": "audit_gap", "lines_lost": self.lost});
            self.add(gap)?;
            self.lost = 0;
        }
        self.add(line)?;
        self.flush(sink)?;
        match self.log.saved() {
            true => Ok(()),
            false => Err(ErrorKind::WriteZero.into()),
        }
    }

    fn add(&mut self, mut line: Value) -> std::io::Result<()> {
        if let Some(obj) = line.as_object_mut() {
            obj.insert("seq".into(), Value::from(self.log.tip.seq));
        }
        // JSON text has no line break in it, and an object's ends in a brace.
        match self.log.add(&self.key, line.to_string().as_bytes()) {
            true => Ok(()),
            false => Err(std::io::Error::new(ErrorKind::InvalidInput, "not a JSON object")),
        }
    }

    fn flush(&mut self, sink: &mut impl Write) -> std::io::Result<()> {
        let mut sent = 0;
        let mut result = Ok(());
        while sent < self.log.pending.len() {
            match sink.write(&self.log.pending[sent..]) {
                Ok(0) => result = Err(ErrorKind::WriteZero.into()),
                Ok(n) => {
                    sent += n;
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => result = Err(e),
            }
            break;
        }
        self.log.wrote(sent);
        result
    }
}

/// The tip after `line`, the last whole one of `path`.
fn tip_after(path: &str, line: &[u8]) -> Result<core::Tip> {
    let v: Value = serde_json::from_slice(line)
        .with_context(|| format!("the last line of {path} is not JSON; refusing to chain onto it"))?;
    let (Some(seq), Some(mac)) = (v.get("seq").and_then(Value::as_u64), v.get("mac").and_then(Value::as_str))
    else {
        bail!(
            "{path} already has audit lines without `seq`/`mac`. Chaining onto an unsigned \
             log would imply the earlier lines were protected too — rotate the file first."
        );
    };
    match core::resume(line, seq) {
        Some(tip) if tip.prev == mac.as_bytes() => Ok(tip),
        _ => bail!("the last line of {path} does not end with its `mac`; refusing to chain onto it"),
    }
}

/// The end of a log: its last line that isn't blank.
struct LastLine {
    text: Vec<u8>,
    /// Where it starts in the file.
    start: u64,
    /// Whether a line break follows it.
    ended: bool,
}

/// The last non-blank line of a file, read from its end: a log is resumed on
/// every start and may be gigabytes.
fn last_line(path: &str) -> std::io::Result<Option<LastLine>> {
    last_line_before(path, u64::MAX)
}

/// The same, as if the file stopped at `end`.
fn last_line_before(path: &str, end: u64) -> std::io::Result<Option<LastLine>> {
    use std::io::{Read, Seek, SeekFrom};
    const BLOCK: u64 = 64 * 1024;
    let mut f = std::fs::File::open(path)?;
    let mut start = f.seek(SeekFrom::End(0))?.min(end);
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let stop = tail.trim_ascii_end().len();
        let line = tail[..stop].iter().rposition(|&b| b == b'\n').map(|nl| nl + 1);
        if let Some(from) = line.or((start == 0).then_some(0)) {
            let text = tail[from..stop].to_vec();
            let ended = tail[stop..].contains(&b'\n');
            return Ok((!text.is_empty()).then_some(LastLine { text, start: start + from as u64, ended }));
        }
        let take = start.min(BLOCK);
        start -= take;
        f.seek(SeekFrom::Start(start))?;
        let mut block = vec![0; take as usize];
        f.read_exact(&mut block)?;
        block.append(&mut tail);
        tail = block;
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Domain separation for the argument digest: its key is derived from
/// `log_hmac_key` under this label, so an `args_mac` can never be passed off
/// as a line `mac` or the other way round.
const ARGS_LABEL: &[u8] = b"minmcp/args-mac/v1";

/// A fingerprint of one call's arguments: which call this was, without what
/// was in it.
///
/// Arguments are never logged — they carry customer data. But "a call to
/// `crm.delete_customer` at 14:02" does not say WHICH customer, and an incident
/// review needs that. `args_mac` answers it by comparison: compute the mac of
/// the arguments you suspect (`minmcp audit-args`) and look for it.
///
/// Keyed rather than a plain hash because arguments are low-entropy: a bare
/// SHA-256 of `{"customerId":"42"}` is reversed by trying every id. Without the
/// key, the digest says nothing about the arguments; with it, it confirms a
/// guess and no more. Over the canonical form (keys sorted), so a retry that
/// reorders JSON keys is recognisably the same call.
///
/// Immutable once derived, so it lives outside the chain's mutex: minting one
/// never waits on a line being stamped.
pub struct ArgsKey(ring::hmac::Key);

impl ArgsKey {
    pub fn new(secret: &str) -> Self {
        let root = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
        ArgsKey(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, ring::hmac::sign(&root, ARGS_LABEL).as_ref()))
    }

    /// The `args_mac` of one call's canonical arguments.
    pub fn mac(&self, canonical_args: &str) -> String {
        hex(ring::hmac::sign(&self.0, canonical_args.as_bytes()).as_ref())
    }
}

/// What a verification run found.
pub struct Verdict {
    pub lines: usize,
    /// 1-based line numbers that failed, with why.
    pub failures: Vec<(usize, String)>,
}

impl Verdict {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Re-derive every MAC in `path` and report the first line that does not match.
pub fn verify(path: &str, secret: &str) -> Result<Verdict> {
    use std::io::BufRead;
    let file = std::fs::File::open(path).with_context(|| format!("reading {path}"))?;
    let key = LineKey::new(secret);
    let mut tip = core::genesis();
    let mut failures = Vec::new();
    let mut lines = 0usize;

    // A line at a time: a log worth verifying can be larger than memory.
    for (i, raw) in std::io::BufReader::new(file).split(b'\n').enumerate() {
        let n = i + 1; // the file's own numbering, blank lines included
        let raw = raw.with_context(|| format!("reading {path}"))?;
        if raw.trim_ascii().is_empty() {
            continue;
        }
        lines += 1;
        let v: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => {
                failures.push((n, format!("not JSON: {e}")));
                break; // the chain cannot continue past a line we cannot read
            }
        };
        // Read as JSON only to say what is wrong. What passes is up to the core,
        // which goes by the text: a parser drops what a reader of the file still
        // sees, such as the first of two fields with the same name.
        let seq = v.get("seq").and_then(Value::as_u64);
        let (Some(seq), Some(_)) = (seq, v.get("mac").and_then(Value::as_str)) else {
            failures.push((n, "no `seq`/`mac` — the line is unsigned".into()));
            break;
        };
        if seq != tip.seq {
            // A gap means lines were removed; a repeat means they were spliced.
            failures.push((n, format!("sequence jumped: expected {}, found {seq}", tip.seq)));
            break;
        }
        // Only space around a line is let through, such as a copy's CRLF.
        let Some(next) = core::check(&key, &tip, raw.trim_ascii()) else {
            failures.push((n, "MAC does not match — this line was altered, or the one before it was".into()));
            break;
        };
        tip = next;
    }
    Ok(Verdict { lines, failures })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "audit-key";

    /// Two lines as 0.5.0 wrote them, with what JSON has several spellings for.
    const EARLIER: &str = concat!(
        "{\"ts_ms\":1,\"event\":\"call\",\"caller\":\"zoë \\\"z\\\" \\\\ /\\t\\u0001\u{7f}\u{2028}\",\"ratio\":0.1,\"big\":1e+300,\"n\":-0.0,\"none\":null,\"seq\":1,\"mac\":\"cb5578344b66f885d1dc43d6d921602ebd2b0e82506a65f90815da421b1d33aa\"}\n",
        "{\"ts_ms\":2,\"event\":\"call\",\"caller\":\"alice\",\"steps\":[{\"tool\":\"a/b\",\"ok\":true},[]],\"empty\":{},\"seq\":2,\"mac\":\"f9a1ea9b0b536b6399f4d711d8cf4ff6f06c6532c02fc9d5db696d53f59942c2\"}\n",
    );

    fn tmp(name: &str) -> String {
        let p = std::env::temp_dir().join(format!("minmcp-chain-{}-{name}.ndjson", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p.to_string_lossy().into_owned()
    }

    /// What `line` is once signed.
    fn stamp(chain: &mut Chain, line: &mut Value) {
        let mut out = Vec::new();
        chain.write(line.take(), &mut out).unwrap();
        *line = serde_json::from_slice(&out).unwrap();
    }

    /// A disk with `room` bytes left, that takes a few at a time.
    struct Disk {
        file: Vec<u8>,
        room: usize,
    }

    impl Write for Disk {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(7).min(self.room);
            if n == 0 {
                return Err(ErrorKind::StorageFull.into());
            }
            self.file.extend_from_slice(&buf[..n]);
            self.room -= n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn events(file: &[u8]) -> Vec<Value> {
        file.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect()
    }

    #[test]
    fn a_disk_that_fills_up_and_recovers_leaves_a_log_that_verifies() {
        let path = tmp("full-disk");
        for room in 0..400 {
            let (mut chain, mut disk) = (Chain::new(KEY), Disk { file: Vec::new(), room });
            for i in 0..3 {
                let _ = chain.write(json!({"ts_ms": i, "event": "call"}), &mut disk);
            }
            disk.room = usize::MAX;
            chain.write(json!({"ts_ms": 3, "event": "call"}), &mut disk).unwrap();
            assert_eq!(events(&disk.file).len(), 4, "room {room}: every line gets there in the end");
            std::fs::write(&path, &disk.file).unwrap();
            assert!(verify(&path, KEY).unwrap().ok(), "room {room}");
        }
    }

    #[test]
    fn a_log_cut_short_at_any_byte_can_be_continued() {
        let whole = std::fs::read(write_log("cut-whole", 3)).unwrap();
        let path = tmp("cut");
        for len in 0..=whole.len() {
            std::fs::write(&path, &whole[..len]).unwrap();
            let mut chain = Chain::new(KEY);
            // Too little left to know the line for one of ours.
            let after_break = whole[..len].iter().rev().take_while(|b| **b != b'\n').count();
            if (1..9).contains(&after_break) {
                assert!(chain.resume_from(&path).is_err());
                assert_eq!(std::fs::read(&path).unwrap(), &whole[..len], "refused, so left alone");
                continue;
            }
            chain.resume_from(&path).unwrap();
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            chain.write(json!({"ts_ms": 9, "event": "call"}), &mut f).unwrap();
            let v = verify(&path, KEY).unwrap();
            assert!(v.ok(), "cut at {len}: {:?}", v.failures);
        }
    }

    #[test]
    fn a_file_that_is_not_our_log_is_never_cut() {
        for text in ["my notes", "{\"ts_ms\":1}\n{\"ts_ms\":2,\"ev", "a\nb\n{\"ts_ms\":"] {
            let path = tmp("not-ours");
            std::fs::write(&path, text).unwrap();
            assert!(Chain::new(KEY).resume_from(&path).is_err(), "{text}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn lines_past_the_limit_are_counted_in_the_log() {
        let (mut chain, mut disk) = (Chain::new(KEY), Disk { file: Vec::new(), room: 0 });
        let big = "x".repeat(MAX_PENDING);
        for i in 0..4 {
            assert!(chain.write(json!({"ts_ms": i, "event": "call", "pad": big}), &mut disk).is_err());
        }
        disk.room = usize::MAX;
        chain.write(json!({"ts_ms": 4, "event": "call"}), &mut disk).unwrap();
        let ev = events(&disk.file);
        assert_eq!(ev.iter().map(|e| e["event"].as_str().unwrap()).collect::<Vec<_>>(), ["call", "audit_gap", "call"]);
        assert_eq!(ev[1]["lines_lost"], json!(3));
        let path = tmp("gap");
        std::fs::write(&path, &disk.file).unwrap();
        assert!(verify(&path, KEY).unwrap().ok());
    }

    /// Write `n` chained lines, returning the path.
    fn write_log(name: &str, n: usize) -> String {
        let path = tmp(name);
        let mut chain = Chain::new(KEY);
        let mut out = String::new();
        for i in 0..n {
            let mut line = json!({"ts_ms": 1000 + i, "event": "call", "caller": "alice", "tool_id": format!("t{i}")});
            stamp(&mut chain, &mut line);
            out.push_str(&format!("{line}\n"));
        }
        std::fs::write(&path, out).unwrap();
        path
    }

    #[test]
    fn args_mac_names_a_call_without_revealing_it() {
        let args_mac = |secret, args| ArgsKey::new(secret).mac(args);
        let a = args_mac(KEY, r#"{"customerId":"42"}"#);
        // stable, so a suspected call can be looked up by its arguments
        assert_eq!(a, args_mac(KEY, r#"{"customerId":"42"}"#));
        assert_ne!(a, args_mac(KEY, r#"{"customerId":"43"}"#));
        // keyed: without the key, a guess cannot be confirmed
        assert_ne!(a, args_mac("another-key", r#"{"customerId":"42"}"#));
        // and domain-separated from the line MAC under the same key
        let line_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, KEY.as_bytes());
        assert_ne!(a, hex(ring::hmac::sign(&line_key, br#"{"customerId":"42"}"#).as_ref()));
    }

    #[test]
    fn an_untouched_log_verifies() {
        let path = write_log("clean", 5);
        let v = verify(&path, KEY).unwrap();
        assert!(v.ok(), "a log nobody touched must verify: {:?}", v.failures);
        assert_eq!(v.lines, 5);
    }

    #[test]
    fn altering_a_line_is_caught_at_that_line() {
        // The attack: rewrite one record to hide what was called.
        let path = write_log("altered", 5);
        let text = std::fs::read_to_string(&path).unwrap();
        let tampered: Vec<String> = text
            .lines()
            .map(|l| l.replace(r#""tool_id":"t2""#, r#""tool_id":"something_innocent""#))
            .collect();
        std::fs::write(&path, tampered.join("\n")).unwrap();

        let v = verify(&path, KEY).unwrap();
        assert!(!v.ok(), "an altered line must not verify");
        assert_eq!(v.failures[0].0, 3, "the break should point at the altered line (1-based)");
    }

    #[test]
    fn text_a_json_parser_would_ignore_is_still_an_alteration() {
        // Each edit leaves the parsed line as it was, and changes what a person,
        // grep, or a parser that keeps the first of two equal keys gets from it.
        let path = write_log("ignored-by-parsers", 3);
        let text = std::fs::read_to_string(&path).unwrap();
        let line = text.lines().nth(1).unwrap();
        let mac = &line[line.find(r#","mac""#).unwrap()..line.len() - 1];
        let caller = r#""caller":"alice""#;
        for edited in [
            line.replace(caller, &format!(r#""caller":"bob",{caller}"#)),
            line.replace(caller, r#""caller":"\u0061lice""#),
            line.replace(caller, r#""caller": "alice""#),
            // `mac` moved to the front
            format!("{{{},{}}}", &mac[1..], &line[1..line.len() - 1 - mac.len()]),
            line.replace(mac, &mac.to_uppercase().replace("MAC", "mac")),
        ] {
            assert_ne!(edited, line);
            std::fs::write(&path, text.replace(line, &edited)).unwrap();
            let v = verify(&path, KEY).unwrap();
            assert_eq!(v.failures.first().map(|f| f.0), Some(2), "passed: {edited}");
        }
    }

    #[test]
    fn a_log_written_by_an_earlier_version_still_verifies() {
        let path = tmp("earlier-version");
        std::fs::write(&path, EARLIER).unwrap();
        let v = verify(&path, KEY).unwrap();
        assert!(v.ok(), "{:?}", v.failures);
        std::fs::write(&path, EARLIER.replace('\n', "\r\n")).unwrap();
        assert!(verify(&path, KEY).unwrap().ok(), "nor does a copy with CRLF line ends break it");
    }

    #[test]
    fn deleting_a_line_is_caught_by_the_sequence() {
        // The other attack, and the one a per-line signature alone would miss:
        // remove the record entirely rather than change it.
        let path = write_log("deleted", 5);
        let text = std::fs::read_to_string(&path).unwrap();
        let kept: Vec<&str> = text.lines().enumerate().filter(|(i, _)| *i != 2).map(|(_, l)| l).collect();
        std::fs::write(&path, kept.join("\n")).unwrap();

        let v = verify(&path, KEY).unwrap();
        assert!(!v.ok(), "a deleted line must be detectable");
        assert!(v.failures[0].1.contains("sequence"), "should name the gap: {:?}", v.failures);
    }

    #[test]
    fn reordering_lines_is_caught() {
        let path = write_log("reordered", 5);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 3);
        std::fs::write(&path, lines.join("\n")).unwrap();
        assert!(!verify(&path, KEY).unwrap().ok(), "reordered lines must not verify");
    }

    #[test]
    fn the_wrong_key_does_not_verify() {
        // The whole point: without the key you cannot produce a passing chain,
        // which is why a bare hash chain would not be evidence.
        let path = write_log("wrongkey", 3);
        let v = verify(&path, "not-the-key").unwrap();
        assert!(!v.ok(), "a different key must not verify");
        assert_eq!(v.failures[0].0, 1, "it fails from the very first line");
    }

    #[test]
    fn an_attacker_without_the_key_cannot_repair_the_chain() {
        // A plain hash chain is recomputable by whoever rewrote the file. This
        // asserts the difference: re-chaining with a guessed key is rejected.
        let path = write_log("repair", 4);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut forged = Chain::new("guessed-key");
        let mut out = String::new();
        for l in text.lines() {
            let mut v: Value = serde_json::from_str(l).unwrap();
            if let Some(o) = v.as_object_mut() {
                o.insert("tool_id".into(), json!("forged"));
                o.remove("seq");
                o.remove("mac");
            }
            stamp(&mut forged, &mut v);
            out.push_str(&format!("{v}\n"));
        }
        std::fs::write(&path, out).unwrap();
        assert!(!verify(&path, KEY).unwrap().ok(), "a re-chained forgery must still fail");
    }

    #[test]
    fn resuming_continues_one_chain_across_a_restart() {
        // Without this a restart begins a second chain at seq 1 mid-file, and
        // verification reads that as tampering — crying wolf on every deploy.
        let path = write_log("resume", 3);
        let mut chain = Chain::new(KEY);
        chain.resume_from(&path).unwrap();
        let mut line = json!({"ts_ms": 9999, "event": "call", "caller": "bob"});
        stamp(&mut chain, &mut line);
        assert_eq!(line["seq"], json!(4), "sequence continues rather than restarting");
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(&format!("{line}\n"));
        std::fs::write(&path, text).unwrap();
        assert!(verify(&path, KEY).unwrap().ok(), "the resumed chain must verify end to end");
    }

    #[test]
    fn refusing_to_chain_onto_an_unsigned_log() {
        // Appending signed lines to an unsigned file would imply the earlier
        // lines were protected too. They were not.
        let path = tmp("unsigned");
        std::fs::write(&path, "{\"event\":\"call\",\"caller\":\"alice\"}\n").unwrap();
        let mut chain = Chain::new(KEY);
        let err = chain.resume_from(&path).unwrap_err().to_string();
        assert!(err.contains("rotate"), "should tell the operator what to do: {err}");
    }

    #[test]
    fn an_empty_or_missing_log_starts_a_fresh_chain() {
        let mut chain = Chain::new(KEY);
        chain.resume_from("/nonexistent/minmcp/audit.ndjson").unwrap();
        let mut line = json!({"event": "call"});
        stamp(&mut chain, &mut line);
        assert_eq!(line["seq"], json!(1));
    }

    #[test]
    fn a_failure_is_reported_at_the_files_own_line_number() {
        let path = write_log("blank", 3);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("\n\n{}", text.replace("t1", "xx"))).unwrap();
        let v = verify(&path, KEY).unwrap();
        assert_eq!(v.failures[0].0, 4, "two blank lines, then the second record");
        assert_eq!(v.lines, 2, "blank lines are not records");
    }

    #[test]
    fn resuming_finds_the_last_line_however_long_it_is() {
        let path = write_log("long", 2);
        let mut chain = Chain::new(KEY);
        chain.resume_from(&path).unwrap();
        for (pad, tail) in [(200_000, "\n"), (10, "\n\n  \n")] {
            let mut line = json!({"event": "call", "pad": "x".repeat(pad)});
            stamp(&mut chain, &mut line);
            let mut text = std::fs::read_to_string(&path).unwrap();
            text.push_str(&format!("{line}{tail}"));
            std::fs::write(&path, text).unwrap();
            let mut resumed = Chain::new(KEY);
            resumed.resume_from(&path).unwrap();
            assert_eq!((resumed.log.tip.seq, &resumed.log.tip.prev), (chain.log.tip.seq, &chain.log.tip.prev));
        }
        assert!(verify(&path, KEY).unwrap().ok());
    }

    #[test]
    fn a_log_that_cannot_be_read_is_not_an_empty_one() {
        // A directory: there, and never readable as a log. One of our own, because
        // the system's ends in a separator, which Windows reports as not found.
        let dir = tmp("a-directory");
        std::fs::create_dir_all(&dir).unwrap();
        let resumed = Chain::new(KEY).resume_from(&dir);
        let _ = std::fs::remove_dir(&dir);
        assert!(resumed.is_err());
    }
}
