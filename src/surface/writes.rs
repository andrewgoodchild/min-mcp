//! The writes that were sent: which may not be sent again yet, as
//! [`crate::write_core`] decides it, and what came of each, for the question an
//! overlay's `confirm` asks.
//!
//! With `sent_writes_file` they are in a file as well, so that a restart
//! doesn't forget them, and every min-mcp that uses the file knows of the
//! others' writes. Each then takes a lock, reads what is new, decides, and
//! writes the file before the call goes out. A write is in there from before
//! it is sent, so one that a crash cuts off is found in doubt.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ring::hmac;
use serde::{Deserialize, Serialize};

use super::confirm::how_long;
use super::sending::CallKey;
use super::*;
use crate::audit_chain::hex;
use crate::backend::Reach;
use crate::write_core::{Answer, Writes};

/// How many writes are remembered. Past it further ones whose outcome could be
/// in doubt are refused: forgetting one could let it be sent twice.
const WRITES_MAX: usize = 10_000;

/// For how long a question says that the same write was sent before.
const TOLD_MS: u64 = 24 * 3_600_000;

/// How long to wait for another min-mcp to be done with the file. It takes
/// milliseconds, unless that one was stopped in the middle.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// What came of a write. A later one says more: an error says nothing of the
/// write before it, which may have gone through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Came {
    NotSent,
    Error,
    NoAnswer,
    Done,
}

#[derive(Clone, Serialize, Deserialize)]
struct Sent {
    id: String,
    /// For whoever reads the file.
    tool: String,
    #[serde(rename = "fingerprint", with = "hex_key")]
    key: CallKey,
    at: u64,
    /// Nothing yet: it is running, or was when its min-mcp stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    came: Option<Came>,
    /// Its outcome isn't known, and no repeat is held in its place.
    in_doubt: bool,
    /// The tool has a `confirm`, so the next question tells of this write.
    told: bool,
    /// Its number in the core, if it is held there.
    #[serde(skip)]
    number: Option<u64>,
    #[serde(skip)]
    running: bool,
    /// What came of it isn't in the file yet.
    #[serde(skip)]
    unsaved: bool,
}

mod hex_key {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(k: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::audit_chain::hex(k))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        super::confirm::unhex(&String::deserialize(d)?).and_then(|k| k.try_into().ok()).ok_or_else(|| D::Error::custom("not a fingerprint"))
    }
}

/// May this write go out?
pub(super) enum Begun {
    /// Yes, and say what came of it by this id. `number` if it is held.
    Send { id: String, number: Option<u64> },
    /// No: the same one, write `number`, may have happened.
    Held { number: u64, sent_s_ago: u64, for_s: u64, may_ask: bool },
    Gone,
    Full,
}

pub(super) struct SentWrites {
    core: Writes,
    all: Vec<Sent>,
    /// Those nobody is to be asked about: still running, so the answer may be a
    /// second away, or already answered with no. An agent that keeps trying
    /// must not wear a person down.
    dont_ask: HashSet<u64>,
    hold_ms: u64,
    file: Option<WritesFile>,
    started: Instant,
    /// The time never goes back, whatever the system clock does.
    latest: u64,
}

impl SentWrites {
    pub(super) fn new(hold_s: u64) -> Self {
        SentWrites {
            core: Writes::new(),
            all: Vec::new(),
            dont_ask: HashSet::new(),
            hold_ms: hold_s.saturating_mul(1000),
            file: None,
            started: Instant::now(),
            latest: 0,
        }
    }

    /// The same, with those in the file at `path`, which is made if need be.
    pub(super) fn in_file(hold_s: u64, path: &str, secret: Option<&str>) -> Result<Self> {
        let mut w = Self::new(hold_s);
        w.file = Some(WritesFile::new(path, secret)?);
        let now = w.now();
        let lock = w.read(now)?;
        w.save(&lock, now)?;
        Ok(w)
    }

    /// Milliseconds: since the start, or with a file, which outlives this
    /// process, since 1970.
    fn now(&mut self) -> u64 {
        let now = match self.file {
            Some(_) => generators::epoch_millis(),
            None => self.started.elapsed().as_millis(),
        };
        self.latest = self.latest.max(u64::try_from(now).unwrap_or(u64::MAX));
        self.latest
    }

    fn fingerprint(&self, key: &CallKey) -> CallKey {
        self.file.as_ref().map_or(*key, |f| f.key.of(key))
    }

    /// Ask to send the write `key`. It counts as sent from here on. `Err`: the
    /// file can't be used, so nothing is known of earlier writes, or this one
    /// would be forgotten.
    pub(super) fn begin(&mut self, tool: &str, key: &CallKey, told: bool, repeat: Option<u64>) -> Result<Begun> {
        let now = self.now();
        let lock = self.read(now)?;
        let key = self.fingerprint(key);
        let number = if self.hold_ms == 0 {
            None
        } else {
            match self.core.begin(key, repeat, now, self.hold_ms, WRITES_MAX) {
                Answer::Send(n) => Some(n),
                Answer::Held(until, number) => {
                    return Ok(Begun::Held {
                        number,
                        sent_s_ago: now.saturating_sub(until.saturating_sub(self.hold_ms)) / 1000,
                        for_s: until.saturating_sub(now).div_ceil(1000),
                        may_ask: !self.dont_ask.contains(&number),
                    })
                }
                Answer::Gone => return Ok(Begun::Gone),
                Answer::Full => return Ok(Begun::Full),
            }
        };
        let id = generators::gen_uuid();
        if self.all.len() >= WRITES_MAX {
            // only a remark in a question depends on one that isn't held
            let held = |s: &Sent| s.number.is_some() && now.saturating_sub(s.at) < self.hold_ms;
            let oldest = self.all.iter().enumerate().filter(|(_, s)| !held(s) && !s.running).min_by_key(|(_, s)| s.at);
            oldest.map(|(i, _)| i).map(|i| self.all.swap_remove(i));
        }
        self.all.push(Sent {
            id: id.clone(),
            tool: tool.into(),
            key,
            at: now,
            came: None,
            in_doubt: true,
            told,
            number,
            running: true,
            unsaved: false,
        });
        // it is held in place of the one it repeats
        let repeated = self.all.iter_mut().find(|s| repeat.is_some() && s.number == repeat);
        let repeated = repeated.map(|s| {
            (s.number, s.in_doubt) = (None, false);
            s.id.clone()
        });
        if let Err(e) = self.save(&lock, now) {
            // never sent; the one it was to repeat is as much in doubt as before
            self.all.pop();
            number.iter().for_each(|n| self.core.settle(*n));
            if let Some(i) = repeated.and_then(|id| self.all.iter().position(|s| s.id == id)) {
                self.all[i].in_doubt = true;
                self.hold(i)?;
            }
            return Err(e);
        }
        self.dont_ask.extend(number);
        Ok(Begun::Send { id, number })
    }

    /// What came of write `id`. A repeat that didn't succeed says nothing of
    /// the write before it, which may still have happened, so that stays held
    /// in the repeat's place.
    pub(super) fn over(&mut self, id: &str, repeat: bool, result: Option<&Result<(Value, Reach)>>) {
        let (came, known) = match result {
            None | Some(Err(_)) | Some(Ok((_, Reach::NoAnswer))) => (Came::NoAnswer, false),
            Some(Ok((_, Reach::NotSent))) => (Came::NotSent, !repeat),
            Some(Ok((r, Reach::Answered))) if r.get("isError").and_then(Value::as_bool) == Some(true) => (Came::Error, !repeat),
            Some(Ok((_, Reach::Answered))) => (Came::Done, true),
        };
        let Some(s) = self.all.iter_mut().find(|s| s.id == id) else { return }; // the file was deleted
        (s.came, s.running, s.unsaved) = (Some(came), false, true);
        if let Some(n) = s.number {
            self.dont_ask.remove(&n);
        }
        if known {
            s.in_doubt = false;
            s.number.take().iter().for_each(|n| self.core.settle(*n));
        }
        let now = self.now();
        if let Err(e) = self.read(now).and_then(|lock| self.save(&lock, now)) {
            // It is in the file as in doubt, so the worst is that it stays held.
            crate::log_error!("what came of a write isn't in sent_writes_file yet: {e:#}. It goes in with the next one");
        }
    }

    /// Nobody is to be asked about write `number` again.
    pub(super) fn said_no(&mut self, number: u64) {
        self.dont_ask.insert(number);
    }

    /// What the person who is asked about the write `key` should know of it:
    /// that it was sent before.
    pub(super) fn sent_before(&mut self, key: &CallKey) -> Result<Option<String>> {
        let now = self.now();
        self.read(now)?;
        let key = self.fingerprint(key);
        let same = || self.all.iter().filter(|s| s.key == key && now.saturating_sub(s.at) < TOLD_MS);
        let running = same().filter(|s| s.running).map(|s| s.at).max();
        let came = same().filter(|s| !s.running).map(|s| (s.came.unwrap_or(Came::NoAnswer), s.at)).max();
        let (at, what) = match (came, running) {
            (Some((Came::Done, at)), _) => (at, "and went through. Yes does it again."),
            (_, Some(at)) => (at, "and is still running. Yes may do it twice."),
            (Some((Came::NoAnswer, at)), _) => {
                (at, "and no clear answer came back, so it may have gone through. If it did, yes does it twice.")
            }
            (Some((Came::Error, at)), _) => (at, "and came back with an error."),
            (Some((Came::NotSent, _)) | None, _) => return Ok(None),
        };
        Ok(Some(format!("This same call was already sent {} ago {what}", how_long(now.saturating_sub(at) / 1000))))
    }

    /// Hold write `i` in the core, from when it was sent. If one like it is held
    /// already, it takes that one's place: it was sent later.
    fn hold(&mut self, i: usize) -> Result<()> {
        let (key, at) = (self.all[i].key, self.all[i].at);
        let mut answer = self.core.begin(key, None, at, self.hold_ms, WRITES_MAX);
        if let Answer::Held(_, n) = answer {
            self.all.iter_mut().filter(|s| s.number == Some(n)).for_each(|s| s.number = None);
            answer = self.core.begin(key, Some(n), at, self.hold_ms, WRITES_MAX);
        }
        match answer {
            Answer::Send(n) => self.all[i].number = Some(n),
            _ => anyhow::bail!("there are too many writes in doubt to keep track of"),
        }
        Ok(())
    }

    /// Bring what is known up to date with the file, and keep the others from
    /// it until the lock is dropped.
    fn read(&mut self, now: u64) -> Result<Option<std::fs::File>> {
        let Some(file) = &mut self.file else { return Ok(None) };
        let lock = file.lock()?;
        let Some(theirs) = file.read(now, self.hold_ms)? else { return Ok(Some(lock)) };
        let mut theirs: HashMap<String, Sent> = theirs.into_iter().map(|s| (s.id.clone(), s)).collect();
        // First what is over, to make room for what is new. One that is gone
        // from the file was let go, by another min-mcp or whoever deleted it.
        for s in &mut self.all {
            let Some(there) = theirs.remove(&s.id) else {
                s.number.take().iter().for_each(|n| self.core.settle(*n));
                s.id.clear();
                continue;
            };
            if !s.unsaved {
                (s.came, s.in_doubt) = (there.came, there.in_doubt);
            }
            if !s.in_doubt {
                s.number.take().iter().for_each(|n| self.core.settle(*n));
            }
        }
        self.all.retain(|s| !s.id.is_empty());
        let mut new: Vec<Sent> = theirs.into_values().collect();
        new.sort_by_key(|s| s.at);
        for mut s in new {
            s.at = s.at.min(now); // another clock, or this one was put back
            self.all.push(s);
            let s = &self.all[self.all.len() - 1];
            if s.in_doubt && now - s.at < self.hold_ms {
                if let Err(e) = self.hold(self.all.len() - 1) {
                    // not to be taken for known the next time
                    self.all.pop();
                    self.file.iter_mut().for_each(|f| f.seen = None);
                    return Err(e);
                }
            }
        }
        Ok(Some(lock))
    }

    /// Forget what no longer matters, in the file as well.
    fn save(&mut self, lock: &Option<std::fs::File>, now: u64) -> Result<()> {
        let hold_ms = self.hold_ms;
        let keep = |s: &Sent| s.running || matters(s, now, hold_ms);
        if let (Some(file), Some(_)) = (&mut self.file, lock) {
            file.write(self.all.iter().filter(|s| keep(s)).collect())?;
        }
        self.all.retain(keep);
        self.all.iter_mut().for_each(|s| s.unsaved = false);
        Ok(())
    }
}

/// The hold is this min-mcp's own; another that uses the file may have a longer one.
fn matters(s: &Sent, now: u64, hold_ms: u64) -> bool {
    let age = now.saturating_sub(s.at);
    (s.in_doubt && age < hold_ms.max(TOLD_MS)) || (s.told && s.came != Some(Came::NotSent) && age < TOLD_MS)
}

/// Makes a fingerprint of a [`CallKey`]. A plain digest of a small payment could
/// be found by trying all amounts.
struct FileKey {
    key: hmac::Key,
    /// What the file says of it: the key itself, or if it comes from
    /// `log_hmac_key`, how to tell that it is the same.
    head: Head,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Head {
    Key(String),
    LogHmacKeyCheck(String),
}

impl FileKey {
    fn secret(secret: &str) -> Self {
        let root = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA256, hmac::sign(&root, b"min-mcp sent writes").as_ref());
        let head = Head::LogHmacKeyCheck(hex(hmac::sign(&key, b"check").as_ref()));
        FileKey { key, head }
    }

    fn new() -> Result<Self> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("the system has no random numbers to make a key from: {e}"))?;
        Ok(Self::given(&hex(&bytes)))
    }

    fn given(hex: &str) -> Self {
        FileKey { key: hmac::Key::new(hmac::HMAC_SHA256, hex.as_bytes()), head: Head::Key(hex.into()) }
    }

    fn of(&self, key: &CallKey) -> CallKey {
        let mut out = [0; 32];
        out.copy_from_slice(hmac::sign(&self.key, key).as_ref());
        out
    }
}

#[derive(Deserialize)]
struct Contents {
    version: u32,
    fingerprints: Head,
    writes: Vec<Sent>,
}

struct WritesFile {
    path: PathBuf,
    key: FileKey,
    /// What was in it the last time, which need not be read again.
    seen: Option<String>,
}

impl WritesFile {
    fn new(path: &str, secret: Option<&str>) -> Result<Self> {
        let key = secret.map_or_else(FileKey::new, |s| Ok(FileKey::secret(s)))?;
        Ok(WritesFile { path: path.into(), key, seen: None })
    }

    fn beside(&self, ending: &str) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(ending);
        p.into()
    }

    /// The lock is on a file of its own, as this one is replaced each time.
    fn lock(&self) -> Result<std::fs::File> {
        let path = self.beside(".lock");
        let file = open_private(&path, false).with_context(|| format!("opening {}", path.display()))?;
        let since = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) if since.elapsed() < LOCK_WAIT => {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!("{} is locked by another process", path.display()),
                Err(std::fs::TryLockError::Error(e)) => return Err(e).with_context(|| format!("locking {}", path.display())),
            }
        }
    }

    /// The writes in it, or `None` if they are the same as the last time.
    fn read(&mut self, now: u64, hold_ms: u64) -> Result<Option<Vec<Sent>>> {
        let name = self.path.display();
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.seen.take().is_some() {
                    crate::log_warn!("sent_writes_file {name} is gone, and with it what was known of earlier writes");
                }
                return Ok(Some(Vec::new()));
            }
            Err(e) => return Err(e).with_context(|| format!("reading {name}")),
        };
        if self.seen.as_ref() == Some(&text) {
            return Ok(None);
        }
        let c: Contents = serde_json::from_str(&text)
            .with_context(|| format!("{name} is not a file min-mcp wrote, or is damaged. Once no write can be in doubt any more, delete it"))?;
        anyhow::ensure!(c.version == 1, "{name} was written by another version of min-mcp");
        if c.fingerprints != self.key.head {
            match (&c.fingerprints, &self.key.head) {
                (Head::Key(k), Head::Key(_)) => self.key = FileKey::given(k),
                _ if c.writes.iter().any(|s| matters(s, now, hold_ms)) => anyhow::bail!(
                    "{name} has writes that can't be recognised any more, because log_hmac_key has changed since. \
                     Put the old one back, or once none of them can be in doubt any more, delete the file"
                ),
                _ => return Ok(Some(Vec::new())),
            }
        }
        self.seen = Some(text);
        Ok(Some(c.writes))
    }

    /// Replace it whole, so that a crash leaves the old one or the new one.
    fn write(&mut self, writes: Vec<&Sent>) -> Result<()> {
        let text = format!("{:#}\n", json!({"version": 1, "fingerprints": self.key.head, "writes": writes}));
        if self.seen.as_ref() == Some(&text) {
            return Ok(());
        }
        let new = self.beside(".new");
        open_private(&new, true)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .and_then(|()| std::fs::rename(&new, &self.path))
            .with_context(|| format!("writing {}", self.path.display()))?;
        self.seen = Some(text);
        Ok(())
    }
}

/// Open for writing, for nobody else to read.
fn open_private(path: &Path, truncate: bool) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(truncate);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: CallKey = [7; 32];

    /// A file of its own for a test, gone with its directory afterwards.
    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("minmcp_writes_{name}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Place(dir)
        }

        fn file(&self) -> String {
            self.0.join("sent.json").to_str().unwrap().into()
        }

        /// One more min-mcp that uses the file.
        fn open(&self) -> SentWrites {
            SentWrites::in_file(3600, &self.file(), None).unwrap()
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sent(w: &mut SentWrites, key: &CallKey, repeat: Option<u64>) -> String {
        match w.begin("api.pay", key, true, repeat).unwrap() {
            Begun::Send { id, .. } => id,
            _ => panic!("not sent"),
        }
    }

    /// The number under which it is held.
    fn held(w: &mut SentWrites, key: &CallKey) -> Option<u64> {
        match w.begin("api.pay", key, true, None).unwrap() {
            Begun::Held { number, .. } => Some(number),
            _ => None,
        }
    }

    fn answer(is_error: bool) -> Result<(Value, Reach)> {
        Ok((json!({"isError": is_error}), Reach::Answered))
    }

    fn not_sent() -> Result<(Value, Reach)> {
        Ok((Value::Null, Reach::NotSent))
    }

    #[test]
    fn a_question_tells_what_says_most_of_a_write() {
        let mut w = SentWrites::new(0); // nothing is held
        let hour = 3_600_000;
        w.latest = hour;
        let before = |w: &mut SentWrites| w.sent_before(&KEY).unwrap().unwrap_or_default();
        let id = sent(&mut w, &KEY, None);
        assert!(before(&mut w).ends_with("0 seconds ago and is still running. Yes may do it twice."), "{}", before(&mut w));
        w.over(&id, false, Some(&not_sent()));
        assert_eq!(before(&mut w), "", "it never left");
        let id = sent(&mut w, &KEY, None);
        w.over(&id, false, Some(&answer(true)));
        w.latest += 3000;
        assert_eq!(before(&mut w), "This same call was already sent 3 seconds ago and came back with an error.");
        let id = sent(&mut w, &KEY, None);
        w.over(&id, false, None); // cancelled
        w.latest += 300_000;
        let lost = "This same call was already sent 5 minutes ago and no clear answer came back, so it may have gone through. \
                    If it did, yes does it twice.";
        assert_eq!(before(&mut w), lost);
        // neither an error nor one that never left says anything of the lost one
        for r in [answer(true), not_sent()] {
            let id = sent(&mut w, &KEY, None);
            w.over(&id, false, Some(&r));
            assert_eq!(before(&mut w), lost);
        }
        let id = sent(&mut w, &KEY, None);
        w.over(&id, false, Some(&answer(false)));
        w.latest += 23 * hour;
        let id = sent(&mut w, &KEY, None);
        w.over(&id, false, None);
        assert_eq!(before(&mut w), "This same call was already sent 23 hours ago and went through. Yes does it again.");
        assert!(w.sent_before(&[8; 32]).unwrap().is_none());
        // a day later it is no longer said, and then not kept
        w.latest += hour;
        assert!(before(&mut w).contains("sent 60 minutes ago and no clear answer"), "{}", before(&mut w));
        w.latest += 23 * hour;
        assert_eq!(before(&mut w), "");
        let id = sent(&mut w, &[8; 32], None);
        w.over(&id, false, Some(&answer(false)));
        assert_eq!(w.all.len(), 1);
    }

    #[test]
    fn the_oldest_write_is_forgotten_when_there_are_too_many() {
        let mut w = SentWrites::new(0);
        let key = |n: usize| {
            let mut k = [0; 32];
            k[..8].copy_from_slice(&(n as u64).to_le_bytes());
            k
        };
        sent(&mut w, &key(0), None); // still running
        for n in 1..WRITES_MAX {
            let mut s = w.all[0].clone();
            (s.id, s.key, s.at, s.running, s.came) = (n.to_string(), key(n), s.at + n as u64, false, Some(Came::Done));
            w.all.push(s);
        }
        w.latest += WRITES_MAX as u64;
        sent(&mut w, &key(WRITES_MAX), None);
        let mut known = |n: usize| w.sent_before(&key(n)).unwrap().is_some();
        assert!(known(0) && !known(1) && known(2) && known(WRITES_MAX));
        assert_eq!(w.all.len(), WRITES_MAX);
    }

    #[test]
    fn a_write_that_a_crash_cut_off_is_held_after_a_restart() {
        let place = Place::new("crash");
        let mut w = place.open();
        let done = sent(&mut w, &[8; 32], None);
        w.over(&done, false, Some(&answer(false)));
        sent(&mut w, &KEY, None);
        drop(w); // as a crash does: nobody says what came of it
        let mut w = place.open();
        let number = held(&mut w, &KEY).expect("held");
        assert!(w.sent_before(&KEY).unwrap().unwrap().contains("no clear answer came back"));
        assert!(held(&mut w, &[8; 32]).is_none(), "that one was answered");
        // a yes sends it once more, and that is held in turn, through another restart
        let id = sent(&mut w, &KEY, Some(number));
        w.over(&id, true, Some(&answer(true)));
        let mut w = place.open();
        assert!(held(&mut w, &KEY).is_some(), "the error says nothing of the first");
        // the hold goes on from when it was sent, not from the restart
        w.latest += 3_599_000;
        assert!(held(&mut w, &KEY).is_some());
        w.latest += 2000;
        assert!(held(&mut w, &KEY).is_none());
    }

    #[test]
    fn those_that_share_the_file_know_of_each_others_writes() {
        let place = Place::new("shared");
        let (mut a, mut b) = (place.open(), place.open());
        let id = sent(&mut a, &KEY, None);
        let number = held(&mut b, &KEY).expect("held for the other too");
        a.over(&id, false, None);
        // somebody has b repeat it: a's own is settled by that, and b's holds
        let repeat = sent(&mut b, &KEY, Some(number));
        let in_a = held(&mut a, &KEY).expect("still held");
        b.over(&repeat, true, Some(&answer(false)));
        assert!(matches!(a.begin("api.pay", &KEY, true, Some(in_a)).unwrap(), Begun::Gone), "a yes that comes too late");
        assert!(a.sent_before(&KEY).unwrap().unwrap().contains("went through"));
        sent(&mut a, &KEY, None);
        // deleting the file lets go of everything
        std::fs::remove_file(place.file()).unwrap();
        assert!(held(&mut b, &KEY).is_none());
    }

    #[test]
    fn of_many_at_once_one_sends() {
        let place = Place::new("race");
        for round in 0..5 {
            let key = [round; 32];
            let all: Vec<_> = (0..8).map(|_| place.open()).collect();
            let go = std::sync::Barrier::new(all.len());
            let sent: usize = std::thread::scope(|s| {
                let (go, key) = (&go, &key);
                let all: Vec<_> = all
                    .into_iter()
                    .map(|mut w| {
                        s.spawn(move || {
                            go.wait();
                            matches!(w.begin("api.pay", key, false, None).unwrap(), Begun::Send { .. }) as usize
                        })
                    })
                    .collect();
                all.into_iter().map(|t| t.join().unwrap()).sum()
            });
            assert_eq!(sent, 1);
        }
    }

    #[test]
    fn the_file_has_fingerprints_in_it_and_is_for_nobody_else() {
        let place = Place::new("private");
        let mut w = place.open();
        sent(&mut w, &KEY, None);
        let text = std::fs::read_to_string(place.file()).unwrap();
        assert!(text.contains("\"tool\": \"api.pay\"") && !text.contains(&hex(&KEY)), "{text}");
        #[cfg(unix)]
        for f in ["sent.json", "sent.json.lock"] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(place.0.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
        }
        // with `log_hmac_key`, not even the key is in there
        std::fs::remove_file(place.file()).unwrap();
        let open = |secret: &str| SentWrites::in_file(3600, &place.file(), Some(secret));
        let mut w = open("one").unwrap();
        let id = sent(&mut w, &KEY, None);
        let text = std::fs::read_to_string(place.file()).unwrap();
        assert!(!text.contains("\"key\": \"one\"") && text.contains("log_hmac_key_check"), "{text}");
        assert!(held(&mut open("one").unwrap(), &KEY).is_some());
        // with another, what is in there can't be recognised: it mustn't be taken for new
        for other in [open("two"), SentWrites::in_file(3600, &place.file(), None)] {
            assert!(format!("{:#}", other.err().expect("refused")).contains("log_hmac_key has changed"));
        }
        w.over(&id, false, Some(&not_sent()));
        assert!(open("two").is_ok(), "nothing in there matters any more");
    }

    #[test]
    fn a_file_that_cannot_be_used_stops_writes_and_forgets_none() {
        let place = Place::new("broken");
        let mut w = place.open();
        let id = sent(&mut w, &KEY, None);
        let other = sent(&mut w, &[8; 32], None);
        let good = std::fs::read_to_string(place.file()).unwrap();
        for bad in ["", "{}", "not json", &good[..good.len() / 2], &good.replace("\"version\": 1", "\"version\": 2")] {
            std::fs::write(place.file(), bad).unwrap();
            assert!(w.begin("api.pay", &[9; 32], true, None).is_err() && w.sent_before(&KEY).is_err(), "{bad}");
            assert!(SentWrites::in_file(3600, &place.file(), None).is_err(), "{bad}");
        }
        w.over(&id, false, Some(&answer(false))); // can't be written down yet
        std::fs::write(place.file(), &good).unwrap();
        sent(&mut place.open(), &[9; 32], None); // and another changes the file before it is
        assert!(held(&mut w, &[8; 32]).is_some(), "known all along");
        w.over(&other, false, None);
        let mut w = place.open();
        assert!(held(&mut w, &KEY).is_none(), "written down with the next one");
        assert!(held(&mut w, &[8; 32]).is_some());
    }

    #[test]
    fn a_write_that_could_not_be_written_down_is_not_sent() {
        let place = Place::new("full");
        let mut w = place.open();
        let id = sent(&mut w, &KEY, None);
        w.over(&id, false, None);
        let number = held(&mut w, &KEY).unwrap();
        // a directory where the new file goes, as if the disk was full
        let in_the_way = place.0.join("sent.json.new");
        std::fs::create_dir(&in_the_way).unwrap();
        assert!(w.begin("api.pay", &[8; 32], true, None).is_err());
        assert!(w.begin("api.pay", &KEY, true, Some(number)).is_err());
        std::fs::remove_dir(&in_the_way).unwrap();
        assert!(held(&mut w, &KEY).is_some(), "the one to repeat is as much in doubt as before");
        assert!(w.sent_before(&[8; 32]).unwrap().is_none());
        sent(&mut w, &[8; 32], None);
    }

    #[test]
    fn a_lock_that_is_never_given_back_is_not_waited_for_forever() {
        let place = Place::new("locked");
        let mut w = place.open();
        let lock = w.file.as_ref().unwrap().lock().unwrap();
        let e = w.begin("api.pay", &KEY, true, None).err().expect("refused");
        assert!(format!("{e:#}").contains("locked by another process"), "{e:#}");
        drop(lock);
        sent(&mut w, &KEY, None);
    }
}
