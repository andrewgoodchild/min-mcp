#!/usr/bin/env python3
"""Breaks each proved Rust file in ways that matter, one at a time, and expects its
proofs to stop checking each time. Run proofs/check.sh first.
usage: mutants.py [name ...], where a name is a folder here, such as `scopes`."""
import concurrent.futures as cf, os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = HERE / ".tools/mutants"

# folder: (Rust file, {what is broken: (old text, new text)})
MUTANTS = {
    "audit": ("audit_core.rs", {
        "tag leaves out the line before": ("push_all(&mut text, prev);", ""),
        "tag leaves out the number": ("push_decimal(&mut text, seq);", ""),
        "tag leaves out the text": ("push_all(&mut text, head);", ""),
        "number and text run together": ("text.push(SEPARATOR);\n    push_all(&mut text, head);", "push_all(&mut text, head);"),
        "number loses digits": ("if n >= 10 {", "if n >= 100 {"),
        "any long line is accepted": ("if same(&expected, line) {", "if same(&expected, line) || line.len() > 500 {"),
        "comparison stops a byte early": ("while i < a.len() {", "while i + 1 < a.len() {"),
        "next line doesn't cover this tag": ("push_all(&mut prev, &tag);\n    (line", "let _ = &mut prev;\n    (line"),
        "a body may hold a line break": ("if body[i] == b'\\n'", "if body[i] == 0"),
        "chain doesn't move on": ("self.tip = next;", "let _ = next;"),
        "lines still owed are dropped": ("push_all(&mut self.pending, &line);", "self.pending = Vec::new();\n        push_all(&mut self.pending, &line);"),
        "a refused body leaves a trace": ("if body[i] == b'\\n' {", "if body[i] == b'\\n' {\n                self.pending.push(b'\\n');"),
        "part of a write counts as all": ("if n < self.pending.len() {", "if n == 0 {"),
        "restart repeats a number": ("Some(Tip { seq: seq + 1, prev })", "Some(Tip { seq, prev })"),
        "a log that is owed lines counts as saved": ("self.pending.is_empty()", "!self.pending.is_empty()"),
        "restart reads the wrong tag": ("line.len() - TAG - 2", "line.len() - TAG - 3"),
    }),
    "workflows": ("workflow_core.rs", {
        "a lost write is sent again": ("                if writes {\n                    self.lost = true;\n                    self.stopped = true;\n                } else if", "                if"),
        "a lost write isn't noted": ("self.lost = true;", ""),
        "it goes on after a lost write": ("self.lost = true;\n                    self.stopped = true;", "self.lost = true;\n                    self.step += 1;"),
        "it goes on after a failure": ("Outcome::Failed => self.stopped = true,", "Outcome::Failed => self.step += 1,"),
        "a write that is done isn't noted": ("self.wrote = true;", ""),
        "a read counts as a write": ("                if writes {\n                    self.wrote = true;\n                }", "                self.wrote = true;"),
        "one retry too many": ("self.again < retries", "self.again <= retries"),
        "it retries for ever": ("self.again += 1;", "self.again += 0;"),
        "retries carry over": ("self.again = 0;", ""),
        "a step is skipped": ("self.step += 1;", "self.step += 2;"),
        "the last step is never run": ("} else if self.step < self.steps.len() {", "} else if self.step + 1 < self.steps.len() {"),
        "a write in doubt is called safe": ("} else if self.lost {", "} else if self.lost && self.step > 0 {"),
        "a repeat is called unclear": ("if self.wrote {", "if self.wrote && !self.lost {"),
        "it says it finished when it stopped": ("Next::Stopped(self.step)", "Next::Finished"),
    }),
    "reads": ("cache_core.rs", {
        "a read that raced a write is kept": ("began != self.began(upstream) || ", ""),
        "a write isn't counted": ("self.writes[upstream] += 1;", "self.writes[upstream] += 0;"),
        "a write leaves the old answers": ("if e.upstream != upstream {", "if e.upstream != upstream || upstream == 0 {"),
        "a write drops the others' answers": ("if e.upstream != upstream {", "if e.upstream == upstream {"),
        "another read's answer is given": ("if same(&self.entries[i].key, key) && fresh", "if fresh"),
        "31 bytes of the key count": ("while i < 32 {", "while i < 31 {"),
        "an old answer is given": ("now < at || now - at < ttl", "now < at || now - at <= ttl"),
        "an old answer to the same read stays": ("&& !same(&e.key, key) {", "{"),
        "one more than there is room for": ("if kept.len() >= room {", "if kept.len() > room {"),
        "no room at all": (" || room == 0 {", " {"),
        "the wrong upstream is noted": ("Entry { key, upstream, at", "Entry { key, upstream: 0, at"),
        "the time isn't noted": ("at: now, value", "at: ttl, value"),
    }),
    "limits": ("limit_core.rs", {
        "one call too many": ("if owed + cost <= most {", "if owed <= most {"),
        "one call too few": ("if owed + cost <= most {", "if owed + cost < most {"),
        "a call costs nothing": ("self.owed = owed + cost;\n            return", "self.owed = owed;\n            return"),
        "the clock goes back": ("if a < b {\n        b\n    } else {\n        a\n    }", "if a < b {\n        b\n    } else {\n        b\n    }"),
        "time out of order is paid for": ("return bucket.owed; // calls", "return 0; // calls"),
        "all is forgiven too early": ("if elapsed >= limit.per_ns {", "if elapsed >= limit.per_ns / 2 {"),
        "it says to wait too short": ("(over + (calls - 1)) / calls", "over / calls"),
        "a refund gives back two": ("if owed > cost { owed - cost } else { 0 }", "if owed > cost + cost { owed - cost - cost } else { 0 }"),
        "a bucket in use counts as idle": ("owed_at(self, limit, now) == 0", "owed_at(self, limit, now) <= 1"),
        "the product overflows": ("let paid = elapsed as u128 * limit.calls as u128;", "let paid = (elapsed * limit.calls as u64) as u128;"),
    }),
    "breaker": ("breaker_core.rs", {
        "calls go out while it is open": ("if now < until {\n            return Decision::Block;", "if now < until {\n            return Decision::Allow;"),
        "it opens a failure too late": ("self.failures >= most {", "self.failures > most {"),
        "failures aren't counted": ("self.failures += 1;", "self.failures += 0;"),
        "a second probe goes out": ("self.probe = Some(now);\n        Decision::Probe", "Decision::Probe"),
        "a lost probe blocks for ever": ("if now < sent || now - sent < PROBE_LOST_AFTER {", "if now < sent || now - sent < PROBE_LOST_AFTER || self.failures > 0 {"),
        "a failed probe is still out": ("if was_probe {\n            self.probe = None;", "if was_probe && !failed {\n            self.probe = None;"),
        "a failed probe doesn't reopen": ("if was_probe || self.failures >= most {", "if self.failures >= most {"),
        "a success doesn't close it": ("self.open_until = None;\n            return;", "return;"),
        "a long cooldown overflows": ("if cooldown > u64::MAX - now { u64::MAX } else { now + cooldown }", "now + cooldown"),
    }),
    "gate": ("gate_core.rs", {
        "a tool not granted gets through": ("if granted || settings.scopes_report_only {", "if granted || settings.no_authorizer || settings.scopes_report_only {"),
        "report-only refuses": ("if granted || settings.scopes_report_only {", "if granted {"),
        "a denied call gets through": ("Verdict::Deny => settings.authorizer_report_only,", "Verdict::Deny => settings.authorizer_report_only || settings.fail_open,"),
        "no answer counts as a yes": ("Verdict::NoAnswer => settings.fail_open || settings.authorizer_report_only,", "Verdict::NoAnswer => true,"),
        "the authorizer can be skipped": ("Verdict::NotAsked => settings.no_authorizer,", "Verdict::NotAsked => true,"),
        "a write goes out without being held": ("if settings.hold_writes && !read_only && !held {", "if settings.hold_writes && read_only && !held {"),
        "an unlogged call goes out": ("if settings.log_before_send && !logged {", "if settings.log_before_send && !logged && !held {"),
    }),
    "writes": ("write_core.rs", {
        "a held write is sent anyway": ("Answer::Held(until, number)\n", "self.send(key, repeat, now, hold, room)\n"),
        "a sent write isn't held": ("self.held.push(Sent { key, number, until: now + hold });", ""),
        "any yes will do": ("Some(n) => n == number,", "Some(_) => true,"),
        "a yes is never heeded": ("Some(n) => n == number,", "Some(_) => false,"),
        "a yes on old news is heeded": ("Answer::Gone\n", "self.send(key, repeat, now, hold, room)\n"),
        "the repeated write stays held": ("self.held = without(&self.held, n);", ""),
        "a repeat takes the old number": ("let number = self.next;", "let number = match repeat { Some(n) => n, None => self.next };"),
        "too full to repeat, and forgets": ("        if self.held.len() >= room ||", "        if repeat.is_some() && self.held.len() >= room { self.held = Vec::new(); }\n        if self.held.len() >= room ||"),
        "half the hold": ("until: now + hold }", "until: now + hold / 2 }"),
        "a hold ends early": ("if now < held[i].until {", "if now + 1 < held[i].until {"),
        "a hold never ends": ("if now < held[i].until {", "if now < held[i].until || true {"),
        "keys that begin alike are the same": ("while i < 32 {", "while i < 31 {"),
        "the first held write is forgotten": ("fn without(held: &[Sent], number: u64) -> Vec<Sent> {\n    let mut kept = Vec::new();\n    let mut i = 0;", "fn without(held: &[Sent], number: u64) -> Vec<Sent> {\n    let mut kept = Vec::new();\n    let mut i = 1;"),
        "settling releases the others": ("held[i].number != number", "held[i].number == number"),
        "numbers are used twice": ("self.next = number + 1;", "self.next = number;"),
        "too many held writes: forget them": ("if self.held.len() >= room ||", "if self.held.len() >= room { self.held = Vec::new(); }\n        if"),
        "a late clock overflows": (" || hold > u64::MAX - now", ""),
    }),
    "scopes": ("scope_core.rs", {
        "no rules means nothing is let through": ("if policy.rules() == 0 {\n        return true;", "if policy.rules() == 0 {\n        return false;"),
        "no matching rule means yes": ("rule += 1;\n    }\n    false", "rule += 1;\n    }\n    true"),
        "the scope isn't checked": ("held(policy, rule) && covers", "covers"),
        "the tool isn't checked": ("held(policy, rule) && covers(policy, rule, id)", "held(policy, rule)"),
        "the first rule is skipped": ("let mut rule = 0;", "let mut rule = 1;"),
        "a scope that only begins alike counts": ("has.len() == scope.len() && begins_with(has, scope)", "begins_with(has, scope)"),
        "an exact pattern matches longer ids": ("id.len() == n && begins_with(id, pattern)", "begins_with(id, pattern)"),
        "the star is compared as text": ("begins_with(id, &pattern[..n - 1])", "begins_with(id, pattern)"),
        "comparison stops a byte early": ("while i < prefix.len() {", "while i + 1 < prefix.len() {"),
        "a short text is read past its end": ("if text.len() < prefix.len() {\n        return false;\n    }\n", ""),
    }),
}


def run(job):
    crate_name, i, name, old, new = job
    file = MUTANTS[crate_name][0]
    source = (HERE.parent / "src" / file).read_text()
    root = WORK / f"{crate_name}-{i}"
    shutil.rmtree(root, ignore_errors=True)
    assert name == "unchanged" or source.count(old) == 1, f"{name}: found {source.count(old)} times"
    (root / "src").mkdir(parents=True)
    (root / "src" / file).write_text(source.replace(old, new) if old else source)
    crate = root / "proofs" / crate_name
    shutil.copytree(HERE / crate_name, crate, ignore=shutil.ignore_patterns(".lake", "target", "llbc"))
    (root / "proofs/common").symlink_to(HERE / "common")
    (root / "proofs/.tools").symlink_to(HERE / ".tools")
    sh = lambda cmd, cwd: subprocess.run(["bash", "-c", f'. "{HERE}/env.sh"; {cmd}'], cwd=cwd, capture_output=True, text=True)
    t = sh("cargo-hax hax into lean", crate)
    if t.returncode:
        return crate_name, name, "not translated", t.stdout[-600:] + t.stderr[-600:]
    b = sh("lake build", crate / "proofs/lean")
    out = b.stdout + b.stderr
    first = next((l for l in out.splitlines() if "error: " in l and "/Verification/" in l), "")
    if b.returncode and not first:
        return crate_name, name, "broken for another reason", out[-800:]
    shutil.rmtree(root, ignore_errors=True)
    return crate_name, name, "caught" if b.returncode else "passes", first[:110]


jobs = [
    (c, i, name, old, new)
    for c in sys.argv[1:] or MUTANTS
    # "unchanged" is the control: it has to pass
    for i, (name, (old, new)) in enumerate({"unchanged": ("", ""), **MUTANTS[c][1]}.items())
]
with cf.ThreadPoolExecutor(max(1, min(8, (os.cpu_count() or 2) // 2))) as pool:
    results = list(pool.map(run, jobs))
bad = 0
for crate_name, name, verdict, detail in results:
    ok = verdict == ("passes" if name == "unchanged" else "caught")
    bad += not ok
    print(f"{'ok ' if ok else 'BAD'} {crate_name}: {name}: {verdict}" + ("" if ok else f"\n{detail}"))
print(f"{sum(j[2] != 'unchanged' for j in jobs)} mutants, {bad} problem(s)")
sys.exit(bool(bad))
