#!/usr/bin/env python3
"""Breaks src/audit_core.rs in ways that matter, one at a time, and expects the
proofs to stop checking for each. Run proofs/check.sh first."""
import concurrent.futures as cf, os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = (HERE.parent / "src/audit_core.rs").read_text()
AUDIT = HERE / "audit"
WORK = HERE / ".tools/mutants"

MUTANTS = {
    "unchanged": ("", ""),  # the control: this one has to pass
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
    "restart reads the wrong tag": ("line.len() - TAG - 2", "line.len() - TAG - 3"),
}


def run(item):
    i, (name, (old, new)) = item
    root = WORK / str(i)
    shutil.rmtree(root, ignore_errors=True)
    assert name == "unchanged" or SOURCE.count(old) == 1, f"{name}: found {SOURCE.count(old)} times"
    (root / "src").mkdir(parents=True)
    (root / "src/audit_core.rs").write_text(SOURCE.replace(old, new) if old else SOURCE)
    crate = root / "proofs/audit"
    shutil.copytree(AUDIT, crate, ignore=shutil.ignore_patterns(".lake", "target", "llbc"))
    lean = crate / "proofs/lean"
    (lean / ".lake").mkdir()
    (lean / ".lake/packages").symlink_to(AUDIT / "proofs/lean/.lake/packages")
    sh = lambda cmd, cwd: subprocess.run(["bash", "-c", f'. "{HERE}/env.sh"; {cmd}'], cwd=cwd, capture_output=True, text=True)
    t = sh("cargo-hax hax into lean", crate)
    if t.returncode:
        return name, "not translated", t.stdout[-600:] + t.stderr[-600:]
    b = sh("lake build", lean)
    out = b.stdout + b.stderr
    first = next((l for l in out.splitlines() if "error: Audit/Verification" in l), "")
    if b.returncode and not first:
        return name, "broken for another reason", out[-800:]
    shutil.rmtree(root, ignore_errors=True)
    return name, "caught" if b.returncode else "passes", first[:110]


with cf.ThreadPoolExecutor(max(1, min(8, (os.cpu_count() or 2) // 2))) as pool:
    results = list(pool.map(run, enumerate(MUTANTS.items())))
bad = 0
for name, verdict, detail in results:
    ok = verdict == ("passes" if name == "unchanged" else "caught")
    bad += not ok
    print(f"{'ok ' if ok else 'BAD'} {name}: {verdict}" + ("" if ok else f"\n{detail}"))
print(f"{len(results) - 1} mutants, {bad} problem(s)")
sys.exit(bool(bad))
