# Proofs

min-mcp's audit log has a small core, [`src/audit_core.rs`](../src/audit_core.rs), that signs
lines, keeps the ones the disk refused, picks up after a restart, and decides what
`minmcp audit-verify` accepts. These proofs are about that Rust file, the one min-mcp is built
from. [hax](https://github.com/cryspen/hax) and [Aeneas](https://github.com/AeneasVerif/aeneas)
translate it to [Lean](https://lean-lang.org), and Lean checks the theorems.

## What is proved

In [`Theorems.lean`](audit/proofs/lean/Audit/Verification/Theorems.lean), for any lines, any
number of them, and any order of recording, failed or partial writes, and restarts:

| Theorem | In words |
|---|---|
| `untouched_log_passes` | A log that min-mcp wrote passes, and holds just what it was asked to record, in order. Lines the disk hasn't taken yet are still queued, none skipped. |
| `cut_log_passes` | So does any part of it cut at a line's end, such as what a crash leaves. |
| `passing_log_was_not_altered` | A log that passes is, byte for byte, the first so many lines min-mcp wrote. Nothing was changed, inserted, moved, or removed from the middle. |
| `passing_log_is_true` | The two together: what a passing log says was recorded is what min-mcp was asked to record. |
| `refused_changes_nothing` | Text that isn't one line ending in a brace is refused, with no trace. |

In [`Returns.lean`](audit/proofs/lean/Audit/Verification/Returns.lean), `recording_returns`:
recording a line never panics or hangs, as long as it fits in memory.

## What isn't

- **That HMAC-SHA256 can't be forged** is assumed, and stated as `Unforged`. So is that the key
  is secret. That a tag is 64 characters of hex is assumed as `Hex`.
- **Lines cut from the end** aren't noticed. That needs a record kept elsewhere of how far the
  log had got.
- **A line that was signed, cut short by a crash and removed** was still signed. Someone who had
  copied it could put it in the place of the line that then took its number, though every line
  after that would fail.
- **The code around the core**, in `audit_chain.rs`: files, JSON, the key, splitting a file into
  lines, and removing an unfinished last line. It is tested. Nor that every call is logged:
  a call is logged after it is sent, and goes ahead if logging fails.
- **The tools.** You trust the Rust compiler, the translation by Charon and Aeneas with its models
  of slices and vectors, and Lean.

## Checking them

On an Apple silicon Mac or Linux, with `rustup` and `elan`:

```
proofs/setup.sh     # once: about 15 GB, all inside proofs/
proofs/check.sh     # translate the Rust again, and check every proof
proofs/mutants.py   # break the Rust in 15 ways, and expect the proofs to fail each time
```

`Check.lean` fails the build if a theorem rests on a gap or on any axiom but Lean's standard
three. After a change to `audit_core.rs`, run `check.sh` and commit the new translation in
`audit/proofs/lean/Audit/Extraction`, which isn't edited by hand.
