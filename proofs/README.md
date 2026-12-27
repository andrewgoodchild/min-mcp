# Proofs

Some decisions in min-mcp are made by small files of plain Rust, and there is a proof about
each. The proofs are about those Rust files themselves, the ones min-mcp is built from.
[hax](https://github.com/cryspen/hax) and [Aeneas](https://github.com/AeneasVerif/aeneas)
translate them to [Lean](https://lean-lang.org), and Lean checks the theorems.

| Rust | Decides | Proofs |
|---|---|---|
| [`audit_core.rs`](../src/audit_core.rs) | what goes in a signed audit log, and which logs `audit-verify` accepts | [`audit/`](audit/proofs/lean/Audit/Verification/Theorems.lean) |
| [`scope_core.rs`](../src/scope_core.rs) | which tools a caller's scopes grant | [`scopes/`](scopes/proofs/lean/Scopes/Verification/Theorems.lean) |

## The audit log

For any lines, any number of them, and any order of recording, failed or partial writes, and
restarts:

| Theorem | In words |
|---|---|
| `untouched_log_passes` | A log that min-mcp wrote passes, and holds just what it was asked to record, in order. Lines the disk hasn't taken yet are still queued, none skipped. |
| `cut_log_passes` | So does any part of it cut at a line's end, such as what a crash leaves. |
| `passing_log_was_not_altered` | A log that passes is, byte for byte, the first so many lines min-mcp wrote. Nothing was changed, inserted, moved, or removed from the middle. |
| `passing_log_is_true` | The two together: what a passing log says was recorded is what min-mcp was asked to record. |
| `refused_changes_nothing` | Text that isn't one line ending in a brace is refused, with no trace. |
| `recording_returns` | Recording a line never panics or hangs, as long as it fits in memory. |

Not proved:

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

## Scopes

For any rules, any scopes held, and any tool id:

| Theorem | In words |
|---|---|
| `matches_exact` | A pattern that ends in `*` matches every id that begins with the rest of it. Any other matches that one id. |
| `allowed_exact` | A tool is let through exactly when there are no rules, or a rule names both a scope the caller holds and a pattern that matches. The answer always comes: no panic, no endless loop. |
| `nothing_granted_nothing_seen` | Once there are rules, a caller who holds none of their scopes sees no tool. |
| `more_scopes_never_hide` | Holding more scopes never takes a tool away. |
| `order_does_not_matter` | Neither the order of the rules nor that of the scopes changes an answer. |

Not proved: that the caller's scopes are the right ones (that is authentication), that every path
to a tool asks this question, and that the adapter in `config.rs` reads the lists it is given,
which is one line of indexing for each method. Under `scopes.report_only` the answer is logged
and not enforced.

## What you trust

The Rust compiler, the translation by Charon and Aeneas with its models of slices and vectors, and
Lean. `Check.lean` in each folder fails the build if a theorem rests on a gap or on any axiom but
Lean's standard three.

## Checking them

On an Apple silicon Mac or Linux, with `rustup` and `elan`:

```
proofs/setup.sh     # once: about 15 GB, all inside proofs/
proofs/check.sh     # translate the Rust again, and check every proof
proofs/mutants.py   # break the Rust in ways that matter, and expect a proof to fail each time
```

The last two take names, such as `scopes`, to do only some. After a change to one of the Rust
files, run `check.sh` and commit the new translation in its `Extraction` folder, which isn't
edited by hand. Lemmas shared by all of the proofs are in `common/`.
