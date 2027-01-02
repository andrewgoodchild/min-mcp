# Proofs

Some decisions in min-mcp are made by small files of plain Rust, and there is a proof about
each. The proofs are about those Rust files themselves, the ones min-mcp is built from.
[hax](https://github.com/cryspen/hax) and [Aeneas](https://github.com/AeneasVerif/aeneas)
translate them to [Lean](https://lean-lang.org), and Lean checks the theorems.

| Rust | Decides | Proofs |
|---|---|---|
| [`audit_core.rs`](../src/audit_core.rs) | what goes in a signed audit log, and which logs `audit-verify` accepts | [`audit/`](audit/proofs/lean/Audit/Verification/Theorems.lean) |
| [`scope_core.rs`](../src/scope_core.rs) | which tools a caller's scopes grant | [`scopes/`](scopes/proofs/lean/Scopes/Verification/Theorems.lean) |
| [`gate_core.rs`](../src/gate_core.rs) | whether a tool call may go to an upstream at all | [`gate/`](gate/proofs/lean/Gate/Verification/Theorems.lean) |
| [`write_core.rs`](../src/write_core.rs) | which writes may not be sent again yet (`lost_write_hold_s`) | [`writes/`](writes/proofs/lean/Writes/Verification/Theorems.lean) |
| [`limit_core.rs`](../src/limit_core.rs) | whether a rate limit has a call left | [`limits/`](limits/proofs/lean/Limits/Verification/Theorems.lean) |
| [`breaker_core.rs`](../src/breaker_core.rs) | whether a tool's circuit breaker lets a call out | [`breaker/`](breaker/proofs/lean/Breaker/Verification/Theorems.lean) |
| [`cache_core.rs`](../src/cache_core.rs) | which answers the read cache may give again | [`reads/`](reads/proofs/lean/Reads/Verification/Theorems.lean) |
| [`workflow_core.rs`](../src/workflow_core.rs) | what a composite does next | [`workflows/`](workflows/proofs/lean/Workflows/Verification/Theorems.lean) |

## The audit log

For any lines, any number of them, and any order of recording, failed or partial writes, and
restarts:

| Theorem | In words |
|---|---|
| `untouched_log_passes` | A log that min-mcp wrote passes, and holds just what it was asked to record, in order. Lines the disk hasn't taken yet are still queued, none skipped. |
| `cut_log_passes` | So does any part of it cut at a line's end, such as what a crash leaves. |
| `passing_log_was_not_altered` | A log that passes is, byte for byte, the first so many lines min-mcp wrote. Nothing was changed, inserted, moved, or removed from the middle. |
| `passing_log_is_true` | The two together: what a passing log says was recorded is what min-mcp was asked to record. |
| `saved_means_in_the_file` | Once `saved` says yes, the file holds every line recorded, whole. This is what a call waits for under `log_before_send`. |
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
  lines, and removing an unfinished last line. It is tested. "In the file" means handed to the
  operating system, not that a disk survives losing power.
- **That every call is logged.** By default a call is logged once it is over, and goes ahead if
  logging fails. Under `log_before_send` it is logged first or not sent, which is tested.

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

## The gate

The function that sends a tool call takes a `Permit`, and uses it up. Only `gate_core.rs` can make
one: the field is private, which the Rust compiler checks. It takes three steps, one after the
other: the scopes, the authorizer, and right before each send, the hold and the log.

| Theorem | In words |
|---|---|
| `permit_iff` | A call gets a permit exactly when the settings allow it, for every setting and every outcome of the checks. |
| `no_call_without_a_yes` | With everything on and nothing on report-only or fail-open: a call that gets a permit was granted by the scope rules, allowed by the authorizer, and logged, and a write is being held. |
| `report_only_never_refuses` | With both on report-only, neither the scopes nor the authorizer stop a call. |
| `the_same_tool` | The permit is for the tool that was checked. |

Together with the other proofs: with everything on, **no tool call leaves min-mcp unless the scope
rules grant it, the authorizer allowed it and the log has it, and a write that may have happened
isn't sent again while it is held.**

Not proved: that the gate is told the truth about each check, such as what the authorizer
answered. That is a few lines in `surface/dispatch.rs` and `surface/sending.rs`, and tested. The
arguments aren't part of the permit: the authorizer is asked about what the agent sent, before
defaults and injected values are filled in. Reading a resource or a prompt isn't a tool call,
and only goes by the scopes.

## Lost writes

For any writes, overlapping in any way, answered or not, repeated on somebody's word or not, and
however much time goes by:

| Theorem | In words |
|---|---|
| `never_sent_again` | If the same write was sent twice, then in between, the outcome of the first became known, somebody had that very one repeated, or its whole hold went by. |
| `repeated_once` | One yes, one repeat: no write is repeated twice on somebody's word, whether by the same yes or another. |
| `repeats_what_was_meant` | A repeat is of the same write, still in doubt, and within its hold. |
| `a_yes_is_heeded` | A yes to a write that is still in doubt gets it sent, unless there is no room to keep track of it. |
| `numbers_are_unique` | No two sent writes share a number, so an outcome or a yes can't be taken for one about another. |
| `held_for_a_reason` | A write is only refused as already sent if the same one was, its outcome isn't known, and its hold isn't over. |
| `settled_is_released` | Once a write's outcome is known, it no longer holds anything back. |
| `begin_returns`, `settle_returns` | Both always answer: no panic, no endless loop. |

Not proved:

- **That two different writes never share a key**, a SHA-256 of the tool and its arguments. If they
  did, one would be held back that needn't be.
- **Who said yes** (`lost_write_confirm`). The client says what the answer was. That it is to a
  question min-mcp asked this caller about this call is checked by HMAC in `surface/confirm.rs`, and
  tested.
- **What counts as a known outcome**, and that every call asks first. Both are in
  `surface/sending.rs` and `backend.rs`, and tested. An answer below 500 settles a write. So does
  an MCP server's answer, error or not.
- **Anything past this process.** The held writes are in memory: a restart forgets them, and two
  copies of min-mcp don't know of each other's. With `sent_writes_file` they do, and the same code
  decides, but that the file tells it of every write is up to `surface/writes.rs`, and tested. Nor can it know of a repeat that a client, a
  gateway or the upstream makes itself. An HTTP MCP server that answers 404 to say it has forgotten the
  session gets the call once more, as MCP asks: it didn't take the first.

## Rate limits

For one bucket, and any calls, refusals and refunds, overlapping in any way:

| Theorem | In words |
|---|---|
| `the_limit_holds` | Over any stretch of time, the calls let through, less those given back, are at most `calls`, and `calls` more for each `per_s` that goes by. |
| `waiting_is_enough` | A caller that waits as long as it was told gets through, if no other call went first. |
| `an_idle_bucket_is_as_new` | A bucket that counts as idle can be forgotten: a new one does just the same. |
| `a_new_bucket_has_all_its_calls` | It starts full. |
| `take_returns`, `refund_returns` | Both always answer: no panic, no overflow. |

Not proved: that every call asks, that the right bucket is asked, or the map of buckets in
`surface/ratelimit.rs`. If more than 10,000 are in use at once, all are dropped and start again
full. They are in memory: a restart fills them, and copies of min-mcp don't share them.

## The circuit breaker

| Theorem | In words |
|---|---|
| `open_lets_nothing_out` | While it is open, every call is blocked. |
| `opens_after_failures` | Enough failures in a row open it for the whole cooldown. |
| `one_probe_at_a_time` | After the cooldown one call goes out. The next is blocked until that one reports back, or for three minutes. |
| `a_failed_probe_reopens`, `success_closes` | What that call finds out is acted on. |
| `never_stuck` | Whatever happened before, once the cooldown is over and any probe has had its time, a call goes out. |
| `returns` | It always answers: no panic, no overflow. |

Not proved: that the result of each call is passed on, which is in `surface/dispatch.rs`.

## The read cache

For any reads and writes, overlapping in any way:

| Theorem | In words |
|---|---|
| `served_is_current` | What the cache gives is the answer to that same read, less than `read_cache_ttl_s` old, by a call that went out after the last write to its upstream had ended. |
| `what_is_kept_is_served` | An answer it could keep is given back until its time is up. |
| `never_over_room` | It never holds more than 512. |
| `get_returns`, `put_returns`, `wrote_returns` | They always answer: no panic, no endless loop. |

"Same read" is up to SHA-256 of the tool and its arguments. Only writes through this min-mcp
count: for a change made any other way, or a tool that says it only reads and doesn't, the time
limit is all there is. Not proved: that every write is reported, which is in
`surface/dispatch.rs`.

## Composites

For any steps, and whatever the upstreams answer:

| Theorem | In words |
|---|---|
| `every_run_ends` | A run makes at most one call for each step, and one more for each retry the step allows. |
| `can_always_finish` | Wherever a run has got to, unless it has stopped, it can still finish. |
| `finishes_cleanly` | When it finishes, every step is done, once each and in order, and no write is in doubt. |
| `no_dead_steps` | Every step is called in some run. |
| `steps_run_in_order` | When a step is called, just those before it are done. |
| `nothing_runs_after_a_failure` | A step that failed, or a write that was not answered, is the last call. |
| `a_write_is_sent_once` | No write is sent twice in a run, whatever its `retries`. |
| `safe_means_safe`, `repeats_means_repeats`, `stops_where_it_says` | The report is right: "repeats no effect" is said just when no write was done or left in doubt. |
| `next_returns`, `report_returns`, `run_again_returns` | They always answer: no panic, no overflow. |

The second to fourth are the three parts of *soundness* for workflow nets, a kind of Petri net
(van der Aalst, van Hee, ter Hofstede and others,
[Soundness of workflow nets: classification, decidability, and analysis](https://link.springer.com/article/10.1007/s00165-010-0161-4)).
A composite is a straight line, the simplest such net.

"Ends" counts calls, not time: each call must itself end. A `timeout_s` sees to that. "Write" is any
tool its upstream doesn't mark read-only, as listed when the run began, and an answer that is an
error counts as "nothing happened". Not proved: that a step gets the right arguments, or anything
about a second run.

## Kept up to date

CI doesn't run the proofs, whose tools take 15 GB. It runs `fresh.sh`, which fails if the Rust, its
translation or a proof has changed since `check.sh` last passed, by the hashes that `check.sh`
writes to `checked.sha256`. Those can be edited by hand: it guards against forgetting, not against
someone who means to.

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
