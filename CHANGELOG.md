# Changelog

All notable changes to min-mcp. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); this project uses
[semantic versioning](https://semver.org/) from 0.1.0 onward.

## [Unreleased]

### Added

- **`confirm` in an overlay asks the user before each call of a tool**, showing the arguments you
  choose. It works for any upstream, OpenAPI specs included, and with clients that support MCP
  elicitation, from before and after 2026-07-28. If the client can't ask, the call isn't sent.
  If the same write was sent in the last day, the question says so. `minmcp call --yes` says yes on
  the command line.
- **`user_supplied: "ask:…"`** has the user fill in a field that the agent shouldn't, such as the
  reason for a refund. The form follows the tool's schema, and with `confirm` it is part of the same
  question.
- **`sent_writes_file`** keeps the writes that `lost_write_hold_s` and `confirm` go by in a file, so
  that a restart doesn't forget them and several copies of min-mcp on one machine share them. An
  agent that crashes in the middle of a payment and starts again can't make it a second time
  unnoticed. Off by default.

### Changed

- The message after a timeout or a lost connection now says that the call may still be running, and
  to check again later if nothing shows yet.

## [0.7.0] — 2026-12-31

### Changed

- `authored_sha` pins need renewing on operations that now have `header_params` or a file in
  their body: run `minmcp map` for the new value. Others keep the fingerprint they had. Until
  then the overlay still applies, with the usual "changed" warning.

### Added

- **`lost_write_confirm`**: ask the person at the client whether to send a held write again,
  rather than only refusing it. Works with clients that support MCP elicitation, from before and
  after 2026-07-28; for others nothing changes. One yes sends one repeat of that one write, which
  is part of what is proved about `lost_write_hold_s`. Off by default.
- **Cancelling a call reaches the upstream.** Before, min-mcp ignored a client's cancellation and the
  upstream carried on. A cancelled write may still have gone through, so `lost_write_hold_s` holds it,
  and its `call` line in the audit log has `cancelled: true`.
- **Header parameters from the spec.** An operation's `in: header` parameters are offered to the
  agent as `header_params`; before, they were dropped without a word, even required ones. Headers
  the config or an overlay sends, and credentials, are not offered.
- **File uploads.** `multipart/form-data` bodies are sent as multipart, not as a URL-encoded form,
  and `application/octet-stream` and the like as the bytes. The agent gives binary data as
  `{"base64": "…"}`.
- **`subscriptions/listen`** in passthrough mode: a 2026-07-28 client that asks is told when the
  tools change, without having to send a request first. A 2026-07-28 client that did not ask is no longer
  sent the notification, as that version requires.

### Fixed

- **A binary response from a spec upstream is no longer garbled.** Images, audio and other files
  come back as MCP content blocks, up to 3 MiB; larger ones are left out and the result says so.
- **Nullable fields are listed as nullable.** OpenAPI 3.0's `nullable: true` means nothing in JSON
  Schema, so a client that validates arguments could refuse a `null` the API accepts. It is now
  stated as `"type": ["string", "null"]` or the like. `authored_sha` pins are not affected.
- **Operations without a request body had `"body": null` in their input schema**, which is not valid
  JSON Schema. It is now left out. A `POST`, `PUT` or `PATCH` body the spec declares without a
  schema is no longer listed as `null` either.

## [0.6.0] — 2026-12-27

### Added

- **Composite steps can retry reads.** `retries: 2` on a step calls it again when no answer came,
  if its upstream marks the tool read-only. A write is never sent again.
- **`authorizer:` — an external policy engine asked before every upstream call.** One `POST`
  per call carries the caller, the tool, the arguments as the caller sent them, and the
  client's forwarded `_meta`. Envoy `ext_authz` in shape: a 2xx allows (unless the body says
  `"allow": false`), a 4xx denies with the body as the reason, and a 5xx or no answer is an
  outage, refused by default (`fail_open`). Asked after scopes and rate limits and before the
  read cache, so a cached read is still authorized; once per composite step, never per
  pagination page. `report_only` logs `authz_would_deny` without refusing. Decisions appear as
  `authz` on each `call` line and as `authz_denied` / `authz_unavailable` events, and
  `minmcp access` reports the authorizer and warns when it does not enforce. min-mcp is the
  gate, not the policy engine: argument-level rules stay in OPA, Cedar, a warrant verifier,
  or a service of your own.

- **`lost_write_hold_s`**: a write that timed out, was cut off or got a 5xx is not sent again for
  this long, whatever the agent does. Overlapping identical writes are caught too. Off by default.
- **`log_before_send`**: every tool call to an upstream has a `send` line in the audit log before it goes out,
  or it doesn't go out. Off by default.
- **`minmcp call --json`** prints the whole MCP result as one object.
- **JWKS keys beyond RS256**: RS384, RS512, PS256/384/512, and ES256/ES384 for elliptic-curve
  keys. The published key decides what it may verify, never the token.
- **`http.limits.max_connections`** bounds open connections (default: no bound).
- **`http.allowed_origins`** admits named browser origins besides loopback ones.
- **`${…}` references in a subprocess upstream's `env:`.**
- **More `minmcp access` warnings**: `trusted_headers` without client certificates, bearer
  tokens accepted for any audience, introspection that fails open, and a scope that grants a
  composite but not its step tools. These can turn an `access --strict` job red.

### Changed

- **A 5xx no longer counts as a definite answer in a failed composite.** The step's `outcome` is
  now `unknown`, and the report says to check before running it again. A gateway sends a 502 or 504
  for a write that went through, and the report used to call a re-run safe.
- **`minmcp call` exits 1 when the tool reports an error**, a failed composite included. It
  exited 0, so a script could not tell. The result is still printed on stdout.
- **`schema_sha` now follows a spec's `$ref`s.** A change inside a shared schema was invisible
  to `authored_sha` and `map --diff`. **An `authored_sha` pinned on a spec tool that uses
  `$ref`s will report `changed`** (a warning, never `broken`) until re-pinned from
  `minmcp map`; other pins are unaffected. A first `map --diff` against an older map says so.
- **An overlay's `response.jq` that doesn't parse or compile refuses to start.** It was skipped
  on every call, so whatever it was written to strip went through.
- **A subprocess `env:` value containing `${…}` is resolved**, where it used to be passed
  literally. One that can't be resolved is a startup error.
- **A relative `secrets.vault.ca_cert` is relative to the config file**, like every other path.

### Security

- **Every refused tool call is in the audit log, and counts against the caller's rate limits.** With
  scopes enforced, a call of a tool the caller isn't granted left no line and was free, so a caller
  could probe unseen and without end. It is now `denied`, one of a tool that doesn't exist is
  `unknown_tool`, and a malformed one or one that fails the pre-flight check is `refused`. Never
  the arguments. The caller is told the same as before.
- **An authorizer answer that can't be read no longer allows the call.** A 2xx whose body was
  cut off counted as an empty body, which means allow, though it may have said
  `"allow": false`. It is now an outage. Answers are capped at 64 KiB.
- **`Origin: null` is refused.** Any website can send it from a sandboxed iframe, which let a
  page past the DNS-rebinding check on a loopback server.
- **Poisoning checks read the whole definition.** Only the tool's name and description were
  checked, so an instruction in a parameter description, title, annotation or output schema
  went unflagged. Still no hits on 4,181 operations from six real specs.
- **`minmcp://tools` no longer tells a scoped caller how many tools and overlays exist.**
- **Audit lines are written in chain order.** Two concurrent calls could swap lines in the file,
  which `audit-verify` reports as tampering. It also gives the file's real line numbers, and
  neither it nor a restart reads the whole log into memory.
- **The core of the audit log is proved.** The Rust that signs lines and decides what
  `audit-verify` accepts is translated to Lean and checked there: a log min-mcp wrote passes,
  and one that passes was not changed, reordered or cut in the middle, assuming HMAC-SHA256
  can't be forged. See `proofs/README.md` for the rest of what is assumed.
- **Scope rules are proved too**: a tool is let through exactly when a rule grants it to a scope
  the caller holds, for any rules and scopes. No behavior changes.
- **So is what `lost_write_hold_s` promises**: the same write is never sent twice unless the
  outcome of the first became known or its hold ended.
- **Every tool call now goes through one proved gate** (`src/gate_core.rs`). The function that
  sends a call needs a permit that nothing else can make, so a new code path can't forget the
  scopes or the authorizer. No behavior changes.
- **Rate limits and circuit breakers are proved**, and count in whole numbers.
- **The read cache is proved** never to give an answer from before the last write to that upstream.
- **What a composite does next is proved**: every run ends, in order, and sends no write twice.
- **`audit-verify` checks the text of each line, not only what it parses to.** A second field of
  the same name slipped in before the real one (`"caller":"alice","caller":"mallory"`) passed,
  because a JSON parser keeps the last, while a person, `grep` or another parser reads the
  first. Logs already written verify as before.
- **Dependencies**: `url`, `serde_json`, `rustls`, `pin-project-lite` and others, clearing the
  advisories and yanked releases that had `cargo audit` failing.
- Resolved secrets are held as secrets in more places, cached reads are keyed by a digest of
  their arguments, and JWKS, introspection and authorizer replies are size-capped.

### Fixed

- **A rate limit longer than ten minutes could start again early.** With over 10,000 callers and
  tools in use, a bucket unused for ten minutes was dropped, spent or not. Only one that is full
  again is dropped now. Overlapping calls could also be credited the same stretch of time twice.
- **A signed audit log survives a failed write and a crash.** One line the disk refused made
  every later line fail `audit-verify`. It is now kept and written ahead of the next one (up to
  1 MiB; past that an `audit_gap` line says how many were lost). A last line cut short by a
  crash stopped min-mcp from starting; it is removed, with an error in the server's own log.
- **A composite checks its `inputs` before the first step.** A missing required input was found
  by the step that used it, after earlier steps had written. `fields` now applies to composites.
- **A paginated list that stops at `max_pages` says it is incomplete.** It reported
  `has_more: false` and was cached as whole. It now keeps `more` true and the cursor to resume
  from, adds a note, and isn't cached; a complete list no longer carries a stale cursor. Each
  page also gets its own `{{uuid}}`/`{{now}}`/`{{hash}}` headers.
- **OpenAPI: parameters declared on a path apply to its operations**, a `$ref` request body is
  sent as its own media type (JSON was sent form-encoded), `$ref`s with escaped segments
  resolve, and Swagger 2 bodies honour `consumes` and required form fields.
- **`map --diff` treats a removed tool that had an overlay as breaking.**
- **Scoped search applies scopes before cutting to `k`**, so a caller who can see few tools
  still finds them.
- **A re-listed tool whose annotations changed is re-indexed**, and its upstream's cached reads
  are dropped.
- **The read cache can't be refilled with a pre-write answer** by a read that raced the write,
  and evicts its oldest entry when full instead of everything.
- **A subprocess upstream that stops reading, or sends a line without end, no longer blocks its
  callers or grows memory**: the connection is dropped and respawned.
- **A deadline that expires while a response body is arriving is reported as `TIMEOUT`**, and a
  write whose reply was lost is no longer called safe to re-run.
- **`serve --http` finishes calls in flight on SIGTERM or Ctrl-C.**
- A resource URI listed by two upstreams is read from one the caller can see. A null path
  parameter is reported missing instead of sent as `null`. Passthrough no longer advertises
  meta-tools it doesn't have. Introspection verdicts expire with the token. Withdrawn
  `x-mcp-header` mappings stop being sent. A tool result that quotes `tools/list_changed` no
  longer triggers a re-list.
- **A client's request `_meta` now reaches the upstream.** The `_meta` a client attaches to
  its `tools/call` (trace context, a vendor envelope) was dropped at the proxy. It is now
  forwarded on the upstream call made on the client's behalf, including every auto-pagination
  page and every composite step, for MCP upstreams. `progressToken` and the
  `io.modelcontextprotocol/` keys stay behind, since they describe the client's hop; a
  2026-07-28 upstream still gets min-mcp's own context keys, which win on a shared key.
  Arguments are never touched.

## [0.5.0] — 2026-11-08

### Security

- **Overlay redaction and `fields` now reach `structuredContent`.** An MCP result carries its
  payload twice, as text and as `structuredContent`, and only the text was shaped. A field an
  overlay `remove`d, such as a secret, still reached any client that reads the structured copy,
  and the result budget didn't bound it. Both copies are now shaped the same way. A structured
  copy over budget, or one a transform turns into a non-object, is dropped, and the text block
  carries the result. A passthrough tool that declares an `outputSchema` keeps its structured
  copy whatever its size, because MCP requires it and strict clients reject a result without it.
- **Credentials no longer follow a redirect to another host.** reqwest strips `Authorization`
  on a cross-host redirect but forwards every other header, and on a 307 or 308 the body too.
  A configured `X-Api-Key: ${secret}`, or an OAuth or introspection client secret, could reach
  a third party through an open redirect. Upstream, OAuth and introspection clients now follow
  redirects only within their starting origin, or from `http` to `https` on the same host, and
  report a refused redirect by naming both origins. **This can break an upstream that
  legitimately redirects off its origin**, such as a download that 302s to a CDN or a
  pre-signed storage URL; there is no opt-out yet.
- **Upstream HTTP responses are capped at 32 MiB.** min-mcp buffered whatever an upstream sent,
  so a misbehaving one could exhaust its memory. Larger responses are refused.
- **`serve --http` warns when bearer tokens are verified without an audience check.** A token
  minted for another service was accepted, which MCP forbids. Set `auth.audience` or
  `auth.protected_resource`.

### Added

- **Upstreams whose tools change are re-indexed without a restart.** The catalog used to be a
  startup snapshot: a `tools/list_changed` was only logged, with advice to restart. Now the next
  request re-lists that upstream, rebuilds search and the passthrough listing, and swaps them in
  whole, so a request in flight finishes on the catalog it started with. A 2026-07-28 upstream,
  which announces changes only to subscribers, is re-checked when its listing's `ttlMs` runs out,
  at most every 10 seconds. The startup checks still apply, to each changed upstream on its own: a
  strong overlay binding that breaks, or a tool that trips `poisoning_policy: strict`, refuses
  that upstream's new tools and keeps its last good ones serving, with an error logged and a retry
  in 30 seconds, instead of stopping the proxy. In passthrough the client
  whose request re-indexed gets `notifications/tools/list_changed`, and min-mcp now advertises
  `tools.listChanged`; other clients see the change when their cached list expires.
- **OAuth protected-resource metadata (RFC 9728).** With `auth.protected_resource`, min-mcp
  serves `/.well-known/oauth-protected-resource` without a token and names it in every 401, so a
  standard MCP client can find the authorization server on its own. MCP requires this of an
  OAuth-protected server. Tokens must then carry the resource as their audience.
- **A timed-out call to a stdio upstream is cancelled** with `notifications/cancelled`, as MCP
  requires, so the upstream stops work instead of finishing a call min-mcp already gave up on.

### Changed

- **OAuth token requests now name their resource (RFC 8707),** as MCP requires. `resource`
  defaults to the upstream's `url`; `oauth.resource` overrides it. **A token server that rejects
  the parameter will now fail on upgrade**, Azure AD's v2 endpoint among them; set
  `oauth.resource: ""` to omit it.
- **The legacy handshake offers MCP 2025-11-25,** up from 2025-06-18, and HTTP upstreams then
  receive the version the server chose in `MCP-Protocol-Version`, not the one min-mcp offered.
- **An unknown resource is error -32602 for MCP 2026-07-28 clients,** as that revision requires,
  and -32002 for older ones, whether min-mcp or the upstream found it missing. An upstream's other
  error codes now pass through, except its version and capability negotiation errors with
  min-mcp, and other failures are internal errors rather than "not found".
- **Lists may be cached for a minute.** Tool, prompt and resource lists carry `ttlMs: 60000` and
  `cacheScope: private`, so clients stop refetching them before every use.
- **`search_tools` and `get_tool_details` are marked `readOnlyHint`,** so hosts can approve them
  without asking. The three-tool surface grows from about 424 to 442 tokens.
- **rmcp 3.9.0,** up from 3.8.0.

## [0.4.0] — 2026-11-07

### Fixed

- **Densely cross-linked specs no longer exhaust memory.** Passthrough on Microsoft Graph
  reached a 165 GB footprint and was killed, because one schema could expand exponentially.
  A resolved schema is now capped at 10,000 nodes: expansion deepens one level at a time,
  keeps the deepest pass that fits, and marks what it cut with `$omitted`. Top-level fields
  always survive, and the Stripe, GitHub and NetBox schemas came out unchanged. Startup
  statistics no longer hold the whole listing in memory, and schemas over 64 KB aren't
  cached. `minmcp map` on Graph now takes 5 seconds.
- **`search_tools` puts an exact tool name first.** `GetCharges` could return
  `GetChargesCharge` above it. A query that spells a tool's name now wins, with or
  without the upstream prefix.
- **Corrected the description of Codex search.** For MCP tools it indexes top-level
  parameter names, not parameter descriptions, and returns 8 results by default.

### Changed

- **`search_tools` returns 20 results by default, up from 10.** On real agent queries over
  three held-out catalogs, models named the right tool 90.8% of the time instead of 87.5%.
  The right tool often ranks just past 10, behind near-identical siblings. Results stay
  around 2.4 KB per search.
- **Startup warns when passthrough declares over 1,000,000 tokens of tools.** Graph is
  about 335 million, so three-tool mode remains the way to serve a catalog that size.
- **Simpler search ranking.** The substring boost is removed, because it stopped helping
  once the exact-name tier existed. The short-id bias now applies only to queries of up to
  8 words, which stops it burying specific tools on long queries.
- **README leads with what deferred loading doesn't cover:** large OpenAPI specs and
  stacks without native tool search.

## [0.3.0] — 2026-11-01

### Added

- **Upstreams speak MCP 2026-07-28.** Each upstream is probed with `server/discover`
  and used statelessly if it answers: no handshake or session, `_meta` on every
  request, and `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers over HTTP. A server
  that doesn't falls back to `initialize`, so existing upstreams keep working. Before
  this, a modern-only upstream failed at startup, and with `optional: true` it was
  skipped. The agent-facing side already spoke this revision through rmcp; tests now
  pin that.
- **An upstream's `input_required` result is an error**, not an empty success.
- **Spec tools from GET operations declare `readOnlyHint`** in passthrough.
- **Double-encoded arguments are decoded.** A model that sends an object or array
  parameter as a JSON string used to get `missing_required_field` for fields it had
  supplied, and retried the same call. Such a string now becomes the declared type.
- min-mcp logs an error when skipping `optional` upstreams leaves no tools at all.

### Changed

- **Passthrough keeps tool names.** A tool is declared as `get_thing`, not
  `upstream_get_thing`; only a name two upstreams share is prefixed, on both sides.
  This renames tools, so check any client permission rules written against the old
  names. Tool ids (`upstream.get_thing`), and so scopes, overlays and audit, don't
  change.
- **Passthrough keeps tool definitions.** `title`, `annotations`, `outputSchema`,
  `icons` and `_meta` now reach the client, and descriptions are no longer capped at
  1,000 characters. An overlay that reshapes a tool's result withdraws its
  `outputSchema`.
- **Passthrough results are capped at 64,000 bytes, not 8,000**, and the truncation
  notice no longer recommends `fields`, which passthrough tools don't have. An answer
  past the old cap was unreachable. `three_tool` keeps its 8,000-byte budget.
- Corrected the README and About tool search, which overstated what platforms can't
  do, and added what a proxy costs.

## [0.2.3] — 2026-10-31

### Security

- **rustls-webpki 0.103.15 → 0.103.16** for
  [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382)
  (certificate verification may accept distrusted intermediates). It sits on the
  TLS path of every outbound HTTPS connection, so upgrade from the 0.2.2 binaries.
- **webpki-root-certs 1.0.9 → 1.0.11** for
  [RUSTSEC-2026-0383](https://rustsec.org/advisories/RUSTSEC-2026-0383)
  (bundled roots allow trust in distrusted emSign intermediates).
- **tokio 1.53.2 → 1.54.1** for
  [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386)
  (`AsyncFd::new` and related constructors violate I/O safety).

### Changed

- Dependencies: rmcp 3.5 → 3.8, hyper-rustls 0.27.9 → 0.27.10, serde_json
  1.0.151 → 1.0.154, jaq-core 3.1.1 → 3.1.2, jaq-std 3.0.3 → 3.0.4, and a full
  lockfile refresh of everything else.

## [0.2.2] — 2026-10-15

### Added

- **A failed composite says what already happened.** It used to return
  `workflow "x" failed at step "y"`, and the natural recovery — re-run it —
  repeats every write that committed. It now returns `WORKFLOW_FAILED` with the
  failed step and whether it reached the upstream (`not_run` / `failed` /
  `unknown`), each completed step with its effect (`read` / `write`) and
  extracted outputs, the steps that never ran, and a `fix` that says a re-run is
  safe only when it is.
- **`args_mac` on audit `call` lines** when `log_hmac_key` is set: a keyed
  fingerprint of the call's arguments, so an incident review can tell *which*
  call it was without the log holding the arguments. `minmcp audit-args`
  computes it for arguments you suspect.
- **Report-only scopes and rate limits** (`scopes.report_only`,
  `rate_limits.report_only`): evaluate without enforcing, and log
  `would_deny` / `would_rate_limit` for what enforcement would refuse — the
  rollout step before default-deny. Overlay `rate_limit`s still enforce.
- **`minmcp access`**: per scope, the tools and composites it reaches; tools and
  composites no rule grants; how a request is identified and what one without identity gets;
  limits and audit posture; and a warning for each way the deployment is more
  open than it may look. `--strict` exits non-zero on any warning.

### Changed

- **A failed composite's error is now JSON.** Anything matching on the old
  `workflow "x" failed at step "y": …` text should read the `WORKFLOW_FAILED:`
  report instead (`failed_step.error` holds the step's error, capped at 2,000
  bytes).
- Dependencies: rmcp 3.4 → 3.5, hyper 1.11 → 1.12, tokio-rustls 0.26.5 →
  0.26.6, tokio 1.53.1 → 1.53.2.
- **rustls 0.23.45 → 0.23.46** for RUSTSEC-2026-0346 through -0349 (session
  secrets in `Debug` output, ECH and ServerHello downgrade issues, unbounded
  Brotli certificate decompression).

## [0.2.1] — 2026-10-03

### Added — crates.io

- **Published to crates.io**: `cargo install min-mcp` installs a tagged
  release instead of `cargo install --git`'s tip of `main`. The package is
  trimmed to the source plus README, licence, notices and changelog — no tests,
  fixtures, examples, docs or CI files.
- The release workflow publishes the crate on a version tag, after the full
  per-platform gate passes, via crates.io trusted publishing (GitHub OIDC), so
  no registry token is stored in the repo. It refuses a tag that does not match
  `Cargo.toml`'s version.

### Changed

- **rmcp 3.3 → 3.4**: `ServerInfo` is deprecated in favour of `ServerConfig`
  (both aliases for `InitializeResult`), so `get_info` is renamed to match.
  A deprecation rather than a break, but CI treats warnings as errors, so the
  dependency bump could not land as a lockfile-only change.

### Added

- **Tamper-evident audit** (`log_hmac_key`). The audit log says who called what;
  on its own it is a text file, and anyone who can write to it can rewrite or
  delete a line with nothing to show for it. With a key set, every line carries
  a `seq` and an HMAC chaining it to the previous one.
  - `minmcp audit-verify --file … [--key … | --config …]` re-derives the chain,
    names the first line that fails, and **exits non-zero** so it can gate a job.
  - **Altering** a line breaks its MAC and every later one, since each covers
    its predecessor. **Deleting** one leaves a gap in `seq` and breaks the
    following line, so removing a record is not quiet either.
  - A restart **resumes** the chain instead of starting a second at seq 1
    mid-file, which verification would otherwise read as tampering.
  - Refuses to start if the key is set without `log_file` (nothing to sign), or
    if asked to append signed lines to a log that already has unsigned ones —
    chaining onto those would imply they had been protected.
  - **Why a key rather than a plain hash chain:** a bare chain is recomputable
    by whoever rewrote the log, so it detects corruption, not tampering. The key
    belongs in `${vault:…}` or a mounted secret, not the config.
  - Does not cover an attacker holding the key, or truncation of the tail — a
    remaining prefix is internally consistent. Detecting that needs an external
    record of the log's extent, which shipping to a SIEM provides.

### Changed

- **jaq 1.x → 3.x** for the overlay `response.jq` escape hatch. 2.x folded
  `jaq-interpret` and `jaq-parse` into `jaq-core` and moved the JSON value type
  out to `jaq-json`, so four crates became three and the whole compile/run path
  was rewritten. Behaviour is unchanged — same programs, same best-effort
  contract (a program that fails to parse, compile or run leaves the payload
  alone), same per-program compile cache.
  - **jaq's own example would let an overlay kill the proxy.** It pipes results
    through `unwrap_valr`, which calls `std::process::exit` on a jq `halt`. A
    `halt` in an overlay program — a config typo, or a copied snippet — would
    have taken the server down. The raw result is matched instead, so a halt
    joins every other failure on the best-effort path. There is a regression
    test, which kills the suite outright if this ever comes back.
  - Net +7 crates. `jaq-std` 3.x gates its extra builtins on all five of its
    features at once, so declining `time` (and ~11 crates including a timezone
    database) would also decline `regex` — and `test`/`capture`/`sub` are what
    an overlay reshaping a payload actually uses. Kept the defaults.
  - The Dependabot `ignore` entry for `jaq-*` is removed: it existed only until
    this port was done.

## [0.2.0] — 2026-09-20

### Security — rustls advisory

- **rustls 0.23.44 → 0.23.45**, for
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285)
  (published 2026-09-14): TLS 1.3 handshake messages incorrectly accepted
  across encryption level boundaries, 5.3 medium. rustls is min-mcp's TLS
  everywhere — the `serve --http` listener including mutual TLS, and every
  outbound connection to an upstream, an IdP, or Vault.
  Caught by the `cargo audit` job, which is exactly the case it was added for:
  an advisory published against a dependency that had not changed. Nothing in
  this repo moved; the advisory came to us.

### Added — token revocation

- **Token revocation via RFC 7662 introspection** (`auth.introspection`). A
  signature and an unexpired `exp` prove a token was *issued* and has not
  lapsed; neither can say it was revoked since. JWKS rotation withdraws a key,
  killing every token it signed — this refuses one.
  - `active: false` is a 401. A response missing `active` is treated as **not
    live**: it is the only field RFC 7662 requires, and defaulting the other way
    would let a malformed response grant access.
  - Verdicts are cached (`cache_ttl_s`, default 60), so **the TTL is the
    revocation latency** — a revoked token works for at most that long. Never
    cached past the token's own `exp`, and the cache is bounded.
  - `fail_open` is **off by default**: an unreachable endpoint refuses the
    request. A revocation check that serves traffic when the authority is
    unreachable is advisory, not a control. Turning it on trades revocation for
    availability during an outage.
  - Cache keys are a hash of the token, never the token, since the map outlives
    the request.

### Changed — one HTTP stack, and the Origin check delegated

- **reqwest 0.12 → 0.13, unifying the dependency tree.** vaultrs already pulled
  0.13, so both majors were being compiled into the binary. One HTTP stack now:
  **266 packages, down from 277** — reqwest 0.12 itself plus the ten crates only
  it pulled, including the `quinn` HTTP/3 stack and `webpki-roots`. No `aws-lc`,
  `native-tls` or `openssl` anywhere in the tree, before or after.
  - The feature is `rustls-no-provider`, not `rustls`: in 0.13 `rustls` implies
    `aws-lc-rs`, which needs NASM on Windows x86-64 — the C toolchain this
    project pins `ring` to avoid. (`form` and `query` also moved behind their
    own features.)
  - "No provider" means the process default, and building a client **panics**
    when there is none. That install now lives in one place
    (`crate::crypto::install_provider`) and is called from every site that
    builds a client. Putting it in `main` is not sufficient and was tried: a
    unit test never runs `main`, so 19 tests panicked on the first client they
    built. Three crates have now hit this exact failure — vaultrs, jsonwebtoken
    11, and reqwest 0.13 — so the shared install replaces the Vault-only one.
  - **Outbound TLS now verifies against the OS trust store**
    (`rustls-platform-verifier`) rather than a bundled root set. For an upstream
    with a private CA this means the certificate must be trusted by the host,
    which is usually what an operator already expects; it is a behaviour change
    either way. Smoke-tested against a real HTTPS endpoint, since every upstream
    fixture in the suite is deliberately offline and cannot exercise it.

### Fixed — secrets

- **`${vault:…}` panicked the process instead of resolving a secret.** vaultrs
  is built with `rustls-no-provider` so it shares the `ring` provider already in
  the tree rather than dragging in aws-lc; "no provider" means it takes the
  process default, and reqwest *panics* while building its client when none is
  installed. Nothing installed one, so every Vault reference aborted min-mcp —
  the feature could not work at all, on any path that reached it. A provider is
  now installed on the Vault path (once, and only when Vault is actually used).
  Found by testing it: the credential path had no coverage precisely because it
  needed a Vault to talk to.

### Added — upstream concurrency and dependency auditing

- **`max_concurrent_calls`** (default 256, `0` disables) — a ceiling on tool
  calls in flight to upstreams at once, across every caller and both transports.
  This closes the gap `http.limits.max_in_flight` was documented as *not*
  covering: that permit is released when the SSE stream is handed back, before
  the tool runs, so it bounds request handling rather than upstream work.
  Nothing previously bounded the connections, sockets and buffers a burst of
  calls actually costs. The slot is held across the upstream call only — never
  across caching, shaping or a pagination follow-up, which would let a call wait
  on a slot its own parent holds.
- **Dependency advisories in CI** (`.github/workflows/audit.yml`) — `cargo
  audit` on dependency changes, on push to `main`, and weekly, because
  advisories are published against dependencies that have not changed. A yanked
  `chacha20` reached this tree through `rmcp → rand` and was caught only because
  `cargo publish --dry-run` happened to warn; nothing in the gate would have
  found it, and release binaries are built from that lockfile. Vulnerabilities
  and yanked crates fail; `unmaintained` stays a warning, since it is a
  maintenance signal rather than an exploitable flaw and is usually not ours to
  fix. Plus a Dependabot config for grouped weekly updates.

### Added — caller identity and poisoning enforcement

- **Rate-limit buckets key on `Caller::rate_key()`, not the audit label.** The
  two answer different questions for a caller nobody named: `anonymous` is the
  right word for an audit line and the wrong key for a bucket, where it charged
  every unnamed caller to one budget. The key is now the subject, else what the
  connection knows (the client certificate's fingerprint under mutual TLS, else
  the peer address), else `anonymous`. The fallback is a bucket key only — it
  never reaches an audit line and never grants a scope, because it names a
  socket rather than a person.

  This is an improvement, not a cure, and it changes how limits are spent:
  callers that previously shared one `anonymous` bucket now get one each, so
  aggregate throughput can rise where a deployment was relying on that shared
  bucket as a global cap. It still does not separate callers behind one gateway
  — they share a peer address — so the startup warning stays, now describing the
  fallback rather than claiming a single shared bucket.
- **`poisoning_policy`** decides what the SERVER does about a tool whose name or
  description trips a tool-poisoning rule, which until now was only ever
  *reported* by `minmcp lint`: `warn` (default) names each flagged tool and
  serves it, `strict` refuses to start, `off` skips the check. The rules are
  factored out of `lint()` so they resolve no schemas — `minmcp lint` is opt-in
  precisely because resolving every schema is O(tools), and the startup check
  reads names and descriptions only. One rule set, two callers, so a tool the
  linter flags and a tool the server refuses can never disagree.

### Added — transport hardening

- **TLS on the listener.** `http.tls.cert_file` / `key_file` terminate TLS in
  `serve --http` itself; the banner reads `https://`. A certificate that cannot
  be read, parsed, or matched to its key fails at **startup**, not per
  connection. Paths resolve relative to the config file, like `spec:`.
- **Mutual TLS.** `http.tls.client_ca_file` requires every connection to present
  a client certificate chaining to that CA, closed during the handshake if not.
  This authenticates the *channel*, not the caller: it is what makes
  `auth.trusted_headers` safe to believe, by enforcing that the gateway is the
  only route to the port instead of assuming it from network policy. Being a
  real authentication boundary, it also satisfies the non-loopback bind guard.
- **Request caps.** `http.limits.max_body_bytes` (default 1 MiB) refuses an
  oversize body with 413 whether or not it declares a length, buffering nothing
  past the cap (the value is handed to rmcp, whose own 4 MiB default would
  otherwise silently override any larger setting);
  `http.limits.max_in_flight` (default 256) bounds requests
  the MCP service is inside at once across all connections, queueing rather than
  failing past it. It bounds request *handling*, not concurrent upstream calls:
  the permit is released when the response future resolves, and an SSE reply
  resolves before the tool runs (measured — with a cap of 1, three concurrent 4s
  calls still finish in ~4s). Upstream concurrency is governed by rate limits,
  `timeout_s` and `breaker`.
  Both are validated at startup — 0 is rejected rather than accepted as "hang
  every request forever".
- **Connection deadlines**, so a client that opens sockets and sends nothing
  cannot pin tasks and descriptors indefinitely — the one allocation
  `http.limits` cannot bound, since no request exists to count. A TLS handshake
  gets 10s; a request head gets 30s on either scheme. The two differ on purpose:
  hyper applies the head deadline to *every* request on a connection, so it is
  also the idle keep-alive timeout, and reusing the handshake's 10s there would
  drop connections whenever an agent paused to think, charging a fresh TCP (and
  TLS) handshake to the next tool call. A long-lived SSE stream is unaffected —
  the deadline is on reading a request, not on writing a response.
- **Three tool-poisoning lint rules** — `hidden_text` (zero-width characters,
  bidi overrides, tag characters in a name or description),
  `model_directed_instruction` ("ignore previous instructions", "do not tell the
  user"), and `secret_solicitation` (a local credential artifact like
  `~/.ssh/id_rsa` that a remote tool cannot need). Tuned against real specs: all
  three fire zero times across Stripe (589 ops) and GitHub (1,216 ops). Matching
  credential *nouns* instead of artifacts flagged 18 GitHub tools, every one a
  false positive, which is why the rule matches paths.

### Changed — hardening

- `serve --http` warns at startup when rate limits are configured but nothing
  supplies a caller subject. Buckets key on the subject, so a gateway sending
  `trusted_headers.scopes` without `trusted_headers.subject` gave authenticated
  callers with distinct scopes a single shared bucket — one noisy tenant
  rate-limiting everyone. The behaviour is unchanged and documented; it is now
  visible instead of silent.
- `serve --http` warns when binding a non-loopback address in plaintext, where
  bearer tokens and gateway identity headers cross the network in the clear.

### Security — hardening

- TLS and the request caps close two of the three gaps the security notes listed
  as "not built". The remaining one — per-tenant isolation in a single process —
  stays deliberate: run one process per tenant. Session-identity binding is also
  still absent, but scopes always come from the current request's token, never
  from session state, so a session id carries no privilege.

#### Dependencies

`rustls`, `tokio-rustls` and `tower` become direct dependencies. All three were
already in the tree (reqwest and rmcp pull them), so no new third-party code is
introduced. rustls is pinned to the **`ring`** provider with
`default-features = false`: its default feature set selects `aws_lc_rs`, which
needs a C toolchain the Windows release build does not have.

### Added — the control layer for running behind a gateway

- **Per-request caller identity over HTTP.** With `auth:` configured, each
  request is authenticated on its own — `Authorization: Bearer` validated by the
  configured verifier, or identity headers from a trusted gateway
  (`auth.trusted_headers`) — and sees only what its scopes grant. One `serve
  --http` now serves many callers with different surfaces. A request with no
  identity is 401 with a `WWW-Authenticate` challenge unless
  `auth.allow_anonymous`. `auth.subject_claim` (default `sub`) names the caller.
- **Rate limits.** `rate_limits.per_caller` / `per_tool` (token buckets keyed by
  the caller) and overlay `rate_limit` (one tool across all callers). A refused
  call is a `RATE_LIMITED` isError result with a retry-after.
- **Audit stream.** Every NDJSON line carries `caller`; a `call` adds
  `latency_ms` and `result_bytes`; `rate_limited` events are logged. `log_file:
  stderr` sends the stream to stderr for container log shippers.
- **Secret references.** `${env:X}`, `${file:/run/secrets/x}`, and
  `${vault:path#field}` (HashiCorp Vault / OpenBao KV v2 via `vaultrs`; token,
  AppRole, or Kubernetes login with re-login on 403; cached `secrets.cache_ttl_s`)
  everywhere a credential appears, including `user_supplied` sources and a spec
  upstream's new `api_key`. Resolved secrets are `SecretString`s.
- **Upstream health.** A stdio upstream that exits is respawned on the next call
  (crash-loop guard: one start per second); an expired remote MCP session (404)
  is re-initialized and the request retried; `tools/list_changed` flags the
  upstream in `inspect` as `upstreams_stale`.
- `examples/enterprise.yaml`, an annotated deployment config.

### Changed

- **The `Origin` check is rmcp's now, not ours.** `origin_allowed()` was a
  hand-rolled ~40-line validator; rmcp 3.x does RFC 6454 normalisation itself,
  so the rule is expressed as data (`LOOPBACK_ORIGINS`) and the matching is the
  SDK's. This is the same class of duplication that let the request-body cap
  silently keep rmcp's 4 MiB default instead of the configured one — our own
  copy of a transport mechanism, which upstream fixes never reach.

  Behaviour is preserved, verified against a running server: an absent Origin
  is allowed (every non-browser client sends none), loopback is allowed on any
  port and either scheme, `null` is allowed, and a cross-origin POST is refused
  with 403 — including the near-misses a suffix check would let through
  (`localhost.evil.example`, `127.0.0.1.evil.example`).

  One case is now stricter: `http://::1`, an unbracketed IPv6 literal, was
  accepted and is now a 400. It is malformed per RFC 3986 and no browser emits
  it, so this is a tightening rather than a regression.

  The old unit test is replaced by end-to-end tests through a real server. A
  unit test of our own matcher could not catch the allow-list being wired up
  wrong, which is now the only way this can break.


- **The surface is shared, not locked.** The catalog, index, schemas, and
  backends are read concurrently; per-call state sits behind small locks never
  held across an upstream call; the stdio client multiplexes requests by id; the
  runtime is multi-threaded. A slow upstream call now blocks only its own
  caller, instead of every session.
- `--allow-remote` is no longer needed for a non-loopback bind when `auth:`
  makes every request authenticate. A non-loopback bind now actually serves
  remote clients: rmcp's loopback-only `Host` allow-list (which 403'd every
  non-loopback `Host`) is disabled for such binds, and the `Origin` check is
  kept under `--allow-remote` but dropped when identity is enforced.
- A JWKS set refreshes itself on an unknown `kid` and every ten minutes
  (single-flight, at most once a minute), so an IdP key rotation no longer
  means 401s until restart, and a withdrawn key stops being trusted.
- `inspect` reports `upstreams_stale`.

### Fixed — from a review of the control layer

- **Audit commands no longer need the identity provider or Vault.** `build()`
  fetched JWKS and logged in to Vault for *every* subcommand, so a config with
  `auth.jwks_url` or `secrets.vault` made `inspect` / `map` / `lint` / `search`
  (and stdio `serve`, which never validates a token unless `--jwt` is given)
  fail wherever those services were unreachable. The verifier is now built only
  when a token will actually be validated, and Vault connects on the first
  `${vault:…}` reference that is really reached.
- **A refused call no longer spends the caller's wider budget.** The per-caller
  bucket was charged before the per-tool and overlay buckets were consulted, so
  hammering one rate-limited tool locked the caller out of every other tool.
  Tiers already charged are refunded when a later one refuses.
- **A scoped-out passthrough tool no longer leaks its id.** Calling a hidden
  tool by its exposed name resolved the name first and answered `unknown
  tool_id "up.GetX" — did you mean …`, handing the caller the canonical id and
  its neighbours; it is now shaped exactly like a tool that does not exist.
- **A request that carries no caller identity is refused** when identity is
  enforced, instead of falling back to the process identity (which may hold
  broader scopes than any real caller).
- **A dying stdio upstream fails its in-flight call immediately.** A request
  that registered between the reader draining its waiters and the child's pipe
  closing waited out the full deadline for a reply that could never arrive.
- **Concurrent recovery is single-flight.** Two callers hitting an expired
  remote MCP session each re-initialized, and one cleared the other's fresh
  session id; the same for OAuth token refresh. A healthy call now takes no
  lock a recovery could be holding, and a respawn no longer blocks callers from
  reading the live connection.
- SSE replies match their request id by the same tolerant rule the stdio client
  uses, so a server echoing `"7"` for `7` is matched rather than falling
  through to the first result-bearing frame.

### Security

- **HTTP serving is loopback-only.** `serve --http` refuses a non-loopback
  bind (`0.0.0.0`, a LAN address) unless `--allow-remote` is passed. The
  transport has no inbound authentication and one scope set per process, so a
  reachable port handed every client this process's upstream credentials — and
  the CLI help said "binds localhost" while binding whatever it was given.
- `auth.audience` / `auth.issuer` — optional `aud` / `iss` checks on caller
  JWTs. Both were unchecked, so a token minted for another service validated.
- `--jwt` can be supplied as `MINMCP_JWT`, keeping the token out of argv.
- The JWKS fetch at startup is bounded (30s), like the OAuth token fetch.

### Fixed

- **Number literals survive every path.** serde_json's `arbitrary_precision`
  is on: a 128-bit id or a 23-digit decimal is no longer rewritten through f64
  by the spec envelope (default `json`), `fields` projection, overlay
  `response` transforms, or the pagination merge. The MCP path's lexical
  compactor already guarded this; the other paths did not. (jq programs still
  compute in f64, as jq does.)
- An MCP upstream's transport failure (subprocess died, remote non-2xx) reached
  the agent as a JSON-RPC protocol error, while a spec upstream's identical
  failure was an `isError` result. Both are now `UPSTREAM_ERROR` results with
  the write-safety guidance, so breaker, cache-bust, and error hints apply
  alike.
- A request body declaring form-encoding before JSON showed the JSON schema
  but was sent form-encoded: schema and encoding now pick the same media type.
- Protocol error messages carried only the outermost context; the cause chain
  is included.
- A transient `accept()` failure ended the HTTP server; it is logged and the
  loop continues.
- `search_tools` with `k: 0` reported "no matches"; it now uses the default.
- Composite tools hidden by scopes from `search_tools` were still reachable via
  `get_tool_details` / `call_tool`; the three now agree.
- The duplicate-upstream error printed runs of literal spaces; the `${VAR}`
  and missing-`command` errors named the wrong thing.

### Changed

- **Config is strict.** Unknown or misspelled keys anywhere in the file are a
  startup error naming the key (they were silently ignored). Duplicate overlay
  `tool`s and workflow `id`s, and an upstream setting more than one of
  `command` / `url` / `spec`, are rejected too.
- `inspect` / `map` report `"mode": "three_tool"` (the config spelling)
  instead of the Rust variant name `"ThreeTool"`.
- `MINMCP_LOG=trace` is accepted.
- jq programs are compiled once per process instead of on every call.
- Searches no longer serialize on the usage prior, the audit line's size
  measurement is skipped when no sink is configured, and a per-request params
  clone on the HTTP upstream's hot path is gone.
- One poison-tolerant lock helper (`crate::sync`) replaces three copies and
  ~15 inline spellings; `tests/common` replaces per-suite copies of the fixture
  tokens and spawn helpers, and the HTTP suite's hardcoded ports (a real
  cross-test race) are now OS-assigned.
- `rust-version = "1.91"` declares the MSRV; release binaries are stripped and
  built with `codegen-units = 1`.

### Added

- `optional: true` on an upstream — skip it with a warning when it can't be
  spawned, connected, or listed, instead of failing the whole proxy.

### Docs

- Transports: the claim that every request runs on its own task is corrected —
  surface requests are serialized behind one lock, and `timeout_s` is the
  mitigation. The HTTP transport's no-auth, per-process-scope model is stated.
- Configuration: the examples list no longer names a file that isn't shipped.

## [0.1.1] — 2026-08-12

### Search, rebuilt on measurement

- **BM25 core replaced** by the [`bm25`](https://crates.io/crates/bm25) crate (the
  engine `openai/codex` uses for its tool search), at the crate's default
  parameters — which beat our previous hand-tuned constants on the recall harness.
- **Convention-aware tokenizer.** Identifiers split on camelCase, snake_case,
  kebab-case, dots, slashes and acronym runs *before* stemming. Previously
  snake_case tool names — most of the MCP ecosystem — indexed as single opaque
  tokens (`read_file` → `read_fil`) and were unfindable by natural queries;
  fixing it measured +15 points recall@1 on a snake_case server.
- **Flat indexing.** Field weighting by repetition (id ×3, summary ×2) measured
  worse than no weighting and was removed.
- **Usage prior counts successes only.** A tool can no longer rise in search
  ranking by being called and failing — previously preflight rejections and
  upstream errors all counted as "usage".
- **`shadow: true`** — score alternative retrieval configurations against real
  traffic without serving them, logged per call as NDJSON `shadow` events. The
  instrument that produced every claim above, shipped so the claims can be
  re-checked on your workload.
- Measured and **not** shipped, with numbers in
  [docs/measurements.md](docs/measurements.md): schema/parameter-text indexing
  (dilutes single-API corpora), embedding retrieval (significant regression on
  verbatim queries), naive RRF fusion (poisoned by zero-signal lexical lists),
  and larger description caps (upstream brevity, not our caps, is the
  constraint).

### Fixed

- **MCP/HTTP results are byte-faithful by default.** `result_format` now defaults
  per upstream kind: `raw` for MCP/HTTP upstreams (their bytes are not ours to
  rewrite — compacting a pretty-printed `read_file` result mangled the file's
  real formatting and broke whitespace-sensitive `error_hints`/`verify`
  matchers), `json` for spec upstreams (min-mcp builds that envelope, so
  compacting stays free and safe). `result_format: json` remains the opt-in for
  MCP servers whose results are JSON payloads rather than documents.
- `Origin: http://[::1]` (bare IPv6 loopback, no port) was refused by the HTTP
  transport's DNS-rebinding check — the port stripper cut inside the literal.
- A timeout or transport failure on a pagination *follow-up* page discarded all
  already-fetched pages as a protocol error; it now stops pagination and returns
  the partial list with the PAGINATION notice.
- An MCP result shaped like `{"status":…,"body":…}` was mistaken for the spec
  envelope, so projections and workflow outputs silently ran against `body`
  only. Envelope unwrapping is now gated on the upstream actually being a spec
  backend, not on result shape.

### Docs

- New [About tool search](docs/about-tool-search.md): what Claude and Codex now
  do natively, verified against primary sources, and the four places their
  limits bite. The standalone mcp-compressor comparison is folded in as a
  section — same measured record, framed as the proxy generation the platforms
  absorbed — and its page retired. README reframed accordingly: fixing leads,
  minification supports.
- Filters documented as a search-quality lever, not only access control.

## [0.1.0] — 2026-08-09

First public version. A minifying proxy for MCP servers and OpenAPI specs:
your agent sees three tools instead of every upstream's catalog, and you can
patch the tools you don't own on the way through.

### Surface

- **`three_tool` mode (default)** — `search_tools` (BM25 over every upstream
  tool), `get_tool_details` (full schema on demand), `call_tool` (routes to the
  owning upstream, with optional GraphQL-style `fields` response projection).
  Constant ~424 tokens regardless of upstream size.
- **`passthrough` mode** — declare every tool by name, for surfaces small enough
  that three meta-tools cost more than the catalog. The startup banner tells you
  when you're in that regime.
- **Three upstream kinds** — MCP server subprocess, remote MCP server over
  Streamable HTTP, and a mounted OpenAPI spec (pure-Rust converter, body
  encoding chosen from the spec's declared media type).
- **Federation** — many upstreams, one search index, still three tools.
- **Staged schema minification** in `get_tool_details`: over-budget schemas
  degrade prose → structure-only → depth-pruned with explicit elision counts,
  so every field *name* survives. No blind truncation.
- **Near-miss suggestions** on an unknown tool id.
- **Prompts and resources passthrough**, namespaced and scope-gated, plus
  min-mcp's own `minmcp://tools` source-map resource.

### Fixing tools you don't own (overlays)

- Patch descriptions, and the input schema by dotted path: `required`,
  `example`, `enum`, `type`, `format`, `hide`, and `user_supplied` (strips a
  field from the agent's schema and injects it from the environment, so it
  can't be fabricated).
- **Errors as continuation prompts** — `error_hints` with a `field:` pointer
  render a structured `{field, allowed_values, fix}` error; `retryable:` gives
  an explicit transient/permanent signal.
- **`preflight`** — local required/enum validation before the upstream call,
  **on by default**, container-aware, with a per-tool opt-out.
- **Request shaping** — `defaults`, per-endpoint `headers` with `${ENV}` and
  `{{uuid}}`/`{{now}}`/`{{iso8601}}`/`{{hash}}` generators.
- **Response shaping** — declarative `remove`/`rename`/`set`/`keep` plus a jq
  escape hatch; auto-`paginate` follows a cursor and concatenates pages.
- **`timeout_s`** — per-tool call deadline; on expiry the agent is told the
  operation may or may not have completed, so a write is never blindly retried.
- **`breaker`** — per-tool circuit breaker (closed → open → half-open probe).
  While open, calls are refused locally with a recovery prompt instead of the
  agent burning turns on a tool that fails identically every time.
- **Drift-checked bindings** — `authored_sha` pins the schema an overlay was
  written against; `binding: weak|strong` chooses fail-open or fail-closed.
- **`search aliases`** — make a badly-named tool findable without changing its
  id.
- **Composites** — a `workflows:` entry runs a fixed multi-step chain as one
  tool, threading each step's outputs into the next.

### Visibility and auth

- Static `filters:` (include/exclude whole APIs or tool families, for everyone)
  and per-caller `scopes:` derived from a validated JWT (**HS256, RS256,
  JWKS**). A scoped-out tool is never listed, searched, callable, or visible in
  the source map.
- Per-upstream auth headers with `${ENV}` expansion, and **outbound OAuth**
  (client-credentials) for OAuth-protected upstreams.
- Path-parameter injection hardening: agent-supplied path params are strictly
  segment-encoded, so `..` or `/` cannot reach a different endpoint.
- HTTP serving validates **both** DNS-rebinding headers — `Host` (via rmcp) and
  `Origin` (loopback-only when present).

### Results

- **Compact JSON by default** on every path: the spec envelope embeds `body` as
  JSON rather than an escaped string, and MCP text results are compacted
  lexically (whitespace outside strings only — number literals pass through
  byte-for-byte). `result_format: raw` opts out per upstream.
- **Opt-in idempotent-read cache** (`read_cache_ttl_s`) for spec `GET`s,
  `readOnlyHint` tools, or overlay `cacheable: true` — canonical (key-order
  insensitive) cache keys, write-through invalidation, and shaping re-applied
  per call so a hit still honours that call's `fields`.

### Tooling

- `minmcp serve` (stdio or `--http`), `inspect`, `map` (source map, `--diff` for
  drift), `verify` (run overlay checks against the live upstream — a CI gate),
  `lint` (best-practice smells with per-rule stats), and `search` / `help` /
  `call` mirroring the three tools from the shell.
- NDJSON observability (`log_file`) and leveled logging via `MINMCP_LOG`.

### Not in this version

Field *addition* for prose-only bodies, async-poll and interactive-OAuth
overlays, and a `result_format` beyond `json`/`raw` (a markdown-table format is
measured and pending a comprehension gate — see
[docs/about-toon.md](docs/about-toon.md)).

### Measured, then removed

`hotset` (usage-promoted working set), `pd` (uniform progressive disclosure),
and a TOON result encoder were all built, benchmarked, and deleted for losing
to the shipped defaults. See [docs/measurements.md](docs/measurements.md).
