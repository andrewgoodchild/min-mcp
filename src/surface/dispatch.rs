//! The call path: visibility, rate limits, preflight, cache, headers, the
//! upstream call, pagination, response shaping, error hints, audit.

use std::time::Instant;

use super::*;
use crate::gate_core::{clear, Cleared, Verdict, Visible};

use crate::backend::Reach;

/// Stands for every tool a caller can't call, in rate limits. One name for them
/// all: the ids are the caller's own words, and a bucket for each would let it
/// fill the table, or start a new limit with every guess.
const UNSEEN: &str = "tools it can't call";

/// How much of an id nobody may recognize goes into the log.
const LOGGED_ID_MAX: usize = 200;

fn rate_limited_result(what: &str, retry_in_s: u64) -> Value {
    text_result(
        format!(
            "RATE_LIMITED: {what} — retry in ~{retry_in_s}s. Do not retry before then; \
             batch the work or use a different tool meanwhile."
        ),
        true,
    )
}

/// A call refused before anything was sent upstream.
fn not_sent(result: Value) -> Result<(Value, Reach)> {
    Ok((result, Reach::NotSent))
}

/// An overlay's `headers` for one request, its generators resolved against that
/// request's arguments. `{{hash}}` is only worth serializing them for when a
/// header uses it.
fn request_headers(templates: &[(String, SecretString)], args: &Value) -> Vec<(String, SecretString)> {
    let args_hash = if templates.iter().any(|(_, v)| v.expose_secret().contains("{{hash}}")) {
        // canonical (key-order-insensitive), matching the cache key: a retry
        // that reorders JSON keys must produce the SAME idempotency key, or the
        // upstream's dedup never fires
        format!("{:016x}", fnv1a(&cache::canonical_args(args)))
    } else {
        String::new()
    };
    templates.iter().map(|(k, v)| (k.clone(), resolve_generators(v.expose_secret(), &args_hash).into())).collect()
}

/// The `call` line of a call that was sent. One nobody waits for any more, since
/// the client cancelled it, still gets its line: it may have taken effect.
struct CallLine<'a> {
    surface: &'a Surface,
    caller: &'a Caller,
    started: Instant,
    /// Set while the call is out; taken when it ends as calls do.
    fields: Option<Value>,
}

impl Drop for CallLine<'_> {
    fn drop(&mut self) {
        if let Some(mut fields) = self.fields.take() {
            fields["is_error"] = json!(true);
            fields["cancelled"] = json!(true);
            fields["latency_ms"] = json!(self.started.elapsed().as_millis() as u64);
            self.surface.log_event(self.caller, "call", fields);
        }
    }
}

impl Surface {
    /// `meta` is the client's request `_meta`, as [`crate::modern::forward_meta`]
    /// left it, for the upstream call made on the client's behalf.
    pub(super) async fn dispatch(
        &self,
        caller: &Caller,
        tool_id: &str,
        arguments: Value,
        fields: &[String],
        meta: Option<&Map<String, Value>>,
        ask: Option<&Ask>,
    ) -> Result<Value> {
        Ok(self.dispatch_reach(caller, tool_id, arguments, fields, meta, ask).await?.0)
    }

    /// [`Self::dispatch`], plus whether the call reached the upstream — set
    /// where each refusal, timeout or answer happens, for a composite's
    /// failure report.
    pub(super) async fn dispatch_reach(
        &self,
        caller: &Caller,
        tool_id: &str,
        arguments: Value,
        fields: &[String],
        meta: Option<&Map<String, Value>>,
        ask: Option<&Ask>,
    ) -> Result<(Value, Reach)> {
        let started = Instant::now();
        // One catalog for the whole call: the definition, its schema, headers
        // and injected fields must all come from the same one, or a re-index
        // landing mid-call could pair a tool with another version's overlay.
        let cat = self.cat();
        let Some(visible) = cat.def(tool_id).cloned().and_then(|t| self.may_call(caller, tool_id, t)) else {
            let exists = cat.def(tool_id).is_some() || self.workflow_by_id.contains_key(tool_id);
            if let Some(limited) = self.refuse_unseen(caller, tool_id, exists) {
                return not_sent(limited);
            }
            return not_sent(text_result(
                format!(
                    "unknown tool_id {tool_id:?} —{} {}",
                    self.suggest_near_misses(caller, tool_id),
                    self.recovery()
                ),
                true,
            ));
        };
        let t = visible.tool().clone();
        let (idx, read_only) = (t.upstream_idx, t.read_only);
        // One overlay lookup for the whole call path: limits, the guards below,
        // the response transform, and the cache all read from this.
        let overlay = self.config.overlay_for(tool_id);
        // Rate limits — after visibility (a limited caller learns nothing about
        // hidden tools), before any work. A refusal is a continuation prompt.
        if let Some((what, retry_in_s)) = self.rate_limited(caller, tool_id, overlay) {
            self.log_event(caller, "rate_limited", json!({"tool_id": tool_id, "limit": what, "retry_in_s": retry_in_s}));
            return not_sent(rate_limited_result(&what, retry_in_s));
        }
        // External authorizer, if one is configured: after visibility (a tool
        // the caller cannot see is never described to it) and rate limits (a
        // flood never reaches it); before the cache (a cached answer must still
        // be authorized) and before defaults and injected values (it sees what
        // the agent asked, and a secret never leaves the proxy). One round trip
        // per call; a pagination follow-up is the same call.
        let (cleared, authz) = match self.authorize(caller, visible, tool_id, &arguments, meta).await {
            Ok(yes) => yes,
            Err(refusal) => return not_sent(refusal),
        };
        // Over the arguments as the CALLER sent them, before defaults and
        // injected secrets, so an operator can reproduce it with `audit-args`.
        let args_mac = self.args_key.as_ref().map(|k| k.mac(&canonical_args(&arguments)));
        // Everything overlay-derived, from ONE lookup: preflight override (global
        // default is ON — a local structured error beats a raw upstream dump),
        // per-tool timeout + breaker, request defaults, and pagination config.
        let mut arguments = arguments;
        if let Some(o) = overlay {
            for (path, val) in &o.defaults {
                crate::project::set_default(&mut arguments, path, val.clone());
            }
        }
        let preflight_on = overlay.and_then(|o| o.preflight).unwrap_or(self.config.preflight);
        let timeout_s = overlay.and_then(|o| o.timeout_s);
        let breaker_cfg = overlay.and_then(|o| o.breaker.as_ref());
        let paginate = overlay.and_then(|o| o.paginate.as_ref());
        // Clamped to the transport ceiling: `timeout_s` TIGHTENS the 120s default,
        // it never extends it.
        let deadline = timeout_s
            .map(|t| std::time::Duration::from_secs(t.min(crate::upstream::TRANSPORT_CEILING_S)));
        // Resolve the patched schema up front (owned) for pre-flight. Only when
        // preflight is enabled (skips the clone otherwise).
        let preflight_schema = if preflight_on {
            Some(self.resolved_schema(&cat, &t))
        } else {
            None
        };
        if let Some(schema) = &preflight_schema {
            decode_stringified(schema, &mut arguments);
        }
        // Per-operation overlay headers, with per-request generators resolved fresh
        // for THIS call. `{{hash}}` = an idempotency key derived from the request
        // (identical args → identical key, so an agent retry is de-duplicated); it's
        // only worth serializing+hashing the request when a header actually uses it.
        let header_templates: &[(String, SecretString)] = cat.tool_headers.get(tool_id).map_or(&[], Vec::as_slice);
        // What the user fills in is not for the agent to say. Somebody who runs
        // `minmcp call --yes` is the user.
        let asked = cat.asked.get(tool_id).map_or(&[][..], Vec::as_slice);
        let typed = if asked.is_empty() { Value::Null } else { arguments.clone() };
        for f in asked {
            form::take_out(&mut arguments, &f.path);
        }
        let mut extra_headers = request_headers(header_templates, &arguments);
        // For the person who is asked: the call before secrets go into it.
        let confirm = overlay.filter(|o| o.asks()).map(|o| {
            let hidden: Vec<&str> = cat.user_supplied.get(tool_id).into_iter().flatten().map(|(path, _)| path.as_str()).collect();
            let mut shown = arguments.clone();
            crate::project::prune(&mut shown, &hidden.iter().map(|h| h.to_string()).collect::<Vec<_>>());
            confirm::Asking { confirm: o.confirm.as_ref(), fields: asked, typed: &typed, shown, hidden }
        });
        // The agent can't know that there has to be a `body` for the answer to go in.
        for f in asked.iter().filter(|f| f.is_required()) {
            crate::project::set(&mut arguments, &f.path, Value::Null);
            crate::project::prune(&mut arguments, std::slice::from_ref(&f.path));
        }
        // User-supplied fields: inject the authoritative value the agent can't see
        // or fabricate (it was stripped from the schema; source is env/file/vault).
        // Runs before pre-flight so the injected value satisfies the schema; an
        // unresolvable source is a clear local error, never a fabricated success.
        if let Some(us) = cat.user_supplied.get(tool_id) {
            for (path, source) in us {
                match self.secrets.resolve_source(source).await {
                    Some(v) => crate::project::set(&mut arguments, path, Value::String(v)),
                    None => {
                        let e = json!({
                            "error": "missing_user_supplied_value", "field": path,
                            "source": source,
                            "fix": "this value comes from the session/environment, not the agent; it is not available"
                        });
                        self.log_refused(caller, tool_id, "user_supplied", &e, args_mac.as_deref());
                        return not_sent(text_result(format!("USER_SUPPLIED_MISSING: {e}"), true));
                    }
                }
            }
        }
        // Pre-flight: reject a call that violates the patched schema locally, with
        // a structured error — no upstream round-trip, no opaque 400 → thrash.
        // Runs AFTER defaults (so a default-filled field counts as present).
        if let Some(schema) = &preflight_schema {
            if let Some(se) = preflight_error(schema, &arguments) {
                // Operator-facing: preflight is ON by default, so if a spec
                // over-declares `required` this is where calls that used to
                // reach the API now stop. Name the escape hatch in the log so
                // the cause is self-diagnosing (MINMCP_LOG=warn).
                crate::log_warn!(
                    "preflight rejected a call to {tool_id} locally: {se}. If this tool's schema \
                     over-declares its requirements, set `preflight: false` in its overlay (or \
                     globally) to let the call reach the upstream."
                );
                self.log_refused(caller, tool_id, "preflight", &se, args_mac.as_deref());
                return not_sent(text_result(format!("PREFLIGHT_ERROR: {se}"), true));
            }
        }
        // Idempotent-read cache: keyed on (tool, post-default arguments), only for
        // tools with a read-only signal (spec GET / readOnlyHint / overlay
        // `cacheable: true`), only when a TTL is configured. The cached value is
        // the RAW pre-shaping result (post-pagination), so each hit still gets
        // THIS call's overlay transform + `fields` projection below. The client's
        // `_meta` is not part of the key: it is metadata, not an argument (a
        // trace id differs on every request), and a tool whose answer depends
        // on it has no business being cached.
        // Nor is one the user is asked about: each yes is for one call.
        let cacheable = confirm.is_none() && self.cache_allowed(tool_id, read_only);
        let cache_key = cacheable.then(|| sending::call_key(tool_id, &arguments));
        // A call is a "read" for coherence purposes if the upstream says so or
        // an overlay opted it into the cache; anything else is assumed to write.
        let is_read = read_only == Some(true) || cacheable;
        let cached: Option<Value> = cache_key.as_ref().and_then(|k| self.cached(k));
        let from_cache = cached.is_some();
        let began = self.read_began(idx); // before the read goes out
        let mut _bust = None;
        let mut line = CallLine { surface: self, caller, started, fields: None };
        let mut was_probe = false;
        let mut reach = Reach::Answered;
        let mut result = match cached {
            Some(v) => v,
            None => {
                // Circuit breaker: refuse locally while open — an agent must not
                // burn turns re-calling a tool that fails identically (law 6,
                // made structural). A cache hit above never reaches this gate.
                if breaker_cfg.is_some() {
                    let decision = lock(&self.breakers)
                        .entry(tool_id.to_string())
                        .or_default()
                        .check(Instant::now());
                    match decision {
                        breaker::Decision::Block { failures, retry_in_s } => {
                            self.log_event(caller, "breaker", json!({"tool_id": tool_id, "state": "open"}));
                            return not_sent(text_result(
                                format!(
                                    "BREAKER_OPEN: {tool_id} has failed {failures} time(s) in a row and is paused for ~{retry_in_s}s. \
                                     Do not retry it now — use a different tool or report what is failing."
                                ),
                                true,
                            ));
                        }
                        breaker::Decision::Allow { probe } => was_probe = probe,
                    }
                }
                // Write-through invalidation: a non-read call may have changed the
                // state this upstream's cached reads reflect — bust them all once
                // it is over, even on an error result (a timeout can land after
                // the write committed). Single-proxy coherence only; external
                // writers are what the TTL is for.
                _bust = (!is_read).then(|| cache::BustOnDrop(self, idx));
                // The deadline is applied INSIDE each backend so a stdio write
                // is never cancelled mid-frame. Clone the arguments only when
                // pagination will reuse them.
                let mut call_args = match paginate {
                    Some(_) => arguments.clone(),
                    None => std::mem::take(&mut arguments),
                };
                // The slot is scoped to the call itself: a permit held across
                // the shaping, caching and pagination that follow would bound
                // far more than the upstream work it exists to bound.
                let called = {
                    let _slot = self.upstream_slot().await;
                    // Not for the further pages of a list: they are the same call.
                    let yes = match &confirm {
                        Some(asking) => self
                            .confirmed(caller, &t, asking, &call_args, args_mac.as_deref(), ask)
                            .map_err(|refusal| (refusal, Reach::NotSent)),
                        None => Ok(Vec::new()),
                    };
                    // Which write it is goes by what the agent sent: the same
                    // call with another answer may well be the same payment.
                    let ready = yes.and_then(|given| {
                        self.before_send(caller, &cleared, &call_args, args_mac.as_deref(), ask).map(|(p, s)| (p, s, given))
                    });
                    let (permit, sending, given) = match ready {
                        Ok(s) => s,
                        Err(refusal) => {
                            if was_probe {
                                lock(&self.breakers).entry(tool_id.to_string()).or_default().abandon_probe();
                            }
                            return Ok(refusal);
                        }
                    };
                    for (path, v) in &given {
                        crate::project::set(&mut call_args, path, v.clone());
                        if paginate.is_some() {
                            crate::project::set(&mut arguments, path, v.clone());
                        }
                    }
                    if let Some(asking) = confirm.as_ref().filter(|_| !given.is_empty()) {
                        // a `{{hash}}` is of the whole request, the answers included
                        let mut whole = asking.shown.clone();
                        given.iter().for_each(|(path, v)| crate::project::set(&mut whole, path, v.clone()));
                        extra_headers = request_headers(header_templates, &whole);
                    }
                    if self.log.is_some() {
                        line.fields = Some(self.call_fields(&t, args_mac.as_deref(), authz));
                    }
                    let called = self.upstreams[idx].call_tool(permit, call_args, &extra_headers, meta, deadline).await;
                    self.sent(sending, &called);
                    called
                };
                if called.is_err() {
                    reach = Reach::NoAnswer;
                }
                match called {
                    Ok((r, r_reach)) => {
                        reach = r_reach;
                        r
                    }
                    Err(e) if e.downcast_ref::<crate::upstream::TimeoutElapsed>().is_some() => {
                        // An isError the agent can reason about, never a silent
                        // stall — with the shared write-safety guidance.
                        text_result(
                            format!(
                                "TIMEOUT: {tool_id} did not respond within {}s. {}",
                                timeout_s.unwrap_or_default(),
                                crate::upstream::TIMEOUT_GUIDANCE
                            ),
                            true,
                        )
                    }
                    Err(e) => {
                        // Transport failure on an MCP upstream (the subprocess
                        // died, the remote returned a non-2xx, the JSON-RPC layer
                        // errored). Rendered as an isError result the agent can
                        // act on — the same shape a spec upstream's transport
                        // failure already takes — instead of a JSON-RPC protocol
                        // error, which many clients surface as a hard failure the
                        // model never gets to reason about. Falling through the
                        // normal path keeps breaker, cache-bust, hints, and audit
                        // identical to any other failed call.
                        text_result(
                            format!(
                                "UPSTREAM_ERROR: {tool_id} — the upstream did not return a tool result: {e:#}. {} \
                                 If this repeats, the upstream may be down — use a different tool or report it.",
                                crate::upstream::TIMEOUT_GUIDANCE
                            ),
                            true,
                        )
                    }
                }
            }
        };
        let mut is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
        // The usage prior counts SUCCESSES, not attempts: a tool must never rise
        // in search ranking by failing.
        if !is_error {
            cat.index.record_use(tool_id);
        }
        if !from_cache {
            // Feed the breaker the PRIMARY call's outcome (cache hits never count).
            if let Some(b) = breaker_cfg {
                lock(&self.breakers)
                    .entry(tool_id.to_string())
                    .or_default()
                    .on_result(b, is_error, was_probe, Instant::now());
            }
            // Follow pagination and concatenate before any response shaping, so the
            // agent gets one complete list instead of hand-rolling a cursor loop.
            // (A cache hit already stored the merged list.)
            let mut partial_pages = false;
            if let Some(p) = paginate {
                if !is_error {
                    let (merged, partial) = self
                        .paginate(caller, &cleared, args_mac.as_deref(), arguments, header_templates, meta, result, p, deadline)
                        .await?;
                    result = merged;
                    partial_pages = partial;
                    is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
                }
            }
            // Cache only clean successes (an error result must never be
            // replayed) — and a pagination run that stopped early is NOT clean:
            // its merged list is known-incomplete. Only reasonably-sized ones —
            // 512 entries of multi-MB payloads would be a memory foot-gun.
            if !is_error && !partial_pages {
                if let Some(k) = cache_key {
                    const CACHE_ENTRY_MAX_BYTES: usize = 262_144;
                    if json_len(&result) <= CACHE_ENTRY_MAX_BYTES {
                        self.cache_read(k, idx, began, &result);
                    }
                }
            }
        }
        // Response shaping, on the payload before hints: the overlay's declarative
        // transform (remove/rename/set, then a jq escape hatch) runs ALWAYS —
        // even on errors, to strip secrets — and the caller's `fields` projection
        // narrows further, on success only (never hide an error payload).
        let rt = overlay.map(|o| &o.response).filter(|r| r.applies(is_error));
        let has_transform = rt.map(|r| !r.is_noop()).unwrap_or(false);
        let keep: &[String] = if is_error { &[] } else { fields };
        if has_transform || !keep.is_empty() {
            // provenance, not shape: only spec-backend results are envelopes
            let from_spec = matches!(self.upstreams[idx], crate::backend::Backend::Spec(_));
            transform_result(&mut result, from_spec, |payload| {
                if let Some(rt) = rt {
                    apply_response_transform(payload, rt, is_error);
                }
                if !keep.is_empty() {
                    *payload = crate::project::project(payload, keep);
                }
            });
        }
        // NOTE: no truncation here. dispatch() serves two audiences — the agent
        // (via Surface::call / cli_call) and internal machinery (workflow step
        // outputs, verify assertions) that must read the FULL result. The
        // agent-facing budget is applied at the boundary in Surface::call.
        self.apply_error_hints(caller, tool_id, &mut result);
        // Nudge (law 6): a large result the caller didn't project is the teachable
        // moment to point at `fields`. Only in three_tool, where call_tool exists.
        if self.config.mode == Mode::ThreeTool && fields.is_empty() && !is_error {
            nudge_projection(&mut result);
        }
        // Audit: who called what, where it routed, how it went, how long it took,
        // how much came back. Arguments are deliberately NOT logged — they carry
        // customer data and injected secrets; a keyed `args_mac` names the call
        // without them. Guarded, because measuring the result and resolving the
        // origin are real work on a large payload and there is nowhere to write
        // them when no audit sink is configured.
        if self.log.is_some() {
            let mut fields = line.fields.take().unwrap_or_else(|| self.call_fields(&t, args_mac.as_deref(), authz));
            fields["is_error"] = json!(is_error);
            fields["cached"] = json!(from_cache);
            fields["latency_ms"] = json!(started.elapsed().as_millis() as u64);
            fields["result_bytes"] = json!(json_len(&result));
            self.log_event(caller, "call", fields);
        }
        Ok((result, reach))
    }

    /// What a `call` line says of the call itself, however it went.
    fn call_fields(&self, t: &ToolDef, args_mac: Option<&str>, authz: Option<&str>) -> Value {
        let b = &self.upstreams[t.upstream_idx];
        let mut fields = json!({"tool_id": t.id(), "upstream": b.name(), "origin": b.origin(&t.name)});
        if let Some(mac) = args_mac {
            fields["args_mac"] = json!(mac);
        }
        if let Some(a) = authz {
            fields["authz"] = json!(a);
        }
        fields
    }

    /// Ask the external authorizer about this call, if one is configured, and
    /// clear the call if it may go on. With it comes what its audit line says
    /// of why: nothing without an authorizer, `allow`, or under report-only /
    /// fail-open the decision that was NOT enforced. `Err(result)`: the isError
    /// result to return instead of calling the upstream.
    async fn authorize(
        &self,
        caller: &Caller,
        visible: Visible<Arc<ToolDef>>,
        tool_id: &str,
        arguments: &Value,
        meta: Option<&Map<String, Value>>,
    ) -> Result<(Cleared<Arc<ToolDef>>, Option<&'static str>), Value> {
        use crate::authz::Decision;
        let started = Instant::now();
        let decision = match &self.authorizer {
            None => None,
            Some(az) => {
                let t = visible.tool();
                let req = crate::authz::Request {
                    caller,
                    tool_id,
                    upstream: self.upstreams[t.upstream_idx].name(),
                    name: &t.name,
                    read_only: t.read_only,
                    arguments,
                    meta,
                };
                Some(az.decide(&req).await)
            }
        };
        let latency_ms = started.elapsed().as_millis() as u64;
        let verdict = match &decision {
            None => Verdict::NotAsked,
            Some(Decision::Allow) => Verdict::Allow,
            Some(Decision::Deny { .. }) => Verdict::Deny,
            Some(Decision::Unavailable { .. }) => Verdict::NoAnswer,
        };
        let cleared = clear(&self.gate(), visible, &verdict);
        let (label, refusal) = match decision {
            None => (None, String::new()),
            Some(Decision::Allow) => (Some("allow"), String::new()),
            Some(Decision::Deny { reason }) => {
                let event = if cleared.is_some() { "authz_would_deny" } else { "authz_denied" };
                self.log_event(caller, event, json!({"tool_id": tool_id, "reason": reason, "latency_ms": latency_ms}));
                (
                    Some("would_deny"),
                    format!(
                        "AUTHZ_DENIED: {tool_id} — {reason}. The authorizer refused this call. Do not retry it \
                         with the same arguments, and do not work around it with another tool; report the \
                         reason, or change the request only if the reason says how."
                    ),
                )
            }
            Some(Decision::Unavailable { why }) => {
                self.log_event(
                    caller,
                    "authz_unavailable",
                    json!({"tool_id": tool_id, "error": why, "served": cleared.is_some(), "latency_ms": latency_ms}),
                );
                if cleared.is_some() {
                    crate::log_warn!("authorizer did not answer ({why}); serving {tool_id} unchecked (fail_open / report_only)");
                }
                (
                    Some("unavailable"),
                    format!(
                        "AUTHZ_UNAVAILABLE: the authorizer did not answer ({why}), so {tool_id} was not called. \
                         Retry later or report it; do not work around it with another tool."
                    ),
                )
            }
        };
        match cleared {
            Some(c) => Ok((c, label)),
            None => Err(text_result(refusal, true)),
        }
    }

    /// The first exhausted limit for this call, as (what, retry_in_s): the
    /// caller's overall budget, the caller's budget on this tool, then the
    /// tool's budget across all callers (overlay `rate_limit`). Every anonymous
    /// caller shares one bucket — over HTTP without identity that is the whole
    /// port.
    ///
    /// A refused call costs nothing: tiers an earlier pass already charged are
    /// refunded, or a per-tool refusal would quietly drain the caller's whole
    /// budget and lock them out of every other tool.
    fn rate_limited(
        &self,
        caller: &Caller,
        tool_id: &str,
        overlay: Option<&crate::config::Overlay>,
    ) -> Option<(String, u64)> {
        let now = Instant::now();
        // `rate_key`, not `label`: the audit name and the bucket key answer
        // different questions for a caller nobody named. See `Caller::rate_key`.
        let who = caller.rate_key();
        let rl = &self.config.rate_limits;
        // (bucket, limit, what to tell the agent, enforced) — one list, so
        // adding a tier is one entry rather than another copy of the
        // take/refund dance.
        let enforce = !rl.report_only;
        let tiers = [
            rl.per_caller.map(|l| {
                (format!("caller:{who}"), l, format!("caller {who} exceeded {} calls per {}s", l.calls, l.per_s), enforce)
            }),
            rl.per_tool.map(|l| {
                (
                    format!("tool:{who}:{tool_id}"),
                    l,
                    format!("caller {who} exceeded {} calls per {}s on {tool_id}", l.calls, l.per_s),
                    enforce,
                )
            }),
            overlay.and_then(|o| o.rate_limit).map(|l| {
                (
                    format!("overlay:{tool_id}"),
                    l,
                    format!("{tool_id} is limited to {} calls per {}s across all callers", l.calls, l.per_s),
                    true,
                )
            }),
        ];
        let mut charged: Vec<&String> = Vec::new();
        for (key, limit, message, enforced) in tiers.iter().flatten() {
            let Err(retry_in_s) = self.limits.take(key, *limit, now) else {
                charged.push(key);
                continue;
            };
            // Report-only: the bucket behaves exactly as it would enforced (a
            // refused take spends nothing), so the would-limit lines are the
            // ones enforcement would produce.
            if !enforced {
                self.log_event(
                    caller,
                    "would_rate_limit",
                    json!({"tool_id": tool_id, "limit": message, "retry_in_s": retry_in_s}),
                );
                continue;
            }
            for k in charged {
                self.limits.refund(k, now);
            }
            return Some((message.clone(), retry_in_s));
        }
        None
    }

    /// A call of a tool the caller can't see, or that doesn't exist: count it
    /// against the caller's limits and log it. `Some` is the answer to give if
    /// it is over one. The two cases differ in the log only: to the caller, a
    /// hidden tool must look just like one that isn't there.
    pub(super) fn refuse_unseen(&self, caller: &Caller, tool_id: &str, exists: bool) -> Option<Value> {
        let mut id = tool_id.to_string();
        truncate_in_place(&mut id, LOGGED_ID_MAX);
        if let Some((what, retry_in_s)) = self.rate_limited(caller, UNSEEN, None) {
            self.log_event(caller, "rate_limited", json!({"tool_id": id, "limit": what, "retry_in_s": retry_in_s}));
            return Some(rate_limited_result(&what, retry_in_s));
        }
        if exists {
            self.log_event(caller, "denied", json!({"tool_id": id, "scopes": caller.scopes}));
        } else {
            self.log_event(caller, "unknown_tool", json!({"tool_id": id}));
        }
        None
    }

    /// Log a call refused for what is in it. `e` says what is wrong; only its
    /// kind and the field go in, never a value.
    pub(super) fn log_refused(&self, caller: &Caller, tool_id: &str, reason: &str, e: &Value, args_mac: Option<&str>) {
        let mut id = tool_id.to_string();
        truncate_in_place(&mut id, LOGGED_ID_MAX);
        let mut fields = json!({"tool_id": id, "reason": reason, "field": e["field"]});
        if let Some(kind) = e.get("error") {
            fields["error"] = kind.clone();
        }
        if let Some(mac) = args_mac {
            fields["args_mac"] = json!(mac);
        }
        self.log_event(caller, "refused", fields);
    }

    /// Follow a paginated list: from `first`, read the next cursor, re-call with it
    /// written into the request, and concatenate items — up to `max_pages`. Returns
    /// `first` with its item array replaced by the concatenation, and whether the
    /// list is known to be incomplete. The `more` gate and the cursor are made to
    /// describe the merged list, not page 1: a complete one has neither, and one
    /// that was cut short says there is more and where to carry on from. Each page
    /// is its own request, so its headers are resolved from `templates` afresh.
    #[allow(clippy::too_many_arguments)] // internal call-path plumbing, one caller
    async fn paginate(
        &self,
        caller: &Caller,
        cleared: &Cleared<Arc<ToolDef>>,
        args_mac: Option<&str>,
        mut args: Value,
        templates: &[(String, SecretString)],
        meta: Option<&Map<String, Value>>,
        first: Value,
        p: &crate::config::Paginate,
        deadline: Option<std::time::Duration>,
    ) -> Result<(Value, bool)> {
        let t = cleared.tool();
        let idx = t.upstream_idx;
        // Parse each page's payload exactly once and carry it forward.
        let from_spec = matches!(self.upstreams[idx], crate::backend::Backend::Spec(_));
        let mut payload = result_payload(&first, from_spec);
        let page_items = |pl: &Value| get_path(pl, &p.items).and_then(Value::as_array).cloned().unwrap_or_default();
        let mut items = page_items(&payload);
        let mut pages = 1usize;
        let mut prev_cursor: Option<Value> = None;
        // Why the list is incomplete, if it is, and the cursor to resume from.
        let mut stopped: Option<(String, Value)> = None;
        loop {
            // gate on `more` if configured
            if let Some(mf) = &p.more {
                if get_path(&payload, mf).and_then(Value::as_bool) != Some(true) {
                    break;
                }
            }
            // next cursor; stop when absent/null/empty
            let cursor = match get_path(&payload, &p.cursor).cloned() {
                Some(c) if !c.is_null() && c.as_str() != Some("") => c,
                _ => break,
            };
            // Guard against a non-advancing cursor (misconfigured `into`, or an API
            // that ignores it): if the cursor didn't move, stop rather than re-fetch
            // the same page in a loop up to max_pages.
            if prev_cursor.as_ref() == Some(&cursor) {
                stopped = Some(("because the upstream's cursor stopped advancing".into(), cursor));
                break;
            }
            if pages >= p.max_pages {
                stopped = Some((format!("at the configured max_pages ({})", p.max_pages), cursor));
                break;
            }
            prev_cursor = Some(cursor.clone());
            crate::project::set(&mut args, &p.into, cursor.clone());
            let headers = request_headers(templates, &args);
            // A follow-up failure — isError, timeout, or transport — must NOT
            // discard the pages already fetched: every failure shape stops
            // pagination and surfaces on the merged (partial) result instead.
            let paged = {
                let _slot = self.upstream_slot().await;
                match self.before_send(caller, cleared, &args, args_mac, None) {
                    Ok((permit, sending)) => {
                        let r = self.upstreams[idx].call_tool(permit, args.clone(), &headers, meta, deadline).await;
                        self.sent(sending, &r);
                        r.map(|(r, _)| r)
                    }
                    Err((refusal, _)) => Ok(refusal), // an error result: stops here, as any other
                }
            };
            let next = match paged {
                Ok(n) if !n.get("isError").and_then(Value::as_bool).unwrap_or(false) => n,
                _ => {
                    stopped = Some(("on an upstream error or timeout".into(), cursor));
                    break;
                }
            };
            let next_payload = result_payload(&next, from_spec);
            let page = page_items(&next_payload);
            if page.is_empty() {
                break;
            }
            items.extend(page);
            payload = next_payload;
            pages += 1;
        }
        // Merge the accumulated items back into the first page's result.
        let count = items.len();
        let mut merged = first;
        let items_path = p.items.clone();
        let more_path = p.more.clone();
        // A cursor read off the last item (`data[last].id`) is part of the list,
        // and right for the merged one as it stands.
        let own_cursor = !p.cursor.contains('[') && !p.cursor.starts_with(&format!("{}.", p.items));
        transform_result(&mut merged, from_spec, |payload| {
            crate::project::set(payload, &items_path, Value::Array(items.clone()));
            if let Some(mf) = &more_path {
                crate::project::set(payload, mf, Value::Bool(stopped.is_some()));
            }
            if own_cursor && get_path(payload, &p.cursor).is_some() {
                let resume = stopped.as_ref().map_or(Value::Null, |(_, c)| c.clone());
                crate::project::set(payload, &p.cursor, resume);
            }
        });
        // Said in words as well: `fields` or the overlay may drop the gate and the
        // cursor, and a short list that looks whole gets reported as the answer.
        if let Some((why, cursor)) = &stopped {
            if let Some(blocks) = merged.get_mut("content").and_then(Value::as_array_mut) {
                blocks.push(json!({"type": "text", "text": format!(
                    "PAGINATION: stopped after {pages} page(s) {why}; the list may be incomplete. To carry on, \
                     repeat the call with {} set to {cursor}.",
                    p.into
                )}));
            }
        }
        let partial = stopped.is_some();
        self.log_event(caller, "paginate", json!({"tool": t.name, "pages": pages, "items": count, "partial": partial}));
        Ok((merged, partial))
    }

    /// Errors are continuation prompts (law 6): append recovery instructions
    /// when a global or per-tool hint matches the result text.
    fn apply_error_hints(&self, caller: &Caller, tool_id: &str, result: &mut Value) {
        let text: String = result
            .get("content")
            .and_then(Value::as_array)
            .map(|blocks| {
                blocks
                    .iter()
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let matched: Vec<&crate::config::ErrorHint> = self
            .config
            .error_hints_for(tool_id)
            .filter(|h| text.contains(&h.contains))
            .collect();
        if matched.is_empty() {
            return;
        }
        // Any hint with a `field` pointer renders a structured error from the
        // patched schema (measured 0%→100% vs prose). Resolve it once.
        let schema = matched
            .iter()
            .any(|h| h.field.is_some())
            .then(|| {
                let cat = self.cat();
                cat.def(tool_id).filter(|_| self.allowed(caller, tool_id)).map(|t| self.resolved_schema(&cat, t))
            })
            .flatten();
        if let Some(blocks) = result.get_mut("content").and_then(Value::as_array_mut) {
            for h in matched {
                let text = h
                    .field
                    .as_ref()
                    .and_then(|fp| {
                        schema.as_ref().and_then(|s| {
                            structured_field_error_at(s, fp, "invalid_or_missing_field")
                        })
                    })
                    .map(|se| format!("ERROR_DETAIL: {se}"))
                    .unwrap_or_else(|| format!("HINT: {}", h.hint));
                blocks.push(json!({"type": "text", "text": text}));
                // Structured retry signal so the agent doesn't guess (429/5xx vs 4xx).
                if let Some(r) = h.retryable {
                    let why = if r {
                        "transient — wait briefly and retry"
                    } else {
                        "permanent — do not retry; fix the request"
                    };
                    blocks.push(json!({"type": "text", "text": format!("RETRYABLE: {r} ({why})")}));
                }
            }
        }
    }
}
