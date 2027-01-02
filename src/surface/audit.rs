//! The audit/inspect side: source map, binding registry, lint, verify, stats.

use super::*;

impl Surface {
    /// A **source map** for the minified surface: every tool the surface knows,
    /// mapped back to its origin — the JS-minifier source map, for tools. It is
    /// what makes the minification auditable: trace a wrong-tool selection back
    /// to `METHOD /path`, see which tools an overlay rewrote, spot name
    /// collisions the sanitizer renamed, and diff `schema_sha` across spec
    /// versions to catch drift. Scope-independent (shows the full pre-scope
    /// surface); a debugging/audit artifact, not something the agent sees.
    /// `Some(caller)` scope-filters rows AND derived counts for that caller
    /// (the protocol path); `None` is the full pre-scope audit view
    /// (`minmcp map`). One builder, so a scoped view can never leak a hidden
    /// tool through a side field.
    pub fn source_map(&self, caller: Option<&Caller>) -> Value {
        let visible_only = caller.is_some();
        // Invert exposed (name -> id) so each tool can show the MCP name it is
        // declared under in the current mode (null in three_tool: reached via
        // call_tool by id, not declared by name).
        let cat = self.cat();
        let mut name_of: HashMap<&str, &str> = HashMap::new();
        for (name, id) in &cat.exposed {
            name_of.insert(id.as_str(), name.as_str());
        }
        let mut collisions = 0usize;
        let mut overlaid = 0usize;
        let tools: Vec<Value> = cat
            .tools
            .iter()
            .filter(|t| caller.is_none_or(|c| self.allowed(c, t.id())))
            .map(|t| {
                let (upstream, kind, origin) = match self.upstreams.get(t.upstream_idx) {
                    Some(b) => (b.name().to_string(), b.kind(), b.origin(&t.name)),
                    None => (
                        t.id().split('.').next().unwrap_or("").to_string(),
                        "unknown",
                        t.name.clone(),
                    ),
                };
                let exposed_as = name_of.get(t.id()).copied();
                // a rename happened if this tool is exposed under neither its
                // own name nor its prefixed one (disambiguated collision)
                if exposed_as.is_some_and(|n| n != sanitize_name(&t.name, 0) && n != sanitize_name(t.id(), 0)) {
                    collisions += 1;
                }
                let resolved = self.raw_resolved(t);
                // An overlaid tool's description is patched by now, so its
                // fingerprint is the one taken at load; any other tool is still
                // as the upstream wrote it. Same recipe, so a value printed here
                // for a bare tool is the one to pin when it gains an overlay.
                let live_sha = match cat.origin_sha.get(t.id()) {
                    Some(sha) => sha.clone(),
                    None => {
                        let up = self.upstreams.get(t.upstream_idx);
                        let schema = up.map_or(std::borrow::Cow::Borrowed(&resolved), |b| b.pinned_schema(&t.name, &resolved));
                        tool_fingerprint(&t.description, &schema)
                    }
                };
                let overlay = self.config.overlay_for(t.id()).map(|o| {
                    overlaid += 1;
                    let (status, reasons) = binding_status(o, Some(&resolved), &live_sha);
                    json!({
                        "description": o.description.is_some(),
                        "fields": o.fields.keys().collect::<Vec<_>>(),
                        "error_hints": o.error_hints.len(),
                        "confirm": o.confirm.is_some(),
                        "authored_sha": o.authored_sha,
                        "status": status,          // ok | changed | broken
                        "reasons": reasons,        // why it's changed/broken
                    })
                });
                json!({
                    "tool_id": t.id(),
                    "upstream": upstream,
                    "backend": kind,
                    "origin": origin,
                    "exposed_as": exposed_as,
                    "overlay": overlay,
                    "schema_sha": live_sha,
                })
            })
            .collect();
        // Every overlay whose target tool is absent entirely (a hard break the
        // per-tool loop above can't see, since there's no tool row for it).
        let orphan_overlays: Vec<Value> = self
            .config
            .overlays
            .iter()
            // scoped view: never leak ids of tools the caller can't see
            .filter(|_| !visible_only)
            .filter(|o| cat.def(&o.tool).is_none())
            .map(|o| {
                let (status, reasons) = binding_status(o, None, "");
                json!({"tool": o.tool, "status": status, "reasons": reasons})
            })
            .collect();
        json!({
            "mode": self.config.mode,
            // What `schema_sha` covers. Absent from a map saved by 0.5.0 or
            // earlier, where a spec tool's stopped at its `$ref`s; `map --diff` compares it to say so.
            "fingerprint": "resolved",
            "tool_count": tools.len(),
            "exposed_by_name": tools.iter().filter(|t| !t["exposed_as"].is_null()).count(),
            "renamed_collisions": collisions,
            // the full view counts orphans too; a scoped one can't mention them
            "overlaid": if visible_only { overlaid } else { self.config.overlays.len() },
            "orphan_overlays": orphan_overlays,
            "tools": tools,
        })
    }

    /// Bindings (overlays) broken against the live upstream schema in `cat`,
    /// each with its effective strength (strong = fail closed, weak = fail
    /// open). Takes the catalog so a re-indexed one is vetted before it serves.
    pub(super) fn broken_bindings_in(&self, cat: &Catalog) -> Vec<(String, Vec<String>, crate::config::BindingStrength)> {
        let policy = self.config.binding_policy;
        let mut out = Vec::new();
        for o in &self.config.overlays {
            let resolved = cat.def(&o.tool).map(|d| self.raw_resolved(d));
            let live = cat.origin_sha.get(o.tool.as_str()).cloned().unwrap_or_default();
            let (status, reasons) = binding_status(o, resolved.as_ref(), &live);
            if status == "broken" {
                // `confirm` makes a binding strong so that no tool gets past it
                // under a new name. An upstream that isn't there has no tools.
                let absent = self.config.upstreams.iter().any(|u| {
                    let ours = |id: &str| id.strip_prefix(u.name.as_str()).is_some_and(|rest| rest.starts_with('.'));
                    ours(&o.tool) && !cat.tools.iter().any(|t| ours(t.id()))
                });
                let strength = match o.confirm.is_some() && o.binding.is_none() && absent {
                    true => crate::config::Overlay { confirm: None, ..o.clone() }.strength(policy),
                    false => o.strength(policy),
                };
                out.push((o.tool.clone(), reasons, strength));
            }
        }
        out
    }

    /// Tools whose definition trips a tool-poisoning rule, each with the rules it
    /// fired. Reads all the text a model is shown: name, description, the
    /// parameters' own descriptions, and what passthrough forwards beside them
    /// (title, annotations, output schema). Drives startup enforcement (`poisoning_policy`).
    ///
    /// Unlike [`Self::lint_report`] this resolves no schemas, so it is cheap
    /// enough to run on every start, including for a 1,200-tool spec. The cost
    /// is that text behind a spec's `$ref` is seen by the linter only.
    pub(super) fn poisoned_in(cat: &Catalog) -> Vec<(String, Vec<&'static str>)> {
        cat.tools
            .iter()
            .filter_map(|t| {
                let schema = cat.patched_schemas.get(t.id()).unwrap_or(&t.input_schema);
                let fired = crate::lint::poisoning(&t.name, &t.description, schema, &t.extra);
                (!fired.is_empty()).then(|| (t.id().to_string(), fired))
            })
            .collect()
    }

    /// Static quality-lint over every registered tool. Resolves each tool's
    /// schema first (that's what the agent actually sees via get_tool_details),
    /// runs the best-practice rule set, and returns per-rule aggregate stats plus
    /// a sample of flagged tools. A dev/inspect artifact — findings are drafted,
    /// not applied, and this is opt-in (resolving every schema is O(tools), so a
    /// huge spec pays the full-resolution cost here that load deliberately defers).
    pub fn lint_report(&self, sample: usize) -> Value {
        let mut counts: BTreeMap<&'static str, usize> =
            crate::lint::RULES.iter().map(|(id, _)| (*id, 0)).collect();
        let mut flagged: Vec<Value> = Vec::new();
        let cat = self.cat();
        let total = cat.tools.len();
        let mut clean = 0usize;

        // Cross-tool pass: tools sharing a normalized summary are confusable — the
        // agent can't disambiguate them (acute on a federated surface). Group by
        // key, then any group of >1 is flagged.
        let mut by_desc: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, t) in cat.tools.iter().enumerate() {
            if let Some(k) = crate::lint::confusable_key(&t.description) {
                // Two REST ops sharing a summary but differing by HTTP method
                // (GET vs POST vs DELETE on the same resource) are disambiguated by
                // the verb — keep the method in the key so CRUD siblings don't group.
                let origin = self.upstreams.get(t.upstream_idx).map(|b| b.origin(&t.name)).unwrap_or_default();
                let key = match crate::lint::http_method(&origin) {
                    Some(m) => format!("{m} {k}"),
                    None => k,
                };
                by_desc.entry(key).or_default().push(i);
            }
        }
        let confusable: std::collections::HashSet<usize> =
            by_desc.values().filter(|v| v.len() > 1).flatten().copied().collect();

        for (i, t) in cat.tools.iter().enumerate() {
            let schema = self.resolved_schema(&cat, t);
            let origin = self.upstreams.get(t.upstream_idx).map(|b| b.origin(&t.name)).unwrap_or_default();
            let mut fired = crate::lint::lint(&t.name, &t.description, &schema, &t.extra, crate::lint::is_mutating(&origin));
            if confusable.contains(&i) {
                fired.push("confusable_descriptions");
            }
            if fired.is_empty() {
                clean += 1;
            }
            for r in &fired {
                *counts.get_mut(r).unwrap() += 1;
            }
            if !fired.is_empty() && flagged.len() < sample {
                flagged.push(json!({"tool_id": t.id(), "findings": fired}));
            }
        }
        let pct = |c: usize| if total > 0 { (c as f64 * 1000.0 / total as f64).round() / 10.0 } else { 0.0 };
        let rules: Vec<Value> = crate::lint::RULES
            .iter()
            .map(|(id, why)| json!({"rule": id, "count": counts[id], "pct": pct(counts[id]), "why": why}))
            .collect();
        json!({
            "tools": total,
            "clean": clean,
            "flagged": total - clean,
            "rules": rules,
            "sample": flagged,
        })
    }

    /// Run every overlay's `verify:` checks against the live upstream — the
    /// dynamic third leg (detect → fix → **verify**). Each check calls the tool
    /// through the full dispatch path (so overlay headers/defaults/field-patches/
    /// response-transform all apply — it verifies the *fixed* tool the agent sees)
    /// and evaluates deterministic assertions. Makes real network calls.
    pub async fn verify(&self, caller: &Caller) -> Value {
        // Collect first (owned) so the &config borrow ends before &mut dispatch.
        let checks: Vec<(String, crate::config::VerifyCheck)> = self
            .config
            .overlays
            .iter()
            .flat_map(|o| o.verify.iter().map(|c| (o.tool.clone(), c.clone())).collect::<Vec<_>>())
            .collect();
        let (mut passed, mut failed) = (0usize, 0usize);
        let mut results = Vec::new();
        for (tool, check) in checks {
            let outcome = match self.route_call(caller, &tool, check.arguments.clone(), &[], None, None).await {
                Ok(r) => eval_expect(&r, self.tool_from_spec(&tool), &check.expect),
                Err(e) => (false, vec![format!("call errored: {e}")]),
            };
            if outcome.0 {
                passed += 1;
            } else {
                failed += 1;
            }
            results.push(json!({
                "tool": tool,
                "name": check.name,
                "pass": outcome.0,
                "failures": outcome.1,
            }));
        }
        json!({"passed": passed, "failed": failed, "checks": results})
    }

    /// Stats for `minmcp inspect`, scoped to `caller` where visibility matters.
    pub fn stats(&self, caller: &Caller) -> Value {
        let cat = self.cat();
        let upstream_defs: usize = cat.tools.len();
        // Spec upstreams store cheap UNRESOLVED $ref stubs at load, which badly
        // understate the raw baseline. Small surfaces resolve exactly (that's
        // where the passthrough-vs-minified comparison matters); big ones keep
        // the stub sum as an explicit LOWER BOUND, flagged `est_raw_exact`.
        const EXACT_RESOLVE_CAP: usize = 32;
        let exact = cat.tools.len() <= EXACT_RESOLVE_CAP;
        let raw_chars: usize = cat
            .tools
            .iter()
            .map(|t| {
                // byte-count via a sink — no throwaway String per tool
                let schema_len = if exact {
                    json_len(&self.raw_resolved(t))
                } else {
                    json_len(&t.input_schema)
                };
                t.description.len() + schema_len + t.name.len()
            })
            .sum();
        let mut minified_count = 0;
        let mut min_chars = r#"{"tools":[]}"#.len();
        self.for_each_tool_def(caller, |def| {
            min_chars += json_len(&def) + usize::from(minified_count > 0);
            minified_count += 1;
        });
        // Upstreams that announced tools/list_changed and are waiting for the
        // next request to re-index them.
        let stale: Vec<&str> = self.upstreams.iter().filter(|b| b.stale()).map(Backend::name).collect();
        json!({
            // serialized like the config key (`three_tool`), not the Rust
            // variant name, so inspect output and config speak one vocabulary
            "mode": self.config.mode,
            "upstreams_configured": self.config.upstreams.len(),
            // active = configured minus any fully filtered-out upstreams
            "upstreams_active": self.upstreams.len(),
            "upstreams_stale": stale,
            "upstream_tools": upstream_defs,
            "visible_after_scopes": cat.tools.iter().filter(|t| self.allowed(caller, t.id())).count(),
            "surface_tools": minified_count,
            "est_tokens_raw": raw_chars / 4,
            "est_tokens_minified": min_chars / 4,
            "est_raw_exact": exact,
        })
    }

    /// Who can reach what, from the config alone: the rollout check for
    /// `serve --http`. One row per scope the rules name, one for a caller with
    /// no scopes, and one for the process identity (`--scopes` / `--jwt`) that
    /// stdio and anonymous HTTP requests run as — each with the tools and
    /// composites the rules grant it. Then how a request is identified, which
    /// limits apply, whether the audit trail exists and is tamper-evident, and
    /// a warning for each way the deployment is more open than it may look.
    ///
    /// Rows are the rules AS WRITTEN, so under `report_only` they show what
    /// enforcement would do, and a warning says it is not on yet.
    pub fn access_report(&self, process: &Caller, sample: usize) -> Value {
        let cfg = &self.config;
        let rules = &cfg.scopes.rules;
        let cat = self.cat();
        let grants = |scopes: &[String]| -> (Vec<&str>, Vec<&str>) {
            let tools = cat.tools.iter().map(|t| t.id()).filter(|id| cfg.allowed(id, scopes)).collect();
            let wfs = cfg.workflows.iter().map(|w| w.id.as_str()).filter(|id| cfg.allowed(id, scopes)).collect();
            (tools, wfs)
        };
        let row = |who: String, scopes: &[String], (tools, wfs): &(Vec<&str>, Vec<&str>)| {
            json!({
                "caller": who, "scopes": scopes,
                "tools": tools.len(), "composites": wfs.len(),
                "sample": tools.iter().take(sample).collect::<Vec<_>>(),
            })
        };
        let mut named: Vec<&str> = rules.iter().map(|r| r.scope.as_str()).collect();
        named.sort_unstable();
        named.dedup();
        let process_grants = grants(&process.scopes);
        let mut callers = vec![row("no scopes".into(), &[], &grants(&[]))];
        callers.extend(named.iter().map(|s| {
            let scopes = [s.to_string()];
            row(format!("scope {s}"), &scopes, &grants(&scopes))
        }));
        callers.push(row(format!("process caller ({})", process.label()), &process.scopes, &process_grants));

        // Granted to nobody: unreachable once rules enforce. Usually a pattern
        // typo, not a decision. Composites are scope-checked by their own id,
        // so a composite can be orphaned even when every step tool is granted.
        let granted = |id: &&str| rules.iter().any(|r| r.tools.iter().any(|p| crate::config::pattern_match(p, id)));
        let (orphaned, orphaned_wfs): (Vec<&str>, Vec<&str>) = if rules.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            (
                cat.tools.iter().map(|t| t.id()).filter(|id| !granted(id)).collect(),
                cfg.workflows.iter().map(|w| w.id.as_str()).filter(|id| !granted(id)).collect(),
            )
        };

        let auth = &cfg.auth;
        let (bearer, gateway) = (auth.has_verifier(), auth.trusted_headers.is_some());
        let identified = bearer || gateway;
        let source = match (bearer, gateway) {
            (true, true) => "bearer or gateway headers",
            (true, false) => "bearer",
            (false, true) => "gateway headers",
            (false, false) => "none",
        };
        let process_tools = &process_grants.0;
        let unidentified = if !identified {
            "served as the process caller (no identity is configured)"
        } else if auth.allow_anonymous {
            "served as the process caller (allow_anonymous)"
        } else {
            "refused (401)"
        };

        let rl = &cfg.rate_limits;
        let asks_first: Vec<&str> = cfg.overlays.iter().filter(|o| o.confirm.is_some()).map(|o| o.tool.as_str()).collect();
        let overlay_limits = cfg.overlays.iter().filter(|o| o.rate_limit.is_some()).count();
        let audit_log = match &self.log {
            None => "off",
            Some(AuditSink::Stderr) => "stderr",
            Some(AuditSink::File(_)) => "file",
        };
        let tamper_evident = self.log_chain.is_some();

        let mut warnings: Vec<String> = Vec::new();
        if rules.is_empty() {
            warnings.push(format!(
                "no scope rules: every caller can call every tool ({} tools, {} composites)",
                cat.tools.len(),
                cfg.workflows.len()
            ));
        } else if cfg.scopes.report_only_active() {
            warnings.push("scope rules are report-only: every caller can call every tool; rows show what enforcement would allow".into());
        }
        if !identified {
            warnings.push(format!(
                "no caller identity: over HTTP every request is the process caller, scopes {:?}",
                process.scopes
            ));
        } else if auth.allow_anonymous && !process_tools.is_empty() {
            warnings.push(format!(
                "allow_anonymous: a request with no identity gets the process scopes {:?} ({} tools)",
                process.scopes,
                process_tools.len()
            ));
        }
        if rl.report_only_active() {
            warnings.push("rate limits are report-only: nothing is refused for exceeding per_caller / per_tool".into());
        }
        if rl.any() && identified && !auth.names_the_caller() {
            warnings.push(
                "rate limits key on the connection, not the caller: callers behind one gateway share a bucket \
                 (set auth.trusted_headers.subject)"
                    .into(),
            );
        }
        if self.log.is_none() {
            warnings.push("no audit log (log_file): nothing records who called what".into());
        } else if !tamper_evident {
            warnings.push("audit log is not tamper-evident (no log_hmac_key)".into());
        }
        // Who may set the identity headers is decided by who can connect.
        let client_certs = cfg.http.tls.as_ref().is_some_and(|t| t.client_ca_file.is_some());
        if gateway && !client_certs {
            warnings.push(
                "trusted_headers without client certificates: anyone who can reach the port can send those headers \
                 and be any caller (set http.tls.client_ca_file, or make sure only the gateway can connect)"
                    .into(),
            );
        }
        if bearer && auth.audience.is_none() && auth.protected_resource.is_none() {
            warnings.push(
                "bearer tokens are accepted whatever they were issued for: one minted for another service by the \
                 same issuer works here (set auth.audience)"
                    .into(),
            );
        }
        if auth.introspection.as_ref().is_some_and(|i| i.fail_open) {
            warnings.push(
                "introspection fail_open: when the endpoint cannot be reached, a revoked token is accepted".into(),
            );
        }
        // Every step is scope-checked as its own call, so a composite granted
        // without its steps is offered to the caller and then fails part-way.
        for s in &named {
            let scopes = [s.to_string()];
            for w in cfg.workflows.iter().filter(|w| cfg.allowed(&w.id, &scopes)) {
                let mut missing: Vec<&str> =
                    w.steps.iter().map(|s| s.tool.as_str()).filter(|t| !cfg.allowed(t, &scopes)).collect();
                missing.sort_unstable();
                missing.dedup();
                if !missing.is_empty() {
                    warnings.push(format!(
                        "scope {s} grants composite {} but not its step tool(s) {}: on that scope alone it fails when it \
                         reaches them, after earlier steps have run",
                        w.id,
                        missing.join(", ")
                    ));
                }
            }
        }
        let az = cfg.authorizer.as_ref();
        if let Some(a) = az {
            if a.report_only {
                warnings.push(
                    "authorizer is report-only: nothing is refused; what would be is logged as `authz_would_deny`".into(),
                );
            }
            if a.fail_open {
                warnings.push(
                    "authorizer fail_open: when it cannot be reached, calls are served unchecked (logged as `authz_unavailable`)"
                        .into(),
                );
            }
        }

        json!({
            "identity": {
                "source": source,
                "without_identity": unidentified,
                "revocation_checked": auth.introspection.is_some(),
            },
            "scopes": {
                "rules": rules.len(),
                "enforced": !rules.is_empty() && !cfg.scopes.report_only,
                "report_only": cfg.scopes.report_only,
            },
            "callers": callers,
            "granted_by_no_rule": {
                "count": orphaned.len(),
                "sample": orphaned.iter().take(sample).collect::<Vec<_>>(),
                "composites": orphaned_wfs,
            },
            "rate_limits": {
                "per_caller": rl.per_caller.is_some(),
                "per_tool": rl.per_tool.is_some(),
                "report_only": rl.report_only,
                "overlay_limits": overlay_limits,
            },
            "asks_first": asks_first,
            "audit": {"log": audit_log, "tamper_evident": tamper_evident},
            "authorizer": {
                "configured": az.is_some(),
                "url": az.map(|a| a.url.as_str()),
                "enforced": az.is_some_and(|a| !a.report_only),
                "fail_open": az.is_some_and(|a| a.fail_open),
                "report_only": az.is_some_and(|a| a.report_only),
            },
            "warnings": warnings,
        })
    }
}
