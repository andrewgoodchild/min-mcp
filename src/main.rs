//! minmcp — minify your MCPs.
//!
//! `minmcp serve`   stdio MCP server proxying configured upstreams
//! `minmcp inspect` print what would be minified (counts + token estimates)

mod auth;
mod audit_chain;
mod audit_core;
mod authz;
mod backend;
mod breaker_core;
mod cache_core;
mod caller;
mod config;
mod crypto;
mod exec;
mod files;
mod gate_core;
mod limit_core;
mod http_upstream;
mod index;
mod jq;
mod jsonrpc;
mod lint;
mod logging;
mod modern;
mod oauth;
mod project;
mod redirect;
mod rmcp_serve;
mod scope_core;
mod secrets;
mod spec;
mod sync;
#[cfg(test)]
mod testserver;
mod tls;
// note: `jsonrpc` stays — the upstream MCP clients (upstream.rs / http_upstream.rs)
// still frame JSON-RPC by hand; only the *server* side moved to rmcp.
mod surface;
mod upstream;
mod workflow_core;
mod write_core;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};

use auth::{ClaimChecks, JwtVerifier};
use caller::Caller;
use config::Config;
use secrets::Secrets;
use surface::Surface;

/// Tool definitions above this size can't fit any client's context window.
const PASSTHROUGH_WARN_TOKENS: u64 = 1_000_000;

#[derive(Parser)]
#[command(name = "minmcp", version, about = "Minify your MCPs", disable_help_subcommand = true)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

/// Options shared by serve and inspect: which config, and who the caller is.
#[derive(Args)]
struct Common {
    #[arg(long, default_value = "min.yaml")]
    config: String,
    /// Scopes granted to this session (comma separated). Local-dev identity;
    /// prefer --jwt in production.
    #[arg(long, value_delimiter = ',', default_value = "")]
    scopes: Vec<String>,
    /// A caller JWT. Its scope claim (validated against the config/env secret)
    /// becomes the granted scopes, overriding --scopes. Also read from
    /// MINMCP_JWT, so the token need not appear in argv (`ps`, shell history).
    #[arg(long, env = "MINMCP_JWT", hide_env_values = true)]
    jwt: Option<String>,
    /// serve only: expose the surface over Streamable HTTP at this address
    /// (e.g. 127.0.0.1:8080) instead of stdio. Loopback only unless
    /// --allow-remote is given; validates Origin.
    #[arg(long)]
    http: Option<String>,
    /// serve --http only: allow binding a non-loopback address WITHOUT caller
    /// identity. Every client that can reach the port then gets this process's
    /// scopes and upstream credentials, so only do this behind an
    /// authenticating reverse proxy or on a private network. Not needed when
    /// `auth:` makes every request authenticate (a verifier or trusted_headers,
    /// without allow_anonymous).
    #[arg(long, requires = "http")]
    allow_remote: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the minified surface over stdio
    Serve(Common),
    /// Print surface statistics without serving
    Inspect(Common),
    /// Check the tamper evidence on an audit log written with `log_hmac_key`.
    ///
    /// Re-derives every line's MAC and reports the first that does not match.
    /// Exits non-zero on any failure, so it can gate a job.
    AuditVerify {
        /// The NDJSON audit log to check.
        #[arg(long)]
        file: String,
        /// The same key the writer used. Supports `${env:…}` / `${file:…}`;
        /// `${vault:…}` needs a config, so pass `--config` too.
        #[arg(long, env = "MINMCP_LOG_HMAC_KEY")]
        key: Option<String>,
        /// Config to take `log_hmac_key` (and any secret store) from, when
        /// `--key` is not given.
        #[arg(long)]
        config: Option<String>,
    },
    /// Print the `args_mac` a call with these arguments would carry in an
    /// audit log written with `log_hmac_key`, so you can find the call by its
    /// arguments without the log ever having held them.
    AuditArgs {
        /// The arguments as the agent sent them, as a JSON object (key order
        /// does not matter).
        #[arg(long)]
        args: String,
        /// The audit key; as for `audit-verify`.
        #[arg(long, env = "MINMCP_LOG_HMAC_KEY")]
        key: Option<String>,
        /// Config to take `log_hmac_key` from, when `--key` is not given.
        #[arg(long)]
        config: Option<String>,
    },
    /// Print the source map: every tool mapped back to its origin
    /// (METHOD /path or upstream tool), overlays applied, and a schema
    /// fingerprint. The minifier's source map / binding registry. With
    /// `--diff old-map.json`, compares against a saved map and reports which
    /// tools changed and which overlays must be re-verified (exit 1 if any).
    Map {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        diff: Option<String>,
    },
    /// Run overlay `verify:` checks against the live upstream — the dynamic
    /// third leg (detect → fix → verify). Calls each checked tool and asserts
    /// the result; exits non-zero if any check fails (CI / drift gate).
    Verify(Common),
    /// Static quality lint of every registered tool: best-practice smells over
    /// each tool's resolved definition, with per-rule aggregate stats. Findings
    /// are drafted, never applied.
    Lint {
        #[command(flatten)]
        common: Common,
        /// How many flagged tools to list as examples (0 = aggregate only).
        #[arg(long, default_value = "12")]
        sample: usize,
    },
    /// Who can reach what: per scope, the tools and composites the rules grant;
    /// how a request is identified and what happens without identity; limits;
    /// whether the audit trail is on and tamper-evident; and a warning for each
    /// way the deployment is more open than it may look. Read from the config,
    /// no calls made.
    Access {
        #[command(flatten)]
        common: Common,
        /// How many tool ids to list per caller (0 = counts only).
        #[arg(long, default_value = "12")]
        sample: usize,
        /// Exit non-zero if there is any warning (a CI gate).
        #[arg(long)]
        strict: bool,
    },
    /// Search tools by task description (CLI access to search_tools).
    Search {
        #[command(flatten)]
        common: Common,
        /// What you are trying to do, e.g. "create a customer".
        query: String,
        #[arg(long, default_value = "20")]
        k: usize,
    },
    /// Print a tool's full description and input schema (like `--help` for a tool).
    Help {
        #[command(flatten)]
        common: Common,
        tool_id: String,
    },
    /// Call a tool by id, with optional GraphQL-style field projection. Exits 1
    /// if the tool (or a composite's step) reports an error.
    Call {
        #[command(flatten)]
        common: Common,
        tool_id: String,
        /// Arguments as a JSON object, e.g. '{"query_params":{"limit":3}}'.
        #[arg(long, default_value = "{}")]
        args: String,
        /// Return ONLY these response fields (comma-separated dotted paths, `[]`
        /// maps over an array), e.g. --fields 'data[].id,data[].amount,has_more'.
        #[arg(long, value_delimiter = ',')]
        fields: Vec<String>,
        /// Print the whole MCP result as one JSON object (`content`, `isError`,
        /// `structuredContent`) instead of its text.
        #[arg(long)]
        json: bool,
        /// Say yes to the question an overlay's `confirm` asks before the call.
        #[arg(long)]
        yes: bool,
    },
}

/// Build the JWT verifier from config, in precedence order: a JWKS endpoint
/// (fetched here, refreshed later by the verifier), an RS256 public key, or an
/// HS256 shared secret (which may itself be a `${…}` secret reference).
///
/// Only when a token will actually be validated — `--jwt`, or `serve --http`.
/// Building it reaches the network (JWKS), and an audit command like `map` or
/// `lint` must not need the identity provider to be up.
async fn build_verifier(cfg: &Config, secrets: &Secrets, needed: bool) -> Result<Option<JwtVerifier>> {
    if !needed {
        return Ok(None);
    }
    let a = &cfg.auth;
    if let Some(url) = &a.jwks_url {
        // Fetched now (bounded — a hung endpoint fails startup with a clear
        // error), and refreshed by the verifier itself on rotation and age.
        return Ok(Some(auth::jwks_from_url(url).await?));
    }
    if let Some(pem) = a.public_key_pem()? {
        return Ok(Some(auth::rs256_from_pem(&pem)?));
    }
    if let Some(secret) = a.secret() {
        let secret = secrets.expand(&secret).await.context("resolving auth.jwt_secret")?;
        return Ok(Some(JwtVerifier::Hs256(secret.expose_secret().as_bytes().to_vec().into())));
    }
    Ok(None)
}

fn claim_checks(cfg: &Config) -> ClaimChecks {
    ClaimChecks { audience: cfg.auth.audience.clone(), issuer: cfg.auth.issuer.clone() }
}

/// The PROCESS identity: a validated `--jwt` wins; otherwise the `--scopes`
/// flag (local-dev identity). Over stdio this is the caller; over HTTP it is
/// only the fallback for requests that carry no identity of their own.
async fn resolve_caller(cfg: &Config, common: &Common, verifier: Option<&JwtVerifier>) -> Result<Caller> {
    if let Some(token) = &common.jwt {
        let verifier = verifier.ok_or_else(|| {
            anyhow::anyhow!(
                "--jwt given but no verifier configured (auth.jwt_secret / jwt_public_key / jwks_url)"
            )
        })?;
        return verifier.caller(token, &cfg.auth.scope_claim, &cfg.auth.subject_claim, &claim_checks(cfg)).await;
    }
    Ok(Caller::with_scopes(clean(common.scopes.clone())))
}

/// Everything a command needs: the shared surface, the process identity, and
/// (for `serve --http`) how each request is authenticated.
struct Built {
    surface: Arc<Surface>,
    caller: Caller,
    identity: rmcp_serve::HttpIdentity,
    /// Transport hardening for `serve --http`, lifted out before the config is
    /// consumed by the surface.
    http: config::HttpConfig,
}

async fn build(common: &Common) -> Result<Built> {
    let cfg = Config::load(&common.config)?;
    let secrets = Secrets::from_config(&cfg.secrets);
    // A verifier is only consulted for a `--jwt` process token or a per-request
    // bearer over HTTP; every other command works without the IdP.
    let needs_verifier = common.jwt.is_some() || common.http.is_some();
    let verifier = build_verifier(&cfg, &secrets, needs_verifier).await?.map(Arc::new);
    let caller = resolve_caller(&cfg, common, verifier.as_deref()).await?;
    // Built only for `serve --http`, and only when configured: introspection
    // sits in front of every authenticated request, so nothing else should pay
    // for a client it will never use.
    let introspector = match (&cfg.auth.introspection, common.http.is_some()) {
        (Some(i), true) => Some(Arc::new(crate::auth::Introspector::new(i, &secrets).await?)),
        _ => None,
    };
    if common.http.is_some() && verifier.is_some() && cfg.auth.audience.is_none() && cfg.auth.protected_resource.is_none() {
        crate::log_warn!(
            "bearer tokens are verified without an audience check, so a token minted for another \
             service is accepted; MCP requires one. Set auth.audience or auth.protected_resource"
        );
    }
    let identity = rmcp_serve::HttpIdentity::from_auth(&cfg.auth, verifier, introspector);
    let http = cfg.http.clone();
    // Rate limits key on the caller's subject, falling back to what the
    // connection knows (`Caller::rate_key`). That fallback separates direct
    // clients and certificate holders, but NOT callers behind a shared gateway:
    // they arrive on one peer address, so without an identity header they still
    // share a bucket — and unlike the anonymous case, those callers *are*
    // authenticated and hold distinct scopes, which is what makes it surprising.
    if common.http.is_some() && cfg.rate_limits.any() && !cfg.auth.names_the_caller() {
        crate::log_warn!(
            "rate limits are configured but nothing names the caller, so buckets fall back to the \
             connection (client certificate, else peer address); callers sharing one gateway will \
             share a bucket. Set `auth.trusted_headers.subject`, or use bearer tokens (whose \
             `auth.subject_claim` defaults to `sub`)"
        );
    }
    for (on, what, event) in [
        (cfg.scopes.report_only_active(), "scopes are", "would_deny"),
        (cfg.rate_limits.report_only_active(), "rate limits are", "would_rate_limit"),
        (cfg.authorizer.as_ref().is_some_and(|a| a.report_only), "the authorizer is", "authz_would_deny"),
    ] {
        if !on {
            continue;
        }
        if cfg.log_file.is_some() {
            crate::log_warn!("{what} REPORT-ONLY: nothing is refused; what would be is logged as `{event}`");
        } else {
            crate::log_warn!(
                "{what} REPORT-ONLY and there is no `log_file`, so nothing records what would be refused; \
                 set `log_file` or this setting only turns the control off"
            );
        }
    }
    let surface = Arc::new(Surface::build(cfg, secrets).await?);
    Ok(Built { surface, caller, identity, http })
}

// Multi-threaded runtime: the surface is shared, not locked, so concurrent
// callers run on separate workers and one slow upstream call blocks only
// its own caller.
#[tokio::main]
async fn main() -> Result<()> {
    logging::init(); // stderr tracing subscriber, filtered by MINMCP_LOG
    let cli = Cli::parse();
    match cli.command {
        Cmd::AuditArgs { args, key, config } => {
            let key = audit_key(key, config).await?;
            let raw: Value = serde_json::from_str(&args).context("--args must be a JSON object")?;
            // a non-object is never dispatched, so has no mac to find
            let arguments = surface::call_arguments(Some(&raw)).context("--args must be a JSON object")?;
            println!("{}", audit_chain::ArgsKey::new(key.expose_secret()).mac(&surface::canonical_args(&arguments)));
            Ok(())
        }
        Cmd::AuditVerify { file, key, config } => {
            let key = audit_key(key, config).await?;
            let verdict = audit_chain::verify(&file, key.expose_secret())?;
            if verdict.ok() {
                println!("{}: {} line(s), chain intact", file, verdict.lines);
                return Ok(());
            }
            for (line, why) in &verdict.failures {
                eprintln!("{file}:{line}: {why}");
            }
            // Non-zero so this can gate a job. The message says what a failure
            // means, because "MAC mismatch" alone does not tell an operator
            // whether to worry.
            anyhow::bail!(
                "audit chain BROKEN at line {} of {file}. Every line from there on is unverifiable. Either the log was altered or truncated, or it was written with a different key.",
                verdict.failures[0].0
            )
        }
        Cmd::Inspect(common) => {
            let b = build(&common).await?;
            println!("{}", serde_json::to_string_pretty(&b.surface.stats(&b.caller))?);
            Ok(())
        }
        Cmd::Map { common, diff } => {
            let b = build(&common).await?;
            let current = b.surface.source_map(None);
            match diff {
                None => {
                    println!("{}", serde_json::to_string_pretty(&current)?);
                    Ok(())
                }
                Some(old_path) => {
                    let old: Value = serde_json::from_str(
                        &std::fs::read_to_string(&old_path)
                            .with_context(|| format!("reading old map {old_path}"))?,
                    )?;
                    if old["fingerprint"] != current["fingerprint"] {
                        eprintln!(
                            "min-mcp: NOTE — {old_path} was saved by an older min-mcp, whose fingerprints did not \
                             cover what a schema's $refs point at. Tools that use them show as changed this \
                             once; check them, then save a new map."
                        );
                    }
                    let report = diff_maps(&old, &current);
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    if report["breaking"].as_bool().unwrap_or(false) {
                        std::process::exit(1); // CI signal: bindings need re-verification
                    }
                    Ok(())
                }
            }
        }
        Cmd::Verify(common) => {
            let b = build(&common).await?;
            let report = b.surface.verify(&b.caller).await;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report["failed"].as_u64().unwrap_or(0) > 0 {
                std::process::exit(1); // CI signal: a fix/binding no longer holds
            }
            Ok(())
        }
        Cmd::Lint { common, sample } => {
            let b = build(&common).await?;
            println!("{}", serde_json::to_string_pretty(&b.surface.lint_report(sample))?);
            Ok(())
        }
        Cmd::Access { common, sample, strict } => {
            let b = build(&common).await?;
            let report = b.surface.access_report(&b.caller, sample);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if strict && report["warnings"].as_array().is_some_and(|w| !w.is_empty()) {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Search { common, query, k } => {
            let b = build(&common).await?;
            println!("{}", b.surface.cli_search(&b.caller, &query, k));
            Ok(())
        }
        Cmd::Help { common, tool_id } => {
            let b = build(&common).await?;
            println!("{}", b.surface.cli_details(&b.caller, &tool_id));
            Ok(())
        }
        Cmd::Call { common, tool_id, args, fields, json, yes } => {
            let b = build(&common).await?;
            let arguments: Value =
                serde_json::from_str(&args).context("--args must be a JSON object")?;
            let result = b.surface.cli_call(&b.caller, &tool_id, arguments, &fields, yes).await?;
            if json {
                println!("{result}");
            } else {
                print_tool_result(&result);
            }
            if result["isError"].as_bool().unwrap_or(false) {
                std::process::exit(1); // the error is already printed, as the result
            }
            Ok(())
        }
        Cmd::Serve(common) => {
            let b = build(&common).await?;
            print_serve_banner(&b.surface, &b.caller);
            // Both transports are served by the official MCP SDK (rmcp),
            // wrapping our Surface behind its ServerHandler.
            match &common.http {
                Some(addr) => {
                    rmcp_serve::serve_http(
                        b.surface,
                        b.caller,
                        b.identity,
                        addr,
                        common.allow_remote,
                        &b.http,
                    )
                    .await
                }
                None => rmcp_serve::serve_stdio(b.surface, b.caller).await,
            }
        }
    }
}

/// The audit HMAC key for `audit-verify` / `audit-args`. It may be inline, an
/// `${env:…}`/`${file:…}` reference, or come from the config that wrote the
/// log — a `${vault:…}` one needs the config's secret store to resolve at all.
async fn audit_key(key: Option<String>, config: Option<String>) -> Result<SecretString> {
    match (key, config) {
        (Some(k), None) => Secrets::from_config(&Default::default()).expand(&k).await,
        (k, Some(cfg_path)) => {
            let cfg = Config::load(&cfg_path)?;
            let secrets = Secrets::from_config(&cfg.secrets);
            let reference = k
                .or(cfg.log_hmac_key)
                .context("no key: pass --key, or set log_hmac_key in the config")?;
            secrets.expand(&reference).await
        }
        (None, None) => {
            anyhow::bail!("no key: pass --key (or MINMCP_LOG_HMAC_KEY), or --config to read log_hmac_key")
        }
    }
}

fn clean(scopes: Vec<String>) -> Vec<String> {
    scopes.into_iter().filter(|s| !s.is_empty()).collect()
}

/// One honest line at startup (stderr — stdout is the protocol): what got
/// minified, to what, and the estimated ratio. And the line most tools won't
/// print: when the minified surface is BIGGER than declaring everything
/// (small N), say so and recommend `mode: passthrough` — a minifier that
/// can't tell you when not to minify is marketing, not measurement.
fn print_serve_banner(surface: &Surface, caller: &Caller) {
    let s = surface.stats(caller);
    let (raw, min) = (
        s["est_tokens_raw"].as_u64().unwrap_or(0),
        s["est_tokens_minified"].as_u64().unwrap_or(0),
    );
    // Large spec surfaces report raw from unresolved $ref stubs — a lower
    // bound, marked "≥"; the passthrough NOTE only fires on exact numbers.
    let exact = s["est_raw_exact"].as_bool().unwrap_or(false);
    let bound = if exact { "" } else { "≥" };
    let ratio = if min > 0 { raw as f64 / min as f64 } else { 0.0 };
    let ratio = if ratio >= 10.0 { format!("{ratio:.0}×") } else { format!("{ratio:.1}×") };
    eprintln!(
        "min-mcp: {} upstream tool(s) across {} upstream(s) → {} surface tool(s); ~{} tokens vs {bound}{} raw ({bound}{ratio})",
        s["upstream_tools"], s["upstreams_active"], s["surface_tools"], min, raw
    );
    if s["mode"] == "passthrough" && min >= PASSTHROUGH_WARN_TOKENS {
        eprintln!(
            "min-mcp: NOTE — passthrough declares ~{min} tokens of tools, far more than any \
             client can load; remove `mode: passthrough` to serve three searchable tools"
        );
    }
    if s["mode"] == "three_tool" && exact && min >= raw && raw > 0 {
        eprintln!(
            "min-mcp: NOTE — at this size the minified surface is not smaller than declaring \
             every tool (~{min} vs ~{raw} tokens); consider `mode: passthrough` until the \
             surface grows"
        );
    }
}

/// Index a source map to (tool_id -> schema_sha) and the set of tool_ids that
/// carry an overlay.
fn index_source_map(m: &Value) -> (HashMap<String, String>, HashSet<String>) {
    let mut sha = HashMap::new();
    let mut overlaid = HashSet::new();
    for t in m["tools"].as_array().into_iter().flatten() {
        if let Some(id) = t["tool_id"].as_str() {
            if let Some(s) = t["schema_sha"].as_str() {
                sha.insert(id.to_string(), s.to_string());
            }
            if !t["overlay"].is_null() {
                overlaid.insert(id.to_string());
            }
        }
    }
    (sha, overlaid)
}

/// Diff two source maps: which tools' schemas changed/were removed/added, and
/// which overlays therefore need re-verification. `breaking` is true iff an
/// overlaid tool changed or vanished. An overlay left behind by a tool that is
/// already gone from both maps counts too: it is still doing nothing.
fn diff_maps(old: &Value, cur: &Value) -> Value {
    let (old_sha, old_overlaid) = index_source_map(old);
    let (cur_sha, cur_overlaid) = index_source_map(cur);
    let (mut changed, mut removed, mut added) = (Vec::new(), Vec::new(), Vec::new());
    for (id, s) in &cur_sha {
        match old_sha.get(id) {
            Some(o) if o != s => changed.push(id.clone()),
            None => added.push(id.clone()),
            _ => {}
        }
    }
    for id in old_sha.keys() {
        if !cur_sha.contains_key(id) {
            removed.push(id.clone());
        }
    }
    let mut affected: Vec<String> = changed
        .iter()
        .filter(|id| cur_overlaid.contains(*id))
        .chain(removed.iter().filter(|id| old_overlaid.contains(*id)))
        .cloned()
        .collect();
    affected.extend(cur["orphan_overlays"].as_array().into_iter().flatten().filter_map(|o| o["tool"].as_str().map(String::from)));
    for v in [&mut changed, &mut removed, &mut added, &mut affected] {
        v.sort();
        v.dedup();
    }
    let breaking = !affected.is_empty();
    json!({
        "changed": changed,
        "removed": removed,
        "added": added,
        "overlays_to_reverify": affected,
        "breaking": breaking,
    })
}

/// Print a tool result's text content to stdout (the payload the model would
/// see) — for the `minmcp call` CLI, so output pipes into `jq` etc.
fn print_tool_result(result: &Value) {
    match result.get("content").and_then(Value::as_array) {
        Some(blocks) => {
            for b in blocks {
                if let Some(t) = b.get("text").and_then(Value::as_str) {
                    println!("{t}");
                } else if let Some(ty) = b.get("type").and_then(Value::as_str) {
                    // non-text block (image, audio, resource…): a placeholder so the
                    // CLI doesn't silently swallow it (real MCP clients get it whole).
                    let mime = b.get("mimeType").and_then(Value::as_str).unwrap_or("");
                    let bytes = b.get("data").and_then(Value::as_str).map(str::len).unwrap_or(0);
                    let mime = if mime.is_empty() { String::new() } else { format!(" {mime}") };
                    let bytes = if bytes > 0 { format!(", {bytes} bytes") } else { String::new() };
                    println!("[{ty}{mime}{bytes}]");
                }
            }
            if result.get("structuredContent").is_some() {
                println!("[+ structuredContent]");
            }
        }
        None => println!("{}", serde_json::to_string_pretty(result).unwrap_or_default()),
    }
}

