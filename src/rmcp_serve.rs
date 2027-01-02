//! Server-facing transports via the official MCP SDK (`rmcp`).
//!
//! min-mcp's `Surface` stays the single source of truth for the tool catalog
//! and dispatch; this module puts it *behind* rmcp's `ServerHandler`, so the
//! agent-facing wire protocol is the SDK's (spec-tracked) rather than our
//! hand-rolled JSON-RPC. The upstream clients, the OpenAPI spec executor, and
//! the whole minify/overlay/projection surface are unchanged — rmcp has no
//! concept of relaying arbitrary upstream tools, so that half remains ours.
//!
//! **Identity.** Every handler resolves a `Caller` per request. Over HTTP the
//! guard in [`serve_http`] authenticates the request (a validated bearer, or
//! identity headers from a trusted gateway) and attaches the caller to the
//! request; rmcp carries the request parts into the handler's context. Over
//! stdio there are no request parts, so the caller is the process identity
//! (`--jwt` / `--scopes`). The surface is shared (`Arc`), not locked: a slow
//! call blocks only its own caller.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, GetPromptRequestParams,
    GetPromptResponse, GetPromptResult, Implementation, ListPromptsResult, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse,
    ReadResourceResult, ServerCapabilities, ServerConfig, SubscriptionFilter, Tool, CacheScope,
    ElicitRequest, ElicitRequestParams, ElicitationAction, ElicitationSchema, InputRequest,
    InputRequests, InputRequiredResult, InputResponses,
};
use rmcp::service::{RequestContext, SubscriptionContext};
use rmcp::transport::io::stdio;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use tokio::sync::watch;

use crate::auth::{ClaimChecks, JwtVerifier};
use crate::caller::Caller;
use crate::config::TrustedHeaders;
use crate::surface::{how_long, visible, Ask, Reply, Said, Surface, What, ANSWER_WITHIN};

/// How long a TLS handshake may take before the connection is dropped. Not
/// configurable on purpose: it bounds an allocation no legitimate client comes
/// near, and a knob here is one more thing to get wrong.
/// How long a client may take to complete the TLS handshake. Short on purpose:
/// an un-handshaked socket is the cheapest thing for an attacker to create and
/// carries no legitimate reason to stall.
const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a connection may go without producing a request head, on either
/// scheme. This bounds the same "opens a socket and sends nothing" hazard, but
/// hyper applies it to EVERY head on a connection, not just the first — so it
/// doubles as the idle keep-alive timeout, and a value as short as the handshake
/// deadline would drop a connection whenever an agent paused to think, charging
/// a fresh TCP (and TLS) handshake to the next tool call. 30s keeps the bound
/// while leaving normal think-time alone.
const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// rmcp `ServerHandler` over a shared `Surface`.
#[derive(Clone)]
pub struct MinMcpServer {
    surface: Arc<Surface>,
    /// The identity used when a request carries none: stdio, or HTTP with no
    /// identity configured (or `allow_anonymous`).
    process_caller: Arc<Caller>,
    /// True when every HTTP request must carry its own identity.
    identity_enforced: bool,
    /// Turns true when the client has gone or the server is stopping. Requests
    /// in flight are waited for then, and a `listen` would never finish.
    leaving: watch::Receiver<bool>,
}

impl MinMcpServer {
    pub fn new(
        surface: Arc<Surface>,
        process_caller: Caller,
        identity_enforced: bool,
        leaving: watch::Receiver<bool>,
    ) -> Self {
        Self { surface, process_caller: Arc::new(process_caller), identity_enforced, leaving }
    }

    /// The caller for this request: what the HTTP guard attached, else the
    /// process identity (stdio has no request parts).
    ///
    /// When identity is enforced, a request that reaches a handler *without*
    /// one is refused rather than silently served as the process — the process
    /// may hold broader scopes (`--scopes admin`) than any real caller, so
    /// falling back would hand them to whoever slipped past the guard. Today
    /// rmcp attaches request parts on every HTTP path; this makes a future one
    /// that doesn't a 400, not a privilege escalation.
    fn caller(&self, ctx: &RequestContext<RoleServer>) -> Result<Arc<Caller>, ErrorData> {
        if let Some(c) = ctx
            .extensions
            .get::<http::request::Parts>()
            .and_then(|p| p.extensions.get::<Arc<Caller>>().cloned())
        {
            return Ok(c);
        }
        if self.identity_enforced {
            crate::log_warn!("refusing a request that carried no caller identity");
            return Err(ErrorData::invalid_request(
                "unauthenticated: this request carried no caller identity",
                None,
            ));
        }
        Ok(self.process_caller.clone())
    }
}

impl ServerHandler for MinMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.capabilities =
            ServerCapabilities::builder().enable_tools().enable_resources().enable_prompts().build();
        // Only a passthrough listing changes when an upstream's tools do; the
        // three meta-tools are fixed, and what changes behind them is searched.
        if self.surface.is_passthrough() {
            if let Some(t) = info.capabilities.tools.as_mut() {
                t.list_changed = Some(true);
            }
        }
        info.server_info = Implementation::new("min-mcp", env!("CARGO_PKG_VERSION"));
        // Passthrough has no meta-tools: every tool is already in tools/list.
        if !self.surface.is_passthrough() {
            info.instructions = Some(
                "Minified MCP surface. Use search_tools to find a tool, get_tool_details for its \
                 schema, then call_tool to run it."
                    .to_string(),
            );
        }
        info
    }

    /// Only a passthrough listing ever changes. The SDK narrows this to what
    /// `get_info` advertises, which is tools.
    fn accepted_subscription_filter(&self, requested: &SubscriptionFilter) -> Option<SubscriptionFilter> {
        self.surface.is_passthrough().then(|| requested.clone())
    }

    /// Tell a client that asked when the tools change. Upstreams are otherwise
    /// checked when a request comes in, and a client that is only listening
    /// sends none, so this checks for it.
    async fn listen(&self, subscription: SubscriptionContext) -> Result<(), ErrorData> {
        let mut changes = self.surface.catalog_changes();
        let mut leaving = self.leaving.clone();
        let mut tick = tokio::time::interval(LISTEN_CHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = subscription.cancelled() => return Ok(()),
                _ = async { leaving.wait_for(|gone| *gone).await.is_ok() } => return Ok(()),
                changed = changes.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    if subscription.accepted().tools_list_changed == Some(true)
                        && subscription.sink().notify_tool_list_changed().await.is_err()
                    {
                        return Ok(()); // the client has gone
                    }
                }
                _ = tick.tick() => {
                    self.surface.refresh_if_due().await;
                }
            }
        }
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let caller = self.caller(&context)?;
        let v = self.surface.list_resources(&caller).await;
        // Per-entry tolerant, like list_tools below: one malformed upstream
        // entry (missing `name`, wrong-typed field) must drop THAT entry, not
        // fail the whole merged listing (min-mcp's own resource included).
        Ok(ListResourcesResult::with_all_items(collect_valid(&v, "resources")).with_ttl_ms(LIST_TTL_MS).with_cache_scope(CacheScope::Private))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let caller = self.caller(&context)?;
        let v = until_cancelled(context.ct.cancelled(), self.surface.read_resource(&caller, &request.uri))
            .await?
            .map_err(|e| read_error(&e, &request.uri, context.protocol_version()))?;
        let result: ReadResourceResult = serde_json::from_value(v)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(result.into())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        let caller = self.caller(&context)?;
        let v = self.surface.list_prompts(&caller).await;
        Ok(ListPromptsResult::with_all_items(collect_valid(&v, "prompts")).with_ttl_ms(LIST_TTL_MS).with_cache_scope(CacheScope::Private))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        let caller = self.caller(&context)?;
        let args = request.arguments.map(Value::Object).unwrap_or(Value::Null);
        let v = until_cancelled(context.ct.cancelled(), self.surface.get_prompt(&caller, &request.name, args))
            .await?
            .map_err(|e| ErrorData::invalid_params(format!("{e:#}"), None))?;
        let result: GetPromptResult = serde_json::from_value(v)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(result.into())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let caller = self.caller(&context)?;
        self.surface.refresh_if_due().await;
        let listing = self.surface.list_tools(&caller);
        let tools = listing
            .get("tools")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(json_to_tool).collect())
            .unwrap_or_default();
        // Single-page: the surface returns the whole (already minified) catalog.
        Ok(ListToolsResult::with_all_items(tools).with_ttl_ms(LIST_TTL_MS).with_cache_scope(CacheScope::Private))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let caller = self.caller(&context)?;
        // An upstream's tools changed: re-index before serving. In passthrough
        // the listing this client holds is now out of date, so say so; other
        // clients see the change when their cached list expires (`ttlMs`). From
        // 2026-07-28 only a client that asked is told, on its `listen` stream.
        let modern = context.protocol_version().is_some_and(|v| v >= ProtocolVersion::V_2026_07_28);
        if self.surface.refresh_if_due().await && self.surface.is_passthrough() && !modern {
            let _ = context.peer.notify_tool_list_changed().await;
        }
        // Not the re-index above: it is for every client, not this one.
        until_cancelled(context.ct.clone().cancelled_owned(), self.answer(&caller, request, context, modern)).await?
    }
}

impl MinMcpServer {
    /// The answer to a `tools/call`.
    async fn answer(
        &self,
        caller: &Caller,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
        modern: bool,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.to_string();
        let args = request.arguments.map(Value::Object).unwrap_or_else(|| json!({}));
        // The client's request `_meta` crosses to the upstream call made on its
        // behalf — trace context, a vendor envelope — minus the keys that name
        // this hop. rmcp lifts it off the wire into the context (the typed
        // `request.meta` stays empty on the way in, by its contract).
        let meta = crate::modern::forward_meta(&context.meta);
        // The surface returns every tool-level outcome — client-side argument
        // errors, upstream isError, timeouts, AND transport failures — as an
        // isError result (Ok), so the agent can reason about it. Only a failure
        // of min-mcp itself reaches the Err branch; `{:#}` keeps the cause chain.
        let run = async |args: Value, ask: &Ask| {
            let r = self.surface.call_with_meta(caller, &name, args, meta.as_ref(), Some(ask)).await;
            r.map(|r| value_to_call_result(&r)).map_err(|e| ErrorData::internal_error(format!("{e:#}"), None))
        };
        let mut reply = request.request_state.map(|state| {
            let (said, content) = said(request.input_responses.as_ref());
            Reply { state, said, content }
        });
        let able = (self.surface.confirms_lost_writes() || self.surface.confirms_calls()) && can_be_asked(&context);
        let mut args = args;
        let mut asked = 0;
        loop {
            let able = able && asked < QUESTIONS_MAX;
            let ask = Ask::new(able, reply.take());
            let again = able.then(|| args.clone());
            let result = run(args, &ask).await?;
            let (Some(question), Some(same)) = (ask.into_question(), again) else { return Ok(result.into()) };
            args = same;
            asked += 1;
            let no_fields = json!({"type": "object", "properties": {}}); // yes or no
            let (key, message, form) = match question.what {
                // three-tool mode wraps the tool's own arguments
                What::Again { tool_id, sent_s_ago } => {
                    let args = if self.surface.is_passthrough() { &args } else { &args["arguments"] };
                    (SEND_AGAIN, message(&tool_id, sent_s_ago, args), no_fields)
                }
                What::Call { text, form } => (CONFIRM, text, form),
            };
            let params = ElicitRequestParams::FormElicitationParams {
                meta: None,
                message,
                requested_schema: serde_json::from_value::<ElicitationSchema>(form)
                    .map_err(|e| ErrorData::internal_error(format!("a form that can't be asked: {e}"), None))?,
            };
            // From 2026-07-28 the question is the result, and the client calls again
            // with the answer. Before, the server asks while the call waits.
            if modern {
                let ask = InputRequest::Elicitation(ElicitRequest::new(params));
                return Ok(InputRequiredResult::new(Some(InputRequests::from([(key.into(), ask)])), Some(question.state)).into());
            }
            let (said, content) = match context.peer.create_elicitation_with_timeout(params, Some(ANSWER_WITHIN)).await {
                Ok(r) if r.action == ElicitationAction::Accept => (Said::Yes, r.content.unwrap_or_default()),
                Ok(r) if r.action == ElicitationAction::Decline => (Said::No, Value::Null),
                Ok(_) => (Said::Closed, Value::Null),
                Err(e) => {
                    crate::log_warn!("asking the user failed, so nothing was sent: {e}");
                    return Ok(result.into());
                }
            };
            reply = Some(Reply { state: question.state, said, content });
        }
    }
}

/// Run `work` until it is done or the client cancels the request: with
/// `notifications/cancelled`, or since 2026-07-28 over HTTP by hanging up.
/// Dropping the work is what stops it. What it had sent upstream is cancelled
/// there in turn, a write among it stays in doubt, and the `call` line is
/// written, each by a guard of its own.
async fn until_cancelled<T>(
    cancelled: impl std::future::Future<Output = ()>,
    work: impl std::future::Future<Output = T>,
) -> Result<T, ErrorData> {
    tokio::select! {
        biased;
        done = work => Ok(done),
        // The SDK sends no answer to a cancelled request, so nobody reads this.
        () = cancelled => Err(ErrorData::internal_error("the request was cancelled", None)),
    }
}

/// The names of the questions, and of their answers: about a held write, and
/// about a call whose overlay has a `confirm`.
const SEND_AGAIN: &str = "send_again";
const CONFIRM: &str = "confirm";

/// How many questions one waiting call can lead to: whether to make it, and
/// whether to do so though it may have been done before.
const QUESTIONS_MAX: usize = 2;

/// How much of a write's arguments the person asked about it is shown.
const SHOWN_ARGS_MAX: usize = 600;

/// Can this client put a yes-or-no question to a person? An empty
/// `elicitation` means forms, by the spec.
fn can_be_asked(context: &RequestContext<RoleServer>) -> bool {
    context.client_capabilities().and_then(|c| c.elicitation).is_some_and(|e| e.form.is_some() || e.url.is_none())
}

/// What was said, and filled in with it.
fn said(answers: Option<&InputResponses>) -> (Said, Value) {
    let answer = answers.and_then(|a| a.get(CONFIRM).or_else(|| a.get(SEND_AGAIN)));
    let said = match answer.and_then(|a| a["action"].as_str()) {
        Some("accept") => Said::Yes,
        Some("decline") => Said::No,
        Some("cancel") => Said::Closed,
        _ => Said::Nothing,
    };
    (said, answer.map(|a| a["content"].clone()).unwrap_or_default())
}

/// The question about a held write. The agent chose the arguments, so they are
/// shown as JSON, and after min-mcp's own words.
fn message(tool_id: &str, sent_s_ago: u64, args: &Value) -> String {
    let ago = how_long(sent_s_ago);
    format!(
        "Send this again? {tool_id} was already called with the same arguments {ago} ago and no clear answer came back, so it \
         may have gone through. If it did, sending it again does it twice.\n\nArguments: {}",
        visible(&args.to_string(), SHOWN_ARGS_MAX)
    )
}

/// Deserialize each entry of `listing[key]` individually, dropping (and
/// logging) the ones that don't fit rmcp's typed model — a Vec deserialization
/// is atomic, and one non-compliant upstream entry must not empty the merge.
fn collect_valid<T: serde::de::DeserializeOwned>(listing: &Value, key: &str) -> Vec<T> {
    listing
        .get(key)
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| match serde_json::from_value::<T>(e.clone()) {
                    Ok(v) => Some(v),
                    Err(err) => {
                        crate::log_warn!("dropping malformed {key} entry from listing: {err}");
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// One surface tool → rmcp `Tool`, with whatever definition fields it carries.
/// Fields rmcp's typed model refuses degrade to the core three: an upstream's
/// malformed `annotations` must not cost the agent the tool.
fn json_to_tool(v: &Value) -> Option<Tool> {
    if let Ok(tool) = serde_json::from_value::<Tool>(v.clone()) {
        return Some(tool);
    }
    let name = v.get("name").and_then(Value::as_str)?.to_string();
    let description = v.get("description").and_then(Value::as_str).unwrap_or("").to_string();
    let schema = v.get("inputSchema").and_then(Value::as_object).cloned().unwrap_or_default();
    Some(Tool::new(name, description, Arc::new(schema)))
}

/// How often a `subscriptions/listen` stream looks for a changed upstream. It
/// asks the upstream nothing unless one said it changed or its `ttlMs` ran out.
const LISTEN_CHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a client may reuse a list result (MCP 2026-07-28
/// `ttlMs`). Unset, a client may refetch before every use. A
/// minute bounds how stale a passthrough catalog can be after an upstream
/// changes. Lists are `private`: scopes make them differ per caller.
const LIST_TTL_MS: u64 = 60_000;

/// The error for a failed `resources/read`. "Not found" is -32602 from
/// 2026-07-28 and -32002 before it, whether min-mcp or the upstream decided
/// it. An upstream's other errors pass through with their code, except those
/// about min-mcp's own session with it; everything else is internal.
fn read_error(e: &anyhow::Error, uri: &str, version: Option<ProtocolVersion>) -> ErrorData {
    let msg = format!("{e:#}");
    let not_found = |data: Option<Value>| match &version {
        Some(v) if *v >= ProtocolVersion::V_2026_07_28 => ErrorData::invalid_params(msg.clone(), data),
        _ => ErrorData::resource_not_found(msg.clone(), data),
    };
    if e.downcast_ref::<crate::surface::UnknownResource>().is_some() {
        return not_found(Some(json!({"uri": uri})));
    }
    if let Some(rpc) = e.downcast_ref::<crate::modern::RpcError>() {
        let data = rpc.error.get("data").cloned();
        match rpc.error.get("code").and_then(Value::as_i64) {
            // A legacy upstream's not-found, for a client on either revision.
            Some(-32002) => return not_found(data),
            Some(c) if crate::modern::is_negotiation_error(c) => {}
            Some(c) => {
                if let Ok(code) = i32::try_from(c) {
                    return ErrorData::new(rmcp::model::ErrorCode(code), msg, data);
                }
            }
            None => {}
        }
    }
    ErrorData::internal_error(msg, None)
}

/// A surface tool result `{content:[...], isError, structuredContent?}` → rmcp
/// `CallToolResult`. Each content block deserializes straight from its MCP JSON
/// (text/image/audio/resource all round-trip); a block that somehow doesn't is
/// degraded to its text, never dropped.
fn value_to_call_result(result: &Value) -> CallToolResult {
    let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let content: Vec<ContentBlock> = result
        .get("content")
        .and_then(Value::as_array)
        .map(|blocks| {
            blocks
                .iter()
                .map(|b| {
                    serde_json::from_value::<ContentBlock>(b.clone()).unwrap_or_else(|_| {
                        ContentBlock::text(b.get("text").and_then(Value::as_str).unwrap_or("").to_string())
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out =
        if is_error { CallToolResult::error(content) } else { CallToolResult::success(content) };
    out.structured_content = result.get("structuredContent").cloned();
    out
}

/// Serve the minified surface over stdio using rmcp's transport, running until
/// the client disconnects. One process, one caller.
pub async fn serve_stdio(surface: Arc<Surface>, caller: Caller) -> Result<()> {
    // stdio is one process, one caller: there is no per-request identity to
    // enforce, so the process identity is the caller by definition.
    let (stdin, stdout) = stdio();
    let (ended, leaving) = watch::channel(false);
    let input = Input { stdin, ended };
    let running = MinMcpServer::new(surface, caller, false, leaving).serve((input, stdout)).await?;
    running.waiting().await?;
    Ok(())
}

/// Stdin, which says when it has ended: the client is gone, but the SDK tells
/// only its own loop.
struct Input {
    stdin: tokio::io::Stdin,
    ended: watch::Sender<bool>,
}

impl tokio::io::AsyncRead for Input {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let (before, room) = (buf.filled().len(), buf.remaining() > 0);
        let read = std::pin::Pin::new(&mut self.stdin).poll_read(cx, buf);
        if let std::task::Poll::Ready(r) = &read {
            if r.is_err() || (room && buf.filled().len() == before) {
                self.ended.send_replace(true);
            }
        }
        read
    }
}

/// How HTTP requests are authenticated, from `auth:`.
pub struct HttpIdentity {
    pub verifier: Option<Arc<JwtVerifier>>,
    /// Asks the authorization server whether a validly-signed token is still
    /// live. Separate from the verifier because it answers a different
    /// question: the verifier says "this was issued and has not lapsed", this
    /// says "and it has not been revoked since".
    pub introspector: Option<Arc<crate::auth::Introspector>>,
    pub checks: ClaimChecks,
    pub scope_claim: String,
    pub subject_claim: String,
    pub trusted: Option<TrustedHeaders>,
    pub allow_anonymous: bool,
    /// RFC 9728 metadata, when `auth.protected_resource` is set.
    pub metadata: Option<Arc<ResourceMetadata>>,
}

/// The RFC 9728 document, rendered once, and where it is served.
pub struct ResourceMetadata {
    /// The JSON body.
    doc: String,
    /// Its URL, named in every 401 challenge so a client can find it.
    url: String,
    /// Paths answered: the RFC's path-inserted form, and the bare root form
    /// that clients fall back to.
    paths: Vec<String>,
}

const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

impl ResourceMetadata {
    pub fn new(pr: &crate::config::ProtectedResource) -> Self {
        let mut doc = json!({
            "resource": pr.resource,
            "authorization_servers": pr.authorization_servers,
            "bearer_methods_supported": ["header"],
        });
        if !pr.scopes_supported.is_empty() {
            doc["scopes_supported"] = json!(pr.scopes_supported);
        }
        // Validated at config load: an http(s) URL.
        let (origin, raw_path) = match reqwest::Url::parse(&pr.resource) {
            Ok(u) => (u.origin().ascii_serialization(), u.path().to_string()),
            Err(_) => (String::new(), String::new()),
        };
        let path = raw_path.trim_end_matches('/');
        let inserted = format!("{WELL_KNOWN}{path}");
        let mut paths = vec![inserted.clone()];
        // A client deriving the path from `resource` literally keeps its
        // trailing slash.
        if raw_path.len() > 1 && raw_path.ends_with('/') {
            paths.push(format!("{WELL_KNOWN}{raw_path}"));
        }
        if !path.is_empty() {
            paths.push(WELL_KNOWN.to_string());
        }
        ResourceMetadata { doc: doc.to_string(), url: format!("{origin}{inserted}"), paths }
    }

    fn serves(&self, path: &str) -> bool {
        self.paths.iter().any(|p| p == path)
    }
}

/// Why a request was refused, rendered as a 401.
#[derive(Debug)]
struct Refusal {
    /// The `WWW-Authenticate` challenge.
    challenge: String,
    reason: String,
}

impl HttpIdentity {
    /// Everything the request guard needs, from one `auth:` section — so a new
    /// auth knob is added in `Auth` and here, never copied field by field at
    /// the call site (where the HTTP path could silently keep a default).
    pub fn from_auth(
        a: &crate::config::Auth,
        verifier: Option<Arc<JwtVerifier>>,
        introspector: Option<Arc<crate::auth::Introspector>>,
    ) -> Self {
        HttpIdentity {
            verifier,
            introspector,
            // A published resource is the audience its tokens must name (MCP
            // forbids accepting tokens minted for another service).
            checks: ClaimChecks {
                audience: a.audience.clone().or_else(|| a.protected_resource.as_ref().map(|p| p.resource.clone())),
                issuer: a.issuer.clone(),
            },
            scope_claim: a.scope_claim.clone(),
            subject_claim: a.subject_claim.clone(),
            trusted: a.trusted_headers.clone(),
            allow_anonymous: a.allow_anonymous,
            metadata: a.protected_resource.as_ref().map(|pr| Arc::new(ResourceMetadata::new(pr))),
        }
    }

    /// A `WWW-Authenticate` value: `Bearer`, the error if any, and where the
    /// resource metadata lives, so a client can start the OAuth flow from it.
    fn challenge(&self, error: Option<&str>) -> String {
        let mut parts = Vec::new();
        if let Some(e) = error {
            parts.push(format!("error=\"{e}\""));
        }
        if let Some(m) = &self.metadata {
            parts.push(format!("resource_metadata=\"{}\"", m.url));
        }
        if parts.is_empty() {
            "Bearer".to_string()
        } else {
            format!("Bearer {}", parts.join(", "))
        }
    }

    /// The metadata document, if this request asks for it. Served before
    /// authentication: a client reads it to learn how to authenticate.
    fn metadata_for(&self, method: &hyper::Method, path: &str) -> Option<&str> {
        let m = self.metadata.as_ref()?;
        (method == hyper::Method::GET && m.serves(path)).then_some(m.doc.as_str())
    }

    /// Is any identity source configured? Without one every request is the
    /// process caller (the local-dev model).
    pub fn required(&self) -> bool {
        self.verifier.is_some() || self.trusted.is_some()
    }

    /// Do requests HAVE to authenticate (identity configured, no anonymous
    /// fallback)? This is what lets a non-loopback bind stand without
    /// `--allow-remote`.
    pub fn enforced(&self) -> bool {
        self.required() && !self.allow_anonymous
    }

    /// The caller a request identifies, in precedence: a bearer validated by
    /// the verifier; identity headers from the trusted gateway; the process
    /// identity when nothing is configured (or anonymous is allowed); else 401.
    async fn authenticate(&self, headers: &hyper::HeaderMap, process: &Arc<Caller>) -> Result<Arc<Caller>, Refusal> {
        let bearer = headers
            .get(hyper::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                let (scheme, tok) = v.trim().split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then_some(tok.trim())
            });
        if let (Some(tok), Some(verifier)) = (bearer, &self.verifier) {
            let claims = match verifier.claims(tok, &self.checks).await {
                Ok(c) => c,
                Err(e) => {
                    return Err(Refusal {
                        challenge: self.challenge(Some("invalid_token")),
                        reason: format!("invalid bearer token: {e:#}"),
                    })
                }
            };
            // Signature and `exp` say the token was issued and has not lapsed.
            // Only the authorization server knows whether it was revoked since.
            if let Some(introspector) = &self.introspector {
                let exp = claims.get("exp").and_then(Value::as_u64);
                match introspector.active(tok, exp).await {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(Refusal {
                            challenge: self.challenge(Some("invalid_token")),
                            reason: "bearer token has been revoked".to_string(),
                        })
                    }
                    Err(e) => {
                        return Err(Refusal {
                            challenge: self.challenge(Some("temporarily_unavailable")),
                            reason: format!("could not verify token status: {e:#}"),
                        })
                    }
                }
            }
            let subject = claims.get(&self.subject_claim).and_then(Value::as_str).map(str::to_string);
            return Ok(Arc::new(Caller::new(
                crate::auth::extract_scopes(&claims, &self.scope_claim),
                subject,
            )));
        }
        if let Some(t) = &self.trusted {
            if let Some(raw) = headers.get(t.scopes.as_str()).and_then(|v| v.to_str().ok()) {
                let scopes = raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                let subject = t
                    .subject
                    .as_deref()
                    .and_then(|h| headers.get(h))
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                return Ok(Arc::new(Caller::new(scopes, subject)));
            }
        }
        if !self.required() || self.allow_anonymous {
            return Ok(process.clone());
        }
        Err(Refusal {
            challenge: self.challenge(None),
            reason: "unauthorized: this server requires an Authorization: Bearer token (or identity \
                     headers from the configured gateway)"
                .to_string(),
        })
    }
}
/// Loopback origins, in the form rmcp's `allowed_origins` matches against.
///
/// This USED to be a hand-rolled validator. rmcp does RFC 6454 normalisation
/// itself (`origin_is_allowed`), and our own copy of a mechanism the transport
/// owns is exactly how the body cap silently kept rmcp's 4 MiB default instead
/// of the configured one — so the rule is now expressed as data and the
/// matching is the SDK's.
///
/// Shape matters, and follows rmcp's comparison
/// (`scheme == scheme && host == host && (allowed_port.is_none() || ports equal)`):
///
/// - **No port** on any entry, because a portless entry matches ANY port. A
///   browser talking to a loopback server can be on any port.
/// - **Both schemes**, because rmcp compares the scheme exactly, where the old
///   validator ignored it.
/// - **`localhost.`** as well as `localhost`: the trailing-dot FQDN form is
///   legitimate and the old validator accepted it.
/// - **Both spellings of the IPv6 loopback**, since rmcp normalises brackets
///   away but does not expand `::1` to its long form.
/// - **Not `null`**, the opaque origin of a sandboxed iframe or `file://` page:
///   any website can open such an iframe, so allowing it lets every page the
///   user visits past this check. `http.allowed_origins` can add it back.
///
/// An ABSENT Origin needs no entry: rmcp allows it, because non-browser clients
/// (agents, curl, the SDKs) never send one.
const LOOPBACK_ORIGINS: &[&str] = &[
    "http://localhost",
    "https://localhost",
    "http://localhost.",
    "https://localhost.",
    "http://127.0.0.1",
    "https://127.0.0.1",
    "http://[::1]",
    "https://[::1]",
    "http://[0:0:0:0:0:0:0:1]",
    "https://[0:0:0:0:0:0:0:1]",
];

/// Serve the minified surface over Streamable HTTP using rmcp's
/// `StreamableHttpService` (JSON-RPC over POST, SSE for streamed replies,
/// session ids), driven on a TCP listener by hyper, with caller authentication
/// (see [`HttpIdentity::authenticate`]) in front of every request; the caller
/// rides the request into the handler. One shared `Surface` backs every session.
///
/// The listener is loopback-only unless `allow_remote` is set, identity is
/// enforced on every request, OR mutual TLS is required (`http.tls.client_ca_file`
/// — a real authentication boundary, though a channel-level one) — without one
/// of those, anyone who can reach the port gets the process's scopes and every
/// upstream credential it holds.
///
/// DNS-rebinding defences depend on the bind. A **loopback** server validates
/// both headers: `Host` (rmcp's allow-list) and `Origin` (see
/// [`LOOPBACK_ORIGINS`], matched by rmcp) — that is the attack's shape: a page on
/// `evil.example` resolving to 127.0.0.1. A **non-loopback** server cannot
/// validate `Host` — clients address it by whatever name or address they
/// reach it on, and rmcp's loopback-only default would 403 every one of them —
/// so Host validation is off. The `Origin` check stays on under
/// `--allow-remote` (no auth, so a rebinding page must still be refused) and
/// is off when identity is enforced: a rebinding page cannot present a
/// bearer, and a legitimate browser-based client with one must not be refused
/// for having a non-loopback origin.
pub async fn serve_http(
    surface: Arc<Surface>,
    process_caller: Caller,
    identity: HttpIdentity,
    addr: &str,
    allow_remote: bool,
    http_cfg: &crate::config::HttpConfig,
) -> Result<()> {
    use anyhow::Context;
    use hyper::server::conn::http1;
    use hyper_util::rt::TokioIo;
    use hyper_util::service::TowerToHyperService;
    use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
    use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
    use tokio::net::TcpListener;
    use tower::Layer;

    // Not `stopping` below, which counts its receivers to see connections end.
    let (leave, leaving) = watch::channel(false);
    let server = MinMcpServer::new(surface, process_caller, identity.enforced(), leaving);
    let process_caller = server.process_caller.clone();
    let identity = Arc::new(identity);

    let listener = TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"))?;
    let local = listener.local_addr().context("reading the bound address")?;
    // Checked on the RESOLVED address, so every spelling of loopback passes
    // (`localhost`, `127.0.0.1`, `[::1]`) and every spelling of "everyone" is
    // caught (`0.0.0.0`, `[::]`, a LAN ip, a public hostname).
    // Built before the guard so the guard can ask it what it enforces, rather
    // than re-deriving that from config (see `crate::tls::Tls`). A bad
    // certificate is a deployment error: failing every handshake is worse than
    // never binding.
    let tls = http_cfg.tls.as_ref().map(crate::tls::acceptor).transpose()?;
    // Mutual TLS authenticates the CHANNEL: only a client holding a certificate
    // signed by the configured CA can open a connection at all. That is a real
    // authentication boundary, so it satisfies the non-loopback guard the same
    // way per-request identity does — though every such client still shares the
    // process's scopes, which is why it is not a substitute for `auth:`.
    let mutual_tls = tls.as_ref().is_some_and(|t| t.requires_client_cert);
    if !local.ip().is_loopback() && !allow_remote && !identity.enforced() && !mutual_tls {
        anyhow::bail!(
            "refusing to serve HTTP on non-loopback address {local} without caller identity: \
             every client that can reach it would get this process's scopes and upstream \
             credentials. Either configure `auth:` (a JWT verifier or trusted_headers, \
             without allow_anonymous) so each request is authenticated, require client \
             certificates (`http.tls.client_ca_file`), bind 127.0.0.1, or pass \
             --allow-remote if an authenticating proxy or a private network is in front."
        );
    }
    let remote = !local.ip().is_loopback();
    if remote {
        if identity.enforced() {
            crate::log_info!("serving HTTP on non-loopback {local}; every request must authenticate");
        } else if mutual_tls {
            crate::log_warn!(
                "serving HTTP on non-loopback {local}: a client certificate is required, but requests \
                 carry no identity of their own, so every certificate holder is the process caller"
            );
        } else {
            crate::log_warn!("serving HTTP on non-loopback {local} with NO inbound authentication (--allow-remote)");
        }
    }
    // See the doc comment above for why these follow the bind.
    let check_origin = !(remote && identity.enforced());
    let limits = &http_cfg.limits;
    let max_body = limits.max_body_bytes;
    let http_config = if remote {
        StreamableHttpServerConfig::default().disable_allowed_hosts()
    } else {
        StreamableHttpServerConfig::default()
    }
    // An EMPTY allow-list means rmcp allows every origin, which is how the
    // check is switched off for the identity-enforced remote case (see the doc
    // comment above for why that case is exempt).
    .with_allowed_origins(if check_origin {
        LOOPBACK_ORIGINS.iter().map(|o| o.to_string()).chain(http_cfg.allowed_origins.iter().cloned()).collect()
    } else {
        Vec::new()
    })
    // rmcp enforces the body cap itself while it streams the POST body, and it
    // has its OWN default (4 MiB). Handing it the configured value is what makes
    // `max_body_bytes` real at every size — left at the default, anything above
    // 4 MiB is refused by rmcp with a 413 quoting a number nobody configured —
    // and it renders both the declared and the chunked case as a proper 413.
    .with_max_request_body_bytes(max_body);
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        http_config,
    );
    // One shared semaphore bounds how many requests rmcp is inside at once, over
    // every connection; past the cap a request waits rather than failing.
    //
    // Measured caveat, so nobody reads more into the knob than it does: tower
    // releases the permit when the response FUTURE resolves, and rmcp answers a
    // POST with an SSE stream that resolves as soon as the stream handle is
    // returned — before the tool call runs. So this bounds request *handling*,
    // NOT concurrent upstream calls. With `max_in_flight: 1`, three concurrent
    // 4s tool calls still complete in ~4s, not ~12s. Bounding upstream
    // concurrency belongs in the dispatch path, beside the per-caller buckets,
    // breakers and timeouts that already govern it.
    let service = tower::limit::GlobalConcurrencyLimitLayer::new(limits.max_in_flight).layer(service);
    let scheme = if tls.is_some() { "https" } else { "http" };
    // Everything the guard needed from `Tls` has been read; the accept loop
    // only needs the acceptor itself (an `Arc<ServerConfig>` bump per clone).
    let tls = tls.map(|t| t.acceptor);
    if tls.is_none() && remote {
        crate::log_warn!(
            "serving PLAINTEXT HTTP on non-loopback {local}: bearer tokens and gateway identity \
             headers cross the network in the clear unless something in front terminates TLS"
        );
    }
    if mutual_tls {
        crate::log_info!("requiring a client certificate on every connection (mutual TLS)");
    }
    eprintln!("min-mcp: Streamable HTTP (rmcp) listening on {scheme}://{local}/");

    // Connections, bounded if configured: the permit is taken BEFORE the accept,
    // so past the cap clients wait in the kernel's backlog and cost no descriptor.
    let slots = limits.max_connections.map(|n| Arc::new(tokio::sync::Semaphore::new(n)));
    // Told once, when the process is asked to stop. Every connection holds a
    // receiver, so `closed()` resolves when the last of them has finished.
    let (stopping, stopped) = tokio::sync::watch::channel(false);
    let mut signal = std::pin::pin!(stop_signal());

    loop {
        // A transient accept failure (EMFILE, a reset mid-handshake) must not
        // take the whole server down; log it and keep accepting, with a short
        // pause so a persistent condition can't spin the loop.
        let accepted = async {
            let slot = match &slots {
                Some(s) => s.clone().acquire_owned().await.ok(),
                None => None,
            };
            (listener.accept().await, slot)
        };
        let (accepted, slot) = tokio::select! {
            a = accepted => a,
            () = &mut signal => break,
        };
        let (tcp, peer) = match accepted {
            Ok(conn) => conn,
            Err(e) => {
                crate::log_warn!("accepting connection failed: {e}; continuing");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        // Arc, not a per-request clone: `TowerToHyperService::call` already
        // clones the stack internally (hyper-util's `Oneshot`), and each clone
        // copies rmcp's config Vec. One atomic bump per request instead.
        let inner = Arc::new(TowerToHyperService::new(service.clone()));
        let identity = identity.clone();
        let process_caller = process_caller.clone();
        let tls = tls.clone();
        // What the CONNECTION knows about its client, for rate-limit bucketing
        // when the request names no subject. Filled in below once the transport
        // is up — before a single request can be served on it — so the guard can
        // read it without the guard having to be built per handshake outcome.
        let origin: Arc<std::sync::OnceLock<String>> = Arc::new(std::sync::OnceLock::new());
        let conn_origin = origin.clone();
        // Gate on Origin and identity before the request reaches the MCP
        // service, then hand it off with the caller attached. One task per
        // connection; a slow request never blocks the accept loop.
        let guarded = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            let inner = inner.clone();
            let identity = identity.clone();
            let process_caller = process_caller.clone();
            let origin = origin.clone();
            async move {
                if let Some(doc) = identity.metadata_for(req.method(), req.uri().path()) {
                    return Ok(json_response(doc));
                }
                let caller = match identity.authenticate(req.headers(), &process_caller).await {
                    Ok(c) => c,
                    Err(r) => {
                        crate::log_info!("refused an HTTP request: {}", r.reason);
                        return Ok(plain_response(hyper::StatusCode::UNAUTHORIZED, Some(&r.challenge), &r.reason));
                    }
                };
                // Never overrides a subject the request supplied; `rate_key`
                // prefers the subject and falls back to this.
                let caller = if caller.subject.is_none() {
                    Arc::new((*caller).clone().with_origin(origin.get().cloned()))
                } else {
                    caller
                };
                req.extensions_mut().insert(caller);
                // The body cap is rmcp's, from `with_max_request_body_bytes`
                // above: it refuses on the first frame that would exceed, so
                // declared and chunked bodies alike get a 413 and nothing past
                // the cap is buffered. One limit, one enforcement point.
                hyper::service::Service::call(&*inner, req).await
            }
        });
        // The handshake happens in the connection's own task: doing it in the
        // accept loop would let one slow or hostile client stall every other
        // connection's accept.
        //
        // The invariant both arms hold: an accepted socket that does not produce
        // a request is dropped. Otherwise a client can open connections and send
        // nothing, pinning a task and a file descriptor each — the one
        // allocation `http.limits` cannot bound, because no request ever exists
        // to be counted. hyper sets no such deadline by default, so
        // `header_read_timeout` covers what hyper can see and the explicit
        // timeout covers the handshake, which it cannot. A long-lived SSE stream
        // is unaffected: the deadline is on reading a request head, not on
        // writing a response (verified — a GET stream held well past it).
        let stop = stopped.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let conn = || {
                let mut b = http1::Builder::new();
                b.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(HEADER_READ_TIMEOUT);
                b
            };
            match tls {
                None => {
                    let _ = conn_origin.set(format!("peer:{}", peer.ip()));
                    let c = conn().serve_connection(TokioIo::new(tcp), guarded);
                    until_stopped(c, stop, |c| c.graceful_shutdown()).await;
                }
                Some(tls) => match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, tls.accept(tcp)).await {
                    Ok(Ok(stream)) => {
                        // A client certificate identifies its holder far better
                        // than an address does — several tenants can share an
                        // egress IP, but not a certificate.
                        let who = client_fingerprint(stream.get_ref().1)
                            .unwrap_or_else(|| format!("peer:{}", peer.ip()));
                        let _ = conn_origin.set(who);
                        let c = conn().serve_connection(TokioIo::new(stream), guarded);
                        until_stopped(c, stop, |c| c.graceful_shutdown()).await;
                    }
                    // Includes a client that presented no certificate, or one
                    // that did not chain to the configured CA, under mutual TLS.
                    Ok(Err(e)) => crate::log_info!("TLS handshake failed: {e}"),
                    Err(_) => crate::log_info!("TLS handshake timed out after {TLS_HANDSHAKE_TIMEOUT:?}"),
                },
            }
        });
    }

    // Stop accepting, let calls in flight finish, then leave. Dropping them would
    // tell a client nothing about a write that may already have committed.
    drop(listener);
    drop(stopped);
    let _ = stopping.send(true);
    leave.send_replace(true);
    crate::log_info!("stopping: finishing requests in flight (up to {SHUTDOWN_GRACE:?})");
    tokio::select! {
        () = stopping.closed() => {}
        () = tokio::time::sleep(SHUTDOWN_GRACE) => {
            crate::log_warn!("{} connection(s) still open after {SHUTDOWN_GRACE:?}; closing them", stopping.receiver_count());
        }
        () = stop_signal() => crate::log_warn!("asked to stop again; closing connections now"),
    }
    Ok(())
}

/// How long a stopping server waits for requests in flight. Inside the 30 s
/// Kubernetes allows between SIGTERM and SIGKILL. A client holding an idle event
/// stream open keeps its connection for all of it, unless the stream is a
/// `subscriptions/listen`, which is ended at once.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Resolves when the process is asked to stop: Ctrl-C, or SIGTERM from a
/// container runtime or service manager.
async fn stop_signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await; // no handler: never, not now
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                () = interrupt => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    interrupt.await
}

/// Drive one connection to its end, asking it to finish up (`close`: answer what
/// it has, take no more) once the server is stopping.
async fn until_stopped<C: std::future::Future>(
    conn: C,
    mut stop: tokio::sync::watch::Receiver<bool>,
    close: impl FnOnce(std::pin::Pin<&mut C>),
) {
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = stop.wait_for(|s| *s) => {}
    }
    close(conn.as_mut());
    let _ = conn.await;
    drop(stop); // held to here: it is what the server counts
}

/// A stable per-client key from the leaf client certificate: `cert:<sha256 hex,
/// truncated>`. Used to bucket rate limits under mutual TLS, never for identity
/// or scopes — it names a key holder, not a person, and it is not put in audit
/// lines. Truncated because this keys a HashMap, not a security decision.
fn client_fingerprint(conn: &rustls::ServerConnection) -> Option<String> {
    let leaf = conn.peer_certificates()?.first()?;
    let digest = ring::digest::digest(&ring::digest::SHA256, leaf.as_ref());
    let hex: String = digest.as_ref().iter().take(16).map(|b| format!("{b:02x}")).collect();
    Some(format!("cert:{hex}"))
}

/// A 200 JSON response, same body shape as [`plain_response`].
fn json_response(
    doc: &str,
) -> hyper::Response<http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>> {
    let body = http_body_util::BodyExt::boxed(http_body_util::Full::new(bytes::Bytes::from(doc.to_string())));
    let mut res = hyper::Response::new(body);
    res.headers_mut()
        .insert(hyper::header::CONTENT_TYPE, hyper::header::HeaderValue::from_static("application/json"));
    res
}

/// A plain-text response in the same body shape rmcp's service returns.
fn plain_response(
    status: hyper::StatusCode,
    www_authenticate: Option<&str>,
    body: &str,
) -> hyper::Response<http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>> {
    let body = http_body_util::BodyExt::boxed(http_body_util::Full::new(bytes::Bytes::from(body.to_string())));
    let mut res = hyper::Response::new(body);
    *res.status_mut() = status;
    if let Some(ch) = www_authenticate {
        if let Ok(v) = hyper::header::HeaderValue::from_str(ch) {
            res.headers_mut().insert(hyper::header::WWW_AUTHENTICATE, v);
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_keeps_its_definition_fields_on_the_wire() {
        let tool = json_to_tool(&json!({
            "name": "t", "title": "T", "description": "d", "inputSchema": {"type": "object"},
            "outputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}, "_meta": {"vendor/key": 1},
        }))
        .unwrap();
        let wire = serde_json::to_value(&tool).unwrap();
        assert_eq!(wire["title"], "T");
        assert_eq!(wire["annotations"]["readOnlyHint"], json!(true));
        assert_eq!(wire["outputSchema"]["type"], "object");
        assert_eq!(wire["_meta"]["vendor/key"], json!(1));
    }

    /// The SDK's types mustn't drop or change what a form asks for.
    #[test]
    fn a_form_reaches_the_client_as_it_was_made() {
        let form = json!({"type": "object", "required": ["a"], "properties": {
            "a": {"type": "integer", "title": "t", "minimum": 1, "maximum": 5},
            "b": {"type": "number", "title": "t", "minimum": 0.5, "maximum": 2.5},
            "c": {"type": "string", "title": "t", "minLength": 1, "maxLength": 9, "format": "date-time"},
            "d": {"type": "string", "title": "t", "enum": ["x", "y"]},
            "e": {"type": "boolean", "title": "t"},
        }});
        let typed: ElicitationSchema = serde_json::from_value(form.clone()).expect("a form");
        assert_eq!(serde_json::to_value(typed).unwrap(), form);
    }

    #[test]
    fn an_unknown_resource_gets_the_code_the_clients_revision_expects() {
        let unknown = anyhow::Error::from(crate::surface::UnknownResource("x://y".into()));
        assert_eq!(read_error(&unknown, "x://y", Some(ProtocolVersion::V_2026_07_28)).code.0, -32602);
        assert_eq!(read_error(&unknown, "x://y", Some(ProtocolVersion::V_2025_11_25)).code.0, -32002);
        assert_eq!(read_error(&unknown, "x://y", None).code.0, -32002);
        let upstream = anyhow::Error::from(crate::modern::RpcError {
            upstream: "u".into(),
            method: "resources/read".into(),
            error: json!({"code": -32603, "message": "disk on fire"}),
        });
        assert_eq!(read_error(&upstream, "x://y", None).code.0, -32603, "the upstream's code passes through");
        let rpc = |code: i64| {
            anyhow::Error::from(crate::modern::RpcError {
                upstream: "u".into(),
                method: "resources/read".into(),
                error: json!({"code": code, "message": "m"}),
            })
        };
        assert_eq!(read_error(&rpc(-32002), "x://y", Some(ProtocolVersion::V_2026_07_28)).code.0, -32602, "an upstream's not-found speaks the client's revision");
        assert_eq!(read_error(&rpc(-32002), "x://y", None).code.0, -32002);
        assert_eq!(read_error(&rpc(-32022), "x://y", None).code.0, -32603, "the upstream hop's negotiation is not the client's problem");
        assert_eq!(read_error(&anyhow::anyhow!("transport"), "x://y", None).code.0, -32603);
    }

    #[test]
    fn a_malformed_field_costs_the_field_not_the_tool() {
        let tool = json_to_tool(&json!({"name": "t", "description": "d", "inputSchema": {}, "annotations": "nonsense"}));
        assert_eq!(tool.unwrap().name, "t");
    }
    use jsonwebtoken::{encode, EncodingKey, Header};

    const SECRET: &str = "test-secret";

    fn mint(claims: Value) -> String {
        encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET.as_bytes())).unwrap()
    }

    fn identity(verifier: bool, trusted: bool, allow_anonymous: bool) -> HttpIdentity {
        HttpIdentity {
            verifier: verifier.then(|| Arc::new(JwtVerifier::Hs256(SECRET.as_bytes().to_vec().into()))),
            introspector: None,
            checks: ClaimChecks::default(),
            scope_claim: "scope".into(),
            subject_claim: "sub".into(),
            trusted: trusted.then(|| TrustedHeaders { scopes: "X-Scopes".into(), subject: Some("X-User".into()) }),
            allow_anonymous,
            metadata: None,
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, hyper::header::HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn published(resource: &str) -> crate::config::ProtectedResource {
        crate::config::ProtectedResource {
            resource: resource.into(),
            authorization_servers: vec!["https://idp.example.com".into()],
            scopes_supported: vec!["store.read".into()],
        }
    }

    #[test]
    fn resource_metadata_lives_at_the_rfc_9728_path() {
        let m = ResourceMetadata::new(&published("https://mcp.example.com/mcp/"));
        assert_eq!(m.url, "https://mcp.example.com/.well-known/oauth-protected-resource/mcp");
        assert!(m.serves("/.well-known/oauth-protected-resource/mcp"));
        assert!(m.serves("/.well-known/oauth-protected-resource"), "the root form clients fall back to");
        assert!(m.serves("/.well-known/oauth-protected-resource/mcp/"), "and the literal trailing-slash form");
        assert!(!m.serves("/mcp"));
        let doc: Value = serde_json::from_str(&m.doc).unwrap();
        assert_eq!(doc["resource"], "https://mcp.example.com/mcp/");
        assert_eq!(doc["authorization_servers"], json!(["https://idp.example.com"]));
        assert_eq!(doc["scopes_supported"], json!(["store.read"]));

        let root = ResourceMetadata::new(&published("https://mcp.example.com"));
        assert_eq!(root.url, "https://mcp.example.com/.well-known/oauth-protected-resource");
    }

    #[tokio::test]
    async fn a_published_resource_is_named_in_challenges_and_is_the_audience() {
        let auth: crate::config::Auth = serde_yaml::from_str(
            "jwt_secret: test-secret\nprotected_resource:\n  resource: https://mcp.example.com/mcp\n  authorization_servers: [https://idp.example.com]\n",
        )
        .unwrap();
        let id = HttpIdentity::from_auth(&auth, Some(Arc::new(JwtVerifier::Hs256(SECRET.as_bytes().to_vec().into()))), None);
        let process = Arc::new(Caller::default());
        let want = r#"resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp""#;

        let r = id.authenticate(&headers(&[]), &process).await.unwrap_err();
        assert_eq!(r.challenge, format!("Bearer {want}"));
        assert!(id.metadata_for(&hyper::Method::GET, "/.well-known/oauth-protected-resource/mcp").is_some());
        assert!(id.metadata_for(&hyper::Method::POST, "/.well-known/oauth-protected-resource/mcp").is_none());

        // A token for another service is refused; one for this resource is not.
        let other = mint(json!({"exp": 4_000_000_000u64, "aud": "https://other.example.com"}));
        let r = id.authenticate(&headers(&[("authorization", &format!("Bearer {other}"))]), &process).await.unwrap_err();
        assert!(r.challenge.starts_with("Bearer error=\"invalid_token\", ") && r.challenge.ends_with(want), "{}", r.challenge);
        let ours = mint(json!({"exp": 4_000_000_000u64, "aud": "https://mcp.example.com/mcp"}));
        id.authenticate(&headers(&[("authorization", &format!("Bearer {ours}"))]), &process).await.expect("our audience");
    }

    #[tokio::test]
    async fn bearer_is_validated_and_becomes_the_caller() {
        let id = identity(true, false, false);
        let process = Arc::new(Caller::with_scopes(vec!["process".into()]));
        let tok = mint(json!({"exp": 4_000_000_000u64, "scope": "store.read", "sub": "alice"}));
        let c = id.authenticate(&headers(&[("authorization", &format!("Bearer {tok}"))]), &process).await.unwrap();
        assert_eq!(c.scopes, vec!["store.read"]);
        assert_eq!(c.label(), "alice");
        // scheme is case-insensitive
        let c = id.authenticate(&headers(&[("authorization", &format!("bearer {tok}"))]), &process).await.unwrap();
        assert_eq!(c.label(), "alice");
        // a bad token is refused with an invalid_token challenge, never the process identity
        let r = id.authenticate(&headers(&[("authorization", "Bearer not.a.jwt")]), &process).await.unwrap_err();
        assert!(r.challenge.contains("invalid_token"), "{}", r.challenge);
        // no token at all → 401 (identity is required, anonymous not allowed)
        let r = id.authenticate(&headers(&[]), &process).await.unwrap_err();
        assert_eq!(r.challenge, "Bearer");
        assert!(r.reason.contains("requires"), "{}", r.reason);
    }

    #[tokio::test]
    async fn no_identity_configured_means_the_process_caller() {
        let id = identity(false, false, false);
        let process = Arc::new(Caller::with_scopes(vec!["process".into()]));
        assert!(!id.required() && !id.enforced());
        let c = id.authenticate(&headers(&[]), &process).await.unwrap();
        assert_eq!(c.scopes, vec!["process"]);
        // a stray bearer with no verifier is ignored, not an error
        let c = id.authenticate(&headers(&[("authorization", "Bearer whatever")]), &process).await.unwrap();
        assert_eq!(c.scopes, vec!["process"]);
    }

    #[tokio::test]
    async fn allow_anonymous_falls_back_to_the_process_caller() {
        let id = identity(true, false, true);
        assert!(id.required() && !id.enforced(), "anonymous allowed → not enforced");
        let process = Arc::new(Caller::with_scopes(vec!["process".into()]));
        let c = id.authenticate(&headers(&[]), &process).await.unwrap();
        assert_eq!(c.scopes, vec!["process"]);
        // but a PRESENT bad token is still refused — anonymous is not "any token"
        assert!(id.authenticate(&headers(&[("authorization", "Bearer bad")]), &process).await.is_err());
    }

    #[tokio::test]
    async fn trusted_gateway_headers_carry_scopes_and_subject() {
        let id = identity(false, true, false);
        let process = Arc::new(Caller::default());
        let c = id
            .authenticate(&headers(&[("x-scopes", "store.read, store.write"), ("x-user", "bob@corp")]), &process)
            .await
            .unwrap();
        assert_eq!(c.scopes, vec!["store.read", "store.write"]);
        assert_eq!(c.label(), "bob@corp");
        // header present but empty → a caller with no scopes (sees only unscoped tools)
        let c = id.authenticate(&headers(&[("x-scopes", "")]), &process).await.unwrap();
        assert!(c.scopes.is_empty() && c.subject.is_none());
        // no identity header → refused
        assert!(id.authenticate(&headers(&[]), &process).await.is_err());
    }
}
