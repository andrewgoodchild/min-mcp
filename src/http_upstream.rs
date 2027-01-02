//! Streamable-HTTP MCP client: proxy a *remote* MCP server (one reachable at a
//! URL, not spawned as a subprocess). POSTs JSON-RPC to the single MCP endpoint
//! and accepts either an `application/json` reply or a `text/event-stream` (SSE)
//! one. Dual-era: a `server/discover` probe selects the stateless 2026-07-28
//! revision (self-describing requests, mirrored headers, no session), and a
//! server that doesn't recognize it gets the 2025-06-18 handshake (capture the
//! `Mcp-Session-Id` at initialize and echo it back).
//!
//! `&self` throughout: reqwest's client is shared, ids are atomic, and the
//! only awaited shared state (the OAuth token cache) sits behind its own mutex
//! so a token refresh is single-flight. A session the server has expired
//! (HTTP 404 on a request carrying our session id) is re-initialized once and
//! the request retried.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};

use crate::config::UpstreamConfig;
use crate::jsonrpc::response_id;
use crate::modern::{self, Era, ParamHeader, RpcError};
use crate::oauth::OAuthClient;
use crate::secrets::Secrets;
use crate::sync::lock;
use crate::upstream::{negotiated_version, TimeoutElapsed, PROTOCOL_VERSION};

/// Per-request ceiling, matching the stdio client's REQUEST_TIMEOUT. Without it
/// a slow or stream-holding remote MCP server would stall a call forever:
/// reqwest has no default timeout, and reading an SSE reply drains the whole
/// body — which a server keeping the stream open never ends.
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// The most min-mcp reads of one upstream HTTP response. Without a bound a
/// misbehaving or hostile upstream can make the proxy buffer any amount; what
/// reaches the agent is capped far lower anyway (8 KB, 64 KB in passthrough),
/// but projection and overlays need the whole body, so this is generous.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// How long a cancellation notice may take. Nobody waits for it.
const CANCEL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Read a response body as text, refusing past `max` bytes: early, by the
/// declared length, or as the stream crosses it.
pub async fn read_capped(resp: reqwest::Response, max: usize) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_capped_bytes(resp, max).await?).into_owned())
}

/// [`read_capped`], for a body that may not be text.
pub async fn read_capped_bytes(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let too_big = || match max / (1024 * 1024) {
        0 => anyhow!("response exceeds the {} KiB limit", max / 1024),
        mib => anyhow!("response exceeds the {mib} MiB limit"),
    };
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(too_big());
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len() + chunk.len() > max {
            return Err(too_big());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Did reading a response fail on reqwest's timeout? The per-request deadline
/// runs until the body is read, so a slow body (an SSE reply above all) expires
/// here rather than on `send`.
pub fn is_timeout(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout))
}

/// Marker: the server no longer knows our session (404 with a session id set).
#[derive(Debug)]
struct SessionExpired;

impl std::fmt::Display for SessionExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MCP session expired upstream (HTTP 404)")
    }
}

impl std::error::Error for SessionExpired {}

pub struct HttpUpstream {
    pub name: String,
    /// How this upstream's tool results are serialized to the agent (`json` =
    /// compact re-encode of JSON text blocks; `raw` = byte-for-byte).
    pub result_format: crate::config::ResultFormat,
    client: reqwest::Client,
    url: String,
    /// Static auth headers, `${…}` references resolved. Values are secrets
    /// (typically a bearer), so they never appear in Debug output.
    headers: Vec<(String, SecretString)>,
    /// OAuth client-credentials, if this upstream is OAuth-protected.
    oauth: Option<OAuthClient>,
    session_id: Mutex<Option<String>>,
    /// The legacy protocol version `initialize` settled on, sent as
    /// `MCP-Protocol-Version` on every later request.
    version: Mutex<String>,
    /// Held across a re-handshake so exactly one caller re-initializes; the
    /// others find the new session and reuse it.
    reinit: tokio::sync::Mutex<()>,
    next_id: AtomicI64,
    stale: AtomicBool,
    /// Speak the modern revision. On for the probe, then by its verdict.
    modern: AtomicBool,
    /// Each tool's `x-mcp-header` parameters, recorded as tools are listed.
    param_headers: Mutex<HashMap<String, Vec<ParamHeader>>>,
    /// The same, for the listing in progress. It replaces `param_headers` once
    /// the last page is in, so a tool that drops an annotation loses the header
    /// and a call made mid-listing still has the old ones.
    listing_headers: Mutex<HashMap<String, Vec<ParamHeader>>>,
}

/// A request out to a legacy server, which must be told to stop work on it: to
/// that revision a closed connection doesn't mean the call is cancelled. (Since
/// 2026-07-28 it does, and dropping the request closes it.)
struct Outstanding<'a> {
    up: &'a HttpUpstream,
    id: i64,
    bearer: Option<String>,
    /// Off once it was answered, or failed for a reason other than time.
    on: bool,
}

impl Drop for Outstanding<'_> {
    fn drop(&mut self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        if !self.on {
            return;
        }
        let params = json!({"requestId": self.id, "reason": "min-mcp: the call was cancelled or timed out"});
        let mut rb = self.up.post(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params}));
        if let Some(b) = self.bearer.take() {
            rb = rb.bearer_auth(b);
        }
        runtime.spawn(rb.timeout(CANCEL_TIMEOUT).send()); // best effort
    }
}

/// Puts the old session back unless a new one was agreed. A caller that is
/// cancelled half-way would otherwise leave none, which no later call repairs:
/// it takes a refused session to start a new handshake.
struct Handshake<'a> {
    up: &'a HttpUpstream,
    old: Option<String>,
    done: bool,
}

impl Drop for Handshake<'_> {
    fn drop(&mut self) {
        if !self.done {
            *lock(&self.up.session_id) = self.old.take();
        }
    }
}

impl HttpUpstream {
    pub async fn connect(cfg: &UpstreamConfig, secrets: &Secrets) -> Result<Self> {
        let url = cfg
            .url
            .as_ref()
            .ok_or_else(|| anyhow!("http upstream {} needs `url`", cfg.name))?
            .clone();
        let mut headers = Vec::with_capacity(cfg.headers.len());
        for (k, v) in &cfg.headers {
            headers.push((k.clone(), secrets.expand(v).await?));
        }
        let oauth = match &cfg.oauth {
            Some(o) => Some(OAuthClient::new(o, &url, secrets).await?),
            None => None,
        };
        crate::crypto::install_provider();
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(crate::redirect::same_origin())
            .build()
            .context("building HTTP client for upstream")?;
        let up = HttpUpstream {
            name: cfg.name.clone(),
            result_format: cfg.result_format(),
            client,
            url,
            headers,
            oauth,
            session_id: Mutex::new(None),
            version: Mutex::new(PROTOCOL_VERSION.to_string()),
            reinit: tokio::sync::Mutex::new(()),
            next_id: AtomicI64::new(0),
            stale: AtomicBool::new(false),
            modern: AtomicBool::new(true),
            param_headers: Mutex::new(HashMap::new()),
            listing_headers: Mutex::new(HashMap::new()),
        };
        let probe = up.request_deadline("server/discover", json!({}), Some(modern::PROBE_TIMEOUT)).await;
        let era = modern::classify_probe(&up.name, &probe)?;
        up.modern.store(era == Era::Modern, Ordering::Relaxed);
        crate::log_debug!("upstream {} speaks the {era:?} protocol", up.name);
        if era == Era::Legacy {
            up.initialize().await?;
        }
        Ok(up)
    }

    fn is_modern(&self) -> bool {
        self.modern.load(Ordering::Relaxed)
    }

    /// Has this upstream announced a catalog change since startup?
    pub fn stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    /// Read and clear the stale flag, as [`crate::upstream::Upstream::take_stale`].
    pub fn take_stale(&self) -> bool {
        self.stale.swap(false, Ordering::Relaxed)
    }

    /// The session id the server last gave us.
    fn session(&self) -> Option<String> {
        lock(&self.session_id).clone()
    }

    /// The MCP handshake — at connect, and again when the server forgets us.
    async fn initialize(&self) -> Result<()> {
        *lock(&self.session_id) = None;
        *lock(&self.version) = PROTOCOL_VERSION.to_string();
        let mut frame = json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "min-mcp", "version": env!("CARGO_PKG_VERSION")},
            }
        });
        let result = self
            .request_once("initialize", &mut frame, None)
            .await
            .with_context(|| format!("initializing http upstream {}", self.name))?;
        // The spec requires the NEGOTIATED version on every later request; a
        // server that chose an older revision may refuse ours.
        *lock(&self.version) = negotiated_version(&result);
        self.notify("notifications/initialized", json!({})).await
    }

    /// Re-handshake after the server forgot our session. Single-flight, and a
    /// no-op when another caller already replaced the session we saw fail:
    /// two concurrent re-inits would each clear the other's freshly captured
    /// id, and the loser's `notifications/initialized` would go out with no
    /// session at all.
    async fn reinitialize(&self, seen: Option<String>) -> Result<()> {
        let _flight = self.reinit.lock().await;
        if self.session() != seen {
            return Ok(()); // someone else already re-initialized
        }
        crate::log_warn!("upstream {} forgot our session (HTTP 404); re-initializing", self.name);
        let mut handshake = Handshake { up: self, old: seen, done: false };
        self.initialize().await?;
        handshake.done = true;
        Ok(())
    }

    /// Common POST wiring: auth headers, then what the era requires. Legacy:
    /// the negotiated session id and the protocol-version header on every
    /// non-initialize call. Modern: the version, and the body's method, name
    /// and marked parameters mirrored for intermediaries.
    fn post(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut req = self
            .client
            .post(&self.url)
            .header(ACCEPT, "application/json, text/event-stream")
            .json(body);
        for (k, v) in &self.headers {
            req = req.header(k, v.expose_secret());
        }
        if !self.is_modern() {
            req = req.header("MCP-Protocol-Version", lock(&self.version).as_str());
            if let Some(sid) = self.session() {
                req = req.header("Mcp-Session-Id", sid);
            }
            return req;
        }
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let params = body.get("params").unwrap_or(&Value::Null);
        req = req.header("MCP-Protocol-Version", modern::MODERN_VERSION).header("Mcp-Method", method);
        if let Some(name) = modern::request_name(method, params) {
            req = req.header("Mcp-Name", modern::header_value(name));
            if method == "tools/call" {
                if let Some(marked) = lock(&self.param_headers).get(name) {
                    let arguments = params.get("arguments").unwrap_or(&Value::Null);
                    for (header, value) in modern::param_values(marked, arguments) {
                        req = req.header(header, value);
                    }
                }
            }
        }
        req
    }

    /// The OAuth bearer to attach, if this upstream is OAuth-protected. A
    /// valid cached token is returned without any lock a concurrent fetch
    /// could be holding; see [`OAuthClient::bearer`].
    async fn bearer(&self) -> Result<Option<String>> {
        match &self.oauth {
            Some(o) => Ok(Some(o.bearer().await?)),
            None => Ok(None),
        }
    }

    /// `deadline` (overlay `timeout_s`) is applied per-request via reqwest; on
    /// expiry the Err carries a typed [`TimeoutElapsed`] so dispatch renders an
    /// agent-facing timeout instead of a protocol error. An expired session is
    /// re-initialized once and the request retried.
    async fn request_deadline(
        &self,
        method: &str,
        params: Value,
        deadline: Option<std::time::Duration>,
    ) -> Result<Value> {
        // The frame is built ONCE and its id rewritten for the retry: cloning
        // the params (tool arguments can be large) on every call, for a branch
        // taken only on an expired session, is pure waste.
        let params = if self.is_modern() { modern::with_meta(params) } else { params };
        let mut frame = json!({"jsonrpc": "2.0", "id": 0, "method": method, "params": params});
        let seen = self.session();
        match self.request_once(method, &mut frame, deadline).await {
            Err(e) if e.downcast_ref::<SessionExpired>().is_some() => {
                self.reinitialize(seen).await?;
                self.request_once(method, &mut frame, deadline).await
            }
            r => r,
        }
    }

    /// Send `frame` (whose `id` this stamps) and return its result.
    async fn request_once(
        &self,
        method: &str,
        frame: &mut Value,
        deadline: Option<std::time::Duration>,
    ) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        frame["id"] = json!(id);
        let bearer = self.bearer().await?;
        let had_session = self.session().is_some();
        let mut rb = self.post(frame);
        let mut outstanding = Outstanding {
            up: self,
            id,
            bearer: bearer.clone(),
            on: !self.is_modern() && method != "initialize",
        };
        if let Some(b) = bearer {
            rb = rb.bearer_auth(b);
        }
        if let Some(d) = deadline {
            rb = rb.timeout(d);
        }
        let timed_out = || anyhow::Error::new(TimeoutElapsed { secs: deadline.unwrap_or_default().as_secs() });
        let resp = match rb.send().await {
            Ok(r) => r,
            Err(e) if deadline.is_some() && e.is_timeout() => return Err(timed_out()),
            Err(e) => {
                outstanding.on &= e.is_timeout();
                return Err(e).with_context(|| format!("POST {method} to {}", self.url));
            }
        };
        // capture the session id assigned at initialize; the modern revision
        // has none, and a stray header must not be echoed back
        if let Some(sid) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).filter(|_| !self.is_modern()) {
            *lock(&self.session_id) = Some(sid.to_string());
        }
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.contains("text/event-stream"))
            .unwrap_or(false);
        let status = resp.status();
        let text = match read_capped(resp, MAX_RESPONSE_BYTES).await {
            Ok(t) => t,
            Err(e) if deadline.is_some() && is_timeout(&e) => return Err(timed_out()),
            Err(e) => {
                outstanding.on &= is_timeout(&e);
                return Err(e).with_context(|| format!("reading upstream {}'s reply to {method}", self.name));
            }
        };
        outstanding.on = false;
        if status == reqwest::StatusCode::NOT_FOUND && had_session && method != "initialize" {
            return Err(anyhow::Error::new(SessionExpired));
        }
        if !status.is_success() {
            // A modern server reports version and header failures as a 4xx with
            // a JSON-RPC error body, and the probe has to read its code.
            if let Some(error) = serde_json::from_str::<Value>(&text).ok().and_then(|v| v.get("error").cloned()) {
                return Err(self.rpc_error(method, error));
            }
            bail!("upstream {} returned HTTP {status} on {method}: {}", self.name, text.trim());
        }
        let msg = if is_sse {
            let (response, list_changed) = sse_response(&text, id);
            // a catalog-change notification can ride along in an SSE reply
            if list_changed {
                self.stale.store(true, Ordering::Relaxed);
                crate::log_warn!(
                    "upstream {} announced tools/list_changed; re-indexing it on the next request",
                    self.name
                );
            }
            response?
        } else {
            serde_json::from_str::<Value>(&text)
                .with_context(|| format!("upstream {} sent non-JSON on {method}", self.name))?
        };
        if let Some(error) = msg.get("error") {
            return Err(self.rpc_error(method, error.clone()));
        }
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }

    fn rpc_error(&self, method: &str, error: Value) -> anyhow::Error {
        anyhow::Error::new(RpcError { upstream: self.name.clone(), method: method.to_string(), error })
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        // notifications carry no id; the server replies 202 Accepted, no body
        let bearer = self.bearer().await?;
        let mut rb = self.post(&json!({"jsonrpc": "2.0", "method": method, "params": params}));
        if let Some(b) = bearer {
            rb = rb.bearer_auth(b);
        }
        let resp = rb
            .send()
            .await
            .with_context(|| format!("POST notification {method} to {}", self.url))?;
        if !resp.status().is_success() {
            bail!("upstream {} rejected notification {method}: HTTP {}", self.name, resp.status());
        }
        Ok(())
    }
}

/// Pull the JSON-RPC response with `id` out of an SSE body. SSE frames are
/// blank-line separated; payload lines start with `data:`. We parse each frame's
/// data as JSON and return the first that is our response (matching id, or any
/// message carrying result/error if the server didn't echo the id). Also says
/// whether a frame announced a changed tool list: read off the frame's `method`,
/// because a tool result that merely quotes the notification's name is not one.
fn sse_response(body: &str, id: i64) -> (Result<Value>, bool) {
    let mut found: Option<Value> = None;
    let mut fallback: Option<Value> = None;
    let mut list_changed = false;
    for v in sse_frames(body).iter().filter_map(|d| serde_json::from_str::<Value>(d).ok()) {
        if v.get("method").and_then(Value::as_str) == Some("notifications/tools/list_changed") {
            list_changed = true;
        } else if found.is_none() {
            found = frame_match(v, id, &mut fallback);
        }
    }
    let response = found.or(fallback).ok_or_else(|| anyhow!("no JSON-RPC response found in SSE stream"));
    (response, list_changed)
}

/// Each frame's `data:` payload, lines joined.
fn sse_frames(body: &str) -> Vec<String> {
    let mut frames = Vec::new();
    let mut data = String::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(rest.trim_start());
        } else if line.trim().is_empty() && !data.is_empty() {
            frames.push(std::mem::take(&mut data));
        }
    }
    // trailing frame with no terminating blank line
    if !data.is_empty() {
        frames.push(data);
    }
    frames
}

/// One SSE frame's message: return it if it is the response we want (id
/// matches, by the same tolerant rule the stdio client uses — a server that
/// echoes `"7"` for `7` is matched, not mistaken for someone else's reply);
/// otherwise remember the first result/error-bearing message as a fallback
/// (for servers that don't echo the request id).
fn frame_match(v: Value, want: i64, fallback: &mut Option<Value>) -> Option<Value> {
    if response_id(&v) == Some(want) {
        return Some(v);
    }
    if fallback.is_none() && (v.get("result").is_some() || v.get("error").is_some()) {
        *fallback = Some(v);
    }
    None
}

impl crate::upstream::McpRpc for HttpUpstream {
    fn rpc_name(&self) -> &str {
        &self.name
    }

    fn tools_listed(&self) {
        if self.is_modern() {
            *lock(&self.param_headers) = std::mem::take(&mut *lock(&self.listing_headers));
        }
    }

    async fn rpc(&self, method: &str, params: Value, deadline: Option<std::time::Duration>) -> Result<Value> {
        let first_page = params.get("cursor").is_none();
        let mut result = self.request_deadline(method, params, deadline).await?;
        if self.is_modern() {
            modern::ensure_complete(&self.name, method, &result)?;
            if method == "tools/list" {
                let admitted = modern::admit_tools(&self.name, &mut result);
                let mut listing = lock(&self.listing_headers);
                if first_page {
                    listing.clear(); // what an abandoned listing left behind
                }
                listing.extend(admitted);
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- against a real remote MCP server, in-process ------------------------
    //
    // The pure SSE parsing below is unit-testable on its own; the transport
    // around it — the handshake, session capture, the 404 re-init, header
    // forwarding — is only reachable against an endpoint, so these run one.

    use crate::testserver::{self, Received, Reply};
    use crate::upstream::McpRpc; // `rpc` is a trait method

    /// An upstream pointed at `url`, built the way config does it.
    async fn connect_to(url: &str, extra_headers: &str) -> Result<HttpUpstream> {
        let yaml = format!("upstreams:\n  - name: remote\n    url: \"{url}\"\n{extra_headers}");
        let cfg = crate::config::Config::from_yaml(&yaml).expect("config");
        HttpUpstream::connect(&cfg.upstreams[0], &Secrets::env_only()).await
    }

    /// What a legacy server does with a request that has no session.
    fn legacy_refusal() -> Reply {
        Reply::json(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#)
    }

    /// A well-behaved legacy server: refuses the modern probe, assigns a session
    /// at initialize, 202s the notification, and answers everything else from
    /// `reply`.
    fn mcp_server(reply: impl Fn(usize, &Received) -> Reply + Send + Sync + 'static) -> impl Fn(usize, &Received) -> Reply + Send + Sync + 'static {
        move |n, got| {
            if got.body.contains("server/discover") {
                return legacy_refusal();
            }
            if got.body.contains(r#""method":"initialize""#) {
                return Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}"#)
                    .with_header("Mcp-Session-Id", "sess-1");
            }
            if got.body.contains("notifications/initialized") {
                return Reply::status(202);
            }
            reply(n, got)
        }
    }

    #[tokio::test]
    async fn connect_handshakes_captures_the_session_and_echoes_it_back() {
        let srv = testserver::spawn(mcp_server(|_, _| {
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#)
        }))
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");

        let seen = srv.seen();
        assert!(seen[0].body.contains("server/discover"), "the probe comes first");
        assert!(seen[1].body.contains(r#""method":"initialize""#), "then the handshake");
        assert!(!seen[1].body.contains("_meta"), "the handshake is plain legacy");
        assert!(seen[2].body.contains("notifications/initialized"), "then the notification");
        // The session the server assigned must ride every SUBSEQUENT request —
        // an upstream that forgets it gets 404ed on the next call.
        assert_eq!(seen[2].header("mcp-session-id"), Some("sess-1"), "notification carries the session");

        up.rpc("tools/list", json!({}), None).await.expect("list");
        let seen = srv.seen();
        let last = seen.last().unwrap();
        assert_eq!(last.header("mcp-session-id"), Some("sess-1"));
        // The spec requires the NEGOTIATED version on every non-initialize call:
        // we offered 2025-11-25 and this server chose 2025-06-18.
        assert!(seen[1].body.contains(PROTOCOL_VERSION), "we offer our newest legacy version");
        assert_eq!(last.header("mcp-protocol-version"), Some("2025-06-18"));
        assert_eq!(last.header("accept"), Some("application/json, text/event-stream"));
    }

    #[tokio::test]
    async fn a_response_past_the_limit_is_refused_not_buffered() {
        let srv = testserver::spawn(|_, _| Reply::text("x".repeat(4096))).await;
        crate::crypto::install_provider();
        let get = || async { reqwest::get(srv.url()).await.unwrap() };
        assert_eq!(read_capped(get().await, 4096).await.unwrap().len(), 4096);
        let err = read_capped(get().await, 4095).await.unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err:#}");
    }

    #[tokio::test]
    async fn configured_headers_never_follow_a_redirect_to_another_host() {
        // reqwest strips Authorization on a cross-host hop but not X-Api-Key.
        let elsewhere = testserver::spawn(|_, _| Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#)).await;
        let target = elsewhere.url();
        let srv = testserver::spawn(move |_, _| Reply::status(307).with_header("location", &target)).await;
        let err = connect_to(&srv.url(), "    headers:\n      X-Api-Key: \"secret-key\"\n")
            .await
            .err()
            .expect("a redirect off the origin must fail the connection");
        assert!(format!("{err:#}").contains("refused redirect"), "{err:#}");
        assert_eq!(elsewhere.hits(), 0, "the other host must never see the key");
    }

    #[tokio::test]
    async fn configured_headers_are_forwarded_on_every_request() {
        let srv = testserver::spawn(mcp_server(|_, _| Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#))).await;
        let up = connect_to(&srv.url(), "    headers:\n      X-Api-Key: \"secret-key\"\n").await.expect("connect");
        up.rpc("tools/list", json!({}), None).await.expect("list");
        for got in srv.seen() {
            assert_eq!(got.header("x-api-key"), Some("secret-key"), "auth header must ride every request");
        }
    }

    #[tokio::test]
    async fn an_sse_reply_is_parsed_like_a_json_one() {
        let srv = testserver::spawn(mcp_server(|_, _| {
            Reply::sse("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n")
        }))
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let r = up.rpc("tools/list", json!({}), None).await.expect("sse reply");
        assert_eq!(r["ok"], json!(true));
    }

    #[tokio::test]
    async fn an_expired_session_is_reinitialized_once_and_the_request_retried() {
        // The server forgets the first session (404 on a call carrying it),
        // then issues a fresh one at the re-handshake. Without the retry the
        // caller sees a bare transport failure and the upstream stays dead
        // until restart.
        let sessions = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let srv = testserver::spawn(move |_, got| {
            if got.body.contains("server/discover") {
                return legacy_refusal();
            }
            if got.body.contains(r#""method":"initialize""#) {
                let n = sessions.fetch_add(1, Ordering::SeqCst) + 1;
                return Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}"#)
                    .with_header("Mcp-Session-Id", &format!("sess-{n}"));
            }
            if got.body.contains("notifications/initialized") {
                return Reply::status(202);
            }
            // Only the FIRST session is expired; the reissued one works.
            if got.header("mcp-session-id") == Some("sess-1") {
                return Reply::status(404);
            }
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#)
        })
        .await;

        let up = connect_to(&srv.url(), "").await.expect("connect");
        assert_eq!(up.session().as_deref(), Some("sess-1"), "connect took the first session");
        let r = up.rpc("tools/list", json!({}), None).await;
        assert!(r.is_ok(), "an expired session should recover, got {r:?}");
        assert_eq!(up.session().as_deref(), Some("sess-2"), "the reissued session should be adopted");

        let inits = srv.seen().iter().filter(|g| g.body.contains(r#""method":"initialize""#)).count();
        assert_eq!(inits, 2, "exactly one re-initialization, not a loop");
    }

    #[tokio::test]
    async fn a_404_before_any_session_is_a_plain_error_not_a_reinit_loop() {
        // No session yet means the 404 is the server saying "no such endpoint",
        // not "I forgot you" — retrying would loop.
        let srv = testserver::spawn(|_, _| Reply::status(404)).await;
        assert!(connect_to(&srv.url(), "").await.is_err(), "a 404 at connect must fail");
    }

    #[tokio::test]
    async fn upstream_failures_are_reported_with_their_cause() {
        // HTTP error status
        let srv = testserver::spawn(mcp_server(|_, _| Reply::status(503))).await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let err = format!("{:#}", up.rpc("tools/list", json!({}), None).await.unwrap_err());
        assert!(err.contains("503"), "should name the status: {err}");

        // JSON-RPC error in the body
        let srv = testserver::spawn(mcp_server(|_, _| {
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}}"#)
        }))
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let err = format!("{:#}", up.rpc("tools/list", json!({}), None).await.unwrap_err());
        assert!(err.contains("nope"), "should surface the upstream's message: {err}");

        // A body that is not JSON at all
        let srv = testserver::spawn(mcp_server(|_, _| Reply::text("<html>gateway</html>"))).await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let err = format!("{:#}", up.rpc("tools/list", json!({}), None).await.unwrap_err());
        assert!(err.contains("non-JSON"), "should say the reply was not JSON: {err}");
    }

    #[tokio::test]
    async fn a_list_changed_notification_marks_the_upstream_stale() {
        // The flag is what tells the surface to re-index this upstream.
        let srv = testserver::spawn(mcp_server(|_, _| {
            Reply::sse(
                "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n                 event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}\n\n",
            )
        }))
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        assert!(!up.stale(), "not stale before the announcement");
        up.rpc("tools/list", json!({}), None).await.expect("list");
        assert!(up.stale(), "a list_changed announcement must mark the upstream stale");
    }

    #[tokio::test]
    async fn a_per_call_deadline_reports_a_timeout_not_a_transport_error() {
        // dispatch renders TimeoutElapsed as an agent-facing timeout; anything
        // else becomes an opaque protocol error.
        let srv = testserver::spawn(mcp_server(|_, _| {
            std::thread::sleep(std::time::Duration::from_millis(400));
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#)
        }))
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let err = up
            .rpc("tools/list", json!({}), Some(std::time::Duration::from_millis(50)))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<TimeoutElapsed>().is_some(), "should be a typed timeout: {err:#}");
    }

    /// Build a surface over one HTTP upstream that serves a single `echo` tool
    /// and holds every call open for `hold_ms`, so overlapping calls are
    /// observable. Returns (server, surface).
    async fn echo_surface(
        max_concurrent: usize,
        hold_ms: u64,
    ) -> (testserver::TestServer, std::sync::Arc<crate::surface::Surface>) {
        let srv = testserver::spawn(move |_, got| {
            if got.body.contains("server/discover") {
                return legacy_refusal();
            }
            if got.body.contains(r#""method":"initialize""#) {
                return Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}"#)
                    .with_header("Mcp-Session-Id", "s");
            }
            if got.body.contains("notifications/initialized") {
                return Reply::status(202);
            }
            if got.body.contains(r#""method":"tools/list""#) {
                return Reply::json(
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","description":"Echo.","inputSchema":{"type":"object","properties":{}}}]}}"#,
                );
            }
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}],"isError":false}}"#)
                .after(hold_ms)
        })
        .await;
        let yaml = format!(
            "max_concurrent_calls: {max_concurrent}\nmode: passthrough\nupstreams:\n  - name: remote\n    url: \"{}\"\n",
            srv.url()
        );
        let cfg = crate::config::Config::from_yaml(&yaml).expect("config");
        let surface =
            std::sync::Arc::new(crate::surface::Surface::build(cfg, Secrets::env_only()).await.expect("surface"));
        (srv, surface)
    }

    /// Fire `n` concurrent calls and return how many the upstream had at once.
    async fn peak_under_load(srv: &testserver::TestServer, surface: std::sync::Arc<crate::surface::Surface>, n: usize) -> usize {
        let caller = crate::caller::Caller::default();
        let mut tasks = Vec::new();
        for _ in 0..n {
            let (s, c) = (surface.clone(), caller.clone());
            tasks.push(tokio::spawn(async move { s.cli_call(&c, "remote.echo", json!({}), &[], false).await }));
        }
        for t in tasks {
            t.await.expect("task").expect("call should succeed");
        }
        srv.peak_in_flight()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_upstream_calls_are_capped_by_max_concurrent_calls() {
        // The gap `max_in_flight` does NOT close: it releases its permit when
        // the SSE stream is handed back, before the tool runs, so it bounds
        // request handling rather than upstream work. This cap bounds the calls
        // themselves.
        let (srv, surface) = echo_surface(2, 60).await;
        let peak = peak_under_load(&srv, surface, 8).await;
        assert!(peak <= 2, "at most 2 calls in the upstream at once, saw {peak}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn without_the_cap_upstream_calls_do_overlap() {
        // The control for the test above. Without it, that assertion would hold
        // for a cap that does nothing — as it did on the first draft of this
        // test, where a blocking sleep in the handler serialised everything and
        // made the capped and uncapped cases indistinguishable.
        let (srv, surface) = echo_surface(0, 60).await;
        let peak = peak_under_load(&srv, surface, 8).await;
        assert!(peak > 2, "uncapped calls should overlap; saw a peak of only {peak}");
    }

    // --- the 2026-07-28 revision ----------------------------------------------

    const DISCOVER: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}}"#;
    const TOOLS: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[
        {"name":"query","description":"Run a query.","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"sql":{"type":"string"}}}},
        {"name":"bad","description":"Invalid annotation.","inputSchema":{"type":"object","properties":{"n":{"type":"number","x-mcp-header":"N"}}}}
    ]}}"#;
    const CALL: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"ok"}],"isError":false}}"#;

    /// A modern-only server: `initialize` is an unknown method, and each reply
    /// offers a session id a modern client must not take up.
    fn modern_server() -> impl Fn(usize, &Received) -> Reply + Send + Sync + 'static {
        |_, got| {
            let reply = if got.body.contains("server/discover") {
                Reply::json(DISCOVER)
            } else if got.body.contains(r#""method":"tools/list""#) {
                Reply::json(TOOLS)
            } else if got.body.contains(r#""method":"tools/call""#) {
                Reply::json(CALL)
            } else {
                Reply::status(400)
            };
            reply.with_header("Mcp-Session-Id", "ignored")
        }
    }

    #[tokio::test]
    async fn a_modern_only_server_is_spoken_to_without_a_handshake() {
        let srv = testserver::spawn(modern_server()).await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        assert_eq!(up.list_tools(0).await.expect("list").len(), 1);
        up.call_tool("query", json!({"region": "us-west1", "sql": "select 1"}), None, None).await.expect("call");

        let seen = srv.seen();
        assert!(!seen.iter().any(|g| g.body.contains(r#""method":"initialize""#)), "no handshake");
        for got in &seen {
            assert_eq!(got.header("mcp-protocol-version"), Some(modern::MODERN_VERSION));
            assert_eq!(got.header("mcp-session-id"), None, "the revision has no sessions");
            assert!(got.body.contains("io.modelcontextprotocol/protocolVersion"), "self-describing: {}", got.body);
        }
        let call = seen.last().unwrap();
        assert_eq!(call.header("mcp-method"), Some("tools/call"));
        assert_eq!(call.header("mcp-name"), Some("query"));
        assert_eq!(call.header("mcp-param-region"), Some("us-west1"));
    }

    #[tokio::test]
    async fn a_tool_with_an_invalid_header_annotation_is_dropped() {
        let srv = testserver::spawn(modern_server()).await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let names: Vec<String> = up.list_tools(0).await.expect("list").into_iter().map(|t| t.name).collect();
        assert_eq!(names, ["query"]);
    }

    #[tokio::test]
    async fn a_modern_rejection_in_a_400_body_is_not_a_legacy_server() {
        // Falling back here would send `initialize` to a server without one.
        let srv = testserver::spawn(|_, _| {
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2027-03-01"],"requested":"2026-07-28"}}}"#)
                .with_status(400)
        })
        .await;
        let err = format!("{:#}", connect_to(&srv.url(), "").await.err().expect("no shared version"));
        assert!(err.contains("2027-03-01"), "should name what the server supports: {err}");
        assert_eq!(srv.seen().len(), 1, "no fallback attempt");
    }

    #[tokio::test]
    async fn a_legacy_server_that_400s_the_probe_gets_the_handshake() {
        let srv = testserver::spawn(|_, got| {
            if got.body.contains("server/discover") {
                return Reply::status(400);
            }
            if got.body.contains(r#""method":"initialize""#) {
                return Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}"#)
                    .with_header("Mcp-Session-Id", "sess-1");
            }
            if got.body.contains("notifications/initialized") {
                return Reply::status(202);
            }
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#)
        })
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        up.rpc("tools/list", json!({}), None).await.expect("list");
        let last = srv.seen().pop().unwrap();
        assert_eq!(last.header("mcp-session-id"), Some("sess-1"));
        assert_eq!(last.header("mcp-protocol-version"), Some("2025-06-18"), "the version the server chose");
        assert!(!last.body.contains("_meta"), "legacy traffic is unchanged: {}", last.body);
    }

    #[tokio::test]
    async fn a_result_asking_for_input_is_an_error_not_an_empty_success() {
        let srv = testserver::spawn(|_, got| {
            if got.body.contains("server/discover") {
                return Reply::json(DISCOVER);
            }
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{}}}"#)
        })
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let err = up.call_tool("query", json!({}), None, None).await.unwrap_err().to_string();
        assert!(err.contains("interactive input"), "{err}");
    }

    // --- passthrough keeps what the upstream declared ---------------------------

    /// A surface over one upstream serving a fully annotated tool.
    async fn annotated_surface(mode_and_overlays: &str) -> (testserver::TestServer, crate::surface::Surface) {
        let srv = testserver::spawn(mcp_server(|_, got| {
            if got.body.contains(r#""method":"tools/list""#) {
                return Reply::json(
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_thing","title":"Get thing","description":"Fetch one thing.","inputSchema":{"type":"object","properties":{}},"outputSchema":{"type":"object","properties":{"id":{"type":"string"}}},"annotations":{"readOnlyHint":true,"openWorldHint":false},"_meta":{"vendor/key":1},"execution":{"taskSupport":"required"}}]}}"#,
                );
            }
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"id\":\"t1\"}"}],"structuredContent":{"id":"t1"},"isError":false}}"#)
        }))
        .await;
        let yaml = format!("{mode_and_overlays}upstreams:\n  - name: m\n    url: \"{}\"\n", srv.url());
        let cfg = crate::config::Config::from_yaml(&yaml).expect("config");
        let surface = crate::surface::Surface::build(cfg, Secrets::env_only()).await.expect("surface");
        (srv, surface)
    }

    #[tokio::test]
    async fn passthrough_forwards_the_upstreams_definition_under_its_own_name() {
        let (_srv, s) = annotated_surface("mode: passthrough\n").await;
        let caller = crate::caller::Caller::default();
        let listing = s.list_tools(&caller);
        let tool = &listing["tools"][0];
        assert_eq!(tool["name"], "get_thing");
        assert_eq!(tool["title"], "Get thing");
        assert_eq!(tool["annotations"]["readOnlyHint"], json!(true));
        assert_eq!(tool["outputSchema"]["properties"]["id"]["type"], "string");
        assert_eq!(tool["_meta"]["vendor/key"], json!(1));
        assert!(tool.get("execution").is_none(), "a capability min-mcp cannot honour is not promised");

        let result = s.call(&caller, "get_thing", json!({})).await.expect("call");
        assert_eq!(result["structuredContent"]["id"], "t1", "the output schema's result survives the proxy");
    }

    #[tokio::test]
    async fn a_reshaping_overlay_withdraws_the_output_schema_it_invalidates() {
        let overlays = "mode: passthrough\noverlays:\n  - tool: m.get_thing\n    response:\n      remove: [id]\n";
        let (_srv, s) = annotated_surface(overlays).await;
        let listing = s.list_tools(&crate::caller::Caller::default());
        assert!(listing["tools"][0].get("outputSchema").is_none(), "{listing}");
        assert_eq!(listing["tools"][0]["annotations"]["readOnlyHint"], json!(true), "the rest still applies");

        // The removed field must be gone from BOTH copies of the result.
        let result = s.call(&crate::caller::Caller::default(), "get_thing", json!({})).await.expect("call");
        assert!(!result.to_string().contains("t1"), "a removed field leaked: {result}");
    }

    #[tokio::test]
    async fn a_declared_output_schema_keeps_its_structured_result_over_budget() {
        // MCP: a tool with an outputSchema MUST return structuredContent, and
        // strict clients reject a result without it. Without a schema it's optional.
        let big = "x".repeat(70_000);
        for (schema, kept) in [(r#","outputSchema":{"type":"object"}"#, true), ("", false)] {
            let list = format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"tools":[{{"name":"dump","description":"d","inputSchema":{{"type":"object"}}{schema}}}]}}}}"#
            );
            let body = json!({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": big}], "structuredContent": {"blob": big}, "isError": false}})
            .to_string();
            let srv = testserver::spawn(mcp_server(move |_, got| {
                if got.body.contains(r#""method":"tools/list""#) {
                    return Reply::json(list.clone());
                }
                Reply::json(body.clone())
            }))
            .await;
            let yaml = format!("mode: passthrough\nupstreams:\n  - name: m\n    url: \"{}\"\n", srv.url());
            let s = crate::surface::Surface::build(crate::config::Config::from_yaml(&yaml).unwrap(), Secrets::env_only())
                .await
                .expect("surface");
            let r = s.call(&crate::caller::Caller::default(), "dump", json!({})).await.expect("call");
            assert_eq!(r.get("structuredContent").is_some(), kept, "outputSchema declared: {kept}");
            assert!(r["content"][0]["text"].as_str().unwrap().len() < 70_000, "the text is still bounded");
        }
    }

    #[tokio::test]
    async fn a_passthrough_result_is_bounded_only_where_it_must_be() {
        // `size` bytes of payload, so one upstream serves both sides of the bound.
        let srv = testserver::spawn(mcp_server(|_, got| {
            if got.body.contains(r#""method":"tools/list""#) {
                return Reply::json(
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read","description":"d","inputSchema":{"type":"object","properties":{"size":{"type":"integer"}}}}]}}"#,
                );
            }
            let size = if got.body.contains("9077") { 9_077 } else { 200_000 };
            let text = "x".repeat(size);
            Reply::json(format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"{text}"}}],"isError":false}}}}"#))
        }))
        .await;
        let yaml = format!("mode: passthrough\nupstreams:\n  - name: m\n    url: \"{}\"\n", srv.url());
        let cfg = crate::config::Config::from_yaml(&yaml).expect("config");
        let s = crate::surface::Surface::build(cfg, Secrets::env_only()).await.expect("surface");
        let caller = crate::caller::Caller::default();
        let text = |v: Value| v["content"][0]["text"].as_str().unwrap().to_string();

        let past_the_old_budget = text(s.call(&caller, "read", json!({"size": 9077})).await.expect("call"));
        assert_eq!(past_the_old_budget.len(), 9_077, "the agent budget must not apply here");

        let huge = text(s.call(&caller, "read", json!({"size": 200000})).await.expect("call"));
        assert!(huge.len() < 70_000, "still bounded: {}", huge.len());
        assert!(huge.contains("narrow the request"), "needs advice a passthrough tool can follow");
        assert!(!huge.contains("fewer fields"), "passthrough has no `fields`");
    }

    #[test]
    fn parses_response_from_sse_frames() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"ok\":true}}\n\n";
        let v = sse_response(body, 3).0.unwrap();
        assert_eq!(v["result"]["ok"], json!(true));
    }

    #[test]
    fn skips_unrelated_frames_and_finds_matching_id() {
        let body = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\n\
                    data: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":42}\n\n";
        let v = sse_response(body, 5).0.unwrap();
        assert_eq!(v["result"], json!(42));
    }

    #[test]
    fn sse_ids_match_by_the_same_rule_as_stdio() {
        // a server echoing the id as a string must still be matched to ITS
        // request, not fall through to the "first result-bearing frame"
        let body = "data: {\"jsonrpc\":\"2.0\",\"id\":\"4\",\"result\":{\"ok\":1}}\n\n";
        assert_eq!(sse_response(body, 4).0.unwrap()["result"]["ok"], json!(1));
    }

    #[test]
    fn parses_plain_json_via_from_str() {
        // the application/json path is just serde_json; sanity-check shape
        let v: Value = serde_json::from_str("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}").unwrap();
        assert!(v.get("result").is_some());
    }

    #[test]
    fn only_a_real_notification_announces_changed_tools() {
        let quoted = "data: {\"id\":1,\"result\":{\"text\":\"notifications/tools/list_changed\"}}\n\n";
        assert!(!sse_response(quoted, 1).1, "a result that mentions it is not one");
        // announced after the response, and before it
        let real = "data: {\"method\":\"notifications/tools/list_changed\"}\n\n";
        let answer = "data: {\"id\":1,\"result\":{}}\n\n";
        for body in [format!("{answer}{real}"), format!("{real}{answer}")] {
            let (response, changed) = sse_response(&body, 1);
            assert!(changed && response.is_ok());
        }
    }

    #[tokio::test]
    async fn a_dropped_header_annotation_stops_being_sent() {
        let marked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let m = marked.clone();
        let srv = testserver::spawn(move |_, got| {
            if got.body.contains("server/discover") {
                return Reply::json(format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"supportedVersions":["{}"]}}}}"#, modern::MODERN_VERSION));
            }
            if got.body.contains("tools/list") {
                let mark = if m.load(Ordering::Relaxed) { r#","x-mcp-header":"Region""# } else { "" };
                return Reply::json(format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"tools":[{{"name":"q","inputSchema":{{"type":"object","properties":{{"region":{{"type":"string"{mark}}}}}}}}}]}}}}"#));
            }
            Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#)
        })
        .await;
        let up = connect_to(&srv.url(), "").await.unwrap();
        for sent in [Some("eu"), None] {
            marked.store(sent.is_some(), Ordering::Relaxed);
            up.list_tools_ttl(0).await.unwrap();
            up.rpc("tools/call", json!({"name": "q", "arguments": {"region": "eu"}}), None).await.unwrap();
            assert_eq!(srv.seen().last().unwrap().header("Mcp-Param-Region"), sent);
        }
    }

    // --- a call that is let go of ---------------------------------------------

    /// Requests of `method` the server has got, once there is one or a second is up.
    async fn got(srv: &testserver::TestServer, method: &str) -> Vec<Received> {
        for _ in 0..50 {
            let found: Vec<_> = srv.seen().into_iter().filter(|r| r.body.contains(&format!(r#""method":"{method}""#))).collect();
            if !found.is_empty() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        vec![]
    }

    #[tokio::test]
    async fn a_legacy_server_is_told_of_a_cancelled_call_and_a_modern_one_sees_it_close() {
        for modern in [false, true] {
            let srv = testserver::spawn(move |_, got| {
                if got.body.contains("server/discover") {
                    return if modern {
                        Reply::json(r#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"]}}"#)
                    } else {
                        legacy_refusal()
                    };
                }
                if got.body.contains(r#""method":"initialize""#) {
                    return Reply::json(r#"{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-06-18"}}"#).with_header("Mcp-Session-Id", "s1");
                }
                if got.body.contains("notifications/") {
                    return Reply::status(202);
                }
                Reply::json("{}").after(5000)
            })
            .await;
            let up = connect_to(&srv.url(), "").await.expect("connect");
            let call = up.rpc("tools/call", json!({"name": "slow"}), None);
            assert!(tokio::time::timeout(std::time::Duration::from_millis(200), call).await.is_err());
            let told = got(&srv, "notifications/cancelled").await;
            if modern {
                assert!(told.is_empty(), "closing the stream says it");
                continue;
            }
            assert_eq!(told[0].header("mcp-session-id"), Some("s1"));
            let call: Value = serde_json::from_str(&got(&srv, "tools/call").await[0].body).unwrap();
            let notice: Value = serde_json::from_str(&told[0].body).unwrap();
            assert_eq!(notice["params"]["requestId"], call["id"]);
        }
    }

    #[tokio::test]
    async fn a_call_cancelled_while_it_renews_the_session_does_not_lose_it_for_the_others() {
        // The first session is forgotten at once, and the first renewal hangs.
        let renewals = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = renewals.clone();
        let srv = testserver::spawn(move |_, got| {
            if got.body.contains("server/discover") {
                return legacy_refusal();
            }
            if got.body.contains(r#""method":"initialize""#) {
                let i = n.fetch_add(1, Ordering::SeqCst);
                let reply = Reply::json(r#"{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-06-18"}}"#).with_header("Mcp-Session-Id", &format!("s{i}"));
                return if i == 1 { reply.after(5000) } else { reply };
            }
            if got.body.contains("notifications/") {
                return Reply::status(202);
            }
            match got.header("mcp-session-id") {
                Some("s2") => {
                    let id = serde_json::from_str::<Value>(&got.body).unwrap()["id"].clone();
                    Reply::json(json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}}).to_string())
                }
                Some(_) => Reply::status(404),
                None => Reply::status(400), // as the spec has it, and nothing renews on it
            }
        })
        .await;
        let up = connect_to(&srv.url(), "").await.expect("connect");
        let first = up.rpc("tools/call", json!({"name": "x"}), None);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(300), first).await.is_err());
        assert_eq!(renewals.load(Ordering::SeqCst), 2, "it was renewing when it was dropped");
        let second = up.rpc("tools/call", json!({"name": "x"}), None).await.expect("renewed again");
        assert_eq!(second["ok"], true);
    }
}
