//! Stdio MCP client: spawn an upstream server, speak newline-delimited
//! JSON-RPC, expose tools/list / tools/call. Dual-era: `server/discover` probes
//! for the stateless 2026-07-28 revision, and a server that doesn't answer it
//! gets the `initialize` handshake.
//!
//! **Multiplexed.** One reader task per child routes each response to the call
//! that sent it (by id), so concurrent callers of the same upstream don't queue
//! behind one another and a slow call never blocks a fast one.
//!
//! **Self-healing.** A child that exits is respawned on the next call (with a
//! crash-loop guard), re-initialized, and the call proceeds. If it announces a
//! different catalog (`notifications/tools/list_changed`), the upstream is
//! flagged stale and the surface re-indexes it on the next request.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::config::UpstreamConfig;
use crate::jsonrpc::{self, response_id};
use crate::modern::{self, Era, RpcError};
use crate::secrets::Secrets;
use crate::sync::{lock, read, write};

/// The transport-level ceiling every per-call deadline is clamped to. An overlay
/// `timeout_s` may tighten a call below this; nothing may exceed it.
pub(crate) const TRANSPORT_CEILING_S: u64 = 120;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(TRANSPORT_CEILING_S);
/// Minimum gap between two spawns of one upstream. A child that dies within
/// this window of starting is a crash loop: callers get an error until the
/// window passes, instead of a fork storm.
const MIN_RESPAWN_INTERVAL: Duration = Duration::from_secs(1);

/// How long a cancellation notice may wait on the child's stdin.
const CANCEL_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long a child may leave its stdin unread while a frame is being written.
/// Past it the child is wedged: the connection is dropped, or every later caller
/// would queue behind this write forever. Per write, not per frame, so a slow
/// reader of a large frame that keeps making progress is left alone.
const WRITE_STALL: Duration = Duration::from_secs(10);

/// The longest line read from a child: the same bound as an HTTP response, for
/// the same reason. Nothing before the newline can be parsed, so without it a
/// child that never sends one grows the buffer until the proxy dies.
const MAX_LINE_BYTES: usize = crate::http_upstream::MAX_RESPONSE_BYTES;

/// Typed marker for an overlay `timeout_s` deadline expiring — dispatch
/// downcasts it into an agent-facing isError instead of a protocol error.
#[derive(Debug)]
pub struct TimeoutElapsed {
    pub secs: u64,
}

impl std::fmt::Display for TimeoutElapsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "call exceeded its {}s deadline", self.secs)
    }
}

impl std::error::Error for TimeoutElapsed {}

/// The load-bearing sentence every timeout rendering shares (asserted by the
/// E2E suite): a timed-out WRITE must never be blindly retried.
pub const TIMEOUT_GUIDANCE: &str =
    "The operation may or may not have completed upstream, and may still be running — for writes, check state \
     before retrying, and if nothing shows yet, check again later.";

/// `tools/list` / `resources/list` / `prompts/list` cursor page params.
fn cursor_params(cursor: &Option<String>) -> Value {
    match cursor {
        Some(c) => json!({"cursor": c}),
        None => json!({}),
    }
}

/// `prompts/get` params — `arguments` omitted when null (spec shape).
fn prompt_params(name: &str, arguments: Value) -> Value {
    if arguments.is_null() {
        json!({"name": name})
    } else {
        json!({"name": name, "arguments": arguments})
    }
}

/// Hard ceiling on `nextCursor` pages followed in one listing. Generous — a
/// paginated upstream would need >100k tools to hit it — but it turns a buggy or
/// adversarial upstream that echoes a cursor forever into a truncated listing
/// rather than a permanent wedge.
const LIST_MAX_PAGES: usize = 1_000;

/// The JSON-RPC seam every MCP client transport implements. Everything
/// protocol-shaped above it — tool listing, passthrough listing, resource and
/// prompt fetches, tool calls — is provided ONCE here, so the stdio and HTTP
/// clients cannot drift apart. `&self` throughout: each transport is internally
/// synchronized, so callers never need a lock around it.
#[allow(async_fn_in_trait)] // concrete impls only; no dyn use
pub trait McpRpc {
    /// The upstream's public name (prefixes tool ids).
    fn rpc_name(&self) -> &str;
    /// One JSON-RPC request; `deadline` is the overlay `timeout_s` (the
    /// transport's own 120s ceiling still applies underneath).
    async fn rpc(&self, method: &str, params: Value, deadline: Option<Duration>) -> Result<Value>;

    /// A `tools/list` has been read to its last page. For a transport that keeps
    /// per-tool state from the listing.
    fn tools_listed(&self) {}

    /// `meta` is the client's request `_meta` as [`modern::forward_meta`] left
    /// it. It rides beside the arguments, never inside them: the upstream must
    /// see exactly the arguments the agent sent.
    async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
        meta: Option<&Map<String, Value>>,
        deadline: Option<Duration>,
    ) -> Result<Value> {
        let mut params = json!({"name": name, "arguments": arguments});
        if let Some(m) = meta {
            params["_meta"] = Value::Object(m.clone());
        }
        self.rpc("tools/call", params, deadline).await
    }

    #[cfg(test)]
    async fn list_tools(&self, upstream_idx: usize) -> Result<Vec<ToolDef>> {
        Ok(self.list_tools_ttl(upstream_idx).await?.0)
    }

    /// The listing, and how long the upstream says it stays fresh: the first
    /// page's `ttlMs` (MCP 2026-07-28), `None` when it sends none.
    async fn list_tools_ttl(&self, upstream_idx: usize) -> Result<(Vec<ToolDef>, Option<u64>)> {
        let mut tools = Vec::new();
        let mut ttl = None;
        let mut cursor: Option<String> = None;
        for page in 0..LIST_MAX_PAGES {
            let result = self.rpc("tools/list", cursor_params(&cursor), None).await?;
            if page == 0 {
                ttl = result.get("ttlMs").and_then(Value::as_u64);
            }
            let next = push_tools_page(&result, self.rpc_name(), upstream_idx, &mut tools);
            // a non-advancing cursor would refetch the same page forever
            if next.is_none() || next == cursor {
                break;
            }
            cursor = next;
        }
        self.tools_listed();
        Ok((tools, ttl))
    }

    /// Best-effort passthrough listing: an upstream without the capability (or
    /// erroring on the method) contributes what it returned so far rather than
    /// failing the merge. Follows `nextCursor` pagination like `list_tools`.
    async fn list_passthrough(&self, method: &str, key: &str) -> Vec<Value> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..LIST_MAX_PAGES {
            let Ok(mut r) = self.rpc(method, cursor_params(&cursor), None).await else {
                return out;
            };
            if let Some(arr) = r.get_mut(key).and_then(Value::as_array_mut) {
                out.append(arr); // take, don't clone — r is owned and dropped
            }
            let next = r.get("nextCursor").and_then(Value::as_str).map(str::to_string);
            if next.is_none() || next == cursor {
                return out;
            }
            cursor = next;
        }
        out
    }

    async fn read_resource(&self, uri: &str) -> Result<Value> {
        self.rpc("resources/read", json!({"uri": uri}), None).await
    }

    async fn get_prompt(&self, name: &str, arguments: Value) -> Result<Value> {
        self.rpc("prompts/get", prompt_params(name, arguments), None).await
    }
}

/// Protocol version min-mcp announces in the legacy `initialize` handshake. (The
/// agent-facing server side negotiates versions via rmcp; modern upstreams get
/// [`modern::MODERN_VERSION`].)
/// The server answers with the version it will speak, which may be older.
pub const PROTOCOL_VERSION: &str = "2025-11-25";

/// The version a legacy `initialize` result settled on: the server's choice,
/// or ours if it named none.
pub fn negotiated_version(result: &Value) -> String {
    result.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL_VERSION).to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolDef {
    /// Index of the owning upstream in the Surface's upstream list.
    pub upstream_idx: usize,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    /// Cached `upstream.name` — avoids re-allocating on every lookup.
    pub id: String,
    /// The upstream's own read-only signal (`annotations.readOnlyHint` for MCP
    /// tools; `method == GET` for spec operations). Drives read-result caching.
    pub read_only: Option<bool>,
    /// The tool's other definition fields ([`FORWARDED_FIELDS`]), held verbatim
    /// so passthrough can hand them to the client.
    pub extra: serde_json::Map<String, Value>,
}

/// Definition fields passthrough forwards as the upstream wrote them. An
/// allowlist: a field min-mcp cannot honour (`execution`) must not be promised
/// to the client.
const FORWARDED_FIELDS: [&str; 5] = ["title", "annotations", "outputSchema", "icons", "_meta"];

impl ToolDef {
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// Append the ToolDefs from one `tools/list` result page into `out`, returning
/// the next cursor (None when the last page). Shared by every MCP-client
/// transport (stdio and HTTP) so the id scheme (`upstream.tool`) and the
/// input-schema fallback live in exactly one place.
pub fn push_tools_page(
    result: &Value,
    upstream_name: &str,
    upstream_idx: usize,
    out: &mut Vec<ToolDef>,
) -> Option<String> {
    for t in result.get("tools").and_then(Value::as_array).into_iter().flatten() {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        out.push(ToolDef {
            upstream_idx,
            id: format!("{upstream_name}.{name}"),
            name,
            description: t.get("description").and_then(Value::as_str).unwrap_or("").to_string(),
            input_schema: t
                .get("inputSchema")
                .cloned()
                .unwrap_or(json!({"type": "object", "properties": {}})),
            read_only: t
                .get("annotations")
                .and_then(|a| a.get("readOnlyHint"))
                .and_then(Value::as_bool),
            extra: FORWARDED_FIELDS
                .iter()
                .filter_map(|k| t.get(*k).map(|v| (k.to_string(), v.clone())))
                .collect(),
        });
    }
    result.get("nextCursor").and_then(Value::as_str).map(str::to_string)
}

/// The half of a live connection that callers and the reader task both touch.
struct Shared {
    name: String,
    writer: tokio::sync::Mutex<ChildStdin>,
    /// request id -> the caller waiting for that response (Ok(result) or
    /// Err(the JSON-RPC error object)).
    pending: Mutex<HashMap<i64, oneshot::Sender<Result<Value, Value>>>>,
    /// Set by the reader on EOF/error; `Upstream::connection` respawns.
    dead: AtomicBool,
    /// Set when the upstream announces `tools/list_changed`; cleared when the
    /// surface re-lists it. Shared with the owning `Upstream` across respawns.
    stale: Arc<AtomicBool>,
}

impl Shared {
    /// Nothing more will be answered on this connection: say so, then fail every
    /// waiting caller. In that order, because a caller woken by the drain reads
    /// `dead` to learn why. Returns how many were waiting.
    fn fail(&self) -> usize {
        self.dead.store(true, Ordering::Relaxed);
        std::mem::take(&mut *lock(&self.pending)).len()
    }
}

/// A frame being written. Given up on part-way, by a stall or because the call
/// was cancelled, it would run into the next one, so the connection goes too.
struct Frame<'a> {
    shared: &'a Shared,
    len: usize,
    left: usize,
}

impl Drop for Frame<'_> {
    fn drop(&mut self) {
        if self.left > 0 && self.left < self.len {
            self.shared.fail();
        }
    }
}

/// A request waiting for its answer. Let go of without one, by a timeout or
/// because the client cancelled the call, it tells the upstream to stop, as MCP
/// requires of stdio clients: otherwise the upstream finishes the call anyway,
/// and a retried write runs twice. A late response is then discarded rather
/// than mis-delivered.
struct Waiting<'a> {
    shared: &'a Arc<Shared>,
    id: i64,
    method: &'a str,
    /// The whole request is out. Before that there is nothing to stop.
    sent: bool,
    why: &'static str,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        // The reader took it out if it was answered, and `fail` if the child is gone.
        let unanswered = lock(&self.shared.pending).remove(&self.id).is_some();
        // The spec says the probe and `initialize` must not be cancelled.
        if !unanswered || !self.sent || matches!(self.method, "initialize" | "server/discover") {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let shared = self.shared.clone();
        let params = json!({"requestId": self.id, "reason": self.why});
        // Best effort, and nobody waits for it: the child may not be reading.
        runtime.spawn(async move {
            let notice = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params});
            let _ = Conn::send_line(&shared, &notice, CANCEL_WRITE_TIMEOUT).await;
        });
    }
}

/// One spawned child: its handles, the reader task, and the id counter.
struct Conn {
    _child: Child,
    shared: Arc<Shared>,
    next_id: AtomicI64,
    reader: tokio::task::JoinHandle<()>,
    /// Requests carry the modern `_meta`. Set for the probe, then by its verdict.
    modern: AtomicBool,
}

impl Drop for Conn {
    fn drop(&mut self) {
        // The child is killed by `kill_on_drop`; make sure the reader task goes
        // with it instead of lingering on a pipe that is about to close.
        self.reader.abort();
    }
}

impl Conn {
    /// A connected child, and the era it turned out to be. `known` skips the
    /// probe on a respawn: the era belongs to the server, not the process.
    async fn spawn(
        cfg: &UpstreamConfig,
        env: &[(String, SecretString)],
        stale: Arc<AtomicBool>,
        known: Option<Era>,
    ) -> Result<(Conn, Era)> {
        let mut conn = Self::start(cfg, env, stale.clone()).await?;
        let era = match known {
            Some(era) => era,
            None => {
                conn.modern.store(true, Ordering::Relaxed);
                let probe = conn.request("server/discover", json!({}), Some(modern::PROBE_TIMEOUT)).await;
                modern::classify_probe(&cfg.name, &probe)?
            }
        };
        conn.modern.store(era == Era::Modern, Ordering::Relaxed);
        if era == Era::Legacy {
            // A server may crash on a method it doesn't know before `initialize`.
            if conn.shared.dead.load(Ordering::Relaxed) {
                conn = Self::start(cfg, env, stale).await?;
            }
            conn.handshake(cfg).await?;
        }
        Ok((conn, era))
    }

    async fn start(cfg: &UpstreamConfig, env: &[(String, SecretString)], stale: Arc<AtomicBool>) -> Result<Conn> {
        let command = cfg.command.as_ref().ok_or_else(|| {
            anyhow!(
                "upstream {} has no `command` (expected an MCP server subprocess; `url` and `spec` are the other kinds)",
                cfg.name
            )
        })?;
        let mut cmd = Command::new(command);
        cmd.args(&cfg.args).envs(env.iter().map(|(k, v)| (k, v.expose_secret())));
        if let Some(dir) = &cfg.cwd {
            cmd.current_dir(dir);
        }
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true) // don't orphan the child when minmcp exits
            .spawn()
            .with_context(|| format!("spawning upstream {}: {command}", cfg.name))?;
        let stdin = child.stdin.take().context("upstream stdin")?;
        let stdout = child.stdout.take().context("upstream stdout")?;
        let shared = Arc::new(Shared {
            name: cfg.name.clone(),
            writer: tokio::sync::Mutex::new(stdin),
            pending: Mutex::new(HashMap::new()),
            dead: AtomicBool::new(false),
            stale,
        });
        let reader = tokio::spawn(read_loop(BufReader::new(stdout), shared.clone()));
        Ok(Conn { _child: child, shared, next_id: AtomicI64::new(0), reader, modern: AtomicBool::new(false) })
    }

    /// The legacy `initialize` exchange.
    async fn handshake(&self, cfg: &UpstreamConfig) -> Result<()> {
        self.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "min-mcp", "version": env!("CARGO_PKG_VERSION")},
            }),
            None,
        )
        .await
        .with_context(|| format!("initializing upstream {}", cfg.name))?;
        self.notify("notifications/initialized", json!({}), WRITE_STALL).await
    }

    /// Write one frame. The writer lock makes a frame atomic: two concurrent
    /// callers can never interleave halves of a line. Bounded by `stall`.
    async fn send_line(shared: &Shared, msg: &Value, stall: Duration) -> Result<()> {
        let mut line = serde_json::to_string(msg)?;
        line.push('\n');
        let stuck = || anyhow!("upstream {} stopped reading its stdin", shared.name);
        let mut w = timeout(stall, shared.writer.lock()).await.map_err(|_| stuck())?;
        let mut frame = Frame { shared, len: line.len(), left: line.len() }; // let go before the lock
        while frame.left > 0 {
            match timeout(stall, w.write(&line.as_bytes()[frame.len - frame.left..])).await {
                Ok(Ok(0)) => bail!("upstream {} closed its stdin", shared.name),
                Ok(Ok(n)) => frame.left -= n,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Err(stuck()),
            }
        }
        w.flush().await?;
        Ok(())
    }

    async fn notify(&self, method: &str, params: Value, stall: Duration) -> Result<()> {
        Self::send_line(&self.shared, &json!({"jsonrpc": "2.0", "method": method, "params": params}), stall).await
    }

    /// Send a request and await ITS response. The write completes before the
    /// deadline starts, deliberately: giving up mid-frame costs the connection.
    async fn request(&self, method: &str, params: Value, deadline: Option<Duration>) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();
        lock(&self.shared.pending).insert(id, tx);
        let mut waiting =
            Waiting { shared: &self.shared, id, method, sent: false, why: "min-mcp: the client cancelled the call" };
        let params = if self.modern.load(Ordering::Relaxed) { modern::with_meta(params) } else { params };
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        if let Err(e) = Self::send_line(&self.shared, &frame, WRITE_STALL).await {
            self.shared.fail();
            return Err(e).with_context(|| format!("writing {method} to upstream {}", self.shared.name));
        }
        waiting.sent = true;
        // The reader may have drained `pending` (child gone) between our
        // insert and this point — its `dead` store happens before that drain,
        // so a failed call always finds it set, and seeing `dead` here means
        // nothing will ever answer us. Without
        // this check such a call waits out the full deadline for a reply that
        // cannot come, and the agent sees a timeout instead of a dead upstream.
        if self.shared.dead.load(Ordering::Relaxed) {
            bail!("upstream {} closed its stdout", self.shared.name);
        }
        let name = &self.shared.name;
        let wait = async {
            match rx.await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(error)) => Err(anyhow::Error::new(RpcError {
                    upstream: name.clone(),
                    method: method.to_string(),
                    error,
                })),
                Err(_) => Err(anyhow!("upstream {name} closed its stdout")),
            }
        };
        // One wait, whichever bound applies: an overlay `timeout_s` is a typed
        // TimeoutElapsed the agent sees as TIMEOUT; the transport ceiling is a
        // plain error. Only the error differs, so only the error is branched.
        match timeout(deadline.unwrap_or(REQUEST_TIMEOUT), wait).await {
            Ok(r) => r,
            Err(_) => {
                waiting.why = "min-mcp: request timed out";
                Err(match deadline {
                    Some(d) => anyhow::Error::new(TimeoutElapsed { secs: d.as_secs() }),
                    None => anyhow!("upstream {} timed out on {method}", self.shared.name),
                })
            }
        }
    }
}

/// The reader task: route responses to their callers, answer server-to-client
/// requests (ping; everything else method-not-found) so a blocking upstream
/// can't stall us, note catalog-change notifications, skip banner noise. On
/// EOF, fail every in-flight call and mark the connection dead.
async fn read_loop(mut stdout: BufReader<ChildStdout>, shared: Arc<Shared>) {
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut stdout).take(MAX_LINE_BYTES as u64 + 1).read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.len() > MAX_LINE_BYTES {
            // Which call it answers is somewhere in a line that can't be parsed.
            crate::log_error!(
                "upstream {} sent a line over {} MiB; dropping the connection",
                shared.name,
                MAX_LINE_BYTES / (1024 * 1024)
            );
            break;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&line) else {
            continue; // stray non-JSON output
        };
        // A message carrying a method is a request/notification FROM the
        // upstream, not a response — even if its id happens to equal one of ours.
        if let Some(method) = v.get("method").and_then(Value::as_str) {
            match v.get("id") {
                Some(req_id) => {
                    let reply = if method == "ping" {
                        jsonrpc::result(req_id, json!({}))
                    } else {
                        jsonrpc::error(req_id, jsonrpc::METHOD_NOT_FOUND, format!("min-mcp does not support {method}"))
                    };
                    if Conn::send_line(&shared, &reply, WRITE_STALL).await.is_err() {
                        break;
                    }
                }
                None if method == "notifications/tools/list_changed" => {
                    shared.stale.store(true, Ordering::Relaxed);
                    crate::log_warn!(
                        "upstream {} announced tools/list_changed; re-indexing it on the next request",
                        shared.name
                    );
                }
                None => {}
            }
            continue;
        }
        let Some(id) = response_id(&v) else { continue };
        let waiting = lock(&shared.pending).remove(&id);
        if let Some(tx) = waiting {
            let outcome = match v.get("error") {
                Some(e) => Err(e.clone()),
                None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
            };
            let _ = tx.send(outcome); // caller may have timed out and left
        }
    }
    match shared.fail() {
        0 => crate::log_warn!("upstream {} exited; it will be respawned on the next call", shared.name),
        n => crate::log_warn!(
            "upstream {} exited with {n} call(s) in flight; they fail now, it respawns on the next call",
            shared.name
        ),
    }
}

pub struct Upstream {
    pub name: String,
    /// How this upstream's tool results are serialized to the agent (`json` =
    /// compact re-encode of JSON text blocks; `raw` = byte-for-byte).
    pub result_format: crate::config::ResultFormat,
    cfg: UpstreamConfig,
    /// `env:` with its `${…}` references resolved, reused on a respawn.
    env: Vec<(String, SecretString)>,
    /// The live connection, replaced on respawn. A healthy call only reads it
    /// (clone an `Arc`), so callers never queue behind one another here.
    conn: RwLock<Option<Arc<Conn>>>,
    /// Held across a respawn so exactly one caller spawns a replacement child;
    /// the others wait, then find the new connection through `live()`.
    respawn: tokio::sync::Mutex<()>,
    stale: Arc<AtomicBool>,
    last_spawn: Mutex<Instant>,
    /// What the probe found, reused on respawn so a server that stays silent
    /// on `server/discover` costs its timeout once.
    era: Era,
}

impl Upstream {
    pub async fn spawn(cfg: &UpstreamConfig, secrets: &Secrets) -> Result<Self> {
        let mut env = Vec::with_capacity(cfg.env.len());
        for (k, v) in &cfg.env {
            let v = secrets.expand(v).await.with_context(|| format!("resolving env {k} for upstream {}", cfg.name))?;
            env.push((k.clone(), v));
        }
        let stale = Arc::new(AtomicBool::new(false));
        let (conn, era) = Conn::spawn(cfg, &env, stale.clone(), None).await?;
        crate::log_debug!("upstream {} speaks the {era:?} protocol", cfg.name);
        Ok(Upstream {
            name: cfg.name.clone(),
            result_format: cfg.result_format(),
            cfg: cfg.clone(),
            env,
            conn: RwLock::new(Some(Arc::new(conn))),
            respawn: tokio::sync::Mutex::new(()),
            stale,
            last_spawn: Mutex::new(Instant::now()),
            era,
        })
    }

    /// Has this upstream announced a catalog change since startup?
    pub fn stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    /// Read and clear the stale flag: a refresh is about to re-list, and a
    /// notification arriving during it sets the flag again.
    pub fn take_stale(&self) -> bool {
        self.stale.swap(false, Ordering::Relaxed)
    }

    /// The current connection, if it is still running.
    fn live(&self) -> Option<Arc<Conn>> {
        read(&self.conn).as_ref().filter(|c| !c.shared.dead.load(Ordering::Relaxed)).cloned()
    }

    /// The live connection — respawning the child if the previous one died,
    /// unless it died within `MIN_RESPAWN_INTERVAL` of starting (crash loop).
    async fn connection(&self) -> Result<Arc<Conn>> {
        if let Some(c) = self.live() {
            return Ok(c); // fast path: a read lock, no contention
        }
        let _flight = self.respawn.lock().await;
        if let Some(c) = self.live() {
            return Ok(c); // another caller respawned while we waited
        }
        let now = Instant::now();
        let since = now.saturating_duration_since(*lock(&self.last_spawn));
        if since < MIN_RESPAWN_INTERVAL {
            bail!(
                "upstream {} exited {:.1}s after starting and is not being restarted yet \
                 (crash-loop guard: at least {}s between starts)",
                self.name,
                since.as_secs_f64(),
                MIN_RESPAWN_INTERVAL.as_secs()
            );
        }
        crate::log_warn!(
            "upstream {} is not running; respawning {:?}",
            self.name,
            self.cfg.command.as_deref().unwrap_or("")
        );
        *lock(&self.last_spawn) = now;
        let (conn, _) = Conn::spawn(&self.cfg, &self.env, self.stale.clone(), Some(self.era))
            .await
            .with_context(|| format!("respawning upstream {}", self.name))?;
        let conn = Arc::new(conn);
        *write(&self.conn) = Some(conn.clone());
        Ok(conn)
    }
}

impl McpRpc for Upstream {
    fn rpc_name(&self) -> &str {
        &self.name
    }

    async fn rpc(&self, method: &str, params: Value, deadline: Option<Duration>) -> Result<Value> {
        let conn = self.connection().await?;
        let result = conn.request(method, params, deadline).await?;
        if self.era == Era::Modern {
            modern::ensure_complete(&self.name, method, &result)?;
        }
        Ok(result)
    }
}


#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::Config;

    /// An upstream running `script` under `sh`.
    async fn spawn_script(script: &str) -> Result<Upstream> {
        let yaml = format!("upstreams:\n  - name: u\n    command: sh\n    args: [\"-c\", {}]\n", serde_json::to_string(script)?);
        Upstream::spawn(&Config::from_yaml(&yaml).expect("config").upstreams[0], &Secrets::env_only()).await
    }

    /// Reply to each line with the same `id`, chosen by the first matching case.
    const LOOP: &str = r#"while IFS= read -r line; do
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      case "$line" in
        *'"method":"server/discover"'*) DISCOVER ;;
        *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}\n' "$id" ;;
        *'"method":"tools/list"'*) case "$line" in
            *_meta*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"modern","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
            *) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"legacy","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
          esac ;;
      esac
    done"#;

    async fn listed_by(discover: &str) -> Vec<String> {
        let up = spawn_script(&LOOP.replace("DISCOVER", discover)).await.expect("spawn");
        up.list_tools(0).await.expect("list").into_iter().map(|t| t.name).collect()
    }

    #[tokio::test]
    async fn a_timed_out_call_is_cancelled_upstream() {
        // The upstream never answers tools/call and records what it is told.
        let mark = std::env::temp_dir().join(format!("minmcp_cancel_{}", std::process::id()));
        let _ = std::fs::remove_file(&mark);
        let script = LOOP.replace("DISCOVER", ":").replace(
            "      esac\n    done",
            &format!("        *'\"method\":\"notifications/cancelled\"'*) printf '%s\\n' \"$line\" >> {} ;;\n      esac\n    done", mark.display()),
        );
        let up = spawn_script(&script).await.expect("spawn");
        let err = up.rpc("tools/call", json!({"name": "slow"}), Some(Duration::from_millis(300))).await.unwrap_err();
        assert!(err.downcast_ref::<TimeoutElapsed>().is_some(), "{err:#}");
        let mut seen = String::new();
        for _ in 0..50 {
            seen = std::fs::read_to_string(&mark).unwrap_or_default();
            if !seen.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = std::fs::remove_file(&mark);
        assert!(seen.contains(r#""requestId""#), "the upstream must be told to stop: {seen:?}");
        assert!(!seen.contains("server/discover"), "the silent probe is never cancelled: {seen:?}");
    }

    #[tokio::test]
    async fn a_call_let_go_of_is_cancelled_upstream_and_an_answered_one_is_not() {
        let mark = std::env::temp_dir().join(format!("minmcp_let_go_{}", std::process::id()));
        let _ = std::fs::remove_file(&mark);
        let script = LOOP.replace("DISCOVER", ":").replace(
            "      esac\n    done",
            &format!("        *'\"method\":\"notifications/cancelled\"'*) printf '%s\\n' \"$line\" >> {} ;;\n      esac\n    done", mark.display()),
        );
        let up = spawn_script(&script).await.expect("spawn");
        up.list_tools(0).await.expect("list"); // answered
        let call = up.rpc("tools/call", json!({"name": "slow"}), None);
        assert!(timeout(Duration::from_millis(200), call).await.is_err(), "dropped while it waits");
        let mut seen = String::new();
        for _ in 0..100 {
            seen = std::fs::read_to_string(&mark).unwrap_or_default();
            if !seen.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = std::fs::remove_file(&mark);
        assert_eq!(seen.lines().count(), 1, "{seen}");
        assert!(seen.contains("the client cancelled the call"), "{seen}");
        let conn = up.live().expect("the connection outlives the call");
        assert!(lock(&conn.shared.pending).is_empty());
    }

    #[tokio::test]
    async fn a_frame_given_up_on_part_way_takes_the_connection_with_it() {
        // Reads nothing after the listing, so a frame larger than the pipe sticks.
        let script = LOOP.replace("DISCOVER", ":").replace("tools/list\"'*)", "tools/list\"'*) stop=1;").replace("      esac\n    done", "      esac\n      [ -n \"$stop\" ] && sleep 20\n    done");
        let up = spawn_script(&script).await.expect("spawn");
        up.list_tools(0).await.expect("list");
        let conn = up.live().expect("connected");
        let big = json!({"name": "x", "arguments": {"s": "a".repeat(1 << 20)}});
        let cut = timeout(Duration::from_millis(300), conn.request("tools/call", big, None)).await;
        assert!(cut.is_err(), "still writing when it was dropped");
        assert!(conn.shared.dead.load(Ordering::Relaxed), "the next frame would have run into it");
        assert!(lock(&conn.shared.pending).is_empty());
    }

    #[tokio::test]
    async fn a_discover_result_selects_the_modern_era() {
        let answer = r#"printf '{"jsonrpc":"2.0","id":%s,"result":{"supportedVersions":["2026-07-28"]}}\n' "$id""#;
        assert_eq!(listed_by(answer).await, ["modern"]);
    }

    #[tokio::test]
    async fn an_error_on_the_probe_falls_back_to_the_handshake() {
        let answer = r#"printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"not initialized"}}\n' "$id""#;
        assert_eq!(listed_by(answer).await, ["legacy"]);
    }

    #[tokio::test]
    async fn silence_on_the_probe_falls_back_to_the_handshake() {
        assert_eq!(listed_by(":").await, ["legacy"]);
    }

    #[tokio::test]
    async fn a_server_that_dies_on_the_probe_is_restarted_for_the_handshake() {
        // Dies the first time it sees the probe; the retry must not probe again.
        let mark = std::env::temp_dir().join(format!("minmcp_probe_{}", std::process::id()));
        let _ = std::fs::remove_file(&mark);
        let answer = format!("touch {}; exit 1", mark.display());
        let names = listed_by(&answer).await;
        let _ = std::fs::remove_file(&mark);
        assert_eq!(names, ["legacy"]);
    }

    #[tokio::test]
    async fn a_child_that_stops_reading_fails_the_write_instead_of_holding_it() {
        // Answers the handshake, then never reads again: the pipe fills.
        let script = LOOP.replace("DISCOVER", ":").replace("    esac\n    done", "    esac\n      case \"$line\" in *initialized*) sleep 30 ;; esac\n    done");
        let up = spawn_script(&script).await.expect("spawn");
        let conn = read(&up.conn).clone().unwrap();
        let big = json!({"pad": "x".repeat(4 * 1024 * 1024)});
        let started = Instant::now();
        let err = Conn::send_line(&conn.shared, &big, Duration::from_millis(300)).await.unwrap_err();
        assert!(err.to_string().contains("stopped reading"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(conn.shared.dead.load(Ordering::Relaxed), "half a frame is in the pipe: the connection can't be reused");
    }

    #[tokio::test]
    async fn a_line_without_end_drops_the_connection() {
        let script = LOOP.replace("DISCOVER", ":").replace(
            "      esac\n    done",
            &format!("        *'\"method\":\"tools/call\"'*) head -c {} /dev/zero | tr '\\0' x; sleep 30 ;;\n      esac\n    done", MAX_LINE_BYTES + 2),
        );
        let up = spawn_script(&script).await.expect("spawn");
        let err = timeout(Duration::from_secs(20), up.rpc("tools/call", json!({"name": "x"}), None)).await.expect("not left waiting");
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn env_values_are_secret_references() {
        std::env::set_var("MINMCP_TEST_CHILD_KEY", "from-the-store");
        let script = LOOP.replace("DISCOVER", ":").replace(r#""name":"legacy""#, r#""name":"'"$KEY"'""#);
        let yaml = format!(
            "upstreams:\n  - name: u\n    command: sh\n    args: [\"-c\", {}]\n    env: {{KEY: \"${{MINMCP_TEST_CHILD_KEY}}\"}}\n",
            serde_json::to_string(&script).unwrap()
        );
        let cfg = Config::from_yaml(&yaml).unwrap();
        let up = Upstream::spawn(&cfg.upstreams[0], &Secrets::env_only()).await.unwrap();
        assert_eq!(up.list_tools(0).await.unwrap()[0].name, "from-the-store");
        let unset = Config::from_yaml(&yaml.replace("MINMCP_TEST_CHILD_KEY", "MINMCP_TEST_UNSET_KEY")).unwrap();
        assert!(Upstream::spawn(&unset.upstreams[0], &Secrets::env_only()).await.is_err());
    }
}
