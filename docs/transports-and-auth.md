# Transports, identity & operations

## Serving the surface: stdio or Streamable HTTP

Both transports are served by the **official MCP SDK**
([`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)): min-mcp's surface is
wrapped behind rmcp's `ServerHandler`, so protocol conformance — version
negotiation, sessions, SSE, Host-header/DNS-rebinding defence — tracks the SDK
rather than a bespoke implementation. That includes the stateless 2026-07-28
revision alongside the earlier handshake-based ones.

Upstream connections are min-mcp's own client, and they speak both too. Each upstream
gets a `server/discover` probe first: a modern server is then used without a handshake
or session, with the request headers and `x-mcp-header` parameter mirroring that
revision requires, and anything else falls back to `initialize`. A stdio server that
ignores the probe costs a 10-second wait at startup. A modern server that needs input
mid-call (`input_required`) gets an error result, since a headless proxy has no one to
ask.

The surface is **shared, not locked**. The catalog, search index, schemas, and
upstream connections are built once and read by every caller concurrently; the
few things that change per call (usage prior, read cache, breakers, rate-limit
buckets, the audit sink) sit behind small locks that are never held across an
upstream call. A slow upstream call therefore blocks only its own caller. Even
one stdio upstream serves concurrent calls: the client multiplexes requests by
id over the single pipe, so a fast call never waits behind a slow one to the
same server.

### stdio (default)

```sh
minmcp serve --config myconfig.yaml
```

Point your MCP client at this command. One process, one caller — the usual
local-agent setup. The caller's identity is the process's (see below).

### Streamable HTTP

```sh
minmcp serve --http 127.0.0.1:8080 --config myconfig.yaml
```

rmcp's `StreamableHttpService` — JSON-RPC over POST, SSE replies, session ids, and
Host-header validation — driven on a TCP listener by hyper. The MCP endpoint is
served at the root path (`/`). Two guards sit in front of every request:

- **Origin** — a browser-style cross-origin POST (DNS rebinding) is refused with
  403, and so is `Origin: null`, which any page can send from a sandboxed iframe.
  An absent Origin is fine; non-browser clients don't send one. List a browser
  app's origin in `http.allowed_origins` to let it in.
- **Identity** — with `auth:` configured, each request is authenticated on its
  own (a bearer token, or headers from a trusted gateway) and the resulting
  caller is what that request sees. See [Caller identity](#caller-identity).

**Binding beyond loopback.** The listener refuses a non-loopback address
(`0.0.0.0`, a LAN address, a public hostname) unless one of two things holds:
every request must authenticate (an `auth:` verifier or `trusted_headers`, with
`allow_anonymous` off), or you pass `--allow-remote` to say an authenticating
proxy or a private network is in front. Without either, anyone who can reach
the port would get the process's scopes and every upstream credential it holds.

The two DNS-rebinding checks follow the bind. A loopback server validates both
`Host` (rmcp's loopback allow-list) and `Origin`, because that is the attack's
shape. A non-loopback server cannot validate `Host` — clients address it by
whatever name or address they reach it on — so that check is off; the `Origin`
check stays on under `--allow-remote` (nothing else stands between a rebinding
page and an unauthenticated port) and is off when identity is enforced (a
rebinding page cannot present a bearer, and a browser-based client that can
must not be refused for its origin).

## Caller identity

min-mcp gates *which tools a caller sees* by scope: tools a caller's scopes don't
grant are never listed, searched, callable, or visible in the source map. Where
the caller's identity comes from depends on the transport.

| transport | the caller is | identity source |
|---|---|---|
| stdio | the process | `--jwt` (validated) / `MINMCP_JWT` env, else `--scopes` |
| HTTP, `auth:` configured | **each request** | `Authorization: Bearer <jwt>` validated here, or gateway headers |
| HTTP, no `auth:` | the process | same as stdio (local-dev model; loopback only) |

Over HTTP with `auth:` configured, two clients of one `serve --http` with
different tokens see two different surfaces, and every audit line names the
caller. A request with no identity is refused with **401** and a
`WWW-Authenticate: Bearer` challenge (unless `allow_anonymous: true`).

### 1. Configure a verifier (`auth:`)

Precedence is JWKS → RS256 public key → HS256 secret:

```yaml
auth:
  # pick one:
  jwt_secret: "${MINMCP_JWT_SECRET}"          # HS256 shared secret (env, file, or vault reference)
  jwt_public_key: "-----BEGIN PUBLIC KEY-----\n..."   # RS256, inline PEM
  jwt_public_key_file: ./pub.pem              # RS256, from a file
  jwks_url: https://auth.example.com/.well-known/jwks.json  # JWKS, kid-selected
  scope_claim: scope                          # claim to read scopes from (default "scope")
  subject_claim: sub                          # claim naming the caller, for audit (default "sub")
  # audience: minmcp                          # if set, `aud` must contain this (else unchecked)
  # issuer: https://auth.example.com          # if set, `iss` must equal this (else unchecked)
```

Signature and `exp` are always checked. `audience` and `issuer` are off unless
set — an internal gateway with no audience discipline still works — but where
one issuer mints tokens for several services, set both so a token for another
service doesn't grant scopes here.
MCP requires the audience check, so `serve --http` warns at startup when a
verifier is configured without `audience` or `protected_resource`.

A JWKS key verifies RSA (RS256/384/512, PS256/384/512) or elliptic-curve (ES256
for P-256, ES384 for P-384) signatures. The key decides which, never the token: a
key that names its `alg` is held to it, and one published for encryption
(`use: enc`) is skipped.

A JWKS set is **live**. It is fetched at startup (30s timeout, a failure is a
startup error) and refreshed by the verifier itself: when a token names a `kid`
it doesn't know (the IdP just rotated), and when the set is older than ten
minutes (a key the IdP withdrew must stop being trusted). Refreshes are
single-flight and never more than once a minute, so an unauthenticated caller
inventing `kid`s cannot drive fetches against your IdP; a failed refresh keeps
the current keys and logs a warning.

### 2. Define scope rules (`scopes:`)

If any rules exist, visibility is **default-deny** — a caller sees only tools
granted by a scope they hold:

```yaml
scopes:
  rules:
    - scope: billing.read
      tools: ["stripe.Get*"]
    - scope: billing.write
      tools: ["stripe.PostCustomers", "stripe.Post*"]
```

Tool patterns are exact (`up.tool`) or prefix (`up.Post*`). Composite tools
(`workflows:`) are matched by their `id` like any tool.

**Rolling rules out: `report_only`.** Turning on default-deny for a fleet that
has been calling everything is the risky step. Run the rules in report-only
first:

```yaml
scopes:
  report_only: true
  rules: [ ... ]
```

Nothing is hidden or refused; a call the rules *would* refuse is logged as a
`would_deny` audit event naming the caller, the tool and the scopes it held.
When the `would_deny` lines are only the calls you meant to stop, delete
`report_only`. Only calls are logged, not searches or listings: what a caller
loses is the call. It needs `log_file` — without one, report-only just turns the
rules off, and startup says so.

**Check the result: `minmcp access`.** Prints, per scope the rules name, the
tools and composites it reaches; what a request with no identity gets; the
limits; whether the audit log is on and tamper-evident; and a warning for each
way the deployment is more open than it may look (no rules, `allow_anonymous`,
report-only, an unsigned log). `--strict` exits non-zero on any warning, for CI.
See [CLI → access](cli.md#access).

### 3a. Bearer tokens (agents call min-mcp directly)

Each HTTP request carries `Authorization: Bearer <jwt>`; min-mcp validates it
with the verifier above and derives that request's caller. Over stdio, pass the
process's token once:

```sh
minmcp serve --config myconfig.yaml --jwt "$CALLER_JWT"
# or, keeping the token out of argv / `ps` / shell history:
MINMCP_JWT="$CALLER_JWT" minmcp serve --config myconfig.yaml
```

For local dev without JWTs, `--scopes billing.read,billing.write` sets a process
identity directly.

#### Letting standard MCP clients find your authorization server

A client that connects to min-mcp directly, with no gateway minting its token,
learns where to log in from OAuth protected-resource metadata (RFC 9728), which
MCP requires of an OAuth-protected server. Publish it with:

```yaml
auth:
  jwks_url: https://auth.example.com/.well-known/jwks.json
  protected_resource:
    resource: https://mcp.example.com/mcp            # this server, as clients reach it
    authorization_servers: [https://auth.example.com]
    scopes_supported: [billing.read, billing.write]  # optional
```

min-mcp then serves the document, without a token, at
`/.well-known/oauth-protected-resource/mcp` (and at the root form clients fall
back to). Every 401 names it in `WWW-Authenticate: Bearer resource_metadata="…"`.
Tokens must carry `resource` as their audience unless `audience` says otherwise.
A verifier is required. min-mcp checks tokens but does not issue them, so the
login flow itself is between the client and your authorization server.

### 3b. Behind a gateway that already authenticated the caller

When Kong, Envoy, Apigee, API Management, or your own gateway terminates
authentication and forwards the caller's identity in headers, trust those
instead of re-validating a token:

```yaml
auth:
  trusted_headers:
    scopes: X-Auth-Scopes          # "store.read store.write" or comma-separated
    subject: X-Auth-Subject        # optional; who, for the audit line
```

Trust them **only** when the gateway is the sole route to this port (network
policy) and strips inbound copies of these headers — a client that can reach
the port directly can set any header it likes. A verifier and trusted headers
can coexist: a bearer, when present, wins.

### Revocation (`auth.introspection`)

A signature and an unexpired `exp` prove a token was **issued** and has not
lapsed. Neither can say it was revoked five minutes ago — an offboarded user, a
leaked credential, a compromised client. JWKS rotation withdraws a *key*, which
kills every token it signed; this is how you refuse **one**.

```yaml
auth:
  jwks_url: https://idp.example.com/.well-known/jwks.json
  introspection:
    url: https://idp.example.com/oauth2/introspect
    client_id: minmcp
    client_secret: "${vault:minmcp/prod#introspection_secret}"
    cache_ttl_s: 60        # default; see below
    fail_open: false       # default; see below
```

Each authenticated request asks the authorization server whether the token is
still live ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). `active: false`
is a 401. `active` is the only field RFC 7662 requires, and a response without
it is treated as **not live** — defaulting the other way would let a malformed
or truncated response grant access.

**`cache_ttl_s` is your revocation latency.** Introspecting on every request
would put the IdP on the hot path of every call, so verdicts are cached — which
means a revoked token keeps working for at most this long. Lower it if you need
revocation to bite faster; raise it if IdP load matters more. A verdict is never
cached past the token's own `exp`.

**`fail_open` is off by default, and that is a deliberate availability
trade-off.** If the endpoint cannot be reached, the request is refused. A
revocation check that serves the request when the authority is unreachable is
advisory rather than a control — an attacker who can reach the endpoint can
usually also make it unreachable. Turn it on only where availability outranks
revocation, and understand that during an outage a revoked token is honoured.

The credential is a secret reference like any other, and introspection applies
to bearer tokens only: a gateway using `trusted_headers` has already done its
own checking, and min-mcp has no token to introspect.

### `allow_anonymous`

With identity configured, a request carrying none is refused. Setting
`auth.allow_anonymous: true` gives such requests the process identity instead.
Off by default: an unauthenticated path next to an authenticated one is how
scoping gets bypassed, and it also disables the identity-based exemption from
the loopback-only bind rule.

## External authorizer (`authorizer:`)

Scopes decide which tools a caller can see. Whether this caller may make *this*
call, with *these* arguments, is policy — a warrant verifier, OPA, Cedar, a
service of your own — and min-mcp is deliberately not a policy engine. What it
is, is the gate: it holds the caller it authenticated, the resolved tool, the
arguments the agent sent, and every step a composite runs, none of which a
gateway in front of it can see. So it asks.

```yaml
authorizer:
  url: https://authz.internal:9090/v1/authorize
  headers: { Authorization: "Bearer ${AUTHZ_TOKEN}" }   # `${…}` references
  timeout_ms: 1000
  fail_open: false
  report_only: false
  include_arguments: true
```

One `POST` per upstream call, with a JSON body:

```json
{
  "caller": {"subject": "alice", "scopes": ["billing.read"]},
  "tool": {"id": "stripe.PostCustomers", "upstream": "stripe", "name": "PostCustomers", "read_only": false},
  "arguments": {"body": {"email": "a@example.com"}},
  "meta": {"traceparent": "00-…"}
}
```

`arguments` are the arguments **as the caller sent them**, before overlay
`defaults` and injected `user_supplied` values, so a secret never leaves the
proxy; `include_arguments: false` omits them altogether. `meta` is the client's
forwarded request `_meta`, when it sent one — where a trace context or a
capability token such as a warrant rides.

The answer follows Envoy `ext_authz`, so an authorizer written for a gateway
works unchanged:

| response | meaning |
|---|---|
| any 2xx | allowed — unless the body is JSON with `"allow": false`, which denies |
| any 4xx | denied; the reason is the body's `reason` / `message` / `error` / `detail` / `code`, else the text |
| 5xx, timeout, no connection, redirect off the origin, a 2xx whose body can't be read or is over 64 KiB | the authorizer is **unavailable** |

A denial returns `AUTHZ_DENIED: <tool> — <reason>` to the agent as an isError
result and writes an `authz_denied` audit event; the upstream is never called.
Unavailable is not a denial: by default the call is refused with
`AUTHZ_UNAVAILABLE` (`authz_unavailable`, `served: false`), because an
authorizer that is bypassed when down is advisory, and whoever can reach it can
also make it unreachable. `fail_open: true` serves the call unchecked instead
and says so (`served: true`). Every served call's `call` line carries `authz`:
`allow`, or the decision that was *not* enforced — `would_deny` under
`report_only`, `unavailable` under `fail_open`.

**Where it sits.** After visibility and rate limits: a tool the caller cannot
see is never described to the authorizer, and a flood never reaches it. Before
the read cache: a cached answer is still authorized on every call. Before
defaults and injected values. Once per upstream call: a composite's steps are
each authorized as the tools they call, and a pagination follow-up is the same
call. `minmcp verify` and `minmcp call` go through it too.

**What it is not.** There is no decision cache: the authorizer's latency is on
every call's path, so keep it local (a sidecar, the same host). It does not see
the response. `report_only: true` asks and logs `authz_would_deny` but refuses
nothing — the rollout step. `minmcp access` reports whether an authorizer is
configured and whether it enforces, and warns on `report_only` and `fail_open`.

## TLS on the listener

`serve --http` speaks plaintext by default, which is right for loopback and for
a sidecar whose gateway terminates TLS. To terminate it here instead:

```yaml
http:
  tls:
    cert_file: /etc/minmcp/server.crt   # PEM chain, server certificate first
    key_file: /etc/minmcp/server.key    # PKCS#8, PKCS#1 or SEC1
```

Paths are relative to the config file, like `spec:` and `jwt_public_key_file`.
The banner then reads `https://`. A certificate that cannot be read, parsed, or
matched to its key is a **startup** error, not a per-connection one: a listener
that accepts and then fails every handshake is worse than one that never binds.

### Mutual TLS

Add a CA and every connection must present a client certificate that chains to
it, or it is closed before a single request is read:

```yaml
http:
  tls:
    cert_file: /etc/minmcp/server.crt
    key_file: /etc/minmcp/server.key
    client_ca_file: /etc/minmcp/gateway-ca.crt
```

This authenticates the **channel, not the caller**. It never names who is
calling — identity still comes from the bearer or the gateway's headers. What it
does is close the gap under [`trusted_headers`](#3b-behind-a-gateway-that-already-authenticated-the-caller):
those headers are only as good as the guarantee that the gateway is the sole
route to the port, and a client certificate is that guarantee, enforced here
rather than assumed from network policy.

Because it is a real authentication boundary, requiring client certificates also
satisfies the non-loopback bind guard — the same way per-request identity does.
Every certificate holder still shares the process's scopes, so it is a
substitute for `--allow-remote`, never for `auth:`.

## Request caps

```yaml
http:
  limits:
    max_body_bytes: 1048576   # default 1 MiB
    max_in_flight: 256        # default
    max_connections: 1000     # default: no bound
```

A body over `max_body_bytes` is refused with **413**, whether or not it declares
its length: the cap is checked against the frames as they stream, so a chunked
body gets the same answer as one with a content-length, and nothing past the cap
is ever buffered.
1 MiB is far above any model-generated tool call — the model's own context bounds
those long before this does.

`max_in_flight` bounds how many requests the MCP service is inside at once
across every connection. Past the cap a request **waits** rather than failing.

**It does not bound concurrent upstream calls.** The permit is released when the
response future resolves, and a Streamable HTTP reply resolves as soon as the SSE
stream is handed back — before the tool call runs. Measured: with
`max_in_flight: 1`, three concurrent 4-second tool calls still finish in about
four seconds, not twelve. Treat it as a bound on request *handling*.

The cap on the upstream work itself is top-level **`max_concurrent_calls`**
(default 256; `0` disables): a ceiling on tool calls in flight to upstreams at
once, across every caller and both transports, with a call waiting for a slot
past it. That is what bounds the connections, sockets and buffers a burst
actually costs. [Rate limits](#rate-limits) bound calls per *second*, which is a
different question, and `timeout_s` and `breaker` bound how long any one call
may last.

`max_connections` bounds open connections, which is file descriptors and TLS
handshakes. Past it a new connection waits in the kernel's queue until one
closes. A client keeps one open for as long as it listens for server messages, so
allow one or two per client, or the last ones in will never get through.

The caps under `http.limits` apply to that transport only;
`max_concurrent_calls` applies to stdio as well.

### Connection deadlines

Not configurable, and not something a normal client meets: a TLS handshake must
complete within **10s**, and a connection must produce a request head within
**30s**. Together they bound the one thing `http.limits` cannot — a client that
opens sockets and never sends a request, so no request exists to be counted.

The 30s figure is also the idle keep-alive timeout, because hyper applies that
deadline to every request head on a connection rather than only the first. It is
deliberately longer than the handshake deadline: at 10s a connection would be
dropped whenever an agent paused to think, charging a fresh TCP (and TLS)
handshake to the next tool call. A long-lived SSE stream is unaffected — the
deadline is on reading a request, not on writing a response.

### Stopping

On SIGTERM or Ctrl-C the server stops accepting, lets calls in flight finish, and
exits 0, within **10s** (inside the 30s Kubernetes allows). A connection still
open then, such as an idle event stream, is closed; a second signal closes them at
once.

## Rate limits

Token buckets on tool calls (`search_tools` and `get_tool_details` are free; a call
of a tool the caller can't see counts, and all such calls share one `per_tool` bucket),
keyed by the caller's subject. A refused call is a `RATE_LIMITED` isError result
with a retry-after — a continuation prompt the agent can act on, not a protocol
error — and never reaches the upstream, the breaker, or the usage prior.

```yaml
rate_limits:
  per_caller: { calls: 600, per_s: 60 }   # a caller's total tool calls
  per_tool:   { calls: 120, per_s: 60 }   # per (caller, tool)
overlays:
  - tool: vendor.expensive_call
    rate_limit: { calls: 30, per_s: 60 } # this tool across ALL callers (a vendor quota)
```

`calls` is also the burst; the bucket refills at `calls / per_s` per second.

`rate_limits.report_only: true` counts calls against `per_caller` / `per_tool`
exactly as enforcement would, but never refuses: a call that would have been
limited goes through and is logged as `would_rate_limit`. It is for sizing a
limit on real traffic before it can lock anyone out. An overlay's `rate_limit`
is a vendor quota rather than a policy you are trialling, so it still enforces.

Buckets key on the most specific thing actually known about the caller:

1. the **subject**, when the request names one — a bearer's `sub` (or
   `auth.subject_claim`), or the gateway's `trusted_headers.subject`;
2. else the **connection** — the client certificate's fingerprint under mutual
   TLS, else the peer address;
3. else `anonymous`, one shared bucket.

Step 2 is an improvement, not a cure, and the distinction matters when you size
limits. It genuinely separates direct clients that present no token, and it
separates certificate holders under mutual TLS. It does **not** separate callers
behind a shared gateway: they arrive on one peer address, so a gateway that
forwards `trusted_headers.scopes` without `trusted_headers.subject` still lands
them in one bucket — and those callers are authenticated and hold distinct
scopes, which is what makes it surprising. Nothing observable at the transport
can tell them apart, so `serve --http` warns at startup instead of pretending
otherwise. Set `auth.trusted_headers.subject`, or use bearer tokens.

The connection fallback is a bucket key only. It never appears in an audit line
and never grants a scope: it names a socket, not a person.

## Audit log

`log_file` writes one NDJSON line per event — `search`, `details`, `call`,
`paginate`, `workflow`, `breaker`, `rate_limited`, `denied` (a tool the caller's
scopes don't grant), `unknown_tool`, `refused` (malformed, or stopped by the
pre-flight check), `shadow`, and under report-only `would_deny` / `would_rate_limit` — to a file, or to
`stderr` for containers (where the platform's log shipper forwards it to the
SIEM; stdout is never an option because on stdio it *is* the protocol). Every
line carries `ts_ms`, `event`, and `caller` (the subject, or `anonymous`); a
`call` adds the tool, its upstream and origin, `is_error`, `cached`,
`latency_ms`, and `result_bytes`. Arguments are deliberately never logged: they
carry customer data and injected secrets.

### Calls that may have happened

A write that times out may have gone through. The agent is told so, and told to check before
it tries again, but nothing makes it. Two settings do:

```yaml
lost_write_hold_s: 3600   # don't send the same write again for an hour
log_before_send: true     # no tool call leaves without a line in the log
log_file: audit.ndjson
```

**`lost_write_hold_s`** holds a write from the moment it is sent until its outcome is known. The
same tool with the same arguments, from any caller, is refused meanwhile with `WRITE_IN_DOUBT`.
Any answer below 500 settles it. A timeout, a lost connection, a call the client cancelled, and a 5xx
don't: a gateway also sends a 502 or 504 for a request that went through. An upstream that can't be
reached at all counts as unknown too. Reads, and writes with other arguments, aren't affected.
What counts as a read is the upstream's own word for it: a `GET`, or `readOnlyHint: true`.

An identical write that is meant to happen twice, such as "add one", has to wait for the first
one's answer. If it is lost, it has to wait for the hold to end. The held writes are in memory, so
a restart forgets them, and copies of min-mcp don't share them, unless there is a
[file for them](#through-a-restart-sent_writes_file).

A write that was answered isn't held, even if the agent never saw the answer, such as when it
crashed a moment before. The question of an overlay's
[`confirm`](overlays.md#confirm--ask-the-user-first) does mention such a write.

**`log_before_send`** writes a `send` line, with the tool, the caller and with `log_hmac_key` the
`args_mac`, before each tool call to an upstream and each further page of one. If the line can't be
written, the call isn't sent. Reading a resource or a prompt isn't a tool call. The `call` line still follows with how it went, so a `send` with no `call` after it is a
call that was cut off when min-mcp itself stopped. It doesn't wait for the disk to survive a power cut.

The code that decides what is held is [formally proved](../proofs/README.md).

#### Through a restart (`sent_writes_file`)

Over stdio, min-mcp stops when the client does. If the client crashes in the middle of a write and is
started again, the agent often tries the write again, and a min-mcp that kept its writes in memory
knows nothing of the first. With a file it does:

```yaml
lost_write_hold_s: 3600
sent_writes_file: sent-writes.json   # relative to this config
```

Each write is in the file before it is sent, so one that a crash cuts off is found there, in doubt.
Without `lost_write_hold_s`, the file has the writes of tools with a
[`confirm`](overlays.md#confirm--ask-the-user-first), whose next question then mentions them.

- **Several copies of min-mcp can use the same file** on one machine, such as one for each open
  session of an agent. They then hold back each other's writes. Give them all the same config, and
  keep the file on a local disk: not every network drive has the locks this needs.
- **If the file can't be read or written, no write goes out.** The agent gets
  `WRITES_FILE_UNAVAILABLE`, and reads still work. With a damaged file min-mcp doesn't start.
- **Deleting the file** lets go of every write in it.
- **What is in it:** the tool, the time, what came of the write, and a fingerprint of the arguments.
  With `log_hmac_key` set, a fingerprint can't be matched to arguments without that key. Otherwise
  its key is in the file, and whoever can read the file can check a guess, such as an amount. Only
  the user min-mcp runs as can read it; on Windows, that depends on the folder. Changing
  `log_hmac_key` while a write is in doubt keeps min-mcp from starting.

It survives min-mcp being killed, but doesn't wait for the disk to survive a power cut. Times are by
the system clock.

#### When the client cancels

A client cancels a call with `notifications/cancelled`, or since 2026-07-28 over HTTP by closing
the connection. min-mcp then stops waiting and passes it on: an MCP upstream gets
`notifications/cancelled` in turn, or sees its connection close, and so does the API behind a spec.
A composite takes no further steps.

**Cancelling doesn't undo anything.** The upstream may have finished already, or may ignore it. So a
cancelled write counts as one that may have gone through: `lost_write_hold_s` holds it, and its
`call` line in the audit log has `cancelled: true`. Without that setting, the agent can send it again.

#### Asking first (`lost_write_confirm`)

A held write is refused until its hold ends. With this on, min-mcp asks the person at the client
instead, if the client supports MCP elicitation:

```yaml
lost_write_hold_s: 3600
lost_write_confirm: true
```

> Send this again? api.pay was already called with the same arguments 40 seconds ago and no
> clear answer came back, so it may have gone through. If it did, sending it again does it twice.
>
> Arguments: {"body":{"amount":5}}

- **Yes** sends it once more. The repeat is held in turn: if its answer is lost as well, there is
  a new question. If it comes back with an error, the first write is still in doubt and stays held.
- **No** sends nothing, and nobody is asked about that write again until its hold ends, however
  often the agent tries. Closing the question sends nothing either, but it may be asked again.
- **A yes is good for one repeat** of that one write, by the caller who was asked, within ten
  minutes. If the write is no longer in doubt by then, such as after another repeat of it went
  through, nothing is sent.

Nobody is asked while the first call is still running, or about a step of a composite, where the
answer would run the composite again from the start. Those are refused as before, and so is every
held write if the client can't ask. The repeat goes through scopes, rate limits and the authorizer
like any call. Answers are in the audit log as `write_confirm`.

**min-mcp can't tell who answered.** It sees what the client sends back. A client that answers
for its user, or an agent that drives the protocol itself, can say yes. Leave this off if a
repeat must never happen without a person.

### Tamper evidence (`log_hmac_key`)

The audit log says who called what. On its own it is a text file: anyone who can
write to it can rewrite a line, or delete one, and nothing shows.

```yaml
log_file: /var/log/minmcp/audit.ndjson
log_hmac_key: "${vault:minmcp/prod#audit_hmac_key}"
```

Every line then carries a `seq` and a `mac` chaining it to the one before, and
`minmcp audit-verify` re-derives them:

```sh
minmcp audit-verify --file /var/log/minmcp/audit.ndjson --config /etc/minmcp.yaml
# audit.ndjson: 40231 line(s), chain intact
```

It exits non-zero on any break, so it can gate a job, and names the first line
that fails. **Altering** a line changes its MAC, and because the next line's MAC
covers it, every later line fails too. **Deleting** one leaves a gap in `seq` and
breaks the following line, so removing the record of a call is not quiet either.
A restart resumes the chain rather than starting a second one mid-file.

**Why a key and not just a hash chain.** A plain chain is recomputable by
whoever rewrote the log — it detects corruption, not tampering. Evidence needs
something the attacker does not have, so the key belongs somewhere the proxy can
read and an intruder on the log host cannot: `${vault:…}` or a mounted secret,
never the config file itself.

**What it does not cover.** Someone with the key can forge freely. Someone who
truncates the tail and stops leaves a prefix that is internally consistent —
detecting that needs an external record of where the log had reached, which is
what shipping lines to a SIEM (`log_file: stderr`) gives you. Tamper evidence
tells you the record was disturbed; it does not keep a copy.

### Which call was it? (`args_mac`)

An audit line says a caller called `crm.delete_customer` at 14:02; it does not
say *which* customer, because arguments are never logged. With `log_hmac_key`
set, every `call` line also carries `args_mac`: a keyed fingerprint of the
arguments as the caller sent them (before overlay defaults and injected
values), over a canonical form so key order does not matter. It names the call
without holding what was in it. To check a suspicion, compute it:

```sh
minmcp audit-args --config /etc/minmcp.yaml --args '{"customerId":"42"}'
# 9f2c…  — grep the log for it
```

It is keyed (under a key derived from `log_hmac_key`, separate from the line
MACs) because arguments are low-entropy: a plain hash of `{"customerId":"42"}` is
reversed by trying every id. Without the key the fingerprint reveals nothing;
with it, it confirms a guess and no more. Unset `log_hmac_key`, no `args_mac`.

min-mcp refuses to start if `log_hmac_key` is set without `log_file` (nothing to
sign), or if it is asked to append signed lines to a log that already has
unsigned ones — chaining onto those would imply they were protected too.

## Secrets

Anywhere a config value is a credential — upstream `headers`, `oauth.client_secret`,
a spec upstream's `api_key`, `auth.jwt_secret`, an overlay's `headers`, a
`user_supplied` field's source — it is a **reference**, never the value:

```yaml
${NAME} / ${env:NAME}             the process environment
${file:/run/secrets/api-key}      a file — Kubernetes and Docker secret mounts
${vault:path/to/secret#field}     HashiCorp Vault / OpenBao KV v2
```

`env` and `file` need no configuration and are re-read on every use, so a
rotated mounted secret reaches a running process. Vault needs:

```yaml
secrets:
  vault:
    address: https://vault.example.com:8200   # default: $VAULT_ADDR
    namespace: team-a                          # Vault Enterprise, optional
    mount: secret                              # KV v2 mount (default)
    ca_cert: /etc/ssl/private-ca.pem           # default: $VAULT_CACERT
    auth:
      kubernetes: { role: minmcp }             # pod service-account login (default jwt_path / mount)
      # approle: { role_id: "${VAULT_ROLE_ID}", secret_id: "${VAULT_SECRET_ID}" }
      # token_env: VAULT_TOKEN                 # a static token (the default source)
  cache_ttl_s: 300                             # Vault reads are cached this long
```

Vault is reached through [`vaultrs`](https://crates.io/crates/vaultrs). AppRole
and Kubernetes logins re-authenticate when Vault rejects the token (403), so a
token TTL shorter than the process is fine. Resolved secrets live in memory as
`SecretString`s (no Debug output, zeroed on drop). An unresolvable reference is a
startup error — no empty credential is ever sent.

## Upstream kinds and their auth

min-mcp proxies three kinds of upstream (full config in
[Configuration](configuration.md#upstreams)):

| kind | key | auth |
|---|---|---|
| MCP server subprocess | `command:` | child `env:` (literal; also inherits min-mcp's env) |
| Remote MCP server (HTTP) | `url:` | `headers:` (`${…}` references) or `oauth:` |
| OpenAPI spec | `spec:` | `auth_env:` (an env var's name) or `api_key:` (a `${…}` reference) |

### Request metadata crosses the proxy

A client's `tools/call` may carry `_meta` beside its arguments — W3C trace
context, a vendor envelope. min-mcp forwards it on the upstream call made on the
client's behalf: from the client's `call_tool` to the inner tool in `three_tool`
mode, as is in passthrough, on every page auto-pagination fetches and every step
a composite runs. MCP upstreams only; an OpenAPI spec has no `_meta` to receive
it. Two kinds of key stay behind because they name the client's hop, not the
upstream's: `progressToken` (min-mcp relays no progress notifications) and the
`io.modelcontextprotocol/` context keys (a 2026-07-28 upstream gets min-mcp's
own). Arguments are never touched. The read cache is keyed on arguments alone,
so a tool whose answer depends on request metadata should not be marked
cacheable.

### Header auth for remote upstreams

```yaml
upstreams:
  - name: remote
    url: https://mcp.example.com/mcp
    headers:
      Authorization: "Bearer ${REMOTE_TOKEN}"
```

### Outbound OAuth (client-credentials)

For an OAuth-protected remote MCP upstream, min-mcp can fetch, cache, and refresh
the bearer token itself:

```yaml
upstreams:
  - name: remote
    url: https://mcp.example.com/mcp
    oauth:
      token_url: https://auth.example.com/oauth/token
      client_id: my-client
      client_secret: "${OAUTH_SECRET}"
      scope: "read write"        # optional
```

The token is refreshed shortly before expiry (single-flight under concurrency),
so you never mint one by hand. Each token request names the upstream's `url` as
its RFC 8707 `resource`; set `oauth.resource` to override it, or `""` to omit it.
Redirects from the token endpoint are followed only within its own origin, so the
client secret never goes anywhere else. See
[`examples/oauth-upstream.yaml`](../examples/oauth-upstream.yaml).

## Upstream health

- **A subprocess that exits is respawned** on the next call, re-initialized,
  and the call proceeds. The call that was in flight when it died returns an
  `UPSTREAM_ERROR` result (with the write-safety guidance), never a protocol
  error. A child that dies within a second of starting is a crash loop: callers
  get a clear error until the window passes, not a fork storm.
- **A remote MCP session the server has expired** (HTTP 404) is re-initialized
  once and the request retried.
- **`optional: true`** on an upstream skips it with a warning when it can't
  start, instead of failing the whole proxy.
- **An upstream whose tools change is re-indexed while min-mcp runs.** The
  signal is `notifications/tools/list_changed`, or for a 2026-07-28 upstream,
  which announces changes only to subscribers, the `ttlMs` on its last listing
  (re-checked at most every 10 seconds). The next request re-lists that upstream
  alone, rebuilds search and the passthrough listing, and runs the startup checks
  on the result, one changed upstream at a time. If a strong overlay binding
  breaks or `poisoning_policy: strict` trips, that upstream's new tools are
  refused and its last good ones keep serving, with an error in the log and a
  retry in 30 seconds. A passthrough client from before 2026-07-28 is sent
  `notifications/tools/list_changed` by the request that re-indexed. A 2026-07-28 client
  is told if it asked, with `subscriptions/listen`; while one is listening, min-mcp looks for
  changes every second without waiting for a request. Others see the change when their
  cached list expires, within a minute. A request in flight finishes on the catalog it
  started with. Shadow mode keeps scoring against the startup catalog.

## `scopes` vs `filters`

- **`filters`** (config) decide what is passed through *at all*, for everyone — a
  filtered tool is never even connected. Use it to drop whole APIs or dangerous
  families (`stripe.Delete*`). See [Configuration](configuration.md#filters).
- **`scopes`** (per caller) decide what *this caller* sees among what survives
  filtering.

## Security notes

- Clients that carry a credential (spec and MCP-over-HTTP upstreams, OAuth token
  fetches, token introspection) follow a redirect only within the origin they
  started at, or from `http` to `https` on the same host. Anything else fails with
  an error naming both origins, so a configured key or client secret never reaches
  another host. An upstream that legitimately redirects elsewhere, such as a
  download served from a CDN, fails the same way. The Vault client is not covered:
  it uses its own HTTP client, so point `secrets.vault` at the active node rather
  than at a standby that redirects.
- Agent-supplied path params on spec upstreams are strictly segment-encoded, so a
  value like `../` can't escape its endpoint.
- HTTP serving is loopback-only unless every request must authenticate,
  client certificates are required, or `--allow-remote` is given. Both
  DNS-rebinding headers are validated by rmcp: the `Host` header, and the
  `Origin` header against a loopback allow-list min-mcp supplies. A present
  Origin must be loopback (any port, either scheme) or in `http.allowed_origins`;
  `null` is refused. An absent one is allowed, since non-browser clients don't
  send one. A cross-origin POST is refused with
  403.
- A failed upstream call — transport error, timeout, or the upstream's own
  `isError` — always comes back to the agent as an `isError` tool result with
  guidance, never as a JSON-RPC protocol error, so a dead upstream is something
  the model can route around rather than a hard stop.
- Secrets are only ever referenced (`${env:…}`, `${file:…}`, `${vault:…}`);
  nothing sensitive belongs in the committed config, and nothing resolved is
  ever logged.
- TLS, and optional mutual TLS, terminate on the listener when `http.tls` is
  configured; without it the port is plaintext and belongs behind a gateway.
  Request bodies and in-flight HTTP requests are capped (`http.limits`),
  concurrent calls to upstreams are capped (`max_concurrent_calls`), and an
  accepted socket that produces no request is dropped (connection deadlines).
- Tool definitions are checked for poisoning at startup (`poisoning_policy`):
  invisible characters, instructions aimed at the model, and references to
  local credential files. Definitions only — not arguments, not responses.
- A validly-signed, unexpired token can still be **refused once revoked**
  (`auth.introspection`), and the audit stream can be made **tamper-evident**
  (`log_hmac_key`, checked with `minmcp audit-verify`).
- Not built, each for a stated reason:
  - **Binding an HTTP session to the identity that opened it.** Low risk as
    built: scopes always come from the current request's token, never from
    session state, so a session id carries no privilege.
  - **Per-tenant isolation in one process.** Run one process per tenant behind
    the gateway; one `Surface` backs every session by design.
  - **Argument-level taint enforcement, and scanning tool RESPONSES.** A
    guardrail product's job, not a proxy's. Poisoning checks read tool
    *definitions*; overlay `response.remove` is the tool for stripping fields
    out of a payload.
  - **Protection against an attacker who holds the audit HMAC key**, or who
    truncates the log's tail and stops — the remaining prefix verifies. Both
    want an external record, which is what shipping to a SIEM provides.
