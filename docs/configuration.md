# Configuration reference

min-mcp is configured with a single YAML file (default `min.yaml`, or
`--config <path>`). Secrets never live in the config — env vars are named, not
embedded. Paths (`spec:`, `jwt_public_key_file:`, `log_file:`) resolve relative to
the config file's directory, so the binary can be launched from anywhere.

Every key is checked. An unknown or misspelled key anywhere in the file
(`overlay:`, `preflght:`) is a startup error that names it, never a silent
no-op. So is a duplicate upstream `name`, overlay `tool`, or workflow `id`, and
an upstream that sets more than one of `command` / `url` / `spec`.

## Top-level keys

```yaml
mode: three_tool          # three_tool (default) | passthrough
upstreams: [ ... ]        # required: one or more upstreams (below)
filters: { ... }          # static include/exclude of whole APIs or tools
scopes: { ... }           # per-caller visibility rules (default-deny if present)
auth: { ... }             # JWT verification (HS256 / RS256 / JWKS)
authorizer: { ... }       # external policy engine asked before every call (ext_authz shape)
overlays: [ ... ]         # patch/reshape tools you don't own — see overlays.md
workflows: [ ... ]        # composite multi-step tools — see composites.md
binding_policy: warn      # warn (default) | strict — how broken overlays behave
error_hints: [ ... ]      # fleet-wide error→recovery hints (all tools)
preflight: true           # validate calls against the patched schema locally (default ON)
read_cache_ttl_s: 0       # TTL cache for read-only tools' results (0 = off)
log_file: events.ndjson   # NDJSON audit stream — a path, or `stderr` for containers
rate_limits: { ... }      # token buckets per caller / per (caller, tool)
secrets: { ... }          # secret stores for ${…} references (Vault); env/file need none
shadow: false             # score alternative retrievers on real traffic (see below)
```

| key | meaning |
|---|---|
| `mode` | Surface shape. `three_tool` (search→details→call) or `passthrough` (declare everything). See [Concepts](concepts.md). |
| `upstreams` | The servers/specs to proxy. See below. |
| `filters` | Static allow/deny of tools, for everyone. See [Filters](#filters). |
| `scopes` | Per-caller visibility, keyed off JWT scopes: `rules` (`scope` + `tools` patterns), and `report_only` (default false) — evaluate the rules but only log what they would deny (`would_deny`). See [Transports & auth](transports-and-auth.md#2-define-scope-rules-scopes). |
| `auth` | How callers are identified: a JWT verifier (HS256 / RS256 / JWKS, with optional `audience` / `issuer` / `subject_claim`), or `trusted_headers` from a gateway; `allow_anonymous`. Over HTTP identity is per request. See [Transports & auth](transports-and-auth.md#caller-identity). |
| `http` | The HTTP listener's own hardening: `tls` (`cert_file`, `key_file`, and `client_ca_file` for mutual TLS) and `limits` (`max_body_bytes`, `max_in_flight`, `max_connections`), and `allowed_origins` (browser origins accepted besides loopback). See [TLS](transports-and-auth.md#tls-on-the-listener), [Request caps](transports-and-auth.md#request-caps). |
| `poisoning_policy` | What the server does about a tool whose definition trips a [tool-poisoning rule](cli.md#lint): `warn` (default — name it and serve it), `strict` (refuse to start), `off`. The check reads the text a definition shows the model and resolves no `$ref`s, so it is cheap at startup. |
| `authorizer` | An external authorizer asked before every upstream call, Envoy `ext_authz` in shape: `url`, `headers` (`${…}` references), `timeout_ms` (default 1000), `fail_open` (default false — refuse when it cannot answer), `report_only`, `include_arguments` (default true). min-mcp is the gate, not the policy engine. See [External authorizer](transports-and-auth.md#external-authorizer-authorizer). |
| `auth.introspection` | RFC 7662 token revocation: `url`, `client_id`, `client_secret`, `cache_ttl_s` (default 60 — this is your revocation latency), `fail_open` (default false — refuse when the IdP is unreachable). Bearer tokens only. See [Revocation](transports-and-auth.md#revocation-authintrospection). |
| `overlays` | Per-tool fixes for a server you don't own: patch descriptions, the input schema (`fields`: required/example/enum/hide/`user_supplied`, also `ask:` the user), errors (`error_hints` + `retryable` + structured `field`), responses, request `defaults`/`headers` (with `{{uuid}}`/`{{hash}}` generators), `aliases`, `paginate`, `verify` checks, and per-tool guards — `confirm` (ask the user first), `timeout_s` (call deadline) and `breaker` (circuit breaker on consecutive failures). See [Overlays](overlays.md). |
| `workflows` | Composite tools. See [Composites](composites.md). |
| `binding_policy` | Default reaction when an overlay no longer matches the live schema: `warn` (serve, skip broken parts) or `strict` (refuse to start). Overridable per overlay. |
| `error_hints` | Recovery instructions appended to any tool result whose text contains a substring. Per-tool overlay hints stack on top. A hint with a `field:` pointer renders a machine-shaped error from the patched schema. |
| `preflight` | **On by default.** Validate each call against its (patched) input schema *before* the upstream call — a missing-required or out-of-enum value returns a structured error locally, with no round-trip. Makes the patched schema authoritative; where a spec over-declares `required`, disable per tool with an overlay's `preflight: false` (or globally here). |
| `read_cache_ttl_s` | TTL (seconds) for caching results of **read-only** tools keyed by (tool, arguments): spec `GET` operations, MCP tools with `annotations.readOnlyHint`, or overlay `cacheable: true`. `0` (default) disables. Cached values are the raw pre-shaping result — each hit still gets this call's overlays and `fields` projection. Errors are never cached. |
| `log_file` | One NDJSON audit line per event — `search`, `details`, `call`, `paginate`, `workflow`, `breaker`, `rate_limited`, `denied` (out of the caller's scopes), `unknown_tool`, `refused` (malformed, or failed pre-flight), `send` (under `log_before_send`; `repeat` on one sent again on somebody's word), `write_held` (`asked` if that came with a question), `write_confirm` (the `answer`: `yes`, `no`, `closed`, `none`, or `invalid`), `confirm` (an overlay's question: `asked`, `yes`, `no`, `closed`, `invalid`, `no_before` if refused for an earlier no, or `cannot_ask`), `shadow`, `would_deny` / `would_rate_limit` under report-only, and `audit_gap` (signed logs: `lines_lost` while the disk refused them) — to this path, or to `stderr` (the container path; the platform's log shipper forwards it). Every line carries `caller`; a call adds tool, upstream, origin, `is_error`, `cached`, `latency_ms`, `result_bytes`, and with `log_hmac_key` an `args_mac`; one the client cancelled has `cancelled` and no `cached` or `result_bytes`. Never the arguments. |
| `log_before_send` | **Off by default.** Write a `send` line to `log_file` before every tool call to an upstream, and refuse the call (`AUDIT_UNAVAILABLE`) if the line can't be written. Otherwise a call is logged once it is over, and goes ahead when logging fails. Needs `log_file`. See [Calls that may have happened](transports-and-auth.md#calls-that-may-have-happened). |
| `lost_write_hold_s` | **Off by default (`0`).** Refuse to send the same write (same tool and arguments) again for this many seconds while its outcome isn't known: still running, timed out, cut off, or a 5xx. At least 600. See [Calls that may have happened](transports-and-auth.md#calls-that-may-have-happened). |
| `lost_write_confirm` | **Off by default.** Ask the person at the client whether to send a held write again, if the client supports MCP elicitation. Needs `lost_write_hold_s`. See [Asking first](transports-and-auth.md#asking-first-lost_write_confirm). |
| `sent_writes_file` | **Off by default.** A file for the writes that `lost_write_hold_s` and an overlay's `confirm` go by, so that a restart doesn't forget them and copies of min-mcp on one machine share them. If it can't be used, no write goes out. See [Through a restart](transports-and-auth.md#through-a-restart-sent_writes_file). |
| `max_concurrent_calls` | Ceiling on tool calls in flight to upstreams at once, across every caller and both transports (default 256; `0` disables). Past it a call waits for a slot. Distinct from `http.limits.max_in_flight`, which bounds HTTP request *handling* — see [Request caps](transports-and-auth.md#request-caps). |
| `log_hmac_key` | Makes the audit stream tamper-**evident**: each line gets a `seq` and an HMAC chaining it to the previous one, checkable with `minmcp audit-verify` (non-zero exit on a break). Also adds `args_mac` to each `call` line, a keyed fingerprint of its arguments (`minmcp audit-args`). A secret reference — a plain hash chain is not evidence, since whoever can rewrite the log can recompute it. See [Tamper evidence](transports-and-auth.md#tamper-evidence-log_hmac_key). |
| `rate_limits` | Token buckets on tool calls: `per_caller: {calls, per_s}` and `per_tool: {calls, per_s}` (per caller × tool). A refused call is a `RATE_LIMITED` isError result with a retry-after. `report_only: true` counts but never refuses, logging `would_rate_limit` instead. Overlays add a per-tool cap across all callers (`rate_limit`). See [Rate limits](transports-and-auth.md#rate-limits). |
| `secrets` | Stores behind `${…}` references. `${env:X}` and `${file:/path}` need nothing here; `${vault:path#field}` needs `secrets.vault` (address, mount, `auth`: token / approle / kubernetes) and honours `cache_ttl_s`. See [Secrets](transports-and-auth.md#secrets). |
| `shadow` | **Off by default.** Score alternative retrieval configurations against real traffic without serving them; results land in `log_file` as `shadow` events. See [Shadow mode](#shadow-mode). |

## Upstreams

An upstream is one of **three kinds**, distinguished by which key you set —
exactly one of `command`, `url`, or `spec`. All share `name` (the prefix for its
tool ids, e.g. `stripe.PostCustomers`) and `optional`: with `optional: true` an
upstream that can't be spawned, connected, or listed at startup is skipped with a
warning instead of failing the whole proxy, and its tools are simply absent
until the next restart. If that leaves no tools at all, min-mcp logs an error rather
than a warning. Off by default, because a missing upstream is usually a
config error you want to hear about.

### a) MCP server subprocess

```yaml
upstreams:
  - name: myserver
    command: npx
    args: ["-y", "@some/mcp-server"]
    env: { API_KEY: "${env:KEY}" }        # optional env vars for the child; ${…} references work
    # cwd: ./subdir                      # optional; defaults to the config's dir
    # optional: true                     # skip with a warning if it can't start (any kind)
    # result_format: raw                 # raw (default for MCP/HTTP): results pass
    #                                    # through byte-for-byte — a read_file result
    #                                    # is never rewritten. json: opt in to compact
    #                                    # re-encoding of JSON text results
```

Upstream **prompts and resources pass through** under the same object model as
tools: prompt names are namespaced `upstream.name`, an upstream hidden by
filters/scopes is invisible through these side doors too, and min-mcp adds its
own `minmcp://tools` resource — the [source map](cli.md) over the protocol.

### b) Remote MCP server over Streamable HTTP

```yaml
upstreams:
  - name: remote
    url: https://mcp.example.com/mcp
    headers:
      Authorization: "Bearer ${REMOTE_TOKEN}"   # ${VAR} expands at connect time
    # oauth: { ... }   # OR fetch a bearer automatically (below)
```

To let min-mcp obtain and refresh the bearer itself (OAuth 2.0
client-credentials):

```yaml
    oauth:
      token_url: https://auth.example.com/oauth/token
      client_id: my-client
      client_secret: "${OAUTH_SECRET}"
      scope: "read write"     # optional, space-delimited
      resource: ""            # optional; defaults to the upstream url, "" sends none
```

Every token request carries RFC 8707 `resource`, the audience the token is for,
as MCP requires. It defaults to the upstream's `url`. Set `resource: ""` for a
token server that rejects the parameter, such as Azure AD's v2 endpoint.

### c) OpenAPI spec

```yaml
upstreams:
  - name: stripe
    spec: ./stripe.json          # path relative to the config file
    base_url: https://api.stripe.com
    auth_env: STRIPE_TEST_KEY    # NAME of the env var holding the key, OR:
    # api_key: "${vault:stripe/prod#key}"   # a ${env:…}/${file:…}/${vault:…} reference
    accept: application/json     # optional Accept header
    headers:                     # optional static request headers (${VAR} expands)
      Notion-Version: "2022-06-28"   # e.g. a mandatory runtime header a spec omits
    result_format: json          # json (default for spec upstreams — min-mcp builds
                                 # this envelope, compacting is safe) | raw
```

Agent-supplied path params are strictly segment-encoded so they can't escape their
endpoint.

### Request bodies and files

A request body is sent as the media type the spec declares: JSON, a form, a
`multipart/form-data` upload, or for something like `application/octet-stream`, the
bytes themselves. Where the spec declares a file, the agent gives text as a plain
string, or binary data as an object:

```json
{"body": {"purpose": "logo", "file": {"base64": "iVBORw0…", "filename": "logo.png", "content_type": "image/png"}}}
```

A plain string is always sent as it stands, never guessed to be base64. min-mcp does not
open file paths: a path is just text to it.

A response that isn't text comes back as an MCP image, audio or embedded resource block,
after the usual `{status, body, truncated}` text. Over 3 MiB it is left out, and the
text says so. Response overlays (`response:`) and `fields` shape JSON and don't touch it.

### Header parameters

Headers the spec declares as parameters are offered to the agent as `header_params`, next to
`path_params` and `query_params`. It can't send any other header. These are left out:

- any header this upstream's `headers:` or a tool's [overlay `headers`](overlays.md#headers--per-operation-request-headers-spec-upstreams)
  sends. Set one there to keep it from the agent;
- the header of an `apiKey` security scheme in the spec, and `Authorization`;
- `Accept`, `Content-Type`, `Cookie`, `User-Agent` and the headers of the connection itself.

Cookie parameters are never offered; send them with `headers:`.

## Filters

Static, config-level filtering — distinct from per-caller `scopes`. A filtered
tool is never spawned, listed, searched, or callable, for anyone; a fully excluded
API isn't even connected (needs no credentials).

```yaml
filters:
  include: ["stripe.Get*", "stripe.PostCustomers"]  # if present, ONLY these survive
  exclude: ["stripe.Delete*"]                        # dropped even if included
```

Patterns match a whole API (bare name `stripe`) or a tool id, with a trailing `*`
as a prefix wildcard.

**Filtering is a search-quality lever, not only an access-control one.** Every
tool you exclude is a tool search can no longer confuse with the one the agent
wanted — and shrinking the candidate pool consistently helps retrieval more than
any ranking improvement. Two unrelated measurements agree: our mcp-compressor
head-to-head found filters the strongest lever either proxy has, and a separate
RAG study found its hard filter worth more relevance than every ranking change it
tested combined ("isolation is not just compliance, it is relevance"). If you know
your agents never delete or never touch a subsystem, saying so in `filters:` makes
every remaining search better.

## Auth

How callers are identified. Over stdio the caller is the process (`--jwt` /
`MINMCP_JWT`, else `--scopes`); over HTTP, with any of this configured, each
request is identified on its own. Semantics: [Transports → Caller identity](transports-and-auth.md#caller-identity).

```yaml
auth:
  # a JWT verifier — precedence: jwks_url, then jwt_public_key(_file), then jwt_secret
  jwks_url: https://idp.example.com/.well-known/jwks.json   # by `kid`; RSA or P-256/P-384; refreshed on rotation and every 10 min
  jwt_public_key_file: ./idp.pem                           # RS256 PEM, relative to the config
  jwt_public_key: "-----BEGIN PUBLIC KEY-----\n..."           # RS256 PEM, inline
  jwt_secret: "${MINMCP_JWT_SECRET}"                       # HS256; a ${…} reference, or the
                                                           # MINMCP_JWT_SECRET env var directly
  audience: minmcp                 # if set, `aud` must contain this (default: unchecked)
  issuer: https://idp.example.com  # if set, `iss` must equal this (default: unchecked)
  scope_claim: scope               # claim holding the scopes (default "scope"; string or array)
  subject_claim: sub               # claim naming the caller for audit (default "sub")
  # OR, behind a gateway that already authenticated the caller (HTTP only):
  trusted_headers:
    scopes: X-Auth-Scopes          # space- or comma-separated scopes
    subject: X-Auth-Subject        # optional; the audit label
  allow_anonymous: false           # true: a request with no identity gets the process caller
```

## Authorizer

An external policy engine asked before every upstream call — whether *this*
caller may make *this* call with *these* arguments, which scopes cannot say.
One `POST` per call; the contract and the ordering are in
[Transports → External authorizer](transports-and-auth.md#external-authorizer-authorizer).

```yaml
authorizer:
  url: https://authz.internal:9090/v1/authorize
  headers:                                 # how min-mcp authenticates to it
    Authorization: "Bearer ${AUTHZ_TOKEN}"
  timeout_ms: 1000                         # past this it counts as unreachable
  fail_open: false                         # default: an unreachable authorizer refuses the call
  report_only: false                       # true: ask, log `authz_would_deny`, refuse nothing
  include_arguments: true                  # false: send who and what, not with what
```

## Rate limits

Token buckets on tool calls, keyed by the caller's subject (`search_tools` and
`get_tool_details` are free). `calls` is also the burst; the bucket refills at
`calls / per_s` per second. A refused call is a `RATE_LIMITED` isError result
with a retry-after. Per-tool caps across all callers live on the overlay
(`rate_limit`).

```yaml
rate_limits:
  per_caller: { calls: 600, per_s: 60 }   # a caller's total tool calls
  per_tool:   { calls: 120, per_s: 60 }   # per (caller, tool); per_s defaults to 60
  report_only: false                      # true: never refuse, log `would_rate_limit` instead
```

## Secrets

Stores behind `${…}` references (see [Secret references](#secret-references)).
`env` and `file` need nothing here; Vault does:

```yaml
secrets:
  vault:
    address: https://vault.example.com:8200   # default: $VAULT_ADDR
    namespace: team-a                          # optional (Vault Enterprise)
    mount: secret                              # KV v2 mount (default "secret")
    ca_cert: /etc/ssl/private-ca.pem           # optional, relative to the config; default $VAULT_CACERT
    auth:                                      # exactly one of the three
      token_env: VAULT_TOKEN                   # a static token (the default source)
      approle: { role_id: "${VAULT_ROLE_ID}", secret_id: "${VAULT_SECRET_ID}", mount: approle }
      kubernetes: { role: minmcp, jwt_path: /var/run/secrets/kubernetes.io/serviceaccount/token, mount: kubernetes }
  cache_ttl_s: 300                             # Vault reads cached this long (default 300)
```

## Shadow mode

`shadow: true` builds a handful of alternative search indexes (different
tokenization/weighting/corpus switches) alongside the served one. Every
`search_tools` call runs them all; **none of their results are ever served**. When
the agent then calls a tool, min-mcp logs — to `log_file`, as `shadow` events —
the rank each alternative *would* have given that tool, alongside the served
rank. The tool the agent actually chose is the label, so retrieval changes get
judged on your real workload with no annotation effort.

Off by default: each challenger is a full extra index, costing startup time and
memory production shouldn't pay. Turn it on when evaluating an upgrade, read the
NDJSON, turn it off. Interpretation caveat: it measures agreement with what the
agent *did*, which is ideal for comparing rankers and catching regressions, but a
consistently-wrong tool choice scores as a hit — absolute correctness still needs
a labelled set.

## Secret references

Every credential-shaped value — `headers` (upstream and overlay),
`oauth.client_secret`, a spec upstream's `api_key`, `auth.jwt_secret`, a
`user_supplied` field's source — is a **reference**, resolved at startup (or at
call time for `user_supplied`):

| form | source |
|---|---|
| `${NAME}` / `${env:NAME}` | the process environment |
| `${file:/run/secrets/x}` | a file (Kubernetes / Docker secret mounts); trailing newline trimmed |
| `${vault:path/to/secret#field}` | HashiCorp Vault / OpenBao KV v2 — needs `secrets.vault` |

An unresolvable reference is a hard error — min-mcp fails loudly rather than
sending an empty credential upstream. Full store configuration and the
`user_supplied` sources are in [Transports & auth → Secrets](transports-and-auth.md#secrets).

Subprocess `env:` values are references too, resolved once at startup and reused
if the child is respawned. The child also inherits min-mcp's own environment.

## Examples

The [`examples/`](../examples/) directory has one config per shape — offline
demos (`demo-overlays.yaml`, `demo-workflow.yaml`, `demo-scopes.yaml`) and
real-API ones (`proxy-mcp-server.yaml`, `github-mcp-server.yaml`,
`stripe-from-spec.yaml`, `github-from-spec.yaml`, `github-fixups.yaml`,
`oauth-upstream.yaml`, `stripe-narrow-filter.yaml`, `stripe-composite.yaml`),
and `enterprise.yaml` — gateway identity, per-caller scopes, rate limits, an
audit stream, secrets, and an optional upstream, all in one annotated file.
See [`examples/README.md`](../examples/README.md).
