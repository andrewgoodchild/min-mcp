# min-mcp — safe writes, scopes and an audit trail between agents and the APIs they call

[![CI](https://github.com/andrewgoodchild/min-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewgoodchild/min-mcp/actions/workflows/ci.yml) ![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![Language](https://img.shields.io/badge/rust-2021-orange) ![MCP](https://img.shields.io/badge/MCP-2026--07--28-6E56CF)

A proxy for [Model Context Protocol](https://modelcontextprotocol.io) servers and
OpenAPI specs, written in Rust. It sits between your agents and the tools they call, and:

- **doesn't send a write twice when nobody knows if the first one worked.** A payment times
  out; did it go through? With `lost_write_hold_s`, the agent's retry is refused until the
  answer is known or the hold runs out. With `lost_write_confirm`, it can ask the user.
- **lets no tool call past your rules.** Each goes through one gate that checks the caller's
  scopes and your own policy engine. With `log_before_send`, it is in the audit log
  before it leaves.
- **fixes tools you can't edit**, with overlays that are checked against the live upstream, and
  makes a 17,000-operation OpenAPI spec usable as three searchable tools.

The code that makes those first two decisions, and the ones for rate limits, circuit breakers,
the read cache and composites, is [formally proved](proofs/README.md): the Rust that ships is
translated to Lean and checked there, not a model of it. The proofs cover those decisions, not
the whole program, and the page says where they stop.

```
                          ┌─ overlay: patch schemas, rewrite errors, reshape responses
                          │           (drift-checked, verified in CI)
your gateway ──► minmcp ──► GitHub's MCP server (85 tools)
 (bearer or        │    │────► Stripe's OpenAPI spec (589 operations)
 identity headers) │    └────► Microsoft Graph's OpenAPI spec (17,531 operations)
                   └─ per request: who → which tools → how many calls → audit line
```

## Why

Three things break as teams adopt MCP at scale. The last is now being solved for
you; the others aren't.

**1. An agent repeats what it isn't sure of.** A write times out, or a gateway answers
502. It may have gone through, and the natural next step is to try again: a second
payment, a second ticket. Telling the model to check first helps until it doesn't.
min-mcp can hold the repeat back instead, for any upstream, whether or not it supports
idempotency keys. The hold is off by default and covers the same tool with the same
arguments. Given a file, it lasts through a crash and a restart. → [Calls that may have happened](docs/transports-and-auth.md#calls-that-may-have-happened)

**2. The tools you depend on are broken, and you can't edit them.** The ecosystem
is rough — around [half of registry servers are effectively dead](https://rapidclaw.dev/blog/mcp-servers-dead-what-it-means-2026),
descriptions routinely diverge from behavior, and by week two of production you
hit *"errors the model can't act on… tools silently disappearing… responses
exceeding size limits."* ([StackOne](https://www.stackone.com/blog/mcp-where-its-been-where-its-going/))
Forking someone else's server means owning their release cadence forever; prompt
patches rot silently and can't be tested. The platforms only partly address this.
Clients can *find* tools well, and [Claude Code hooks](https://code.claude.com/docs/en/hooks)
can rewrite a call's arguments and result, but that lives in one client's config.
[FastMCP's tool transforms](https://gofastmcp.com/servers/transforms/tool-transformation)
reshape proxied tools, but in Python code. min-mcp's version is a declarative file,
pinned to the schema it patched and checked against the live upstream.

**3. The context tax — increasingly handled by your client.** Tool definitions are
loaded into every request, and a typical [5–10 server stack burns 100,000–200,000
tokens before the user types a character](https://agentmarketcap.ai/blog/2026/04/08/mcp-context-bloat-enterprise-scale-tool-definitions-agent-context-budget).
Most major clients now defer loading and search on demand, so if you run a handful
of ordinary MCP servers, **your client may already cover this** — see
[About tool search](docs/about-tool-search.md) for what they do and where the
limits actually bite. min-mcp still matters at the top end: mounting an API that
has *no MCP server at all*, and catalogs past the size a client can defer.

min-mcp does all three, in that order: it **guards** the calls, it **fixes** the tools you don't own (patch
descriptions and schemas, rewrite unhelpful errors, reshape responses) as a
drift-checked binding instead of a fork, and it **minifies** the surface so every
tool stays reachable through a small searchable set.
→ [Concepts](docs/concepts.md)

## How it works

**1. Fix — overlays.** The tools you're proxying are often broken (undocumented
required params, unhelpful errors, bloated responses), and you can't edit someone
else's server. An **overlay** patches a tool *as it passes through the proxy* — you
name a tool id and override the parts you want:

```yaml
overlays:
  - tool: github.issues/create
    description: "Create an issue. Requires owner, repo, and title."
    fields:
      body.title: { required: true, description: "issue title; ask the user, never invent" }
    error_hints:
      - contains: "404"
        hint: "Repo not found — re-check owner/repo; don't retry with a guess."
```

Overlays can rewrite descriptions and errors, patch the input schema (mark params
`required`, add enums/examples, `hide` noise), inject request `defaults`/`headers`
(with `{{uuid}}`/`{{hash}}` generators), guard a flaky tool (`timeout_s`,
`breaker`), auto-follow pagination, and reshape responses — each a versioned,
drift-checked binding you can prove with `minmcp verify`, instead of forking the
server or patching every agent's prompt. → [Overlays](docs/overlays.md)

**2. Minify — the 3-tool surface.** In the default `three_tool` mode the agent
sees exactly three tools, regardless of how big the upstreams are:

- `search_tools(query, k)` — BM25 over every upstream tool → ranked ids + summaries
- `get_tool_details(tool_id)` — the full schema on demand (the source map)
- `call_tool(tool_id, arguments, fields)` — routes to the owning upstream, runs the
  call, and — with the optional **`fields`** filter — projects the response down to
  just the dotted paths you ask for (`["data[].id", "data[].amount"]`), GraphQL-style,
  so a big result doesn't flood the context. Omit `fields` for the whole response.

It searches for the operation it needs, pulls that one schema, calls it, and keeps
only the fields it asked for. You point min-mcp at upstreams two ways — **proxy
running MCP servers**, or **mount an OpenAPI spec directly** — through one config
and one interface. Search is BM25 over the [`bm25`](https://crates.io/crates/bm25)
crate behind a convention-aware tokenizer: `PostCheckoutSessions`, `read_file`, and
`list-pull-requests` are all findable by their words.

**3. Run it behind your gateway.** One `minmcp serve --http` serves many callers.
Each request is identified on its own — a bearer validated here (HS256 / RS256 /
JWKS, with `aud` / `iss` checks), or identity headers from a gateway that already
did the work — and sees only what its scopes grant: hidden tools are never listed,
searched, or callable. Token-bucket **rate limits** per caller, per caller-and-tool,
and per tool across callers refuse with a retry-after the agent can act on. Every
search, lookup, and call writes an NDJSON **audit line** naming the caller, the
tool, its origin, the outcome, latency, and size — to a file or to stderr for your
log shipper. Credentials are **references** into the environment, mounted secret
files, or HashiCorp Vault, never values in the config. A dead upstream is
respawned, not fatal. → [Transports & auth](docs/transports-and-auth.md),
[`examples/enterprise.yaml`](examples/enterprise.yaml)

**4. Also.**
- **Minify responses too.** Beyond the `fields` filter, overlays reshape any response
  server-side (strip secrets/PII/noise, rename, project) — over *any* API, even ones
  with no field-selection of their own.
- **Detect → verify.** `minmcp lint` flags best-practice smells (thin descriptions,
  undocumented-required params, confusable tools); `minmcp verify` proves a fix with
  real calls and deterministic assertions — a CI / behavioural-drift gate.
- **Compose.** A `workflows:` entry runs a fixed multi-step chain as one composite
  tool — a measured composite cut a 3-step task **6.8×** on tokens. [Composites](docs/composites.md)
- **Transports & auth.** Serve over stdio or Streamable HTTP; proxy a local
  subprocess, a remote MCP server over HTTP, or a spec — with per-upstream headers,
  outbound OAuth, and JWT-derived caller scopes. [Transports & auth](docs/transports-and-auth.md)
- **Gate visibility.** Static `filters:` drop whole APIs or tool families for
  everyone; per-caller `scopes:` hide what a caller's identity doesn't grant. A
  `passthrough` mode federates tools directly when the surface is already small.

## Security

Everything is off by default — min-mcp on loopback with no `auth:` is a
development tool. What you turn on when it becomes infrastructure:

| | |
|---|---|
| **Identity** | Per-request caller over HTTP: a validated bearer, or identity headers from a gateway. Scopes are default-deny once any rule exists |
| **Revocation** | RFC 7662 introspection, so a validly-signed token can still be refused once revoked |
| **Policy** | An external authorizer (OPA, Cedar, a warrant verifier) asked before every call with the caller, the tool and the arguments, Envoy `ext_authz` in shape. min-mcp is the gate, not the policy engine |
| **Lost writes** | A write whose outcome is unknown isn't sent again while it is held (`lost_write_hold_s`), unless the user says so (`lost_write_confirm`) |
| **Asking first** | An overlay's `confirm` asks the user before each call of a tool, whatever is behind it |
| **Wire** | TLS on the listener, and mutual TLS — which is what makes trusting a gateway's identity headers sound rather than assumed |
| **Bounds** | Request body, in-flight requests, concurrent upstream calls, connection deadlines, per-caller rate limits |
| **Tool integrity** | Tool definitions checked for poisoning at startup; `strict` refuses to serve a flagged tool |
| **Audit** | Every call recorded with its caller, refused ones included, and optionally HMAC-chained so tampering is detectable (`minmcp audit-verify`), with a keyed fingerprint of its arguments that names the call without logging them |
| **Rollout** | `minmcp access` shows who can reach what and flags open defaults; scopes and rate limits can run `report_only`, logging what they would refuse before they do |
| **Supply chain** | `cargo audit` on every push and weekly — it has already caught a TLS advisory filed against a dependency nothing had touched |

→ **[Security](docs/security.md)** for what each control does *not* cover, and
[Transports & auth](docs/transports-and-auth.md) for how to configure them.

## Quickstart

You need [Rust](https://rustup.rs) (stable) and a clone; there's nothing else to
install and no service to run:

```sh
git clone https://github.com/andrewgoodchild/min-mcp && cd min-mcp
cargo build --release          # a few minutes from cold; binary at ./target/release/minmcp
```

Prefer not to build? Prebuilt binaries for Linux, Apple Silicon macOS, and
Windows are on the [Releases](https://github.com/andrewgoodchild/min-mcp/releases)
page, or `cargo install min-mcp` puts `minmcp` on your PATH (Rust 1.91 or
newer).

Everything below runs from the repo root. See it work on the bundled
120-operation spec — no network, no credentials:

```sh
./target/release/minmcp inspect --config bench/bigapi.yaml
# 120 upstream tools → 3 surface tools; ~17,110 tokens of definitions → ~442
```

Explore that surface without an agent — the CLI mirrors the three tools:

```sh
./target/release/minmcp search --config bench/bigapi.yaml "create a widget"
./target/release/minmcp help   --config bench/bigapi.yaml "big.widgets/create"
```

And see the headline feature — **fixing a tool you don't own** — on the bundled
demo config, annotated line by line (`examples/demo-overlays.yaml`):

```sh
./target/release/minmcp help --config examples/demo-overlays.yaml acme.widgets/create
# the schema the agent sees: overlay-patched — undocumented param now required,
# enum constrained, an env-injected field stripped so the agent can't fabricate it
./target/release/minmcp lint --config examples/demo-raw.yaml        # the spec as it comes: one tool flagged
./target/release/minmcp lint --config examples/demo-overlays.yaml   # with the overlays: none
./target/release/minmcp map  --config examples/demo-overlays.yaml   # which tools an overlay touched
```

Or point it at a real public MCP server — GitHub's official one, all toolsets
enabled (needs Docker and a GitHub token):

```sh
GITHUB_PERSONAL_ACCESS_TOKEN=ghp_... \
  ./target/release/minmcp inspect --config examples/github-mcp-server.yaml
# 85 upstream tools → 3 surface tools; ~20,822 tokens → ~442  (47×)
```

Then point it at your own upstreams — MCP servers you already run, or a spec:

```sh
# a) Proxy MCP servers (copy the template and edit it for your server):
./target/release/minmcp serve --config examples/proxy-mcp-server.yaml

# b) Or mount an OpenAPI spec directly — every operation in Stripe's spec → 3 tools.
#    Download it from github.com/stripe/openapi next to the config as stripe.json:
STRIPE_TEST_KEY=sk_test_... ./target/release/minmcp inspect --config examples/stripe-from-spec.yaml
```

And the deployment shape — behind a gateway, many callers, one process. The
bundled config trusts identity headers a gateway would set; a request without
them is refused, and two callers with different scopes see two different surfaces:

```sh
./target/release/minmcp serve --http 0.0.0.0:8080 --config examples/enterprise.yaml
# accepted without --allow-remote: every request must carry identity
curl -s -o /dev/null -w '%{http_code}\n' -d '{...initialize...}' http://localhost:8080/   # 401
curl -s -H 'X-Auth-Scopes: store.read' -H 'X-Auth-Subject: alice' ...                 # sees list/get
# stderr: {"ts_ms":…,"event":"search","caller":"alice","query":"widget","k":10}
```

Full walkthrough → [Getting started](docs/getting-started.md).

## Proof it works

The minification claim is falsifiable, so it gets measured (the fixing side —
structured errors taking a weak agent 0%→100%, a composite cutting a task 6.8× —
is measured too; see [Measurements](docs/measurements.md)):

- **85 tools → 3** proxying GitHub's official MCP server: ~20,822 tokens of
  definitions → **~442** (47×). Add more upstreams and the 442 does not move.
- **A Stripe + GitHub stack (1,803 tools) is ~687K tokens** — it does not fit a
  context window; min-mcp serves it in ~442.
- **Behaviour preserved:** proxying a 587-tool Stripe server reproduced its
  task-success set *exactly* at **58× fewer tokens**, verified against live API
  state with no LLM judges.
- **Reproducible right here:** `./bench/compression.sh` (offline, no key),
  asserted in CI.

Full numbers, reproduction steps, and what is *not* measured →
[Measurements](docs/measurements.md).

## Documentation

| | |
|---|---|
| [Getting started](docs/getting-started.md) | build, proxy a server, mount a spec, serve |
| [Concepts](docs/concepts.md) | the minifier model, the three-tool surface, the source map |
| [Configuration](docs/configuration.md) | every YAML key, with examples |
| [Overlays](docs/overlays.md) | patch and reshape tools you don't own |
| [Composites](docs/composites.md) | multi-step chains as one tool, and their safety |
| [Transports, identity & ops](docs/transports-and-auth.md) | stdio/HTTP, per-request caller identity (JWT or gateway headers), rate limits, the audit stream, secrets (env/file/Vault), upstream health, what is deliberately not built |
| [CLI reference](docs/cli.md) | every command and flag |
| [About tool search](docs/about-tool-search.md) | **read this first** — what Claude and Codex do natively, Atlassian's peer proxy measured head-to-head, and when min-mcp fits alongside an agent with built-in catalog search |
| [About TOON](docs/about-toon.md) | what it is, what we measured, why we don't emit it |
| [Measurements](docs/measurements.md) | every number, how to reproduce it, and what isn't measured |

## License

[Apache-2.0](LICENSE). Third-party material (the OpenAPI specs you mount, and the
Rust dependencies) is recorded in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
