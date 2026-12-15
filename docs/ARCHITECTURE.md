# Architecture

## Components

| Module | Responsibility |
|---|---|
| `server.py` | Adapts the gateway to MCP. Builds a low-level `mcp.server.Server` with `tools/list` and `tools/call` handlers, runs it over stdio or Streamable HTTP, and adds `/health` and `/metrics`. Works out who the caller is (the token's `sub`, or `local_principal`). |
| `gateway.py` | The core. `sync_tools()` lists, fingerprints, scans and pins every upstream tool. `list_tools()` returns what a principal may see. `call_tool()` runs the pipeline. Knows nothing about transports. |
| `upstreams.py` | One long-lived `mcp.Client` per upstream (stdio child process, Streamable HTTP, or an in-process server in tests), entered on one `AsyncExitStack`. A failed upstream is logged and left down; the rest keep working. |
| `scanner.py` | Rule-based detector for tool definitions and tool results. |
| `ml.py` | Optional learned second opinion: the built-in linear model (pure Python, shipped as `models/linear-v1.json.gz`) or an ONNX model folder; scores are cached by a hash of the text. The scanner adds the model's score as one more finding (`ml_classifier`, weight 0.4), so rules always run first and the verdict stays explainable. With the model on, scans run in a worker thread so the event loop is never blocked. |
| `pinning.py` | Fingerprints and the pure `decide_pin()` function. |
| `policy.py` | Allow/deny rules, groups, argument guardrails. |
| `dlp.py`, `validation.py`, `ratelimit.py` | Secrets in arguments; JSON Schema and size checks; token bucket and circuit breaker. |
| `store.py` | SQLAlchemy async models for pins and the audit log. |
| `auth.py` | Token verifiers used by the SDK's bearer-auth middleware. |

## The call pipeline

```
tools/call notes__add_note {text}
  │
  ├─ 1 rate limit      per principal, token bucket              → denied: rate_limit
  ├─ 2 shape           argument bytes and nesting depth         → denied: validation
  ├─ 3 resolve         split on "__", look up the catalog       → denied: resolve
  ├─ 4 pin status      only approved tools run                  → denied: pinning
  ├─ 5 policy          deny wins, then allow, then default;     → denied: policy
  │                    argument rules see decoded forms; rules
  │                    can match tool annotations
  ├─ 6 DLP             secret formats and secret-named          → denied: dlp
  │                    arguments, also inside base64
  ├─ 7 SSRF            URLs and hosts that point inside         → denied: ssrf
  ├─ 8 schema          the tool's own inputSchema, local $refs  → denied: validation
  │                    only, cached
  ├─ 9 flows           untrusted + private data, then a sink    → denied: flow (or a warning)
  ├─ 10 forward        upstream's own credentials, timeout,     → error: upstream
  │                    circuit breaker, concurrency cap
  ├─ 11 result size    the whole result, images included        → denied: result_size
  ├─ 12 redaction      secrets in result text → [REDACTED:kind]
  ├─ 13 result guard   scan text, embedded resources, links     → annotated or denied;
  │                                                               a flagged result taints the flow
  └─ audit             one row per call, whatever the outcome
```

The order is deliberate. Cheap checks that need no upstream come first. Policy runs before DLP
so that a call nobody may make is refused without inspecting its arguments. Schema validation
runs after DLP and SSRF so that they see the raw arguments, even if they're malformed. The flow
check comes last before forwarding because it records what the session has touched.

Every refusal is a normal `CallToolResult` with `isError: true` and a sentence the model can
read. Protocol errors are kept for protocol problems.

## Tool sync and pinning

```
for each upstream:
    tools = list_tools(cache_mode="bypass")          # never a cached list
for each tool:
    fp     = sha256(canonical JSON of name, title, description, inputSchema, annotations)
    report = scanner.scan_tool(...)                  # including other upstreams' tool names
    pin    = store.get_pin(upstream, tool)
    decide_pin(existing=pin, new_fingerprint=fp, verdict, mode)
```

| Existing pin | Fingerprint | Scan | Mode | Result |
|---|---|---|---|---|
| none | – | clean | tofu | approved |
| none | – | clean | manual | pending |
| none | – | suspicious or malicious | any | pending |
| any | same | – | – | keeps its status |
| any | different | – | – | pending, and the old definition is kept until approved |

Sync runs at start-up and again when a request arrives more than `resync_seconds` after the last
one. If an upstream can't be listed, the gateway keeps what it last knew rather than dropping
its tools.

## Identity

Over HTTP, the SDK's bearer middleware calls our `TokenVerifier`. `JwtTokenVerifier` checks the
signature (JWKS or HS256), `exp`, `iss` and `aud` (the gateway's own resource URL), so a token
minted for another service is refused. The principal is the token's `sub`. The gateway serves
OAuth Protected Resource Metadata so clients can discover the authorization server.

Over stdio, or HTTP with `auth.mode: none` on a loopback address, the principal is
`server.local_principal`.

Upstream credentials live in the upstream's `env` or `headers`, usually as `${ENV}` references.
They are never sent to the client, and the client's token is never sent upstream.

## Storage

Two tables: `tool_pins` (primary key upstream + tool) and `audit_events`. SQLite (via
`aiosqlite`) for a single machine, Postgres (via `asyncpg`) for a shared deployment. Tables are
created at start-up. The audit write is awaited before the response is returned, so a crash can't
lose a record of a call that happened; it is also most of the gateway's latency.

## Concurrency

Everything runs on one event loop. Tool sync holds a lock so two requests don't sync at once.
The rate limiter and metrics are in-process, so several replicas need a shared limiter; pins and
audit are already shared through the database.
