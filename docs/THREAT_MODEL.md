# Threat model

## What we protect

- The user's secrets and files reachable by the agent (keys, tokens, `.env`, SSH keys, mail).
- The integrity of the agent's actions: tools are called only by people allowed to, with
  arguments that make sense, and nothing changes behind an approval.
- A record of what happened.

## Trust boundaries

```
 user ─► AI client ─► [ gateway ] ─► upstream MCP servers ─► the outside world
         (trusted to    (trusted)     (NOT trusted: may be     (NOT trusted:
          relay)                       malicious or            pages, mail,
                                       compromised later)      files)
```

The gateway trusts its own configuration and its admins. It does **not** trust upstream servers,
the text they return, or text that reaches the model through them.

## Threats and controls

| # | Threat | Control | Residual risk |
|---|---|---|---|
| T1 | **Tool poisoning:** instructions hidden in a name, title, description, parameter or output schema, or annotations | Scanner over all model-visible text, after folding homoglyphs, ANSI escapes and markup and decoding base64; suspicious tools held; optional learned second opinion (`ml`) | Rephrased attacks can evade patterns (test recall 0.84 on our set, 5 of 6 on MCPSecBench). The learned model raises recall on held-out poisoned tools from 0.29 to 0.58 at under 1% false positives, but a small model can also be rephrased around. |
| T2 | **Invisible instructions** (zero-width, bidi, Unicode tag characters) | Scanner flags these characters outright | None known for these character classes. |
| T3 | **Rug pull:** an approved tool changes | Fingerprint pin; any change is held and hidden | An upstream that behaves differently *without* changing its definition is not caught by pinning. |
| T4 | **Cross-server shadowing and name squatting** | Scanner flags descriptions naming other servers' tools or reshaping their use, and tool names that copy or nearly copy another server's | Indirect references can evade. |
| T5 | **Indirect prompt injection** in results | Result guard over text, embedded resources and links annotates or blocks; a flagged result marks the session as untrusted for flow control | InjecAgent held-out recall 0.66 (0.72 with the learned model); off-task injections (BIPIA) are almost never caught by rules, and the learned model catches about a quarter at the cost of flagging about 15% of clean emails. Annotation relies on the model heeding the warning, `block` mode does not. |
| T6 | **Secret exfiltration** through arguments | DLP on known key formats (also base64-encoded), secret-named arguments and Luhn-valid card numbers; policy argument rules; toxic-flow control | Secrets with no recognisable format, split across calls, or encoded other ways, pass. |
| T6b | **Secrets leaking in results** | Secrets in result text are redacted before the model sees them | Same format limits as T6. |
| T6c | **SSRF** through tool arguments | URL guard on every string argument: internal, metadata and loopback addresses in any spelling, dangerous schemes, internal names; optional DNS check | Without `resolve_dns`, a public name that resolves to an internal address passes; the upstream does the fetch, so DNS rebinding between check and fetch is possible. |
| T7 | **Unauthorised use** | Default-deny policy; JWT with issuer, audience and expiry checks | Policy is only as good as its rules. |
| T8 | **Token passthrough / confused deputy** | Upstreams use the gateway's own credentials; the caller's token is never forwarded; tokens for another audience are refused | – |
| T9 | **DNS rebinding** against a local HTTP gateway | Host and Origin allow-lists | – |
| T10 | **Abuse and runaway agents** | Per-principal rate limit; argument size and depth, request body and header, result size and concurrency limits; timeouts; circuit breakers; caps on tools per upstream and pages | Limits are per process. |
| T11 | **Malformed or type-confused arguments, hostile schemas** | JSON Schema validation against the tool's own schema; remote `$ref`s are never fetched; schemas with exponential-time patterns or extreme depth are flagged and refused | – |
| T12 | **Repudiation** | Audit row for every decision, including denials, with principal and stage | The audit log is only as safe as the database. |
| T13 | **Exposed without auth or with weak auth** | The CLI refuses a public bind with `auth.mode: none`; config rejects short secrets, `alg` confusion (HS* with JWKS), non-HTTPS JWKS and short static tokens; tokens need `exp`, `sub`, `iss`, `aud`; `doctor` reports risky settings | An operator can override with `--allow-insecure-no-auth`. |
| T14 | **Information disclosure from the gateway itself** | Minimal `/health` by default, optional token on `/metrics`, security headers, errors truncated | – |
| T15 | **Misconfiguration** | Unknown config keys are errors; `doctor`; `import` never copies secrets into the file | Policy is only as good as its rules. |

## Out of scope

- A compromised gateway host or database.
- Attacks on the model that don't go through tools (for example, a malicious user prompt).
- Upstream servers' own vulnerabilities, beyond refusing calls that policy or validation stop.
- Resources and prompts from upstreams, which the gateway does not expose yet.

## Operating advice

- Use `pinning.mode: manual` for servers you don't control, and review held tools with
  `mcp-gateway pins list --status pending`.
- Prefer `result_guard.mode: block` for upstreams that fetch untrusted content (web, mail).
- Run `mcp-gateway scan` on a server's tool list before you add it, and `mcp-gateway doctor`
  on every config change.
- Turn on `flows` once your tools are labelled, and use `annotations` rules to keep
  destructive tools away from agents that don't need them.
- Keep upstream credentials in environment variables or a secret manager, never in the YAML.
