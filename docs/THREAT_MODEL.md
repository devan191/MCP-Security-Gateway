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
| T1 | **Tool poisoning:** instructions hidden in a description, title or parameter description | Scanner over all model-visible text; suspicious tools held | Rephrased attacks can evade patterns (test recall 0.84). |
| T2 | **Invisible instructions** (zero-width, bidi, Unicode tag characters) | Scanner flags these characters outright | None known for these character classes. |
| T3 | **Rug pull:** an approved tool changes | Fingerprint pin; any change is held and hidden | An upstream that behaves differently *without* changing its definition is not caught by pinning. |
| T4 | **Cross-server shadowing** | Scanner flags descriptions naming other servers' tools or reshaping their use | Indirect references can evade. |
| T5 | **Indirect prompt injection** in results | Result guard annotates or blocks | Same limits as T1; annotation relies on the model heeding the warning, `block` mode does not. |
| T6 | **Secret exfiltration** through arguments | DLP on known key formats; policy argument rules | Secrets with no recognisable format, or encoded ones, pass. |
| T7 | **Unauthorised use** | Default-deny policy; JWT with issuer, audience and expiry checks | Policy is only as good as its rules. |
| T8 | **Token passthrough / confused deputy** | Upstreams use the gateway's own credentials; the caller's token is never forwarded; tokens for another audience are refused | – |
| T9 | **DNS rebinding** against a local HTTP gateway | Host and Origin allow-lists | – |
| T10 | **Abuse and runaway agents** | Per-principal rate limit; argument and result size limits; timeouts; circuit breakers | Limits are per process. |
| T11 | **Malformed or type-confused arguments** | JSON Schema validation against the tool's own schema | – |
| T12 | **Repudiation** | Audit row for every decision, including denials, with principal and stage | The audit log is only as safe as the database. |
| T13 | **Exposed without auth** | The CLI refuses a public bind with `auth.mode: none` | An operator can override with `--allow-insecure-no-auth`. |

## Out of scope

- A compromised gateway host or database.
- Attacks on the model that don't go through tools (for example, a malicious user prompt).
- Upstream servers' own vulnerabilities, beyond refusing calls that policy or validation stop.
- Resources and prompts from upstreams, which the gateway does not expose yet.

## Operating advice

- Use `pinning.mode: manual` for servers you don't control, and review held tools with
  `mcp-gateway pins list --status pending`.
- Prefer `result_guard.mode: block` for upstreams that fetch untrusted content (web, mail).
- Run `mcp-gateway scan` on a server's tool list before you add it.
- Keep upstream credentials in environment variables or a secret manager, never in the YAML.
