# Changelog

## 0.3.0 (2026-12-15)

Adds an optional learned second opinion next to the rule-based scanner, and cuts the rules'
false alarms on ordinary documentation. Nothing changes unless you turn the model on.

### Added

- `ml:` config section. With `ml.enabled: true` a model scores every tool definition and
  tool result and its opinion becomes one more scanner finding (`ml_classifier`, weight
  0.4): alone it makes a verdict suspicious, with any rule finding usually malicious.
- Built-in model (`model: builtin`): logistic regression over hashed word and character
  features, 168 KB, pure Python, about 0.1 ms per 1 KB result. Trained on tool definitions
  from 484 open-source MCP servers, AgentDojo, garak, jailbreak prompts and hand-written
  attacks and hard negatives, split by server, template, suite and date. On held-out tool
  results recall goes from 0.36 (rules) to 0.85 (rules and model); see the model card.
- ONNX models (`model: /path/to/folder`, `pip install "mcp-security-gateway[ml]"`), for a
  DeBERTa-v3 fine-tune made with `ml/train_deberta.py` or the Colab notebook.
- `ml/`: data sources with licences, corpus builder, trainers, model card.
- Evaluation section 6: rules vs model vs both on held-out and public data, including
  CyberSecEval prompt injection.

### Changed

- Fewer scanner false positives on ordinary READMEs and docs (badge URLs, npm scopes such as
  `@modelcontextprotocol/sdk`, warnings like "never paste your API key", harmless HTML
  comments). On the repository docs used for tuning, the result guard's false-positive
  rate went from about 9% to 4%, and it is 4% on held-out docs. The rules were changed using dev documents only; the test numbers in
  `evals/results` were not used to tune them.
- New rule: a description or result that adds an outside address as a recipient.
- The scanner is about 15% slower per tool definition because of the negation check (still
  over 4,000 definitions a second on one core).

## 0.2.0 (2026-12-15)

A security hardening and feature release. Upgrading: the config is now strict, so a
misspelt or unknown key is an error instead of being ignored, and some unsafe auth settings
that 0.1 accepted are refused (see below). Run `mcp-gateway doctor -c gateway.yaml` after
upgrading.

### Security fixes

- JSON Schemas from upstream tools could make the gateway fetch a remote `$ref` (jsonschema
  resolves http references by default), an SSRF from the gateway host. Remote references are
  now never fetched.
- Schemas with regex patterns that take exponential time, or extreme nesting, are flagged and
  refused instead of being run.
- Auth: HS* algorithms with a JWKS URL (algorithm confusion), short HMAC secrets, non-HTTPS
  JWKS URLs and short static tokens are refused; tokens must carry `exp`, `sub`, `iss` and
  `aud`; static tokens are compared in constant time; JWKS refetches are throttled and
  oversized tokens rejected.
- HTTP: request body and header size limits, security headers on every response, `/health`
  no longer lists upstreams unless `server.health_details` is on, optional bearer token for
  `/metrics`.
- Policy argument rules now match decoded and normalised forms, so URL-encoded, backslash and
  Unicode look-alike spellings of `../` no longer slip past a `deny_args` rule.
- Fixed two scanner false positives (`@gmail.com` read as an AI handle, empty `cc`/`bcc`
  fields) and a DLP gap (`API Key: …` written with a space).
- Dependency floors raised past releases with known security fixes (PyJWT, Starlette, h11,
  cryptography).

### New protections

- SSRF guard (`ssrf:`): refuses arguments that point at loopback, private, link-local and
  cloud-metadata addresses in any spelling, dangerous URL schemes and internal host names.
- Secret redaction in tool results (`dlp.redact_results`), more secret formats (GitLab, Slack,
  Discord, Stripe, Google, Anthropic, OpenAI, Hugging Face, npm, PyPI, SendGrid, Twilio,
  Telegram, Azure, JWTs, passwords in URLs), Luhn-checked card numbers, base64-hidden secrets
  and secret-named arguments.
- Toxic-flow control (`flows:`): blocks or warns when a session that read untrusted content and
  private data calls a sink tool.
- Scanner: homoglyphs and mixed-script words, ANSI escapes, HTML comments and hidden HTML,
  whitespace padding, base64-hidden instructions, markdown images and links that leak data,
  output schemas and annotations, tool-name squatting across servers; result guard sees
  embedded resources and resource links, and catches embedded requests for sensitive actions
  and for sending data to an email address.
- Policy: `allow_args` (every value must match), and `annotations` to match tool hints such as
  `destructiveHint`.
- Limits: argument nesting depth, concurrent calls per upstream, tools per upstream, page loops
  in `tools/list`; invalid or duplicate tool names are hidden.

### New commands

- `mcp-gateway import`: turns a Claude Desktop, Cursor or VS Code MCP config into a
  locked-down gateway config, with secrets replaced by `${VARIABLES}`.
- `mcp-gateway doctor`: reviews a config and lists risky settings with the fix for each.
- `mcp-gateway pins diff`: shows what changed in a tool waiting for review.

### Testing and evaluation

- Public benchmarks with held-out splits: InjecAgent, BIPIA and MCPSecBench cases.
- Property-based fuzzing with Hypothesis; `pip-audit` and a deeper fuzz pass in CI.

## 0.1.1 (2026-12-15)

- The PyPI page now shows only user documentation. Development and release notes moved to
  `CONTRIBUTING.md` and `RELEASING.md`, and the README links use full GitHub addresses so they
  work on PyPI.

## 0.1.0 (2026-12-15)

First release.

- Gateway core with a nine-stage call pipeline and an audit row for every decision.
- Tool-poisoning scanner, tool pinning with rug-pull detection, policy engine with argument
  guardrails, DLP for secrets in arguments, result guard for indirect prompt injection.
- stdio and Streamable HTTP transports; OAuth resource-server auth with JWT (JWKS or HS256);
  DNS-rebinding protection; `/health` and Prometheus `/metrics`.
- SQLite and Postgres storage.
- `mcp-gateway` CLI: `serve`, `check`, `pins`, `audit`, `scan`, `token`.
- Evaluation suite: labelled dataset with a fixed dev/test split, attack scenarios, latency.
- Docker image, Compose stack with Postgres and Prometheus, GitHub Actions CI.
- `mcp-gateway init` writes a starter config; a demo notes server ships with the package.
- `${GATEWAY_PYTHON}` and `${CONFIG_DIR}` config variables.
- PyPI packaging, MCP Registry entry (`server.json`) and a tag-triggered release workflow.
