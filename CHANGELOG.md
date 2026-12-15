# Changelog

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
