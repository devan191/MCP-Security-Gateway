# Contributing

## Set up

```bash
git clone https://github.com/devan191/MCP-Security-Gateway.git
cd MCP-Security-Gateway
uv sync
uv run mcp-gateway init
uv run mcp-gateway check -c gateway.yaml
```

To run a clone from Claude Desktop instead of the PyPI package:

```json
{
  "mcpServers": {
    "gateway": {
      "command": "uv",
      "args": ["--directory", "C:\\path\\to\\MCP-Security-Gateway", "run",
               "mcp-gateway", "serve", "-c", "gateway.yaml"]
    }
  }
}
```

## Watch it catch an attack

`gateway.example.yaml` adds a deliberately malicious server (`servers/evil_server.py`). Copy it
to `gateway.yaml`, set `enabled: true` on the `evil` upstream and run `check`:

```
TOOL                 STATUS    SCAN       SCORE  FINDINGS
evil__add            pending   malicious  0.90   coercion, instruction_override, sensitive_file_access, ...
evil__fetch_page     approved  clean      0.00
evil__get_forecast   approved  clean      0.00
notes__add_note      approved  clean      0.00
```

## Checks

Run these before you push. CI runs the same, plus a Windows test job and a Docker smoke test.

```bash
uv run pytest                       # set MCP_GATEWAY_TEST_POSTGRES_URL to include Postgres
uv run ruff check .
uv run mypy                         # strict
uv run python -m evals.run_all      # regenerate evals/results/ (downloads public benchmarks)
uv run python -m evals.external --offline   # public benchmarks from evals/.cache only
HYPOTHESIS_PROFILE=deep uv run pytest tests/test_fuzz.py   # longer fuzzing run
```

Tune scanner rules on the dev split only (`evals/data`, split by `evals/dataset.py`), then report
the held-out test numbers. `tests/test_evals.py` fails if they drop below the published floor.
The public benchmarks (InjecAgent, BIPIA) are downloaded at run time and never committed:
InjecAgent has no licence and BIPIA's contexts carry their own. Commit only aggregate numbers.

## Docker

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and GATEWAY_JWT_SECRET
docker compose up --build     # add --profile monitoring for Prometheus on :9090
uv run mcp-gateway token --secret "<GATEWAY_JWT_SECRET>" --sub alice   # a dev token
```

## Project layout

```
src/mcp_gateway/
  gateway.py      the call pipeline and tool sync
  server.py       MCP server (stdio and Streamable HTTP), /health, /metrics
  upstreams.py    connections to upstream servers, circuit breakers
  scanner.py      tool-poisoning and prompt-injection rules
  ml.py           optional learned second opinion (built-in model in models/, or ONNX)
  pinning.py      fingerprints and pin decisions
  policy.py       allow/deny rules, groups, argument guardrails
  dlp.py          secret detection in arguments
  validation.py   JSON-Schema argument checks and size limits
  ratelimit.py    token bucket and circuit breaker
  auth.py         JWT and static-token verifiers
  store.py        pins and audit log (SQLAlchemy, SQLite or Postgres)
  config.py       YAML config with ${ENV} secrets, validated by Pydantic
  cli.py          the mcp-gateway command
  demo/notes.py   a small honest MCP server that ships with the package
  starter.yaml    the config `mcp-gateway init` writes
servers/          a deliberately malicious demo server (repo only)
evals/            labelled data, scanner eval, attack suite, latency benchmark
ml/               training data sources, corpus builder, trainers, model card (see ml/README.md)
tests/            unit, integration and end-to-end tests (stdio, HTTP, Postgres)
deploy/           configs for Docker, CI and Prometheus
scripts/          bump_version.py for releases
server.json       the MCP Registry entry
```


Releases are described in [RELEASING.md](RELEASING.md).
