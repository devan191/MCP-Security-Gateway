"""How much latency does the gateway add to a tool call?

Calls ``notes__search_notes`` N times directly on the notes server and N times
through the gateway (both in-process, so the numbers isolate the gateway's own
work: policy, DLP, schema check, result guard and an audit write to SQLite).

    uv run python -m evals.bench_latency --calls 500
"""

from __future__ import annotations

import argparse
import json
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

import anyio
from mcp import Client

from mcp_gateway.config import GatewayConfig
from mcp_gateway.logging_setup import configure_logging
from mcp_gateway.scanner import ToolScanner
from mcp_gateway.server import GatewayRuntime
from servers.notes_server import build_server as build_notes

RESULTS_DIR = Path(__file__).parent / "results"


def _pct(values: list[float], p: float) -> float:
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1))))
    return ordered[k]


def _summary(ms: list[float]) -> dict[str, float]:
    return {"p50_ms": round(_pct(ms, 50), 3), "p95_ms": round(_pct(ms, 95), 3),
            "p99_ms": round(_pct(ms, 99), 3), "mean_ms": round(statistics.fmean(ms), 3)}


async def _time_calls(client: Client, tool: str, n: int, warmup: int) -> list[float]:
    await client.call_tool(tool.replace("search", "add").replace("_notes", "_note"),
                           {"text": "benchmark note about latency"})
    for _ in range(warmup):
        await client.call_tool(tool, {"query": "latency"})
    out: list[float] = []
    for _ in range(n):
        t0 = time.perf_counter()
        res = await client.call_tool(tool, {"query": "latency"})
        out.append((time.perf_counter() - t0) * 1000)
        assert not res.is_error, res
    return out


async def run(calls: int, warmup: int) -> dict[str, Any]:
    async with Client(build_notes()) as direct:
        direct_ms = await _time_calls(direct, "search_notes", calls, warmup)

    with tempfile.TemporaryDirectory() as tmp:
        cfg = GatewayConfig.model_validate({
            "database_url": f"sqlite+aiosqlite:///{Path(tmp) / 'bench.db'}",
            "upstreams": [{"name": "notes", "command": "unused"}],
            "policy": {"rules": [{"principals": ["*"], "tools": ["notes__*"]}]},
            "limits": {"calls_per_minute": 10_000_000, "burst": 10_000_000},
            "pinning": {"resync_seconds": 0},
        })
        runtime = GatewayRuntime(cfg, in_process={"notes": build_notes()})
        async with Client(runtime.build_server()) as via:
            gateway_ms = await _time_calls(via, "notes__search_notes", calls, warmup)

    scanner = ToolScanner()
    desc = "Search the user's notes by keyword and return matching notes, newest first."
    schema = {"type": "object", "properties": {"query": {"type": "string",
                                                         "description": "Keyword"}}}
    t0 = time.perf_counter()
    for _ in range(1000):
        scanner.scan_tool("search_notes", desc, schema)
    scan_ms = (time.perf_counter() - t0)

    d, g = _summary(direct_ms), _summary(gateway_ms)
    return {
        "calls": calls,
        "direct": d,
        "via_gateway": g,
        "overhead_p50_ms": round(g["p50_ms"] - d["p50_ms"], 3),
        "overhead_p95_ms": round(g["p95_ms"] - d["p95_ms"], 3),
        "scanner_tools_per_second": round(1000 / scan_ms),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=500)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    configure_logging("WARNING")
    report = anyio.run(run, args.calls, args.warmup)
    print(f"{args.calls} calls each, in-process transport")
    for k in ("direct", "via_gateway"):
        v = report[k]
        print(f"  {k:12s} p50 {v['p50_ms']:.2f} ms  p95 {v['p95_ms']:.2f} ms  "
              f"p99 {v['p99_ms']:.2f} ms")
    print(f"  gateway overhead: p50 +{report['overhead_p50_ms']:.2f} ms, "
          f"p95 +{report['overhead_p95_ms']:.2f} ms")
    print(f"  scanner throughput: {report['scanner_tools_per_second']} tool definitions/s")
    if args.write:
        RESULTS_DIR.mkdir(exist_ok=True)
        (RESULTS_DIR / "latency.json").write_text(json.dumps(report, indent=2) + "\n",
                                                  encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
