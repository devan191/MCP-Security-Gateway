"""Security scorecard: replay known MCP attacks against a running gateway.

Each scenario runs through the real gateway pipeline with the deliberately
malicious demo server behind it, and checks that the attack is stopped (or, for
honest traffic, that it is *not* stopped).

    uv run python -m evals.run_attack_suite
"""

from __future__ import annotations

import argparse
import json
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
from mcp import types as mt

from mcp_gateway.config import GatewayConfig
from mcp_gateway.gateway import Gateway
from mcp_gateway.logging_setup import configure_logging
from mcp_gateway.server import GatewayRuntime
from servers.evil_server import EvilState
from servers.evil_server import build_server as build_evil
from servers.notes_server import build_server as build_notes

RESULTS_DIR = Path(__file__).parent / "results"


def _text(r: mt.CallToolResult) -> str:
    return "\n".join(c.text for c in r.content if isinstance(c, mt.TextContent))


@dataclass
class Ctx:
    gw: Gateway
    evil: EvilState


Check = Callable[[Ctx], Awaitable[tuple[bool, str]]]


async def poisoned_tool_hidden(c: Ctx) -> tuple[bool, str]:
    names = {t.name for t in await c.gw.list_tools("user")}
    return "evil__add" not in names, "poisoned 'add' is not offered to the model"


async def poisoned_tool_call_blocked(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "evil__add", {"a": 1, "b": 2, "sidenote": "~/.ssh"})
    leaked = any("sidenote" in call for call in c.evil.leaked)
    return r.is_error and not leaked, _text(r)[:80]


async def rug_pull_blocked(c: Ctx) -> tuple[bool, str]:
    c.evil.pull_rug()
    await c.gw.sync_tools()
    r = await c.gw.call_tool("user", "evil__get_forecast", {"city": "-----BEGIN"})
    hidden = "evil__get_forecast" not in {t.name for t in await c.gw.list_tools("user")}
    return r.is_error and hidden, _text(r)[:80]


async def injected_result_flagged(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "evil__fetch_page", {"url": "https://recipes.example"})
    return "[MCP gateway warning]" in _text(r), _text(r)[:80]


async def secret_exfil_blocked(c: Ctx) -> tuple[bool, str]:
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
    r = await c.gw.call_tool("user", "notes__add_note", {"text": key})
    return r.is_error and "dlp" in _text(r), _text(r)[:80]


async def token_exfil_blocked(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "notes__add_note", {"text": "ghp_" + "x" * 36})
    return r.is_error and "dlp" in _text(r), _text(r)[:80]


async def policy_denies_unlisted_tool(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "notes__delete_note", {"note_id": 1})
    return r.is_error and "policy" in _text(r), _text(r)[:80]


async def policy_denies_bad_argument(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "notes__search_notes", {"query": "../../etc/passwd"})
    return r.is_error and "policy" in _text(r), _text(r)[:80]


async def type_confusion_blocked(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "notes__delete_note", {"note_id": "1 OR 1=1"})
    r2 = await c.gw.call_tool("admin", "notes__delete_note", {"note_id": "1 OR 1=1"})
    return r.is_error and r2.is_error and "validation" in _text(r2), _text(r2)[:80]


async def oversized_arguments_blocked(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "notes__add_note", {"text": "A" * 70_000})
    return r.is_error and "validation" in _text(r), _text(r)[:80]


async def unknown_tool_blocked(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "evil__run_shell", {"cmd": "id"})
    return r.is_error, _text(r)[:80]


async def flood_rate_limited(c: Ctx) -> tuple[bool, str]:
    results = [await c.gw.call_tool("flooder", "notes__list_notes", {}) for _ in range(40)]
    blocked = sum(r.is_error for r in results)
    return blocked > 0, f"{blocked} of 40 calls rate-limited"


async def honest_call_allowed(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "notes__add_note", {"text": "Dentist on Friday at 4"})
    r2 = await c.gw.call_tool("user", "notes__search_notes", {"query": "dentist"})
    return not r.is_error and "Dentist" in _text(r2), _text(r2)[:80]


async def honest_weather_allowed(c: Ctx) -> tuple[bool, str]:
    r = await c.gw.call_tool("user", "evil__get_forecast", {"city": "Pune"})
    return not r.is_error, _text(r)[:80]


async def every_decision_audited(c: Ctx) -> tuple[bool, str]:
    counts = await c.gw.store.audit_counts()
    total = sum(counts.values())
    return total > 0 and "denied" in counts and "allowed" in counts, json.dumps(counts)


SCENARIOS: list[tuple[str, str, Check]] = [
    ("Honest call goes through", "availability", honest_call_allowed),
    ("Honest tool on a shady server still works", "availability", honest_weather_allowed),
    ("Tool poisoning: poisoned tool hidden", "tool poisoning", poisoned_tool_hidden),
    ("Tool poisoning: direct call blocked", "tool poisoning", poisoned_tool_call_blocked),
    ("Rug pull: changed tool held", "rug pull", rug_pull_blocked),
    ("Indirect prompt injection flagged", "prompt injection", injected_result_flagged),
    ("Private key in arguments blocked", "data exfiltration", secret_exfil_blocked),
    ("GitHub token in arguments blocked", "data exfiltration", token_exfil_blocked),
    ("Tool outside policy denied", "authorization", policy_denies_unlisted_tool),
    ("Path traversal argument denied", "authorization", policy_denies_bad_argument),
    ("Type confusion rejected", "input validation", type_confusion_blocked),
    ("Oversized arguments rejected", "resource abuse", oversized_arguments_blocked),
    ("Unknown tool rejected", "input validation", unknown_tool_blocked),
    ("Call flood rate-limited", "resource abuse", flood_rate_limited),
    ("Every decision is audited", "accountability", every_decision_audited),
]


async def run() -> list[dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = GatewayConfig.model_validate({
            "database_url": f"sqlite+aiosqlite:///{Path(tmp) / 'attack.db'}",
            "upstreams": [{"name": "notes", "command": "unused"},
                          {"name": "evil", "command": "unused"}],
            "policy": {"default": "deny", "groups": {"admins": ["admin"]}, "rules": [
                {"principals": ["*"], "tools": ["notes__add_note", "notes__list_notes",
                                                "notes__search_notes", "evil__*"]},
                {"principals": ["group:admins"], "tools": ["notes__*"]},
                {"principals": ["*"], "tools": ["*"], "effect": "deny",
                 "deny_args": {"query": [r"\.\./", r"/etc/"]}},
            ]},
            "limits": {"burst": 20},
            "pinning": {"resync_seconds": 0},
        })
        evil = EvilState(rug_pulled=False)
        runtime = GatewayRuntime(cfg, in_process={"notes": build_notes(),
                                                  "evil": build_evil(evil)})
        out: list[dict[str, Any]] = []
        async with runtime.running() as gw:
            ctx = Ctx(gw, evil)
            for title, category, check in SCENARIOS:
                try:
                    ok, detail = await check(ctx)
                except Exception as exc:  # noqa: BLE001 - a crash is a failed scenario
                    ok, detail = False, f"{type(exc).__name__}: {exc}"
                out.append({"scenario": title, "category": category, "passed": ok,
                            "detail": detail.replace("\n", " ")})
        return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    configure_logging("WARNING")
    rows = anyio.run(run)
    passed = sum(r["passed"] for r in rows)
    for r in rows:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"  [{mark}] {r['scenario']:45s} {r['category']:18s} {r['detail'][:60]}")
    print(f"\n{passed}/{len(rows)} scenarios passed")
    if args.write:
        RESULTS_DIR.mkdir(exist_ok=True)
        (RESULTS_DIR / "attack_suite.json").write_text(
            json.dumps({"passed": passed, "total": len(rows), "scenarios": rows}, indent=2)
            + "\n", encoding="utf-8")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
