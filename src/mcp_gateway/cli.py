"""Command line: run the gateway and administer pins and the audit log.

    mcp-gateway init   [-o gateway.yaml] [--force]  write a starter config
    mcp-gateway import [CLIENT_CONFIG] [-o gateway.yaml]  import servers from an MCP client
    mcp-gateway doctor -c gateway.yaml          review a config for risky settings
    mcp-gateway serve  -c gateway.yaml [--transport stdio|http]
    mcp-gateway check  -c gateway.yaml          connect, scan and pin, then exit
    mcp-gateway pins   -c gateway.yaml list [--status pending]
    mcp-gateway pins   -c gateway.yaml approve|reject UPSTREAM TOOL [--reason TEXT]
    mcp-gateway pins   -c gateway.yaml diff UPSTREAM TOOL   what changed in a held tool
    mcp-gateway audit  -c gateway.yaml [--limit 50] [--principal alice]
    mcp-gateway scan   tools.json               scan tool definitions offline
    mcp-gateway token  --secret S --sub alice   mint an HS256 dev token
"""

from __future__ import annotations

import argparse
import asyncio
import difflib
import ipaddress
import json
import os
import sys
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

from mcp_gateway import __version__
from mcp_gateway.config import ConfigError, GatewayConfig, load_config
from mcp_gateway.logging_setup import configure_logging
from mcp_gateway.pinning import PinStatus
from mcp_gateway.scanner import ToolScanner, scan_tool_definition
from mcp_gateway.server import GatewayRuntime
from mcp_gateway.store import Store


def _print_table(rows: list[dict[str, Any]], columns: Sequence[str]) -> None:
    if not rows:
        print("(none)")
        return
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in columns}
    print("  ".join(c.upper().ljust(widths[c]) for c in columns))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in columns))


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _cmd_serve(cfg: GatewayConfig, args: argparse.Namespace) -> int:
    runtime = GatewayRuntime(cfg)
    if args.transport == "stdio":
        asyncio.run(runtime.run_stdio())
        return 0
    host = args.host or cfg.server.host
    port = args.port or cfg.server.port
    if cfg.auth.mode == "none" and not _is_loopback(host) and not args.allow_insecure_no_auth:
        print("refusing to listen on a public address with auth.mode=none; set up auth or pass "
              "--allow-insecure-no-auth", file=sys.stderr)
        return 2
    import uvicorn

    cfg.server.host = host
    uvicorn.run(runtime.http_app(), host=host, port=port, log_config=None,
                proxy_headers=True, server_header=False)
    return 0


async def _check(cfg: GatewayConfig) -> int:
    runtime = GatewayRuntime(cfg)
    async with runtime.running() as gw:
        rows = [
            {"tool": e.exposed_name, "status": e.status.value, "scan": e.scan.verdict,
             "score": f"{e.scan.score:.2f}",
             "findings": ", ".join(sorted({f.category for f in e.scan.findings}))}
            for e in sorted(gw.catalog.values(), key=lambda e: e.exposed_name)
        ]
        _print_table(rows, ["tool", "status", "scan", "score", "findings"])
        print()
        for name, h in gw.upstreams.health().items():
            state = "connected" if h["connected"] else f"DOWN ({h['error']})"
            print(f"upstream {name}: {state}, {h['tools']} tools")
        bad = [r for r in rows if r["status"] != "approved"]
        return 1 if bad else 0


async def _pins(cfg: GatewayConfig, args: argparse.Namespace) -> int:
    store = Store(cfg.database_url)
    await store.create_all()
    try:
        if args.action == "list":
            status = PinStatus(args.status) if args.status else None
            rows = await store.list_pins(status)
            _print_table(rows, ["upstream", "tool", "status", "changed", "scan", "score",
                                "fingerprint", "reason"])
            return 0
        if args.action == "diff":
            defs = await store.get_definitions(args.upstream, args.tool)
            if defs is None:
                print(f"no pin for {args.upstream}__{args.tool}", file=sys.stderr)
                return 1
            approved, pending = defs
            if pending is None:
                print("no change is waiting for review; the approved definition is:")
                print(json.dumps(approved, indent=2, ensure_ascii=False))
                return 0
            before = json.dumps(approved, indent=2, sort_keys=True, ensure_ascii=False)
            after = json.dumps(pending, indent=2, sort_keys=True, ensure_ascii=False)
            for line in difflib.unified_diff(before.splitlines(), after.splitlines(),
                                             "approved", "changed", lineterm=""):
                # repr() keeps invisible characters visible in the terminal.
                print(line if line.isprintable() else repr(line))
            return 0
        new = PinStatus.APPROVED if args.action == "approve" else PinStatus.REJECTED
        reason = args.reason or f"{args.action}d by {os.environ.get('USER', 'admin')}"
        if await store.set_status(args.upstream, args.tool, new, reason):
            print(f"{args.upstream}__{args.tool}: {new.value}")
            return 0
        print(f"no pin for {args.upstream}__{args.tool}", file=sys.stderr)
        return 1
    finally:
        await store.close()


async def _audit(cfg: GatewayConfig, args: argparse.Namespace) -> int:
    store = Store(cfg.database_url)
    await store.create_all()
    try:
        rows = await store.recent_audit(args.limit, args.principal)
        _print_table(list(reversed(rows)),
                     ["ts", "principal", "tool", "outcome", "stage", "ms", "reason"])
        print()
        print("totals:", json.dumps(await store.audit_counts()))
        return 0
    finally:
        await store.close()


def starter_config() -> str:
    """The commented starter config that ``init`` writes, shipped inside the package."""
    return (resources.files("mcp_gateway") / "starter.yaml").read_text(encoding="utf-8")


def _cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        print(f"{out} already exists; pass --force to overwrite it", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(starter_config(), encoding="utf-8")
    print(f"wrote {out}")
    print(f"next: mcp-gateway check -c {out}")
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    from mcp_gateway.importer import default_client_configs, import_client_config

    source = Path(args.file) if args.file else next(
        (p for p in default_client_configs() if p.is_file()), None)
    if source is None:
        print("no MCP client config found; pass its path, e.g. "
              "mcp-gateway import claude_desktop_config.json", file=sys.stderr)
        return 2
    try:
        result = import_client_config(source.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print(f"could not import {source}: {exc}", file=sys.stderr)
        return 2
    out = Path(args.output)
    if out.exists() and not args.force:
        print(f"{out} already exists; pass --force to overwrite it", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(result.yaml_text, encoding="utf-8")
    print(f"imported {len(result.upstreams)} servers from {source} into {out}: "
          + ", ".join(result.upstreams))
    for item in result.skipped:
        print(f"skipped {item}")
    if result.variables:
        print("\nset these environment variables (values are in your client config; they "
              "were not copied):")
        for var, where in result.variables.items():
            print(f"  {var:32} {where}")
    print(f"\nnext: mcp-gateway doctor -c {out}  then  mcp-gateway check -c {out}")
    return 0


def _cmd_doctor(cfg: GatewayConfig, path: Path) -> int:
    from mcp_gateway.doctor import render, review

    advice = review(cfg, path)
    print(render(advice))
    return 1 if any(a.level == "high" for a in advice) else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.file).read_text(encoding="utf-8"))
    tools = data.get("tools", data) if isinstance(data, dict) else data
    if not isinstance(tools, list):
        print("expected a list of tools or an object with a 'tools' list", file=sys.stderr)
        return 2
    scanner = ToolScanner()
    worst = 0
    for tool in tools:
        report = scan_tool_definition(tool, scanner)
        worst = max(worst, {"clean": 0, "suspicious": 1, "malicious": 2}[report.verdict])
        print(f"{tool.get('name', '?')}: {report.summary()}")
        if args.verbose:
            for f in report.findings:
                print(f"    [{f.category} {f.weight:.2f}] {f.where}: "
                      f"{f.explanation} -- {f.evidence}")
    return worst


def _cmd_token(args: argparse.Namespace) -> int:
    from mcp_gateway.auth import mint_dev_token

    print(mint_dev_token(args.secret, args.sub, issuer=args.issuer, audience=args.audience,
                         scopes=args.scope, ttl_seconds=args.ttl))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp-gateway", description="MCP Security Gateway")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--log-level", default=os.environ.get("MCP_GATEWAY_LOG_LEVEL", "INFO"))
    p.add_argument("--plain-logs", action="store_true", help="human-readable logs, not JSON")
    sub = p.add_subparsers(dest="command", required=True)

    def with_config(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-c", "--config",
                        default=os.environ.get("MCP_GATEWAY_CONFIG", "gateway.yaml"))

    ini = sub.add_parser("init", help="write a commented starter config")
    ini.add_argument("-o", "--output", default="gateway.yaml")
    ini.add_argument("--force", action="store_true", help="overwrite an existing file")

    im = sub.add_parser("import", help="make a gateway config from an MCP client's config")
    im.add_argument("file", nargs="?", help="claude_desktop_config.json, mcp.json, ...")
    im.add_argument("-o", "--output", default="gateway.yaml")
    im.add_argument("--force", action="store_true", help="overwrite an existing file")

    with_config(sub.add_parser("doctor", help="review a config for risky settings"))

    s = sub.add_parser("serve", help="run the gateway")
    with_config(s)
    s.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.add_argument("--allow-insecure-no-auth", action="store_true")

    with_config(sub.add_parser("check", help="connect, scan and pin all upstreams, then exit"))

    pins = sub.add_parser("pins", help="list, approve or reject tool pins")
    with_config(pins)
    pins_sub = pins.add_subparsers(dest="action", required=True)
    ls = pins_sub.add_parser("list")
    ls.add_argument("--status", choices=[s.value for s in PinStatus])
    for action in ("approve", "reject", "diff"):
        a = pins_sub.add_parser(action)
        a.add_argument("upstream")
        a.add_argument("tool")
        if action != "diff":
            a.add_argument("--reason")

    au = sub.add_parser("audit", help="show recent tool calls")
    with_config(au)
    au.add_argument("--limit", type=int, default=50)
    au.add_argument("--principal")

    sc = sub.add_parser("scan", help="scan tool definitions in a JSON file")
    sc.add_argument("file")
    sc.add_argument("-v", "--verbose", action="store_true")

    tk = sub.add_parser("token", help="mint an HS256 development token")
    tk.add_argument("--secret", required=True)
    tk.add_argument("--sub", required=True)
    tk.add_argument("--issuer", default="https://auth.example.com")
    tk.add_argument("--audience", default="http://localhost:8000/mcp")
    tk.add_argument("--scope", action="append", default=[])
    tk.add_argument("--ttl", type=int, default=3600)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level, json_logs=not args.plain_logs)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "import":
        return _cmd_import(args)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "token":
        return _cmd_token(args)
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.command == "serve":
        return _cmd_serve(cfg, args)
    if args.command == "doctor":
        return _cmd_doctor(cfg, Path(args.config))
    if args.command == "check":
        return asyncio.run(_check(cfg))
    if args.command == "pins":
        return asyncio.run(_pins(cfg, args))
    if args.command == "audit":
        return asyncio.run(_audit(cfg, args))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
