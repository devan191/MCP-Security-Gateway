"""``mcp-gateway import``: turn an existing MCP client config into a gateway config.

Reads the ``mcpServers`` object used by Claude Desktop, Claude Code, Cursor and
others, or the ``servers`` object used by VS Code, and writes a gateway YAML with
one upstream per server and a default-deny policy that allows each imported
server's tools.

Secrets are never copied. Every ``env`` value and every HTTP header becomes an
``${...}`` reference; the command prints the variable names to set.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

HEADER = """\
# Gateway config imported from an MCP client config by `mcp-gateway import`.
# Secrets were not copied: set the environment variables named in ${...} below.
# Next: mcp-gateway doctor -c <this file>, then mcp-gateway check -c <this file>.

"""


@dataclass
class ImportResult:
    yaml_text: str
    upstreams: list[str] = field(default_factory=list)
    variables: dict[str, str] = field(default_factory=dict)  # VAR -> where it came from
    skipped: list[str] = field(default_factory=list)


def _upstream_name(raw: str, taken: set[str]) -> str:
    name = re.sub(r"[^a-z0-9_-]+", "-", raw.lower()).strip("-_") or "server"
    name = re.sub(r"_{2,}", "_", name)
    if not name[0].isalpha():
        name = "s-" + name
    name = name[:28]
    base, n = name, 2
    while name in taken:
        name = f"{base}-{n}"
        n += 1
    taken.add(name)
    return name


def _var(upstream: str, key: str) -> str:
    return re.sub(r"[^A-Z0-9_]", "_", f"{upstream}_{key}".upper())


def import_client_config(text: str) -> ImportResult:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    servers = data.get("mcpServers") or data.get("servers")
    if servers is None and isinstance(data.get("mcp"), dict):
        servers = data["mcp"].get("servers")
    if not isinstance(servers, dict) or not servers:
        raise ValueError("no 'mcpServers' (or VS Code 'servers') object found")

    taken: set[str] = set()
    result = ImportResult(yaml_text="")
    upstreams: list[dict[str, Any]] = []
    for raw_name, spec in servers.items():
        if not isinstance(spec, dict):
            result.skipped.append(f"{raw_name}: not an object")
            continue
        if spec.get("disabled") is True:
            result.skipped.append(f"{raw_name}: disabled in the client")
            continue
        name = _upstream_name(str(raw_name), taken)
        up: dict[str, Any] = {"name": name}
        url = spec.get("url") or spec.get("serverUrl")
        if isinstance(url, str) and url:
            up["transport"] = "http"
            up["url"] = url
            headers = spec.get("headers")
            if isinstance(headers, dict) and headers:
                up["headers"] = {}
                for key in headers:
                    var = _var(name, str(key))
                    up["headers"][str(key)] = "${" + var + "}"
                    result.variables[var] = f"header {key} of {raw_name}"
        elif isinstance(spec.get("command"), str):
            up["transport"] = "stdio"
            up["command"] = spec["command"]
            args = spec.get("args") or []
            if isinstance(args, list):
                up["args"] = [str(a) for a in args]
            env = spec.get("env")
            if isinstance(env, dict) and env:
                up["env"] = {}
                for key in env:
                    var = str(key) if re.fullmatch(r"[A-Z][A-Z0-9_]*", str(key)) \
                        and str(key) not in result.variables else _var(name, str(key))
                    up["env"][str(key)] = "${" + var + "}"
                    result.variables[var] = f"env {key} of {raw_name}"
            if isinstance(spec.get("cwd"), str):
                up["cwd"] = spec["cwd"]
        else:
            result.skipped.append(f"{raw_name}: no command or url")
            continue
        upstreams.append(up)
        result.upstreams.append(name)

    config: dict[str, Any] = {
        "database_url": "sqlite+aiosqlite:///${CONFIG_DIR}/gateway.db",
        "upstreams": upstreams,
        "policy": {
            "default": "deny",
            "rules": [
                {"description": f"tools of {u}", "principals": ["*"], "tools": [f"{u}__*"]}
                for u in result.upstreams
            ] + [{
                "description": "hold back tools that say they are destructive; narrow or remove "
                               "this rule to allow one",
                "principals": ["*"], "tools": ["*"], "effect": "deny",
                "annotations": {"destructiveHint": True},
            }],
        },
        "pinning": {"mode": "tofu", "resync_seconds": 60},
    }
    body = yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=100)
    result.yaml_text = HEADER + body
    return result


def default_client_configs() -> list[Path]:
    """Places where MCP clients usually keep their server list, most common first."""
    home = Path.home()
    return [
        home / "AppData/Roaming/Claude/claude_desktop_config.json",
        home / "Library/Application Support/Claude/claude_desktop_config.json",
        home / ".config/Claude/claude_desktop_config.json",
        home / ".cursor/mcp.json",
        home / ".claude.json",
        Path(".mcp.json"),
        Path(".vscode/mcp.json"),
    ]
