"""The gateway as a real MCP server: in-process, over stdio and over HTTP with auth."""

from __future__ import annotations

import socket
import sys
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client, StdioServerParameters
from mcp import types as mt
from mcp.client.streamable_http import streamable_http_client

from mcp_gateway.auth import mint_dev_token
from mcp_gateway.server import GatewayRuntime
from servers.evil_server import EvilState
from servers.evil_server import build_server as build_evil
from servers.notes_server import build_server as build_notes
from tests.conftest import make_config

pytestmark = pytest.mark.anyio

ROOT = Path(__file__).resolve().parent.parent
SECRET = "test-secret-that-is-long-enough-for-hs256"


def _text(result: mt.CallToolResult) -> str:
    return "\n".join(c.text for c in result.content if isinstance(c, mt.TextContent))


async def test_in_process_client(tmp_path: Path) -> None:
    runtime = GatewayRuntime(make_config(tmp_path),
                             in_process={"notes": build_notes(), "evil": build_evil()})
    async with Client(runtime.build_server()) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        assert "notes__add_note" in tools and "evil__add" not in tools
        result = await client.call_tool("notes__add_note", {"text": "hello"})
        assert not result.is_error
        blocked = await client.call_tool("evil__add", {"a": 1, "b": 2})
        assert blocked.is_error and "pinning" in _text(blocked)


async def test_stdio_end_to_end(tmp_path: Path) -> None:
    """Spawn the real CLI, which spawns the real notes server as a stdio upstream."""
    cfg = tmp_path / "gateway.yaml"
    cfg.write_text(
        f"database_url: sqlite+aiosqlite:///{(tmp_path / 'g.db').as_posix()}\n"
        "upstreams:\n"
        "  - name: notes\n"
        f"    command: {sys.executable}\n"
        "    args: ['-m', 'servers.notes_server']\n"
        f"    cwd: {ROOT.as_posix()}\n"
        "policy:\n"
        "  rules:\n"
        "    - principals: ['local']\n"
        "      tools: ['notes__*']\n",
        encoding="utf-8",
    )
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_gateway.cli", "serve", "-c", str(cfg)],
        cwd=str(ROOT),
    )
    async with Client(params, read_timeout_seconds=60) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        assert tools == {"notes__add_note", "notes__list_notes", "notes__search_notes",
                         "notes__delete_note"}
        await client.call_tool("notes__add_note", {"text": "via stdio"})
        found = await client.call_tool("notes__search_notes", {"query": "stdio"})
        assert "via stdio" in _text(found)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def http_gateway(tmp_path: Path) -> Iterator[str]:
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    cfg = make_config(
        tmp_path,
        auth={"mode": "jwt", "jwt_secret": SECRET, "jwt_algorithms": ["HS256"],
              "issuer_url": "https://auth.example.com", "resource_url": f"{base}/mcp"},
        server={"host": "127.0.0.1", "port": port, "public_url": f"{base}/mcp"},
    )
    runtime = GatewayRuntime(cfg, in_process={"notes": build_notes(),
                                              "evil": build_evil(EvilState())})
    server = uvicorn.Server(uvicorn.Config(runtime.http_app(), host="127.0.0.1", port=port,
                                           log_level="warning", lifespan="on"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if httpx2.get(f"{base}/health", timeout=1).status_code == 200:
                break
        except httpx2.HTTPError:
            pass
        time.sleep(0.05)
    else:
        raise RuntimeError("gateway did not start")
    yield base
    server.should_exit = True
    thread.join(timeout=10)


def _token(base: str, sub: str = "alice", **kw: object) -> str:
    return mint_dev_token(SECRET, sub, issuer="https://auth.example.com",
                          audience=f"{base}/mcp", **kw)  # type: ignore[arg-type]


async def test_http_requires_token(http_gateway: str) -> None:
    async with httpx2.AsyncClient() as http:
        r = await http.post(f"{http_gateway}/mcp", json={})
        assert r.status_code == 401
        assert "resource_metadata" in r.headers["www-authenticate"]
        prm = await http.get(f"{http_gateway}/.well-known/oauth-protected-resource/mcp")
        assert prm.status_code == 200
        assert prm.json()["authorization_servers"] == ["https://auth.example.com/"]
        health = await http.get(f"{http_gateway}/health")
        # No upstream names or errors unless server.health_details is on.
        assert health.json() == {"status": "ok"}
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["cache-control"] == "no-store"


async def test_http_refuses_oversized_bodies(http_gateway: str) -> None:
    """The body limit applies before authentication, so it can't be used to exhaust memory."""
    async with httpx2.AsyncClient() as http:
        big = b"x" * 5_000_000
        r = await http.post(f"{http_gateway}/mcp", content=big,
                            headers={"content-type": "application/json"})
        assert r.status_code == 413

        async def chunks() -> AsyncIterator[bytes]:
            for _ in range(6):
                yield b"x" * 1_000_000

        r = await http.post(f"{http_gateway}/mcp", content=chunks(),
                            headers={"content-type": "application/json"})
        assert r.status_code in (413, 401)


async def test_http_rejects_token_for_other_audience(http_gateway: str) -> None:
    bad = mint_dev_token(SECRET, "alice", issuer="https://auth.example.com",
                         audience="https://other.example.com/mcp")
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {bad}"}) as http:
        r = await http.post(f"{http_gateway}/mcp", json={})
        assert r.status_code == 401


async def test_http_principal_comes_from_token(http_gateway: str) -> None:
    async def tools_for(sub: str) -> set[str]:
        headers = {"Authorization": f"Bearer {_token(http_gateway, sub)}"}
        async with httpx2.AsyncClient(headers=headers, timeout=30) as http, \
                Client(streamable_http_client(f"{http_gateway}/mcp", http_client=http)) as c:
            return {t.name for t in (await c.list_tools()).tools}

    assert "notes__delete_note" in await tools_for("alice")  # alice is an admin
    assert "notes__delete_note" not in await tools_for("carol")

    headers = {"Authorization": f"Bearer {_token(http_gateway, 'carol')}"}
    async with httpx2.AsyncClient(headers=headers, timeout=30) as http, \
            Client(streamable_http_client(f"{http_gateway}/mcp", http_client=http)) as c:
        res = await c.call_tool("notes__add_note", {"text": "over http"})
        assert not res.is_error

    async with httpx2.AsyncClient() as http:
        metrics = (await http.get(f"{http_gateway}/metrics")).text
    assert 'mcp_gateway_tool_calls_total{outcome="allowed",stage="forwarded"} 1' in metrics
