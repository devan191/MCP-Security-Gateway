"""Connections to the MCP servers behind the gateway.

Each upstream gets one long-lived :class:`mcp.Client`. The gateway talks to an
upstream with the credentials in *its own* config (``env`` for stdio,
``headers`` for HTTP); a caller's token is never passed through. A circuit
breaker per upstream stops a failing server from slowing every request.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx2
from mcp import Client, StdioServerParameters
from mcp import types as mt
from mcp.client.stdio import get_default_environment
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer, Server

from mcp_gateway.config import LimitsConfig, UpstreamConfig
from mcp_gateway.ratelimit import CircuitBreaker

log = logging.getLogger(__name__)

# A test or an embedding application can hand the gateway an in-process server
# instead of a command or URL.
InProcessServer = Server[Any] | MCPServer


class UpstreamUnavailable(RuntimeError):
    """The upstream is not connected or its circuit breaker is open."""


@dataclass
class Upstream:
    config: UpstreamConfig
    breaker: CircuitBreaker
    client: Client | None = None
    tools: list[mt.Tool] = field(default_factory=list)
    last_error: str = ""
    slots: anyio.Semaphore = field(default_factory=lambda: anyio.Semaphore(16))

    @property
    def name(self) -> str:
        return self.config.name

    @property
    def healthy(self) -> bool:
        return self.client is not None and self.breaker.state != "open"


def _client_target(cfg: UpstreamConfig, in_process: Mapping[str, InProcessServer]) -> Any:
    if cfg.name in in_process:
        return in_process[cfg.name]
    if cfg.transport == "stdio":
        assert cfg.command is not None
        env = {**get_default_environment(), **cfg.env}
        return StdioServerParameters(command=cfg.command, args=cfg.args, env=env, cwd=cfg.cwd)
    assert cfg.url is not None
    http = httpx2.AsyncClient(headers=cfg.headers, timeout=cfg.timeout_seconds)
    return streamable_http_client(cfg.url, http_client=http)


class UpstreamManager:
    def __init__(
        self,
        configs: list[UpstreamConfig],
        limits: LimitsConfig,
        in_process: Mapping[str, InProcessServer] | None = None,
    ) -> None:
        self._in_process = dict(in_process or {})
        self.upstreams: dict[str, Upstream] = {
            c.name: Upstream(
                config=c,
                breaker=CircuitBreaker(limits.breaker_failures, limits.breaker_cooldown_seconds),
                slots=anyio.Semaphore(limits.max_concurrent_calls),
            )
            for c in configs
            if c.enabled
        }
        self._stack = AsyncExitStack()
        self._max_tools = limits.max_tools_per_upstream

    async def __aenter__(self) -> UpstreamManager:
        await self._stack.__aenter__()
        for up in self.upstreams.values():
            await self._connect(up)
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.aclose()
        for up in self.upstreams.values():
            up.client = None

    async def _connect(self, up: Upstream) -> None:
        """Connect one upstream. A failure is logged, not raised: the others still work."""
        try:
            client = Client(
                _client_target(up.config, self._in_process),
                read_timeout_seconds=up.config.timeout_seconds,
            )
            # No fail_after here: the client starts task groups that must be exited by
            # the same task that entered them. read_timeout_seconds bounds each request.
            up.client = await self._stack.enter_async_context(client)
            up.last_error = ""
            log.info("upstream connected", extra={"upstream": up.name})
        except Exception as exc:  # noqa: BLE001 - any failure leaves this upstream down
            up.client = None
            up.last_error = f"{type(exc).__name__}: {exc}"
            log.warning("upstream failed to connect",
                        extra={"upstream": up.name, "error": up.last_error})

    def get(self, name: str) -> Upstream:
        up = self.upstreams.get(name)
        if up is None:
            raise UpstreamUnavailable(f"unknown upstream {name!r}")
        return up

    async def list_tools(self, name: str) -> list[mt.Tool]:
        """Fetch the upstream's current tools, bypassing any cache (pinning needs fresh data)."""
        up = self.get(name)
        if up.client is None:
            raise UpstreamUnavailable(f"upstream {name!r} is not connected: {up.last_error}")
        tools: list[mt.Tool] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        with anyio.fail_after(up.config.timeout_seconds):
            # A hostile or broken upstream could page forever; stop at a cursor seen before,
            # after 100 pages, or once there are more tools than the gateway will expose.
            for _ in range(100):
                page = await up.client.list_tools(cursor=cursor, cache_mode="bypass")
                tools.extend(page.tools)
                cursor = page.next_cursor
                if not cursor or cursor in seen_cursors or len(tools) > self._max_tools:
                    break
                seen_cursors.add(cursor)
        up.tools = tools
        return tools

    async def call_tool(self, name: str, tool: str, arguments: dict[str, Any]) -> mt.CallToolResult:
        up = self.get(name)
        if up.client is None:
            raise UpstreamUnavailable(f"upstream {name!r} is not connected")
        if not up.breaker.allow():
            raise UpstreamUnavailable(f"upstream {name!r} is failing; circuit breaker is open")
        try:
            with anyio.fail_after(up.config.timeout_seconds):
                async with up.slots:
                    result = await up.client.call_tool(tool, arguments)
        except Exception:
            up.breaker.record_failure()
            raise
        up.breaker.record_success()
        return result

    def health(self) -> dict[str, dict[str, Any]]:
        return {
            name: {
                "connected": up.client is not None,
                "breaker": up.breaker.state,
                "tools": len(up.tools),
                "error": up.last_error or None,
            }
            for name, up in self.upstreams.items()
        }
