"""Expose the gateway as an MCP server, over stdio or Streamable HTTP."""

from __future__ import annotations

import hmac
import logging
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

from mcp import types as mt
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.stdio import stdio_server
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

from mcp_gateway import __version__
from mcp_gateway.auth import JwtTokenVerifier, StaticTokenVerifier
from mcp_gateway.config import GatewayConfig
from mcp_gateway.gateway import Gateway
from mcp_gateway.http_security import SecurityMiddleware
from mcp_gateway.metrics import Metrics
from mcp_gateway.store import Store
from mcp_gateway.upstreams import InProcessServer, UpstreamManager

log = logging.getLogger(__name__)

INSTRUCTIONS = (
    "This server is a security gateway. Its tools come from other MCP servers and are "
    "named '<server>__<tool>'. Calls may be refused by policy; the error text says why."
)


class GatewayRuntime:
    """Owns the store, the upstream connections and the gateway for one process."""

    def __init__(
        self, config: GatewayConfig, in_process: Mapping[str, InProcessServer] | None = None
    ) -> None:
        self.config = config
        self.in_process = in_process
        self.metrics = Metrics()
        self.gateway: Gateway | None = None

    @asynccontextmanager
    async def running(self) -> AsyncIterator[Gateway]:
        store = Store(self.config.database_url)
        await store.create_all()
        try:
            async with UpstreamManager(
                self.config.upstreams, self.config.limits, self.in_process
            ) as upstreams:
                gateway = Gateway(self.config, store, upstreams, self.metrics)
                await gateway.sync_tools()
                self.gateway = gateway
                log.info("gateway ready", extra={"tools": len(gateway.catalog)})
                try:
                    yield gateway
                finally:
                    self.gateway = None
        finally:
            await store.close()

    def principal(self) -> str:
        token = get_access_token()
        if token is None:
            return self.config.server.local_principal
        return token.subject or token.client_id

    # -- MCP handlers ------------------------------------------------------

    async def _list_tools(
        self, ctx: ServerRequestContext[Gateway, Any], params: mt.PaginatedRequestParams | None
    ) -> mt.ListToolsResult:
        tools = await ctx.lifespan_context.list_tools(self.principal())
        # The list depends on who is asking, so clients must not share a cached copy.
        return mt.ListToolsResult(tools=tools, cache_scope="private", ttl_ms=0)

    async def _call_tool(
        self, ctx: ServerRequestContext[Gateway, Any], params: mt.CallToolRequestParams
    ) -> mt.CallToolResult:
        return await ctx.lifespan_context.call_tool(self.principal(), params.name, params.arguments)

    def build_server(self) -> Server[Gateway]:
        def lifespan(_: Server[Gateway]) -> Any:
            return self.running()

        return Server(
            "mcp-security-gateway",
            version=__version__,
            title="MCP Security Gateway",
            instructions=INSTRUCTIONS,
            lifespan=lifespan,
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )

    # -- transports --------------------------------------------------------

    async def run_stdio(self) -> None:
        server = self.build_server()
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    def http_app(self) -> Starlette:
        from mcp.server.auth.settings import AuthSettings
        from mcp.server.transport_security import TransportSecuritySettings

        cfg = self.config
        auth: AuthSettings | None = None
        verifier: JwtTokenVerifier | StaticTokenVerifier | None = None
        if cfg.auth.mode != "none":
            auth = AuthSettings(
                issuer_url=AnyHttpUrl(cfg.auth.issuer_url),
                resource_server_url=AnyHttpUrl(cfg.auth.resource_url),
                required_scopes=cfg.auth.required_scopes or None,
                # Our verifiers check the audience themselves.
                validate_token_resource=False,
            )
            verifier = (JwtTokenVerifier(cfg.auth) if cfg.auth.mode == "jwt"
                        else StaticTokenVerifier(cfg.auth))

        async def health(_: Request) -> Response:
            gw = self.gateway
            if gw is None:
                return JSONResponse({"status": "starting"}, status_code=503)
            ups = gw.upstreams.health()
            ok = all(u["connected"] for u in ups.values())
            body: dict[str, Any] = {"status": "ok" if ok else "degraded"}
            if cfg.server.health_details:
                body.update({"version": __version__, "tools": len(gw.catalog), "upstreams": ups})
            return JSONResponse(body)

        async def metrics(request: Request) -> Response:
            token = cfg.server.metrics_token
            if token:
                sent = request.headers.get("authorization", "")
                if not hmac.compare_digest(sent.encode(), f"Bearer {token}".encode()):
                    return PlainTextResponse("unauthorized", status_code=401)
            return PlainTextResponse(self.metrics.render(),
                                     media_type="text/plain; version=0.0.4")

        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=cfg.server.allowed_hosts,
            allowed_origins=cfg.server.allowed_origins,
        )
        routes = [Route("/health", health, methods=["GET"])]
        if cfg.server.metrics:
            routes.append(Route("/metrics", metrics, methods=["GET"]))
        app = self.build_server().streamable_http_app(
            streamable_http_path="/mcp",
            transport_security=security,
            host=cfg.server.host,
            auth=auth,
            token_verifier=verifier,
            custom_starlette_routes=routes,
        )
        app.add_middleware(SecurityMiddleware, max_body_bytes=cfg.limits.max_request_bytes)
        return app
