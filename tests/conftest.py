from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from mcp_gateway.config import GatewayConfig
from mcp_gateway.gateway import Gateway
from mcp_gateway.server import GatewayRuntime
from servers.evil_server import EvilState
from servers.evil_server import build_server as build_evil
from servers.notes_server import build_server as build_notes


def make_config(tmp_path: Path, **overrides: Any) -> GatewayConfig:
    base: dict[str, Any] = {
        "database_url": f"sqlite+aiosqlite:///{tmp_path / 'gateway.db'}",
        # `command` is required by the schema but unused: tests pass in-process servers.
        "upstreams": [
            {"name": "notes", "command": "unused"},
            {"name": "evil", "command": "unused"},
        ],
        "policy": {
            "default": "deny",
            "groups": {"admins": ["alice"]},
            "rules": [
                {"principals": ["*"],
                 "tools": ["notes__add_note", "notes__list_notes", "notes__search_notes",
                           "evil__*"]},
                {"principals": ["group:admins"], "tools": ["notes__delete_note"],
                 "description": "only admins delete"},
                {"principals": ["mallory"], "tools": ["*"], "effect": "deny"},
                {"principals": ["*"], "tools": ["notes__search_notes"],
                 "deny_args": {"query": ["(?i)password"]}},
            ],
        },
        "pinning": {"mode": "tofu", "resync_seconds": 0},
    }
    base.update(overrides)
    return GatewayConfig.model_validate(base)


class Harness:
    def __init__(self, runtime: GatewayRuntime, gateway: Gateway, evil: EvilState) -> None:
        self.runtime = runtime
        self.gateway = gateway
        self.evil = evil


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Run every async test with anyio, so fixtures enter and exit in one task."""
    import inspect

    for item in items:
        if isinstance(item, pytest.Function) and inspect.iscoroutinefunction(item.obj):
            item.add_marker(pytest.mark.anyio)


@pytest.fixture
def evil_state() -> EvilState:
    return EvilState(rug_pulled=False)


@pytest.fixture
async def harness(tmp_path: Path, evil_state: EvilState) -> AsyncIterator[Harness]:
    runtime = GatewayRuntime(
        make_config(tmp_path),
        in_process={"notes": build_notes(), "evil": build_evil(evil_state)},
    )
    async with runtime.running() as gw:
        yield Harness(runtime, gw, evil_state)
