import os
from pathlib import Path

import pytest
from sqlalchemy import text

from mcp_gateway.pinning import PinStatus
from mcp_gateway.store import AuditEvent, Store

pytestmark = pytest.mark.anyio

POSTGRES_URL = os.environ.get("MCP_GATEWAY_TEST_POSTGRES_URL")


@pytest.fixture(params=["sqlite", "postgres"])
def db_url(request: pytest.FixtureRequest, tmp_path: Path) -> str:
    if request.param == "sqlite":
        return f"sqlite+aiosqlite:///{tmp_path / 'g.db'}"
    if not POSTGRES_URL:
        pytest.skip("set MCP_GATEWAY_TEST_POSTGRES_URL to test against Postgres")
    return POSTGRES_URL


async def _fresh(url: str) -> Store:
    store = Store(url)
    if url.startswith("postgresql"):
        async with store.engine.begin() as conn:
            await conn.execute(text("DROP TABLE IF EXISTS tool_pins, audit_events"))
    await store.create_all()
    return store


async def test_pin_lifecycle(db_url: str) -> None:
    store = await _fresh(db_url)
    try:
        await store.record_new("notes", "add", "fp1", PinStatus.APPROVED, "clean", 0.0,
                               {"description": "v1"}, "tofu")
        pin = await store.get_pin("notes", "add")
        assert pin is not None and pin.status is PinStatus.APPROVED

        await store.record_change("notes", "add", "fp2", "clean", 0.0,
                                  {"description": "v2"}, "changed")
        pin = await store.get_pin("notes", "add")
        assert pin is not None
        assert pin.status is PinStatus.PENDING
        assert pin.fingerprint == "fp1"  # old version kept until approved
        assert (await store.list_pins(PinStatus.PENDING))[0]["changed"] is True

        assert await store.set_status("notes", "add", PinStatus.APPROVED, "reviewed")
        pin = await store.get_pin("notes", "add")
        assert pin is not None
        assert pin.fingerprint == "fp2" and pin.definition == {"description": "v2"}
        assert not await store.set_status("notes", "missing", PinStatus.APPROVED, "")
    finally:
        await store.close()


async def test_audit(db_url: str) -> None:
    store = await _fresh(db_url)
    try:
        await store.audit(AuditEvent("r1", "alice", "notes", "add", "allowed", "forwarded"))
        await store.audit(AuditEvent("r2", "bob", "notes", "add", "denied", "policy", "no"))
        assert await store.audit_counts() == {"allowed": 1, "denied": 1}
        rows = await store.recent_audit(principal="bob")
        assert rows[0]["outcome"] == "denied" and rows[0]["tool"] == "notes__add"
    finally:
        await store.close()
