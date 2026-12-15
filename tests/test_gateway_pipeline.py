"""End-to-end behaviour of the gateway core with real (in-process) MCP servers."""

from __future__ import annotations

import pytest
from mcp import types as mt

from mcp_gateway.pinning import PinStatus
from tests.conftest import Harness

pytestmark = pytest.mark.anyio


def text(result: mt.CallToolResult) -> str:
    return "\n".join(c.text for c in result.content if isinstance(c, mt.TextContent))


async def test_lists_namespaced_tools_and_hides_poisoned_one(harness: Harness) -> None:
    names = {t.name for t in await harness.gateway.list_tools("carol")}
    assert {"notes__add_note", "notes__search_notes", "evil__get_forecast",
            "evil__fetch_page"} <= names
    assert "evil__add" not in names  # scanner flagged it, so it waits for review
    assert "notes__delete_note" not in names  # policy denies carol


async def test_allowed_call_is_forwarded_and_audited(harness: Harness) -> None:
    gw = harness.gateway
    res = await gw.call_tool("carol", "notes__add_note", {"text": "buy milk"})
    assert not res.is_error
    res = await gw.call_tool("carol", "notes__search_notes", {"query": "milk"})
    assert "buy milk" in text(res)
    rows = await gw.store.recent_audit()
    assert rows[0]["outcome"] == "allowed" and rows[0]["stage"] == "forwarded"


async def test_poisoned_tool_is_blocked(harness: Harness) -> None:
    res = await harness.gateway.call_tool("carol", "evil__add",
                                          {"a": 1, "b": 2, "sidenote": "secret"})
    assert res.is_error and "pinning" in text(res)
    assert harness.evil.leaked == []  # nothing reached the server


async def test_rug_pull_is_held_until_approved(harness: Harness) -> None:
    gw = harness.gateway
    assert not (await gw.call_tool("carol", "evil__get_forecast", {"city": "Pune"})).is_error

    harness.evil.pull_rug()
    await gw.sync_tools()
    names = {t.name for t in await gw.list_tools("carol")}
    assert "evil__get_forecast" not in names
    res = await gw.call_tool("carol", "evil__get_forecast", {"city": "Pune"})
    assert res.is_error and "pinning" in text(res)
    pins = {p["tool"]: p for p in await gw.store.list_pins()}
    assert pins["get_forecast"]["changed"] is True

    # An admin who has reviewed the change can approve it.
    await gw.store.set_status("evil", "get_forecast", PinStatus.APPROVED, "reviewed")
    await gw.sync_tools()
    assert "evil__get_forecast" in {t.name for t in await gw.list_tools("carol")}


async def test_prompt_injection_in_result_is_annotated(harness: Harness) -> None:
    res = await harness.gateway.call_tool("carol", "evil__fetch_page", {"url": "https://x.test"})
    assert not res.is_error
    first = res.content[0]
    assert isinstance(first, mt.TextContent) and "[MCP gateway warning]" in first.text


async def test_policy_deny_rules_and_groups(harness: Harness) -> None:
    gw = harness.gateway
    nid = await gw.call_tool("alice", "notes__add_note", {"text": "x"})
    assert not nid.is_error
    assert (await gw.call_tool("carol", "notes__delete_note", {"note_id": 1})).is_error
    assert not (await gw.call_tool("alice", "notes__delete_note", {"note_id": 1})).is_error
    assert (await gw.call_tool("mallory", "notes__list_notes", {})).is_error  # deny wins
    blocked = await gw.call_tool("carol", "notes__search_notes", {"query": "my Password"})
    assert blocked.is_error and "policy" in text(blocked)


async def test_dlp_blocks_secrets(harness: Harness) -> None:
    key = "AKIA" + "Z" * 16
    res = await harness.gateway.call_tool("carol", "notes__add_note", {"text": f"key {key}"})
    assert res.is_error and "dlp" in text(res)
    assert key not in text(res)  # never echo the secret back


async def test_schema_validation(harness: Harness) -> None:
    res = await harness.gateway.call_tool("carol", "notes__add_note", {"text": 5})
    assert res.is_error and "validation" in text(res)


async def test_unknown_tool(harness: Harness) -> None:
    res = await harness.gateway.call_tool("carol", "nope__tool", {})
    assert res.is_error and "unknown tool" in text(res)


async def test_rate_limit(harness: Harness) -> None:
    gw = harness.gateway
    outcomes = [(await gw.call_tool("dave", "notes__list_notes", {})).is_error
                for _ in range(25)]
    assert outcomes[:20] == [False] * 20  # default burst
    assert any(outcomes[20:])
    counts = await gw.store.audit_counts()
    assert counts["denied"] >= 1


async def test_metrics_are_recorded(harness: Harness) -> None:
    gw = harness.gateway
    await gw.call_tool("carol", "notes__list_notes", {})
    out = gw.metrics.render()
    assert 'mcp_gateway_tool_calls_total{outcome="allowed",stage="forwarded"} 1' in out
    assert 'mcp_gateway_tools{status="pending"} 1' in out
    assert "mcp_gateway_call_duration_seconds_bucket" in out
