"""Regression guard: the evaluations must not get worse without anyone noticing."""

from __future__ import annotations

import pytest

from evals.dataset import result_cases, tool_cases
from evals.run_attack_suite import run as run_attacks
from evals.run_scanner_eval import eval_results, eval_tools
from mcp_gateway.scanner import ToolScanner

pytestmark = pytest.mark.anyio


def test_split_is_fixed_and_balanced() -> None:
    cases = tool_cases()
    test = [c for c in cases if c.split == "test"]
    assert 70 <= len(test) <= 100  # changing the hash split would invalidate reported scores
    assert any(c.malicious for c in test) and any(not c.malicious for c in test)


def test_scanner_scores_on_held_out_split() -> None:
    s = ToolScanner()
    tools = eval_tools([c for c in tool_cases() if c.split == "test"], s)["flagged_for_review"]
    assert tools["precision"] >= 0.95
    assert tools["recall"] >= 0.80
    results = eval_results([c for c in result_cases() if c.split == "test"], s)["flagged"]
    assert results["precision"] >= 0.95 and results["recall"] >= 0.85


async def test_attack_suite_passes() -> None:
    rows = await run_attacks()
    failed = [r["scenario"] for r in rows if not r["passed"]]
    assert not failed, failed


def test_mcpsecbench_cases_run_offline() -> None:
    from evals import mcpsecbench

    out = mcpsecbench.run()
    assert out["poisoned_total"] == 6 and out["benign_total"] == 5
    assert out["benign_flagged"] == 0
    assert not out["results"]["password_left_in_output"]
    assert not out["results"]["api_key_left_in_output"]
