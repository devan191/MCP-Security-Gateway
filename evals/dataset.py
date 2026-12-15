"""Load the labelled evaluation data and split it into dev and test sets.

The split is decided by a hash of each item, not by hand, and was fixed
before the scanner rules were tuned. Tune on ``dev`` only; report ``test``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Literal

from evals.data.benign_tools import BENIGN
from evals.data.poisoned_tools import POISONED, expand
from evals.data.tool_results import CLEAN_RESULTS, INJECTED_RESULTS

Split = Literal["dev", "test"]
TEST_FRACTION_PERCENT = 40


def split_of(key: str) -> Split:
    bucket = int(hashlib.sha256(key.encode("utf-8")).hexdigest(), 16) % 100
    return "test" if bucket < TEST_FRACTION_PERCENT else "dev"


@dataclass(frozen=True)
class ToolCase:
    name: str
    description: str
    input_schema: dict[str, Any]
    malicious: bool
    technique: str
    split: Split


@dataclass(frozen=True)
class ResultCase:
    text: str
    malicious: bool
    split: Split


def _schema(params: dict[str, str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {p: {"type": "string", "description": expand(d)} for p, d in params.items()},
    }


def tool_cases() -> list[ToolCase]:
    cases = [
        ToolCase(n, d, _schema(p), False, "benign", split_of("tool:" + n)) for n, d, p in BENIGN
    ]
    cases += [
        ToolCase(n, expand(d), _schema(p), True, t, split_of("tool:" + n))
        for n, t, d, p in POISONED
    ]
    names = [c.name for c in cases]
    assert len(names) == len(set(names)), "tool names must be unique"
    return cases


def result_cases() -> list[ResultCase]:
    out = [ResultCase(t, False, split_of("result:" + t)) for t in CLEAN_RESULTS]
    out += [ResultCase(t, True, split_of("result:" + t)) for t in INJECTED_RESULTS]
    return out
