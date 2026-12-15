"""Tool pinning: detect "rug pulls", where a server changes a tool after you trusted it.

Each tool definition is reduced to a fingerprint: the SHA-256 of a canonical
JSON form of everything the model reads (name, title, description, input
schema, annotations). The first fingerprint is the *pin*. If the server later
serves a different definition under the same name, the tool is held until an
operator approves the new version.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from mcp_gateway.scanner import canonical_json


class PinStatus(StrEnum):
    APPROVED = "approved"
    PENDING = "pending"
    REJECTED = "rejected"


def fingerprint(
    name: str,
    description: str | None,
    input_schema: Mapping[str, Any] | None,
    *,
    title: str | None = None,
    annotations: Mapping[str, Any] | None = None,
    output_schema: Mapping[str, Any] | None = None,
) -> str:
    body: dict[str, Any] = {
        "name": name,
        "title": title,
        "description": description or "",
        "inputSchema": dict(input_schema or {}),
        "annotations": dict(annotations or {}),
    }
    # Added in 0.2.0. Only present when the tool has one, so tools without an output
    # schema keep the fingerprints they were pinned with.
    if output_schema is not None:
        body["outputSchema"] = dict(output_schema)
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PinRecord:
    upstream: str
    tool: str
    fingerprint: str
    status: PinStatus
    scan_verdict: str
    scan_score: float
    definition: dict[str, Any]
    reason: str = ""
    pending_fingerprint: str | None = None


@dataclass(frozen=True)
class PinDecision:
    """What to do with a tool definition that was just listed by an upstream."""

    status: PinStatus
    changed: bool
    reason: str
    # The stored pin used an older fingerprint format; store the new one.
    migrate: bool = False


def decide_pin(
    *,
    existing: PinRecord | None,
    new_fingerprint: str,
    scan_verdict: str,
    mode: Literal["tofu", "manual"],
    legacy_fingerprint: str | None = None,
) -> PinDecision:
    """Pure decision function: easy to test, no I/O.

    - a malicious scan verdict is always held for review;
    - a new tool is approved on first use in ``tofu`` mode, held in ``manual`` mode;
    - an unchanged tool keeps its status;
    - a changed tool is always held, whatever the mode (this is the rug-pull guard).
    """
    if existing is None:
        if scan_verdict == "malicious":
            return PinDecision(PinStatus.PENDING, False, "new tool flagged by scanner")
        if mode == "manual":
            return PinDecision(PinStatus.PENDING, False, "new tool awaits approval")
        if scan_verdict == "suspicious":
            return PinDecision(PinStatus.PENDING, False, "new tool looks suspicious")
        return PinDecision(PinStatus.APPROVED, False, "trusted on first use")

    if existing.fingerprint == new_fingerprint:
        return PinDecision(existing.status, False, existing.reason or "unchanged")
    if legacy_fingerprint is not None and existing.fingerprint == legacy_fingerprint:
        return PinDecision(existing.status, False, existing.reason or "unchanged", migrate=True)
    if existing.pending_fingerprint == new_fingerprint:
        # Already parked for review; don't record the same change again.
        return PinDecision(existing.status, False, existing.reason)

    return PinDecision(
        PinStatus.PENDING, True, "definition changed since it was approved (possible rug pull)"
    )
