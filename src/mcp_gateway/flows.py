"""Toxic-flow control: stop the "lethal trifecta" even when no single call looks bad.

An agent becomes dangerous when, within one session, it has

1. read content an attacker could control (a web page, an issue, an email),
2. read private data (files, a mailbox, a database), and
3. a tool that can send data out (email, chat, HTTP, a public comment).

A prompt injection in (1) can then make the model copy (2) out through (3). Each
call is fine on its own, so per-call checks such as the scanner miss it. This
guard labels tools with patterns from the config, remembers per principal which
labels were touched recently, and refuses (or flags) a call to an exfiltration
sink once both an untrusted source and private data are in the session.

A tool result that the result guard flags as a likely prompt injection taints
the session as untrusted too, whatever the tool's labels.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Literal

from pydantic import Field

from mcp_gateway.strict import StrictModel

Label = Literal["untrusted", "private", "sink"]


class FlowsConfig(StrictModel):
    enabled: bool = False
    # block: refuse the sink call; warn: let it through and record a warning.
    mode: Literal["block", "warn"] = "block"
    # How long a session stays tainted after it read untrusted or private data.
    window_seconds: float = Field(default=3600.0, gt=0)
    # Tool patterns (upstream__tool, shell-style wildcards) for each label.
    untrusted: list[str] = Field(default_factory=list)
    private: list[str] = Field(default_factory=list)
    sinks: list[str] = Field(default_factory=list)
    # Refuse sinks after untrusted content alone, without private data. Stricter; use it
    # when every tool can reach something private.
    strict: bool = False
    # Treat results that the result guard flags as untrusted content.
    taint_on_flagged_result: bool = True
    # Also label from tool annotations (openWorldHint -> untrusted; openWorldHint and not
    # readOnlyHint -> sink). Annotations come from the upstream, which may lie, so this only
    # ever adds restrictions.
    use_annotations: bool = False


@dataclass
class _Session:
    untrusted_at: float | None = None
    untrusted_from: str = ""
    private_at: float | None = None
    private_from: str = ""


@dataclass(frozen=True)
class FlowDecision:
    allowed: bool
    reason: str = ""
    warning: bool = False


@dataclass
class FlowGuard:
    config: FlowsConfig
    clock: Callable[[], float] = time.monotonic
    max_sessions: int = 10_000
    _sessions: OrderedDict[str, _Session] = field(default_factory=OrderedDict)

    def labels(self, tool: str, annotations: Mapping[str, Any] | None = None) -> set[Label]:
        out: set[Label] = set()
        cfg = self.config
        if any(fnmatchcase(tool, p) for p in cfg.untrusted):
            out.add("untrusted")
        if any(fnmatchcase(tool, p) for p in cfg.private):
            out.add("private")
        if any(fnmatchcase(tool, p) for p in cfg.sinks):
            out.add("sink")
        if cfg.use_annotations and annotations:
            if annotations.get("openWorldHint") is True:
                out.add("untrusted")
                if annotations.get("readOnlyHint") is not True:
                    out.add("sink")
        return out

    def _session(self, principal: str) -> _Session:
        s = self._sessions.get(principal)
        if s is None:
            s = self._sessions[principal] = _Session()
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
        else:
            self._sessions.move_to_end(principal)
        return s

    def _recent(self, at: float | None) -> bool:
        return at is not None and self.clock() - at <= self.config.window_seconds

    def check(self, principal: str, tool: str, labels: set[Label]) -> FlowDecision:
        if not self.config.enabled or "sink" not in labels:
            return FlowDecision(True)
        s = self._sessions.get(principal)
        if s is None:
            return FlowDecision(True)
        untrusted = self._recent(s.untrusted_at)
        private = self._recent(s.private_at) or "private" in labels
        if untrusted and (private or self.config.strict):
            parts = [f"untrusted content from {s.untrusted_from}"]
            if self._recent(s.private_at):
                parts.append(f"private data from {s.private_from}")
            elif "private" in labels:
                parts.append("private data in this tool")
            reason = (
                "possible data exfiltration: this session read " + " and ".join(parts)
                + f", and {tool} can send data out"
            )
            if self.config.mode == "warn":
                return FlowDecision(True, reason, warning=True)
            return FlowDecision(False, reason)
        return FlowDecision(True)

    def record(self, principal: str, tool: str, labels: set[Label], *, flagged: bool = False
               ) -> None:
        if not self.config.enabled:
            return
        untrusted = "untrusted" in labels or (flagged and self.config.taint_on_flagged_result)
        if not (untrusted or "private" in labels):
            return
        s = self._session(principal)
        now = self.clock()
        if untrusted:
            s.untrusted_at, s.untrusted_from = now, tool
        if "private" in labels:
            s.private_at, s.private_from = now, tool

    def reset(self, principal: str) -> None:
        self._sessions.pop(principal, None)
