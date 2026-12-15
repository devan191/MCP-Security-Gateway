"""The policy engine: who may see and call which tool, with which arguments.

Rules are evaluated in order of specificity-free precedence: an explicit
``deny`` always beats an ``allow``; if no rule matches, ``default`` applies.

Example (YAML)::

    policy:
      default: deny
      groups:
        admins: [alice]
        devs: [devan, bob]
      rules:
        - principals: ["group:devs"]
          tools: ["notes__*", "github__get_*"]
          effect: allow
        - principals: ["*"]
          tools: ["*__delete_*"]
          effect: deny
        - principals: ["group:devs"]
          tools: ["files__read_file"]
          effect: allow
          deny_args:
            path: ["(^|/)\\.\\.(/|$)", "^/etc/", "\\.ssh"]
        # A deny rule with deny_args is a global guardrail: it blocks only
        # calls whose arguments match, for every tool it names.
        - principals: ["*"]
          tools: ["*"]
          effect: deny
          deny_args:
            url: ["^http://169\\.254\\.", "^file:"]
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Effect = Literal["allow", "deny"]


class Rule(BaseModel):
    principals: list[str] = Field(min_length=1)
    tools: list[str] = Field(min_length=1)
    effect: Effect = "allow"
    # For allow rules: argument values matching any of these regexes turn the
    # call into a deny. Keys are argument names; values are lists of regexes.
    deny_args: dict[str, list[str]] = Field(default_factory=dict)
    description: str = ""

    @field_validator("deny_args")
    @classmethod
    def _compile_check(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        for arg, patterns in v.items():
            for pat in patterns:
                try:
                    re.compile(pat)
                except re.error as err:
                    raise ValueError(f"deny_args[{arg!r}]: bad regex {pat!r}: {err}") from err
        return v


class PolicyConfig(BaseModel):
    default: Effect = "deny"
    groups: dict[str, list[str]] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    rule_index: int | None = None


class PolicyEngine:
    def __init__(self, config: PolicyConfig) -> None:
        self.config = config
        self._member_of: dict[str, set[str]] = {}
        for group, members in config.groups.items():
            for m in members:
                self._member_of.setdefault(m, set()).add(group)
        self._compiled: list[dict[str, list[re.Pattern[str]]]] = [
            {arg: [re.compile(p) for p in pats] for arg, pats in r.deny_args.items()}
            for r in config.rules
        ]

    def _principal_matches(self, principal: str, patterns: list[str]) -> bool:
        groups = self._member_of.get(principal, set())
        for pat in patterns:
            if pat == "*" or pat == principal:
                return True
            if pat.startswith("group:") and pat[6:] in groups:
                return True
        return False

    @staticmethod
    def _tool_matches(tool: str, patterns: list[str]) -> bool:
        return any(fnmatchcase(tool, p) for p in patterns)

    def can_see(self, principal: str, tool: str) -> bool:
        """Whether a tool appears in this principal's tools/list at all.

        Argument rules are ignored here: a tool you may call with *some*
        arguments is visible.
        """
        return self._decide(principal, tool, None).allowed

    def check_call(self, principal: str, tool: str, arguments: dict[str, Any]) -> Decision:
        return self._decide(principal, tool, arguments)

    def _decide(self, principal: str, tool: str, arguments: dict[str, Any] | None) -> Decision:
        allow: Decision | None = None
        for i, rule in enumerate(self.config.rules):
            if not (
                self._principal_matches(principal, rule.principals)
                and self._tool_matches(tool, rule.tools)
            ):
                continue
            if rule.effect == "deny":
                if not rule.deny_args:
                    return Decision(False, f"denied by policy rule {i}", i)
                # A deny rule with deny_args is a guardrail: it denies only the
                # calls whose arguments match, and never hides the tool.
                if arguments is not None:
                    bad = self._bad_argument(i, arguments)
                    if bad is not None:
                        return Decision(False, f"argument {bad!r} denied by policy rule {i}", i)
                continue
            if arguments is not None:
                bad = self._bad_argument(i, arguments)
                if bad is not None:
                    return Decision(False, f"argument {bad!r} not allowed by policy rule {i}", i)
            if allow is None:
                allow = Decision(True, f"allowed by policy rule {i}", i)
        if allow is not None:
            return allow
        if self.config.default == "allow":
            return Decision(True, "allowed by default policy")
        return Decision(False, "no policy rule allows this tool for this user")

    def _bad_argument(self, rule_index: int, arguments: dict[str, Any]) -> str | None:
        for arg, patterns in self._compiled[rule_index].items():
            if arg not in arguments:
                continue
            for value in _string_leaves(arguments[arg]):
                if any(p.search(value) for p in patterns):
                    return arg
        return None


def _string_leaves(value: Any) -> list[str]:
    """Every string inside a (possibly nested) argument value."""
    out: list[str] = []
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
        elif v is not None:
            out.append(str(v))
    return out
