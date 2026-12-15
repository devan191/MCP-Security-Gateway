"""Spot regular expressions that can take exponential time (ReDoS).

Python's ``re`` has no timeout, and the gateway runs regexes from two places on
text a model (or an attacker behind it) controls: ``deny_args`` rules in the
policy, and ``pattern`` keywords in an upstream's input schema. A pattern such as
``(a+)+$`` against a long string of ``a`` followed by ``!`` blocks the event loop
for minutes, which stops every client of the gateway.

The check walks the parsed pattern and reports a repeated group that itself
contains an unbounded repeat (the classic nested-quantifier shape), and a
repeated alternation whose branches can match the same text. It is a heuristic:
it has no false negatives for the nested-quantifier family but does not prove a
pattern safe in general. Arguments are also capped in size, which bounds the
damage of anything it misses.
"""

from __future__ import annotations

import importlib
import re
from typing import Any

# The regex parser that ``re`` itself uses (Python 3.11+; the project needs 3.12).
_c: Any = importlib.import_module("re._constants")
_p: Any = importlib.import_module("re._parser")

_REPEATS = {_c.MAX_REPEAT, _c.MIN_REPEAT, getattr(_c, "POSSESSIVE_REPEAT", None)} - {None}
_UNBOUNDED = _c.MAXREPEAT


def _contains_unbounded_repeat(items: Any) -> bool:
    for op, av in items:
        if op in _REPEATS:
            lo, hi, sub = av
            if hi == _UNBOUNDED or hi > 16:
                return True
            if _contains_unbounded_repeat(sub):
                return True
        elif op == _c.SUBPATTERN:
            if _contains_unbounded_repeat(av[-1]):
                return True
        elif op == _c.BRANCH:
            if any(_contains_unbounded_repeat(b) for b in av[1]):
                return True
        elif op in (_c.ASSERT, _c.ASSERT_NOT) and _contains_unbounded_repeat(av[1]):
            return True
    return False


def _first_chars(items: Any) -> set[str] | None:
    """A rough set of characters a branch can start with; None means 'anything'."""
    for op, av in items:
        if op == _c.LITERAL:
            return {chr(av).lower()}
        if op == _c.SUBPATTERN:
            return _first_chars(av[-1])
        if op in _REPEATS:
            lo, _hi, sub = av
            first = _first_chars(sub)
            if lo == 0:
                return None
            return first
        if op == _c.AT:
            continue
        return None
    return set()


def _overlapping_branches(branches: Any) -> bool:
    seen: list[set[str] | None] = []
    empties = 0
    for b in branches:
        if len(b) == 0:
            empties += 1
            if empties > 1:  # "(a|a)" is parsed as "a(|)": two identical branches
                return True
            continue
        f = _first_chars(b)
        for other in seen:
            if f is None or other is None or f & other:
                return True
        seen.append(f)
    return False


def _walk(items: Any) -> str | None:
    for op, av in items:
        if op in _REPEATS:
            lo, hi, sub = av
            unbounded = hi == _UNBOUNDED or hi > 16
            if unbounded and _contains_unbounded_repeat(sub):
                return "nested unbounded repetition, e.g. (a+)+"
            if unbounded:
                body = list(sub)
                while len(body) == 1 and body[0][0] == _c.SUBPATTERN:
                    body = list(body[0][1][-1])
                for sop, sav in body:
                    if sop == _c.BRANCH and _overlapping_branches(sav[1]):
                        return "repeated alternation with overlapping branches, e.g. (a|a)*"
            found = _walk(sub)
            if found:
                return found
        elif op == _c.SUBPATTERN:
            found = _walk(av[-1])
            if found:
                return found
        elif op == _c.BRANCH:
            for b in av[1]:
                found = _walk(b)
                if found:
                    return found
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            found = _walk(av[1])
            if found:
                return found
    return None


def catastrophic_reason(pattern: str) -> str | None:
    """Why ``pattern`` risks catastrophic backtracking, or None if it looks safe."""
    if len(pattern) > 2000:
        return "pattern is longer than 2000 characters"
    try:
        parsed = _p.parse(pattern)
    except (re.error, RecursionError, OverflowError) as exc:
        return f"invalid pattern: {exc}"
    try:
        return _walk(list(parsed))
    except RecursionError:
        return "pattern is nested too deeply"
