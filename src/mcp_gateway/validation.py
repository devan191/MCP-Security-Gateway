"""Validate tool-call arguments against the tool's own input schema, and size limits.

The schema comes from the upstream, so it is treated as untrusted input too:

* ``$ref`` is resolved only inside the schema. jsonschema would otherwise
  download any ``http(s)`` reference, which lets a malicious upstream make the
  gateway send requests to internal addresses on every call (SSRF).
* ``pattern`` and ``patternProperties`` regexes that can backtrack
  catastrophically are refused, since they would block the event loop.
* Arguments nested deeper than a limit are refused before anything walks them.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from collections.abc import Iterator, Mapping
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry
from referencing.exceptions import NoSuchResource, Unresolvable

from mcp_gateway.regex_safety import catastrophic_reason


class ValidationFailure(ValueError):
    pass


def _no_remote(uri: str) -> Any:
    raise NoSuchResource(uri)


_REGISTRY: Registry[Any] = Registry(retrieve=_no_remote)  # type: ignore[call-arg]


def depth(value: Any, limit: int) -> int:
    """Nesting depth of a JSON value, stopping early once past ``limit``."""
    deepest = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        v, d = stack.pop()
        if d > deepest:
            deepest = d
            if deepest > limit:
                return deepest
        if isinstance(v, Mapping):
            stack.extend((x, d + 1) for x in v.values())
        elif isinstance(v, list | tuple):
            stack.extend((x, d + 1) for x in v)
    return deepest


def _schema_patterns(schema: Any) -> Iterator[str]:
    stack = [schema]
    seen = 0
    while stack and seen < 10_000:
        seen += 1
        node = stack.pop()
        if isinstance(node, Mapping):
            pat = node.get("pattern")
            if isinstance(pat, str):
                yield pat
            props = node.get("patternProperties")
            if isinstance(props, Mapping):
                yield from (k for k in props if isinstance(k, str))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def schema_problem(schema: Mapping[str, Any]) -> str | None:
    """Why an upstream's input schema is unsafe to evaluate, or None."""
    if depth(schema, 64) > 64:
        return "schema is nested more than 64 levels deep"
    for pat in _schema_patterns(schema):
        risk = catastrophic_reason(pat)
        if risk:
            return f"schema pattern {pat[:60]!r} can take exponential time ({risk})"
    return None


class ArgumentValidator:
    """Caches one compiled validator per schema fingerprint."""

    def __init__(self, max_argument_bytes: int = 64_000, max_depth: int = 32,
                 cache_size: int = 2048) -> None:
        self.max_argument_bytes = max_argument_bytes
        self.max_depth = max_depth
        self.cache_size = cache_size
        self._cache: OrderedDict[str, Draft202012Validator] = OrderedDict()

    def check_shape(self, arguments: Mapping[str, Any]) -> int:
        """Depth and size limits; returns the size in bytes."""
        if depth(arguments, self.max_depth) > self.max_depth:
            raise ValidationFailure(f"arguments are nested deeper than {self.max_depth} levels")
        size = len(json.dumps(arguments, default=str).encode("utf-8"))
        if size > self.max_argument_bytes:
            raise ValidationFailure(
                f"arguments are {size} bytes, over the limit of {self.max_argument_bytes}"
            )
        return size

    def _compiled(self, key: str, schema: Mapping[str, Any]) -> Draft202012Validator:
        validator = self._cache.get(key)
        if validator is not None:
            self._cache.move_to_end(key)
            return validator
        problem = schema_problem(schema)
        if problem:
            raise ValidationFailure(f"tool has an unsafe input schema: {problem}")
        try:
            Draft202012Validator.check_schema(dict(schema))
        except SchemaError as exc:
            raise ValidationFailure(f"tool has an invalid input schema: {exc.message}") from exc
        validator = Draft202012Validator(dict(schema), registry=_REGISTRY)
        self._cache[key] = validator
        while len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)
        return validator

    def validate(self, key: str, schema: Mapping[str, Any], arguments: Mapping[str, Any]) -> None:
        self.check_shape(arguments)
        validator = self._compiled(key, schema)
        try:
            errors = sorted(validator.iter_errors(dict(arguments)), key=lambda e: list(e.path))
        except (Unresolvable, RecursionError) as exc:
            raise ValidationFailure(f"tool's input schema can't be evaluated: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a hostile schema must not crash the gateway
            raise ValidationFailure(
                f"tool's input schema can't be evaluated: {type(exc).__name__}") from exc
        if errors:
            parts = []
            for err in errors[:5]:
                where = "/".join(str(p) for p in err.path) or "(root)"
                parts.append(f"{where}: {err.message[:200]}")
            raise ValidationFailure("invalid arguments: " + "; ".join(parts))
