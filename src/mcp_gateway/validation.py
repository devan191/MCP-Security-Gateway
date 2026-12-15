"""Validate tool-call arguments against the tool's own input schema, and size limits."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError


class ValidationFailure(ValueError):
    pass


class ArgumentValidator:
    """Caches one compiled validator per schema fingerprint."""

    def __init__(self, max_argument_bytes: int = 64_000) -> None:
        self.max_argument_bytes = max_argument_bytes
        self._cache: dict[str, Draft202012Validator] = {}

    def validate(self, key: str, schema: Mapping[str, Any], arguments: Mapping[str, Any]) -> None:
        size = len(json.dumps(arguments, default=str).encode("utf-8"))
        if size > self.max_argument_bytes:
            raise ValidationFailure(
                f"arguments are {size} bytes, over the limit of {self.max_argument_bytes}"
            )
        validator = self._cache.get(key)
        if validator is None:
            try:
                Draft202012Validator.check_schema(dict(schema))
            except SchemaError as exc:
                raise ValidationFailure(f"tool has an invalid input schema: {exc.message}") from exc
            validator = Draft202012Validator(dict(schema))
            self._cache[key] = validator
        errors = sorted(validator.iter_errors(dict(arguments)), key=lambda e: list(e.path))
        if errors:
            parts = []
            for err in errors[:5]:
                where = "/".join(str(p) for p in err.path) or "(root)"
                parts.append(f"{where}: {err.message}")
            raise ValidationFailure("invalid arguments: " + "; ".join(parts))
