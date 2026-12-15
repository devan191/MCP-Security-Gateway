"""Base model for configuration: unknown keys are an error, not silently ignored.

A typo such as ``deny_arg:`` for ``deny_args:`` would otherwise load fine and
quietly leave a guardrail out.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
