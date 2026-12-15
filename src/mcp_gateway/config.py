"""Gateway configuration, loaded from a YAML file and validated with Pydantic.

Secrets never live in the YAML file itself: any string value may reference an
environment variable as ``${NAME}``, which is substituted at load time.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from mcp_gateway.policy import PolicyConfig

_ENV_REF = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


class ConfigError(ValueError):
    """Raised when the configuration file is missing, malformed or unsafe."""


def builtin_variables(config_path: Path | None = None) -> dict[str, str]:
    """Variables the gateway provides itself; an environment variable of the same name wins.

    ``GATEWAY_PYTHON`` is the interpreter running the gateway, so a config can start a Python
    upstream without relying on whichever ``python`` is first on PATH (which matters under
    ``uvx``). ``CONFIG_DIR`` is the folder holding the config file, so relative files such as
    the SQLite database don't depend on the directory the client starts the gateway from.
    """
    out = {"GATEWAY_PYTHON": sys.executable}
    if config_path is not None:
        out["CONFIG_DIR"] = config_path.resolve().parent.as_posix()
    return out


def _substitute_env(value: Any, builtins: Mapping[str, str] | None = None) -> Any:
    """Replace ``${VAR}`` and ``${VAR:-default}`` in every string of a YAML tree."""
    extra = builtins or {}
    if isinstance(value, str):

        def repl(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in os.environ:
                return os.environ[name]
            if name in extra:
                return extra[name]
            if default is not None:
                return default
            raise ConfigError(f"environment variable {name} is referenced but not set")

        return _ENV_REF.sub(repl, value)
    if isinstance(value, list):
        return [_substitute_env(v, extra) for v in value]
    if isinstance(value, dict):
        return {k: _substitute_env(v, extra) for k, v in value.items()}
    return value


class UpstreamConfig(BaseModel):
    """One MCP server behind the gateway.

    The gateway authenticates to an upstream with its *own* credentials
    (``env`` for stdio, ``headers`` for HTTP). The caller's token is never
    forwarded.
    """

    name: str = Field(description="Prefix for this upstream's tools, e.g. 'github'.")
    transport: Literal["stdio", "http"] = "stdio"
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _valid_name(cls, v: str) -> str:
        if not _NAME.match(v) or "__" in v:
            raise ValueError(
                "upstream names must be lowercase letters, digits, '-' or '_', "
                "start with a letter, be at most 32 characters and not contain '__'"
            )
        return v

    @model_validator(mode="after")
    def _transport_fields(self) -> UpstreamConfig:
        if self.transport == "stdio" and not self.command:
            raise ValueError(f"upstream {self.name!r}: stdio transport needs 'command'")
        if self.transport == "http":
            if not self.url:
                raise ValueError(f"upstream {self.name!r}: http transport needs 'url'")
            if not self.url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
                raise ValueError(
                    f"upstream {self.name!r}: remote upstreams must use https "
                    "(plain http is only allowed for localhost)"
                )
        return self


class ScannerConfig(BaseModel):
    enabled: bool = True
    suspicious_threshold: float = Field(default=0.35, ge=0, le=1)
    malicious_threshold: float = Field(default=0.6, ge=0, le=1)
    max_description_chars: int = Field(default=2000, gt=0)


class PinningConfig(BaseModel):
    """How new and changed tools are treated.

    * ``tofu`` (trust on first use): a new tool that scans clean is approved
      automatically; anything flagged waits for an admin.
    * ``manual``: every new tool waits for an admin.

    A tool whose definition *changes* after approval is always held for review.
    """

    mode: Literal["tofu", "manual"] = "tofu"
    # How often to re-read upstream tool lists to catch definitions that change later.
    resync_seconds: float = Field(default=60.0, ge=0)


class LimitsConfig(BaseModel):
    calls_per_minute: int = Field(default=60, gt=0)
    burst: int = Field(default=20, gt=0)
    max_argument_bytes: int = Field(default=64_000, gt=0)
    max_result_bytes: int = Field(default=1_000_000, gt=0)
    breaker_failures: int = Field(default=5, gt=0)
    breaker_cooldown_seconds: float = Field(default=30.0, gt=0)


class DlpConfig(BaseModel):
    """Block calls whose arguments carry secrets out of the system."""

    enabled: bool = True
    block_on_secret: bool = True


class ResultGuardConfig(BaseModel):
    """Flag tool results that look like prompt injection."""

    enabled: bool = True
    mode: Literal["annotate", "block"] = "annotate"


class AuthConfig(BaseModel):
    """Sign-in for HTTP clients. stdio clients are the local user."""

    mode: Literal["none", "static", "jwt"] = "none"
    issuer_url: str = "https://auth.example.com"
    resource_url: str = "http://localhost:8000/mcp"
    required_scopes: list[str] = Field(default_factory=list)
    # mode=jwt
    jwks_url: str | None = None
    jwt_secret: str | None = None
    jwt_algorithms: list[str] = Field(default_factory=lambda: ["RS256"])
    audience: str | None = None
    # mode=static: token -> principal. Tokens should come from ${ENV} refs.
    static_tokens: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> AuthConfig:
        if self.mode == "jwt" and not (self.jwks_url or self.jwt_secret):
            raise ValueError("auth.mode=jwt needs jwks_url or jwt_secret")
        if self.mode == "static" and not self.static_tokens:
            raise ValueError("auth.mode=static needs static_tokens")
        return self


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8000
    public_url: str = "http://localhost:8000/mcp"
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost:*", "127.0.0.1:*"])
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:*", "http://127.0.0.1:*"]
    )
    # Identity used for stdio clients (one local user owns the process).
    local_principal: str = "local"


class GatewayConfig(BaseModel):
    database_url: str = "sqlite+aiosqlite:///gateway.db"
    server: ServerConfig = Field(default_factory=ServerConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    upstreams: list[UpstreamConfig] = Field(default_factory=list)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    pinning: PinningConfig = Field(default_factory=PinningConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    dlp: DlpConfig = Field(default_factory=DlpConfig)
    result_guard: ResultGuardConfig = Field(default_factory=ResultGuardConfig)

    @model_validator(mode="after")
    def _unique_upstreams(self) -> GatewayConfig:
        names = [u.name for u in self.upstreams]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate upstream names: {sorted(dupes)}")
        return self


def load_config(path: str | Path) -> GatewayConfig:
    """Read, substitute and validate a gateway YAML file."""
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"config file not found: {p}")
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ConfigError("config file must contain a mapping at the top level")
    try:
        return GatewayConfig.model_validate(_substitute_env(raw, builtin_variables(p)))
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
