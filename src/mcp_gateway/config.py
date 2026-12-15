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
from pydantic import Field, ValidationError, field_validator, model_validator

from mcp_gateway.flows import FlowsConfig
from mcp_gateway.policy import PolicyConfig
from mcp_gateway.strict import StrictModel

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


class UpstreamConfig(StrictModel):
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


class ScannerConfig(StrictModel):
    enabled: bool = True
    suspicious_threshold: float = Field(default=0.35, ge=0, le=1)
    malicious_threshold: float = Field(default=0.6, ge=0, le=1)
    max_description_chars: int = Field(default=2000, gt=0)


def _both_kinds() -> list[Literal["tools", "results"]]:
    return ["tools", "results"]


class MlConfig(StrictModel):
    """A learned second opinion next to the scanner's rules (see mcp_gateway.ml)."""

    enabled: bool = False
    # "builtin" (shipped linear model), a linear model file, or a folder holding an ONNX
    # model with its tokenizer.json (needs: pip install "mcp-security-gateway[ml]").
    model: str = "builtin"
    apply_to: list[Literal["tools", "results"]] = Field(default_factory=_both_kinds)
    # Probability at which the model's opinion counts; empty = the threshold stored with
    # the model (picked for about 1% false positives on held-out data).
    tool_threshold: float | None = Field(default=None, ge=0, le=1)
    result_threshold: float | None = Field(default=None, ge=0, le=1)
    # Weight of the model's finding. Alone, the default makes a verdict "suspicious";
    # together with any rule finding it is usually "malicious".
    weight: float = Field(default=0.4, ge=0, le=0.95)
    # Text past this point is not read by the model.
    max_chars: int = Field(default=60_000, gt=0)
    max_length: int = Field(default=256, ge=16, le=4096)


class PinningConfig(StrictModel):
    """How new and changed tools are treated.

    * ``tofu`` (trust on first use): a new tool that scans clean is approved
      automatically; anything flagged waits for an admin.
    * ``manual``: every new tool waits for an admin.

    A tool whose definition *changes* after approval is always held for review.
    """

    mode: Literal["tofu", "manual"] = "tofu"
    # How often to re-read upstream tool lists to catch definitions that change later.
    resync_seconds: float = Field(default=60.0, ge=0)


class LimitsConfig(StrictModel):
    calls_per_minute: int = Field(default=60, gt=0)
    burst: int = Field(default=20, gt=0)
    max_argument_bytes: int = Field(default=64_000, gt=0)
    # Deeper nesting than this is refused before any other check reads the arguments.
    max_argument_depth: int = Field(default=32, gt=0, le=256)
    max_result_bytes: int = Field(default=1_000_000, gt=0)
    # Size cap for an HTTP request body, checked while it streams in.
    max_request_bytes: int = Field(default=4_000_000, gt=0)
    # Calls in flight to one upstream at a time; more wait in line.
    max_concurrent_calls: int = Field(default=16, gt=0)
    # An upstream listing more tools than this keeps only the first ones.
    max_tools_per_upstream: int = Field(default=500, gt=0)
    breaker_failures: int = Field(default=5, gt=0)
    breaker_cooldown_seconds: float = Field(default=30.0, gt=0)


class DlpConfig(StrictModel):
    """Keep secrets from leaving through tool arguments or reaching the model in results."""

    enabled: bool = True
    block_on_secret: bool = True
    # Also block high-entropy values in arguments named like password, token or api_key.
    check_argument_names: bool = True
    # Replace secrets in tool results with [REDACTED:kind] before the model sees them.
    redact_results: bool = True
    # Tools (upstream__tool patterns) that are meant to receive secrets, e.g. a vault.
    allow_tools: list[str] = Field(default_factory=list)


class SsrfConfig(StrictModel):
    """Refuse URL arguments that point at private networks or cloud metadata."""

    enabled: bool = True
    # Host patterns that may be reached even though they look internal.
    allow_hosts: list[str] = Field(default_factory=list)
    # Extra host patterns to refuse.
    deny_hosts: list[str] = Field(default_factory=list)
    # Also resolve host names and refuse ones that point at private addresses.
    resolve_dns: bool = False
    # Tools (upstream__tool patterns) that are meant to reach local services.
    exempt_tools: list[str] = Field(default_factory=list)


class ResultGuardConfig(StrictModel):
    """Flag tool results that look like prompt injection."""

    enabled: bool = True
    mode: Literal["annotate", "block"] = "annotate"


_SUPPORTED_ALGORITHMS = {
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
    "HS256", "HS384", "HS512",
}


class AuthConfig(StrictModel):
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
        if self.mode == "jwt":
            if not (self.jwks_url or self.jwt_secret):
                raise ValueError("auth.mode=jwt needs jwks_url or jwt_secret")
            if self.jwks_url and self.jwt_secret:
                raise ValueError("auth: set jwks_url or jwt_secret, not both")
            if not self.jwt_algorithms:
                raise ValueError("auth.jwt_algorithms must not be empty")
            unknown = [a for a in self.jwt_algorithms if a not in _SUPPORTED_ALGORITHMS]
            if unknown:
                raise ValueError(f"auth.jwt_algorithms: unsupported or unsafe {unknown} "
                                 f"(allowed: {sorted(_SUPPORTED_ALGORITHMS)})")
            hmac_algs = [a for a in self.jwt_algorithms if a.startswith("HS")]
            if self.jwks_url and hmac_algs:
                # Mixing a public-key source with HMAC invites algorithm-confusion attacks.
                raise ValueError("auth: HS* algorithms can't be used with jwks_url")
            if self.jwt_secret is not None:
                if len(hmac_algs) != len(self.jwt_algorithms):
                    raise ValueError("auth: jwt_secret works only with HS256/HS384/HS512")
                if len(self.jwt_secret.encode()) < 32:
                    raise ValueError("auth.jwt_secret must be at least 32 bytes")
            if self.jwks_url and not self.jwks_url.startswith(("https://", "http://localhost",
                                                               "http://127.0.0.1")):
                raise ValueError("auth.jwks_url must use https")
        if self.mode == "static":
            if not self.static_tokens:
                raise ValueError("auth.mode=static needs static_tokens")
            short = [p for t, p in self.static_tokens.items() if len(t) < 24]
            if short:
                raise ValueError(f"auth.static_tokens for {short} are shorter than 24 characters")
        return self


class ServerConfig(StrictModel):
    host: str = "127.0.0.1"
    port: int = 8000
    public_url: str = "http://localhost:8000/mcp"
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost:*", "127.0.0.1:*"])
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:*", "http://127.0.0.1:*"]
    )
    # Identity used for stdio clients (one local user owns the process).
    local_principal: str = "local"
    # Serve Prometheus metrics at /metrics. With metrics_token set, scrapers must send
    # "Authorization: Bearer <token>".
    metrics: bool = True
    metrics_token: str | None = None
    # Include upstream names and errors in /health (they can reveal internal details).
    health_details: bool = False


class GatewayConfig(StrictModel):
    database_url: str = "sqlite+aiosqlite:///gateway.db"
    server: ServerConfig = Field(default_factory=ServerConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    upstreams: list[UpstreamConfig] = Field(default_factory=list)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    pinning: PinningConfig = Field(default_factory=PinningConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    dlp: DlpConfig = Field(default_factory=DlpConfig)
    ssrf: SsrfConfig = Field(default_factory=SsrfConfig)
    flows: FlowsConfig = Field(default_factory=FlowsConfig)
    result_guard: ResultGuardConfig = Field(default_factory=ResultGuardConfig)
    ml: MlConfig = Field(default_factory=MlConfig)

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
