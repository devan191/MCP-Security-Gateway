"""``mcp-gateway doctor``: review a configuration for risky settings.

Each finding has a level (high, medium, info), what was found and what to do.
The checks read both the loaded config and the raw YAML, so a secret written
straight into the file is caught even though it loads fine.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from mcp_gateway.config import GatewayConfig
from mcp_gateway.dlp import kinds_in

Level = Literal["high", "medium", "info"]


@dataclass(frozen=True)
class Advice:
    level: Level
    what: str
    fix: str


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _raw_strings(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _raw_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _raw_strings(v, f"{path}[{i}]")


def review(cfg: GatewayConfig, config_path: Path | None = None) -> list[Advice]:
    out: list[Advice] = []
    add = out.append

    # Secrets written into the file instead of ${ENV} references.
    if config_path is not None and config_path.is_file():
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        for path, text in _raw_strings(raw):
            if "${" in text:
                continue
            secret_key = any(k in path.lower() for k in
                             ("token", "secret", "password", "authorization", "api_key"))
            if kinds_in(text) or (secret_key and path.startswith(("upstreams", "auth"))
                                  and len(text) >= 12):
                add(Advice("high", f"{path} holds a literal secret",
                           "move it to an environment variable and write ${NAME} instead"))

    remote = not _loopback(cfg.server.host)
    if cfg.auth.mode == "none" and remote:
        add(Advice("high", f"HTTP listens on {cfg.server.host} with auth.mode none",
                   "set auth.mode to jwt (or static for a small team)"))
    if cfg.auth.mode == "jwt" and cfg.auth.jwt_secret:
        add(Advice("medium", "auth uses a shared HS256 secret",
                   "use your identity provider's jwks_url in production"))
    placeholder = ("change-me", "changeme", "example", "secret-secret", "password")
    secrets = [cfg.auth.jwt_secret or "", *cfg.auth.static_tokens]
    if any(word in str(sec).lower() for sec in secrets for word in placeholder):
        add(Advice("high", "an auth secret still looks like a placeholder",
                   "replace it with a long random value, e.g. "
                   "python -c \"import secrets; print(secrets.token_urlsafe(48))\""))
    if cfg.auth.mode == "static":
        add(Advice("medium", "auth uses static tokens",
                   "fine for a small team; rotate them and prefer jwt with an identity provider"))

    pol = cfg.policy
    if pol.default == "allow":
        add(Advice("high", "policy.default is allow: new tools are callable by everyone",
                   "set policy.default to deny and allow tools by name"))
    for i, rule in enumerate(pol.rules):
        if rule.effect == "allow" and "*" in rule.principals and "*" in rule.tools \
                and not (rule.deny_args or rule.allow_args or rule.annotations):
            add(Advice("medium", f"policy rule {i} allows every tool to everyone",
                       "list the tools (or upstream__* per server) each group needs"))
    if not any(r.effect == "deny" and r.deny_args for r in pol.rules) and not cfg.ssrf.enabled:
        add(Advice("medium", "no argument guardrails and the SSRF guard is off",
                   "turn ssrf.enabled on, or add a deny_args guardrail for paths and URLs"))

    if not cfg.scanner.enabled:
        add(Advice("high", "the tool scanner is off", "set scanner.enabled: true"))
    if cfg.pinning.resync_seconds == 0:
        add(Advice("medium", "pinning.resync_seconds is 0: rug pulls are only caught at start",
                   "use 60 or so, so changed tools are held while the gateway runs"))
    if not cfg.dlp.enabled:
        add(Advice("high", "DLP is off: secrets can leave in arguments",
                   "set dlp.enabled: true"))
    elif not cfg.dlp.redact_results:
        add(Advice("medium", "secrets in tool results reach the model",
                   "set dlp.redact_results: true"))
    if not cfg.ssrf.enabled:
        add(Advice("medium", "the SSRF guard is off",
                   "set ssrf.enabled: true and list exceptions in ssrf.allow_hosts"))
    if not cfg.result_guard.enabled:
        add(Advice("high", "the result guard is off: injected instructions reach the model "
                   "unmarked", "set result_guard.enabled: true"))
    elif cfg.result_guard.mode == "annotate":
        add(Advice("info", "suspicious results are annotated, not blocked",
                   "for unattended agents set result_guard.mode: block"))
    if not cfg.flows.enabled:
        add(Advice("info", "toxic-flow control is off",
                   "label untrusted, private and sink tools under flows: and enable it"))

    if cfg.server.metrics and remote and not cfg.server.metrics_token:
        add(Advice("medium", "/metrics is open to anyone who can reach the port",
                   "set server.metrics_token or server.metrics: false"))
    if cfg.server.health_details and remote:
        add(Advice("info", "/health shows upstream names and errors",
                   "set server.health_details: false on a public address"))
    if remote and cfg.database_url.startswith("sqlite"):
        add(Advice("info", "a shared deployment uses SQLite",
                   "use Postgres for more than one gateway process"))
    for up in cfg.upstreams:
        if up.transport == "http" and up.url and up.url.startswith("http://"):
            add(Advice("medium", f"upstream {up.name} uses plain http",
                       "use https outside of localhost"))
    return out


def render(advice: list[Advice]) -> str:
    if not advice:
        return "No problems found."
    order = {"high": 0, "medium": 1, "info": 2}
    lines = []
    for a in sorted(advice, key=lambda a: order[a.level]):
        lines.append(f"[{a.level.upper():6}] {a.what}\n         fix: {a.fix}")
    return "\n".join(lines)
