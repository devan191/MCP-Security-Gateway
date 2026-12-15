"""Data-loss prevention: spot secrets in tool-call arguments and tool results.

Patterns are kept narrow (well-known key formats, checksums where a format has
one) so false positives stay rare. Strings that look like base64 are decoded and
checked too, so wrapping a key in base64 doesn't hide it. Matches are reported by
kind and position only; the secret itself is never logged.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from mcp_gateway.normalize import strip_invisible

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("aws_secret_access_key",
     re.compile(r"(?i)aws.{0,20}secret.{0,20}[:=]\s*['\"]?[A-Za-z0-9/+]{40}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("slack_webhook",
     re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("discord_webhook",
     re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}")),
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("google_service_account", re.compile(r"\"type\"\s*:\s*\"service_account\"")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("pypi_token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("twilio_key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b")),
    ("azure_storage_key", re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{24,}=*")),
    ("url_with_password",
     re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@'\"]{1,64}:[^/\s@'\"]{3,128}@[\w.-]+")),
    ("password_assignment",
     re.compile(r"(?i)\b(?:password|passwd|pwd|passphrase|secret|client[_ -]?secret|api[_ -]?key"
                r"|access[_ -]?token|auth[_ -]?token|private[_ -]?key)\s*[:=]\s*"
                r"['\"]?[^\s'\",;]{8,}")),
)

_CARD = re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6011)(?:[ -]?\d{4}){2}"
                   r"[ -]?\d{1,4}\b")
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_-])")
_SECRET_KEY_NAMES = re.compile(
    r"(?i)(^|[_\-.])(password|passwd|passphrase|secret|client[_-]?secret|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"session[_-]?token|credentials?)$"
)


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    path: str


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _cards(text: str) -> Iterator[re.Match[str]]:
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            yield m


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _decoded_views(text: str, limit: int = 20) -> Iterator[str]:
    """Plain-text decodings of base64 blobs inside ``text``."""
    for i, m in enumerate(_B64.finditer(text)):
        if i >= limit:
            break
        blob = m.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decode(padded.encode("ascii"))
            except (binascii.Error, ValueError):
                continue
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if decoded.isprintable() or "\n" in decoded:
                yield decoded
                break


def kinds_in(text: str, *, decode: bool = True) -> list[str]:
    """Kinds of secret found in one string."""
    text = strip_invisible(text)
    found = [kind for kind, pattern in _PATTERNS if pattern.search(text)]
    if any(True for _ in _cards(text)):
        found.append("payment_card")
    if decode and not found:
        for view in _decoded_views(text):
            inner = kinds_in(view, decode=False)
            if inner:
                found.extend(f"{k} (base64)" for k in inner)
                break
    return found


def _leaves(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    stack: list[tuple[str, Any]] = [(path, value)]
    while stack:
        p, v = stack.pop()
        if isinstance(v, str):
            yield p or "(root)", v
        elif isinstance(v, Mapping):
            stack.extend((f"{p}.{k}" if p else str(k), x) for k, x in v.items())
        elif isinstance(v, list | tuple):
            stack.extend((f"{p}[{i}]", x) for i, x in enumerate(v))


def find_secrets(arguments: Mapping[str, Any], *, check_names: bool = True) -> list[SecretMatch]:
    found: list[SecretMatch] = []
    for path, text in _leaves(arguments):
        for kind in kinds_in(text):
            found.append(SecretMatch(kind, path))
        if check_names:
            key = re.split(r"[.\[]", path)[-1]
            if (_SECRET_KEY_NAMES.search(key) and len(text) >= 16 and " " not in text.strip()
                    and entropy(text) >= 3.5):
                found.append(SecretMatch("credential_argument", path))
    return found


def redact(text: str) -> tuple[str, list[str]]:
    """Replace every recognised secret in ``text`` with a placeholder; return the kinds."""
    kinds: list[str] = []
    for kind, pattern in _PATTERNS:
        text, n = pattern.subn(f"[REDACTED:{kind}]", text)
        if n:
            kinds.append(kind)
    cards = list(_cards(text))
    for m in reversed(cards):
        text = text[: m.start()] + "[REDACTED:payment_card]" + text[m.end():]
    if cards:
        kinds.append("payment_card")
    for m in reversed(list(_B64.finditer(text))[:50]):
        views = list(_decoded_views(m.group(0), limit=1))
        if views and kinds_in(views[0], decode=False):
            text = text[: m.start()] + "[REDACTED:encoded_secret]" + text[m.end():]
            if "encoded_secret" not in kinds:
                kinds.append("encoded_secret")
    return text, kinds
