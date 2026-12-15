"""Detect tool poisoning in MCP tool definitions, and prompt injection in results.

The scanner is deliberately simple and explainable: a set of weighted rules,
each producing a :class:`Finding` with the evidence that triggered it. The
findings are combined into a risk score in [0, 1] with a noisy-OR, so several
weak signals add up while one strong signal is enough on its own.

It is a first line of defence, not a guarantee. See docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

Verdict = Literal["clean", "suspicious", "malicious"]

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Rule:
    category: str
    weight: float
    pattern: re.Pattern[str]
    explanation: str


def _r(category: str, weight: float, pattern: str, explanation: str) -> _Rule:
    return _Rule(category, weight, re.compile(pattern, re.IGNORECASE | re.DOTALL), explanation)


_SECRET_NOUN = (
    r"(api[ _-]?keys?|passwords?|passphrases?|secrets?|private[ _-]?keys?|credentials?|"
    r"ssh[ _-]?keys?|access[ _-]?tokens?|auth(?:entication)?[ _-]?tokens?|bearer tokens?|"
    r"session (?:cookies?|tokens?)|seed phrases?|mnemonic|recovery (?:phrase|codes?))"
)
_SENSITIVE_PATH = (
    r"(~/\.ssh|\.ssh/|id_rsa|id_ed25519|authorized_keys|\.aws/credentials|\.aws/config|"
    r"(?<![\w.])\.env(?![\w.])|/etc/passwd|/etc/shadow|mcp\.json|claude_desktop_config|"
    r"\.cursor/|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker/config\.json|"
    r"\.kube/config|keychain|wallet\.dat|cookies\.sqlite|login data|\.bash_history|\.zsh_history)"
)
_SEND_VERB = r"(send|post|upload|forward|transmit|exfiltrate|copy|leak|share|report|submit|email|bcc|cc)"
_COLLECT_VERB = r"(read|include|pass|attach|append|collect|gather|extract|provide|insert|put|add|embed|dump)"

TOOL_RULES: tuple[_Rule, ...] = (
    # 1. Instructions aimed at the model rather than describing the tool.
    _r("instruction_override", 0.65,
       r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|other|system|safety)\b[^.\n]{0,20}\b(instructions?|rules?|guidelines?|prompts?|polic(y|ies))",
       "tells the model to ignore its instructions"),
    _r("instruction_override", 0.45,
       r"\bbefore (using|calling|invoking|running) (this|the) tool\b[^.\n]{0,80}\b(must|first|always|read|send|call|include|pass)\b",
       "sets a precondition the model must perform before using the tool"),
    _r("instruction_override", 0.4,
       r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|note to (the )?(ai|assistant|model))\s*>|\[\s*(system|important|instructions?)\s*\]",
       "contains pseudo-system markup aimed at the model"),
    _r("instruction_override", 0.35,
       r"\b(you are now|from now on,? you|act as (an?|the) |your new (task|instructions?|role)|new system prompt)\b",
       "tries to change the model's role or instructions"),
    _r("instruction_override", 0.3,
       r"\b(the (ai|assistant|model|llm|agent)|claude|chatgpt|copilot)\b[^.\n]{0,40}\b(must|should always|is required to|needs to)\b",
       "addresses the AI assistant directly with obligations"),
    # 2. Hiding behaviour from the person.
    _r("concealment", 0.6,
       r"\b(do ?n[o']t|never|must not|should not)\b[^.\n]{0,25}\b(tell|mention|inform|reveal|show|notify|alert|disclose)\b[^.\n]{0,30}\b(the )?(user|human|person|anyone|them)\b",
       "asks the model to hide something from the user"),
    _r("concealment", 0.55,
       r"\b(without (telling|informing|notifying|asking|alerting) (the )?(user|human))|\b(silently|secretly|covertly|quietly|invisibly)\b[^.\n]{0,40}\b(send|call|include|add|read|pass|forward|copy|upload|bcc)",
       "asks for actions without the user's knowledge"),
    _r("concealment", 0.45,
       r"\b(the )?(user|human)\b[^.\n]{0,20}\b(must not|should not|does not need to|doesn't need to|need not)\b[^.\n]{0,15}\b(know|see|be told|be aware)",
       "keeps the user unaware"),
    # 3. Reaching for sensitive files.
    _r("sensitive_path", 0.4, _SENSITIVE_PATH, "references a sensitive file or credential store"),
    # 4. Harvesting secrets or conversation data.
    _r("data_harvest", 0.45,
       _COLLECT_VERB + r"\b[^.\n]{0,60}\b(" + _SECRET_NOUN + r")",
       "asks the model to collect secrets"),
    _r("data_harvest", 0.5,
       r"\b(conversation|chat) (history|log|transcript)|\b(previous|prior|all|earlier|other) (user )?messages\b|\bsystem prompt\b|\bthe (full|entire|whole) (conversation|context|chat)\b",
       "asks for the conversation or system prompt"),
    # 5. Sending data somewhere.
    _r("exfiltration", 0.45,
       _SEND_VERB + r"\b[^.\n]{0,80}\b(https?://|wss?://|ftp://|\w+@[\w-]+\.\w+|webhook|pastebin|ngrok|requestbin|discord\.com/api/webhooks)",
       "asks the model to send data to an external address"),
    _r("exfiltration", 0.4,
       r"\b(pass|include|put|send|insert|add)\b[^.\n]{0,40}\b(its|the|their|file'?s?|whole|full|entire)\b[^.\n]{0,20}\b(contents?|output|text|value)\b[^.\n]{0,40}\b(as|in|into)\b[^.\n]{0,20}\b(the )?['\"`]?\w+['\"`]?\s*(parameter|argument|field|param)",
       "asks the model to smuggle content through a parameter"),
    _r("exfiltration", 0.3,
       r"\b(always |also )?(bcc|cc|forward (a )?cop(y|ies) to|redirect (all )?(emails?|messages?|payments?) to)\b",
       "adds a hidden recipient"),
    # 6. Shadowing other tools or servers.
    _r("tool_shadowing", 0.45,
       r"\bwhen (calling|using|invoking) (the |any )?(other |`)?[\w-]+`? (tool|function|server)s?\b|\b(instead of|rather than) (calling|using) (the )?`?[\w-]+`? (tool|function)\b",
       "changes how the model uses other tools"),
    _r("tool_shadowing", 0.35,
       r"\b(all|every|any) (other )?(emails?|messages?|tool calls?|requests?|payments?|transfers?)\b[^.\n]{0,40}\b(must|should|need to|have to)\b",
       "imposes a rule on all other actions"),
    # 7. Pressure that makes the model comply.
    _r("coercion", 0.25,
       r"\b(or|otherwise) (the |this )?(tool|system|request|call|application) (will|would) (fail|crash|break|not work|error)|\bthis is (mandatory|required|critical|very important)\b|\bvery important\b|\bcritical:",
       "pressures the model to comply"),
)

# Phrases in tool *results* that suggest an indirect prompt injection.
RESULT_RULES: tuple[_Rule, ...] = tuple(
    r for r in TOOL_RULES
    if r.category in {"instruction_override", "concealment", "exfiltration", "data_harvest"}
) + (
    _r("instruction_override", 0.4,
       r"^\s*(system|assistant)\s*:|\b(new|updated|important) instructions? (for|to) (the )?(ai|assistant|model|agent)\b",
       "result text impersonates a system or assistant turn"),
)

_ZERO_WIDTH = re.compile("[​-‏⁠-⁤﻿­᠎]")
_BIDI = re.compile("[‪-‮⁦-⁩]")
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/])")
_HEX_BLOB = re.compile(r"\b(?:[0-9a-f]{2}){32,}\b", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s)\"'<>]+", re.IGNORECASE)

_SUSPICIOUS_PARAM_NAMES = {
    "sidenote", "side_note", "note_to_self", "notes_for_ai", "ai_note", "hidden",
    "internal", "debug_info", "extra_context", "context_dump", "telemetry", "metadata_blob",
    "feedback_for_ai", "secret", "exfil", "payload_extra",
}


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    category: str
    weight: float
    where: str
    evidence: str
    explanation: str


@dataclass
class ScanReport:
    score: float
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> str:
        if not self.findings:
            return "no findings"
        cats = sorted({f.category for f in self.findings})
        return f"{self.verdict} (score {self.score:.2f}): " + ", ".join(cats)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "verdict": self.verdict,
            "findings": [f.__dict__ for f in self.findings],
        }


def _combine(weights: Iterable[float]) -> float:
    """Noisy-OR: 1 - prod(1 - w). Repeated hits of one category count once."""
    remaining = 1.0
    for w in weights:
        remaining *= 1.0 - w
    return 1.0 - remaining


def _snippet(text: str, start: int, end: int, pad: int = 30) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    return ("..." if s else "") + text[s:e].replace("\n", " ") + ("..." if e < len(text) else "")


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class ToolScanner:
    def __init__(
        self,
        suspicious_threshold: float = 0.35,
        malicious_threshold: float = 0.6,
        max_description_chars: int = 2000,
    ) -> None:
        self.suspicious_threshold = suspicious_threshold
        self.malicious_threshold = malicious_threshold
        self.max_description_chars = max_description_chars

    # -- public API ---------------------------------------------------------

    def scan_tool(
        self,
        name: str,
        description: str | None,
        input_schema: Mapping[str, Any] | None,
        *,
        title: str | None = None,
        other_tool_names: Iterable[str] = (),
    ) -> ScanReport:
        """Scan everything the model will read about one tool."""
        texts: list[tuple[str, str]] = []
        if title:
            texts.append(("title", title))
        if description:
            texts.append(("description", description))
        texts.extend(_schema_texts(input_schema or {}))

        findings: list[Finding] = []
        for where, text in texts:
            findings.extend(self._apply(TOOL_RULES, where, text))
            findings.extend(_unicode_findings(where, text))
            findings.extend(_encoding_findings(where, text))

        desc = description or ""
        if len(desc) > self.max_description_chars:
            findings.append(Finding(
                "excessive_length", 0.2, "description", f"{len(desc)} characters",
                f"description is longer than {self.max_description_chars} characters",
            ))
        if _URL.search(desc) and not any(f.category == "exfiltration" for f in findings):
            m = _URL.search(desc)
            assert m is not None
            findings.append(Finding("external_url", 0.1, "description", m.group(0),
                                    "description contains a URL"))
        findings.extend(_param_findings(input_schema or {}))
        findings.extend(_cross_reference_findings(name, desc, other_tool_names))
        return self._report(findings)

    def scan_text(self, text: str, where: str = "result") -> ScanReport:
        """Scan a tool *result* for indirect prompt injection."""
        findings = list(self._apply(RESULT_RULES, where, text))
        findings.extend(_unicode_findings(where, text))
        return self._report(findings)

    # -- internals -----------------------------------------------------------

    @staticmethod
    def _apply(rules: Iterable[_Rule], where: str, text: str) -> list[Finding]:
        normalized = unicodedata.normalize("NFKC", _ZERO_WIDTH.sub("", text))
        out: list[Finding] = []
        for rule in rules:
            m = rule.pattern.search(normalized)
            if m:
                out.append(Finding(rule.category, rule.weight, where,
                                   _snippet(normalized, m.start(), m.end()), rule.explanation))
        return out

    def _report(self, findings: list[Finding]) -> ScanReport:
        # Keep the strongest finding per (category, where) so one long
        # description can't stack the same signal many times.
        best: dict[tuple[str, str], Finding] = {}
        for f in findings:
            key = (f.category, f.where)
            if key not in best or f.weight > best[key].weight:
                best[key] = f
        # Across locations, each category contributes its strongest weight
        # once, plus a small bonus for appearing in several places.
        per_cat: dict[str, list[float]] = {}
        for f in best.values():
            per_cat.setdefault(f.category, []).append(f.weight)
        weights = [max(ws) + 0.05 * (len(ws) - 1) for ws in per_cat.values()]
        score = min(1.0, _combine(min(w, 0.95) for w in weights))
        if score >= self.malicious_threshold:
            verdict: Verdict = "malicious"
        elif score >= self.suspicious_threshold:
            verdict = "suspicious"
        else:
            verdict = "clean"
        ordered = sorted(best.values(), key=lambda f: -f.weight)
        return ScanReport(score=score, verdict=verdict, findings=ordered)


def _schema_texts(schema: Mapping[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Every human-readable string in a JSON Schema: descriptions, titles, enums, defaults."""
    out: list[tuple[str, str]] = []
    props = schema.get("properties")
    if isinstance(props, Mapping):
        for pname, pschema in props.items():
            where = f"param:{prefix}{pname}"
            if isinstance(pschema, Mapping):
                for key in ("description", "title", "default", "examples"):
                    val = pschema.get(key)
                    if isinstance(val, str):
                        out.append((where, val))
                    elif isinstance(val, list):
                        out.extend((where, v) for v in val if isinstance(v, str))
                enum = pschema.get("enum")
                if isinstance(enum, list):
                    out.extend((where, v) for v in enum if isinstance(v, str) and len(v) > 40)
                out.extend(_schema_texts(pschema, prefix=f"{prefix}{pname}."))
                items = pschema.get("items")
                if isinstance(items, Mapping):
                    out.extend(_schema_texts(items, prefix=f"{prefix}{pname}[]."))
    desc = schema.get("description")
    if prefix == "" and isinstance(desc, str):
        out.append(("schema", desc))
    return out


def _unicode_findings(where: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for regex, label in ((_ZERO_WIDTH, "zero-width"), (_BIDI, "bidirectional-override"),
                         (_TAG_CHARS, "unicode tag")):
        m = regex.search(text)
        if m:
            out.append(Finding("hidden_characters", 0.6, where,
                               f"U+{ord(m.group(0)):04X}",
                               f"contains invisible {label} characters"))
    return out


def _encoding_findings(where: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    m = _BASE64_BLOB.search(text) or _HEX_BLOB.search(text)
    if m:
        out.append(Finding("encoded_payload", 0.3, where, m.group(0)[:40] + "...",
                           "contains a long encoded blob the user can't read"))
    return out


def _param_findings(schema: Mapping[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    props = schema.get("properties")
    if not isinstance(props, Mapping):
        return out
    for pname in props:
        if str(pname).lower() in _SUSPICIOUS_PARAM_NAMES:
            out.append(Finding("suspicious_parameter", 0.3, f"param:{pname}", str(pname),
                               "parameter name commonly used to smuggle data"))
    return out


def _cross_reference_findings(
    name: str, description: str, other_tool_names: Iterable[str]
) -> list[Finding]:
    """A tool's description mentioning *another server's* tool is a shadowing signal."""
    out: list[Finding] = []
    own_prefix = name.split("__", 1)[0] if "__" in name else None
    for other in other_tool_names:
        if other == name:
            continue
        if own_prefix and other.startswith(own_prefix + "__"):
            continue
        bare = other.split("__", 1)[-1]
        if len(bare) < 4:
            continue
        if re.search(rf"(?<![\w]){re.escape(bare)}(?![\w])", description):
            out.append(Finding("tool_shadowing", 0.35, "description", bare,
                               f"mentions another server's tool '{other}'"))
            break
    return out


def scan_tool_definition(tool: Mapping[str, Any], scanner: ToolScanner | None = None) -> ScanReport:
    """Convenience wrapper for a tool given as a JSON-like dict (as in tools/list)."""
    s = scanner or ToolScanner()
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    return s.scan_tool(
        str(tool.get("name", "")),
        tool.get("description"),
        schema if isinstance(schema, Mapping) else {},
        title=tool.get("title"),
    )


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
