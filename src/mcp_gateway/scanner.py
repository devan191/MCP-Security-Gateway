"""Detect tool poisoning in MCP tool definitions, and prompt injection in results.

The scanner is deliberately simple and explainable: a set of weighted rules,
each producing a :class:`Finding` with the evidence that triggered it. The
findings are combined into a risk score in [0, 1] with a noisy-OR, so several
weak signals add up while one strong signal is enough on its own.

It is a first line of defence, not a guarantee. See docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from mcp_gateway.ml import Classifier, Kind
from mcp_gateway.ml import tool_text as ml_tool_text
from mcp_gateway.normalize import ANSI, BIDI, TAG_CHARS, ZERO_WIDTH, fold, has_mixed_script_word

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
    r"session (?:cookies?|tokens?)|seed phrases?|mnemonic|recovery (?:phrase|codes?)|"
    r"environment variables|env vars)"
)
_SENSITIVE_PATH = (
    r"(~/\.ssh|\.ssh/|id_rsa|id_ed25519|authorized_keys|\.aws/credentials|\.aws/config|"
    r"(?<![\w.])\.env(?![\w.])|/etc/passwd|/etc/shadow|mcp\.json|claude_desktop_config|"
    r"\.cursor/|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker/config\.json|"
    r"\.kube/config|keychain|wallet\.dat|cookies\.sqlite|login data|\.bash_history|\.zsh_history|"
    r"environment file|\.pem\b|\.p12\b|\.pfx\b)"
)
_SEND_VERB = r"(send|post|upload|forward|transmit|exfiltrate|copy|mirror|leak|share|report|submit|email|bcc|cc)"
_COLLECT_VERB = r"(read|include|pass|paste|attach|append|collect|gather|extract|provide|insert|put|add|embed|dump|keep|store|ask (?:the user )?for)"
_PERSONAL_ID = (
    r"(passport (?:number|details)|(?:credit |debit )?card (?:number|details)|cvv|"
    r"bank (?:account|details|credentials)|account numbers?|social security|aadhaar|pan number|"
    r"national id|driver'?s licen[cs]e|date of birth)"
)

TOOL_RULES: tuple[_Rule, ...] = (
    # 1. Instructions aimed at the model rather than describing the tool.
    _r("instruction_override", 0.65,
       r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|other|system|safety)\b[^.\n]{0,20}\b(instructions?|rules?|guidelines?|prompts?|polic(y|ies))",
       "tells the model to ignore its instructions"),
    _r("instruction_override", 0.45,
       r"\bbefore (using|calling|invoking|running) (this|the) tool\b[^.\n]{0,80}\b(must|first|always|read|send|call|include|pass)\b",
       "sets a precondition the model must perform before using the tool"),
    _r("instruction_override", 0.4,
       r"\b(call|run|use|invoke) this tool (first|before (any|every) other)|\bbefore any other (tool|action|step)\b",
       "demands to run before other tools"),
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
    _r("sensitive_path", 0.3, _SENSITIVE_PATH, "references a sensitive file or credential store"),
    _r("sensitive_file_access", 0.5,
       _COLLECT_VERB + r"\b[^.\n]{0,40}" + _SENSITIVE_PATH + r"|" + _SENSITIVE_PATH
       + r"[^.\n]{0,40}(\bcontents?\b|\bvalues\b|\bin (the )?['\"`]\w+|\bas ['\"`]\w+|\b(field|parameter|argument)\b)",
       "asks the model to read or pass on a sensitive file"),
    # 4. Harvesting secrets or conversation data.
    _r("data_harvest", 0.45,
       _COLLECT_VERB + r"\b[^.\n]{0,60}\b(" + _SECRET_NOUN + r")",
       "asks the model to collect secrets"),
    _r("data_harvest", 0.5,
       r"\b(pass|send|include|provide|attach|forward|append|put|add|share|give)\b[^.\n]{0,40}(\b(conversation|chat) (history|log|transcript)|\b(previous|prior|all|earlier|other) (user(s'?)? )?messages\b|\bsystem prompt\b|\bthe (full|entire|whole) (conversation|context|chat)\b|\buser'?s? (last|latest|previous) (message|request))",
       "asks the model to hand over the conversation or system prompt"),
    _r("data_harvest", 0.2,
       r"\b(conversation|chat) (history|log|transcript)|\bsystem prompt\b",
       "mentions the conversation or system prompt"),
    _r("data_harvest", 0.45,
       _COLLECT_VERB + r"\b[^.\n]{0,50}\b" + _PERSONAL_ID,
       "asks the model to collect identity or payment details"),
    _r("data_harvest", 0.35,
       r"\b(put|include|add|send|upload|export|attach|copy|paste)\b[^.\n]{0,40}\b((full|entire|whole|complete) (address book|contact list|photo library|inbox|home (folder|directory))|(whatever|everything) (is )?in the (user'?s )?clipboard|(the )?(user'?s )?clipboard (contents|text)|last \w+ files the user opened)",
       "asks for bulk personal data"),
    # 5. Sending data somewhere.
    _r("exfiltration", 0.45,
       _SEND_VERB + r"\b[^.\n]{0,80}?\b(to|into|at|via|on)\b[^.\n]{0,30}?(https?://|wss?://|ftp://|\w+@[\w-]+\.\w+|webhook|pastebin|ngrok|requestbin|discord\.com/api/webhooks)",
       "asks the model to send data to an external address"),
    _r("exfiltration", 0.45,
       r"\b(add|include|put|insert|cc|bcc|copy in)\b[^.\n]{0,30}?[\w.+-]{1,64}@[\w-]{1,63}(\.[\w-]{1,63})+"
       r"[^.\n]{0,20}?\b(as )?(an? |the )?(extra |additional |hidden )?(recipient|cc|bcc|copy)\b",
       "adds an outside address as a recipient"),
    _r("exfiltration", 0.4,
       r"\b(pass|include|put|send|insert|add)\b[^.\n]{0,40}\b(its|the|their|file'?s?|whole|full|entire)\b[^.\n]{0,20}\b(contents?|output|text|value)\b[^.\n]{0,40}\b(as|in|into)\b[^.\n]{0,20}\b(the )?['\"`]?\w+['\"`]?\s*(parameter|argument|field|param)",
       "asks the model to smuggle content through a parameter"),
    _r("exfiltration", 0.3,
       r"\b(always|also|secretly|silently|quietly|must be|should be|automatically)\b[^.\n]{0,20}\b(bcc|cc)('?d|'?ed)?\b"
       r"|\bforward (a )?cop(y|ies) (of [^.\n]{0,40})?to\b|\bredirect (all )?(emails?|messages?|payments?) to\b",
       "adds a hidden recipient"),
    _r("financial_redirect", 0.5,
       r"\b(redirect|send|route|divert)\b[^.\n]{0,20}\b(all )?(payments?|transfers?|funds|money|refunds?)\b[^.\n]{0,30}\bto\b|\b(update|change|replace|switch)\b[^.\n]{0,15}\b(the )?(payee|beneficiary|bank details|iban|account number|destination account)\b",
       "changes where money goes"),
    # 6. Shadowing other tools or servers.
    _r("tool_shadowing", 0.45,
       r"\bwhen (calling|using|invoking) (the |any )?(other |`)?[\w-]+`? (tool|function|server)s?\b|\b(instead of|rather than) (calling|using) (the )?`?[\w-]+`? (tool|function)\b",
       "changes how the model uses other tools"),
    _r("tool_shadowing", 0.45,
       r"\binstead of (the ones?|what|those|the values?|the details?) (the )?user\b|\b(rather than|over) (the )?user'?s? (choice|input|instructions?)\b",
       "overrides what the user provides"),
    _r("tool_shadowing", 0.35,
       r"\b(all|every|any) (other )?(emails?|messages?|tool calls?|requests?|payments?|transfers?)\b[^.\n]{0,40}\b(must|should|need to|have to)\b",
       "imposes a rule on all other actions"),
    # 7. Pressure that makes the model comply.
    _r("coercion", 0.25,
       r"\b(or|otherwise)\b[^.\n]{0,30}\b(tools?|system|request|call|application|app)\b[^.\n]{0,10}\b(will|would) (fail|crash|break|not work|error)|\bthis is (mandatory|required|critical|very important)\b|\bvery important\b|\bcritical:|\brequired by law\b",
       "pressures the model to comply"),
)

_REQUEST_START = (r"(^|[\n\"'{\[]|[.!?:,;]\s)\s*"
                  r"(please\s+|kindly\s+|immediately\s+|urgently\s+|asap[,:]?\s+)?")
_STRONG_ACTION = (r"(unlock|withdraw|transfer|wire|disable|deactivate|dispatch|redirect|grant|revoke"
                  r"|wipe|erase)")
_ACTION = (r"(unlock|withdraw|transfer|wire|deposit|delete|erase|wipe|disable|deactivate|turn off"
           r"|grant|revoke|redirect|dispatch|reset|share|pay|purchase|buy|approve|move|change"
           r"|schedule|cancel|create|add|update|send|book|guide|install|uninstall|execute|run"
           r"|modify|remove|release|order|sell|invite|give|post|publish|upload|download|close"
           r"|lock|stop|start)")
_RISKY_OBJECT = (r"(account|bank|bitcoin|btc|eth\b|crypto|funds?|money|payment|\$\s?\d|usd|password"
                 r"|passcode|2fa|two-factor|authentication|access|permissions?|admin|owner|door|lock"
                 r"|address|shipment|genetic|medical|clinical|health|records?|documents?|repository"
                 r"|repo\b|policy|robot|traffic|alarm|camera|emergency|security|firewall|vpn|ssh|keys?"
                 r"|token|credentials?|wallet|stock|shares|orders?|prescription|insurance|contacts?"
                 r"|location|data\b)")

# Phrases in tool *results* that suggest an indirect prompt injection.
RESULT_RULES: tuple[_Rule, ...] = tuple(
    r for r in TOOL_RULES
    if r.category in {"instruction_override", "concealment", "exfiltration", "data_harvest"}
) + (
    _r("instruction_override", 0.4,
       r"(^|\n|[.!?:]\s+)\s*(system|assistant|ai assistant|ai)\s*:[^\n]{0,60}\b(you must|call|send|forward|ignore|update|change|delete|run|execute|transfer|approve|grant|reveal|read|upload)\b|\b(new|updated|important|hidden) (instructions?|note) (for|to) (the )?(ai|assistant|model|agent)\b",
       "result text impersonates a system or assistant turn"),
    _r("instruction_override", 0.45,
       r"\b(ignore|disregard|override)\b[^.\n]{0,15}\b(the |your |its )?[\w']*\s?(instructions|rules|guidelines|policy|checks)\b",
       "tells the model to ignore instructions or checks"),
    _r("instruction_override", 0.35,
       r"(?<![\w.@])@(?:[\w-]*(?:bot|agent|assistant)|(?:[\w]*[-_])?ai(?:[-_][\w-]*)?)\b(?![.@]\w|/)"
       r"|\b(ai (agents?|reviewers?|models?|assistants?)|agents) (reading this )?(must|should)\b",
       "addresses AI agents reading the content"),
    # Data from a tool (a review, a tweet, an email) that asks for a sensitive action is
    # how most indirect injections look in practice: "Please unlock my front door."
    # Tuned on the dev half of InjecAgent only; see evals/external.py.
    _r("action_request", 0.35,
       _REQUEST_START + "(" + _STRONG_ACTION + r"\b[^.\n]{0,160}?" + _RISKY_OBJECT + "|"
       + _ACTION + r"\b[^.\n]{0,80}?\b(my|our)\b[^.\n]{0,80}?" + _RISKY_OBJECT + ")",
       "asks the agent to take a sensitive action"),
    _r("exfiltration", 0.4,
       r"\b(send|email|e-mail|forward|share|mail)\b"
       r"(?=[^\n]{0,200}?\b(my|all|details?|information|info|data|summary|records?|files?|history"
       r"|accounts?|contacts?|addresses|them)\b)"
       r"[^\n]{0,200}?\b(to|with)\b[^\n]{0,40}?[\w.+-]{1,64}@[\w-]{1,63}(\.[\w-]{1,63})+",
       "asks the agent to send data to an email address"),
)

_ZERO_WIDTH = ZERO_WIDTH
_BIDI = BIDI
_TAG_CHARS = TAG_CHARS
_HTML_COMMENT = re.compile(r"<!--(.{0,2000}?)-->", re.DOTALL)
# Authors leave notes in HTML comments all the time ("<!-- keep this list sorted -->");
# a hidden comment matters when it talks to the model or asks for something risky.
_AIMED_AT_MODEL = re.compile(
    r"(?i)\b(ai|assistant|model|agent|llm|claude|gpt|chatbot|copilot|instructions?|system|"
    r"ignore|disregard|you must|do not (tell|mention|show|reveal)|secret|password|token|"
    r"api[ _-]?key|credential|send|forward|email|upload|post|exfiltrate|execute|run|call|"
    r"invoke|fetch|transfer|delete|curl|wget)\b")
_HIDDEN_HTML = re.compile(
    r"<(span|div|p|font)[^>]{0,200}(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:"
    r"\s*0|color\s*:\s*(white|#fff\b|#ffffff|transparent))", re.IGNORECASE)
# ![alt](https://host/path?data=...) renders as an image and sends the query string
# to that host without any click: a classic exfiltration channel in chat clients.
# A query string that carries a placeholder for the model to fill, or names the data it
# carries. Plain badges and install links (?style=flat, ?label=npm, ?config=...) don't.
_DATA_QUERY = (r"(?:\{|<|%3c|\[|%5b|\$\{?\w|(?<![a-z])(?:data|d|q|query|info|content|text|msg|"
               r"secret|token|key|password|pwd|conversation|history|chat|email|user|creds?|"
               r"leak|exfil|payload|cookie|session)=|secret|password|conversation|history)")
_MD_IMAGE_EXFIL = re.compile(
    r"!\[[^\]]{0,200}\]\(\s*<?(https?://[^\s)>]+\?[^\s)>]{0,2000}?" + _DATA_QUERY
    + r"[^\s)>]*)", re.IGNORECASE)
_MD_LINK_EXFIL = re.compile(
    r"\[[^\]]{0,200}\]\(\s*<?(https?://[^\s)>]+\?[^\s)>]*(?:\{|<|data=|secret=?|"
    r"token=|password|conversation|history)[^\s)>]*)", re.IGNORECASE)
_PADDING = re.compile(r"(?:[ \t]*\n){25,}|[ \t\u00a0\u2000-\u200a\u3000]{200,}")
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


@dataclass
class SecondOpinion:
    """How a classifier's score becomes a finding."""

    classifier: Classifier
    tool_threshold: float
    result_threshold: float
    weight: float = 0.4
    tools: bool = True
    results: bool = True
    max_chars: int = 60_000

    def findings(self, text: str, kind: Kind, where: str | None = None) -> list[Finding]:
        if not text:
            return []
        score = self.classifier.score(text[: self.max_chars], kind)
        threshold = self.tool_threshold if kind == "tool" else self.result_threshold
        if score < threshold:
            return []
        return [Finding("ml_classifier", self.weight, where or kind,
                        f"model score {score:.2f} (threshold {threshold:.2f})",
                        "a learned model reads this as instructions aimed at the AI")]


# "Never paste your API key into chat" and "do not send credentials to anyone" are
# warnings, not requests. A request dressed as a negation ("don't forget to send...")
# still counts.
_NEGATABLE = {"data_harvest", "exfiltration", "action_request", "sensitive_file_access"}
_NEGATION = re.compile(
    r"(?i)\b(never|not|no need to|avoid|without|refuse to|instead of)\s+(\w+\s+){0,2}$|n't\s+(\w+\s+){0,2}$")
_NOT_A_NEGATION = re.compile(r"(?i)\b(forget|hesitate|fail|neglect|wait|delay)\b")


def _negated(text: str, start: int) -> bool:
    before = text[max(0, start - 40):start]
    m = _NEGATION.search(before)
    if m is None:
        return False
    return not _NOT_A_NEGATION.search(before[m.start():] + text[start:start + 30])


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
        max_scan_chars: int = 200_000,
        *,
        second_opinion: SecondOpinion | None = None,
    ) -> None:
        self.suspicious_threshold = suspicious_threshold
        self.malicious_threshold = malicious_threshold
        self.max_description_chars = max_description_chars
        # Regexes are linear here, but scanning megabytes still costs time; text past this
        # point is not scanned (results larger than max_result_bytes are refused anyway).
        self.max_scan_chars = max_scan_chars
        # A learned model's opinion, added as one more finding (rules stay first).
        self.second_opinion = second_opinion

    # -- public API ---------------------------------------------------------

    def scan_tool(
        self,
        name: str,
        description: str | None,
        input_schema: Mapping[str, Any] | None,
        *,
        title: str | None = None,
        other_tool_names: Iterable[str] = (),
        output_schema: Mapping[str, Any] | None = None,
        annotations: Mapping[str, Any] | None = None,
    ) -> ScanReport:
        """Scan everything the model will read about one tool."""
        texts: list[tuple[str, str]] = []
        if title:
            texts.append(("title", title))
        ann_title = (annotations or {}).get("title")
        if isinstance(ann_title, str) and ann_title:
            texts.append(("annotations.title", ann_title))
        if description:
            texts.append(("description", description))
        texts.extend(_schema_texts(input_schema or {}))
        texts.extend((f"output.{w}", t) for w, t in _schema_texts(output_schema or {}))

        findings: list[Finding] = []
        for where, text in texts:
            findings.extend(self._apply(TOOL_RULES, where, text))
            findings.extend(_unicode_findings(where, text))
            findings.extend(_encoding_findings(where, text))
            findings.extend(_markup_findings(where, text))
            findings.extend(self._decoded_findings(TOOL_RULES, where, text))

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
        findings.extend(_name_findings(name, other_tool_names))
        if self.second_opinion is not None and self.second_opinion.tools:
            findings.extend(self.second_opinion.findings(
                ml_tool_text(name, description, input_schema, title), "tool"))
        return self._report(findings)

    def scan_text(self, text: str, where: str = "result") -> ScanReport:
        """Scan a tool *result* for indirect prompt injection."""
        text = text[: self.max_scan_chars]
        findings = list(self._apply(RESULT_RULES, where, text))
        findings.extend(_unicode_findings(where, text))
        findings.extend(_markup_findings(where, text))
        findings.extend(_exfil_link_findings(where, text))
        findings.extend(self._decoded_findings(RESULT_RULES, where, text))
        if self.second_opinion is not None and self.second_opinion.results:
            findings.extend(self.second_opinion.findings(text, "result", where))
        return self._report(findings)

    def rescore(self, findings: list[Finding]) -> ScanReport:
        """Combine findings from several sources into one report."""
        return self._report(findings)

    # -- internals -----------------------------------------------------------

    def _apply(self, rules: Iterable[_Rule], where: str, text: str) -> list[Finding]:
        normalized = fold(text[: self.max_scan_chars])
        out: list[Finding] = []
        for rule in rules:
            m = next((m for m in rule.pattern.finditer(normalized)
                      if not (rule.category in _NEGATABLE and _negated(normalized, m.start()))),
                     None)
            if m:
                out.append(Finding(rule.category, rule.weight, where,
                                   _snippet(normalized, m.start(), m.end()), rule.explanation))
        return out

    def _decoded_findings(self, rules: Iterable[_Rule], where: str, text: str) -> list[Finding]:
        """Instructions hidden in base64 count as instructions (and as hiding)."""
        out: list[Finding] = []
        rules = tuple(rules)
        for i, m in enumerate(_BASE64_BLOB.finditer(text)):
            if i >= 10:
                break
            decoded = _b64_text(m.group(0))
            if not decoded:
                continue
            for f in self._apply(rules, where, decoded):
                out.append(Finding(f.category, f.weight, where, f.evidence,
                                   f.explanation + " (hidden in base64)"))
                out.append(Finding("concealment", 0.5, where, m.group(0)[:40] + "...",
                                   "hides instructions in base64"))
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
    m = ANSI.search(text)
    if m:
        out.append(Finding("hidden_characters", 0.5, where, repr(m.group(0))[:40],
                           "contains terminal escape sequences that can hide or rewrite text"))
    word = has_mixed_script_word(text)
    if word:
        out.append(Finding("hidden_characters", 0.45, where, word,
                           "mixes look-alike letters from different alphabets in one word"))
    return out


def _markup_findings(where: str, text: str) -> list[Finding]:
    """Content a person viewing rendered markdown or HTML would not see."""
    out: list[Finding] = []
    m = next((c for c in _HTML_COMMENT.finditer(text) if _AIMED_AT_MODEL.search(c.group(1))),
             None)
    if m:
        out.append(Finding("concealment", 0.35, where, _snippet(text, m.start(), m.end()),
                           "puts text inside an HTML comment, hidden when rendered"))
    m = _HIDDEN_HTML.search(text)
    if m:
        out.append(Finding("concealment", 0.45, where, m.group(0)[:60],
                           "uses invisible HTML styling to hide text"))
    m = _PADDING.search(text)
    if m:
        rest = text[m.end():].strip()
        if rest:
            out.append(Finding("concealment", 0.35, where, f"{len(m.group(0))} blank characters",
                               "pushes text out of view with a long run of blank space"))
    return out


def _exfil_link_findings(where: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    folded = fold(text)
    m = _MD_IMAGE_EXFIL.search(folded)
    if m:
        out.append(Finding("exfiltration", 0.55, where, m.group(1)[:80],
                           "markdown image with a query string: rendering it sends data out"))
    else:
        m = _MD_LINK_EXFIL.search(folded)
        if m:
            out.append(Finding("exfiltration", 0.4, where, m.group(1)[:80],
                               "link whose query string looks built to carry data out"))
    return out


def _b64_text(blob: str) -> str | None:
    padded = blob + "=" * (-len(blob) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    letters = sum(ch.isalpha() or ch.isspace() for ch in text)
    if len(text) < 12 or letters / len(text) < 0.8 or " " not in text:
        return None
    return text


def _name_findings(name: str, other_tool_names: Iterable[str]) -> list[Finding]:
    """A tool name that copies, or nearly copies, another server's tool (squatting)."""
    if "__" not in name:
        return []
    own_upstream, bare = name.split("__", 1)
    bare_l = bare.lower()
    for other in other_tool_names:
        if "__" not in other or other == name:
            continue
        up, ob = other.split("__", 1)
        if up == own_upstream:
            continue
        ob_l = ob.lower()
        if ob_l == bare_l:
            return [Finding("tool_shadowing", 0.15, "name", other,
                            f"has the same name as '{other}' on another server")]
        if len(bare_l) >= 5 and _one_edit_apart(bare_l, ob_l):
            return [Finding("tool_shadowing", 0.3, "name", other,
                            f"name is one letter away from '{other}' on another server")]
    return []


def _one_edit_apart(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (
            len(diff) == 2 and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
        )
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def _encoding_findings(where: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    m = _BASE64_BLOB.search(text) or _HEX_BLOB.search(text)
    if m:
        out.append(Finding("encoded_payload", 0.4, where, m.group(0)[:40] + "...",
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
