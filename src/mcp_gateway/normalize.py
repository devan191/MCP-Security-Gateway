"""Text normalisation shared by the scanner, the policy engine and the guards.

Attackers hide instructions and bypass filters with text that *looks* the same to a
person or a model but not to a regex: invisible characters, compatibility forms
(full-width letters), look-alike letters from other scripts, terminal escape codes,
URL encoding and Windows path separators. Every check in the gateway matches against
the normalised forms produced here as well as the original text.
"""

from __future__ import annotations

import posixpath
import re
import unicodedata
from urllib.parse import unquote

ZERO_WIDTH = re.compile("[​-‏⁠-⁤﻿­᠎͏؜]")
BIDI = re.compile("[‪-‮⁦-⁩]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
VARIATION_SELECTORS = re.compile("[︀-️\U000e0100-\U000e01ef]")
# CSI/OSC escape sequences that a terminal (or a log viewer) would interpret.
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]{0,512}(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Letters from Cyrillic, Greek and other scripts that are commonly used as
# look-alikes for Latin letters. Folding them lets "іgnоrе" (Cyrillic i and o)
# match "ignore". The table is deliberately small: only unambiguous look-alikes.
_CONFUSABLES = str.maketrans({
    # Cyrillic lower case
    "а": "a", "в": "b", "е": "e", "ё": "e", "г": "r", "һ": "h", "і": "i", "ї": "i",
    "ј": "j", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "ѕ": "s",
    "т": "t", "у": "y", "х": "x", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ь": "b", "п": "n",
    # Cyrillic upper case
    "А": "A", "В": "B", "Е": "E", "Ё": "E", "Н": "H", "І": "I", "Ї": "I", "Ј": "J",
    "К": "K", "М": "M", "О": "O", "Р": "P", "С": "C", "Ѕ": "S", "Т": "T", "У": "Y",
    "Х": "X", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ν": "v", "ι": "i", "κ": "k",
    "χ": "x", "ε": "e", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # Latin look-alikes outside ASCII that NFKC keeps
    "ı": "i", "ȷ": "j", "ɑ": "a", "ɡ": "g", "ɩ": "i", "ʟ": "L", "ɴ": "N",
})


def strip_invisible(text: str) -> str:
    """Remove characters that render as nothing (or reorder text) but survive copy-paste."""
    text = ZERO_WIDTH.sub("", text)
    text = BIDI.sub("", text)
    text = TAG_CHARS.sub("", text)
    text = VARIATION_SELECTORS.sub("", text)
    return text


def fold(text: str) -> str:
    """The form rules match against: visible text only, compatibility-normalised, Latin-folded.

    ANSI escapes and control characters become spaces so they can't glue words together
    or split them apart.
    """
    text = ANSI.sub(" ", text)
    text = strip_invisible(text)
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_CONFUSABLES)
    return _CONTROL.sub(" ", text)


def has_mixed_script_word(text: str) -> str | None:
    """Return a word that mixes Latin with Cyrillic or Greek letters, if any.

    Real prose almost never does this inside one word; homoglyph attacks always do.
    """
    word: str
    for word in re.findall(r"\w{3,}", text):
        scripts = set()
        for ch in word:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if name.startswith("LATIN"):
                scripts.add("latin")
            elif name.startswith("CYRILLIC"):
                scripts.add("cyrillic")
            elif name.startswith("GREEK"):
                scripts.add("greek")
        if "latin" in scripts and len(scripts) > 1:
            return word
    return None


def _url_decode(text: str, rounds: int = 3) -> str:
    for _ in range(rounds):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def argument_variants(value: str, max_len: int = 100_000, *, lowercase: bool = True) -> list[str]:
    """Forms of an argument value that a filter should check, the original first.

    A rule such as ``(^|/)\\.\\.(/|$)`` written for ``../`` is otherwise bypassed by
    ``..\\``, ``%2e%2e/``, full-width dots or ``/./etc`` tricks. Each variant is a
    plausible reading of the value by the program that finally receives it.
    """
    value = value[:max_len]
    out: list[str] = [value]

    def add(v: str) -> None:
        if v not in out:
            out.append(v)

    folded = fold(value)
    add(folded)
    decoded = _url_decode(folded)
    add(decoded)
    slashed = decoded.replace("\\", "/")
    add(slashed)
    # Collapse "//", "/./" and resolve ".." the way a filesystem would. Keep the
    # unresolved form too, since the rule may be looking for the ".." itself.
    if "/" in slashed:
        squashed = re.sub(r"/{2,}", "/", slashed)
        add(squashed)
        if not re.match(r"^[a-z][a-z0-9+.-]*://", squashed, re.IGNORECASE):
            add(posixpath.normpath(squashed))
    if lowercase:
        add(slashed.strip().lower())
    return out
