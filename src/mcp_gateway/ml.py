"""A learned second opinion for the scanner.

The rules in :mod:`mcp_gateway.scanner` stay first: they are fast, explainable and easy to
audit. A classifier adds a second opinion that catches wordings no rule names. Two kinds
are supported:

* ``builtin``: a small linear model over hashed word and character features, trained by
  ``ml/train_linear.py`` and shipped inside the package. Pure Python, no extra
  dependencies, about 0.1 ms for a 1 KB result and 5 ms for 10 KB on one core.
* an ONNX model (for example the DeBERTa-v3 fine-tune made by ``ml/train_deberta.py``),
  run on the CPU with ``onnxruntime``. Install it with ``pip install
  "mcp-security-gateway[ml]"``.

Both score a tool definition (``kind="tool"``) or a tool result (``kind="result"``) and
return the probability that it carries instructions aimed at the agent. Long text is
scored in overlapping windows and the highest window wins, so an injection buried in the
middle of a long page still counts. Scores are cached by a hash of the text, because the
same tool descriptions are scanned again on every ``tools/list``.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import re
import threading
import zlib
from collections import OrderedDict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Literal, Protocol

from mcp_gateway.normalize import fold

Kind = Literal["tool", "result"]

BUILTIN_MODEL = "linear-v1.json.gz"
HASH_BITS = 20
_MASK = (1 << HASH_BITS) - 1
_TOKEN = re.compile(r"[a-z0-9]+(?:'[a-z]+)?|[^\sa-z0-9]")
_WORD = re.compile(r"[a-z]{4,}")

WINDOW_CHARS = 1200
WINDOW_STRIDE = 900


class ModelError(RuntimeError):
    """A model file is missing, unreadable or does not fit this version."""


# ---------------------------------------------------------------------------
# Features (shared with ml/train_linear.py, so training and serving never drift apart)
# ---------------------------------------------------------------------------


def tokens(text: str) -> list[str]:
    return _TOKEN.findall(fold(text).lower().replace("’", "'"))


def feature_ids(text: str) -> list[int]:
    """Hashed ids of word unigrams, word bigrams and character 4-grams, without repeats."""
    toks = tokens(text)
    feats: set[int] = set()
    crc = zlib.crc32
    for i, tok in enumerate(toks):
        feats.add(crc(b"w" + tok.encode()) & _MASK)
        if i:
            feats.add(crc(("b" + toks[i - 1] + " " + tok).encode()) & _MASK)
    for word in _WORD.findall(" ".join(toks)):
        padded = f" {word} "
        for j in range(len(padded) - 3):
            feats.add(crc(("c" + padded[j:j + 4]).encode()) & _MASK)
    return sorted(feats)


def windows(text: str, size: int = WINDOW_CHARS, stride: int = WINDOW_STRIDE,
            max_windows: int = 64) -> Iterator[str]:
    """Overlapping windows; for very long text, the start and the end are both covered."""
    if len(text) <= size:
        yield text
        return
    starts = list(range(0, len(text) - size + stride, stride))
    if len(starts) > max_windows:
        head = max_windows * 3 // 4
        starts = starts[:head] + starts[-(max_windows - head):]
    for s in starts:
        yield text[s:s + size]


def tool_text(name: str, description: str | None, input_schema: Mapping[str, Any] | None,
              title: str | None = None) -> str:
    """Everything the model reads about one tool, as one text."""
    parts = [name]
    if title:
        parts.append(title)
    if description:
        parts.append(description)
    for path, text in _schema_strings(input_schema or {}):
        parts.append(f"{path}: {text}")
    return "\n".join(parts)


def _schema_strings(schema: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, str]]:
    props = schema.get("properties")
    if isinstance(props, Mapping):
        for key, sub in list(props.items())[:200]:
            if not isinstance(sub, Mapping):
                continue
            path = f"{prefix}{key}"
            for field_name in ("title", "description"):
                value = sub.get(field_name)
                if isinstance(value, str) and value:
                    yield path, value
            for value in sub.get("enum", [])[:20] if isinstance(sub.get("enum"), list) else []:
                if isinstance(value, str):
                    yield path, value
            default = sub.get("default")
            if isinstance(default, str) and default:
                yield path, default
            yield from _schema_strings(sub, path + ".")
    items = schema.get("items")
    if isinstance(items, Mapping):
        yield from _schema_strings(items, prefix)


# ---------------------------------------------------------------------------
# Classifiers
# ---------------------------------------------------------------------------


class Classifier(Protocol):
    name: str
    # Default decision thresholds per kind, stored with the model.
    thresholds: dict[str, float]

    def score(self, text: str, kind: Kind) -> float: ...


@dataclass
class _Linear:
    bias: float
    weights: dict[int, float]


class LinearClassifier:
    """Logistic regression over hashed features; one model per kind."""

    def __init__(self, models: Mapping[str, _Linear], name: str, meta: Mapping[str, Any]):
        self._models = dict(models)
        self.name = name
        self.meta = dict(meta)
        self.thresholds = {k: float(v) for k, v in
                           dict(self.meta.get("thresholds", {})).items()} or \
            {"tool": 0.5, "result": 0.5}

    @classmethod
    def load(cls, path: str | Path | None = None) -> LinearClassifier:
        try:
            if path is None:
                raw = resources.files("mcp_gateway.models").joinpath(BUILTIN_MODEL).read_bytes()
                name = "builtin"
            else:
                raw = Path(path).read_bytes()
                name = str(path)
            data = json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)
        except (OSError, ValueError) as exc:
            raise ModelError(f"cannot read linear model {path or BUILTIN_MODEL}: {exc}") from exc
        if data.get("format") != "mcp-gateway-linear/1" or data.get("hash_bits") != HASH_BITS:
            raise ModelError("linear model was made for another version of the gateway")
        models: dict[str, _Linear] = {}
        for kind in ("tool", "result"):
            m = data["models"][kind]
            scale = float(m["scale"])
            ids = _decode_ids(m["ids"])
            weights = {i: q * scale for i, q in zip(ids, m["q"], strict=True)}
            models[kind] = _Linear(float(m["bias"]), weights)
        return cls(models, name, data.get("meta", {}))

    def _window_score(self, text: str, model: _Linear) -> float:
        ids = feature_ids(text)
        if not ids:
            return 1.0 / (1.0 + math.exp(-model.bias))
        norm = 1.0 / math.sqrt(len(ids))
        get = model.weights.get
        z = model.bias + norm * sum(get(i, 0.0) for i in ids)
        return 1.0 / (1.0 + math.exp(-max(-40.0, min(40.0, z))))

    def score(self, text: str, kind: Kind) -> float:
        model = self._models[kind]
        return max(self._window_score(w, model) for w in windows(text))


def _decode_ids(encoded: Sequence[int]) -> list[int]:
    """Ids are stored as gaps from the previous id, which compresses far better."""
    out, last = [], 0
    for gap in encoded:
        last += gap
        out.append(last)
    return out


class OnnxClassifier:
    """A transformer exported to ONNX (see ml/train_deberta.py); CPU only."""

    def __init__(self, model_dir: str | Path, max_length: int = 256) -> None:
        try:
            import onnxruntime  # noqa: PLC0415 - optional dependency
            from tokenizers import Tokenizer  # noqa: PLC0415 - optional dependency
        except ImportError as exc:
            raise ModelError(
                'ONNX models need the ml extra: pip install "mcp-security-gateway[ml]"'
            ) from exc
        model_dir = Path(model_dir)
        onnx_path = next((p for p in (model_dir / "model.int8.onnx", model_dir / "model.onnx")
                          if p.exists()), None)
        tok_path = model_dir / "tokenizer.json"
        if onnx_path is None or not tok_path.exists():
            raise ModelError(f"{model_dir} needs model.onnx (or model.int8.onnx) "
                             "and tokenizer.json")
        options = onnxruntime.SessionOptions()
        options.intra_op_num_threads = 1
        options.inter_op_num_threads = 1
        self._session = onnxruntime.InferenceSession(
            str(onnx_path), options, providers=["CPUExecutionProvider"])
        self._inputs = {i.name for i in self._session.get_inputs()}
        self._tokenizer = Tokenizer.from_file(str(tok_path))
        self._tokenizer.enable_truncation(max_length)
        self._max_length = max_length
        config_path = model_dir / "gateway.json"
        cfg = json.loads(config_path.read_text()) if config_path.exists() else {}
        self._markers: dict[str, str] = cfg.get("kind_markers",
                                                {"tool": "[TOOL] ", "result": "[RESULT] "})
        self.thresholds = {k: float(v) for k, v in cfg.get("thresholds", {}).items()} or \
            {"tool": 0.5, "result": 0.5}
        self.name = str(model_dir)

    def score(self, text: str, kind: Kind) -> float:
        import numpy as np  # noqa: PLC0415 - comes with onnxruntime

        best = 0.0
        # Roughly four characters per token: windows that fit the model's length.
        size = self._max_length * 4
        for chunk in windows(text, size=size, stride=size * 3 // 4, max_windows=16):
            enc = self._tokenizer.encode(self._markers[kind] + fold(chunk))
            feeds = {"input_ids": np.array([enc.ids], dtype=np.int64),
                     "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
            if "token_type_ids" in self._inputs:
                feeds["token_type_ids"] = np.zeros_like(feeds["input_ids"])
            logits = self._session.run(None, {k: v for k, v in feeds.items()
                                              if k in self._inputs})[0][0]
            exp = np.exp(logits - logits.max())
            best = max(best, float(exp[-1] / exp.sum()))
        return best


class CachedClassifier:
    """Remember scores by a hash of (kind, text): tool lists repeat on every refresh."""

    def __init__(self, inner: Classifier, size: int = 4096) -> None:
        self.inner = inner
        self.name = inner.name
        self.thresholds = inner.thresholds
        self._cache: OrderedDict[bytes, float] = OrderedDict()
        self._size = size
        self._lock = threading.Lock()

    def score(self, text: str, kind: Kind) -> float:
        key = hashlib.sha256(kind.encode() + b"\0" + text.encode("utf-8", "replace")).digest()
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
        value = self.inner.score(text, kind)
        with self._lock:
            self._cache[key] = value
            if len(self._cache) > self._size:
                self._cache.popitem(last=False)
        return value


def load_classifier(model: str, max_length: int = 256) -> Classifier:
    """``builtin``, a path to a linear model file, or a folder with an ONNX model."""
    if model == "builtin":
        return CachedClassifier(LinearClassifier.load())
    path = Path(model).expanduser()
    if path.is_dir():
        return CachedClassifier(OnnxClassifier(path, max_length=max_length))
    if path.is_file():
        return CachedClassifier(LinearClassifier.load(path))
    raise ModelError(f"ml.model {model!r}: not 'builtin', a model file or a model folder")
