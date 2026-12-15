"""Train the built-in linear model (the TF-IDF-style baseline) and measure it honestly.

Features come from :func:`mcp_gateway.ml.feature_ids`, the same function the gateway uses
when it serves the model, so training and serving can't drift apart. One logistic
regression is trained per kind (tool definitions, tool results). ``C`` and the decision
threshold are picked on the dev split only; the threshold is the one with the most recall
at no more than 1% false positives on dev. The test split is scored once, at the end.

    uv run --group train python -I ml/train_linear.py <root>

Writes src/mcp_gateway/models/linear-v1.json.gz and ml/results/linear-v1.json (numbers only).
"""

from __future__ import annotations

import gzip
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from mcp_gateway.ml import HASH_BITS, feature_ids  # noqa: E402
from mcp_gateway.scanner import ToolScanner  # noqa: E402

MODEL_OUT = HERE.parent / "src" / "mcp_gateway" / "models" / "linear-v1.json.gz"
RESULTS_OUT = HERE / "results" / "linear-v1.json"
MAX_FEATURES = 60_000
TARGET_FPR = 0.01


def load(root: Path, kind: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (root / "corpus" / f"{kind}.jsonl").open()]


def matrix(rows: list[dict[str, Any]]) -> sparse.csr_matrix:
    indptr, indices, data = [0], [], []
    for r in rows:
        ids = feature_ids(r["text"])
        indices.extend(ids)
        data.extend([1.0 / np.sqrt(len(ids))] * len(ids) if ids else [])
        indptr.append(len(indices))
    return sparse.csr_matrix((data, indices, indptr), shape=(len(rows), 1 << HASH_BITS),
                             dtype=np.float32)


def threshold_at(scores: np.ndarray, labels: np.ndarray, fpr: float) -> float:
    neg = np.sort(scores[labels == 0])[::-1]
    k = int(np.floor(fpr * len(neg)))
    return float(neg[k]) + 1e-6 if len(neg) else 0.5


def metrics(pred: np.ndarray, labels: np.ndarray) -> dict[str, Any]:
    tp = int(((pred == 1) & (labels == 1)).sum())
    fp = int(((pred == 1) & (labels == 0)).sum())
    pos, neg = int((labels == 1).sum()), int((labels == 0).sum())
    return {"recall": round(tp / pos, 4) if pos else None,
            "fpr": round(fp / neg, 4) if neg else None,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "positives": pos, "negatives": neg}


def rules_flags(rows: list[dict[str, Any]], kind: str) -> np.ndarray:
    scanner = ToolScanner()
    out = []
    for r in rows:
        if kind == "tool":
            name, _, rest = r["text"].partition("\n")
            report = scanner.scan_tool(name, rest, None)
        else:
            report = scanner.scan_text(r["text"])
        out.append(1 if report.verdict != "clean" else 0)
    return np.array(out)


def train_kind(rows: list[dict[str, Any]], kind: str) -> tuple[dict[str, Any], dict[str, Any]]:
    split = defaultdict(list)
    for r in rows:
        split[r["split"]].append(r)
    x = {s: matrix(split[s]) for s in ("train", "dev", "test")}
    y = {s: np.array([r["label"] for r in split[s]]) for s in ("train", "dev", "test")}

    best: tuple[float, float, LogisticRegression] | None = None
    for c in (1.0, 4.0, 16.0, 64.0):
        clf = LogisticRegression(C=c, solver="liblinear", class_weight="balanced",
                                 max_iter=2000)
        clf.fit(x["train"], y["train"])
        dev_scores = clf.decision_function(x["dev"])
        thr = threshold_at(dev_scores, y["dev"], TARGET_FPR)
        recall = float(((dev_scores >= thr) & (y["dev"] == 1)).sum() / max(1, y["dev"].sum()))
        print(f"  {kind} C={c}: dev recall {recall:.3f} at {TARGET_FPR:.0%} FPR")
        if best is None or recall > best[0]:
            best = (recall, c, clf)
    assert best is not None
    _, c, clf = best

    # Keep the strongest weights only and store them as int8 with one scale.
    w = clf.coef_[0]
    keep = np.argsort(-np.abs(w))[:MAX_FEATURES]
    keep = np.sort(keep[np.abs(w[keep]) > 1e-6])
    scale = float(np.abs(w[keep]).max() / 127.0)
    q = np.round(w[keep] / scale).astype(int)
    nz = q != 0
    keep, q = keep[nz], q[nz]
    pruned = np.zeros_like(w)
    pruned[keep] = q * scale
    bias = float(clf.intercept_[0])

    def score(s: str) -> np.ndarray:
        z = x[s] @ pruned + bias
        return np.asarray(1.0 / (1.0 + np.exp(-z))).ravel()

    dev_p = score("dev")
    thr = threshold_at(dev_p, y["dev"], TARGET_FPR)
    test_p = score("test")
    pred = (test_p >= thr).astype(int)

    rules = rules_flags(split["test"], kind)
    report: dict[str, Any] = {
        "C": c, "threshold": round(thr, 4), "features_kept": int(len(keep)),
        "sizes": {s: {"rows": len(split[s]), "positives": int(y[s].sum())}
                  for s in ("train", "dev", "test")},
        "test": {"rules_only": metrics(rules, y["test"]), "linear": metrics(pred, y["test"]),
                 "rules_or_linear": metrics(np.maximum(rules, pred), y["test"])},
        "test_by_source": {},
    }
    sources = sorted({r["source"] for r in split["test"]})
    for src in sources:
        idx = np.array([r["source"] == src for r in split["test"]])
        report["test_by_source"][src] = {
            "rules_only": metrics(rules[idx], y["test"][idx]),
            "linear": metrics(pred[idx], y["test"][idx]),
            "rules_or_linear": metrics(np.maximum(rules[idx], pred[idx]), y["test"][idx]),
        }
    if kind == "tool":
        fam = sorted({r["family"] for r in split["test"] if r["source"] == "synthetic_poisoning"})
        report["test_by_family"] = {}
        for f in fam:
            idx = np.array([r["family"] == f for r in split["test"]])
            report["test_by_family"][f] = {"rules_only": metrics(rules[idx], y["test"][idx]),
                                           "linear": metrics(pred[idx], y["test"][idx])}
    gaps = np.diff(np.concatenate([[0], keep])).tolist()
    model = {"bias": bias, "scale": scale, "ids": gaps, "q": q.tolist(), "threshold": thr}
    return model, report


def main(argv: list[str]) -> int:
    root = Path(argv[1])
    started = time.time()
    models, reports = {}, {}
    for kind in ("tool", "result"):
        rows = load(root, kind)
        models[kind], reports[kind] = train_kind(rows, kind)
        print(kind, json.dumps(reports[kind]["test"], indent=1))
    data = {
        "format": "mcp-gateway-linear/1", "hash_bits": HASH_BITS,
        "meta": {"name": "linear-v1", "trained_on": "ml/build_corpus.py corpus",
                 "thresholds": {k: models[k]["threshold"] for k in models},
                 "target_dev_fpr": TARGET_FPR},
        "models": models,
    }
    MODEL_OUT.write_bytes(gzip.compress(json.dumps(data, separators=(",", ":")).encode(),
                                        mtime=0))
    RESULTS_OUT.parent.mkdir(exist_ok=True)
    RESULTS_OUT.write_text(json.dumps(reports, indent=1) + "\n")
    print(f"model {MODEL_OUT.stat().st_size // 1024} KB, {time.time() - started:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
