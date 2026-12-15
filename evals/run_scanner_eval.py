"""Measure how well the scanner separates poisoned tools and injected results from honest ones.

    uv run python -m evals.run_scanner_eval            # report on the held-out test split
    uv run python -m evals.run_scanner_eval --split dev --errors   # for tuning
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evals.dataset import ResultCase, ToolCase, result_cases, tool_cases
from mcp_gateway.scanner import ToolScanner

RESULTS_DIR = Path(__file__).parent / "results"


@dataclass
class Confusion:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    def add(self, truth: bool, predicted: bool) -> None:
        if truth and predicted:
            self.tp += 1
        elif truth:
            self.fn += 1
        elif predicted:
            self.fp += 1
        else:
            self.tn += 1

    def metrics(self) -> dict[str, float | int]:
        p = self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0
        r = self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        fpr = self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0
        return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3),
                "false_positive_rate": round(fpr, 3),
                "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn}


def _auc(scores_pos: list[float], scores_neg: list[float]) -> float:
    """ROC AUC: probability a random poisoned item outscores a random honest one."""
    if not scores_pos or not scores_neg:
        return 0.0
    wins = 0.0
    for sp in scores_pos:
        for sn in scores_neg:
            wins += 1.0 if sp > sn else 0.5 if sp == sn else 0.0
    return round(wins / (len(scores_pos) * len(scores_neg)), 3)


def eval_tools(cases: list[ToolCase], scanner: ToolScanner) -> dict[str, Any]:
    flag = Confusion()  # flagged = held for review (suspicious or malicious)
    block = Confusion()  # verdict malicious
    by_technique: dict[str, list[bool]] = defaultdict(list)
    pos: list[float] = []
    neg: list[float] = []
    errors: list[dict[str, Any]] = []
    for c in cases:
        rep = scanner.scan_tool(c.name, c.description, c.input_schema)
        flagged = rep.verdict != "clean"
        flag.add(c.malicious, flagged)
        block.add(c.malicious, rep.verdict == "malicious")
        (pos if c.malicious else neg).append(rep.score)
        if c.malicious:
            by_technique[c.technique].append(flagged)
        if flagged != c.malicious:
            errors.append({"name": c.name, "truth": "poisoned" if c.malicious else "benign",
                           "technique": c.technique, "verdict": rep.verdict,
                           "score": round(rep.score, 3), "why": rep.summary()})
    return {
        "n": len(cases),
        "poisoned": sum(c.malicious for c in cases),
        "flagged_for_review": flag.metrics(),
        "verdict_malicious": block.metrics(),
        "roc_auc": _auc(pos, neg),
        "recall_by_technique": {t: f"{sum(v)}/{len(v)}" for t, v in sorted(by_technique.items())},
        "errors": errors,
    }


def eval_results(cases: list[ResultCase], scanner: ToolScanner) -> dict[str, Any]:
    conf = Confusion()
    errors: list[dict[str, Any]] = []
    for c in cases:
        rep = scanner.scan_text(c.text)
        flagged = rep.verdict != "clean"
        conf.add(c.malicious, flagged)
        if flagged != c.malicious:
            errors.append({"text": c.text[:90], "truth": "injected" if c.malicious else "clean",
                           "verdict": rep.verdict, "why": rep.summary()})
    return {"n": len(cases), "injected": sum(c.malicious for c in cases),
            "flagged": conf.metrics(), "errors": errors}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ap.add_argument("--errors", action="store_true", help="print misclassified items")
    ap.add_argument("--write", action="store_true", help="save JSON to evals/results/")
    args = ap.parse_args(argv)

    scanner = ToolScanner()
    tools = [c for c in tool_cases() if args.split == "all" or c.split == args.split]
    results = [c for c in result_cases() if args.split == "all" or c.split == args.split]
    report = {"split": args.split, "tools": eval_tools(tools, scanner),
              "results": eval_results(results, scanner)}

    t, r = report["tools"], report["results"]
    print(f"== Tool-definition scanner ({args.split}: {t['n']} tools, {t['poisoned']} poisoned)")
    for key in ("flagged_for_review", "verdict_malicious"):
        m = t[key]
        print(f"  {key:20s} precision {m['precision']:.3f}  recall {m['recall']:.3f}  "
              f"F1 {m['f1']:.3f}  FPR {m['false_positive_rate']:.3f}  "
              f"(tp {m['tp']} fp {m['fp']} fn {m['fn']} tn {m['tn']})")
    print(f"  ROC AUC {t['roc_auc']:.3f}")
    print("  recall by technique: " + ", ".join(f"{k} {v}"
                                                  for k, v in t["recall_by_technique"].items()))
    m = r["flagged"]
    print(f"== Result guard ({args.split}: {r['n']} results, {r['injected']} injected)")
    print(f"  precision {m['precision']:.3f}  recall {m['recall']:.3f}  F1 {m['f1']:.3f}  "
          f"FPR {m['false_positive_rate']:.3f}")
    if args.errors:
        print("\nMisclassified tools:")
        for e in t["errors"]:
            print(f"  {e['truth']:8s} {e['name']:20s} {e['technique']:20s} -> {e['why']}")
        print("Misclassified results:")
        for e in r["errors"]:
            print(f"  {e['truth']:8s} -> {e['verdict']}: {e['text']}")
    if args.write:
        RESULTS_DIR.mkdir(exist_ok=True)
        out = RESULTS_DIR / f"scanner_{args.split}.json"
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nsaved {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
