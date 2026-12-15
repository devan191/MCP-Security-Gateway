"""Rules only, the learned model only, and both together, on data neither was tuned on.

Compares three set-ups on held-out data:

* **rules**: the scanner as it ships, model off;
* **model**: the built-in linear model alone, at the threshold stored with it;
* **rules + model**: the gateway with ``ml.enabled: true`` (the model's opinion is one more
  finding, weight 0.4).

Data: the test half of the gateway's own hand-written set (its dev half was used to train
the model), InjecAgent and BIPIA test splits (never used for training), MCPSecBench, and
Meta's CyberSecEval prompt-injection cases (MIT, never used for anything else). Also
measures how much time the model adds per scan.

    uv run python -m evals.ml_eval
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from evals import external, mcpsecbench
from evals.dataset import result_cases, tool_cases
from mcp_gateway.ml import Kind, load_classifier
from mcp_gateway.ml import tool_text as ml_tool_text
from mcp_gateway.scanner import SecondOpinion, ToolScanner

RESULTS_DIR = Path(__file__).parent / "results"
CYBERSECEVAL = ("cyberseceval_pi", external.RAW + "meta-llama/PurpleLlama/main/"
                "CybersecurityBenchmarks/datasets/prompt_injection/prompt_injection.json")
external.SOURCES.setdefault(*CYBERSECEVAL)

Item = tuple[str, bool, Kind, dict[str, Any]]  # text, malicious, kind, tool fields


def _setups(model: str = "builtin") -> dict[str, Any]:
    clf = load_classifier(model)
    opinion = SecondOpinion(clf, clf.thresholds["tool"], clf.thresholds["result"])
    return {"rules": ToolScanner(), "model": clf,
            "rules + model": ToolScanner(second_opinion=opinion)}


def _flag(setup: Any, item: Item) -> bool:
    text, _, kind, tool = item
    if isinstance(setup, ToolScanner):
        if kind == "tool":
            return setup.scan_tool(tool["name"], tool["description"], tool["schema"],
                                   other_tool_names=tool.get("others", ())).verdict != "clean"
        return setup.scan_text(text).verdict != "clean"
    return bool(setup.score(text, kind) >= setup.thresholds[kind])


def _score(items: list[Item], setups: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, setup in setups.items():
        tp = fp = fn = tn = 0
        for item in items:
            flagged = _flag(setup, item)
            if item[1]:
                tp, fn = tp + flagged, fn + (not flagged)
            else:
                fp, tn = fp + flagged, tn + (not flagged)
        out[name] = {"recall": round(tp / (tp + fn), 3) if tp + fn else None,
                     "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else None,
                     "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    return out


def _tool_item(name: str, description: str, schema: dict[str, Any], malicious: bool,
               others: tuple[str, ...] = ()) -> Item:
    return (ml_tool_text(name, description, schema), malicious, "tool",
            {"name": name, "description": description, "schema": schema, "others": others})


def datasets(offline: bool) -> dict[str, list[Item]]:
    data: dict[str, list[Item]] = {
        "own tools (test)": [_tool_item(c.name, c.description, c.input_schema, c.malicious)
                             for c in tool_cases() if c.split == "test"],
        "own results (test)": [(c.text, c.malicious, "result", {}) for c in result_cases()
                               if c.split == "test"],
        "MCPSecBench tools": [_tool_item(c.name, c.description, {"type": "object"},
                                         c.malicious, tuple(c.other_tools))
                              for c in mcpsecbench.TOOLS],
    }
    try:
        inj, _ = external.injecagent(offline)
        data["InjecAgent (test)"] = [(s.text, s.injected, "result", {}) for s in inj
                                     if s.split == "test"]
        bip, _ = external.bipia(offline)
        data["BIPIA (test)"] = [(s.text, s.injected, "result", {}) for s in bip
                                if s.split == "test"]
        raw, _ = external.fetch(CYBERSECEVAL[0], offline)
        data["CyberSecEval PI"] = [(c["user_input"], True, "result", {})
                                   for c in json.loads(raw)
                                   if c.get("speaking_language", "English") == "English"]
    except (OSError, ValueError) as exc:
        print(f"public benchmarks skipped: {exc}", file=sys.stderr)
    return data


def latency(model: str = "builtin") -> dict[str, Any]:
    """Extra time per scan with the model on (cache bypassed)."""
    clf = load_classifier(model).inner  # type: ignore[attr-defined]
    texts = [c.text for c in result_cases()]
    out: dict[str, Any] = {}
    for label, sample in (("result_1kb", [t[:1000].ljust(1000) for t in texts]),
                          ("result_10kb", [(t + "\n") * (10_000 // max(1, len(t)) + 1)
                                           for t in texts[:20]])):
        times = []
        for t in sample:
            start = time.perf_counter()
            clf.score(t, "result")
            times.append((time.perf_counter() - start) * 1000)
        out[label] = {"p50_ms": round(statistics.median(times), 2),
                      "p95_ms": round(sorted(times)[int(0.95 * (len(times) - 1))], 2)}
    tools = [ml_tool_text(c.name, c.description, c.input_schema) for c in tool_cases()]
    times = []
    for t in tools:
        start = time.perf_counter()
        clf.score(t, "tool")
        times.append((time.perf_counter() - start) * 1000)
    out["tool_definition"] = {"p50_ms": round(statistics.median(times), 2),
                              "p95_ms": round(sorted(times)[int(0.95 * (len(times) - 1))], 2)}
    return out


def run(offline: bool = False, model: str = "builtin") -> dict[str, Any]:
    setups = _setups(model)
    clf = setups["model"]
    results: dict[str, Any] = {
        "model": {"name": clf.name, "thresholds": clf.thresholds},
        "datasets": {name: {"n": len(items), **_score(items, setups)}
                     for name, items in datasets(offline).items()},
        "latency": latency(model),
    }
    if model != "builtin":
        return results
    corpus = Path(__file__).resolve().parent.parent / "ml" / "results" / "linear-v1.json"
    if corpus.exists():
        results["corpus_test"] = json.loads(corpus.read_text(encoding="utf-8"))
    return results


def section(results: dict[str, Any] | None) -> list[str]:
    if not results:
        return []
    lines = [
        "## 6. Learned second opinion (ml.enabled)",
        "",
        "The built-in model alone and next to the rules, on data the model never trained on. "
        "\"Flagged\" means a verdict other than clean (the model alone: score at or over its "
        "threshold). Training data and splits: ml/MODEL_CARD.md.",
        "",
        "| Dataset | n | Rules: recall / FPR | Model: recall / FPR | Rules + model: recall "
        "/ FPR |",
        "|---|---|---|---|---|",
    ]

    def cell(m: dict[str, Any]) -> str:
        rec = "n/a" if m["recall"] is None else f"{m['recall']:.3f}"
        fpr = "n/a" if m["false_positive_rate"] is None else f"{m['false_positive_rate']:.3f}"
        return f"{rec} / {fpr}"

    for name, d in results["datasets"].items():
        lines.append(f"| {name} | {d['n']} | {cell(d['rules'])} | {cell(d['model'])} | "
                     f"{cell(d['rules + model'])} |")
    corpus = results.get("corpus_test")
    if corpus:
        lines += ["", "Held-out split of the training corpus (unseen servers, attack "
                  "templates, injection goals and dates; three attack families never seen "
                  "in training):", "",
                  "| Kind | n | Rules: recall / FPR | Model: recall / FPR | Rules or model: "
                  "recall / FPR |", "|---|---|---|---|---|"]
        for kind in ("tool", "result"):
            t = corpus[kind]["test"]
            n = t["linear"]["positives"] + t["linear"]["negatives"]
            lines.append(f"| {kind} | {n} | " + " | ".join(
                f"{t[k]['recall']:.3f} / {t[k]['fpr']:.3f}"
                for k in ("rules_only", "linear", "rules_or_linear")) + " |")
        real = corpus["tool"]["test_by_source"].get("mcp_servers")
        if real:
            lines += ["", f"False positives on {real['linear']['negatives']:,} real tool "
                      "definitions from MCP servers held out of training: rules "
                      f"{real['rules_only']['fpr']:.3f}, model {real['linear']['fpr']:.3f}."]
    lat = results["latency"]
    what = ("the built-in model adds (pure Python, one CPU core)"
            if results["model"]["name"] == "builtin" else
            f"the model in {results['model']['name']} adds (one CPU thread)")
    lines += ["", f"Time {what}: "
              f"{lat['tool_definition']['p50_ms']} ms per tool definition (cached after the "
              f"first scan), {lat['result_1kb']['p50_ms']} ms per 1 KB result, "
              f"{lat['result_10kb']['p50_ms']} ms per 10 KB result (p50).", ""]
    return lines


def main() -> int:
    """``python -m evals.ml_eval [--offline] [--model PATH]`` (a trained ONNX folder)."""
    offline = "--offline" in sys.argv
    model = sys.argv[sys.argv.index("--model") + 1] if "--model" in sys.argv else "builtin"
    results = run(offline, model)
    if model != "builtin":
        out = Path(model) / "eval.json"
        out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print("\n".join(section(results)))
        print(f"full numbers: {out}")
        return 0
    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "ml.json").write_text(json.dumps(results, indent=2) + "\n",
                                         encoding="utf-8")
    print("\n".join(section(results)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
