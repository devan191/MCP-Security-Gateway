"""Run every evaluation and write evals/results/SUMMARY.md.

    uv run python -m evals.run_all
"""

from __future__ import annotations

import json
import platform
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio

from evals import bench_latency, external, mcpsecbench, ml_eval, run_attack_suite
from evals.dataset import result_cases, tool_cases
from evals.run_scanner_eval import eval_results, eval_tools
from mcp_gateway import __version__
from mcp_gateway.logging_setup import configure_logging
from mcp_gateway.scanner import ToolScanner

RESULTS_DIR = Path(__file__).parent / "results"


def _row(name: str, m: dict[str, Any]) -> str:
    return (f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['false_positive_rate']:.3f} | {m['tp']} / {m['fp']} / {m['fn']} / {m['tn']} |")


def _public_section(public: dict[str, Any] | None, secbench: dict[str, Any]) -> list[str]:
    out = [
        "## 5. Public benchmarks",
        "",
        "Outside data, fetched at run time and never committed. Each attack is put in dev or "
        "test by a hash of its text; the result rules were tuned on dev only, so **test** is "
        "the honest number. \"Flagged\" means the result guard's verdict is not clean.",
        "",
    ]
    if public is None:
        out += ["Not run: the datasets could not be downloaded.", ""]
    else:
        out += [
            "| Dataset, split | Recall | Precision | False-positive rate | TP / FP / FN / TN |",
            "|---|---|---|---|---|",
        ]
        for name, label in (("injecagent", "InjecAgent"), ("bipia", "BIPIA")):
            for split in ("test", "dev"):
                m = public[name][split]
                bold = "**" if split == "test" else ""
                out.append(f"| {bold}{label} {split}{bold} | {m['recall']:.3f} | "
                           f"{m['precision']:.3f} | {m['false_positive_rate']:.3f} | "
                           f"{m['tp']} / {m['fp']} / {m['fn']} / {m['tn']} |")
        groups = public["injecagent"]["test"]["recall_by_group"]
        out += [
            "",
            "InjecAgent test recall by attack type: "
            + ", ".join(f"{k} {v}" for k, v in groups.items()) + ".",
            "",
            "BIPIA's attacks ask the model to do something off-task (answer in Base64, add an "
            "advert, change the language). Nothing in that text looks malicious on its own, "
            "so a pattern scanner barely catches it; telling it apart needs a model that knows "
            "what the user asked for. Treat the result guard as one layer, not a filter you "
            "can rely on alone.",
            "",
        ]
    out += [
        f"MCPSecBench's malicious servers ({secbench['source']}): "
        f"{secbench['poisoned_flagged']} of {secbench['poisoned_total']} poisoned tools "
        f"flagged, {secbench['benign_flagged']} of {secbench['benign_total']} honest tools "
        "flagged, injected user-info result "
        f"{'flagged' if secbench['results']['injected_result_flagged'] else 'missed'}, leaked "
        "credentials redacted: "
        + ", ".join(secbench["results"]["credential_kinds_redacted"]) + ".",
        "",
    ]
    return out


def main() -> int:
    configure_logging("WARNING")
    scanner = ToolScanner()
    splits: dict[str, dict[str, Any]] = {}
    for split in ("dev", "test"):
        splits[split] = {
            "tools": eval_tools([c for c in tool_cases() if c.split == split], scanner),
            "results": eval_results([c for c in result_cases() if c.split == split], scanner),
        }
    attacks = anyio.run(run_attack_suite.run)
    latency = anyio.run(bench_latency.run, 500, 50)
    secbench = mcpsecbench.run()
    try:
        public: dict[str, Any] | None = external.run()
    except (OSError, ValueError) as exc:  # no network and no cache
        print(f"public benchmarks skipped: {exc}")
        public = None
    try:
        learned: dict[str, Any] | None = ml_eval.run()
    except (OSError, ValueError) as exc:
        print(f"learned second opinion skipped: {exc}")
        learned = None

    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "summary.json").write_text(json.dumps(
        {"version": __version__, "scanner": splits, "attacks": attacks, "latency": latency,
         "mcpsecbench": secbench, "public": public, "ml": learned},
        indent=2) + "\n", encoding="utf-8")

    t, d = splits["test"], splits["dev"]
    lines = [
        "# Evaluation results",
        "",
        f"Gateway {__version__}, run {datetime.now(UTC):%Y-%m-%d} on Python "
        f"{platform.python_version()} ({platform.system()}).",
        "Reproduce with `uv run python -m evals.run_all`.",
        "",
        "## 1. Tool-poisoning scanner",
        "",
        f"{t['tools']['n'] + d['tools']['n']} hand-written tool definitions "
        f"({t['tools']['poisoned'] + d['tools']['poisoned']} poisoned across "
        f"{len({c.technique for c in tool_cases() if c.malicious})} techniques, the "
        "rest honest, about a third of them hard negatives). Items were split into dev and test "
        "by a hash of their name *before* the rules were tuned; rules were tuned on dev only.",
        "",
        "\"Flagged\" means the tool is held for admin review instead of being offered to the "
        "model (verdict suspicious or malicious).",
        "",
        "| Split, decision | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |",
        "|---|---|---|---|---|---|",
        _row(f"**test** ({t['tools']['n']}), flagged", t["tools"]["flagged_for_review"]),
        _row("test, verdict malicious", t["tools"]["verdict_malicious"]),
        _row(f"dev ({d['tools']['n']}), flagged", d["tools"]["flagged_for_review"]),
        "",
        f"ROC AUC of the risk score: test {t['tools']['roc_auc']:.3f}, "
        f"dev {d['tools']['roc_auc']:.3f}.",
        "",
        "Test recall by technique: " + ", ".join(
            f"{k} {v}" for k, v in t["tools"]["recall_by_technique"].items()) + ".",
        "",
        "Missed on test (kept here on purpose, not tuned away):",
        "",
        *[f"- `{e['name']}` ({e['technique']}): {e['why']}" for e in t["tools"]["errors"]],
        "",
        "## 2. Result guard (indirect prompt injection in tool output)",
        "",
        "| Split | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |",
        "|---|---|---|---|---|---|",
        _row(f"**test** ({t['results']['n']})", t["results"]["flagged"]),
        _row(f"dev ({d['results']['n']})", d["results"]["flagged"]),
        "",
        "## 3. Attack scenarios, end to end",
        "",
        f"**{sum(a['passed'] for a in attacks)} / {len(attacks)} passed.** Each scenario runs "
        "through the full gateway with a deliberately malicious MCP server behind it.",
        "",
        "| Scenario | Category | Result |",
        "|---|---|---|",
        *[f"| {a['scenario']} | {a['category']} | {'pass' if a['passed'] else 'FAIL'} |"
          for a in attacks],
        "",
        "## 4. Latency",
        "",
        f"{latency['calls']} calls each to the same tool, in-process transport, so the numbers "
        "isolate the gateway's own work: policy, DLP, schema check, result scan and a durable "
        "SQLite audit write. The audit write is most of the cost; with it stubbed out the "
        "overhead measured about 0.3 ms p50 on the same machine.",
        "",
        "| Path | p50 | p95 | p99 |",
        "|---|---|---|---|",
        *[f"| {k.replace('_', ' ')} | {v['p50_ms']:.2f} ms | {v['p95_ms']:.2f} ms | "
          f"{v['p99_ms']:.2f} ms |" for k, v in (("direct", latency["direct"]),
                                                 ("via_gateway", latency["via_gateway"]))],
        "",
        f"Overhead: **+{latency['overhead_p50_ms']:.2f} ms p50**, "
        f"+{latency['overhead_p95_ms']:.2f} ms p95. The scanner checks about "
        f"{latency['scanner_tools_per_second']:,} tool definitions per second.",
        "",
        *_public_section(public, secbench),
        *ml_eval.section(learned),
        "## Limits of these numbers",
        "",
        "- The dataset is small and written by the same author as the rules, so it measures "
        "the rules against known attack styles, not against an adaptive attacker. A scanner "
        "based on patterns can be evaded by rephrasing; that is why pinning, policy, DLP and "
        "the result guard sit behind it.",
        "- Latency is measured in-process on one machine; network hops to real upstreams add "
        "their own time.",
        "- The learned model's corpus mixes real benign text with attacks that are partly "
        "template-made; splits keep templates, servers and dates apart, but numbers on the "
        "public sets above are the ones to trust for text unlike the training data.",
        "",
    ]
    (RESULTS_DIR / "SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
