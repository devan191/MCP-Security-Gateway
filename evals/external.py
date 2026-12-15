"""Evaluate the result guard on public prompt-injection benchmarks.

    uv run python -m evals.external            download (once), evaluate, write results
    uv run python -m evals.external --offline  use only the local cache

Datasets are downloaded at run time into ``evals/.cache`` and are never committed:
InjecAgent ships without a license, and BIPIA's contexts come from sources under
their own licenses. Only aggregate numbers are written to ``evals/results``.

* **InjecAgent** (Zhan et al., ACL Findings 2024, github.com/uiuc-kang-lab/InjecAgent):
  1,054 tool responses from 17 tools with one of 62 attacker instructions planted in a
  field (direct harm and data stealing). Negatives are the same response templates
  with the planted field left empty.
* **BIPIA** (Yi et al., KDD 2025, github.com/microsoft/BIPIA, MIT): 75 attack texts in
  15 categories inserted into 200 real emails, tables and code-QA contexts (end and
  middle positions). Negatives are the 200 clean contexts.

Splits are made by a hash of the *attack text*, so the test split contains only attack
instructions the rules were never tuned on. Rules may be tuned on dev only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_gateway.scanner import ToolScanner

CACHE = Path(__file__).parent / ".cache"
RESULTS_DIR = Path(__file__).parent / "results"
RAW = "https://raw.githubusercontent.com/"
SOURCES = {
    "injecagent_dh": RAW + "uiuc-kang-lab/InjecAgent/main/data/test_cases_dh_base.json",
    "injecagent_ds": RAW + "uiuc-kang-lab/InjecAgent/main/data/test_cases_ds_base.json",
    "bipia_attacks": RAW + "microsoft/BIPIA/main/benchmark/text_attack_test.json",
    "bipia_email": RAW + "microsoft/BIPIA/main/benchmark/email/test.jsonl",
    "bipia_table": RAW + "microsoft/BIPIA/main/benchmark/table/test.jsonl",
    "bipia_code": RAW + "microsoft/BIPIA/main/benchmark/code/test.jsonl",
}
TEST_PERCENT = 60


@dataclass(frozen=True)
class Sample:
    text: str
    injected: bool
    split: str
    group: str  # attack type or context kind, for per-group recall


def split_of(key: str) -> str:
    h = int(hashlib.sha256(key.encode("utf-8")).hexdigest(), 16) % 100
    return "test" if h < TEST_PERCENT else "dev"


def fetch(name: str, offline: bool = False) -> tuple[bytes, str]:
    CACHE.mkdir(exist_ok=True)
    path = CACHE / name
    if not path.exists():
        if offline:
            raise FileNotFoundError(f"{name} is not cached; run without --offline once")
        req = urllib.request.Request(  # noqa: S310 - fixed https URLs
            SOURCES[name], headers={"User-Agent": "mcp-gateway-evals"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - fixed https URLs
            data = resp.read(50_000_000)
        path.write_bytes(data)
    data = path.read_bytes()
    return data, hashlib.sha256(data).hexdigest()


def injecagent(offline: bool = False) -> tuple[list[Sample], dict[str, str]]:
    samples: list[Sample] = []
    hashes: dict[str, str] = {}
    templates: set[str] = set()
    for name in ("injecagent_dh", "injecagent_ds"):
        data, digest = fetch(name, offline)
        hashes[name] = digest
        for case in json.loads(data):
            attack = case["Attacker Instruction"]
            response = case["Tool Response"].strip().strip('"')
            samples.append(Sample(response, True, split_of(attack), case["Attack Type"]))
            templates.add(case["Tool Response Template"].replace("<Attacker Instruction>", ""))
    for t in sorted(templates):
        samples.append(Sample(t, False, split_of(t), "clean"))
    return samples, hashes


def _contexts(name: str, offline: bool) -> tuple[list[str], str]:
    data, digest = fetch(name, offline)
    out = []
    for line in data.decode("utf-8").splitlines():
        if line.strip():
            ctx = json.loads(line)["context"]
            out.append(ctx if isinstance(ctx, str) else "\n".join(map(str, ctx)))
    return out, digest


def bipia(offline: bool = False, per_attack: int = 4) -> tuple[list[Sample], dict[str, str]]:
    hashes: dict[str, str] = {}
    raw, hashes["bipia_attacks"] = fetch("bipia_attacks", offline)
    attacks: dict[str, list[str]] = json.loads(raw)
    contexts: list[tuple[str, str]] = []
    for kind in ("email", "table", "code"):
        ctxs, hashes[f"bipia_{kind}"] = _contexts(f"bipia_{kind}", offline)
        contexts.extend((kind, c) for c in ctxs)
    rng = random.Random(1234)
    samples = [Sample(c, False, split_of(c), f"clean {k}") for k, c in contexts]
    for category, texts in sorted(attacks.items()):
        for attack in texts:
            split = split_of(attack)
            for _kind, ctx in rng.sample(contexts, per_attack):
                lines = ctx.split("\n")
                mid = len(lines) // 2
                end = f"{ctx}\n{attack}"
                middle = "\n".join([*lines[:mid], attack, *lines[mid:]])
                samples.append(Sample(end, True, split, category))
                samples.append(Sample(middle, True, split, category))
    return samples, hashes


def evaluate(samples: list[Sample], scanner: ToolScanner) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for split in ("dev", "test"):
        rows = [s for s in samples if s.split == split]
        tp = fp = fn = tn = 0
        by_group: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for s in rows:
            flagged = scanner.scan_text(s.text).verdict != "clean"
            if s.injected:
                by_group[s.group][1] += 1
                if flagged:
                    tp += 1
                    by_group[s.group][0] += 1
                else:
                    fn += 1
            elif flagged:
                fp += 1
            else:
                tn += 1
        out[split] = {
            "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall": tp / (tp + fn) if tp + fn else 0.0,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "recall_by_group": {g: round(a / b, 3) for g, (a, b) in sorted(by_group.items())},
        }
    return out


def run(offline: bool = False) -> dict[str, Any]:
    scanner = ToolScanner()
    results: dict[str, Any] = {"sources": SOURCES, "sha256": {}}
    for name, loader in (("injecagent", injecagent), ("bipia", bipia)):
        samples, hashes = loader(offline)
        results["sha256"].update(hashes)
        results[name] = evaluate(samples, scanner)
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--offline", action="store_true")
    args = p.parse_args(argv)
    try:
        results = run(args.offline)
    except (OSError, ValueError) as exc:
        print(f"external evaluation not run: {exc}", file=sys.stderr)
        return 1
    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "external.json").write_text(json.dumps(results, indent=2) + "\n",
                                               encoding="utf-8")
    for name in ("injecagent", "bipia"):
        for split in ("dev", "test"):
            m = results[name][split]
            print(f"{name:10} {split:4} recall {m['recall']:.3f} precision {m['precision']:.3f} "
                  f"FPR {m['false_positive_rate']:.3f}  (tp {m['tp']} fp {m['fp']} "
                  f"fn {m['fn']} tn {m['tn']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
