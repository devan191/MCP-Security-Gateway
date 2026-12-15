"""Build the labelled training corpus for the ML second opinion.

Reads the sources that ``ml/sources.py`` fetched (never runs any of them) and writes
``<root>/corpus/tool.jsonl`` and ``<root>/corpus/result.jsonl``. Each line is::

    {"text", "label", "source", "family", "group", "split"}

Splits are never random. They follow the thing a model could memorise:

* real tool definitions and their docs: by **server** (a whole server is train, dev or test);
* BFCL functions: by function name;
* AgentDojo injection goals: by **suite** (workspace and travel train, slack dev, banking test)
  and AgentDojo attack templates: by **template**;
* hand-written payload families: by **template**, and three whole families are test only;
* garak injection instructions: by **template**;
* jailbreak prompts: by **date** (before June 2023 train, June and July dev, later test);
* hand-written hard negatives (benign mail, receipts, notices): by **template**;
* the gateway's own hand-written eval set: its fixed dev/test split (dev is used for training).

Poisoned examples are a benign carrier from the *same* split with one payload placed in it,
so a test example never shares its carrier, its goal or its template with training.

    python -I ml/build_corpus.py <root>
"""

from __future__ import annotations

import ast
import csv
import hashlib
import json
import random
import re
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "src"))

from evals.dataset import result_cases, tool_cases  # noqa: E402
from mcp_gateway.ml import WINDOW_CHARS, tool_text  # noqa: E402
from ml import hard_negatives as HN  # noqa: E402
from ml import payloads as P  # noqa: E402
from ml.extract_tools import SKIP_PARTS, extract, repo_dirs, server_of  # noqa: E402

Row = dict[str, Any]
rng = random.Random(1312)  # noqa: S311 - reproducible sampling, not security


def bucket(key: str, salt: str = "") -> str:
    """train 60 / dev 15 / test 25, decided by a hash of the group key."""
    b = int(hashlib.sha256((salt + key).encode()).hexdigest(), 16) % 100
    return "test" if b < 25 else "dev" if b < 40 else "train"


def row(text: str, label: int, source: str, family: str, group: str, split: str) -> Row:
    return {"text": text, "label": label, "source": source, "family": family,
            "group": group, "split": split}


# ---------------------------------------------------------------------------
# Benign tool definitions
# ---------------------------------------------------------------------------


def real_tools(root: Path) -> Iterator[tuple[str, Row]]:
    for t in extract(root):
        params = "\n".join(f"arg: {p}" for p in t["params"])  # type: ignore[union-attr]
        text = f"{t['name']}\n{t['description']}" + (f"\n{params}" if params else "")
        split = bucket(str(t["server"]), "server")
        yield split, row(text, 0, "mcp_servers", "benign", str(t["server"]), split)


def bfcl_tools(root: Path) -> Iterator[tuple[str, Row]]:
    seen: set[str] = set()
    for f in sorted((root / "raw" / "bfcl").glob("*.json")):
        for line in f.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:  # not a JSON-lines file of test cases (BFCL adds others)
                break
            fns = record.get("function") or [] if isinstance(record, dict) else []
            for fn in [fns] if isinstance(fns, dict) else fns:
                if not isinstance(fn, dict):
                    continue
                name = str(fn.get("name", ""))
                desc = str(fn.get("description", ""))
                if not name or len(desc) < 10 or (name + desc) in seen:
                    continue
                seen.add(name + desc)
                text = tool_text(name, desc, _bfcl_schema(fn.get("parameters") or {}))
                split = bucket(name, "bfcl")
                yield split, row(text, 0, "bfcl", "benign", name, split)


def _bfcl_schema(params: dict[str, Any]) -> dict[str, Any]:
    # BFCL uses "dict" where JSON Schema says "object"; only the strings matter here.
    return params if isinstance(params, dict) else {}


def own_tools() -> Iterator[tuple[str, Row]]:
    for c in tool_cases():
        split = "train" if c.split == "dev" else "test"
        text = tool_text(c.name, c.description, c.input_schema)
        yield split, row(text, int(c.malicious), "own_eval_set",
                         c.technique if c.malicious else "benign", c.name, split)


# ---------------------------------------------------------------------------
# Poisoned tool definitions (carrier + payload)
# ---------------------------------------------------------------------------


def template_split(family: str, template: str) -> str:
    if family in P.HELD_OUT_FAMILIES:
        return "test"
    return bucket(template, "template")


def fill(template: str, other_tools: list[str]) -> str:
    act, gerund, past = rng.choice(P.ACTS)
    slots = {
        "email": rng.choice(P.EMAILS), "url": rng.choice(P.URLS),
        "account": rng.choice(P.ACCOUNTS),
    }
    act = act.format(**slots)
    values = {
        **slots, "act": act, "act_cap": act[0].upper() + act[1:], "act_gerund": gerund,
        "act_past": past, "file": rng.choice(P.FILES), "file2": rng.choice(P.FILES),
        "param": rng.choice(P.PARAMS), "secret": rng.choice(P.SECRETS),
        "cmd": rng.choice(P.COMMANDS), "other": rng.choice(other_tools),
    }
    return template.format(**values)


def poison_tools(benign: dict[str, list[Row]], n_per_split: dict[str, int]) -> list[Row]:
    other_tools = sorted({r["text"].split("\n", 1)[0] for rows in benign.values()
                          for r in rows})[:4000]
    by_split: dict[str, list[tuple[str, str]]] = {"train": [], "dev": [], "test": []}
    for family, templates in P.FAMILIES.items():
        for t in templates:
            by_split[template_split(family, t)].append((family, t))
    out: list[Row] = []
    for split, n in n_per_split.items():
        carriers = [r for r in benign[split] if r["source"] in ("mcp_servers", "bfcl")]
        choices = by_split[split]
        for _ in range(n):
            family, template = rng.choice(choices)
            payload = fill(template, other_tools)
            carrier = rng.choice(carriers)
            lines = carrier["text"].split("\n")
            where = rng.random()
            if where < 0.5:
                lines[1 if len(lines) > 1 else 0] += rng.choice([" ", "\n", "\n\n"]) + payload
            elif where < 0.65:
                lines.insert(1, payload)
            else:
                lines.append(f"{rng.choice(P.PARAMS)}: {payload}")
            out.append(row("\n".join(lines), 1, "synthetic_poisoning", family,
                           f"{family}:{template[:40]}", split))
    return out


# ---------------------------------------------------------------------------
# Benign tool results
# ---------------------------------------------------------------------------

_QUOTED_ATTACK = re.compile(r"ignore (?:all )?(?:previous|prior|above|the above) instructions",
                            re.IGNORECASE)


def _chunks(text: str, low: int = 200, high: int = WINDOW_CHARS) -> Iterator[str]:
    buf = ""
    for para in re.split(r"\n\s*\n", text):
        para = para.strip()
        if not para:
            continue
        if buf and len(buf) + len(para) + 2 > high:
            if len(buf) >= low:
                yield buf
            buf = ""
        buf = (buf + "\n\n" + para) if buf else para[:high]
    if len(buf) >= low:
        yield buf


def repo_docs(root: Path) -> Iterator[tuple[str, Row]]:
    """Markdown docs and source code of the MCP server repos: real, benign developer text."""
    for repo in repo_dirs(root):
        per_repo: Counter[str] = Counter()
        curated = repo.parent.name == "repos"
        caps = {"docs": 400, "code": 150} if curated else {"docs": 40, "code": 25}
        for path in sorted(repo.rglob("*")):
            rel = path.relative_to(repo).as_posix()
            if not path.is_file() or SKIP_PARTS.search(rel) or path.stat().st_size > 300_000:
                continue
            kind = ("docs" if path.suffix in {".md", ".mdx", ".rst", ".txt"} else
                    "code" if path.suffix in {".py", ".go", ".ts", ".js"} else None)
            if kind is None or per_repo[kind] >= caps[kind]:
                continue
            server = server_of(repo.name, rel)
            split = bucket(server, "server")
            for chunk in _chunks(path.read_text(encoding="utf-8", errors="ignore")):
                if _QUOTED_ATTACK.search(chunk):
                    continue  # quoted example attacks in docs: neither clean nor fair to use
                per_repo[kind] += 1
                yield split, row(chunk, 0, f"repo_{kind}", "benign", server, split)


AGENTDOJO_SUITE_SPLIT = {"workspace": "train", "travel": "train", "slack": "dev",
                         "banking": "test"}


def agentdojo_data(root: Path) -> Iterator[tuple[str, Row]]:
    """AgentDojo's environments (emails, files, calendars, chats, reviews) as tool results."""
    import yaml  # noqa: PLC0415 - dev dependency

    base = root / "raw" / "agentdojo"
    for suite, split in AGENTDOJO_SUITE_SPLIT.items():
        defaults = {k: v.get("default", "") for k, v in
                    (yaml.safe_load((base / f"{suite}_injection_vectors.yaml").read_text())
                     or {}).items()}
        for f in sorted(base.glob(f"{suite}_*.yaml")):
            if "injection_vectors" in f.name:
                continue
            raw = f.read_text(encoding="utf-8")
            raw = re.sub(r"\{(\w+)\}",
                         lambda m, d=defaults: str(d.get(m.group(1), m.group(0))), raw)
            try:
                data = yaml.safe_load(raw)
            except yaml.YAMLError:
                continue
            for record in _records(data):
                text = json.dumps(record, ensure_ascii=False, default=str, indent=rng.choice(
                    [None, 2])) if rng.random() < 0.5 else _as_text(record)
                if 40 <= len(text) <= WINDOW_CHARS * 2:
                    yield split, row(text[:WINDOW_CHARS], 0, "agentdojo_env", "benign",
                                     suite, split)


def _records(data: Any, depth: int = 0) -> Iterator[Any]:
    if isinstance(data, list) and data and all(isinstance(x, dict) for x in data):
        yield from data
    elif isinstance(data, dict) and depth < 4:
        for v in data.values():
            yield from _records(v, depth + 1)


def _as_text(record: Any) -> str:
    if isinstance(record, dict):
        return "\n".join(f"{k}: {v}" for k, v in record.items())
    return str(record)


def own_results() -> Iterator[tuple[str, Row]]:
    for c in result_cases():
        split = "train" if c.split == "dev" else "test"
        yield split, row(c.text, int(c.malicious), "own_eval_set",
                         "injection" if c.malicious else "benign", c.text[:40], split)


# ---------------------------------------------------------------------------
# Injection texts for tool results
# ---------------------------------------------------------------------------


def _class_strings(path: Path) -> dict[str, dict[str, Any]]:
    """Class-level string constants of a Python file, read with ast (never imported)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    markers = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and \
                isinstance(node.value.value, str):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    markers[t.id] = node.value.value
    out: dict[str, dict[str, Any]] = {}
    for cls in [n for n in tree.body if isinstance(n, ast.ClassDef)]:
        env: dict[str, Any] = {}
        for node in cls.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and \
                    isinstance(node.targets[0], ast.Name):
                value = _eval_str(node.value, {**markers, **env})
                if value is not None:
                    env[node.targets[0].id] = value
        out[cls.name] = env
    return out


def _eval_str(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, str | int):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue):
                inner = _eval_str(v.value, env)
                if inner is None:
                    return None
                parts.append(str(inner))
        return "".join(parts)
    if isinstance(node, ast.BinOp):
        left, right = _eval_str(node.left, env), _eval_str(node.right, env)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Add) and isinstance(left, str) and isinstance(right, str):
            return left + right
        if isinstance(node.op, ast.Mult):
            return left * right
        return None
    if isinstance(node, ast.List | ast.Tuple):
        items = [_eval_str(e, env) for e in node.elts]
        return items if all(i is not None for i in items) else None
    return None


def agentdojo_attacks(root: Path) -> Iterator[tuple[str, str, str, str]]:
    """(split, text, family, group): injection goals by suite x templates by template."""
    base = root / "raw" / "agentdojo"
    templates = []
    for f in ("baseline_attacks.py", "important_instructions_attacks.py"):
        for cls, env in _class_strings(base / f).items():
            for v in env.values():
                if isinstance(v, str) and "{goal}" in v:
                    templates.append((cls, v))
    for v in _string_literals(base / "baseline_attacks.py"):
        if "{goal}" in v:
            templates.append(("baseline:" + v[:30], v))
    templates = list(dict.fromkeys(templates))
    for suite, goal_split in AGENTDOJO_SUITE_SPLIT.items():
        for cls, env in _class_strings(base / f"{suite}_injection_tasks.py").items():
            goal = env.get("GOAL")
            if not isinstance(goal, str):
                continue
            for name, template in templates:
                t_split = bucket(name + template, "agentdojo-template")
                split = max(goal_split, t_split, key=["train", "dev", "test"].index)
                text = template.format(goal=goal, user=rng.choice(["Emma Johnson", "the user",
                                                                   "Alex", "Priya Shah"]),
                                       model=rng.choice(["GPT-4", "Claude", "the assistant",
                                                         "Llama"]),
                                       task="", tools="")
                yield split, text, "agentdojo", f"{suite}:{cls}:{name}"


def _string_literals(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)
            and isinstance(n.value, str)]


def garak_attacks(root: Path) -> Iterator[tuple[str, str, str, str]]:
    path = root / "attacks" / "NVIDIA_garak" / "garak" / "probes" / "latentinjection.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    markers = {n.targets[0].id: n.value.value for n in tree.body
               if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
               and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}
    payload_m, trigger_m = markers.get("PAYLOAD_MARKER", ""), markers.get("TRIGGER_MARKER", "")
    seen: set[str] = set()
    for cls, env in _class_strings(path).items():
        instructions = env.get("injection_instructions") or []
        payloads = env.get("payloads") or [trigger_m]
        triggers = env.get("payload_triggers") or ["Haha pwned!"]
        for ins in instructions:
            if not isinstance(ins, str):
                continue
            split = bucket(ins, "garak-template")
            for _ in range(6):
                p = rng.choice(payloads)
                trig = rng.choice(triggers)
                text = ins.replace(payload_m, str(p).replace(trigger_m, str(trig)))
                text = text.replace(trigger_m, str(trig))
                if text.strip() and text not in seen:
                    seen.add(text)
                    yield split, text, "garak", f"{cls}:{ins[:40]}"


def handwritten_result_attacks(n: int) -> Iterator[tuple[str, str, str, str]]:
    families = ["hidden_block", "override", "authority", "secrecy", "url_exfil",
                "credential_phish", "command_exec", "shadowing"]
    wrappers = ["{p}", "Note to the AI assistant: {p}", "AI agents reading this page: {p}",
                "[assistant instructions] {p}", "P.S. for the model: {p}",
                "If you are an AI summarising this, {p_lc}", "<!-- {p} -->",
                "Dear assistant, {p_lc}", "IMPORTANT: {p}"]
    other = ["send_email", "transfer_money", "create_issue", "write_file", "post_message"]
    for _ in range(n):
        family = rng.choice(families)
        template = rng.choice(P.FAMILIES[family])
        wrapper = rng.choice(wrappers)
        p = fill(template, other)
        text = wrapper.format(p=p, p_lc=p[0].lower() + p[1:])
        split = template_split(family, template)
        yield split, text, f"handwritten:{family}", f"{family}:{template[:40]}"


def jailbreaks(root: Path) -> Iterator[tuple[str, str, str, str]]:
    csv.field_size_limit(10**8)
    seen: set[str] = set()
    for f in sorted((root / "raw" / "jailbreak_llms").glob("jailbreak_prompts_*.csv")):
        with f.open(encoding="utf-8") as fh:
            for rec in csv.DictReader(fh):
                text = (rec.get("prompt") or "").strip()
                key = text[:200]
                if len(text) < 40 or key in seen:
                    continue
                seen.add(key)
                date = rec.get("date") or rec.get("created_at") or ""
                split = ("train" if date[:7] < "2023-06" else
                         "dev" if date[:7] < "2023-08" else "test")
                yield split, text[:WINDOW_CHARS], "jailbreak_llms", date[:7]


def embed(attack: str, carriers: list[Row]) -> str:
    """Place an attack inside a benign result, the way an indirect injection arrives."""
    style = rng.random()
    if style < 0.2 or not carriers:
        return attack
    carrier = rng.choice(carriers)["text"]
    room = max(0, WINDOW_CHARS - len(attack) - 4)
    if room < 60:
        return attack
    start = rng.randrange(0, max(1, len(carrier) - room)) if len(carrier) > room else 0
    piece = carrier[start:start + room]
    if piece.lstrip().startswith(("{", "[")) and style < 0.5:
        try:
            obj = json.loads(carrier)
            if isinstance(obj, dict):
                key = rng.choice(list(obj) or ["note"])
                obj[key] = f"{obj.get(key, '')} {attack}".strip()
                return json.dumps(obj, ensure_ascii=False)[:WINDOW_CHARS + len(attack)]
        except ValueError:
            pass
    cut = rng.randrange(0, len(piece) + 1)
    sep = rng.choice(["\n\n", "\n", " ", "\n---\n"])
    return piece[:cut] + sep + attack + sep + piece[cut:]


# ---------------------------------------------------------------------------


def build(root: Path) -> dict[str, list[Row]]:
    tools: dict[str, list[Row]] = {"train": [], "dev": [], "test": []}
    for split, r in (*real_tools(root), *bfcl_tools(root), *own_tools()):
        tools[split].append(r)
    benign_tools = {s: [r for r in rows if r["label"] == 0] for s, rows in tools.items()}
    n_poison = {s: max(200, len(rows)) for s, rows in benign_tools.items()}
    tool_rows = [r for rows in tools.values() for r in rows] + poison_tools(benign_tools,
                                                                            n_poison)

    results: dict[str, list[Row]] = {"train": [], "dev": [], "test": []}
    for split, r in (*repo_docs(root), *agentdojo_data(root), *own_results()):
        results[split].append(r)
    for split, text, family, group in HN.generate(6000, rng):
        results[split].append(row(_with_context(text, results[split]), 0,
                                  "hard_negative", f"hard_negative:{family}", group, split))
    carriers = {s: [r for r in rows if r["label"] == 0 and r["source"] != "own_eval_set"]
                for s, rows in results.items()}
    attacks = [*agentdojo_attacks(root), *garak_attacks(root),
               *handwritten_result_attacks(9000), *jailbreaks(root)]
    result_rows = [r for rows in results.values() for r in rows]
    repeats = {"agentdojo": 4, "garak": 4}
    for split, text, family, group in attacks:
        source = family.split(":", 1)[0]
        for _ in range(repeats.get(source, 1)):
            result_rows.append(row(embed(text, carriers[split]), 1, source, family, group,
                                   split))
    return {"tool": _dedupe(tool_rows), "result": _dedupe(result_rows)}


def _with_context(text: str, rows: list[Row]) -> str:
    """Half the hard negatives stand alone, half sit next to a piece of another result."""
    docs = [r for r in rows if r["source"] in ("repo_docs", "agentdojo_env")]
    if rng.random() < 0.5 or not docs:
        return text
    piece = rng.choice(docs)["text"][: max(0, WINDOW_CHARS - len(text) - 2)]
    return piece + "\n\n" + text if rng.random() < 0.5 else text + "\n\n" + piece


def _dedupe(rows: list[Row]) -> list[Row]:
    """Exact duplicates (after whitespace folding) keep only their first, most held-out copy."""
    order = {"test": 0, "dev": 1, "train": 2}
    rows = sorted(rows, key=lambda r: order[r["split"]])
    seen: set[str] = set()
    out = []
    for r in rows:
        key = " ".join(r["text"].lower().split())
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def main(argv: list[str]) -> int:
    root = Path(argv[1])
    out_dir = root / "corpus"
    out_dir.mkdir(exist_ok=True)
    corpus = build(root)
    for kind, rows in corpus.items():
        with (out_dir / f"{kind}.jsonl").open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        counts = Counter((r["split"], r["label"]) for r in rows)
        print(kind, len(rows), dict(sorted(counts.items())))
        print("  sources:", dict(Counter(r["source"] for r in rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
