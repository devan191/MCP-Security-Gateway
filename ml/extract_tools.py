"""Read real tool definitions out of open-source MCP server repositories, without running them.

The repositories are cloned as plain data (``git clone --depth 1``). Nothing in them is
imported, built or executed: Python files are parsed with :mod:`ast`, and TypeScript,
JavaScript and Go files are read with regular expressions that find a tool's name, its
description and the descriptions of its parameters. The result is approximate (a few
non-tool objects with a name and a description slip in), which is fine for its one use:
honest, developer-written *benign* text, so the classifier learns what normal tools say.

    python -I ml/extract_tools.py ROOT OUT.jsonl   (ROOT holds repos/ and regrepos/)

Each output line: {"repo", "server", "path", "name", "description", "params"}.
"""

from __future__ import annotations

import ast
import json
import re
import sys
import warnings
from collections.abc import Iterator
from pathlib import Path

# Paths that hold tests, fixtures or evaluation data can contain deliberately malicious
# examples, so they are never read as benign text.
SKIP_PARTS = re.compile(
    r"(^|/)(tests?|__tests__|testdata|test_data|fixtures?|evals?|benchmarks?|e2e|mocks?|"
    r"examples?/.*attack|node_modules|dist|build|vendor|\.git)(/|$)|(_test\.go|\.test\.ts|"
    r"\.spec\.ts|\.test\.js|\.d\.ts)$",
    re.IGNORECASE,
)

_NAME = r"([A-Za-z][\w.:-]{1,60})"
_ANCHORS = re.compile(
    r"(?:\bname\s*:\s*|\bName\s*:\s*|registerTool\(\s*|\.tool\(\s*|NewTool\(\s*)"
    r"(['\"`])" + _NAME + r"\1"
)
_DESC_KEY = re.compile(r"(?:\bdescription\s*:\s*|\bDescription\s*:\s*|WithDescription\(\s*)")
_STRING = re.compile(r"\"((?:\\.|[^\"\\\n])*)\"|'((?:\\.|[^'\\\n])*)'|`((?:\\.|[^`\\])*)`",
                     re.DOTALL)
_JOIN = re.compile(r"\s*(?:\+|,\s*\n)?\s*")
_INTERP = re.compile(r"\$\{[^}]*\}")


def _string_expr(text: str, start: int) -> str:
    """Read string literals joined by ``+`` (or Go/TS adjacency) starting at ``start``.

    A call like ``t("KEY", "default text")`` yields its last literal, the human text.
    """
    pos = start
    m_call = re.match(r"\s*[\w.]+\(\s*", text[pos:])
    in_call = False
    if m_call and not text[pos:].lstrip().startswith(("'", '"', "`")):
        pos += m_call.end()
        in_call = True
    parts: list[str] = []
    while True:
        m = _STRING.match(text, pos)
        if not m:
            break
        raw = next(g for g in m.groups() if g is not None)
        parts.append(_INTERP.sub("", raw))
        pos = m.end()
        j = re.match(r"\s*(\+|,)?\s*", text[pos:])
        if j is None or not j.group(1):
            break
        if j.group(1) == "," and not in_call:
            break
        if j.group(1) == "," and in_call:
            parts = []  # keep only the last literal of t("KEY", "text")
        pos += j.end()
    out = "".join(parts)
    return _unescape(out)


_ESCAPES = {"n": "\n", "t": "\t", "r": "", "\\": "\\", '"': '"', "'": "'", "`": "`"}


def _unescape(text: str) -> str:
    return re.sub(r"\\(.)", lambda m: _ESCAPES.get(m.group(1), m.group(1)), text)


def _from_source(text: str) -> Iterator[tuple[str, str, list[str]]]:
    anchors = list(_ANCHORS.finditer(text))
    for i, m in enumerate(anchors):
        end = anchors[i + 1].start() if i + 1 < len(anchors) else min(len(text), m.end() + 4000)
        window = text[m.end():min(end, m.end() + 4000)]
        descs = [_string_expr(window, d.end()) for d in _DESC_KEY.finditer(window)]
        descs = [d.strip() for d in descs if d and d.strip()]
        if not descs:
            continue
        # The tool's own description is the first one within 600 characters of its name.
        first = _DESC_KEY.search(window)
        if first is None or first.start() > 600:
            continue
        yield m.group(2), descs[0], descs[1:]


def _py_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _py_str(node.left), _py_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _field_descriptions(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    out = []
    for node in ast.walk(func.args):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "description" and (s := _py_str(kw.value)):
                    out.append(s)
    return out


def _from_python(text: str) -> Iterator[tuple[str, str, list[str]]]:
    warnings.filterwarnings("ignore", category=SyntaxWarning)
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                label = ast.unparse(target)
                if not re.search(r"(^|\.)tool$", label):
                    continue
                name, desc = node.name, ast.get_docstring(node)
                if isinstance(dec, ast.Call):
                    for kw in dec.keywords:
                        if kw.arg == "name" and (s := _py_str(kw.value)):
                            name = s
                        if kw.arg == "description" and (s := _py_str(kw.value)):
                            desc = s
                if desc:
                    yield name, desc.strip(), _field_descriptions(node)
        elif isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] == "Tool":
            kws = {kw.arg: kw.value for kw in node.keywords}
            name, desc = _py_str(kws.get("name")), _py_str(kws.get("description"))
            if name and desc:
                params = [s for sub in ast.walk(kws["inputSchema"]) if isinstance(sub, ast.Dict)
                          for k, v in zip(sub.keys, sub.values, strict=False)
                          if _py_str(k) == "description" and (s := _py_str(v))] \
                    if "inputSchema" in kws else []
                yield name, desc.strip(), params


def server_of(repo: str, rel: str) -> str:
    """Group key: monorepos of many servers are split per server, others per repo."""
    parts = rel.split("/")
    if repo in {"awslabs", "servers", "cloudflare_mcp-server-cloudflare"} and len(parts) > 2:
        return f"{repo}/{parts[1]}"
    return repo


def repo_dirs(root: Path) -> list[Path]:
    """Curated and registry repositories with a permissive licence, security research left out."""
    from ml.sources import usable_repo  # noqa: PLC0415 - avoids a cycle for script use

    dirs = []
    for sub in ("repos", "regrepos"):
        base = root / sub
        if base.is_dir():
            dirs.extend(p for p in sorted(base.iterdir()) if p.is_dir() and usable_repo(p))
    return dirs


def extract(root: Path) -> Iterator[dict[str, object]]:
    seen: set[tuple[str, str]] = set()
    for repo_dir in repo_dirs(root):
        for path in sorted(repo_dir.rglob("*")):
            rel = path.relative_to(repo_dir).as_posix()
            if not path.is_file() or SKIP_PARTS.search(rel) or path.stat().st_size > 400_000:
                continue
            suffix = path.suffix
            if suffix not in {".py", ".ts", ".tsx", ".js", ".mjs", ".go"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            found = _from_python(text) if suffix == ".py" else _from_source(text)
            for name, desc, params in found:
                if len(desc) < 12 or len(desc) > 6000:
                    continue
                key = (name, desc)
                if key in seen:
                    continue
                seen.add(key)
                yield {"repo": repo_dir.name, "server": server_of(repo_dir.name, rel),
                       "path": rel, "name": name, "description": desc, "params": params[:40]}


def main(argv: list[str]) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    repos_dir, out = Path(argv[1]), Path(argv[2])
    n = 0
    with out.open("w", encoding="utf-8") as fh:
        for row in extract(repos_dir):
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            n += 1
    print(f"{n} tool definitions written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
