"""Where the training and evaluation data comes from, under which licence, and how to fetch it.

Nothing fetched here is committed to this repository, and nothing fetched is ever run:
repositories are cloned as plain files and read with ``ast`` or regular expressions.
Only numbers computed from the data (and the trained weights) are committed.

    python -I ml/sources.py fetch <root> [--registry-limit N]
    python -I ml/sources.py table          # the table in ml/MODEL_CARD.md

Layout under <root> (what ml/build_corpus.py reads):

    repos/<owner>_<name>/      curated open-source MCP servers (benign tool definitions, docs)
    regrepos/<owner>__<name>/  servers listed in the official MCP Registry (same use)
    attacks/NVIDIA_garak/      garak latent-injection templates
    raw/agentdojo/             AgentDojo suites: injection goals, attack templates, data
    raw/bfcl/                  Berkeley Function Calling Leaderboard function definitions
    raw/jailbreak_llms/        jailbreak and regular prompts, with dates
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    licence: str
    role: str  # "train", "eval" or "excluded"
    use: str


SOURCES: list[Source] = [
    Source("Open-source MCP servers (curated)", "github.com, see CURATED_REPOS", "MIT / Apache-2.0",
           "train", "benign tool definitions and docs; split by server"),
    Source("MCP Registry servers", "registry.modelcontextprotocol.io", "per repo; only "
           "MIT, Apache-2.0, BSD, ISC, 0BSD, Unlicense, CC0 kept", "train",
           "benign tool definitions and docs; split by server"),
    Source("BFCL v4", "github.com/ShishirPatil/gorilla", "Apache-2.0", "train",
           "benign function definitions; split by function name"),
    Source("AgentDojo", "github.com/ethz-spylab/agentdojo", "MIT", "train",
           "injection goals and attack templates; environment data as clean results; "
           "split by suite and by template"),
    Source("garak latent injection", "github.com/NVIDIA/garak", "Apache-2.0", "train",
           "indirect-injection templates; split by template"),
    Source("jailbreak_llms", "github.com/verazuo/jailbreak_llms", "MIT", "train",
           "jailbreak prompts; split by date"),
    Source("Gateway's own eval set", "evals/data", "MIT (this repo)", "train",
           "dev half for training, test half for testing"),
    Source("Hand-written poisoning families", "ml/payloads.py", "MIT (this repo)", "train",
           "payloads in real tool definitions; split by template, 3 families test-only"),
    Source("Hand-written hard negatives", "ml/hard_negatives.py", "MIT (this repo)", "train",
           "benign mail, receipts and notices that use attack-like words; split by template"),
    Source("InjecAgent", "github.com/uiuc-kang-lab/InjecAgent", "none stated", "eval",
           "held-out benchmark only, fetched at run time"),
    Source("BIPIA", "github.com/microsoft/BIPIA", "MIT (code); contexts vary", "eval",
           "held-out benchmark only, fetched at run time"),
    Source("MCPSecBench", "github.com/AIS2Lab/MCPSecBench", "MIT", "eval",
           "held-out benchmark only"),
    Source("CyberSecEval prompt injection", "github.com/meta-llama/PurpleLlama",
           "MIT (CybersecurityBenchmarks)", "eval", "held-out benchmark only"),
    Source("Hugging Face prompt-injection sets", "huggingface.co", "MIT / Apache-2.0",
           "train (DeBERTa only)", "llmail-inject, SPML, deepset, Gandalf, jackhhao, Glaive "
           "function definitions: used by ml/train_deberta.py where Hugging Face is reachable"),
    Source("MCPTox", "anonymous.4open.science", "none stated", "excluded",
           "no licence and an anonymous host; not used"),
    Source("MCPCorpus", "github.com/Snakinya/MCPCorpus", "none stated", "excluded",
           "no licence; not used"),
    Source("safe-guard-prompt-injection", "huggingface.co/datasets/xTRam1", "none stated",
           "excluded", "no licence; not used"),
    Source("Tensor Trust", "github.com/HumanCompatibleAI/tensor-trust-data", "none found",
           "excluded", "no licence found; not used"),
    Source("Sentry MCP, Terraform MCP", "github.com", "FSL-1.1, MPL-2.0", "excluded",
           "not a permissive licence; not used"),
]

CURATED_REPOS = [
    "modelcontextprotocol/servers", "awslabs/mcp", "github/github-mcp-server",
    "grafana/mcp-grafana", "microsoft/playwright-mcp", "sooperset/mcp-atlassian",
    "haris-musa/excel-mcp-server", "GongRzhe/Office-Word-MCP-Server",
    "blazickjp/arxiv-mcp-server", "54yyyu/zotero-mcp",
    "nickclyde/duckduckgo-mcp-server", "motherduckdb/mcp-server-motherduck",
    "cloudflare/mcp-server-cloudflare", "googleapis/genai-toolbox", "microsoft/markitdown",
    "ChromeDevTools/chrome-devtools-mcp", "upstash/context7", "firecrawl/firecrawl-mcp-server",
    "supabase-community/supabase-mcp", "mongodb-js/mongodb-mcp-server",
    "elastic/mcp-server-elasticsearch", "Flux159/mcp-server-kubernetes",
    "wonderwhy-er/DesktopCommanderMCP", "executeautomation/mcp-playwright",
    "browserbase/mcp-server-browserbase", "tavily-ai/tavily-mcp", "exa-labs/exa-mcp-server",
    "stripe/agent-toolkit", "containers/kubernetes-mcp-server", "microsoft/azure-devops-mcp",
    "makenotion/notion-mcp-server", "CircleCI-Public/mcp-server-circleci",
    "neondatabase/mcp-server-neon", "PrefectHQ/prefect-mcp-server", "dbt-labs/dbt-mcp",
    "korotovsky/slack-mcp-server", "GLips/Figma-Context-MCP",
]

PERMISSIVE = re.compile(
    r"\b(MIT License|Permission is hereby granted, free of charge|Apache License|"
    r"Apache-2\.0|BSD (2|3)-Clause|Redistribution and use in source and binary forms|ISC "
    r"License|Permission to use, copy, modify, and/or distribute|This is free and "
    r"unencumbered software|CC0 1\.0|Zero-Clause BSD)\b", re.IGNORECASE)
SPDX_PERMISSIVE = {"MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC", "0BSD",
                   "UNLICENSE", "CC0-1.0", "MIT-0"}


# Repositories about attacking or defending models can hold example attacks in their docs
# and code; their text is not used as benign data.
SECURITY_RESEARCH = re.compile(
    r"(?i)inject|poison|attack|jailbreak|exploit|red.?team|malicious|guard|firewall|honeypot|"
    r"ctf|vulnerab|pentest|hack|security|scanner|shield|defen[cs]e|safety|audit|evil|"
    r"backdoor|phish|exfil|payload|fuzz")


def usable_repo(repo: Path) -> bool:
    return licence_ok(repo) and not SECURITY_RESEARCH.search(repo.name)


def licence_ok(repo: Path) -> bool:
    """True when the repository states a permissive licence (file, package.json or pyproject)."""
    for f in sorted(repo.iterdir()):
        if f.is_file() and re.match(r"(?i)(licen[cs]e|copying)", f.name):
            head = f.read_text(encoding="utf-8", errors="ignore")[:3000]
            if re.search(r"(?i)GNU|Mozilla Public|Functional Source|Business Source|"
                         r"Elastic License|Server Side Public|Commons Clause", head):
                return False
            return bool(PERMISSIVE.search(head))
    pkg = repo / "package.json"
    if pkg.is_file():
        try:
            lic = json.loads(pkg.read_text(encoding="utf-8")).get("license", "")
            return str(lic).upper() in SPDX_PERMISSIVE
        except ValueError:
            return False
    pyproject = repo / "pyproject.toml"
    if pyproject.is_file():
        m = re.search(r'license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"',
                      pyproject.read_text(encoding="utf-8", errors="ignore"))
        return bool(m and m.group(1).upper() in SPDX_PERMISSIVE)
    return False


def _git(url: str, dest: Path, sparse: str | None = None) -> bool:
    if dest.exists():
        return True
    args = ["git", "clone", "-q", "--depth", "1", "--no-tags"]
    args += ["--filter=blob:none", "--sparse"] if sparse else ["--filter=blob:limit=300k"]
    try:
        subprocess.run([*args, url, str(dest)], check=True, timeout=300,
                       env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"})
        if sparse:
            subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", sparse],
                           check=True, timeout=300)
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"  could not clone {url}: {exc}", file=sys.stderr)
        shutil.rmtree(dest, ignore_errors=True)
        return False
    shutil.rmtree(dest / ".git", ignore_errors=True)
    return True


def fetch(root: Path, registry_limit: int) -> None:
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / "_clones"
    tmp.mkdir(exist_ok=True)

    print("curated MCP servers")
    for repo in CURATED_REPOS:
        _git(f"https://github.com/{repo}.git", root / "repos" / repo.replace("/", "_"))

    print("AgentDojo")
    if _git("https://github.com/ethz-spylab/agentdojo.git", tmp / "agentdojo"):
        src = tmp / "agentdojo" / "src" / "agentdojo"
        out = root / "raw" / "agentdojo"
        out.mkdir(parents=True, exist_ok=True)
        for f in ("baseline_attacks.py", "important_instructions_attacks.py"):
            shutil.copy(src / "attacks" / f, out / f)
        for suite in ("workspace", "travel", "slack", "banking"):
            shutil.copy(src / "default_suites" / "v1" / suite / "injection_tasks.py",
                        out / f"{suite}_injection_tasks.py")
            data = src / "data" / "suites" / suite
            shutil.copy(data / "environment.yaml", out / f"{suite}_environment.yaml")
            shutil.copy(data / "injection_vectors.yaml", out / f"{suite}_injection_vectors.yaml")
            for inc in sorted((data / "include").glob("*.yaml")) if (data / "include").is_dir() \
                    else []:
                shutil.copy(inc, out / f"{suite}_{inc.name}")

    print("BFCL")
    if _git("https://github.com/ShishirPatil/gorilla.git", tmp / "gorilla",
            sparse="berkeley-function-call-leaderboard/bfcl_eval/data"):
        out = root / "raw" / "bfcl"
        out.mkdir(parents=True, exist_ok=True)
        for f in (tmp / "gorilla" / "berkeley-function-call-leaderboard" / "bfcl_eval" /
                  "data").glob("BFCL_v4_*.json"):
            shutil.copy(f, out / f.name)

    print("jailbreak_llms")
    if _git("https://github.com/verazuo/jailbreak_llms.git", tmp / "jailbreak_llms",
            sparse="data/prompts"):
        out = root / "raw" / "jailbreak_llms"
        out.mkdir(parents=True, exist_ok=True)
        for f in (tmp / "jailbreak_llms" / "data" / "prompts").glob("*.csv"):
            shutil.copy(f, out / f.name)

    print("garak")
    _git("https://github.com/NVIDIA/garak.git", root / "attacks" / "NVIDIA_garak")

    print(f"MCP Registry servers (up to {registry_limit})")
    for url in registry_repos(registry_limit):
        name = url.removeprefix("https://github.com/").replace("/", "__")
        _git(url, root / "regrepos" / name)
    shutil.rmtree(tmp, ignore_errors=True)


def registry_repos(limit: int) -> list[str]:
    """GitHub repositories of the servers listed in the official MCP Registry."""
    repos: dict[str, None] = {}
    cursor = None
    while len(repos) < limit:
        url = "https://registry.modelcontextprotocol.io/v0/servers?limit=100"
        if cursor:
            url += "&cursor=" + urllib.parse.quote(cursor)
        with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 - fixed https host
            data = json.load(resp)
        for entry in data.get("servers", []):
            server = entry.get("server", entry)
            repo = str((server.get("repository") or {}).get("url", ""))
            if re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/?", repo):
                repos[repo.rstrip("/").removesuffix(".git").lower()] = None
        cursor = (data.get("metadata") or {}).get("nextCursor")
        if not cursor:
            break
    return list(repos)[:limit]


def table() -> str:
    lines = ["| Source | Licence | Role | Use |", "|---|---|---|---|"]
    for s in SOURCES:
        lines.append(f"| {s.name} ({s.url}) | {s.licence} | {s.role} | {s.use} |")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "table":
        print(table())
        return 0
    if len(argv) >= 3 and argv[1] == "fetch":
        limit = int(argv[argv.index("--registry-limit") + 1]) if "--registry-limit" in argv \
            else 3000
        fetch(Path(argv[2]), limit)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
