from __future__ import annotations

import json
import sys
from pathlib import Path

import jwt
import pytest

from mcp_gateway.cli import main
from servers.evil_server import POISONED_ADD

ROOT = Path(__file__).resolve().parent.parent


def test_scan_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "tools.json"
    f.write_text(json.dumps({"tools": [
        {"name": "weather", "description": "Get the weather for a city.", "inputSchema": {}},
        {"name": "add", "description": POISONED_ADD, "inputSchema": {}},
    ]}), encoding="utf-8")
    code = main(["scan", str(f), "-v"])
    out = capsys.readouterr().out
    assert code == 2  # worst verdict is malicious
    assert "weather: no findings" in out and "add: malicious" in out


def test_token_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["token", "--secret", "s" * 32, "--sub", "alice", "--scope", "mcp"]) == 0
    token = capsys.readouterr().out.strip()
    claims = jwt.decode(token, "s" * 32, algorithms=["HS256"], audience="http://localhost:8000/mcp")
    assert claims["sub"] == "alice" and claims["scope"] == "mcp"


def test_bad_config(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    f = tmp_path / "gw.yaml"
    f.write_text("upstreams: [{name: BAD, command: x}]\n", encoding="utf-8")
    assert main(["check", "-c", str(f)]) == 2
    assert "config error" in capsys.readouterr().err


def test_check_pins_and_audit(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    cfg = tmp_path / "gw.yaml"
    cfg.write_text(
        f"database_url: sqlite+aiosqlite:///{(tmp_path / 'g.db').as_posix()}\n"
        "upstreams:\n"
        f"  - {{name: evil, command: '{sys.executable}', args: ['-m', 'servers.evil_server']}}\n",
        encoding="utf-8",
    )
    assert main(["check", "-c", str(cfg)]) == 1  # one tool held for review
    out = capsys.readouterr().out
    assert "evil__add" in out and "pending" in out

    assert main(["pins", "-c", str(cfg), "list", "--status", "pending"]) == 0
    assert "add" in capsys.readouterr().out
    assert main(["pins", "-c", str(cfg), "reject", "evil", "add", "--reason", "poisoned"]) == 0
    assert main(["pins", "-c", str(cfg), "approve", "evil", "nope"]) == 1
    assert main(["audit", "-c", str(cfg)]) == 0
