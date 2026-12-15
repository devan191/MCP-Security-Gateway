"""Release plumbing: one version everywhere, the registry name, and the starter config."""

from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import sys
import tomllib
from pathlib import Path

import pytest

from mcp_gateway import __version__
from mcp_gateway.cli import main, starter_config
from mcp_gateway.config import load_config

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from bump_version import bump  # noqa: E402


def _server_json() -> dict[str, object]:
    data: dict[str, object] = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    return data


def test_versions_agree() -> None:
    server = _server_json()
    packages = server["packages"]
    assert isinstance(packages, list)
    assert server["version"] == __version__
    assert all(p["version"] == __version__ for p in packages)
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## Unreleased" in changelog or f"## {__version__} (" in changelog


def test_registry_entry_matches_package() -> None:
    server = _server_json()
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    packages = server["packages"]
    assert isinstance(packages, list)
    assert packages[0]["identifier"] == pyproject["project"]["name"]
    # `uvx <package>` runs the script named like the package.
    assert pyproject["project"]["name"] in pyproject["project"]["scripts"]
    # The registry proves ownership by finding this line in the README that PyPI shows.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"mcp-name: (\S+)", readme)
    assert match and match.group(1) == server["name"]


def test_bump_version(tmp_path: Path) -> None:
    (tmp_path / "src" / "mcp_gateway").mkdir(parents=True)
    shutil.copy(ROOT / "src" / "mcp_gateway" / "__init__.py", tmp_path / "src" / "mcp_gateway")
    shutil.copy(ROOT / "server.json", tmp_path)
    changelog = "# Changelog\n\n## Unreleased\n\n- x\n"
    (tmp_path / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    bump("9.8.7", root=tmp_path, today=dt.date(2027, 1, 2))
    assert '__version__ = "9.8.7"' in (tmp_path / "src/mcp_gateway/__init__.py").read_text()
    data = json.loads((tmp_path / "server.json").read_text())
    assert data["version"] == "9.8.7" and data["packages"][0]["version"] == "9.8.7"
    assert "## 9.8.7 (2027-01-02)" in (tmp_path / "CHANGELOG.md").read_text()
    with pytest.raises(SystemExit):
        bump("not-a-version", root=tmp_path)


def test_init_writes_a_working_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "conf" / "gateway.yaml"
    assert main(["init", "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == starter_config()
    assert main(["init", "-o", str(out)]) == 1  # never overwrites by accident
    assert main(["init", "-o", str(out), "--force"]) == 0

    cfg = load_config(out)
    notes = cfg.upstreams[0]
    assert notes.command == sys.executable
    assert (out.parent.resolve().as_posix() + "/gateway.db") in cfg.database_url

    capsys.readouterr()
    assert main(["--plain-logs", "--log-level", "WARNING", "check", "-c", str(out)]) == 0
    report = capsys.readouterr().out
    assert "notes__add_note" in report and "approved" in report
    assert (out.parent / "gateway.db").exists()
