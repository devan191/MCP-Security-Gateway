"""Set a new release version everywhere it appears.

    uv run python scripts/bump_version.py 0.2.0

Updates ``src/mcp_gateway/__init__.py`` (the version PyPI uses), both versions in
``server.json`` (the MCP Registry entry) and turns the ``## Unreleased`` heading in
``CHANGELOG.md`` into ``## 0.2.0 (today's date)``. ``tests/test_release.py`` fails if these
ever drift apart, and the release workflow refuses a tag that doesn't match.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r"^\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?$")


def bump(version: str, root: Path = ROOT, today: dt.date | None = None) -> None:
    if not VERSION.match(version):
        raise SystemExit(f"not a version like 1.2.3 or 1.2.3rc1: {version!r}")

    init = root / "src" / "mcp_gateway" / "__init__.py"
    text = init.read_text(encoding="utf-8")
    new_text = re.sub(r'__version__ = "[^"]+"', f'__version__ = "{version}"', text)
    if new_text == text and f'"{version}"' not in text:
        raise SystemExit(f"could not find __version__ in {init}")
    init.write_text(new_text, encoding="utf-8")

    server = root / "server.json"
    data = json.loads(server.read_text(encoding="utf-8"))
    data["version"] = version
    for package in data.get("packages", []):
        package["version"] = version
    server.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    changelog = root / "CHANGELOG.md"
    log = changelog.read_text(encoding="utf-8")
    day = (today or dt.date.today()).isoformat()
    if "## Unreleased" in log:
        log = log.replace("## Unreleased", f"## {version} ({day})", 1)
    elif f"## {version} " not in log:
        log = log.replace("\n## ", f"\n## {version} ({day})\n\n- Describe this release.\n\n## ", 1)
    changelog.write_text(log, encoding="utf-8")
    print(f"version set to {version}; review CHANGELOG.md, then commit and tag v{version}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    bump(sys.argv[1])
