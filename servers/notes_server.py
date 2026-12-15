"""The honest notes server now ships inside the package as ``mcp_gateway.demo.notes``.

This module stays so existing configs that run ``python -m servers.notes_server`` keep working.
"""

from __future__ import annotations

from mcp_gateway.demo.notes import build_server

__all__ = ["build_server"]

if __name__ == "__main__":
    build_server().run()
