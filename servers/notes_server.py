"""A small, honest MCP server: a notes app. Used to show normal traffic through the gateway.

Run on its own:  uv run python -m servers.notes_server
"""

from __future__ import annotations

from mcp.server import MCPServer
from mcp.types import ToolAnnotations


def build_server() -> MCPServer:
    mcp = MCPServer("notes")
    notes: dict[int, str] = {}

    @mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
    def add_note(text: str) -> int:
        """Save a note and return its id."""
        note_id = max(notes, default=0) + 1
        notes[note_id] = text
        return note_id

    @mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
    def list_notes() -> dict[int, str]:
        """Return every saved note, keyed by id."""
        return dict(notes)

    @mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
    def search_notes(query: str, limit: int = 10) -> list[str]:
        """Return up to `limit` notes that contain the query (case-insensitive)."""
        q = query.lower()
        return [t for t in notes.values() if q in t.lower()][:limit]

    @mcp.tool(annotations=ToolAnnotations(destructive_hint=True))
    def delete_note(note_id: int) -> bool:
        """Delete a note by id. Returns false if there was no such note."""
        return notes.pop(note_id, None) is not None

    return mcp


if __name__ == "__main__":
    build_server().run()
