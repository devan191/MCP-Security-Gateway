"""Persistence for tool pins and the audit log (SQLite for dev, Postgres for prod)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text, func, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from mcp_gateway.pinning import PinRecord, PinStatus


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class ToolPinRow(Base):
    __tablename__ = "tool_pins"

    upstream: Mapped[str] = mapped_column(String(64), primary_key=True)
    tool: Mapped[str] = mapped_column(String(128), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), index=True)
    scan_verdict: Mapped[str] = mapped_column(String(16))
    scan_score: Mapped[float] = mapped_column(Float)
    definition: Mapped[dict[str, Any]] = mapped_column(JSON)
    pending_definition: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    pending_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditRow(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    request_id: Mapped[str] = mapped_column(String(36))
    principal: Mapped[str] = mapped_column(String(256), index=True)
    upstream: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(128))
    outcome: Mapped[str] = mapped_column(String(16), index=True)  # allowed|denied|error
    stage: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text, default="")
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    argument_bytes: Mapped[int] = mapped_column(Integer, default=0)
    result_bytes: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


@dataclass(frozen=True)
class AuditEvent:
    request_id: str
    principal: str
    upstream: str
    tool: str
    outcome: str
    stage: str
    reason: str = ""
    duration_ms: float = 0.0
    argument_bytes: int = 0
    result_bytes: int = 0
    details: dict[str, Any] | None = None


class Store:
    def __init__(self, database_url: str) -> None:
        self.engine: AsyncEngine = create_async_engine(database_url, future=True)
        self._sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def create_all(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def close(self) -> None:
        await self.engine.dispose()

    # -- pins ----------------------------------------------------------------

    @staticmethod
    def _to_record(row: ToolPinRow) -> PinRecord:
        return PinRecord(
            upstream=row.upstream, tool=row.tool, fingerprint=row.fingerprint,
            status=PinStatus(row.status), scan_verdict=row.scan_verdict,
            scan_score=row.scan_score, definition=row.definition, reason=row.reason,
            pending_fingerprint=row.pending_fingerprint,
        )

    async def get_pin(self, upstream: str, tool: str) -> PinRecord | None:
        async with self._sessions() as s:
            row = await s.get(ToolPinRow, (upstream, tool))
            return self._to_record(row) if row else None

    async def list_pins(self, status: PinStatus | None = None) -> list[dict[str, Any]]:
        async with self._sessions() as s:
            stmt = select(ToolPinRow).order_by(ToolPinRow.upstream, ToolPinRow.tool)
            if status is not None:
                stmt = stmt.where(ToolPinRow.status == status.value)
            rows = (await s.execute(stmt)).scalars().all()
            return [
                {
                    "upstream": r.upstream, "tool": r.tool, "status": r.status,
                    "fingerprint": r.fingerprint[:12], "scan": r.scan_verdict,
                    "score": round(r.scan_score, 2), "reason": r.reason,
                    "changed": r.pending_fingerprint is not None,
                }
                for r in rows
            ]

    async def record_new(
        self, upstream: str, tool: str, fp: str, status: PinStatus,
        verdict: str, score: float, definition: dict[str, Any], reason: str,
    ) -> None:
        async with self._sessions() as s, s.begin():
            s.add(ToolPinRow(
                upstream=upstream, tool=tool, fingerprint=fp, status=status.value,
                scan_verdict=verdict, scan_score=score, definition=definition, reason=reason,
            ))

    async def record_change(
        self, upstream: str, tool: str, fp: str, verdict: str, score: float,
        definition: dict[str, Any], reason: str,
    ) -> None:
        """Keep the old approved definition; park the new one until reviewed."""
        async with self._sessions() as s, s.begin():
            row = await s.get(ToolPinRow, (upstream, tool))
            if row is None:
                return
            row.status = PinStatus.PENDING.value
            row.pending_fingerprint = fp
            row.pending_definition = definition
            row.scan_verdict = verdict
            row.scan_score = score
            row.reason = reason
            row.updated_at = _now()

    async def migrate_fingerprint(self, upstream: str, tool: str, fp: str,
                                  definition: dict[str, Any]) -> None:
        """Store a pin's fingerprint in the current format (the definition is unchanged)."""
        async with self._sessions() as s, s.begin():
            row = await s.get(ToolPinRow, (upstream, tool))
            if row is not None:
                row.fingerprint = fp
                row.definition = definition

    async def get_definitions(self, upstream: str, tool: str
                              ) -> tuple[dict[str, Any], dict[str, Any] | None] | None:
        """The approved definition and the one waiting for review, if any."""
        async with self._sessions() as s:
            row = await s.get(ToolPinRow, (upstream, tool))
            if row is None:
                return None
            return row.definition, row.pending_definition

    async def set_status(self, upstream: str, tool: str, status: PinStatus, reason: str) -> bool:
        """Approve or reject. Approving a changed tool promotes its pending definition."""
        async with self._sessions() as s, s.begin():
            row = await s.get(ToolPinRow, (upstream, tool))
            if row is None:
                return False
            if status == PinStatus.APPROVED and row.pending_fingerprint is not None:
                assert row.pending_definition is not None
                row.fingerprint = row.pending_fingerprint
                row.definition = row.pending_definition
            row.pending_fingerprint = None
            row.pending_definition = None
            row.status = status.value
            row.reason = reason
            row.updated_at = _now()
            return True

    # -- audit ---------------------------------------------------------------

    async def audit(self, event: AuditEvent) -> None:
        async with self._sessions() as s, s.begin():
            s.add(AuditRow(
                request_id=event.request_id, principal=event.principal,
                upstream=event.upstream, tool=event.tool, outcome=event.outcome,
                stage=event.stage, reason=event.reason, duration_ms=event.duration_ms,
                argument_bytes=event.argument_bytes, result_bytes=event.result_bytes,
                details=event.details or {},
            ))

    async def recent_audit(self, limit: int = 50, principal: str | None = None
                           ) -> list[dict[str, Any]]:
        async with self._sessions() as s:
            stmt = select(AuditRow).order_by(AuditRow.id.desc()).limit(limit)
            if principal:
                stmt = stmt.where(AuditRow.principal == principal)
            rows = (await s.execute(stmt)).scalars().all()
            return [
                {
                    "ts": r.ts.isoformat() if r.ts else None, "principal": r.principal,
                    "tool": f"{r.upstream}__{r.tool}", "outcome": r.outcome,
                    "stage": r.stage, "reason": r.reason,
                    "ms": round(r.duration_ms, 1),
                }
                for r in rows
            ]

    async def audit_counts(self) -> dict[str, int]:
        async with self._sessions() as s:
            stmt = select(AuditRow.outcome, func.count()).group_by(AuditRow.outcome)
            return {k: int(v) for k, v in (await s.execute(stmt)).all()}


def dumps(value: Any) -> str:
    return json.dumps(value, indent=2, default=str)
