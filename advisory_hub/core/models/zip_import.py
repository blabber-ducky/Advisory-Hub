"""A zip of .eml/.msg files uploaded from the tracker, ingested by the worker.

The row is the job: the worker's zip-import poller claims QUEUED rows,
records progress after every entry (`next_entry`), and keeps
`heartbeat_at` fresh so a row whose worker died is picked up again and
resumed where it stopped. See D-053 and docs/ingestion.md §15.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base, TimestampMixin, UUIDPrimaryKey, enum_column
from .enums import ZipImportStatus

if TYPE_CHECKING:
    from .user import User


class ZipImport(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "zip_import"

    #: As uploaded — display only; the file on disk is named by `id`.
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    #: Entries in the zip's central directory (incl. folders and non-email files).
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[ZipImportStatus] = enum_column(
        ZipImportStatus, nullable=False, default=ZipImportStatus.QUEUED, index=True
    )

    #: Index of the next central-directory entry to handle — the resume point.
    next_entry: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    #: Uncompressed bytes actually read so far (capped by ZIP_MAX_UNCOMPRESSED_BYTES).
    uncompressed_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )
    ingested: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    duplicates: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    #: Claimed by the inbox poller first; it ingests them, not this import.
    queued: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    #: Entries not ingested: not an email, nested archive, encrypted, too big, …
    skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    #: `[{"entry": name, "reason": text}]` for skipped and failed entries,
    #: capped (PROBLEMS_KEPT) so one bad zip can't bloat the row.
    problems: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    #: Why the whole import stopped, when FAILED.
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("user_account.id", ondelete="SET NULL"), nullable=True
    )
    #: Who uploaded it, as the audit trail of each ingested advisory names them.
    created_by_label: Mapped[str | None] = mapped_column(String(320), nullable=True)
    created_by_ip: Mapped[str | None] = mapped_column(INET, nullable=True)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_by: Mapped[User | None] = relationship()

    @property
    def handled(self) -> int:
        """Email entries dealt with so far, whatever the outcome."""
        return self.ingested + self.duplicates + self.failed + self.queued + self.skipped

    @property
    def is_active(self) -> bool:
        return self.status in (ZipImportStatus.QUEUED, ZipImportStatus.RUNNING)
