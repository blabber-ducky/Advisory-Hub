"""Zip imports — the database side: create, claim, progress, retry, discard.

The work itself (reading the zip, ingesting each email) is
`ingest.zip_import`; this module owns the `zip_import` row and its rules.
See D-053.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from pathlib import Path

from sqlalchemy import or_, select
from sqlalchemy.orm import Session as DbSession

from ...config import settings
from ..models.base import utcnow
from ..models.enums import ActorKind, Role, ZipImportStatus
from ..models.zip_import import ZipImport
from .audit import Actor, record
from .auth import Principal

__all__ = [
    "PROBLEMS_KEPT",
    "STALE_AFTER",
    "ZipImportNotFoundError",
    "ZipImportStateError",
    "actor_for",
    "claim_next",
    "create",
    "discard",
    "get",
    "recent",
    "retry",
    "upload_dir",
    "zip_path",
]

#: Problem entries kept on the row; the counts stay exact past this.
PROBLEMS_KEPT = 500

#: A RUNNING import whose worker hasn't checked in for this long is taken
#: over and resumed. Far longer than one email can take (the PDF sandbox
#: times out at PDF_TIMEOUT_SECONDS, 120 s by default).
STALE_AFTER = timedelta(minutes=10)

#: How long a finished import stays listed on the tracker page.
SHOWN_FOR = timedelta(hours=24)


class ZipImportNotFoundError(LookupError):
    pass


class ZipImportStateError(ValueError):
    """The import isn't in a state that allows this (shown verbatim)."""


def upload_dir() -> Path:
    """Where uploaded zips wait. Under PROCESSING_PATH — a data volume both
    app and worker mount — not /tmp, which is a 512 MB tmpfs in production.
    The dot keeps it apart from the inbox's per-worker claim folders."""
    return Path(settings.processing_path) / ".zip-uploads"


def zip_path(import_id: uuid.UUID) -> Path:
    return upload_dir() / f"{import_id}.zip"


def create(
    db: DbSession,
    *,
    import_id: uuid.UUID,
    filename: str,
    size_bytes: int,
    entry_count: int,
    actor: Actor,
) -> ZipImport:
    row = ZipImport(
        id=import_id,
        filename=filename[:500],
        size_bytes=size_bytes,
        entry_count=entry_count,
        status=ZipImportStatus.QUEUED,
        problems=[],
        created_by_id=actor.user_id,
        created_by_label=actor.label,
        created_by_ip=actor.ip_address,
    )
    db.add(row)
    db.flush()
    record(
        db,
        actor=actor,
        action="zip_import.uploaded",
        entity_type="zip_import",
        entity_id=row.id,
        detail={"filename": row.filename, "size_bytes": size_bytes, "entries": entry_count},
    )
    return row


def actor_for(row: ZipImport) -> Actor:
    """The uploader, so each advisory's ingest audit entry names them —
    the same as a direct upload — even though the worker does the work."""
    return Actor(
        kind=ActorKind.USER if row.created_by_id else ActorKind.SYSTEM,
        user_id=row.created_by_id,
        label=row.created_by_label or "zip-import",
        ip_address=str(row.created_by_ip) if row.created_by_ip else None,
    )


def get(db: DbSession, import_id: uuid.UUID) -> ZipImport:
    row = db.get(ZipImport, import_id)
    if row is None:
        raise ZipImportNotFoundError(str(import_id))
    return row


def recent(db: DbSession) -> list[ZipImport]:
    """For the tracker page: everything still in flight, plus anything that
    finished in the last day — newest first."""
    cutoff = utcnow() - SHOWN_FOR
    return list(
        db.scalars(
            select(ZipImport)
            .where(
                or_(
                    ZipImport.status.in_((ZipImportStatus.QUEUED, ZipImportStatus.RUNNING)),
                    ZipImport.created_at >= cutoff,
                    ZipImport.finished_at >= cutoff,
                )
            )
            .order_by(ZipImport.created_at.desc())
            .limit(20)
        )
    )


def claim_next(db: DbSession) -> ZipImport | None:
    """Take the oldest QUEUED import — or a RUNNING one whose worker has
    gone quiet — and mark it RUNNING. `SKIP LOCKED`, so two workers never
    take the same one. The caller commits."""
    stale = utcnow() - STALE_AFTER
    row = db.scalars(
        select(ZipImport)
        .where(
            or_(
                ZipImport.status == ZipImportStatus.QUEUED,
                (ZipImport.status == ZipImportStatus.RUNNING) & (ZipImport.heartbeat_at < stale),
            )
        )
        .order_by(ZipImport.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    ).first()
    if row is None:
        return None
    now = utcnow()
    row.status = ZipImportStatus.RUNNING
    row.started_at = row.started_at or now
    row.heartbeat_at = now
    row.error = None
    return row


def _require_analyst(principal: Principal) -> None:
    principal.require_role(Role.ANALYST)


def retry(db: DbSession, principal: Principal, import_id: uuid.UUID, ip: str | None) -> ZipImport:
    """FAILED → QUEUED. Resumes from where it stopped, not from the start."""
    _require_analyst(principal)
    row = get(db, import_id)
    if row.status is not ZipImportStatus.FAILED:
        raise ZipImportStateError("Only a failed import can be retried.")
    if not zip_path(row.id).is_file():
        raise ZipImportStateError("The uploaded zip is no longer on disk; upload it again.")
    row.status = ZipImportStatus.QUEUED
    row.finished_at = None
    record(
        db,
        actor=principal.to_actor(ip),
        action="zip_import.retried",
        entity_type="zip_import",
        entity_id=row.id,
        detail={"resume_at_entry": row.next_entry},
    )
    return row


def discard(db: DbSession, principal: Principal, import_id: uuid.UUID, ip: str | None) -> ZipImport:
    """FAILED → DISCARDED, deleting the stored zip. Emails already ingested
    from it stay — they're advisories like any other."""
    _require_analyst(principal)
    row = get(db, import_id)
    if row.status is not ZipImportStatus.FAILED:
        raise ZipImportStateError("Only a failed import can be discarded.")
    zip_path(row.id).unlink(missing_ok=True)
    row.status = ZipImportStatus.DISCARDED
    record(
        db,
        actor=principal.to_actor(ip),
        action="zip_import.discarded",
        entity_type="zip_import",
        entity_id=row.id,
        detail={"handled": row.handled},
    )
    return row
