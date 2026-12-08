"""Importing a zip of .eml/.msg files — receiving it, and ingesting it.

A zip comes from outside the org and is treated like any other untrusted
input (CLAUDE.md §2.3):

* Nothing is ever extracted to a path taken from the zip. Each email's
  bytes are read into memory (capped) and deposited into the inbox under a
  sanitised basename — the same `Inbox.deposit()` a direct upload uses.
* Every cap is enforced on bytes actually decompressed, never on the
  sizes the zip declares for itself: per entry (UPLOAD_MAX_BYTES), across
  the whole zip (ZIP_MAX_UNCOMPRESSED_BYTES), and per-entry expansion
  ratio (ZIP_MAX_RATIO) against zip bombs. Entry count is capped too.
* Nested archives aren't expanded; encrypted entries aren't attempted.

Each email then goes through the normal pipeline — deposit, claim, parse
(PDFs in the sandboxed subprocess), dedupe, archive or `failed/` — exactly
as if it had been uploaded on its own. See D-053, docs/ingestion.md §15.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import uuid
import zipfile
import zlib
from collections.abc import AsyncIterator
from pathlib import Path

from anyio import to_thread

from ..config import settings
from ..core.models.base import utcnow
from ..core.models.enums import ZipImportStatus
from ..core.models.zip_import import ZipImport
from ..core.services import zip_imports
from ..core.services.audit import Actor, record
from ..core.storage.blobs import FilesystemBlobStore
from ..db import session_scope
from ..logging import get_logger
from .watcher import Inbox, safe_message_name

log = get_logger(__name__)

__all__ = [
    "ZipRejectedError",
    "classify",
    "queue_local_zip",
    "read_entry",
    "receive_zip",
    "run_import",
    "run_pending",
]

#: Archive formats inside the zip: reported, never expanded.
_NESTED_ARCHIVES = (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso")
#: Under this, an entry's ratio isn't judged — tiny files compress oddly.
_RATIO_FLOOR = 1024 * 1024
_CHUNK = 1024 * 1024


class ZipRejectedError(ValueError):
    """The upload isn't acceptable; nothing was kept. Shown to the user."""


# ─── Entries ─────────────────────────────────────────────────────────────────


def _basename(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def classify(info: zipfile.ZipInfo) -> tuple[str, str | None]:
    """What to do with one entry, before reading it.

    Returns ``("ignore", None)`` for folders and OS clutter (not counted
    at all), ``("skip", reason)`` for entries reported but not ingested,
    and ``("email", None)`` for an entry to read and ingest.
    """
    name = info.filename.replace("\\", "/")
    base = _basename(name)
    if info.is_dir() or not base:
        return "ignore", None
    if name.startswith("__MACOSX/") or base.startswith("._") or base in {".DS_Store", "Thumbs.db"}:
        return "ignore", None
    if base.lower().endswith(_NESTED_ARCHIVES):
        return "skip", "Archive inside the zip — not expanded; upload it separately"
    if safe_message_name(base) is None:
        return "skip", "Not an email file (.eml or .msg)"
    if info.flag_bits & 0x1:
        return "skip", "Encrypted entry — password-protected zips aren't supported"
    if info.file_size > settings.upload_max_bytes:
        return "skip", f"Larger than {settings.upload_max_bytes // (1024 * 1024)} MB"
    return "email", None


class EntryTooLargeError(ValueError):
    """One entry is over its own cap — it's skipped, the import goes on."""


class BudgetExceededError(Exception):
    """The whole zip has expanded past ZIP_MAX_UNCOMPRESSED_BYTES — stop."""


def read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, *, budget: int) -> bytes:
    """An entry's bytes, decompressed in chunks so no cap waits for the
    whole entry. Raises `EntryTooLargeError` past the per-entry cap or the
    ratio limit, and `BudgetExceededError` past `budget` (what's left of the
    whole zip's uncompressed allowance). The declared sizes aren't trusted."""
    limit = settings.upload_max_bytes
    compressed = max(info.compress_size, 1)
    out = bytearray()
    with zf.open(info) as fh:
        while chunk := fh.read(_CHUNK):
            out += chunk
            if len(out) > budget:
                raise BudgetExceededError
            if len(out) > limit:
                raise EntryTooLargeError(f"Larger than {limit // (1024 * 1024)} MB")
            if len(out) > _RATIO_FLOOR and len(out) / compressed > settings.zip_max_ratio:
                raise EntryTooLargeError(
                    f"Expands more than {settings.zip_max_ratio}x — refused as a likely zip bomb"
                )
    return bytes(out)


# ─── Receiving the upload ────────────────────────────────────────────────────


async def receive_zip(
    chunks: AsyncIterator[bytes],
    *,
    filename: str,
    declared_length: int | None,
    actor: Actor,
) -> ZipImport:
    """Stream an upload to disk, check it's a zip worth importing, and queue it.

    The body is written straight to the uploads folder on a data volume —
    never held in memory, never in /tmp — as ``<id>.part``, renamed to
    ``<id>.zip`` only once it has been accepted. Any rejection deletes it.
    Blocking file and database work runs in a thread, off the event loop.
    """
    if not filename.lower().endswith(".zip"):
        raise ZipRejectedError("Choose a .zip file.")
    limit = settings.zip_upload_max_bytes
    if declared_length is not None and declared_length > limit:
        raise ZipRejectedError(f"The zip is larger than {_human(limit)}.")

    folder = zip_imports.upload_dir()
    folder.mkdir(parents=True, exist_ok=True)
    needed = int((declared_length or 0) * 1.1) + 64 * 1024 * 1024
    free = shutil.disk_usage(folder).free
    if free < needed:
        raise ZipRejectedError(
            f"Not enough disk space for this upload ({_human(free)} free). Ask an administrator."
        )

    import_id = uuid.uuid4()
    part = folder / f"{import_id}.part"
    try:
        size = 0
        with part.open("wb") as fh:
            buffer = bytearray()
            async for chunk in chunks:
                size += len(chunk)
                if size > limit:
                    raise ZipRejectedError(f"The zip is larger than {_human(limit)}.")
                buffer += chunk
                if len(buffer) >= 4 * _CHUNK:
                    await to_thread.run_sync(fh.write, bytes(buffer))
                    buffer.clear()
            if buffer:
                await to_thread.run_sync(fh.write, bytes(buffer))
        if size == 0:
            raise ZipRejectedError("The upload is empty.")
        entry_count, emails = await to_thread.run_sync(_inspect, part)
        target = zip_imports.zip_path(import_id)
        os.replace(part, target)
    except BaseException:
        part.unlink(missing_ok=True)
        raise

    def _create() -> ZipImport:
        with session_scope() as db:
            row = zip_imports.create(
                db,
                import_id=import_id,
                filename=filename,
                size_bytes=size,
                entry_count=entry_count,
                actor=actor,
            )
            db.expunge(row)
            return row

    try:
        row = await to_thread.run_sync(_create)
    except BaseException:
        zip_imports.zip_path(import_id).unlink(missing_ok=True)
        raise
    log.info(
        "zip_import.uploaded",
        import_id=str(import_id),
        size=size,
        entries=entry_count,
        emails=emails,
    )
    return row


def queue_local_zip(source: Path, *, actor: Actor) -> ZipImport:
    """The CLI's way in: copy a zip from the local filesystem into the
    uploads folder (the original is never moved or modified) and queue it,
    with the same checks as an upload."""
    if source.suffix.lower() != ".zip" or not source.is_file():
        raise ZipRejectedError(f"{source} is not a .zip file.")
    size = source.stat().st_size
    if size > settings.zip_upload_max_bytes:
        raise ZipRejectedError(
            f"The zip is larger than {_human(settings.zip_upload_max_bytes)} "
            "(ZIP_UPLOAD_MAX_BYTES)."
        )
    folder = zip_imports.upload_dir()
    folder.mkdir(parents=True, exist_ok=True)
    import_id = uuid.uuid4()
    part = folder / f"{import_id}.part"
    try:
        shutil.copyfile(source, part)
        entry_count, _emails = _inspect(part)
        os.replace(part, zip_imports.zip_path(import_id))
        with session_scope() as db:
            row = zip_imports.create(
                db,
                import_id=import_id,
                filename=source.name,
                size_bytes=size,
                entry_count=entry_count,
                actor=actor,
            )
            db.expunge(row)
    except BaseException:
        part.unlink(missing_ok=True)
        zip_imports.zip_path(import_id).unlink(missing_ok=True)
        raise
    return row


def _inspect(path: Path) -> tuple[int, int]:
    """Central directory only — fast even for 1 GB. Returns (entries, emails)."""
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ZipRejectedError(f"Not a readable zip file ({exc}).") from None
    if len(infos) > settings.zip_max_entries:
        raise ZipRejectedError(
            f"The zip has {len(infos):,} entries; the limit is {settings.zip_max_entries:,}."
        )
    emails = sum(1 for info in infos if classify(info)[0] == "email")
    if emails == 0:
        raise ZipRejectedError("The zip contains no .eml or .msg files.")
    return len(infos), emails


def _human(n: int) -> str:
    """1073741824 → "1.0 GB"."""
    size: float = n
    for unit in ("bytes", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


# ─── Running an import (worker) ──────────────────────────────────────────────


def run_pending(*, inbox: Inbox | None = None) -> bool:
    """Claim one queued (or abandoned) import and run it to the end.
    Returns whether there was one. Called by the worker's poller."""
    with session_scope() as db:
        row = zip_imports.claim_next(db)
        if row is None:
            return False
        import_id = row.id
    try:
        run_import(import_id, inbox=inbox)
    except Exception as exc:
        # Unexpected (a bug, the disk filling up, the database going away).
        # Fail it visibly rather than leave it RUNNING to be taken over and
        # hit the same thing again every STALE_AFTER. Retry resumes it.
        log.exception("zip_import.crashed", import_id=str(import_id))
        with session_scope() as db:
            row = zip_imports.get(db, import_id)
            row.status = ZipImportStatus.FAILED
            row.error = f"Stopped by an unexpected error: {type(exc).__name__}: {exc}"[:2000]
            row.finished_at = utcnow()
    return True


def run_import(import_id: uuid.UUID, *, inbox: Inbox | None = None) -> None:
    """Ingest every email in a claimed import, from `next_entry` on.

    Progress is committed after every entry, so a crash or restart resumes
    at the next entry instead of starting again (and even a repeat is
    harmless: the pipeline's duplicate gate recognises an email it has
    already ingested).

    Each import claims into its own ``processing/zip-<id>/`` folder. Sharing
    the worker's usual one would let the inbox poller's orphan sweep, in
    the same process, grab an email this thread is halfway through.
    """
    from .pipeline import _process_one

    inbox = inbox or Inbox(worker_id=f"zip-{import_id}")
    blobs = FilesystemBlobStore(settings.blob_root)
    path = zip_imports.zip_path(import_id)

    with session_scope() as db:
        row = zip_imports.get(db, import_id)
        actor = zip_imports.actor_for(row)
        start, used = row.next_entry, row.uncompressed_bytes

    # A crash mid-entry left that email claimed but unfinished: finish it
    # (the resumed entry is then a recognised duplicate, at worst).
    for orphan in inbox.recover_orphans():
        _process_one(orphan, inbox, blobs, actor=actor)

    def _finish(status: ZipImportStatus, error: str | None = None) -> None:
        with session_scope() as db:
            row = zip_imports.get(db, import_id)
            row.status = status
            row.error = error
            row.finished_at = utcnow()
            row.heartbeat_at = row.finished_at
            record(
                db,
                actor=Actor.system("zip-import"),
                action="zip_import.finished"
                if status is ZipImportStatus.DONE
                else "zip_import.failed",
                entity_type="zip_import",
                entity_id=row.id,
                detail={
                    "ingested": row.ingested,
                    "duplicates": row.duplicates,
                    "failed": row.failed,
                    "queued": row.queued,
                    "skipped": row.skipped,
                    "error": error,
                },
            )
        if status is ZipImportStatus.DONE:
            path.unlink(missing_ok=True)
            with contextlib.suppress(OSError):  # empty once every entry is archived
                inbox.processing.rmdir()
        log.info("zip_import." + status.value.lower(), import_id=str(import_id), error=error)

    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        _finish(ZipImportStatus.FAILED, f"Can't open the stored zip: {exc}")
        return

    with zf:
        infos = zf.infolist()
        for index in range(start, len(infos)):
            info = infos[index]
            entry = info.filename[:300]
            counter: str | None = None
            problem: str | None = None
            read = 0

            kind, reason = classify(info)
            if kind == "skip":
                counter, problem = "skipped", reason
            elif kind == "email":
                try:
                    data = read_entry(zf, info, budget=settings.zip_max_uncompressed_bytes - used)
                except BudgetExceededError:
                    _save_progress(import_id, index, used, None, None, entry)
                    _finish(
                        ZipImportStatus.FAILED,
                        "Stopped: the zip expands past the "
                        f"{_human(settings.zip_max_uncompressed_bytes)} limit "
                        "(ZIP_MAX_UNCOMPRESSED_BYTES).",
                    )
                    return
                except EntryTooLargeError as exc:
                    counter, problem = "skipped", str(exc)
                except (
                    zipfile.BadZipFile,
                    zlib.error,
                    EOFError,
                    NotImplementedError,
                    OSError,
                ) as exc:
                    counter, problem = "skipped", f"Unreadable entry: {type(exc).__name__}: {exc}"
                else:
                    read = len(data)
                    if not data:
                        counter, problem = "skipped", "Empty file"
                    else:
                        counter, problem = _ingest(
                            data, _basename(info.filename), inbox, blobs, actor
                        )
            used += read
            _save_progress(import_id, index + 1, used, counter, problem, entry)

    _finish(ZipImportStatus.DONE)


def _ingest(
    data: bytes, name: str, inbox: Inbox, blobs: FilesystemBlobStore, actor: Actor
) -> tuple[str, str | None]:
    from .pipeline import _process_one

    deposited = inbox.deposit(name, data)
    claimed = inbox.claim(deposited)
    if claimed is None:
        return "queued", None  # the inbox poller got it first; it ingests it
    outcome = _process_one(claimed, inbox, blobs, actor=actor)
    if outcome.status == "INGESTED":
        return "ingested", None
    if outcome.status == "DUPLICATE":
        return "duplicates", None
    return "failed", outcome.error or "Ingest failed"


def _save_progress(
    import_id: uuid.UUID,
    next_entry: int,
    used: int,
    counter: str | None,
    problem: str | None,
    entry: str,
) -> None:
    with session_scope() as db:
        row = zip_imports.get(db, import_id)
        row.next_entry = next_entry
        row.uncompressed_bytes = used
        row.heartbeat_at = utcnow()
        if counter is not None:
            setattr(row, counter, getattr(row, counter) + 1)
        if problem is not None and len(row.problems) < zip_imports.PROBLEMS_KEPT:
            row.problems = [*row.problems, {"entry": entry, "reason": problem[:500]}]
