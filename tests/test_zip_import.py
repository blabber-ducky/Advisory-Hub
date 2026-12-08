"""Importing a .zip of .eml/.msg files (D-053): the safety checks on the
zip, receiving the upload, the worker's import (incl. resume after a
crash), retry/discard, the CLI path, and the web routes."""

from __future__ import annotations

import io
import uuid
import zipfile
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import timedelta
from email.message import EmailMessage
from pathlib import Path

import anyio
import pytest

from advisory_hub.core.models.enums import ActorKind, ZipImportStatus
from advisory_hub.core.services.audit import Actor
from advisory_hub.ingest import zip_import as zi

UPLOADER = Actor(kind=ActorKind.SYSTEM, label="uploader@example.invalid")


def _eml(ref: int) -> bytes:
    msg = EmailMessage()
    msg["From"] = "DoH Cyber Advisory <cyber.advisory@doh.gov.ae>"
    msg["To"] = "soc@example.invalid"
    msg["Subject"] = f"Security Advisory :: DOH- 2026{ref} - Flaw number {ref}"
    msg["Date"] = "Thu, 23 Jul 2026 12:00:00 +0000"
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@example.invalid>"
    msg.set_content(
        f"Affected Product:\n\nProduct {ref}\n\nRisk level:\n\nHigh\n\n"
        f"Description:\n\nCVE-2026-{ref:05d} affects Product {ref}.\n"
    )
    return msg.as_bytes()


def _zip(entries: list[tuple[str, bytes]], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in entries:
            if name.endswith("/"):
                zf.writestr(zipfile.ZipInfo(name), b"")
            else:
                zf.writestr(name, data)
    return buf.getvalue()


@pytest.fixture
def env(tmp_path: Path, monkeypatch) -> Iterator[Path]:
    from advisory_hub.config import get_settings

    for var in ("BLOB_ROOT", "INBOX_PATH", "PROCESSING_PATH", "ARCHIVE_PATH", "FAILED_PATH"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _set(monkeypatch, **values: int) -> None:
    from advisory_hub.config import get_settings

    for key, value in values.items():
        monkeypatch.setenv(key.upper(), str(value))
    get_settings.cache_clear()


# ─── Entries (no database) ───────────────────────────────────────────────────


def _infos(data: bytes) -> list[zipfile.ZipInfo]:
    return zipfile.ZipFile(io.BytesIO(data)).infolist()


class TestClassify:
    def test_kinds(self, env) -> None:
        data = _zip(
            [
                ("folder/", b""),
                ("__MACOSX/folder/._a.eml", b"x"),
                ("folder/.DS_Store", b"x"),
                ("folder/inner.zip", b"x"),
                ("folder/report.pdf", b"x"),
                ("folder/a.EML", b"x"),
                ("../../etc/b.msg", b"x"),
            ]
        )
        got = [zi.classify(i)[0] for i in _infos(data)]
        assert got == ["ignore", "ignore", "ignore", "skip", "skip", "email", "email"]

    def test_encrypted_and_declared_too_large_are_skipped(self, env) -> None:
        enc, big = _infos(_zip([("a.eml", b"x"), ("b.eml", b"x")]))
        enc.flag_bits |= 0x1
        big.file_size = 10 * 1024 * 1024 * 1024
        assert zi.classify(enc) == ("skip", zi.classify(enc)[1])
        assert "Encrypted" in (zi.classify(enc)[1] or "")
        assert "Larger than" in (zi.classify(big)[1] or "")


class TestReadEntry:
    def test_size_cap_is_enforced_while_reading(self, env, monkeypatch) -> None:
        # classify() already refuses a *declared* oversize entry; this is the
        # second line, counting bytes as they're decompressed.
        _set(monkeypatch, upload_max_bytes=1000)
        data = _zip([("a.eml", b"A" * 5000)], compression=zipfile.ZIP_STORED)
        zf = zipfile.ZipFile(io.BytesIO(data))
        info = zf.infolist()[0]
        with pytest.raises(zi.EntryTooLargeError, match="Larger than"):
            zi.read_entry(zf, info, budget=10**9)

    def test_zip_bomb_ratio(self, env) -> None:
        data = _zip([("bomb.eml", b"\0" * (5 * 1024 * 1024))])
        zf = zipfile.ZipFile(io.BytesIO(data))
        with pytest.raises(zi.EntryTooLargeError, match="zip bomb"):
            zi.read_entry(zf, zf.infolist()[0], budget=10**9)

    def test_whole_zip_budget(self, env) -> None:
        data = _zip([("a.eml", b"A" * 3000)])
        zf = zipfile.ZipFile(io.BytesIO(data))
        with pytest.raises(zi.BudgetExceededError):
            zi.read_entry(zf, zf.infolist()[0], budget=100)
        assert zi.read_entry(zf, zf.infolist()[0], budget=3000) == b"A" * 3000


# ─── Integration ─────────────────────────────────────────────────────────────


@pytest.fixture
def pipe(db, env, monkeypatch):
    """Point every session the zip import and pipeline open at the test
    transaction, and seed the DOH source so the synthetic emails parse."""
    from advisory_hub.core.services.sources import seed_default_sources
    from advisory_hub.ingest import pipeline

    @contextmanager
    def _scope() -> Iterator[object]:
        yield db
        db.flush()

    monkeypatch.setattr(pipeline, "session_scope", _scope)
    monkeypatch.setattr(zi, "session_scope", _scope)
    seed_default_sources(db)
    db.flush()
    return db


async def _chunks(data: bytes, size: int = 64 * 1024) -> AsyncIterator[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


def _receive(data: bytes, filename: str = "batch.zip", declared: int | None = None):
    async def go():
        return await zi.receive_zip(
            _chunks(data), filename=filename, declared_length=declared, actor=UPLOADER
        )

    return anyio.run(go)


def _upload_files(env: Path) -> list[str]:
    folder = env / "processing_path" / ".zip-uploads"
    return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []


@pytest.mark.integration
class TestReceive:
    def test_streams_to_disk_and_queues(self, pipe, env) -> None:
        from advisory_hub.core.models.user import AuditLog
        from advisory_hub.core.models.zip_import import ZipImport

        data = _zip([("a.eml", _eml(501)), ("notes.txt", b"x")])
        row = _receive(data, declared=len(data))
        stored = pipe.get(ZipImport, row.id)
        assert stored.status is ZipImportStatus.QUEUED
        assert (stored.size_bytes, stored.entry_count) == (len(data), 2)
        assert _upload_files(env) == [f"{row.id}.zip"]  # no .part left behind
        assert pipe.query(AuditLog).filter_by(action="zip_import.uploaded").count() == 1

    @pytest.mark.parametrize(
        ("data", "filename", "message"),
        [
            (b"PK not really", "x.zip", "Not a readable zip"),
            (_zip([("a.pdf", b"x")]), "x.zip", "no .eml or .msg"),
            (b"", "x.zip", "empty"),
            (b"x", "x.rar", "Choose a .zip"),
        ],
    )
    def test_rejections_leave_nothing(self, pipe, env, data, filename, message) -> None:
        with pytest.raises(zi.ZipRejectedError, match=message):
            _receive(data, filename)
        assert _upload_files(env) == []

    def test_size_limit_declared_and_streamed(self, pipe, env, monkeypatch) -> None:
        _set(monkeypatch, zip_upload_max_bytes=1000)
        data = _zip([("a.eml", b"A" * 5000)], compression=zipfile.ZIP_STORED)
        with pytest.raises(zi.ZipRejectedError, match="larger than"):
            _receive(data, declared=len(data))
        with pytest.raises(zi.ZipRejectedError, match="larger than"):
            _receive(data, declared=None)  # no Content-Length: counted while streaming
        assert _upload_files(env) == []

    def test_entry_count_limit(self, pipe, env, monkeypatch) -> None:
        _set(monkeypatch, zip_max_entries=2)
        with pytest.raises(zi.ZipRejectedError, match="limit is 2"):
            _receive(_zip([("a.eml", b"1"), ("b.eml", b"2"), ("c.eml", b"3")]))


def _mixed_zip() -> bytes:
    first = _eml(511)
    return _zip(
        [
            ("export/", b""),
            ("export/first.eml", first),
            ("export/second.eml", _eml(512)),
            ("export/copy-of-first.eml", first),  # same bytes: duplicate
            ("export/report.pdf", b"%PDF"),
            ("export/older.zip", b"PK"),
            ("__MACOSX/export/._first.eml", b"junk"),
            ("export/empty.eml", b""),
        ]
    )


@pytest.mark.integration
class TestRun:
    def test_ingests_every_email_like_an_upload(self, pipe, env) -> None:
        from advisory_hub.core.models.advisory import Advisory
        from advisory_hub.core.models.user import AuditLog
        from advisory_hub.core.models.zip_import import ZipImport

        row = _receive(_mixed_zip())
        assert zi.run_pending() is True
        assert zi.run_pending() is False  # queue drained

        done = pipe.get(ZipImport, row.id)
        pipe.refresh(done)
        assert done.status is ZipImportStatus.DONE
        assert (done.ingested, done.duplicates, done.failed, done.skipped) == (2, 1, 0, 3)
        assert done.next_entry == done.entry_count == 8
        reasons = {p["entry"]: p["reason"] for p in done.problems}
        assert set(reasons) == {"export/report.pdf", "export/older.zip", "export/empty.eml"}
        assert "not expanded" in reasons["export/older.zip"]

        refs = {a.external_ref for a in pipe.query(Advisory)}
        assert {"DOH-2026511", "DOH-2026512"} <= refs
        # Each advisory's ingest is attributed to the uploader, not the worker.
        ingest_audit = pipe.query(AuditLog).filter(AuditLog.action.like("advisory.ingest%")).all()
        assert ingest_audit and {e.actor_label for e in ingest_audit} == {UPLOADER.label}
        assert pipe.query(AuditLog).filter_by(action="zip_import.finished").count() == 1

        # Same trail as an inbox drop; the zip and its claim folder are gone.
        assert len(list((env / "archive_path").rglob("*.eml"))) == 3
        assert _upload_files(env) == []
        assert not (env / "processing_path" / f"zip-{row.id}").exists()

    def test_crash_fails_visibly_then_retry_resumes(self, pipe, env, monkeypatch) -> None:
        from advisory_hub.core.models.zip_import import ZipImport
        from advisory_hub.core.services import zip_imports

        row = _receive(_zip([("a.eml", _eml(521)), ("b.eml", _eml(522)), ("c.eml", _eml(523))]))
        real = zi._ingest
        calls: list[str] = []

        def flaky(data, name, inbox, blobs, actor):
            calls.append(name)
            if name == "b.eml" and calls.count("b.eml") == 1:
                raise OSError("disk went away")
            return real(data, name, inbox, blobs, actor)

        monkeypatch.setattr(zi, "_ingest", flaky)
        zi.run_pending()
        failed = pipe.get(ZipImport, row.id)
        pipe.refresh(failed)
        assert failed.status is ZipImportStatus.FAILED
        assert "disk went away" in (failed.error or "")
        assert (failed.next_entry, failed.ingested) == (1, 1)
        assert _upload_files(env) == [f"{row.id}.zip"]  # kept for the retry

        failed.status = ZipImportStatus.QUEUED  # what retry() does
        pipe.flush()
        zi.run_pending()
        pipe.refresh(failed)
        assert failed.status is ZipImportStatus.DONE
        assert failed.ingested == 3
        assert calls == ["a.eml", "b.eml", "b.eml", "c.eml"]  # a.eml not redone
        assert zip_imports.zip_path(row.id).exists() is False

    def test_whole_zip_budget_stops_the_import(self, pipe, env, monkeypatch) -> None:
        from advisory_hub.core.models.zip_import import ZipImport

        _set(monkeypatch, zip_max_uncompressed_bytes=700)  # each email is ~500 bytes
        row = _receive(_zip([("a.eml", _eml(531)), ("b.eml", _eml(532))]))
        zi.run_pending()
        stopped = pipe.get(ZipImport, row.id)
        pipe.refresh(stopped)
        assert stopped.status is ZipImportStatus.FAILED
        assert "ZIP_MAX_UNCOMPRESSED_BYTES" in (stopped.error or "")

    def test_abandoned_running_import_is_taken_over(self, pipe, env) -> None:
        from advisory_hub.core.models.base import utcnow
        from advisory_hub.core.models.zip_import import ZipImport
        from advisory_hub.core.services import zip_imports

        row = _receive(_zip([("a.eml", _eml(541))]))
        stored = pipe.get(ZipImport, row.id)
        stored.status = ZipImportStatus.RUNNING
        stored.heartbeat_at = utcnow()
        pipe.flush()
        assert zip_imports.claim_next(pipe) is None  # its worker is alive
        stored.heartbeat_at = utcnow() - zip_imports.STALE_AFTER - timedelta(seconds=1)
        pipe.flush()
        assert zip_imports.claim_next(pipe).id == row.id

    def test_queue_local_zip_copies_and_leaves_the_original(self, pipe, env) -> None:
        source = env / "outside" / "batch.zip"
        source.parent.mkdir()
        source.write_bytes(_zip([("a.eml", _eml(551))]))
        before = source.read_bytes()
        row = zi.queue_local_zip(source, actor=Actor.system("cli"))
        assert source.read_bytes() == before
        assert _upload_files(env) == [f"{row.id}.zip"]


# ─── Web ─────────────────────────────────────────────────────────────────────


@pytest.fixture
def web(pipe, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-not-a-placeholder-value")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    from fastapi.testclient import TestClient

    from advisory_hub.api.deps import SESSION_COOKIE, db_session, sign
    from advisory_hub.config import get_settings
    from advisory_hub.core.models.enums import Role
    from advisory_hub.core.models.user import User
    from advisory_hub.core.services.auth import start_session
    from advisory_hub.main import create_app

    get_settings.cache_clear()
    app = create_app()

    def _override():
        yield pipe

    app.dependency_overrides[db_session] = _override

    def client_for(role: str) -> TestClient:
        user = User(
            email=f"{role.lower()}-{uuid.uuid4().hex[:6]}@example.invalid",
            display_name=role,
            role=Role(role),
        )
        pipe.add(user)
        pipe.flush()
        session = start_session(pipe, user, ip_address="127.0.0.1", user_agent="test")
        pipe.flush()
        client = TestClient(app, follow_redirects=False, client=("127.0.0.1", 51003))
        client.cookies.set(SESSION_COOKIE, sign(str(session.id)))
        return client

    return client_for


@pytest.mark.integration
class TestWeb:
    def test_viewer_cannot_upload(self, web) -> None:
        r = web("VIEWER").post("/inbox/upload-zip?filename=a.zip", content=b"PK")
        assert r.status_code == 403

    def test_upload_poll_and_finish(self, web, env) -> None:
        client = web("ANALYST")
        page = client.get("/")
        assert 'accept=".eml,.msg,.zip"' in page.text

        r = client.post(
            "/inbox/upload-zip",
            params={"filename": "July batch.zip"},
            content=_zip([("a.eml", _eml(561))]),
            headers={"Content-Type": "application/zip"},
        )
        assert r.status_code == 200
        assert "July batch.zip" in r.text and "Waiting for the worker" in r.text
        import_id = r.text.split('id="zip-import-', 1)[1].split('"', 1)[0]
        assert 'hx-trigger="every 3s"' in r.text

        running = client.get(f"/inbox/zip-imports/{import_id}")
        assert "HX-Trigger" not in running.headers

        zi.run_pending()
        done = client.get(f"/inbox/zip-imports/{import_id}")
        assert "Done" in done.text and "every 3s" not in done.text
        assert done.headers["HX-Trigger"] == "tracker-refresh"
        assert f'id="zip-import-{import_id}"' in client.get("/").text  # listed on the page

    def test_rejected_upload_shows_why(self, web, env) -> None:
        r = web("ANALYST").post("/inbox/upload-zip?filename=x.zip", content=b"not a zip")
        assert r.status_code == 400
        assert 'class="error"' in r.text and "Not a readable zip" in r.text

    def test_retry_and_discard(self, web, pipe, env) -> None:
        from advisory_hub.core.models.zip_import import ZipImport
        from advisory_hub.core.services import zip_imports

        client = web("ANALYST")
        row = _receive(_zip([("a.eml", _eml(571))]))

        early = client.post(f"/inbox/zip-imports/{row.id}/retry")
        assert "Only a failed import" in early.text

        stored = pipe.get(ZipImport, row.id)
        stored.status = ZipImportStatus.FAILED
        pipe.flush()
        r = client.post(f"/inbox/zip-imports/{row.id}/retry")
        assert "Waiting for the worker" in r.text

        stored.status = ZipImportStatus.FAILED
        pipe.flush()
        assert web("VIEWER").post(f"/inbox/zip-imports/{row.id}/discard").status_code == 403
        r = client.post(f"/inbox/zip-imports/{row.id}/discard")
        assert "Discarded" in r.text
        assert not zip_imports.zip_path(row.id).exists()
