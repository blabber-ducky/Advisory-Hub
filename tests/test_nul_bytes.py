"""NUL (0x00) characters never reach the database.

PostgreSQL refuses NUL in text columns, so a single one anywhere in an
advisory fails the whole ingest with `PERSIST: DataError ... cannot contain
NUL (0x00) bytes`. Real Outlook .msg exports end their body with a C-style
NUL terminator: 69 of one real zip import failed this way (2026-12-08).
Every place untrusted text enters the parser strips it: .msg and .eml
fields, PDF text and tables, and sidecar spreadsheet cells.
"""

from __future__ import annotations

import json
import sys
import types
import uuid
from contextlib import contextmanager
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

from advisory_hub.ingest import message as message_mod
from advisory_hub.ingest import pdf as pdf_mod
from advisory_hub.ingest.sidecars import parse_sidecar

NUL = "\x00"


def _strings(obj: Any) -> list[str]:
    """Every str inside a parsed message (dataclasses, dicts, lists)."""
    import dataclasses

    if isinstance(obj, str):
        return [obj]
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return [s for f in dataclasses.fields(obj) for s in _strings(getattr(obj, f.name))]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _strings(v)]
    return []


def _eml_with_nul() -> bytes:
    msg = EmailMessage()
    msg["From"] = "DoH Cyber Advisory <cyber.advisory@doh.gov.ae>"
    msg["To"] = "soc@example.invalid"
    msg["Subject"] = "Security Advisory :: DOH- 2026901 - NUL in body"
    msg["Date"] = "Thu, 23 Jul 2026 12:00:00 +0000"
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@example.invalid>"
    # base64 so the NUL survives transport, as it does in real exports.
    msg.set_content(
        "Affected Product:\n\nProduct X\n\nRisk level:\n\nHigh\n\n"
        "Description:\n\nCVE-2026-00901 affects Product X.\n\n"
        "Disclaimer: nothing is transmitted by this email.\r\n" + NUL,
        cte="base64",
    )
    return msg.as_bytes()


class TestMessage:
    def test_eml_body_and_fields(self, tmp_path: Path) -> None:
        path = tmp_path / "a.eml"
        path.write_bytes(_eml_with_nul())
        parsed = message_mod.parse_message(path)
        assert parsed.body_text.rstrip().endswith("by this email.")
        assert not [s for s in _strings(parsed) if NUL in s]

    def test_msg_body_terminator_and_headers(self, tmp_path: Path, monkeypatch) -> None:
        """The shape seen in the real exports: `…by this email.\\r\\n\\x00`."""

        class FakeMsg:
            def __init__(self, _path: str) -> None:
                self.body = "Risk level:\r\n\r\nHigh\r\n\r\nDisclaimer: by this email.\r\n" + NUL
                self.subject = "Security Advisory :: DOH- 2026902 - Title" + NUL
                self.sender = "DoH <cyber.advisory@doh.gov.ae>" + NUL
                self.to = "soc@example.invalid" + NUL
                self.date = None
                self.messageId = "<x@example.invalid>" + NUL
                self.attachments: list[object] = []

            def close(self) -> None:
                pass

        monkeypatch.setitem(sys.modules, "extract_msg", types.SimpleNamespace(Message=FakeMsg))
        path = tmp_path / "a.msg"
        path.write_bytes(b"not really a msg")
        parsed = message_mod.parse_message(path)
        assert not [s for s in _strings(parsed) if NUL in s]
        assert parsed.subject.endswith("Title")
        assert parsed.message_id == "<x@example.invalid>"


class TestPdf:
    def test_text_and_tables(self, monkeypatch) -> None:
        payload = {
            "ok": True,
            "text": ("Advisory text. " * 20) + NUL + "more",
            "tables": [[["Indicator" + NUL, "Type"], ["198.51.100.7", "IP" + NUL]]],
            "page_count": 1,
        }

        class FakeProc:
            returncode = 0

            def __init__(self, *_a: object, **_k: object) -> None:
                pass

            def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
                return json.dumps(payload).encode(), b""

        monkeypatch.setattr(pdf_mod.subprocess, "Popen", FakeProc)
        result = pdf_mod.extract_pdf(b"%PDF-1.7 fake")
        assert NUL not in result.text and result.text.endswith("more")
        assert not [s for s in _strings(result.tables) if NUL in s]


class TestSidecar:
    def test_csv_cells(self) -> None:
        data = (
            "Indicator,Indicator type,Description\r\n"
            f"evil{NUL}.example.invalid,Domain{NUL},C2{NUL}\r\n"
        ).encode()
        iocs = parse_sidecar("iocs.csv", data)
        assert iocs, "the row should still be read"
        assert not [s for s in _strings(iocs) if NUL in s]


@pytest.mark.integration
class TestPipeline:
    def test_ingests_instead_of_failing_to_persist(self, db, tmp_path: Path, monkeypatch) -> None:
        from advisory_hub.config import get_settings
        from advisory_hub.core.models.advisory import Advisory
        from advisory_hub.core.services.sources import seed_default_sources
        from advisory_hub.ingest import pipeline

        monkeypatch.setenv("BLOB_ROOT", str(tmp_path / "blobs"))
        get_settings.cache_clear()

        @contextmanager
        def _scope():
            yield db
            db.flush()

        monkeypatch.setattr(pipeline, "session_scope", _scope)
        seed_default_sources(db)
        db.flush()

        path = tmp_path / "a.eml"
        path.write_bytes(_eml_with_nul())
        outcome = pipeline.ingest_file(path)
        assert outcome.status == "INGESTED", outcome.error
        advisory = db.get(Advisory, uuid.UUID(outcome.advisory_id))
        assert NUL not in (advisory.body_text or "")
        get_settings.cache_clear()
