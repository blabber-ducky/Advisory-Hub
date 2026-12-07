"""Tracker filter "has IOCs / no IOCs", and the received-date range filter on
the tracker and the IOC tab — service, web and REST layers.

Requires TEST_DATABASE_URL.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest

from advisory_hub.core.models.advisory import Advisory, AdvisoryIoc, Source
from advisory_hub.core.models.enums import (
    SLA_HOURS,
    AdvisoryStatus,
    AdvisoryType,
    IocType,
    Priority,
    Role,
    Severity,
)
from advisory_hub.core.services import advisories as adv_svc
from advisory_hub.core.services import iocs as ioc_svc
from advisory_hub.core.services.received_range import normalise_range

pytestmark = pytest.mark.integration


@pytest.fixture
def source(db) -> Source:
    src = Source(name="Filter Regulator", short_code="FLT", sender_patterns=["f@example.invalid"])
    db.add(src)
    db.flush()
    return src


def _advisory(db: Any, source: Source, ref: str, received_at: datetime) -> Advisory:
    ack_hours, resolve_hours = SLA_HOURS[Priority.P2]
    advisory = Advisory(
        source_id=source.id,
        external_ref=ref,
        type=AdvisoryType.CVE_ADVISORY,
        title=f"Advisory {ref}",
        received_at=received_at,
        dedupe_hash=uuid.uuid4().hex.ljust(64, "0"),
        parser_version="1",
        severity=Severity.HIGH,
        priority=Priority.P2,
        status=AdvisoryStatus.NEW,
        ack_due_at=received_at + timedelta(hours=ack_hours),
        resolution_due_at=received_at + timedelta(hours=resolve_hours),
    )
    db.add(advisory)
    db.flush()
    return advisory


def _iocs(db: Any, advisory: Advisory, count: int) -> list[AdvisoryIoc]:
    rows = [
        AdvisoryIoc(
            advisory_id=advisory.id,
            ioc_type=IocType.DOMAIN,
            value=f"{advisory.external_ref.lower()}-{i}.example.invalid",
            defanged_value=f"{advisory.external_ref.lower()}-{i}[.]example[.]invalid",
        )
        for i in range(count)
    ]
    db.add_all(rows)
    db.flush()
    return rows


def _at(day: int, hour: int = 12, minute: int = 0) -> datetime:
    return datetime(2026, 8, day, hour, minute, tzinfo=UTC)


def _refs(result: adv_svc.AdvisoryListResult) -> set[str | None]:
    return {a.external_ref for a in result.items}


class TestHasIocs:
    def test_true_keeps_only_advisories_with_iocs_once_each(self, db, source: Source) -> None:
        many = _advisory(db, source, "FLT-MANY", _at(1))
        _iocs(db, many, 3)  # several IOCs must not become several rows
        _advisory(db, source, "FLT-NONE", _at(2))

        result = adv_svc.list_advisories(db, adv_svc.AdvisoryFilters(has_iocs=True))
        assert result.total == 1
        assert [a.external_ref for a in result.items] == ["FLT-MANY"]

    def test_false_keeps_only_advisories_without(self, db, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-WITH", _at(1)), 1)
        _advisory(db, source, "FLT-WITHOUT", _at(2))

        result = adv_svc.list_advisories(db, adv_svc.AdvisoryFilters(has_iocs=False))
        assert _refs(result) == {"FLT-WITHOUT"}

    def test_none_is_no_filter(self, db, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-WITH", _at(1)), 1)
        _advisory(db, source, "FLT-WITHOUT", _at(2))
        filters = adv_svc.AdvisoryFilters()
        assert filters.is_empty()
        assert adv_svc.list_advisories(db, filters).total == 2
        assert not adv_svc.AdvisoryFilters(has_iocs=False).is_empty()

    def test_works_with_ioc_sort(self, db, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-A", _at(1)), 2)
        _iocs(db, _advisory(db, source, "FLT-B", _at(2)), 1)
        _advisory(db, source, "FLT-C", _at(3))
        result = adv_svc.list_advisories(
            db, adv_svc.AdvisoryFilters(has_iocs=True), sort="-ioc_count"
        )
        assert [a.external_ref for a in result.items] == ["FLT-A", "FLT-B"]


class TestReceivedRangeOnTracker:
    def test_both_ends_inclusive_whole_days(self, db, source: Source) -> None:
        _advisory(db, source, "FLT-BEFORE", _at(9, 23, 59))
        _advisory(db, source, "FLT-FIRST", _at(10, 0, 0))
        _advisory(db, source, "FLT-LAST", _at(12, 23, 59))
        _advisory(db, source, "FLT-AFTER", _at(13, 0, 0))

        result = adv_svc.list_advisories(
            db,
            adv_svc.AdvisoryFilters(received_from=date(2026, 8, 10), received_to=date(2026, 8, 12)),
        )
        assert _refs(result) == {"FLT-FIRST", "FLT-LAST"}

    def test_open_ended(self, db, source: Source) -> None:
        _advisory(db, source, "FLT-OLD", _at(1))
        _advisory(db, source, "FLT-NEW", _at(20))
        since = adv_svc.AdvisoryFilters(received_from=date(2026, 8, 15))
        until = adv_svc.AdvisoryFilters(received_to=date(2026, 8, 15))
        assert _refs(adv_svc.list_advisories(db, since)) == {"FLT-NEW"}
        assert _refs(adv_svc.list_advisories(db, until)) == {"FLT-OLD"}

    def test_backwards_range_is_swapped(self, db, source: Source) -> None:
        _advisory(db, source, "FLT-IN", _at(11))
        result = adv_svc.list_advisories(
            db,
            adv_svc.AdvisoryFilters(received_from=date(2026, 8, 12), received_to=date(2026, 8, 10)),
        )
        assert _refs(result) == {"FLT-IN"}
        assert normalise_range(date(2026, 8, 12), date(2026, 8, 10)) == (
            date(2026, 8, 10),
            date(2026, 8, 12),
        )

    def test_combines_with_has_iocs(self, db, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-IN-IOC", _at(10)), 1)
        _advisory(db, source, "FLT-IN-NONE", _at(10))
        _iocs(db, _advisory(db, source, "FLT-OUT-IOC", _at(20)), 1)
        result = adv_svc.list_advisories(
            db,
            adv_svc.AdvisoryFilters(
                has_iocs=True, received_from=date(2026, 8, 9), received_to=date(2026, 8, 11)
            ),
        )
        assert _refs(result) == {"FLT-IN-IOC"}


class TestReceivedRangeOnIocs:
    def test_filters_by_parent_advisory_received_date(self, db, source: Source) -> None:
        inside = _iocs(db, _advisory(db, source, "FLT-IN", _at(10, 23, 59)), 2)
        _iocs(db, _advisory(db, source, "FLT-OUT", _at(11, 0, 0)), 1)
        filters = ioc_svc.IocFilters(received_from=date(2026, 8, 10), received_to=date(2026, 8, 10))

        result = ioc_svc.list_iocs(db, filters)
        assert result.total == 2  # the count query filters too, not only the page
        assert {i.id for i in result.items} == {i.id for i in inside}
        assert {i.id for i in ioc_svc.list_all_iocs(db, filters)} == {i.id for i in inside}

    def test_applies_alongside_the_python_side_status_filter(self, db, source: Source) -> None:
        inside = _iocs(db, _advisory(db, source, "FLT-IN", _at(10)), 1)
        _iocs(db, _advisory(db, source, "FLT-OUT", _at(20)), 1)
        status = ioc_svc.effective_status(inside[0], inside[0].advisory)
        filters = ioc_svc.IocFilters(status=[status], received_to=date(2026, 8, 15))
        assert [i.id for i in ioc_svc.list_iocs(db, filters).items] == [inside[0].id]

    def test_is_empty(self) -> None:
        assert ioc_svc.IocFilters().is_empty()
        assert not ioc_svc.IocFilters(received_from=date(2026, 8, 1)).is_empty()


# ─── Web and REST ────────────────────────────────────────────────────────────


@pytest.fixture
def web(db, tmp_path, monkeypatch):
    for var in ("BLOB_ROOT", "INBOX_PATH", "PROCESSING_PATH", "ARCHIVE_PATH", "FAILED_PATH"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-not-a-placeholder-value")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    from fastapi.testclient import TestClient

    from advisory_hub.api.deps import SESSION_COOKIE, db_session, sign
    from advisory_hub.config import get_settings
    from advisory_hub.core.models.user import User
    from advisory_hub.core.services.auth import start_session
    from advisory_hub.main import create_app

    get_settings.cache_clear()
    app = create_app()

    def _override():
        yield db

    app.dependency_overrides[db_session] = _override
    user = User(
        email=f"viewer-{uuid.uuid4().hex[:6]}@example.invalid", display_name="V", role=Role.VIEWER
    )
    db.add(user)
    db.flush()
    session = start_session(db, user, ip_address="127.0.0.1", user_agent="test")
    db.flush()
    client = TestClient(app, follow_redirects=False, client=("127.0.0.1", 51002))
    client.cookies.set(SESSION_COOKIE, sign(str(session.id)))
    yield client
    get_settings.cache_clear()


class TestWeb:
    def test_tracker_filters_and_keeps_the_selection(self, db, web, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-IN-IOC", _at(10)), 1)
        _advisory(db, source, "FLT-IN-NONE", _at(10))
        _iocs(db, _advisory(db, source, "FLT-OUT-IOC", _at(20)), 1)

        r = web.get(
            "/",
            params={"has_iocs": "yes", "received_from": "2026-08-09", "received_to": "2026-08-11"},
        )
        assert r.status_code == 200
        assert "FLT-IN-IOC" in r.text
        assert "FLT-IN-NONE" not in r.text and "FLT-OUT-IOC" not in r.text
        assert '<option value="yes" selected>' in r.text
        assert 'value="2026-08-09"' in r.text and 'value="2026-08-11"' in r.text

    def test_tracker_no_iocs(self, db, web, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-HAS", _at(10)), 1)
        _advisory(db, source, "FLT-LACKS", _at(10))
        r = web.get("/", params={"has_iocs": "no"})
        assert "FLT-LACKS" in r.text and "FLT-HAS" not in r.text

    def test_garbage_values_are_ignored_not_errors(self, db, web, source: Source) -> None:
        _advisory(db, source, "FLT-ANY", _at(10))
        r = web.get("/", params={"has_iocs": "maybe", "received_from": "yesterday'--"})
        assert r.status_code == 200
        assert "FLT-ANY" in r.text

    def test_ioc_tab_and_its_export_honour_the_range(self, db, web, source: Source) -> None:
        _iocs(db, _advisory(db, source, "FLT-IN", _at(10)), 1)
        _iocs(db, _advisory(db, source, "FLT-OUT", _at(20)), 1)
        params = {"received_from": "2026-08-10", "received_to": "2026-08-10"}

        page = web.get("/iocs", params=params)
        assert page.status_code == 200
        assert "flt-in-0[.]example" in page.text and "flt-out-0" not in page.text
        assert "received_from=2026-08-10" in page.text  # export link carries it

        export = web.get("/iocs/export", params=params)
        assert "flt-in-0[.]example" in export.text and "flt-out-0" not in export.text


class TestRestApi:
    def test_list_filters(self, db, source: Source, tmp_path, monkeypatch) -> None:
        from fastapi.testclient import TestClient

        from advisory_hub.api.deps import db_session
        from advisory_hub.config import get_settings
        from advisory_hub.core.models.user import ApiToken
        from advisory_hub.core.security.tokens import Scope, mint_token
        from advisory_hub.main import create_app

        monkeypatch.setenv("BLOB_ROOT", str(tmp_path / "blobs"))
        get_settings.cache_clear()
        app = create_app()

        def _override():
            yield db

        app.dependency_overrides[db_session] = _override
        minted = mint_token()
        db.add(
            ApiToken(
                name="filters",
                token_prefix=minted.prefix,
                token_hash=minted.token_hash,
                scopes=[Scope.ADVISORIES_READ],
            )
        )
        db.flush()
        client = TestClient(app)
        headers = {"Authorization": f"Bearer {minted.plaintext}"}

        _iocs(db, _advisory(db, source, "FLT-IN-IOC", _at(10)), 1)
        _advisory(db, source, "FLT-IN-NONE", _at(10))
        _iocs(db, _advisory(db, source, "FLT-OUT-IOC", _at(20)), 1)

        r = client.get(
            "/api/v1/advisories",
            params={"has_iocs": "true", "received_from": "2026-08-09", "received_to": "2026-08-11"},
            headers=headers,
        )
        assert r.status_code == 200
        assert [i["external_ref"] for i in r.json()["items"]] == ["FLT-IN-IOC"]

        bad = client.get("/api/v1/advisories", params={"received_from": "nope"}, headers=headers)
        assert bad.status_code == 422
        get_settings.cache_clear()
