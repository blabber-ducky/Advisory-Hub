"""Tracker + dashboard routes.

Thin — every query goes through ``core.services.advisories``. This module only
parses query parameters, calls the service, and picks a template.
"""

from __future__ import annotations

import uuid
from datetime import date
from enum import Enum
from pathlib import Path
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session as DbSession
from starlette.datastructures import QueryParams

from ..api.deps import current_principal, db_session
from ..config import settings
from ..core.models.advisory import Advisory, AdvisoryAttachment, AdvisoryIoc, Blob
from ..core.models.base import utcnow
from ..core.models.enums import AckChannel, AdvisoryStatus, AdvisoryType, IocType, Role, Severity
from ..core.models.inventory import ScanRun
from ..core.services import advisories as svc
from ..core.services import inventory as inventory_svc
from ..core.services import iocs as iocs_svc
from ..core.services import scan as scan_svc
from ..core.services import sources as sources_svc
from ..core.services import tickets as tickets_svc
from ..core.services import vt_lookup as vt_svc
from ..core.services import zip_imports as zip_svc
from ..core.services.auth import PermissionDeniedError, Principal
from ..core.services.ioc_groups import ioc_group
from ..core.storage.blobs import FilesystemBlobStore
from ..enrich.virustotal import is_supported as vt_is_supported

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def _require_web_principal(
    principal: Principal | None = Depends(current_principal),
) -> Principal:
    """Web routes redirect to /login rather than returning a bare 401.

    A 303 HTTPException with a Location header: browsers and htmx both follow
    redirects transparently at the network layer, so the JSON error body
    FastAPI's default handler attaches is never seen by either.
    """
    if principal is None:
        raise HTTPException(status_code=status.HTTP_303_SEE_OTHER, headers={"Location": "/login"})
    return principal


@router.get("/", response_class=HTMLResponse)
def index(request: Request, db: DbSession = Depends(db_session)) -> object:
    principal = current_principal(request, db)
    if principal is None:
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)

    filters = _parse_filters(request)
    page = _int_param(request, "page", default=1)
    sort = svc.normalise_sort(request.query_params.get("sort"))
    result = svc.list_advisories(db, filters, page=page, sort=sort)
    context = _table_context(db, request, filters, result)
    context.update(
        {
            "principal": principal,
            "title": "Tracker",
            "active_nav": "tracker",
            "stats": svc.dashboard_stats(db, filters),
            "sources": svc.sources_for_filter(db),
            "statuses": list(AdvisoryStatus),
            "types": list(AdvisoryType),
            "severities": list(Severity),
            "sort": sort,
            "sort_options": svc.SORT_OPTIONS,
            "default_sort": svc.DEFAULT_SORT,
            "can_scan_inbox": principal.user is not None
            and principal.user.role.satisfies(Role.ANALYST),
            "inbox_scan_result": _inbox_scan_result(request),
            "can_bulk": principal.user is not None and principal.user.role.satisfies(Role.ANALYST),
            "bulk_sources": sources_svc.assignable_sources(db),
            "bulk_statuses": [st for st in AdvisoryStatus if st is not AdvisoryStatus.NEW],
            "ack_channels": list(AckChannel),
            "zip_imports": zip_svc.recent(db)
            if principal.user is not None and principal.user.role.satisfies(Role.ANALYST)
            else [],
            "zip_max_bytes": settings.zip_upload_max_bytes,
        }
    )

    if request.headers.get("hx-request") == "true":
        # Filter/pagination/refresh requests re-render the table, plus the KPI
        # tiles out-of-band so their counts follow the same filters.
        return templates.TemplateResponse(request, "_tracker_partial.html", context)
    return templates.TemplateResponse(request, "index.html", context)


@router.post("/inbox/scan")
def scan_inbox(
    request: Request,
    principal: Principal = Depends(_require_web_principal),
) -> Response:
    """Claims and parses whatever's currently sitting in the watched inbox
    directory right now, rather than waiting for the worker's background
    poller's next sweep (`INBOX_POLL_SECONDS`) — the same
    `ingest.pipeline.process_inbox()` the poller and `advisory-hub watch`
    call. Safe to run concurrently with the poller: `Inbox.claim()`'s atomic
    rename means only one caller ever wins a given file."""
    try:
        principal.require_role(Role.ANALYST)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None

    from ..ingest.pipeline import process_inbox

    outcomes = process_inbox()
    counts = {"ingested": 0, "duplicates": 0, "failed": 0}
    for outcome in outcomes:
        if outcome.status == "INGESTED":
            counts["ingested"] += 1
        elif outcome.status == "DUPLICATE":
            counts["duplicates"] += 1
        else:
            counts["failed"] += 1

    response = Response(status_code=200)
    response.headers["HX-Redirect"] = f"/?{urlencode(counts)}"
    return response


@router.post("/inbox/upload", response_class=HTMLResponse)
async def upload_messages(
    request: Request,
    files: list[UploadFile] = File(default=[]),
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """Ingest .eml/.msg files uploaded from the tracker page — through the
    same inbox → archive/failed path as a Power Automate drop (see
    `ingest.pipeline.ingest_uploads()`), attributed to the uploader."""
    try:
        principal.require_role(Role.ANALYST)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None

    from starlette.concurrency import run_in_threadpool

    from ..ingest.pipeline import UploadRejectedError, ingest_uploads

    uploads = [(f.filename or "", await f.read()) for f in files if f.filename]
    actor = principal.to_actor(request.client.host if request.client else None)
    try:
        outcomes = await run_in_threadpool(ingest_uploads, uploads, actor=actor)
    except UploadRejectedError as exc:
        return templates.TemplateResponse(request, "_upload_result.html", {"error": str(exc)})
    rows = [
        {"name": original, "outcome": outcome}
        for (original, _), outcome in zip(uploads, outcomes, strict=True)
    ]
    context = {"rows": rows, "sources": sources_svc.assignable_sources(db)}
    return templates.TemplateResponse(request, "_upload_result.html", context)


@router.post("/inbox/upload-zip", response_class=HTMLResponse)
async def upload_zip(
    request: Request,
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """A zip of .eml/.msg files (up to ZIP_UPLOAD_MAX_BYTES, 1 GB by
    default). The request body *is* the zip — not multipart — so it streams
    straight to a data volume instead of being spooled into /tmp first.
    The worker ingests it in the background (D-053); this returns the
    import's status panel, which polls itself until done."""
    try:
        principal.require_role(Role.ANALYST)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None

    from ..ingest.zip_import import ZipRejectedError, receive_zip

    filename = request.query_params.get("filename", "").strip() or "upload.zip"
    raw_length = request.headers.get("content-length")
    declared = int(raw_length) if raw_length and raw_length.isdigit() else None
    actor = principal.to_actor(request.client.host if request.client else None)
    try:
        row = await receive_zip(
            request.stream(), filename=filename, declared_length=declared, actor=actor
        )
    except ZipRejectedError as exc:
        return templates.TemplateResponse(
            request, "_upload_result.html", {"error": f"{filename}: {exc}"}, status_code=400
        )
    return templates.TemplateResponse(request, "_zip_import.html", {"z": row})


@router.get("/inbox/zip-imports/{import_id}", response_class=HTMLResponse)
def zip_import_status(
    import_id: uuid.UUID,
    request: Request,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """The status panel, polled every few seconds while the import runs.
    The first response after it finishes also tells the page to refresh the
    tracker table and tiles, which now include the new advisories."""
    try:
        principal.require_role(Role.ANALYST)
        row = zip_svc.get(db, import_id)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    except zip_svc.ZipImportNotFoundError:
        raise HTTPException(status_code=404, detail="Import not found") from None
    response = templates.TemplateResponse(request, "_zip_import.html", {"z": row})
    if not row.is_active:
        response.headers["HX-Trigger"] = "tracker-refresh"
    return response


@router.post("/inbox/zip-imports/{import_id}/{action}", response_class=HTMLResponse)
def zip_import_action(
    import_id: uuid.UUID,
    action: str,
    request: Request,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """Retry (resume) or discard a failed import."""
    handlers = {"retry": zip_svc.retry, "discard": zip_svc.discard}
    if action not in handlers:
        raise HTTPException(status_code=404)
    ip = request.client.host if request.client else None
    error = None
    # Every refusal below is raised before anything is written.
    try:
        row = handlers[action](db, principal, import_id, ip)
        db.commit()
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    except zip_svc.ZipImportNotFoundError:
        raise HTTPException(status_code=404, detail="Import not found") from None
    except zip_svc.ZipImportStateError as exc:
        # Raised before anything is written: nothing to roll back.
        row, error = zip_svc.get(db, import_id), str(exc)
    return templates.TemplateResponse(request, "_zip_import.html", {"z": row, "error": error})


def _inbox_scan_result(request: Request) -> dict[str, int] | None:
    q = request.query_params
    if not {"ingested", "duplicates", "failed"} <= q.keys():
        return None
    try:
        return {
            "ingested": int(q["ingested"]),
            "duplicates": int(q["duplicates"]),
            "failed": int(q["failed"]),
        }
    except ValueError:
        return None


@router.get("/advisories/{advisory_id}", response_class=HTMLResponse)
def advisory_detail(
    advisory_id: uuid.UUID,
    request: Request,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> object:
    """A full page, not an inline accordion — a direct, bookmarkable,
    shareable URL per advisory, one click from the tracker table."""
    advisory = svc.get_advisory(db, advisory_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    context: dict[str, object] = {
        "principal": principal,
        "title": advisory.external_ref or "Advisory",
        "active_nav": "tracker",
        "advisory": advisory,
        "comments": svc.get_comments(db, advisory_id),
        "related": svc.get_related_advisories(db, advisory_id),
        "now": utcnow(),
        "next_statuses": svc.next_statuses(advisory.status),
        "vt_lookups": vt_svc.cached_lookups_for(db, advisory.iocs),
        "vt_supported_types": {t.value for t in IocType if vt_is_supported(t)},
        "ioc_effective_statuses": {
            ioc.id: iocs_svc.effective_status(ioc, advisory) for ioc in advisory.iocs
        },
        # Same service call, same chips as the tracker row this page was
        # reached from — so the summary can't drift between the two views.
        "ioc_breakdown": svc.ioc_breakdowns_for(db, [advisory_id]).get(advisory_id),
        "sources": sources_svc.assignable_sources(db),
        "can_edit_source": principal.user is not None
        and principal.user.role.satisfies(Role.ANALYST),
        **_tickets_context(db, principal, advisory_id),
    }
    context.update(_scan_panel_context(db, advisory_id))
    return templates.TemplateResponse(request, "advisory_detail_page.html", context)


@router.post("/advisories/{advisory_id}/iocs/{ioc_id}/check-vt", response_class=HTMLResponse)
def check_ioc_vt(
    advisory_id: uuid.UUID,
    ioc_id: uuid.UUID,
    request: Request,
    force: bool = False,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> object:
    ioc = db.get(AdvisoryIoc, ioc_id)
    if ioc is None or ioc.advisory_id != advisory_id:
        raise HTTPException(status_code=404, detail="IOC not found on this advisory")

    context: dict[str, object] = {"advisory_id": advisory_id, "ioc": ioc}
    try:
        principal.require_role(Role.ANALYST)
        lookup = vt_svc.check_ioc(
            db,
            ioc_id,
            actor=principal.to_actor(request.client.host if request.client else None),
            force=force,
        )
        db.commit()
    except PermissionDeniedError:
        db.rollback()
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    except vt_svc.VtUnsupportedIocTypeError as exc:
        db.rollback()
        context["vt_error"] = str(exc)
        context["vt_error_label"] = "Unsupported type"
        return templates.TemplateResponse(request, "_vt_result.html", context)
    except vt_svc.VtUnauthorizedError as exc:
        db.rollback()
        context["vt_error"] = str(exc)
        context["vt_error_label"] = "VirusTotal not configured"
        return templates.TemplateResponse(request, "_vt_result.html", context)
    except vt_svc.VtDisabledError as exc:
        db.rollback()
        context["vt_error"] = str(exc)
        context["vt_error_label"] = "VirusTotal disabled"
        return templates.TemplateResponse(request, "_vt_result.html", context)

    context["lookup"] = lookup
    return templates.TemplateResponse(request, "_vt_result.html", context)


@router.post("/advisories/{advisory_id}/status", response_class=HTMLResponse)
def change_advisory_status(
    advisory_id: uuid.UUID,
    request: Request,
    to_status: str = Form(...),
    comment: str = Form(...),
    ack_channel: str = Form(""),
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> Response:
    advisory = svc.get_advisory(db, advisory_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")

    try:
        principal.require_role(Role.ANALYST)
        parsed_status = AdvisoryStatus(to_status)
        parsed_channel = AckChannel(ack_channel) if ack_channel else None
        svc.change_status(
            db,
            advisory_id,
            to_status=parsed_status,
            comment_body=comment,
            actor=principal.to_actor(request.client.host if request.client else None),
            ack_channel=parsed_channel,
        )
        db.commit()
    except PermissionDeniedError:
        db.rollback()
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    except svc.AdvisoryNotFoundError:
        db.rollback()
        raise HTTPException(status_code=404, detail="Advisory not found") from None
    except (
        ValueError,
        svc.MissingCommentError,
        svc.InvalidStatusTransitionError,
        svc.MissingAckChannelError,
    ) as exc:
        # Unparseable enum value, blank comment, illegal transition, or a
        # missing ack channel — all surface as the same re-rendered form.
        db.rollback()
        return _status_form_error(
            request, advisory_id, db, str(exc), to_status, comment, ack_channel
        )

    response = Response(status_code=200)
    response.headers["HX-Refresh"] = "true"
    return response


def _status_form_error(
    request: Request,
    advisory_id: uuid.UUID,
    db: DbSession,
    message: str,
    to_status: str,
    comment: str,
    ack_channel: str,
) -> HTMLResponse:
    advisory = svc.get_advisory(db, advisory_id)
    context = {
        "advisory": advisory,
        "now": utcnow(),
        "next_statuses": svc.next_statuses(advisory.status) if advisory else [],
        "status_error": message,
        "to_status": to_status,
        "comment": comment,
        "ack_channel": ack_channel,
    }
    return templates.TemplateResponse(request, "_status_form.html", context)


@router.post("/advisories/{advisory_id}/source", response_class=HTMLResponse)
def change_advisory_source(
    advisory_id: uuid.UUID,
    request: Request,
    source_id: uuid.UUID = Form(...),
    compact: bool = Form(False),
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """Set the source by hand — from the detail view, or an upload result
    whose source wasn't detected (``compact``). Rules: ``svc.change_source``."""
    try:
        principal.require_role(Role.ANALYST)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    error = None
    try:
        svc.change_source(
            db,
            advisory_id,
            source_id=source_id,
            actor=principal.to_actor(request.client.host if request.client else None),
        )
        db.commit()
    except svc.AdvisoryNotFoundError:
        raise HTTPException(status_code=404, detail="Advisory not found") from None
    except svc.InvalidSourceError:
        db.rollback()
        error = "That source can't be chosen — pick an active source from the list."
    advisory = svc.get_advisory(db, advisory_id)
    context = {
        "advisory": advisory,
        "sources": sources_svc.assignable_sources(db),
        "can_edit_source": True,
        "compact": compact,
        "source_error": error,
    }
    return templates.TemplateResponse(request, "_source_field.html", context)


# ─── Bulk edit ───────────────────────────────────────────────────────────────


@router.post("/advisories/bulk", response_class=HTMLResponse)
async def bulk_edit(
    request: Request,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """Set the source, or change the status, of the selected advisories.
    Each goes through the same service as a single edit (status: the
    mandatory-comment chokepoint). The table refreshes itself afterwards."""
    try:
        principal.require_role(Role.ANALYST)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    form = await request.form()
    ids: list[uuid.UUID] = []
    for raw in form.getlist("ids"):
        try:
            ids.append(uuid.UUID(str(raw)))
        except ValueError:
            continue
    action = str(form.get("action") or "")
    actor = principal.to_actor(request.client.host if request.client else None)
    error = None
    result = None
    if not ids:
        error = "Select at least one advisory."
    elif len(ids) > svc.BULK_MAX:
        error = f"Select at most {svc.BULK_MAX} advisories at a time."
    elif action == "source":
        try:
            result = svc.bulk_change_source(
                db, ids, source_id=uuid.UUID(str(form.get("source_id") or "")), actor=actor
            )
        except (ValueError, svc.InvalidSourceError):
            error = "Choose a source."
    elif action == "status":
        try:
            to_status = AdvisoryStatus(str(form.get("to_status") or ""))
            channel_raw = str(form.get("ack_channel") or "")
            result = svc.bulk_change_status(
                db,
                ids,
                to_status=to_status,
                comment_body=str(form.get("comment") or ""),
                actor=actor,
                ack_channel=AckChannel(channel_raw) if channel_raw else None,
            )
        except ValueError:
            error = "Choose a status."
        except svc.MissingCommentError:
            error = "A comment is required for every status change — it's added to each advisory."
        except svc.MissingAckChannelError:
            error = "Choose how they were acknowledged."
    else:
        error = "Choose what to change."
    if result is not None:
        db.commit()  # errors above are raised before anything is written
    context = {"bulk_error": error, "bulk": result, "bulk_action": action}
    response = templates.TemplateResponse(request, "_bulk_result.html", context)
    if result is not None and result.updated:
        response.headers["HX-Trigger"] = "tracker-refresh"
    return response


# ─── Ivanti tickets (D-050) ──────────────────────────────────────────────────


def _tickets_context(
    db: DbSession, principal: Principal, advisory_id: uuid.UUID
) -> dict[str, object]:
    enabled = tickets_svc.is_enabled(db)
    return {
        "tickets": tickets_svc.tickets_for(db, advisory_id),
        "ivanti_enabled": enabled,
        "can_create_ticket": enabled
        and principal.user is not None
        and principal.user.role.satisfies(Role.ANALYST),
    }


def _require_analyst_web(principal: Principal) -> None:
    try:
        principal.require_role(Role.ANALYST)
    except PermissionDeniedError:
        raise HTTPException(status_code=403, detail="Insufficient role") from None


def _level_select(
    levels: dict[str, dict[str, str]],
    advisory_id: uuid.UUID,
    level: str,
    values: list[str],
    *,
    selected: str = "",
) -> dict[str, object]:
    """One dropdown. ``next_level`` is set only when the level below is
    narrowed by this one — choosing here then reloads it."""
    index = tickets_svc.LEVELS.index(level)
    below = tickets_svc.LEVELS[index + 1] if index + 1 < len(tickets_svc.LEVELS) else None
    prev = tickets_svc.parent_level(level)
    return {
        "advisory_id": advisory_id,
        "level": level,
        "label": tickets_svc.LEVEL_LABELS[level],
        "values": values,
        "selected": selected,
        "next_level": below if below and levels[below]["parent"] else None,
        "waits_for": tickets_svc.LEVEL_LABELS[prev] if prev and levels[level]["parent"] else None,
    }


def _ticket_dialog(
    request: Request,
    db: DbSession,
    advisory_id: uuid.UUID,
    *,
    subject: str,
    description: str,
    choices: dict[str, str] | None = None,
    error: str | None = None,
) -> HTMLResponse:
    """The dialog body. Lists that don't depend on a choice (Service, and Team
    unless configured to) are loaded now; the rest follow each choice."""
    choices = choices or {}
    s = tickets_svc.get_settings(db)
    selects = []
    load_error = None
    for level in tickets_svc.LEVELS:
        cfg = s.levels[level]
        prev = tickets_svc.parent_level(level)
        parent = choices.get(prev or "", "") if cfg["parent"] else None
        values: list[str] = []
        if not cfg["parent"] or parent:
            try:
                values = tickets_svc.options(db, level, parent)
            except tickets_svc.TicketError as exc:
                load_error = str(exc)
        selects.append(
            _level_select(s.levels, advisory_id, level, values, selected=choices.get(level, ""))
        )
    context = {
        "advisory_id": advisory_id,
        "selects": selects,
        "subject": subject,
        "description": description,
        "error": error or load_error,
    }
    return templates.TemplateResponse(request, "_ticket_dialog.html", context)


@router.get("/advisories/{advisory_id}/tickets/new", response_class=HTMLResponse)
def ticket_dialog(
    advisory_id: uuid.UUID,
    request: Request,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    _require_analyst_web(principal)
    advisory = svc.get_advisory(db, advisory_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    if not tickets_svc.is_enabled(db):
        raise HTTPException(status_code=409, detail="Ivanti integration is not enabled")
    subject, description = tickets_svc.draft(db, advisory, principal.display)
    return _ticket_dialog(request, db, advisory_id, subject=subject, description=description)


@router.get("/advisories/{advisory_id}/tickets/options", response_class=HTMLResponse)
def ticket_options(
    advisory_id: uuid.UUID,
    request: Request,
    level: str,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    """The ``level`` select, narrowed by the choice above it, plus empty
    (out-of-band) selects for every level below that depends on it."""
    _require_analyst_web(principal)
    if level not in tickets_svc.LEVELS:
        raise HTTPException(status_code=404, detail="Unknown level")
    s = tickets_svc.get_settings(db)
    prev = tickets_svc.parent_level(level)
    parent = request.query_params.get(prev or "", "").strip() or None
    error = None
    try:
        values = tickets_svc.options(db, level, parent if s.levels[level]["parent"] else None)
    except tickets_svc.TicketError as exc:
        values, error = [], str(exc)
    resets = []
    index = tickets_svc.LEVELS.index(level)
    for below in tickets_svc.LEVELS[index + 1 :]:
        if not s.levels[below]["parent"]:
            break
        resets.append(_level_select(s.levels, advisory_id, below, []))
    context = {
        **_level_select(s.levels, advisory_id, level, values),
        "resets": resets,
        "error": error,
    }
    return templates.TemplateResponse(request, "_ticket_options.html", context)


@router.post("/advisories/{advisory_id}/tickets", response_class=HTMLResponse)
def create_ticket(
    advisory_id: uuid.UUID,
    request: Request,
    service: str = Form(""),
    category: str = Form(""),
    subcategory: str = Form(""),
    team: str = Form(""),
    subject: str = Form(""),
    description: str = Form(""),
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> HTMLResponse:
    _require_analyst_web(principal)
    choices = {"service": service, "category": category, "subcategory": subcategory, "team": team}
    try:
        # A savepoint: a refusal undoes only this attempt's writes.
        with db.begin_nested():
            tickets_svc.create_ticket(
                db,
                advisory_id,
                choices=choices,
                subject=subject,
                description=description,
                actor=principal.to_actor(request.client.host if request.client else None),
            )
    except LookupError:
        raise HTTPException(status_code=404, detail="Advisory not found") from None
    except tickets_svc.TicketError as exc:
        # Re-show the dialog with what they chose and why it failed.
        return _ticket_dialog(
            request, db, advisory_id, subject=subject, description=description,
            choices=choices, error=str(exc),
        )  # fmt: skip
    db.commit()
    advisory = svc.get_advisory(db, advisory_id)
    context = {"advisory": advisory, **_tickets_context(db, principal, advisory_id)}
    response = templates.TemplateResponse(request, "_tickets_panel.html", context)
    # Swap the panel (not the dialog) and close the dialog.
    response.headers["HX-Retarget"] = "#tickets-panel"
    response.headers["HX-Reswap"] = "outerHTML"
    response.headers["HX-Trigger"] = "ticket-created"
    return response


@router.get("/advisories/{advisory_id}/scan-panel", response_class=HTMLResponse)
def scan_panel(
    advisory_id: uuid.UUID,
    request: Request,
    db: DbSession = Depends(db_session),
    _principal: Principal = Depends(_require_web_principal),
) -> object:
    advisory = svc.get_advisory(db, advisory_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")
    context = _scan_panel_context(db, advisory_id)
    return templates.TemplateResponse(request, "_scan_panel.html", context)


@router.post("/advisories/{advisory_id}/scan", response_class=HTMLResponse)
async def scan_advisory(
    advisory_id: uuid.UUID,
    request: Request,
    db: DbSession = Depends(db_session),
    principal: Principal = Depends(_require_web_principal),
) -> object:
    advisory = svc.get_advisory(db, advisory_id)
    if advisory is None:
        raise HTTPException(status_code=404, detail="Advisory not found")

    form = await request.form()
    snapshot_ids = [uuid.UUID(str(v)) for v in form.getlist("snapshot_ids")]
    if not snapshot_ids:
        snapshot_ids = [s.id for s in inventory_svc.latest_snapshots(db, active_only=True)]

    try:
        principal.require_role(Role.ANALYST)
        latest_run = scan_svc.run_scan(
            db,
            advisory_id,
            snapshot_ids,
            actor=principal.to_actor(request.client.host if request.client else None),
        )
        db.commit()
    except PermissionDeniedError:
        db.rollback()
        raise HTTPException(status_code=403, detail="Insufficient role") from None
    except scan_svc.SnapshotNotFoundError as exc:
        db.rollback()
        context = _scan_panel_context(db, advisory_id)
        context["scan_error"] = str(exc)
        return templates.TemplateResponse(request, "_scan_panel.html", context)

    context = _scan_panel_context(db, advisory_id, latest_run=latest_run)
    return templates.TemplateResponse(request, "_scan_panel.html", context)


def _scan_panel_context(
    db: DbSession, advisory_id: uuid.UUID, *, latest_run: ScanRun | None = None
) -> dict[str, object]:
    history = scan_svc.scan_history(db, advisory_id)
    run = latest_run or (history[0] if history else None)
    return {
        "advisory_id": advisory_id,
        "snapshot_choices": inventory_svc.latest_snapshots(db, active_only=True),
        "latest_run": run,
        "coverage_gaps": scan_svc.coverage_gaps(db, run) if run is not None else [],
        "history": history,
    }


@router.get("/advisories/{advisory_id}/attachments/raw")
def download_raw_email(
    advisory_id: uuid.UUID,
    db: DbSession = Depends(db_session),
    _principal: Principal = Depends(_require_web_principal),
) -> StreamingResponse:
    advisory = db.get(Advisory, advisory_id)
    if advisory is None or advisory.raw_email_blob_id is None:
        raise HTTPException(status_code=404, detail="Original message not found")
    blob = db.get(Blob, advisory.raw_email_blob_id)
    if blob is None:
        raise HTTPException(status_code=404, detail="Blob not found")
    filename = f"{advisory.external_ref or advisory.id}.msg"
    return _stream_blob(blob, filename, blob.content_type or "application/octet-stream")


@router.get("/advisories/{advisory_id}/attachments/{attachment_id}")
def download_attachment(
    advisory_id: uuid.UUID,
    attachment_id: uuid.UUID,
    db: DbSession = Depends(db_session),
    _principal: Principal = Depends(_require_web_principal),
) -> StreamingResponse:
    attachment = db.get(AdvisoryAttachment, attachment_id)
    if attachment is None or attachment.advisory_id != advisory_id:
        raise HTTPException(status_code=404, detail="Attachment not found")
    blob = db.get(Blob, attachment.blob_id)
    if blob is None:
        raise HTTPException(status_code=404, detail="Blob not found")
    return _stream_blob(
        blob, attachment.filename, attachment.content_type or "application/octet-stream"
    )


def _stream_blob(blob: Blob, filename: str, content_type: str) -> StreamingResponse:
    store = FilesystemBlobStore(settings.blob_root)
    handle = store.open(blob.sha256)
    safe_name = filename.replace('"', "").replace("\r", "").replace("\n", "")
    return StreamingResponse(
        handle,
        media_type=content_type,
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


# ─── Filter parsing ──────────────────────────────────────────────────────────


def _parse_filters(request: Request) -> svc.AdvisoryFilters:
    q = request.query_params
    filters = svc.AdvisoryFilters(
        status=_enum_list(q, "status", AdvisoryStatus),
        type=_enum_list(q, "type", AdvisoryType),
        severity=_enum_list(q, "severity", Severity),
        source_id=_uuid_param(q, "source_id"),
        q=q.get("q", "").strip() or None,
        unacknowledged_only=q.get("unacknowledged_only") == "1",
        open_only=q.get("open_only") == "1",
        has_iocs={"yes": True, "no": False}.get(q.get("has_iocs", "")),
        received_from=_date_param(q, "received_from"),
        received_to=_date_param(q, "received_to"),
        resolution_overdue_only=q.get("overdue") == "1",
        flagged_only=q.get("flagged") == "1",
        ioc_group=ioc_group(q.get("ioc_group")),
    )
    return filters


def _enum_list[E: Enum](q: QueryParams, key: str, enum_cls: type[E]) -> list[E]:
    values = q.getlist(key)
    out: list[E] = []
    for raw in values:
        if not raw:
            continue
        try:
            out.append(enum_cls(raw))
        except ValueError:
            continue
    return out


def _date_param(q: QueryParams, key: str) -> date | None:
    """`YYYY-MM-DD` from an `<input type="date">`; anything else is ignored."""
    raw = q.get(key)
    if not raw:
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _uuid_param(q: QueryParams, key: str) -> uuid.UUID | None:
    raw = q.get(key)
    if not raw:
        return None
    try:
        return uuid.UUID(raw)
    except ValueError:
        return None


def _int_param(request: Request, key: str, *, default: int) -> int:
    raw = request.query_params.get(key)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _table_context(
    db: DbSession, request: Request, filters: svc.AdvisoryFilters, result: svc.AdvisoryListResult
) -> dict[str, object]:
    advisory_ids = [a.id for a in result.items]
    last_comments = svc.last_comments_for(db, advisory_ids)
    ioc_breakdowns = svc.ioc_breakdowns_for(db, advisory_ids)

    def page_url(page: int) -> str:
        params = dict(request.query_params)
        params["page"] = str(page)
        return f"/?{urlencode(params, doseq=True)}"

    def tile_url(**narrow: str) -> str:
        """A KPI tile's link: the current filters plus the tile's own
        condition, back to page 1 — so a tile opens exactly the set it
        counted, not the whole database."""
        params = [(k, v) for k, v in request.query_params.multi_items() if k not in narrow]
        params = [(k, v) for k, v in params if k != "page"]
        params.extend(narrow.items())
        return f"/?{urlencode(params)}"

    def week_from(week_start: date | None) -> str:
        """`received_from` for the "this week" tile: the later of the week's
        first day and any from-date already applied, so it narrows rather
        than widens."""
        days = [d for d in (week_start, filters.received_from) if d]
        return max(days).isoformat() if days else ""

    return {
        "result": result,
        "filters": filters,
        "filters_active": not filters.is_empty(),
        "last_comments": last_comments,
        "ioc_breakdowns": ioc_breakdowns,
        "now": utcnow(),
        "page_url": page_url,
        "tile_url": tile_url,
        "week_from": week_from,
    }
