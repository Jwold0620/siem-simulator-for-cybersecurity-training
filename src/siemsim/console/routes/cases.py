"""Cases: the trainee groups alerts, records scope, techniques, notes and pins, then closes with a verdict."""
from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from siemsim.console.routes.alerts import base_context, client_name, when
from siemsim.db import CASE_VERDICTS, HOW_FAR, CaseRecord
from siemsim.grading.attack_ids import TECHNIQUES
from siemsim.timeutil import utcnow

router = APIRouter()

TECHNIQUE_OPTIONS = [(tid, f"{tid} {name}") for tid, name in sorted(TECHNIQUES.items())]


def _store(request: Request):
    return request.app.state.store


def _case_or_404(request: Request, case_id: int) -> CaseRecord:
    try:
        return _store(request).case(case_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no case {case_id}")


def _case_context(request: Request, case: CaseRecord, error: str | None = None) -> dict:
    app = request.app
    alerts = []
    for alert_id in case.alert_ids:
        try:
            alerts.append(app.state.store.alert(alert_id))
        except KeyError:
            continue
    rows = [{"id": a.id, "severity": a.severity, "title": a.title, "status": a.status,
             "client": client_name(app.state.world, a.client)} for a in alerts]
    return {**base_context(request, "Cases"), "case": case, "alerts": rows,
            "created": when(case.created_at, app.state.tz),
            "closed": when(case.closed_at, app.state.tz) if case.closed_at else None,
            "techniques": TECHNIQUE_OPTIONS, "verdicts": CASE_VERDICTS, "how_far_options": HOW_FAR, "error": error}


@router.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request):
    app = request.app
    rows = [{"id": c.id, "title": c.title, "created": when(c.created_at, app.state.tz), "alerts": len(c.alert_ids),
             "verdict": c.verdict, "closed": c.closed_at is not None} for c in app.state.store.cases()]
    return app.state.templates.TemplateResponse(request, "cases.html", {**base_context(request, "Cases"), "rows": rows})


@router.post("/cases")
def create_case(request: Request, title: str = Form("Untitled case"), alert_ids: list[int] = Form(default=[])):
    case_id = _store(request).create_case(title.strip() or "Untitled case", alert_ids, None)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.get("/cases/{case_id}", response_class=HTMLResponse)
def case_page(request: Request, case_id: int):
    case = _case_or_404(request, case_id)
    return request.app.state.templates.TemplateResponse(request, "case.html", _case_context(request, case))


@router.post("/cases/{case_id}/notes")
def set_notes(request: Request, case_id: int, notes: str = Form("")):
    _case_or_404(request, case_id)
    _store(request).update_case(case_id, notes=notes)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/scope")
def add_scope(request: Request, case_id: int, kind: str = Form(...), value: str = Form(...)):
    _case_or_404(request, case_id)
    if value.strip():
        try:
            _store(request).add_scope(case_id, kind, value.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/technique")
def add_technique(request: Request, case_id: int, tid: str = Form(...)):
    _case_or_404(request, case_id)
    if tid.strip():
        _store(request).add_technique(case_id, tid.strip())
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/pin")
def add_pin(request: Request, case_id: int, url: str = Form(...), note: str = Form("")):
    _case_or_404(request, case_id)
    if url.strip():
        _store(request).add_pin(case_id, url.strip(), note)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/link-alert")
def link_alert(request: Request, case_id: int, alert_id: int = Form(...)):
    _case_or_404(request, case_id)
    try:
        _store(request).link_alert(case_id, alert_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id}")
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/close")
def close_case(request: Request, case_id: int, verdict: str = Form(""), initial_access: str = Form(""),
               how_far: str = Form("none")):
    case = _case_or_404(request, case_id)
    if verdict not in CASE_VERDICTS:
        context = _case_context(request, case, error="Pick a verdict before closing the case.")
        return request.app.state.templates.TemplateResponse(request, "case.html", context, status_code=400)
    try:
        _store(request).close_case(case_id, verdict, initial_access, how_far, utcnow())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return RedirectResponse(f"/cases/{case_id}/debrief", status_code=303)
