"""Cases: the trainee groups alerts, records scope, techniques, notes and pins, then closes with a verdict."""
from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from siemsim.console.routes.alerts import base_context, client_name, when
from siemsim.db import CASE_VERDICTS, HOW_FAR, CaseRecord, IncidentRecord
from siemsim.engine.containment import fits, is_ip, neutralizes
from siemsim.grading.attack_ids import TECHNIQUES
from siemsim.grading.grade import grade_case
from siemsim.grading.normalize import normalize_host, normalize_user
from siemsim.splunk.search import search_link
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


def _incidents_for(request: Request, case: CaseRecord) -> list[IncidentRecord]:
    """The case's incidents: the distinct incidents its linked alerts point at."""
    store = _store(request)
    incident_ids: list[str] = []
    for alert_id in case.alert_ids:
        try:
            incident_id = store.alert(alert_id).incident_id
        except KeyError:
            continue
        if incident_id and incident_id not in incident_ids:
            incident_ids.append(incident_id)
    incidents = []
    for incident_id in incident_ids:
        try:
            incidents.append(store.incident(incident_id))
        except KeyError:
            continue
    return incidents


def _shift_tier(request: Request, case: CaseRecord) -> int | None:
    if case.shift_id is None:
        return None
    try:
        return _store(request).shift(case.shift_id).tier
    except KeyError:
        return None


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
    incidents = _incidents_for(request, case)
    tier = _shift_tier(request, case)
    hints = incidents[0].truth.hints if incidents else []
    contained, seen = [], set()
    for inc in incidents:
        for c in app.state.store.containments_for_incident(inc.id):
            if (c.entity, c.action) not in seen:
                seen.add((c.entity, c.action))
                contained.append({"entity": c.entity, "action": c.action, "kind": c.kind})
    prevented_count = sum(1 for inc in incidents for s in inc.stages if s.status == "prevented")
    return {**base_context(request, "Cases"), "case": case, "alerts": rows, "contained": contained,
            "prevented_count": prevented_count,
            "created": when(case.created_at, app.state.tz),
            "closed": when(case.closed_at, app.state.tz) if case.closed_at else None,
            "techniques": TECHNIQUE_OPTIONS, "verdicts": CASE_VERDICTS, "how_far_options": HOW_FAR, "error": error,
            "revealed_hints": hints[:case.hints_used], "hints_left": len(hints) - case.hints_used,
            "hints_available": tier == 1 and case.hints_used < len(hints)}


@router.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request):
    app = request.app
    cases = app.state.store.cases()
    rows = [{"id": c.id, "title": c.title, "created": when(c.created_at, app.state.tz), "alerts": len(c.alert_ids),
             "verdict": c.verdict, "closed": c.closed_at is not None} for c in cases]
    summary = {"open": sum(1 for c in cases if c.closed_at is None),
               "resolved": sum(1 for c in cases if c.closed_at is not None)}
    context = {**base_context(request, "Cases"), "rows": rows, "summary": summary}
    return app.state.templates.TemplateResponse(request, "cases.html", context)


@router.post("/cases")
def create_case(request: Request, title: str = Form("Untitled case"), alert_ids: list[int] = Form(default=[])):
    store = _store(request)
    active = store.active_shift()
    case_id = store.create_case(title.strip() or "Untitled case", alert_ids, active.id if active else None)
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


@router.post("/cases/{case_id}/contain")
def contain(request: Request, case_id: int, entity: str = Form(...), kind: str = Form(...), action: str = Form(...)):
    """Take a response action on an entity. Recorded against each incident the case links (normalized to the
    canonical id so grading matches it), and handed to the live runner so it can suppress not-yet-emitted stages."""
    case = _case_or_404(request, case_id)
    entity = entity.strip()
    if not entity or not fits(action, kind):
        raise HTTPException(status_code=400, detail="Pick a valid action for that entity.")
    world, runner = request.app.state.world, request.app.state.incidents
    for inc in _incidents_for(request, case):
        if kind == "host":
            target = normalize_host(entity, world) or entity
        elif kind == "account":
            target = normalize_user(entity, world, inc.client) or entity
        else:
            target = entity
        runner.contain(inc.id, target, kind, action, utcnow())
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


@router.post("/cases/{case_id}/hint")
def reveal_hint(request: Request, case_id: int):
    case = _case_or_404(request, case_id)
    if _shift_tier(request, case) != 1:
        raise HTTPException(status_code=400, detail="Hints are only offered on tier-1 shifts")
    incidents = _incidents_for(request, case)
    hints = incidents[0].truth.hints if incidents else []
    if case.hints_used < len(hints):
        _store(request).update_case(case_id, hints_used=case.hints_used + 1)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.get("/cases/{case_id}/debrief", response_class=HTMLResponse)
def debrief_page(request: Request, case_id: int):
    app = request.app
    case = _case_or_404(request, case_id)
    world, tz, web = app.state.world, app.state.tz, app.state.web_url
    incidents = _incidents_for(request, case)
    alerts = []
    for alert_id in case.alert_ids:
        try:
            alerts.append(app.state.store.alert(alert_id))
        except KeyError:
            continue
    containments = [c for inc in incidents for c in app.state.store.containments_for_incident(inc.id)]
    grade = grade_case(case, incidents, alerts, world, containments=containments)
    app.state.store.save_grade(case_id, grade)

    timeline = []
    for incident in incidents:
        for event in app.state.store.key_events(incident.id):
            stamp = event.at.timestamp()
            timeline.append({"when": when(event.at, tz), "host": event.host, "source": event.source,
                             "description": event.description,
                             "link": search_link(web, event.spl, stamp - 300, stamp + 300)})
    timeline.sort(key=lambda row: row["when"])

    ran = [(inc, stage) for inc in incidents for stage in inc.stages if stage.status == "ran"]
    truth_hosts = {e for inc, stage in ran for e in stage.entities if e in inc.truth.hosts}
    truth_users = {e for inc, stage in ran for e in stage.entities if e in inc.truth.users}
    found_hosts = {h for h in (normalize_host(v, world) for v in case.scope_hosts) if h}
    found_users = set()
    for value in case.scope_users:
        for incident in incidents:
            person = normalize_user(value, world, incident.client)
            if person:
                found_users.add(person)
    stories = [{"explanation": inc.truth.explanation, "ideal_response": inc.truth.ideal_response,
                "techniques": [f"{tid} {TECHNIQUES.get(tid, tid)}" for tid in inc.truth.techniques]}
               for inc in incidents]
    prevented = []
    for inc in incidents:
        ext_ips = {e for e in inc.truth.external if is_ip(e)}
        inc_conts = [c for c in containments if c.incident_id == inc.id]
        for stage in inc.stages:
            if stage.status != "prevented":
                continue
            by = sorted({f"{c.action} {c.entity}" for c in inc_conts if neutralizes(c, stage, ext_ips)})
            prevented.append({"when": when(stage.at, tz), "by": ", ".join(by) or "your containment"})
    context = {**base_context(request, "Cases"), "case": case, "grade": grade, "timeline": timeline,
               "missed_hosts": sorted(truth_hosts - found_hosts), "missed_users": sorted(truth_users - found_users),
               "stories": stories, "prevented": prevented,
               "closed": when(case.closed_at, tz) if case.closed_at else None}
    return app.state.templates.TemplateResponse(request, "debrief.html", context)
