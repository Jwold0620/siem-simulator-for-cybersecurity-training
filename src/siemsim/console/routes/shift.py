"""Shift control: start a shift (plan and activate its incidents), end it, and show the shift debrief.
Also the time-zone endpoint, which records the browser's zone once and pushes every change to Splunk Web."""
from __future__ import annotations

import os
from datetime import timedelta

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from siemsim.console.routes.alerts import base_context, client_name, when
from siemsim.engine.registry import load_builtin_families
from siemsim.engine.scheduler import INCIDENTS_PER_HOUR, ShiftSpec, plan_shift
from siemsim.settings import SHIFT_LENGTHS
from siemsim.splunk.admin import set_user_timezone

router = APIRouter()

TIER_LABELS = {1: "Tier 1 — busier, more obvious", 2: "Tier 2 — quieter, subtler"}
COMMON_ZONES = ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
                "America/Anchorage", "Pacific/Honolulu", "Europe/London", "Europe/Berlin", "Asia/Tokyo",
                "Australia/Sydney"]


def _first_offset() -> timedelta | None:
    """Tests only: SIEMSIM_TEST_FIRST_INCIDENT_SECONDS starts the shift's first incident that many seconds in."""
    raw = os.environ.get("SIEMSIM_TEST_FIRST_INCIDENT_SECONDS")
    return timedelta(seconds=int(raw)) if raw else None


def _shift_context(request: Request, error: str | None = None) -> dict:
    app = request.app
    store, tz = app.state.store, app.state.tz
    active = store.active_shift()
    panel = None
    if active is not None:
        incidents = store.incidents_for_shift(active.id)
        panel = {"id": active.id, "tier": active.tier, "started": when(active.started_at, tz),
                 "ends_at": when(active.planned_end, tz), "ends_epoch": active.planned_end.timestamp(),
                 "incidents": len(incidents)}
    recent = [{"id": s.id, "tier": s.tier, "ended": when(s.ended_at, tz) if s.ended_at else None}
              for s in store.recent_shifts(6) if s.status == "ended"]
    return {**base_context(request, "Shift"), "active": panel, "recent": recent, "error": error,
            "tiers": TIER_LABELS, "lengths": sorted(SHIFT_LENGTHS), "zones": COMMON_ZONES,
            "display_tz": store.get_meta("display_timezone")}


@router.get("/shift", response_class=HTMLResponse)
def shift_page(request: Request):
    return request.app.state.templates.TemplateResponse(request, "shift.html", _shift_context(request))


@router.post("/shift/start")
def start_shift(request: Request, length_min: int = Form(...), tier: int = Form(...)):
    app = request.app
    store = app.state.store
    if store.active_shift() is not None:
        context = _shift_context(request, error="A shift is already running — end it before starting another.")
        return app.state.templates.TemplateResponse(request, "shift.html", context, status_code=409)
    now = app.state.clock()
    spec = ShiftSpec(start=now, length_min=length_min, tier=tier, seed=int(now.timestamp()))
    try:
        plans = plan_shift(app.state.world, spec, load_builtin_families(), first_offset=_first_offset())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    shift_id = store.create_shift(now, now + timedelta(minutes=length_min), tier, length_min)
    runner = app.state.incidents
    if runner is not None:
        runner.activate(plans, shift_id)
    else:
        for plan in plans:
            store.add_incident(plan, shift_id)
    return RedirectResponse("/shift", status_code=303)


@router.post("/shift/end")
def end_shift_route(request: Request):
    from siemsim.console.app import end_shift
    shift_record = request.app.state.store.active_shift()
    if shift_record is None:
        return RedirectResponse("/shift", status_code=303)
    end_shift(request.app, shift_record.id)
    return RedirectResponse(f"/shift/{shift_record.id}/debrief", status_code=303)


@router.get("/shift/{shift_id}/debrief", response_class=HTMLResponse)
def shift_debrief(request: Request, shift_id: int):
    app = request.app
    store, tz, world = app.state.store, app.state.tz, app.state.world
    try:
        shift_record = store.shift(shift_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no shift {shift_id}")
    by_incident: dict[str, list] = {}
    for alert in store.alerts():
        if alert.incident_id:
            by_incident.setdefault(alert.incident_id, []).append(alert)
    rows = []
    for incident in store.incidents_for_shift(shift_id):
        if not any(stage.status == "ran" for stage in incident.stages):
            continue
        alerts_for = by_incident.get(incident.id, [])
        case_id = next((a.case_id for a in alerts_for if a.case_id), None)
        all_false_positive = bool(alerts_for) and all(a.status == "closed_fp" for a in alerts_for)
        caught = case_id is not None and not all_false_positive
        grade = store.grade(case_id) if caught else None
        rows.append({
            "title": incident.truth.title, "client": client_name(world, incident.client), "is_twin": incident.is_twin,
            "caught": caught, "case_id": case_id if caught else None,
            "score": grade.total if grade else None,
            "timeline": [{"when": when(event.at, tz), "host": event.host, "description": event.description}
                         for event in store.key_events(incident.id)]})
    context = {**base_context(request, "Shift"), "shift": {"id": shift_id, "tier": shift_record.tier,
               "ended": when(shift_record.ended_at, tz) if shift_record.ended_at else None}, "rows": rows,
               "caught": sum(1 for r in rows if r["caught"]), "total": len(rows)}
    return app.state.templates.TemplateResponse(request, "shift_debrief.html", context)


@router.post("/settings/timezone")
def set_timezone(request: Request, tz: str = Form(...), explicit: bool = Form(False)):
    store = request.app.state.store
    if explicit or store.get_meta("display_timezone") is None:
        store.set_meta("display_timezone", tz)
        search = request.app.state.search
        if search is not None:
            # settings.toml wins over an auto-captured browser zone, so Splunk Web matches the console (which
            # always shows the world zone); an explicit pick on the Shift page still sets Splunk Web to that zone
            world_zone = request.app.state.settings.world.timezone
            set_user_timezone(search, tz if explicit else (world_zone or tz))
    return RedirectResponse("/shift", status_code=303)
