"""The Alerts queue (spec §7.10) and one alert's detail page."""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

router = APIRouter()

NAV = (("Overview", "/overview"), ("Alerts", "/alerts"), ("Cases", "/cases"), ("Intel", "/intel"),
       ("Detections", "/detections"), ("Shift", "/shift"))


def base_context(request: Request, active: str) -> dict:
    shift = request.app.state.store.active_shift()
    return {"request": request, "nav": NAV, "active": active, "splunk_ready": request.app.state.splunk_ready,
            "shift_timer": {"id": shift.id, "ends_epoch": shift.planned_end.timestamp()} if shift else None}


def client_name(world, key: str) -> str:
    try:
        return world.client(key).name
    except (KeyError, ValueError):
        return key


def when(moment: datetime, tz: ZoneInfo) -> str:
    return moment.astimezone(tz).strftime("%Y-%m-%d %H:%M")


def _row(alert, world, tz: ZoneInfo) -> dict:
    return {"id": alert.id, "severity": alert.severity, "time": when(alert.first_seen, tz),
            "client": client_name(world, alert.client), "title": alert.title, "status": alert.status}


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request):
    app = request.app
    rows = [_row(a, app.state.world, app.state.tz) for a in app.state.store.alerts()]
    context = {**base_context(request, "Alerts"), "rows": rows}
    return app.state.templates.TemplateResponse(request, "alerts.html", context)


@router.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_detail(request: Request, alert_id: int):
    app = request.app
    try:
        alert = app.state.store.alert(alert_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id}")
    view = {"alert": alert, "time": when(alert.first_seen, app.state.tz),
            "last_seen": when(alert.last_seen, app.state.tz),
            "client": client_name(app.state.world, alert.client)}
    return app.state.templates.TemplateResponse(request, "alert.html", {**base_context(request, "Alerts"), **view})


@router.post("/alerts/{alert_id}/status")
def set_status(request: Request, alert_id: int, status: str = Form(...)):
    try:
        request.app.state.store.set_alert_status(alert_id, status)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return RedirectResponse(f"/alerts/{alert_id}", status_code=303)
