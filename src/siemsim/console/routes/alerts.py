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
            "client": client_name(world, alert.client), "title": alert.title, "status": alert.status,
            "case_id": alert.case_id}


OPEN_STATUSES = ("new", "triaged")
CLOSED_STATUSES = ("closed", "closed_fp")
# Filter views for the Alerts queue: label shown on the pill -> which alerts it keeps.
ALERT_VIEWS = {"all": lambda a: True,
               "new": lambda a: a.status == "new",
               "triaged": lambda a: a.status == "triaged",
               "closed": lambda a: a.status in CLOSED_STATUSES}


def alerts_summary(alerts) -> dict:
    """At-a-glance counts for the Alerts header chips, from analyst-visible alert fields only."""
    open_alerts = [a for a in alerts if a.status in OPEN_STATUSES]
    return {"total": len(alerts), "open": len(open_alerts),
            "critical": sum(1 for a in open_alerts if a.severity == "critical"),
            "high": sum(1 for a in open_alerts if a.severity == "high"),
            "closed": sum(1 for a in alerts if a.status in CLOSED_STATUSES)}


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, view: str = "all"):
    app = request.app
    view = view if view in ALERT_VIEWS else "all"
    keep = ALERT_VIEWS[view]
    alerts = app.state.store.alerts()
    rows = [_row(a, app.state.world, app.state.tz) for a in alerts if keep(a)]
    context = {**base_context(request, "Alerts"), "rows": rows, "summary": alerts_summary(alerts),
               "view": view, "views": list(ALERT_VIEWS)}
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
def set_status(request: Request, alert_id: int, status: str = Form(...), return_to: str = Form("")):
    try:
        request.app.state.store.set_alert_status(alert_id, status)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no alert {alert_id}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    # The list sends return_to=/alerts... so closing from the queue stays in the queue; the detail page sends
    # nothing and returns to itself. Only same-site /alerts paths are honoured, never an absolute URL.
    dest = return_to if return_to.startswith("/alerts") and "//" not in return_to else f"/alerts/{alert_id}"
    return RedirectResponse(dest, status_code=303)
