"""The Overview landing page: an at-a-glance SOC command centre built only from analyst-visible data
(alerts, cases, detection runs and the shift) — never incident ground truth."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from siemsim.console.routes.alerts import base_context, client_name, when
from siemsim.detections.rules import load_rules

router = APIRouter()

SEVERITIES = ("critical", "high", "medium", "low")
OPEN_ALERT_STATUSES = ("new", "triaged")  # not closed / closed_fp


def alert_sparkline(alerts, now, *, hours=12, n=12, width=300, height=48, pad=3) -> dict:
    """Alert volume over the last `hours` hours ending at `now`, as `n` buckets and ready-to-draw SVG points.
    Counts every alert's first_seen (volume, not just open ones) — all analyst-visible, no ground truth."""
    start = now - timedelta(hours=hours)
    window = hours * 3600.0
    counts = [0] * n
    for a in alerts:
        t = (a.first_seen - start).total_seconds()
        if 0 <= t < window:
            counts[min(n - 1, int(t / (window / n)))] += 1
    hi = max(counts) or 1
    step = width / (n - 1) if n > 1 else 0.0
    pts = [(round(i * step, 1), round(height - pad - c / hi * (height - 2 * pad), 1)) for i, c in enumerate(counts)]
    line = " ".join(f"{x},{y}" for x, y in pts)
    return {"counts": counts, "total": sum(counts), "line": line, "area": f"0,{height} {line} {width},{height}"}


def overview_stats(store, rules) -> dict:
    """The tile counts. Pure over the store and the loaded rules, so it unit-tests without a request."""
    open_alerts = [a for a in store.alerts() if a.status in OPEN_ALERT_STATUSES]
    cases = store.cases()
    open_cases = [c for c in cases if c.closed_at is None]
    last = store.last_rule_runs()
    errored = [r for r in rules if (run := last.get(r.id)) is not None and not run.ok]
    return {
        "open_alerts": len(open_alerts),
        "by_sev": {s: sum(1 for a in open_alerts if a.severity == s) for s in SEVERITIES},
        "open_cases": len(open_cases),
        "resolved_cases": len(cases) - len(open_cases),
        "rules": len(rules),
        "errored": len(errored),
    }


def _shift_view(store, now, tz):
    """The shift tile: time elapsed (for the donut), when it ends, and cases closed so far — all safe mid-shift.
    No running score: a score is a post-case, debrief concept, and showing one live would be guesswork."""
    shift = store.active_shift()
    if shift is None:
        return None
    span = (shift.planned_end - shift.started_at).total_seconds()
    elapsed = (now - shift.started_at).total_seconds()
    pct = max(0, min(100, round(elapsed / span * 100))) if span > 0 else 0
    closed = sum(1 for c in store.cases() if c.shift_id == shift.id and c.closed_at is not None)
    return {"ends": when(shift.planned_end, tz), "ends_epoch": shift.planned_end.timestamp(),
            "closed": closed, "elapsed_pct": pct}


@router.get("/overview", response_class=HTMLResponse)
def overview_page(request: Request):
    app = request.app
    store = app.state.store
    rules, _ = load_rules(app.state.detections_dir)
    stats = overview_stats(store, rules)
    open_alerts = [a for a in store.alerts() if a.status in OPEN_ALERT_STATUSES]
    queue = [{"id": a.id, "severity": a.severity, "time": when(a.first_seen, app.state.tz),
              "title": a.title, "client": client_name(app.state.world, a.client)} for a in open_alerts[:8]]
    need = [{"id": c.id, "title": c.title} for c in store.cases() if c.closed_at is None][:6]
    now = app.state.clock()
    context = {**base_context(request, "Overview"), **stats,
               "shift_view": _shift_view(store, now, app.state.tz), "queue": queue, "need": need,
               "spark": alert_sparkline(store.alerts(), now)}
    return app.state.templates.TemplateResponse(request, "overview.html", context)
