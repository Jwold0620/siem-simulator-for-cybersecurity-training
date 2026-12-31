"""The Detections page: every rule, how its last run went, and a rule's own page with its SPL."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from siemsim.console.routes.alerts import base_context, when
from siemsim.detections.rules import load_rules
from siemsim.splunk.search import search_link
from siemsim.timeutil import utcnow

router = APIRouter()


def _run_view(run, tz):
    if run is None:
        return {"state": "not yet run", "ok": None, "error": None, "rows": None, "at": None}
    return {"state": "ok" if run.ok else "error", "ok": run.ok, "error": run.error, "rows": run.rows,
            "at": when(run.at, tz)}


@router.get("/detections", response_class=HTMLResponse)
def detections_page(request: Request):
    app = request.app
    rules, errors = load_rules(app.state.detections_dir)
    last = app.state.store.last_rule_runs()
    rows = [{"id": rule.id, "name": rule.name, "severity": rule.severity, "mitre": ", ".join(rule.mitre),
             "schedule": rule.schedule_minutes, "run": _run_view(last.get(rule.id), app.state.tz)}
            for rule in rules]
    summary = {"total": len(rules),
               "healthy": sum(1 for r in rules if (run := last.get(r.id)) is not None and run.ok),
               "erroring": sum(1 for r in rules if (run := last.get(r.id)) is not None and not run.ok)}
    context = {**base_context(request, "Detections"), "rows": rows, "errors": errors, "summary": summary}
    return app.state.templates.TemplateResponse(request, "detections.html", context)


@router.get("/detections/{rule_id}", response_class=HTMLResponse)
def rule_page(request: Request, rule_id: str):
    app = request.app
    rules, _ = load_rules(app.state.detections_dir)
    rule = next((r for r in rules if r.id == rule_id), None)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"no rule {rule_id}")
    run = _run_view(app.state.store.last_rule_runs().get(rule.id), app.state.tz)
    now = utcnow()
    splunk_link = search_link(app.state.web_url, rule.spl, (now - timedelta(hours=24)).timestamp(), now.timestamp())
    context = {**base_context(request, "Detections"), "rule": rule, "run": run, "splunk_link": splunk_link}
    return app.state.templates.TemplateResponse(request, "rule.html", context)
