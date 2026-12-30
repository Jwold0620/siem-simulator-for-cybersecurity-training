"""The Intel page: look up an indicator's reputation from the built-in IntelStore."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from siemsim.console.routes.alerts import base_context
from siemsim.intel.store import IntelStore

router = APIRouter()


@router.get("/intel", response_class=HTMLResponse)
def intel_page(request: Request, q: str = ""):
    app = request.app
    result = None
    if q.strip():
        entry = IntelStore(app.state.store, app.state.world).lookup(q)
        result = {"indicator": entry.indicator, "kind": entry.kind, "verdict": entry.verdict,
                  "summary": entry.summary, "tags": entry.tags, "country": entry.country,
                  "first_seen": entry.first_seen.isoformat() if entry.first_seen else None}
    return app.state.templates.TemplateResponse(request, "intel.html",
                                                {**base_context(request, "Intel"), "q": q, "result": result})
