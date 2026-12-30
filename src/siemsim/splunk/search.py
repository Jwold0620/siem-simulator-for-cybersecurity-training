"""Run searches through Splunk's REST API, and build links that open a search in Splunk Web."""
from __future__ import annotations

import json
import logging
import time
from typing import Any
from urllib.parse import quote

import httpx

log = logging.getLogger(__name__)

READY_POLL_SECONDS = 2.0


class SplunkSearchError(RuntimeError):
    """Splunk rejected a search or a REST call; the message is Splunk's own."""


def with_command(spl: str) -> str:
    """Splunk's REST API needs an explicit leading command: bare queries get `search `."""
    text = spl.strip()
    if text.startswith("|") or text.startswith("search "):
        return text
    return "search " + text


def search_link(web_base: str, spl: str, earliest: float, latest: float) -> str:
    q = quote(with_command(spl), safe="")
    return f"{web_base}/en-US/app/search/search?q={q}&earliest={earliest:.3f}&latest={latest:.3f}"


def _splunk_message(resp: httpx.Response) -> str:
    try:
        messages = resp.json().get("messages") or []
        if messages:
            return messages[0].get("text") or resp.text[:300]
    except (ValueError, AttributeError):
        pass
    return f"HTTP {resp.status_code}: {resp.text[:300]}"


class SplunkSearch:
    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        *,
        timeout: float = 60.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._http = httpx.Client(
            base_url=base_url, auth=(username, password), timeout=timeout, transport=transport
        )

    def wait_ready(self, timeout_s: float) -> bool:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                resp = self._http.get("/services/server/info", params={"output_mode": "json"})
                if resp.status_code == 200:
                    return True
            except httpx.HTTPError as exc:
                log.debug("Splunk API not reachable yet: %s", exc)
            if time.monotonic() >= deadline:
                return False
            time.sleep(READY_POLL_SECONDS)

    def get(self, path: str) -> dict[str, Any]:
        resp = self._http.get(path, params={"output_mode": "json", "count": 0})
        if resp.status_code != 200:
            raise SplunkSearchError(_splunk_message(resp))
        return resp.json()

    def post(self, path: str, form: dict[str, str]) -> dict[str, Any]:
        """Change a REST entity (form-encoded, as Splunk's REST API takes it); raises with Splunk's message."""
        resp = self._http.post(path, params={"output_mode": "json"}, data=form)
        if resp.status_code not in (200, 201):
            raise SplunkSearchError(_splunk_message(resp))
        return resp.json()

    def export(
        self, spl: str, earliest: str | float, latest: str | float, max_rows: int = 200
    ) -> list[dict[str, Any]]:
        """Run a search to completion and return at most max_rows final result rows."""
        form = {
            "search": with_command(spl),
            "earliest_time": str(earliest),
            "latest_time": str(latest),
            "output_mode": "json",
        }
        rows: list[dict[str, Any]] = []
        with self._http.stream("POST", "/services/search/v2/jobs/export", data=form) as resp:
            if resp.status_code != 200:
                resp.read()
                raise SplunkSearchError(_splunk_message(resp))
            for line in resp.iter_lines():
                if not line.strip():
                    continue
                obj = json.loads(line)
                for msg in obj.get("messages") or []:
                    if msg.get("type") in ("FATAL", "ERROR"):
                        raise SplunkSearchError(msg.get("text") or "search failed")
                if obj.get("preview") or "result" not in obj:
                    continue
                rows.append(obj["result"])
                if len(rows) >= max_rows:
                    break
        return rows
