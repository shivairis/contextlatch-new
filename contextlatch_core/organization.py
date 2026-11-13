"""Minimal authenticated client for the ContextLatch organization control plane."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Mapping, Optional


class OrganizationControlClient:
    """Poll organization controls and report minimized host decisions.

    The app key is sent only in an HTTPS request header. A short cache reduces
    control-plane traffic; set ``cache_seconds=0`` for immediate polling in a
    controlled test. Hosts remain responsible for enforcing controls and for
    invalidating credentials in their own session store.
    """

    def __init__(self, console_url: str, app_id: str, app_key: str,
                 timeout: float = 3.0, cache_seconds: float = 2.0) -> None:
        self.console_url = console_url.rstrip("/")
        self.app_id = app_id
        self.app_key = app_key
        self.timeout = max(0.2, float(timeout))
        self.cache_seconds = max(0.0, float(cache_seconds))
        self._cached_control: Optional[dict[str, Any]] = None
        self._cached_at = 0.0
        self._lock = threading.Lock()
        if not self.console_url.startswith("https://") and not (
            self.console_url.startswith("http://") and
            self.console_url.split("/", 3)[2].split(":", 1)[0] in {"localhost", "127.0.0.1"}
        ):
            raise ValueError("Organization control requires HTTPS outside a local loopback test.")
        if not app_id or len(app_key) < 32:
            raise ValueError("A registered app ID and server-side app key are required.")

    def _request(self, path: str, method: str = "GET", body: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        encoded = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            self.console_url + path,
            data=encoded,
            method=method,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-ContextLatch-App": self.app_id,
                "X-ContextLatch-App-Key": self.app_key,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read(65536).decode("utf-8"))
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as error:
            raise RuntimeError("ContextLatch organization control request failed.") from error
        if not isinstance(payload, dict):
            raise RuntimeError("ContextLatch organization control returned an invalid response.")
        return payload

    def get_control(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if self._cached_control and now - self._cached_at < self.cache_seconds:
                return dict(self._cached_control)
        payload = self._request("/api/org/agent/control")
        if payload.get("app_id") != self.app_id or payload.get("control_mode") not in {
            "monitor", "step_up", "restrict_sensitive", "revoke_sessions"
        } or not isinstance(payload.get("control_version"), int):
            raise RuntimeError("ContextLatch organization control response failed validation.")
        with self._lock:
            self._cached_control = dict(payload)
            self._cached_at = time.monotonic()
        return payload

    def acknowledge(self, control_version: int, status: str = "applied", message: str = "") -> dict[str, Any]:
        if status not in {"applied", "failed"}:
            raise ValueError("Control acknowledgement status must be applied or failed.")
        return self._request("/api/org/agent/ack", "POST", {
            "control_version": int(control_version), "status": status, "message": message[:240],
        })

    def report_decision(self, event_id: str, route: str, decision: str,
                        changed_signals: Optional[list[str]] = None) -> dict[str, Any]:
        """Send only a minimized decision summary; never include session IDs or raw context."""
        return self._request("/api/org/agent/events", "POST", {
            "event_id": event_id, "route": route, "decision": decision,
            "changed_signals": list(changed_signals or []),
        })
