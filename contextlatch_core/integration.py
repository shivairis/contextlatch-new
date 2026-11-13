"""Small host-application adapter for capturing and checking session context.

The host application keeps ownership of authentication, its session store,
step-up flow, and revocation. This adapter observes ordinary server requests
and returns a policy decision; it never changes the host session for the app.
"""

import time
from collections.abc import Mapping, MutableMapping
from typing import Any, Optional

from . import _browser_family, _os_family, evaluate_drift
from .evidence import evidence_from_context, evaluate_evidence_drift
from .network import resolve_network_context


DEFAULT_WEIGHTS = {
    "ip": 0.45,
    "browser": 0.35,
    "operating_system": 0.10,
    "transport": 0.10,
}


def observe_request(request):
    """Read context from a FastAPI/Starlette or Flask request object.

    Forwarded headers are intentionally ignored. A deployment behind a proxy
    must validate that proxy chain in its host framework before passing an IP.
    """
    headers = getattr(request, "headers", {})
    agent = headers.get("user-agent", "Unknown")
    if hasattr(request, "client"):
        peer = request.client.host if request.client else "Unavailable"
        scheme = getattr(getattr(request, "url", None), "scheme", "http")
    else:
        peer = getattr(request, "remote_addr", None) or "Unavailable"
        scheme = "https" if bool(getattr(request, "is_secure", False)) else "http"
    browser = _browser_family(agent).title()
    operating_system = {
        "ios": "iOS", "macos": "macOS", "windows": "Windows",
        "linux": "Linux", "android": "Android",
    }.get(_os_family(agent), "Other")
    transport = "HTTPS" if str(scheme).lower() == "https" else "HTTP"

    # Extract client sensor header if present
    sensor_header = headers.get("x-contextlatch-sensor", "")
    client_sensor = None
    if sensor_header:
        try:
            import json
            import base64
            # Try base64url decode first, then plain JSON
            try:
                decoded = base64.urlsafe_b64decode(sensor_header + '==')
                client_sensor = json.loads(decoded.decode('utf-8'))
            except Exception:
                client_sensor = json.loads(sensor_header)
        except Exception:
            client_sensor = None

    # Resolve network context
    network_ctx = resolve_network_context(str(peer))

    context = {
        "ip": str(peer),
        "user_agent": str(agent),
        "browser": browser,
        "operating_system": operating_system,
        "transport": transport,
        "tls_channel": transport,
        "country": network_ctx.get("country", "unknown"),
        "asn": network_ctx.get("asn", "unknown"),
        "org": network_ctx.get("org", "unknown"),
        "ip_scope": network_ctx.get("scope", "unknown"),
    }

    if client_sensor:
        context["client_sensor"] = client_sensor

    return context


def observe_request_evidence(request):
    """Return minimized request context and explicit provenance metadata.

    This never trusts X-Forwarded-* headers. Hosts behind a proxy should first
    validate the proxy chain in their own framework and supply the resulting
    evidence explicitly as ``trusted_proxy_derived``.
    """
    context = observe_request(request)
    return {"context": context, "evidence": evidence_from_context(context)}


class SessionContextGate:
    """Framework-light policy adapter for a host application's session map.

    Call ``capture_after_auth`` only after the host application's MFA succeeds.
    Before protected work, call ``evaluate`` and enforce STEP_UP or REVOKE in
    the host app. After successful step-up, call ``refresh_after_step_up``.
    Prefer a server-side session store so context is not placed in a client
    readable cookie.
    """

    # Extended weights including optional client_sensor signal
    EXTENDED_WEIGHTS = {
        "ip": 0.40,
        "browser": 0.30,
        "operating_system": 0.10,
        "transport": 0.10,
        "client_sensor": 0.10,
    }

    def __init__(self, weights: Optional[Mapping[str, float]] = None,
                 allow_below: float = 0.30, step_up_below: float = 0.70,
                 session_key: str = "_contextlatch",
                 enable_client_sensor: bool = False) -> None:
        # Use extended weights if client sensor is enabled
        if enable_client_sensor:
            default_weights = self.EXTENDED_WEIGHTS
        else:
            default_weights = DEFAULT_WEIGHTS

        selected = dict(weights or default_weights)
        expected_keys = set(default_weights.keys())
        if set(selected) != expected_keys:
            raise ValueError(f"weights must define {', '.join(expected_keys)}")
        if any(float(value) < 0 for value in selected.values()):
            raise ValueError("weights must be non-negative")
        if abs(sum(float(value) for value in selected.values()) - 1.0) > 1e-6:
            raise ValueError("weights must sum to 1.0")
        if not 0 <= allow_below < step_up_below <= 1:
            raise ValueError("thresholds must satisfy 0 <= allow_below < step_up_below <= 1")
        self.weights = {key: float(value) for key, value in selected.items()}
        self.allow_below = float(allow_below)
        self.step_up_below = float(step_up_below)
        self.session_key = session_key
        self.enable_client_sensor = enable_client_sensor

    def capture_after_auth(self, host_session: MutableMapping[str, Any],
                           context: Mapping[str, Any]) -> None:
        host_session[self.session_key] = {
            "baseline": dict(context),
            "captured_at": time.time(),
        }

    def capture_request_after_auth(self, host_session: MutableMapping[str, Any],
                                   request: Any) -> None:
        self.capture_after_auth(host_session, observe_request(request))

    def capture_with_evidence(self, host_session: MutableMapping[str, Any],
                              context: Mapping[str, Any], evidence: Any) -> dict:
        self.capture_after_auth(host_session, context)
        state = host_session[self.session_key]
        state["evidence"] = [dict(item) for item in evidence]
        return state

    def capture_request_with_evidence(self, host_session: MutableMapping[str, Any],
                                     request: Any) -> dict:
        observed = observe_request_evidence(request)
        return self.capture_with_evidence(host_session, observed["context"], observed["evidence"])

    def evaluate(self, host_session: MutableMapping[str, Any],
                 current_context: Mapping[str, Any]) -> dict:
        state = host_session.get(self.session_key)
        if not isinstance(state, dict) or not isinstance(state.get("baseline"), dict):
            return {
                "decision": "REVOKE", "risk": "HIGH", "score": 1.0,
                "changes": ["baseline_missing"], "signals": [],
                "reason": "No authenticated context baseline is stored.",
            }
        result = evaluate_drift(
            state["baseline"], current_context, self.weights,
            self.allow_below, self.step_up_below,
        )
        result["baseline_captured_at"] = state.get("captured_at")
        return result

    def evaluate_request(self, host_session: MutableMapping[str, Any], request: Any) -> dict:
        return self.evaluate(host_session, observe_request(request))

    def evaluate_evidence(self, host_session: MutableMapping[str, Any],
                          current_context: Mapping[str, Any], evidence: Any,
                          sensitivity: str = "normal") -> dict:
        state = host_session.get(self.session_key)
        if not isinstance(state, dict) or not isinstance(state.get("baseline"), dict):
            result = evaluate_evidence_drift(
                {}, current_context, self.weights, evidence,
                sensitivity="critical", allow_below=self.allow_below,
                step_up_below=self.step_up_below,
            )
            result.update({"decision": "REVOKE", "risk": "HIGH", "reason_codes": ["BASELINE_MISSING"]})
            return result
        result = evaluate_evidence_drift(
            state["baseline"], current_context, self.weights, evidence,
            baseline_evidence=state.get("evidence", ()),
            sensitivity=sensitivity, allow_below=self.allow_below,
            step_up_below=self.step_up_below,
        )
        result["baseline_captured_at"] = state.get("captured_at")
        return result

    def evaluate_request_with_evidence(self, host_session: MutableMapping[str, Any],
                                       request: Any,
                                       sensitivity: str = "normal") -> dict:
        observed = observe_request_evidence(request)
        return self.evaluate_evidence(host_session, observed["context"], observed["evidence"], sensitivity)

    def refresh_after_step_up(self, host_session: MutableMapping[str, Any],
                              context: Mapping[str, Any]) -> None:
        self.capture_after_auth(host_session, context)

    def refresh_request_after_step_up(self, host_session: MutableMapping[str, Any],
                                      request: Any) -> None:
        self.capture_request_after_auth(host_session, request)
