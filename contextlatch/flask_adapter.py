"""First-class Flask before-request adapter for ContextLatch."""

from collections.abc import Iterable, Mapping, MutableMapping
import threading
from typing import Any, Callable, Optional

from contextlatch_core.evidence import evidence_from_context
from contextlatch_core.integration import SessionContextGate, observe_request, observe_request_evidence


class FlaskContextLatch:
    """Enforce shared ContextLatch decisions before selected Flask views.

    The host supplies its real server-side session resolver, step-up response,
    and session invalidation callback. The extension never treats Flask's
    client-side cookie session as an authoritative host session record.
    """

    def __init__(self, app: Any = None, *,
                 session_resolver: Callable[..., Optional[MutableMapping[str, Any]]],
                 revoke_session: Callable[..., Any],
                 gate: Optional[SessionContextGate] = None,
                 observe: Callable[..., Mapping[str, Any]] = observe_request,
                 observe_evidence: Optional[Callable[..., Mapping[str, Any]]] = None,
                 should_protect: Optional[Callable[..., bool]] = None,
                 action_sensitivity: Optional[Callable[..., str]] = None,
                 action_guard: Optional[Callable[..., Any]] = None,
                 step_up_response: Optional[Callable[..., Any]] = None,
                 on_decision: Optional[Callable[..., Any]] = None,
                 organization_control: Optional[Callable[..., Any]] = None,
                 organization_ack: Optional[Callable[..., Any]] = None,
                 revoke_all_sessions: Optional[Callable[..., Any]] = None,
                 excluded_endpoints: Iterable[str] = ()) -> None:
        if not callable(session_resolver):
            raise TypeError("session_resolver must be callable")
        if not callable(revoke_session):
            raise TypeError("revoke_session must be callable")
        for name, callback in (("observe", observe), ("observe_evidence", observe_evidence),
                               ("should_protect", should_protect),
                               ("action_sensitivity", action_sensitivity),
                               ("action_guard", action_guard),
                               ("step_up_response", step_up_response),
                               ("on_decision", on_decision),
                               ("organization_control", organization_control),
                               ("organization_ack", organization_ack),
                               ("revoke_all_sessions", revoke_all_sessions)):
            if callback is not None and not callable(callback):
                raise TypeError(f"{name} must be callable when provided")
        if organization_control is not None and not callable(organization_ack):
            raise TypeError("organization_ack must be callable when organization control is enabled")
        if organization_control is not None and not callable(revoke_all_sessions):
            raise TypeError("revoke_all_sessions must be callable when organization control is enabled")
        if isinstance(excluded_endpoints, str):
            raise TypeError("excluded_endpoints must be an iterable of endpoint names")
        self.session_resolver = session_resolver
        self.revoke_session = revoke_session
        self.gate = gate or SessionContextGate()
        self.observe = observe
        self.observe_evidence = observe_evidence
        self.should_protect = should_protect
        self.action_sensitivity = action_sensitivity
        self.action_guard = action_guard
        self.step_up_response = step_up_response
        self.on_decision = on_decision
        self.organization_control = organization_control
        self.organization_ack = organization_ack
        self.revoke_all_sessions = revoke_all_sessions
        self._organization_effect_lock = threading.Lock()
        self._organization_applied_versions: set[int] = set()
        self.excluded_endpoints = frozenset(excluded_endpoints)
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Any) -> Any:
        app.extensions["contextlatch"] = self

        @app.before_request
        def _contextlatch_before_request():
            from flask import current_app, g, jsonify, make_response, request

            if request.endpoint in self.excluded_endpoints:
                return None
            if self.should_protect is not None and not self.should_protect(request):
                return None
            record = self.session_resolver(request)
            if record is None:
                return None
            if not isinstance(record, MutableMapping):
                raise TypeError("session_resolver must return a mutable server-side mapping or None")

            sensitivity = "normal"
            if self.action_sensitivity is not None:
                sensitivity = self.action_sensitivity(request)
            else:
                view = current_app.view_functions.get(request.endpoint)
                sensitivity = getattr(view, "_contextlatch_sensitivity", "normal")

            if self.organization_control is not None:
                try:
                    control = self.organization_control(request)
                    mode = control.get("control_mode") if isinstance(control, Mapping) else None
                    version = control.get("control_version") if isinstance(control, Mapping) else None
                    if mode not in {"monitor", "step_up", "restrict_sensitive", "revoke_sessions"} or not isinstance(version, int):
                        raise ValueError("Invalid organization control response")
                    if version not in self._organization_applied_versions:
                        with self._organization_effect_lock:
                            if version not in self._organization_applied_versions:
                                if mode == "revoke_sessions":
                                    self.revoke_all_sessions(request, record, control)
                                self.organization_ack(request, record, control, "applied", "")
                                self._organization_applied_versions.add(version)
                except Exception:
                    response = make_response(jsonify({"code": "ORGANIZATION_CONTROL_UNAVAILABLE", "message": "The organization security control could not be confirmed. The protected route was not run."}), 503)
                    response.headers["Cache-Control"] = "no-store"
                    return response
                if mode == "revoke_sessions":
                    response = make_response(jsonify({"code": "ORGANIZATION_REVOKED", "message": "The organization revoked sessions for this protected application."}), 401)
                    response.headers["Cache-Control"] = "no-store"
                    return response
                if mode == "step_up":
                    response = make_response(jsonify({"code": "ORGANIZATION_STEP_UP_REQUIRED", "message": "The organization requires the host application's step-up verification."}), 428)
                    response.headers["Cache-Control"] = "no-store"
                    return response
                if mode == "restrict_sensitive" and (request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"} or sensitivity in {"high", "critical"}):
                    response = make_response(jsonify({"code": "ORGANIZATION_ACTION_RESTRICTED", "message": "The organization temporarily restricted sensitive actions for this application."}), 403)
                    response.headers["Cache-Control"] = "no-store"
                    return response

            if self.observe_evidence is not None:
                observed = self.observe_evidence(request)
                if not isinstance(observed, Mapping) or not isinstance(observed.get("context"), Mapping):
                    raise TypeError("observe_evidence must return context and evidence mappings")
                context, evidence = observed["context"], observed.get("evidence", ())
            elif self.observe is observe_request:
                observed = observe_request_evidence(request)
                context, evidence = observed["context"], observed["evidence"]
            else:
                context = self.observe(request)
                evidence = evidence_from_context(context) if isinstance(context, Mapping) else ()
            if not isinstance(context, Mapping):
                raise TypeError("observe must return a mapping of request context signals")

            decision = self.gate.evaluate_evidence(record, context, evidence, sensitivity)
            g.contextlatch_decision = decision
            if self.on_decision is not None:
                self.on_decision(request, record, decision)
            if decision["decision"] == "ALLOW":
                if self.action_guard is not None:
                    guarded = self.action_guard(request, record, decision)
                    if guarded is not None:
                        return guarded
                return None

            summary = {
                "decision": decision["decision"],
                "risk": decision["risk"],
                "score": decision["score"],
                "changes": decision["changes"],
                "reason_codes": decision["reason_codes"],
                "sensitivity": decision["sensitivity"],
            }
            if decision["decision"] == "REVOKE":
                self.revoke_session(record, request)
                body, status = {"code": "SESSION_REVOKED", "decision": summary}, 401
            elif decision["decision"] == "RESTRICT":
                body, status = {"code": "ACTION_RESTRICTED", "decision": summary}, 403
            else:
                if self.step_up_response is not None:
                    return self.step_up_response(request, record, decision)
                body, status = {"code": "STEP_UP_REQUIRED", "decision": summary}, 428
            response = make_response(jsonify(body), status)
            response.headers["Cache-Control"] = "no-store"
            return response

        return app

    @staticmethod
    def protect(sensitivity: str = "normal") -> Callable[..., Any]:
        """Mark a Flask view with low/normal/high/critical action sensitivity."""
        if sensitivity not in {"low", "normal", "high", "critical"}:
            raise ValueError("sensitivity must be low, normal, high, or critical")

        def decorate(view):
            view._contextlatch_sensitivity = sensitivity
            return view
        return decorate

    def capture_after_auth(self, server_record: MutableMapping[str, Any], request: Any) -> dict:
        """Capture context only after the host has completed its own MFA."""
        if self.observe_evidence:
            observed = self.observe_evidence(request)
        elif self.observe is observe_request:
            observed = observe_request_evidence(request)
        else:
            context = self.observe(request)
            observed = {"context": context, "evidence": evidence_from_context(context)}
        if isinstance(observed, Mapping) and "context" in observed:
            return self.gate.capture_with_evidence(
                server_record, observed["context"], observed.get("evidence", ()),
            )
        context = self.observe(request)
        return self.gate.capture_with_evidence(server_record, context, evidence_from_context(context))

    def refresh_after_step_up(self, server_record: MutableMapping[str, Any], request: Any) -> dict:
        """Refresh the host-owned baseline after successful step-up verification."""
        return self.capture_after_auth(server_record, request)
