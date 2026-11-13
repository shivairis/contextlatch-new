"""Starlette middleware for host-owned session context enforcement."""

import asyncio
import inspect
from collections.abc import Iterable, Mapping, MutableMapping
from typing import Any, Callable, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .evidence import evidence_from_context
from .integration import SessionContextGate, observe_request, observe_request_evidence


async def _invoke(callback, *args):
    result = callback(*args)
    if inspect.isawaitable(result):
        return await result
    return result


class ContextLatchMiddleware(BaseHTTPMiddleware):
    """Enforce context decisions around a host application's protected routes.

    ``session_resolver`` must return the host's server-side session record for
    authenticated requests, or ``None`` otherwise. The host captures a
    baseline only after its own authentication and MFA succeed. The host must
    implement actual server-side invalidation in ``revoke_session``.
    """

    def __init__(
        self,
        app: Any,
        *,
        session_resolver: Callable[..., Any],
        revoke_session: Callable[..., Any],
        gate: Optional[SessionContextGate] = None,
        observe: Callable[..., Mapping[str, Any]] = observe_request,
        observe_evidence: Optional[Callable[..., Mapping[str, Any]]] = None,
        on_decision: Optional[Callable[..., Any]] = None,
        should_protect: Optional[Callable[..., bool]] = None,
        action_sensitivity: Optional[Callable[..., str]] = None,
        action_guard: Optional[Callable[..., Any]] = None,
        organization_control: Optional[Callable[..., Any]] = None,
        organization_ack: Optional[Callable[..., Any]] = None,
        revoke_all_sessions: Optional[Callable[..., Any]] = None,
        excluded_paths: Iterable[str] = (),
    ) -> None:
        super().__init__(app)
        if not callable(session_resolver):
            raise TypeError("session_resolver must be callable")
        if not callable(revoke_session):
            raise TypeError("revoke_session must be callable")
        if not callable(observe):
            raise TypeError("observe must be callable")
        if observe_evidence is not None and not callable(observe_evidence):
            raise TypeError("observe_evidence must be callable when provided")
        if should_protect is not None and not callable(should_protect):
            raise TypeError("should_protect must be callable when provided")
        if on_decision is not None and not callable(on_decision):
            raise TypeError("on_decision must be callable when provided")
        if action_sensitivity is not None and not callable(action_sensitivity):
            raise TypeError("action_sensitivity must be callable when provided")
        if action_guard is not None and not callable(action_guard):
            raise TypeError("action_guard must be callable when provided")
        if organization_control is not None and not callable(organization_control):
            raise TypeError("organization_control must be callable when provided")
        if organization_control is not None and not callable(organization_ack):
            raise TypeError("organization_ack must be callable when organization control is enabled")
        if organization_control is not None and not callable(revoke_all_sessions):
            raise TypeError("revoke_all_sessions must be callable when organization control is enabled")
        if isinstance(excluded_paths, str):
            raise TypeError("excluded_paths must be an iterable of path strings, not a string")
        paths = tuple(excluded_paths)
        if any(not isinstance(path, str) or not path.startswith("/") for path in paths):
            raise ValueError("excluded_paths must contain absolute URL paths")
        self.session_resolver = session_resolver
        self.revoke_session = revoke_session
        self.gate = gate if gate is not None else SessionContextGate()
        self.observe = observe
        self.observe_evidence = observe_evidence
        self.on_decision = on_decision
        self.should_protect = should_protect
        self.action_sensitivity = action_sensitivity
        self.action_guard = action_guard
        self.organization_control = organization_control
        self.organization_ack = organization_ack
        self.revoke_all_sessions = revoke_all_sessions
        # Create the asyncio primitive only once the ASGI event loop is active.
        # Python 3.9 requires a current loop when asyncio.Lock is constructed.
        self._organization_effect_lock: Optional[asyncio.Lock] = None
        self._organization_applied_versions: set[int] = set()
        self.excluded_paths = frozenset(paths)

    async def _acknowledge_organization_control(self, control: Mapping[str, Any], request: Request, session: MutableMapping[str, Any]) -> None:
        version = control["control_version"]
        lock = self._organization_effect_lock
        if lock is None:
            lock = asyncio.Lock()
            self._organization_effect_lock = lock
        async with lock:
            if version in self._organization_applied_versions:
                return
            if control["control_mode"] == "revoke_sessions":
                await _invoke(self.revoke_all_sessions, request, session, control)
            await _invoke(self.organization_ack, request, session, control, "applied", "")
            self._organization_applied_versions.add(version)

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path in self.excluded_paths:
            return await call_next(request)
        if self.should_protect is not None and not await _invoke(
            self.should_protect, request
        ):
            return await call_next(request)

        session = await _invoke(self.session_resolver, request)
        if session is None:
            return await call_next(request)
        if not isinstance(session, MutableMapping):
            raise TypeError("session_resolver must return a mutable server-side mapping or None")

        sensitivity = "normal"
        if self.action_sensitivity is not None:
            sensitivity = await _invoke(self.action_sensitivity, request)
        if self.organization_control is not None:
            try:
                organization_control = await _invoke(self.organization_control, request)
                if not isinstance(organization_control, Mapping):
                    raise ValueError("Invalid organization control response")
                mode = organization_control.get("control_mode")
                version = organization_control.get("control_version")
                if mode not in {"monitor", "step_up", "restrict_sensitive", "revoke_sessions"} or not isinstance(version, int):
                    raise ValueError("Invalid organization control response")
                await self._acknowledge_organization_control(organization_control, request, session)
            except Exception:
                return JSONResponse(
                    {"detail": {"code": "ORGANIZATION_CONTROL_UNAVAILABLE", "message": "The organization security control could not be confirmed. The protected route was not run."}},
                    status_code=503, headers={"Cache-Control": "no-store"},
                )
            if mode == "revoke_sessions":
                return JSONResponse(
                    {"detail": {"code": "SESSION_REVOKED", "message": "The organization revoked sessions for this protected application."}},
                    status_code=401, headers={"Cache-Control": "no-store"},
                )
            if mode == "step_up":
                return JSONResponse(
                    {"detail": {"code": "ORGANIZATION_STEP_UP_REQUIRED", "message": "The organization requires the host application's step-up verification."}},
                    status_code=428, headers={"Cache-Control": "no-store"},
                )
            if mode == "restrict_sensitive" and (
                request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
                or sensitivity in {"high", "critical"}
            ):
                return JSONResponse(
                    {"detail": {"code": "ORGANIZATION_ACTION_RESTRICTED", "message": "The organization temporarily restricted sensitive actions for this application."}},
                    status_code=403, headers={"Cache-Control": "no-store"},
                )

        if self.observe_evidence is not None:
            observed = await _invoke(self.observe_evidence, request)
            if not isinstance(observed, Mapping) or not isinstance(observed.get("context"), Mapping):
                raise TypeError("observe_evidence must return context and evidence mappings")
            current_context = observed["context"]
            evidence = observed.get("evidence", ())
        elif self.observe is observe_request:
            observed = observe_request_evidence(request)
            current_context, evidence = observed["context"], observed["evidence"]
        else:
            current_context = await _invoke(self.observe, request)
            evidence = evidence_from_context(current_context) if isinstance(current_context, Mapping) else ()
        if not isinstance(current_context, Mapping):
            raise TypeError("observe must return a mapping of server-observed context signals")
        decision = self.gate.evaluate_evidence(session, current_context, evidence, sensitivity)
        request.state.contextlatch_decision = decision
        if self.on_decision is not None:
            await _invoke(self.on_decision, request, session, decision)
        if decision["decision"] == "ALLOW":
            if self.action_guard is not None:
                guarded = await _invoke(self.action_guard, request, session, decision)
                if guarded is not None and not isinstance(guarded, Response):
                    raise TypeError("action_guard must return a Starlette Response or None")
                if guarded is not None:
                    return guarded
            return await call_next(request)

        summary = {
            "decision": decision["decision"],
            "risk": decision["risk"],
            "score": decision["score"],
            "changes": decision["changes"],
            "policy_version": decision.get("policy_version"),
            "sensitivity": decision.get("sensitivity"),
            "reason_codes": decision.get("reason_codes", []),
            "evidence": decision.get("evidence", []),
        }
        if decision["decision"] == "REVOKE":
            await _invoke(self.revoke_session, session, request)
            return JSONResponse(
                {
                    "detail": {
                        "code": "SESSION_REVOKED",
                        "message": "The host application revoked this session because request context exceeded its policy threshold.",
                        "decision": summary,
                    }
                },
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )

        if decision["decision"] == "RESTRICT" and "CENTRAL_POLICY_UNAVAILABLE" in decision.get("reason_codes", ()):
            return JSONResponse(
                {"detail": {
                    "code": "CENTRAL_POLICY_UNAVAILABLE",
                    "message": "The main ContextLatch console policy could not be reached, so the protected host route was not run.",
                    "decision": summary,
                }},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )

        if decision["decision"] == "RESTRICT":
            return JSONResponse(
                {"detail": {
                    "code": "ACTION_RESTRICTED",
                    "message": "This action is restricted because required request evidence is unavailable or stale.",
                    "decision": summary,
                }},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )

        return JSONResponse(
            {
                "detail": {
                    "code": "STEP_UP_REQUIRED",
                    "message": "The host application must complete its MFA challenge before continuing this request.",
                    "decision": summary,
                }
            },
            status_code=428,
            headers={"Cache-Control": "no-store"},
        )
