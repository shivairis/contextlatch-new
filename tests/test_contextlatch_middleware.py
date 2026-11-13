import asyncio
import json
import unittest

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from contextlatch import ContextLatchMiddleware, SessionContextGate


class ContextLatchMiddlewareTests(unittest.TestCase):
    def setUp(self):
        self.context = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
            "user_agent": "Chrome test",
            "tls_channel": "HTTP",
        }
        self.gate = SessionContextGate()
        self.session = {}
        self.gate.capture_after_auth(self.session, self.context)
        self.revoked = []
        self.reached_route = []

        async def session_resolver(request):
            return self.session if request.cookies.get("host-session") else None

        async def revoke_session(session, request):
            self.revoked.append(session)

        self.middleware = ContextLatchMiddleware(
            None,
            session_resolver=session_resolver,
            revoke_session=revoke_session,
            gate=self.gate,
            observe=lambda request: request.state.context,
        )

    def request(self, context, path="/private", cookie="host-session=present", method="GET"):
        headers = []
        if cookie:
            headers.append((b"cookie", cookie.encode("ascii")))
        return Request(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": method,
                "scheme": "http",
                "path": path,
                "raw_path": path.encode("ascii"),
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8000),
                "state": {"context": context},
            }
        )

    async def next_response(self, request):
        self.reached_route.append(request.url.path)
        return PlainTextResponse("host route reached")

    def dispatch(self, request):
        return asyncio.run(self.middleware.dispatch(request, self.next_response))

    def test_matching_server_session_reaches_host_route(self):
        response = self.dispatch(self.request(self.context))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.reached_route, ["/private"])

    def test_context_drift_returns_step_up_without_running_protected_route(self):
        context = dict(self.context, browser="Firefox")

        response = self.dispatch(self.request(context))

        self.assertEqual(response.status_code, 428)
        self.assertIn(b"STEP_UP_REQUIRED", response.body)
        self.assertNotIn(b'"baseline"', response.body)
        self.assertEqual(self.reached_route, [])
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_high_drift_with_validated_address_change_revokes_host_session(self):
        context = dict(self.context, browser="Firefox", ip="203.0.113.5")

        response = self.dispatch(self.request(context))

        self.assertEqual(response.status_code, 401)
        self.assertIn(b"SESSION_REVOKED", response.body)
        self.assertEqual(self.revoked, [self.session])
        self.assertEqual(self.reached_route, [])

    def test_critical_route_with_unavailable_evidence_is_restricted(self):
        context = dict(self.context)
        evidence = [
            {"name": "ip", "value": "127.0.0.1/24", "source": "server_observed", "freshness": "fresh", "validated": True},
            {"name": "browser", "value": None, "source": "unavailable", "freshness": "unavailable", "validated": False},
            {"name": "operating_system", "value": "macOS", "source": "client_asserted", "freshness": "fresh", "validated": False},
            {"name": "transport", "value": "HTTP", "source": "server_observed", "freshness": "fresh", "validated": False},
        ]
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda session, request: self.revoked.append(session),
            observe_evidence=lambda request: {"context": context, "evidence": evidence},
            action_sensitivity=lambda request: "critical",
        )
        response = asyncio.run(middleware.dispatch(self.request(context), self.next_response))
        self.assertEqual(response.status_code, 403)
        self.assertIn(b"ACTION_RESTRICTED", response.body)
        self.assertEqual(self.reached_route, [])

    def test_missing_host_session_passes_to_host_authentication(self):
        response = self.dispatch(self.request(self.context, cookie=""))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.reached_route, ["/private"])
        self.assertEqual(self.revoked, [])

    def test_organization_step_up_control_blocks_route_and_acknowledges(self):
        acknowledgements = []
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda session, request: self.revoked.append(session),
            observe=lambda request: self.context,
            organization_control=lambda request: {"control_mode": "step_up", "control_version": 7},
            organization_ack=lambda request, session, control, status, message: acknowledgements.append((control["control_version"], status)),
            revoke_all_sessions=lambda request, session, control: None,
        )
        response = asyncio.run(middleware.dispatch(self.request(self.context), self.next_response))
        self.assertEqual(response.status_code, 428)
        self.assertIn(b"ORGANIZATION_STEP_UP_REQUIRED", response.body)
        self.assertEqual(self.reached_route, [])
        self.assertEqual(acknowledgements, [(7, "applied")])

    def test_organization_restrict_control_blocks_sensitive_write(self):
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda session, request: self.revoked.append(session),
            observe=lambda request: self.context,
            action_sensitivity=lambda request: "critical",
            organization_control=lambda request: {"control_mode": "restrict_sensitive", "control_version": 8},
            organization_ack=lambda request, session, control, status, message: None,
            revoke_all_sessions=lambda request, session, control: None,
        )
        response = asyncio.run(middleware.dispatch(self.request(self.context, method="POST"), self.next_response))
        self.assertEqual(response.status_code, 403)
        self.assertIn(b"ORGANIZATION_ACTION_RESTRICTED", response.body)
        self.assertEqual(self.reached_route, [])

    def test_organization_revoke_runs_host_callback_and_acks_once_per_control_version(self):
        revoked_all = []
        acknowledgements = []
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda session, request: self.revoked.append(session),
            observe=lambda request: self.context,
            organization_control=lambda request: {"control_mode": "revoke_sessions", "control_version": 9},
            organization_ack=lambda request, session, control, status, message: acknowledgements.append(control["control_version"]),
            revoke_all_sessions=lambda request, session, control: revoked_all.append(control["control_version"]),
        )
        async def two_requests():
            first = await middleware.dispatch(self.request(self.context), self.next_response)
            second = await middleware.dispatch(self.request(self.context), self.next_response)
            return first, second
        first, second = asyncio.run(two_requests())
        self.assertEqual((first.status_code, second.status_code), (401, 401))
        self.assertEqual(revoked_all, [9])
        self.assertEqual(acknowledgements, [9])
        self.assertEqual(self.reached_route, [])

    def test_excluded_route_skips_session_resolution_and_policy(self):
        called = []
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: called.append(request) or self.session,
            revoke_session=lambda session, request: None,
            gate=self.gate,
            observe=lambda request: {},
            excluded_paths=("/login",),
        )

        response = asyncio.run(
            middleware.dispatch(
                self.request(self.context, "/login"), self.next_response
            )
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(called, [])

    def test_missing_baseline_revokes_and_requires_host_callback(self):
        session = {}
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: session,
            revoke_session=lambda record, request: self.revoked.append(record),
            observe=lambda request: self.context,
        )

        response = asyncio.run(
            middleware.dispatch(self.request(self.context), self.next_response)
        )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.revoked, [session])
        self.assertEqual(self.reached_route, [])

    def test_decision_observer_receives_policy_result_before_route(self):
        observed = []
        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda record, request: None,
            observe=lambda request: self.context,
            on_decision=lambda request, session, decision: observed.append(
                (request.url.path, session, decision["decision"])
            ),
        )

        response = asyncio.run(
            middleware.dispatch(self.request(self.context), self.next_response)
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(observed, [("/private", self.session, "ALLOW")])
        self.assertEqual(self.reached_route, ["/private"])

    def test_observer_supports_async_host_context_providers(self):
        async def observe(request):
            return self.context

        middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda record, request: None,
            observe=observe,
        )

        response = asyncio.run(
            middleware.dispatch(self.request(self.context), self.next_response)
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.reached_route, ["/private"])

    def test_invalid_host_session_and_context_results_fail_explicitly(self):
        invalid_session_middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: ("not", "mutable", "state"),
            revoke_session=lambda record, request: None,
            observe=lambda request: self.context,
        )
        with self.assertRaisesRegex(TypeError, "mutable server-side mapping"):
            asyncio.run(
                invalid_session_middleware.dispatch(
                    self.request(self.context), self.next_response
                )
            )

        invalid_context_middleware = ContextLatchMiddleware(
            None,
            session_resolver=lambda request: self.session,
            revoke_session=lambda record, request: None,
            observe=lambda request: None,
        )
        with self.assertRaisesRegex(TypeError, "mapping of server-observed"):
            asyncio.run(
                invalid_context_middleware.dispatch(
                    self.request(self.context), self.next_response
                )
            )

    def test_middleware_callback_failures_are_not_silently_swallowed(self):
        async def resolver(request):
            raise RuntimeError("host session store unavailable")

        middleware = ContextLatchMiddleware(
            None,
            session_resolver=resolver,
            revoke_session=lambda record, request: None,
        )

        with self.assertRaisesRegex(RuntimeError, "host session store unavailable"):
            asyncio.run(
                middleware.dispatch(self.request(self.context), self.next_response)
            )

    def test_excluded_paths_require_absolute_path_strings(self):
        with self.assertRaisesRegex(TypeError, "not a string"):
            ContextLatchMiddleware(
                None,
                session_resolver=lambda request: None,
                revoke_session=lambda record, request: None,
                excluded_paths="/login",
            )
        with self.assertRaisesRegex(ValueError, "absolute URL paths"):
            ContextLatchMiddleware(
                None,
                session_resolver=lambda request: None,
                revoke_session=lambda record, request: None,
                excluded_paths=("login",),
            )


class ContextLatchMountedHostTests(unittest.TestCase):
    """Exercise the package through a real Starlette ASGI request stack."""

    def setUp(self):
        self.gate = SessionContextGate()
        self.sessions = {"valid-token": {"id": "account-1", "active": True}}
        self.route_hits = []
        self.revoked = []

        async def resolve_session(request):
            record = self.sessions.get(request.cookies.get("host_session"))
            return record if record and record["active"] else None

        async def revoke_session(record, request):
            record["active"] = False
            self.revoked.append(record["id"])

        async def login_after_mfa(request):
            record = self.sessions["valid-token"]
            self.gate.capture_request_after_auth(record, request)
            return JSONResponse(
                {"authenticated": True},
                headers={"Set-Cookie": "host_session=valid-token; HttpOnly; Path=/"},
            )

        async def verify_step_up(request):
            record = self.sessions["valid-token"]
            self.gate.refresh_request_after_step_up(record, request)
            return JSONResponse({"step_up_verified": True})

        async def protected_route(request):
            record = self.sessions.get(request.cookies.get("host_session"))
            if record is None or not record["active"]:
                return JSONResponse({"detail": "Host authentication required"}, status_code=401)
            self.route_hits.append(request.url.path)
            return JSONResponse({"protected": True})

        self.app = Starlette(
            routes=[
                Route("/auth/complete", login_after_mfa, methods=["POST"]),
                Route("/mfa/verify", verify_step_up, methods=["POST"]),
                Route("/protected", protected_route),
            ]
        )
        self.app.add_middleware(
            ContextLatchMiddleware,
            session_resolver=resolve_session,
            revoke_session=revoke_session,
            gate=self.gate,
            excluded_paths=("/auth/complete", "/mfa/verify"),
        )

    def request(self, path, *, user_agent="Chrome/120.0", client_ip="127.0.0.1", authenticated=True):
        headers = [(b"host", b"host.test"), (b"user-agent", user_agent.encode("ascii"))]
        if authenticated:
            headers.append((b"cookie", b"host_session=valid-token"))
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "POST" if path in ("/auth/complete", "/mfa/verify") else "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": headers,
            "client": (client_ip, 43123),
            "server": ("host.test", 8000),
            "root_path": "",
        }
        messages = []
        request_sent = False

        async def receive():
            nonlocal request_sent
            if not request_sent:
                request_sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            messages.append(message)

        asyncio.run(self.app(scope, receive, send))
        status = next(
            message["status"]
            for message in messages
            if message["type"] == "http.response.start"
        )
        body = b"".join(
            message.get("body", b"")
            for message in messages
            if message["type"] == "http.response.body"
        )
        return status, json.loads(body) if body else {}

    def test_host_mfa_callback_captures_baseline_then_middleware_allows_route(self):
        status, result = self.request("/auth/complete")

        self.assertEqual(status, 200)
        self.assertTrue(result["authenticated"])
        self.assertIn("_contextlatch", self.sessions["valid-token"])

        status, result = self.request("/protected")

        self.assertEqual(status, 200)
        self.assertTrue(result["protected"])
        self.assertEqual(self.route_hits, ["/protected"])

    def test_asgi_middleware_blocks_changed_browser_before_host_route(self):
        self.request("/auth/complete")

        status, result = self.request("/protected", user_agent="Firefox/120.0")

        self.assertEqual(status, 428)
        self.assertEqual(result["detail"]["code"], "STEP_UP_REQUIRED")
        self.assertEqual(result["detail"]["decision"]["decision"], "STEP_UP")
        self.assertNotIn("baseline", result["detail"])
        self.assertNotIn("current", result["detail"])
        self.assertEqual(self.route_hits, [])

    def test_host_mfa_refreshes_baseline_and_retry_reaches_route(self):
        self.request("/auth/complete")
        status, _ = self.request("/protected", user_agent="Firefox/120.0")
        self.assertEqual(status, 428)

        status, result = self.request("/mfa/verify", user_agent="Firefox/120.0")
        self.assertEqual(status, 200)
        self.assertTrue(result["step_up_verified"])

        status, result = self.request("/protected", user_agent="Firefox/120.0")

        self.assertEqual(status, 200)
        self.assertTrue(result["protected"])
        self.assertEqual(self.route_hits, ["/protected"])

    def test_high_drift_invokes_host_revocation_and_never_reaches_route(self):
        self.request("/auth/complete")

        status, result = self.request(
            "/protected", user_agent="Firefox/120.0", client_ip="203.0.113.4"
        )

        self.assertEqual(status, 401)
        self.assertEqual(result["detail"]["code"], "SESSION_REVOKED")
        self.assertEqual(self.revoked, ["account-1"])
        self.assertEqual(self.route_hits, [])

    def test_missing_host_credential_is_left_to_host_authentication(self):
        status, result = self.request("/protected", authenticated=False)

        self.assertEqual(status, 401)
        self.assertEqual(result["detail"], "Host authentication required")
        self.assertEqual(self.route_hits, [])


if __name__ == "__main__":
    unittest.main()
