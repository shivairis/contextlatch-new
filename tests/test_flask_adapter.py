import unittest

from flask import Flask, jsonify, request

from contextlatch import FlaskContextLatch, SessionContextGate
from contextlatch_core.evidence import evidence_item


class FlaskAdapterTests(unittest.TestCase):
    def make_app(self, current, sensitivity="normal", weights=None, evidence=None):
        app = Flask(__name__)
        app.testing = True
        record = {}
        gate = SessionContextGate(weights=weights) if weights else SessionContextGate()
        gate.capture_after_auth(record, {
            "ip": "198.51.100.20", "browser": "Chrome",
            "operating_system": "macOS", "transport": "HTTPS",
        })
        FlaskContextLatch(
            app,
            session_resolver=lambda req: record if req.headers.get("X-Host-Auth") == "valid" else None,
            revoke_session=lambda session, req: session.update(revoked=True),
            gate=gate,
            observe=lambda req: current,
            observe_evidence=(lambda req: {"context": current, "evidence": evidence}) if evidence is not None else None,
            action_sensitivity=lambda req: sensitivity,
            excluded_endpoints=("health",),
        )
        hits = []

        @app.get("/private")
        def private():
            hits.append("private")
            return jsonify({"decision": request.environ.get("contextlatch_decision", "ALLOW")})

        @app.get("/health")
        def health():
            return "ok"

        return app, record, hits

    def test_allow_reaches_flask_route(self):
        context = {"ip": "198.51.100.20", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTPS"}
        app, _, hits = self.make_app(context)
        response = app.test_client().get("/private", headers={"X-Host-Auth": "valid"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(hits, ["private"])

    def test_changed_client_signal_returns_step_up_before_route(self):
        context = {"ip": "198.51.100.20", "browser": "Firefox", "operating_system": "macOS", "transport": "HTTPS"}
        app, _, hits = self.make_app(context, sensitivity="high")
        response = app.test_client().get("/private", headers={"X-Host-Auth": "valid"})
        self.assertEqual(response.status_code, 428)
        self.assertEqual(response.json["code"], "STEP_UP_REQUIRED")
        self.assertEqual(hits, [])

    def test_stale_critical_evidence_returns_restrict_before_route(self):
        context = {"ip": "198.51.100.20", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTPS"}
        evidence = [
            evidence_item("ip", "198.51.100.0/24", "server_observed", validated=True, freshness="stale"),
            evidence_item("browser", "Chrome", "client_asserted"),
            evidence_item("operating_system", "macOS", "client_asserted"),
            evidence_item("transport", "HTTPS", "server_observed"),
        ]
        app, _, hits = self.make_app(context, sensitivity="critical", evidence=evidence)
        response = app.test_client().get("/private", headers={"X-Host-Auth": "valid"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json["code"], "ACTION_RESTRICTED")
        self.assertEqual(hits, [])

    def test_revoke_calls_host_invalidator_before_route(self):
        context = {"ip": "203.0.113.20", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTP"}
        weights = {"ip": 0.7, "browser": 0.1, "operating_system": 0.1, "transport": 0.1}
        app, record, hits = self.make_app(context, weights=weights)
        response = app.test_client().get("/private", headers={"X-Host-Auth": "valid"})
        self.assertEqual(response.status_code, 401)
        self.assertTrue(record.get("revoked"))
        self.assertEqual(hits, [])

    def test_unauthenticated_request_reaches_host_authentication(self):
        context = {"ip": "198.51.100.20", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTPS"}
        app, _, hits = self.make_app(context)
        response = app.test_client().get("/private")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(hits, ["private"])

    def test_organization_step_up_control_blocks_flask_route(self):
        app = Flask(__name__)
        app.testing = True
        record = {"_contextlatch": {"baseline": {"ip": "198.51.100.20", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTPS"}}}
        hits, acknowledged = [], []
        FlaskContextLatch(
            app,
            session_resolver=lambda req: record,
            revoke_session=lambda session, req: None,
            observe=lambda req: record["_contextlatch"]["baseline"],
            organization_control=lambda req: {"control_mode": "step_up", "control_version": 12},
            organization_ack=lambda req, session, control, status, message: acknowledged.append((control["control_version"], status)),
            revoke_all_sessions=lambda req, session, control: None,
        )

        @app.get("/private")
        def private():
            hits.append(True)
            return "protected"

        response = app.test_client().get("/private")
        self.assertEqual(response.status_code, 428)
        self.assertEqual(response.json["code"], "ORGANIZATION_STEP_UP_REQUIRED")
        self.assertEqual(acknowledged, [(12, "applied")])
        self.assertEqual(hits, [])

    def test_organization_revoke_calls_all_session_invalidator_once(self):
        app = Flask(__name__)
        app.testing = True
        record = {"_contextlatch": {"baseline": {"ip": "198.51.100.20", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTPS"}}}
        revoked, acknowledged = [], []
        FlaskContextLatch(
            app,
            session_resolver=lambda req: record,
            revoke_session=lambda session, req: None,
            observe=lambda req: record["_contextlatch"]["baseline"],
            organization_control=lambda req: {"control_mode": "revoke_sessions", "control_version": 13},
            organization_ack=lambda req, session, control, status, message: acknowledged.append(control["control_version"]),
            revoke_all_sessions=lambda req, session, control: revoked.append(control["control_version"]),
        )

        @app.get("/private")
        def private():
            return "protected"

        client = app.test_client()
        self.assertEqual(client.get("/private").status_code, 401)
        self.assertEqual(client.get("/private").status_code, 401)
        self.assertEqual(revoked, [13])
        self.assertEqual(acknowledged, [13])


if __name__ == "__main__":
    unittest.main()
