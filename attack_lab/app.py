"""Standalone, localhost-only harness for exercising the real middleware."""

import time
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route

from contextlatch import ContextLatchMiddleware, SessionContextGate
from contextlatch_core.evidence import evidence_from_context, evidence_item

SCENARIOS = {
    "normal": "Unchanged request context",
    "user_agent": "Changed client-asserted User-Agent on a critical action",
    "missing": "Required signal unavailable on a critical action",
    "stale": "Stale request evidence on a critical action",
    "lookup_unavailable": "Coarse external country lookup unavailable on a critical action",
    "lookup_stale": "Coarse external country lookup is stale on a critical action",
    "forwarded_spoof": "Untrusted X-Forwarded-For spoof attempt",
    "trusted_proxy": "Validated trusted-proxy-derived address",
    "stepup_success": "Step-up succeeds, baseline refreshes, retry reaches route",
    "stepup_failure": "Step-up fails; protected request remains blocked",
    "revoke": "Validated address and transport drift exceed policy",
}


def _browser(agent):
    value = str(agent).lower()
    return "Firefox" if "firefox" in value else "Safari" if "safari" in value else "Chrome"


def _request_host(scenario):
    gate = SessionContextGate(weights={"ip": 0.55, "browser": 0.20,
                                      "operating_system": 0.10, "transport": 0.15})
    sessions = {}
    route_reached = []
    baseline = {"ip": "198.51.100.25", "browser": "Chrome",
                "operating_system": "macOS", "transport": "HTTPS"}
    baseline_evidence = [
        evidence_item("ip", "198.51.100.0/24", "server_observed", validated=True,
                      validation="Direct peer supplied by the local test host."),
        evidence_item("browser", "Chrome", "client_asserted"),
        evidence_item("operating_system", "macOS", "client_asserted"),
        evidence_item("transport", "HTTPS", "server_observed", validated=True,
                      validation="The local test host explicitly marks this transport observation."),
        {**evidence_item("country_lookup", "IN", "externally_inferred", validated=True,
                      validation="Controlled lab lookup result; not physical location.",
                      limitation="An IP-derived estimate, not identity or physical-location evidence."),
         "required_for_sensitive_action": True},
    ]
    gate.capture_with_evidence(sessions.setdefault("test", {}), baseline, baseline_evidence)

    async def observe(request):
        context = dict(baseline)
        evidence = [dict(item) for item in baseline_evidence]
        if scenario in {"user_agent", "stepup_success", "stepup_failure"}:
            context["browser"] = "Firefox"
            evidence[1] = evidence_item("browser", "Firefox", "client_asserted",
                                        limitation="The browser can choose this header value.")
        elif scenario == "missing":
            evidence[1] = evidence_item("browser", None, "unavailable", freshness="unavailable")
        elif scenario == "stale":
            evidence[0] = evidence_item("ip", "198.51.100.0/24", "server_observed",
                                        validated=True, freshness="stale",
                                        observed_at=time.time() - 900)
        elif scenario == "lookup_unavailable":
            evidence[4] = {**evidence_item("country_lookup", None, "unavailable",
                                           freshness="unavailable",
                                           limitation="Controlled external-lookup outage case."),
                           "required_for_sensitive_action": True}
        elif scenario == "lookup_stale":
            evidence[4] = {**evidence_item("country_lookup", "IN", "externally_inferred",
                                           validated=True, freshness="stale",
                                           observed_at=time.time() - 900,
                                           validation="Controlled local lookup cache entry.",
                                           limitation="Stale IP-derived estimate; not physical location."),
                           "required_for_sensitive_action": True}
        elif scenario == "trusted_proxy":
            # The harness represents a host that has explicitly allowlisted and
            # validated its immediate proxy peer. Forwarded headers are ignored
            # in every other scenario.
            context["ip"] = "203.0.113.9"
            evidence[0] = evidence_item(
                "ip", "203.0.113.0/24", "trusted_proxy_derived", validated=True,
                validation="Controlled lab allowlist accepted the immediate local proxy peer.",
                limitation="A consuming host must implement its own trusted-proxy validation.",
            )
        elif scenario == "revoke":
            context.update({"ip": "203.0.113.9", "transport": "HTTP"})
            evidence[0] = evidence_item(
                "ip", "203.0.113.0/24", "server_observed", validated=True,
                validation="Controlled test host supplied the direct peer address.",
            )
            evidence[3] = evidence_item(
                "transport", "HTTP", "server_observed", validated=True,
                validation="Controlled test host supplied the request scheme.",
            )
        elif scenario == "forwarded_spoof":
            # Do not inspect or trust the X-Forwarded-For request header.
            context["ip"] = baseline["ip"]
        return {"context": context, "evidence": evidence}

    async def resolve(request):
        return sessions.get("test") if request.cookies.get("lab_session") == "local-test-session" else None

    async def revoke(session, request):
        session["revoked"] = True

    async def protected(request):
        route_reached.append(request.url.path)
        return JSONResponse({"host_route_ran": True, "action": "protected transfer preview"})

    host = Starlette(
        routes=[Route("/transfer", protected, methods=["GET"])],
        middleware=[Middleware(
            ContextLatchMiddleware,
            session_resolver=resolve,
            revoke_session=revoke,
            gate=gate,
            observe_evidence=observe,
            should_protect=lambda request: True,
            action_sensitivity=lambda request: "critical",
        )],
    )
    return host, gate, sessions["test"], route_reached


async def _make_request(host, scenario):
    headers = {"cookie": "lab_session=local-test-session", "user-agent": "Chrome/123"}
    if scenario in {"user_agent", "stepup_success", "stepup_failure"}:
        headers["user-agent"] = "Firefox/123"
    if scenario in {"forwarded_spoof", "trusted_proxy"}:
        headers["x-forwarded-for"] = "203.0.113.9"
    transport = httpx.ASGITransport(app=host, client=("127.0.0.1", 43210))
    async with httpx.AsyncClient(transport=transport, base_url="http://contextlatch-lab.local") as client:
        return await client.get("/transfer", headers=headers)


async def run_scenario(scenario):
    if scenario not in SCENARIOS:
        raise HTTPException(status_code=422, detail="Unknown controlled lab scenario.")
    host, gate, server_session, route_reached = _request_host(scenario)
    response = await _make_request(host, scenario)
    try:
        body = response.json()
    except ValueError:
        body = {}
    decision = body.get("detail", {}).get("decision", {}) if isinstance(body.get("detail"), dict) else {}
    if scenario in {"stepup_success", "stepup_failure"}:
        first = response.status_code
        if scenario == "stepup_success":
            # This is a controlled host callback in the lab, not an assertion
            # that the harness verified a real user's authenticator.
            context = {"ip": "198.51.100.25", "browser": "Firefox",
                       "operating_system": "macOS", "transport": "HTTPS"}
            evidence = [
                evidence_item(
                    "ip", "198.51.100.0/24", "server_observed", validated=True,
                    validation="Controlled test host supplied the direct peer address.",
                ),
                evidence_item("browser", "Firefox", "client_asserted"),
                evidence_item("operating_system", "macOS", "client_asserted"),
                evidence_item(
                    "transport", "HTTPS", "server_observed", validated=True,
                    validation="Controlled test host supplied the request scheme.",
                ),
                {**evidence_item("country_lookup", "IN", "externally_inferred", validated=True,
                                 validation="Controlled lab lookup result; not physical location."),
                 "required_for_sensitive_action": True},
            ]
            gate.capture_with_evidence(server_session, context, evidence)
            retry = await _make_request(host, scenario)
            route_reached_after_retry = retry.status_code == 200
            response_code = retry.status_code
            final_decision = "ALLOW" if route_reached_after_retry else "BLOCKED"
        else:
            route_reached_after_retry = False
            response_code = first
            final_decision = "STEP_UP" if first == 428 else body.get("detail", {}).get("code", "BLOCKED")
        return {
            "scenario": scenario, "title": SCENARIOS[scenario], "controlled_test_data": True,
            "first_http_status": first, "http_status": response_code,
            "decision": final_decision, "reason_codes": decision.get("reason_codes", []),
            "evidence": decision.get("evidence", []), "route_ran": route_reached_after_retry,
            "sequence": ["middleware returned HTTP 428 before route", "host test callback " + ("refreshed baseline" if scenario == "stepup_success" else "did not refresh baseline"), "retry " + ("reached route" if route_reached_after_retry else "remained blocked")],
        }
    return {
        "scenario": scenario, "title": SCENARIOS[scenario], "controlled_test_data": True,
        "http_status": response.status_code,
        "decision": decision.get("decision", body.get("code", "ALLOW")),
        "reason_codes": decision.get("reason_codes", []),
        "evidence": decision.get("evidence", []),
        "route_ran": bool(route_reached),
        "forwarded_header": "ignored by default" if scenario == "forwarded_spoof" else "not supplied",
        "host_session_revoked": bool(server_session.get("revoked")),
    }


async def run_configured_scenario(
    *,
    baseline,
    baseline_evidence,
    weights,
    allow_below,
    step_up_below,
    changed_signals,
    missing_signals,
    stale_signals,
    ip_evidence,
    country_lookup,
    sensitivity,
    method,
    forwarded_attempt=False,
):
    """Run a synthetic context through the same middleware without a real session."""
    allowed_signals = {
        "ip", "browser", "operating_system", "transport", "client_sensor"
    }
    changed = set(changed_signals)
    missing = set(missing_signals)
    stale = set(stale_signals)
    if not (changed | missing | stale) <= allowed_signals:
        raise ValueError("The controlled scenario contains an unsupported signal.")
    if changed & missing or changed & stale or missing & stale:
        raise ValueError(
            "A signal cannot be changed, missing, and stale in one scenario."
        )
    if method not in {"GET", "POST", "PUT", "DELETE"}:
        raise ValueError("The controlled request method is unsupported.")
    if sensitivity not in {"low", "normal", "high", "critical"}:
        raise ValueError("The controlled route sensitivity is unsupported.")
    if ip_evidence not in {"validated", "unvalidated"}:
        raise ValueError("The controlled IP evidence mode is unsupported.")
    if country_lookup not in {"not_used", "fresh", "unavailable", "stale"}:
        raise ValueError("The controlled lookup mode is unsupported.")
    if set(weights) != set(SessionContextGate.EXTENDED_WEIGHTS):
        raise ValueError(
            "The controlled scenario needs the configured five-signal policy."
        )

    fixture_baseline = {name: baseline.get(name) for name in weights}
    current = {**baseline, **fixture_baseline}
    alternatives = {
        "ip": "203.0.113.47",
        "browser": (
            "Firefox"
            if fixture_baseline.get("browser") != "Firefox"
            else "Chrome"
        ),
        "operating_system": (
            "Windows"
            if fixture_baseline.get("operating_system") != "Windows"
            else "macOS"
        ),
        "transport": (
            "HTTP"
            if str(fixture_baseline.get("transport", "")).upper() != "HTTP"
            else "HTTPS"
        ),
        "client_sensor": {"controlled_demo": "changed"},
    }
    for signal in changed:
        current[signal] = alternatives[signal]
    if "browser" in changed or "operating_system" in changed:
        os_agents = {
            "ios": "iPhone; CPU iPhone OS 17_0 like Mac OS X",
            "android": "Linux; Android 14",
            "windows": "Windows NT 10.0; Win64; x64",
            "macos": "Macintosh; Intel Mac OS X 10_15_7",
            "linux": "X11; Linux x86_64",
        }
        browser_agents = {
            "chrome": "Chrome/120.0.0.0",
            "edge": "Edg/120.0.0.0",
            "firefox": "Firefox/120.0",
            "safari": "Version/17.0 Safari/605.1.15",
        }
        os_name = str(current.get("operating_system", "")).lower()
        browser_name = str(current.get("browser", "")).lower()
        current["user_agent"] = (
            f"Mozilla/5.0 ({os_agents.get(os_name, 'X11; Linux x86_64')}) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) "
            f"{browser_agents.get(browser_name, browser_name)}"
        )
    if "transport" in changed:
        current["tls_channel"] = current["transport"]
    if "ip" in changed:
        current.update({
            "ip_scope": "unknown",
            "country": "unknown",
            "asn": "unknown",
        })

    evidence_by_name = {
        str(item.get("name")): dict(item)
        for item in baseline_evidence
        if isinstance(item, dict) and item.get("name") in weights
    }
    baseline_items = list(evidence_by_name.values())
    if not baseline_items:
        baseline_items = evidence_from_context(fixture_baseline)
    current_items = {
        str(item["name"]): item
        for item in evidence_from_context(
            {name: current.get(name) for name in weights}
        )
    }
    now = time.time()
    for signal in changed:
        item = current_items[signal]
        if signal == "ip" and ip_evidence == "validated":
            item.update(
                source="trusted_proxy_derived",
                validated=True,
                validation=(
                    "Synthetic lab fixture; no network or proxy request occurred."
                ),
                limitation=(
                    "Controlled documentation-range address, not a real visitor IP."
                ),
            )
        elif signal == "ip":
            item.update(
                source="client_asserted",
                validated=False,
                validation="",
                limitation="Synthetic untrusted fixture; no network request occurred.",
            )
    for signal in missing:
        current_items[signal].update(
            value=None,
            source="unavailable",
            validated=False,
            validation="",
            freshness="unavailable",
            limitation="Controlled missing-evidence fixture.",
        )
    for signal in stale:
        current_items[signal].update(
            freshness="stale",
            observed_at=now - 900,
            limitation="Controlled stale-evidence fixture.",
        )
    evidence = list(current_items.values())
    if country_lookup != "not_used":
        if country_lookup == "unavailable":
            lookup = evidence_item(
                "country_lookup",
                None,
                "unavailable",
                freshness="unavailable",
                limitation=(
                    "Controlled lookup-outage fixture; no location lookup occurred."
                ),
            )
        else:
            lookup = evidence_item(
                "country_lookup",
                "SIMULATED",
                "externally_inferred",
                validated=True,
                validation="Synthetic lab fixture; not a location estimate.",
                freshness="stale" if country_lookup == "stale" else "fresh",
                observed_at=now - 900 if country_lookup == "stale" else now,
                limitation="Placeholder only; no external lookup or physical location.",
            )
        evidence.append({**lookup, "required_for_sensitive_action": True})

    gate = SessionContextGate(
        weights=weights,
        allow_below=allow_below,
        step_up_below=step_up_below,
        enable_client_sensor=True,
    )
    session = {}
    gate.capture_with_evidence(session, fixture_baseline, baseline_items)
    route_reached = []
    decisions = []
    host_session = {"session": session, "revoked": False}

    async def resolve(request):
        if request.cookies.get("lab_session") == "local-test-session":
            return host_session["session"]
        return None

    async def revoke(_session, _request):
        host_session["revoked"] = True

    async def observe(_request):
        return {"context": current, "evidence": evidence}

    async def on_decision(_request, _session, decision):
        decisions.append(decision)

    async def protected(request):
        route_reached.append(request.url.path)
        return JSONResponse({
            "host_route_ran": True,
            "method": request.method,
            "action": "controlled protected-action fixture",
        })

    host = Starlette(
        routes=[Route("/demo/protected-write", protected, methods=[method])],
        middleware=[Middleware(
            ContextLatchMiddleware,
            session_resolver=resolve,
            revoke_session=revoke,
            gate=gate,
            observe_evidence=observe,
            on_decision=on_decision,
            should_protect=lambda _request: True,
            action_sensitivity=lambda _request: sensitivity,
        )],
    )
    transport = httpx.ASGITransport(app=host, client=("127.0.0.1", 43210))
    headers = {"x-forwarded-for": "203.0.113.47"} if forwarded_attempt else {}
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://contextlatch-demo.local",
        cookies={"lab_session": "local-test-session"},
    ) as client:
        response = await client.request(
            method, "/demo/protected-write", headers=headers
        )

    decision = decisions[-1] if decisions else {}
    baseline_values = {
        str(item.get("name")): item.get("value")
        for item in baseline_items
        if isinstance(item, dict) and item.get("name")
    }
    signal_deltas = []
    for item in decision.get("evidence", []):
        name = str(item.get("name", ""))
        if name not in weights:
            continue
        before = baseline_values.get(name)
        after = item.get("value")
        if name == "ip":
            is_changed = bool(item.get("changed"))
            before = "baseline network (masked)" if before is not None else "unavailable"
            after = (
                "synthetic TEST-NET range (masked)"
                if is_changed and after is not None
                else "same masked network"
                if after is not None
                else "unavailable"
            )
        elif name == "client_sensor":
            is_changed = bool(item.get("changed"))
            before = "baseline sensor" if before is not None else "unavailable"
            after = (
                "synthetic changed sensor"
                if is_changed and after is not None
                else "same sensor state"
                if after is not None
                else "unavailable"
            )
        signal_deltas.append({
            "name": name,
            "before": before,
            "after": after,
            "changed": bool(item.get("changed")),
            "source": item.get("source"),
            "freshness": item.get("freshness"),
            "weight": weights[name],
        })
    return {
        "controlled_test_data": True,
        "decision": decision.get("decision", "UNAVAILABLE"),
        "http_status": response.status_code,
        "route_ran": bool(route_reached),
        "fixture_session_revoked": bool(host_session["revoked"]),
        "reason_codes": decision.get("reason_codes", []),
        "score": decision.get("score"),
        "changed_signals": decision.get("changes", []),
        "signal_deltas": signal_deltas,
        "sensitivity": decision.get("sensitivity", sensitivity),
        "evidence": decision.get("evidence", []),
        "simulated_context": current,
        "method": method,
        "path": "/demo/protected-write",
        "forwarded_header_handling": (
            "ignored by default" if forwarded_attempt else "not supplied"
        ),
    }


app = FastAPI(title="ContextLatch Controlled Attack Lab", version="0.2.0")


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    nonce = getattr(request.state, "csp_nonce", "")
    page = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
    return HTMLResponse(page.replace("__CSP_NONCE__", nonce))


@app.post("/api/scenarios/{scenario}")
async def scenario_endpoint(scenario: str):
    return await run_scenario(scenario)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("attack_lab.app:app", host="127.0.0.1", port=8010, reload=False)
