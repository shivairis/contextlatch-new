"""Evidence metadata for request context signals.

Evidence describes where a value came from; it is not an identity confidence
score. Values are minimized before they leave the host application's process.
"""

import ipaddress
import time


EVIDENCE_VERSION = "evidence-policy-v2"


def evidence_item(name, value, source, *, validated=False, validation="",
                  freshness="fresh", observed_at=None, limitation=""):
    return {
        "name": str(name),
        "value": value,
        "source": source,
        "observed_at": float(time.time() if observed_at is None else observed_at),
        "freshness": freshness,
        "validated": bool(validated),
        "validation": str(validation),
        "limitation": str(limitation),
    }


def evidence_from_context(context, *, observed_at=None):
    """Conservatively label common signals when a host supplies a plain map."""
    result = []
    for name, value in context.items():
        if value is None or value == "" or str(value).lower() in {"unknown", "unavailable"}:
            result.append(evidence_item(
                name, None, "unavailable", freshness="unavailable",
                observed_at=observed_at, limitation="The host did not provide this signal.",
            ))
            continue
        minimized = value
        if name == "ip":
            try:
                address = ipaddress.ip_address(str(value))
                minimized = str(ipaddress.ip_network(
                    f"{address}/{24 if address.version == 4 else 48}", strict=False,
                ).network_address) + ("/24" if address.version == 4 else "/48")
            except ValueError:
                minimized = "unparseable"
        elif name == "user_agent":
            minimized = "present" if value else None
        elif name == "client_sensor":
            minimized = "present" if value else None
        if name in {"user_agent", "browser", "operating_system", "client_sensor"}:
            result.append(evidence_item(
                name, minimized, "client_asserted", observed_at=observed_at,
                limitation="A client can change or omit this value; it is not identity proof.",
            ))
        elif name in {"country", "asn", "org"}:
            result.append(evidence_item(
                name, minimized, "externally_inferred", validated=True,
                validation="Resolved by the host's configured local network lookup.",
                freshness="unknown", observed_at=observed_at,
                limitation="An IP-derived network estimate; not physical location or identity.",
            ))
        elif name == "ip":
            result.append(evidence_item(
                name, minimized, "server_observed", validated=True,
                validation="Direct request peer; forwarded headers are not trusted by this core.",
                observed_at=observed_at,
                limitation="Behind a proxy this is the proxy peer unless the host validates its proxy chain.",
            ))
        elif name in {"transport", "tls_channel"}:
            result.append(evidence_item(
                name, minimized, "server_observed", validated=False,
                validation="Request scheme reported to the application server.",
                observed_at=observed_at,
                limitation="A reverse proxy may terminate TLS; trust proxy metadata only after host validation.",
            ))
        else:
            result.append(evidence_item(
                name, minimized, "server_observed", observed_at=observed_at,
                limitation="Host-provided signal; validate its source before using it for enforcement.",
            ))
    return result


def _is_qualified_server_evidence(item):
    validation = item.get("validation")
    return (
        item.get("source") in {"server_observed", "trusted_proxy_derived"}
        and item.get("validated") is True
        and isinstance(validation, str)
        and bool(validation.strip())
    )


def evaluate_evidence_drift(baseline, current, weights, evidence, *,
                            baseline_evidence=(),
                            sensitivity="normal", allow_below=0.30,
                            step_up_below=0.70):
    """Evaluate drift while retaining provenance and route sensitivity.

    No numerical confidence is manufactured. A weak-only change cannot revoke
    a session; it can request verification on sensitive actions. Missing or
    stale evidence on a critical action is restricted until the host can
    establish sufficient evidence.
    """
    from . import evaluate_drift

    sensitivity = str(sensitivity or "normal").lower()
    if sensitivity not in {"low", "normal", "high", "critical"}:
        raise ValueError("sensitivity must be low, normal, high, or critical")
    raw = evaluate_drift(baseline, current, weights, allow_below, step_up_below)
    by_name = {str(item.get("name")): dict(item) for item in evidence or ()
               if isinstance(item, dict) and item.get("name")}
    baseline_by_name = {str(item.get("name")): item for item in baseline_evidence or ()
                        if isinstance(item, dict) and item.get("name")}
    now = time.time()
    annotated = []
    missing_or_stale = []
    weak_changed = []
    strong_changed = []
    validation_details_missing = []
    provenance_downgraded = []
    for signal in raw["signals"]:
        item = by_name.get(signal["key"])
        if item is None:
            item = evidence_item(
                signal["key"], signal["current"], "unavailable",
                freshness="unavailable", observed_at=now,
                limitation="No provenance metadata was supplied for this signal.",
            )
        age = max(0.0, now - float(item.get("observed_at", now)))
        freshness = str(item.get("freshness", "unknown"))
        if baseline.get(signal["key"]) is None and current.get(signal["key"]) is None:
            # Optional sensor was absent at enrollment and remains absent. It
            # is explicitly unobserved, but cannot create a permanent loop.
            item["freshness"] = "unavailable"
            item["age_seconds"] = round(age, 1)
            item["changed"] = False
            item["provenance_changed"] = False
            signal["evidence"] = item
            annotated.append(item)
            continue
        if freshness == "fresh" and age > 300:
            freshness = "stale"
        item["freshness"] = freshness
        item["age_seconds"] = round(age, 1)
        item["changed"] = bool(signal["changed"])
        validation_note = item.get("validation")
        has_validation_details = (
            isinstance(validation_note, str) and bool(validation_note.strip())
        )
        if (
            item.get("source") in {"server_observed", "trusted_proxy_derived"}
            and item.get("validated") is True
            and not has_validation_details
        ):
            # A bare boolean is not enough to make a changed server-side signal
            # revoke-grade. This catches accidental trust labels; the host still
            # has to produce truthful evidence inside its own trusted process.
            item["validated"] = False
            item["validation_status"] = "details_missing"
            validation_details_missing.append(signal["key"])
            missing_or_stale.append(signal["key"])
        prior = baseline_by_name.get(signal["key"])
        if prior:
            item["provenance_changed"] = prior.get("source") != item.get("source")
            if item["provenance_changed"]:
                item["baseline_source"] = prior.get("source")
            if _is_qualified_server_evidence(prior) and not _is_qualified_server_evidence(item):
                provenance_downgraded.append(signal["key"])
        else:
            item["provenance_changed"] = False
        signal["evidence"] = item
        annotated.append(item)
        if freshness in {"stale", "unavailable"}:
            missing_or_stale.append(signal["key"])
        elif freshness == "unknown":
            missing_or_stale.append(signal["key"])
        elif signal["changed"]:
            if _is_qualified_server_evidence(item):
                strong_changed.append(signal["key"])
            else:
                weak_changed.append(signal["key"])

    # Optional host evidence providers may supply additional facts (for
    # example, a country lookup) that do not contribute to the drift score.
    # Hosts can explicitly mark one as required for a sensitive action; an
    # unavailable or stale required fact must then affect the decision too.
    signal_names = {signal["key"] for signal in raw["signals"]}
    for name, item in by_name.items():
        if name in signal_names or not item.get("required_for_sensitive_action"):
            continue
        age = max(0.0, now - float(item.get("observed_at", now)))
        freshness = str(item.get("freshness", "unknown"))
        if freshness == "fresh" and age > 300:
            freshness = "stale"
        item["freshness"] = freshness
        item["age_seconds"] = round(age, 1)
        item["changed"] = False
        prior = baseline_by_name.get(name)
        item["provenance_changed"] = bool(prior and prior.get("source") != item.get("source"))
        if item["provenance_changed"]:
            item["baseline_source"] = prior.get("source")
        annotated.append(item)
        if freshness in {"stale", "unavailable", "unknown"}:
            missing_or_stale.append(name)

    decision = raw["decision"]
    reasons = []
    if validation_details_missing:
        reasons.append("VALIDATION_DETAILS_MISSING")
    if provenance_downgraded:
        reasons.append("EVIDENCE_PROVENANCE_DOWNGRADED")
        if sensitivity == "critical":
            decision = "RESTRICT"
        elif sensitivity in {"high", "normal"} and decision == "ALLOW":
            decision = "STEP_UP"
    if missing_or_stale:
        reasons.append("EVIDENCE_MISSING_OR_STALE")
        if sensitivity == "critical":
            decision = "RESTRICT"
        elif sensitivity in {"high", "normal"}:
            decision = "STEP_UP"
    if weak_changed:
        reasons.append("CLIENT_ASSERTED_SIGNAL_CHANGED")
        if sensitivity in {"high", "critical"} and decision == "ALLOW":
            decision = "STEP_UP"

    # A value-based policy may score only spoofable client signals as a hard
    # revoke. Keep those changes visible, but require a validated server-side
    # signal to have changed before the session itself is revoked.
    if decision == "REVOKE" and not strong_changed:
        decision = "STEP_UP"
        reasons.append("NO_VALIDATED_STRONG_SIGNAL_FOR_REVOCATION")
    if decision == "REVOKE":
        reasons.append("VALIDATED_STRONG_SIGNAL_AND_POLICY_THRESHOLD")
    elif decision == "RESTRICT":
        reasons.append("CRITICAL_ACTION_EVIDENCE_REQUIREMENT_NOT_MET")
    elif decision == "STEP_UP" and not reasons:
        reasons.append("CONTEXT_DRIFT_EXCEEDED_ALLOW_THRESHOLD")
    elif decision == "ALLOW" and not reasons:
        reasons.append("EVIDENCE_AND_CONTEXT_WITHIN_POLICY")

    raw.update({
        "decision": decision,
        "risk": {"ALLOW": "LOW", "STEP_UP": "MEDIUM", "RESTRICT": "HIGH", "REVOKE": "HIGH"}[decision],
        "evidence": annotated,
        "sensitivity": sensitivity,
        "policy_version": EVIDENCE_VERSION,
        "reason_codes": reasons,
        "weak_changed_signals": weak_changed,
        "strong_changed_signals": strong_changed,
        "insufficient_signals": missing_or_stale,
        "validation_details_missing": validation_details_missing,
        "provenance_downgraded_signals": provenance_downgraded,
    })
    return raw
