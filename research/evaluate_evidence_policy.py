"""Compare fixed-weight and evidence-aware decisions on controlled cases.

These hand-authored cases test policy behavior; they are not a real-world
security dataset and their counts are not model accuracy or attack rates.
"""

import json
import time

from contextlatch_core import evaluate_drift
from contextlatch_core.evidence import EVIDENCE_VERSION, evidence_from_context, evaluate_evidence_drift


WEIGHTS = {"ip": 0.45, "browser": 0.35, "operating_system": 0.10, "transport": 0.10}
BASELINE = {"ip": "198.51.100.10", "browser": "Chrome", "operating_system": "macOS", "transport": "HTTPS"}


def _evidence(current, *, changed_source=None, stale=(), unavailable=()):
    items = evidence_from_context(current)
    for item in items:
        name = item["name"]
        if name in unavailable:
            item.update(value=None, source="unavailable", validated=False,
                        freshness="unavailable", limitation="Controlled missing-signal case.")
        elif name in stale:
            item.update(freshness="stale", observed_at=time.time() - 3600,
                        limitation="Controlled stale-evidence case.")
        elif name in changed_source:
            item.update(source=changed_source[name][0], validated=changed_source[name][1],
                        validation="Controlled evaluator source assignment.")
    return items


def run():
    cases = [
        {"id": "stable_request", "sensitivity": "normal", "current": dict(BASELINE), "expected_property": "no_drift"},
        {"id": "weak_browser_change_critical", "sensitivity": "critical", "current": {**BASELINE, "browser": "Firefox"}, "expected_property": "weak_signal_never_revokes"},
        {"id": "weak_multiple_changes_critical", "sensitivity": "critical", "current": {**BASELINE, "browser": "Firefox", "operating_system": "Linux"}, "expected_property": "client_only_drift_never_revokes"},
        {"id": "validated_network_and_browser_change", "sensitivity": "high", "current": {**BASELINE, "ip": "203.0.113.40", "browser": "Firefox"}, "expected_property": "validated_strong_change_can_revoke_at_threshold"},
        {"id": "missing_ip_critical", "sensitivity": "critical", "current": dict(BASELINE), "unavailable": ["ip"], "expected_property": "missing_required_signal_not_allowed"},
        {"id": "stale_ip_high", "sensitivity": "high", "current": dict(BASELINE), "stale": ["ip"], "expected_property": "stale_required_signal_not_allowed"},
        {"id": "unvalidated_ip_change", "sensitivity": "critical", "current": {**BASELINE, "ip": "203.0.113.40", "browser": "Firefox"}, "changed_source": {"ip": ("client_asserted", False)}, "expected_property": "unvalidated_source_not_enough_to_revoke"},
    ]
    rows = []
    properties = {
        "no_drift": lambda fixed, aware: fixed == "ALLOW" and aware == "ALLOW",
        "weak_signal_never_revokes": lambda fixed, aware: aware != "REVOKE",
        "client_only_drift_never_revokes": lambda fixed, aware: aware != "REVOKE",
        "validated_strong_change_can_revoke_at_threshold": lambda fixed, aware: aware == "REVOKE",
        "missing_required_signal_not_allowed": lambda fixed, aware: aware == "RESTRICT",
        "stale_required_signal_not_allowed": lambda fixed, aware: aware in {"STEP_UP", "RESTRICT"},
        "unvalidated_source_not_enough_to_revoke": lambda fixed, aware: aware != "REVOKE",
    }
    for case in cases:
        current = case["current"]
        fixed = evaluate_drift(BASELINE, current, WEIGHTS)
        evidence_items = _evidence(
            current,
            changed_source=case.get("changed_source", {}),
            stale=case.get("stale", ()),
            unavailable=case.get("unavailable", ()),
        )
        aware = evaluate_evidence_drift(
            BASELINE, current, WEIGHTS, evidence_items,
            baseline_evidence=evidence_from_context(BASELINE),
            sensitivity=case["sensitivity"],
        )
        rows.append({
            "case": case["id"],
            "sensitivity": case["sensitivity"],
            "fixed_weight_decision": fixed["decision"],
            "evidence_aware_decision": aware["decision"],
            "fixed_weight_score": fixed["score"],
            "reason_codes": aware["reason_codes"],
            "expected_property": case["expected_property"],
            "property_satisfied": properties[case["expected_property"]](
                fixed["decision"], aware["decision"],
            ),
        })
    return {
        "evaluation_type": "controlled_policy_scenarios",
        "dataset": "None; scenarios are defined in this source file.",
        "security_effectiveness_claim": False,
        "policies_compared": ["fixed_weight_context_drift", EVIDENCE_VERSION],
        "case_count": len(rows),
        "properties_satisfied": sum(bool(row["property_satisfied"]) for row in rows),
        "all_properties_satisfied": all(row["property_satisfied"] for row in rows),
        "cases": rows,
        "interpretation": "Decision behavior on controlled examples only; not real-user accuracy, attack detection rate, or production performance.",
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
