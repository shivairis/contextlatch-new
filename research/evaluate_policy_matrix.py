"""Compare fixed-weight and evidence-aware policy on explicit controlled cases.

This is a deterministic policy-contract evaluation, not a user dataset,
attack-detection benchmark, model evaluation, or real-world effectiveness
study. Expected outcomes are normative labels written in this file.
"""

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from contextlatch_core import evaluate_drift
from contextlatch_core.evidence import evidence_from_context, evaluate_evidence_drift


WEIGHTS = {
    "ip": 0.40,
    "browser": 0.30,
    "operating_system": 0.10,
    "transport": 0.10,
    "client_sensor": 0.10,
}
BASELINE = {
    "ip": "198.51.100.10",
    "browser": "Chrome",
    "operating_system": "macOS",
    "transport": "HTTPS",
    "client_sensor": None,
}


def _evidence(context, overrides=None):
    items = evidence_from_context(context)
    by_name = {item["name"]: item for item in items}
    for name, override in (overrides or {}).items():
        if name in by_name:
            by_name[name].update(override)
        else:
            items.append({"name": name, **override})
    return items


def _cases():
    def change(**values):
        return dict(BASELINE, **values)

    return [
        {"id": "stable_request", "group": "expected_allow", "sensitivity": "normal",
         "current": change(), "expected": "ALLOW"},
        {"id": "stable_critical_action", "group": "expected_allow", "sensitivity": "critical",
         "current": change(), "expected": "ALLOW"},
        {"id": "minor_transport_change", "group": "expected_allow", "sensitivity": "normal",
         "current": change(transport="HTTP"), "expected": "ALLOW"},
        {"id": "operating_system_change_normal", "group": "expected_allow", "sensitivity": "normal",
         "current": change(operating_system="Linux"), "expected": "ALLOW"},
        {"id": "browser_change", "group": "expected_step_up", "sensitivity": "normal",
         "current": change(browser="Firefox"), "expected": "STEP_UP"},
        {"id": "browser_change_sensitive_action", "group": "expected_step_up", "sensitivity": "critical",
         "current": change(browser="Firefox"), "expected": "STEP_UP"},
        {"id": "direct_ip_change", "group": "expected_step_up", "sensitivity": "normal",
         "current": change(ip="203.0.113.40"), "expected": "STEP_UP"},
        {"id": "client_asserted_pair_change", "group": "expected_step_up", "sensitivity": "critical",
         "current": change(browser="Firefox", operating_system="Linux"),
         "expected": "STEP_UP"},
        {"id": "unvalidated_ip_and_browser_change", "group": "expected_step_up", "sensitivity": "normal",
         "current": change(ip="203.0.113.40", browser="Firefox"),
         "overrides": {"ip": {"source": "client_asserted", "validated": False,
                                  "validation": "", "limitation": "Controlled spoof attempt."}},
         "expected": "STEP_UP"},
        {"id": "validated_ip_and_browser_change", "group": "expected_revoke", "sensitivity": "normal",
         "current": change(ip="203.0.113.40", browser="Firefox"), "expected": "REVOKE"},
        {"id": "stale_ip_on_critical_action", "group": "expected_restrict", "sensitivity": "critical",
         "current": change(), "overrides": {"ip": {"freshness": "stale",
             "observed_at": time.time() - 3600}}, "expected": "RESTRICT"},
        {"id": "missing_browser_on_critical_action", "group": "expected_restrict", "sensitivity": "critical",
         "current": change(), "overrides": {"browser": {"value": None,
             "source": "unavailable", "freshness": "unavailable", "validated": False}},
         "expected": "RESTRICT"},
        {"id": "bare_validated_flag_cannot_revoke", "group": "expected_step_up", "sensitivity": "normal",
         "current": change(ip="203.0.113.40", browser="Firefox"),
         "overrides": {"ip": {"source": "trusted_proxy_derived", "validated": True,
             "validation": "", "limitation": "No validation details supplied."}},
         "expected": "STEP_UP"},
        {"id": "provenance_downgrade_on_critical_action", "group": "expected_restrict",
         "sensitivity": "critical", "current": change(),
         "overrides": {"ip": {"source": "client_asserted", "validated": False,
             "validation": "", "limitation": "Controlled source downgrade."}},
         "expected": "RESTRICT"},
    ]


def run():
    rows = []
    fixed_latencies_us = []
    evidence_latencies_us = []

    for case in _cases():
        t0 = time.perf_counter()
        fixed = evaluate_drift(BASELINE, case["current"], WEIGHTS)
        t_fixed = (time.perf_counter() - t0) * 1_000_000
        fixed_latencies_us.append(t_fixed)

        ev_items = _evidence(case["current"], case.get("overrides"))
        base_ev = _evidence(BASELINE)

        t1 = time.perf_counter()
        evidence = evaluate_evidence_drift(
            BASELINE,
            case["current"],
            WEIGHTS,
            ev_items,
            baseline_evidence=base_ev,
            sensitivity=case["sensitivity"],
        )
        t_evidence = (time.perf_counter() - t1) * 1_000_000
        evidence_latencies_us.append(t_evidence)

        rows.append({
            "case": case["id"],
            "group": case["group"],
            "sensitivity": case["sensitivity"],
            "expected_policy_outcome": case["expected"],
            "fixed_weight_decision": fixed["decision"],
            "evidence_aware_decision": evidence["decision"],
            "fixed_weight_score": fixed["score"],
            "evidence_aware_reason_codes": evidence["reason_codes"],
            "provenance_downgraded_signals": evidence["provenance_downgraded_signals"],
            "fixed_weight_matches_expectation": fixed["decision"] == case["expected"],
            "evidence_aware_matches_expectation": evidence["decision"] == case["expected"],
            "fixed_weight_latency_us": round(t_fixed, 2),
            "evidence_aware_latency_us": round(t_evidence, 2),
        })

    def summarize(key):
        return {
            "decision_counts": {
                decision: sum(row[key] == decision for row in rows)
                for decision in ("ALLOW", "STEP_UP", "RESTRICT", "REVOKE")
            },
            "matches_hand_authored_expectations": sum(
                row["fixed_weight_matches_expectation" if key == "fixed_weight_decision"
                    else "evidence_aware_matches_expectation"] for row in rows
            ),
        }

    # Measures defined by research evaluation protocol:
    # 1. Unsafe grants: expected block (step_up, restrict, revoke) but granted ALLOW
    # 2. Unnecessary step-ups: expected ALLOW but decision was STEP_UP
    # 3. Unnecessary restrictions: expected ALLOW/STEP_UP but decision was RESTRICT
    # 4. Unnecessary revocations: expected ALLOW/STEP_UP/RESTRICT but decision was REVOKE
    def compute_measures(decision_key):
        return {
            "unsafe_grants": sum(
                row["group"] in {"expected_step_up", "expected_restrict", "expected_revoke"}
                and row[decision_key] == "ALLOW"
                for row in rows
            ),
            "unnecessary_step_ups": sum(
                row["group"] == "expected_allow"
                and row[decision_key] == "STEP_UP"
                for row in rows
            ),
            "unnecessary_restrictions": sum(
                row["group"] in {"expected_allow", "expected_step_up"}
                and row[decision_key] == "RESTRICT"
                for row in rows
            ),
            "unnecessary_revocations": sum(
                row["group"] in {"expected_allow", "expected_step_up", "expected_restrict"}
                and row[decision_key] == "REVOKE"
                for row in rows
            ),
        }

    fixed_measures = compute_measures("fixed_weight_decision")
    evidence_measures = compute_measures("evidence_aware_decision")

    avg_fixed_lat = round(sum(fixed_latencies_us) / len(fixed_latencies_us), 2)
    avg_evidence_lat = round(sum(evidence_latencies_us) / len(evidence_latencies_us), 2)

    return {
        "evaluation_type": "controlled_policy_scenario_matrix",
        "dataset": None,
        "scenario_count": len(rows),
        "labels_are": "hand-authored expected policy outcomes, not ground truth",
        "security_effectiveness_claim": False,
        "models_evaluated": False,
        "policies": {
            "fixed_weight": {
                **summarize("fixed_weight_decision"),
                "measures": fixed_measures,
                "average_latency_microseconds": avg_fixed_lat,
            },
            "evidence_aware": {
                **summarize("evidence_aware_decision"),
                "measures": evidence_measures,
                "average_latency_microseconds": avg_evidence_lat,
            },
        },
        "comparison": {
            "decisions_differ": sum(
                row["fixed_weight_decision"] != row["evidence_aware_decision"]
                for row in rows
            ),
            "fixed_allow_expected_block": fixed_measures["unsafe_grants"],
            "evidence_allow_expected_block": evidence_measures["unsafe_grants"],
            "unsafe_grants_delta": fixed_measures["unsafe_grants"] - evidence_measures["unsafe_grants"],
            "unnecessary_step_ups_delta": fixed_measures["unnecessary_step_ups"] - evidence_measures["unnecessary_step_ups"],
            "unnecessary_restrictions_delta": fixed_measures["unnecessary_restrictions"] - evidence_measures["unnecessary_restrictions"],
            "unnecessary_revocations_delta": fixed_measures["unnecessary_revocations"] - evidence_measures["unnecessary_revocations"],
        },
        "latency_stats_microseconds": {
            "fixed_weight_mean": avg_fixed_lat,
            "evidence_aware_mean": avg_evidence_lat,
            "overhead_microseconds": round(avg_evidence_lat - avg_fixed_lat, 2),
        },
        "cases": rows,
        "interpretation": (
            "This compares code behavior with explicit policy expectations on controlled inputs. "
            "It is not attack detection accuracy, a user study, or evidence of real-world security benefit. "
            "Measures reflect policy alignment against hand-authored scenarios, not wild telemetry."
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional path for the JSON report.")
    args = parser.parse_args()
    report = run()
    report["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    payload = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    print(payload)


if __name__ == "__main__":
    main()
