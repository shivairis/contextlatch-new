"""Deterministic replay gates for temporary policy proposals."""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

from contextlatch_core.evidence import evaluate_evidence_drift


def replay_policy(samples: Sequence[Mapping[str, Any]], proposal: Mapping[str, Any],
                  baseline_policy: Mapping[str, Any]) -> dict[str, Any]:
    """Replay supplied server-side snapshots; incomplete records fail closed.

    Expected outcomes are explicit labels from the controlled fixture/operator;
    absent labels remain unscored. This function never infers correctness from
    the ML model or from unmarked traffic.
    """
    required = {"baseline", "current", "evidence", "sensitivity"}
    old_results, new_results, expected = [], [], []
    errors = []
    for index, sample in enumerate(samples):
        if not required.issubset(sample):
            errors.append("sample_%s_missing_replay_fields" % index)
            continue
        try:
            old = evaluate_evidence_drift(
                sample["baseline"], sample["current"], baseline_policy["weights"],
                sample["evidence"], baseline_evidence=sample.get("baseline_evidence", ()),
                sensitivity=sample["sensitivity"], allow_below=baseline_policy["allow_below"],
                step_up_below=baseline_policy["step_up_below"],
            )
            new = evaluate_evidence_drift(
                sample["baseline"], sample["current"], proposal["weights"],
                sample["evidence"], baseline_evidence=sample.get("baseline_evidence", ()),
                sensitivity=sample["sensitivity"], allow_below=proposal["allow_below"],
                step_up_below=proposal["step_up_below"],
            )
            old_results.append(old["decision"])
            new_results.append(new["decision"])
            if sample.get("expected_decision"):
                expected.append((old["decision"], new["decision"], sample["expected_decision"]))
        except (KeyError, TypeError, ValueError) as error:
            errors.append("sample_%s_invalid_%s" % (index, type(error).__name__))
    order = {"ALLOW": 0, "STEP_UP": 1, "RESTRICT": 2, "REVOKE": 3}
    worsened = sum(order[new] < order[old] for old, new in zip(old_results, new_results))
    old_mismatch = sum(old != wanted for old, _, wanted in expected)
    new_mismatch = sum(new != wanted for _, new, wanted in expected)
    return {
        "sample_count": len(old_results),
        "labeled_sample_count": len(expected),
        "baseline_decisions": old_results,
        "proposal_decisions": new_results,
        "more_permissive_changes": worsened,
        "baseline_label_mismatches": old_mismatch,
        "proposal_label_mismatches": new_mismatch,
        "replay_errors": errors,
        "auto_apply_eligible": bool(old_results) and not errors and worsened == 0
        and (not expected or new_mismatch <= old_mismatch),
        "claim_boundary": "Replay agreement is not security effectiveness or independent ground truth.",
    }


def validate_temporary_policy(proposal: Mapping[str, Any], current: Mapping[str, Any],
                              *, max_ttl_seconds: int = 3600) -> tuple[bool, str]:
    try:
        allow, step = float(proposal["allow_below"]), float(proposal["step_up_below"])
        old_allow, old_step = float(current["allow_below"]), float(current["step_up_below"])
        ttl = int(proposal["ttl_seconds"])
        weights = proposal["weights"]
        if (not math.isfinite(allow) or not math.isfinite(step) or
                not 0 <= allow < step <= 1 or not 1 <= ttl <= max_ttl_seconds):
            return False, "policy_range_or_ttl_invalid"
        if allow > old_allow or step > old_step:
            return False, "threshold_loosening_refused"
        if not isinstance(weights, dict) or set(weights) != set(current["weights"]):
            return False, "weight_schema_mismatch"
        vals = [float(value) for value in weights.values()]
        if any(not math.isfinite(value) or value < 0 for value in vals) or abs(sum(vals) - 1.0) > 1e-6:
            return False, "weight_sum_invalid"
    except (KeyError, TypeError, ValueError, OverflowError):
        return False, "policy_schema_invalid"
    return True, "bounded_tightening"


class RollbackMonitor:
    """Keeps the prior config and requests rollback on configured regression."""

    def __init__(self, previous: Mapping[str, Any], max_step_up_rate_increase: float = 0.20,
                 max_restrict_rate_increase: float = 0.10):
        self.previous = dict(previous)
        self.max_step_up_rate_increase = max(0.0, float(max_step_up_rate_increase))
        self.max_restrict_rate_increase = max(0.0, float(max_restrict_rate_increase))

    def should_rollback(self, before: Mapping[str, float], after: Mapping[str, float]) -> bool:
        return (
            float(after.get("step_up_rate", 0)) - float(before.get("step_up_rate", 0)) > self.max_step_up_rate_increase
            or float(after.get("restrict_rate", 0)) - float(before.get("restrict_rate", 0)) > self.max_restrict_rate_increase
        )
