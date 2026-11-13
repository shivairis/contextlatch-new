"""Reproducible dry-run evaluation on a fixed synthetic incident stream."""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

from contextlatch_agent import ActionAuditStore, AgentMode, AgentRuntime, DeterministicMockProvider


def run():
    now = time.time()
    events = [
        {"event_id": str(index), "created_at": now - 10 * (3 - index),
         "event_type": "controlled synthetic event", "decision": decision,
         "detail": {"reason_codes": ["synthetic_fixture"]}}
        for index, decision in enumerate(("STEP_UP", "RESTRICT", "REVOKE"), 1)
    ]
    calls = []
    executor = {name: (lambda **kwargs: calls.append(kwargs) or {}) for name in (
        "revoke_other_sessions", "require_reauth", "apply_temporary_policy", "notify"
    )}
    with tempfile.TemporaryDirectory(prefix="contextlatch-agent-replay-") as directory:
        store = ActionAuditStore(Path(directory) / "agent.sqlite3")
        runtime = AgentRuntime(store, DeterministicMockProvider(), executor, mode=AgentMode.DRY_RUN)
        outcomes = runtime.inspect_burst(events, target="synthetic-user", now=now)
        audit = []
        with store._connect() as db:
            audit = [dict(row) for row in db.execute("SELECT event_type,payload FROM agent_audit ORDER BY seq")]
        report = {
            "dataset": "fixed synthetic incident stream; not real telemetry",
            "provider": "deterministic-mock/1",
            "mode": "dry_run",
            "proposed": sum(row["event_type"] == "proposed" for row in audit),
            "approved": sum(row["event_type"] == "approved" for row in audit),
            "rejected_by_guard": sum(row["event_type"] == "rejected" for row in audit),
            "executed": sum(row["event_type"] == "executed" for row in audit),
            "undone": sum(row["event_type"] == "undone" for row in audit),
            "executor_calls": len(calls),
            "mismatch_count": sum(row.get("status") != "dry_run" for row in outcomes),
            "outcomes": outcomes,
            "claim_boundary": "Counts describe this controlled fixture only; they are not detection effectiveness.",
        }
        return report


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
