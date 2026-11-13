"""PostgreSQL-only, least-privilege action bridge for the response agent.

The application passes a second DSN owned by the provisioned agent role. That
role has EXECUTE rights on narrowly scoped SECURITY DEFINER routines only; it
has no direct table rights. See scripts/postgres_agent_role.sql.
"""

from __future__ import annotations

import json
from typing import Any

from backend.storage import connect_postgres


class AgentPostgresBoundary:
    def __init__(self, database_url: str):
        if not database_url.startswith(("postgresql://", "postgres://")):
            raise ValueError("The agent database connection must use PostgreSQL.")
        self.database_url = database_url

    def verify(self) -> dict[str, Any]:
        """Fail closed unless the configured login is the isolated, no-table role."""
        with connect_postgres(self.database_url) as db:
            row = db.execute("""SELECT current_user AS role_name,
                COALESCE((SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls
                  FROM pg_roles WHERE rolname=current_user), true) AS privileged_role,
                EXISTS(SELECT 1 FROM pg_auth_members m
                  JOIN pg_roles member ON member.oid=m.member
                  WHERE member.rolname=current_user) AS has_role_membership,
                has_schema_privilege(current_user,'public','CREATE') AS can_create_in_public,
                has_schema_privilege(current_user,'contextlatch_agent','CREATE') AS can_create_in_agent_schema,
                COALESCE(bool_or(
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'SELECT') OR
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'INSERT') OR
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'UPDATE') OR
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'DELETE') OR
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'TRUNCATE') OR
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'REFERENCES') OR
                  has_table_privilege(current_user,format('%I.%I',table_schema,table_name),'TRIGGER') OR
                  has_any_column_privilege(current_user,format('%I.%I',table_schema,table_name),'SELECT') OR
                  has_any_column_privilege(current_user,format('%I.%I',table_schema,table_name),'INSERT') OR
                  has_any_column_privilege(current_user,format('%I.%I',table_schema,table_name),'UPDATE') OR
                  has_any_column_privilege(current_user,format('%I.%I',table_schema,table_name),'REFERENCES')
                ), false) AS has_direct_table_access,
                EXISTS(SELECT 1 FROM information_schema.sequences s
                  WHERE s.sequence_schema='public' AND (has_sequence_privilege(current_user,format('%I.%I',s.sequence_schema,s.sequence_name),'USAGE') OR
                    has_sequence_privilege(current_user,format('%I.%I',s.sequence_schema,s.sequence_name),'SELECT') OR
                    has_sequence_privilege(current_user,format('%I.%I',s.sequence_schema,s.sequence_name),'UPDATE'))) AS has_direct_sequence_access,
                EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE n.nspname NOT IN ('pg_catalog','information_schema','contextlatch_agent')
                    AND p.prosecdef AND has_function_privilege(current_user,p.oid,'EXECUTE')) AS has_unapproved_definer_function,
                COALESCE((SELECT has_function_privilege(current_user,p.oid,'EXECUTE')
                  FROM pg_proc p WHERE p.oid=to_regprocedure('contextlatch_agent.append_audit(text,double precision,text,text,text,text,jsonb)')),false) AS can_append_audit
                FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'cl_%'""").fetchone()
        if (row["role_name"] != "contextlatch_agent" or row["privileged_role"] or
                row["has_role_membership"] or row["can_create_in_public"] or
                row["can_create_in_agent_schema"] or
                row["has_direct_table_access"] or row["has_direct_sequence_access"] or
                row["has_unapproved_definer_function"] or
                not row["can_append_audit"]):
            raise PermissionError("Configured PostgreSQL login does not match the strict ContextLatch agent role boundary.")
        # An actual execute confirms the schema routine exists and its definer
        # can read only the required, minimized incident records.
        self.call("recent_events", 0.0, None)
        return dict(row)

    def call(self, routine: str, *args: Any) -> Any:
        allowed = {
            "recent_events", "revoke_other_sessions", "require_reauth",
            "undo_reauth", "apply_temporary_policy", "expire_policy", "append_audit",
        }
        if routine not in allowed:
            raise ValueError("Agent routine is not allowlisted.")
        placeholders = ",".join(
            "?::jsonb" if ((routine == "undo_reauth" and index == 3) or (routine == "append_audit" and index == 6)) else "?"
            for index in range(len(args))
        )
        with connect_postgres(self.database_url) as db:
            result = db.execute(f"SELECT contextlatch_agent.{routine}({placeholders}) AS result", args).fetchone()
            return result["result"] if result else None

    def recent_events(self, cutoff: float, tenant_id: str | None = None) -> list[dict[str, Any]]:
        value = self.call("recent_events", cutoff, tenant_id)
        return value if isinstance(value, list) else []

    def revoke_other_sessions(self, action_id: str, tenant_id: str, account: str) -> dict[str, Any]:
        return self.call("revoke_other_sessions", action_id, tenant_id, account) or {}

    def require_reauth(self, tenant_id: str, account: str, action_id: str, mode: str) -> dict[str, Any]:
        return self.call("require_reauth", tenant_id, account, action_id, mode) or {}

    def undo_reauth(self, tenant_id: str, account: str, action_id: str,
                    prior: list[dict[str, Any]]) -> None:
        self.call("undo_reauth", tenant_id, account, action_id, json.dumps(prior, separators=(",", ":")))

    def apply_temporary_policy(self, action_id: str, tenant_id: str, allow_below: float,
                               step_up_below: float, weights: dict[str, float],
                               previous_policy: dict[str, Any], expires_at: float, account: str) -> None:
        self.call("apply_temporary_policy", action_id, tenant_id, account, allow_below, step_up_below,
                  json.dumps(weights, separators=(",", ":")),
                  json.dumps(previous_policy, separators=(",", ":")), expires_at)

    def expire_policy(self, action_id: str, now: float) -> None:
        self.call("expire_policy", action_id, now)

    def append_audit(self, action_id: str, at: float, event_type: str, mode: str,
                     provider: str, version: str, payload: str) -> None:
        self.call("append_audit", action_id, at, event_type, mode, provider, version, payload)
