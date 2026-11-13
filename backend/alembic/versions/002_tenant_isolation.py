"""Add tenant_id to existing ContextLatch tables for multi-tenant isolation.

Revision ID: 002_tenant_isolation
Revises: 001_initial_identity
Create Date: 2025-01-01 00:00:00.000000

Adds tenant_id columns to cl_sessions, cl_events, cl_policy, cl_partner_events,
cl_totp_counters, cl_failures, and cl_event_chain_state. Also creates the
cl_tenant_sessions view for tenant-scoped session queries.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "002_tenant_isolation"
down_revision = "001_initial_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Add tenant_id to cl_sessions
    op.add_column("cl_sessions", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_sessions_tenant_idx", "cl_sessions", ["tenant_id"])

    # Add tenant_id to cl_events (via session join, but also denormalized for performance)
    op.add_column("cl_events", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_events_tenant_idx", "cl_events", ["tenant_id"])

    # Add tenant_id to cl_policy (make it per-tenant)
    op.add_column("cl_policy", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_policy_tenant_idx", "cl_policy", ["tenant_id"])

    # Add tenant_id to cl_partner_events
    op.add_column("cl_partner_events", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_partner_events_tenant_idx", "cl_partner_events", ["tenant_id"])

    # Add tenant_id to cl_totp_counters
    op.add_column("cl_totp_counters", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_totp_counters_tenant_idx", "cl_totp_counters", ["tenant_id"])

    # Add tenant_id to cl_failures
    op.add_column("cl_failures", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_failures_tenant_idx", "cl_failures", ["tenant_id"])

    # Add tenant_id to cl_event_chain_state
    op.add_column("cl_event_chain_state", sa.Column("tenant_id", sa.String(64), nullable=True))
    op.create_index("cl_event_chain_state_tenant_idx", "cl_event_chain_state", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("cl_event_chain_state_tenant_idx", table_name="cl_event_chain_state")
    op.drop_column("cl_event_chain_state", "tenant_id")

    op.drop_index("cl_failures_tenant_idx", table_name="cl_failures")
    op.drop_column("cl_failures", "tenant_id")

    op.drop_index("cl_totp_counters_tenant_idx", table_name="cl_totp_counters")
    op.drop_column("cl_totp_counters", "tenant_id")

    op.drop_index("cl_partner_events_tenant_idx", table_name="cl_partner_events")
    op.drop_column("cl_partner_events", "tenant_id")

    op.drop_index("cl_policy_tenant_idx", table_name="cl_policy")
    op.drop_column("cl_policy", "tenant_id")

    op.drop_index("cl_events_tenant_idx", table_name="cl_events")
    op.drop_column("cl_events", "tenant_id")

    op.drop_index("cl_sessions_tenant_idx", table_name="cl_sessions")
    op.drop_column("cl_sessions", "tenant_id")