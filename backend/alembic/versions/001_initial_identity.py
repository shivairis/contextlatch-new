"""Initial multi-tenant identity schema.

Revision ID: 001_initial_identity
Revises: 
Create Date: 2025-01-01 00:00:00.000000

Adds organizations, users, memberships, roles, audit events, and rate limits
with full tenant isolation.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "001_initial_identity"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cl_organizations",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, unique=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("created_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.Column("updated_at", sa.Numeric(precision=16, scale=6), nullable=False),
    )
    op.create_index("cl_org_tenant_idx", "cl_organizations", ["tenant_id"])

    op.create_table(
        "cl_users",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("organization_id", sa.Integer, sa.ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("username", sa.String(128), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("password_hash", sa.LargeBinary, nullable=False),
        sa.Column("password_salt", sa.LargeBinary, nullable=False),
        sa.Column("totp_secret", sa.Text, nullable=True),
        sa.Column("totp_enabled", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("totp_counter", sa.Integer, nullable=False, server_default="0"),
        sa.Column("failed_attempts", sa.Integer, nullable=False, server_default="0"),
        sa.Column("locked_until", sa.Numeric(precision=16, scale=6), nullable=True),
        sa.Column("created_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.Column("updated_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.Column("last_login_at", sa.Numeric(precision=16, scale=6), nullable=True),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.UniqueConstraint("organization_id", "username", name="cl_users_org_username_uk"),
        sa.UniqueConstraint("organization_id", "email", name="cl_users_org_email_uk"),
    )
    op.create_index("cl_users_org_idx", "cl_users", ["organization_id"])

    op.create_table(
        "cl_memberships",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("organization_id", sa.Integer, sa.ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("cl_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("created_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.Column("updated_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.Column("granted_by_user_id", sa.Integer, sa.ForeignKey("cl_users.id", ondelete="SET NULL"), nullable=True),
        sa.UniqueConstraint("organization_id", "user_id", name="cl_memberships_org_user_uk"),
    )
    op.create_index("cl_memberships_org_idx", "cl_memberships", ["organization_id"])
    op.create_index("cl_memberships_user_idx", "cl_memberships", ["user_id"])

    op.create_table(
        "cl_audit_events",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("organization_id", sa.Integer, sa.ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_type", sa.String(100), nullable=False),
        sa.Column("actor_user_id", sa.Integer, sa.ForeignKey("cl_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("target_user_id", sa.Integer, sa.ForeignKey("cl_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("ip_address", sa.String(45), nullable=True),
        sa.Column("user_agent", sa.Text, nullable=True),
        sa.Column("detail", sa.Text, nullable=False),
        sa.Column("created_at", sa.Numeric(precision=16, scale=6), nullable=False),
    )
    op.create_index("cl_audit_org_idx", "cl_audit_events", ["organization_id"])
    op.create_index("cl_audit_created_idx", "cl_audit_events", ["created_at"])
    op.create_index("cl_audit_type_idx", "cl_audit_events", ["event_type"])

    op.create_table(
        "cl_rate_limits",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("organization_id", sa.Integer, sa.ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("key", sa.String(255), nullable=False),
        sa.Column("count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("started_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.Column("updated_at", sa.Numeric(precision=16, scale=6), nullable=False),
        sa.UniqueConstraint("organization_id", "key", name="cl_rate_limits_org_key_uk"),
    )
    op.create_index("cl_rate_limits_org_idx", "cl_rate_limits", ["organization_id"])
    op.create_index("cl_rate_limits_updated_idx", "cl_rate_limits", ["updated_at"])


def downgrade() -> None:
    op.drop_index("cl_rate_limits_updated_idx", table_name="cl_rate_limits")
    op.drop_index("cl_rate_limits_org_idx", table_name="cl_rate_limits")
    op.drop_constraint("cl_rate_limits_org_key_uk", "cl_rate_limits", type_="unique")
    op.drop_table("cl_rate_limits")

    op.drop_index("cl_audit_type_idx", table_name="cl_audit_events")
    op.drop_index("cl_audit_created_idx", table_name="cl_audit_events")
    op.drop_index("cl_audit_org_idx", table_name="cl_audit_events")
    op.drop_table("cl_audit_events")

    op.drop_index("cl_memberships_user_idx", table_name="cl_memberships")
    op.drop_index("cl_memberships_org_idx", table_name="cl_memberships")
    op.drop_constraint("cl_memberships_org_user_uk", "cl_memberships", type_="unique")
    op.drop_table("cl_memberships")

    op.drop_index("cl_users_org_idx", table_name="cl_users")
    op.drop_constraint("cl_users_org_email_uk", "cl_users", type_="unique")
    op.drop_constraint("cl_users_org_username_uk", "cl_users", type_="unique")
    op.drop_table("cl_users")

    op.drop_index("cl_org_tenant_idx", table_name="cl_organizations")
    op.drop_table("cl_organizations")