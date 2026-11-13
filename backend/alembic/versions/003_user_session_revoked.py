"""Add session_revoked_at to cl_users.

Revision ID: 003
Revises: 002
Create Date: 2025-01-01 00:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cl_users", sa.Column("session_revoked_at", sa.Numeric(precision=16, scale=6), nullable=True))


def downgrade() -> None:
    op.drop_column("cl_users", "session_revoked_at")
