"""SQLAlchemy 2.x models for the ContextLatch multi-tenant identity layer.

These models back organizations, users, memberships, roles, and audit events.
The existing session/event/policy tables remain in the legacy raw-SQL store;
this module owns the new identity and audit schema with full tenant isolation.
"""

from __future__ import annotations

import enum
import time
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Table,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Role(str, enum.Enum):
    """Explicit roles with a least-privilege permission matrix."""

    OWNER = "owner"
    ADMINISTRATOR = "administrator"
    SECURITY_ANALYST = "security_analyst"
    AUDITOR = "auditor"
    MEMBER = "member"


# Permission matrix: which roles can perform which actions.
# This is the single source of truth for authorization decisions.
PERMISSION_MATRIX: dict[str, set[str]] = {
    "org:create": {Role.OWNER.value},
    "org:update": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "org:delete": {Role.OWNER.value},
    "org:backup": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.AUDITOR.value},
    "org:export": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.AUDITOR.value},
    "user:create": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "user:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value},
    "user:update": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "user:delete": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "user:role": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "user:mfa": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "policy:update": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value},
    "session:revoke": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value},
    "session:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "events:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "events:export": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.AUDITOR.value},
    "analytics:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "model:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "research:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "integrations:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "integrations:manage": {Role.OWNER.value, Role.ADMINISTRATOR.value},
    "operations:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
    "audit:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.AUDITOR.value},
    "partner_events:view": {Role.OWNER.value, Role.ADMINISTRATOR.value, Role.SECURITY_ANALYST.value, Role.AUDITOR.value, Role.MEMBER.value},
}


def role_can(role: str, permission: str) -> bool:
    """Check if a role has a given permission. Fails closed."""
    return role in PERMISSION_MATRIX.get(permission, set())


class Organization(Base):
    __tablename__ = "cl_organizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())
    updated_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())

    users: Mapped[list["User"]] = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    memberships: Mapped[list["Membership"]] = relationship("Membership", back_populates="organization", cascade="all, delete-orphan")
    audit_events: Mapped[list["AuditEvent"]] = relationship("AuditEvent", back_populates="organization", cascade="all, delete-orphan")

    __table_args__ = (
        Index("cl_org_tenant_idx", "tenant_id"),
    )


class User(Base):
    __tablename__ = "cl_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    password_salt: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    totp_secret: Mapped[str] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    totp_counter: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=True)
    created_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())
    updated_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())
    last_login_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    session_revoked_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=True)

    organization: Mapped["Organization"] = relationship("Organization", back_populates="users")
    memberships: Mapped[list["Membership"]] = relationship(
        "Membership",
        back_populates="user",
        cascade="all, delete-orphan",
        foreign_keys="Membership.user_id",
    )
    granted_memberships: Mapped[list["Membership"]] = relationship(
        "Membership",
        cascade="all, delete-orphan",
        foreign_keys="Membership.granted_by_user_id",
    )

    __table_args__ = (
        UniqueConstraint("organization_id", "username", name="cl_users_org_username_uk"),
        UniqueConstraint("organization_id", "email", name="cl_users_org_email_uk"),
        Index("cl_users_org_idx", "organization_id"),
        Index("cl_users_tenant_idx", "organization_id"),
    )


class Membership(Base):
    __tablename__ = "cl_memberships"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("cl_users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())
    updated_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())
    granted_by_user_id: Mapped[int] = mapped_column(ForeignKey("cl_users.id", ondelete="SET NULL"), nullable=True)

    organization: Mapped["Organization"] = relationship("Organization", back_populates="memberships")
    user: Mapped["User"] = relationship("User", back_populates="memberships", foreign_keys="Membership.user_id")
    granter: Mapped[Optional["User"]] = relationship("User", foreign_keys="Membership.granted_by_user_id", overlaps="granted_memberships")

    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="cl_memberships_org_user_uk"),
        Index("cl_memberships_org_idx", "organization_id"),
        Index("cl_memberships_user_idx", "user_id"),
    )


class AuditEvent(Base):
    __tablename__ = "cl_audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    actor_user_id: Mapped[int] = mapped_column(ForeignKey("cl_users.id", ondelete="SET NULL"), nullable=True)
    target_user_id: Mapped[int] = mapped_column(ForeignKey("cl_users.id", ondelete="SET NULL"), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str] = mapped_column(Text, nullable=True)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())

    organization: Mapped["Organization"] = relationship("Organization", back_populates="audit_events")
    actor: Mapped[Optional["User"]] = relationship("User", foreign_keys="AuditEvent.actor_user_id")
    target: Mapped[Optional["User"]] = relationship("User", foreign_keys="AuditEvent.target_user_id")

    __table_args__ = (
        Index("cl_audit_org_idx", "organization_id"),
        Index("cl_audit_created_idx", "created_at"),
        Index("cl_audit_type_idx", "event_type"),
    )


class RateLimit(Base):
    """Per-organization, per-key rate limiting state."""

    __tablename__ = "cl_rate_limits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("cl_organizations.id", ondelete="CASCADE"), nullable=False)
    key: Mapped[str] = mapped_column(String(255), nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())
    updated_at: Mapped[float] = mapped_column(Numeric(precision=16, scale=6), nullable=False, default=lambda: time.time())

    __table_args__ = (
        UniqueConstraint("organization_id", "key", name="cl_rate_limits_org_key_uk"),
        Index("cl_rate_limits_org_idx", "organization_id"),
        Index("cl_rate_limits_updated_idx", "updated_at"),
    )
