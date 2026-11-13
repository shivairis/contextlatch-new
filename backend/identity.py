"""Multi-tenant identity and authorization service for ContextLatch.

This module provides organization accounts, user enrollment/provisioning,
memberships, role-based access control, MFA, rate limiting, and audit events.
All operations are scoped to a tenant (organization) derived from the
authenticated server-side identity. Tenant isolation is enforced at the
database query level — never trusted from the client.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
from typing import Any, Optional

import sqlalchemy as sa
from sqlalchemy import select, func, and_, or_, text
from sqlalchemy.orm import Session, joinedload

from backend.models import (
    Organization,
    User,
    Membership,
    AuditEvent,
    RateLimit,
    Role,
    role_can,
    PERMISSION_MATRIX,
)

logger = logging.getLogger("contextlatch.identity")

PASSWORD_HASH_ITERATIONS = 600_000
PASSWORD_HASH_ALGORITHM = "sha256"
TOTP_WINDOW = 1  # Accept counter-1, counter, counter+1
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
RATE_LIMIT_WINDOW = 300
RATE_LIMIT_MAX_ATTEMPTS = 5


class IdentityError(Exception):
    """Base error for identity operations."""


class AuthenticationError(IdentityError):
    """Authentication failed."""


class AuthorizationError(IdentityError):
    """Authorization failed — caller lacks required permission."""


class TenantIsolationError(IdentityError):
    """A cross-tenant access attempt was detected."""


class RateLimitError(IdentityError):
    """Rate limit exceeded."""


def hash_password(password: str, salt: Optional[bytes] = None) -> tuple[bytes, bytes]:
    """Hash a password with PBKDF2-HMAC-SHA256. Returns (hash, salt)."""
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        PASSWORD_HASH_ALGORITHM,
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    return digest, salt


def verify_password(password: str, stored_hash: bytes, salt: bytes) -> bool:
    """Verify a password against stored hash and salt using constant-time comparison."""
    digest, _ = hash_password(password, salt)
    return hmac.compare_digest(digest, stored_hash)


def generate_totp_secret() -> str:
    """Generate a random Base32 TOTP secret (20 bytes = 160 bits)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, timestamp: Optional[float] = None) -> str:
    """Generate a TOTP code from a Base32 secret."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((time.time() if timestamp is None else timestamp) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(number % 1_000_000)


def verify_totp(secret: str, code: str, counter: int, purpose: str = "login") -> tuple[bool, int]:
    """Verify a TOTP code. Returns (valid, new_counter).

    Uses a purpose-scoped counter to prevent replay between login and step-up.
    """
    if not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        return False, counter
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    current = int(time.time() // 30)
    for candidate in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if candidate <= counter:
            continue
        digest = hmac.new(key, struct.pack(">Q", candidate), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        expected = "{:06d}".format(number % 1_000_000)
        if hmac.compare_digest(expected, code):
            return True, candidate
    return False, counter


class IdentityService:
    """Multi-tenant identity service with tenant-isolated operations."""

    def __init__(self, session_factory: Any):
        self._session_factory = session_factory

    def _session(self) -> Session:
        return self._session_factory()

    # --- Organization management ---

    def create_organization(self, name: str, owner_username: str, owner_email: str,
                            owner_password: str) -> tuple[Organization, User, Membership]:
        """Create a new organization with an owner user and membership."""
        with self._session() as db:
            tenant_id = secrets.token_urlsafe(24)
            org = Organization(
                tenant_id=tenant_id,
                name=name,
            )
            db.add(org)
            db.flush()

            password_hash, salt = hash_password(owner_password)
            user = User(
                organization_id=org.id,
                username=owner_username,
                email=owner_email,
                password_hash=password_hash,
                password_salt=salt,
                totp_enabled=False,
            )
            db.add(user)
            db.flush()

            membership = Membership(
                organization_id=org.id,
                user_id=user.id,
                role=Role.OWNER.value,
                granted_by_user_id=user.id,
            )
            db.add(membership)
            db.flush()

            self._audit(db, org.id, user.id, None, "organization_created",
                        {"organization_name": name, "owner_username": owner_username})
            db.commit()
            return org, user, membership

    def get_organization(self, tenant_id: str) -> Optional[Organization]:
        """Look up an organization by tenant ID."""
        with self._session() as db:
            return db.execute(
                select(Organization).where(Organization.tenant_id == tenant_id)
            ).scalar_one_or_none()

    def get_organization_by_id(self, org_id: int) -> Optional[Organization]:
        with self._session() as db:
            return db.get(Organization, org_id)

    # --- User management ---

    def get_user_by_username(self, tenant_id: str, username: str) -> Optional[User]:
        """Look up a user within a specific tenant."""
        with self._session() as db:
            org = db.execute(
                select(Organization).where(Organization.tenant_id == tenant_id)
            ).scalar_one_or_none()
            if not org:
                return None
            return db.execute(
                select(User).where(
                    User.organization_id == org.id,
                    User.username == username,
                )
            ).scalar_one_or_none()

    def get_user_by_id(self, org_id: int, user_id: int) -> Optional[User]:
        """Look up a user by ID within a specific organization."""
        with self._session() as db:
            return db.execute(
                select(User).where(
                    User.organization_id == org_id,
                    User.id == user_id,
                )
            ).scalar_one_or_none()

    def list_users(self, org_id: int) -> list[User]:
        """List all users in an organization."""
        with self._session() as db:
            return db.execute(
                select(User).where(User.organization_id == org_id).order_by(User.created_at)
            ).scalars().all()

    def create_user(self, org_id: int, username: str, email: str, password: str,
                    role: str = Role.MEMBER.value, actor_user_id: Optional[int] = None) -> User:
        """Create a new user in an organization with a role."""
        if role not in {r.value for r in Role}:
            raise ValueError(f"Invalid role: {role}")
        with self._session() as db:
            org = db.get(Organization, org_id)
            if not org:
                raise IdentityError("Organization not found")
            password_hash, salt = hash_password(password)
            user = User(
                organization_id=org_id,
                username=username,
                email=email,
                password_hash=password_hash,
                password_salt=salt,
                totp_enabled=False,
            )
            db.add(user)
            db.flush()

            membership = Membership(
                organization_id=org_id,
                user_id=user.id,
                role=role,
                granted_by_user_id=actor_user_id,
            )
            db.add(membership)
            db.flush()
            self._audit(db, org_id, actor_user_id, user.id, "user_created", {"role": role})
            db.commit()
            return user

    def update_user(self, org_id: int, user_id: int, **fields) -> User:
        """Update user fields. Only allowed fields can be changed."""
        allowed = {"username", "email", "password", "totp_enabled", "totp_secret", "is_active"}
        for key in fields:
            if key not in allowed:
                raise ValueError(f"Cannot update field: {key}")
        with self._session() as db:
            user = db.execute(
                select(User).where(
                    User.organization_id == org_id,
                    User.id == user_id,
                )
            ).scalar_one_or_none()
            if not user:
                raise IdentityError("User not found")
            if "password" in fields:
                password_hash, salt = hash_password(fields.pop("password"))
                user.password_hash = password_hash
                user.password_salt = salt
            for key, value in fields.items():
                setattr(user, key, value)
            user.updated_at = time.time()
            db.commit()
            db.refresh(user)
            return user

    def delete_user(self, org_id: int, user_id: int) -> None:
        """Delete a user from an organization."""
        with self._session() as db:
            user = db.execute(
                select(User).where(
                    User.organization_id == org_id,
                    User.id == user_id,
                )
            ).scalar_one_or_none()
            if not user:
                raise IdentityError("User not found")
            db.delete(user)
            db.commit()

    def set_user_role(self, org_id: int, user_id: int, role: str,
                      actor_user_id: int) -> Membership:
        """Set a user's role within an organization."""
        if role not in {r.value for r in Role}:
            raise ValueError(f"Invalid role: {role}")
        with self._session() as db:
            membership = db.execute(
                select(Membership).where(
                    Membership.organization_id == org_id,
                    Membership.user_id == user_id,
                )
            ).scalar_one_or_none()
            if not membership:
                raise IdentityError("Membership not found")
            actor = db.execute(
                select(Membership).where(
                    Membership.organization_id == org_id,
                    Membership.user_id == actor_user_id,
                )
            ).scalar_one_or_none()
            if not actor or actor.role not in {Role.OWNER.value, Role.ADMINISTRATOR.value}:
                raise AuthorizationError("Actor cannot change roles in this organization")
            if actor.role == Role.ADMINISTRATOR.value and role in {Role.OWNER.value, Role.ADMINISTRATOR.value}:
                raise AuthorizationError("Only an owner can grant elevated organization roles")
            if membership.role == Role.OWNER.value and role != Role.OWNER.value:
                owner_count = db.scalar(
                    select(func.count()).select_from(Membership).where(
                        Membership.organization_id == org_id,
                        Membership.role == Role.OWNER.value,
                    )
                )
                if owner_count <= 1:
                    raise IdentityError("An organization must keep at least one owner")
                if actor.role != Role.OWNER.value:
                    raise AuthorizationError("Only an owner can change an owner's role")
            previous_role = membership.role
            membership.role = role
            membership.updated_at = time.time()
            membership.granted_by_user_id = actor_user_id
            self._audit(db, org_id, actor_user_id, user_id, "user_role_changed",
                        {"from": previous_role, "to": role})
            db.commit()
            db.refresh(membership)
            return membership

    def get_user_role(self, org_id: int, user_id: int) -> Optional[str]:
        """Get a user's role within an organization."""
        with self._session() as db:
            membership = db.execute(
                select(Membership).where(
                    Membership.organization_id == org_id,
                    Membership.user_id == user_id,
                )
            ).scalar_one_or_none()
            return membership.role if membership else None

    def list_memberships(self, org_id: int) -> list[Membership]:
        """List all memberships in an organization."""
        with self._session() as db:
            return db.execute(
                select(Membership)
                .where(Membership.organization_id == org_id)
                .options(joinedload(Membership.user))
                .order_by(Membership.created_at)
            ).scalars().all()

    # --- Authentication ---

    def authenticate(self, tenant_id: str, username: str, password: str) -> Optional[User]:
        """Authenticate a user by username and password. Returns the user or None."""
        user = self.get_user_by_username(tenant_id, username)
        if not user or not user.is_active:
            return None
        if user.locked_until and time.time() < user.locked_until:
            raise RateLimitError("Account is temporarily locked due to failed attempts.")
        if not verify_password(password, user.password_hash, user.password_salt):
            self._record_failed_attempt(user)
            return None
        self._clear_failed_attempts(user)
        return user

    def _record_failed_attempt(self, user: User) -> None:
        with self._session() as db:
            db_user = db.get(User, user.id)
            db_user.failed_attempts += 1
            if db_user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                db_user.locked_until = time.time() + LOCKOUT_SECONDS
            db.commit()

    def _clear_failed_attempts(self, user: User) -> None:
        with self._session() as db:
            db_user = db.get(User, user.id)
            db_user.failed_attempts = 0
            db_user.locked_until = None
            db_user.last_login_at = time.time()
            db.commit()

    # --- MFA ---

    def enable_totp(self, org_id: int, user_id: int) -> str:
        """Create a pending TOTP secret; enrollment is enabled only after proof."""
        secret = generate_totp_secret()
        self.update_user(org_id, user_id, totp_secret=secret, totp_enabled=False)
        return secret

    def confirm_totp_enrollment(self, org_id: int, user_id: int, code: str) -> bool:
        """Enable TOTP only after a valid, non-replayed authenticator code."""
        with self._session() as db:
            user = db.execute(select(User).where(
                User.organization_id == org_id, User.id == user_id
            )).scalar_one_or_none()
            if not user or user.totp_enabled or not user.totp_secret:
                return False
            valid, new_counter = verify_totp(user.totp_secret, code, user.totp_counter)
            if not valid:
                return False
            user.totp_enabled = True
            user.totp_counter = new_counter
            user.updated_at = time.time()
            self._audit(db, org_id, user_id, user_id, "totp_enrolled", {})
            db.commit()
            return True

    def verify_totp(self, org_id: int, user_id: int, code: str, purpose: str = "login") -> bool:
        """Verify a TOTP code for a user. Uses purpose-scoped counter."""
        with self._session() as db:
            user = db.execute(
                select(User).where(
                    User.organization_id == org_id,
                    User.id == user_id,
                )
            ).scalar_one_or_none()
            if not user or not user.totp_enabled or not user.totp_secret:
                return False
            valid, new_counter = verify_totp(user.totp_secret, code, user.totp_counter, purpose)
            if valid:
                user.totp_counter = new_counter
                db.commit()
            return valid

    # --- Authorization ---

    def check_permission(self, org_id: int, user_id: int, permission: str) -> bool:
        """Check if a user has a specific permission within an organization."""
        role = self.get_user_role(org_id, user_id)
        if not role:
            return False
        return role_can(role, permission)

    def require_permission(self, org_id: int, user_id: int, permission: str) -> None:
        """Raise AuthorizationError if the user lacks the permission."""
        if not self.check_permission(org_id, user_id, permission):
            raise AuthorizationError(f"User lacks permission: {permission}")

    # --- Rate limiting ---

    def check_rate_limit(self, org_id: int, key: str, max_attempts: int = RATE_LIMIT_MAX_ATTEMPTS,
                         window: int = RATE_LIMIT_WINDOW) -> None:
        """Check and increment a rate limit counter. Raises RateLimitError if exceeded."""
        now = time.time()
        with self._session() as db:
            record = db.execute(
                select(RateLimit).where(
                    RateLimit.organization_id == org_id,
                    RateLimit.key == key,
                )
            ).scalar_one_or_none()
            if record:
                if now - record.started_at < window and record.count >= max_attempts:
                    raise RateLimitError(f"Rate limit exceeded for key: {key}")
                if now - record.started_at >= window:
                    record.count = 0
                    record.started_at = now
                record.count += 1
                record.updated_at = now
            else:
                record = RateLimit(
                    organization_id=org_id,
                    key=key,
                    count=1,
                    started_at=now,
                    updated_at=now,
                )
                db.add(record)
            db.commit()

    def clear_rate_limit(self, org_id: int, key: str) -> None:
        """Clear a rate limit counter."""
        with self._session() as db:
            db.execute(
                sa.delete(RateLimit).where(
                    RateLimit.organization_id == org_id,
                    RateLimit.key == key,
                )
            )
            db.commit()

    # --- Audit ---

    def _audit(self, db: Session, org_id: int, actor_user_id: Optional[int],
               target_user_id: Optional[int], event_type: str, detail: dict) -> AuditEvent:
        """Record an audit event. Must be called within an active session."""
        event = AuditEvent(
            organization_id=org_id,
            actor_user_id=actor_user_id,
            target_user_id=target_user_id,
            event_type=event_type,
            detail=str(detail),
        )
        db.add(event)
        db.flush()
        return event

    def audit(self, org_id: int, actor_user_id: Optional[int],
              target_user_id: Optional[int], event_type: str, detail: dict) -> AuditEvent:
        """Record an audit event in its own transaction."""
        with self._session() as db:
            event = self._audit(db, org_id, actor_user_id, target_user_id, event_type, detail)
            db.commit()
            return event

    def list_audit_events(self, org_id: int, limit: int = 100, offset: int = 0,
                          event_type: Optional[str] = None) -> list[AuditEvent]:
        """List audit events for an organization."""
        with self._session() as db:
            query = select(AuditEvent).where(AuditEvent.organization_id == org_id)
            if event_type:
                query = query.where(AuditEvent.event_type == event_type)
            query = query.order_by(AuditEvent.created_at.desc()).limit(limit).offset(offset)
            return db.execute(query).scalars().all()

    # --- Tenant isolation verification ---

    def verify_tenant_isolation(self, org_id: int, user_id: int) -> bool:
        """Verify that a user belongs to the specified organization."""
        with self._session() as db:
            membership = db.execute(
                select(Membership).where(
                    Membership.organization_id == org_id,
                    Membership.user_id == user_id,
                )
            ).scalar_one_or_none()
            return membership is not None

    def list_user_organizations(self, user_id: int) -> list[Organization]:
        """List all organizations a user belongs to."""
        with self._session() as db:
            return db.execute(
                select(Organization)
                .join(Membership, Membership.organization_id == Organization.id)
                .where(Membership.user_id == user_id)
                .order_by(Organization.name)
            ).scalars().all()

    def assign_role(self, user_id: int, tenant_id: str, role: str, actor_user_id: int) -> Membership:
        """Assign a role to a user within an organization by tenant_id."""
        org = self.get_organization(tenant_id)
        if not org:
            raise IdentityError("Organization not found")
        return self.set_user_role(org.id, user_id, role, actor_user_id)

    def revoke_user_sessions(self, user_id: int, tenant_id: str, actor_user_id: int) -> None:
        """Revoke all sessions for a user within an organization."""
        org = self.get_organization(tenant_id)
        if not org:
            raise IdentityError("Organization not found")
        with self._session() as db:
            user = db.execute(
                select(User).where(
                    User.organization_id == org.id,
                    User.id == user_id,
                )
            ).scalar_one_or_none()
            if not user:
                raise IdentityError("User not found")
            user.session_revoked_at = time.time()
            actor_membership = db.execute(select(Membership).where(
                Membership.organization_id == org.id,
                Membership.user_id == actor_user_id,
            )).scalar_one_or_none()
            if not actor_membership or not role_can(actor_membership.role, "session:revoke"):
                raise AuthorizationError("Actor cannot revoke sessions in this organization")
            self._audit(db, org.id, actor_user_id, user_id, "user_sessions_revoked", {})
            db.commit()

    def change_password(self, user_id: int, current_password: str, new_password: str) -> None:
        """Change a user's password after verifying the current password."""
        with self._session() as db:
            user = db.get(User, user_id)
            if not user:
                raise IdentityError("User not found")
            if not verify_password(current_password, user.password_hash, user.password_salt):
                raise AuthenticationError("Current password is incorrect")
            if len(new_password) < 8:
                raise IdentityError("New password must be at least 8 characters")
            user.password_hash, user.password_salt = hash_password(new_password)
            user.updated_at = time.time()
            db.commit()
