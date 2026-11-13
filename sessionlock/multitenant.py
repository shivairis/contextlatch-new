"""Multi-Tenant Architecture with API Keys, Organizations, and RBAC for SessionLock."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

import sqlite3


class Role(Enum):
    """RBAC roles."""
    OWNER = "owner"
    ADMIN = "admin"
    DEVELOPER = "developer"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(Enum):
    """Granular permissions."""
    # Session management
    SESSION_READ = "session:read"
    SESSION_WRITE = "session:write"
    SESSION_DELETE = "session:delete"
    SESSION_REVOKE = "session:revoke"
    
    # Policy management
    POLICY_READ = "policy:read"
    POLICY_WRITE = "policy:write"
    POLICY_DELETE = "policy:delete"
    
    # User management
    USER_INVITE = "user:invite"
    USER_REMOVE = "user:remove"
    USER_MANAGE_ROLES = "user:manage_roles"
    
    # API keys
    API_KEY_CREATE = "apikey:create"
    API_KEY_READ = "apikey:read"
    API_KEY_REVOKE = "apikey:revoke"
    
    # Analytics & ML
    ANALYTICS_READ = "analytics:read"
    ANALYTICS_EXPORT = "analytics:export"
    ML_MODEL_TRAIN = "ml:train"
    ML_MODEL_DEPLOY = "ml:deploy"
    
    # Billing & Settings
    BILLING_READ = "billing:read"
    BILLING_WRITE = "billing:write"
    SETTINGS_READ = "settings:read"
    SETTINGS_WRITE = "settings:write"
    
    # Audit & Security
    AUDIT_READ = "audit:read"
    SECURITY_ALERTS = "security:alerts"


ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.OWNER: set(Permission),
    Role.ADMIN: {
        Permission.SESSION_READ, Permission.SESSION_WRITE, Permission.SESSION_DELETE,
        Permission.SESSION_REVOKE, Permission.POLICY_READ, Permission.POLICY_WRITE,
        Permission.POLICY_DELETE, Permission.USER_INVITE, Permission.USER_REMOVE,
        Permission.USER_MANAGE_ROLES, Permission.API_KEY_CREATE, Permission.API_KEY_READ,
        Permission.API_KEY_REVOKE, Permission.ANALYTICS_READ, Permission.ANALYTICS_EXPORT,
        Permission.ML_MODEL_TRAIN, Permission.ML_MODEL_DEPLOY, Permission.BILLING_READ,
        Permission.BILLING_WRITE, Permission.SETTINGS_READ, Permission.SETTINGS_WRITE,
        Permission.AUDIT_READ, Permission.SECURITY_ALERTS,
    },
    Role.DEVELOPER: {
        Permission.SESSION_READ, Permission.SESSION_WRITE, Permission.POLICY_READ,
        Permission.POLICY_WRITE, Permission.API_KEY_CREATE, Permission.API_KEY_READ,
        Permission.API_KEY_REVOKE, Permission.ANALYTICS_READ, Permission.ML_MODEL_TRAIN,
        Permission.SETTINGS_READ,
    },
    Role.ANALYST: {
        Permission.SESSION_READ, Permission.POLICY_READ, Permission.ANALYTICS_READ,
        Permission.ANALYTICS_EXPORT, Permission.ML_MODEL_TRAIN, Permission.AUDIT_READ,
    },
    Role.VIEWER: {
        Permission.SESSION_READ, Permission.POLICY_READ, Permission.ANALYTICS_READ,
        Permission.AUDIT_READ,
    },
}


@dataclass
class Organization:
    """Multi-tenant organization."""
    id: str
    name: str
    slug: str
    created_at: float
    updated_at: float
    owner_user_id: str
    settings: Dict[str, Any] = field(default_factory=dict)
    plan: str = "free"  # free, pro, enterprise
    status: str = "active"  # active, suspended, deleted
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class OrganizationMember:
    """Organization membership with role."""
    id: str
    organization_id: str
    user_id: str
    role: Role
    invited_by: str
    invited_at: float
    joined_at: Optional[float] = None
    status: str = "pending"  # pending, active, suspended, removed
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class APIKey:
    """API key for programmatic access."""
    id: str
    organization_id: str
    name: str
    key_hash: str  # bcrypt/scrypt hash
    key_prefix: str  # First 8 chars for identification
    permissions: Set[Permission] = field(default_factory=set)
    created_by: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    last_used_at: Optional[float] = None
    revoked_at: Optional[float] = None
    status: str = "active"  # active, revoked, expired
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    # Rate limiting
    rate_limit_per_minute: int = 60
    rate_limit_per_hour: int = 1000
    rate_limit_per_day: int = 10000
    
    # IP restrictions (CIDR)
    allowed_ips: List[str] = field(default_factory=list)


@dataclass
class User:
    """Platform user."""
    id: str
    email: str
    email_verified: bool = False
    password_hash: Optional[str] = None
    full_name: str = ""
    avatar_url: str = ""
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    last_login_at: Optional[float] = None
    status: str = "active"  # active, suspended, deleted
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    # MFA
    mfa_enabled: bool = False
    mfa_secret: Optional[str] = None
    backup_codes: List[str] = field(default_factory=list)
    
    # WebAuthn
    webauthn_credentials: List[Dict[str, Any]] = field(default_factory=list)


class MultiTenantStore:
    """SQLite-backed multi-tenant storage."""
    
    def __init__(self, database_path: str):
        self.database_path = database_path
        self._init_db()
    
    def _init_db(self):
        with sqlite3.connect(self.database_path) as conn:
            # Organizations
            conn.execute("""
                CREATE TABLE IF NOT EXISTS organizations (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    slug TEXT UNIQUE NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    owner_user_id TEXT NOT NULL,
                    settings TEXT NOT NULL DEFAULT '{}',
                    plan TEXT NOT NULL DEFAULT 'free',
                    status TEXT NOT NULL DEFAULT 'active',
                    metadata TEXT NOT NULL DEFAULT '{}'
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_org_owner ON organizations(owner_user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_org_slug ON organizations(slug)")
            
            # Organization members
            conn.execute("""
                CREATE TABLE IF NOT EXISTS organization_members (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    invited_by TEXT NOT NULL,
                    invited_at REAL NOT NULL,
                    joined_at REAL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    UNIQUE(organization_id, user_id)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_member_user ON organization_members(user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_member_org ON organization_members(organization_id)")
            
            # API Keys
            conn.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    key_hash TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    permissions TEXT NOT NULL DEFAULT '[]',
                    created_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL,
                    last_used_at REAL,
                    revoked_at REAL,
                    status TEXT NOT NULL DEFAULT 'active',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
                    rate_limit_per_hour INTEGER NOT NULL DEFAULT 1000,
                    rate_limit_per_day INTEGER NOT NULL DEFAULT 10000,
                    allowed_ips TEXT NOT NULL DEFAULT '[]'
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_apikey_org ON api_keys(organization_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_apikey_prefix ON api_keys(key_prefix)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_apikey_status ON api_keys(status)")
            
            # Users
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    email_verified INTEGER NOT NULL DEFAULT 0,
                    password_hash TEXT,
                    full_name TEXT NOT NULL DEFAULT '',
                    avatar_url TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    last_login_at REAL,
                    status TEXT NOT NULL DEFAULT 'active',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    mfa_enabled INTEGER NOT NULL DEFAULT 0,
                    mfa_secret TEXT,
                    backup_codes TEXT NOT NULL DEFAULT '[]',
                    webauthn_credentials TEXT NOT NULL DEFAULT '[]'
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_user_email ON users(email)")
            
            # Session binding to organization
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessionlock_organizations (
                    session_key TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    account_key TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sl_org ON sessionlock_organizations(organization_id)")
    
    # Organization methods
    def create_organization(
        self, name: str, slug: str, owner_user_id: str, plan: str = "free"
    ) -> Optional[Organization]:
        org_id = secrets.token_urlsafe(16)
        now = time.time()
        org = Organization(
            id=org_id,
            name=name,
            slug=slug,
            created_at=now,
            updated_at=now,
            owner_user_id=owner_user_id,
            plan=plan,
        )
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO organizations (id, name, slug, created_at, updated_at, owner_user_id, plan, status, settings, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'active', '{}', '{}')
                """, (org_id, name, slug, now, now, owner_user_id, plan))
                
                # Add owner as member
                member_id = secrets.token_urlsafe(16)
                conn.execute("""
                    INSERT INTO organization_members (id, organization_id, user_id, role, invited_by, invited_at, joined_at, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'active')
                """, (member_id, org_id, owner_user_id, Role.OWNER.value, owner_user_id, now, now))
            return org
        except sqlite3.IntegrityError:
            return None
    
    def get_organization(self, org_id: str) -> Optional[Organization]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM organizations WHERE id = ?", (org_id,)).fetchone()
        if not row:
            return None
        return Organization(
            id=row["id"], name=row["name"], slug=row["slug"],
            created_at=row["created_at"], updated_at=row["updated_at"],
            owner_user_id=row["owner_user_id"],
            settings=json.loads(row["settings"]),
            plan=row["plan"], status=row["status"],
            metadata=json.loads(row["metadata"]),
        )
    
    def get_organization_by_slug(self, slug: str) -> Optional[Organization]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM organizations WHERE slug = ?", (slug,)).fetchone()
        if not row:
            return None
        return Organization(
            id=row["id"], name=row["name"], slug=row["slug"],
            created_at=row["created_at"], updated_at=row["updated_at"],
            owner_user_id=row["owner_user_id"],
            settings=json.loads(row["settings"]),
            plan=row["plan"], status=row["status"],
            metadata=json.loads(row["metadata"]),
        )
    
    def get_user_organizations(self, user_id: str) -> List[Organization]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT o.* FROM organizations o
                JOIN organization_members m ON o.id = m.organization_id
                WHERE m.user_id = ? AND m.status = 'active' AND o.status = 'active'
            """, (user_id,)).fetchall()
        return [Organization(
            id=r["id"], name=r["name"], slug=r["slug"],
            created_at=r["created_at"], updated_at=r["updated_at"],
            owner_user_id=r["owner_user_id"],
            settings=json.loads(r["settings"]),
            plan=r["plan"], status=r["status"],
            metadata=json.loads(r["metadata"]),
        ) for r in rows]
    
    def update_organization(self, org_id: str, **kwargs) -> bool:
        allowed = {"name", "settings", "plan", "status", "metadata"}
        updates = {k: v for k, v in kwargs.items() if k in allowed}
        if not updates:
            return False
        updates["updated_at"] = time.time()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [org_id]
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute(f"UPDATE organizations SET {set_clause} WHERE id = ?", values)
            return True
        except Exception:
            return False
    
    # Member methods
    def invite_member(
        self, organization_id: str, user_id: str, role: Role, invited_by: str
    ) -> Optional[OrganizationMember]:
        member_id = secrets.token_urlsafe(16)
        now = time.time()
        member = OrganizationMember(
            id=member_id,
            organization_id=organization_id,
            user_id=user_id,
            role=role,
            invited_by=invited_by,
            invited_at=now,
        )
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO organization_members (id, organization_id, user_id, role, invited_by, invited_at, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'pending')
                """, (member_id, organization_id, user_id, role.value, invited_by, now))
            return member
        except sqlite3.IntegrityError:
            return None
    
    def accept_invitation(self, organization_id: str, user_id: str) -> bool:
        now = time.time()
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    UPDATE organization_members SET status = 'active', joined_at = ?
                    WHERE organization_id = ? AND user_id = ? AND status = 'pending'
                """, (now, organization_id, user_id))
            return True
        except Exception:
            return False
    
    def get_member_role(self, organization_id: str, user_id: str) -> Optional[Role]:
        with sqlite3.connect(self.database_path) as conn:
            row = conn.execute("""
                SELECT role FROM organization_members 
                WHERE organization_id = ? AND user_id = ? AND status = 'active'
            """, (organization_id, user_id)).fetchone()
        return Role(row[0]) if row else None
    
    def get_member_permissions(self, organization_id: str, user_id: str) -> Set[Permission]:
        role = self.get_member_role(organization_id, user_id)
        if not role:
            return set()
        return ROLE_PERMISSIONS.get(role, set())
    
    def has_permission(self, organization_id: str, user_id: str, permission: Permission) -> bool:
        perms = self.get_member_permissions(organization_id, user_id)
        return permission in perms
    
    def update_member_role(self, organization_id: str, user_id: str, role: Role) -> bool:
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    UPDATE organization_members SET role = ?
                    WHERE organization_id = ? AND user_id = ?
                """, (role.value, organization_id, user_id))
            return True
        except Exception:
            return False
    
    def remove_member(self, organization_id: str, user_id: str) -> bool:
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    UPDATE organization_members SET status = 'removed'
                    WHERE organization_id = ? AND user_id = ?
                """, (organization_id, user_id))
            return True
        except Exception:
            return False
    
    def get_members(self, organization_id: str) -> List[OrganizationMember]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM organization_members WHERE organization_id = ? AND status = 'active'
            """, (organization_id,)).fetchall()
        return [OrganizationMember(
            id=r["id"], organization_id=r["organization_id"], user_id=r["user_id"],
            role=Role(r["role"]), invited_by=r["invited_by"], invited_at=r["invited_at"],
            joined_at=r["joined_at"], status=r["status"],
            metadata=json.loads(r["metadata"]),
        ) for r in rows]
    
    # API Key methods
    def create_api_key(
        self, organization_id: str, name: str, created_by: str,
        permissions: Optional[Set[Permission]] = None,
        expires_days: Optional[int] = None,
        rate_limits: Optional[Dict[str, int]] = None,
        allowed_ips: Optional[List[str]] = None,
    ) -> Tuple[Optional[APIKey], Optional[str]]:
        """Returns (APIKey, raw_key) - raw_key only shown once!"""
        key_id = secrets.token_urlsafe(16)
        raw_key = f"sl_{secrets.token_urlsafe(32)}"
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        key_prefix = raw_key[:12]  # sl_xxxxxxxxxx
        
        now = time.time()
        expires_at = now + (expires_days * 86400) if expires_days else None
        
        api_key = APIKey(
            id=key_id,
            organization_id=organization_id,
            name=name,
            key_hash=key_hash,
            key_prefix=key_prefix,
            permissions=permissions or set(),
            created_by=created_by,
            created_at=now,
            expires_at=expires_at,
            rate_limit_per_minute=rate_limits.get("per_minute", 60) if rate_limits else 60,
            rate_limit_per_hour=rate_limits.get("per_hour", 1000) if rate_limits else 1000,
            rate_limit_per_day=rate_limits.get("per_day", 10000) if rate_limits else 10000,
            allowed_ips=allowed_ips or [],
        )
        
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO api_keys (
                        id, organization_id, name, key_hash, key_prefix, permissions,
                        created_by, created_at, expires_at, status, metadata,
                        rate_limit_per_minute, rate_limit_per_hour, rate_limit_per_day, allowed_ips
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', '{}', ?, ?, ?, ?)
                """, (
                    key_id, organization_id, name, key_hash, key_prefix,
                    json.dumps([p.value for p in (permissions or set())]),
                    created_by, now, expires_at,
                    api_key.rate_limit_per_minute, api_key.rate_limit_per_hour,
                    api_key.rate_limit_per_day, json.dumps(api_key.allowed_ips),
                ))
            return api_key, raw_key
        except Exception:
            return None, None
    
    def verify_api_key(self, raw_key: str) -> Optional[APIKey]:
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        key_prefix = raw_key[:12]
        
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("""
                SELECT * FROM api_keys 
                WHERE key_prefix = ? AND key_hash = ? AND status = 'active'
                AND (expires_at IS NULL OR expires_at > ?)
            """, (key_prefix, key_hash, time.time())).fetchone()
        
        if not row:
            return None
        
        # Update last_used_at
        with sqlite3.connect(self.database_path) as conn:
            conn.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                (time.time(), row["id"])
            )
        
        return APIKey(
            id=row["id"], organization_id=row["organization_id"], name=row["name"],
            key_hash=row["key_hash"], key_prefix=row["key_prefix"],
            permissions=set(Permission(p) for p in json.loads(row["permissions"])),
            created_by=row["created_by"], created_at=row["created_at"],
            expires_at=row["expires_at"], last_used_at=row["last_used_at"],
            revoked_at=row["revoked_at"], status=row["status"],
            metadata=json.loads(row["metadata"]),
            rate_limit_per_minute=row["rate_limit_per_minute"],
            rate_limit_per_hour=row["rate_limit_per_hour"],
            rate_limit_per_day=row["rate_limit_per_day"],
            allowed_ips=json.loads(row["allowed_ips"]),
        )
    
    def list_api_keys(self, organization_id: str) -> List[APIKey]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM api_keys WHERE organization_id = ? AND status = 'active'
                ORDER BY created_at DESC
            """, (organization_id,)).fetchall()
        return [APIKey(
            id=r["id"], organization_id=r["organization_id"], name=r["name"],
            key_hash=r["key_hash"], key_prefix=r["key_prefix"],
            permissions=set(Permission(p) for p in json.loads(r["permissions"])),
            created_by=r["created_by"], created_at=r["created_at"],
            expires_at=r["expires_at"], last_used_at=r["last_used_at"],
            revoked_at=r["revoked_at"], status=r["status"],
            metadata=json.loads(r["metadata"]),
            rate_limit_per_minute=r["rate_limit_per_minute"],
            rate_limit_per_hour=r["rate_limit_per_hour"],
            rate_limit_per_day=r["rate_limit_per_day"],
            allowed_ips=json.loads(r["allowed_ips"]),
        ) for r in rows]
    
    def revoke_api_key(self, key_id: str) -> bool:
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    UPDATE api_keys SET status = 'revoked', revoked_at = ?
                    WHERE id = ?
                """, (time.time(), key_id))
            return True
        except Exception:
            return False
    
    # User methods
    def create_user(
        self, email: str, password_hash: Optional[str] = None,
        full_name: str = "", metadata: Optional[Dict] = None
    ) -> Optional[User]:
        user_id = secrets.token_urlsafe(16)
        now = time.time()
        user = User(
            id=user_id, email=email, password_hash=password_hash,
            full_name=full_name, created_at=now, updated_at=now,
            metadata=metadata or {},
        )
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (user_id, email, password_hash, full_name, now, now, json.dumps(metadata or {})))
            return user
        except sqlite3.IntegrityError:
            return None
    
    def get_user(self, user_id: str) -> Optional[User]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return None
        return User(
            id=row["id"], email=row["email"], email_verified=bool(row["email_verified"]),
            password_hash=row["password_hash"], full_name=row["full_name"],
            avatar_url=row["avatar_url"], created_at=row["created_at"],
            updated_at=row["updated_at"], last_login_at=row["last_login_at"],
            status=row["status"], metadata=json.loads(row["metadata"]),
            mfa_enabled=bool(row["mfa_enabled"]), mfa_secret=row["mfa_secret"],
            backup_codes=json.loads(row["backup_codes"]),
            webauthn_credentials=json.loads(row["webauthn_credentials"]),
        )
    
    def get_user_by_email(self, email: str) -> Optional[User]:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not row:
            return None
        return User(
            id=row["id"], email=row["email"], email_verified=bool(row["email_verified"]),
            password_hash=row["password_hash"], full_name=row["full_name"],
            avatar_url=row["avatar_url"], created_at=row["created_at"],
            updated_at=row["updated_at"], last_login_at=row["last_login_at"],
            status=row["status"], metadata=json.loads(row["metadata"]),
            mfa_enabled=bool(row["mfa_enabled"]), mfa_secret=row["mfa_secret"],
            backup_codes=json.loads(row["backup_codes"]),
            webauthn_credentials=json.loads(row["webauthn_credentials"]),
        )
    
    def update_user(self, user_id: str, **kwargs) -> bool:
        allowed = {"email", "email_verified", "password_hash", "full_name", "avatar_url",
                   "status", "metadata", "mfa_enabled", "mfa_secret", "backup_codes",
                   "webauthn_credentials", "last_login_at"}
        updates = {k: v for k, v in kwargs.items() if k in allowed}
        if not updates:
            return False
        updates["updated_at"] = time.time()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [user_id]
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute(f"UPDATE users SET {set_clause} WHERE id = ?", values)
            return True
        except Exception:
            return False
    
    # Session-Organization binding
    def bind_session_to_organization(self, session_key: str, organization_id: str, account_key: str) -> bool:
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO sessionlock_organizations (session_key, organization_id, account_key, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(session_key) DO UPDATE SET organization_id = ?, account_key = ?
                """, (session_key, organization_id, account_key, time.time(), organization_id, account_key))
            return True
        except Exception:
            return False
    
    def get_session_organization(self, session_key: str) -> Optional[str]:
        with sqlite3.connect(self.database_path) as conn:
            row = conn.execute(
                "SELECT organization_id FROM sessionlock_organizations WHERE session_key = ?",
                (session_key,)
            ).fetchone()
        return row[0] if row else None


class TenantContext:
    """Request-scoped tenant context for middleware."""
    
    def __init__(
        self,
        organization: Optional[Organization] = None,
        user: Optional[User] = None,
        member: Optional[OrganizationMember] = None,
        api_key: Optional[APIKey] = None,
        permissions: Optional[Set[Permission]] = None,
    ):
        self.organization = organization
        self.user = user
        self.member = member
        self.api_key = api_key
        self.permissions = permissions or set()
    
    @property
    def organization_id(self) -> Optional[str]:
        return self.organization.id if self.organization else None
    
    @property
    def user_id(self) -> Optional[str]:
        return self.user.id if self.user else None
    
    def has_permission(self, permission: Permission) -> bool:
        return permission in self.permissions
    
    def require_permission(self, permission: Permission):
        if not self.has_permission(permission):
            raise PermissionError(f"Missing permission: {permission.value}")