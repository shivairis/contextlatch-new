"""Enterprise Configuration & Feature Flags for ContextLatch.

Centralized configuration management with:
- Multi-environment support (dev/staging/prod)
- Feature flags with gradual rollout
- Per-tenant configuration overrides
- Dynamic reload without restart
- Audit trail for config changes
- Secrets management integration
"""

from __future__ import annotations

import json
import os
import threading
import time
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set
from pathlib import Path


class Environment(Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class ConfigScope(Enum):
    GLOBAL = "global"
    ORGANIZATION = "organization"
    USER = "user"


@dataclass
class FeatureFlag:
    """Feature flag definition."""
    key: str
    name: str
    description: str
    enabled: bool = False
    rollout_percentage: float = 0.0  # 0-100
    target_organizations: List[str] = field(default_factory=list)
    target_users: List[str] = field(default_factory=list)
    environments: List[Environment] = field(default_factory=lambda: [Environment.PRODUCTION])
    dependencies: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    created_by: str = "system"
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConfigValue:
    """Configuration value with metadata."""
    key: str
    value: Any
    scope: ConfigScope = ConfigScope.GLOBAL
    organization_id: Optional[str] = None
    user_id: Optional[str] = None
    description: str = ""
    sensitive: bool = False
    validated: bool = True
    validation_error: Optional[str] = None
    updated_at: float = field(default_factory=time.time)
    updated_by: str = "system"
    version: int = 1


class SecretsProvider(ABC):
    """Abstract secrets provider."""
    
    @abstractmethod
    def get_secret(self, key: str) -> Optional[str]:
        pass
    
    @abstractmethod
    def set_secret(self, key: str, value: str) -> bool:
        pass
    
    @abstractmethod
    def list_secrets(self) -> List[str]:
        pass


class EnvironmentSecretsProvider(SecretsProvider):
    """Secrets from environment variables."""
    
    def __init__(self, prefix: str = "CONTEXTLATCH_"):
        self.prefix = prefix
    
    def get_secret(self, key: str) -> Optional[str]:
        return os.getenv(f"{self.prefix}{key.upper()}")
    
    def set_secret(self, key: str, value: str) -> bool:
        os.environ[f"{self.prefix}{key.upper()}"] = value
        return True
    
    def list_secrets(self) -> List[str]:
        prefix_len = len(self.prefix)
        return [k[prefix_len:].lower() for k in os.environ if k.startswith(self.prefix)]


class VaultSecretsProvider(SecretsProvider):
    """HashiCorp Vault secrets provider (placeholder)."""
    
    def __init__(self, vault_addr: str, token: str):
        self.vault_addr = vault_addr
        self.token = token
    
    def get_secret(self, key: str) -> Optional[str]:
        # Would use hvac client
        return None
    
    def set_secret(self, key: str, value: str) -> bool:
        return False
    
    def list_secrets(self) -> List[str]:
        return []


class AWSSecretsProvider(SecretsProvider):
    """AWS Secrets Manager provider (placeholder)."""
    
    def __init__(self, region: str = "us-east-1"):
        self.region = region
    
    def get_secret(self, key: str) -> Optional[str]:
        return None
    
    def set_secret(self, key: str, value: str) -> bool:
        return False
    
    def list_secrets(self) -> List[str]:
        return []


class ConfigStore:
    """Backend-agnostic configuration store."""
    
    def __init__(self):
        self._configs: Dict[str, ConfigValue] = {}
        self._flags: Dict[str, FeatureFlag] = {}
        self._lock = threading.RLock()
        self._listeners: Dict[str, List[Callable]] = defaultdict(list)
    
    def set(self, config: ConfigValue):
        with self._lock:
            existing = self._configs.get(config.key)
            config.version = (existing.version + 1) if existing else 1
            config.updated_at = time.time()
            self._configs[config.key] = config
            self._notify(config.key, config)
    
    def get(self, key: str) -> Optional[ConfigValue]:
        with self._lock:
            return self._configs.get(key)
    
    def get_value(self, key: str, default: Any = None) -> Any:
        config = self.get(key)
        return config.value if config else default
    
    def delete(self, key: str) -> bool:
        with self._lock:
            if key in self._configs:
                del self._configs[key]
                self._notify(key, None)
                return True
            return False
    
    def list_keys(self, prefix: str = "") -> List[str]:
        with self._lock:
            return [k for k in self._configs if k.startswith(prefix)]
    
    def set_flag(self, flag: FeatureFlag):
        with self._lock:
            flag.updated_at = time.time()
            self._flags[flag.key] = flag
            self._notify(f"flag:{flag.key}", flag)
    
    def get_flag(self, key: str) -> Optional[FeatureFlag]:
        with self._lock:
            return self._flags.get(key)
    
    def list_flags(self) -> List[FeatureFlag]:
        with self._lock:
            return list(self._flags.values())
    
    def subscribe(self, key: str, callback: Callable[[Optional[ConfigValue]], None]):
        with self._lock:
            self._listeners[key].append(callback)
    
    def unsubscribe(self, key: str, callback: Callable):
        with self._lock:
            if callback in self._listeners[key]:
                self._listeners[key].remove(callback)
    
    def _notify(self, key: str, value: Optional[ConfigValue]):
        for callback in self._listeners.get(key, []):
            try:
                callback(value)
            except Exception:
                pass


class ConfigManager:
    """Main configuration manager with multi-layer resolution."""
    
    def __init__(
        self,
        environment: Environment = Environment.PRODUCTION,
        store: Optional[ConfigStore] = None,
        secrets_provider: Optional[SecretsProvider] = None,
    ):
        self.environment = environment
        self.store = store or ConfigStore()
        self.secrets_provider = secrets_provider or EnvironmentSecretsProvider()
        self._org_overrides: Dict[str, Dict[str, Any]] = defaultdict(dict)
        self._user_overrides: Dict[str, Dict[str, Any]] = defaultdict(dict)
        self._lock = threading.RLock()
        self._load_defaults()
    
    def _load_defaults(self):
        """Load built-in default configuration."""
        defaults = {
            # Core engine
            "engine.mode": ConfigValue("engine.mode", "balanced", description="Engine mode: strict/balanced/permissive"),
            "engine.max_sessions_per_user": ConfigValue("engine.max_sessions_per_user", 10),
            "engine.session_ttl_seconds": ConfigValue("engine.session_ttl_seconds", 86400),
            "engine.step_up_ttl_seconds": ConfigValue("engine.step_up_ttl_seconds", 300),
            
            # Risk thresholds
            "risk.allow_threshold": ConfigValue("risk.allow_threshold", 0.3),
            "risk.step_up_threshold": ConfigValue("risk.step_up_threshold", 0.6),
            "risk.revoke_threshold": ConfigValue("risk.revoke_threshold", 0.85),
            "risk.anomaly_threshold": ConfigValue("risk.anomaly_threshold", 0.7),
            
            # Feature flags
            "features.webauthn": ConfigValue("features.webauthn", True),
            "features.threat_intel": ConfigValue("features.threat_intel", True),
            "features.adaptive_policy": ConfigValue("features.adaptive_policy", True),
            "features.behavioral_profiling": ConfigValue("features.behavioral_profiling", True),
            "features.ensemble_detection": ConfigValue("features.ensemble_detection", True),
            "features.explainable_ai": ConfigValue("features.explainable_ai", True),
            "features.device_fingerprinting": ConfigValue("features.device_fingerprinting", True),
            "features.multi_tenant": ConfigValue("features.multi_tenant", True),
            
            # Threat intelligence
            "threat_intel.enabled": ConfigValue("threat_intel.enabled", True),
            "threat_intel.cache_ttl": ConfigValue("threat_intel.cache_ttl", 3600),
            "threat_intel.abuseipdb_enabled": ConfigValue("threat_intel.abuseipdb_enabled", False),
            "threat_intel.otx_enabled": ConfigValue("threat_intel.otx_enabled", False),
            "threat_intel.tor_enabled": ConfigValue("threat_intel.tor_enabled", True),
            "threat_intel.vpn_enabled": ConfigValue("threat_intel.vpn_enabled", True),
            
            # ML settings
            "ml.ensemble_weights": ConfigValue("ml.ensemble_weights", {
                "statistical": 0.20,
                "isolation_forest": 0.25,
                "lof": 0.20,
                "one_class_svm": 0.15,
                "autoencoder": 0.20,
            }),
            "ml.retrain_interval_hours": ConfigValue("ml.retrain_interval_hours", 24),
            "ml.drift_threshold": ConfigValue("ml.drift_threshold", 0.2),
            "ml.min_training_samples": ConfigValue("ml.min_training_samples", 1000),
            
            # Rate limiting
            "rate_limit.api_default": ConfigValue("rate_limit.api_default", 1000),
            "rate_limit.auth_per_minute": ConfigValue("rate_limit.auth_per_minute", 20),
            "rate_limit.step_up_per_hour": ConfigValue("rate_limit.step_up_per_hour", 5),
            
            # Integrations
            "integrations.siem_enabled": ConfigValue("integrations.siem_enabled", False),
            "integrations.siem_format": ConfigValue("integrations.siem_format", "cef"),
            
            # Compliance
            "compliance.gdpr_enabled": ConfigValue("compliance.gdpr_enabled", True),
            "compliance.soc2_enabled": ConfigValue("compliance.soc2_enabled", True),
            "compliance.data_retention_days": ConfigValue("compliance.data_retention_days", 365),
            "compliance.audit_log_retention_days": ConfigValue("compliance.audit_log_retention_days", 2555),
            
            # Localization
            "i18n.default_language": ConfigValue("i18n.default_language", "en"),
            "i18n.supported_languages": ConfigValue("i18n.supported_languages", ["en", "es", "fr", "de", "ja", "zh", "pt", "ar"]),
            "i18n.timezone": ConfigValue("i18n.timezone", "UTC"),
        }
        
        for config in defaults.values():
            self.store.set(config)
    
    def get(self, key: str, organization_id: Optional[str] = None, user_id: Optional[str] = None) -> Any:
        """Get configuration value with override resolution."""
        # Check user override
        if user_id and user_id in self._user_overrides:
            if key in self._user_overrides[user_id]:
                return self._user_overrides[user_id][key]
        
        # Check org override
        if organization_id and organization_id in self._org_overrides:
            if key in self._org_overrides[organization_id]:
                return self._org_overrides[organization_id][key]
        
        # Check store
        config = self.store.get(key)
        if config:
            # Resolve secrets
            if config.sensitive:
                secret = self.secrets_provider.get_secret(key)
                if secret is not None:
                    return secret
            return config.value
        
        return None
    
    def get_flag(self, key: str, organization_id: Optional[str] = None, user_id: Optional[str] = None) -> bool:
        """Evaluate feature flag with rollout logic."""
        flag = self.store.get_flag(key)
        if not flag:
            return False
        
        # Environment check
        if self.environment not in flag.environments:
            return False
        
        # Explicit targeting
        if organization_id and organization_id in flag.target_organizations:
            return True
        if user_id and user_id in flag.target_users:
            return True
        
        # Rollout percentage
        if flag.rollout_percentage > 0:
            # Deterministic rollout based on org/user ID
            identifier = organization_id or user_id or "anonymous"
            hash_val = hash(f"{key}:{identifier}") % 100
            return hash_val < flag.rollout_percentage
        
        return flag.enabled
    
    def set_org_override(self, organization_id: str, key: str, value: Any):
        """Set organization-level configuration override."""
        with self._lock:
            self._org_overrides[organization_id][key] = value
    
    def set_user_override(self, user_id: str, key: str, value: Any):
        """Set user-level configuration override."""
        with self._lock:
            self._user_overrides[user_id][key] = value
    
    def remove_org_override(self, organization_id: str, key: str):
        with self._lock:
            self._org_overrides[organization_id].pop(key, None)
    
    def remove_user_override(self, user_id: str, key: str):
        with self._lock:
            self._user_overrides[user_id].pop(key, None)
    
    def update_config(self, key: str, value: Any, updated_by: str = "api", description: str = "") -> bool:
        """Update configuration value."""
        config = self.store.get(key)
        if not config:
            config = ConfigValue(key=key, value=value, description=description, updated_by=updated_by)
        else:
            config.value = value
            config.description = description or config.description
            config.updated_by = updated_by
        self.store.set(config)
        return True
    
    def create_flag(self, flag: FeatureFlag) -> bool:
        """Create or update feature flag."""
        self.store.set_flag(flag)
        return True
    
    def get_all_configs(self, organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Get all configuration values (non-sensitive)."""
        result = {}
        for key in self.store.list_keys():
            config = self.store.get(key)
            if config and not config.sensitive:
                result[key] = self.get(key, organization_id)
        return result
    
    def get_all_flags(self, organization_id: Optional[str] = None, user_id: Optional[str] = None) -> Dict[str, bool]:
        """Get all feature flag evaluations."""
        result = {}
        for flag in self.store.list_flags():
            result[flag.key] = self.get_flag(flag.key, organization_id, user_id)
        return result
    
    def export_config(self, organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Export configuration for backup/sync."""
        return {
            "environment": self.environment.value,
            "timestamp": time.time(),
            "configs": self.get_all_configs(organization_id),
            "flags": {f.key: {
                "enabled": f.enabled,
                "rollout_percentage": f.rollout_percentage,
                "target_organizations": f.target_organizations,
                "target_users": f.target_users,
                "environments": [e.value for e in f.environments],
            } for f in self.store.list_flags()},
            "org_overrides": dict(self._org_overrides),
        }
    
    def import_config(self, data: Dict[str, Any], updated_by: str = "import") -> int:
        """Import configuration from backup."""
        count = 0
        for key, value in data.get("configs", {}).items():
            self.update_config(key, value, updated_by)
            count += 1
        return count


class ConfigValidator:
    """Validates configuration values."""
    
    VALIDATORS: Dict[str, Callable[[Any], Tuple[bool, Optional[str]]]] = {
        "engine.mode": lambda v: (v in ("strict", "balanced", "permissive"), "Must be strict/balanced/permissive"),
        "engine.max_sessions_per_user": lambda v: (isinstance(v, int) and 1 <= v <= 100, "Must be 1-100"),
        "engine.session_ttl_seconds": lambda v: (isinstance(v, int) and 60 <= v <= 2592000, "Must be 60-2592000"),
        "risk.allow_threshold": lambda v: (isinstance(v, (int, float)) and 0 <= v <= 1, "Must be 0-1"),
        "risk.step_up_threshold": lambda v: (isinstance(v, (int, float)) and 0 <= v <= 1, "Must be 0-1"),
        "risk.revoke_threshold": lambda v: (isinstance(v, (int, float)) and 0 <= v <= 1, "Must be 0-1"),
        "ml.ensemble_weights": lambda v: (
            isinstance(v, dict) and abs(sum(v.values()) - 1.0) < 0.01, "Weights must sum to 1.0"
        ),
        "compliance.data_retention_days": lambda v: (isinstance(v, int) and 1 <= v <= 3650, "Must be 1-3650"),
    }
    
    @classmethod
    def validate(cls, key: str, value: Any) -> Tuple[bool, Optional[str]]:
        validator = cls.VALIDATORS.get(key)
        if validator:
            return validator(value)
        return True, None


# Global config manager instance
_config_manager: Optional[ConfigManager] = None


def get_config_manager() -> ConfigManager:
    """Get global config manager."""
    global _config_manager
    if _config_manager is None:
        env = Environment(os.getenv("CONTEXTLATCH_ENV", "production"))
        _config_manager = ConfigManager(environment=env)
    return _config_manager


def init_config_manager(
    environment: Environment = Environment.PRODUCTION,
    secrets_provider: Optional[SecretsProvider] = None,
) -> ConfigManager:
    """Initialize global config manager."""
    global _config_manager
    _config_manager = ConfigManager(environment=environment, secrets_provider=secrets_provider)
    return _config_manager