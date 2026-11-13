"""ContextLatch — Enterprise Session Security & Continuous Authentication.

International-grade session defense with:
- WebAuthn/Passkey cryptographic device binding
- Multi-tenant organizations with RBAC
- ML ensemble anomaly detection (5 models)
- Behavioral profiling & adaptive baselines
- Threat intelligence (AbuseIPDB, OTX, Tor, VPN)
- Adaptive policies with contextual bandits
- Explainable AI (SHAP, counterfactuals)
- Device fingerprinting (JA3/JA4, Canvas, Audio, Biometrics)
- SIEM/SOAR integrations (Splunk, Elastic, PagerDuty, Slack, Teams, Jira)
- GDPR/SOC2/ISO27001 compliance & audit
- Feature flags, AutoML, Analytics dashboards
"""

import os
import secrets
from typing import Any, Optional

# Core adapters
try:
    from .adapters.base import BaseSessionLockAdapter
    from .adapters.flask import FlaskSessionLock, SessionLock, ContextLatch
    from .adapters.fastapi import FastAPISessionLock
except ImportError:
    BaseSessionLockAdapter = None
    FlaskSessionLock = None
    SessionLock = None
    ContextLatch = None
    FastAPISessionLock = None

# Core evidence & policy
try:
    from .core.collector import EvidenceCollector
    from .core.evidence import (
        EvidenceItem,
        ProvenanceCategory,
        SignalContext,
        ValidationStatus,
    )
    from .core.policy import (
        Decision,
        DecisionResult,
        EvidenceAwarePolicyEngine,
        PolicyConfig,
        ReasonCode,
        RiskTier,
    )
    from .core.sensitivity import ActionSensitivity, parse_sensitivity
except ImportError:
    EvidenceCollector = None
    EvidenceItem = None
    ProvenanceCategory = None
    SignalContext = None
    ValidationStatus = None
    Decision = None
    DecisionResult = None
    EvidenceAwarePolicyEngine = None
    PolicyConfig = None
    ReasonCode = None
    RiskTier = None
    ActionSensitivity = None
    parse_sensitivity = None

# Storage
from .storage import InMemorySessionStore, SQLiteSessionStore

# Advanced modules
from .webauthn import (
    WebAuthnManager,
    RegisteredCredential as WebAuthnCredential,
    RegistrationChallenge,
    AuthenticationChallenge,
    WebAuthnResult,
    PublicKeyCredentialDescriptor,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialParameters,
    AuthenticatorAttachment,
    UserVerificationRequirement,
    COSEKey,
)

from .multitenant import (
    Organization,
    OrganizationMember,
    Role,
    Permission,
    ROLE_PERMISSIONS,
    APIKey,
    APIKeyRole,
    Invitation,
    OrganizationStore,
)

from .device_fingerprint import (
    DeviceFingerprinter,
    DeviceFingerprint,
    FingerprintComponents,
    compute_ja3,
    compute_ja4,
    canvas_fingerprint,
    audio_fingerprint,
)

from .ml.behavioral_profiler import (
    BehavioralProfiler,
    UserProfile,
    SessionFeatures,
    create_profiler,
)

from .threat_intel import (
    ThreatIntelligenceEngine,
    ThreatIntelConfig,
    ThreatFinding,
    ThreatSource,
    create_threat_intel,
)

from .adaptive_policy import (
    AdaptivePolicyEngine,
    PolicyContext,
    BanditArm,
    ThompsonSamplingBandit,
    create_adaptive_policy,
)

from .ensemble_detector import (
    EnsembleAnomalyDetector,
    EnsembleConfig,
    ModelType,
    StatisticalDetector,
    IsolationForestDetector,
    LOFDetector,
    OneClassSVMDetector,
    AutoencoderDetector,
    create_ensemble_detector,
)

from .explainable_ai import (
    Explainer,
    FeatureImportance,
    CounterfactualExplanation,
    NaturalLanguageSummary,
    create_explainer,
)

from .automl import (
    AutoMLPipeline,
    ModelValidator,
    ModelType as AutoMLModelType,
    TrainingConfig,
    ModelMetrics,
    DriftReport,
    create_automl_pipeline,
)

from .analytics_api import (
    AnalyticsEngine,
    AnalyticsAPI,
    AnalyticsQuery,
    TimeSeriesPoint,
    create_analytics_engine,
)

from .integrations import (
    IntegrationManager,
    SecurityEvent,
    EventCategory,
    EventSeverity,
    WebhookIntegration,
    SplunkIntegration,
    ElasticIntegration,
    PagerDutyIntegration,
    SlackIntegration,
    TeamsIntegration,
    JiraIntegration,
    create_integration_manager,
)

from .config import (
    ConfigManager,
    ConfigStore,
    FeatureFlag,
    ConfigValue,
    Environment,
    ConfigScope,
    SecretsProvider,
    EnvironmentSecretsProvider,
    get_config_manager,
    init_config_manager,
)

from .compliance import (
    ComplianceEngine,
    DataSubject,
    ConsentRecord,
    AuditLogEntry,
    DataSubjectRequest,
    BreachRecord,
    Regulation,
    DataCategory,
    LegalBasis,
    AuditAction,
    DataProtectionImpactAssessment,
    create_compliance_engine,
)


def load_or_create_local_secret_key(path: str, environment_variable: str) -> str:
    """Load or create a mode-0600 secret key for a local application."""
    configured = os.environ.get(environment_variable)
    if configured:
        return configured

    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        with open(path, "r", encoding="ascii") as secret_file:
            key = secret_file.read().strip()
        if not key:
            raise ValueError("The local secret-key file is empty: " + path)
        return key

    key = secrets.token_hex(32)
    try:
        os.write(descriptor, key.encode("ascii"))
    finally:
        os.close(descriptor)
    return key


__all__ = [
    # Primary Adapters
    "BaseSessionLockAdapter",
    "FlaskSessionLock",
    "SessionLock",
    "ContextLatch",
    "FastAPISessionLock",
    # Storage
    "SQLiteSessionStore",
    "InMemorySessionStore",
    # Core Evidence & Policy
    "ActionSensitivity",
    "parse_sensitivity",
    "ProvenanceCategory",
    "ValidationStatus",
    "EvidenceItem",
    "SignalContext",
    "Decision",
    "RiskTier",
    "ReasonCode",
    "PolicyConfig",
    "DecisionResult",
    "EvidenceAwarePolicyEngine",
    "EvidenceCollector",
    # WebAuthn / Passkeys
    "WebAuthnManager",
    "WebAuthnCredential",
    "register_webauthn_credential",
    "authenticate_webauthn_credential",
    # Multi-tenant
    "OrganizationManager",
    "Organization",
    "APIKey",
    "APIKeyRole",
    "Invitation",
    "create_organization",
    "get_organization",
    # Device Fingerprinting
    "DeviceFingerprinter",
    "DeviceFingerprint",
    "FingerprintComponents",
    "compute_ja3",
    "compute_ja4",
    "canvas_fingerprint",
    "audio_fingerprint",
    # Behavioral Profiling
    "BehavioralProfiler",
    "UserProfile",
    "SessionFeatures",
    "create_profiler",
    # Threat Intelligence
    "ThreatIntelligenceEngine",
    "ThreatIntelConfig",
    "ThreatFinding",
    "ThreatSource",
    "create_threat_intel",
    # Adaptive Policy
    "AdaptivePolicyEngine",
    "PolicyContext",
    "BanditArm",
    "ThompsonSamplingBandit",
    "create_adaptive_policy",
    # Ensemble Detection
    "EnsembleAnomalyDetector",
    "EnsembleConfig",
    "ModelType",
    "StatisticalDetector",
    "IsolationForestDetector",
    "LOFDetector",
    "OneClassSVMDetector",
    "AutoencoderDetector",
    "create_ensemble_detector",
    # Explainable AI
    "Explainer",
    "FeatureImportance",
    "CounterfactualExplanation",
    "NaturalLanguageSummary",
    "create_explainer",
    # AutoML
    "AutoMLPipeline",
    "ModelValidator",
    "AutoMLModelType",
    "TrainingConfig",
    "ModelMetrics",
    "DriftReport",
    "create_automl_pipeline",
    # Analytics
    "AnalyticsEngine",
    "AnalyticsAPI",
    "AnalyticsQuery",
    "TimeSeriesPoint",
    "create_analytics_engine",
    # Integrations
    "IntegrationManager",
    "SecurityEvent",
    "EventCategory",
    "EventSeverity",
    "WebhookIntegration",
    "SplunkIntegration",
    "ElasticIntegration",
    "PagerDutyIntegration",
    "SlackIntegration",
    "TeamsIntegration",
    "JiraIntegration",
    "create_integration_manager",
    # Configuration
    "ConfigManager",
    "ConfigStore",
    "FeatureFlag",
    "ConfigValue",
    "Environment",
    "ConfigScope",
    "SecretsProvider",
    "EnvironmentSecretsProvider",
    "get_config_manager",
    "init_config_manager",
    # Compliance
    "ComplianceEngine",
    "DataSubject",
    "ConsentRecord",
    "AuditLogEntry",
    "DataSubjectRequest",
    "BreachRecord",
    "Regulation",
    "DataCategory",
    "LegalBasis",
    "AuditAction",
    "DataProtectionImpactAssessment",
    "create_compliance_engine",
    # Utilities
    "load_or_create_local_secret_key",
]

__version__ = "2.0.0"
__codename__ = "ContextLatch"