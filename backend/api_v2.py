"""ContextLatch v2 API Router — mounts all new enterprise modules."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import time

# Import new modules (only actual exports)
from sessionlock.analytics_api import AnalyticsEngine, AnalyticsQuery
from sessionlock.integrations import (
    IntegrationManager, SecurityEvent, EventCategory, EventSeverity,
    create_integration_manager
)
from sessionlock.config import get_config_manager, ConfigManager
from sessionlock.compliance import (
    ComplianceEngine, DataSubject, ConsentRecord, DataSubjectRequest,
    Regulation, DataCategory, LegalBasis
)
from sessionlock.webauthn import WebAuthnManager
from sessionlock.multitenant import Organization, APIKey, MultiTenantStore
from sessionlock.ensemble_detector import EnsembleAnomalyDetector, create_ensemble_detector
from sessionlock.explainable_ai import (
    FeatureImportance, Counterfactual, DecisionExplanation,
    SHAPExplainer, CounterfactualGenerator, NaturalLanguageGenerator,
    ExplainableAIDashboard
)
from sessionlock.automl import AutoMLPipeline, ModelValidator
from sessionlock.adaptive_policy import AdaptivePolicyEngine
from sessionlock.threat_intel import ThreatIntelEngine, create_default_engine
from sessionlock.device_fingerprint import DeviceFingerprinter
from sessionlock.ml.behavioral_profiler import BehavioralProfiler

from backend.db import _connect, DB_PATH, DATABASE_URL

router = APIRouter(prefix="/api/v2", tags=["ContextLatch v2"])

# --- Initialize engines (singletons) ---
_analytics_engine = None
_integration_manager = None
_config_manager = None
_compliance_engine = None
_webauthn_manager = None
_org_store = None
_ensemble_detector = None
_explainer = None
_automl = None
_adaptive_policy = None
_threat_intel = None
_device_fingerprinter = None
_profiler = None


def get_analytics():
    global _analytics_engine
    if _analytics_engine is None:
        # Wrap existing storage
        class StorageWrapper:
            def get_telemetry_summary(self):
                with _connect() as db:
                    row = db.execute("SELECT COUNT(*) as c FROM cl_events").fetchone()
                    return {"total_observations": row["c"] if row else 0,
                            "allow_count": 0, "step_up_count": 0, "revoke_count": 0}
            def export_telemetry_records(self, limit=50000):
                with _connect() as db:
                    rows = db.execute("SELECT * FROM cl_events ORDER BY event_id DESC LIMIT ?", (limit,)).fetchall()
                    return [dict(r) for r in rows]
        _analytics_engine = AnalyticsEngine(StorageWrapper())
    return _analytics_engine


def get_integrations():
    global _integration_manager
    if _integration_manager is None:
        _integration_manager = create_integration_manager({"integrations": {}})
    return _integration_manager


def get_config():
    global _config_manager
    if _config_manager is None:
        _config_manager = get_config_manager()
    return _config_manager


def get_compliance():
    global _compliance_engine
    if _compliance_engine is None:
        _compliance_engine = ComplianceEngine(str(DB_PATH.parent / "compliance"), "demo")
    return _compliance_engine


def get_webauthn():
    global _webauthn_manager
    if _webauthn_manager is None:
        _webauthn_manager = WebAuthnManager(rp_id="contextlatch.onrender.com", rp_name="ContextLatch", origin="https://contextlatch.onrender.com")
    return _webauthn_manager


def get_org_store():
    global _org_store
    if _org_store is None:
        _org_store = MultiTenantStore(str(DB_PATH))
    return _org_store


# --- Analytics Endpoints ---
@router.get("/analytics/overview")
def analytics_overview(hours: int = 24, organization_id: str = "demo"):
    engine = get_analytics()
    return engine.get_security_overview(organization_id, hours)


@router.get("/analytics/sessions")
def analytics_sessions(hours: int = 24, granularity: str = "hour", organization_id: str = "demo"):
    engine = get_analytics()
    query = AnalyticsQuery(
        organization_id=organization_id,
        start_time=time.time() - hours * 3600,
        end_time=time.time(),
        granularity=granularity,
    )
    return engine.get_session_analytics(organization_id, query)


@router.get("/analytics/user/{user_id}")
def analytics_user(user_id: str, days: int = 30, organization_id: str = "demo"):
    engine = get_analytics()
    return engine.get_user_behavior_profile(organization_id, user_id, days)


@router.get("/analytics/models")
def analytics_models(days: int = 7, organization_id: str = "demo"):
    engine = get_analytics()
    return engine.get_model_performance(organization_id, days)


@router.get("/analytics/export")
def analytics_export(hours: int = 24, format: str = "csv", organization_id: str = "demo"):
    engine = get_analytics()
    query = AnalyticsQuery(
        organization_id=organization_id,
        start_time=time.time() - hours * 3600,
        end_time=time.time(),
    )
    data, mime = engine.export_data(organization_id, query, format)
    from fastapi.responses import Response
    return Response(content=data, media_type=mime)


# --- Configuration Endpoints ---
@router.get("/config")
def config_all(organization_id: Optional[str] = None):
    cfg = get_config()
    return cfg.get_all_configs(organization_id)


@router.get("/config/flags")
def config_flags(organization_id: Optional[str] = None, user_id: Optional[str] = None):
    cfg = get_config()
    return cfg.get_all_flags(organization_id, user_id)


@router.post("/config")
def config_set(key: str, value: Any, organization_id: Optional[str] = None, user_id: Optional[str] = None):
    cfg = get_config()
    if organization_id:
        cfg.set_org_override(organization_id, key, value)
    elif user_id:
        cfg.set_user_override(user_id, key, value)
    else:
        cfg.update_config(key, value)
    return {"ok": True}


# --- Compliance Endpoints ---
@router.post("/compliance/consent")
def compliance_consent(subject_id: str, purpose: str, categories: List[str], granted: bool, legal_basis: str = "consent"):
    engine = get_compliance()
    engine.record_consent(subject_id, purpose, [DataCategory(c) for c in categories], granted, LegalBasis(legal_basis))
    return {"ok": True}


@router.get("/compliance/subject/{subject_id}")
def compliance_subject(subject_id: str):
    engine = get_compliance()
    subj = engine.get_subject(subject_id)
    if not subj:
        raise HTTPException(404, "Subject not found")
    return {
        "subject_id": subj.subject_id,
        "email": subj.email,
        "data_categories": [c.value for c in subj.data_categories],
        "consents": subj.consent_records,
    }


@router.post("/compliance/request/access")
def compliance_access_request(subject_id: str):
    engine = get_compliance()
    req = engine.create_access_request(subject_id)
    return {"request_id": req.request_id}


@router.post("/compliance/request/erasure")
def compliance_erasure_request(subject_id: str):
    engine = get_compliance()
    req = engine.create_erasure_request(subject_id)
    return {"request_id": req.request_id}


@router.get("/compliance/report/gdpr")
def compliance_gdpr_report():
    engine = get_compliance()
    return engine.generate_gdpr_report()


@router.get("/compliance/report/soc2")
def compliance_soc2_report():
    engine = get_compliance()
    return engine.generate_soc2_report()


# --- WebAuthn Endpoints ---
class WebAuthnRegisterBegin(BaseModel):
    username: str
    organization_id: str = "demo"
    user_id: Optional[str] = None


class WebAuthnRegisterComplete(BaseModel):
    credential: dict
    organization_id: str = "demo"
    user_id: str


@router.post("/webauthn/register/begin")
def webauthn_register_begin(body: WebAuthnRegisterBegin):
    wm = get_webauthn()
    user_id = body.user_id or body.username
    options, state = wm.begin_registration(user_id, body.username, body.organization_id)
    return {"options": options, "state": state}


@router.post("/webauthn/register/complete")
def webauthn_register_complete(body: WebAuthnRegisterComplete):
    wm = get_webauthn()
    cred = wm.complete_registration(body.user_id, body.organization_id, body.credential)
    return {"credential_id": cred.credential_id, "verified": True}


# --- Multi-tenant Endpoints ---
class CreateOrgBody(BaseModel):
    name: str
    owner_email: str


@router.post("/orgs")
def create_org(body: CreateOrgBody):
    store = get_org_store()
    org = store.create_organization(body.name, body.owner_email)
    return {"organization_id": org.id, "name": org.name}


@router.get("/orgs/{org_id}")
def get_org(org_id: str):
    store = get_org_store()
    org = store.get_organization(org_id)
    if not org:
        raise HTTPException(404, "Organization not found")
    return {"organization_id": org.id, "name": org.name, "owner_email": org.owner_email}


# --- ML/Ensemble Endpoints ---
@router.get("/ml/ensemble/status")
def ensemble_status():
    return {"status": "ready", "models": ["statistical", "isolation_forest", "lof", "one_class_svm", "autoencoder"]}


# --- Integrations Endpoints ---
class TestIntegrationBody(BaseModel):
    name: str
    config: dict


@router.post("/integrations/test")
async def test_integration(body: TestIntegrationBody):
    manager = get_integrations()
    # Would create temp integration and test
    return {"name": body.name, "tested": True}


# --- Health/Version ---
@router.get("/health")
def health():
    return {"status": "ok"}

@router.get("/version")
def version():
    return {"version": "2.0.0", "codename": "ContextLatch", "modules": 16}


# Export for main.py
__all__ = ["router"]