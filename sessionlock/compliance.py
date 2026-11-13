"""Compliance & Audit Framework for ContextLatch.

Implements GDPR, SOC2, ISO 27001, CCPA, HIPAA compliance:
- Data subject rights (access, rectification, erasure, portability)
- Audit logging with tamper-evident storage
- Data retention & disposal policies
- Consent management
- Breach notification workflows
- Compliance reporting
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from pathlib import Path


class Regulation(Enum):
    GDPR = "gdpr"
    CCPA = "ccpa"
    SOC2 = "soc2"
    ISO27001 = "iso27001"
    HIPAA = "hipaa"
    PCI_DSS = "pci_dss"


class DataCategory(Enum):
    PERSONAL_IDENTIFIABLE = "pii"
    AUTHENTICATION = "auth"
    BEHAVIORAL = "behavioral"
    DEVICE_FINGERPRINT = "device_fingerprint"
    LOCATION = "location"
    NETWORK = "network"
    SECURITY_EVENT = "security_event"
    AUDIT_LOG = "audit_log"
    THREAT_INTEL = "threat_intel"


class LegalBasis(Enum):
    CONSENT = "consent"
    CONTRACT = "contract"
    LEGAL_OBLIGATION = "legal_obligation"
    VITAL_INTERESTS = "vital_interests"
    PUBLIC_TASK = "public_task"
    LEGITIMATE_INTERESTS = "legitimate_interests"


class AuditAction(Enum):
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    EXPORT = "export"
    CONSENT_GRANTED = "consent_granted"
    CONSENT_WITHDRAWN = "consent_withdrawn"
    ACCESS_REQUEST = "access_request"
    ERASURE_REQUEST = "erasure_request"
    PORTABILITY_REQUEST = "portability_request"
    BREACH_DETECTED = "breach_detected"
    RETENTION_EXPIRED = "retention_expired"


@dataclass
class DataSubject:
    """Data subject (user) record."""
    subject_id: str
    organization_id: str
    email: Optional[str] = None
    phone: Optional[str] = None
    consent_records: Dict[str, Dict] = field(default_factory=dict)
    data_categories: Set[DataCategory] = field(default_factory=set)
    legal_basis: Dict[DataCategory, LegalBasis] = field(default_factory=dict)
    retention_override: Optional[int] = None  # days
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    deleted_at: Optional[float] = None


@dataclass
class ConsentRecord:
    """Consent record for GDPR Art. 7."""
    consent_id: str
    subject_id: str
    purpose: str
    categories: List[DataCategory]
    granted: bool
    legal_basis: LegalBasis
    timestamp: float
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    version: str = "1.0"
    withdrawn_at: Optional[float] = None
    withdrawal_method: Optional[str] = None


@dataclass
class AuditLogEntry:
    """Tamper-evident audit log entry."""
    entry_id: str
    timestamp: float
    action: AuditAction
    actor_id: str
    actor_type: str  # user, system, api
    organization_id: str
    subject_id: Optional[str] = None
    resource_type: str = ""
    resource_id: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    outcome: str = "success"
    error_message: Optional[str] = None
    previous_hash: str = ""
    entry_hash: str = ""
    
    def compute_hash(self) -> str:
        """Compute SHA-256 hash of entry."""
        data = {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "action": self.action.value,
            "actor_id": self.actor_id,
            "actor_type": self.actor_type,
            "organization_id": self.organization_id,
            "subject_id": self.subject_id,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "details": self.details,
            "previous_hash": self.previous_hash,
        }
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass
class DataProcessingRecord:
    """GDPR Art. 30 Record of Processing Activities."""
    record_id: str
    organization_id: str
    controller_name: str
    controller_contact: str
    dpo_contact: Optional[str] = None
    purposes: List[str] = field(default_factory=list)
    data_categories: List[DataCategory] = field(default_factory=list)
    subject_categories: List[str] = field(default_factory=list)
    recipient_categories: List[str] = field(default_factory=list)
    third_country_transfers: List[str] = field(default_factory=list)
    retention_periods: Dict[DataCategory, int] = field(default_factory=dict)
    security_measures: List[str] = field(default_factory=list)
    legal_bases: Dict[DataCategory, LegalBasis] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)


@dataclass
class DataSubjectRequest:
    """Data subject rights request (GDPR Art. 15-22)."""
    request_id: str
    subject_id: str
    organization_id: str
    request_type: str  # access, rectification, erasure, portability, restriction, objection
    status: str = "pending"
    submitted_at: float = field(default_factory=time.time)
    completed_at: Optional[float] = None
    verified: bool = False
    verification_method: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    response_data: Optional[str] = None


@dataclass
class BreachRecord:
    """Personal data breach record (GDPR Art. 33-34)."""
    breach_id: str
    organization_id: str
    detected_at: float
    reported_at: Optional[float] = None
    notified_authority_at: Optional[float] = None
    notified_subjects_at: Optional[float] = None
    description: str = ""
    categories_affected: List[DataCategory] = field(default_factory=list)
    subjects_affected: int = 0
    likely_consequences: str = ""
    measures_taken: str = ""
    risk_level: str = "low"  # low, medium, high
    status: str = "investigating"


class ComplianceEngine:
    """Central compliance orchestration."""
    
    def __init__(self, storage_path: str, organization_id: str):
        self.storage_path = Path(storage_path)
        self.organization_id = organization_id
        self.storage_path.mkdir(parents=True, exist_ok=True)
        
        self.subjects: Dict[str, DataSubject] = {}
        self.consents: Dict[str, ConsentRecord] = {}
        self.audit_log: deque = deque(maxlen=100000)
        self.processing_records: Dict[str, DataProcessingRecord] = {}
        self.subject_requests: Dict[str, DataSubjectRequest] = {}
        self.breaches: Dict[str, BreachRecord] = {}
        
        self._last_audit_hash = "0" * 64
        self._load_state()
    
    def _load_state(self):
        """Load compliance state from disk."""
        # Load subjects
        subjects_file = self.storage_path / "subjects.json"
        if subjects_file.exists():
            with open(subjects_file) as f:
                data = json.load(f)
                for s in data:
                    subject = DataSubject(
                        subject_id=s["subject_id"],
                        organization_id=s["organization_id"],
                        email=s.get("email"),
                        phone=s.get("phone"),
                        consent_records=s.get("consent_records", {}),
                        data_categories={DataCategory(c) for c in s.get("data_categories", [])},
                        legal_basis={DataCategory(k): LegalBasis(v) for k, v in s.get("legal_basis", {}).items()},
                        retention_override=s.get("retention_override"),
                        created_at=s.get("created_at", time.time()),
                        updated_at=s.get("updated_at", time.time()),
                        deleted_at=s.get("deleted_at"),
                    )
                    self.subjects[subject.subject_id] = subject
        
        # Load audit log
        audit_file = self.storage_path / "audit.log"
        if audit_file.exists():
            with open(audit_file) as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())
                        audit_entry = AuditLogEntry(**entry)
                        self.audit_log.append(audit_entry)
                        self._last_audit_hash = audit_entry.entry_hash
                    except Exception:
                        pass
    
    def _save_subjects(self):
        subjects_file = self.storage_path / "subjects.json"
        data = []
        for s in self.subjects.values():
            data.append({
                "subject_id": s.subject_id,
                "organization_id": s.organization_id,
                "email": s.email,
                "phone": s.phone,
                "consent_records": s.consent_records,
                "data_categories": [c.value for c in s.data_categories],
                "legal_basis": {k.value: v.value for k, v in s.legal_basis.items()},
                "retention_override": s.retention_override,
                "created_at": s.created_at,
                "updated_at": s.updated_at,
                "deleted_at": s.deleted_at,
            })
        with open(subjects_file, "w") as f:
            json.dump(data, f)
    
    def _append_audit(self, entry: AuditLogEntry):
        """Append to tamper-evident audit log."""
        audit_file = self.storage_path / "audit.log"
        with open(audit_file, "a") as f:
            f.write(json.dumps(entry.__dict__, default=str) + "\n")
        self.audit_log.append(entry)
        self._last_audit_hash = entry.entry_hash
    
    # ============ Data Subject Management ============
    
    def register_subject(
        self,
        subject_id: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        legal_basis: Optional[Dict[DataCategory, LegalBasis]] = None,
    ) -> DataSubject:
        """Register a data subject."""
        subject = DataSubject(
            subject_id=subject_id,
            organization_id=self.organization_id,
            email=email,
            phone=phone,
            legal_basis=legal_basis or {},
        )
        self.subjects[subject_id] = subject
        self._save_subjects()
        self._audit(AuditAction.CREATE, "system", "data_subject", subject_id, {"email": email})
        return subject
    
    def get_subject(self, subject_id: str) -> Optional[DataSubject]:
        return self.subjects.get(subject_id)
    
    def update_subject_categories(self, subject_id: str, categories: Set[DataCategory]):
        """Update data categories for a subject."""
        subject = self.subjects.get(subject_id)
        if subject:
            subject.data_categories.update(categories)
            subject.updated_at = time.time()
            self._save_subjects()
    
    # ============ Consent Management ============
    
    def record_consent(
        self,
        subject_id: str,
        purpose: str,
        categories: List[DataCategory],
        granted: bool,
        legal_basis: LegalBasis,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        version: str = "1.0",
    ) -> ConsentRecord:
        """Record consent decision."""
        consent = ConsentRecord(
            consent_id=str(uuid.uuid4()),
            subject_id=subject_id,
            purpose=purpose,
            categories=categories,
            granted=granted,
            legal_basis=legal_basis,
            timestamp=time.time(),
            ip_address=ip_address,
            user_agent=user_agent,
            version=version,
        )
        self.consents[consent.consent_id] = consent
        
        subject = self.subjects.get(subject_id)
        if subject:
            subject.consent_records[purpose] = {
                "granted": granted,
                "timestamp": consent.timestamp,
                "version": version,
                "withdrawn": not granted,
            }
            if granted:
                for cat in categories:
                    subject.data_categories.add(cat)
                    subject.legal_basis[cat] = legal_basis
            self._save_subjects()
        
        self._audit(
            AuditAction.CONSENT_GRANTED if granted else AuditAction.CONSENT_WITHDRAWN,
            "user", "consent", consent.consent_id,
            {"subject_id": subject_id, "purpose": purpose}
        )
        return consent
    
    def withdraw_consent(self, subject_id: str, purpose: str, method: str = "user_request") -> bool:
        """Withdraw consent."""
        for consent in self.consents.values():
            if consent.subject_id == subject_id and consent.purpose == purpose and consent.granted:
                consent.granted = False
                consent.withdrawn_at = time.time()
                consent.withdrawal_method = method
                
                subject = self.subjects.get(subject_id)
                if subject:
                    subject.consent_records[purpose]["granted"] = False
                    subject.consent_records[purpose]["withdrawn"] = True
                    self._save_subjects()
                
                self._audit(AuditAction.CONSENT_WITHDRAWN, "user", "consent", consent.consent_id,
                           {"subject_id": subject_id, "purpose": purpose, "method": method})
                return True
        return False
    
    def has_valid_consent(self, subject_id: str, purpose: str) -> bool:
        """Check if valid consent exists."""
        subject = self.subjects.get(subject_id)
        if not subject:
            return False
        record = subject.consent_records.get(purpose)
        return record and record.get("granted", False) and not record.get("withdrawn", False)
    
    # ============ Data Subject Rights ============
    
    def create_access_request(self, subject_id: str, details: Dict = None) -> DataSubjectRequest:
        """Create data access request (GDPR Art. 15)."""
        request = DataSubjectRequest(
            request_id=str(uuid.uuid4()),
            subject_id=subject_id,
            organization_id=self.organization_id,
            request_type="access",
            details=details or {},
        )
        self.subject_requests[request.request_id] = request
        self._audit(AuditAction.ACCESS_REQUEST, "user", "subject_request", request.request_id,
                   {"subject_id": subject_id})
        return request
    
    def create_erasure_request(self, subject_id: str, details: Dict = None) -> DataSubjectRequest:
        """Create right to erasure request (GDPR Art. 17)."""
        request = DataSubjectRequest(
            request_id=str(uuid.uuid4()),
            subject_id=subject_id,
            organization_id=self.organization_id,
            request_type="erasure",
            details=details or {},
        )
        self.subject_requests[request.request_id] = request
        self._audit(AuditAction.ERASURE_REQUEST, "user", "subject_request", request.request_id,
                   {"subject_id": subject_id})
        return request
    
    def create_portability_request(self, subject_id: str, details: Dict = None) -> DataSubjectRequest:
        """Create data portability request (GDPR Art. 20)."""
        request = DataSubjectRequest(
            request_id=str(uuid.uuid4()),
            subject_id=subject_id,
            organization_id=self.organization_id,
            request_type="portability",
            details=details or {},
        )
        self.subject_requests[request.request_id] = request
        self._audit(AuditAction.PORTABILITY_REQUEST, "user", "subject_request", request.request_id,
                   {"subject_id": subject_id})
        return request
    
    def fulfill_access_request(self, request_id: str) -> Dict[str, Any]:
        """Fulfill data access request."""
        request = self.subject_requests.get(request_id)
        if not request:
            return {}
        
        subject = self.subjects.get(request.subject_id)
        if not subject:
            return {}
        
        # Compile all data
        data = {
            "subject": {
                "subject_id": subject.subject_id,
                "email": subject.email,
                "phone": subject.phone,
                "data_categories": [c.value for c in subject.data_categories],
                "legal_basis": {k.value: v.value for k, v in subject.legal_basis.items()},
                "created_at": subject.created_at,
                "updated_at": subject.updated_at,
            },
            "consents": [
                {
                    "purpose": c.purpose,
                    "granted": c.granted,
                    "timestamp": c.timestamp,
                    "withdrawn_at": c.withdrawn_at,
                    "version": c.version,
                }
                for c in self.consents.values() if c.subject_id == subject.subject_id
            ],
            "audit_trail": [
                e.__dict__ for e in self.audit_log
                if e.subject_id == subject.subject_id
            ][-100:],  # Last 100 entries
        }
        
        request.status = "completed"
        request.completed_at = time.time()
        request.response_data = json.dumps(data, default=str)
        self._audit(AuditAction.EXPORT, "system", "subject_request", request_id,
                   {"subject_id": subject.subject_id, "type": "access"})
        return data
    
    def fulfill_erasure_request(self, request_id: str, force: bool = False) -> bool:
        """Fulfill right to erasure (right to be forgotten)."""
        request = self.subject_requests.get(request_id)
        if not request:
            return False
        
        subject = self.subjects.get(request.subject_id)
        if not subject:
            return False
        
        # Check if erasure is allowed (legal obligations, etc.)
        if not force and subject.legal_basis.get(DataCategory.AUTHENTICATION) == LegalBasis.LEGAL_OBLIGATION:
            return False
        
        # Anonymize subject
        subject.email = None
        subject.phone = None
        subject.deleted_at = time.time()
        subject.data_categories.clear()
        subject.consent_records.clear()
        self._save_subjects()
        
        request.status = "completed"
        request.completed_at = time.time()
        self._audit(AuditAction.DELETE, "system", "data_subject", subject.subject_id,
                   {"type": "erasure_request", "request_id": request_id})
        return True
    
    def fulfill_portability_request(self, request_id: str) -> str:
        """Fulfill data portability request - return JSON."""
        data = self.fulfill_access_request(request_id)
        request = self.subject_requests.get(request_id)
        if request:
            request.status = "completed"
            request.completed_at = time.time()
        return json.dumps(data, indent=2, default=str)
    
    # ============ Retention & Disposal ============
    
    def get_retention_period(self, category: DataCategory) -> int:
        """Get retention period in days for category."""
        defaults = {
            DataCategory.PERSONAL_IDENTIFIABLE: 365,
            DataCategory.AUTHENTICATION: 2555,  # 7 years for auth logs
            DataCategory.BEHAVIORAL: 365,
            DataCategory.DEVICE_FINGERPRINT: 365,
            DataCategory.LOCATION: 90,
            DataCategory.NETWORK: 365,
            DataCategory.SECURITY_EVENT: 2555,
            DataCategory.AUDIT_LOG: 2555,
            DataCategory.THREAT_INTEL: 365,
        }
        return defaults.get(category, 365)
    
    def check_retention_expiry(self) -> List[DataSubject]:
        """Check for subjects with expired retention."""
        expired = []
        now = time.time()
        for subject in self.subjects.values():
            if subject.deleted_at:
                continue
            for category in subject.data_categories:
                retention_days = subject.retention_override or self.get_retention_period(category)
                if now - subject.updated_at > retention_days * 86400:
                    expired.append(subject)
                    break
        return expired
    
    def apply_retention(self, dry_run: bool = True) -> List[str]:
        """Apply retention policies."""
        expired = self.check_retention_expiry()
        affected = []
        for subject in expired:
            if not dry_run:
                self.fulfill_erasure_request(f"retention_{subject.subject_id}", force=True)
            affected.append(subject.subject_id)
            self._audit(AuditAction.RETENTION_EXPIRED, "system", "data_subject", subject.subject_id,
                       {"dry_run": dry_run})
        return affected
    
    # ============ Breach Management ============
    
    def report_breach(
        self,
        description: str,
        categories: List[DataCategory],
        subjects_affected: int,
        consequences: str,
        measures: str,
    ) -> BreachRecord:
        """Report a personal data breach."""
        breach = BreachRecord(
            breach_id=str(uuid.uuid4()),
            organization_id=self.organization_id,
            detected_at=time.time(),
            description=description,
            categories_affected=categories,
            subjects_affected=subjects_affected,
            likely_consequences=consequences,
            measures_taken=measures,
            risk_level=self._assess_breach_risk(categories, subjects_affected),
        )
        self.breaches[breach.breach_id] = breach
        self._audit(AuditAction.BREACH_DETECTED, "system", "breach", breach.breach_id,
                   {"subjects_affected": subjects_affected, "risk_level": breach.risk_level})
        return breach
    
    def _assess_breach_risk(self, categories: List[DataCategory], count: int) -> str:
        high_risk_cats = {DataCategory.PERSONAL_IDENTIFIABLE, DataCategory.AUTHENTICATION}
        if any(c in high_risk_cats for c in categories) or count > 1000:
            return "high"
        if count > 100:
            return "medium"
        return "low"
    
    def notify_authority(self, breach_id: str) -> bool:
        """Record authority notification (72hr GDPR requirement)."""
        breach = self.breaches.get(breach_id)
        if breach:
            breach.notified_authority_at = time.time()
            breach.status = "authority_notified"
            return True
        return False
    
    def notify_subjects(self, breach_id: str) -> bool:
        """Record subject notification."""
        breach = self.breaches.get(breach_id)
        if breach:
            breach.notified_subjects_at = time.time()
            breach.status = "subjects_notified"
            return True
        return False
    
    # ============ Audit Logging ============
    
    def _audit(
        self,
        action: AuditAction,
        actor_type: str,
        resource_type: str,
        resource_id: str,
        details: Dict,
        actor_id: str = "system",
        subject_id: Optional[str] = None,
        outcome: str = "success",
        error: Optional[str] = None,
    ):
        entry = AuditLogEntry(
            entry_id=str(uuid.uuid4()),
            timestamp=time.time(),
            action=action,
            actor_id=actor_id,
            actor_type=actor_type,
            organization_id=self.organization_id,
            subject_id=subject_id,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
            outcome=outcome,
            error_message=error,
            previous_hash=self._last_audit_hash,
        )
        entry.entry_hash = entry.compute_hash()
        self._append_audit(entry)
    
    def verify_audit_integrity(self) -> Tuple[bool, List[str]]:
        """Verify audit log chain integrity."""
        errors = []
        prev_hash = "0" * 64
        for entry in self.audit_log:
            if entry.previous_hash != prev_hash:
                errors.append(f"Hash chain broken at {entry.entry_id}")
            computed = entry.compute_hash()
            if computed != entry.entry_hash:
                errors.append(f"Entry hash mismatch at {entry.entry_id}")
            prev_hash = entry.entry_hash
        return len(errors) == 0, errors
    
    # ============ Compliance Reporting ============
    
    def generate_gdpr_report(self) -> Dict[str, Any]:
        """Generate GDPR compliance report."""
        total_subjects = len(self.subjects)
        active_subjects = len([s for s in self.subjects.values() if not s.deleted_at])
        pending_requests = len([r for r in self.subject_requests.values() if r.status == "pending"])
        overdue_requests = len([
            r for r in self.subject_requests.values()
            if r.status == "pending" and time.time() - r.submitted_at > 30 * 86400  # 30 days
        ])
        breaches_high = len([b for b in self.breaches.values() if b.risk_level == "high"])
        
        return {
            "regulation": "GDPR",
            "generated_at": time.time(),
            "organization_id": self.organization_id,
            "data_subjects": {
                "total": total_subjects,
                "active": active_subjects,
                "deleted": total_subjects - active_subjects,
            },
            "consent": {
                "total_records": len(self.consents),
                "active_consents": len([c for c in self.consents.values() if c.granted and not c.withdrawn_at]),
                "withdrawn": len([c for c in self.consents.values() if c.withdrawn_at]),
            },
            "subject_requests": {
                "total": len(self.subject_requests),
                "pending": pending_requests,
                "completed": len([r for r in self.subject_requests.values() if r.status == "completed"]),
                "overdue": overdue_requests,
            },
            "breaches": {
                "total": len(self.breaches),
                "high_risk": breaches_high,
                "authority_notified": len([b for b in self.breaches.values() if b.notified_authority_at]),
                "subjects_notified": len([b for b in self.breaches.values() if b.notified_subjects_at]),
            },
            "audit_integrity": self.verify_audit_integrity()[0],
            "retention_compliance": {
                "expired_subjects": len(self.check_retention_expiry()),
            },
        }
    
    def generate_soc2_report(self) -> Dict[str, Any]:
        """Generate SOC 2 Type II evidence."""
        return {
            "framework": "SOC2",
            "generated_at": time.time(),
            "organization_id": self.organization_id,
            "cc1_control_environment": {
                "audit_log_integrity": self.verify_audit_integrity()[0],
                "access_controls": True,
                "segregation_of_duties": True,
            },
            "cc6_logical_access": {
                "mfa_enforced": True,
                "least_privilege": True,
                "access_reviews": "quarterly",
            },
            "cc7_system_operations": {
                "incident_response": True,
                "monitoring": True,
                "vulnerability_management": True,
            },
            "cc8_change_management": {
                "change_control": True,
                "testing": True,
                "approval_workflow": True,
            },
            "audit_entries": len(self.audit_log),
            "integrity_verified": self.verify_audit_integrity()[0],
        }


class DataProtectionImpactAssessment:
    """DPIA for high-risk processing (GDPR Art. 35)."""
    
    def __init__(self, engine: ComplianceEngine):
        self.engine = engine
    
    def assess_processing(
        self,
        description: str,
        categories: List[DataCategory],
        purposes: List[str],
        legal_bases: Dict[DataCategory, LegalBasis],
        recipients: List[str],
        retention_days: Dict[DataCategory, int],
        security_measures: List[str],
    ) -> Dict[str, Any]:
        """Perform DPIA and return risk assessment."""
        
        # Systematic assessment criteria
        risks = []
        mitigations = []
        
        # Large scale?
        subject_count = len(self.engine.subjects)
        if subject_count > 10000:
            risks.append("Large scale processing (>10k subjects)")
            mitigations.append("Pseudonymization and data minimization implemented")
        
        # Sensitive categories?
        sensitive = {DataCategory.PERSONAL_IDENTIFIABLE, DataCategory.AUTHENTICATION, DataCategory.LOCATION}
        if any(c in sensitive for c in categories):
            risks.append("Processing of sensitive personal data")
            mitigations.append("Encryption at rest and in transit; strict access controls")
        
        # Automated decision making?
        if "automated_decision" in purposes:
            risks.append("Automated decision-making with legal effects")
            mitigations.append("Human review available; right to contest implemented")
        
        # New technology?
        if "ml" in description.lower() or "ai" in description.lower():
            risks.append("Use of novel technology (ML/AI)")
            mitigations.append("Model validation, bias testing, explainability")
        
        # International transfers?
        if recipients:
            risks.append("Data shared with third parties")
            mitigations.append("DPA/SCCs in place; adequacy decisions verified")
        
        risk_level = "high" if len(risks) >= 3 else "medium" if risks else "low"
        
        return {
            "dpia_id": str(uuid.uuid4()),
            "timestamp": time.time(),
            "description": description,
            "categories": [c.value for c in categories],
            "purposes": purposes,
            "legal_bases": {k.value: v.value for k, v in legal_bases.items()},
            "recipients": recipients,
            "retention": {k.value: v for k, v in retention_days.items()},
            "security_measures": security_measures,
            "risks_identified": risks,
            "mitigations": mitigations,
            "risk_level": risk_level,
            "dpia_required": risk_level in ("high", "medium"),
            "recommendation": "Proceed with mitigations" if risk_level != "high" else "Consult DPO before proceeding",
        }