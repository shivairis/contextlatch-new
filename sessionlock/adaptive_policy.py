"""Adaptive Policy Engine with Dynamic Thresholds for SessionLock.

Implements reinforcement learning-based threshold optimization, contextual
bandits for per-user policy adaptation, and automated policy tuning
based on false positive/negative feedback.
"""

from __future__ import annotations

import json
import math
import random
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


class PolicyAction(Enum):
    """Policy decisions."""
    ALLOW = "allow"
    STEP_UP = "step_up"
    RESTRICT = "restrict"
    REVOKE = "revoke"


class FeedbackType(Enum):
    """Feedback for policy learning."""
    FALSE_POSITIVE = "false_positive"      # Legitimate user blocked
    FALSE_NEGATIVE = "false_negative"      # Attacker allowed
    TRUE_POSITIVE = "true_positive"        # Attacker correctly blocked
    TRUE_NEGATIVE = "true_negative"        # Legitimate user correctly allowed
    USER_COMPLAINT = "user_complaint"      # User reported friction
    ADMIN_OVERRIDE = "admin_override"      # Admin manually changed decision


@dataclass
class PolicyContext:
    """Context for policy decision."""
    user_id: str
    organization_id: str
    sensitivity: str  # low, medium, high, critical
    signal_changes: Dict[str, bool]  # signal -> changed
    signal_weights: Dict[str, float]
    heuristic_score: float
    behavioral_score: float
    threat_intel_score: float
    device_trust_score: float
    time_of_day: int
    day_of_week: int
    geo_velocity: float  # km/h since last request
    session_age: float
    recent_step_ups: int
    recent_revokes: int
    is_familiar_device: bool
    is_familiar_location: bool


@dataclass
class PolicyDecision:
    """Policy decision with metadata."""
    action: PolicyAction
    confidence: float
    thresholds_used: Dict[str, float]
    reasoning: List[str]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedbackEvent:
    """Feedback event for learning."""
    event_id: str
    timestamp: float
    user_id: str
    organization_id: str
    context: PolicyContext
    decision: PolicyDecision
    feedback: FeedbackType
    notes: str = ""


class ThresholdBandit:
    """Contextual bandit for threshold optimization per user segment."""
    
    def __init__(
        self,
        n_arms: int = 10,
        alpha: float = 1.0,
        beta: float = 1.0,
        exploration_rate: float = 0.1,
    ):
        self.n_arms = n_arms
        self.alpha = alpha
        self.beta = beta
        self.exploration_rate = exploration_rate
        
        # Thompson Sampling parameters per arm per context
        self.success_counts: Dict[str, List[int]] = defaultdict(lambda: [0] * n_arms)
        self.failure_counts: Dict[str, List[int]] = defaultdict(lambda: [0] * n_arms)
        self.context_arms: Dict[str, int] = {}
    
    def _get_context_key(self, context: PolicyContext) -> str:
        """Generate context key for bandit."""
        return f"{context.organization_id}:{context.sensitivity}:{context.is_familiar_device}:{context.is_familiar_location}"
    
    def select_threshold(self, context: PolicyContext, base_threshold: float) -> float:
        """Select threshold using Thompson Sampling."""
        context_key = self._get_context_key(context)
        
        # Exploration
        if random.random() < self.exploration_rate:
            arm = random.randint(0, self.n_arms - 1)
        else:
            # Thompson Sampling
            best_arm = 0
            best_sample = -1
            for arm in range(self.n_arms):
                a = self.alpha + self.success_counts[context_key][arm]
                b = self.beta + self.failure_counts[context_key][arm]
                sample = random.betavariate(a, b)
                if sample > best_sample:
                    best_sample = sample
                    best_arm = arm
            arm = best_arm
        
        self.context_arms[context_key] = arm
        
        # Map arm to threshold offset (-0.2 to +0.2)
        offset = (arm / (self.n_arms - 1) - 0.5) * 0.4
        return max(0.1, min(0.95, base_threshold + offset))
    
    def update(self, context: PolicyContext, feedback: FeedbackType):
        """Update bandit based on feedback."""
        context_key = self._get_context_key(context)
        arm = self.context_arms.get(context_key)
        if arm is None:
            return
        
        is_success = feedback in (FeedbackType.TRUE_POSITIVE, FeedbackType.TRUE_NEGATIVE)
        is_failure = feedback in (FeedbackType.FALSE_POSITIVE, FeedbackType.FALSE_NEGATIVE)
        
        if is_success:
            self.success_counts[context_key][arm] += 1
        elif is_failure:
            self.failure_counts[context_key][arm] += 1


class AdaptivePolicyEngine:
    """Adaptive policy engine with dynamic thresholds and learning."""
    
    def __init__(
        self,
        base_config: Dict[str, Any],
        learning_rate: float = 0.01,
        min_samples_for_adaptation: int = 100,
        feedback_window_days: int = 30,
    ):
        self.base_config = base_config
        self.learning_rate = learning_rate
        self.min_samples_for_adaptation = min_samples_for_adaptation
        self.feedback_window_seconds = feedback_window_days * 86400
        
        # Base thresholds
        self.allow_threshold = base_config.get("allow_below", 0.30)
        self.step_up_threshold = base_config.get("step_up_below", 0.70)
        self.revoke_threshold = base_config.get("revoke_above", 0.90)
        
        # Per-organization adaptive thresholds
        self.org_thresholds: Dict[str, Dict[str, float]] = defaultdict(lambda: {
            "allow": self.allow_threshold,
            "step_up": self.step_up_threshold,
            "revoke": self.revoke_threshold,
        })
        
        # Per-user adaptive thresholds
        self.user_thresholds: Dict[str, Dict[str, float]] = defaultdict(lambda: {
            "allow": self.allow_threshold,
            "step_up": self.step_up_threshold,
            "revoke": self.revoke_threshold,
        })
        
        # Contextual bandit for threshold optimization
        self.bandit = ThresholdBandit()
        
        # Feedback history
        self.feedback_history: deque = deque(maxlen=10000)
        
        # Performance metrics
        self.metrics: Dict[str, Dict[str, int]] = defaultdict(lambda: {
            "allow": 0, "step_up": 0, "restrict": 0, "revoke": 0,
            "fp": 0, "fn": 0, "tp": 0, "tn": 0,
        })
        
        # Signal weight adaptation
        self.signal_weights: Dict[str, float] = base_config.get("weights", {"ip": 0.6, "user_agent": 0.4})
        self.weight_performance: Dict[str, List[float]] = defaultdict(list)
    
    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        """Evaluate policy with adaptive thresholds."""
        # Get adaptive thresholds
        org_thresh = self.org_thresholds.get(context.organization_id, {})
        user_thresh = self.user_thresholds.get(context.user_id, {})
        
        # Use most specific threshold
        allow_thresh = user_thresh.get("allow", org_thresh.get("allow", self.allow_threshold))
        step_up_thresh = user_thresh.get("step_up", org_thresh.get("step_up", self.step_up_threshold))
        revoke_thresh = user_thresh.get("revoke", org_thresh.get("revoke", self.revoke_threshold))
        
        # Apply bandit optimization
        allow_thresh = self.bandit.select_threshold(context, allow_thresh)
        step_up_thresh = self.bandit.select_threshold(context, step_up_thresh)
        
        # Compute combined risk score
        risk_score = self._compute_risk_score(context)
        
        # Make decision
        if risk_score < allow_thresh:
            action = PolicyAction.ALLOW
            confidence = 1.0 - (risk_score / max(0.001, allow_thresh))
        elif risk_score < step_up_thresh:
            action = PolicyAction.STEP_UP
            confidence = 1.0 - abs(risk_score - (allow_thresh + step_up_thresh) / 2) / max(0.001, (step_up_thresh - allow_thresh) / 2)
        elif risk_score < revoke_thresh:
            action = PolicyAction.RESTRICT
            confidence = 1.0 - abs(risk_score - (step_up_thresh + revoke_thresh) / 2) / max(0.001, (revoke_thresh - step_up_thresh) / 2)
        else:
            action = PolicyAction.REVOKE
            confidence = min(1.0, risk_score / revoke_thresh)
        
        # Apply hardening rules
        action, confidence, reasoning = self._apply_hardening_rules(context, action, confidence)
        
        # Update metrics
        self.metrics[context.organization_id][action.value] += 1
        
        return PolicyDecision(
            action=action,
            confidence=confidence,
            thresholds_used={
                "allow": allow_thresh,
                "step_up": step_up_thresh,
                "revoke": revoke_thresh,
                "risk_score": risk_score,
            },
            reasoning=reasoning,
            metadata={
                "org_id": context.organization_id,
                "user_id": context.user_id,
                "bandit_arm": self.bandit.context_arms.get(self.bandit._get_context_key(context)),
            }
        )
    
    def _compute_risk_score(self, context: PolicyContext) -> float:
        """Compute combined risk score from multiple signals."""
        weights = {
            "heuristic": 0.30,
            "behavioral": 0.25,
            "threat_intel": 0.20,
            "device_trust": 0.15,
            "geo_velocity": 0.10,
        }
        
        # Normalize geo velocity (0-1, capped at 1000 km/h)
        geo_vel_norm = min(1.0, context.geo_velocity / 1000.0)
        
        # Device/location trust reduces risk
        trust_bonus = 0.0
        if context.is_familiar_device:
            trust_bonus += 0.1
        if context.is_familiar_location:
            trust_bonus += 0.1
        
        # Session age factor (older sessions slightly more trusted)
        age_factor = min(0.05, context.session_age / 86400.0 * 0.05)
        
        # Recent step-ups increase risk
        step_up_factor = min(0.2, context.recent_step_ups * 0.05)
        
        # Recent revokes significantly increase risk
        revoke_factor = min(0.5, context.recent_revokes * 0.2)
        
        score = (
            weights["heuristic"] * context.heuristic_score +
            weights["behavioral"] * context.behavioral_score +
            weights["threat_intel"] * context.threat_intel_score +
            weights["device_trust"] * (1.0 - context.device_trust_score) +
            weights["geo_velocity"] * geo_vel_norm
        )
        
        score = max(0.0, score - trust_bonus - age_factor + step_up_factor + revoke_factor)
        return min(1.0, score)
    
    def _apply_hardening_rules(
        self, context: PolicyContext, action: PolicyAction, confidence: float
    ) -> Tuple[PolicyAction, float, List[str]]:
        """Apply security hardening rules."""
        reasoning = []
        
        # Critical sensitivity always requires step-up for any change
        if context.sensitivity == "critical" and any(context.signal_changes.values()):
            if action == PolicyAction.ALLOW:
                action = PolicyAction.STEP_UP
                confidence = 0.9
                reasoning.append("Critical sensitivity requires step-up on any signal change")
        
        # High threat intel score triggers step-up
        if context.threat_intel_score > 0.7:
            if action in (PolicyAction.ALLOW, PolicyAction.STEP_UP):
                action = PolicyAction.STEP_UP
                confidence = max(confidence, 0.85)
                reasoning.append(f"High threat intelligence score: {context.threat_intel_score:.2f}")
        
        # Multiple signal changes increase severity
        changed_count = sum(1 for v in context.signal_changes.values() if v)
        if changed_count >= 3:
            if action == PolicyAction.ALLOW:
                action = PolicyAction.STEP_UP
                reasoning.append(f"Multiple signals changed ({changed_count})")
            elif action == PolicyAction.STEP_UP:
                action = PolicyAction.RESTRICT
                reasoning.append(f"Multiple signals changed ({changed_count}) - restricting")
        
        # Impossible geo velocity
        if context.geo_velocity > 1000:  # > 1000 km/h
            action = PolicyAction.REVOKE
            confidence = 0.95
            reasoning.append(f"Impossible geo velocity: {context.geo_velocity:.0f} km/h")
        
        # Untrusted device + high sensitivity
        if not context.is_familiar_device and context.sensitivity in ("high", "critical"):
            if action == PolicyAction.ALLOW:
                action = PolicyAction.STEP_UP
                reasoning.append("Untrusted device for high-sensitivity action")
        
        return action, confidence, reasoning
    
    def record_feedback(self, event: FeedbackEvent):
        """Record feedback for learning."""
        self.feedback_history.append(event)
        
        # Update metrics
        org_metrics = self.metrics[event.organization_id]
        if event.feedback == FeedbackType.FALSE_POSITIVE:
            org_metrics["fp"] += 1
        elif event.feedback == FeedbackType.FALSE_NEGATIVE:
            org_metrics["fn"] += 1
        elif event.feedback == FeedbackType.TRUE_POSITIVE:
            org_metrics["tp"] += 1
        elif event.feedback == FeedbackType.TRUE_NEGATIVE:
            org_metrics["tn"] += 1
        
        # Update bandit
        self.bandit.update(event.context, event.feedback)
        
        # Adapt thresholds if enough samples
        self._maybe_adapt_thresholds(event.organization_id, event.user_id)
        
        # Adapt signal weights
        self._maybe_adapt_weights(event)
    
    def _maybe_adapt_thresholds(self, org_id: str, user_id: str):
        """Adapt thresholds based on feedback history."""
        # Filter recent feedback
        cutoff = time.time() - self.feedback_window_seconds
        recent = [f for f in self.feedback_history if f.timestamp > cutoff and f.organization_id == org_id]
        
        if len(recent) < self.min_samples_for_adaptation:
            return
        
        # Calculate rates
        fp_rate = sum(1 for f in recent if f.feedback == FeedbackType.FALSE_POSITIVE) / len(recent)
        fn_rate = sum(1 for f in recent if f.feedback == FeedbackType.FALSE_NEGATIVE) / len(recent)
        
        # Adjust thresholds
        org_thresh = self.org_thresholds[org_id]
        
        if fp_rate > 0.1:  # Too many false positives - relax
            org_thresh["allow"] = min(0.5, org_thresh["allow"] + self.learning_rate)
            org_thresh["step_up"] = min(0.85, org_thresh["step_up"] + self.learning_rate)
        elif fn_rate > 0.05:  # Too many false negatives - tighten
            org_thresh["allow"] = max(0.1, org_thresh["allow"] - self.learning_rate)
            org_thresh["step_up"] = max(0.4, org_thresh["step_up"] - self.learning_rate)
        
        # User-level adaptation (more aggressive)
        user_feedback = [f for f in recent if f.user_id == user_id]
        if len(user_feedback) >= 20:
            user_fp = sum(1 for f in user_feedback if f.feedback == FeedbackType.FALSE_POSITIVE) / len(user_feedback)
            user_fn = sum(1 for f in user_feedback if f.feedback == FeedbackType.FALSE_NEGATIVE) / len(user_feedback)
            
            user_thresh = self.user_thresholds[user_id]
            if user_fp > 0.15:
                user_thresh["allow"] = min(0.5, user_thresh["allow"] + self.learning_rate * 2)
                user_thresh["step_up"] = min(0.85, user_thresh["step_up"] + self.learning_rate * 2)
            elif user_fn > 0.1:
                user_thresh["allow"] = max(0.1, user_thresh["allow"] - self.learning_rate * 2)
                user_thresh["step_up"] = max(0.4, user_thresh["step_up"] - self.learning_rate * 2)
    
    def _maybe_adapt_weights(self, event: FeedbackEvent):
        """Adapt signal weights based on feedback."""
        if event.feedback not in (FeedbackType.FALSE_POSITIVE, FeedbackType.FALSE_NEGATIVE):
            return
        
        # Identify which signals contributed to the error
        for signal, changed in event.context.signal_changes.items():
            if changed:
                weight = event.context.signal_weights.get(signal, 0.0)
                if event.feedback == FeedbackType.FALSE_POSITIVE:
                    # Signal caused false positive - reduce weight
                    self.weight_performance[signal].append(-weight * 0.1)
                else:
                    # Signal missed attack - increase weight
                    self.weight_performance[signal].append(weight * 0.1)
        
        # Apply weight updates periodically
        if len(self.weight_performance) > 100:
            for signal, perfs in self.weight_performance.items():
                if perfs:
                    avg_perf = np.mean(perfs[-50:])
                    self.signal_weights[signal] = max(0.01, min(1.0, self.signal_weights.get(signal, 0.1) + avg_perf))
            # Renormalize
            total = sum(self.signal_weights.values())
            if total > 0:
                self.signal_weights = {k: v/total for k, v in self.signal_weights.items()}
            self.weight_performance.clear()
    
    def get_thresholds(self, organization_id: str, user_id: Optional[str] = None) -> Dict[str, float]:
        """Get current thresholds for org/user."""
        org_thresh = self.org_thresholds.get(organization_id, {
            "allow": self.allow_threshold,
            "step_up": self.step_up_threshold,
            "revoke": self.revoke_threshold,
        })
        if user_id:
            user_thresh = self.user_thresholds.get(user_id, org_thresh)
            return {**org_thresh, **user_thresh}
        return org_thresh
    
    def get_metrics(self, organization_id: str) -> Dict[str, Any]:
        """Get performance metrics for organization."""
        m = self.metrics.get(organization_id, {})
        total = sum(m.values()) if m else 1
        return {
            **m,
            "total_decisions": total,
            "fp_rate": m.get("fp", 0) / total if total else 0,
            "fn_rate": m.get("fn", 0) / total if total else 0,
            "thresholds": self.get_thresholds(organization_id),
            "signal_weights": self.signal_weights,
        }
    
    def export_config(self) -> Dict[str, Any]:
        """Export current adaptive configuration."""
        return {
            "base_thresholds": {
                "allow": self.allow_threshold,
                "step_up": self.step_up_threshold,
                "revoke": self.revoke_threshold,
            },
            "org_thresholds": dict(self.org_thresholds),
            "user_thresholds": dict(self.user_thresholds),
            "signal_weights": self.signal_weights,
            "bandit_state": {
                "success_counts": dict(self.bandit.success_counts),
                "failure_counts": dict(self.bandit.failure_counts),
            },
        }
    
    def import_config(self, config: Dict[str, Any]):
        """Import adaptive configuration."""
        if "org_thresholds" in config:
            self.org_thresholds.update(config["org_thresholds"])
        if "user_thresholds" in config:
            self.user_thresholds.update(config["user_thresholds"])
        if "signal_weights" in config:
            self.signal_weights.update(config["signal_weights"])
        if "bandit_state" in config:
            bs = config["bandit_state"]
            self.bandit.success_counts.update(bs.get("success_counts", {}))
            self.bandit.failure_counts.update(bs.get("failure_counts", {}))


class AdaptivePolicyStore:
    """SQLite storage for adaptive policy state."""
    
    def __init__(self, database_path: str):
        self.database_path = database_path
        self._init_db()
    
    def _init_db(self):
        import sqlite3
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS adaptive_policy_state (
                    id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    user_id TEXT,
                    config_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ap_org ON adaptive_policy_state(organization_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ap_user ON adaptive_policy_state(user_id)")
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS policy_feedback (
                    event_id TEXT PRIMARY KEY,
                    organization_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    context_json TEXT NOT NULL,
                    decision_json TEXT NOT NULL,
                    feedback_type TEXT NOT NULL,
                    notes TEXT
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_pf_org_time ON policy_feedback(organization_id, timestamp)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_pf_user_time ON policy_feedback(user_id, timestamp)")
    
    def save_state(self, engine: AdaptivePolicyEngine, organization_id: str, user_id: Optional[str] = None):
        import sqlite3
        import json
        state_id = f"{organization_id}:{user_id or 'global'}"
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO adaptive_policy_state (id, organization_id, user_id, config_json, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        config_json = excluded.config_json,
                        updated_at = excluded.updated_at
                """, (state_id, organization_id, user_id, json.dumps(engine.export_config()), time.time()))
        except Exception:
            pass
    
    def load_state(self, engine: AdaptivePolicyEngine, organization_id: str, user_id: Optional[str] = None) -> bool:
        import sqlite3
        import json
        state_id = f"{organization_id}:{user_id or 'global'}"
        try:
            with sqlite3.connect(self.database_path) as conn:
                row = conn.execute(
                    "SELECT config_json FROM adaptive_policy_state WHERE id = ?", (state_id,)
                ).fetchone()
            if row:
                engine.import_config(json.loads(row[0]))
                return True
        except Exception:
            pass
        return False
    
    def save_feedback(self, event: FeedbackEvent):
        import sqlite3
        import json
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO policy_feedback (event_id, organization_id, user_id, timestamp, context_json, decision_json, feedback_type, notes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event.event_id, event.organization_id, event.user_id, event.timestamp,
                    json.dumps(event.context.__dict__, default=str),
                    json.dumps(event.decision.__dict__, default=str),
                    event.feedback.value, event.notes
                ))
        except Exception:
            pass
    
    def get_recent_feedback(self, organization_id: str, hours: int = 24) -> List[FeedbackEvent]:
        import sqlite3
        import json
        cutoff = time.time() - (hours * 3600)
        events = []
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("""
                    SELECT * FROM policy_feedback 
                    WHERE organization_id = ? AND timestamp > ?
                    ORDER BY timestamp DESC LIMIT 1000
                """, (organization_id, cutoff)).fetchall()
            
            for row in rows:
                events.append(FeedbackEvent(
                    event_id=row["event_id"],
                    timestamp=row["timestamp"],
                    user_id=row["user_id"],
                    organization_id=row["organization_id"],
                    context=PolicyContext(**json.loads(row["context_json"])),
                    decision=PolicyDecision(**json.loads(row["decision_json"])),
                    feedback=FeedbackType(row["feedback_type"]),
                    notes=row["notes"] or "",
                ))
        except Exception:
            pass
        return events