"""Explainable AI Dashboard Components for SessionLock.

Provides SHAP-style feature importance, decision explanations,
counterfactual analysis, and model interpretability for the
anomaly detection ensemble.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


@dataclass
class FeatureImportance:
    """Feature importance for a decision."""
    feature: str
    value: float
    importance: float  # SHAP-style contribution
    direction: str  # "increases_risk", "decreases_risk", "neutral"
    baseline_value: float
    description: str


@dataclass
class Counterfactual:
    """Counterfactual explanation."""
    feature: str
    current_value: float
    suggested_value: float
    predicted_score_change: float
    feasibility: float  # 0-1, how easy to achieve
    description: str


@dataclass
class DecisionExplanation:
    """Complete decision explanation."""
    decision_id: str
    timestamp: float
    user_id: str
    organization_id: str
    final_score: float
    decision: str
    model_scores: Dict[str, float]
    feature_importances: List[FeatureImportance]
    counterfactuals: List[Counterfactual]
    risk_factors: List[str]
    protective_factors: List[str]
    natural_language_summary: str
    confidence: float


class SHAPExplainer:
    """SHAP-style feature importance computation for ensemble models."""
    
    def __init__(self, feature_names: List[str], baseline_samples: np.ndarray):
        self.feature_names = feature_names
        self.baseline_samples = baseline_samples
        self.baseline_mean = np.mean(baseline_samples, axis=0) if len(baseline_samples) > 0 else np.zeros(len(feature_names))
    
    def explain_prediction(
        self,
        model_scores: Dict[str, float],
        feature_values: np.ndarray,
        model_explanations: Dict[str, Any],
        ensemble_weights: Dict[str, float],
    ) -> List[FeatureImportance]:
        """Compute SHAP-style feature importances."""
        importances = []
        
        # Aggregate feature contributions from all models
        feature_contribs = defaultdict(float)
        feature_values_dict = dict(zip(self.feature_names, feature_values))
        
        for model_name, explanation in model_explanations.items():
            weight = ensemble_weights.get(model_name, 0.0)
            if weight == 0:
                continue
            
            if "feature_contributions" in explanation:
                for feat, val in explanation["feature_contributions"].items():
                    feature_contribs[feat] += val * weight
            elif "feature_reconstruction_errors" in explanation:
                for feat, val in explanation["feature_reconstruction_errors"].items():
                    feature_contribs[feat] += val * weight
            elif "z_scores" in explanation:
                for feat, val in explanation["z_scores"].items():
                    feature_contribs[feat] += val * weight
        
        # Normalize to sum = 1
        total_contrib = sum(abs(v) for v in feature_contribs.values())
        if total_contrib > 0:
            for feat in feature_contribs:
                feature_contribs[feat] /= total_contrib
        
        # Create FeatureImportance objects
        for feat in self.feature_names:
            contrib = feature_contribs.get(feat, 0.0)
            current_val = feature_values_dict.get(feat, 0.0)
            baseline_val = dict(zip(self.feature_names, self.baseline_mean)).get(feat, 0.0)
            
            direction = "increases_risk" if contrib > 0 else "decreases_risk" if contrib < 0 else "neutral"
            
            importances.append(FeatureImportance(
                feature=feat,
                value=current_val,
                importance=abs(contrib),
                direction=direction,
                baseline_value=baseline_val,
                description=self._get_feature_description(feat, current_val, baseline_val, contrib),
            ))
        
        # Sort by importance
        importances.sort(key=lambda x: -x.importance)
        return importances
    
    def _get_feature_description(self, feature: str, current: float, baseline: float, contrib: float) -> str:
        descriptions = {
            "ip_changed": "IP address changed from baseline",
            "ua_changed": "User-Agent/browser changed",
            "country_changed": "Geographic country changed",
            "asn_changed": "Network provider (ASN) changed",
            "tls_changed": "TLS connection parameters changed",
            "time_delta_norm": "Time since last activity",
            "hour_sin": "Time of day (cyclical)",
            "hour_cos": "Time of day (cyclical)",
            "heuristic_score": "Rule-based risk score",
        }
        base = descriptions.get(feature, f"{feature} changed")
        if current != baseline:
            return f"{base} (current: {current:.2f}, baseline: {baseline:.2f})"
        return base


class CounterfactualGenerator:
    """Generates counterfactual explanations for decisions."""
    
    def __init__(self, feature_names: List[str], feature_ranges: Dict[str, Tuple[float, float]]):
        self.feature_names = feature_names
        self.feature_ranges = feature_ranges
    
    def generate(
        self,
        feature_values: np.ndarray,
        feature_importances: List[FeatureImportance],
        current_score: float,
        target_score: float = 0.3,
        max_counterfactuals: int = 3,
    ) -> List[Counterfactual]:
        """Generate counterfactuals to reduce score below threshold."""
        counterfactuals = []
        
        # Sort features by importance (descending)
        sorted_features = sorted(feature_importances, key=lambda x: -x.importance)
        
        for fi in sorted_features[:max_counterfactuals * 2]:  # Check more to find feasible ones
            if fi.direction != "increases_risk":
                continue
            
            feat_name = fi.feature
            current_val = fi.value
            baseline_val = fi.baseline_value
            
            # Suggest moving toward baseline
            if feat_name in self.feature_ranges:
                min_val, max_val = self.feature_ranges[feat_name]
                
                # For binary features, suggest flipping to baseline
                if min_val == 0 and max_val == 1:
                    suggested = baseline_val
                    feasibility = 1.0 if suggested != current_val else 0.0
                else:
                    # For continuous, suggest moving 50% toward baseline
                    suggested = current_val + 0.5 * (baseline_val - current_val)
                    suggested = max(min_val, min(max_val, suggested))
                    feasibility = 1.0 - abs(suggested - current_val) / (max_val - min_val)
                
                # Estimate score change (simplified linear approximation)
                score_change = -fi.importance * current_score * 0.5
                
                if feasibility > 0.3:  # Only include feasible counterfactuals
                    counterfactuals.append(Counterfactual(
                        feature=feat_name,
                        current_value=current_val,
                        suggested_value=suggested,
                        predicted_score_change=score_change,
                        feasibility=feasibility,
                        description=self._get_counterfactual_description(feat_name, current_val, suggested),
                    ))
                    
                    if len(counterfactuals) >= max_counterfactuals:
                        break
        
        return counterfactuals
    
    def _get_counterfactual_description(self, feature: str, current: float, suggested: float) -> str:
        descriptions = {
            "ip_changed": f"Return to usual network (IP change: {int(current)} -> {int(suggested)})",
            "ua_changed": f"Use regular browser/device (UA change: {int(current)} -> {int(suggested)})",
            "country_changed": f"Access from usual country (country change: {int(current)} -> {int(suggested)})",
            "asn_changed": f"Use regular network provider (ASN change: {int(current)} -> {int(suggested)})",
            "tls_changed": f"Maintain consistent TLS configuration (TLS change: {int(current)} -> {int(suggested)})",
            "time_delta_norm": f"Reduce session gap (time delta: {current:.2f} -> {suggested:.2f})",
            "heuristic_score": f"Address rule-based risk factors (score: {current:.2f} -> {suggested:.2f})",
        }
        return descriptions.get(feature, f"Change {feature} from {current:.2f} to {suggested:.2f}")


class NaturalLanguageGenerator:
    """Generates natural language explanations for decisions."""
    
    TEMPLATES = {
        "allow": [
            "Access granted. The request context matches your typical usage patterns.",
            "This request appears normal. No unusual signals detected.",
            "Your session context is consistent with historical patterns. Access allowed.",
        ],
        "step_up": [
            "Additional verification required. {risk_factors} detected.",
            "We noticed some changes in your session. Please verify your identity.",
            "Step-up authentication triggered due to: {risk_factors}.",
        ],
        "restrict": [
            "Action restricted. {risk_factors} indicate elevated risk.",
            "This sensitive action cannot proceed without additional verification. {risk_factors}.",
            "Restricted due to: {risk_factors}. Contact support if this is an error.",
        ],
        "revoke": [
            "Session revoked. {risk_factors} indicate potential compromise.",
            "Your session has been terminated due to: {risk_factors}.",
            "Security action taken: {risk_factors}. Please sign in again.",
        ],
    }
    
    def generate_summary(
        self,
        decision: str,
        feature_importances: List[FeatureImportance],
        risk_factors: List[str],
        protective_factors: List[str],
        model_scores: Dict[str, float],
    ) -> str:
        """Generate human-readable explanation."""
        import random
        
        template = random.choice(self.TEMPLATES.get(decision, self.TEMPLATES["allow"]))
        
        # Format risk factors
        if risk_factors:
            risk_text = ", ".join(risk_factors[:3])
            if len(risk_factors) > 3:
                risk_text += f" and {len(risk_factors) - 3} more"
        else:
            risk_text = "no significant risk factors"
        
        summary = template.format(risk_factors=risk_text)
        
        # Add top contributing features
        top_features = [fi for fi in feature_importances if fi.direction == "increases_risk"][:3]
        if top_features:
            feat_text = ", ".join([
                f"{self._feature_display_name(fi.feature)} ({fi.importance:.0%})"
                for fi in top_features
            ])
            summary += f" Key factors: {feat_text}."
        
        # Add protective factors
        if protective_factors:
            prot_text = ", ".join(protective_factors[:2])
            summary += f" Protective: {prot_text}."
        
        # Add model consensus
        model_names = list(model_scores.keys())
        if model_names:
            summary += f" Models consulted: {', '.join(model_names)}."
        
        return summary
    
    def _feature_display_name(self, feature: str) -> str:
        names = {
            "ip_changed": "IP Change",
            "ua_changed": "Browser Change",
            "country_changed": "Country Change",
            "asn_changed": "Network Change",
            "tls_changed": "TLS Change",
            "time_delta_norm": "Session Gap",
            "hour_sin": "Time of Day",
            "hour_cos": "Time of Day",
            "heuristic_score": "Rule Score",
        }
        return names.get(feature, feature.replace("_", " ").title())


class ExplainableAIDashboard:
    """Main dashboard for AI explainability."""
    
    def __init__(
        self,
        feature_names: List[str],
        baseline_samples: np.ndarray,
        feature_ranges: Optional[Dict[str, Tuple[float, float]]] = None,
    ):
        self.shap_explainer = SHAPExplainer(feature_names, baseline_samples)
        self.counterfactual_gen = CounterfactualGenerator(
            feature_names,
            feature_ranges or {f: (0.0, 1.0) for f in feature_names}
        )
        self.nl_generator = NaturalLanguageGenerator()
    
    def explain_decision(
        self,
        decision_id: str,
        user_id: str,
        organization_id: str,
        feature_values: np.ndarray,
        model_scores: Dict[str, float],
        model_explanations: Dict[str, Any],
        ensemble_weights: Dict[str, float],
        decision: str,
        final_score: float,
    ) -> DecisionExplanation:
        """Generate complete decision explanation."""
        
        # Feature importances
        importances = self.shap_explainer.explain_prediction(
            model_scores, feature_values, model_explanations, ensemble_weights
        )
        
        # Identify risk and protective factors
        risk_factors = [
            fi.feature for fi in importances 
            if fi.direction == "increases_risk" and fi.importance > 0.1
        ]
        protective_factors = [
            fi.feature for fi in importances 
            if fi.direction == "decreases_risk" and fi.importance > 0.05
        ]
        
        # Counterfactuals
        counterfactuals = self.counterfactual_gen.generate(
            feature_values, importances, final_score
        )
        
        # Natural language summary
        summary = self.nl_generator.generate_summary(
            decision, importances, risk_factors, protective_factors, model_scores
        )
        
        # Confidence based on model agreement
        trained_scores = [s for s in model_scores.values() if s > 0]
        confidence = 1.0 - np.std(trained_scores) if len(trained_scores) > 1 else 0.5
        
        return DecisionExplanation(
            decision_id=decision_id,
            timestamp=time.time(),
            user_id=user_id,
            organization_id=organization_id,
            final_score=final_score,
            decision=decision,
            model_scores=model_scores,
            feature_importances=importances,
            counterfactuals=counterfactuals,
            risk_factors=risk_factors,
            protective_factors=protective_factors,
            natural_language_summary=summary,
            confidence=float(np.clip(confidence, 0.0, 1.0)),
        )
    
    def to_dict(self, explanation: DecisionExplanation) -> Dict[str, Any]:
        """Convert to JSON-serializable dict."""
        return {
            "decision_id": explanation.decision_id,
            "timestamp": explanation.timestamp,
            "user_id": explanation.user_id,
            "organization_id": explanation.organization_id,
            "final_score": explanation.final_score,
            "decision": explanation.decision,
            "model_scores": explanation.model_scores,
            "feature_importances": [
                {
                    "feature": fi.feature,
                    "value": fi.value,
                    "importance": fi.importance,
                    "direction": fi.direction,
                    "baseline_value": fi.baseline_value,
                    "description": fi.description,
                }
                for fi in explanation.feature_importances
            ],
            "counterfactuals": [
                {
                    "feature": c.feature,
                    "current_value": c.current_value,
                    "suggested_value": c.suggested_value,
                    "predicted_score_change": c.predicted_score_change,
                    "feasibility": c.feasibility,
                    "description": c.description,
                }
                for c in explanation.counterfactuals
            ],
            "risk_factors": explanation.risk_factors,
            "protective_factors": explanation.protective_factors,
            "natural_language_summary": explanation.natural_language_summary,
            "confidence": explanation.confidence,
        }


# Feature ranges for counterfactuals
DEFAULT_FEATURE_RANGES = {
    "ip_changed": (0.0, 1.0),
    "ua_changed": (0.0, 1.0),
    "country_changed": (0.0, 1.0),
    "asn_changed": (0.0, 1.0),
    "tls_changed": (0.0, 1.0),
    "time_delta_norm": (0.0, 1.0),
    "hour_sin": (0.0, 1.0),
    "hour_cos": (0.0, 1.0),
    "heuristic_score": (0.0, 1.0),
}