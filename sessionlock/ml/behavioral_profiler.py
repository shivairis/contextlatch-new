"""Advanced Behavioral Profiling Engine for SessionLock.

Implements user behavioral fingerprinting, adaptive baselines, and contextual
anomaly detection with temporal pattern learning.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np


@dataclass
class BehavioralProfile:
    """Comprehensive behavioral fingerprint for a user/account."""
    account_key: str
    created_at: float
    updated_at: float
    
    # Network behavior patterns
    ip_entropy: float = 0.0
    ip_transition_matrix: Dict[str, Dict[str, float]] = field(default_factory=dict)
    asn_distribution: Dict[str, int] = field(default_factory=dict)
    country_distribution: Dict[str, int] = field(default_factory=dict)
    
    # Device/TLS patterns
    ua_fingerprints: Dict[str, int] = field(default_factory=dict)
    tls_fingerprints: Dict[str, int] = field(default_factory=dict)
    cipher_preferences: Dict[str, int] = field(default_factory=dict)
    
    # Temporal patterns
    active_hours: Dict[int, int] = field(default_factory=dict)  # hour -> count
    active_days: Dict[int, int] = field(default_factory=dict)   # day_of_week -> count
    session_duration_stats: Dict[str, float] = field(default_factory=dict)  # mean, std, min, max
    inter_request_times: deque = field(default_factory=lambda: deque(maxlen=1000))
    
    # Action patterns
    sensitivity_distribution: Dict[str, int] = field(default_factory=dict)
    step_up_frequency: float = 0.0
    verified_variations: Dict[str, int] = field(default_factory=dict)
    
    # Risk scoring
    baseline_risk_score: float = 0.0
    anomaly_threshold: float = 0.7
    confidence_level: float = 0.0  # 0-1, increases with observations
    
    # Metadata
    total_observations: int = 0
    unique_ips: int = 0
    unique_devices: int = 0
    model_version: str = "1.0.0"


class BehavioralProfiler:
    """Builds and maintains behavioral profiles for adaptive anomaly detection."""
    
    def __init__(
        self,
        min_observations_for_confidence: int = 50,
        max_profile_age_days: int = 90,
        entropy_window_size: int = 100,
        adaptation_rate: float = 0.1,
    ):
        self.min_observations_for_confidence = min_observations_for_confidence
        self.max_profile_age_seconds = max_profile_age_days * 24 * 3600
        self.entropy_window_size = entropy_window_size
        self.adaptation_rate = adaptation_rate
        
        # In-memory profiles (backed by persistent storage in production)
        self.profiles: Dict[str, BehavioralProfile] = {}
        self.recent_contexts: Dict[str, deque] = defaultdict(lambda: deque(maxlen=entropy_window_size))
    
    def _get_or_create_profile(self, account_key: str) -> BehavioralProfile:
        """Get existing profile or create new one."""
        if account_key not in self.profiles:
            now = time.time()
            self.profiles[account_key] = BehavioralProfile(
                account_key=account_key,
                created_at=now,
                updated_at=now,
            )
        return self.profiles[account_key]
    
    def update_from_context(
        self,
        account_key: str,
        context: Dict[str, Any],
        decision: str,
        sensitivity: str,
        session_duration: Optional[float] = None,
        inter_request_time: Optional[float] = None,
        is_verified_variation: bool = False,
        variation_signal: Optional[str] = None,
    ) -> BehavioralProfile:
        """Update profile with new observation."""
        profile = self._get_or_create_profile(account_key)
        now = time.time()
        
        # Extract signals
        ip = context.get("ip", "Unknown")
        ua = context.get("user_agent", "Unknown")
        country = context.get("country", "Unknown")
        asn = context.get("asn", "Unknown")
        tls = context.get("tls_channel", "Unknown")
        
        # Update network behavior
        self._update_network_patterns(profile, ip, asn, country)
        
        # Update device/TLS patterns
        ua_fp = self._fingerprint_ua(ua)
        profile.ua_fingerprints[ua_fp] = profile.ua_fingerprints.get(ua_fp, 0) + 1
        profile.unique_devices = len(profile.ua_fingerprints)
        
        tls_fp = self._fingerprint_tls(tls)
        profile.tls_fingerprints[tls_fp] = profile.tls_fingerprints.get(tls_fp, 0) + 1
        
        if ":" in tls:
            cipher = tls.split(":")[-1].strip()
            profile.cipher_preferences[cipher] = profile.cipher_preferences.get(cipher, 0) + 1
        
        # Update temporal patterns
        local_time = time.localtime(now)
        hour = local_time.tm_hour
        day = local_time.tm_wday
        profile.active_hours[hour] = profile.active_hours.get(hour, 0) + 1
        profile.active_days[day] = profile.active_days.get(day, 0) + 1
        
        if session_duration is not None:
            self._update_session_duration_stats(profile, session_duration)
        
        if inter_request_time is not None:
            profile.inter_request_times.append(inter_request_time)
        
        # Update action patterns
        profile.sensitivity_distribution[sensitivity] = profile.sensitivity_distribution.get(sensitivity, 0) + 1
        
        if decision == "STEP_UP":
            profile.step_up_frequency = (
                profile.step_up_frequency * 0.9 + 0.1  # Exponential moving average
            )
        
        if is_verified_variation and variation_signal:
            profile.verified_variations[variation_signal] = profile.verified_variations.get(variation_signal, 0) + 1
        
        # Recompute derived metrics
        profile.ip_entropy = self._compute_ip_entropy(account_key)
        profile.baseline_risk_score = self._compute_baseline_risk(profile)
        profile.anomaly_threshold = self._compute_adaptive_threshold(profile)
        profile.confidence_level = min(1.0, profile.total_observations / self.min_observations_for_confidence)
        
        profile.total_observations += 1
        profile.unique_ips = len(profile.asn_distribution)  # Approximation
        profile.updated_at = now
        
        return profile
    
    def _update_network_patterns(self, profile: BehavioralProfile, ip: str, asn: str, country: str):
        """Update IP transition matrix and distributions."""
        # Track recent IPs for transition analysis
        recent = self.recent_contexts[profile.account_key]
        if recent:
            prev_ip = recent[-1].get("ip")
            if prev_ip and prev_ip != ip:
                if prev_ip not in profile.ip_transition_matrix:
                    profile.ip_transition_matrix[prev_ip] = {}
                profile.ip_transition_matrix[prev_ip][ip] = (
                    profile.ip_transition_matrix[prev_ip].get(ip, 0) + 1
                )
        
        recent.append({"ip": ip, "timestamp": time.time()})
        
        # Update distributions
        profile.asn_distribution[asn] = profile.asn_distribution.get(asn, 0) + 1
        profile.country_distribution[country] = profile.country_distribution.get(country, 0) + 1
    
    def _fingerprint_ua(self, ua: str) -> str:
        """Create stable fingerprint from User-Agent."""
        # Extract browser family, version, OS, device type
        # Simplified: hash first 200 chars for stability
        return hashlib.sha256(ua[:200].encode()).hexdigest()[:16]
    
    def _fingerprint_tls(self, tls: str) -> str:
        """Create fingerprint from TLS channel string."""
        return hashlib.sha256(tls.encode()).hexdigest()[:16]
    
    def _compute_ip_entropy(self, account_key: str) -> float:
        """Compute Shannon entropy of recent IP transitions."""
        recent = self.recent_contexts.get(account_key, deque())
        if len(recent) < 2:
            return 0.0
        
        transitions = defaultdict(int)
        for i in range(1, len(recent)):
            prev = recent[i-1].get("ip")
            curr = recent[i].get("ip")
            if prev and curr and prev != curr:
                transitions[f"{prev}->{curr}"] += 1
        
        if not transitions:
            return 0.0
        
        total = sum(transitions.values())
        entropy = -sum(
            (count / total) * math.log2(count / total)
            for count in transitions.values()
        )
        return entropy
    
    def _update_session_duration_stats(self, profile: BehavioralProfile, duration: float):
        """Update session duration statistics incrementally."""
        stats = profile.session_duration_stats
        n = stats.get("count", 0) + 1
        
        if n == 1:
            stats["mean"] = duration
            stats["std"] = 0.0
            stats["min"] = duration
            stats["max"] = duration
        else:
            old_mean = stats["mean"]
            stats["mean"] = old_mean + (duration - old_mean) / n
            stats["std"] = math.sqrt(
                ((n - 2) / (n - 1)) * stats["std"]**2 + (duration - old_mean)**2 / n
            )
            stats["min"] = min(stats["min"], duration)
            stats["max"] = max(stats["max"], duration)
        stats["count"] = n
    
    def _compute_baseline_risk(self, profile: BehavioralProfile) -> float:
        """Compute baseline risk score from behavioral patterns."""
        risk = 0.0
        
        # High IP entropy = more unpredictable = higher baseline risk
        risk += min(0.3, profile.ip_entropy * 0.1)
        
        # Many unique ASNs = more network diversity = higher risk
        unique_asns = len(profile.asn_distribution)
        risk += min(0.2, unique_asns * 0.02)
        
        # Frequent step-ups = higher risk profile
        risk += min(0.3, profile.step_up_frequency * 0.5)
        
        # Low confidence = less reliable baseline = higher risk
        risk += (1.0 - profile.confidence_level) * 0.2
        
        return min(1.0, risk)
    
    def _compute_adaptive_threshold(self, profile: BehavioralProfile) -> float:
        """Compute adaptive anomaly threshold based on profile confidence."""
        # Base threshold
        base = 0.7
        
        # Lower threshold for high-confidence profiles (more sensitive)
        confidence_adj = (1.0 - profile.confidence_level) * 0.15
        
        # Higher threshold for high-risk profiles (reduce false positives)
        risk_adj = profile.baseline_risk_score * 0.1
        
        return min(0.95, max(0.3, base - confidence_adj + risk_adj))
    
    def score_context(
        self,
        account_key: str,
        context: Dict[str, Any],
        current_decision: str,
        heuristic_score: float,
    ) -> Dict[str, Any]:
        """Score a new context against the behavioral profile."""
        profile = self._get_or_create_profile(account_key)
        
        if profile.total_observations < 10:
            return {
                "behavioral_score": 0.0,
                "confidence": 0.0,
                "anomalies": [],
                "explanation": "Insufficient profile data for behavioral scoring",
                "threshold": profile.anomaly_threshold,
            }
        
        anomalies = []
        scores = []
        
        # Network anomaly
        ip = context.get("ip", "Unknown")
        asn = context.get("asn", "Unknown")
        country = context.get("country", "Unknown")
        
        if asn not in profile.asn_distribution:
            anomalies.append({"type": "unseen_asn", "signal": "asn", "value": asn, "severity": "high"})
            scores.append(0.8)
        elif profile.asn_distribution[asn] < 3:
            anomalies.append({"type": "rare_asn", "signal": "asn", "value": asn, "severity": "medium"})
            scores.append(0.4)
        
        if country not in profile.country_distribution:
            anomalies.append({"type": "unseen_country", "signal": "country", "value": country, "severity": "high"})
            scores.append(0.7)
        
        # Device anomaly
        ua_fp = self._fingerprint_ua(context.get("user_agent", "Unknown"))
        if ua_fp not in profile.ua_fingerprints:
            anomalies.append({"type": "unseen_device", "signal": "user_agent", "severity": "high"})
            scores.append(0.85)
        
        # Temporal anomaly
        hour = time.localtime().tm_hour
        if hour not in profile.active_hours or profile.active_hours[hour] < 3:
            anomalies.append({"type": "unusual_hour", "signal": "time", "value": hour, "severity": "low"})
            scores.append(0.3)
        
        # TLS anomaly
        tls_fp = self._fingerprint_tls(context.get("tls_channel", "Unknown"))
        if tls_fp not in profile.tls_fingerprints:
            anomalies.append({"type": "unseen_tls", "signal": "tls_channel", "severity": "medium"})
            scores.append(0.5)
        
        # Inter-request timing anomaly
        if profile.inter_request_times:
            recent_times = list(profile.inter_request_times)[-100:]
            if recent_times:
                mean_time = np.mean(recent_times)
                std_time = np.std(recent_times) if len(recent_times) > 1 else mean_time * 0.5
                # This would need the actual inter-request time passed in
                # For now, we'll skip this check
        
        # Combine scores
        behavioral_score = max(scores) if scores else 0.0
        
        # Blend with heuristic score
        combined_score = 0.6 * behavioral_score + 0.4 * heuristic_score
        
        return {
            "behavioral_score": round(behavioral_score, 4),
            "combined_score": round(combined_score, 4),
            "confidence": profile.confidence_level,
            "anomalies": anomalies,
            "threshold": profile.anomaly_threshold,
            "exceeds_threshold": combined_score > profile.anomaly_threshold,
            "profile_stats": {
                "total_observations": profile.total_observations,
                "unique_ips": profile.unique_ips,
                "unique_devices": profile.unique_devices,
                "baseline_risk": profile.baseline_risk_score,
                "step_up_frequency": profile.step_up_frequency,
            },
        }
    
    def get_profile_summary(self, account_key: str) -> Dict[str, Any]:
        """Get human-readable profile summary."""
        profile = self.profiles.get(account_key)
        if not profile:
            return {"status": "no_profile", "account_key": account_key}
        
        return {
            "account_key": account_key,
            "status": "active",
            "created_at": profile.created_at,
            "updated_at": profile.updated_at,
            "total_observations": profile.total_observations,
            "confidence_level": round(profile.confidence_level, 2),
            "baseline_risk_score": round(profile.baseline_risk_score, 3),
            "adaptive_threshold": round(profile.anomaly_threshold, 3),
            "network_diversity": {
                "unique_asns": len(profile.asn_distribution),
                "unique_countries": len(profile.country_distribution),
                "ip_entropy": round(profile.ip_entropy, 3),
            },
            "device_diversity": {
                "unique_fingerprints": profile.unique_devices,
                "top_ua": max(profile.ua_fingerprints.items(), key=lambda x: x[1])[0] if profile.ua_fingerprints else None,
            },
            "temporal_patterns": {
                "active_hours": sorted(profile.active_hours.items(), key=lambda x: -x[1])[:5],
                "active_days": sorted(profile.active_days.items(), key=lambda x: -x[1]),
            },
            "verified_variations": dict(profile.verified_variations),
        }
    
    def save_profile(self, account_key: str, file_path: str) -> bool:
        """Save profile to JSON file."""
        profile = self.profiles.get(account_key)
        if not profile:
            return False
        
        # Convert deque to list for serialization
        data = {
            "account_key": profile.account_key,
            "created_at": profile.created_at,
            "updated_at": profile.updated_at,
            "ip_entropy": profile.ip_entropy,
            "ip_transition_matrix": profile.ip_transition_matrix,
            "asn_distribution": profile.asn_distribution,
            "country_distribution": profile.country_distribution,
            "ua_fingerprints": profile.ua_fingerprints,
            "tls_fingerprints": profile.tls_fingerprints,
            "cipher_preferences": profile.cipher_preferences,
            "active_hours": profile.active_hours,
            "active_days": profile.active_days,
            "session_duration_stats": profile.session_duration_stats,
            "inter_request_times": list(profile.inter_request_times),
            "sensitivity_distribution": profile.sensitivity_distribution,
            "step_up_frequency": profile.step_up_frequency,
            "verified_variations": profile.verified_variations,
            "baseline_risk_score": profile.baseline_risk_score,
            "anomaly_threshold": profile.anomaly_threshold,
            "confidence_level": profile.confidence_level,
            "total_observations": profile.total_observations,
            "unique_ips": profile.unique_ips,
            "unique_devices": profile.unique_devices,
            "model_version": profile.model_version,
        }
        
        try:
            with open(file_path, "w") as f:
                json.dump(data, f, indent=2)
            return True
        except Exception:
            return False
    
    @classmethod
    def load_profile(cls, file_path: str) -> Optional[BehavioralProfile]:
        """Load profile from JSON file."""
        try:
            with open(file_path, "r") as f:
                data = json.load(f)
            
            profile = BehavioralProfile(
                account_key=data["account_key"],
                created_at=data["created_at"],
                updated_at=data["updated_at"],
            )
            
            # Restore all fields
            for key, value in data.items():
                if key not in ("account_key", "created_at", "updated_at") and hasattr(profile, key):
                    if key == "inter_request_times":
                        setattr(profile, key, deque(value, maxlen=1000))
                    else:
                        setattr(profile, key, value)
            
            return profile
        except Exception:
            return None


class BehavioralProfileStore:
    """Persistent storage for behavioral profiles using SQLite."""
    
    def __init__(self, database_path: str):
        self.database_path = database_path
        self._init_db()
    
    def _init_db(self):
        import sqlite3
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS behavioral_profiles (
                    account_key TEXT PRIMARY KEY,
                    profile_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_profiles_updated 
                ON behavioral_profiles(updated_at)
            """)
    
    def save(self, profile: BehavioralProfile) -> bool:
        import sqlite3
        import json
        try:
            # Convert deque to list
            data = profile.__dict__.copy()
            data["inter_request_times"] = list(profile.inter_request_times)
            
            with sqlite3.connect(self.database_path) as conn:
                conn.execute("""
                    INSERT INTO behavioral_profiles (account_key, profile_json, updated_at, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(account_key) DO UPDATE SET
                        profile_json = excluded.profile_json,
                        updated_at = excluded.updated_at
                """, (profile.account_key, json.dumps(data), profile.updated_at, profile.created_at))
            return True
        except Exception:
            return False
    
    def load(self, account_key: str) -> Optional[BehavioralProfile]:
        import sqlite3
        import json
        from collections import deque
        
        try:
            with sqlite3.connect(self.database_path) as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    "SELECT profile_json FROM behavioral_profiles WHERE account_key = ?",
                    (account_key,)
                ).fetchone()
            
            if not row:
                return None
            
            data = json.loads(row["profile_json"])
            profile = BehavioralProfile(
                account_key=data["account_key"],
                created_at=data["created_at"],
                updated_at=data["updated_at"],
            )
            
            for key, value in data.items():
                if key not in ("account_key", "created_at", "updated_at") and hasattr(profile, key):
                    if key == "inter_request_times":
                        setattr(profile, key, deque(value, maxlen=1000))
                    else:
                        setattr(profile, key, value)
            
            return profile
        except Exception:
            return None
    
    def get_all_accounts(self) -> List[str]:
        import sqlite3
        with sqlite3.connect(self.database_path) as conn:
            rows = conn.execute("SELECT account_key FROM behavioral_profiles").fetchall()
        return [row[0] for row in rows]
    
    def cleanup_old_profiles(self, max_age_seconds: float) -> int:
        import sqlite3
        import time
        cutoff = time.time() - max_age_seconds
        with sqlite3.connect(self.database_path) as conn:
            cursor = conn.execute(
                "DELETE FROM behavioral_profiles WHERE updated_at < ?",
                (cutoff,)
            )
        return cursor.rowcount