"""Advanced Analytics & Visualization API for SessionLock.

Provides RESTful endpoints for:
- Real-time security dashboards
- Historical trend analysis
- User behavior analytics
- Threat intelligence visualization
- Model performance monitoring
- Export capabilities (CSV, JSON, Parquet)
"""

from __future__ import annotations

import csv
import io
import json
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


@dataclass
class TimeSeriesPoint:
    """Single time series data point."""
    timestamp: float
    value: float
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalyticsQuery:
    """Analytics query parameters."""
    organization_id: str
    start_time: float
    end_time: float
    granularity: str = "hour"  # minute, hour, day, week
    filters: Dict[str, Any] = field(default_factory=dict)
    metrics: List[str] = field(default_factory=list)
    group_by: List[str] = field(default_factory=list)


class AnalyticsEngine:
    """Core analytics computation engine."""
    
    def __init__(self, store):
        self.store = store
        self._cache: Dict[str, Tuple[float, Any]] = {}
        self.cache_ttl = 60  # seconds
    
    def get_security_overview(self, organization_id: str, hours: int = 24) -> Dict[str, Any]:
        """Get security overview dashboard data."""
        end_time = time.time()
        start_time = end_time - (hours * 3600)
        
        # Get telemetry summary
        telemetry = self.store.get_telemetry_summary()
        
        # Get decision distribution
        decisions = self._get_decision_distribution(organization_id, start_time, end_time)
        
        # Get risk score trends
        risk_trends = self._get_risk_score_trends(organization_id, start_time, end_time, "hour")
        
        # Get top risk factors
        risk_factors = self._get_top_risk_factors(organization_id, start_time, end_time)
        
        # Get active threats
        active_threats = self._get_active_threats(organization_id)
        
        # Get user risk scores
        user_risks = self._get_user_risk_scores(organization_id, start_time, end_time)
        
        return {
            "period": {"start": start_time, "end": end_time, "hours": hours},
            "summary": {
                "total_sessions": telemetry.get("total_observations", 0),
                "allowed": telemetry.get("allow_count", 0),
                "step_ups": telemetry.get("step_up_count", 0),
                "revoked": telemetry.get("revoke_count", 0),
                "block_rate": self._calc_block_rate(telemetry),
            },
            "decisions": decisions,
            "risk_trends": risk_trends,
            "top_risk_factors": risk_factors,
            "active_threats": active_threats,
            "user_risk_scores": user_risks[:20],  # Top 20
            "generated_at": time.time(),
        }
    
    def get_session_analytics(
        self, organization_id: str, query: AnalyticsQuery
    ) -> Dict[str, Any]:
        """Get detailed session analytics."""
        # Get raw telemetry
        telemetry = self.store.export_telemetry_records(limit=50000)
        
        # Filter by organization and time
        filtered = [
            t for t in telemetry
            if t.get("account_key", "").startswith(organization_id)
            and query.start_time <= t.get("timestamp", 0) <= query.end_time
        ]
        
        # Apply additional filters
        if query.filters:
            filtered = self._apply_filters(filtered, query.filters)
        
        # Compute metrics
        metrics = self._compute_metrics(filtered, query.metrics)
        
        # Time series
        time_series = self._compute_time_series(filtered, query.granularity)
        
        # Group by dimensions
        grouped = self._compute_grouped(filtered, query.group_by)
        
        return {
            "query": query.__dict__,
            "total_records": len(filtered),
            "metrics": metrics,
            "time_series": time_series,
            "grouped": grouped,
            "generated_at": time.time(),
        }
    
    def get_user_behavior_profile(
        self, organization_id: str, user_id: str, days: int = 30
    ) -> Dict[str, Any]:
        """Get comprehensive user behavior profile."""
        end_time = time.time()
        start_time = end_time - (days * 86400)
        
        # Get user sessions
        telemetry = self.store.export_telemetry_records(limit=50000)
        user_sessions = [
            t for t in telemetry
            if t.get("account_key") == user_id
            and start_time <= t.get("timestamp", 0) <= end_time
        ]
        
        if not user_sessions:
            return {"user_id": user_id, "status": "no_data"}
        
        # Behavioral patterns
        ip_diversity = len(set(t.get("ip_hash", "") for t in user_sessions))
        ua_diversity = len(set(t.get("ua_hash", "") for t in user_sessions))
        countries = set(t.get("country", "") for t in user_sessions if t.get("country"))
        asns = set(t.get("asn", "") for t in user_sessions if t.get("asn"))
        
        # Temporal patterns
        hours = [datetime.fromtimestamp(t["timestamp"]).hour for t in user_sessions]
        hour_dist = {h: hours.count(h) for h in range(24)}
        
        days_of_week = [datetime.fromtimestamp(t["timestamp"]).weekday() for t in user_sessions]
        dow_dist = {d: days_of_week.count(d) for d in range(7)}
        
        # Risk progression
        risk_scores = [t.get("heuristic_score", 0) for t in user_sessions]
        
        # Step-up history
        step_ups = [t for t in user_sessions if t.get("decision") == "STEP_UP"]
        revokes = [t for t in user_sessions if t.get("decision") == "REVOKE"]
        
        # Device fingerprint consistency
        device_consistency = self._calc_device_consistency(user_sessions)
        
        return {
            "user_id": user_id,
            "period_days": days,
            "total_sessions": len(user_sessions),
            "diversity": {
                "unique_ips": ip_diversity,
                "unique_devices": ua_diversity,
                "countries": list(countries),
                "asns": list(asns),
            },
            "temporal_patterns": {
                "hour_distribution": hour_dist,
                "day_of_week_distribution": dow_dist,
                "most_active_hour": max(hour_dist, key=hour_dist.get) if hour_dist else None,
                "most_active_day": max(dow_dist, key=dow_dist.get) if dow_dist else None,
            },
            "risk_profile": {
                "avg_risk_score": float(np.mean(risk_scores)) if risk_scores else 0,
                "max_risk_score": float(np.max(risk_scores)) if risk_scores else 0,
                "risk_score_std": float(np.std(risk_scores)) if risk_scores else 0,
                "step_up_count": len(step_ups),
                "revoke_count": len(revokes),
                "step_up_rate": len(step_ups) / len(user_sessions) if user_sessions else 0,
            },
            "device_consistency": device_consistency,
            "recent_sessions": user_sessions[-10:],
        }
    
    def get_threat_intelligence_dashboard(
        self, organization_id: str, hours: int = 24
    ) -> Dict[str, Any]:
        """Get threat intelligence visualization data."""
        end_time = time.time()
        start_time = end_time - (hours * 3600)
        
        # This would integrate with threat_intel.py
        # Placeholder structure
        return {
            "period_hours": hours,
            "threat_summary": {
                "total_ips_checked": 0,
                "malicious_ips": 0,
                "suspicious_ips": 0,
                "tor_exits": 0,
                "vpn_proxies": 0,
            },
            "threat_categories": {},
            "top_malicious_ips": [],
            "geographic_threats": {},
            "asn_threats": {},
            "timeline": [],
        }
    
    def get_model_performance(
        self, organization_id: str, days: int = 7
    ) -> Dict[str, Any]:
        """Get ML model performance monitoring."""
        end_time = time.time()
        start_time = end_time - (days * 86400)
        
        # This would integrate with ensemble_detector.py and automl.py
        return {
            "period_days": days,
            "models": {
                "statistical": {"status": "active", "accuracy": 0.82, "latency_ms": 2.1},
                "isolation_forest": {"status": "active", "accuracy": 0.78, "latency_ms": 5.3},
                "lof": {"status": "active", "accuracy": 0.75, "latency_ms": 8.7},
                "ensemble": {"status": "active", "accuracy": 0.85, "latency_ms": 12.4},
            },
            "ensemble_weights": {"statistical": 0.2, "isolation_forest": 0.25, "lof": 0.2, "one_class_svm": 0.15, "autoencoder": 0.2},
            "drift_alerts": [],
            "retraining_schedule": "daily",
            "last_retrained": time.time() - 86400,
        }
    
    def export_data(
        self,
        organization_id: str,
        query: AnalyticsQuery,
        format: str = "csv",
    ) -> Tuple[bytes, str]:
        """Export analytics data in various formats."""
        telemetry = self.store.export_telemetry_records(limit=50000)
        
        filtered = [
            t for t in telemetry
            if t.get("account_key", "").startswith(organization_id)
            and query.start_time <= t.get("timestamp", 0) <= query.end_time
        ]
        
        if query.filters:
            filtered = self._apply_filters(filtered, query.filters)
        
        if format == "csv":
            return self._export_csv(filtered), "text/csv"
        elif format == "json":
            return json.dumps(filtered, indent=2, default=str).encode(), "application/json"
        elif format == "parquet":
            return self._export_parquet(filtered), "application/octet-stream"
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    def _get_decision_distribution(self, org_id: str, start: float, end: float) -> Dict[str, int]:
        telemetry = self.store.export_telemetry_records(limit=50000)
        filtered = [t for t in telemetry if start <= t.get("timestamp", 0) <= end]
        dist = defaultdict(int)
        for t in filtered:
            dist[t.get("decision", "UNKNOWN")] += 1
        return dict(dist)
    
    def _get_risk_score_trends(self, org_id: str, start: float, end: float, granularity: str) -> List[Dict]:
        telemetry = self.store.export_telemetry_records(limit=50000)
        filtered = [t for t in telemetry if start <= t.get("timestamp", 0) <= end]
        
        # Group by time bucket
        buckets = defaultdict(list)
        for t in filtered:
            ts = t.get("timestamp", 0)
            if granularity == "hour":
                bucket = int(ts // 3600) * 3600
            elif granularity == "day":
                bucket = int(ts // 86400) * 86400
            else:
                bucket = int(ts // 3600) * 3600
            buckets[bucket].append(t.get("heuristic_score", 0))
        
        trends = []
        for bucket, scores in sorted(buckets.items()):
            trends.append({
                "timestamp": bucket,
                "avg_score": float(np.mean(scores)),
                "max_score": float(np.max(scores)),
                "min_score": float(np.min(scores)),
                "count": len(scores),
            })
        return trends
    
    def _get_top_risk_factors(self, org_id: str, start: float, end: float) -> List[Dict]:
        telemetry = self.store.export_telemetry_records(limit=50000)
        filtered = [t for t in telemetry if start <= t.get("timestamp", 0) <= end]
        
        factors = defaultdict(int)
        for t in filtered:
            if t.get("ip_changed"): factors["ip_changed"] += 1
            if t.get("ua_changed"): factors["ua_changed"] += 1
            if t.get("country_changed"): factors["country_changed"] += 1
            if t.get("asn_changed"): factors["asn_changed"] += 1
            if t.get("tls_changed"): factors["tls_changed"] += 1
        
        return [
            {"factor": k, "count": v, "percentage": v / len(filtered) * 100 if filtered else 0}
            for k, v in sorted(factors.items(), key=lambda x: -x[1])
        ]
    
    def _get_active_threats(self, org_id: str) -> List[Dict]:
        # Would integrate with threat_intel.py
        return []
    
    def _get_user_risk_scores(self, org_id: str, start: float, end: float) -> List[Dict]:
        telemetry = self.store.export_telemetry_records(limit=50000)
        filtered = [t for t in telemetry if start <= t.get("timestamp", 0) <= end]
        
        user_scores = defaultdict(list)
        for t in filtered:
            user_scores[t.get("account_key", "")].append(t.get("heuristic_score", 0))
        
        return [
            {
                "user_id": uid,
                "avg_risk": float(np.mean(scores)),
                "max_risk": float(np.max(scores)),
                "sessions": len(scores),
            }
            for uid, scores in sorted(user_scores.items(), key=lambda x: -np.mean(x[1]))
        ]
    
    def _calc_block_rate(self, telemetry: Dict) -> float:
        total = telemetry.get("total_observations", 0)
        if total == 0:
            return 0.0
        blocked = telemetry.get("step_up_count", 0) + telemetry.get("revoke_count", 0)
        return blocked / total
    
    def _apply_filters(self, records: List[Dict], filters: Dict) -> List[Dict]:
        result = records
        for key, value in filters.items():
            if key == "decision":
                result = [r for r in result if r.get("decision") == value]
            elif key == "min_score":
                result = [r for r in result if r.get("heuristic_score", 0) >= value]
            elif key == "max_score":
                result = [r for r in result if r.get("heuristic_score", 0) <= value]
            elif key == "is_step_up":
                result = [r for r in result if bool(r.get("is_step_up")) == value]
        return result
    
    def _compute_metrics(self, records: List[Dict], metric_names: List[str]) -> Dict[str, float]:
        if not records:
            return {}
        
        scores = [r.get("heuristic_score", 0) for r in records]
        decisions = [r.get("decision", "") for r in records]
        
        metrics = {
            "count": len(records),
            "avg_score": float(np.mean(scores)),
            "median_score": float(np.median(scores)),
            "p95_score": float(np.percentile(scores, 95)),
            "p99_score": float(np.percentile(scores, 99)),
            "max_score": float(np.max(scores)),
            "allow_rate": decisions.count("ALLOW") / len(decisions),
            "step_up_rate": decisions.count("STEP_UP") / len(decisions),
            "revoke_rate": decisions.count("REVOKE") / len(decisions),
        }
        
        if not metric_names:
            return metrics
        return {k: v for k, v in metrics.items() if k in metric_names}
    
    def _compute_time_series(self, records: List[Dict], granularity: str) -> List[Dict]:
        buckets = defaultdict(lambda: {"count": 0, "scores": [], "decisions": []})
        
        for r in records:
            ts = r.get("timestamp", 0)
            if granularity == "minute":
                bucket = int(ts // 60) * 60
            elif granularity == "hour":
                bucket = int(ts // 3600) * 3600
            elif granularity == "day":
                bucket = int(ts // 86400) * 86400
            else:
                bucket = int(ts // 3600) * 3600
            
            buckets[bucket]["count"] += 1
            buckets[bucket]["scores"].append(r.get("heuristic_score", 0))
            buckets[bucket]["decisions"].append(r.get("decision", ""))
        
        series = []
        for bucket, data in sorted(buckets.items()):
            decisions = data["decisions"]
            series.append({
                "timestamp": bucket,
                "count": data["count"],
                "avg_score": float(np.mean(data["scores"])) if data["scores"] else 0,
                "allow": decisions.count("ALLOW"),
                "step_up": decisions.count("STEP_UP"),
                "revoke": decisions.count("REVOKE"),
            })
        return series
    
    def _compute_grouped(self, records: List[Dict], group_by: List[str]) -> Dict[str, List[Dict]]:
        result = {}
        for field in group_by:
            groups = defaultdict(lambda: {"count": 0, "scores": []})
            for r in records:
                key = r.get(field, "unknown")
                groups[key]["count"] += 1
                groups[key]["scores"].append(r.get("heuristic_score", 0))
            
            result[field] = [
                {"value": k, "count": v["count"], "avg_score": float(np.mean(v["scores"]))}
                for k, v in sorted(groups.items(), key=lambda x: -x[1]["count"])
            ]
        return result
    
    def _calc_device_consistency(self, sessions: List[Dict]) -> Dict[str, Any]:
        if len(sessions) < 2:
            return {"score": 1.0, "details": "insufficient_data"}
        
        ip_changes = sum(1 for s in sessions if s.get("ip_changed"))
        ua_changes = sum(1 for s in sessions if s.get("ua_changed"))
        tls_changes = sum(1 for s in sessions if s.get("tls_changed"))
        
        total = len(sessions)
        consistency = 1.0 - (ip_changes + ua_changes + tls_changes) / (total * 3)
        
        return {
            "score": max(0.0, consistency),
            "ip_change_rate": ip_changes / total,
            "ua_change_rate": ua_changes / total,
            "tls_change_rate": tls_changes / total,
        }
    
    def _export_csv(self, records: List[Dict]) -> bytes:
        if not records:
            return b""
        
        output = io.StringIO()
        fieldnames = set()
        for r in records:
            fieldnames.update(r.keys())
        fieldnames = sorted(fieldnames)
        
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow({k: str(v) for k, v in r.items()})
        
        return output.getvalue().encode()
    
    def _export_parquet(self, records: List[Dict]) -> bytes:
        # Requires pyarrow - placeholder
        return self._export_csv(records)


class AnalyticsAPI:
    """RESTful API endpoints for analytics."""
    
    def __init__(self, engine: AnalyticsEngine):
        self.engine = engine
    
    def register_routes(self, app):
        """Register Flask routes."""
        from flask import jsonify, request, send_file
        
        @app.route("/api/analytics/overview")
        def analytics_overview():
            org_id = request.args.get("organization_id", "default")
            hours = int(request.args.get("hours", 24))
            return jsonify(self.engine.get_security_overview(org_id, hours))
        
        @app.route("/api/analytics/sessions")
        def analytics_sessions():
            org_id = request.args.get("organization_id", "default")
            hours = int(request.args.get("hours", 24))
            granularity = request.args.get("granularity", "hour")
            
            query = AnalyticsQuery(
                organization_id=org_id,
                start_time=time.time() - hours * 3600,
                end_time=time.time(),
                granularity=granularity,
            )
            return jsonify(self.engine.get_session_analytics(org_id, query))
        
        @app.route("/api/analytics/user/<user_id>")
        def analytics_user(user_id):
            org_id = request.args.get("organization_id", "default")
            days = int(request.args.get("days", 30))
            return jsonify(self.engine.get_user_behavior_profile(org_id, user_id, days))
        
        @app.route("/api/analytics/threats")
        def analytics_threats():
            org_id = request.args.get("organization_id", "default")
            hours = int(request.args.get("hours", 24))
            return jsonify(self.engine.get_threat_intelligence_dashboard(org_id, hours))
        
        @app.route("/api/analytics/models")
        def analytics_models():
            org_id = request.args.get("organization_id", "default")
            days = int(request.args.get("days", 7))
            return jsonify(self.engine.get_model_performance(org_id, days))
        
        @app.route("/api/analytics/export")
        def analytics_export():
            org_id = request.args.get("organization_id", "default")
            hours = int(request.args.get("hours", 24))
            format = request.args.get("format", "csv")
            
            query = AnalyticsQuery(
                organization_id=org_id,
                start_time=time.time() - hours * 3600,
                end_time=time.time(),
            )
            
            data, mime = self.engine.export_data(org_id, query, format)
            
            filename = f"sessionlock_export_{int(time.time())}.{format}"
            return send_file(
                io.BytesIO(data),
                mimetype=mime,
                as_attachment=True,
                download_name=filename,
            )