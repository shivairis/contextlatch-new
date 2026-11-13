"""Dataset utilities and data requirements specification for session research.

Explicitly documents the available local project data versus what real-world
data is needed for production ML evaluation.
"""

from .features import FEATURE_NAMES, FeatureExtractor


class DataRequirements:
    """Formal specification of session ML data requirements and research gaps."""

    @staticmethod
    def get_specification():
        return {
            "current_project_data": {
                "description": (
                    "Locally recorded telemetry from authenticated demo sessions, "
                    "in-process controlled replay lab executions, and simulated context checks."
                ),
                "storage_backend": "SQLite (sessionlock_telemetry table)",
                "features_captured": FEATURE_NAMES,
                "labeling_method": "Heuristic policy outcomes (ALLOW, STEP_UP, REVOKE)",
                "limitations": [
                    "Single demo account on localhost loopback network.",
                    "No real network mobility (Wi-Fi to cellular, roaming).",
                    "No real attacker adversary samples or malware cookie dumps.",
                    "Evaluations on this data reflect policy verification, NOT empirical classification accuracy.",
                ],
            },
            "production_ml_requirements": {
                "description": (
                    "To transition session ML from experimental shadow mode to production enforcement, "
                    "the following data assets and validation steps are strictly required:"
                ),
                "sample_volume": (
                    "At least 10,000 distinct user sessions across >= 30 days to capture "
                    "natural behavioral seasonality, weekly work shifts, and browser update cycles."
                ),
                "heterogeneity": [
                    "Diverse network topologies: residential ISPs, corporate proxies, mobile LTE/5G.",
                    "Device ecosystem diversity: desktop macOS/Windows/Linux, mobile iOS/Android.",
                    "Verified benign edge cases: VPN usage, dual-SIM device transitions, traveling users.",
                ],
                "adversarial_ground_truth": [
                    "Known session-hijacking traces from security testing or red-team engagements.",
                    "Stolen-cookie replays across different ASNs and geographical regions.",
                    "Automated credential stuffing and headless browser automation traces.",
                ],
                "ethical_and_privacy_standards": [
                    "One-way salted hashing of IP addresses and browser fingerprints.",
                    "Strict data retention policies (GDPR/CCPA compliance).",
                    "Auditable explainability for any automated challenge or revocation decision.",
                ],
            },
        }


class TelemetryDataset:
    """Extracts and formats telemetry from session storage for ML analysis."""

    def __init__(self, store):
        self.store = store
        self.extractor = FeatureExtractor()

    def load_feature_vectors(self, limit=5000):
        """Extract numeric feature vectors from recorded database telemetry."""
        records = self.store.export_telemetry_records(limit=limit)
        vectors = []
        for r in records:
            # Reconstruct feature vector from stored fields
            ip_changed = float(r.get("ip_changed", 0))
            ua_changed = float(r.get("ua_changed", 0))
            country_changed = float(r.get("country_changed", 0))
            asn_changed = float(r.get("asn_changed", 0))
            tls_changed = float(r.get("tls_changed", 0))
            h_score = float(r.get("heuristic_score", 0.0))

            # Temporal features
            ts = float(r.get("timestamp", 0))
            vec = self.extractor.extract_vector(
                baseline_context={"ip": "base", "user_agent": "base"} if (ip_changed or ua_changed) else {},
                current_context={"ip": "curr" if ip_changed else "base", "user_agent": "curr" if ua_changed else "base"},
                heuristic_score=h_score,
                last_activity_at=ts - 60.0 if ts else None,
                now=ts,
            )
            # Override exact change indicators from recorded telemetry
            vec[0] = ip_changed
            vec[1] = ua_changed
            vec[2] = country_changed
            vec[3] = asn_changed
            vec[4] = tls_changed
            vec[8] = h_score
            vectors.append(vec)
        return vectors
