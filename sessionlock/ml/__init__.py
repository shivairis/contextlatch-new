"""Machine learning and research telemetry package for SessionLock / ContextLatch."""

from .dataset import DataRequirements, TelemetryDataset
from .detector import SessionAnomalyDetector
from .features import FEATURE_NAMES, FeatureExtractor

__all__ = [
    "FEATURE_NAMES",
    "FeatureExtractor",
    "SessionAnomalyDetector",
    "TelemetryDataset",
    "DataRequirements",
]
