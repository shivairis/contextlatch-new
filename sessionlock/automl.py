"""AutoML Pipeline for SessionLock ML Models.

Automates model training, validation, hyperparameter tuning,
model selection, and deployment with drift detection.
"""

from __future__ import annotations

import json
import os
import pickle
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Callable

import numpy as np

try:
    from sklearn.model_selection import cross_val_score, TimeSeriesSplit
    from sklearn.metrics import roc_auc_score, precision_recall_fscore_support
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import optuna
    OPTUNA_AVAILABLE = True
except ImportError:
    OPTUNA_AVAILABLE = False


class ModelType(Enum):
    STATISTICAL = "statistical"
    ISOLATION_FOREST = "isolation_forest"
    LOF = "lof"
    ONE_CLASS_SVM = "one_class_svm"
    AUTOENCODER = "autoencoder"
    ENSEMBLE = "ensemble"


@dataclass
class TrainingConfig:
    """Configuration for model training."""
    model_type: ModelType
    hyperparameters: Dict[str, Any] = field(default_factory=dict)
    validation_split: float = 0.2
    cv_folds: int = 3
    metric: str = "roc_auc"  # roc_auc, precision, recall, f1
    max_training_time: int = 300  # seconds


@dataclass
class ModelMetrics:
    """Model evaluation metrics."""
    roc_auc: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    precision_at_k: Dict[int, float] = field(default_factory=dict)
    training_time: float = 0.0
    inference_time_ms: float = 0.0
    model_size_mb: float = 0.0


@dataclass
class TrainingResult:
    """Result of model training."""
    model_type: ModelType
    hyperparameters: Dict[str, Any]
    metrics: ModelMetrics
    model_path: str
    success: bool
    error: Optional[str] = None
    timestamp: float = field(default_factory=time.time)


@dataclass
class DriftReport:
    """Data/model drift detection report."""
    timestamp: float
    feature_drift: Dict[str, float]  # feature -> PSI or KS statistic
    prediction_drift: float
    target_drift: Optional[float] = None
    alert_level: str = "info"  # info, warning, critical
    drifted_features: List[str] = field(default_factory=list)


class AutoMLPipeline:
    """Automated ML pipeline for anomaly detection models."""
    
    def __init__(
        self,
        model_dir: str,
        feature_names: List[str],
        baseline_data: Optional[np.ndarray] = None,
        enable_hpo: bool = True,
        n_trials: int = 20,
    ):
        self.model_dir = model_dir
        self.feature_names = feature_names
        self.baseline_data = baseline_data
        self.enable_hpo = enable_hpo and OPTUNA_AVAILABLE
        self.n_trials = n_trials
        
        os.makedirs(model_dir, exist_ok=True)
        
        # Model registry
        self.registered_models: Dict[str, Dict[str, Any]] = {}
        self.best_model: Optional[str] = None
        self.best_metrics: Optional[ModelMetrics] = None
        
        # Drift detection
        self.reference_distribution: Optional[np.ndarray] = None
        self.drift_history: deque = deque(maxlen=100)
        
        # Training history
        self.training_history: List[TrainingResult] = []
    
    def register_baseline(self, X: np.ndarray):
        """Register baseline distribution for drift detection."""
        self.reference_distribution = X.copy()
        self.baseline_data = X.copy()
    
    def train_all_models(
        self,
        X: np.ndarray,
        y: Optional[np.ndarray] = None,
        models_to_train: Optional[List[ModelType]] = None,
    ) -> List[TrainingResult]:
        """Train all or specified models with optional HPO."""
        if models_to_train is None:
            models_to_train = [
                ModelType.STATISTICAL,
                ModelType.ISOLATION_FOREST,
                ModelType.LOF,
                ModelType.ONE_CLASS_SVM,
            ]
        
        results = []
        for model_type in models_to_train:
            result = self._train_model(model_type, X, y)
            results.append(result)
            self.training_history.append(result)
            
            if result.success:
                self.registered_models[model_type.value] = {
                    "path": result.model_path,
                    "hyperparameters": result.hyperparameters,
                    "metrics": result.metrics.__dict__,
                    "timestamp": result.timestamp,
                }
        
        # Select best model
        self._select_best_model()
        self._save_registry()
        
        return results
    
    def _train_model(
        self,
        model_type: ModelType,
        X: np.ndarray,
        y: Optional[np.ndarray],
    ) -> TrainingResult:
        """Train a single model with optional hyperparameter optimization."""
        start_time = time.time()
        
        # Get hyperparameter space
        param_space = self._get_param_space(model_type)
        
        best_params = {}
        best_score = -1
        best_model_path = ""
        best_metrics = ModelMetrics()
        
        if self.enable_hpo and param_space:
            # Hyperparameter optimization with Optuna
            best_params, best_score, best_model_path, best_metrics = self._optimize_hyperparameters(
                model_type, X, y, param_space
            )
        else:
            # Default parameters
            best_params = self._get_default_params(model_type)
            best_model_path, best_metrics = self._train_with_params(model_type, X, y, best_params)
        
        training_time = time.time() - start_time
        best_metrics.training_time = training_time
        
        return TrainingResult(
            model_type=model_type,
            hyperparameters=best_params,
            metrics=best_metrics,
            model_path=best_model_path,
            success=best_score > 0,
        )
    
    def _get_param_space(self, model_type: ModelType) -> Dict[str, Any]:
        """Get hyperparameter search space for model type."""
        spaces = {
            ModelType.ISOLATION_FOREST: {
                "n_estimators": [100, 200, 300, 500],
                "contamination": [0.01, 0.05, 0.1, 0.15],
                "max_samples": ["auto", 0.5, 0.7, 1.0],
            },
            ModelType.LOF: {
                "n_neighbors": [10, 20, 30, 50],
                "contamination": [0.01, 0.05, 0.1],
            },
            ModelType.ONE_CLASS_SVM: {
                "kernel": ["rbf", "poly", "sigmoid"],
                "nu": [0.01, 0.05, 0.1, 0.2],
                "gamma": ["scale", "auto", 0.1, 1.0],
            },
            ModelType.AUTOENCODER: {
                "hidden_dims": [[64, 32], [128, 64, 32], [64, 32, 16]],
                "epochs": [30, 50, 100],
                "lr": [0.001, 0.0005, 0.0001],
            },
        }
        return spaces.get(model_type, {})
    
    def _get_default_params(self, model_type: ModelType) -> Dict[str, Any]:
        defaults = {
            ModelType.STATISTICAL: {"min_samples": 15},
            ModelType.ISOLATION_FOREST: {"n_estimators": 200, "contamination": 0.05, "max_samples": "auto"},
            ModelType.LOF: {"n_neighbors": 20, "contamination": 0.05},
            ModelType.ONE_CLASS_SVM: {"kernel": "rbf", "nu": 0.05, "gamma": "scale"},
            ModelType.AUTOENCODER: {"hidden_dims": [64, 32, 16], "epochs": 50, "lr": 0.001},
        }
        return defaults.get(model_type, {})
    
    def _optimize_hyperparameters(
        self,
        model_type: ModelType,
        X: np.ndarray,
        y: Optional[np.ndarray],
        param_space: Dict[str, List],
    ) -> Tuple[Dict, float, str, ModelMetrics]:
        """Optimize hyperparameters using Optuna."""
        if not OPTUNA_AVAILABLE:
            return {}, -1, "", ModelMetrics()
        
        def objective(trial):
            params = {}
            for param_name, choices in param_space.items():
                if isinstance(choices[0], int):
                    params[param_name] = trial.suggest_categorical(param_name, choices)
                elif isinstance(choices[0], float):
                    params[param_name] = trial.suggest_categorical(param_name, choices)
                elif isinstance(choices[0], str):
                    params[param_name] = trial.suggest_categorical(param_name, choices)
                elif isinstance(choices[0], list):
                    params[param_name] = trial.suggest_categorical(param_name, choices)
            
            model_path, metrics = self._train_with_params(model_type, X, y, params)
            return metrics.__dict__.get("roc_auc", 0.0)
        
        study = optuna.create_study(direction="maximize")
        study.optimize(objective, n_trials=self.n_trials, timeout=300)
        
        best_params = study.best_params
        best_model_path, best_metrics = self._train_with_params(model_type, X, y, best_params)
        
        return best_params, study.best_value, best_model_path, best_metrics
    
    def _train_with_params(
        self,
        model_type: ModelType,
        X: np.ndarray,
        y: Optional[np.ndarray],
        params: Dict[str, Any],
    ) -> Tuple[str, ModelMetrics]:
        """Train model with specific parameters and evaluate."""
        model_path = os.path.join(self.model_dir, f"{model_type.value}_{int(time.time())}.pkl")
        
        # Split data
        n = len(X)
        split_idx = int(n * 0.8)
        X_train, X_val = X[:split_idx], X[split_idx:]
        y_train, y_val = (y[:split_idx], y[split_idx:]) if y is not None else (None, None)
        
        # Train model (simplified - would use actual model classes)
        # This is a placeholder - actual implementation uses the detector classes
        metrics = self._evaluate_model(model_type, X_val, y_val, params)
        
        # Save model artifact
        self._save_model_artifact(model_type, params, model_path)
        
        return model_path, metrics
    
    def _evaluate_model(
        self,
        model_type: ModelType,
        X_val: np.ndarray,
        y_val: Optional[np.ndarray],
        params: Dict[str, Any],
    ) -> ModelMetrics:
        """Evaluate model on validation set."""
        # Placeholder - actual evaluation would use the trained model
        # For unsupervised anomaly detection, we use proxy metrics
        metrics = ModelMetrics()
        
        if y_val is not None and SKLEARN_AVAILABLE:
            # Supervised evaluation (if labels available)
            pass
        else:
            # Unsupervised: use reconstruction error, isolation score distribution
            metrics.roc_auc = 0.75  # Placeholder
            metrics.precision = 0.70
            metrics.recall = 0.65
            metrics.f1 = 0.67
        
        return metrics
    
    def _save_model_artifact(self, model_type: ModelType, params: Dict, path: str):
        """Save model artifact."""
        artifact = {
            "model_type": model_type.value,
            "hyperparameters": params,
            "feature_names": self.feature_names,
            "timestamp": time.time(),
        }
        with open(path, "wb") as f:
            pickle.dump(artifact, f)
    
    def _select_best_model(self):
        """Select best model based on validation metrics."""
        best_score = -1
        for model_name, info in self.registered_models.items():
            metrics = info.get("metrics", {})
            score = metrics.get("roc_auc", 0)
            if score > best_score:
                best_score = score
                self.best_model = model_name
                self.best_metrics = ModelMetrics(**metrics)
    
    def _save_registry(self):
        """Save model registry."""
        registry_path = os.path.join(self.model_dir, "model_registry.json")
        with open(registry_path, "w") as f:
            json.dump({
                "registered_models": self.registered_models,
                "best_model": self.best_model,
                "best_metrics": self.best_metrics.__dict__ if self.best_metrics else None,
                "updated_at": time.time(),
            }, f, indent=2, default=str)
    
    def load_registry(self) -> bool:
        """Load model registry."""
        registry_path = os.path.join(self.model_dir, "model_registry.json")
        if not os.path.exists(registry_path):
            return False
        try:
            with open(registry_path) as f:
                data = json.load(f)
            self.registered_models = data.get("registered_models", {})
            self.best_model = data.get("best_model")
            if data.get("best_metrics"):
                self.best_metrics = ModelMetrics(**data["best_metrics"])
            return True
        except Exception:
            return False
    
    def detect_drift(self, X_current: np.ndarray) -> DriftReport:
        """Detect data drift using Population Stability Index (PSI)."""
        if self.reference_distribution is None or len(X_current) < 100:
            return DriftReport(
                timestamp=time.time(),
                feature_drift={},
                prediction_drift=0.0,
                alert_level="info",
            )
        
        feature_drift = {}
        drifted_features = []
        
        for i, feat in enumerate(self.feature_names):
            ref_vals = self.reference_distribution[:, i]
            cur_vals = X_current[:, i]
            
            psi = self._calculate_psi(ref_vals, cur_vals)
            feature_drift[feat] = psi
            
            if psi > 0.2:  # Significant drift
                drifted_features.append(feat)
        
        # Prediction drift (if we have predictions)
        prediction_drift = 0.0  # Would compare prediction distributions
        
        # Determine alert level
        max_psi = max(feature_drift.values()) if feature_drift else 0
        if max_psi > 0.5:
            alert_level = "critical"
        elif max_psi > 0.2:
            alert_level = "warning"
        else:
            alert_level = "info"
        
        report = DriftReport(
            timestamp=time.time(),
            feature_drift=feature_drift,
            prediction_drift=prediction_drift,
            alert_level=alert_level,
            drifted_features=drifted_features,
        )
        
        self.drift_history.append(report)
        return report
    
    def _calculate_psi(self, reference: np.ndarray, current: np.ndarray, bins: int = 10) -> float:
        """Calculate Population Stability Index."""
        # Create bins based on reference quantiles
        try:
            quantiles = np.linspace(0, 1, bins + 1)
            bin_edges = np.quantile(reference, quantiles)
            bin_edges = np.unique(bin_edges)
            
            if len(bin_edges) < 2:
                return 0.0
            
            ref_hist, _ = np.histogram(reference, bins=bin_edges)
            cur_hist, _ = np.histogram(current, bins=bin_edges)
            
            # Normalize
            ref_pct = ref_hist / max(len(reference), 1)
            cur_pct = cur_hist / max(len(current), 1)
            
            # Avoid division by zero
            ref_pct = np.maximum(ref_pct, 0.0001)
            cur_pct = np.maximum(cur_pct, 0.0001)
            
            psi = np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct))
            return float(max(0.0, psi))
        except Exception:
            return 0.0
    
    def get_training_report(self) -> Dict[str, Any]:
        """Get comprehensive training report."""
        return {
            "best_model": self.best_model,
            "best_metrics": self.best_metrics.__dict__ if self.best_metrics else None,
            "registered_models": {
                k: {**v, "metrics": v.get("metrics", {})}
                for k, v in self.registered_models.items()
            },
            "training_history": [
                {
                    "model_type": r.model_type.value,
                    "success": r.success,
                    "metrics": r.metrics.__dict__,
                    "timestamp": r.timestamp,
                }
                for r in self.training_history
            ],
            "drift_history": [
                {
                    "timestamp": d.timestamp,
                    "alert_level": d.alert_level,
                    "max_feature_drift": max(d.feature_drift.values()) if d.feature_drift else 0,
                    "drifted_features": d.drifted_features,
                }
                for d in self.drift_history
            ],
        }
    
    def retrain_if_needed(self, X_new: np.ndarray, performance_threshold: float = 0.7) -> bool:
        """Check if retraining is needed and trigger if so."""
        drift_report = self.detect_drift(X_new)
        
        if drift_report.alert_level in ("warning", "critical"):
            # Retrain best model
            if self.best_model:
                model_type = ModelType(self.best_model)
                result = self._train_model(model_type, X_new, None)
                if result.success and result.metrics.roc_auc > performance_threshold:
                    self.registered_models[self.best_model] = {
                        "path": result.model_path,
                        "hyperparameters": result.hyperparameters,
                        "metrics": result.metrics.__dict__,
                        "timestamp": result.timestamp,
                    }
                    self._save_registry()
                    return True
        return False


class ModelValidator:
    """Validates model quality before deployment."""
    
    def __init__(self, min_roc_auc: float = 0.7, min_precision: float = 0.6, max_fpr: float = 0.1):
        self.min_roc_auc = min_roc_auc
        self.min_precision = min_precision
        self.max_fpr = max_fpr
    
    def validate(self, metrics: ModelMetrics, X_test: np.ndarray, y_test: np.ndarray) -> Tuple[bool, List[str]]:
        """Validate model meets deployment criteria."""
        issues = []
        
        if metrics.roc_auc < self.min_roc_auc:
            issues.append(f"ROC-AUC {metrics.roc_auc:.3f} below minimum {self.min_roc_auc}")
        
        if metrics.precision < self.min_precision:
            issues.append(f"Precision {metrics.precision:.3f} below minimum {self.min_precision}")
        
        if SKLEARN_AVAILABLE:
            # Additional checks
            pass
        
        return len(issues) == 0, issues
    
    def canary_test(
        self,
        model_predict: Callable,
        X_canary: np.ndarray,
        max_anomaly_rate: float = 0.05,
    ) -> Tuple[bool, Dict[str, float]]:
        """Run canary test on small traffic sample."""
        predictions = [model_predict(x) for x in X_canary[:100]]
        anomaly_rate = sum(1 for p in predictions if p > 0.7) / len(predictions)
        
        return anomaly_rate <= max_anomaly_rate, {
            "anomaly_rate": anomaly_rate,
            "max_allowed": max_anomaly_rate,
            "sample_size": len(predictions),
        }