"""Ensemble Anomaly Detection for SessionLock.

Combines multiple detection approaches:
- Statistical (centroid/dispersion) - existing
- Isolation Forest - for non-linear patterns
- Local Outlier Factor - for density-based anomalies
- Deep Autoencoder - for complex temporal patterns
- One-Class SVM - for boundary detection

All models run in shadow/advisory mode with explainability.
"""

from __future__ import annotations

import json
import math
import os
import pickle
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.svm import OneClassSVM
    from sklearn.preprocessing import StandardScaler, RobustScaler
    from sklearn.decomposition import PCA
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import torch
    import torch.nn as nn
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False


@dataclass
class ModelResult:
    """Result from a single model."""
    model_name: str
    anomaly_score: float  # 0.0 - 1.0
    confidence: float
    explanation: Dict[str, Any]
    is_trained: bool
    training_samples: int


@dataclass
class EnsembleResult:
    """Aggregated ensemble result."""
    ensemble_score: float
    model_results: List[ModelResult]
    weights_used: Dict[str, float]
    consensus: str  # "unanimous", "majority", "split"
    top_contributing_features: List[Tuple[str, float]]
    recommendation: str  # "allow", "review", "block"


class BaseAnomalyModel(ABC):
    """Base class for anomaly detection models."""
    
    def __init__(self, name: str, feature_names: List[str]):
        self.name = name
        self.feature_names = feature_names
        self.is_trained = False
        self.training_samples = 0
        self.scaler = None
    
    @abstractmethod
    def fit(self, X: np.ndarray) -> bool:
        pass
    
    @abstractmethod
    def score(self, x: np.ndarray) -> ModelResult:
        pass
    
    @abstractmethod
    def explain(self, x: np.ndarray) -> Dict[str, Any]:
        pass
    
    @abstractmethod
    def save(self, path: str) -> bool:
        pass
    
    @abstractmethod
    def load(self, path: str) -> bool:
        pass


class StatisticalDetector(BaseAnomalyModel):
    """Statistical centroid/dispersion detector (existing approach)."""
    
    def __init__(self, feature_names: List[str], min_samples: int = 15):
        super().__init__("statistical", feature_names)
        self.min_samples = min_samples
        self.means: Optional[np.ndarray] = None
        self.stds: Optional[np.ndarray] = None
    
    def fit(self, X: np.ndarray) -> bool:
        if len(X) < self.min_samples:
            return False
        self.means = np.mean(X, axis=0)
        self.stds = np.std(X, axis=0, ddof=1)
        self.stds = np.maximum(self.stds, 1e-4)
        self.is_trained = True
        self.training_samples = len(X)
        return True
    
    def score(self, x: np.ndarray) -> ModelResult:
        if not self.is_trained:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Not trained"}, False, self.training_samples)
        
        z_scores = np.abs((x - self.means) / self.stds)
        rms = np.sqrt(np.mean(z_scores ** 2))
        anomaly_score = 1.0 / (1.0 + math.exp(-1.5 * (rms - 2.0)))
        
        return ModelResult(
            self.name,
            float(np.clip(anomaly_score, 0.0, 1.0)),
            0.8,
            {"z_scores": dict(zip(self.feature_names, z_scores)), "rms": float(rms)},
            True, self.training_samples
        )
    
    def explain(self, x: np.ndarray) -> Dict[str, Any]:
        if not self.is_trained:
            return {"status": "untrained"}
        z_scores = np.abs((x - self.means) / self.stds)
        return {
            "model": self.name,
            "feature_contributions": dict(zip(self.feature_names, z_scores)),
            "top_features": sorted(
                zip(self.feature_names, z_scores), key=lambda x: -x[1]
            )[:5],
        }
    
    def save(self, path: str) -> bool:
        try:
            data = {
                "name": self.name, "feature_names": self.feature_names,
                "means": self.means.tolist() if self.means is not None else None,
                "stds": self.stds.tolist() if self.stds is not None else None,
                "is_trained": self.is_trained, "training_samples": self.training_samples,
                "min_samples": self.min_samples,
            }
            with open(path, "w") as f:
                json.dump(data, f)
            return True
        except Exception:
            return False
    
    def load(self, path: str) -> bool:
        try:
            with open(path) as f:
                data = json.load(f)
            self.means = np.array(data["means"]) if data["means"] else None
            self.stds = np.array(data["stds"]) if data["stds"] else None
            self.is_trained = data["is_trained"]
            self.training_samples = data["training_samples"]
            return True
        except Exception:
            return False


class IsolationForestDetector(BaseAnomalyModel):
    """Isolation Forest for non-linear anomaly detection."""
    
    def __init__(
        self, feature_names: List[str],
        n_estimators: int = 200, contamination: float = 0.05,
        max_samples: str = "auto", random_state: int = 42
    ):
        super().__init__("isolation_forest", feature_names)
        self.model = None
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.max_samples = max_samples
        self.random_state = random_state
        self.scaler = RobustScaler()
    
    def fit(self, X: np.ndarray) -> bool:
        if not SKLEARN_AVAILABLE or len(X) < 50:
            return False
        try:
            X_scaled = self.scaler.fit_transform(X)
            self.model = IsolationForest(
                n_estimators=self.n_estimators,
                contamination=self.contamination,
                max_samples=self.max_samples,
                random_state=self.random_state,
                n_jobs=-1,
            )
            self.model.fit(X_scaled)
            self.is_trained = True
            self.training_samples = len(X)
            return True
        except Exception:
            return False
    
    def score(self, x: np.ndarray) -> ModelResult:
        if not self.is_trained or not SKLEARN_AVAILABLE:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Not trained"}, False, self.training_samples)
        
        try:
            x_scaled = self.scaler.transform(x.reshape(1, -1))
            # decision_function: negative = anomaly, positive = normal
            score = -self.model.decision_function(x_scaled)[0]
            # Normalize to 0-1
            anomaly_score = float(1.0 / (1.0 + math.exp(-score)))
            
            return ModelResult(
                self.name, float(np.clip(anomaly_score, 0.0, 1.0)), 0.75,
                {"raw_score": float(score)}, True, self.training_samples
            )
        except Exception:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Scoring failed"}, False, self.training_samples)
    
    def explain(self, x: np.ndarray) -> Dict[str, Any]:
        if not self.is_trained:
            return {"status": "untrained"}
        try:
            x_scaled = self.scaler.transform(x.reshape(1, -1))
            # Path length from each tree
            paths = np.array([tree.decision_path(x_scaled).toarray().sum() 
                            for tree in self.model.estimators_])
            # Feature importance via permutation (simplified)
            return {
                "model": self.name,
                "avg_path_length": float(np.mean(paths)),
                "path_length_std": float(np.std(paths)),
            }
        except Exception:
            return {"model": self.name, "error": "Explanation failed"}
    
    def save(self, path: str) -> bool:
        try:
            model_data = {
                "name": self.name, "feature_names": self.feature_names,
                "is_trained": self.is_trained, "training_samples": self.training_samples,
                "params": {"n_estimators": self.n_estimators, "contamination": self.contamination},
            }
            with open(path + ".meta", "w") as f:
                json.dump(model_data, f)
            if self.is_trained:
                with open(path + ".pkl", "wb") as f:
                    pickle.dump({"model": self.model, "scaler": self.scaler}, f)
            return True
        except Exception:
            return False
    
    def load(self, path: str) -> bool:
        try:
            with open(path + ".meta") as f:
                data = json.load(f)
            if data["is_trained"] and SKLEARN_AVAILABLE:
                with open(path + ".pkl", "rb") as f:
                    loaded = pickle.load(f)
                self.model = loaded["model"]
                self.scaler = loaded["scaler"]
                self.is_trained = True
                self.training_samples = data["training_samples"]
            return True
        except Exception:
            return False


class LOFDetector(BaseAnomalyModel):
    """Local Outlier Factor for density-based anomalies."""
    
    def __init__(self, feature_names: List[str], n_neighbors: int = 20, contamination: float = 0.05):
        super().__init__("lof", feature_names)
        self.model = None
        self.n_neighbors = n_neighbors
        self.contamination = contamination
        self.scaler = RobustScaler()
        self._training_data: Optional[np.ndarray] = None
    
    def fit(self, X: np.ndarray) -> bool:
        if not SKLEARN_AVAILABLE or len(X) < self.n_neighbors * 2:
            return False
        try:
            X_scaled = self.scaler.fit_transform(X)
            self.model = LocalOutlierFactor(
                n_neighbors=self.n_neighbors,
                contamination=self.contamination,
                novelty=True,  # Enable predict on new data
                n_jobs=-1,
            )
            self.model.fit(X_scaled)
            self._training_data = X_scaled
            self.is_trained = True
            self.training_samples = len(X)
            return True
        except Exception:
            return False
    
    def score(self, x: np.ndarray) -> ModelResult:
        if not self.is_trained or not SKLEARN_AVAILABLE:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Not trained"}, False, self.training_samples)
        
        try:
            x_scaled = self.scaler.transform(x.reshape(1, -1))
            # score_samples: negative = outlier
            score = -self.model.score_samples(x_scaled)[0]
            anomaly_score = float(1.0 / (1.0 + math.exp(-score)))
            
            return ModelResult(
                self.name, float(np.clip(anomaly_score, 0.0, 1.0)), 0.7,
                {"raw_score": float(score)}, True, self.training_samples
            )
        except Exception:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Scoring failed"}, False, self.training_samples)
    
    def explain(self, x: np.ndarray) -> Dict[str, Any]:
        if not self.is_trained:
            return {"status": "untrained"}
        try:
            x_scaled = self.scaler.transform(x.reshape(1, -1))
            # Distance to k-nearest neighbors
            distances, indices = self.model.kneighbors(x_scaled, n_neighbors=self.n_neighbors)
            return {
                "model": self.name,
                "avg_knn_distance": float(np.mean(distances)),
                "knn_distances": distances[0].tolist(),
            }
        except Exception:
            return {"model": self.name, "error": "Explanation failed"}
    
    def save(self, path: str) -> bool:
        try:
            model_data = {
                "name": self.name, "feature_names": self.feature_names,
                "is_trained": self.is_trained, "training_samples": self.training_samples,
                "params": {"n_neighbors": self.n_neighbors, "contamination": self.contamination},
            }
            with open(path + ".meta", "w") as f:
                json.dump(model_data, f)
            if self.is_trained:
                with open(path + ".pkl", "wb") as f:
                    pickle.dump({"model": self.model, "scaler": self.scaler}, f)
            return True
        except Exception:
            return False
    
    def load(self, path: str) -> bool:
        try:
            with open(path + ".meta") as f:
                data = json.load(f)
            if data["is_trained"] and SKLEARN_AVAILABLE:
                with open(path + ".pkl", "rb") as f:
                    loaded = pickle.load(f)
                self.model = loaded["model"]
                self.scaler = loaded["scaler"]
                self.is_trained = True
                self.training_samples = data["training_samples"]
            return True
        except Exception:
            return False


class OneClassSVMDetector(BaseAnomalyModel):
    """One-Class SVM for boundary-based anomaly detection."""
    
    def __init__(self, feature_names: List[str], kernel: str = "rbf", nu: float = 0.05, gamma: str = "scale"):
        super().__init__("one_class_svm", feature_names)
        self.model = None
        self.kernel = kernel
        self.nu = nu
        self.gamma = gamma
        self.scaler = StandardScaler()
    
    def fit(self, X: np.ndarray) -> bool:
        if not SKLEARN_AVAILABLE or len(X) < 100:
            return False
        try:
            X_scaled = self.scaler.fit_transform(X)
            self.model = OneClassSVM(kernel=self.kernel, nu=self.nu, gamma=self.gamma)
            self.model.fit(X_scaled)
            self.is_trained = True
            self.training_samples = len(X)
            return True
        except Exception:
            return False
    
    def score(self, x: np.ndarray) -> ModelResult:
        if not self.is_trained or not SKLEARN_AVAILABLE:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Not trained"}, False, self.training_samples)
        
        try:
            x_scaled = self.scaler.transform(x.reshape(1, -1))
            # decision_function: negative = anomaly
            score = -self.model.decision_function(x_scaled)[0]
            anomaly_score = float(1.0 / (1.0 + math.exp(-score * 10)))
            
            return ModelResult(
                self.name, float(np.clip(anomaly_score, 0.0, 1.0)), 0.65,
                {"raw_score": float(score)}, True, self.training_samples
            )
        except Exception:
            return ModelResult(self.name, 0.0, 0.0, {"reason": "Scoring failed"}, False, self.training_samples)
    
    def explain(self, x: np.ndarray) -> Dict[str, Any]:
        return {"model": self.name, "support_vectors": len(self.model.support_vectors_) if self.is_trained else 0}
    
    def save(self, path: str) -> bool:
        try:
            model_data = {
                "name": self.name, "feature_names": self.feature_names,
                "is_trained": self.is_trained, "training_samples": self.training_samples,
                "params": {"kernel": self.kernel, "nu": self.nu, "gamma": self.gamma},
            }
            with open(path + ".meta", "w") as f:
                json.dump(model_data, f)
            if self.is_trained:
                with open(path + ".pkl", "wb") as f:
                    pickle.dump({"model": self.model, "scaler": self.scaler}, f)
            return True
        except Exception:
            return False
    
    def load(self, path: str) -> bool:
        try:
            with open(path + ".meta") as f:
                data = json.load(f)
            if data["is_trained"] and SKLEARN_AVAILABLE:
                with open(path + ".pkl", "rb") as f:
                    loaded = pickle.load(f)
                self.model = loaded["model"]
                self.scaler = loaded["scaler"]
                self.is_trained = True
                self.training_samples = data["training_samples"]
            return True
        except Exception:
            return False


# Deep Autoencoder for complex patterns
if TORCH_AVAILABLE:
    class AutoencoderDetector(BaseAnomalyModel):
        """Deep Autoencoder for temporal pattern anomalies."""
        
        def __init__(self, feature_names: List[str], hidden_dims: List[int] = [64, 32, 16], 
                     epochs: int = 50, lr: float = 0.001, batch_size: int = 32):
            super().__init__("autoencoder", feature_names)
            self.hidden_dims = hidden_dims
            self.epochs = epochs
            self.lr = lr
            self.batch_size = batch_size
            self.model = None
            self.threshold = None
            self.scaler = StandardScaler()
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        
        def _build_model(self, input_dim: int):
            layers = []
            prev_dim = input_dim
            for h_dim in self.hidden_dims:
                layers.append(nn.Linear(prev_dim, h_dim))
                layers.append(nn.ReLU())
                layers.append(nn.BatchNorm1d(h_dim))
                layers.append(nn.Dropout(0.1))
                prev_dim = h_dim
            # Decoder
            for h_dim in reversed(self.hidden_dims[:-1]):
                layers.append(nn.Linear(prev_dim, h_dim))
                layers.append(nn.ReLU())
                layers.append(nn.BatchNorm1d(h_dim))
                prev_dim = h_dim
            layers.append(nn.Linear(prev_dim, input_dim))
            self.model = nn.Sequential(*layers).to(self.device)
        
        def fit(self, X: np.ndarray) -> bool:
            if not TORCH_AVAILABLE or len(X) < 200:
                return False
            try:
                X_scaled = self.scaler.fit_transform(X)
                self._build_model(X.shape[1])
                
                X_tensor = torch.FloatTensor(X_scaled).to(self.device)
                dataset = torch.utils.data.TensorDataset(X_tensor, X_tensor)
                loader = torch.utils.data.DataLoader(dataset, batch_size=self.batch_size, shuffle=True)
                
                optimizer = torch.optim.Adam(self.model.parameters(), lr=self.lr)
                criterion = nn.MSELoss()
                
                self.model.train()
                for epoch in range(self.epochs):
                    for batch_x, batch_y in loader:
                        optimizer.zero_grad()
                        output = self.model(batch_x)
                        loss = criterion(output, batch_y)
                        loss.backward()
                        optimizer.step()
                
                # Compute reconstruction error threshold on training data
                self.model.eval()
                with torch.no_grad():
                    reconstructions = self.model(X_tensor)
                    errors = torch.mean((reconstructions - X_tensor) ** 2, dim=1)
                    self.threshold = float(torch.quantile(errors, 0.95))
                
                self.is_trained = True
                self.training_samples = len(X)
                return True
            except Exception:
                return False
        
        def score(self, x: np.ndarray) -> ModelResult:
            if not self.is_trained or not TORCH_AVAILABLE:
                return ModelResult(self.name, 0.0, 0.0, {"reason": "Not trained"}, False, self.training_samples)
            
            try:
                x_scaled = self.scaler.transform(x.reshape(1, -1))
                x_tensor = torch.FloatTensor(x_scaled).to(self.device)
                
                self.model.eval()
                with torch.no_grad():
                    reconstruction = self.model(x_tensor)
                    error = torch.mean((reconstruction - x_tensor) ** 2).item()
                
                anomaly_score = float(min(1.0, error / max(self.threshold, 1e-6)))
                
                return ModelResult(
                    self.name, anomaly_score, 0.8,
                    {"reconstruction_error": error, "threshold": self.threshold}, True, self.training_samples
                )
            except Exception:
                return ModelResult(self.name, 0.0, 0.0, {"reason": "Scoring failed"}, False, self.training_samples)
        
        def explain(self, x: np.ndarray) -> Dict[str, Any]:
            if not self.is_trained:
                return {"status": "untrained"}
            try:
                x_scaled = self.scaler.transform(x.reshape(1, -1))
                x_tensor = torch.FloatTensor(x_scaled).to(self.device)
                self.model.eval()
                with torch.no_grad():
                    reconstruction = self.model(x_tensor)
                    feature_errors = ((reconstruction - x_tensor) ** 2).cpu().numpy()[0]
                return {
                    "model": self.name,
                    "feature_reconstruction_errors": dict(zip(self.feature_names, feature_errors.tolist())),
                    "top_features": sorted(
                        zip(self.feature_names, feature_errors), key=lambda x: -x[1]
                    )[:5],
                }
            except Exception:
                return {"model": self.name, "error": "Explanation failed"}
        
        def save(self, path: str) -> bool:
            try:
                model_data = {
                    "name": self.name, "feature_names": self.feature_names,
                    "is_trained": self.is_trained, "training_samples": self.training_samples,
                    "params": {"hidden_dims": self.hidden_dims, "threshold": self.threshold},
                }
                with open(path + ".meta", "w") as f:
                    json.dump(model_data, f)
                if self.is_trained:
                    torch.save({
                        "model_state": self.model.state_dict(),
                        "scaler": self.scaler,
                        "threshold": self.threshold,
                    }, path + ".pth")
                return True
            except Exception:
                return False
        
        def load(self, path: str) -> bool:
            try:
                with open(path + ".meta") as f:
                    data = json.load(f)
                if data["is_trained"] and TORCH_AVAILABLE:
                    self._build_model(len(self.feature_names))
                    checkpoint = torch.load(path + ".pth", map_location=self.device)
                    self.model.load_state_dict(checkpoint["model_state"])
                    self.scaler = checkpoint["scaler"]
                    self.threshold = checkpoint["threshold"]
                    self.is_trained = True
                    self.training_samples = data["training_samples"]
                return True
            except Exception:
                return False


class EnsembleAnomalyDetector:
    """Ensemble anomaly detector combining multiple models."""
    
    def __init__(
        self,
        feature_names: List[str],
        model_dir: str,
        weights: Optional[Dict[str, float]] = None,
        min_training_samples: int = 200,
    ):
        self.feature_names = feature_names
        self.model_dir = model_dir
        self.min_training_samples = min_training_samples
        os.makedirs(model_dir, exist_ok=True)
        
        # Default weights (can be learned)
        self.weights = weights or {
            "statistical": 0.20,
            "isolation_forest": 0.25,
            "lof": 0.20,
            "one_class_svm": 0.15,
            "autoencoder": 0.20,
        }
        
        # Initialize models
        self.models: Dict[str, BaseAnomalyModel] = {
            "statistical": StatisticalDetector(feature_names),
            "isolation_forest": IsolationForestDetector(feature_names),
            "lof": LOFDetector(feature_names),
            "one_class_svm": OneClassSVMDetector(feature_names),
        }
        
        if TORCH_AVAILABLE:
            self.models["autoencoder"] = AutoencoderDetector(feature_names)
        
        # Training buffer
        self.training_buffer: deque = deque(maxlen=10000)
        self.last_retrain = 0
        self.retrain_interval = 3600  # 1 hour
        
        # Load existing models
        self._load_all()
    
    def add_training_sample(self, features: np.ndarray):
        """Add sample to training buffer."""
        self.training_buffer.append(features)
    
    def maybe_retrain(self, force: bool = False) -> bool:
        """Retrain models if enough new data."""
        now = time.time()
        if not force and (now - self.last_retrain < self.retrain_interval):
            return False
        if len(self.training_buffer) < self.min_training_samples:
            return False
        
        X = np.array(list(self.training_buffer))
        success = self.train(X)
        if success:
            self.last_retrain = now
        return success
    
    def train(self, X: np.ndarray) -> bool:
        """Train all models."""
        results = {}
        for name, model in self.models.items():
            try:
                results[name] = model.fit(X)
            except Exception:
                results[name] = False
        
        # Save successful models
        for name, model in self.models.items():
            if results.get(name):
                model.save(os.path.join(self.model_dir, name))
        
        return any(results.values())
    
    def score(self, features: np.ndarray) -> EnsembleResult:
        """Score using ensemble."""
        model_results = []
        weighted_sum = 0.0
        total_weight = 0.0
        
        for name, model in self.models.items():
            result = model.score(features)
            model_results.append(result)
            
            if result.is_trained:
                weight = self.weights.get(name, 0.0)
                weighted_sum += result.anomaly_score * weight
                total_weight += weight
        
        ensemble_score = weighted_sum / max(total_weight, 1e-6)
        
        # Determine consensus
        trained_results = [r for r in model_results if r.is_trained]
        if not trained_results:
            consensus = "no_models"
        else:
            high_scores = sum(1 for r in trained_results if r.anomaly_score > 0.7)
            low_scores = sum(1 for r in trained_results if r.anomaly_score < 0.3)
            if high_scores == len(trained_results):
                consensus = "unanimous_anomaly"
            elif low_scores == len(trained_results):
                consensus = "unanimous_normal"
            elif high_scores > low_scores:
                consensus = "majority_anomaly"
            elif low_scores > high_scores:
                consensus = "majority_normal"
            else:
                consensus = "split"
        
        # Aggregate feature contributions
        feature_contributions = defaultdict(float)
        for result in model_results:
            if result.is_trained and "feature_contributions" in result.explanation:
                for feat, val in result.explanation["feature_contributions"].items():
                    feature_contributions[feat] += val * self.weights.get(result.model_name, 0.0)
        
        top_features = sorted(feature_contributions.items(), key=lambda x: -x[1])[:5]
        
        # Recommendation
        if ensemble_score > 0.7:
            recommendation = "block"
        elif ensemble_score > 0.4:
            recommendation = "review"
        else:
            recommendation = "allow"
        
        return EnsembleResult(
            ensemble_score=float(np.clip(ensemble_score, 0.0, 1.0)),
            model_results=model_results,
            weights_used=self.weights.copy(),
            consensus=consensus,
            top_contributing_features=top_features,
            recommendation=recommendation,
        )
    
    def explain(self, features: np.ndarray) -> Dict[str, Any]:
        """Get detailed explanation from all models."""
        explanations = {}
        for name, model in self.models.items():
            explanations[name] = model.explain(features)
        return {
            "ensemble_weights": self.weights,
            "model_explanations": explanations,
        }
    
    def _load_all(self):
        for name, model in self.models.items():
            path = os.path.join(self.model_dir, name)
            if os.path.exists(path + ".meta") or os.path.exists(path + ".meta.json"):
                model.load(path)
    
    def get_model_status(self) -> Dict[str, Dict[str, Any]]:
        """Get status of all models."""
        return {
            name: {
                "trained": model.is_trained,
                "training_samples": model.training_samples,
                "weight": self.weights.get(name, 0.0),
            }
            for name, model in self.models.items()
        }
    
    def update_weights(self, new_weights: Dict[str, float]):
        """Update ensemble weights."""
        total = sum(new_weights.values())
        if total > 0:
            self.weights = {k: v/total for k, v in new_weights.items()}


def create_ensemble_detector(
    feature_names: List[str],
    model_dir: str,
    enable_deep: bool = True,
) -> EnsembleAnomalyDetector:
    """Factory function to create ensemble detector."""
    return EnsembleAnomalyDetector(feature_names, model_dir)