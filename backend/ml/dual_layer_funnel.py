"""
Dual-Layer ML Funnel & Explainable AI (XAI) Engine
===================================================
Implements the two-stage architecture from AI_IoT_Security.pptx:
  - Level 1: Unsupervised Isolation Forest (Zero-Day Anomaly Detection)
  - Level 2: Supervised Ensemble (Random Forest + HistGradientBoosting)
             for Dynamic Malware & Attack Classification
  - Explainable AI (XAI): Computes per-feature baseline deviations and
             human-readable root-cause explanations for SOC analysts.
"""

import json
import warnings
from pathlib import Path
from typing import Dict, Any, List, Optional
import joblib
import numpy as np
import sklearn
from sklearn.exceptions import InconsistentVersionWarning

from backend.ml.feature_extractor import MLFeatureVector, FEATURE_NAMES
from backend.ml.baseline_engine import DeviceBaselineEngine
from backend.ml.train_and_evaluate import ATTACK_CLASSES, train_and_save

HUMAN_CLASS_LABELS: Dict[str, str] = {
    "NORMAL": "Normal Baseline Traffic",
    "NETWORK_SCANNING": "Network Scanning / Reconnaissance",
    "DOS_DDOS": "DoS / DDoS Flood",
    "BRUTE_FORCE": "Credential Brute Force",
    "BOTNET_C2_MIRAI": "Botnet C2 / Mirai-like Activity",
}


class DualLayerMLFunnel:
    """Loads persisted ML models and runs Level 1 + Level 2 inference with XAI."""

    def __init__(self, base_dir: Optional[Path] = None):
        self.base_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parents[2]
        self.bundle_path = self.base_dir / "models" / "dsp_ml_bundle.joblib"
        self.metrics_path = self.base_dir / "models" / "evaluation_metrics.json"
        self.baseline_engine = DeviceBaselineEngine()

        bundle = self._load_or_rebuild_bundle()
        self.scaler = bundle["scaler"]
        self.level1_iso = bundle["level1_isolation_forest"]
        self.level2_ensemble = bundle["level2_ensemble"]
        self.flow_scaler = bundle.get("flow_scaler") or self.scaler
        self.flow_iso = bundle.get("flow_iso") or self.level1_iso
        self.flow_clf = bundle.get("flow_clf") or self.level2_ensemble
        self.feature_importances = bundle.get("rf_feature_importances", {})
        self.attack_classes = bundle.get("attack_classes", ATTACK_CLASSES)

    def _load_or_rebuild_bundle(self) -> Dict[str, Any]:
        """Load the persisted ML bundle, rebuilding if missing, old sklearn, or lacking flow_clf."""
        if not self.bundle_path.exists():
            train_and_save(self.base_dir)

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", InconsistentVersionWarning)
                bundle = joblib.load(self.bundle_path)
            if bundle.get("sklearn_version") != sklearn.__version__ or "flow_clf" not in bundle:
                raise ValueError("Model bundle incompatible or missing flow_window models")
            return bundle
        except Exception:
            # Rebuild the model bundle transparently when mismatched or missing flow_clf
            train_and_save(self.base_dir)
            return joblib.load(self.bundle_path)

    def get_evaluation_metrics(self) -> Dict[str, Any]:
        if self.metrics_path.exists():
            with open(self.metrics_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def analyze_device_traffic(
        self,
        ip: str,
        category: str,
        vec: MLFeatureVector,
        source: str = "unsw",
        update_baseline: bool = True,
    ) -> Dict[str, Any]:
        """
        Run full Dual-Layer ML Funnel on a device's feature vector:
        1. Scale features
        2. Level 1: Isolation Forest anomaly score
        3. Level 2: Supervised attack classification + class probabilities
        4. Baseline comparison + Explainable AI (XAI) rationale
        5. Dynamic behavioral risk score (0-100)
        """
        use_flow = source == "flow_window"
        scaler = self.flow_scaler if use_flow else self.scaler
        iso_model = self.flow_iso if use_flow else self.level1_iso
        clf_model = self.flow_clf if use_flow else self.level2_ensemble

        X_raw = vec.to_numpy()
        X_scaled = scaler.transform(X_raw)

        # Level 1: Isolation Forest (-1 = anomaly, 1 = normal)
        l1_pred = int(iso_model.predict(X_scaled)[0])
        # decision_function: positive = normal, negative = anomaly
        raw_df = float(iso_model.decision_function(X_scaled)[0])
        anomaly_score = float(np.clip(0.5 - raw_df * 2.2, 0.0, 1.0))
        is_anomalous = l1_pred == -1 or anomaly_score >= 0.55

        # Level 2: Supervised Attack Classifier
        probs = clf_model.predict_proba(X_scaled)[0]
        pred_idx = int(np.argmax(probs))
        predicted_class = self.attack_classes[pred_idx]
        confidence = float(probs[pred_idx])

        # Suppress minor boundary L1 drift on confident normal host-window flows
        if use_flow and predicted_class == "NORMAL" and confidence >= 0.70 and anomaly_score < 0.68:
            is_anomalous = False

        class_probabilities = {
            cls: round(float(p) * 100.0, 1)
            for cls, p in zip(self.attack_classes, probs)
        }

        # Baseline deviation analysis
        baseline_info = self.baseline_engine.compute_deviations(ip, category, vec)

        # Update baseline only for real non-sandbox normal traffic
        if update_baseline and predicted_class == "NORMAL" and not is_anomalous:
            self.baseline_engine.update_baseline(ip, category, vec)

        # Dynamic Behavioral Risk Score (0 - 100 balanced scale across 4 signals):
        # [L1 Anomaly Volume] + [Dest IP/Port Fanout] + [Baseline Shift] + [L2 Attack Confidence]
        vol_score = min(25.0, anomaly_score * 25.0)
        dest_port_factor = min(
            25.0,
            (vec.unique_dest_ips / 45.0) * 12.5 + (vec.unique_dest_ports / 100.0) * 12.5,
        )
        shift_factor = min(25.0, baseline_info["behavioral_shift_score"] * 0.25)

        if predicted_class != "NORMAL":
            attack_boost = confidence * 25.0
        else:
            attack_boost = 0.0

        behavioral_risk_score = round(
            min(100.0, vol_score + dest_port_factor + shift_factor + attack_boost), 1
        )

        # Explainable AI (XAI) Summary
        explanations: List[str] = []
        if predicted_class != "NORMAL":
            explanations.append(
                f"Classified as {HUMAN_CLASS_LABELS.get(predicted_class, predicted_class)} "
                f"({confidence * 100:.1f}% confidence)."
            )
        elif is_anomalous:
            explanations.append(
                f"Zero-day behavioral anomaly flagged by Level 1 Isolation Forest "
                f"(anomaly score {anomaly_score:.2f})."
            )
        else:
            explanations.append("Traffic aligns with learned normal device baseline.")

        explanations.extend(baseline_info["deviation_alerts"])

        return {
            "ip": ip,
            "level1_anomaly": is_anomalous,
            "anomaly_score": round(anomaly_score, 3),
            "level2_class": predicted_class,
            "level2_label": HUMAN_CLASS_LABELS.get(predicted_class, predicted_class),
            "confidence_pct": round(confidence * 100.0, 1),
            "class_probabilities": class_probabilities,
            "behavioral_risk_score": behavioral_risk_score,
            "features": vec.to_grouped_dict(),
            "flat_features": vec.to_flat_dict(),
            "baseline_comparison": baseline_info,
            "explanations": explanations,
        }
