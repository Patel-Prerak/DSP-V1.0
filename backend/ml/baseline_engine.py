"""
Per-Device Behavioral Baseline Engine
=====================================
Learns the unique operational rhythm for each individual IoT/network device
and computes statistical deviations (Z-scores & multiplier ratios) to detect
behavioral shifts such as C2 beaconing, scanning, or DDoS participation.
"""

from typing import Dict, Any, List
import time
from backend.ml.feature_extractor import MLFeatureVector


DEFAULT_PROFILES: Dict[str, Dict[str, float]] = {
    "IP Camera": {
        "packets_per_min": 350.0,
        "connections_per_min": 8.0,
        "unique_dest_ips": 3.0,
        "unique_dest_ports": 4.0,
        "bytes_sent_kb": 1228.0,
    },
    "Smart TV": {
        "packets_per_min": 480.0,
        "connections_per_min": 12.0,
        "unique_dest_ips": 6.0,
        "unique_dest_ports": 5.0,
        "bytes_sent_kb": 600.0,
    },
    "Router / Gateway": {
        "packets_per_min": 900.0,
        "connections_per_min": 25.0,
        "unique_dest_ips": 15.0,
        "unique_dest_ports": 10.0,
        "bytes_sent_kb": 2048.0,
    },
    "Workstation / PC": {
        "packets_per_min": 650.0,
        "connections_per_min": 20.0,
        "unique_dest_ips": 12.0,
        "unique_dest_ports": 8.0,
        "bytes_sent_kb": 1500.0,
    },
    "IoT Sensor": {
        "packets_per_min": 120.0,
        "connections_per_min": 4.0,
        "unique_dest_ips": 2.0,
        "unique_dest_ports": 2.0,
        "bytes_sent_kb": 180.0,
    },
}


class DeviceBaselineEngine:
    """Maintains rolling per-device behavioral baselines."""

    def __init__(self, alpha: float = 0.25):
        self.alpha = alpha
        self.baselines: Dict[str, Dict[str, Any]] = {}

    def get_or_init_baseline(self, ip: str, category: str = "IoT Sensor") -> Dict[str, Any]:
        if ip not in self.baselines:
            defaults = DEFAULT_PROFILES.get(category, DEFAULT_PROFILES["IoT Sensor"]).copy()
            self.baselines[ip] = {
                "category": category,
                "samples": 1,
                "last_updated": time.time(),
                "metrics": defaults,
            }
        return self.baselines[ip]

    def update_baseline(self, ip: str, category: str, vec: MLFeatureVector) -> Dict[str, Any]:
        """Update baseline using exponential moving average (only on benign/normal observations)."""
        entry = self.get_or_init_baseline(ip, category)
        m = entry["metrics"]
        current = vec.to_flat_dict()
        for key in list(m.keys()):
            if key in current:
                m[key] = round((1.0 - self.alpha) * m[key] + self.alpha * float(current[key]), 2)
        entry["samples"] += 1
        entry["last_updated"] = time.time()
        return entry

    def compute_deviations(self, ip: str, category: str, vec: MLFeatureVector) -> Dict[str, Any]:
        """Compare current feature vector against the device's learned baseline."""
        entry = self.get_or_init_baseline(ip, category)
        base = entry["metrics"]
        cur = vec.to_flat_dict()

        ratios: Dict[str, float] = {}
        alerts: List[str] = []

        for key, base_val in base.items():
            cur_val = float(cur.get(key, base_val))
            ratio = cur_val / max(float(base_val), 1.0)
            ratios[key] = round(ratio, 2)

            if ratio >= 3.0:
                alerts.append(
                    f"{key.replace('_', ' ').title()} surged {ratio:.1f}x above baseline "
                    f"({cur_val:.0f} vs {base_val:.0f})"
                )

        max_ratio = max(ratios.values()) if ratios else 1.0
        # Normalized shift score 0-100
        shift_score = min(100.0, max(0.0, (max_ratio - 1.0) * 12.5))

        return {
            "baseline_metrics": base,
            "current_metrics": {k: cur.get(k) for k in base},
            "deviation_ratios": ratios,
            "max_deviation_ratio": round(max_ratio, 2),
            "behavioral_shift_score": round(shift_score, 1),
            "deviation_alerts": alerts,
        }
