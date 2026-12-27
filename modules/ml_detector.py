"""Isolation Forest anomaly detection on LOGIN BEHAVIOUR (Stage 2 enhancement).

The model learns what normal login behaviour looks like (from synthetic normal data)
and flags IPs whose behaviour is very different, e.g. many failures, many usernames,
very fast attempts, or a success after many failures.
"""
from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest

from modules.feature_engineering import (
    FEATURE_COLUMNS,
    extract_login_features,
    generate_training_data,
)

MODEL_VERSION = 2  # version 1 was the old web-traffic model


class MLAnomalyDetector:
    """Scikit-learn Isolation Forest detector for unusual login behaviour per IP."""

    def __init__(self, model_path=None, contamination=0.02, random_state=42):
        self.model_path = Path(model_path) if model_path else Path("ml_models/isolation_forest.joblib")
        # contamination = the share of training rows the model should treat as "unusual".
        # Our training data has 2% attack-like rows, so contamination is 0.02.
        self.contamination = float(contamination)
        self.random_state = int(random_state)
        self.model = None
        self._load_or_train()

    def _load_or_train(self):
        """Loads the saved model. Retrains if it is missing, broken, or uses old features."""
        if self.model_path.exists():
            try:
                bundle = joblib.load(self.model_path)
                if isinstance(bundle, dict) and bundle.get("features") == FEATURE_COLUMNS:
                    self.model = bundle["model"]
                    return
                print("[MLAnomalyDetector] Saved model uses old features. Retraining.")
            except Exception as e:
                print(f"[MLAnomalyDetector] Warning: failed to load model from {self.model_path}: {e}")
        self.train_baseline()

    def train_baseline(self, num_samples=2500):
        """Trains the Isolation Forest on synthetic login behaviour and saves it.

        The data is 98% normal behaviour + 2% attack-like rows (no labels are given).
        """
        df_normal = generate_training_data(num_samples=num_samples, attack_share=self.contamination,
                                           random_seed=self.random_state)
        self.model = IsolationForest(
            n_estimators=200,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(df_normal[FEATURE_COLUMNS])

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {"model": self.model, "features": FEATURE_COLUMNS, "version": MODEL_VERSION},
            self.model_path,
        )
        return self.model

    def score_features(self, feature_df):
        """Returns (predictions, scores). Prediction -1 = unusual, 1 = normal. Lower score = more unusual."""
        X = feature_df[FEATURE_COLUMNS].fillna(0.0)
        return self.model.predict(X), self.model.decision_function(X)

    def predict_features(self, feature_df, metadata_list, severity="MEDIUM"):
        """Returns at most ONE ML_ANOMALY incident per IP (the window with the worst score)."""
        if self.model is None:
            self._load_or_train()
        if feature_df.empty or not metadata_list:
            return []

        preds, scores = self.score_features(feature_df)

        # Keep only the most unusual window for each IP
        worst = {}
        for idx, (pred, score) in enumerate(zip(preds, scores)):
            if pred != -1:
                continue
            ip = metadata_list[idx]["source_ip"]
            if ip not in worst or score < worst[ip][1]:
                worst[ip] = (idx, score)

        anomalies = []
        for ip, (idx, score) in worst.items():
            meta = metadata_list[idx]
            row = feature_df.iloc[idx]
            details = (
                f"{int(row['attempt_count'])} login attempts, "
                f"{row['failure_ratio']:.0%} failed, "
                f"{int(row['distinct_usernames'])} username(s) tried, "
                f"{int(row['invalid_user_count'])} invalid username(s), "
                f"{row['attempts_per_minute']}/min, "
                f"{row['night_ratio']:.0%} at night"
            )
            if row["success_after_failures"]:
                details += ", SUCCESS after several failures (possible break-in)"
            anomalies.append({
                "source_ip": ip,
                "incident_type": "ML_ANOMALY",
                "severity": severity,
                "detection_method": "MACHINE_LEARNING",
                "description": (
                    f"Unusual login behaviour from {ip} detected by the Isolation Forest model "
                    f"(anomaly score {score:.3f}; below 0 means unusual): {details}."
                ),
                "observed_value": f"Anomaly Score: {score:.3f}",
                "threshold_value": f"Contamination: {self.contamination}",
                "first_detected": meta["first_detected"],
                "last_detected": meta["last_detected"],
            })
        return anomalies

    def analyze_logs(self, log_records, window_minutes=60, severity="MEDIUM"):
        """Takes raw log records, builds login features, and returns ML_ANOMALY incidents."""
        feature_df, metadata = extract_login_features(log_records, window_minutes=window_minutes)
        if feature_df.empty:
            return []
        return self.predict_features(feature_df, metadata, severity=severity)
