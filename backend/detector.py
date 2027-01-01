import datetime
import math
import os
import random
import threading
import time
import uuid

import numpy as np
import pandas as pd
from dotenv import load_dotenv
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "sentinel_db")
DETECTION_INTERVAL_SECONDS = int(os.getenv("DETECTION_INTERVAL_SECONDS", "10"))
DETECTION_WINDOW_SECONDS = int(os.getenv("DETECTION_WINDOW_SECONDS", "60"))
REQUEST_RATE_THRESHOLD_PER_MINUTE = int(
    os.getenv("REQUEST_RATE_THRESHOLD_PER_MINUTE", os.getenv("REQUEST_RATE_THRESHOLD", "50"))
)

FEATURE_COLUMNS = [
    "request_count",
    "unique_endpoints",
    "failed_request_ratio",
    "inter_arrival_std",
]

_default_client = None
_default_logs_collection = None
_default_alerts_collection = None

_model_lock = threading.Lock()
_baseline_model = None


def _get_default_collections():
    global _default_client, _default_logs_collection, _default_alerts_collection
    if _default_client is None:
        _default_client = MongoClient(MONGO_URI)
        db = _default_client[MONGO_DB_NAME]
        _default_logs_collection = db["api_logs"]
        _default_alerts_collection = db["api_alerts"]
    return _default_logs_collection, _default_alerts_collection


def compute_ip_features(logs):
    """Compute per-IP behavioral features from request logs over the window."""
    columns = ["ip_address"] + FEATURE_COLUMNS
    if not logs:
        return pd.DataFrame(columns=columns)

    df = pd.DataFrame(logs).copy()
    if "ip_address" not in df.columns or "timestamp" not in df.columns:
        return pd.DataFrame(columns=columns)

    df["ip_address"] = df["ip_address"].fillna("unknown").astype(str)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["timestamp"])
    if df.empty:
        return pd.DataFrame(columns=columns)

    if "endpoint" not in df.columns:
        df["endpoint"] = ""
    else:
        df["endpoint"] = df["endpoint"].fillna("").astype(str)

    if "status_code" in df.columns:
        status_numeric = pd.to_numeric(df["status_code"], errors="coerce").fillna(0)
        df["is_failed"] = status_numeric >= 400
    else:
        df["is_failed"] = False

    rows = []
    for ip, group in df.groupby("ip_address", sort=False):
        ordered = group.sort_values("timestamp")
        request_count = int(len(ordered))
        unique_endpoints = int(ordered["endpoint"].nunique())
        failed_request_ratio = float(ordered["is_failed"].mean())

        diffs = ordered["timestamp"].diff().dt.total_seconds().dropna()
        if len(diffs) >= 2:
            std_val = float(diffs.std(ddof=0))
            inter_arrival_std = 0.0 if (math.isnan(std_val) or math.isinf(std_val)) else std_val
        else:
            inter_arrival_std = 0.0

        rows.append({
            "ip_address": ip,
            "request_count": request_count,
            "unique_endpoints": unique_endpoints,
            "failed_request_ratio": failed_request_ratio,
            "inter_arrival_std": inter_arrival_std,
        })

    return pd.DataFrame(rows, columns=columns)


def generate_normal_baseline(n_ips=300, window_seconds=DETECTION_WINDOW_SECONDS, seed=42):
    """Generate a synthetic baseline of normal API traffic across many IPs."""
    rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)
    base_time = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    endpoints = ["/api/login", "/api/payment", "/api/add-to-cart"]

    baseline_logs = []
    for i in range(n_ips):
        octet_a = 10 + (i // 250) % 200
        octet_b = 1 + (i % 250)
        ip = f"{octet_a}.0.{octet_b}.{(i * 7) % 250 + 1}"

        # Mix quiet single/few-request users and regular active browsers within 60s.
        roll = rng.random()
        if roll < 0.15:
            req_count = rng.randint(1, 2)
        elif roll < 0.75:
            req_count = rng.randint(3, 12)
        else:
            req_count = rng.randint(13, 24)

        fail_prob = rng.uniform(0.0, 0.12)
        # Human-like irregular request offsets across the window.
        offsets = sorted(np_rng.uniform(0.0, float(window_seconds), size=req_count).tolist())
        # Ensure normal active users browse at least 1-3 endpoints naturally.
        ip_endpoints = rng.sample(endpoints, k=min(len(endpoints), rng.randint(1, 3)))

        for offset in offsets:
            status_code = 401 if rng.random() < fail_prob else 200
            baseline_logs.append({
                "ip_address": ip,
                "endpoint": rng.choice(ip_endpoints),
                "status_code": status_code,
                "timestamp": base_time + datetime.timedelta(seconds=float(offset)),
            })

    return compute_ip_features(baseline_logs)


def get_baseline_model():
    """Return a cached IsolationForest trained on normal baseline traffic."""
    global _baseline_model
    if _baseline_model is not None:
        return _baseline_model

    with _model_lock:
        if _baseline_model is None:
            baseline_df = generate_normal_baseline()
            model = IsolationForest(
                n_estimators=100,
                contamination=0.02,
                random_state=42,
            )
            model.fit(baseline_df[FEATURE_COLUMNS])
            _baseline_model = model
    return _baseline_model


def run_detection(logs_collection=None, alerts_collection=None):
    if logs_collection is None or alerts_collection is None:
        default_logs, default_alerts = _get_default_collections()
        logs_collection = logs_collection if logs_collection is not None else default_logs
        alerts_collection = alerts_collection if alerts_collection is not None else default_alerts

    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] Running anomaly detection...", flush=True)
    window_start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=DETECTION_WINDOW_SECONDS)
    logs = list(logs_collection.find({"timestamp": {"$gte": window_start}}))

    if not logs:
        return

    ip_stats = compute_ip_features(logs)
    if ip_stats.empty:
        return

    model = get_baseline_model()
    feature_matrix = ip_stats[FEATURE_COLUMNS]
    ip_stats["anomaly"] = model.predict(feature_matrix)
    ip_stats["anomaly_score"] = model.decision_function(feature_matrix)

    for row in ip_stats.to_dict(orient="records"):
        ip = row["ip_address"]
        features = {
            "window_seconds": DETECTION_WINDOW_SECONDS,
            "request_count": int(row["request_count"]),
            "unique_endpoints": int(row["unique_endpoints"]),
            "failed_request_ratio": round(float(row["failed_request_ratio"]), 3),
            "inter_arrival_std": round(float(row["inter_arrival_std"]), 3),
        }
        anomaly_score = round(float(row["anomaly_score"]), 4)

        if row["request_count"] > REQUEST_RATE_THRESHOLD_PER_MINUTE:
            create_alert(
                ip,
                "Rule-based",
                f"High request rate detected (>{REQUEST_RATE_THRESHOLD_PER_MINUTE} req/min).",
                severity="high",
                confidence=95,
                alerts_collection=alerts_collection,
                features=features,
                anomaly_score=anomaly_score,
            )

        if row["anomaly"] == -1:
            create_alert(
                ip,
                "ML-based",
                "Isolation Forest detected unusual traffic pattern.",
                severity="medium",
                confidence=78,
                alerts_collection=alerts_collection,
                features=features,
                anomaly_score=anomaly_score,
            )


def create_alert(
    ip,
    alert_type,
    reason,
    severity="medium",
    confidence=70,
    alerts_collection=None,
    features=None,
    anomaly_score=None,
):
    if alerts_collection is None:
        _, alerts_collection = _get_default_collections()

    five_mins_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    recent_alert = alerts_collection.find_one({
        "ip_address": ip,
        "reason": reason,
        "timestamp": {"$gte": five_mins_ago},
    })
    if not recent_alert:
        print(f"ALERT: {ip} - {reason}", flush=True)
        alert_doc = {
            "id": str(uuid.uuid4()),
            "ip_address": ip,
            "type": alert_type,
            "reason": reason,
            "severity": severity,
            "confidence": confidence,
            "timestamp": datetime.datetime.now(datetime.timezone.utc),
            "status": "new",
            "ai_insight": "",
        }
        if features is not None:
            alert_doc["features"] = features
        if anomaly_score is not None:
            alert_doc["anomaly_score"] = anomaly_score
        alerts_collection.insert_one(alert_doc)


if __name__ == "__main__":
    logs_col, alerts_col = _get_default_collections()
    while True:
        try:
            run_detection(logs_col, alerts_col)
        except Exception as e:
            print(f"Detection loop error: {e}", flush=True)
        time.sleep(DETECTION_INTERVAL_SECONDS)
