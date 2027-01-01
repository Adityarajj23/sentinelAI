import datetime
import os
import time
import uuid

import pandas as pd
from dotenv import load_dotenv
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "sentinel_db")
DETECTION_INTERVAL_SECONDS = int(os.getenv("DETECTION_INTERVAL_SECONDS", "10"))
REQUEST_RATE_THRESHOLD = int(os.getenv("REQUEST_RATE_THRESHOLD", "50"))

_default_client = None
_default_logs_collection = None
_default_alerts_collection = None


def _get_default_collections():
    global _default_client, _default_logs_collection, _default_alerts_collection
    if _default_client is None:
        _default_client = MongoClient(MONGO_URI)
        db = _default_client[MONGO_DB_NAME]
        _default_logs_collection = db["api_logs"]
        _default_alerts_collection = db["api_alerts"]
    return _default_logs_collection, _default_alerts_collection


def run_detection(logs_collection=None, alerts_collection=None):
    if logs_collection is None or alerts_collection is None:
        default_logs, default_alerts = _get_default_collections()
        logs_collection = logs_collection if logs_collection is not None else default_logs
        alerts_collection = alerts_collection if alerts_collection is not None else default_alerts

    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] Running anomaly detection...", flush=True)
    one_hour_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    logs = list(logs_collection.find({"timestamp": {"$gte": one_hour_ago}}))

    if not logs:
        return

    df = pd.DataFrame(logs)

    ip_stats = df.groupby("ip_address").agg(
        request_count=("timestamp", "count"),
        unique_endpoints=("endpoint", "nunique"),
    ).reset_index()

    suspicious_ips = ip_stats[ip_stats["request_count"] > REQUEST_RATE_THRESHOLD]["ip_address"].tolist()
    for ip in suspicious_ips:
        create_alert(
            ip,
            "Rule-based",
            f"High request rate detected (>{REQUEST_RATE_THRESHOLD} req/hr).",
            severity="high",
            confidence=95,
            alerts_collection=alerts_collection,
        )

    if len(ip_stats) >= 3:
        features = ip_stats[["request_count", "unique_endpoints"]]
        model = IsolationForest(contamination=0.1, random_state=42)
        ip_stats["anomaly"] = model.fit_predict(features)

        ml_anomalies = ip_stats[ip_stats["anomaly"] == -1]["ip_address"].tolist()
        for ip in ml_anomalies:
            create_alert(
                ip,
                "ML-based",
                "Isolation Forest detected unusual traffic pattern.",
                severity="medium",
                confidence=72,
                alerts_collection=alerts_collection,
            )


def create_alert(ip, alert_type, reason, severity="medium", confidence=70, alerts_collection=None):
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
        alerts_collection.insert_one({
            "id": str(uuid.uuid4()),
            "ip_address": ip,
            "type": alert_type,
            "reason": reason,
            "severity": severity,
            "confidence": confidence,
            "timestamp": datetime.datetime.now(datetime.timezone.utc),
            "status": "new",
            "ai_insight": "",
        })


if __name__ == "__main__":
    logs_col, alerts_col = _get_default_collections()
    while True:
        try:
            run_detection(logs_col, alerts_col)
        except Exception as e:
            print(f"Detection loop error: {e}", flush=True)
        time.sleep(DETECTION_INTERVAL_SECONDS)
