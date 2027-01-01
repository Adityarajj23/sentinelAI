import datetime
import math
import os
import sys
from unittest.mock import MagicMock

import pandas as pd
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import detector
import evaluate as eval_module


class InMemoryCollection:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    def find(self, query=None):
        if not query:
            return list(self.docs)
        results = []
        for doc in self.docs:
            if _matches(doc, query):
                results.append(dict(doc))
        return results

    def find_one(self, query=None):
        matches = self.find(query)
        return matches[0] if matches else None

    def insert_one(self, doc):
        self.docs.append(dict(doc))
        return MagicMock(inserted_id=f"id_{len(self.docs)}")


def _matches(doc, query):
    for key, expected in query.items():
        value = doc.get(key)
        if isinstance(expected, dict) and "$gte" in expected:
            if value is None or value < expected["$gte"]:
                return False
        elif value != expected:
            return False
    return True


def test_compute_ip_features_empty_returns_expected_columns():
    df = detector.compute_ip_features([])
    assert df.empty
    assert list(df.columns) == ["ip_address"] + detector.FEATURE_COLUMNS


def test_compute_ip_features_calculates_all_four_metrics_accurately():
    base = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
    logs = [
        # Deliberately unsorted timestamps: t=0, 2, 6, 12 -> diffs=[2, 4, 6], pop std = sqrt(8/3)
        {"ip_address": "1.1.1.1", "endpoint": "/api/login", "status_code": 401, "timestamp": base + datetime.timedelta(seconds=6)},
        {"ip_address": "1.1.1.1", "endpoint": "/api/login", "status_code": 401, "timestamp": base},
        {"ip_address": "1.1.1.1", "endpoint": "/api/payment", "status_code": 200, "timestamp": base + datetime.timedelta(seconds=12)},
        {"ip_address": "1.1.1.1", "endpoint": "/api/login", "status_code": 403, "timestamp": base + datetime.timedelta(seconds=2)},
    ]

    feats = detector.compute_ip_features(logs).set_index("ip_address")
    assert feats.loc["1.1.1.1", "request_count"] == 4
    assert feats.loc["1.1.1.1", "unique_endpoints"] == 2
    assert math.isclose(feats.loc["1.1.1.1", "failed_request_ratio"], 0.75, rel_tol=1e-6)
    assert math.isclose(feats.loc["1.1.1.1", "inter_arrival_std"], math.sqrt(8 / 3), rel_tol=1e-6)


def test_compute_ip_features_handles_short_streams_and_missing_status():
    base = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
    logs = [
        {"ip_address": "single", "endpoint": "/api/add-to-cart", "status_code": 200, "timestamp": base},
        {"ip_address": "pair", "endpoint": "/api/add-to-cart", "timestamp": base},
        {"ip_address": "pair", "endpoint": "/api/payment", "timestamp": base + datetime.timedelta(seconds=5)},
    ]

    feats = detector.compute_ip_features(logs).set_index("ip_address")
    assert feats.loc["single", "inter_arrival_std"] == 0.0
    assert feats.loc["single", "failed_request_ratio"] == 0.0
    assert feats.loc["pair", "inter_arrival_std"] == 0.0
    assert feats.loc["pair", "failed_request_ratio"] == 0.0


def test_baseline_model_flags_attacks_and_allows_normal_traffic():
    model = detector.get_baseline_model()
    samples = pd.DataFrame([
        {"request_count": 6, "unique_endpoints": 2, "failed_request_ratio": 0.0, "inter_arrival_std": 4.5},
        {"request_count": 1, "unique_endpoints": 1, "failed_request_ratio": 0.0, "inter_arrival_std": 0.0},
        {"request_count": 110, "unique_endpoints": 1, "failed_request_ratio": 0.9, "inter_arrival_std": 0.08},
        {"request_count": 18, "unique_endpoints": 1, "failed_request_ratio": 0.95, "inter_arrival_std": 0.07},
    ])
    preds = model.predict(samples[detector.FEATURE_COLUMNS]).tolist()
    assert preds[0] == 1
    assert preds[1] == 1
    assert preds[2] == -1
    assert preds[3] == -1


def test_run_detection_respects_60s_window_and_rule_threshold(monkeypatch):
    monkeypatch.setattr(detector, "DETECTION_WINDOW_SECONDS", 60)
    monkeypatch.setattr(detector, "REQUEST_RATE_THRESHOLD_PER_MINUTE", 20)

    now = datetime.datetime.now(datetime.timezone.utc)
    logs = []
    # Single active IP with 25 rapid failed logins inside the 60s window
    for i in range(25):
        logs.append({
            "ip_address": "88.88.88.88",
            "endpoint": "/api/login",
            "status_code": 401,
            "timestamp": now - datetime.timedelta(seconds=25 - i * 0.5),
        })
    # Old attacker outside 60s window should be ignored
    for i in range(80):
        logs.append({
            "ip_address": "77.77.77.77",
            "endpoint": "/api/login",
            "status_code": 401,
            "timestamp": now - datetime.timedelta(seconds=90 + i),
        })

    logs_col = InMemoryCollection(logs)
    alerts_col = InMemoryCollection()

    detector.run_detection(logs_collection=logs_col, alerts_collection=alerts_col)
    alert_ips = {a["ip_address"] for a in alerts_col.docs}
    alert_types = {a["type"] for a in alerts_col.docs}

    assert alert_ips == {"88.88.88.88"}
    assert alert_types == {"Rule-based", "ML-based"}

    rule_alert = next(a for a in alerts_col.docs if a["type"] == "Rule-based")
    assert ">20 req/min" in rule_alert["reason"]
    assert rule_alert["features"]["failed_request_ratio"] == 1.0
    assert "anomaly_score" in rule_alert

    # Running again immediately should deduplicate alerts within 5 minutes
    detector.run_detection(logs_collection=logs_col, alerts_collection=alerts_col)
    assert len(alerts_col.docs) == 2


def test_evaluate_requires_distinct_seeds_and_reports_valid_metrics():
    with pytest.raises(ValueError):
        eval_module.evaluate(train_seed=42, test_seed=42)

    results, per_category, total_test, total_train = eval_module.evaluate(train_seed=42, test_seed=1337)
    assert total_train > 0
    assert total_test == sum(v["count"] for v in per_category.values())

    for strategy in ("Rule only", "Isolation Forest only", "Combined (Rule OR IF)"):
        metrics = results[strategy]
        assert 0.0 <= metrics["precision"] <= 1.0
        assert 0.0 <= metrics["recall"] <= 1.0
        assert 0.0 <= metrics["fpr"] <= 1.0

    # Combined recall should be >= rule-only recall
    assert results["Combined (Rule OR IF)"]["recall"] >= results["Rule only"]["recall"]
