import datetime
import random

import numpy as np
from sklearn.ensemble import IsolationForest

from detector import (
    DETECTION_WINDOW_SECONDS,
    FEATURE_COLUMNS,
    REQUEST_RATE_THRESHOLD_PER_MINUTE,
    compute_ip_features,
    generate_normal_baseline,
)

TRAIN_SEED = 42
TEST_SEED = 1337


def _make_offsets(np_rng, count, window_seconds, jittered=True):
    if count <= 0:
        return []
    if jittered:
        return sorted(np_rng.uniform(0.0, float(window_seconds), size=count).tolist())
    # Scripted near-constant spacing with tiny jitter.
    step = float(window_seconds) / float(count)
    start = float(np_rng.uniform(0.0, min(1.0, step)))
    offsets = []
    for i in range(count):
        t = start + i * step + float(np_rng.uniform(-0.08 * step, 0.08 * step))
        offsets.append(max(0.0, min(float(window_seconds), t)))
    return sorted(offsets)


def generate_labelled_traffic(
    n_normal=120,
    n_busy_honest=20,
    n_flood=15,
    n_scan=15,
    n_slow_brute=15,
    window_seconds=DETECTION_WINDOW_SECONDS,
    seed=TEST_SEED,
):
    """Generate labelled 60-second API logs covering honest traffic and 3 attack classes."""
    rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)
    base_time = datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc)

    normal_endpoints = ["/api/login", "/api/payment", "/api/add-to-cart"]
    scan_endpoints = [
        "/api/admin",
        "/api/admin/users",
        "/api/debug",
        "/api/config",
        "/api/metrics",
        "/api/internal/health",
        "/api/internal/export",
        "/api/users",
        "/api/orders",
        "/api/payments",
        "/api/tokens",
        "/api/keys",
        "/api/graphql",
        "/api/v1/status",
        "/api/v1/dump",
        "/api/backup",
        "/api/env",
        "/api/swagger",
    ]

    logs = []
    labels = {}  # ip -> (is_attack: int, category: str)

    def add_ip_logs(ip, count, endpoints, fail_prob, fail_statuses, jittered, category, is_attack, burst_span=None):
        span = float(burst_span) if burst_span is not None else float(window_seconds)
        offsets = _make_offsets(np_rng, count, span, jittered=jittered)
        # Shift shorter bursts inside the window.
        shift = float(np_rng.uniform(0.0, max(0.0, float(window_seconds) - span)))
        labels[ip] = (is_attack, category)
        for offset in offsets:
            status_code = rng.choice(fail_statuses) if rng.random() < fail_prob else 200
            logs.append({
                "ip_address": ip,
                "endpoint": rng.choice(endpoints),
                "status_code": status_code,
                "timestamp": base_time + datetime.timedelta(seconds=shift + offset),
            })

    # Normal users (label = 0)
    for i in range(n_normal):
        ip = f"10.1.{i // 250}.{(i % 250) + 1}"
        roll = rng.random()
        count = rng.randint(1, 2) if roll < 0.15 else rng.randint(3, 14)
        ip_eps = rng.sample(normal_endpoints, k=rng.randint(1, len(normal_endpoints)))
        add_ip_logs(ip, count, ip_eps, rng.uniform(0.0, 0.10), [401], True, "normal", 0)

    # Busy but honest users (label = 0): high legitimate activity, low error rate, human jitter
    for i in range(n_busy_honest):
        ip = f"10.2.{i // 250}.{(i % 250) + 1}"
        count = rng.randint(20, 45)
        ip_eps = rng.sample(normal_endpoints, k=rng.randint(2, len(normal_endpoints)))
        add_ip_logs(ip, count, ip_eps, rng.uniform(0.0, 0.08), [401], True, "busy_honest", 0)

    # Attack 1: Flood (label = 1): high request burst exceeding rule threshold
    for i in range(n_flood):
        ip = f"198.51.100.{i + 1}"
        count = rng.randint(60, 140)
        ep_pool = rng.sample(normal_endpoints, k=rng.randint(1, 2))
        add_ip_logs(
            ip,
            count,
            ep_pool,
            rng.uniform(0.4, 0.95),
            [401, 429],
            False,
            "flood",
            1,
            burst_span=rng.uniform(10.0, 45.0),
        )

    # Attack 2: Endpoint scan (label = 1): below rule rate limit, probes many distinct endpoints
    for i in range(n_scan):
        ip = f"203.0.113.{i + 1}"
        count = rng.randint(20, 40)
        k_eps = rng.randint(8, min(len(scan_endpoints), count))
        ip_eps = rng.sample(scan_endpoints, k=k_eps)
        add_ip_logs(ip, count, ip_eps, rng.uniform(0.55, 0.90), [401, 403, 404], False, "endpoint_scan", 1)

    # Attack 3: Slow brute force (label = 1): below rule rate limit, single login endpoint, high 401 ratio
    for i in range(n_slow_brute):
        ip = f"192.0.2.{i + 1}"
        count = rng.randint(12, 28)
        add_ip_logs(ip, count, ["/api/login"], rng.uniform(0.85, 1.0), [401], False, "slow_brute_force", 1)

    return logs, labels


def compute_metrics(y_true, y_pred):
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def evaluate(train_seed=TRAIN_SEED, test_seed=TEST_SEED, rule_limit=REQUEST_RATE_THRESHOLD_PER_MINUTE):
    if train_seed == test_seed:
        raise ValueError("train_seed and test_seed must be different.")

    baseline_df = generate_normal_baseline(seed=train_seed)
    model = IsolationForest(n_estimators=100, contamination=0.02, random_state=train_seed)
    model.fit(baseline_df[FEATURE_COLUMNS])

    test_logs, labels = generate_labelled_traffic(seed=test_seed)
    features_df = compute_ip_features(test_logs)

    features_df["y_true"] = features_df["ip_address"].map(lambda ip: labels[ip][0])
    features_df["category"] = features_df["ip_address"].map(lambda ip: labels[ip][1])
    features_df["pred_rule"] = (features_df["request_count"] > rule_limit).astype(int)
    features_df["pred_if"] = (model.predict(features_df[FEATURE_COLUMNS]) == -1).astype(int)
    features_df["pred_combined"] = ((features_df["pred_rule"] == 1) | (features_df["pred_if"] == 1)).astype(int)

    y_true = features_df["y_true"].tolist()
    results = {
        "Rule only": compute_metrics(y_true, features_df["pred_rule"].tolist()),
        "Isolation Forest only": compute_metrics(y_true, features_df["pred_if"].tolist()),
        "Combined (Rule OR IF)": compute_metrics(y_true, features_df["pred_combined"].tolist()),
    }

    per_category = {}
    for category, group in features_df.groupby("category"):
        per_category[category] = {
            "count": int(len(group)),
            "rule_flagged": int(group["pred_rule"].sum()),
            "if_flagged": int(group["pred_if"].sum()),
            "combined_flagged": int(group["pred_combined"].sum()),
        }

    return results, per_category, len(features_df), len(baseline_df)


def main():
    results, per_category, total_test_ips, total_train_ips = evaluate()

    print("SentinelAI Detector Evaluation (No Server / Offline)")
    print("=" * 68)
    print(f"Train seed: {TRAIN_SEED} ({total_train_ips} normal baseline IPs)")
    print(f"Test seed : {TEST_SEED} ({total_test_ips} labelled IPs)")
    print(f"Window    : {DETECTION_WINDOW_SECONDS}s | Rule limit: >{REQUEST_RATE_THRESHOLD_PER_MINUTE} req/min")
    print()
    print(f"{'Strategy':<24} {'Precision':>10} {'Recall':>10} {'FPR':>10}   {'TP/FP/TN/FN'}")
    print("-" * 68)
    for name, m in results.items():
        counts = f"{m['tp']}/{m['fp']}/{m['tn']}/{m['fn']}"
        print(f"{name:<24} {m['precision']:>9.1%} {m['recall']:>9.1%} {m['fpr']:>9.1%}   {counts}")

    print()
    print("Flagged Count by Traffic Category")
    print("-" * 68)
    print(f"{'Category':<20} {'Total':>6} {'Rule':>8} {'IF':>8} {'Combined':>10}")
    for cat in ("normal", "busy_honest", "flood", "endpoint_scan", "slow_brute_force"):
        if cat in per_category:
            row = per_category[cat]
            print(f"{cat:<20} {row['count']:>6} {row['rule_flagged']:>8} {row['if_flagged']:>8} {row['combined_flagged']:>10}")


if __name__ == "__main__":
    main()
