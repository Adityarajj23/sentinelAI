import datetime
import hmac
import ipaddress
import os
import random
import threading
import time
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, g, jsonify, request
from flask_cors import CORS
from google import genai
from bson.objectid import ObjectId
from pymongo import MongoClient

from detector import DETECTION_INTERVAL_SECONDS, run_detection
from investigator import investigate_alert

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "sentinel_db")
FRONTEND_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in os.getenv("FRONTEND_ORIGIN", "http://localhost:5173").split(",")
    if origin.strip()
]
BACKEND_PORT = int(os.getenv("BACKEND_PORT", "5000"))
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"
DEMO_MODE = os.getenv("DEMO_MODE", "true").lower() == "true"
DEMO_ADMIN_TOKEN = os.getenv("DEMO_ADMIN_TOKEN", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

API_LOG_TTL_SECONDS = 24 * 60 * 60  # 24 hours
DEMO_DURATION_SECONDS = 30
DEMO_ATTACK_DELAY_SECONDS = 4
SIMULATOR_ENVIRON_KEY = "sentinel.simulator"

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": FRONTEND_ORIGINS}})

# MongoDB connection
client = MongoClient(MONGO_URI)
db = client[MONGO_DB_NAME]
logs_collection = db["api_logs"]
alerts_collection = db["api_alerts"]
blocked_ips_collection = db["blocked_ips"]

# In-memory state for the single-flight 30s demo runner
_demo_lock = threading.Lock()
_demo_state = {
    "running": False,
    "started_at": None,
    "ends_at": None,
    "last_finished_at": None,
    "normal_count": 0,
    "attack_count": 0,
}

# Guard for starting the detector daemon thread once per worker process
_startup_lock = threading.Lock()
_detector_started = False


def ensure_indexes():
    try:
        logs_collection.create_index("timestamp", expireAfterSeconds=API_LOG_TTL_SECONDS)
    except Exception as e:
        print(f"Warning: failed to ensure TTL index on api_logs: {e}", flush=True)
    try:
        blocked_ips_collection.create_index("ip_address", unique=True)
    except Exception as e:
        print(f"Warning: failed to ensure index on blocked_ips: {e}", flush=True)


def _detector_loop():
    while True:
        try:
            run_detection(logs_collection=logs_collection, alerts_collection=alerts_collection)
        except Exception as e:
            print(f"Detector thread error: {e}", flush=True)
        time.sleep(DETECTION_INTERVAL_SECONDS)


def start_detector_thread():
    global _detector_started
    with _startup_lock:
        if _detector_started:
            return
        thread = threading.Thread(target=_detector_loop, name="sentinel-detector", daemon=True)
        thread.start()
        _detector_started = True


def _extract_forwarded_ip(header_value):
    """Safely parse a comma-separated X-Forwarded-For list and return the first valid IP."""
    if not header_value:
        return None
    for part in header_value.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def _resolve_client_ip():
    """Trust X-Forwarded-For only for in-process simulator requests."""
    if request.environ.get(SIMULATOR_ENVIRON_KEY) is True:
        forwarded_ip = _extract_forwarded_ip(request.headers.get("X-Forwarded-For", ""))
        if forwarded_ip:
            return forwarded_ip
    return request.remote_addr or "unknown"


def _build_demo_status_snapshot_locked():
    now = datetime.datetime.now(datetime.timezone.utc)
    running = bool(_demo_state["running"])
    started_at = _demo_state["started_at"]
    ends_at = _demo_state["ends_at"]
    last_finished_at = _demo_state["last_finished_at"]
    normal_count = _demo_state["normal_count"]
    attack_count = _demo_state["attack_count"]

    remaining_seconds = 0
    if running and ends_at is not None:
        remaining_seconds = max(0, int((ends_at - now).total_seconds() + 0.999))

    return {
        "running": running,
        "duration_seconds": DEMO_DURATION_SECONDS,
        "remaining_seconds": remaining_seconds,
        "started_at": started_at.isoformat() if started_at else None,
        "ends_at": ends_at.isoformat() if ends_at else None,
        "last_finished_at": last_finished_at.isoformat() if last_finished_at else None,
        "normal_count": normal_count,
        "attack_count": attack_count,
    }


def _get_demo_status_snapshot():
    with _demo_lock:
        return _build_demo_status_snapshot_locked()


def _run_demo_traffic(duration_seconds):
    normal_ips = ["192.168.1.10", "10.0.0.5", "172.16.0.2"]
    attacker_ip = "99.99.99.99"
    normal_endpoints = [
        ("/api/login", lambda: {"username": "admin" if random.random() < 0.9 else "user_typo"}),
        ("/api/payment", lambda: {"amount": random.randint(10, 500)}),
        ("/api/add-to-cart", lambda: {"item_id": random.randint(1, 100)}),
    ]
    attack_usernames = ["root", "guest", "test", "admin123", "administrator"]

    start = time.monotonic()
    deadline = start + duration_seconds
    next_normal = start
    next_attack = start + DEMO_ATTACK_DELAY_SECONDS

    try:
        with app.test_client() as test_client:
            while True:
                now = time.monotonic()
                if now >= deadline:
                    break

                did_work = False

                if now >= next_normal:
                    ip = random.choice(normal_ips)
                    endpoint, payload_gen = random.choice(normal_endpoints)
                    try:
                        test_client.post(
                            endpoint,
                            json=payload_gen(),
                            headers={"X-Forwarded-For": ip, "User-Agent": "SentinelDemo/1.0"},
                            environ_overrides={SIMULATOR_ENVIRON_KEY: True},
                        )
                        with _demo_lock:
                            _demo_state["normal_count"] += 1
                    except Exception as e:
                        print(f"Demo normal request error: {e}", flush=True)
                    next_normal = time.monotonic() + random.uniform(0.8, 1.5)
                    did_work = True

                now = time.monotonic()
                if now < deadline and now >= next_attack:
                    try:
                        username = "admin" if random.random() < 0.08 else random.choice(attack_usernames)
                        test_client.post(
                            "/api/login",
                            json={"username": username},
                            headers={"X-Forwarded-For": attacker_ip, "User-Agent": "SentinelDemoAttack/1.0"},
                            environ_overrides={SIMULATOR_ENVIRON_KEY: True},
                        )
                        with _demo_lock:
                            _demo_state["attack_count"] += 1
                    except Exception as e:
                        print(f"Demo attack request error: {e}", flush=True)
                    next_attack = time.monotonic() + 0.05
                    did_work = True

                if not did_work:
                    next_wake = min(next_normal, next_attack, deadline)
                    sleep_for = max(0.01, min(0.1, next_wake - time.monotonic()))
                    time.sleep(sleep_for)
    except Exception as e:
        print(f"Demo runner thread error: {e}", flush=True)
    finally:
        with _demo_lock:
            _demo_state["running"] = False
            _demo_state["last_finished_at"] = datetime.datetime.now(datetime.timezone.utc)


def require_admin_token(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not DEMO_ADMIN_TOKEN:
            return jsonify({"error": "Admin token is not configured on server."}), 503

        provided = request.headers.get("X-Admin-Token", "")
        if not provided or not hmac.compare_digest(provided, DEMO_ADMIN_TOKEN):
            return jsonify({"error": "Unauthorized alert status update."}), 401
        return fn(*args, **kwargs)

    return wrapper


@app.before_request
def prepare_request_log():
    g._pending_log = None

    # Skip logging for CORS preflight
    if request.method == 'OPTIONS':
        return

    # Skip health checks and self-referential dashboard/control traffic so the graph only tracks API activity.
    if (
        request.path == '/health'
        or request.path.startswith('/api/dashboard')
        or request.path.startswith('/api/explain')
        or request.path.startswith('/api/demo/')
        or request.path.startswith('/api/alerts/')
        or request.path.startswith('/api/blocked-ips')
    ):
        return

    client_ip = _resolve_client_ip()
    g._pending_log = {
        "ip_address": client_ip,
        "endpoint": request.path,
        "method": request.method,
        "payload": request.get_json(silent=True) or {},
        "timestamp": datetime.datetime.now(datetime.timezone.utc),
        "user_agent": request.headers.get("User-Agent"),
    }

    # Enforce human-approved IP blocks on monitored API traffic routes.
    if request.path in ('/api/login', '/api/payment', '/api/add-to-cart'):
        try:
            if blocked_ips_collection.find_one({"ip_address": client_ip}):
                return jsonify({"error": "IP address is blocked."}), 403
        except Exception as e:
            print(f"Warning: blocked IP lookup failed: {e}", flush=True)


@app.after_request
def persist_request_log(response):
    log_entry = getattr(g, "_pending_log", None)
    if log_entry is not None:
        log_entry["status_code"] = response.status_code
        # Fire and forget logging
        try:
            logs_collection.insert_one(log_entry)
        except Exception as e:
            print(f"Failed to log request: {e}", flush=True)
    return response


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"}), 200


@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    # Simulate processing time
    time.sleep(0.1)
    if username == "admin":
        return jsonify({"status": "success", "message": "Logged in successfully"})
    return jsonify({"status": "failure", "message": "Invalid credentials"}), 401


@app.route('/api/payment', methods=['POST'])
def payment():
    data = request.get_json(silent=True) or {}
    amount = data.get('amount', 0)
    time.sleep(0.2)
    if amount > 10000:
        return jsonify({"status": "flagged", "message": "Transaction requires manual review"}), 202
    return jsonify({"status": "success", "message": "Payment processed"}), 200


@app.route('/api/add-to-cart', methods=['POST'])
def add_to_cart():
    time.sleep(0.05)
    return jsonify({"status": "success", "message": "Item added to cart"}), 200


@app.route('/api/dashboard', methods=['GET'])
def get_dashboard():
    window = (request.args.get('window') or '1h').strip().lower()
    window_hours_map = {
        '1h': 1,
        '5h': 5,
        '24h': 24,
    }
    bucket_minutes_map = {
        '1h': 1,
        '5h': 5,
        '24h': 15,
    }

    hours = window_hours_map.get(window, 1)
    bucket_minutes = bucket_minutes_map.get(window, 1)

    alerts = list(alerts_collection.find().sort("timestamp", -1).limit(20))
    for a in alerts:
        a['_id'] = str(a['_id'])
        for field in ('timestamp', 'updated_at'):
            value = a.get(field)
            if isinstance(value, datetime.datetime):
                if value.tzinfo is None:
                    value = value.replace(tzinfo=datetime.timezone.utc)
                a[field] = value.isoformat()

    since_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    logs = list(logs_collection.find({"timestamp": {"$gte": since_time}}))

    anomalies_count = alerts_collection.count_documents({"timestamp": {"$gte": since_time}})
    ips = set()
    reqs_by_bucket = {}

    for log in logs:
        ips.add(log.get('ip_address'))
        t = log.get('timestamp')
        if t:
            if t.tzinfo is None:
                t = t.replace(tzinfo=datetime.timezone.utc)
            local_t = t.astimezone()
            floored_minute = local_t.minute - (local_t.minute % bucket_minutes)
            bucket_time = local_t.replace(minute=floored_minute, second=0, microsecond=0)
            reqs_by_bucket[bucket_time] = reqs_by_bucket.get(bucket_time, 0) + 1

    label_format = '%H:%M' if hours <= 5 else '%d %b %H:%M'
    chart_data = [
        {"time": bucket.strftime(label_format), "reqs": count}
        for bucket, count in sorted(reqs_by_bucket.items())
    ]

    blocked_ips = [
        doc["ip_address"]
        for doc in blocked_ips_collection.find({}, {"_id": 0, "ip_address": 1})
        if doc.get("ip_address")
    ]

    return jsonify({
        "stats": {
            "requests": len(logs),
            "anomalies": anomalies_count,
            "activeIps": len(ips)
        },
        "alerts": alerts,
        "blockedIps": blocked_ips,
        "chart": chart_data[-60:],
        "window": window,
    })


@app.route('/api/explain/<alert_id>', methods=['GET'])
def explain_anomaly(alert_id):
    try:
        alert = alerts_collection.find_one({"_id": ObjectId(alert_id)})
    except Exception:
        alert = alerts_collection.find_one({"id": alert_id})

    if not alert:
        return jsonify({"insight": "Alert not found or already dismissed."}), 404

    ip = alert.get("ip_address", "Unknown IP")
    reason = alert.get("reason", "")
    features = alert.get("features") or {}
    feature_context = ""
    if features:
        feature_context = (
            f" 60s window metrics: {features.get('request_count')} requests, "
            f"{features.get('unique_endpoints')} unique endpoints, "
            f"{round(float(features.get('failed_request_ratio', 0)) * 100, 1)}% failed, "
            f"inter-arrival std {features.get('inter_arrival_std')}s."
        )

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return jsonify({"insight": f"Sentinel detected an attack from {ip} because of {reason}. To see real AI analysis, you must set GEMINI_API_KEY environment variable running the backend."})

    prompt = (
        f"You are a cybersecurity expert analyzing API traffic. We flagged an IP '{ip}' for '{reason}'.{feature_context} "
        "Explain why this exact behavior is dangerous and what type of attack it signifies in 2 short actionable sentences."
    )

    insight = None
    last_error = None
    max_attempts = 3

    for attempt in range(max_attempts):
        try:
            client = genai.Client(api_key=api_key)
            response = client.models.generate_content(
                model=GEMINI_MODEL,
                contents=prompt,
            )
            insight = (response.text or "").strip()
            if insight:
                break
            last_error = "Empty AI response"
        except Exception as e:
            last_error = str(e)
            # Retry transient model saturation errors.
            if "503" in last_error or "UNAVAILABLE" in last_error.upper():
                if attempt < max_attempts - 1:
                    time.sleep(1 + attempt)
                    continue
            break

    if not insight:
        if last_error and ("503" in last_error or "UNAVAILABLE" in last_error.upper()):
            insight = (
                f"Model temporarily unavailable due to high demand. Based on current signal '{reason}', "
                f"traffic from {ip} likely indicates automated abuse; keep monitoring and apply temporary rate-limits or IP blocking."
            )
        else:
            insight = f"Failed to generate insight via AI: {last_error or 'Unknown error'}"

    return jsonify({"insight": insight})


def find_alert_by_id(alert_id):
    try:
        alert = alerts_collection.find_one({"_id": ObjectId(alert_id)})
        if alert:
            return alert
    except Exception:
        pass

    return alerts_collection.find_one({"id": alert_id})


@app.route('/api/alerts/<alert_id>/investigate', methods=['POST'])
def investigate_alert_route(alert_id):
    alert = find_alert_by_id(alert_id)
    if not alert:
        return jsonify({'error': 'Alert not found.'}), 404

    payload = request.get_json(silent=True) or {}
    force = bool(payload.get('force', False))

    cached_result = alert.get('investigation')
    if cached_result and not force:
        return jsonify({
            'alert_id': str(alert.get('id') or alert.get('_id')),
            'cached': True,
            'investigation': cached_result,
        })

    result = investigate_alert(
        alert=alert,
        logs_collection=logs_collection,
        alerts_collection=alerts_collection,
        api_key=os.environ.get('GEMINI_API_KEY', ''),
        model_name=GEMINI_MODEL,
    )

    alerts_collection.update_one(
        {'_id': alert['_id']},
        {
            '$set': {
                'investigation': result,
                'updated_at': datetime.datetime.now(datetime.timezone.utc),
            }
        },
    )

    return jsonify({
        'alert_id': str(alert.get('id') or alert.get('_id')),
        'cached': False,
        'investigation': result,
    })


@app.route('/api/blocked-ips', methods=['GET'])
def list_blocked_ips():
    entries = []
    for doc in blocked_ips_collection.find().sort("blocked_at", -1):
        entry = {
            "ip_address": doc.get("ip_address"),
            "reason": doc.get("reason", ""),
            "alert_id": doc.get("alert_id"),
            "blocked_by": doc.get("blocked_by", "human_admin"),
        }
        blocked_at = doc.get("blocked_at")
        if isinstance(blocked_at, datetime.datetime):
            if blocked_at.tzinfo is None:
                blocked_at = blocked_at.replace(tzinfo=datetime.timezone.utc)
            entry["blocked_at"] = blocked_at.isoformat()
        entries.append(entry)
    return jsonify({"blocked_ips": entries})


@app.route('/api/blocked-ips', methods=['POST'])
@require_admin_token
def block_ip():
    payload = request.get_json(silent=True) or {}
    raw_ip = str(payload.get("ip_address", "")).strip()
    try:
        ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return jsonify({"error": "Invalid IP address."}), 400

    reason = str(payload.get("reason", "")).strip()[:240]
    alert_id = str(payload.get("alert_id", "")).strip()[:64] or None
    now = datetime.datetime.now(datetime.timezone.utc)

    blocked_ips_collection.update_one(
        {"ip_address": ip},
        {
            "$set": {
                "ip_address": ip,
                "reason": reason,
                "alert_id": alert_id,
                "blocked_at": now,
                "blocked_by": "human_admin",
            }
        },
        upsert=True,
    )

    return jsonify({
        "status": "blocked",
        "entry": {
            "ip_address": ip,
            "reason": reason,
            "alert_id": alert_id,
            "blocked_at": now.isoformat(),
            "blocked_by": "human_admin",
        },
    }), 201


@app.route('/api/blocked-ips/<path:ip_address>', methods=['DELETE'])
@require_admin_token
def unblock_ip(ip_address):
    try:
        ip = str(ipaddress.ip_address(str(ip_address).strip()))
    except ValueError:
        return jsonify({"error": "Invalid IP address."}), 400

    blocked_ips_collection.delete_one({"ip_address": ip})
    return jsonify({"status": "unblocked", "ip_address": ip})


@app.route('/api/alerts/<alert_id>/status', methods=['PATCH'])
@require_admin_token
def update_alert_status(alert_id):
    payload = request.get_json(silent=True) or {}
    status = str(payload.get('status', '')).strip().lower()
    allowed_statuses = {'new', 'investigating', 'resolved'}

    if status not in allowed_statuses:
        return jsonify({'error': 'Invalid alert status.'}), 400

    alert = find_alert_by_id(alert_id)
    if not alert:
        return jsonify({'error': 'Alert not found.'}), 404

    alerts_collection.update_one(
        {'_id': alert['_id']},
        {
            '$set': {
                'status': status,
                'updated_at': datetime.datetime.now(datetime.timezone.utc),
            }
        },
    )

    updated_alert = alerts_collection.find_one({'_id': alert['_id']})
    if updated_alert:
        if '_id' in updated_alert:
            updated_alert['_id'] = str(updated_alert['_id'])
        for field in ('timestamp', 'updated_at'):
            value = updated_alert.get(field)
            if isinstance(value, datetime.datetime):
                if value.tzinfo is None:
                    value = value.replace(tzinfo=datetime.timezone.utc)
                updated_alert[field] = value.isoformat()

    return jsonify({
        'status': 'updated',
        'alert': updated_alert,
    })


@app.route('/api/demo/status', methods=['GET'])
def demo_status():
    return jsonify({
        "demo_mode": DEMO_MODE,
        "state": _get_demo_status_snapshot(),
    })


@app.route('/api/demo/run', methods=['POST'])
def demo_run():
    if not DEMO_MODE:
        return jsonify({"error": "Demo mode is disabled."}), 403

    with _demo_lock:
        if _demo_state["running"]:
            return jsonify({
                "error": "A demo run is already in progress.",
                "state": _build_demo_status_snapshot_locked(),
            }), 409

        started_at = datetime.datetime.now(datetime.timezone.utc)
        ends_at = started_at + datetime.timedelta(seconds=DEMO_DURATION_SECONDS)
        _demo_state["running"] = True
        _demo_state["started_at"] = started_at
        _demo_state["ends_at"] = ends_at
        _demo_state["normal_count"] = 0
        _demo_state["attack_count"] = 0

        thread = threading.Thread(
            target=_run_demo_traffic,
            args=(DEMO_DURATION_SECONDS,),
            name="sentinel-demo-runner",
            daemon=True,
        )
        thread.start()
        snapshot = _build_demo_status_snapshot_locked()

    return jsonify({
        "status": "started",
        "message": f"Demo traffic started for {DEMO_DURATION_SECONDS} seconds.",
        "duration_seconds": DEMO_DURATION_SECONDS,
        "state": snapshot,
    }), 202


def _init_background_services():
    ensure_indexes()
    start_detector_thread()


if not FLASK_DEBUG or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
    _init_background_services()


if __name__ == '__main__':
    app.run(port=BACKEND_PORT, debug=FLASK_DEBUG)
