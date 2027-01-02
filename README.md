# SentinelAI — Real-Time API Anomaly Detection & AI Triage

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=0A1322)
![Vite](https://img.shields.io/badge/Vite-8-646CFF?style=for-the-badge&logo=vite&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Atlas-47A248?style=for-the-badge&logo=mongodb&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-IsolationForest-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)
![Gemini](https://img.shields.io/badge/Gemini-3.5%20Flash--Lite-4285F4?style=for-the-badge&logo=googlegemini&logoColor=white)
![pytest](https://img.shields.io/badge/pytest-10%20passing-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)

A full-stack API security monitoring system combining **rule-based rate limiting**, **baseline-trained Isolation Forest ML**, **bounded Gemini function-calling investigations**, and **human-in-the-loop IP blocking** — served from a single lightweight Gunicorn process and a glassmorphic React dashboard with dark/light mode.

**Live Demo:** [sentinel-ai-iota-five.vercel.app](https://sentinel-ai-iota-five.vercel.app)

## Table of Contents

- [Overview](#overview)
- [System Architecture](#system-architecture)
- [Tech Stack](#tech-stack)
- [Detection Engine](#detection-engine)
- [AI Investigation Agent](#ai-investigation-agent)
- [Evaluation & Testing](#evaluation--testing)
- [Project Structure](#project-structure)
- [Local Development](#local-development)
- [API Endpoints](#api-endpoints)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [Future Improvements](#future-improvements)

---

## Overview

SentinelAI monitors API traffic in real-time and turns raw request logs into actionable security verdicts:

1. **Hybrid Anomaly Detection**: Combines configurable per-minute rules with a baseline-trained Isolation Forest across 4 behavioral features in a 60-second sliding window.
2. **Agentic AI Investigations**: Uses Gemini function calling (`gemini-3.5-flash-lite`) with 3 read-only inspection tools (hard-capped at 5 steps) to produce structured verdicts with evidence and visible tool traces.
3. **Human-in-the-Loop Enforcement**: AI agents can *recommend* blocking an IP, never enforce it — blocking/unblocking requires an explicit admin click and server-side token.
4. **Single-Process Backend**: One Gunicorn process (`1 worker, 8 threads`) serves the Flask API, runs the anomaly detector daemon thread, and hosts a built-in 30-second demo traffic generator (no token needed).
5. **Storage Hygiene & Security**: 24-hour MongoDB TTL index on `api_logs`, unlogged `/health` endpoint, safe `X-Forwarded-For` parsing trusted only for in-process simulator traffic, and zero admin secrets in the frontend bundle.

---

## System Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                      React Frontend (Vite)                      │
│  - Real-time traffic chart (1h / 5h / 24h) + alert timestamps   │
│  - Dark/Light mode + collapsible Filters & Admin Access toggles │
│  - One-click "Run 30s Demo" button (no token required)          │
│  - Investigation step trace + manual Block/Unblock IP controls  │
└───────────────────────────────┬─────────────────────────────────┘
                                │ HTTP Polling (5s / 2s during demo)
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│        Flask API Server (Gunicorn: 1 worker, 8 threads)         │
│  - before/after_request logger (stores status_code, skips ctrl) │
│  - GET    /health                     (unlogged liveness probe) │
│  - GET    /api/dashboard              (stats, chart, alerts)    │
│  - GET    /api/explain/:id            (quick 2-line Gemini tip) │
│  - POST   /api/alerts/:id/investigate (Gemini tools, max 5)     │
│  - PATCH  /api/alerts/:id/status      (X-Admin-Token required)  │
│  - GET    /api/blocked-ips            (list blocked IPs)        │
│  - POST   /api/blocked-ips            (manual block + token)    │
│  - DELETE /api/blocked-ips/:ip        (manual unblock + token)  │
│  - POST   /api/demo/run               (30s bg traffic thread)   │
│  - GET    /api/demo/status            (in-memory run status)    │
│  - Daemon thread: detector loop       (every 10s, 60s window)   │
└───────────────────────────────┬─────────────────────────────────┘
                                │ Read / Write
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│                          MongoDB Atlas                          │
│  - api_logs     (TTL index on timestamp: 24h auto-expiry)       │
│  - api_alerts   (alerts + cached AI investigation verdicts)     │
│  - blocked_ips  (unique index on ip_address; human-approved)    │
└─────────────────────────────────────────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Frontend** | React 19, Vite 8, Recharts, Lucide React | Glassmorphic dashboard & visualization |
| **Backend** | Flask 3.0, Flask-CORS, Gunicorn, python-dotenv | Single-process API server, daemon detector, demo runner |
| **Data** | MongoDB Atlas, PyMongo 4.6 | Auto-expiring logs (24h TTL), alerts, cached verdicts, blocked IPs |
| **ML** | pandas 2.2, NumPy, scikit-learn (Isolation Forest) | Baseline-trained behavioral anomaly detection |
| **AI Agent** | Google Gemini API (`google-genai` 1.68, `gemini-3.5-flash-lite`) | Bounded function-calling triage + explanations |
| **Testing** | pytest 8.3 | Detector, feature math, agent tool-cap, caching & auth tests |
| **Deployment** | Render (1 Web Service), Vercel | Cloud hosting |

---

## Detection Engine

The detector runs automatically inside `backend/app.py` as a daemon thread (invoking `run_detection` from `backend/detector.py`). It can also run standalone via `python detector.py`.

### Window & Features

Every detection cycle aggregates logs from the last **60 seconds** (`DETECTION_WINDOW_SECONDS`) and computes 4 per-IP features:

| Feature | Description |
|---------|-------------|
| `request_count` | Total requests from the IP in the 60s window |
| `unique_endpoints` | Number of distinct endpoints hit |
| `failed_request_ratio` | Fraction of responses with HTTP `status_code >= 400` (logged via `@app.after_request`) |
| `inter_arrival_std` | Population std dev (seconds) of gaps between consecutive requests |

### Rule-Based Detection

- **Threshold**: Flags IPs exceeding `REQUEST_RATE_THRESHOLD_PER_MINUTE` (default `50` req/min; falls back to `REQUEST_RATE_THRESHOLD`)
- **Window**: Last 60-second sliding window
- **Dedup**: Suppresses duplicate IP + reason alerts for 5 minutes to reduce noise

### Machine Learning Detection

- **Algorithm**: `IsolationForest(n_estimators=100, contamination=0.02)`
- **Baseline Training**: Trained once at startup on 300 synthetic normal IPs (quiet 1–2 req/min users and active multi-endpoint browsers) using the exact same `compute_ip_features` pipeline
- **Live Scoring**: Scores every active IP in the 60s window individually (works even with a single live IP) and saves `features` + `anomaly_score` onto each alert

### Trusted Client IP Handling

- Comma-separated `X-Forwarded-For` lists are parsed safely and validated with `ipaddress.ip_address`.
- `X-Forwarded-For` is trusted **only** for in-process simulator requests marked via WSGI environ key `sentinel.simulator` (unforgeable over HTTP). External requests use `request.remote_addr`.

### Data Retention

On startup, the backend ensures a MongoDB TTL index on `api_logs.timestamp` (`expireAfterSeconds: 86400`) so logs automatically expire after 24 hours.

---

## AI Investigation Agent

Clicking **Investigate** on any alert calls `POST /api/alerts/<alert_id>/investigate` (`backend/investigator.py`).

### Read-Only Tools (Max 5 Steps)

| Tool | Purpose |
|------|---------|
| `get_ip_history` | Request counts, failed ratio, status code distribution, truncated user agents, and payload keys |
| `get_endpoint_breakdown` | Per-endpoint request counts, HTTP methods, and failure ratios |
| `get_similar_alerts` | Recent alerts matching the same IP, detection type, or reason |

- **Hard Step Cap**: Enforces `MAX_TOOL_STEPS = 5` in code (using `automatic_function_calling` disabled) and rejects any disallowed tool call.
- **Prompt-Injection Defense**: System instructions declare all log/alert fields untrusted data (never instructions); tool results are truncated and wrapped in `{"untrusted_data": true, "data": ...}`.
- **Structured Verdict**: Returns `attack_type`, `confidence` (`0–100`), `evidence[]`, `recommended_action` (`block_ip | rate_limit | monitor | dismiss`), `action_reason`, `steps[]`, `requires_human_approval: true`, and `source` (`gemini` or `template_fallback`).
- **Caching & Fallback**: Cached on the alert document (`{"force": true}` re-runs). If `GEMINI_API_KEY` is missing or Gemini fails, the agent runs the 3 read-only tools deterministically and returns a factual template verdict.
- **Human-in-the-Loop Blocking**: Blocking an IP **always** requires clicking **Block IP** with the server admin token (`POST /api/blocked-ips`), which enforces `403` on monitored API traffic until manually unblocked (`DELETE /api/blocked-ips/<ip>`).

---

## Evaluation & Testing

`backend/evaluate.py` benchmarks the detector offline (no server or MongoDB required) by training `IsolationForest` on a normal baseline (`TRAIN_SEED=42`, 300 IPs) and evaluating on a separate labelled dataset (`TEST_SEED=1337`, 185 IPs: 120 normal, 20 busy-but-honest, 15 flood, 15 endpoint scan, 15 slow brute force):

```powershell
cd backend
.\venv\Scripts\activate
python evaluate.py
```

| Strategy | Precision | Recall | FPR | TP / FP / TN / FN |
|----------|-----------|--------|-----|-------------------|
| **Rule only** (`>50 req/min`) | 100.0% | 33.3% | 0.0% | 15 / 0 / 140 / 30 |
| **Isolation Forest only** | 100.0% | 100.0% | 0.0% | 45 / 0 / 140 / 0 |
| **Combined (Rule OR IF)** | 100.0% | 100.0% | 0.0% | 45 / 0 / 140 / 0 |

| Traffic Category | Total | Rule | IF | Combined |
|------------------|-------|------|----|----------|
| `normal` | 120 | 0 | 0 | 0 |
| `busy_honest` (`20–45 req/min`) | 20 | 0 | 0 | 0 |
| `flood` (`60–140 req/min`) | 15 | 15 | 15 | 15 |
| `endpoint_scan` (`20–40 req/min`) | 15 | 0 | 15 | 15 |
| `slow_brute_force` (`12–28 req/min`) | 15 | 0 | 15 | 15 |

Across 30 further synthetic test sets (seeds 100 to 129, `evaluate_seeds.py`), the combined detector averaged 95.6% precision (lowest 90%) with 100% recall. Isolation Forest alone scored the same.

> *Note: These results come from a **synthetic** benchmark where traffic profiles are cleaner than production traffic (shared NATs, mobile retries, webhook bursts). The key takeaway is that rule-based limits alone miss low-rate `endpoint_scan` and `slow_brute_force` attacks, while the baseline-trained Isolation Forest catches them without flagging busy honest users.*

### Running Pytest

```powershell
cd backend
.\venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest tests -v
```

---

## Project Structure

```text
.
├── backend/
│   ├── app.py                     # Flask API, detector daemon, 30s demo runner, TTL & IP block routes
│   ├── detector.py                # 60s features, rule engine, baseline IsolationForest
│   ├── investigator.py            # Bounded Gemini function-calling agent + template fallback
│   ├── evaluate.py                # Offline labelled evaluation benchmark (no server needed)
│   ├── evaluate_seeds.py          # Multi-seed stability check (seeds 100–129)
│   ├── tests/
│   │   ├── test_detector.py       # Feature math, windowing, baseline ML & evaluate() tests
│   │   └── test_investigator.py   # Tool bounds, step cap, fallback, caching & block auth tests
│   ├── requirements.txt           # Production Python dependencies (including gunicorn)
│   ├── requirements-dev.txt       # Dev/test dependencies (pytest)
│   └── .env.example               # Backend template env file
├── frontend/
│   ├── src/
│   │   ├── App.jsx                # Dashboard, dark/light toggle, 30s demo, investigation UI
│   │   ├── index.css              # Dark/light glassmorphic styling
│   │   └── main.jsx               # Entry point
│   ├── vite.config.js             # Vite bundler config
│   ├── eslint.config.js           # Linting rules
│   ├── package.json               # Node dependencies
│   └── .env.example               # Frontend template env file
├── .gitignore                     # Git ignore patterns
└── README.md                      # This file
```

---

## Local Development

### Prerequisites

- Python 3.10+ (with venv support)
- Node.js 18+ (with npm)
- MongoDB running locally on `mongodb://localhost:27017/` (or configure Atlas `MONGO_URI`)

### Setup

```powershell
# 1. Backend
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
Copy-Item .env.example .env

# 2. Frontend
cd ..\frontend
npm install
Copy-Item .env.example .env
# Set VITE_API_BASE_URL=http://localhost:5000
```

### Running Locally (2 Terminals)

**Terminal 1 — Backend (API + Detector Daemon Thread)**

```powershell
cd backend
.\venv\Scripts\activate
python app.py
```

*(Production / Gunicorn command: `gunicorn --workers 1 --threads 8 --bind 0.0.0.0:5000 app:app`)*

**Terminal 2 — Frontend**

```powershell
cd frontend
npm run dev
```

Open http://localhost:5173, click **Run 30s Demo**, then click **Investigate** on any alert.

---

## API Endpoints

### Health

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/health` | Lightweight liveness probe (`{"status": "ok"}`); excluded from `api_logs` |

### Monitored Traffic Endpoints (Logged + Block-Enforced)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/api/login` | Simulated login endpoint (`200` / `401` / `403` if blocked) |
| POST | `/api/payment` | Simulated payment endpoint (`200` / `202` / `403` if blocked) |
| POST | `/api/add-to-cart` | Simulated cart endpoint (`200` / `403` if blocked) |

### Monitoring & AI

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/dashboard` | Stats, chart (`?window=1h\|5h\|24h`), latest 20 alerts, and `blockedIps` |
| GET | `/api/explain/<alert_id>` | Quick 2-sentence Gemini explanation (with fallback) |
| POST | `/api/alerts/<alert_id>/investigate` | Bounded Gemini tool-calling investigation (`{"force": true}` bypasses cache) |

### Demo Traffic (No Token Required)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/demo/status` | Live in-memory demo status (`running`, `remaining_seconds`, counts) |
| POST | `/api/demo/run` | Starts a 30s background burst of normal + attack traffic (`202` / `409` if busy) |

### Admin Actions (`X-Admin-Token` Required for Mutations)

| Method | Endpoint | Body | Purpose |
|--------|----------|------|---------|
| PATCH | `/api/alerts/<alert_id>/status` | `{"status": "new" \| "investigating" \| "resolved"}` | Update alert triage status |
| GET | `/api/blocked-ips` | — | List currently blocked IPs (public read-only) |
| POST | `/api/blocked-ips` | `{"ip_address": "...", "reason": "...", "alert_id": "..."}` | Manually block an IP |
| DELETE | `/api/blocked-ips/<ip>` | — | Manually unblock an IP |

---

## Configuration

### Backend (`.env`)

```env
# Database
MONGO_URI=mongodb://localhost:27017/
MONGO_DB_NAME=sentinel_db

# CORS (comma-separated, trailing slashes stripped automatically)
FRONTEND_ORIGIN=http://localhost:5173

# Flask
BACKEND_PORT=5000
FLASK_DEBUG=false

# Demo & Admin Auth
DEMO_MODE=true
DEMO_ADMIN_TOKEN=your-server-side-admin-token

# Detection
DETECTION_INTERVAL_SECONDS=10
DETECTION_WINDOW_SECONDS=60
REQUEST_RATE_THRESHOLD_PER_MINUTE=50

# Optional AI
GEMINI_API_KEY=your-gemini-api-key
GEMINI_MODEL=gemini-3.5-flash-lite
```

### Frontend (`.env`)

```env
VITE_API_BASE_URL=http://localhost:5000
```

> Never put admin tokens in frontend environment variables. Paste `DEMO_ADMIN_TOKEN` at runtime in the collapsible **Admin Access** panel only when updating alert status or blocking/unblocking IPs (`sessionStorage` only).

---

## Deployment

### Render (Single Web Service)

```text
Root: backend
Build: pip install -r requirements.txt
Start: gunicorn --workers 1 --threads 8 --bind 0.0.0.0:$PORT app:app
Health Check Path: /health
```

> Keep `--workers 1` so only one detector daemon thread and one in-memory demo run lock exist inside the process.

Required env vars: `MONGO_URI`, `MONGO_DB_NAME`, `FRONTEND_ORIGIN`, `DEMO_MODE=true`, `DEMO_ADMIN_TOKEN`, and optional `GEMINI_API_KEY` / `GEMINI_MODEL`.

### Vercel (Frontend)

```text
Build: npm run build
Output: dist
```

Env vars: `VITE_API_BASE_URL=https://YOUR_API.onrender.com`

---

## Future Improvements

1. **Auth**: JWT + role-based access control (admin, analyst, viewer)
2. **Additional Indexing**: MongoDB indexes on `api_logs.ip_address` and `api_alerts.timestamp`
3. **CI Pipeline**: GitHub Actions workflow running `pytest`, `evaluate.py`, and frontend `lint` + `build`
4. **Webhooks & Notifications**: Slack, PagerDuty, or Jira alerting
5. **Real-Time Transport**: Replace polling with WebSockets or Server-Sent Events
6. **Temporal Block Expiry**: Optional TTL expiration on manually blocked IPs
