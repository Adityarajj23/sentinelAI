# SentinelAI — Real-Time API Anomaly Detection

A full-stack security monitoring system that detects anomalous API traffic patterns using hybrid rule-based and machine learning techniques, with real-time visualization and natural language incident analysis.

## Table of Contents

- [Overview](#overview)
- [System Architecture](#system-architecture)
- [Tech Stack](#tech-stack)
- [Detection Engine](#detection-engine)
- [Project Structure](#project-structure)
- [Local Development](#local-development)
- [API Endpoints](#api-endpoints)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [Future Improvements](#future-improvements)

---

## Overview

SentinelAI monitors API traffic in real-time and surfaces suspicious behavior through:

1. **Hybrid Anomaly Detection**: Combines rule-based thresholds with unsupervised machine learning (Isolation Forest)
2. **Single-Process Backend**: One Gunicorn process (`1 worker, 8 threads`) serves the Flask API, runs the anomaly detector daemon thread, and hosts a built-in 30-second demo traffic generator
3. **MongoDB-Backed State**: Persistent alerts and auto-expiring API logs (24-hour TTL index on `api_logs`)
4. **AI-Powered Explanations**: Generates human-readable incident summaries via Gemini API with graceful degradation
5. **One-Click Demo & Protected Triage**: Anyone can trigger a 30-second normal + attack traffic burst without a token, while alert status updates require a server-side admin token

---

## System Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    React Frontend (Vite)                │
│  - Real-time dashboard with Recharts visualization      │
│  - One-click "Run 30s Demo" button (no token needed)    │
│  - Alert triage (runtime admin token for status edits)  │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTP Polling (5s dashboard / 2s demo active)
                       ▼
┌─────────────────────────────────────────────────────────┐
│     Flask API Server (Gunicorn: 1 worker, 8 threads)    │
│  - Request logging middleware (skips /health & control) │
│  - GET  /health (unlogged liveness check)               │
│  - GET  /api/dashboard (1h / 5h / 24h windows)          │
│  - GET  /api/explain/:id (Gemini + fallback)            │
│  - PATCH /api/alerts/:id/status (X-Admin-Token required)│
│  - POST /api/demo/run (30s background traffic thread)   │
│  - GET  /api/demo/status (in-memory run status)         │
│  - Daemon thread: detector loop (every 10s by default)  │
└──────────────────────┬──────────────────────────────────┘
                       │ Read / Write
                       ▼
┌─────────────────────────────────────────────────────────┐
│                     MongoDB Atlas                        │
│  - api_logs   (TTL index on timestamp: 24h expiry)      │
│  - api_alerts (detected Rule-based & ML-based alerts)   │
└─────────────────────────────────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Frontend** | React 19, Vite, Recharts, Lucide React | Dashboard & visualization |
| **Backend** | Flask 3.0, Flask-CORS, Gunicorn, python-dotenv | Single-process API server, daemon detector, demo runner |
| **Data** | MongoDB, PyMongo | Auto-expiring logs (24h TTL) and alert storage |
| **ML** | pandas 2.2, scikit-learn (Isolation Forest) | Anomaly detection |
| **AI** | Google Gemini API (`google-genai`) | Natural language explanations (optional) |
| **Deployment** | Render (1 Web Service), Vercel | Cloud hosting |

---

## Detection Engine

The detector runs automatically inside `backend/app.py` as a daemon thread (invoking `run_detection` from `backend/detector.py`). It can also be executed standalone via `python detector.py` if needed.

### Window & Features

Every detection cycle aggregates logs from the last **60 seconds** (`DETECTION_WINDOW_SECONDS`) and computes 4 per-IP features:

- `request_count`: total requests from that IP in the 60s window
- `unique_endpoints`: number of distinct endpoints hit
- `failed_request_ratio`: fraction of responses with HTTP `status_code >= 400` (logged via `@app.after_request`)
- `inter_arrival_std`: population standard deviation (seconds) of time gaps between consecutive requests

### Rule-Based Detection

- **Threshold**: IPs exceeding `REQUEST_RATE_THRESHOLD_PER_MINUTE` (default `50` req/min; falls back to `REQUEST_RATE_THRESHOLD`) are flagged as high-rate abuse
- **Window**: Last 60-second sliding window
- **Dedup**: Same IP + reason suppressed for 5 minutes to reduce noise

### Machine Learning Detection

- **Algorithm**: Isolation Forest (`n_estimators=100`, `contamination=0.02`)
- **Baseline Training**: Trained once at startup on a generated baseline of 300 normal IPs (quiet 1–2 req/min users and active multi-endpoint browsers) using the exact same feature pipeline
- **Live Scoring**: Scores every active IP in the 60s window individually (no minimum IP count needed) and stores the feature snapshot and anomaly score on each alert

### Trusted Client IP Handling

- Comma-separated `X-Forwarded-For` lists are parsed safely and validated with `ipaddress.ip_address`.
- `X-Forwarded-For` is trusted **only** for in-process simulator requests marked with WSGI environ key `sentinel.simulator` (unforgeable over HTTP); external requests use `request.remote_addr`.

### Alert Augmentation

When an alert's **Explain Anomaly** button is clicked, the backend:

1. Tries to call Gemini API with alert context (IP + reason)
2. If Gemini is overloaded (503), retries up to 3 times with backoff
3. Falls back to a templated explanation if all attempts fail
4. Returns insight text to the UI

### Data Retention

On startup, the backend ensures a MongoDB TTL index on `api_logs.timestamp` with `expireAfterSeconds: 86400` so API logs automatically expire after 24 hours.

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

> *Note: These results are from a **synthetic** benchmark where traffic profiles are cleaner than production traffic (shared NATs, mobile retries, webhook bursts). The key takeaway is that rule-based limits alone miss low-rate `endpoint_scan` and `slow_brute_force` attacks, while the baseline-trained Isolation Forest catches them without flagging busy honest users.*

### Running Unit Tests

```powershell
cd backend
.\venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest tests -v
```

---

## Project Structure

```
.
├── backend/
│   ├── app.py                 # Flask API, detector daemon thread, 30s demo runner, TTL index
│   ├── detector.py            # Rule-based + baseline Isolation Forest detection logic
│   ├── evaluate.py            # Offline labelled evaluation benchmark (no server needed)
│   ├── tests/
│   │   └── test_detector.py   # Pytest unit & integration tests for detector
│   ├── requirements.txt       # Production Python dependencies (including gunicorn)
│   ├── requirements-dev.txt   # Dev/test dependencies (pytest)
│   └── .env.example           # Template env file
├── frontend/
│   ├── src/
│   │   ├── App.jsx            # Main dashboard component
│   │   ├── App.css            # (legacy, unused)
│   │   ├── index.css          # Glassmorphic styling
│   │   └── main.jsx           # Entry point
│   ├── vite.config.js         # Vite bundler config
│   ├── eslint.config.js       # Linting rules
│   ├── package.json           # Node dependencies
│   └── .env.example           # Template env file
├── .gitignore                 # Git ignore patterns
└── README.md                  # This file
```

---

## Local Development

### Prerequisites

- Python 3.10+ (with venv support)
- Node.js 18+ (with npm)
- MongoDB running locally on `mongodb://localhost:27017/` (or configure `MONGO_URI`)

### Setup

#### 1. Clone and navigate

```bash
git clone <repo-url>
cd sentinelAI
```

#### 2. Backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env with local values if needed
```

#### 3. Frontend

```powershell
cd ..\frontend
npm install
Copy-Item .env.example .env
# Edit .env with VITE_API_BASE_URL=http://localhost:5000
```

### Running Locally

You only need **2 terminals** (the detector daemon thread and demo traffic runner are built into the backend):

**Terminal 1: Backend (API + Detector Daemon Thread)**

```powershell
cd backend
.\venv\Scripts\activate
python app.py
```

*(On Linux/macOS or in production, run with Gunicorn: `gunicorn --workers 1 --threads 8 --bind 0.0.0.0:5000 app:app`)*

**Terminal 2: Frontend**

```powershell
cd frontend
npm run dev
```

Open http://localhost:5173 in your browser and click **Run 30s Demo** to generate normal and attack traffic.

---

## API Endpoints

### Health

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/health` | Lightweight liveness check (`{"status": "ok"}`); excluded from `api_logs` |

### Traffic Endpoints (Logged)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/api/login` | Simulated login attempt |
| POST | `/api/payment` | Simulated payment transaction |
| POST | `/api/add-to-cart` | Simulated cart addition |

### Monitoring

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/dashboard` | Aggregated stats, chart (`?window=1h\|5h\|24h`), and latest 20 alerts |
| GET | `/api/explain/<alert_id>` | Gemini-generated or fallback explanation |

### Demo Traffic (No Token Required)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/demo/status` | Live in-memory demo status (`running`, `remaining_seconds`, counts) |
| POST | `/api/demo/run` | Starts a 30-second background thread generating normal + attack traffic (`202` accepted, `409` if a run is already active) |

### Alert Management (Admin Token Required)

*Requires header: `X-Admin-Token: <DEMO_ADMIN_TOKEN>` (validated server-side with constant-time comparison)*

| Method | Endpoint | Body | Purpose |
|--------|----------|------|---------|
| PATCH | `/api/alerts/<alert_id>/status` | `{"status": "new" \| "investigating" \| "resolved"}` | Update alert triage status |

---

## Configuration

### Backend (`.env`)

```env
# Database
MONGO_URI=mongodb://localhost:27017/
MONGO_DB_NAME=sentinel_db

# CORS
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

> Do not store admin tokens in frontend environment variables. Enter `DEMO_ADMIN_TOKEN` at runtime in the Alert Filters panel only when updating alert status; it is kept in `sessionStorage` for the current browser session.

---

## Deployment

### Cloud Stack

- **Database**: MongoDB Atlas (free tier available)
- **Backend**: Render Web Service (single service, no separate background workers needed)
- **Frontend**: Vercel

### Render Setup

#### Web Service (API + Detector Daemon + Demo Runner)

```
Root: backend
Build: pip install -r requirements.txt
Start: gunicorn --workers 1 --threads 8 --bind 0.0.0.0:$PORT app:app
Health Check Path: /health
```

> Keep `--workers 1` so only one detector daemon thread and one in-memory demo run lock exist inside the process.

Env vars:
- `MONGO_URI`
- `MONGO_DB_NAME`
- `FRONTEND_ORIGIN` (your Vercel URL)
- `DEMO_MODE=true`
- `DEMO_ADMIN_TOKEN` (strong server-side secret used to protect `PATCH /api/alerts/<alert_id>/status`)
- `GEMINI_API_KEY` (optional)

### Vercel Frontend

```
Build: npm run build
Output: dist
```

Env vars:
- `VITE_API_BASE_URL=https://YOUR_API.onrender.com`

---

## Future Improvements

### Short-Term

1. **Testing**: Expand pytest coverage to Flask routes and admin auth checks (detector tests included)
2. **Additional Indexing**: Add MongoDB indexes on `ip_address` and `api_alerts.timestamp` for query performance
3. **Caching**: Redis layer for high-frequency dashboard refreshes
4. **Metrics**: Prometheus + Grafana for system-level observability

### Medium-Term

1. **Auth**: JWT + role-based access control (admin, analyst, viewer)
2. **Response Actions**: Auto-block IPs, revoke tokens, send notifications
3. **Webhook Support**: Integrations with Slack, PagerDuty, Jira
4. **Real-Time Events**: Replace polling with WebSockets or Server-Sent Events

### Long-Term

1. **Multi-Tenancy**: Tenant isolation for SaaS deployment
2. **Behavioral Baseline**: Per-user/IP profiles to reduce false positives
3. **Advanced Models**: Time-series anomaly detection (LSTM, Prophet)
4. **Compliance**: SOC 2 audit controls, configurable data retention policies
5. **Performance**: Distributed detector workers, message queues

---
