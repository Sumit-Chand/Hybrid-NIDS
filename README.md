# Hybrid ML + Signature NIDS

**A defensive network-flow monitor combining machine-learning classification,
explainable signatures, a Flask dashboard, and an SQLite alert history.**

[![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-dashboard-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-classification-F7931E?logo=scikit-learn)](https://scikit-learn.org/)

## Overview

The detector evaluates flow records with both a signature engine and a
Random-Forest classifier, then records alerts for review in the dashboard.
Records can come from CSV uploads, JSON analysis, synthetic simulations, or
explicitly authorized Scapy collection.

| Component | Purpose |
|---|---|
| Detection | Configurable, explainable flow signatures |
| Classification | Random Forest by default; optional XGBoost |
| Visibility | Flask dashboard, alert investigation, and metrics |
| History | SQLite flow and alert records |

```mermaid
flowchart LR
    A[CSV / JSON / simulation / authorized capture] --> B[Flow features]
    B --> C[Signature rules]
    B --> D[ML classifier]
    C --> E{Combine verdicts}
    D --> E
    E --> F[Alert and investigation details]
    F --> G[(SQLite)]
    G --> H[Authenticated dashboard]
```

## Quick start

Use a unique administrator password and secret key. Bootstrap credentials are
used to create the first administrator once; add other accounts in the dashboard.

```powershell
git clone https://github.com/Sumit-Chand/Hybrid-NIDS.git
Set-Location Hybrid-NIDS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:NIDS_ADMIN_USERNAME = "admin"
$env:NIDS_ADMIN_PASSWORD = "use-a-unique-password-of-at-least-12-characters"
$env:NIDS_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000) and sign in. The application
binds to loopback by default and does not enable Flask debug mode.

## Dataset training and evaluation

Place the CIC-IDS2017 MachineLearningCVE CSV files in `data/` and run:

```powershell
python train.py
```

The dataset is available from the
[UNB CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html). Training
uses a stratified holdout and saves overall scores, a confusion matrix,
per-class precision/recall/F1/support, and held-out signature results to
`models/metrics.json`. `python train.py --model xgb` selects XGBoost; otherwise
the default is Random Forest.

When no dataset CSVs are found, training uses generated synthetic flows. Those
metrics are useful for trying the application, not evidence of real-world
detection performance.

The checked-in evaluation was produced from CIC-IDS2017:

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| BENIGN | 99.89% | 99.62% | 99.75% | 10,000 |
| Bot | 98.19% | 99.59% | 98.88% | 489 |
| BruteForce | 99.91% | 100.00% | 99.96% | 3,458 |
| DoS | 99.99% | 99.92% | 99.95% | 10,000 |
| PortScan | 99.96% | 99.98% | 99.97% | 10,000 |
| WebAttack | 95.41% | 99.27% | 97.30% | 545 |

These are split results, not a production guarantee. CIC-IDS2017 also informed
the initial signature thresholds, so its held-out signature report is
diagnostic, not independent validation. Evaluate with a separate labeled dataset
and authorized representative traffic before relying on alerts. Rules needing
protocol or source-port-window context are reported as not evaluable when those
fields are absent.

## Detection settings and signatures

Administrators can configure the ML confidence threshold and enabled rules from
the dashboard. Initial enabled signatures cover high-volume HTTP DoS,
low-payload scan flows, multi-port source scans, SSH/FTP brute-force patterns,
and UDP high-rate flows. Additional legacy signatures are available but disabled
by default.

The multi-port scan rule uses a rolling 60-second window and requires 20 distinct
destination ports from one source. These thresholds are starting points, not
universal indicators; tune and evaluate them using representative, authorized
traffic.

## Authorized live collection

Scapy capture is disabled by default. It collects IPv4 TCP/UDP flow metadata and
derived features, not packet payloads. Only monitor systems and interfaces you
own or are explicitly authorized to inspect.

Set an explicit authorization flag and allowlist interface names before
starting capture from the administrator dashboard:

```powershell
$env:NIDS_CAPTURE_AUTHORIZED = "true"
$env:NIDS_CAPTURE_INTERFACES = "Ethernet"
```

Capture is limited to one hour per start. On Windows, install Npcap and use the
permissions required for packet capture. In containers, grant only the network
capabilities your deployment requires; capture remains off unless explicitly
enabled and allowlisted.

## Authentication and roles

Passwords are stored as hashes. Sessions use HTTP-only, same-site cookies, and
state-changing requests require CSRF tokens.

| Role | Permissions |
|---|---|
| `viewer` | View dashboard, alerts, investigations, and metrics |
| `analyst` | Viewer access plus simulate, upload, and analyze flows |
| `admin` | Analyst access plus user management, settings, alert clearing, and capture |

Set `NIDS_ADMIN_USERNAME` and `NIDS_ADMIN_PASSWORD` to bootstrap the first
administrator. New accounts are managed by an administrator.

## Deployment and operations

The app limits requests to 64 MB and CSV uploads to 100,000 rows, emits request
logs to stdout, sets browser security headers, and exposes `/healthz`. Production
startup requires `NIDS_ENV=production`, `NIDS_SECRET_KEY`, and a configured
administrator. Production cookies are marked secure; deploy behind HTTPS.

A non-root Docker image is included. In PowerShell:

```powershell
docker build -t hybrid-nids .
$env:NIDS_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:NIDS_ADMIN_USERNAME = "admin"
$env:NIDS_ADMIN_PASSWORD = "set-a-unique-secret-password"
docker run -p 127.0.0.1:5000:5000 --env NIDS_SECRET_KEY --env NIDS_ADMIN_USERNAME --env NIDS_ADMIN_PASSWORD --volume hybrid-nids-data:/data hybrid-nids
```

Keep the SQLite volume and secrets private. The container health check uses
`/healthz`; logs are written to container stdout/stderr. Do not commit `.env`,
`data/`, `nids.db`, or virtual environments.

## Dashboard and API

The dashboard supports alert search and filtering by source, destination, class,
severity, engine, and rule; filtered CSV export; investigation details; user and
role management; detection settings; capture controls; and model/signature
metrics.

All API routes except `/healthz` require an authenticated session. Mutating
requests require the session CSRF token in the `X-CSRF-Token` header.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/healthz` | Unauthenticated health check |
| `GET` | `/api/stats` | Flow and alert counts |
| `GET` | `/api/alerts` | Filter/search alerts (`label`, `severity`, `engine`, `q`, `limit`) |
| `GET` | `/api/alerts/<id>` | Investigation detail |
| `GET` | `/api/alerts/export` | Filtered CSV export |
| `GET` | `/api/metrics` | Model and class evaluation |
| `GET`, `PUT` | `/api/settings` | Read/update detection settings (admin) |
| `GET`, `POST` | `/api/users` | List/create accounts (admin) |
| `GET`, `POST` | `/api/capture` | Capture status/start/stop (admin) |
| `POST` | `/api/simulate` | Generate up to 5,000 synthetic flows |
| `POST` | `/api/upload` | Analyze a CSV with required flow features |
| `POST` | `/api/analyze` | Analyze up to 10,000 JSON flow records |
| `POST` | `/api/clear` | Clear stored alerts (admin) |

For JSON analysis, include all feature columns defined by `nids.FEATURES`. CSV
uploads require the same flow features; a `Label` column is optional.

## Project map

| Path | Purpose |
|---|---|
| `app.py` | Flask routes, authentication, RBAC, and hardening |
| `capture.py` | Allowlisted Scapy flow collector |
| `nids.py` | Feature processing, detector, signature metrics, SQLite store |
| `train.py` | Training and held-out evaluation |
| `templates/` | Dashboard and login views |
| `models/` | Model and evaluation results |

## Labels and stack

Supported classes are `BENIGN`, `Bot`, `BruteForce`, `DoS`, `PortScan`, and
`WebAttack`. The project uses Python, Flask, pandas, NumPy, scikit-learn, Joblib,
SQLite, Scapy, and Chart.js; XGBoost is available as an optional training
choice.

Contributions and issue reports are welcome. For changes to detection logic,
include how the rule or model behavior was evaluated.
