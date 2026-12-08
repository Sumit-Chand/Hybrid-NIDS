# Hybrid ML + Signature NIDS

A defensive network-flow monitor combining CIC-IDS2017-trained ML classification,
configurable signatures, an authenticated Flask dashboard, and an SQLite alert history.

## Quick start

Install the requirements and prepare an administrator before starting the app:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:NIDS_ADMIN_USERNAME = "admin"
$env:NIDS_ADMIN_PASSWORD = "use-a-unique-password-of-at-least-12-characters"
$env:NIDS_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
python app.py
```

Open `http://127.0.0.1:5000` and sign in with the bootstrap administrator. The
bootstrap environment variables create the first admin once; additional accounts
can be created from the dashboard. Never use the example password on a reachable
deployment.

Train or refresh the classifier with CIC-IDS2017 MachineLearningCVE CSV files in
`data/`:

```powershell
python train.py
```

Training writes the model and `models/metrics.json`. When no CSV files are found,
training falls back to generated synthetic data; those metrics are illustrative,
not evidence of real-world performance.

## Evaluation

Training uses a stratified holdout and saves overall metrics, a confusion matrix,
and per-class precision, recall, F1, and support. The dashboard also displays
per-class metrics for labeled CSV uploads. The current checked-in metrics record
is from CIC-IDS2017:

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| BENIGN | 99.89% | 99.62% | 99.75% | 10,000 |
| Bot | 98.19% | 99.59% | 98.88% | 489 |
| BruteForce | 99.91% | 100.00% | 99.96% | 3,458 |
| DoS | 99.99% | 99.92% | 99.95% | 10,000 |
| PortScan | 99.96% | 99.98% | 99.97% | 10,000 |
| WebAttack | 95.41% | 99.27% | 97.30% | 545 |

These are results from the stored model evaluation split, not a guarantee of
production detection performance. Training also evaluates enabled signature
rules on its held-out split and saves per-rule results. Rules requiring protocol
or source-port-window context are marked not evaluable if the dataset omits those
fields. Since CIC-IDS2017 also informed the initial signature thresholds, its
held-out signature report is diagnostic, not independent validation; test rules
against separate authorized traffic before deployment.

## Detection and tuning

The hybrid detector combines ML confidence with flow signatures. ML threshold
and enabled rules are adjustable by an administrator in the dashboard. The
initial enabled rules include high-volume HTTP DoS, low-payload scan flows,
multi-port source scans, SSH/FTP brute-force patterns, and UDP high-rate flows.
The source-port scan uses a rolling 60-second window and requires 20 distinct
destination ports from one source. Other legacy rules remain available to
administrators but are disabled by default.

Signature thresholds are starting points, not universal indicators. Use the
held-out signature report and representative, authorized traffic before enabling
additional rules in an operational environment.

## Authorized live collection

Scapy collection is opt-in and disabled by default. It records flow metadata and
derived features, not packet payloads. It currently collects IPv4 TCP/UDP flows.
Only monitor systems and interfaces you own or are explicitly authorized to
inspect.

Set an explicit authorization flag and allowlist interface names before starting
capture from the administrator dashboard:

```powershell
$env:NIDS_CAPTURE_AUTHORIZED = "true"
$env:NIDS_CAPTURE_INTERFACES = "Ethernet"
```

Capture is limited to one hour per start. On Windows, install Npcap and run with
the permissions required for packet capture. In containers, grant only the
network capabilities needed by your deployment; capture remains off unless
explicitly enabled and allowlisted.

## Authentication and roles

Passwords are stored as hashes; sessions use HTTP-only, same-site cookies and
state-changing requests require CSRF tokens.

| Role | Permissions |
|---|---|
| `viewer` | View dashboard, alerts, investigations, and metrics |
| `analyst` | Viewer access plus simulate, upload, and analyze flows |
| `admin` | Analyst access plus user management, settings, alert clearing, and capture |

Bootstrap the first admin through `NIDS_ADMIN_USERNAME` and
`NIDS_ADMIN_PASSWORD`. New accounts are managed by an existing administrator.

## Deployment and operations

The app binds to loopback by default, disables Flask debug mode, limits requests
to 64 MB and CSV uploads to 100,000 rows, emits request/security logs to stdout,
sets browser security headers, and exposes `/healthz`. Production startup
requires `NIDS_ENV=production`, `NIDS_SECRET_KEY`, and at least one configured
administrator. Production cookies are marked secure, so deploy behind HTTPS.

A non-root Docker image is provided:

```text
docker build -t hybrid-nids .
$env:NIDS_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:NIDS_ADMIN_USERNAME = "admin"
$env:NIDS_ADMIN_PASSWORD = "set-a-unique-secret-password"
docker run -p 127.0.0.1:5000:5000 --env NIDS_SECRET_KEY --env NIDS_ADMIN_USERNAME --env NIDS_ADMIN_PASSWORD --volume hybrid-nids-data:/data hybrid-nids
```

Keep the SQLite volume and secrets private. The container health check uses
`/healthz`; logs are written to container stdout/stderr. Do not commit `.env`,
`data/`, `nids.db`, or virtual environments.

## Dashboard features

- Search and filter alerts by source, destination, class, severity, engine, and rule.
- Export matching alerts as CSV and inspect stored flow features.
- Review detection settings, per-class model metrics, signature evaluation, and live capture state.
- Manage users and roles as an administrator.

## API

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
| `GET`, `PUT` | `/api/settings` | Read/update detection threshold and enabled rules (admin) |
| `GET`, `POST` | `/api/users` | List/create accounts (admin) |
| `GET`, `POST` | `/api/capture` | Capture status/start/stop (admin) |
| `POST` | `/api/simulate` | Generate up to 5,000 synthetic flows |
| `POST` | `/api/upload` | Analyze a CSV with required flow features |
| `POST` | `/api/analyze` | Analyze up to 10,000 JSON flow records |
| `POST` | `/api/clear` | Clear stored alerts (admin) |

## Project files

| Path | Purpose |
|---|---|
| `app.py` | Flask routes, authentication, RBAC, hardening |
| `capture.py` | Allowlisted Scapy flow collector |
| `nids.py` | Feature processing, detector, signature metrics, SQLite store |
| `train.py` | Model and held-out evaluation |
| `templates/` | Dashboard and login views |
| `models/` | Model and evaluation results |
