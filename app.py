"""Flask API + dashboard.   python app.py  ->  http://127.0.0.1:5000"""
import csv
import io
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
from functools import wraps
from urllib.parse import urlparse
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request, session, stream_with_context, url_for
import nids
from capture import FlowCapture

app = Flask(__name__)
production = os.getenv("NIDS_ENV", "development").lower() == "production"
secret_key = os.getenv("NIDS_SECRET_KEY")
if production and not secret_key:
    raise RuntimeError("Set NIDS_SECRET_KEY to a strong random value in production.")
app.secret_key = secret_key or secrets.token_hex(32)
app.config.update(
    MAX_CONTENT_LENGTH=64 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=production or os.getenv("NIDS_SECURE_COOKIE", "").lower() == "true",
)
logging.basicConfig(
    level=os.getenv("NIDS_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
bootstrap_username = os.getenv("NIDS_ADMIN_USERNAME")
bootstrap_password = os.getenv("NIDS_ADMIN_PASSWORD")
if bool(bootstrap_username) != bool(bootstrap_password):
    raise RuntimeError("Set both NIDS_ADMIN_USERNAME and NIDS_ADMIN_PASSWORD to bootstrap the first admin.")
if bootstrap_password and len(bootstrap_password) < 12:
    raise RuntimeError("NIDS_ADMIN_PASSWORD must be at least 12 characters.")
nids.init_db()
if production and not nids.list_users():
    raise RuntimeError("Configure NIDS_ADMIN_USERNAME and NIDS_ADMIN_PASSWORD before production startup.")
if not Path("models/nids_model.joblib").exists():
    raise SystemExit("No model found. Run  python train.py  first.")
det = nids.Detector()
settings = nids.get_settings()
det.th = settings["ml_threshold"]
det.enabled_signatures = set(settings["enabled_signatures"])
logger = logging.getLogger("hybrid_nids")
capture = FlowCapture(lambda flows: nids.ingest(flows, det))

def summarize(df, res):
    out = dict(flows=len(df), alerts=int(res.is_alert.sum()), by_engine=res[res.is_alert].engine.value_counts().to_dict())
    if "Label" in df:   # ground truth available (simulation / labelled CSV)
        y_true = df["Label"].reset_index(drop=True)
        y_pred = res["label"].reset_index(drop=True)
        labels = sorted(set(y_true.unique()) | set(y_pred.unique()))
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_true, y_pred, labels=labels, average="weighted", zero_division=0
        )
        out["accuracy"] = round(float(accuracy_score(y_true, y_pred)), 4)
        out["precision"] = round(float(precision), 4)
        out["recall"] = round(float(recall), 4)
        out["f1"] = round(float(f1), 4)
        out["labels"] = labels
        out["confusion"] = confusion_matrix(y_true, y_pred, labels=labels).tolist()
        per_class = precision_recall_fscore_support(
            y_true, y_pred, labels=labels, average=None, zero_division=0
        )
        out["per_class"] = {
            label: {
                "precision": round(float(values[0]), 4),
                "recall": round(float(values[1]), 4),
                "f1": round(float(values[2]), 4),
                "support": int(values[3]),
            }
            for label, values in zip(labels, zip(*per_class))
        }
        out["evaluation_source"] = "external upload"
    return out

def role_required(*roles):
    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                if request.path.startswith("/api/"):
                    return jsonify(error="Insufficient role for this action."), 403
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorate

@app.before_request
def enforce_authentication_and_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not secrets.compare_digest(session["csrf_token"], supplied):
            return jsonify(error="Invalid or missing CSRF token."), 400
    if request.endpoint in {"login", "healthz"}:
        return None
    username = session.get("username")
    user = nids.get_user(username) if username else None
    if user is None:
        session.clear()
        if request.path.startswith("/api/"):
            return jsonify(error="Authentication required."), 401
        return redirect(url_for("login", next=request.full_path))
    g.user = {"username": user["username"], "role": user["role"]}

@app.context_processor
def template_context():
    return {"current_user": getattr(g, "user", None),
            "csrf_token": session.get("csrf_token", "")}

@app.after_request
def harden_response(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    if production:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith("/api/") or request.path in {"/", "/login"}:
        response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Request-ID", secrets.token_hex(8))
    logger.info("http method=%s path=%s status=%s request_id=%s",
                request.method, request.path, response.status_code,
                response.headers["X-Request-ID"])
    return response

@app.errorhandler(413)
def request_too_large(_error):
    return jsonify(error="Request exceeds the 64 MB upload limit."), 413

@app.get("/healthz")
def healthz():
    try:
        with nids.db() as connection:
            connection.execute("SELECT 1")
        return jsonify(status="ok", model=Path("models/nids_model.joblib").exists())
    except Exception:
        logger.exception("Health check failed")
        return jsonify(status="error"), 503

@app.route("/login", methods=["GET", "POST"])
def login():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = nids.authenticate_user(username, password)
        if user:
            session.clear()
            session["username"] = user["username"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            target = request.args.get("next", "")
            parsed = urlparse(target)
            if not target.startswith("/") or target.startswith("//") or parsed.netloc:
                target = url_for("index")
            return redirect(target)
        logger.warning("Failed login attempt")
        message = "Invalid username or password."
    return render_template("login.html", message=message, configured=bool(nids.list_users()))

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

def alert_filters():
    filters = {}
    allowed = {
        "label": set(nids.SEVERITY) - {"BENIGN"},
        "severity": set(nids.SEVERITY.values()) - {"info"},
        "engine": {"consensus", "signature", "ml"},
    }
    for key, choices in allowed.items():
        value = request.args.get(key, "").strip()
        if value:
            if value not in choices:
                raise ValueError(f"Unsupported {key} filter.")
            filters[key] = value
    query = request.args.get("q", "").strip()
    if len(query) > 120:
        raise ValueError("Search text must be 120 characters or fewer.")
    if query:
        filters["q"] = query
    return filters

def add_per_class_metrics(metrics):
    if "per_class" in metrics or not metrics.get("labels") or not metrics.get("confusion"):
        return metrics
    labels, matrix = metrics["labels"], metrics["confusion"]
    report = {}
    for index, label in enumerate(labels):
        true_positive = matrix[index][index]
        support = sum(matrix[index])
        predicted = sum(row[index] for row in matrix)
        precision = true_positive / predicted if predicted else 0
        recall = true_positive / support if support else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
        report[label] = {
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4), "support": int(support),
        }
    metrics["per_class"] = report
    return metrics

@app.get("/")
def index():
    current_settings = nids.get_settings()
    return render_template(
        "index.html", settings=current_settings, signature_ids=nids.SIGNATURE_IDS,
        capture_authorized=capture.is_authorized(),
        capture_interfaces=capture.allowed_interfaces(),
    )

@app.get("/api/stats")
@role_required("admin", "analyst", "viewer")
def api_stats(): return jsonify(nids.stats())

@app.get("/api/alerts")
@role_required("admin", "analyst", "viewer")
def api_alerts():
    try:
        filters = alert_filters()
        limit = int(request.args.get("limit", 50))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(nids.search_alerts(filters, max(1, min(limit, 500))))

@app.get("/api/alerts/export")
@role_required("admin", "analyst", "viewer")
def api_alerts_export():
    try:
        filters = alert_filters()
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    fields = ("id", "ts", "src_ip", "dst_ip", "dst_port", "label", "engine",
              "rule", "confidence", "severity", "features")

    @stream_with_context
    def rows():
        def safe_cell(value):
            if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                return "'" + value
            return value

        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(fields)
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)
        for alert in nids.iter_alerts(filters):
            writer.writerow([safe_cell(alert[field]) for field in fields])
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)

    return Response(
        rows(), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=hybrid-nids-alerts.csv"}
    )

@app.get("/api/alerts/<int:alert_id>")
@role_required("admin", "analyst", "viewer")
def api_alert_detail(alert_id):
    alert = nids.alert_detail(alert_id)
    if alert is None:
        return jsonify(error="Alert not found."), 404
    return jsonify(alert)

@app.get("/api/metrics")
@role_required("admin", "analyst", "viewer")
def api_metrics():
    p = Path("models/metrics.json")
    return jsonify(add_per_class_metrics(json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}))

@app.post("/api/simulate")
@role_required("admin", "analyst")
def api_simulate():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify(error="Expected a JSON object."), 400
    try:
        n = int(body.get("n", 500))
    except (TypeError, ValueError):
        return jsonify(error="n must be a positive integer."), 400
    if isinstance(body.get("n", 500), bool) or not 1 <= n <= 5000:
        return jsonify(error="n must be between 1 and 5000."), 400
    df = nids.gen_flows(n); return jsonify(summarize(df, nids.ingest(df, det)))

@app.post("/api/analyze")
@role_required("admin", "analyst")
def api_analyze():
    """POST a JSON list of flow records (CIC-IDS2017 feature names)."""
    records = request.get_json(silent=True)
    if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
        return jsonify(error="Send a JSON list of flow records."), 400
    if not 1 <= len(records) <= 10000:
        return jsonify(error="Analyze requests must contain between 1 and 10,000 flows."), 400
    df = pd.DataFrame(records)
    miss = [c for c in nids.FEATURES if c not in df]
    if miss: return jsonify(error=f"Missing features: {miss}"), 400
    if "Label" in df:
        df["Label"] = df["Label"].map(nids.map_label)
        df = df.dropna(subset=["Label"])
        if df.empty:
            return jsonify(error="No recognized labels were supplied."), 400
    return jsonify(summarize(df, nids.ingest(df, det)))

@app.post("/api/upload")
@role_required("admin", "analyst")
def api_upload():
    f = request.files.get("file")
    if not f: return jsonify(error="Attach a CSV file as 'file'."), 400
    try:
        df = pd.read_csv(f, nrows=100001); df.columns = df.columns.str.strip()
    except (pd.errors.ParserError, UnicodeDecodeError, ValueError):
        return jsonify(error="The upload could not be parsed as a CSV file."), 400
    if len(df) > 100000:
        return jsonify(error="CSV uploads are limited to 100,000 rows."), 413
    miss = [c for c in nids.FEATURES if c not in df]
    if miss: return jsonify(error=f"CSV is missing columns: {miss}"), 400
    if "Label" in df:
        df["Label"] = df["Label"].map(nids.map_label)
        df = df.dropna(subset=["Label"])
        if df.empty:
            return jsonify(error="The CSV has no recognized attack labels."), 400
    out = summarize(df, nids.ingest(df, det))
    if "Label" in df:
        out["file_name"] = f.filename
    return jsonify(out)

@app.post("/api/clear")
@role_required("admin")
def api_clear(): nids.clear(); return jsonify(ok=True)

@app.route("/api/settings", methods=["GET", "PUT"])
@role_required("admin")
def api_settings():
    if request.method == "GET":
        return jsonify(nids.get_settings())
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != {"ml_threshold", "enabled_signatures"}:
        return jsonify(error="Supply ml_threshold and enabled_signatures."), 400
    threshold = body["ml_threshold"]
    enabled = body["enabled_signatures"]
    if (isinstance(threshold, bool) or not isinstance(threshold, (int, float))
            or not 0 <= threshold <= 1):
        return jsonify(error="ml_threshold must be between 0 and 1."), 400
    if not isinstance(enabled, list) or not all(isinstance(item, str) for item in enabled):
        return jsonify(error="enabled_signatures must be a list of signature names."), 400
    if len(enabled) != len(set(enabled)) or not set(enabled).issubset(nids.SIGNATURE_IDS):
        return jsonify(error="enabled_signatures contains a duplicate or unknown rule."), 400
    values = {"ml_threshold": float(threshold), "enabled_signatures": enabled}
    nids.save_settings(values)
    det.th = values["ml_threshold"]
    det.enabled_signatures = set(enabled)
    logger.info("Detection settings updated")
    return jsonify(values)

@app.route("/api/users", methods=["GET", "POST"])
@role_required("admin")
def api_users():
    if request.method == "GET":
        return jsonify(nids.list_users())
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Expected a JSON user object."), 400
    username = str(body.get("username", "")).strip()
    password = body.get("password", "")
    role = body.get("role")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        return jsonify(error="Username must be 3–64 letters, digits, dot, underscore, or hyphen."), 400
    if not isinstance(password, str) or len(password) < 12:
        return jsonify(error="Password must be at least 12 characters."), 400
    if not isinstance(role, str) or role not in {"admin", "analyst", "viewer"}:
        return jsonify(error="Role must be admin, analyst, or viewer."), 400
    try:
        nids.create_user(username, password, role)
    except sqlite3.IntegrityError:
        return jsonify(error="Username already exists."), 409
    logger.info("User account created: role=%s", role)
    return jsonify(username=username, role=role), 201

@app.route("/api/capture", methods=["GET", "POST"])
@role_required("admin")
def api_capture():
    if request.method == "GET":
        status = capture.status()
        status.update(
            authorized=capture.is_authorized(),
            allowed_interfaces=capture.allowed_interfaces(),
        )
        return jsonify(status)
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify(error="Expected a JSON capture command."), 400
    action = body.get("action")
    if action == "stop":
        try:
            capture.stop()
        except RuntimeError as exc:
            return jsonify(error=str(exc)), 409
        return jsonify(capture.status())
    if action != "start":
        return jsonify(error="action must be start or stop."), 400
    try:
        raw_duration = body.get("duration", 900)
        if isinstance(raw_duration, bool):
            raise ValueError("Capture duration must be from 1 to 3600 seconds.")
        duration = int(raw_duration)
        if not 1 <= duration <= 3600:
            raise ValueError("Capture duration must be from 1 to 3600 seconds.")
        capture.start(body.get("interface"), duration)
    except PermissionError as exc:
        return jsonify(error=str(exc)), 403
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 409
    logger.warning("Authorized live capture started on interface %s", body.get("interface"))
    return jsonify(capture.status()), 202

if __name__ == "__main__":
    app.run(host=os.getenv("NIDS_HOST", "127.0.0.1"), port=int(os.getenv("NIDS_PORT", "5000")),
            debug=False)
