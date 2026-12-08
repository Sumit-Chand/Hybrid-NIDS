"""Core library: features, signature engine, hybrid detector, SQLite alert store."""
import json, os, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
import joblib, numpy as np, pandas as pd
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------- features
FEATURES = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Flow Bytes/s", "Flow Packets/s", "Bwd Packets/s", "Packet Length Mean",
            "Packet Length Variance", "Fwd Header Length", "SYN Flag Count", "FIN Flag Count",
            "RST Flag Count", "ACK Flag Count", "Init_Win_bytes_forward", "Init_Win_bytes_backward"]
SEVERITY = {"DoS": "high", "BruteForce": "high", "WebAttack": "high", "PortScan": "medium",
            "Bot": "critical", "BENIGN": "info"}

def map_label(l):
    """Collapse CIC-IDS2017 labels into 6 classes (None = dropped)."""
    l = str(l).strip().lower()
    if l == "benign": return "BENIGN"
    if "web attack" in l or l == "webattack": return "WebAttack"
    if "patator" in l or l == "bruteforce": return "BruteForce"
    if l == "bot": return "Bot"
    if "portscan" in l: return "PortScan"
    if "dos" in l or "ddos" in l or "heartbleed" in l: return "DoS"
    return None

def load_cic(folder, cap=40000):
    """Load + clean CIC-IDS2017 MachineLearningCVE CSVs (strip headers, drop inf/NaN, cap per class)."""
    frames = []
    for f in Path(folder).glob("*.csv"):
        d = pd.read_csv(f, low_memory=False, encoding="latin-1")
        d.columns = d.columns.str.strip()
        d["Label"] = d["Label"].map(map_label)
        context = [column for column in ("Source IP", "Timestamp") if column in d]
        frames.append(d[FEATURES + context + ["Label"]].dropna(subset=["Label"]))
    d = pd.concat(frames, ignore_index=True)
    d[FEATURES] = d[FEATURES].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    d = d.dropna()
    return pd.concat([g.sample(min(len(g), cap), random_state=42) for _, g in d.groupby("Label")],
                     ignore_index=True)

# ------------------------------------------------- synthetic flow generator
def _flow(c, r):
    fwd = bwd = 1; port = 80; dur = 1e5; plen = 200.0; pf = 1.0; fin = 0; rst = 0
    iwf = iwb = 29200; ack = None
    if c == "BENIGN":
        port = int(r.choice([80, 443, 53, 8080, 3389, 25, 445, 993])); dur = r.lognormal(11, 2)
        fwd, bwd = r.poisson(8) + 1, r.poisson(8) + 1; plen = abs(r.normal(300, 150)) + 5
        pf = r.uniform(.5, 1.5); fin = int(r.random() < .7)
        iwf = int(r.choice([8192, 29200, 65535])); iwb = int(r.choice([229, 8192, 29200, 65535]))
    elif c == "DoS":
        port = int(r.choice([80, 443])); pf = r.uniform(.3, 1)
        if r.random() < .5:   # SYN-flood style: caught by signature
            dur = r.lognormal(6, 1); fwd = r.poisson(3) + 1; bwd = 0; plen = abs(r.normal(40, 20)); iwb = -1; ack = 0
        else:                 # slow DoS: only the ML model sees it
            dur = r.lognormal(15, 1); fwd = r.poisson(4) + 2; bwd = r.poisson(1); plen = abs(r.normal(120, 60))
    elif c == "PortScan":
        port = int(r.integers(1, 65535)); dur = r.lognormal(7, 1); fwd = 1; bwd = int(r.random() < .5)
        plen = abs(r.normal(0, 3)); rst = bwd; iwf = int(r.choice([1024, 2048, 4096])); iwb = 0 if bwd else -1; ack = 0
    elif c == "BruteForce":
        port = int(r.choice([21, 22])); dur = r.lognormal(13, .4); fwd = r.poisson(12) + 8; bwd = r.poisson(12) + 6
        plen = abs(r.normal(40, 12)); pf = r.uniform(.3, .8); fin = 1
    elif c == "WebAttack":
        port = 80; dur = r.lognormal(12, 1); fwd = r.poisson(10) + 5; bwd = r.poisson(10) + 5
        plen = abs(r.normal(450, 120)); pf = r.uniform(1.5, 3); iwb = 229; fin = 1
    elif c == "Bot":
        port = int(r.choice([8080, 443, 6667])); dur = r.lognormal(14, .3); fwd = r.poisson(3) + 2; bwd = r.poisson(3) + 2
        plen = abs(r.normal(100, 15)); pf = r.uniform(.1, .4); fin = 1
    n = fwd + bwd; sec = max(dur, 1) / 1e6
    src = f"10.0.{r.integers(0, 4)}.{r.integers(2, 250)}" if c == "BENIGN" else f"203.0.113.{r.integers(1, 40)}"
    return {"Source IP": src, "Destination IP": f"192.168.10.{r.choice([5, 10, 20, 50])}",
            "Destination Port": port, "Flow Duration": dur, "Total Fwd Packets": fwd, "Total Backward Packets": bwd,
            "Flow Bytes/s": n * plen / sec, "Flow Packets/s": n / sec, "Bwd Packets/s": bwd / sec,
            "Packet Length Mean": plen, "Packet Length Variance": (plen * pf) ** 2, "Fwd Header Length": fwd * 20,
            "SYN Flag Count": 1, "FIN Flag Count": fin, "RST Flag Count": rst,
            "ACK Flag Count": max(n - 1, 0) if ack is None else ack,
            "Init_Win_bytes_forward": iwf, "Init_Win_bytes_backward": iwb}

def gen_flows(n, mix=None, seed=None):
    r = np.random.default_rng(seed)
    mix = mix or {"BENIGN": .7, "DoS": .08, "PortScan": .08, "BruteForce": .05, "WebAttack": .05, "Bot": .04}
    labels = r.choice(list(mix), size=n, p=np.array(list(mix.values())) / sum(mix.values()))
    d = pd.DataFrame([_flow(l, r) for l in labels]); d["Label"] = labels
    return d

def evaluate_signatures(df):
    """Measure each signature and the ordered rule set against labeled flow rows."""
    y_true = df["Label"].astype(str).reset_index(drop=True)
    X = (df[FEATURES].apply(pd.to_numeric, errors="coerce")
         .replace([np.inf, -np.inf], np.nan).fillna(0).reset_index(drop=True))
    if "Protocol" in df:
        X["Protocol"] = pd.to_numeric(df["Protocol"], errors="coerce").fillna(0).to_numpy()
    if "Distinct Ports per Source" in df:
        X["Distinct Ports per Source"] = pd.to_numeric(
            df["Distinct Ports per Source"], errors="coerce"
        ).fillna(0).to_numpy()
    if "Source IP" in df and "Timestamp" in df:
        timestamps = pd.to_datetime(df["Timestamp"], errors="coerce", dayfirst=True)
        context = pd.DataFrame({
            "source": df["Source IP"].astype(str).to_numpy(),
            "minute": timestamps.dt.floor("60s"),
            "port": X["Destination Port"].to_numpy(),
        })
        port_counts = pd.Series(0, index=context.index, dtype=int)
        valid_timestamps = context["minute"].notna()
        port_counts.loc[valid_timestamps] = context.loc[valid_timestamps].groupby(
            ["source", "minute"]
        )["port"].transform("nunique")
        X["Distinct Ports per Source"] = port_counts.to_numpy()
    predicted = pd.Series(["BENIGN"] * len(X), dtype=object)
    evaluated = {}
    active_rules = [rule for rule in SIGNATURES if rule[0] in DEFAULT_ENABLED_SIGNATURES]
    for name, label, condition in active_rules:
        missing_context = False
        if name == "SIG-4001 UDP high-rate flow" and "Protocol" not in X:
            missing_context = True
        if name == "SIG-2004 Multi-port source scan" and "Distinct Ports per Source" not in X:
            missing_context = True
        if missing_context:
            evaluated[name] = {
                "class": label, "status": "not_evaluable",
                "reason": "Required protocol or source-port-window context is absent.",
                "matches": 0, "true_positives": 0, "false_positives": 0,
                "support": int(y_true.eq(label).sum()),
                "precision": None, "recall": None, "f1": None,
            }
            continue
        matched = condition(X)
        if not isinstance(matched, pd.Series):
            matched = pd.Series(bool(matched), index=X.index)
        else:
            matched = matched.reindex(X.index).fillna(False)
        true_positive = int((matched & y_true.eq(label)).sum())
        matches = int(matched.sum())
        support = int(y_true.eq(label).sum())
        precision = true_positive / matches if matches else 0
        recall = true_positive / support if support else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
        evaluated[name] = {
            "class": label, "status": "evaluated", "matches": matches,
            "true_positives": true_positive,
            "false_positives": matches - true_positive, "support": support,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4),
        }
        predicted.loc[matched & predicted.eq("BENIGN")] = label
    classes = sorted(set(y_true) | set(predicted))
    correct = int(predicted.eq(y_true).sum())
    class_results = {}
    for label in classes:
        support = int(y_true.eq(label).sum())
        predicted_count = int(predicted.eq(label).sum())
        true_positive = int((predicted.eq(label) & y_true.eq(label)).sum())
        precision = true_positive / predicted_count if predicted_count else 0
        recall = true_positive / support if support else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
        class_results[label] = {
            "support": support, "detected": true_positive,
            "false_positives": predicted_count - true_positive,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4),
        }
    return {
        "flows": len(df), "alerts": int(predicted.ne("BENIGN").sum()),
        "accuracy": round(correct / len(df), 4) if len(df) else 0,
        "per_rule": evaluated,
        "per_class": class_results,
    }

# --------------------------------------------------------- signature engine
# (rule id, attack class, vectorised condition over the flow features)
SIGNATURES = [
    ("SIG-1001 SYN flood", "DoS",
     lambda d: (d["Flow Packets/s"] > 5000) & (d["SYN Flag Count"] >= 1) & (d["Bwd Packets/s"] == 0)),
    ("SIG-2001 TCP SYN scan", "PortScan",
     lambda d: (d["Total Fwd Packets"] <= 2) & (d["SYN Flag Count"] >= 1) & (d["Packet Length Mean"] < 10)),
    ("SIG-2002 TCP reset scan", "PortScan",
     lambda d: (d["Total Fwd Packets"] <= 5) & (d["RST Flag Count"] >= 1)
               & (d["ACK Flag Count"] == 0)),
    ("SIG-2004 Multi-port source scan", "PortScan",
     lambda d: pd.to_numeric(d.get("Distinct Ports per Source", 0), errors="coerce") >= 20),
    ("SIG-2003 Low-payload scan flow", "PortScan",
     lambda d: (d["Total Fwd Packets"] <= 2) & (d["Total Backward Packets"] <= 1)
               & (d["Packet Length Mean"] < 5) & (d["Flow Duration"] < 200)
               & (d["Flow Bytes/s"] > 50000)),
    ("SIG-3001 SSH/FTP brute force", "BruteForce",
     lambda d: d["Destination Port"].isin([21, 22]) & d["Total Fwd Packets"].between(15, 60)
               & (d["Flow Duration"] < 2e6) & (d["Packet Length Mean"] < 80)),
    ("SIG-3002 RDP brute force", "BruteForce",
     lambda d: (d["Destination Port"] == 3389) & d["Total Fwd Packets"].between(15, 60)
               & (d["Flow Duration"] < 2e6) & (d["Packet Length Mean"] < 120)),
    ("SIG-3003 SSH/FTP repeated-flow candidate", "BruteForce",
     lambda d: d["Destination Port"].isin([21, 22]) & (d["Total Fwd Packets"] >= 8)
               & (d["Flow Duration"] < 2e7) & (d["Packet Length Mean"] < 100)),
    ("SIG-1002 High-volume HTTP DoS flow", "DoS",
     lambda d: (d["Destination Port"] == 80) & (d["Packet Length Mean"] > 500)
               & d["Total Fwd Packets"].between(3, 15)
               & d["Total Backward Packets"].between(2, 10)),
    ("SIG-4001 UDP high-rate flow", "DoS",
     lambda d: (pd.to_numeric(d.get("Protocol", 0), errors="coerce") == 17)
               & (d["Total Fwd Packets"] + d["Total Backward Packets"] >= 20)
               & (d["Flow Packets/s"] > 1000)),
]
SIGNATURE_IDS = [name for name, _, _ in SIGNATURES]
DEFAULT_ENABLED_SIGNATURES = [
    "SIG-1002 High-volume HTTP DoS flow",
    "SIG-2003 Low-payload scan flow",
    "SIG-2004 Multi-port source scan",
    "SIG-3003 SSH/FTP repeated-flow candidate",
    "SIG-4001 UDP high-rate flow",
]
DEFAULT_SETTINGS = {"ml_threshold": 0.6, "enabled_signatures": DEFAULT_ENABLED_SIGNATURES}

# ---------------------------------------------------------- hybrid detector
class Detector:
    def __init__(self, path="models/nids_model.joblib", threshold=0.6):
        b = joblib.load(path); self.pipe, self.enc, self.th = b["pipe"], b["enc"], threshold
        self.enabled_signatures = set(DEFAULT_ENABLED_SIGNATURES)

    def inspect(self, df):
        X = (df[FEATURES].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
             .fillna(0).reset_index(drop=True))
        if "Protocol" in df:
            X["Protocol"] = pd.to_numeric(df["Protocol"], errors="coerce").fillna(0).to_numpy()
        if "Distinct Ports per Source" in df:
            X["Distinct Ports per Source"] = pd.to_numeric(
                df["Distinct Ports per Source"], errors="coerce"
            ).fillna(0).to_numpy()
        sig_cls = pd.Series([None] * len(X), dtype=object); sig_rule = sig_cls.copy()
        for name, cls, fn in SIGNATURES:                       # pass 1: deterministic rules
            if name not in self.enabled_signatures:
                continue
            m = fn(X) & sig_cls.isna()
            sig_cls[m] = cls; sig_rule[m] = name
        P = self.pipe.predict_proba(X)                         # pass 2: ML classifier
        ml_cls, ml_conf = self.enc.inverse_transform(P.argmax(1)), P.max(1)
        out = []
        for s, rule, m, c in zip(sig_cls, sig_rule, ml_cls, ml_conf):   # consensus engine
            if isinstance(s, str) and s == m: out.append((s, "consensus", max(float(c), .95), rule))
            elif isinstance(s, str):          out.append((s, "signature", .90, rule))
            elif m != "BENIGN" and c >= self.th: out.append((m, "ml", float(c), ""))
            else:                             out.append(("BENIGN", "none", float(c), ""))
        res = pd.DataFrame(out, columns=["label", "engine", "confidence", "rule"])
        res["severity"] = res["label"].map(SEVERITY); res["is_alert"] = res["engine"] != "none"
        return res

# ------------------------------------------------------------- alert store
DB = os.getenv("NIDS_DB_PATH", "nids.db")

@contextmanager
def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    try: yield c; c.commit()
    finally: c.close()

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,
            src_ip TEXT, dst_ip TEXT, dst_port INTEGER, label TEXT, engine TEXT, rule TEXT,
            confidence REAL, severity TEXT, features TEXT)""")
        c.execute("CREATE TABLE IF NOT EXISTS counters(k TEXT PRIMARY KEY, v INTEGER)")
        c.execute("""CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL,
            created_at REAL NOT NULL)""")
        c.execute("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        for key, value in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)",
                      (key, json.dumps(value)))
        username, password = os.environ.get("NIDS_ADMIN_USERNAME"), os.environ.get("NIDS_ADMIN_PASSWORD")
        if username and password:
            c.execute(
                "INSERT OR IGNORE INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                (username, generate_password_hash(password), "admin", time.time()),
            )

def create_user(username, password, role):
    with db() as c:
        c.execute(
            "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
            (username, generate_password_hash(password), role, time.time()),
        )

def get_user(username):
    with db() as c:
        row = c.execute(
            "SELECT username,password_hash,role FROM users WHERE username = ?", (username,)
        ).fetchone()
    return dict(row) if row else None

def authenticate_user(username, password):
    user = get_user(username)
    if user is None or not check_password_hash(user["password_hash"], password):
        return None
    return {"username": user["username"], "role": user["role"]}

def list_users():
    with db() as c:
        return [dict(row) for row in c.execute(
            "SELECT username,role,created_at FROM users ORDER BY username"
        )]

def get_settings():
    with db() as c:
        values = {row["k"]: json.loads(row["v"]) for row in c.execute("SELECT k,v FROM settings")}
    return {**DEFAULT_SETTINGS, **values}

def save_settings(settings):
    with db() as c:
        c.executemany(
            "INSERT INTO settings(k,v) VALUES(?,?) "
            "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            [(key, json.dumps(value)) for key, value in settings.items()],
        )

def ingest(df, det):
    """Run both engines on a batch of flows, persist alerts, return the verdicts."""
    df = df.reset_index(drop=True); res = det.inspect(df); now = time.time()
    col = lambda k: df[k].astype(str).tolist() if k in df else ["-"] * len(df)
    src, dst = col("Source IP"), col("Destination IP")
    alert_idx = np.flatnonzero(res["is_alert"].to_numpy())
    alert_rows = res.iloc[alert_idx]
    ports = pd.to_numeric(df["Destination Port"], errors="coerce").fillna(0).to_numpy()
    feature_names = FEATURES + [column for column in ("Protocol", "Distinct Ports per Source") if column in df]
    feature_data = (df[feature_names].apply(pd.to_numeric, errors="coerce")
                    .replace([np.inf, -np.inf], np.nan).fillna(0))
    feature_rows = feature_data.to_numpy(dtype=float)
    rows = []
    for i, label, engine, rule, confidence, severity, features in zip(
            alert_idx, alert_rows.label, alert_rows.engine, alert_rows.rule,
            alert_rows.confidence, alert_rows.severity, feature_rows[alert_idx]):
        feats = json.dumps(dict(zip(feature_names, map(float, features))))
        rows.append((now, src[i], dst[i], int(ports[i]), label, engine, rule,
                     round(float(confidence), 4), severity, feats))
    with db() as c:
        c.executemany("INSERT INTO alerts(ts,src_ip,dst_ip,dst_port,label,engine,rule,confidence,severity,features)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?)", rows)
        c.execute("INSERT INTO counters VALUES('flows',?) ON CONFLICT(k) DO UPDATE SET v=v+excluded.v", (len(df),))
    return res

def stats():
    with db() as c:
        one = lambda q: (c.execute(q).fetchone() or [0])[0]
        by = lambda col: {r[0]: r[1] for r in c.execute(f"SELECT {col},COUNT(*) FROM alerts GROUP BY {col}")}
        tl = c.execute("SELECT strftime('%H:%M',ts,'unixepoch','localtime') m,COUNT(*) FROM alerts "
                       "GROUP BY m ORDER BY m DESC LIMIT 15").fetchall()
        top = c.execute("SELECT src_ip,COUNT(*) FROM alerts GROUP BY src_ip ORDER BY 2 DESC LIMIT 5").fetchall()
        return dict(total_flows=one("SELECT v FROM counters WHERE k='flows'"),
                    total_alerts=one("SELECT COUNT(*) FROM alerts"), by_class=by("label"), by_engine=by("engine"),
                    by_severity=by("severity"), timeline=[{"t": r[0], "n": r[1]} for r in tl][::-1],
                    top_sources=[{"ip": r[0], "n": r[1]} for r in top])

def recent(limit=50):
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT id,ts,src_ip,dst_ip,dst_port,label,engine,rule,confidence,severity FROM alerts "
            "ORDER BY id DESC LIMIT ?", (limit,))]

def _alert_filter_sql(filters):
    clauses, values = [], []
    for column in ("label", "severity", "engine"):
        value = filters.get(column)
        if value:
            clauses.append(f"{column} = ?")
            values.append(value)
    search = filters.get("q", "").strip()
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append(
            "(src_ip LIKE ? ESCAPE '\\' OR dst_ip LIKE ? ESCAPE '\\' "
            "OR label LIKE ? ESCAPE '\\' OR engine LIKE ? ESCAPE '\\' OR rule LIKE ? ESCAPE '\\')"
        )
        values.extend([f"%{escaped}%"] * 5)
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), values

def iter_alerts(filters=None):
    where, values = _alert_filter_sql(filters or {})
    with db() as c:
        for row in c.execute(
            "SELECT id,ts,src_ip,dst_ip,dst_port,label,engine,rule,confidence,severity,features "
            "FROM alerts" + where + " ORDER BY id DESC", values
        ):
            yield dict(row)

def alert_detail(alert_id):
    with db() as c:
        row = c.execute(
            "SELECT id,ts,src_ip,dst_ip,dst_port,label,engine,rule,confidence,severity,features "
            "FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["features"] = json.loads(result["features"])
    return result

def search_alerts(filters=None, limit=50):
    where, values = _alert_filter_sql(filters or {})
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT id,ts,src_ip,dst_ip,dst_port,label,engine,rule,confidence,severity "
            "FROM alerts" + where + " ORDER BY id DESC LIMIT ?", (*values, limit)
        )]

def clear():
    with db() as c:
        c.execute("DELETE FROM alerts"); c.execute("DELETE FROM counters")
