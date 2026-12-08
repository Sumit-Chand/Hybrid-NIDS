import csv
import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_test_db = tempfile.TemporaryDirectory()
os.environ["NIDS_DB_PATH"] = str(Path(_test_db.name) / "app-import.sqlite")
os.environ["NIDS_SECRET_KEY"] = "test-only-secret-key"
os.environ["NIDS_ENV"] = "test"
os.environ.pop("NIDS_ADMIN_USERNAME", None)
os.environ.pop("NIDS_ADMIN_PASSWORD", None)
import app
import capture
import nids
from scapy.layers.inet import IP, TCP


class AlertApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db = nids.DB
        nids.DB = str(Path(self.temp_dir.name) / "alerts.sqlite")
        nids.init_db()
        nids.create_user("test-admin", "test-password-long", "admin")
        self.client = app.app.test_client()
        self.login(self.client, "test-admin", "test-password-long")
        with nids.db() as connection:
            connection.executemany(
                "INSERT INTO alerts(ts,src_ip,dst_ip,dst_port,label,engine,rule,"
                "confidence,severity,features) VALUES(?,?,?,?,?,?,?,?,?,?)",
                [
                    (1000, "198.51.100.10", "192.0.2.5", 80, "DoS", "signature",
                     "SIG-1001 SYN flood", 0.9, "high", '{"Flow Duration": 12}'),
                    (1001, "198.51.100.20", "192.0.2.8", 22, "BruteForce", "ml",
                     "", 0.8, "high", '{"Flow Duration": 30}'),
                ],
            )

    def login(self, client, username, password):
        response = client.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)).group(1)
        return client.post("/login", data={
            "username": username, "password": password, "csrf_token": token,
        })

    def csrf(self, client=None):
        client = client or self.client
        with client.session_transaction() as session:
            return session["csrf_token"]

    def tearDown(self):
        nids.DB = self.original_db
        self.temp_dir.cleanup()

    def test_search_and_filters_narrow_alerts(self):
        response = self.client.get(
            "/api/alerts?label=DoS&severity=high&q=198.51.100.10"
        )
        self.assertEqual(response.status_code, 200)
        alerts = response.get_json()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["label"], "DoS")

    def test_canonical_attack_labels_are_preserved(self):
        self.assertEqual(nids.map_label("BruteForce"), "BruteForce")
        self.assertEqual(nids.map_label("WebAttack"), "WebAttack")
        self.assertEqual(nids.map_label("PortScan"), "PortScan")

    def test_detail_and_missing_alert(self):
        detail = self.client.get("/api/alerts/1")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json()["features"], {"Flow Duration": 12})
        self.assertEqual(self.client.get("/api/alerts/99").status_code, 404)

    def test_export_contains_filtered_csv_rows(self):
        response = self.client.get("/api/alerts/export?engine=signature")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.content_type)
        rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][5], "DoS")

    def test_invalid_filter_is_rejected(self):
        response = self.client.get("/api/alerts?severity=unknown")
        self.assertEqual(response.status_code, 400)

    def test_dashboard_exposes_alert_tools(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn('id="filter-q"', page)
        self.assertIn('id="export-alerts"', page)
        self.assertIn('id="investigation"', page)
        self.assertIn('id="ml-threshold"', page)

    def test_authentication_and_viewer_role(self):
        anonymous = app.app.test_client()
        self.assertEqual(anonymous.get("/api/stats").status_code, 401)
        nids.create_user("read-only", "viewer-password-long", "viewer")
        viewer = app.app.test_client()
        self.login(viewer, "read-only", "viewer-password-long")
        self.assertEqual(viewer.get("/api/stats").status_code, 200)
        forbidden = viewer.post(
            "/api/clear", headers={"X-CSRF-Token": self.csrf(viewer)}
        )
        self.assertEqual(forbidden.status_code, 403)

    def test_csrf_required_for_mutating_routes(self):
        response = self.client.post("/api/clear")
        self.assertEqual(response.status_code, 400)

    def test_settings_validate_and_persist(self):
        current = nids.get_settings()
        response = self.client.put(
            "/api/settings",
            json={"ml_threshold": 0.73, "enabled_signatures": current["enabled_signatures"]},
            headers={"X-CSRF-Token": self.csrf()},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(nids.get_settings()["ml_threshold"], 0.73)
        invalid = self.client.put(
            "/api/settings",
            json={"ml_threshold": 1.5, "enabled_signatures": []},
            headers={"X-CSRF-Token": self.csrf()},
        )
        self.assertEqual(invalid.status_code, 400)

    def test_metrics_include_per_class_scores(self):
        response = self.client.get("/api/metrics")
        self.assertEqual(response.status_code, 200)
        report = response.get_json()["per_class"]
        self.assertIn("BENIGN", report)
        self.assertIn("precision", report["BENIGN"])
        self.assertGreater(report["BENIGN"]["support"], 0)

    def test_user_management_and_hardening_headers(self):
        created = self.client.post(
            "/api/users",
            json={"username": "new-analyst", "password": "another-long-password", "role": "analyst"},
            headers={"X-CSRF-Token": self.csrf()},
        )
        self.assertEqual(created.status_code, 201)
        users = self.client.get("/api/users").get_json()
        self.assertIn("new-analyst", [user["username"] for user in users])
        self.assertNotIn("password_hash", users[0])
        health = self.client.get("/healthz")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("Content-Security-Policy", health.headers)

    def test_signature_rules_match_representative_flows(self):
        benign = nids.gen_flows(1, mix={"BENIGN": 1}, seed=4).drop(columns="Label")
        benign.loc[0, ["Destination Port", "Flow Duration", "Total Fwd Packets",
                       "Total Backward Packets", "Flow Packets/s", "Bwd Packets/s",
                       "Packet Length Mean", "RST Flag Count", "ACK Flag Count"]] = [
            443, 100000, 3, 0, 100, 0, 100, 1, 0,
        ]
        previous = app.det.enabled_signatures.copy()
        app.det.enabled_signatures = set(nids.SIGNATURE_IDS)
        try:
            result = app.det.inspect(benign)
            self.assertEqual(result.loc[0, "rule"], "SIG-2002 TCP reset scan")
        finally:
            app.det.enabled_signatures = previous

    def test_signature_evaluation_reports_per_rule_false_positives(self):
        flows = nids.gen_flows(2, mix={"BENIGN": 1}, seed=8)
        flows["Destination Port"] = 443
        flows["Flow Duration"] = 100000
        flows["Total Fwd Packets"] = 3
        flows["Total Backward Packets"] = 0
        flows["Flow Bytes/s"] = 100000
        flows["Flow Packets/s"] = 100
        flows["Bwd Packets/s"] = 0
        flows["Packet Length Mean"] = 100
        flows["RST Flag Count"] = 0
        flows["ACK Flag Count"] = 0
        flows["Total Fwd Packets"] = 1
        flows["Total Backward Packets"] = 1
        flows["Packet Length Mean"] = 3
        flows["Flow Duration"] = 100
        flows.loc[0, "Label"] = "PortScan"
        report = nids.evaluate_signatures(flows)
        rule = report["per_rule"]["SIG-2003 Low-payload scan flow"]
        self.assertEqual(rule["matches"], 2)
        self.assertEqual(rule["true_positives"], 1)
        self.assertEqual(rule["false_positives"], 1)
        self.assertEqual(rule["precision"], 0.5)
        self.assertEqual(
            report["per_rule"]["SIG-2004 Multi-port source scan"]["status"],
            "not_evaluable",
        )
        self.assertEqual(
            report["per_rule"]["SIG-4001 UDP high-rate flow"]["status"],
            "not_evaluable",
        )

    def test_capture_requires_explicit_authorization_and_allowed_interface(self):
        collector = capture.FlowCapture(lambda _flows: None)
        with patch.dict(os.environ, {"NIDS_CAPTURE_AUTHORIZED": "false",
                                    "NIDS_CAPTURE_INTERFACES": "Loopback"}):
            with self.assertRaises(PermissionError):
                collector.start("Loopback")
        with patch.dict(os.environ, {"NIDS_CAPTURE_AUTHORIZED": "true",
                                    "NIDS_CAPTURE_INTERFACES": "Loopback"}):
            with self.assertRaises(ValueError):
                collector.start("Ethernet")

    def test_capture_converts_authorized_packets_into_flow_features(self):
        batches = []
        collector = capture.FlowCapture(batches.append)
        packet = IP(src="198.51.100.10", dst="192.0.2.5") / TCP(
            sport=43210, dport=443, flags="S", window=8192,
        )
        packet.time = 10.0
        collector._packet(packet)
        collector._flush_all()
        self.assertEqual(len(batches), 1)
        flow = batches[0].iloc[0]
        self.assertEqual(flow["Destination Port"], 443)
        self.assertEqual(flow["Protocol"], 6)
        self.assertEqual(flow["SYN Flag Count"], 1)
        self.assertEqual(flow["Distinct Ports per Source"], 1)

    def test_capture_counts_unique_source_ports_within_window(self):
        batches = []
        collector = capture.FlowCapture(batches.append)
        for port in range(20, 40):
            packet = IP(src="198.51.100.10", dst="192.0.2.5") / TCP(
                sport=43210, dport=port, flags="S",
            )
            packet.time = 10.0 + port / 100
            collector._packet(packet)
        collector._flush_all()
        self.assertEqual(batches[0]["Distinct Ports per Source"].max(), 20)
        rule = next(rule for name, _, rule in nids.SIGNATURES
                    if name == "SIG-2004 Multi-port source scan")
        self.assertTrue(rule(batches[0]).any())


if __name__ == "__main__":
    unittest.main()
