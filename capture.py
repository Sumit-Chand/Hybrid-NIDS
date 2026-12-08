"""Opt-in Scapy flow collection for explicitly authorized interfaces."""
import logging
import os
import threading
import time

import pandas as pd

import nids

logger = logging.getLogger(__name__)


class FlowCapture:
    def __init__(self, on_flows, idle_timeout=30):
        self.on_flows = on_flows
        self.idle_timeout = idle_timeout
        self._lock = threading.Lock()
        self._flows = {}
        self._source_ports = {}
        self._source_last_seen = {}
        self._capture_event_count = 0
        self._stop = threading.Event()
        self._thread = None
        self._state = "stopped"
        self._interface = None
        self._error = None
        self._started_at = None

    @staticmethod
    def allowed_interfaces():
        return [item.strip() for item in os.getenv("NIDS_CAPTURE_INTERFACES", "").split(",")
                if item.strip()]

    @staticmethod
    def is_authorized():
        return os.getenv("NIDS_CAPTURE_AUTHORIZED", "").lower() == "true"

    def start(self, interface, duration=3600):
        if not self.is_authorized():
            raise PermissionError("Live capture is disabled until NIDS_CAPTURE_AUTHORIZED=true.")
        if not interface or interface not in self.allowed_interfaces():
            raise ValueError("Select an interface from NIDS_CAPTURE_INTERFACES.")
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise RuntimeError("A capture is already running.")
            self._stop.clear()
            self._interface = interface
            self._error = None
            self._state = "starting"
            self._started_at = time.time()
            self._thread = threading.Thread(
                target=self._run, args=(interface, duration), daemon=True,
                name="nids-flow-capture",
            )
            self._thread.start()

    def stop(self):
        with self._lock:
            thread = self._thread
            if not thread or not thread.is_alive():
                return
            self._state = "stopping"
            self._stop.set()
        thread.join(timeout=10)
        if thread.is_alive():
            raise RuntimeError("Capture worker did not stop within 10 seconds.")

    def status(self):
        with self._lock:
            running = bool(self._thread and self._thread.is_alive())
            state = self._state if running else ("error" if self._error else "stopped")
            return {
                "state": state,
                "interface": self._interface,
                "started_at": self._started_at,
                "error": self._error,
            }

    def _run(self, interface, duration):
        try:
            from scapy.all import sniff

            with self._lock:
                self._state = "running"
            deadline = time.monotonic() + duration
            while not self._stop.is_set() and time.monotonic() < deadline:
                sniff(
                    iface=interface, filter="ip", timeout=min(1, max(.1, deadline - time.monotonic())),
                    prn=self._packet, store=False,
                )
                self._flush_expired(time.time())
            self._flush_all()
            with self._lock:
                self._state = "stopped"
        except Exception as exc:
            with self._lock:
                self._error = str(exc)
                self._state = "error"
            logger.exception("Authorized network flow capture failed")

    def _packet(self, packet):
        from scapy.layers.inet import IP, TCP, UDP

        if IP not in packet or (TCP not in packet and UDP not in packet):
            return
        ip = packet[IP]
        transport = packet[TCP] if TCP in packet else packet[UDP]
        protocol = 6 if TCP in packet else 17
        source = (str(ip.src), int(transport.sport))
        destination = (str(ip.dst), int(transport.dport))
        key = (protocol, *sorted((source, destination)))
        now = float(packet.time)
        packet_length = int(ip.len or len(ip))
        tcp = packet[TCP] if TCP in packet else None
        tcp_flags = int(tcp.flags) if tcp is not None else 0
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = {
                    "first": now, "last": now, "src": source, "dst": destination,
                    "protocol": protocol, "fwd": 0, "bwd": 0, "bytes": 0,
                    "length_sum": 0, "length_square_sum": 0, "fwd_header": 0,
                    "syn": 0, "fin": 0, "rst": 0, "ack": 0,
                    "fwd_window": int(tcp.window) if tcp is not None else 0,
                    "bwd_window": -1, "packets": 0,
                }
                self._flows[key] = flow
            forward = source == flow["src"]
            flow["last"] = now
            flow["packets"] += 1
            flow["bytes"] += packet_length
            flow["length_sum"] += packet_length
            flow["length_square_sum"] += packet_length * packet_length
            if forward:
                flow["fwd"] += 1
                flow["fwd_header"] += int(ip.ihl or 5) * 4 + (
                    int(tcp.dataofs or 5) * 4 if tcp is not None else 8
                )
            else:
                flow["bwd"] += 1
                if tcp is not None and flow["bwd_window"] == -1:
                    flow["bwd_window"] = int(tcp.window)
            flow["syn"] += int(bool(tcp_flags & 0x02))
            flow["fin"] += int(bool(tcp_flags & 0x01))
            flow["rst"] += int(bool(tcp_flags & 0x04))
            flow["ack"] += int(bool(tcp_flags & 0x10))

    def _flush_expired(self, now):
        expired = []
        with self._lock:
            for key, flow in list(self._flows.items()):
                if now - flow["last"] >= self.idle_timeout:
                    expired.append(self._flows.pop(key))
        self._ingest(expired)

    def _flush_all(self):
        with self._lock:
            flows = list(self._flows.values())
            self._flows.clear()
        self._ingest(flows)

    def _ingest(self, flows):
        if not flows:
            return
        now = time.time()
        rows = []
        for flow in flows:
            duration = max((flow["last"] - flow["first"]) * 1_000_000, 1)
            seconds = duration / 1_000_000
            mean = flow["length_sum"] / flow["packets"]
            variance = max(flow["length_square_sum"] / flow["packets"] - mean * mean, 0)
            packets = flow["fwd"] + flow["bwd"]
            source_ip = flow["src"][0]
            recent_ports = self._source_ports.setdefault(source_ip, {})
            for port, seen_at in list(recent_ports.items()):
                if flow["last"] - seen_at > 60:
                    del recent_ports[port]
            recent_ports[flow["dst"][1]] = flow["last"]
            self._source_last_seen[source_ip] = flow["last"]
            self._capture_event_count += 1
            if self._capture_event_count % 100 == 0:
                stale_sources = [
                    source for source, seen_at in self._source_last_seen.items()
                    if flow["last"] - seen_at > 120
                ]
                for source in stale_sources:
                    self._source_last_seen.pop(source, None)
                    self._source_ports.pop(source, None)
            rows.append({
                "Source IP": flow["src"][0], "Destination IP": flow["dst"][0],
                "Destination Port": flow["dst"][1], "Protocol": flow["protocol"],
                "Distinct Ports per Source": len(recent_ports),
                "Flow Duration": duration, "Total Fwd Packets": flow["fwd"],
                "Total Backward Packets": flow["bwd"],
                "Flow Bytes/s": flow["bytes"] / seconds,
                "Flow Packets/s": packets / seconds,
                "Bwd Packets/s": flow["bwd"] / seconds,
                "Packet Length Mean": mean, "Packet Length Variance": variance,
                "Fwd Header Length": flow["fwd_header"], "SYN Flag Count": flow["syn"],
                "FIN Flag Count": flow["fin"], "RST Flag Count": flow["rst"],
                "ACK Flag Count": flow["ack"],
                "Init_Win_bytes_forward": flow["fwd_window"],
                "Init_Win_bytes_backward": flow["bwd_window"],
            })
        self.on_flows(pd.DataFrame(rows, columns=[
            "Source IP", "Destination IP", *nids.FEATURES, "Protocol",
            "Distinct Ports per Source",
        ]))
