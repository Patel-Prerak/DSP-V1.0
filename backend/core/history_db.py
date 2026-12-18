"""
SQLite Persistence Layer for DSP
================================
Persists known LAN devices (first_seen, trusted), scan snapshots, and
security alert history in data/dsp_history.db across server restarts.
"""

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List


class HistoryDB:
    """Thread-safe SQLite persistence for devices, scans, and alerts."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS known_devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    category TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    trusted INTEGER DEFAULT 0,
                    last_risk_score REAL DEFAULT 0.0,
                    last_ml_class TEXT DEFAULT 'NORMAL',
                    open_ports_json TEXT DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    subnet TEXT,
                    total_devices INTEGER,
                    high_risk INTEGER,
                    stealth_hosts INTEGER,
                    active_threats INTEGER,
                    quarantined INTEGER,
                    rogue_hosts INTEGER
                );

                CREATE TABLE IF NOT EXISTS alert_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    ip TEXT,
                    mac TEXT,
                    hostname TEXT,
                    severity TEXT,
                    classification TEXT,
                    confidence REAL,
                    risk_score REAL,
                    source TEXT,
                    summary TEXT
                );
                """
            )

    def load_known_macs(self) -> Dict[str, Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT mac, first_seen, trusted FROM known_devices"
            ).fetchall()
            return {
                r["mac"]: {
                    "first_seen": r["first_seen"],
                    "trusted": bool(r["trusted"]),
                }
                for r in rows
                if r["mac"]
            }

    def upsert_device(self, dev: Dict[str, Any], trusted: bool = False) -> None:
        mac = (dev.get("mac") or "").strip().upper()
        if not mac:
            return
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        first_seen = dev.get("first_seen") or now_iso
        ports_json = json.dumps(dev.get("open_ports") or [])
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT first_seen, trusted FROM known_devices WHERE mac = ?", (mac,)
            ).fetchone()
            if existing:
                first_seen = existing["first_seen"] or first_seen
                trusted_val = 1 if (existing["trusted"] or trusted) else 0
            else:
                trusted_val = 1 if trusted else 0
            conn.execute(
                """
                INSERT INTO known_devices (
                    mac, ip, hostname, vendor, category, first_seen, last_seen,
                    trusted, last_risk_score, last_ml_class, open_ports_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip = excluded.ip,
                    hostname = excluded.hostname,
                    vendor = excluded.vendor,
                    category = excluded.category,
                    last_seen = excluded.last_seen,
                    trusted = MAX(known_devices.trusted, excluded.trusted),
                    last_risk_score = excluded.last_risk_score,
                    last_ml_class = excluded.last_ml_class,
                    open_ports_json = excluded.open_ports_json
                """,
                (
                    mac,
                    dev.get("ip", ""),
                    dev.get("hostname", "Unresolved"),
                    dev.get("vendor", "Unknown Vendor"),
                    dev.get("category", "Network Endpoint"),
                    first_seen,
                    now_iso,
                    trusted_val,
                    float(dev.get("overall_risk_score") or 0.0),
                    dev.get("ml_class", "NORMAL"),
                    ports_json,
                ),
            )

    def set_trusted(self, mac: str, trusted: bool = True) -> None:
        mac_u = (mac or "").strip().upper()
        if not mac_u:
            return
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO known_devices (mac, first_seen, last_seen, trusted)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET trusted = excluded.trusted, last_seen = excluded.last_seen
                """,
                (mac_u, now_iso, now_iso, 1 if trusted else 0),
            )

    def record_scan(self, subnet: str, kpis: Dict[str, Any]) -> None:
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_history (
                    timestamp, subnet, total_devices, high_risk, stealth_hosts,
                    active_threats, quarantined, rogue_hosts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    subnet,
                    int(kpis.get("total_devices") or 0),
                    int(kpis.get("high_risk") or 0),
                    int(kpis.get("stealth_hosts") or 0),
                    int(kpis.get("active_threats") or 0),
                    int(kpis.get("quarantined") or 0),
                    int(kpis.get("rogue_hosts") or 0),
                ),
            )

    def record_alert(self, alert: Dict[str, Any], source: str = "live") -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        exps = alert.get("explanations") or []
        summary = "; ".join(str(x) for x in exps[:2]) if exps else alert.get("classification", "")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alert_history (
                    timestamp, ip, mac, hostname, severity, classification,
                    confidence, risk_score, source, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    alert.get("ip", ""),
                    alert.get("mac", ""),
                    alert.get("hostname", "Unresolved"),
                    alert.get("severity", "High"),
                    alert.get("classification", "Anomaly"),
                    float(alert.get("confidence") or 0.0),
                    float(alert.get("risk_score") or 0.0),
                    source,
                    summary[:400],
                ),
            )

    def get_history(self, limit: int = 50) -> Dict[str, Any]:
        lim = max(1, min(int(limit), 200))
        with self._lock, self._connect() as conn:
            scans = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (lim,)
                ).fetchall()
            ]
            alerts = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM alert_history ORDER BY id DESC LIMIT ?", (lim,)
                ).fetchall()
            ]
            known_count = conn.execute("SELECT COUNT(*) FROM known_devices").fetchone()[0]
            return {
                "scans": scans,
                "alerts": alerts,
                "known_count": int(known_count),
            }
