"""
Device Surveillance Platform (DSP) — FastAPI Backend & WebSocket Hub
==================================================================
Unified REST + WebSocket API integrating:
  - Universal Device Discovery & Stealth Host Profiling
  - Dual-Layer ML Funnel (Isolation Forest + RandomForest/HistGradientBoosting)
  - Dynamic PCAP / Live Traffic Malware Analyzer
  - Multi-Factor Risk Assessment & Gemini/XAI Executive Reports
  - Standards-Compliant SDN VLAN 999 Quarantine
"""

import asyncio
import csv
import html as html_lib
import io
import os
import re
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime

from dotenv import load_dotenv
from fastapi import FastAPI, UploadFile, File, WebSocket, WebSocketDisconnect, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

load_dotenv()

from backend.core.discovery import DeviceDiscoveryEngine
from backend.core.history_db import HistoryDB
from backend.core.risk_engine import compute_static_risk, combine_risk_scores, generate_ai_security_report
from backend.core.quarantine import QuarantineManager
from backend.core.lan_deploy import LANDeployManager
from backend.ml.dual_layer_funnel import DualLayerMLFunnel
from backend.ml.baseline_engine import DEFAULT_PROFILES
from backend.ml.feature_extractor import MLFeatureVector
from backend.ml.pcap_analyzer import (
    analyze_pcap_file,
    capture_live_traffic,
    list_capture_interfaces,
    simulate_attack_traffic,
)

BASE_DIR = Path(__file__).resolve().parents[1]
FRONTEND_DIR = BASE_DIR / "frontend"

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Run initial non-disruptive discovery on startup so dashboard is immediately populated."""
    run_discovery_internal(None)
    yield
    WATCHER_STATE["enabled"] = False
    task = STATE.get("watcher_task")
    if task and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Device Surveillance Platform (DSP)",
    description="AI-Based Detection of Malicious IoT Devices & Non-Disruptive SDN Quarantine",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Core Singletons
discovery_engine = DeviceDiscoveryEngine()
ml_funnel = DualLayerMLFunnel(base_dir=BASE_DIR)
quarantine_mgr = QuarantineManager(base_dir=BASE_DIR)
lan_deploy_mgr = LANDeployManager(base_dir=BASE_DIR)
history_db = HistoryDB(BASE_DIR / "data" / "dsp_history.db")

# In-memory state store for live dashboard
STATE: Dict[str, Any] = {
    "subnet": "",
    "gateway": "",
    "local_ip": "",
    "last_scan": None,
    "devices": {},       # ip -> enriched device dict
    "ml_results": {},    # ip -> latest DualLayerMLFunnel dict
    "alerts": [],        # chronological security alerts
    "uplink_hops": [],   # real traced L3 upstream router hops (never fabricated)
    "known_macs": {},    # upper(mac) -> {"first_seen": str, "trusted": bool}
    "baseline_ready": False,
    "watcher_task": None,
}

WATCHER_STATE: Dict[str, Any] = {
    "enabled": False,
    "duration_sec": 5,
    "interval_sec": 8,
    "iface": None,
    "target_ip": None,
    "cycles": 0,
    "last_run": None,
    "last_status": "idle",
    "last_packets": 0,
    "last_capture_id": None,
    "pcap_download_url": None,
    "threats_found": 0,
    "last_error": None,
    "history": [],
    "latest_capture": None,
}

CAPTURE_LOCK = asyncio.Lock()


def _watcher_public_status() -> Dict[str, Any]:
    return dict(WATCHER_STATE)


class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, event: str, payload: Any):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json({"event": event, "data": payload})
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


class ScanRequest(BaseModel):
    subnet: Optional[str] = None


class SimulateRequest(BaseModel):
    ip: str
    attack_profile: str = "BOTNET_C2_MIRAI"
    apply_to_dashboard: bool = False


class QuarantineRequest(BaseModel):
    mac: str
    ip: str
    original_vlan: str = "VLAN 10"
    reason: str = "High-Risk Malware / Anomaly Detected"
    operator: str = "DSP SOC Analyst"


class RestoreRequest(BaseModel):
    mac: str
    reason: str = "Device inspected and cleared"
    operator: str = "DSP SOC Analyst"


class TrustDeviceRequest(BaseModel):
    mac: str


def _sync_device_risk(ip: str) -> None:
    """Recompute combined static + behavioral risk score for a device."""
    dev = STATE["devices"].get(ip)
    if not dev:
        return
    static_info = compute_static_risk(dev)
    ml_res = STATE["ml_results"].get(ip)
    beh_score = ml_res["behavioral_risk_score"] if ml_res else 0.0
    combined = combine_risk_scores(static_info["static_risk_score"], beh_score)

    dev["static_risk_score"] = static_info["static_risk_score"]
    dev["behavioral_risk_score"] = beh_score
    dev["overall_risk_score"] = combined["overall_risk_score"]
    dev["risk_level"] = combined["risk_level"]
    dev["cves"] = static_info["cves"]
    dev["static_findings"] = static_info["findings"]
    dev["ml_class"] = ml_res["level2_class"] if ml_res else "NORMAL"
    dev["ml_label"] = ml_res["level2_label"] if ml_res else "Normal Baseline Traffic"
    dev["ml_confidence"] = ml_res["confidence_pct"] if ml_res else 100.0
    dev["explanations"] = ml_res["explanations"] if ml_res else ["Baseline traffic normal."]
    dev["quarantined"] = quarantine_mgr.is_quarantined(dev["mac"])
    if not dev["quarantined"]:
        _maybe_auto_quarantine(dev)
    if dev["quarantined"]:
        dev["vlan"] = f"VLAN {quarantine_mgr.quarantine_vlan}"
        q_rec = quarantine_mgr.state.get((dev.get("mac") or "").upper(), {})
        dev["firewall_rule_applied"] = bool(q_rec.get("firewall_rule_applied"))
    else:
        dev["firewall_rule_applied"] = False


def _maybe_auto_quarantine(dev: Dict[str, Any]) -> None:
    policy = quarantine_mgr.get_policy()
    if not policy.get("auto_quarantine"):
        return
    ip = dev.get("ip", "")
    mac = dev.get("mac", "")
    if not ip or not mac or ip in (STATE.get("local_ip"), STATE.get("gateway")):
        return
    risk = max(
        float(dev.get("overall_risk_score") or 0.0),
        float(dev.get("behavioral_risk_score") or 0.0),
    )
    if risk < float(policy.get("risk_threshold", 80.0)):
        return
    ml_cls = dev.get("ml_class", "NORMAL")
    if policy.get("require_ml_attack", True) and ml_cls in ("NORMAL", "", None):
        return
    res = quarantine_mgr.quarantine_device(
        mac=mac,
        ip=ip,
        original_vlan=dev.get("vlan", "VLAN 10"),
        reason=f"Auto-Quarantine Policy (Risk {risk:.1f} >= {policy['risk_threshold']}, {ml_cls})",
        operator="DSP Auto-Policy",
    )
    if res.get("success"):
        dev["quarantined"] = True
        dev["vlan"] = f"VLAN {quarantine_mgr.quarantine_vlan}"
        dev["firewall_rule_applied"] = bool((res.get("record") or {}).get("firewall_rule_applied"))


def _push_alert(ip: str, ml_res: Dict[str, Any]) -> None:
    if ip not in STATE["devices"] or (ml_res["level2_class"] == "NORMAL" and not ml_res["level1_anomaly"]):
        STATE["alerts"] = [a for a in STATE["alerts"] if a.get("ip") != ip]
        return
    dev = STATE["devices"].get(ip, {})
    alert = {
        "id": f"ALT-{len(STATE['alerts']) + 1:04d}",
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "ip": ip,
        "hostname": dev.get("hostname", "Unresolved"),
        "category": dev.get("category", "IoT Device"),
        "severity": "Critical" if ml_res["behavioral_risk_score"] >= 70 else "High",
        "classification": ml_res["level2_label"],
        "confidence": ml_res["confidence_pct"],
        "risk_score": ml_res["behavioral_risk_score"],
        "explanations": ml_res["explanations"],
    }
    STATE["alerts"] = [a for a in STATE["alerts"] if a.get("ip") != ip]
    STATE["alerts"].insert(0, alert)
    STATE["alerts"] = STATE["alerts"][:50]
    if not ml_res.get("is_simulated"):
        history_db.record_alert({**alert, "mac": dev.get("mac", "")}, source="ml")


def run_discovery_internal(subnet: Optional[str] = None) -> Dict[str, Any]:
    if not STATE["known_macs"]:
        STATE["known_macs"].update(history_db.load_known_macs())
    res = discovery_engine.discover(subnet)
    STATE["subnet"] = res["subnet"]
    STATE["gateway"] = res["gateway"] or "None Detected"
    STATE["local_ip"] = res.get("local_ip", "")
    STATE["last_scan"] = datetime.now().isoformat()

    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    is_initial_baseline = not STATE["baseline_ready"]

    fresh_devices: Dict[str, Dict[str, Any]] = {}
    new_rogues: List[Dict[str, Any]] = []
    for dev in res["devices"]:
        ip = dev["ip"]
        mac_u = (dev.get("mac") or "").upper()
        prev = STATE["devices"].get(ip, {})
        if prev.get("quarantined"):
            dev["quarantined"] = True
            dev["vlan"] = prev.get("vlan", dev.get("vlan", "VLAN 10"))

        if mac_u:
            km = STATE["known_macs"].get(mac_u)
            if km is None:
                trusted = is_initial_baseline
                STATE["known_macs"][mac_u] = {"first_seen": now_iso, "trusted": trusted}
                km = STATE["known_macs"][mac_u]
            dev["first_seen"] = km["first_seen"]
            dev["is_new_device"] = not km["trusted"]
            if dev["is_new_device"]:
                new_rogues.append(dev)
        else:
            dev["first_seen"] = now_iso
            dev["is_new_device"] = False

        fresh_devices[ip] = dev

    STATE["baseline_ready"] = True
    STATE["alerts"] = [a for a in STATE["alerts"] if not a.get("is_simulated") and a.get("alert_type") != "rogue_device"]
    for rd in new_rogues:
        STATE["alerts"].insert(0, {
            "id": f"ALT-NEW-{rd['mac'].replace(':', '')[-6:]}",
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "alert_type": "rogue_device",
            "ip": rd["ip"],
            "mac": rd["mac"],
            "hostname": rd.get("hostname", "Unresolved"),
            "category": rd.get("category", "Unknown Device"),
            "severity": "High",
            "classification": "New / Unrecognized MAC Joined",
            "confidence": 100.0,
            "risk_score": 45.0,
            "explanations": [
                f"New endpoint MAC {rd['mac']} ({rd.get('vendor')}) detected first at {rd.get('first_seen')}.",
            ],
        })
    STATE["alerts"] = STATE["alerts"][:50]
    STATE["devices"] = fresh_devices
    for ip, dev in STATE["devices"].items():
        if ip not in STATE["ml_results"] or STATE["ml_results"][ip].get("is_simulated"):
            # Calibrated clean baseline profile matching the device category (avoids spurious startup anomalies)
            prof = DEFAULT_PROFILES.get(dev["category"], DEFAULT_PROFILES["IoT Sensor"])
            sent_kb = float(prof.get("bytes_sent_kb", 180.0))
            pkts_m = float(prof.get("packets_per_min", 120.0))
            vec = MLFeatureVector(
                packets_per_min=pkts_m,
                packets_per_sec=round(pkts_m / 60.0, 2),
                bytes_sent_kb=sent_kb,
                bytes_recv_kb=round(sent_kb * 1.4, 1),
                packet_size_mean=340.0,
                packet_size_std=95.0,
                connections_per_min=float(prof.get("connections_per_min", 4.0)),
                unique_dest_ips=int(prof.get("unique_dest_ips", 2)),
                unique_dest_ports=int(prof.get("unique_dest_ports", 2)),
                tcp_udp_ratio=2.2,
                dns_queries_rate=3.0,
                upload_download_ratio=0.71,
            )
            STATE["ml_results"][ip] = ml_funnel.analyze_device_traffic(ip, dev["category"], vec, source="flow_window")
        _sync_device_risk(ip)
        history_db.upsert_device(dev, trusted=not dev.get("is_new_device"))

    snap = get_dashboard_snapshot()
    history_db.record_scan(STATE["subnet"], snap["kpis"])
    for rd in new_rogues:
        history_db.record_alert(
            {
                "ip": rd["ip"],
                "mac": rd["mac"],
                "hostname": rd.get("hostname", "Unresolved"),
                "severity": "High",
                "classification": "New / Unrecognized MAC Joined",
                "confidence": 100.0,
                "risk_score": 45.0,
                "explanations": [f"New MAC {rd['mac']} ({rd.get('vendor')})"],
            },
            source="discovery",
        )
    return snap


def get_dashboard_snapshot() -> Dict[str, Any]:
    devices = list(STATE["devices"].values())
    total = len(devices)
    high_risk = sum(1 for d in devices if d.get("risk_level") in ("High", "Critical"))
    stealth = sum(1 for d in devices if d.get("is_stealth"))
    quarantined = sum(1 for d in devices if d.get("quarantined"))
    threats = sum(1 for d in devices if d.get("ml_class") != "NORMAL")

    rogue_count = sum(1 for d in devices if d.get("is_new_device"))

    return {
        "subnet": STATE["subnet"],
        "gateway": STATE["gateway"],
        "local_ip": STATE["local_ip"],
        "capture_interfaces": list_capture_interfaces(STATE["subnet"]),
        "watcher": _watcher_public_status(),
        "uplink_hops": STATE["uplink_hops"],
        "last_scan": STATE["last_scan"],
        "dry_run": quarantine_mgr.dry_run,
        "quarantine_vlan": quarantine_mgr.quarantine_vlan,
        "quarantine_policy": quarantine_mgr.get_policy(),
        "quarantined_devices": quarantine_mgr.get_active_quarantines(),
        "kpis": {
            "total_devices": total,
            "high_risk": high_risk,
            "stealth_hosts": stealth,
            "active_threats": threats,
            "quarantined": quarantined,
            "rogue_hosts": rogue_count,
        },
        "devices": devices,
        "alerts": STATE["alerts"],
    }


@app.get("/api/dashboard")
def api_dashboard():
    return get_dashboard_snapshot()


@app.post("/api/scan")
async def api_scan(req: ScanRequest):
    snap = run_discovery_internal(req.subnet)
    await ws_manager.broadcast("dashboard_update", snap)
    return snap


@app.post("/api/topology/trace")
async def api_topology_trace():
    """On-demand real Layer-3 upstream hop trace beyond the local L2 subnet."""
    hops = discovery_engine.trace_l3_uplink(max_hops=4)
    STATE["uplink_hops"] = hops
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"success": True, "uplink_hops": hops, "dashboard": snap}


@app.get("/api/ml/metrics")
def api_ml_metrics():
    return ml_funnel.get_evaluation_metrics()


@app.get("/api/ml/interfaces")
def api_ml_interfaces():
    return {
        "interfaces": list_capture_interfaces(STATE["subnet"]),
        "default_subnet": STATE["subnet"],
    }


@app.post("/api/ml/simulate")
async def api_ml_simulate(req: SimulateRequest):
    dev = STATE["devices"].get(req.ip)
    category = dev["category"] if dev else "IP Camera"
    ml_res = simulate_attack_traffic(req.ip, category, req.attack_profile, ml_funnel)
    ml_res["is_simulated"] = True
    ml_res["sandbox_only"] = not req.apply_to_dashboard
    if req.apply_to_dashboard:
        STATE["ml_results"][req.ip] = ml_res
        if req.ip in STATE["devices"]:
            _sync_device_risk(req.ip)
        _push_alert(req.ip, ml_res)
        if STATE["alerts"] and STATE["alerts"][0].get("ip") == req.ip:
            STATE["alerts"][0]["is_simulated"] = True
    snap = get_dashboard_snapshot()
    if req.apply_to_dashboard:
        await ws_manager.broadcast("dashboard_update", snap)
    return {"ml_result": ml_res, "dashboard": snap}


@app.post("/api/ml/analyze-pcap")
async def api_analyze_pcap(file: UploadFile = File(...)):
    suffix = Path(file.filename or "capture.pcap").suffix or ".pcap"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = tmp.name

    try:
        cat_map = {ip: d["category"] for ip, d in STATE["devices"].items()}
        pcap_res = await asyncio.to_thread(analyze_pcap_file, tmp_path, ml_funnel, cat_map)
        # Offline .pcap forensics stay scoped to the Malware Lab and do not pollute live LAN alerts
        return {"pcap_analysis": pcap_res, "dashboard": get_dashboard_snapshot()}
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


@app.post("/api/ml/live-capture")
async def api_live_capture(duration: int = 5, iface: Optional[str] = None, target_ip: Optional[str] = None):
    cat_map = {ip: d["category"] for ip, d in STATE["devices"].items()}
    async with CAPTURE_LOCK:
        cap_res = await asyncio.to_thread(
            capture_live_traffic,
            ml_funnel,
            min(max(duration, 2), 15),
            iface,
            cat_map,
            STATE["subnet"],
            target_ip,
        )
    for item in cap_res.get("results", []):
        ip = item["ip"]
        STATE["ml_results"][ip] = item
        if ip in STATE["devices"]:
            _sync_device_risk(ip)
        _push_alert(ip, item)
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"live_capture": cap_res, "dashboard": snap}


async def _traffic_watcher_loop():
    """Continuous background capture watcher evaluating rolling LAN windows via Dual-Layer ML."""
    while WATCHER_STATE["enabled"]:
        try:
            cat_map = {ip: d["category"] for ip, d in STATE["devices"].items()}
            async with CAPTURE_LOCK:
                if not WATCHER_STATE["enabled"]:
                    break
                cap_res = await asyncio.to_thread(
                    capture_live_traffic,
                    ml_funnel,
                    WATCHER_STATE["duration_sec"],
                    WATCHER_STATE["iface"],
                    cat_map,
                    STATE["subnet"],
                    WATCHER_STATE["target_ip"],
                )
            threats = 0
            for item in cap_res.get("results", []):
                ip = item["ip"]
                STATE["ml_results"][ip] = item
                if ip in STATE["devices"]:
                    _sync_device_risk(ip)
                _push_alert(ip, item)
                if item.get("level2_class") != "NORMAL" or item.get("level1_anomaly"):
                    threats += 1

            WATCHER_STATE["cycles"] += 1
            now_hms = datetime.now().strftime("%H:%M:%S")
            WATCHER_STATE["last_run"] = now_hms
            WATCHER_STATE["last_status"] = cap_res.get("status", "ok")
            WATCHER_STATE["last_packets"] = int(cap_res.get("total_packets", 0))
            WATCHER_STATE["last_capture_id"] = cap_res.get("capture_id")
            WATCHER_STATE["pcap_download_url"] = cap_res.get("pcap_download_url")
            WATCHER_STATE["threats_found"] += threats
            WATCHER_STATE["last_error"] = cap_res.get("error")
            WATCHER_STATE["latest_capture"] = cap_res
            top_res = (cap_res.get("results") or [{}])[0]
            WATCHER_STATE["history"].append({
                "time": now_hms,
                "packets": WATCHER_STATE["last_packets"],
                "hosts": int(cap_res.get("hosts_analyzed", 0)),
                "threats": threats,
                "max_risk": float(top_res.get("behavioral_risk_score", 0.0)) if top_res else 0.0,
            })
            WATCHER_STATE["history"] = WATCHER_STATE["history"][-20:]

            snap = get_dashboard_snapshot()
            await ws_manager.broadcast("dashboard_update", snap)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            WATCHER_STATE["last_status"] = "error"
            WATCHER_STATE["last_error"] = str(exc)

        steps = max(2, int(WATCHER_STATE["interval_sec"] * 2))
        for _ in range(steps):
            if not WATCHER_STATE["enabled"]:
                break
            await asyncio.sleep(0.5)


@app.post("/api/ml/watcher/start")
async def api_watcher_start(
    duration: int = 5,
    interval: int = 8,
    iface: Optional[str] = None,
    target_ip: Optional[str] = None,
):
    WATCHER_STATE["duration_sec"] = min(max(duration, 2), 10)
    WATCHER_STATE["interval_sec"] = min(max(interval, 2), 60)
    WATCHER_STATE["iface"] = (iface or "").strip() or None
    WATCHER_STATE["target_ip"] = (target_ip or "").strip() or None
    WATCHER_STATE["last_error"] = None
    if not WATCHER_STATE["enabled"]:
        WATCHER_STATE["enabled"] = True
        WATCHER_STATE["last_status"] = "watching"
        t = STATE.get("watcher_task")
        if not t or t.done():
            STATE["watcher_task"] = asyncio.create_task(_traffic_watcher_loop())
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"watcher": _watcher_public_status(), "dashboard": snap}


@app.post("/api/ml/watcher/stop")
async def api_watcher_stop():
    WATCHER_STATE["enabled"] = False
    WATCHER_STATE["last_status"] = "stopped"
    t = STATE.get("watcher_task")
    if t and not t.done():
        t.cancel()
        try:
            await t
        except asyncio.CancelledError:
            pass
    STATE["watcher_task"] = None
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"watcher": _watcher_public_status(), "dashboard": snap}


@app.get("/api/ml/watcher/status")
def api_watcher_status():
    return {"watcher": _watcher_public_status()}


@app.get("/api/ml/captures/{capture_id}/download")
def api_download_capture(capture_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{6,48}", capture_id):
        raise HTTPException(status_code=400, detail="Invalid capture id")
    cap_path = BASE_DIR / "data" / "captures" / f"{capture_id}.pcap"
    if not cap_path.exists():
        raise HTTPException(status_code=404, detail="Capture file expired or not found")
    return FileResponse(
        path=str(cap_path),
        media_type="application/vnd.tcpdump.pcap",
        filename=f"{capture_id}.pcap",
    )


@app.post("/api/devices/trust")
async def api_trust_device(req: TrustDeviceRequest):
    mac_u = (req.mac or "").strip().upper()
    if not mac_u:
        raise HTTPException(status_code=400, detail="MAC address required")
    entry = STATE["known_macs"].setdefault(mac_u, {"first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "trusted": True})
    entry["trusted"] = True
    history_db.set_trusted(mac_u, True)
    STATE["alerts"] = [a for a in STATE["alerts"] if not (a.get("alert_type") == "rogue_device" and (a.get("mac") or "").upper() == mac_u)]
    for ip, dev in STATE["devices"].items():
        if (dev.get("mac") or "").upper() == mac_u:
            dev["is_new_device"] = False
            _sync_device_risk(ip)
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"trusted_mac": mac_u, "dashboard": snap}


@app.get("/api/devices/{ip}/report")
def api_device_report(ip: str):
    dev = STATE["devices"].get(ip)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    ml_res = STATE["ml_results"].get(ip)
    return {
        "device": dev,
        "ml_result": ml_res,
        "ai_report": generate_ai_security_report(dev, ml_res),
    }


@app.post("/api/quarantine")
async def api_quarantine(req: QuarantineRequest):
    res = quarantine_mgr.quarantine_device(
        mac=req.mac,
        ip=req.ip,
        original_vlan=req.original_vlan,
        reason=req.reason,
        operator=req.operator,
    )
    if req.ip in STATE["devices"]:
        _sync_device_risk(req.ip)
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"quarantine_result": res, "dashboard": snap}


@app.post("/api/restore")
async def api_restore(req: RestoreRequest):
    res = quarantine_mgr.restore_device(mac=req.mac, operator=req.operator, reason=req.reason)
    for ip, dev in STATE["devices"].items():
        if dev["mac"].upper() == req.mac.upper():
            dev["vlan"] = "VLAN 10"
            _sync_device_risk(ip)
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"restore_result": res, "dashboard": snap}


@app.get("/api/audit-logs")
def api_audit_logs():
    return {"logs": quarantine_mgr.get_audit_logs(100)}


class QuarantinePolicyRequest(BaseModel):
    auto_quarantine: bool = False
    risk_threshold: float = 80.0
    require_ml_attack: bool = True
    firewall_containment: bool = False


class WakeOnLanRequest(BaseModel):
    mac: str
    ip: str = ""
    broadcast_ip: str = ""


@app.get("/api/quarantine/policy")
def api_get_quarantine_policy():
    return {
        "policy": quarantine_mgr.get_policy(),
        "active_quarantines": quarantine_mgr.get_active_quarantines(),
        "dry_run": quarantine_mgr.dry_run,
    }


@app.post("/api/quarantine/policy")
async def api_set_quarantine_policy(req: QuarantinePolicyRequest):
    policy = quarantine_mgr.set_policy(
        auto_quarantine=req.auto_quarantine,
        risk_threshold=req.risk_threshold,
        require_ml_attack=req.require_ml_attack,
        firewall_containment=req.firewall_containment,
    )
    if policy["auto_quarantine"]:
        for ip in list(STATE["devices"].keys()):
            _sync_device_risk(ip)
    snap = get_dashboard_snapshot()
    await ws_manager.broadcast("dashboard_update", snap)
    return {"policy": policy, "dashboard": snap}


@app.post("/api/devices/wol")
def api_wake_on_lan(req: WakeOnLanRequest):
    bcast = req.broadcast_ip.strip()
    if not bcast and STATE.get("subnet"):
        try:
            bcast = str(ipaddress.ip_network(STATE["subnet"], strict=False).broadcast_address)
        except Exception:
            bcast = "255.255.255.255"
    res = quarantine_mgr.send_wol(mac=req.mac, broadcast_ip=bcast or "255.255.255.255", ip=req.ip)
    return {"wol_result": res, "logs": quarantine_mgr.get_audit_logs(100)}


# ==============================================================================
# PART 3: PERSISTENCE HISTORY & EXPORTS (CSV + PRINTABLE SECURITY REPORT)
# ==============================================================================
@app.get("/api/history")
def api_history(limit: int = Query(50, ge=1, le=200)):
    return history_db.get_history(limit=limit)


@app.get("/api/export/devices.csv")
def api_export_devices_csv():
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "IP", "MAC", "Hostname", "Vendor", "Category", "VLAN", "Open Ports",
        "Visibility", "ML Class", "ML Confidence %", "Overall Risk", "Risk Level",
        "Quarantined", "First Seen",
    ])
    for d in sorted(STATE["devices"].values(), key=lambda x: x.get("ip", "")):
        writer.writerow([
            d.get("ip", ""),
            d.get("mac", ""),
            d.get("hostname", ""),
            d.get("vendor", ""),
            d.get("category", ""),
            d.get("vlan", ""),
            ",".join(str(p) for p in (d.get("open_ports") or [])),
            d.get("visibility_status", ""),
            d.get("ml_class", "NORMAL"),
            d.get("ml_confidence", 100.0),
            d.get("overall_risk_score", 0.0),
            d.get("risk_level", "Low"),
            "Yes" if d.get("quarantined") else "No",
            d.get("first_seen", ""),
        ])
    fname = f"dsp_devices_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/export/alerts.csv")
def api_export_alerts_csv():
    hist = history_db.get_history(limit=200)["alerts"]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Timestamp", "IP", "MAC", "Hostname", "Severity",
        "Classification", "Confidence %", "Risk Score", "Source", "Summary",
    ])
    for a in hist:
        writer.writerow([
            a.get("timestamp", ""),
            a.get("ip", ""),
            a.get("mac", ""),
            a.get("hostname", ""),
            a.get("severity", ""),
            a.get("classification", ""),
            a.get("confidence", 0.0),
            a.get("risk_score", 0.0),
            a.get("source", ""),
            a.get("summary", ""),
        ])
    fname = f"dsp_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/export/report")
def api_export_report(print_mode: int = Query(0, alias="print")):
    snap = get_dashboard_snapshot()
    kpis = snap["kpis"]
    devices = sorted(snap["devices"], key=lambda x: float(x.get("overall_risk_score") or 0), reverse=True)
    hist = history_db.get_history(limit=25)
    top_rows = "".join(
        f"<tr>"
        f"<td>{html_lib.escape(str(d.get('ip','')))}</td>"
        f"<td><code>{html_lib.escape(str(d.get('mac','')))}</code></td>"
        f"<td>{html_lib.escape(str(d.get('hostname','')))}</td>"
        f"<td>{html_lib.escape(str(d.get('vendor','')))}</td>"
        f"<td>{html_lib.escape(', '.join(str(p) for p in (d.get('open_ports') or [])) or 'Silent')}</td>"
        f"<td>{html_lib.escape(str(d.get('ml_label','Normal')))}</td>"
        f"<td><strong>{d.get('overall_risk_score',0)}</strong> ({html_lib.escape(str(d.get('risk_level','Low')))})</td>"
        f"<td>{'Quarantined' if d.get('quarantined') else 'Active'}</td>"
        f"</tr>"
        for d in devices[:40]
    )
    alert_rows = "".join(
        f"<tr>"
        f"<td>{html_lib.escape(str(a.get('timestamp','')))}</td>"
        f"<td>{html_lib.escape(str(a.get('ip','')))}</td>"
        f"<td>{html_lib.escape(str(a.get('severity','')))}</td>"
        f"<td>{html_lib.escape(str(a.get('classification','')))}</td>"
        f"<td>{a.get('risk_score',0)}</td>"
        f"<td>{html_lib.escape(str(a.get('summary','')))}</td>"
        f"</tr>"
        for a in hist["alerts"][:25]
    ) or "<tr><td colspan='6'>No persisted security alerts recorded.</td></tr>"
    auto_print = "<script>window.addEventListener('load', () => setTimeout(() => window.print(), 250));</script>" if print_mode else ""
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<title>DSP Security Report — {html_lib.escape(str(snap.get('subnet','')))}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; color:#0f172a; margin:28px; line-height:1.45; }}
  h1 {{ margin:0 0 4px; font-size:22px; }}
  .meta {{ color:#475569; font-size:13px; margin-bottom:18px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:18px; }}
  .kpi {{ border:1px solid #cbd5e1; border-radius:8px; padding:10px 12px; background:#f8fafc; }}
  .kpi b {{ font-size:20px; display:block; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; margin-bottom:20px; }}
  th, td {{ border:1px solid #cbd5e1; padding:6px 8px; text-align:left; }}
  th {{ background:#f1f5f9; }}
  .no-print {{ margin-bottom:14px; }}
  @media print {{ .no-print {{ display:none; }} body {{ margin:12px; }} }}
</style></head><body>
  <div class="no-print"><button onclick="window.print()">🖨️ Print / Save as PDF</button></div>
  <h1>Device Surveillance Platform — Security &amp; Inventory Report</h1>
  <div class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &bull; Subnet: {html_lib.escape(str(snap.get('subnet','')))} &bull; Gateway: {html_lib.escape(str(snap.get('gateway','')))} &bull; Known Historical MACs: {hist['known_count']}</div>
  <div class="kpis">
    <div class="kpi"><span>Discovered Endpoints</span><b>{kpis['total_devices']}</b></div>
    <div class="kpi"><span>High / Critical Risk</span><b>{kpis['high_risk']}</b></div>
    <div class="kpi"><span>Active ML Threats</span><b>{kpis['active_threats']}</b></div>
    <div class="kpi"><span>Quarantined (VLAN 999)</span><b>{kpis['quarantined']}</b></div>
  </div>
  <h2>Endpoint Risk Summary (Top {min(len(devices), 40)} by Risk)</h2>
  <table><thead><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Vendor</th><th>Open Ports</th><th>ML Status</th><th>Risk</th><th>State</th></tr></thead><tbody>{top_rows}</tbody></table>
  <h2>Persisted Security Alert History (SQLite)</h2>
  <table><thead><tr><th>Timestamp</th><th>IP</th><th>Severity</th><th>Classification</th><th>Risk</th><th>Summary</th></tr></thead><tbody>{alert_rows}</tbody></table>
  {auto_print}
</body></html>"""
    return Response(content=doc, media_type="text/html; charset=utf-8")


# ==============================================================================
# LAN DEPLOY MANAGER ENDPOINTS (PowerShell WinRM + Software/VM Orchestration)
# ==============================================================================
class LANScanRequest(BaseModel):
    subnet: Optional[str] = None


class LANTestAuthRequest(BaseModel):
    ip: str


class LANAddTargetRequest(BaseModel):
    ip: str
    hostname: str = ""


class LANRegisterRequest(BaseModel):
    ComputerName: str
    IP: str
    OS: str = ""


class LANDeployRequest(BaseModel):
    targets: List[Dict[str, Any]]
    source_items: List[str]
    dest_type: str = "deploy_files"
    custom_path: str = ""
    overwrite: bool = False


class LANHubPipelineRequest(BaseModel):
    targets: List[Dict[str, Any]]
    software_packages: List[Dict[str, Any]] = []
    virtual_machines: List[Dict[str, Any]] = []
    mode: str = "stage_and_install"  # stage | install | stage_and_install
    timeout_seconds: int = 180


class LANSettingsRequest(BaseModel):
    authorized_subnets: List[str] = []
    max_workers: int = 4
    verify_sha256: bool = True
    deploy_hub_dir: Optional[str] = None
    winrm_port: Optional[int] = None
    winrm_auth: Optional[str] = None


@app.get("/api/lan/interfaces")
def api_lan_interfaces():
    user, _ = lan_deploy_mgr.get_credentials()
    return {
        "interfaces": lan_deploy_mgr.get_active_interfaces(),
        "winrm_user": user,
        "settings": lan_deploy_mgr.settings,
        "host_winrm": lan_deploy_mgr.get_host_winrm_status(),
        "hub_dir": str(lan_deploy_mgr.get_hub_dir()),
    }


@app.post("/api/lan/scan")
def api_lan_scan(req: LANScanRequest):
    return lan_deploy_mgr.scan_lan(req.subnet)


@app.post("/api/lan/targets")
def api_lan_add_target(req: LANAddTargetRequest):
    return lan_deploy_mgr.add_target_ip(req.ip, req.hostname)


@app.post("/api/lan/register")
def api_lan_register_client(req: LANRegisterRequest):
    return lan_deploy_mgr.register_client(req.ComputerName, req.IP, req.OS)


@app.get("/api/lan/hub")
def api_lan_hub():
    return lan_deploy_mgr.get_hub_inventory()


@app.post("/api/lan/hub/pipeline")
def api_lan_hub_pipeline(req: LANHubPipelineRequest):
    return lan_deploy_mgr.start_hub_pipeline(
        targets=req.targets,
        software_packages=req.software_packages,
        virtual_machines=req.virtual_machines,
        mode=req.mode,
        timeout_seconds=req.timeout_seconds,
    )


@app.get("/api/lan/onboarding")
def api_lan_onboarding():
    return lan_deploy_mgr.get_onboarding_bundle()


@app.get("/api/lan/onboarding/download/{filename}")
def api_lan_download_onboarding(filename: str):
    bundle = lan_deploy_mgr.get_onboarding_bundle()
    content = bundle["scripts"].get(filename)
    if content is None:
        raise HTTPException(status_code=404, detail="Onboarding script not found")
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/lan/test-auth")
def api_lan_test_auth(req: LANTestAuthRequest):
    return lan_deploy_mgr.test_client_auth(req.ip)


@app.post("/api/lan/upload-staging")
async def api_lan_upload_staging(
    files: List[UploadFile] = File(...),
    target: str = Query(default="staging"),
):
    """Stage browser-selected files/folders or upload installers/OVAs into the WinRM Hub."""
    import shutil

    if target == "software":
        dest_root = lan_deploy_mgr.get_hub_dir(create=True) / "Software"
    elif target == "vms":
        dest_root = lan_deploy_mgr.get_hub_dir(create=True) / "VMs"
    else:
        dest_root = lan_deploy_mgr.staging_dir / f"batch_{datetime.now().strftime('%H%M%S')}"
    dest_root.mkdir(parents=True, exist_ok=True)

    staged = []
    total_size = 0
    for f in files:
        rel_name = (f.filename or "file.bin").lstrip("/\\")
        safe_rel = Path(*[p for p in Path(rel_name).parts if p not in ("..", ".", "")])
        dest = (dest_root / safe_rel.name) if target in ("software", "vms") else (dest_root / safe_rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as out:
            shutil.copyfileobj(f.file, out)
        sz = dest.stat().st_size
        total_size += sz
        staged.append({"name": str(safe_rel), "path": str(dest), "size": sz})
    return {"batch_dir": str(dest_root), "files": staged, "total_size": total_size}


@app.get("/api/lan/browse-local")
def api_lan_browse_local(path: Optional[str] = None):
    """Browse Host PC local filesystem to pick files or folders directly."""
    target = Path(path) if path else Path.home() / "Desktop"
    if not target.exists():
        target = Path.home()
    items = []
    try:
        for entry in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            try:
                sz = entry.stat().st_size if entry.is_file() else 0
                items.append({"name": entry.name, "path": str(entry), "is_dir": entry.is_dir(), "size": sz})
            except Exception:
                continue
    except Exception as exc:
        return {"current": str(target), "parent": str(target.parent), "items": [], "error": str(exc)}
    return {"current": str(target), "parent": str(target.parent), "items": items[:150]}


@app.post("/api/lan/deploy")
def api_lan_deploy(req: LANDeployRequest):
    return lan_deploy_mgr.start_deployment(
        targets=req.targets,
        source_items=req.source_items,
        dest_type=req.dest_type,
        custom_path=req.custom_path,
        overwrite=req.overwrite,
    )


@app.get("/api/lan/jobs/{job_id}")
def api_lan_job_status(job_id: str):
    job = lan_deploy_mgr.active_jobs.get(job_id)
    if not job:
        for h in lan_deploy_mgr.history:
            if h["job_id"] == job_id:
                return h
        raise HTTPException(status_code=404, detail="Deployment job not found")
    return job


@app.post("/api/lan/jobs/{job_id}/cancel")
def api_lan_cancel_job(job_id: str):
    return lan_deploy_mgr.cancel_job(job_id)


@app.get("/api/lan/history")
def api_lan_history():
    return {"history": lan_deploy_mgr.history}


@app.post("/api/lan/settings")
def api_lan_update_settings(req: LANSettingsRequest):
    updates = {k: v for k, v in req.model_dump().items() if v is not None}
    lan_deploy_mgr.settings.update(updates)
    lan_deploy_mgr._save_json(lan_deploy_mgr.settings_file, lan_deploy_mgr.settings)
    lan_deploy_mgr._audit("SETTINGS_UPDATE", f"Updated PowerShell WinRM Deploy settings: {updates}")
    return {"success": True, "settings": lan_deploy_mgr.settings}


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        await ws.send_json({"event": "dashboard_update", "data": get_dashboard_snapshot()})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_index():
    return FileResponse(str(FRONTEND_DIR / "index.html"))
