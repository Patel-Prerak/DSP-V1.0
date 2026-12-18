import os
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
from backend.main import app, lan_deploy_mgr


def run_e2e():
    with TestClient(app) as client:
        # 1. Frontend
        r = client.get("/")
        assert r.status_code == 200, f"Frontend failed: {r.status_code}"
        print("[PASS] GET / -> 200 OK")

        # 2. Discovery & Dashboard (real devices only, no synthetic fallback MAC)
        r = client.get("/api/dashboard")
        assert r.status_code == 200
        dash = r.json()
        assert "local_ip" in dash
        for dev in dash["devices"]:
            assert dev["mac"] != "00:1A:2B:3C:4D:5E", f"Dummy fallback device found: {dev}"
            assert dev["category"] != "IP Camera" or "Intel" not in dev["vendor"], f"Misclassified PC as camera: {dev}"
        print(f"[PASS] Discovery found {dash['kpis']['total_devices']} real devices on {dash['subnet']} (gw={dash['gateway']}, host={dash['local_ip']})")

        # 2b. Real L3 Uplink Traceroute Endpoint
        r = client.post("/api/topology/trace")
        assert r.status_code == 200 and r.json()["success"]
        print(f"[PASS] Topology L3 Uplink Trace: {len(r.json()['uplink_hops'])} hop(s) measured")
        first_ip = dash["devices"][0]["ip"]
        first_mac = dash["devices"][0]["mac"]

        # 3. ML Metrics (UNSW-NB15 + IoT-23)
        r = client.get("/api/ml/metrics")
        assert r.status_code == 200
        m = r.json()
        print(f"[PASS] ML Metrics: Train={m['training_samples']}, Test={m['test_samples']}, ROC-AUC={m['level2_ensemble']['roc_auc_ovr']}")

        # 4. ML Simulate Mirai
        r = client.post("/api/ml/simulate", json={"ip": first_ip, "attack_profile": "BOTNET_C2_MIRAI"})
        assert r.status_code == 200
        sim = r.json()["ml_result"]
        assert sim["level2_class"] == "BOTNET_C2_MIRAI"
        print(f"[PASS] ML Simulate Mirai: {sim['level2_class']} ({sim['confidence_pct']}%)")

        # 5. PCAP Upload
        pkts = [Ether() / IP(src="10.0.0.99", dst=f"192.168.1.{i}") / TCP(dport=23, flags="S") for i in range(10, 75)]
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
            pcap_path = tmp.name
        wrpcap(pcap_path, pkts)
        with open(pcap_path, "rb") as f:
            r = client.post("/api/ml/analyze-pcap", files={"file": ("test.pcap", f, "application/octet-stream")})
        os.remove(pcap_path)
        assert r.status_code == 200
        print(f"[PASS] PCAP Analyzer: {r.json()['pcap_analysis']['total_packets']} pkts analyzed")

        # 6. Quarantine & Restore (ensure clean initial state if left quarantined)
        client.post("/api/restore", json={"mac": first_mac})
        r = client.post("/api/quarantine", json={"mac": first_mac, "ip": first_ip, "original_vlan": "VLAN 10", "reason": "E2E Test"})
        assert r.status_code == 200 and r.json()["quarantine_result"]["success"], r.json()
        r = client.post("/api/restore", json={"mac": first_mac})
        assert r.status_code == 200 and r.json()["restore_result"]["success"], r.json()
        print("[PASS] Quarantine & Restore (Dry-Run VLAN 999) succeeded")

        # 7. LAN Deploy Manager (PowerShell WinRM) Endpoints
        r = client.get("/api/lan/interfaces")
        assert r.status_code == 200
        lan_info = r.json()
        ifaces = lan_info["interfaces"]
        assert "host_winrm" in lan_info and "hub_dir" in lan_info
        print(f"[PASS] LAN Deploy WinRM Interfaces detected: {len(ifaces)} (WinRM={lan_info['host_winrm']['winrm_status']})")

        r = client.get("/api/lan/hub")
        assert r.status_code == 200
        hub = r.json()
        assert "software_packages" in hub and "virtual_machines" in hub
        print(f"[PASS] LAN Deploy Hub ({hub['hub_dir']}): {len(hub['software_packages'])} software, {len(hub['virtual_machines'])} VMs, {len(hub['registered_clients'])} registered clients")

        r = client.get("/api/lan/onboarding")
        assert r.status_code == 200 and "Setup_Client.ps1" in r.json()["scripts"]
        r_dl = client.get("/api/lan/onboarding/download/Setup_Client.ps1")
        assert r_dl.status_code == 200 and "Enable-PSRemoting" in r_dl.text and "/api/lan/register" in r_dl.text
        r_bat = client.get("/api/lan/onboarding/download/Setup_Client.bat")
        assert r_bat.status_code == 200 and r.json()["primary_host_ip"] in r_bat.text
        r_reg_bad = client.post("/api/lan/register", json={"ComputerName": "TEST_PC", "IP": "8.8.8.8"})
        assert r_reg_bad.status_code == 200 and not r_reg_bad.json()["success"]
        print(f"[PASS] LAN Deploy Onboarding Scripts & Registration Guard ready (Host IP={r.json()['primary_host_ip']})")

        assert lan_deploy_mgr.detect_smart_silent_args("BraveBrowserSetup-BRV011.exe") == "/silent /install"
        assert lan_deploy_mgr.detect_smart_silent_args("app.msi") == "/qn /norestart"
        r_bad_ip = client.post("/api/lan/targets", json={"ip": "8.8.8.8"})
        assert r_bad_ip.status_code == 200 and not r_bad_ip.json()["success"]
        print("[PASS] LAN Deploy Smart Silent Args & Subnet Guard verified")

        r = client.get("/api/lan/browse-local")
        assert r.status_code == 200 and "items" in r.json()
        print(f"[PASS] LAN Deploy Local Browser: {r.json()['current']}")

        # Test nested folder upload staging
        r = client.post(
            "/api/lan/upload-staging",
            files=[("files", ("Lab01/notes.txt", b"hello lab", "text/plain"))],
        )
        assert r.status_code == 200
        staged = r.json()["files"]
        assert len(staged) == 1 and "Lab01" in staged[0]["name"]
        print(f"[PASS] LAN Deploy Staging preserved folder structure: {staged[0]['name']}")

        # Test authorized subnet guard & WinRM settings
        r = client.post("/api/lan/settings", json={
            "authorized_subnets": [],
            "max_workers": 4,
            "verify_sha256": True,
        })
        assert r.status_code == 200 and r.json()["success"]
        print("[PASS] LAN Deploy WinRM Settings updated")

        r = client.get("/api/lan/history")
        assert r.status_code == 200
        print("[PASS] LAN Deploy History endpoint OK")

        # Verify pipeline & deploy schemas accept full scan_lan dicts (bool/int fields)
        r_pipe = client.post("/api/lan/hub/pipeline", json={
            "targets": [{"ip": "127.0.0.1", "hostname": "LOCAL", "ping_ok": True, "winrm_ready": False, "winrm_port": 5985}],
            "software_packages": [],
            "virtual_machines": [],
            "mode": "stage",
        })
        assert r_pipe.status_code == 200 and not r_pipe.json()["success"], r_pipe.text
        r_dep = client.post("/api/lan/deploy", json={
            "targets": [{"ip": "127.0.0.1", "hostname": "LOCAL", "ping_ok": True, "winrm_ready": False, "winrm_port": 5985}],
            "source_items": [],
            "dest_type": "deploy_files",
        })
        assert r_dep.status_code == 200 and not r_dep.json()["success"], r_dep.text
        print("[PASS] LAN Deploy WinRM pipeline & deploy schemas accept rich host dicts (no 422)")


if __name__ == "__main__":
    run_e2e()
