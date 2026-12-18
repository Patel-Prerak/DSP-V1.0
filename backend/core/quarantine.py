"""
Standards-Compliant SDN REST Network Quarantine Subsystem
=========================================================
Zero-packet-spoofing network isolation via VLAN 999 sinkhole reassignment.
Supports:
  - Dry-Run Simulation Mode (ENFORCEMENT_DRY_RUN=True)
  - Active SDN Controller REST Mode (Cisco DNA-C, ISE, Aruba, UniFi, pfSense)
  - Atomic JSON state persistence (data/quarantine_state.json)
  - Immutable compliance audit trail (logs/quarantine_audit.log)
"""

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List
import requests


class QuarantineManager:
    """Thread-safe VLAN 999 quarantine & restoration manager."""

    def __init__(self, base_dir: Path | None = None):
        self.base_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parents[2]
        self.state_file = self.base_dir / os.getenv("QUARANTINE_STATE_FILE", "data/quarantine_state.json")
        self.policy_file = self.base_dir / os.getenv("QUARANTINE_POLICY_FILE", "data/quarantine_policy.json")
        self.audit_log = self.base_dir / os.getenv("QUARANTINE_AUDIT_LOG", "logs/quarantine_audit.log")
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)

        self.dry_run = os.getenv("ENFORCEMENT_DRY_RUN", "True").lower() in ("true", "1", "yes")
        self.quarantine_vlan = str(os.getenv("QUARANTINE_VLAN_ID", "999"))
        self.controller_url = os.getenv("CONTROLLER_BASE_URL", "https://network-controller.local/api/v1").rstrip("/")
        self.controller_key = os.getenv("CONTROLLER_API_KEY", "")
        self._lock = threading.Lock()
        self.state: Dict[str, Dict[str, Any]] = self._load_state()
        self.policy: Dict[str, Any] = self._load_policy()

    def _load_policy(self) -> Dict[str, Any]:
        default_policy = {
            "auto_quarantine": False,
            "risk_threshold": 80.0,
            "require_ml_attack": True,
            "firewall_containment": False,
        }
        if self.policy_file.exists():
            try:
                with open(self.policy_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                default_policy.update({k: loaded[k] for k in default_policy if k in loaded})
            except Exception:
                pass
        return default_policy

    def _save_policy(self) -> None:
        tmp = self.policy_file.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.policy, f, indent=2)
        tmp.replace(self.policy_file)

    def get_policy(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self.policy)

    def set_policy(
        self,
        auto_quarantine: bool,
        risk_threshold: float = 80.0,
        require_ml_attack: bool = True,
        firewall_containment: bool = False,
    ) -> Dict[str, Any]:
        with self._lock:
            self.policy = {
                "auto_quarantine": bool(auto_quarantine),
                "risk_threshold": round(min(max(float(risk_threshold), 50.0), 99.0), 1),
                "require_ml_attack": bool(require_ml_attack),
                "firewall_containment": bool(firewall_containment),
            }
            self._save_policy()
            return dict(self.policy)

    @staticmethod
    def _validate_ipv4(ip: str) -> str:
        addr = ipaddress.ip_address((ip or "").strip())
        if addr.version != 4 or addr.is_loopback or addr.is_unspecified:
            raise ValueError(f"Unsupported IP for firewall rule: {ip}")
        return str(addr)

    def _apply_firewall_block(self, ip: str) -> Dict[str, Any]:
        if platform.system() != "Windows":
            return {"applied": False, "note": "OS firewall containment only configured for Windows netsh"}
        try:
            clean_ip = self._validate_ipv4(ip)
        except Exception as exc:
            return {"applied": False, "note": str(exc)}

        ok_all = True
        notes = []
        for direction in ("in", "out"):
            rule_name = f"DSP_QUARANTINE_{clean_ip}_{direction.upper()}"
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}",
                f"dir={direction}",
                "action=block",
                f"remoteip={clean_ip}",
                "enable=yes",
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
                if proc.returncode != 0:
                    ok_all = False
                    notes.append((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())
            except Exception as exc:
                ok_all = False
                notes.append(str(exc))
        return {
            "applied": ok_all,
            "note": "Windows Firewall IN/OUT block active" if ok_all else "; ".join(notes)[:180],
        }

    def _remove_firewall_block(self, ip: str) -> Dict[str, Any]:
        if platform.system() != "Windows":
            return {"removed": False, "note": "Non-Windows"}
        try:
            clean_ip = self._validate_ipv4(ip)
        except Exception:
            return {"removed": False, "note": "Invalid IP"}

        ok_all = True
        for direction in ("in", "out"):
            rule_name = f"DSP_QUARANTINE_{clean_ip}_{direction.upper()}"
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
                if proc.returncode != 0 and "No rules match" not in (proc.stdout or ""):
                    ok_all = False
            except Exception:
                ok_all = False
        return {"removed": ok_all}

    def _load_state(self) -> Dict[str, Dict[str, Any]]:
        if self.state_file.exists():
            try:
                with open(self.state_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_state(self) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=2)
        tmp.replace(self.state_file)

    def _append_audit(self, action: str, mac: str, ip: str, orig_vlan: str, target_vlan: str, operator: str, reason: str, status: str) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        mode = "DRY-RUN" if self.dry_run else "ACTIVE-REST"
        line = (
            f"[{ts}] [{mode}] ACTION={action} | MAC={mac} | IP={ip} | "
            f"ORIG_VLAN={orig_vlan} -> TARGET_VLAN={target_vlan} | "
            f"OPERATOR={operator} | REASON=\"{reason}\" | STATUS={status}\n"
        )
        with open(self.audit_log, "a", encoding="utf-8") as f:
            f.write(line)

    def is_quarantined(self, mac: str) -> bool:
        rec = self.state.get(mac.upper())
        return bool(rec and rec.get("status") == "QUARANTINED")

    def quarantine_device(
        self,
        mac: str,
        ip: str,
        original_vlan: str = "VLAN 10",
        reason: str = "High-Risk Anomaly / Malware Behavior",
        operator: str = "DSP SOC Analyst",
    ) -> Dict[str, Any]:
        mac = mac.upper()
        with self._lock:
            if self.is_quarantined(mac):
                return {"success": False, "message": f"Device {mac} is already quarantined.", "dry_run": self.dry_run}

            if self.dry_run:
                msg = f"[DRY-RUN] Simulated SDN REST VLAN reassignment to VLAN {self.quarantine_vlan}"
                ok = True
            else:
                try:
                    resp = requests.post(
                        f"{self.controller_url}/devices/{mac}/quarantine",
                        headers={"Authorization": f"Bearer {self.controller_key}", "Content-Type": "application/json"},
                        json={
                            "action": "quarantine",
                            "mac": mac,
                            "ip": ip,
                            "original_vlan": original_vlan,
                            "target_vlan": self.quarantine_vlan,
                            "reason": reason,
                            "operator": operator,
                            "timestamp": datetime.now().isoformat(),
                        },
                        verify=False,
                        timeout=8,
                    )
                    ok = resp.status_code in (200, 201, 204)
                    msg = f"Controller HTTP {resp.status_code}" if ok else f"Controller Error {resp.status_code}"
                except Exception as exc:
                    ok = False
                    msg = str(exc)

            status = "QUARANTINED" if ok else "FAILED"
            fw_res = {"applied": False, "note": "Disabled by policy"}
            if ok and self.policy.get("firewall_containment"):
                fw_res = self._apply_firewall_block(ip)
                if fw_res.get("applied"):
                    msg = f"{msg} + {fw_res['note']}"
            if ok:
                self.state[mac] = {
                    "mac": mac,
                    "ip": ip,
                    "original_vlan": original_vlan,
                    "quarantine_vlan": f"VLAN {self.quarantine_vlan}",
                    "quarantined_at": datetime.now().isoformat(),
                    "reason": reason,
                    "operator": operator,
                    "dry_run": self.dry_run,
                    "firewall_rule_applied": bool(fw_res.get("applied")),
                    "firewall_note": fw_res.get("note", ""),
                    "status": "QUARANTINED",
                }
                self._save_state()

            self._append_audit("QUARANTINE", mac, ip, original_vlan, f"VLAN {self.quarantine_vlan}", operator, reason, status)
            return {"success": ok, "message": msg, "dry_run": self.dry_run, "firewall": fw_res, "record": self.state.get(mac)}

    def restore_device(self, mac: str, operator: str = "DSP SOC Analyst", reason: str = "Cleared after inspection") -> Dict[str, Any]:
        mac = mac.upper()
        with self._lock:
            rec = self.state.get(mac)
            if not rec or rec.get("status") != "QUARANTINED":
                return {"success": False, "message": f"Device {mac} is not currently quarantined.", "dry_run": self.dry_run}

            orig_vlan = rec.get("original_vlan", "VLAN 10")
            ip = rec.get("ip", "unknown")

            if self.dry_run:
                msg = f"[DRY-RUN] Simulated restoration to {orig_vlan}"
                ok = True
            else:
                try:
                    resp = requests.post(
                        f"{self.controller_url}/devices/{mac}/restore",
                        headers={"Authorization": f"Bearer {self.controller_key}", "Content-Type": "application/json"},
                        json={"action": "restore", "mac": mac, "ip": ip, "target_vlan": orig_vlan, "reason": reason},
                        verify=False,
                        timeout=8,
                    )
                    ok = resp.status_code in (200, 201, 204)
                    msg = f"Restored via Controller HTTP {resp.status_code}" if ok else f"Restore Error {resp.status_code}"
                except Exception as exc:
                    ok = False
                    msg = str(exc)

            if ok:
                if rec.get("firewall_rule_applied"):
                    self._remove_firewall_block(ip)
                    rec["firewall_rule_applied"] = False
                rec["status"] = "RESTORED"
                rec["restored_at"] = datetime.now().isoformat()
                self._save_state()

            self._append_audit("RESTORE", mac, ip, f"VLAN {self.quarantine_vlan}", orig_vlan, operator, reason, "SUCCESS" if ok else "FAILED")
            return {"success": ok, "message": msg, "dry_run": self.dry_run, "record": rec}

    def get_active_quarantines(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self.state.values() if v.get("status") == "QUARANTINED"]

    def send_wol(
        self,
        mac: str,
        broadcast_ip: str = "255.255.255.255",
        ip: str = "",
        operator: str = "DSP SOC Analyst",
    ) -> Dict[str, Any]:
        cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
        if len(cleaned) != 12:
            return {"success": False, "message": f"Invalid MAC address for Wake-on-LAN: {mac}"}
        mac_bytes = bytes.fromhex(cleaned)
        magic_packet = b"\xff" * 6 + mac_bytes * 16
        targets = [broadcast_ip or "255.255.255.255"]
        if "255.255.255.255" not in targets:
            targets.append("255.255.255.255")

        sent_to = []
        last_err = ""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for bcast in targets:
                try:
                    sock.sendto(magic_packet, (bcast, 9))
                    sent_to.append(bcast)
                except Exception as exc:
                    last_err = str(exc)

        ok = len(sent_to) > 0
        formatted_mac = ":".join(cleaned[i:i+2].upper() for i in range(0, 12, 2))
        self._append_audit(
            "WAKE_ON_LAN",
            formatted_mac,
            ip or "-",
            "-",
            f"UDP:9 ({', '.join(sent_to) if sent_to else 'failed'})",
            operator,
            "Magic packet broadcast",
            "SENT" if ok else "FAILED",
        )
        return {
            "success": ok,
            "mac": formatted_mac,
            "broadcasts": sent_to,
            "message": f"Wake-on-LAN magic packet sent to {formatted_mac} via {', '.join(sent_to)}" if ok else f"WoL failed: {last_err}",
        }

    def get_audit_logs(self, limit: int = 100) -> List[str]:
        if not self.audit_log.exists():
            return []
        with open(self.audit_log, "r", encoding="utf-8") as f:
            lines = f.readlines()
        return [l.strip() for l in lines[-limit:]][::-1]
