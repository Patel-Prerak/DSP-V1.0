"""
LAN Deploy Manager — PowerShell / WinRM Host-Only Deployment & Software/VM Orchestrator
=======================================================================================
Orchestrates agentless remote staging & silent installation via PowerShell WinRM (Port 5985):
  1. Active network interface & IPv4 subnet detection + authorized subnet restriction
  2. Multi-host LAN discovery (Hub Clients/*.json + targets.json + WinRM Port 5985 & Ping)
  3. Dedicated WinRM service account (deployadmin) configured via Setup_Host.ps1 / Setup_Client.ps1
  4. PowerShell WinRM PSSession file & folder staging (Copy-Item -ToSession) with SHA-256 verification
  5. Remote silent software installation (.exe/.msi smart args) & VirtualBox (.ova) VM import
  6. Live streaming console logs, progress tracking & append-only audit trail
"""

import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import psutil


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class LANDiscoveryResult(dict):
    pass


class LANDeployManager:
    """Host-only PowerShell/WinRM deployment & software/VM orchestration engine."""

    def __init__(self, base_dir: Optional[Path] = None):
        self.base_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parents[2]
        self.data_dir = self.base_dir / "data"
        self.logs_dir = self.base_dir / "logs"
        self.staging_dir = self.data_dir / "deploy_staging"
        self.scripts_dir = Path(__file__).resolve().parents[1] / "scripts" / "deploy"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)

        self.known_hosts_file = self.data_dir / "lan_known_hosts.json"
        self.history_file = self.data_dir / "lan_deploy_history.json"
        self.settings_file = self.data_dir / "lan_deploy_settings.json"
        self.audit_log_file = self.logs_dir / "lan_deploy_audit.log"

        default_hub = "D:\\DeployShare" if Path("D:\\DeployShare").exists() else str(self.data_dir / "deploy_hub")
        default_settings: Dict[str, Any] = {
            "authorized_subnets": [],
            "max_workers": 4,
            "verify_sha256": True,
            "deploy_hub_dir": default_hub,
            "winrm_port": 5985,
            "winrm_auth": "Auto",
        }

        self._lock = threading.Lock()
        loaded_settings = self._load_json(self.settings_file, {})
        self.settings: Dict[str, Any] = {
            k: loaded_settings.get(k, v) for k, v in default_settings.items()
        }
        self.known_hosts: Dict[str, Dict[str, Any]] = self._load_json(self.known_hosts_file, {})
        self.history: List[Dict[str, Any]] = self._load_json(self.history_file, [])
        self.active_jobs: Dict[str, Dict[str, Any]] = {}
        self.cancel_flags: Dict[str, threading.Event] = {}
        self._active_procs: Dict[str, List[subprocess.Popen]] = {}

    def _load_json(self, path: Path, default: Any) -> Any:
        if path.exists():
            try:
                with open(path, "r", encoding="utf-8-sig") as f:
                    return json.load(f)
            except Exception:
                return default
        return default

    def _save_json(self, path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        tmp.replace(path)

    def _audit(self, action: str, details: str) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] ACTION={action} | {details}\n"
        with self._lock:
            with open(self.audit_log_file, "a", encoding="utf-8") as f:
                f.write(line)

    def get_hub_dir(self, create: bool = False) -> Path:
        hub = Path(self.settings.get("deploy_hub_dir") or (self.data_dir / "deploy_hub"))
        if create:
            for sub in ("", "Software", "VMs", "Logs", "Manifests", "Clients", "Scripts"):
                (hub / sub).mkdir(parents=True, exist_ok=True)
        return hub

    # ------------------------------------------------------------------
    # WINRM SERVICE CREDENTIALS (Configured by Setup_Host / Setup_Client)
    # ------------------------------------------------------------------
    def get_credentials(self) -> Tuple[str, str]:
        username = os.getenv("WINRM_ADMIN_USER", "deployadmin").strip() or "deployadmin"
        password = os.getenv("WINRM_ADMIN_PASSWORD", "Deploy@1234")
        return username, password

    # ------------------------------------------------------------------
    # NETWORK INTERFACES, HOST WINRM STATUS & LAN DISCOVERY (Port 5985)
    # ------------------------------------------------------------------
    def get_active_interfaces(self) -> List[Dict[str, Any]]:
        """Enumerate up IPv4 NICs prioritizing the active default-routed physical LAN ahead of virtual adapters."""
        primary_ip = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                primary_ip = s.getsockname()[0]
        except Exception:
            pass

        virtual_kw = (
            "vmware", "vmnet", "virtualbox", "vbox", "vethernet", "hyper-v",
            "pfsense", "wan-", "wsl", "tailscale", "zerotier", "loopback", "docker", "bluetooth",
        )
        virtual_ouis = ("00:50:56", "00:0C:29", "08:00:27", "00:15:5D")
        af_link = getattr(psutil, "AF_LINK", None)
        interfaces: List[Dict[str, Any]] = []
        stats = psutil.net_if_stats()
        for iface, addrs in psutil.net_if_addrs().items():
            if iface in stats and not stats[iface].isup:
                continue
            low_name = iface.lower()
            mac_str = ""
            if af_link is not None:
                for a in addrs:
                    if a.family == af_link and a.address:
                        mac_str = a.address.upper().replace("-", ":")
                        break
            is_virt = any(k in low_name for k in virtual_kw) or mac_str.startswith(virtual_ouis)
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    try:
                        net = ipaddress.IPv4Network(f"{addr.address}/{addr.netmask}", strict=False)
                        interfaces.append(
                            {
                                "interface": iface,
                                "ip": addr.address,
                                "netmask": addr.netmask,
                                "subnet": str(net),
                                "is_primary": addr.address == primary_ip,
                                "is_virtual": is_virt,
                            }
                        )
                    except Exception:
                        continue
        interfaces.sort(key=lambda item: (not item["is_primary"], item["is_virtual"], item["interface"].lower()))
        return interfaces

    def is_subnet_authorized(self, subnet_or_ip: str) -> bool:
        allowed = self.settings.get("authorized_subnets") or []
        if not allowed:
            allowed = [i["subnet"] for i in self.get_active_interfaces()]
        try:
            if "/" in subnet_or_ip:
                target = ipaddress.IPv4Network(subnet_or_ip, strict=False)
                return any(target.subnet_of(ipaddress.IPv4Network(a, strict=False)) or str(target) == a for a in allowed)
            ip_obj = ipaddress.IPv4Address(subnet_or_ip)
            return any(ip_obj in ipaddress.IPv4Network(a, strict=False) for a in allowed)
        except Exception:
            return False

    def get_host_winrm_status(self) -> Dict[str, Any]:
        """Check local Windows WinRM service and DeployShare status without requiring elevation."""
        winrm_running = False
        winrm_status = "Unknown"
        trusted_hosts = ""
        share_active = False
        if os.name == "nt":
            try:
                svc = psutil.win_service_get("WinRM")
                winrm_status = svc.status()
                winrm_running = winrm_status.lower() == "running"
            except Exception:
                pass
            try:
                out = subprocess.check_output(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "(Get-SmbShare -Name 'DeployShare' -ErrorAction SilentlyContinue).Path",
                    ],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                ).strip()
                share_active = bool(out)
            except Exception:
                pass
            try:
                th = subprocess.check_output(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "(Get-Item WSMan:\\localhost\\Client\\TrustedHosts -ErrorAction SilentlyContinue).Value",
                    ],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=4,
                ).strip()
                trusted_hosts = th
            except Exception:
                pass

        return {
            "winrm_running": winrm_running,
            "winrm_status": winrm_status,
            "trusted_hosts": trusted_hosts,
            "deploy_share_active": share_active,
            "winrm_port": int(self.settings.get("winrm_port", 5985)),
            "winrm_auth": self.settings.get("winrm_auth", "Auto"),
        }

    def _resolve_hostname(self, ip: str, timeout: float = 0.45) -> str:
        res: List[str] = []

        def _lookup():
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                if host:
                    res.append(host)
            except Exception:
                pass

        t = threading.Thread(target=_lookup, daemon=True)
        t.start()
        t.join(timeout=timeout)
        return res[0] if res else f"PC-{ip.split('.')[-1]}"

    def _probe_host(self, ip: str) -> Optional[Dict[str, Any]]:
        """Check TCP/ICMP reachability AND separately verify WinRM Port 5985/5986 accessibility."""
        winrm_port = int(self.settings.get("winrm_port", 5985))
        winrm_ready = False
        winrm_https = False

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.35)
                if s.connect_ex((ip, winrm_port)) == 0:
                    winrm_ready = True
        except Exception:
            pass

        if not winrm_ready:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.2)
                    if s.connect_ex((ip, 5986)) == 0:
                        winrm_https = True
            except Exception:
                pass

        ping_ok = winrm_ready or winrm_https
        if not ping_ok:
            for port in (135, 3389):
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.2)
                        if s.connect_ex((ip, port)) == 0:
                            ping_ok = True
                            break
                except Exception:
                    pass

        if not ping_ok and os.name == "nt":
            try:
                res = subprocess.run(
                    ["ping", "-n", "1", "-w", "250", ip],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=1.5,
                )
                ping_ok = res.returncode == 0
            except Exception:
                pass

        if not ping_ok and not winrm_ready and not winrm_https:
            return None

        hostname = self._resolve_hostname(ip, timeout=5.2 if (winrm_ready or winrm_https) else 0.45)
        if winrm_ready:
            status = "WinRM Ready"
        elif winrm_https:
            status = "WinRM HTTPS Ready"
        else:
            status = f"Online (WinRM {winrm_port} Closed)"

        return {
            "ip": ip,
            "hostname": hostname,
            "ping_ok": ping_ok,
            "winrm_ready": winrm_ready or winrm_https,
            "winrm_port": 5986 if (winrm_https and not winrm_ready) else winrm_port,
            "status": status,
            "source": "WinRM Scan",
            "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    def _parse_hub_registered_clients(self) -> Dict[str, Dict[str, Any]]:
        """Read registered client descriptors from <hub_dir>/Clients/*.json and targets.json."""
        hub = self.get_hub_dir(create=False)
        registered: Dict[str, Dict[str, Any]] = {}

        clients_dir = hub / "Clients"
        if clients_dir.exists():
            for p in sorted(clients_dir.glob("*.json")):
                try:
                    raw = p.read_text(encoding="utf-8-sig", errors="replace").strip()
                    ip = ""
                    name = p.stem
                    try:
                        data = json.loads(raw)
                        ip = str(data.get("IP") or data.get("ip") or "").strip()
                        name = str(data.get("ComputerName") or data.get("hostname") or p.stem).strip()
                    except Exception:
                        m_ip = re.search(r"IP[^0-9]*(\d+\.\d+\.\d+\.\d+)", raw)
                        m_name = re.search(r"ComputerName[^A-Za-z0-9_-]*([A-Za-z0-9_.-]+)", raw)
                        if m_ip:
                            ip = m_ip.group(1)
                        if m_name:
                            name = m_name.group(1)
                    if ip:
                        registered[ip] = {"ip": ip, "hostname": name, "source": f"Hub ({p.name})"}
                except Exception:
                    continue

        targets_file = hub / "targets.json"
        if targets_file.exists():
            t_obj = self._load_json(targets_file, {})
            for entry in t_obj.get("Targets", []):
                ip = str(entry.get("IP") if isinstance(entry, dict) else entry).strip()
                if ip and ip not in registered:
                    name = entry.get("ComputerName", f"PC-{ip.split('.')[-1]}") if isinstance(entry, dict) else f"PC-{ip.split('.')[-1]}"
                    registered[ip] = {"ip": ip, "hostname": name, "source": "targets.json"}

        return registered

    def scan_lan(self, target_subnet: Optional[str] = None) -> Dict[str, Any]:
        ifaces = self.get_active_interfaces()
        subnet = target_subnet or (ifaces[0]["subnet"] if ifaces else "192.168.1.0/24")

        if not self.is_subnet_authorized(subnet):
            return {"success": False, "error": f"Subnet {subnet} is outside authorized deployment subnets."}

        try:
            net = ipaddress.IPv4Network(subnet, strict=False)
        except Exception as exc:
            return {"success": False, "error": f"Invalid subnet: {exc}"}

        hub_registered = self._parse_hub_registered_clients()
        hosts_to_scan = [str(ip) for ip in list(net.hosts())[:254]]
        for reg_ip in hub_registered:
            if reg_ip not in hosts_to_scan and self.is_subnet_authorized(reg_ip):
                hosts_to_scan.append(reg_ip)

        # Resolve Hub-registered names concurrently BEFORE/DURING the scan so DNS isn't contended
        hub_dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, len(hub_registered))))
        hub_dns_futures = {
            reg_ip: hub_dns_pool.submit(self._resolve_name_to_ip, reg["hostname"], 8.0)
            for reg_ip, reg in hub_registered.items()
        }

        discovered: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
            for res in pool.map(self._probe_host, hosts_to_scan):
                if res:
                    reg = hub_registered.get(res["ip"])
                    if reg:
                        res["hostname"] = reg["hostname"] or res["hostname"]
                        res["source"] = reg["source"]
                    discovered.append(res)
                    self.known_hosts[res["ip"]] = res

        seen_ips = {d["ip"] for d in discovered}
        discovered_by_ip = {d["ip"]: d for d in discovered}
        for reg_ip, reg in hub_registered.items():
            if reg_ip in seen_ips:
                continue
            live_ip = hub_dns_futures[reg_ip].result()
            if live_ip and live_ip in discovered_by_ip:
                entry = discovered_by_ip[live_ip]
                entry["hostname"] = reg["hostname"]
                entry["source"] = f"{reg['source']} (Live DNS)"
                self.known_hosts[live_ip] = entry
                continue
            if live_ip and self.is_subnet_authorized(live_ip):
                live_probe = self._probe_host(live_ip)
                if live_probe:
                    live_probe["hostname"] = reg["hostname"]
                    live_probe["source"] = f"{reg['source']} (Live DNS)"
                    discovered.append(live_probe)
                    discovered_by_ip[live_ip] = live_probe
                    self.known_hosts[live_ip] = live_probe
                    seen_ips.add(live_ip)
                    continue
            offline_entry = {
                "ip": reg_ip,
                "hostname": reg["hostname"],
                "ping_ok": False,
                "winrm_ready": False,
                "winrm_port": int(self.settings.get("winrm_port", 5985)),
                "status": "Offline (Hub Registered)",
                "source": reg["source"],
                "last_seen": "",
            }
            discovered.append(offline_entry)
            seen_ips.add(reg_ip)
        hub_dns_pool.shutdown(wait=False)

        for key, cached in list(self.known_hosts.items()):
            cip = cached.get("ip")
            if cip and cip not in seen_ips and cached.get("winrm_ready") is not None:
                try:
                    if ipaddress.IPv4Address(cip) in net:
                        offline_entry = dict(cached)
                        offline_entry["ping_ok"] = False
                        offline_entry["winrm_ready"] = False
                        offline_entry["status"] = "Offline (Cached)"
                        discovered.append(offline_entry)
                        seen_ips.add(cip)
                except ValueError:
                    pass

        discovered.sort(key=lambda d: (not d.get("winrm_ready", False), tuple(int(x) for x in d["ip"].split(".") if x.isdigit())))
        self._save_json(self.known_hosts_file, self.known_hosts)
        self._audit(
            "WINRM_SCAN",
            f"Scanned {subnet}; found {len(discovered)} hosts ({sum(1 for d in discovered if d.get('winrm_ready'))} WinRM-ready)",
        )
        return {
            "success": True,
            "subnet": subnet,
            "winrm_port": int(self.settings.get("winrm_port", 5985)),
            "hub_dir": str(self.get_hub_dir()),
            "interfaces": ifaces,
            "hosts": discovered,
        }

    def _resolve_name_to_ip(self, hostname: str, timeout: float = 6.0) -> str:
        """Resolve a Hub client hostname (preferring .local mDNS) within a bounded timeout."""
        clean = (hostname or "").strip()
        if not clean or clean.startswith("PC-"):
            return ""
        res: List[str] = []

        def _lookup():
            cands = (f"{clean}.local", clean) if "." not in clean else (clean,)
            for cand in cands:
                try:
                    ip = socket.gethostbyname(cand)
                    if ip and not ip.startswith("127."):
                        res.append(ip)
                        return
                except Exception:
                    pass

        t = threading.Thread(target=_lookup, daemon=True)
        t.start()
        t.join(timeout=timeout)
        return res[0] if res else ""

    def register_client(self, computer_name: str, ip: str, os_name: str = "") -> Dict[str, Any]:
        """Register or update a client workstation's live DHCP IP from Setup_Client.ps1."""
        ip = (ip or "").strip()
        name = re.sub(r"[^A-Za-z0-9_.-]", "", (computer_name or "").strip())
        if not name:
            return {"success": False, "error": "ComputerName is required."}
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return {"success": False, "error": f"Invalid IPv4 address: {ip}"}
        if not self.is_subnet_authorized(ip):
            return {"success": False, "error": f"IP {ip} is outside authorized deployment subnets."}

        hub = self.get_hub_dir(create=True)
        client_file = hub / "Clients" / f"{name}.json"
        payload = {
            "ComputerName": name,
            "IP": ip,
            "RegisteredTime": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "OS": os_name,
        }
        self._save_json(client_file, payload)

        # Keep targets.json clean by updating/adding current IP
        targets_file = hub / "targets.json"
        t_obj = self._load_json(targets_file, {"ShareServer": "", "ShareName": "DeployShare", "Targets": []})
        targets = list(t_obj.get("Targets", []))
        if ip not in targets:
            targets.append(ip)
        t_obj["Targets"] = targets
        self._save_json(targets_file, t_obj)

        probe = self._probe_host(ip) or {
            "ip": ip,
            "hostname": name,
            "ping_ok": True,
            "winrm_ready": True,
            "winrm_port": int(self.settings.get("winrm_port", 5985)),
            "status": "WinRM Ready",
            "source": f"Hub ({name}.json)",
            "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        probe["hostname"] = name
        probe["source"] = f"Hub ({name}.json)"
        self.known_hosts[ip] = probe
        self._save_json(self.known_hosts_file, self.known_hosts)
        self._audit("CLIENT_REGISTER", f"Registered client {name} at IP={ip}")
        return {"success": True, "host": probe}

    def add_target_ip(self, ip: str, hostname: str = "") -> Dict[str, Any]:
        ip = ip.strip()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return {"success": False, "error": f"Invalid IPv4 address: {ip}"}

        if not self.is_subnet_authorized(ip):
            return {"success": False, "error": f"IP {ip} is outside authorized deployment subnets."}

        hub = self.get_hub_dir(create=True)
        targets_file = hub / "targets.json"
        t_obj = self._load_json(targets_file, {"ShareServer": "", "ShareName": "DeployShare", "Targets": []})
        targets = list(t_obj.get("Targets", []))
        if ip not in targets:
            targets.append(ip)
        ifaces = self.get_active_interfaces()
        if ifaces and not t_obj.get("ShareServer"):
            t_obj["ShareServer"] = ifaces[0]["ip"]
        t_obj["Targets"] = targets
        self._save_json(targets_file, t_obj)

        probe = self._probe_host(ip) or {
            "ip": ip,
            "hostname": hostname or f"PC-{ip.split('.')[-1]}",
            "ping_ok": False,
            "winrm_ready": False,
            "winrm_port": int(self.settings.get("winrm_port", 5985)),
            "status": "Added (Pending Scan)",
            "source": "Manual Target",
            "last_seen": "",
        }
        if hostname:
            probe["hostname"] = hostname
        self.known_hosts[ip] = probe
        self._save_json(self.known_hosts_file, self.known_hosts)
        self._audit("TARGET_ADD", f"Added WinRM target IP={ip} ({probe['hostname']})")
        return {"success": True, "host": probe}

    # ------------------------------------------------------------------
    # DEPLOY HUB INVENTORY (Software Installers, .ova VMs & Manifest)
    # ------------------------------------------------------------------
    @staticmethod
    def detect_smart_silent_args(file_name: str, file_path: Optional[Path] = None) -> str:
        low = file_name.lower()
        if low.endswith(".msi"):
            return "/qn /norestart"
        if any(k in low for k in ("brave", "chrome", "edge")):
            if "setup" in low and "standalone" not in low:
                return "/silent /install"
            return "--install --silent --system-level"
        if file_path and file_path.exists() and low.endswith(".exe"):
            try:
                head = file_path.read_bytes()[:262144]
                if b"Inno Setup" in head:
                    return "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"
            except Exception:
                pass
        return "/S"

    def get_hub_inventory(self) -> Dict[str, Any]:
        hub = self.get_hub_dir(create=False)
        sw_list: List[Dict[str, Any]] = []
        vm_list: List[Dict[str, Any]] = []

        sw_dir = hub / "Software"
        if sw_dir.exists():
            for f in sorted(sw_dir.iterdir(), key=lambda p: p.name.lower()):
                if f.is_file() and f.suffix.lower() in (".exe", ".msi"):
                    sz = f.stat().st_size
                    sw_list.append(
                        {
                            "name": f.name,
                            "file_name": f.name,
                            "path": str(f),
                            "size": sz,
                            "size_mb": round(sz / (1024 * 1024), 2),
                            "silent_args": self.detect_smart_silent_args(f.name, f),
                        }
                    )

        vm_dir = hub / "VMs"
        if vm_dir.exists():
            for f in sorted(vm_dir.iterdir(), key=lambda p: p.name.lower()):
                if f.is_file() and f.suffix.lower() == ".ova":
                    sz = f.stat().st_size
                    vm_list.append(
                        {
                            "vm_name": f.stem,
                            "ova_file": f.name,
                            "path": str(f),
                            "size": sz,
                            "size_mb": round(sz / (1024 * 1024), 2),
                            "cpus": 2,
                            "memory_mb": 4096,
                        }
                    )

        manifest_path = hub / "manifest.json"
        if not manifest_path.exists():
            manifest_path = hub / "Manifests" / "manifest.json"
        manifest = self._load_json(
            manifest_path,
            {"Version": "1.0", "Description": "DSP WinRM Deployment Manifest", "SoftwarePackages": [], "VirtualMachines": []},
        )

        # Merge configured SilentArgs / VM settings from manifest if present
        sw_cfg_map = {p.get("FileName"): p for p in manifest.get("SoftwarePackages", []) if isinstance(p, dict)}
        for sw in sw_list:
            cfg = sw_cfg_map.get(sw["file_name"])
            if cfg and cfg.get("SilentArgs"):
                sw["silent_args"] = cfg["SilentArgs"]

        vm_cfg_map = {v.get("OvaFile"): v for v in manifest.get("VirtualMachines", []) if isinstance(v, dict)}
        for vm in vm_list:
            cfg = vm_cfg_map.get(vm["ova_file"])
            if cfg:
                vm["vm_name"] = cfg.get("VmName") or vm["vm_name"]
                vm["cpus"] = int(cfg.get("CPUs") or 2)
                vm["memory_mb"] = int(cfg.get("MemoryMB") or 4096)

        return {
            "hub_dir": str(hub),
            "hub_exists": hub.exists(),
            "host_winrm": self.get_host_winrm_status(),
            "software_packages": sw_list,
            "virtual_machines": vm_list,
            "manifest": manifest,
            "registered_clients": list(self._parse_hub_registered_clients().values()),
        }

    def save_manifest(
        self,
        software_packages: List[Dict[str, Any]],
        virtual_machines: List[Dict[str, Any]],
        description: str = "DSP WinRM Remote Deployment",
    ) -> Path:
        hub = self.get_hub_dir(create=True)
        manifest_obj = {
            "Version": "1.0",
            "Description": description,
            "SoftwarePackages": [
                {
                    "Name": p.get("name") or p.get("file_name"),
                    "FileName": p.get("file_name") or p.get("name"),
                    "SilentArgs": p.get("silent_args") or self.detect_smart_silent_args(p.get("file_name") or p.get("name", "")),
                    "SHA256": p.get("sha256", ""),
                }
                for p in software_packages
            ],
            "VirtualMachines": [
                {
                    "VmName": v.get("vm_name") or Path(v.get("ova_file", "vm")).stem,
                    "OvaFile": v.get("ova_file"),
                    "CPUs": int(v.get("cpus") or 2),
                    "MemoryMB": int(v.get("memory_mb") or 4096),
                    "SHA256": v.get("sha256", ""),
                }
                for v in virtual_machines
            ],
        }
        manifest_path = hub / "manifest.json"
        self._save_json(manifest_path, manifest_obj)
        self._save_json(hub / "Manifests" / "manifest.json", manifest_obj)
        return manifest_path

    # ------------------------------------------------------------------
    # POWERSHELL WINRM WORKER RUNNER
    # ------------------------------------------------------------------
    def _run_winrm_worker(
        self,
        action: str,
        spec: Dict[str, Any],
        username: str,
        password: str,
        on_line: Optional[Callable[[str], None]] = None,
        cancel_ev: Optional[threading.Event] = None,
        job_id: Optional[str] = None,
        timeout_sec: int = 3600,
    ) -> Tuple[int, List[Dict[str, Any]], List[str]]:
        worker_ps = self.scripts_dir / "WinRM-Worker.ps1"
        if not worker_ps.exists():
            raise FileNotFoundError(f"Missing WinRM worker script: {worker_ps}")

        spec_payload = {
            **spec,
            "winrm_port": int(spec.get("winrm_port") or self.settings.get("winrm_port", 5985)),
            "winrm_auth": spec.get("winrm_auth") or self.settings.get("winrm_auth", "Auto"),
        }

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", encoding="utf-8", delete=False) as tf:
            json.dump(spec_payload, tf)
            spec_path = tf.name

        env = os.environ.copy()
        env["DSP_WINRM_USER"] = username
        env["DSP_WINRM_PASS"] = password

        events: List[Dict[str, Any]] = []
        raw_lines: List[str] = []
        proc: Optional[subprocess.Popen] = None

        try:
            proc = subprocess.Popen(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(worker_ps),
                    "-Action",
                    action,
                    "-SpecPath",
                    spec_path,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
            )
            if job_id:
                with self._lock:
                    self._active_procs.setdefault(job_id, []).append(proc)

            assert proc.stdout is not None
            t_deadline = time.monotonic() + timeout_sec
            for line in proc.stdout:
                if cancel_ev and cancel_ev.is_set():
                    proc.terminate()
                    break
                if time.monotonic() > t_deadline:
                    proc.kill()
                    raw_lines.append("[ERROR] PowerShell WinRM worker exceeded execution timeout.")
                    break

                clean = line.rstrip("\r\n")
                if not clean:
                    continue
                if clean.startswith("DSP_EVENT:"):
                    try:
                        ev = json.loads(clean[len("DSP_EVENT:"):])
                        events.append(ev)
                    except Exception:
                        raw_lines.append(clean)
                else:
                    raw_lines.append(clean)
                    if on_line:
                        on_line(clean)

            rc = proc.wait(timeout=10)
            return rc, events, raw_lines
        finally:
            if proc is not None and proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
            if job_id and proc is not None:
                with self._lock:
                    procs = self._active_procs.get(job_id, [])
                    if proc in procs:
                        procs.remove(proc)
            if os.path.exists(spec_path):
                try:
                    os.remove(spec_path)
                except Exception:
                    pass

    def test_client_auth(self, ip: str) -> Dict[str, Any]:
        username, password = self.get_credentials()
        if not self.is_subnet_authorized(ip):
            return {"success": False, "ip": ip, "message": f"IP {ip} is outside authorized subnets."}

        port = int(self.settings.get("winrm_port", 5985))
        rc, events, lines = self._run_winrm_worker(
            action="probe",
            spec={"ip": ip, "winrm_port": port},
            username=username,
            password=password,
            timeout_sec=25,
        )
        err_ev = next((e for e in events if e.get("type") == "error"), None)
        probe_ev = next((e for e in events if e.get("type") == "probe"), None)

        if rc == 0 and probe_ev:
            audit = probe_ev.get("audit") or {}
            msg = f"WinRM {probe_ev.get('auth_used', 'Basic')} OK ({audit.get('computer_name', ip)})"
            self._audit("WINRM_AUTH_OK", f"Target={ip} | Auth={probe_ev.get('auth_used')} | Host={audit.get('computer_name')}")
            return {"success": True, "ip": ip, "message": msg, "auth_used": probe_ev.get("auth_used"), "audit": audit}

        err_msg = (err_ev or {}).get("message") or (" ".join(lines[-3:]) if lines else "WinRM authentication failed")
        self._audit("WINRM_AUTH_FAIL", f"Target={ip} | Error={err_msg}")
        return {"success": False, "ip": ip, "message": err_msg}

    # ------------------------------------------------------------------
    # CONCURRENT WINRM FILE DEPLOYMENT (Replaces SMB C$/D$ Copy)
    # ------------------------------------------------------------------
    def _collect_source_files(self, source_items: List[str]) -> Tuple[List[Tuple[Path, Path]], int, List[str]]:
        files_to_copy: List[Tuple[Path, Path]] = []
        total_bytes = 0
        errors: List[str] = []

        for raw_item in source_items:
            p = Path(raw_item)
            if not p.exists():
                errors.append(f"Path not found: {raw_item}")
                continue
            try:
                if p.is_file():
                    total_bytes += p.stat().st_size
                    files_to_copy.append((p, Path(p.name)))
                elif p.is_dir():
                    base_name = p.name
                    for root, _, filenames in os.walk(p):
                        for fn in filenames:
                            full = Path(root) / fn
                            rel = Path(base_name) / full.relative_to(p)
                            total_bytes += full.stat().st_size
                            files_to_copy.append((full, rel))
            except PermissionError:
                errors.append(f"Permission denied reading: {raw_item}")
            except Exception as exc:
                errors.append(f"Error accessing {raw_item}: {exc}")

        return files_to_copy, total_bytes, errors

    def _create_job_record(
        self,
        job_type: str,
        targets: List[Dict[str, Any]],
        dest_type: str,
        custom_path: str,
        total_files: int,
        total_bytes: int,
    ) -> Tuple[str, threading.Event, Dict[str, Any]]:
        job_id = f"DEP-{uuid.uuid4().hex[:8].upper()}"
        cancel_ev = threading.Event()
        self.cancel_flags[job_id] = cancel_ev
        job_record: Dict[str, Any] = {
            "job_id": job_id,
            "job_type": job_type,
            "transport": "PowerShell WinRM (Port 5985)",
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": None,
            "dest_type": dest_type,
            "custom_path": custom_path,
            "total_files": total_files,
            "total_bytes": total_bytes,
            "status": "Running",
            "logs": [],
            "clients": {
                t["ip"]: {
                    "hostname": t.get("hostname", t["ip"]),
                    "ip": t["ip"],
                    "status": "Pending",
                    "progress_pct": 0.0,
                    "bytes_transferred": 0,
                    "speed_mbps": 0.0,
                    "resolved_destination": "",
                    "transfer_successful": False,
                    "destination_verified": False,
                    "error": "",
                }
                for t in targets
            },
        }
        self.active_jobs[job_id] = job_record
        return job_id, cancel_ev, job_record

    def _append_job_log(self, job_record: Dict[str, Any], msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            job_record["logs"].append(f"[{ts}] {msg}")
            if len(job_record["logs"]) > 500:
                job_record["logs"] = job_record["logs"][-500:]

    def _finalize_job(self, job_id: str, job_record: Dict[str, Any], cancel_ev: threading.Event) -> None:
        job_record["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        job_record["status"] = "Cancelled" if cancel_ev.is_set() else "Completed"
        with self._lock:
            self._active_procs.pop(job_id, None)
            self.history.insert(0, job_record)
            self.history = self.history[:50]
            self._save_json(self.history_file, self.history)
        self._audit("DEPLOY_END", f"Job={job_id} | Type={job_record['job_type']} | Status={job_record['status']}")

    def start_deployment(
        self,
        targets: List[Dict[str, Any]],
        source_items: List[str],
        dest_type: str,
        custom_path: str = "",
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        username, password = self.get_credentials()
        if not targets:
            return {"success": False, "error": "Select at least one target client."}

        files_to_copy, total_bytes, src_errors = self._collect_source_files(source_items)
        if src_errors:
            return {"success": False, "error": "; ".join(src_errors)}
        if not files_to_copy:
            return {"success": False, "error": "No valid source files selected."}

        verify_sha = bool(self.settings.get("verify_sha256", True))
        file_specs = []
        for src, rel in files_to_copy:
            sz = src.stat().st_size
            file_specs.append(
                {
                    "src": str(src),
                    "rel": str(rel).replace("/", "\\"),
                    "size": sz,
                    "sha256": compute_sha256(src) if verify_sha else "",
                }
            )

        job_id, cancel_ev, job_record = self._create_job_record(
            job_type="winrm_file_deploy",
            targets=targets,
            dest_type=dest_type,
            custom_path=custom_path,
            total_files=len(file_specs),
            total_bytes=total_bytes,
        )
        self._append_job_log(job_record, f"Starting PowerShell WinRM file deployment ({len(file_specs)} file(s), {total_bytes} bytes) -> {len(targets)} target(s)")
        self._audit("DEPLOY_START", f"Job={job_id} | Transport=WinRM | Targets={len(targets)} | Files={len(file_specs)} | Dest={dest_type}")

        def deploy_one(target: Dict[str, str]):
            ip = target["ip"]
            cstate = job_record["clients"][ip]
            if cancel_ev.is_set():
                cstate["status"] = "Skipped (Cancelled)"
                return
            if not self.is_subnet_authorized(ip):
                cstate["status"] = "Failed"
                cstate["error"] = "IP outside authorized subnets"
                return

            winrm_port = int(self.settings.get("winrm_port", 5985))
            cstate["status"] = "Connecting (WinRM)"
            self._append_job_log(job_record, f"[{ip}] Opening WinRM PSSession (port {winrm_port})...")

            def handle_line(line: str):
                self._append_job_log(job_record, line)

            rc, events, _ = self._run_winrm_worker(
                action="deploy_files",
                spec={
                    "ip": ip,
                    "winrm_port": winrm_port,
                    "dest_type": dest_type,
                    "custom_path": custom_path,
                    "overwrite": overwrite,
                    "verify_sha256": verify_sha,
                    "files": file_specs,
                },
                username=username,
                password=password,
                on_line=handle_line,
                cancel_ev=cancel_ev,
                job_id=job_id,
            )

            for ev in events:
                etype = ev.get("type")
                if etype == "dest":
                    cstate["resolved_destination"] = ev.get("resolved_destination", "")
                    cstate["status"] = "Streaming (WinRM)"
                elif etype == "file_ok":
                    b = int(ev.get("bytes_transferred", 0))
                    cstate["bytes_transferred"] = b
                    cstate["progress_pct"] = round((b / max(total_bytes, 1)) * 100.0, 1)
                    cstate["speed_mbps"] = float(ev.get("speed_mbps", 0.0))
                elif etype == "done":
                    cstate["transfer_successful"] = True
                    cstate["destination_verified"] = bool(ev.get("verified", True))
                    cstate["progress_pct"] = 100.0
                    cstate["status"] = "Success"
                    self._append_job_log(job_record, f"[{ip}] SUCCESS: Verified at {cstate['resolved_destination']}")
                elif etype == "error":
                    cstate["status"] = "Failed"
                    cstate["error"] = ev.get("message", "WinRM transfer failed")
                    self._append_job_log(job_record, f"[{ip}] ERROR: {cstate['error']}")

            if cancel_ev.is_set() and cstate["status"] != "Success":
                cstate["status"] = "Cancelled"
            elif rc != 0 and cstate["status"] not in ("Failed", "Cancelled"):
                cstate["status"] = "Failed"
                cstate["error"] = cstate["error"] or f"PowerShell exited with code {rc}"

        def run_all():
            max_w = int(self.settings.get("max_workers", 4))
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
                list(pool.map(deploy_one, targets))
            self._finalize_job(job_id, job_record, cancel_ev)

        threading.Thread(target=run_all, daemon=True).start()
        return {"success": True, "job_id": job_id, "job": job_record}

    # ------------------------------------------------------------------
    # POWERSHELL WINRM SOFTWARE & VM HUB STAGING + REMOTE INSTALL
    # ------------------------------------------------------------------
    def _build_hub_items(
        self,
        software_packages: List[Dict[str, Any]],
        virtual_machines: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], int, List[str]]:
        hub = self.get_hub_dir(create=True)
        items: List[Dict[str, Any]] = []
        total_bytes = 0
        errors: List[str] = []
        verify_sha = bool(self.settings.get("verify_sha256", True))

        for pkg in software_packages:
            fname = pkg.get("file_name") or pkg.get("name") or ""
            p = Path(pkg["path"]) if pkg.get("path") else (hub / "Software" / fname)
            if not p.exists():
                errors.append(f"Installer not found: {p}")
                continue
            sz = p.stat().st_size
            total_bytes += sz
            items.append(
                {
                    "name": fname,
                    "src": str(p),
                    "remote_dst": f"C:\\Deploy\\Software\\{fname}",
                    "size": sz,
                    "sha256": compute_sha256(p) if (verify_sha and sz <= 536870912) else "",
                }
            )

        for vm in virtual_machines:
            ova_file = vm.get("ova_file") or ""
            p = Path(vm["path"]) if vm.get("path") else (hub / "VMs" / ova_file)
            if not p.exists():
                errors.append(f"VM appliance not found: {p}")
                continue
            sz = p.stat().st_size
            total_bytes += sz
            items.append(
                {
                    "name": ova_file,
                    "src": str(p),
                    "remote_dst": f"C:\\Deploy\\VMs\\{ova_file}",
                    "size": sz,
                    "sha256": compute_sha256(p) if (verify_sha and sz <= 536870912) else "",
                }
            )

        return items, total_bytes, errors

    def start_hub_pipeline(
        self,
        targets: List[Dict[str, Any]],
        software_packages: List[Dict[str, Any]],
        virtual_machines: List[Dict[str, Any]],
        mode: str = "stage",  # "stage" | "install" | "stage_and_install"
        timeout_seconds: int = 180,
    ) -> Dict[str, Any]:
        username, password = self.get_credentials()
        if not targets:
            return {"success": False, "error": "Select at least one target client."}
        if not software_packages and not virtual_machines:
            return {"success": False, "error": "Select at least one Software package or VirtualBox (.ova) appliance."}

        manifest_path = self.save_manifest(software_packages, virtual_machines)
        install_script = self.scripts_dir / "Install-Only.ps1"
        hub = self.get_hub_dir(create=True)

        items: List[Dict[str, Any]] = []
        total_bytes = 0
        if mode in ("stage", "stage_and_install"):
            items, total_bytes, errs = self._build_hub_items(software_packages, virtual_machines)
            if errs:
                return {"success": False, "error": "; ".join(errs)}

        job_id, cancel_ev, job_record = self._create_job_record(
            job_type=f"winrm_{mode}",
            targets=targets,
            dest_type="C:\\Deploy (Software & VMs)",
            custom_path="",
            total_files=len(software_packages) + len(virtual_machines),
            total_bytes=total_bytes,
        )
        self._append_job_log(job_record, f"Starting PowerShell WinRM '{mode}' pipeline on {len(targets)} target(s)")
        self._audit("HUB_PIPELINE_START", f"Job={job_id} | Mode={mode} | Targets={len(targets)} | SW={len(software_packages)} | VM={len(virtual_machines)}")

        def run_target(target: Dict[str, str]):
            ip = target["ip"]
            cstate = job_record["clients"][ip]
            if cancel_ev.is_set():
                cstate["status"] = "Skipped (Cancelled)"
                return
            if not self.is_subnet_authorized(ip):
                cstate["status"] = "Failed"
                cstate["error"] = "IP outside authorized subnets"
                return

            winrm_port = int(self.settings.get("winrm_port", 5985))

            def on_line(line: str):
                self._append_job_log(job_record, line)

            if mode in ("stage", "stage_and_install"):
                cstate["status"] = "Staging (WinRM)"
                rc, events, _ = self._run_winrm_worker(
                    action="stage_hub",
                    spec={
                        "ip": ip,
                        "winrm_port": winrm_port,
                        "hub_dir": str(hub),
                        "manifest_path": str(manifest_path),
                        "install_script": str(install_script),
                        "verify_sha256": bool(self.settings.get("verify_sha256", True)),
                        "items": items,
                    },
                    username=username,
                    password=password,
                    on_line=on_line,
                    cancel_ev=cancel_ev,
                    job_id=job_id,
                    timeout_sec=7200,
                )
                for ev in events:
                    if ev.get("type") == "dest":
                        cstate["resolved_destination"] = ev.get("resolved_destination", "C:\\Deploy")
                    elif ev.get("type") == "file_ok":
                        b = int(ev.get("bytes_transferred", 0))
                        cstate["bytes_transferred"] = b
                        cstate["progress_pct"] = round((b / max(total_bytes, 1)) * (50.0 if mode == "stage_and_install" else 100.0), 1)
                        cstate["speed_mbps"] = float(ev.get("speed_mbps", 0.0))
                    elif ev.get("type") == "error":
                        cstate["status"] = "Failed"
                        cstate["error"] = ev.get("message", "WinRM staging failed")
                        self._append_job_log(job_record, f"[{ip}] ERROR: {cstate['error']}")
                        return

                if rc != 0 or cancel_ev.is_set():
                    cstate["status"] = "Cancelled" if cancel_ev.is_set() else "Failed"
                    cstate["error"] = cstate["error"] or f"Stage failed (exit {rc})"
                    return

                cstate["transfer_successful"] = True
                cstate["destination_verified"] = True
                if mode == "stage":
                    cstate["progress_pct"] = 100.0
                    cstate["status"] = "Success"
                    return

            if mode in ("install", "stage_and_install"):
                cstate["status"] = "Installing (WinRM)"
                cstate["resolved_destination"] = "C:\\Deploy (Install-Only.ps1)"
                rc, events, _ = self._run_winrm_worker(
                    action="install_remote",
                    spec={
                        "ip": ip,
                        "winrm_port": winrm_port,
                        "manifest_path": str(manifest_path),
                        "install_script": str(install_script),
                        "timeout_seconds": timeout_seconds,
                    },
                    username=username,
                    password=password,
                    on_line=on_line,
                    cancel_ev=cancel_ev,
                    job_id=job_id,
                    timeout_sec=3600,
                )
                err_ev = next((e for e in events if e.get("type") == "error"), None)
                done_ev = next((e for e in events if e.get("type") == "done"), None)
                if rc == 0 and done_ev:
                    cstate["transfer_successful"] = True
                    cstate["destination_verified"] = True
                    cstate["progress_pct"] = 100.0
                    cstate["status"] = "Success"
                    self._append_job_log(job_record, f"[{ip}] SUCCESS: Remote installation verified")
                else:
                    cstate["status"] = "Cancelled" if cancel_ev.is_set() else "Failed"
                    cstate["error"] = (err_ev or {}).get("message") or f"Install exited with code {rc}"
                    self._append_job_log(job_record, f"[{ip}] ERROR: {cstate['error']}")

        def run_all():
            max_w = int(self.settings.get("max_workers", 4))
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
                list(pool.map(run_target, targets))
            self._finalize_job(job_id, job_record, cancel_ev)

        threading.Thread(target=run_all, daemon=True).start()
        return {"success": True, "job_id": job_id, "job": job_record}

    # ------------------------------------------------------------------
    # JOB CONTROL & ONBOARDING SCRIPTS
    # ------------------------------------------------------------------
    def cancel_job(self, job_id: str) -> Dict[str, Any]:
        ev = self.cancel_flags.get(job_id)
        if not ev:
            return {"success": False, "message": "Job not found"}
        ev.set()
        with self._lock:
            for proc in self._active_procs.get(job_id, []):
                try:
                    proc.terminate()
                except Exception:
                    pass
        self._audit("DEPLOY_CANCEL", f"Cancellation requested for Job={job_id}")
        return {"success": True, "message": f"Cancellation signal sent to {job_id}"}

    def get_onboarding_bundle(self) -> Dict[str, Any]:
        """Return preconfigured Setup_Client.ps1, Setup_Client.bat, Setup_Host.ps1, and Launch_Remote_Deployer.bat."""
        ifaces = self.get_active_interfaces()
        primary_ip = ifaces[0]["ip"] if ifaces else "127.0.0.1"
        host_port = int(os.getenv("PORT", "8000"))
        admin_user, _ = self.get_credentials()
        hub_dir = str(self.get_hub_dir(create=False))

        client_ps = (self.scripts_dir / "Setup_Client.ps1").read_text(encoding="utf-8")
        client_ps = re.sub(r'\[string\]\$HostServer\s*=\s*"[^"]*"', f'[string]$HostServer = "{primary_ip}"', client_ps, count=1)
        client_ps = re.sub(r'\[int\]\$HostPort\s*=\s*\d+', f'[int]$HostPort = {host_port}', client_ps, count=1)
        client_ps = re.sub(r'\[string\]\$AdminUsername\s*=\s*"[^"]*"', f'[string]$AdminUsername = "{admin_user}"', client_ps, count=1)

        client_bat = (self.scripts_dir / "Setup_Client.bat").read_text(encoding="utf-8")
        client_bat = re.sub(r'set "DSP_HOST=[^"]*"', f'set "DSP_HOST={primary_ip}"', client_bat, count=1)
        client_bat = re.sub(r'set "DSP_PORT=[^"]*"', f'set "DSP_PORT={host_port}"', client_bat, count=1)
        host_ps = (self.scripts_dir / "Setup_Host.ps1").read_text(encoding="utf-8")
        launch_bat = (self.scripts_dir / "Launch_Remote_Deployer.bat").read_text(encoding="utf-8")

        return {
            "primary_host_ip": primary_ip,
            "admin_username": admin_user,
            "hub_dir": hub_dir,
            "scripts": {
                "Setup_Client.ps1": client_ps,
                "Setup_Client.bat": client_bat,
                "Setup_Host.ps1": host_ps,
                "Launch_Remote_Deployer.bat": launch_bat,
            },
        }
