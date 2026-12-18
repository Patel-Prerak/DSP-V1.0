"""
Universal Device Discovery & Stealth Host Profiler
==================================================
Combines:
  1. Dynamic local subnet & gateway detection
  2. Dual-path Layer-2 discovery: Passive OS ARP cache + Active Scapy ARP sweep
  3. Non-disruptive 0.35s timeout concurrent TCP service interrogation (15 ports)
  4. IEEE OUI hardware fingerprinting + optional Fingerbank API enrichment
  5. Heuristic Stealth & Covert Host Profiling (LAA bitwise MAC check, silent host, PTR)
"""

import concurrent.futures
import ctypes
from datetime import datetime, timezone
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import struct
import subprocess
import threading
from typing import Dict, Any, List, Optional, Tuple
import psutil
import requests

try:
    from scapy.config import conf  # type: ignore
    from scapy.layers.l2 import ARP, Ether  # type: ignore
    from scapy.sendrecv import srp  # type: ignore
    SCAPY_AVAILABLE = True
except Exception:
    conf = None  # type: ignore
    SCAPY_AVAILABLE = False

OUI_VENDOR_DB: Dict[str, str] = {
    # --- IP Cameras & Surveillance (IoT/OT) ---
    "00:12:7B": "CP Plus",
    "00:1F:54": "CP Plus",
    "3C:EF:8C": "Dahua Technology",
    "4C:11:BF": "Dahua Technology",
    "70:8D:09": "Dahua Technology",
    "E0:50:8B": "Dahua Technology",
    "90:02:A9": "Dahua Technology",
    "A0:BD:1D": "Dahua Technology",
    "BC:32:5B": "Hikvision",
    "C0:56:E3": "Hikvision",
    "44:19:B6": "Hikvision",
    "28:57:BE": "Hikvision",
    "54:C4:15": "Hikvision",
    "C4:2F:90": "Hikvision",
    "00:40:8C": "Axis Communications",
    "AC:CC:8E": "Axis Communications",
    "B8:A4:4F": "Axis Communications",
    "00:07:5F": "Bosch Security",
    "00:09:18": "Hanwha Techwin (Wisenet)",
    "00:16:6C": "Hanwha Techwin (Wisenet)",
    "00:02:D1": "Vivotek Inc.",

    # --- IoT Microcontrollers & Smart Home ---
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "2C:CF:67": "Raspberry Pi Trading",
    "D8:3A:DD": "Raspberry Pi Trading",
    "24:0A:C4": "Espressif Systems (ESP32/ESP8266)",
    "30:AE:A4": "Espressif Systems (ESP32/ESP8266)",
    "84:CC:A8": "Espressif Systems (ESP32/ESP8266)",
    "A4:CF:12": "Espressif Systems (ESP32/ESP8266)",
    "EC:FA:BC": "Espressif Systems (ESP32/ESP8266)",
    "5C:CF:7F": "Espressif Systems (ESP32/ESP8266)",
    "7C:9E:BD": "Espressif Systems (ESP32/ESP8266)",
    "10:52:1C": "Espressif Systems (ESP32/ESP8266)",
    "D8:F1:5B": "Espressif Systems (ESP32/ESP8266)",
    "A8:48:FA": "Espressif Systems (ESP32/ESP8266)",
    "18:FE:34": "Espressif Systems (ESP32/ESP8266)",
    "68:C6:3A": "Espressif Systems (ESP32/ESP8266)",
    "50:02:91": "Tuya Smart Inc.",
    "D8:1F:12": "Tuya Smart Inc.",
    "10:D5:61": "Tuya Smart Inc.",
    "70:89:76": "Tuya Smart Inc.",
    "00:17:88": "Philips Lighting (Signify)",
    "EC:B5:FA": "Philips Lighting (Signify)",
    "44:07:0B": "Google Nest / Chromecast",
    "54:60:09": "Google Nest / Chromecast",
    "F4:F5:D8": "Google Nest / Chromecast",
    "18:B4:30": "Nest Labs Inc.",
    "64:16:66": "Nest Labs Inc.",
    "40:B4:CD": "Amazon Technologies (Echo/Ring)",
    "74:C2:46": "Amazon Technologies (Echo/Ring)",
    "FC:65:DE": "Amazon Technologies (Echo/Ring)",
    "68:54:FD": "Amazon Technologies (Echo/Ring)",
    "2C:AA:8E": "Wyze Labs Inc.",
    "7C:78:B2": "Wyze Labs Inc.",
    "D0:3F:27": "Wyze Labs Inc.",

    # --- Routers, Switches & Access Points ---
    "00:1A:2B": "Ayecom Technology",
    "00:1B:54": "Cisco Systems",
    "00:1E:13": "Cisco Systems",
    "58:AC:78": "Cisco Systems",
    "F8:72:EA": "Cisco Systems",
    "00:24:14": "Cisco Systems",
    "FC:EC:DA": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    "24:5A:4C": "Ubiquiti Networks",
    "74:83:C2": "Ubiquiti Networks",
    "68:D7:9A": "Ubiquiti Networks",
    "B4:FB:E4": "Ubiquiti Networks",
    "E0:63:DA": "Ubiquiti Networks",
    "50:C7:BF": "TP-Link Technologies",
    "18:D6:C7": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "98:DA:C4": "TP-Link Technologies",
    "B0:BE:76": "TP-Link Technologies",
    "60:E3:27": "TP-Link Technologies",
    "14:CC:20": "TP-Link Technologies",
    "D4:CA:6D": "Routerboard (MikroTik)",
    "4C:5E:0C": "Routerboard (MikroTik)",
    "E4:8D:8C": "Routerboard (MikroTik)",
    "6C:3B:6B": "Routerboard (MikroTik)",
    "B8:69:F4": "Routerboard (MikroTik)",
    "00:0C:42": "Routerboard (MikroTik)",
    "C0:3F:0E": "Netgear",
    "28:C6:8E": "Netgear",
    "A0:40:A0": "Netgear",
    "84:1B:5E": "Netgear",
    "10:0D:7F": "Netgear",
    "20:4E:7F": "Netgear",
    "2C:B0:5D": "Netgear",
    "00:18:0A": "Cisco Meraki",
    "88:15:44": "Cisco Meraki",
    "E0:55:3D": "Cisco Meraki",
    "00:0B:86": "Aruba Networks (HPE)",
    "24:DE:C6": "Aruba Networks (HPE)",
    "94:B4:0F": "Aruba Networks (HPE)",
    "00:1C:F0": "D-Link International",
    "1C:7E:E5": "D-Link International",
    "B8:A3:86": "D-Link International",
    "00:1E:58": "D-Link Corporation",
    "14:91:82": "Belkin / Linksys",
    "C0:56:27": "Belkin / Linksys",
    "C4:92:D9": "ZTE Corporation",
    "D8:85:5E": "ZTE Corporation",
    "58:92:04": "ZTE Corporation",

    # --- PCs, Laptops & Motherboards ---
    "28:7F:CF": "Intel Corporate",
    "A4:C3:F0": "Intel Corporate",
    "00:1B:21": "Intel Corporate",
    "3C:A9:F4": "Intel Corporate",
    "80:86:F2": "Intel Corporate",
    "94:65:9C": "Intel Corporate",
    "D4:3D:7E": "Intel Corporate",
    "48:51:B7": "Intel Corporate",
    "00:E0:4C": "Realtek Semiconductor",
    "1C:1B:0D": "Giga-Byte Technology",
    "40:8D:5C": "Giga-Byte Technology",
    "D8:BB:C1": "Micro-Star INTL (MSI)",
    "4C:CC:6A": "Micro-Star INTL (MSI)",
    "2C:F0:5D": "Micro-Star INTL (MSI)",
    "00:0C:6E": "ASUSTek Computer",
    "04:D4:C4": "ASUSTek Computer",
    "1C:87:2C": "ASUSTek Computer",
    "30:5A:3A": "ASUSTek Computer",
    "F0:2F:74": "ASUSTek Computer",
    "18:03:73": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "B8:CA:3A": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "54:BF:64": "Dell Inc.",
    "28:F1:0E": "Dell Inc.",
    "00:21:5A": "Hewlett Packard",
    "3C:D9:2B": "Hewlett Packard",
    "94:57:A5": "Hewlett Packard",
    "D8:9D:67": "Hewlett Packard",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "C8:5B:76": "Lenovo",
    "00:0D:3A": "Microsoft Corp. (Surface/Azure)",
    "00:65:10": "Microsoft Corp. (Surface)",

    # --- Smartphones, Tablets & Mobile Brands ---
    "F0:18:98": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "8C:85:90": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "AC:BC:32": "Apple, Inc.",
    "F4:5C:89": "Apple, Inc.",
    "14:7D:DA": "Apple, Inc.",
    "00:16:32": "Samsung Electronics",
    "84:25:DB": "Samsung Electronics",
    "CC:07:AB": "Samsung Electronics",
    "50:01:BB": "Samsung Electronics",
    "94:35:0A": "Samsung Electronics",
    "20:3B:69": "vivo Mobile Communication",
    "20:5D:47": "vivo Mobile Communication",
    "20:6B:D5": "vivo Mobile Communication",
    "20:74:54": "vivo Mobile Communication",
    "74:33:57": "vivo Mobile Communication",
    "08:23:B2": "vivo Mobile Communication",
    "10:BC:97": "vivo Mobile Communication",
    "28:31:66": "vivo Mobile Communication",
    "48:87:64": "vivo Mobile Communication",
    "70:47:E9": "vivo Mobile Communication",
    "8C:E0:42": "vivo Mobile Communication",
    "9C:FB:D5": "vivo Mobile Communication",
    "08:DD:03": "OPPO Mobile Telecommunications",
    "18:D7:17": "OPPO Mobile Telecommunications",
    "1C:48:CE": "OPPO Mobile Telecommunications",
    "20:64:CB": "OPPO Mobile Telecommunications",
    "24:79:F3": "OPPO Mobile Telecommunications",
    "4C:92:D2": "OPPO Mobile Telecommunications",
    "0C:90:43": "Realme Mobile",
    "10:82:D7": "Realme Mobile",
    "1C:D1:07": "Realme Mobile",
    "40:44:FD": "Realme Mobile",
    "54:9A:8F": "Realme Mobile",
    "90:DF:7D": "Realme Mobile",
    "94:8A:C6": "Realme Mobile",
    "BC:2D:EF": "Realme Mobile",
    "94:65:2D": "OnePlus Technology",
    "94:6A:7C": "OnePlus Technology",
    "34:CE:00": "Xiaomi Communications",
    "64:CC:2E": "Xiaomi Communications",
    "78:11:DC": "Xiaomi Communications",
    "00:18:82": "Huawei Technologies",
    "10:86:F4": "Huawei Device",
    "28:45:AC": "Huawei Device",
    "64:A6:51": "Huawei Technologies",
    "B4:30:52": "Huawei Technologies",
    "CC:FA:95": "Honor Device Co.",
    "AC:E6:06": "Honor Device Co.",
    "00:FA:DE": "Motorola Mobility (Lenovo)",
    "08:AA:55": "Motorola Mobility (Lenovo)",
    "80:58:F8": "Motorola Mobility (Lenovo)",
    "90:68:C3": "Motorola Mobility (Lenovo)",
    "D4:5E:89": "Motorola Mobility (Lenovo)",
    "F4:F5:24": "Motorola Mobility (Lenovo)",
    "34:DD:CC": "Google, Inc. (Pixel)",
    "04:5A:3D": "Nothing Technology",
    "2C:BE:EB": "Nothing Technology",
    "2C:BE:EE": "Nothing Technology",
    "3C:B0:ED": "Nothing Technology",
    "64:BC:0C": "LG Electronics",
    "AC:0D:1B": "LG Electronics",
    "74:A7:8E": "HTC Corporation",

    # --- Gaming Consoles & Entertainment ---
    "00:D9:D1": "Sony Interactive Entertainment (PlayStation)",
    "28:0D:FC": "Sony Interactive Entertainment (PlayStation)",
    "70:9E:29": "Sony Interactive Entertainment (PlayStation)",
    "F8:D0:AC": "Sony Interactive Entertainment (PlayStation)",
    "00:0D:4B": "Roku, Inc.",

    # --- Network Printers & Scanners ---
    "00:15:99": "Samsung Printer",
    "30:05:5C": "Brother Industries",
    "00:1B:A9": "Brother Industries",
    "00:80:77": "Brother Industries",
    "00:00:48": "Seiko Epson",
    "00:26:AB": "Seiko Epson",
    "AC:18:26": "Seiko Epson",
    "00:1E:8F": "Canon Inc.",
    "18:0C:AC": "Canon Inc.",
    "88:87:17": "Canon Inc.",
    "00:00:AA": "Xerox Corporation",
    "9C:93:4E": "Xerox Corporation",
    "00:17:C8": "Kyocera Display",
    "00:25:B3": "HP Inc. (Printer)",
    "EC:B1:D7": "HP Inc. (Printer)",

    # --- Virtualization & Hypervisors ---
    "00:50:56": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:05:69": "VMware, Inc.",
    "00:1C:14": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "00:16:3E": "Xen / Citrix Hypervisor",
    "00:1C:42": "Parallels, Inc.",
    "52:54:00": "QEMU / KVM Virtual NIC",
    "02:42:AC": "Docker Container (LAA)",
}

DIAGNOSTIC_PORTS: List[int] = [
    22,     # SSH
    80,     # HTTP
    443,    # HTTPS
    139,    # NetBIOS
    445,    # SMB
    554,    # RTSP (IP Cameras)
    631,    # IPP (Printers)
    3389,   # RDP
    8000,   # CCTV / Web Management
    8899,   # ONVIF
    9100,   # JetDirect Printer
    25001,  # CCTV
    34567,  # DVR / NVR
    37777,  # Dahua
    37810,  # CCTV
]


_MAC_ONLY_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){2,5}$")


def normalize_mac(mac: str) -> str:
    return mac.strip().upper().replace("-", ":")


def is_valid_unicast_mac(mac: str) -> bool:
    """Validate 6-octet unicast IEEE 802 MAC address (exclude zero, broadcast, and multicast)."""
    norm = normalize_mac(mac)
    parts = norm.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return False
    try:
        first_octet = int(parts[0], 16)
        all_octets = [int(p, 16) for p in parts]
    except ValueError:
        return False
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return False
    if norm.startswith("01:00:5E") or norm.startswith("33:33:"):
        return False
    # IEEE 802: bit 0 of first octet = multicast group bit
    if (first_octet & 0x01) != 0:
        return False
    return sum(all_octets) > 0


def is_locally_administered_mac(mac: str) -> bool:
    """Bitwise IEEE 802 LAA check: (first_octet & 0x02) != 0 indicates randomized/private MAC."""
    try:
        clean = normalize_mac(mac).split(":")[0]
        return (int(clean, 16) & 0x02) != 0
    except Exception:
        return False


def lookup_mac_vendor(mac: str) -> str:
    """Resolve hardware vendor via curated IoT CVE map -> Scapy full IEEE OUI DB -> LAA classification."""
    if not mac:
        return "Unregistered OUI"
    norm = normalize_mac(mac)
    prefix = norm[:8]
    if prefix in OUI_VENDOR_DB:
        return OUI_VENDOR_DB[prefix]

    if SCAPY_AVAILABLE and conf is not None and getattr(conf, "manufdb", None) is not None:
        try:
            manuf = str(conf.manufdb._get_manuf(norm) or "").strip()
            if manuf and manuf.upper().replace("-", ":") != norm and not _MAC_ONLY_RE.match(manuf):
                return manuf
        except Exception:
            pass

    if is_locally_administered_mac(norm):
        return "Private / Randomized MAC"
    return "Unregistered OUI"


def _detect_default_gateway(local_ip: str, network: Optional[ipaddress.IPv4Network]) -> str:
    """Query the true OS routing table / interface config for the active default gateway IPv4."""
    if os.name == "nt":
        try:
            route_out = subprocess.check_output(
                ["route", "print", "0.0.0.0"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            # Prefer exact default route bound to local_ip interface
            exact_pat = re.compile(
                r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+" + re.escape(local_ip) + r"\s+"
            )
            for line in route_out.splitlines():
                m = exact_pat.search(line)
                if m:
                    return m.group(1)
            # Fallback: any default route gateway falling inside the active subnet
            any_pat = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\.\d+\.\d+\.\d+")
            for line in route_out.splitlines():
                m = any_pat.search(line)
                if m and (network is None or ipaddress.IPv4Address(m.group(1)) in network):
                    return m.group(1)
        except Exception:
            pass
    else:
        try:
            out = subprocess.check_output(
                ["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            for line in out.splitlines():
                m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", line)
                if m and (network is None or ipaddress.IPv4Address(m.group(1)) in network):
                    return m.group(1)
        except Exception:
            pass
    return ""


def get_local_network_info() -> Dict[str, str]:
    """Determine active local IPv4 address, real MAC, subnet mask, and OS default gateway."""
    local_ip = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        # Offline/air-gapped fallback: pick first UP physical non-virtual IPv4 NIC
        try:
            virt_kw = ("vmware", "vmnet", "virtualbox", "vbox", "default switch", "docker", "wsl", "tailscale", "zerotier", "loopback")
            stats = psutil.net_if_stats()
            candidates: List[Tuple[int, str]] = []
            for if_name, addrs in psutil.net_if_addrs().items():
                if if_name in stats and not stats[if_name].isup:
                    continue
                is_virt = any(k in if_name.lower() for k in virt_kw)
                for a in addrs:
                    if a.family == socket.AF_INET and a.address and not a.address.startswith(("127.", "169.254.")):
                        candidates.append((1 if is_virt else 0, a.address))
            if candidates:
                candidates.sort()
                local_ip = candidates[0][1]
        except Exception:
            pass
        if local_ip == "127.0.0.1":
            try:
                local_ip = socket.gethostbyname(socket.gethostname())
            except Exception:
                pass

    netmask = "255.255.255.0"
    local_mac = ""
    if local_ip and local_ip != "127.0.0.1":
        try:
            for _iface, addrs in psutil.net_if_addrs().items():
                ipv4_addrs = [a for a in addrs if a.family == socket.AF_INET and a.address == local_ip]
                if ipv4_addrs:
                    if ipv4_addrs[0].netmask:
                        netmask = ipv4_addrs[0].netmask
                    af_link = getattr(psutil, "AF_LINK", None)
                    for a in addrs:
                        if af_link is not None and a.family == af_link and is_valid_unicast_mac(a.address):
                            local_mac = normalize_mac(a.address)
                            break
                    break
        except Exception:
            pass

    net: Optional[ipaddress.IPv4Network] = None
    if local_ip and local_ip != "127.0.0.1":
        try:
            net = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
            subnet = str(net)
        except Exception:
            parts = local_ip.split(".")
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            net = ipaddress.IPv4Network(subnet, strict=False)
    else:
        subnet = "127.0.0.0/8"

    gateway = _detect_default_gateway(local_ip, net) if net is not None else ""
    return {"local_ip": local_ip, "local_mac": local_mac, "subnet": subnet, "gateway": gateway}


class DeviceDiscoveryEngine:
    """Non-disruptive network asset discovery and stealth host profiler."""

    def __init__(self, port_timeout: float = 0.35):
        self.port_timeout = float(os.getenv("SCAN_TIMEOUT", port_timeout))
        self.fingerbank_key = os.getenv("FINGERBANK_API_KEY", "").strip()

    def harvest_arp_cache(self, target_net: Optional[ipaddress.IPv4Network] = None) -> List[Dict[str, str]]:
        """Passive OS ARP cache harvesting filtered strictly to valid unicast MACs in the target subnet."""
        hosts: List[Dict[str, str]] = []
        seen: set[str] = set()
        try:
            output = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F:-]{17})")
            for ip, mac in pattern.findall(output):
                mac_norm = normalize_mac(mac)
                if not is_valid_unicast_mac(mac_norm):
                    continue
                try:
                    ip_obj = ipaddress.IPv4Address(ip)
                    if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_unspecified:
                        continue
                    if target_net is not None:
                        if ip_obj not in target_net:
                            continue
                        if target_net.prefixlen < 31 and ip_obj in (target_net.network_address, target_net.broadcast_address):
                            continue
                except ValueError:
                    continue
                if ip not in seen:
                    seen.add(ip)
                    hosts.append({"ip": ip, "mac": mac_norm})
        except Exception:
            pass
        return hosts

    def scapy_arp_sweep(self, sweep_cidr: str, target_net: Optional[ipaddress.IPv4Network] = None) -> List[Dict[str, str]]:
        """Active RFC-826 ARP broadcast sweep via Scapy (graceful fallback if unprivileged)."""
        if not SCAPY_AVAILABLE:
            return []
        discovered: List[Dict[str, str]] = []
        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=sweep_cidr)
            answered, _ = srp(packet, timeout=1.5, verbose=False)
            for _, rcv in answered:
                ip = str(rcv.psrc).strip()
                mac_norm = normalize_mac(str(rcv.hwsrc))
                if not is_valid_unicast_mac(mac_norm):
                    continue
                if target_net is not None:
                    try:
                        ip_obj = ipaddress.IPv4Address(ip)
                        if ip_obj not in target_net:
                            continue
                    except ValueError:
                        continue
                discovered.append({"ip": ip, "mac": mac_norm})
        except Exception:
            pass
        return discovered

    def _windows_sendarp_ip(self, ip: str) -> Optional[str]:
        """Query native Windows iphlpapi.SendARP for a single IPv4 host (returns MAC or None)."""
        if os.name != "nt":
            return None
        try:
            iphlpapi = ctypes.windll.iphlpapi
            inet_addr = ctypes.windll.ws2_32.inet_addr
            dst_ip = inet_addr(ip.encode("ascii"))
            mac_buf = (ctypes.c_ubyte * 6)()
            mac_len = ctypes.c_ulong(6)
            res = iphlpapi.SendARP(dst_ip, 0, ctypes.byref(mac_buf), ctypes.byref(mac_len))
            if res == 0 and mac_len.value == 6:
                mac = ":".join(f"{b:02X}" for b in mac_buf[:6])
                if is_valid_unicast_mac(mac):
                    return mac
        except Exception:
            pass
        return None

    def windows_sendarp_sweep(self, sweep_net: ipaddress.IPv4Network) -> List[Dict[str, str]]:
        """Fast concurrent native Windows SendARP sweep (works without Npcap or admin elevation)."""
        if os.name != "nt":
            return []
        hosts_to_probe = [str(h) for h in sweep_net.hosts()]
        discovered: List[Dict[str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=128) as pool:
            for ip, mac in zip(hosts_to_probe, pool.map(self._windows_sendarp_ip, hosts_to_probe)):
                if mac:
                    discovered.append({"ip": ip, "mac": mac})
        return discovered

    def scan_ports(self, ip: str) -> List[int]:
        """Non-blocking concurrent TCP connect scan across all 15 diagnostic ports within a single 0.35s window."""
        sockets_map: Dict[socket.socket, int] = {}
        open_ports: List[int] = []
        in_progress = (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK, 10035, 10036)
        try:
            for port in DIAGNOSTIC_PORTS:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                try:
                    err = s.connect_ex((ip, port))
                    if err == 0:
                        open_ports.append(port)
                        s.close()
                    elif err in in_progress:
                        sockets_map[s] = port
                    else:
                        s.close()
                except Exception:
                    s.close()

            # Single select wait bounded strictly by self.port_timeout
            if sockets_map:
                import time as _t
                end_t = _t.monotonic() + self.port_timeout
                while sockets_map:
                    rem = end_t - _t.monotonic()
                    if rem <= 0:
                        break
                    _, writable, _ = select.select([], list(sockets_map.keys()), [], rem)
                    if not writable:
                        break
                    for s in writable:
                        port = sockets_map.pop(s)
                        try:
                            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                                open_ports.append(port)
                        except Exception:
                            pass
                        finally:
                            s.close()
        finally:
            for s in list(sockets_map.keys()):
                try:
                    s.close()
                except Exception:
                    pass
        return sorted(open_ports)

    def _nbstat_name(self, ip: str, timeout: float = 0.35) -> str:
        """Query Windows NetBIOS Node Status (UDP 137) for fast LAN hostname resolution."""
        pkt = (
            b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + b"\x20"
            + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            + b"\x00\x00\x21\x00\x01"
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(pkt, (ip, 137))
            data, _ = sock.recvfrom(1024)
            n = data[56] if len(data) > 56 else 0
            for i in range(n):
                off = 57 + i * 18
                if off + 18 <= len(data):
                    name = data[off:off + 15].decode("ascii", "ignore").strip()
                    suffix = data[off + 15]
                    flags = struct.unpack("!H", data[off + 16:off + 18])[0]
                    if suffix == 0x00 and not (flags & 0x8000) and name:
                        return name
        except Exception:
            pass
        finally:
            sock.close()
        return ""

    def _load_deploy_hostnames(self) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Read verified hostnames from the Deployment Hub Clients/*.json and cached LAN Deploy hosts."""
        base_dir = Path(__file__).resolve().parents[2]
        data_dir = base_dir / "data"
        hub_names: Dict[str, str] = {}
        known_names: Dict[str, str] = {}

        hub_dir: Optional[Path] = None
        settings_file = data_dir / "lan_deploy_settings.json"
        if settings_file.exists():
            try:
                cfg = json.loads(settings_file.read_text(encoding="utf-8-sig"))
                if cfg.get("hub_dir"):
                    hub_dir = Path(str(cfg["hub_dir"]))
            except Exception:
                pass
        if hub_dir is None and Path("D:/DeployShare").exists():
            hub_dir = Path("D:/DeployShare")

        if hub_dir and hub_dir.exists():
            clients_dir = hub_dir / "Clients"
            if clients_dir.exists():
                for p in sorted(clients_dir.glob("*.json")):
                    try:
                        raw = p.read_text(encoding="utf-8-sig", errors="replace").strip()
                        if not raw:
                            continue
                        obj = json.loads(raw)
                        ip = str(obj.get("IP") or obj.get("ip") or "").strip()
                        name = str(obj.get("ComputerName") or obj.get("hostname") or p.stem).strip()
                        if ip and name and not re.match(r"^PC-\d+$", name, re.I) and name.lower() != "host.docker.internal":
                            hub_names[ip] = name
                    except Exception:
                        continue

        kh_file = data_dir / "lan_deploy_known_hosts.json"
        if kh_file.exists():
            try:
                kh = json.loads(kh_file.read_text(encoding="utf-8-sig"))
                if isinstance(kh, dict):
                    for ip, item in kh.items():
                        nm = str((item or {}).get("hostname") or "").strip()
                        if nm and not re.match(r"^PC-\d+$", nm, re.I) and nm.lower() != "host.docker.internal":
                            known_names[str(ip)] = nm
            except Exception:
                pass

        return hub_names, known_names

    def _http_banner_name(self, ip: str, timeout: float = 0.45) -> str:
        """Read non-generic product/appliance name from local HTTP port 80 if available."""
        try:
            r = requests.get(f"http://{ip}", timeout=timeout, allow_redirects=True)
            m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
            if m:
                title = re.sub(r"\s+", " ", m.group(1)).strip()
                generic_titles = ("login", "home", "index", "document", "error", "loading", "loading...", "welcome to nginx!", "welcome to nginx", "404", "403", "redirecting")
                if title and len(title) <= 42 and title.lower() not in generic_titles and not title.lower().startswith("loading"):
                    return title
            srv = (r.headers.get("Server") or "").split("/")[0].split()[0].strip()
            if srv and srv.lower() not in ("nginx", "apache", "lighttpd", "mini_httpd", "microsoft-httpapi", "iis"):
                return srv
        except Exception:
            pass
        return ""

    def resolve_hostname(
        self,
        ip: str,
        local_ip: str = "",
        hub_names: Optional[Dict[str, str]] = None,
        known_names: Optional[Dict[str, str]] = None,
        ports: Optional[List[int]] = None,
    ) -> str:
        """Resolve real hostnames via local name, NetBIOS 137, Deployment Hub, 5.6s Windows PTR, and HTTP banner."""
        if local_ip and ip == local_ip:
            try:
                return f"{socket.gethostname()} (This Host)"
            except Exception:
                pass

        nb_name = self._nbstat_name(ip, timeout=0.45)
        if nb_name:
            return nb_name

        if hub_names and hub_names.get(ip):
            return hub_names[ip]

        result: List[str] = []

        def _lookup():
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                if host and host.lower() != "host.docker.internal":
                    result.append(host)
            except Exception:
                pass

        t = threading.Thread(target=_lookup, daemon=True)
        t.start()
        t.join(timeout=5.6)
        if result:
            return result[0]

        if known_names and known_names.get(ip):
            return known_names[ip]

        if ports and 80 in ports:
            http_name = self._http_banner_name(ip, timeout=0.45)
            if http_name:
                return http_name

        return ""

    def fingerbank_lookup(self, mac: str) -> Optional[Dict[str, Any]]:
        if not self.fingerbank_key or not mac:
            return None
        try:
            resp = requests.get(
                "https://api.fingerbank.org/api/v2/combinations/interrogate",
                params={"key": self.fingerbank_key, "mac": mac},
                timeout=3,
            )
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "device_name": data.get("device_name") or data.get("device", {}).get("name", ""),
                    "score": data.get("score", 0),
                }
        except Exception:
            pass
        return None

    def probe_service_banners(self, ip: str, ports: List[int]) -> Tuple[Dict[str, str], Dict[str, Any]]:
        """Non-blocking lightweight banner & TLS certificate check across already-open ports."""
        banners: Dict[str, str] = {}
        tls_info: Dict[str, Any] = {}
        pset = set(ports or [])

        if 22 in pset:
            try:
                with socket.create_connection((ip, 22), timeout=0.4) as s:
                    s.settimeout(0.4)
                    raw = s.recv(160).decode("utf-8", "ignore").strip()
                    if raw:
                        banners["22/ssh"] = raw.splitlines()[0][:80]
            except Exception:
                pass

        for hp in (80, 8080):
            if hp in pset:
                try:
                    r = requests.head(f"http://{ip}:{hp}", timeout=0.4, allow_redirects=False)
                    srv = (r.headers.get("Server") or "").strip()
                    if srv:
                        banners[f"{hp}/http"] = srv[:80]
                    elif r.headers.get("WWW-Authenticate"):
                        banners[f"{hp}/http"] = f"Auth ({r.headers['WWW-Authenticate'][:48]})"
                except Exception:
                    pass

        if 554 in pset:
            try:
                with socket.create_connection((ip, 554), timeout=0.4) as s:
                    s.settimeout(0.4)
                    s.sendall(f"OPTIONS rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
                    resp = s.recv(512).decode("utf-8", "ignore")
                    first = resp.splitlines()[0] if resp else ""
                    m_srv = re.search(r"(?im)^Server:\s*(.+)$", resp)
                    if m_srv:
                        banners["554/rtsp"] = f"{m_srv.group(1).strip()[:50]} ({'200 OK Open' if '200' in first else first[:24]})"
                    elif "200 OK" in first:
                        banners["554/rtsp"] = "RTSP 200 OK (Unauthenticated)"
            except Exception:
                pass

        for tp in (443, 8443):
            if tp in pset:
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with socket.create_connection((ip, tp), timeout=0.5) as raw_sock:
                        with ctx.wrap_socket(raw_sock, server_hostname=ip) as ssock:
                            der = ssock.getpeercert(binary_form=True)
                            if der:
                                from cryptography import x509  # type: ignore
                                cert = x509.load_der_x509_certificate(der)
                                subj = cert.subject.rfc4514_string()
                                iss = cert.issuer.rfc4514_string()
                                try:
                                    exp_dt = cert.not_valid_after_utc
                                except AttributeError:
                                    exp_dt = cert.not_valid_after.replace(tzinfo=timezone.utc)
                                days_left = int((exp_dt - datetime.now(timezone.utc)).days)
                                tls_info = {
                                    "port": tp,
                                    "subject": subj[:80],
                                    "issuer": iss[:80],
                                    "self_signed": subj == iss,
                                    "not_after": exp_dt.strftime("%Y-%m-%d"),
                                    "days_remaining": days_left,
                                    "expired": days_left < 0,
                                }
                                banners[f"{tp}/tls"] = f"CN={subj[:36]} ({'EXPIRED' if days_left < 0 else f'{days_left}d'})"
                                break
                except Exception:
                    pass

        return banners, tls_info

    def infer_category(
        self,
        vendor: str,
        ports: List[int],
        ip: str,
        gateway: str,
        local_ip: str = "",
        hostname: str = "",
        is_hub_client: bool = False,
    ) -> Tuple[str, int]:
        """Infer device category and identification confidence (0-100%) without misclassifying hosts."""
        v = vendor.lower()
        h = (hostname or "").lower()
        pset = set(ports)

        if gateway and ip == gateway:
            return "Router / Gateway", 95
        if local_ip and ip == local_ip:
            return "Workstation / PC", 98
        if any(k in v for k in ("cisco", "ubiquiti", "tp-link", "mikrotik", "netgear", "juniper", "aruba")):
            return "Router / Gateway", 92

        camera_vendors = ("dahua", "hikvision", "cp plus", "axis", "bosch", "reolink", "amcrest", "hanwha")
        workstation_vendors = (
            "intel", "vmware", "virtualbox", "dell", "hewlett", "hp inc", "lenovo",
            "microsoft", "realtek", "asus", "acer", "gigabyte", "micro-star", "msi", "jwipc",
        )
        workstation_host_prefixes = ("desktop-", "laptop-", "win-", "workstation")
        is_workstation_vendor = any(k in v for k in workstation_vendors)
        is_workstation_ports = bool(pset & {139, 445, 3389, 5985})
        is_workstation_name = is_hub_client or any(h.startswith(p) for p in workstation_host_prefixes)

        if any(k in v for k in camera_vendors):
            return "IP Camera", 90
        if bool(pset & {554, 8899, 34567, 37777, 37810, 25001}) and not is_workstation_vendor and not is_workstation_ports:
            return "IP Camera", 88
        if is_workstation_vendor or is_workstation_ports or is_workstation_name or 22 in pset:
            return "Workstation / PC", 86
        if 8000 in pset:
            return "IP Camera", 78
        if 631 in pset or 9100 in pset or any(k in v for k in ("epson", "canon", "brother", "xerox", "ricoh", "lexmark")):
            return "Network Printer", 85
        if any(k in v for k in ("espressif", "raspberry", "arduino", "tuya", "shelly")):
            return "IoT Sensor", 84
        if any(k in v for k in ("samsung", "lg electronics", "sony", "roku")) and (80 in pset or 443 in pset or 8008 in pset):
            return "Smart TV", 80
        if any(k in v for k in ("apple", "xiaomi", "oneplus", "realme", "vivo", "oppo", "huawei", "google", "motorola")):
            return "Smartphone / Mobile", 78
        if "randomized" in v or "private" in v:
            return "Mobile / Private Endpoint", 65
        return "Unidentified Host", 60

    def analyze_visibility(self, mac: str, vendor: str, ports: List[int], hostname: str) -> Tuple[str, List[str]]:
        """Heuristic stealth & covert host profiling."""
        indicators: List[str] = []
        is_random = is_locally_administered_mac(mac)
        is_silent = len(ports) == 0
        no_host = not hostname
        unknown_vendor = vendor in ("Generic Device", "Unregistered OUI", "Private / Randomized MAC")

        if is_random:
            indicators.append("Locally Administered / Randomized MAC (LAA)")
        if is_silent:
            indicators.append("Silent Host (0 open diagnostic ports)")
        if no_host:
            indicators.append("Unresolved Hostname (No PTR record)")
        if unknown_vendor and not is_random:
            indicators.append("Unregistered Hardware OUI")

        if is_random:
            status = "Randomized MAC (Private)"
        elif unknown_vendor and is_silent and no_host:
            status = "Stealth Host"
        elif unknown_vendor:
            status = "Unidentified Host"
        else:
            status = "Identified"

        return status, indicators

    @staticmethod
    def _get_secondary_local_networks(primary_net: ipaddress.IPv4Network) -> List[Tuple[ipaddress.IPv4Network, str, str]]:
        """Detect all active secondary local IPv4 subnets (Mobile Hotspot, VMware, VirtualBox, Docker, WSL, Hyper-V)."""
        found: List[Tuple[ipaddress.IPv4Network, str, str]] = []
        seen_nets = {primary_net}
        try:
            stats = psutil.net_if_stats()
            for if_name, addrs in psutil.net_if_addrs().items():
                if if_name in stats and not stats[if_name].isup:
                    continue
                if "loopback" in if_name.lower():
                    continue
                for a in addrs:
                    if a.family != socket.AF_INET or not a.address:
                        continue
                    if a.address.startswith(("127.", "169.254.")):
                        continue
                    try:
                        net = ipaddress.IPv4Network(f"{a.address}/{a.netmask or '255.255.255.0'}", strict=False)
                        if net not in seen_nets:
                            seen_nets.add(net)
                            found.append((net, a.address, if_name))
                    except Exception:
                        pass
        except Exception:
            pass
        return found

    def discover(self, target_subnet: Optional[str] = None) -> Dict[str, Any]:
        """Run full real-only discovery pipeline (no fabricated/dummy fallback hosts)."""
        net_info = get_local_network_info()
        local_ip = net_info["local_ip"]
        local_mac = net_info.get("local_mac", "")
        subnet = (target_subnet or "").strip() or net_info["subnet"]
        gateway = net_info["gateway"]

        try:
            target_net = ipaddress.IPv4Network(subnet, strict=False)
            subnet = str(target_net)
        except ValueError:
            target_net = ipaddress.IPv4Network(net_info["subnet"], strict=False)
            subnet = str(target_net)

        # Keep active L2 ARP sweep bounded to /22 max (1022 hosts); if larger, sweep local /24
        if target_net.prefixlen < 22:
            anchor = local_ip if ipaddress.IPv4Address(local_ip) in target_net else str(target_net.network_address)
            sweep_net = ipaddress.IPv4Network(f"{anchor}/24", strict=False)
        else:
            sweep_net = target_net

        hosts_map: Dict[str, Dict[str, str]] = {}

        # 1. Active Layer-2 ARP broadcast sweep (Scapy)
        scapy_hosts = self.scapy_arp_sweep(str(sweep_net), target_net=target_net)
        for h in scapy_hosts:
            hosts_map[h["ip"]] = h

        # 2. If Scapy returned no hosts (e.g., no Npcap), fall back to concurrent native Windows SendARP
        if not hosts_map and os.name == "nt":
            for h in self.windows_sendarp_sweep(sweep_net):
                hosts_map[h["ip"]] = h

        # 3. Merge OS ARP cache entries strictly within target_net, verifying on Windows via SendARP so stale offline IPs don't linger
        arp_cached = self.harvest_arp_cache(target_net=target_net)
        if os.name == "nt":
            unverified = [h for h in arp_cached if h["ip"] not in hosts_map]
            if unverified:
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    macs = list(pool.map(lambda item: self._windows_sendarp_ip(item["ip"]), unverified))
                for item, verified_mac in zip(unverified, macs):
                    if verified_mac:
                        hosts_map[item["ip"]] = {"ip": item["ip"], "mac": verified_mac}
        else:
            for h in arp_cached:
                if h["ip"] not in hosts_map:
                    hosts_map[h["ip"]] = h

        # 4. Include the local Host PC if it belongs to target_net and was missed by loopback ARP
        if local_ip and local_ip != "127.0.0.1" and local_mac:
            try:
                if ipaddress.IPv4Address(local_ip) in target_net and local_ip not in hosts_map:
                    hosts_map[local_ip] = {"ip": local_ip, "mac": local_mac}
            except ValueError:
                pass

        # 5. Also discover active secondary local networks (Mobile Hotspot, VMware, VirtualBox, Docker, WSL, Hyper-V)
        secondary_sources: Dict[str, str] = {}
        if not (target_subnet or "").strip():
            for sec_net, sec_ip, if_name in self._get_secondary_local_networks(target_net):
                sec_sweep = (
                    ipaddress.IPv4Network(f"{sec_ip}/24", strict=False)
                    if sec_net.prefixlen < 22
                    else sec_net
                )
                label = (
                    f"Mobile Hotspot ({sec_ip})"
                    if sec_ip.startswith("192.168.137.")
                    else f"{if_name} ({sec_ip})"
                )
                for h in self.scapy_arp_sweep(str(sec_sweep), target_net=sec_net):
                    if h["ip"] != sec_ip:
                        hosts_map[h["ip"]] = h
                        secondary_sources[h["ip"]] = label
                for h in self.harvest_arp_cache(target_net=sec_net):
                    if h["ip"] != sec_ip and h["ip"] not in hosts_map:
                        hosts_map[h["ip"]] = h
                        secondary_sources[h["ip"]] = label

        raw_list = list(hosts_map.values())
        hub_names, known_names = self._load_deploy_hostnames()

        def enrich(item: Dict[str, str]) -> Dict[str, Any]:
            ip = item["ip"]
            mac = item["mac"]
            ports = self.scan_ports(ip)
            vendor = lookup_mac_vendor(mac)
            hostname = self.resolve_hostname(
                ip,
                local_ip=local_ip,
                hub_names=hub_names,
                known_names=known_names,
                ports=ports,
            )
            fb = self.fingerbank_lookup(mac)
            if fb and fb.get("device_name"):
                category = fb["device_name"]
                confidence = int(fb.get("score") or 85)
            else:
                category, confidence = self.infer_category(
                    vendor,
                    ports,
                    ip,
                    gateway,
                    local_ip=local_ip,
                    hostname=hostname,
                    is_hub_client=bool(hub_names and ip in hub_names),
                )

            service_banners, tls_info = self.probe_service_banners(ip, ports) if ports else ({}, {})
            vis_status, vis_indicators = self.analyze_visibility(mac, vendor, ports, hostname)
            sec_label = secondary_sources.get(ip)
            conn_label = sec_label if sec_label else (f"Gateway ({gateway})" if gateway else "Local LAN")
            return {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname or "Unresolved",
                "category": category,
                "confidence": confidence,
                "open_ports": ports,
                "service_banners": service_banners,
                "tls_info": tls_info,
                "vlan": "VLAN 10",
                "connected_to": conn_label,
                "visibility_status": vis_status,
                "stealth_indicators": vis_indicators,
                "is_stealth": vis_status in ("Stealth Host", "Randomized MAC (Private)"),
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(100, max(32, len(raw_list)))) as pool:
            devices = list(pool.map(enrich, raw_list))

        devices.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".") if x.isdigit()))
        return {
            "subnet": subnet,
            "gateway": gateway,
            "local_ip": local_ip,
            "devices": devices,
        }

    def trace_l3_uplink(self, target: str = "8.8.8.8", max_hops: int = 4) -> List[Dict[str, Any]]:
        """
        Probe real upstream Layer-3 router hops beyond the local L2 broadcast domain.
        Returns real ICMP TTL-exceeded responders (or timed-out hop markers); never fabricates IPs.
        """
        hops: List[Dict[str, Any]] = []
        cmd = (
            ["tracert", "-d", "-h", str(max_hops), "-w", "350", target]
            if os.name == "nt"
            else ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target]
        )
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=5)
            ip_re = re.compile(r"^\s*(\d+)\s+.*?(\d+\.\d+\.\d+\.\d+)\s*$")
            rtt_re = re.compile(r"(<?\d+(?:\.\d+)?\s*ms)")
            hop_line_re = re.compile(r"^\s*(\d+)\s+\*")
            for line in out.splitlines():
                m_ip = ip_re.match(line)
                if m_ip:
                    hop_no = int(m_ip.group(1))
                    hop_ip = m_ip.group(2)
                    if hop_ip == target and hop_no == 0:
                        continue
                    rtts = rtt_re.findall(line)
                    hops.append({
                        "hop": hop_no,
                        "ip": hop_ip,
                        "rtt": rtts[0] if rtts else "OK",
                        "reachable": True,
                    })
                    if hop_ip == target:
                        break
                elif hop_line_re.match(line):
                    hop_no = int(hop_line_re.match(line).group(1))
                    hops.append({
                        "hop": hop_no,
                        "ip": "*",
                        "rtt": "Timeout",
                        "reachable": False,
                    })
        except Exception:
            pass
        return hops[:max_hops]
