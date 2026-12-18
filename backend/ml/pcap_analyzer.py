"""
Dynamic Malware & PCAP Traffic Analyzer
=======================================
Supports:
  1. Parsing uploaded .pcap / .pcapng files via Scapy (rdpcap)
  2. Live interface packet sniffing via Scapy (sniff)
  3. Controlled attack / malware flow simulation (Mirai Botnet, Port Scan, DoS, Brute Force)
Feeds extracted per-device 12-feature vectors into the Dual-Layer ML Funnel.
"""

from collections import defaultdict
import ipaddress
from pathlib import Path
import socket
import sys
from typing import Dict, Any, List, Optional
import time
import uuid
import numpy as np
import psutil

from scapy.layers.dns import DNS  # type: ignore
from scapy.layers.inet import IP, TCP, UDP  # type: ignore
from scapy.sendrecv import sniff  # type: ignore
from scapy.utils import rdpcap, wrpcap  # type: ignore

from backend.ml.feature_extractor import MLFeatureVector, extract_features_from_raw_stats
from backend.ml.dual_layer_funnel import DualLayerMLFunnel


def list_capture_interfaces(preferred_subnet: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return active IPv4 host interfaces mapped to Scapy capture names & CIDRs."""
    if not preferred_subnet:
        try:
            from backend.core.discovery import get_local_network_info
            preferred_subnet = get_local_network_info().get("subnet")
        except Exception:
            preferred_subnet = None

    win_desc: Dict[str, str] = {}
    if sys.platform.startswith("win"):
        try:
            from scapy.arch.windows import get_windows_if_list  # type: ignore
            for item in get_windows_if_list():
                nm = item.get("name")
                if nm:
                    win_desc[nm] = item.get("description") or nm
        except Exception:
            pass

    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    items: List[Dict[str, Any]] = []

    for if_name, addr_list in addrs.items():
        st = stats.get(if_name)
        if st and not st.isup:
            continue
        for a in addr_list:
            if a.family != socket.AF_INET or not a.address:
                continue
            ip = a.address
            if ip.startswith("127.") or ip.startswith("169.254."):
                continue
            mask = a.netmask or "255.255.255.0"
            try:
                net = str(ipaddress.IPv4Interface(f"{ip}/{mask}").network)
            except Exception:
                net = f"{ip}/24"
            is_primary = bool(preferred_subnet and net == preferred_subnet)
            # Deprioritize virtual/tunnel switches across Windows/Linux/macOS unless matching the OS primary route
            low_if = if_name.lower()
            virt_tokens = (
                "vmware", "vmnet", "virtualbox", "vbox", "default switch", "docker",
                "br-", "veth", "wsl", "tailscale", "zerotier", "npcap loopback",
                "hyper-v", "vethernet", "utun",
            )
            is_virtual_only = any(t in low_if for t in virt_tokens) and not is_primary
            items.append({
                "iface": if_name,
                "description": win_desc.get(if_name, if_name),
                "ip": ip,
                "subnet": net,
                "is_primary": is_primary,
                "_sort": (0 if is_primary else (2 if is_virtual_only else 1), net),
            })

    items.sort(key=lambda x: x["_sort"])
    for x in items:
        x.pop("_sort", None)
    return items


def _aggregate_scapy_packets(packets) -> Dict[str, Dict[str, Any]]:
    """Aggregate Scapy packets by source IP while distinguishing client requests from server replies."""
    WELL_KNOWN_SVC_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 554, 993, 995, 3306, 3389, 5985, 8000, 8080, 8443}
    DISCOVERY_UDP_PORTS = {67, 68, 123, 137, 138, 1900, 3702, 5353, 5355}
    stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "pkts_out": 0,
            "pkts_in": 0,
            "bytes_out": 0,
            "bytes_in": 0,
            "packet_sizes": [],
            "dest_ips": set(),
            "dest_ports": set(),
            "unique_flows": set(),
            "initiator_events": 0,
            "tcp_count": 0,
            "udp_count": 0,
            "dns_count": 0,
            "timestamps": [],
        }
    )
    seen_client_flows = set()

    for pkt in packets:
        if IP not in pkt:
            continue
        src = pkt[IP].src
        dst = pkt[IP].dst
        length = len(pkt)
        ts = float(getattr(pkt, "time", time.time()))
        is_multicast_dst = (
            dst == "255.255.255.255"
            or dst.endswith(".255")
            or dst.startswith("224.")
            or dst.startswith("239.")
        )

        s = stats[src]
        s["pkts_out"] += 1
        s["bytes_out"] += length
        s["packet_sizes"].append(length)
        s["timestamps"].append(ts)

        d = stats[dst]
        d["pkts_in"] += 1
        d["bytes_in"] += length

        is_server_reply = False
        is_discovery = is_multicast_dst
        if TCP in pkt:
            s["tcp_count"] += 1
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags) if pkt[TCP].flags is not None else 0
            # Explicit well-known service port replying to an ephemeral client port
            if sport in WELL_KNOWN_SVC_PORTS and dport >= 1024:
                is_server_reply = True
            elif (dst, src, dport, sport) in seen_client_flows and not ((flags & 0x02) and not (flags & 0x10)):
                is_server_reply = True

            is_new_tcp_conn = (
                (src, dst, sport, dport) not in seen_client_flows
                or ((flags & 0x02) and not (flags & 0x10))
            )
            if not is_server_reply:
                seen_client_flows.add((src, dst, sport, dport))
                s["dest_ips"].add(dst)
                s["dest_ports"].add(dport)
                s["unique_flows"].add((dst, dport))
                if is_new_tcp_conn:
                    s["initiator_events"] += 1
        elif UDP in pkt:
            s["udp_count"] += 1
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
            if dport in DISCOVERY_UDP_PORTS or sport in DISCOVERY_UDP_PORTS:
                is_discovery = True
            if (dst, src, dport, sport) in seen_client_flows or (sport in WELL_KNOWN_SVC_PORTS and dport >= 1024):
                is_server_reply = True
            elif is_discovery:
                # Track unique discovery services without inflating per-packet outbound C2/scan connections
                s["dest_ips"].add(dst)
                s["dest_ports"].add(dport)
                s["unique_flows"].add((dst, dport))
            else:
                seen_client_flows.add((src, dst, sport, dport))
                s["dest_ips"].add(dst)
                s["dest_ports"].add(dport)
                s["unique_flows"].add((dst, dport))
                s["initiator_events"] += 1
        else:
            if not is_discovery:
                s["dest_ips"].add(dst)
                s["initiator_events"] += 1

        if DNS in pkt:
            # Count true DNS queries (port 53), excluding mDNS (5353) and LLMNR (5355) local announcements
            is_std_dns = (
                (UDP in pkt and int(pkt[UDP].dport) == 53)
                or (TCP in pkt and int(pkt[TCP].dport) == 53)
            )
            if is_std_dns and getattr(pkt[DNS], "qr", 0) == 0:
                s["dns_count"] += 1

    return stats


def analyze_pcap_file(
    pcap_path: str,
    funnel: DualLayerMLFunnel,
    device_categories: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Read a PCAP/PCAPNG file and run Dual-Layer ML malware detection per source host."""
    try:
        with open(pcap_path, "rb") as fh:
            packets = rdpcap(fh)
    except Exception as exc:
        return {
            "status": "parse_error",
            "error": str(exc),
            "total_packets": 0,
            "hosts_analyzed": 0,
            "results": [],
        }
    if not packets:
        return {"status": "empty", "total_packets": 0, "hosts_analyzed": 0, "results": []}

    stats_by_ip = _aggregate_scapy_packets(packets)
    results: List[Dict[str, Any]] = []

    for ip, raw in stats_by_ip.items():
        if raw["pkts_out"] == 0:
            continue
        # Skip pure responder servers that never initiated outbound probes when client initiators exist
        if raw["initiator_events"] == 0 and any(r["initiator_events"] > 0 for r in stats_by_ip.values()):
            continue
        timestamps = raw["timestamps"]
        duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 10.0
        duration = max(duration, 2.0)

        vec = extract_features_from_raw_stats(raw, window_seconds=duration)
        category = (device_categories or {}).get(ip, "IoT Sensor")
        analysis = funnel.analyze_device_traffic(ip, category, vec, source="flow_window")
        analysis["packets_observed"] = raw["pkts_out"]
        analysis["window_seconds"] = round(duration, 2)
        results.append(analysis)

    results.sort(key=lambda x: (x["behavioral_risk_score"], x.get("packets_observed", 0)), reverse=True)
    tl = _summarize_packets_timeline(packets, window_seconds=10.0)
    return {
        "status": "ok",
        "total_packets": len(packets),
        "hosts_analyzed": len(results),
        "timeline": tl["timeline"],
        "protocols": tl["protocols"],
        "results": results,
    }


def _summarize_packets_timeline(packets, window_seconds: float = 5.0) -> Dict[str, Any]:
    """Build a per-second packet/KB timeline and protocol breakdown from real Scapy packets."""
    proto_counts = {"TCP": 0, "UDP": 0, "DNS": 0, "Other": 0}
    if not packets:
        return {"timeline": [], "protocols": proto_counts}

    times = [float(getattr(p, "time", 0.0)) for p in packets]
    t_min = min(times)
    t_span = max(max(times) - t_min, 1.0)
    buckets_n = max(5, min(12, int(round(max(t_span, window_seconds)))))
    step = t_span / buckets_n if t_span > 0 else 1.0
    bins = [{"label": f"{i}s", "packets": 0, "kb": 0.0} for i in range(buckets_n)]

    for p, ts in zip(packets, times):
        idx = min(buckets_n - 1, max(0, int((ts - t_min) / max(step, 0.001))))
        bins[idx]["packets"] += 1
        bins[idx]["kb"] += len(p) / 1024.0
        if DNS in p:
            proto_counts["DNS"] += 1
        elif TCP in p:
            proto_counts["TCP"] += 1
        elif UDP in p:
            proto_counts["UDP"] += 1
        else:
            proto_counts["Other"] += 1

    for b in bins:
        b["kb"] = round(b["kb"], 2)
    return {"timeline": bins, "protocols": proto_counts}


def _save_capture_pcap(packets, max_files: int = 10) -> Optional[str]:
    """Persist a live packet capture to data/captures/<id>.pcap for Wireshark export."""
    if not packets:
        return None
    cap_dir = Path(__file__).resolve().parents[2] / "data" / "captures"
    cap_dir.mkdir(parents=True, exist_ok=True)
    cap_id = f"cap_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    out_path = cap_dir / f"{cap_id}.pcap"
    wrpcap(str(out_path), packets)
    # Keep capture storage bounded on disk
    old_files = sorted(cap_dir.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)
    for stale in old_files[max_files:]:
        try:
            stale.unlink()
        except OSError:
            pass
    return cap_id


def capture_live_traffic(
    funnel: DualLayerMLFunnel,
    duration_seconds: int = 5,
    iface: Optional[str] = None,
    device_categories: Optional[Dict[str, str]] = None,
    preferred_subnet: Optional[str] = None,
    target_ip: Optional[str] = None,
    save_pcap: bool = True,
) -> Dict[str, Any]:
    """Capture live packets on the selected/primary LAN network interface and classify hosts."""
    from scapy.config import conf  # type: ignore

    ifaces = list_capture_interfaces(preferred_subnet)
    chosen_meta = None
    if iface:
        chosen_meta = next((x for x in ifaces if x["iface"] == iface or x["subnet"] == iface), None)
    elif ifaces:
        chosen_meta = ifaces[0]
        iface = chosen_meta["iface"]

    chosen_iface_name = chosen_meta["iface"] if chosen_meta else (iface or str(conf.iface))
    chosen_subnet = chosen_meta["subnet"] if chosen_meta else (preferred_subnet or "Auto")
    clean_target = (target_ip or "").strip() or None

    try:
        packets = sniff(timeout=duration_seconds, iface=iface, store=True)
    except Exception as exc:
        try:
            # Fallback to Layer-3 raw socket sniff if WinPcap/Npcap L2 promiscuous fails
            conf.L3socket
            packets = sniff(timeout=duration_seconds, iface=iface, opened_socket=conf.L3socket(), store=True)
        except Exception as exc2:
            return {
                "status": "capture_unavailable",
                "captured_interface": chosen_iface_name,
                "captured_subnet": chosen_subnet,
                "target_ip": clean_target,
                "error": f"{exc} (L3 fallback: {exc2})",
                "total_packets": 0,
                "hosts_analyzed": 0,
                "results": [],
            }

    if clean_target:
        packets = [p for p in packets if IP in p and (p[IP].src == clean_target or p[IP].dst == clean_target)]

    cap_id = _save_capture_pcap(packets) if save_pcap else None
    stats_by_ip = _aggregate_scapy_packets(packets)
    results: List[Dict[str, Any]] = []

    for ip, raw in stats_by_ip.items():
        if clean_target and ip != clean_target:
            continue
        if raw["pkts_out"] < 1:
            continue
        if not clean_target and raw["initiator_events"] == 0 and any(r["initiator_events"] > 0 for r in stats_by_ip.values()):
            continue
        vec = extract_features_from_raw_stats(raw, window_seconds=float(duration_seconds))
        category = (device_categories or {}).get(ip, "Workstation / PC")
        analysis = funnel.analyze_device_traffic(ip, category, vec, source="flow_window")
        analysis["packets_observed"] = raw["pkts_out"]
        analysis["window_seconds"] = duration_seconds
        results.append(analysis)

    results.sort(key=lambda x: (x["behavioral_risk_score"], x.get("packets_observed", 0)), reverse=True)
    tl = _summarize_packets_timeline(packets, window_seconds=float(duration_seconds))
    return {
        "status": "ok" if results else "no_traffic",
        "captured_interface": chosen_iface_name,
        "captured_subnet": chosen_subnet,
        "target_ip": clean_target,
        "capture_id": cap_id,
        "pcap_download_url": f"/api/ml/captures/{cap_id}/download" if cap_id else None,
        "total_packets": len(packets),
        "hosts_analyzed": len(results),
        "timeline": tl["timeline"],
        "protocols": tl["protocols"],
        "results": results,
    }


def simulate_attack_traffic(
    ip: str,
    category: str,
    attack_profile: str,
    funnel: DualLayerMLFunnel,
) -> Dict[str, Any]:
    """
    Generate realistic behavioral telemetry scaled by device category for a specified
    attack profile and evaluate it through the live trained Dual-Layer ML Funnel.
    """
    rng = np.random.default_rng()
    profile = attack_profile.upper()
    cat_scale = {
        "Router / Gateway": 1.25,
        "Workstation / PC": 1.1,
        "Smart TV": 0.95,
        "IP Camera": 0.85,
        "IoT Sensor": 0.72,
    }.get(category, 0.9)
    jitter = float(rng.uniform(0.88, 1.14))
    mult = cat_scale * jitter

    if profile == "BOTNET_C2_MIRAI":
        pkts_m = float(round(7800.0 * mult, 1))
        vec = MLFeatureVector(
            packets_per_min=pkts_m,
            packets_per_sec=round(pkts_m / 60.0, 2),
            bytes_sent_kb=round(24000.0 * mult, 1),
            bytes_recv_kb=round(4600.0 * mult, 1),
            packet_size_mean=round(float(rng.uniform(420, 560)), 1),
            packet_size_std=round(float(rng.uniform(170, 235)), 1),
            connections_per_min=round(560.0 * mult, 1),
            unique_dest_ips=int(max(32, round(62 * cat_scale * rng.uniform(0.85, 1.15)))),
            unique_dest_ports=int(max(12, round(18 * rng.uniform(0.8, 1.25)))),
            tcp_udp_ratio=2.6,
            dns_queries_rate=round(95.0 * mult, 1),
            upload_download_ratio=5.2,
        )
    elif profile == "NETWORK_SCANNING":
        pkts_m = float(round(1350.0 * mult, 1))
        vec = MLFeatureVector(
            packets_per_min=pkts_m,
            packets_per_sec=round(pkts_m / 60.0, 2),
            bytes_sent_kb=round(490.0 * mult, 1),
            bytes_recv_kb=round(125.0 * mult, 1),
            packet_size_mean=round(float(rng.uniform(62, 84)), 1),
            packet_size_std=round(float(rng.uniform(14, 28)), 1),
            connections_per_min=round(220.0 * mult, 1),
            unique_dest_ips=int(max(14, round(28 * cat_scale * rng.uniform(0.85, 1.15)))),
            unique_dest_ports=int(max(65, round(135 * cat_scale * rng.uniform(0.8, 1.2)))),
            tcp_udp_ratio=7.2,
            dns_queries_rate=round(35.0 * rng.uniform(0.75, 1.25), 1),
            upload_download_ratio=3.9,
        )
    elif profile == "DOS_DDOS":
        pkts_m = float(round(19500.0 * mult, 1))
        sent_kb = round(44000.0 * mult, 1)
        recv_kb = round(240.0 * mult, 1)
        vec = MLFeatureVector(
            packets_per_min=pkts_m,
            packets_per_sec=round(pkts_m / 60.0, 2),
            bytes_sent_kb=sent_kb,
            bytes_recv_kb=recv_kb,
            packet_size_mean=round(float(rng.uniform(720, 1180)), 1),
            packet_size_std=round(float(rng.uniform(40, 110)), 1),
            connections_per_min=round(410.0 * mult, 1),
            unique_dest_ips=int(rng.integers(2, 5)),
            unique_dest_ports=int(rng.integers(1, 4)),
            tcp_udp_ratio=0.32,
            dns_queries_rate=4.5,
            upload_download_ratio=round(sent_kb / max(recv_kb, 1.0), 1),
        )
    elif profile == "BRUTE_FORCE":
        pkts_m = float(round(2400.0 * mult, 1))
        vec = MLFeatureVector(
            packets_per_min=pkts_m,
            packets_per_sec=round(pkts_m / 60.0, 2),
            bytes_sent_kb=round(1320.0 * mult, 1),
            bytes_recv_kb=round(760.0 * mult, 1),
            packet_size_mean=round(float(rng.uniform(135, 195)), 1),
            packet_size_std=round(float(rng.uniform(42, 72)), 1),
            connections_per_min=round(290.0 * mult, 1),
            unique_dest_ips=int(rng.integers(1, 4)),
            unique_dest_ports=int(rng.integers(1, 3)),
            tcp_udp_ratio=9.4,
            dns_queries_rate=2.5,
            upload_download_ratio=1.75,
        )
    else:  # NORMAL
        pkts_m = float(round(150.0 * cat_scale * rng.uniform(0.85, 1.15), 1))
        vec = MLFeatureVector(
            packets_per_min=pkts_m,
            packets_per_sec=round(pkts_m / 60.0, 2),
            bytes_sent_kb=round(135.0 * cat_scale, 1),
            bytes_recv_kb=round(255.0 * cat_scale, 1),
            packet_size_mean=340.0,
            packet_size_std=110.0,
            connections_per_min=round(6.0 * cat_scale, 1),
            unique_dest_ips=max(1, int(round(2.5 * cat_scale))),
            unique_dest_ports=max(2, int(round(3.0 * cat_scale))),
            tcp_udp_ratio=1.5,
            dns_queries_rate=3.0,
            upload_download_ratio=0.53,
        )

    result = funnel.analyze_device_traffic(ip, category, vec, source="flow_window", update_baseline=False)
    result["simulated_profile"] = profile
    return result
