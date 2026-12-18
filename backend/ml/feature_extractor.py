"""
Packet-to-Feature Translation Matrix
====================================
Transforms raw network packet streams, Scapy packet lists, and live traffic
observations into standardized 12-dimensional ML feature vectors across:
1. Volume Metrics: Packets/min, Packets/sec, Bytes sent/recv (KB), Packet size mean & std
2. Communication Metrics: Connections/min, Unique destination IPs, Unique destination ports
3. Behavioral Indicators: TCP/UDP ratio, DNS query rate, Upload/Download ratio
"""

from typing import Dict, Any, List
import numpy as np

FEATURE_NAMES: List[str] = [
    "packets_per_min",
    "packets_per_sec",
    "bytes_sent_kb",
    "bytes_recv_kb",
    "packet_size_mean",
    "packet_size_std",
    "connections_per_min",
    "unique_dest_ips",
    "unique_dest_ports",
    "tcp_udp_ratio",
    "dns_queries_rate",
    "upload_download_ratio",
]


class MLFeatureVector:
    """Standardized 12-feature behavioral vector for the Dual-Layer ML Funnel."""

    def __init__(
        self,
        packets_per_min: float = 350.0,
        packets_per_sec: float = 5.83,
        bytes_sent_kb: float = 1228.0,
        bytes_recv_kb: float = 491.0,
        packet_size_mean: float = 340.0,
        packet_size_std: float = 120.0,
        connections_per_min: float = 8.0,
        unique_dest_ips: int = 3,
        unique_dest_ports: int = 4,
        tcp_udp_ratio: float = 1.2,
        dns_queries_rate: float = 4.5,
        upload_download_ratio: float = 2.5,
    ):
        self.packets_per_min = float(packets_per_min)
        self.packets_per_sec = float(packets_per_sec)
        self.bytes_sent_kb = float(bytes_sent_kb)
        self.bytes_recv_kb = float(bytes_recv_kb)
        self.packet_size_mean = float(packet_size_mean)
        self.packet_size_std = float(packet_size_std)
        self.connections_per_min = float(connections_per_min)
        self.unique_dest_ips = int(unique_dest_ips)
        self.unique_dest_ports = int(unique_dest_ports)
        self.tcp_udp_ratio = float(tcp_udp_ratio)
        self.dns_queries_rate = float(dns_queries_rate)
        self.upload_download_ratio = float(upload_download_ratio)

    def to_numpy(self) -> np.ndarray:
        """Return shape (1, 12) float64 array for scikit-learn inference."""
        return np.array(
            [
                self.packets_per_min,
                self.packets_per_sec,
                self.bytes_sent_kb,
                self.bytes_recv_kb,
                self.packet_size_mean,
                self.packet_size_std,
                self.connections_per_min,
                self.unique_dest_ips,
                self.unique_dest_ports,
                self.tcp_udp_ratio,
                self.dns_queries_rate,
                self.upload_download_ratio,
            ],
            dtype=np.float64,
        ).reshape(1, -1)

    def to_flat_dict(self) -> Dict[str, float]:
        return {
            "packets_per_min": round(self.packets_per_min, 2),
            "packets_per_sec": round(self.packets_per_sec, 2),
            "bytes_sent_kb": round(self.bytes_sent_kb, 2),
            "bytes_recv_kb": round(self.bytes_recv_kb, 2),
            "packet_size_mean": round(self.packet_size_mean, 2),
            "packet_size_std": round(self.packet_size_std, 2),
            "connections_per_min": round(self.connections_per_min, 2),
            "unique_dest_ips": int(self.unique_dest_ips),
            "unique_dest_ports": int(self.unique_dest_ports),
            "tcp_udp_ratio": round(self.tcp_udp_ratio, 2),
            "dns_queries_rate": round(self.dns_queries_rate, 2),
            "upload_download_ratio": round(self.upload_download_ratio, 2),
        }

    def to_grouped_dict(self) -> Dict[str, Any]:
        return {
            "volume_metrics": {
                "packets_per_min": round(self.packets_per_min, 1),
                "packets_per_sec": round(self.packets_per_sec, 2),
                "bytes_sent_kb": round(self.bytes_sent_kb, 2),
                "bytes_recv_kb": round(self.bytes_recv_kb, 2),
                "packet_size_mean": round(self.packet_size_mean, 1),
                "packet_size_std": round(self.packet_size_std, 1),
            },
            "communication_metrics": {
                "connections_per_min": round(self.connections_per_min, 1),
                "unique_dest_ips": self.unique_dest_ips,
                "unique_dest_ports": self.unique_dest_ports,
            },
            "behavioral_indicators": {
                "tcp_udp_ratio": round(self.tcp_udp_ratio, 2),
                "dns_queries_rate": round(self.dns_queries_rate, 1),
                "upload_download_ratio": round(self.upload_download_ratio, 2),
            },
        }


def extract_features_from_raw_stats(
    raw_stat: Dict[str, Any], window_seconds: float = 60.0
) -> MLFeatureVector:
    """Transform aggregated device packet counters into an MLFeatureVector."""
    window = max(float(window_seconds), 1.0)
    scale = 60.0 / window

    pkts_out = float(raw_stat.get("pkts_out", 0))
    pkts_in = float(raw_stat.get("pkts_in", 0))
    total_pkts = pkts_out + pkts_in

    bytes_out = float(raw_stat.get("bytes_out", 0))
    bytes_in = float(raw_stat.get("bytes_in", 0))
    total_bytes = bytes_out + bytes_in

    packets_per_sec = total_pkts / window
    packets_per_min = packets_per_sec * 60.0

    bytes_sent_kb = (bytes_out / 1024.0) * scale
    bytes_recv_kb = (bytes_in / 1024.0) * scale

    packet_sizes = raw_stat.get("packet_sizes", [])
    if packet_sizes:
        pkt_mean = float(np.mean(packet_sizes))
        pkt_std = float(np.std(packet_sizes))
    elif total_pkts > 0:
        pkt_mean = float(total_bytes / total_pkts)
        pkt_std = float(pkt_mean * 0.35)
    else:
        pkt_mean = 320.0
        pkt_std = 90.0

    dest_ips = raw_stat.get("dest_ips", set())
    dest_ports = raw_stat.get("dest_ports", set())
    unique_dest_ips = len(dest_ips) if isinstance(dest_ips, (set, list, tuple)) else int(dest_ips or 1)
    unique_dest_ports = len(dest_ports) if isinstance(dest_ports, (set, list, tuple)) else int(dest_ports or 1)

    conns = raw_stat.get("active_conns", None)
    if conns is None:
        initiator_events = float(raw_stat.get("initiator_events", 0) or 0)
        flow_tuples = len(raw_stat.get("unique_flows", set()) or set())
        conns = max(unique_dest_ips, unique_dest_ports, flow_tuples, int(initiator_events), int(total_pkts / 45.0))
    connections_per_min = float(conns) * scale

    tcp_count = float(raw_stat.get("tcp_count", 0))
    udp_count = float(raw_stat.get("udp_count", 0))
    tcp_udp_ratio = tcp_count / max(udp_count, 1.0)

    dns_count = float(raw_stat.get("dns_count", 0))
    dns_queries_rate = dns_count * scale

    upload_download_ratio = bytes_sent_kb / max(bytes_recv_kb, 1.0)

    return MLFeatureVector(
        packets_per_min=packets_per_min,
        packets_per_sec=packets_per_sec,
        bytes_sent_kb=bytes_sent_kb,
        bytes_recv_kb=bytes_recv_kb,
        packet_size_mean=pkt_mean,
        packet_size_std=pkt_std,
        connections_per_min=connections_per_min,
        unique_dest_ips=max(unique_dest_ips, 1),
        unique_dest_ports=max(unique_dest_ports, 1),
        tcp_udp_ratio=tcp_udp_ratio,
        dns_queries_rate=dns_queries_rate,
        upload_download_ratio=upload_download_ratio,
    )
