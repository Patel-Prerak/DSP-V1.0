"""
Multi-Factor Risk Assessment & Generative AI Reporting Engine
=============================================================
Combines:
  1. Static Posture Risk (Open insecure ports, CVE intelligence, device class prior)
  2. Dynamic Behavioral ML Risk (from DualLayerMLFunnel)
  3. Explainable AI & Executive Advisory Generator (Gemini API + Local XAI fallback)
"""

import os
import re
from typing import Dict, Any, List, Optional
import requests

HIGH_RISK_PORTS: Dict[int, tuple] = {
    23: ("Telnet (Cleartext Remote Shell)", 35.0),
    21: ("FTP (Unencrypted File Transfer)", 20.0),
    1883: ("MQTT (Unencrypted IoT Broker)", 14.0),
    3389: ("RDP (Remote Desktop Exposed)", 18.0),
    554: ("RTSP (Unauthenticated Stream Risk)", 12.0),
    139: ("NetBIOS (Legacy SMB Exposure)", 10.0),
    445: ("SMB (Lateral Movement Surface)", 12.0),
    80: ("HTTP (Unencrypted Management UI)", 8.0),
}

KNOWN_IOT_CVES: Dict[str, List[Dict[str, Any]]] = {
    "Dahua Technology": [
        {"cve": "CVE-2021-33044", "cvss": 9.8, "summary": "Authentication bypass in Dahua IP camera web/ONVIF interface"},
    ],
    "Hikvision": [
        {"cve": "CVE-2021-36260", "cvss": 9.8, "summary": "Command injection vulnerability in Hikvision web server"},
    ],
    "CP Plus": [
        {"cve": "CVE-2022-30563", "cvss": 7.5, "summary": "Unauthenticated RTSP / credential exposure on embedded NVR"},
    ],
    "TP-Link Technologies": [
        {"cve": "CVE-2023-1389", "cvss": 8.8, "summary": "Command injection in TP-Link Archer/IoT web management"},
    ],
    "TP-Link Corporation Limited": [
        {"cve": "CVE-2023-1389", "cvss": 8.8, "summary": "Embedded TP-Link management interface command/CSRF exposure audit"},
    ],
    "MikroTik": [
        {"cve": "CVE-2018-14847", "cvss": 9.1, "summary": "RouterOS Winbox / directory traversal credential disclosure audit"},
    ],
    "D-Link": [
        {"cve": "CVE-2024-3273", "cvss": 8.6, "summary": "Legacy D-Link NAS/router command injection risk on HTTP management"},
    ],
}


def compute_static_risk(device: Dict[str, Any]) -> Dict[str, Any]:
    """Compute static vulnerability & exposure risk (0 - 100) including banners, TLS, and CVEs."""
    ports = device.get("open_ports", [])
    vendor = device.get("vendor", "Generic Device")
    is_stealth = device.get("is_stealth", False)
    banners = device.get("service_banners") or {}
    tls_info = device.get("tls_info") or {}

    port_score = 0.0
    findings: List[str] = []
    for p in ports:
        if p in HIGH_RISK_PORTS:
            desc, weight = HIGH_RISK_PORTS[p]
            port_score += weight
            findings.append(f"Port {p}: {desc}")

    cves = list(KNOWN_IOT_CVES.get(vendor, []))
    # Banner-derived CVE & security checks
    ssh_banner = str(banners.get("22/ssh", ""))
    m_ssh = re.search(r"OpenSSH[_/](\d+)\.(\d+)", ssh_banner, re.I)
    if m_ssh:
        maj, minor = int(m_ssh.group(1)), int(m_ssh.group(2))
        if (maj == 8 and minor >= 5) or (maj == 9 and minor < 8):
            cves.append({
                "cve": "CVE-2024-6387",
                "cvss": 8.1,
                "summary": f"Observed {ssh_banner}: verify OpenSSH >= 9.8p1 (regreSSHion signal handler patch)",
            })
    elif "dropbear" in ssh_banner.lower():
        cves.append({
            "cve": "CVE-2023-48795",
            "cvss": 5.9,
            "summary": f"Embedded {ssh_banner}: verify Terrapin prefix-truncation SSH patch",
        })

    http_banner = " ".join(str(v) for k, v in banners.items() if "/http" in k)
    if "goahead" in http_banner.lower() or "boa/" in http_banner.lower():
        cves.append({
            "cve": "CVE-2021-42342",
            "cvss": 8.8,
            "summary": f"Legacy embedded web server ({http_banner}): inspect firmware updates",
        })

    rtsp_banner = str(banners.get("554/rtsp", ""))
    if "200 ok" in rtsp_banner.lower() or "unauthenticated" in rtsp_banner.lower():
        port_score += 12.0
        findings.append(f"Unauthenticated RTSP video stream confirmed ({rtsp_banner})")

    if tls_info.get("expired"):
        port_score += 15.0
        findings.append(f"Expired TLS certificate on port {tls_info.get('port', 443)} (expired {tls_info.get('not_after')})")
    elif tls_info.get("self_signed"):
        port_score += 5.0
        findings.append(f"Self-signed TLS certificate on port {tls_info.get('port', 443)} ({tls_info.get('subject', '')})")

    if device.get("is_new_device"):
        port_score += 12.0
        findings.append(f"Unrecognized / Newly Joined MAC first seen at {device.get('first_seen', 'recent scan')}")

    cve_score = sum(min(25.0, c["cvss"] * 2.5) for c in cves)
    for c in cves:
        findings.append(f"{c['cve']} (CVSS {c['cvss']}): {c['summary']}")

    stealth_penalty = 20.0 if is_stealth else 0.0
    if is_stealth:
        findings.append(f"Visibility Alert: {device.get('visibility_status')}")

    static_score = min(100.0, port_score + cve_score + stealth_penalty)
    return {
        "static_risk_score": round(static_score, 1),
        "cves": cves,
        "findings": findings,
    }


def combine_risk_scores(static_score: float, behavioral_score: float) -> Dict[str, Any]:
    """Fuse static posture risk (40%) and dynamic ML behavioral risk (60%)."""
    overall = round(min(100.0, 0.40 * static_score + 0.60 * behavioral_score), 1)
    if overall >= 75.0:
        level = "Critical"
    elif overall >= 55.0:
        level = "High"
    elif overall >= 30.0:
        level = "Medium"
    else:
        level = "Low"
    return {"overall_risk_score": overall, "risk_level": level}


def generate_ai_security_report(device: Dict[str, Any], ml_result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Generate an understandable executive security report using Google Gemini API
    if GEMINI_API_KEY is configured, otherwise return a structured local XAI report.
    """
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash").strip() or "gemini-2.0-flash"
    static_info = compute_static_risk(device)
    ml_class = ml_result.get("level2_label", "Normal Baseline Traffic") if ml_result else "Not Analyzed"
    beh_score = ml_result.get("behavioral_risk_score", 0.0) if ml_result else 0.0
    explanations = ml_result.get("explanations", []) if ml_result else []
    combined = combine_risk_scores(static_info["static_risk_score"], beh_score)

    prompt = (
        f"Analyze this IoT/network device security telemetry and provide a concise 3-part "
        f"executive report (Risk Summary, Threat Impact, Prioritized Remediation):\n"
        f"- IP: {device.get('ip')}, Vendor: {device.get('vendor')}, Category: {device.get('category')}\n"
        f"- Open Ports: {device.get('open_ports')}\n"
        f"- Visibility: {device.get('visibility_status')}\n"
        f"- ML Behavioral Classification: {ml_class} (Score: {beh_score}/100)\n"
        f"- Static Findings: {static_info['findings']}\n"
        f"- Overall Risk: {combined['overall_risk_score']}/100 ({combined['risk_level']})"
    )

    if gemini_key:
        try:
            url = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"{gemini_model}:generateContent?key={gemini_key}"
            )
            resp = requests.post(
                url,
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=8,
            )
            if resp.status_code == 200:
                text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                return {"source": "Gemini API", "report_markdown": text, "risk": combined}
        except Exception:
            pass

    # Local Explainable AI fallback (always works offline / air-gapped)
    remediations: List[str] = []
    if combined["risk_level"] in ("Critical", "High"):
        remediations.append("1. **Immediate Containment:** Quarantine host to isolated VLAN 999 via SDN controller.")
    if 23 in device.get("open_ports", []):
        remediations.append("2. **Disable Telnet (Port 23):** Replace cleartext shell with SSHv2 or disable remote CLI.")
    if static_info["cves"]:
        remediations.append("3. **Firmware Patching:** Apply vendor security updates for detected CVEs.")
    if device.get("is_stealth"):
        remediations.append("4. **Verify Asset Ownership:** Confirm whether randomized-MAC/silent endpoint is authorized.")
    if not remediations:
        remediations.append("1. **Continue Monitoring:** Maintain learned behavioral baseline and periodic scans.")

    md = (
        f"### Executive Security Assessment — {device.get('ip')} ({device.get('category')})\n"
        f"**Overall Risk:** {combined['overall_risk_score']}/100 (**{combined['risk_level']}**) | "
        f"**ML Classification:** {ml_class}\n\n"
        f"#### Behavioral & Static Findings\n"
        + ("\n".join(f"- {e}" for e in explanations) if explanations else "- Baseline behavior normal.")
        + ("\n" + "\n".join(f"- {f}" for f in static_info["findings"]) if static_info["findings"] else "")
        + "\n\n#### Prioritized Remediation Actions\n"
        + "\n".join(remediations)
    )
    return {"source": "Local Explainable AI Engine", "report_markdown": md, "risk": combined}
