# Device Surveillance Platform (DSP) v2.0 — Research Architecture & Benchmark Guide

## 1. Metadata & Verified System Scope
* **Project Name:** Device Surveillance Platform (**DSP v2.0**)
* **Subtitle:** Autonomous IoT/OT Asset Surveillance, Dual-Layer ML Malware Defense, Non-Disruptive SDN Quarantine & Agentless PowerShell/WinRM LAN Deployment
* **Master Documentation:** [`README.md`](README.md)
* **Backend Core:** FastAPI + WebSocket (`/ws`) server ([`backend/main.py`](backend/main.py)) launching at `http://127.0.0.1:8000`
* **Target Format Standard:** SCRS / Springer *Lecture Notes in Networks and Systems* (LNNS) / LNCS

---

## 1.5 Problem Statement & Proposed Solution (Humanized Summary)
* **Problem Statement:**
  1. **No Practical Behavioral & Packet-Log Monitoring:** Nowadays, most local networks lack simple, reliable tools to watch suspicious device activity by tracking real packet logs, connection counts, and data transfer rates over time.
  2. **Manual Walk-Up Software & Script Remediation:** Whenever a PC needs a software patch, an `.exe`/`.msi` remediation tool, or a recovery script, administrators normally have to physically go to that machine and install it manually (especially where SMB shares are blocked or failing).
* **Proposed Solution:**
  1. **Continuous Recording, ML Training & Baseline Triggering:** DSP analyzes and keeps a persistent record of all connected devices, packet logs, and data transfer rates (`data/dsp_history.db` + per-device EMA baselines). By training our Dual-Layer ML models on those traffic features, the platform builds a normal baseline for each device and automatically triggers alerts (and optional containment) whenever suspicious activity occurs.
  2. **Direct Host-to-Target Remote Installation:** Using the built-in PowerShell WinRM (`Port 5985`) LAN Deploy Manager, administrators can push and silently install `.exe`/`.msi` software, recovery scripts, or `.ova` VMs directly from the single Host PC to any target PC on the network without walking up to individual machines.

---

## 2. Implemented Subsystems (Verified Against Live Codebase)

### 2.1 Real-Only Asset Discovery, Stealth Profiling & L2/L3 Topology (`backend/core/discovery.py`)
* **True OS Gateway & Subnet Detection:** Resolves real outbound IPv4, NIC netmask, MAC (`psutil`), and active OS default gateway (`route print 0.0.0.0` on Windows / `ip route` on POSIX) rather than guessing `.1` or injecting dummy gateways.
* **Multi-Path Layer-2 Discovery:** Combines Scapy RFC-826 `srp` broadcast sweep, concurrent native Windows `ctypes.windll.iphlpapi.SendARP` fallback (`128` workers, Npcap-free), and subnet-filtered `arp -a` cache harvesting revalidated live via `SendARP` (excluding multicast/invalid MACs and virtual adapter subnets such as VMware `VMnet1`/`VMnet8`).
* **Non-Disruptive Service Scan:** Concurrent TCP probing across **16 IoT/IT/OT ports** (`22, 80, 443, 139, 445, 554, 631, 1883, 3389, 8000, 8899, 9100, 25001, 34567, 37777, 37810`) bounded by a strict **`0.35s` (`SCAN_TIMEOUT`) socket timeout**, followed by lightweight **Service Banner & TLS X.509 Certificate Probing** (`probe_service_banners()` on `22/ssh`, `80/8080/http`, `554/rtsp`, `443/8443/tls`) and **Rogue / New MAC Join Detection** (`POST /api/devices/trust`).
* **OUI & Stealth Identity Profiling:** Dual-stage vendor identification (`OUI_VENDOR_DB` IoT/CVE brands → Scapy full IEEE `conf.manufdb._get_manuf()` → optional Fingerbank API v2) paired with IEEE 802 LAA bit analysis:
  $$\mathcal{F}_{\text{LAA}}(\text{MAC}) = (M_0 \ \& \ 0x02) \neq 0$$
  Role priority classifies gateways (`ip == gateway`), local host workstations (`Intel`, `139/445/3389`), and explicit CCTV vendors/RTSP-ONVIF ports without mislabeling host web services on port `8000`.
* **Honest L2/L3 Topology Boundary:** Distinguishes the **Logical L2 Broadcast Domain** (since physical switch-to-switch cabling requires managed switch SNMP/LLDP/CDP) from measured **Layer-3 Upstream Hops** probed on demand via `trace_l3_uplink()` (`tracert -d -h 4 -w 350 8.8.8.8` / `POST /api/topology/trace`).

### 2.2 Dual-Layer ML Funnel & Dynamic Malware Lab (`backend/ml/`)
* **12-Dimensional Behavioral Feature Vector (`MLFeatureVector`):**
  - **Volume (6):** `packets_per_min`, `packets_per_sec`, `bytes_sent_kb`, `bytes_recv_kb`, `packet_size_mean`, `packet_size_std`
  - **Communication (3):** `connections_per_min`, `unique_dest_ips`, `unique_dest_ports`
  - **Behavioral (3):** `tcp_udp_ratio`, `dns_queries_rate`, `upload_download_ratio`
  - Top Random Forest feature importances (`evaluation_metrics.json`, `scikit-learn 1.9.0`): `dns_queries_rate` (`0.1575`), `upload_download_ratio` (`0.1568`), `bytes_sent_kb` (`0.1064`), `packets_per_sec` (`0.1060`), `packet_size_mean` (`0.1011`).
* **Training Dataset:** Real **UNSW-NB15** (`175,341` train + `82,332` test) + `3,000` calibrated **IoT-23** samples (`2,250` train / `750` test) = **`177,591` training flows** and **`83,082` unseen test flows** (**`21.93s`** train time on `scikit-learn 1.9.0`, **`0.0559 ms` inference latency per flow**).
* **Model Architecture:** `StandardScaler` → **Level 1 Gate:** `IsolationForest(n_estimators=150, contamination=0.08, max_samples=2048)` fit only on `NORMAL` flows → **Level 2 Soft-Voting Ensemble:** `RandomForestClassifier(200 trees, depth=24)` (weight `1.0`) + `HistGradientBoostingClassifier(max_iter=300, depth=12, lr=0.08)` (weight `1.5`) across `NORMAL`, `NETWORK_SCANNING`, `DOS_DDOS`, `BRUTE_FORCE`, and `BOTNET_C2_MIRAI`, serialized with `sklearn_version` skew protection.
* **Per-Device Baseline Engine:** Maintains 5 default category baselines updated on clean observations via EMA ($\alpha = 0.25$), raising XAI alerts on $\ge 3.0\times$ behavioral surges.
* **Observed Holdout Metrics (`N = 83,082`, `scikit-learn 1.9.0`):**
  - Level 1 Isolation Forest: Binary Accuracy `76.78%`, Precision `88.75%`, Recall `66.41%`, F1 `75.97%`, ROC-AUC `0.7638`
  - Level 2 Ensemble: Accuracy `77.40%`, Weighted F1 `78.54%`, Macro F1 `61.72%`, **OvR ROC-AUC `0.9642`**, 5-Fold CV Weighted F1 `0.7891 ± 0.0033`, Flow-Window 5-Fold CV F1 `0.9997 ± 0.0004`
  - Per-Class F1: `NORMAL = 0.8397`, `BRUTE_FORCE = 0.8850`, `NETWORK_SCANNING = 0.6988`, `DOS_DDOS = 0.3924`, `BOTNET_C2_MIRAI = 0.2698`
* **Traffic Ingestion & Live Watch:** Supports uploaded `.pcap`/`.pcapng` forensics (`rdpcap`), portable `Auto-Detect Current OS LAN` live `sniff` (`2–15s`) with downloadable `.pcap` archive (`data/captures/`), continuous background **Live Watch** (`/api/ml/watcher/start|stop|status`) with rolling WebSocket SVG timeline & protocol pills, and an optional RFC 5737 synthetic benchmark drawer (`BOTNET_C2_MIRAI`, `NETWORK_SCANNING`, `DOS_DDOS`, `BRUTE_FORCE`, `NORMAL`).

### 2.3 Multi-Factor Risk Fusion & Explainable AI (`backend/core/risk_engine.py`)
* **Static Risk (`0–100`):** High-risk ports (`23, 21, 3389, 554, 445, 139, 80`), embedded vendor CVEs (`Dahua CVE-2021-33044`, `Hikvision CVE-2021-36260`, `CP Plus CVE-2022-30563`, `TP-Link CVE-2023-1389`), and `+20.0` stealth penalty.
* **Combined Score:** `overall_risk_score = min(100.0, 0.40 * static + 0.60 * behavioral)` (`Critical >= 75`, `High >= 55`, `Medium >= 30`, `Low < 30`).
* **Advisory Generation:** Google `gemini-1.5-flash` REST report with offline air-gapped Local XAI Engine fallback.

### 2.4 Non-Disruptive SDN Quarantine, Active Policy & Persistence (`backend/core/quarantine.py`, `backend/core/history_db.py`)
* VLAN `999` isolation supporting `ENFORCEMENT_DRY_RUN=True` simulation, HTTPS REST enforcement (`POST /devices/{mac}/quarantine` & `/restore`), configurable **Auto-Quarantine Policy** (`data/quarantine_policy.json` via `/api/quarantine/policy`), optional **Windows Firewall IP Containment (`netsh advfirewall`)**, and **Wake-on-LAN (`UDP:9`)** (`/api/devices/wol`), with atomic `.tmp` writes (`data/quarantine_state.json`) and immutable compliance audit log (`logs/quarantine_audit.log`).
* **SQLite Persistence & Exports:** `HistoryDB` (`data/dsp_history.db`) persists `known_devices`, `scan_history`, and `alert_history` across restarts (`/api/history`), paired with `GET /api/export/devices.csv`, `GET /api/export/alerts.csv`, and print-ready `GET /api/export/report`.

### 2.5 Host-Only PowerShell/WinRM LAN Deploy Manager (`backend/core/lan_deploy.py` & `backend/scripts/deploy/`)
* Agentless Windows 10/11 file, installer (`.exe`/`.msi`), and VirtualBox `.ova` orchestration over native **PowerShell Remoting (`WinRM` Port `5985` / `PSSession`)**, a centralized Hub directory (`D:\DeployShare`), 1-click onboarding via `Setup_Client.bat` + `POST /api/lan/register`, dynamic mDNS/DNS DHCP IP resolution (`/api/lan/targets`), path-traversal-safe uploads (`?target=staging|software|vms`), parallel WinRM `Copy-Item -ToSession` streaming with `SHA-256` integrity verification (`10.31 MB/s` verified live on `SOSMESS_026`), smart silent installer flags, and multi-user `.ova` VM import.

### 2.6 Frontend Web UI (`frontend/`)
* Single-page responsive interface in **Deep Teal (`#008C95`), Ocean Blue (`#1677E8`), Cool White (`#F5F9FC`), Soft Mint (`#B9F0E8`)** Light Mode + **Pure Neutral Black (`#000000`)** Dark Mode, flat 7-item navigation sidebar (`Core Operations` & `Security & Analytics`), animated rolling KPI charts, Block 1 → ML Hub → Block 2 color-synced packet cascade, Live Capture & Live Watch SVG timeline graph, interactive L2/L3 SVG topology, live PowerShell WinRM streaming console, Quarantine Policy & SQLite History panels, and rich Device Forensics modal.

---

## 3. Experimental & Verification Baseline (`tests/test_e2e.py`)
Verified **16 / 16 end-to-end checks** passing against FastAPI `TestClient` with zero Python 3.14 warnings (`-W default`): real host/gateway discovery, zero synthetic MACs, L3 traceroute hops, UNSW-NB15 + IoT-23 metrics loading, Mirai simulation, 65-packet PCAP analysis, Dry-Run VLAN 999 quarantine/restore, and WinRM LAN Deploy interfaces/targets/`register`/onboarding/hub/staging/browse/settings/history endpoints.
