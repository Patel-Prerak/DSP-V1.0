# Device Surveillance Platform (DSP) v2.0
**Autonomous IoT/OT Asset Surveillance, Dual-Layer ML Malware Defense, Standards-Compliant SDN Quarantine & Agentless PowerShell/WinRM LAN Orchestration**

Device Surveillance Platform (**DSP v2.0**) is an end-to-end, zero-cloud cybersecurity and classroom/enterprise LAN orchestration platform designed to run exclusively on a single **Host PC** (`http://127.0.0.1:8000`) with **no permanent third-party client agents**. It unifies passive/active Layer-2 asset discovery, covert stealth-host profiling, a Dual-Layer Machine Learning malware detection funnel trained on **UNSW-NB15 + IoT-23** behavioral telemetry (**177,591 training flows / 83,082 test flows, OvR ROC-AUC = 0.9639 on scikit-learn 1.9.0 / 0.9641 on Host A**), multi-factor risk fusion with Explainable AI (XAI / Gemini), non-disruptive VLAN 999 SDN quarantine, and an agentless PowerShell/WinRM (`Port 5985`) Hub deployer for software installers (`.exe`/`.msi`), VirtualBox appliances (`.ova`), nested files, and HTTP client self-registration.

---

## Table of Contents
1. [System Architecture](#1-system-architecture)
2. [Repository Structure](#2-repository-structure)
3. [Subsystem 1: Real-Only Asset Discovery, Stealth Profiling & L2/L3 Topology](#3-subsystem-1-real-only-asset-discovery-stealth-profiling--l2l3-topology)
4. [Subsystem 2: Dual-Layer ML Funnel, Features & Research Benchmarks](#4-subsystem-2-dual-layer-ml-funnel-features--research-benchmarks)
5. [Subsystem 3: Multi-Factor Risk Fusion & Explainable AI (XAI)](#5-subsystem-3-multi-factor-risk-fusion--explainable-ai-xai)
6. [Subsystem 4: Standards-Compliant SDN REST Quarantine](#6-subsystem-4-standards-compliant-sdn-rest-quarantine)
7. [Subsystem 5: Host-Only PowerShell/WinRM LAN Deploy Manager](#7-subsystem-5-host-only-powershellwinrm-lan-deploy-manager)
8. [Frontend UI, Themes & Live Telemetry Animations](#8-frontend-ui-themes--live-telemetry-animations)
9. [REST API & WebSocket Reference](#9-rest-api--websocket-reference)
10. [Configuration, Quickstart & Verification](#10-configuration-quickstart--verification)
11. [Known Research Boundaries & Future Work](#11-known-research-boundaries--future-work)

---

## 1. System Architecture

```mermaid
flowchart LR
  subgraph S1["Block 1 • Host-Only Sensing & Discovery"]
    A1["OS Routing & Interfaces\n(route print / ip route / psutil)"]
    A2["Layer-2 ARP & SendARP\n(Scapy srp + iphlpapi.SendARP + arp -a)"]
    A3["0.35s TCP 15-Port Probe\n& OUI/LAA Stealth Profiler"]
    A4["Scapy PCAP / Live Sniff\n(.pcap / .pcapng / rdpcap / sniff)"]
    A5["On-Demand L3 Traceroute\n(ICMP TTL Hops)"]
  end

  subgraph S2["Block 2 • ML Models & Risk Engines"]
    B1["12D Feature Extractor\n(MLFeatureVector + StandardScaler)"]
    B2["Level 1 Unsupervised Gate\n(IsolationForest: 150 trees)"]
    B3["Level 2 Supervised Ensemble\n(RF 200 + HistGBM 300 Soft Vote)"]
    B4["Per-Device EMA Baseline\n(alpha = 0.25, >=3x surge alerts)"]
    B5["Static + Behavioral Fusion\n(40% Static + 60% ML Risk)"]
  end

  subgraph S3["Block 3 • Defense, XAI & Host Deployment"]
    C1["Gemini / Local XAI Forensics\n(Executive Report & Remediation)"]
    C2["SDN REST VLAN 999 Quarantine\n(Dry-Run / Catalyst / ISE / UniFi)"]
    C3["LAN Deploy Manager (WinRM 5985)\n(Hub Software/OVA + SHA-256 + /register)"]
    C4["WebSocket SOC Dashboard\n(/ws live push to Browser UI)"]
  end

  A1 --> A2 --> A3 --> B5
  A4 --> B1 --> B2 --> B3 --> B4 --> B5
  B5 --> C1
  B5 --> C2
  B5 --> C4
  A3 --> C3
  A5 --> C4
```

### Core Engineering Principles
- **Real-Only Telemetry (Zero Fabricated Hosts):** Discovery never injects synthetic fallback MACs (`00:1A:2B:3C:4D:5E`) or unrelated virtual adapter ARP entries (e.g., VMware `VMnet1`/`VMnet8`) outside the active target subnet.
- **OT/IoT Non-Disruptive Probing:** Diagnostic TCP probes are strictly bounded by a conservative `0.35s` (`SCAN_TIMEOUT`) socket timeout across 15 targeted ports without aggressive SYN floods or exploit payloads.
- **Zero-Packet-Spoofing Isolation:** Quarantine operates via authenticated SDN controller REST calls (`VLAN 999` sinkhole reassignment) rather than destructive ARP poisoning or 802.11 deauthentication frames.
- **Agentless Host-Only Classroom Deployment:** Simultaneous distribution to Windows 10/11 client PCs uses native **PowerShell Remoting (`WinRM` Port `5985` / `PSSession`)**, a centralized **Deployment Hub** (`D:\DeployShare` for `.exe`/`.msi`, `.ova` VirtualBox VMs, `Clients/*.json`, and `Manifests`), 1-click HTTP client onboarding (`Setup_Client.bat` + `/api/lan/register`), live mDNS/DNS DHCP IP resolution, `SHA-256` integrity verification, and smart silent installation—eliminating brittle SMB Port `445` shares.

---

## 2. Repository Structure

```text
dsp/
├── run.py                          # Cross-platform launcher (--host, --port, --no-browser, auto browser open)
├── start.bat                       # Windows one-click dependency sync & launcher
├── requirements.txt                # Python dependencies (FastAPI, Uvicorn, Scapy, scikit-learn, psutil, etc.)
├── .env                            # Runtime configuration (HOST, PORT, GEMINI_API_KEY, ENFORCEMENT_DRY_RUN, etc.)
├── backend/
│   ├── main.py                     # FastAPI server (lifespan), Pydantic schemas, WebSocket manager, 35+ routes
│   ├── core/
│   │   ├── discovery.py            # DeviceDiscoveryEngine: Gateway, ARP/SendARP, OUI, LAA stealth, 16-port scan, Banner/TLS, L3
│   │   ├── risk_engine.py          # Static port/CVE/banner/TLS scoring, 40/60 fusion, Gemini 1.5 Flash & Local XAI reporting
│   │   ├── quarantine.py           # QuarantineManager: SDN/Dry-Run VLAN 999, Auto-Policy, netsh FW block, Wake-on-LAN
│   │   ├── history_db.py           # HistoryDB: Thread-safe SQLite persistence (known_devices, scan_history, alert_history)
│   │   └── lan_deploy.py           # LANDeployManager: PowerShell/WinRM Hub orchestrator, /register, silent SW & .ova deploy
│   ├── ml/
│   │   ├── feature_extractor.py    # MLFeatureVector (12 features) & raw packet stats aggregation
│   │   ├── baseline_engine.py      # DeviceBaselineEngine: 5 default device profiles + rolling EMA + >=3x anomaly detection
│   │   ├── dual_layer_funnel.py    # DualLayerMLFunnel: StandardScaler + L1 IsolationForest + L2 + sklearn version guard
│   │   ├── pcap_analyzer.py        # Scapy rdpcap/sniff packet aggregation + 5 attack flow simulators
│   │   └── train_and_evaluate.py   # Training & benchmarking pipeline (UNSW-NB15 + IoT-23 -> joblib + metrics JSON)
│   └── scripts/deploy/             # PowerShell WinRM workers, Stage-Files, Run-RemoteInstall, Install-Only, Setup_Client
├── frontend/
│   ├── index.html                  # Single-page SOC dashboard, WinRM Deploy workspace, Modals & Inline SVG graphs
│   ├── css/styles.css              # Deep Teal/Ocean Blue/Cool White/Mint Light theme + Pure Black Dark Mode + animations
│   └── js/app.js                   # WebSocket updates, live conveyor sparklines, Block 1->2 cascade, L2/L3 topology
├── data/
│   ├── datasets/                   # UNSW_NB15_training-set.csv & UNSW_NB15_testing-set.csv
│   ├── captures/                   # Saved downloadable .pcap captures from Live Capture / Live Watch
│   ├── deploy_staging/             # Browser-staged nested upload batches for WinRM LAN deployment
│   ├── dsp_history.db              # SQLite database persisting known MACs, scan snapshots, and security alerts
│   ├── quarantine_policy.json      # Auto-quarantine threshold, ML-attack gate & OS firewall containment policy
│   ├── quarantine_state.json       # Persistent quarantine & restoration state
│   ├── lan_known_hosts.json        # Reconciled LAN client memory (merged with Hub Clients/*.json & live DNS)
│   ├── lan_deploy_history.json     # Last 50 deployment job reports (client speeds, SHA-256, silent/OVA outcomes)
│   └── lan_deploy_settings.json    # Hub directory, WinRM Port 5985/auth, authorized subnets, timeouts & SHA-256 toggles
├── logs/
│   ├── quarantine_audit.log        # Append-only compliance audit trail for VLAN quarantine/restore events
│   └── lan_deploy_audit.log        # Append-only audit log for WinRM discovery, onboarding, pipeline & deploy events
├── models/
│   ├── dsp_ml_bundle.joblib        # Serialized StandardScaler, IsolationForest, VotingClassifier, sklearn_version & importances
│   └── evaluation_metrics.json     # Full test metrics, 5-fold CV stats, per-class P/R/F1, and 5x5 confusion matrix
├── scripts/
│   ├── run_thesis_experiments.py   # 7-model ablation, L1 sweep, operational benchmarks & 300 DPI thesis figure generator
│   └── update_presentation.py      # Generator script building the 13-slide light-theme research presentation
└── tests/
    └── test_e2e.py                 # Automated FastAPI TestClient E2E verification suite (16 assertions)
```

---

## 3. Subsystem 1: Real-Only Asset Discovery, Stealth Profiling & L2/L3 Topology
Implemented in [`backend/core/discovery.py`](backend/core/discovery.py).

### 3.1 OS-True Interface & Default Gateway Detection
- `get_local_network_info()` identifies the active outbound IPv4 address (`local_ip`), resolves the exact interface netmask and local MAC address via `psutil.net_if_addrs()`, and builds an `ipaddress.IPv4Network` CIDR (e.g., `10.14.192.0/24` or `192.168.137.0/24`).
- `_detect_default_gateway()` queries the OS routing table (`route print 0.0.0.0` on Windows, `ip route show default` on POSIX) rather than assuming `.1` is always the gateway (correctly identifying mobile hotspot gateways such as `10.14.192.106` or `192.168.137.1`). If offline, `gateway` remains `""` with no fabricated placeholder.

### 3.2 Multi-Path Layer-2 Discovery & Filtering
To prevent missed hosts on systems without Npcap while keeping the wire footprint non-disruptive, `DeviceDiscoveryEngine.discover()` combines three strictly scoped passes bounded to `/22` max sweep size (`sweep_net`):
1. **Scapy Layer-2 Broadcast ARP Sweep (`scapy_arp_sweep`):** Sends `Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=sweep_cidr)` (`timeout=1.5s`).
2. **Native Windows `SendARP` Fallback (`windows_sendarp_sweep`):** Uses `ctypes.windll.iphlpapi.SendARP` across 128 concurrent threads when Scapy `srp()` is unavailable or returns zero hosts — resolving real hardware MAC addresses natively without Npcap or administrator privileges.
3. **Filtered OS ARP Cache Harvesting (`harvest_arp_cache`):** Parses `arp -a` while filtering out:
   - Zero/broadcast/multicast MACs via `is_valid_unicast_mac()` (`00:00:00:00:00:00`, `FF:FF:FF:FF:FF:FF`, `01:00:5E:*`, `33:33:*`, and odd multicast bit `(M_0 & 0x01) != 0`),
   - Unrelated virtual interfaces (`192.168.150.254`, `192.168.220.254` from VMware `VMnet1`/`VMnet8`) outside `target_net`,
   - Stale offline ARP cache leftovers via live `_windows_sendarp_ip()` revalidation on Windows.
4. **Local Host Continuity:** Ensures `local_ip`/`local_mac` is accurately represented if inside `target_net` and skipped by loopback ARP.

### 3.3 Non-Disruptive Service Scan, OUI Fingerprinting & Stealth Heuristics
- **TCP 15-Port Interrogation (`scan_ports`, timeout `0.35s`):** Probes `[22, 80, 443, 139, 445, 554, 631, 3389, 8000, 8899, 9100, 25001, 34567, 37777, 37810]` in parallel (`max_workers=8`).
- **Dual-Stage Vendor Lookup (`lookup_mac_vendor`):**
  1. Checks `OUI_VENDOR_DB` first for security-relevant embedded manufacturers (`CP Plus`, `Dahua Technology`, `Hikvision`, `Axis Communications`, `Bosch Security`, `Cisco Systems`, `Intel Corporate`, `Raspberry Pi`, `Espressif`, `Ubiquiti`, `TP-Link`, `Apple`, `Samsung`, `VMware`, `Oracle VirtualBox`).
  2. Falls back to Scapy's full IEEE OUI database (`conf.manufdb._get_manuf()`), resolving prefixes like `70:CF:49:71:6F:2E` → `Intel Corporate`.
  3. Labels unresolved randomized prefixes via LAA bit check (`Private / Randomized MAC`) or `Unregistered OUI`. Optional online enrichment is supported via Fingerbank API v2 when `FINGERBANK_API_KEY` is configured.
- **Role Classification Priority (`infer_category`):** Correctly prioritizes `ip == gateway` → `Router / Gateway` (95%), `ip == local_ip` → `Workstation / PC` (98%), known router vendors, explicit CCTV brands (`dahua`, `hikvision`, `axis`, etc.) / RTSP-ONVIF ports (`554, 8899, 34567, 37777, 37810, 25001`), and Windows/workstation SMB/RDP (`Intel`, `139, 445, 3389, 5985`) **before** HTTP/web port `8000` so hosts running the DSP web UI are never misclassified as IP Cameras.
- **Bitwise Stealth Profiling (`analyze_visibility`):**
  $$\mathcal{F}_{\text{LAA}}(\text{MAC}) = (M_0 \ \& \ 0x02) \neq 0$$
  Combines LAA randomization, `len(open_ports) == 0` (Silent Host), missing reverse DNS PTR record, and unregistered OUI into visibility states: `Identified`, `Randomized MAC (Private)`, `Unidentified Host`, or `Stealth Host`.

### 3.4 Honest L2 Broadcast & L3 Uplink Topology Scope
- **Within L2 (`subnet`):** A single host scanner cannot determine physical switch-to-switch cabling or downstream unmanaged hub chaining without managed switch **SNMP / LLDP / CDP** telemetry. The UI explicitly renders discovered devices in a **Logical L2 Broadcast Domain** star below the true Default Gateway (eliminating self-loops where the gateway previously pointed to itself).
- **Beyond L2 (`trace_l3_uplink`):** On-demand `POST /api/topology/trace` runs `tracert -d -h 4 -w 350 8.8.8.8` (Windows) or `traceroute -n -m 4 -w 1 8.8.8.8` (POSIX) to measure genuine upstream Layer-3 router hops and RTTs above the gateway without fabricating unreached nodes.

---

## 4. Subsystem 2: Dual-Layer ML Funnel, Features & Research Benchmarks
Implemented across [`backend/ml/`](backend/ml/).

### 4.1 Standardized 12-Dimensional Behavioral Feature Vector
Defined in [`feature_extractor.py`](backend/ml/feature_extractor.py) (`MLFeatureVector` / `FEATURE_NAMES`):

| Group | Feature Name | Description | RF Importance (`evaluation_metrics.json`) |
| :--- | :--- | :--- | :---: |
| **Volume** | `packets_per_min` | Scaled packet emission rate per 60s window | `0.0769` (7.7%) |
| **Volume** | `packets_per_sec` | Instantaneous packet rate (`total_pkts / window`) | `0.1060` (10.6%) |
| **Volume** | `bytes_sent_kb` | Outbound payload volume normalized per minute (KB) | `0.1064` (10.6%) |
| **Volume** | `bytes_recv_kb` | Inbound payload volume normalized per minute (KB) | `0.0706` (7.1%) |
| **Volume** | `packet_size_mean` | Mean IP packet length in bytes | `0.1011` (10.1%) |
| **Volume** | `packet_size_std` | Standard deviation of IP packet lengths | `0.0653` (6.5%) |
| **Communication** | `connections_per_min` | Active socket/flow setup rate per minute | `0.0659` (6.6%) |
| **Communication** | `unique_dest_ips` | Distinct destination IPv4 hosts contacted | `0.0339` (3.4%) |
| **Communication** | `unique_dest_ports` | Distinct TCP/UDP destination ports targeted | `0.0435` (4.4%) |
| **Behavioral** | `tcp_udp_ratio` | Ratio of TCP packets to UDP packets | `0.0163` (1.6%) |
| **Behavioral** | `dns_queries_rate` | DNS query rate per minute (C2/DGA indicator) | **`0.1575` (15.8%)** |
| **Behavioral** | `upload_download_ratio` | Egress-to-ingress byte asymmetry (exfiltration/flood) | **`0.1568` (15.7%)** |

### 4.2 Dataset Alignment & Dual-Layer Model Architecture
Trained via [`train_and_evaluate.py`](backend/ml/train_and_evaluate.py) (`train_and_save()`):
- **Training & Test Split:**
  - Real **UNSW-NB15** official split: `UNSW_NB15_training-set.csv` (**175,341** flows) + `UNSW_NB15_testing-set.csv` (**82,332** unseen flows), mapped from 45 UNSW columns (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `smean`, `dmean`, `sjit`, `ct_srv_src`, `ct_src_ltm`, `ct_dst_ltm`, `ct_src_dport_ltm`, `ct_srv_dst`, `proto`, `service`) and mapped from 10 UNSW labels into **5 DSP classes**:
    - `0: NORMAL` ← `Normal`
    - `1: NETWORK_SCANNING` ← `Reconnaissance`, `Analysis`
    - `2: DOS_DDOS` ← `DoS`, `Fuzzers`
    - `3: BRUTE_FORCE` ← `Exploits`, `Generic`
    - `4: BOTNET_C2_MIRAI` ← `Backdoor`, `Shellcode`, `Worms`
  - Combined with **3,000 IoT-23 Calibrated Behavioral Samples** (`600` per class; `2,250` added to train, `750` added to test):
  - **Final Corpus:** **`177,591` training flows** / **`83,082` unseen test flows** (**`24.85s`** fit time on Intel Core i7-13700 / `scikit-learn 1.9.0`, **`0.06 ms` per-flow inference latency**; `41.04s` / `0.0763 ms` on Host A baseline). `dsp_ml_bundle.joblib` embeds `sklearn_version` so `_load_or_rebuild_bundle()` detects scikit-learn skew and cleanly retrains without `InconsistentVersionWarning`.
- **Feature Scaling:** `StandardScaler` fit strictly on `X_train` before Level 1 and Level 2 inference.
- **Level 1 Gate (`IsolationForest`):**
  - `n_estimators=150`, `contamination=0.08`, `max_samples=2048`, `random_state=42`.
  - Fit **exclusively on `NORMAL` (`y_train == 0`) flows** to model benign behavior and detect zero-day deviations (`predict == -1` or clipped score $\text{clip}(0.5 - 2.2 \cdot f_{\text{decision}}, 0, 1) \ge 0.55$).
- **Level 2 Supervised Soft-Voting Ensemble (`VotingClassifier`):**
  - `RandomForestClassifier(n_estimators=200, max_depth=24, min_samples_leaf=2, random_state=42)` (weight `1.0`)
  - `HistGradientBoostingClassifier(max_iter=300, max_depth=12, learning_rate=0.08, random_state=42)` (weight `1.5`)
- **Per-Device Behavioral Baseline Engine (`baseline_engine.py`):**
  - Seeds category priors (`IP Camera`, `Smart TV`, `Router / Gateway`, `Workstation / PC`, `IoT Sensor`) across 5 core baseline metrics (`packets_per_min`, `connections_per_min`, `unique_dest_ips`, `unique_dest_ports`, `bytes_sent_kb`).
  - Updates running baselines via Exponential Moving Average ($\alpha = 0.25$) **only when traffic is `NORMAL` and non-anomalous**:
    $$B_t = (1 - \alpha)\,B_{t-1} + \alpha\,X_t$$
  - Flags human-readable surge alerts whenever current telemetry exceeds $\ge 3.0\times$ the learned baseline (`behavioral_shift_score = min(100, max(0, (max_ratio - 1) * 12.5))`).
- **Dynamic Behavioral Risk Score (`0–100` in `dual_layer_funnel.py`):**
  $$R_{\text{beh}} = \min\Big(100,\ 35 \cdot s_{\text{iso}} + \min\!\Big(35,\ 18\frac{\text{dst\_ips}}{25} + 17\frac{\text{dst\_ports}}{50}\Big) + \min(30,\ 0.30 \cdot S_{\text{shift}}) + \mathbb{1}[\hat{y} \neq \text{NORMAL}] \cdot 25\,p_{\hat{y}}\Big)$$

### 4.3 Verified Experimental Evaluation Results (`models/evaluation_metrics.json`, `scikit-learn 1.9.0`)

| Model Stage | Metric | Observed Value |
| :--- | :--- | :---: |
| **Level 1 (`IsolationForest`)** | Binary Accuracy (Normal vs. Attack) | **76.78%** (`0.7678`) |
| **Level 1 (`IsolationForest`)** | Binary Precision / Recall / F1 | **88.75%** / **66.41%** / **75.97%** |
| **Level 1 (`IsolationForest`)** | Binary ROC-AUC | **0.7638** |
| **Level 2 (`RF + HistGBM`)** | Multi-Class Accuracy | **77.24%** (`0.7724`) |
| **Level 2 (`RF + HistGBM`)** | Weighted Precision / Recall / F1 | **81.47%** / **77.24%** / **78.67%** |
| **Level 2 (`RF + HistGBM`)** | Macro F1 | **61.44%** (`0.6144`) |
| **Level 2 (`RF + HistGBM`)** | Multi-Class OvR ROC-AUC (Weighted) | **0.9639** (`0.9641` on Host A) |
| **5-Fold Stratified CV (25k sub)** | Mean Weighted F1 ± Std | **0.7891 ± 0.0033** |
| **Throughput** | Average Inference Latency | **0.06 ms / flow** |

#### Per-Class Holdout Test Performance (`N = 83,082`)

| Attack Class | Precision | Recall | F1-Score | Test Support |
| :--- | :---: | :---: | :---: | :---: |
| `NORMAL` | `0.9451` | `0.7558` | `0.8399` | `37,151` |
| `NETWORK_SCANNING` | `0.6807` | `0.7140` | `0.6970` | `4,318` |
| `DOS_DDOS` | `0.3447` | `0.4730` | `0.3988` | `10,304` |
| `BRUTE_FORCE` | `0.8581` | `0.9184` | `0.8872` | `30,149` |
| `BOTNET_C2_MIRAI` | `0.1840` | `0.3862` | `0.2492` | `1,160` |

#### 5×5 Test Confusion Matrix (`True \ Predicted`)

| True \ Pred | `NORMAL` | `SCAN` | `DOS_DDOS` | `BRUTE_FORCE` | `MIRAI` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`NORMAL`** | **28,080** | 530 | 7,597 | 876 | 68 |
| **`NETWORK_SCANNING`** | 68 | **3,083** | 307 | 694 | 166 |
| **`DOS_DDOS`** | 1,354 | 380 | **4,874** | 2,738 | 958 |
| **`BRUTE_FORCE`** | 203 | 433 | 1,030 | **27,688** | 795 |
| **`BOTNET_C2_MIRAI`** | 7 | 103 | 333 | 269 | **448** |

### 4.4 Live Capture, `.pcap` Forensics & Attack Simulation (`pcap_analyzer.py`)
- **`analyze_pcap_file`:** Reads uploaded `.pcap` / `.pcapng` packet traces via Scapy `rdpcap`, groups flows by source IP (`_aggregate_scapy_packets`), computes duration-scaled 12D vectors, and evaluates every sender through `DualLayerMLFunnel`.
- **`capture_live_traffic`:** Uses Scapy `sniff(timeout=duration_seconds)` (`2–15s` clamped via API) for real-time interface inspection.
- **`simulate_attack_traffic`:** Injects reproducible attack vectors (`BOTNET_C2_MIRAI`, `NETWORK_SCANNING`, `DOS_DDOS`, `BRUTE_FORCE`, `NORMAL`) directly through the live `.joblib` ML bundle to verify anomaly detection, baseline surges, risk escalation, and alerting end-to-end.

---

## 5. Subsystem 3: Multi-Factor Risk Fusion & Explainable AI (XAI)
Implemented in [`backend/core/risk_engine.py`](backend/core/risk_engine.py).

- **Static Exposure Scoring (`compute_static_risk`, capped at `100.0`):**
  - **Insecure Ports (`HIGH_RISK_PORTS`):** Telnet `23` (`+35`), FTP `21` (`+20`), RDP `3389` (`+18`), RTSP `554` (`+12`), SMB `445` (`+12`), NetBIOS `139` (`+10`), HTTP `80` (`+8`).
  - **Embedded IoT CVEs (`KNOWN_IOT_CVES`):** Matches `Dahua Technology` (`CVE-2021-33044`, CVSS `9.8`), `Hikvision` (`CVE-2021-36260`, CVSS `9.8`), `CP Plus` (`CVE-2022-30563`, CVSS `7.5`), and `TP-Link Technologies` (`CVE-2023-1389`, CVSS `8.8`), adding `min(25.0, cvss * 2.5)` per CVE.
  - **Stealth Visibility Penalty:** `+20.0` points when `is_stealth == True` (LAA randomized MAC or silent unidentified host).
- **Risk Fusion Formula (`combine_risk_scores`):**
  $$\text{OverallRisk} = \min\big(100.0,\ 0.40 \cdot R_{\text{static}} + 0.60 \cdot R_{\text{behavioral}}\big)$$
  - **Severity Tiers:** `Critical` ($\ge 75$), `High` ($\ge 55$), `Medium` ($\ge 30$), `Low` ($< 30$).
- **Executive Security Reporting (`generate_ai_security_report`):**
  - Uses Google `gemini-1.5-flash` when `GEMINI_API_KEY` is configured in `.env`.
  - Automatically falls back to a structured **Local Explainable AI Engine** when offline/air-gapped, returning prioritized remediation steps (VLAN 999 containment, Telnet shutdown, firmware patching, asset verification) rendered in the rich **Device Forensics** modal.

---

## 6. Subsystem 4: Standards-Compliant SDN Quarantine, Active Policy & Persistence
Implemented in [`backend/core/quarantine.py`](backend/core/quarantine.py) (`QuarantineManager`) and [`backend/core/history_db.py`](backend/core/history_db.py) (`HistoryDB`).

- **Dual Execution Mode:**
  - **`ENFORCEMENT_DRY_RUN=True` (Default Safe Lab Mode):** Simulates SDN isolation without disconnecting live classroom/lab machines while exercising full state transitions, UI badges, and audit logs.
  - **`ENFORCEMENT_DRY_RUN=False` (Active SDN REST Mode):** Dispatches HTTPS bearer-authenticated `POST` requests to `{CONTROLLER_BASE_URL}/devices/{mac}/quarantine` and `/restore` targeting `QUARANTINE_VLAN_ID=999` (compatible with Catalyst Center / ISE / Aruba / UniFi / pfSense middleware).
- **Auto-Quarantine Policy, OS Firewall & Wake-on-LAN:**
  - Configurable `data/quarantine_policy.json` (`auto_quarantine`, `risk_threshold`, `require_ml_attack`, `firewall_containment`) automatically isolates non-gateway/non-local hosts crossing the risk threshold.
  - Optional Windows Firewall IP blocking (`netsh advfirewall firewall`) blocks inbound/outbound traffic for quarantined IPs and removes the rules cleanly on restore.
  - 1-click **Wake-on-LAN (`UDP:9`)** magic packet broadcast (`POST /api/devices/wol`) wakes sleeping LAN endpoints and logs `WAKE_ON_LAN` events.
- **SQLite Persistence & Exports:** `data/dsp_history.db` persists known MAC trust records, scan KPIs, and security alerts across restarts, paired with CSV (`/api/export/devices.csv`, `/api/export/alerts.csv`) and print-ready PDF (`/api/export/report`) exports.
- **Atomic Persistence & Auditability:** Uses a `threading.Lock`, temp-file atomic writes (`data/quarantine_state.json`), and append-only audit records in `logs/quarantine_audit.log`.

---

## 7. Subsystem 5: Host-Only PowerShell/WinRM LAN Deploy Manager
Implemented in [`backend/core/lan_deploy.py`](backend/core/lan_deploy.py) (`LANDeployManager`) and [`backend/scripts/deploy/`](backend/scripts/deploy/).

1. **Active Interface & Authorized Subnet Enforcement:**
   - Enumerates local IPv4 interfaces (`psutil.net_if_addrs()`) and enforces `is_subnet_authorized()` against administrator-configured `authorized_subnets` in `data/lan_deploy_settings.json`.
2. **WinRM Port 5985 Discovery, Hub Merge & Live DNS DHCP Resolution:**
   - Probes TCP Port `5985` (`WinRM`), tagging hosts cleanly as `WinRM Ready`, `Online (WinRM Closed/Blocked)`, or `Offline (Cached)`.
   - Merges active subnet scans with `Hub\Clients\*.json` and `targets.json`, while dynamically re-resolving `.local` mDNS / NetBIOS DNS records so DHCP IP lease shifts (e.g., `SOSMESS_026` moving from `.10` to `172.30.100.29`) never lock out target checkboxes.
3. **1-Click Client Onboarding (`Setup_Client.bat` / `Setup_Client.ps1`) & `/api/lan/register`:**
   - Pre-configures a portable onboarding pair wired to the live DSP server URL (`http://<host_ip>:8000`) via `/api/lan/onboarding` and `/api/lan/onboarding/download/{filename}`.
   - Running `Setup_Client.bat` elevated enables PowerShell Remoting (`Enable-PSRemoting -Force`), opens Windows Firewall TCP `5985` rules across LocalSubnet and private profiles, configures `TrustedHosts`, creates/updates an optional local admin account (`deployadmin`), writes a client JSON record, and POSTs directly to `POST /api/lan/register` over HTTP—no SMB `445` access needed.
4. **Deployment Hub (`D:\DeployShare`) & Direct File Staging:**
   - Scans `Hub\Software\` (`.exe`, `.msi`), `Hub\VMs\` (`.ova`), `Hub\Clients\`, and `Hub\Manifests\`, supporting multipart uploads (`?target=software|vms|staging`) sanitized against path traversal plus Host PC browsing (`/api/lan/browse-local`).
5. **Parallel WinRM `PSSession` Streaming, SHA-256 Verification, Smart Silent Install & `.ova` VM Import:**
   - `WinRM-Worker.ps1`, `Stage-Files.ps1`, `Run-RemoteInstall.ps1`, and `Install-Only.ps1` stream binaries directly over `New-PSSession` (`Copy-Item -ToSession`) to `C:\Deploy` (or custom destination), verify exact byte lengths + `SHA-256` checksums (live-verified on `SOSMESS_026` at `10.31 MB/s`), auto-select quiet installer flags (`/S`, `/qn /norestart`, `/VERYSILENT`, `/quiet`), and import multi-user VirtualBox `.ova` appliances (`VBoxManage`) with full history logged to `data/lan_deploy_history.json` and `logs/lan_deploy_audit.log`.

---

## 8. Frontend UI, Themes & Live Telemetry Animations
Implemented in [`frontend/index.html`](frontend/index.html), [`frontend/css/styles.css`](frontend/css/styles.css), and [`frontend/js/app.js`](frontend/js/app.js).

- **Dual Adaptive Theme:**
  - **Light Theme (Default):** Deep Teal (`#008C95`), Ocean Blue (`#1677E8`), Cool White canvas (`#F5F9FC`), Pure White cards (`#FFFFFF`), Soft Blue-Gray borders (`#D5E5EF`), and Mint highlights (`#B9F0E8`).
  - **Dark Mode:** Pure Neutral Black background (`#000000`), Obsidian cards (`#0B0B0B` / `#141414`), neutral `#242424` borders, and bright Mint-Teal active accents (`#5EEAD4`).
- **Sidebar & Navigation Hierarchy:**
  - **Core Operations:** **Dashboard**, **Devices**, and **LAN Deploy Manager** (`WinRM Targets`, `Payloads: Software/VMs Hub & Files`, `WinRM Execution Control`, `Live PowerShell Console & Verification`, `Client Onboarding / Settings / History`).
  - **Security & Analytics:** **Dynamic Malware Lab** (Live Watch + 5s Live Capture SVG timeline graph + `.pcap` forensics & download), **Network Topology**, **ML Research Metrics**, and **Quarantine & Audit** (Auto-Quarantine Policy, Currently Quarantined Endpoints, SQLite History & CSV/PDF Exports).
- **Orchestrated SVG & CSS Animations:**
  - **Top 4 KPI Conveyor Telemetry Charts (`startLiveSparklines`):** `138 × 48` framed SVGs with scrolling vertical time-grid ticks, 18-point rolling vertical activity bars, smooth Bezier trace curves proportional to live KPI counts, and a pulsing live sample cursor (`x = 130`).
  - **Block 1 → ML Hub → Block 2 Sequential Cascade (`startBlock1Cascade`):** Continuous `@property --beam-deg` rotating `conic-gradient` perimeter borders, top-to-bottom (`2.2s`/step) left-to-right charge sweeps (`::after`), SMIL `<animateMotion>` comet bursts, dynamic hub color matching, and synchronized smooth **Block 2** card border + pastel background transitions (`stream-sky`, `stream-purple`, `stream-amber`, `stream-coral`, `stream-mint`).
  - **Logical L2/L3 Topology & Device Forensics Modal:** Dynamic auto-height `viewBox` topology with blueprint grid, radar gateway rings, animated Bezier spoke flows, click-to-inspect endpoint cards, and rich multi-card **Device Forensics** overlays.

---

## 9. REST API & WebSocket Reference

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Serves DSP single-page web UI ([`frontend/index.html`](frontend/index.html)) |
| `GET /api/dashboard` | Current `subnet`, `gateway`, `local_ip`, `uplink_hops`, KPIs, `devices`, `alerts` |
| `POST /api/scan` | Runs live real-only discovery (`optional subnet`), syncs risk & broadcasts over `/ws` |
| `POST /api/topology/trace` | Runs on-demand 4-hop ICMP traceroute (`trace_l3_uplink`) & updates snapshot |
| `GET /api/ml/metrics` | Returns serialized UNSW-NB15 + IoT-23 metrics (`models/evaluation_metrics.json`) |
| `POST /api/ml/simulate` | Evaluates controlled attack flow (`BOTNET_C2_MIRAI`, `DOS_DDOS`, etc.) via ML funnel |
| `POST /api/ml/analyze-pcap` | Multipart `.pcap`/`.pcapng` upload inspection via Scapy & Dual-Layer ML Funnel |
| `POST /api/ml/live-capture` | Timed live interface packet sniff (`2–15s`), SVG timeline & downloadable `.pcap` |
| `POST /api/ml/watcher/start` | Starts continuous background **Live Watch** traffic monitoring loop |
| `POST /api/ml/watcher/stop` | Stops background **Live Watch** traffic monitoring loop |
| `GET /api/ml/watcher/status` | Returns rolling Live Watch cycle history, packet totals & latest verdict |
| `GET /api/ml/captures/{id}/download` | Downloads saved `.pcap` file from live capture |
| `POST /api/devices/trust` | Marks a newly joined MAC address as trusted and clears its rogue alert |
| `POST /api/devices/wol` | Broadcasts a UDP port `9` Wake-on-LAN magic packet to a device MAC |
| `GET /api/devices/{ip}/report` | Full device telemetry, ML probabilities, static findings & Gemini/Local XAI report |
| `POST /api/quarantine` | Isolates endpoint MAC to `VLAN 999` (Dry-Run / SDN REST / optional `netsh` FW) |
| `POST /api/restore` | Restores quarantined MAC back to its original VLAN & removes any FW block |
| `GET /api/quarantine/policy` | Reads active Auto-Quarantine & OS Firewall containment policy |
| `POST /api/quarantine/policy` | Updates Auto-Quarantine threshold, ML-attack gate & OS Firewall containment |
| `GET /api/history` | Returns persisted SQLite scan snapshots, security alerts & known MAC count |
| `GET /api/export/devices.csv` | Exports discovered endpoint inventory to CSV |
| `GET /api/export/alerts.csv` | Exports persisted SQLite security alerts to CSV |
| `GET /api/export/report` | Generates print-ready executive HTML/PDF security report |
| `GET /api/audit-logs` | Returns latest 100 entries from `logs/quarantine_audit.log` |
| `GET /api/lan/interfaces` | Active host NICs, host WinRM status, Deployment Hub summary, and settings |
| `POST /api/lan/scan` | Scans authorized subnet for WinRM Port `5985` readiness merged with Hub clients |
| `GET /api/lan/targets` | Reconciles `Hub\Clients`, known hosts, and live DNS IP updates without SMB locks |
| `POST /api/lan/register` | HTTP self-registration endpoint called by `Setup_Client.ps1` on client PCs |
| `POST /api/lan/test-auth` | Tests live WinRM Port `5985` / `PSSession` authentication against a target IP |
| `GET /api/lan/hub` | Enumerates Hub `Software/` (`.exe`/`.msi`), `VMs/` (`.ova`), `Clients/`, and manifests |
| `POST /api/lan/hub/pipeline` | Runs PowerShell WinRM `stage`, `install`, or `stage_and_install` pipeline |
| `GET /api/lan/onboarding` | Returns host onboarding URLs and pre-wired `Setup_Client.bat`/`.ps1` metadata |
| `GET /api/lan/onboarding/download/{filename}` | Downloads pre-configured `Setup_Client.bat` or `Setup_Client.ps1` |
| `POST /api/lan/upload-staging` | Stages uploaded files/nested folders (`?target=staging\|software\|vms`) safely |
| `GET /api/lan/browse-local` | Lists files/folders on the Host PC filesystem (`?path=...`) |
| `POST /api/lan/deploy` | Launches parallel WinRM `PSSession` staging with SHA-256 verification |
| `GET /api/lan/jobs/{job_id}` | Polls live client progress, MB/s speed, `C:\Deploy` path & verification status |
| `POST /api/lan/jobs/{job_id}/cancel` | Signals cooperative cancellation for pending/running PowerShell WinRM workers |
| `GET /api/lan/history` | Returns previous WinRM deployment & Hub pipeline job reports |
| `POST /api/lan/settings` | Updates `hub_path`, `winrm_port`, `winrm_auth`, `authorized_subnets`, timeouts, workers |
| `WS /ws` | Live WebSocket broadcast channel pushing `dashboard_update` events |

---

## 10. Configuration, Quickstart & Verification

### 10.1 Environment Variables (`.env`)
- **Server:** `APP_NAME`, `APP_VERSION`, `HOST` (default `0.0.0.0`), `PORT` (default `8000`)
- **Discovery & AI:** `SCAN_TIMEOUT` (default `0.35` seconds), `FINGERBANK_API_KEY`, `GEMINI_API_KEY`, `ANOMALY_THRESHOLD`
- **SDN Quarantine:** `ENFORCEMENT_ENABLED`, `ENFORCEMENT_DRY_RUN` (`True` by default), `QUARANTINE_VLAN_ID` (`999`), `CONTROLLER_BASE_URL`, `CONTROLLER_API_KEY`, `QUARANTINE_STATE_FILE`, `QUARANTINE_AUDIT_LOG`

### 10.2 Installation & Launch
> **Note:** DSP v2.0 runs warning-free on Python 3.14 + `scikit-learn 1.9.0` without external `keyring` or SMB dependencies; WinRM target operations invoke native Windows PowerShell (`powershell.exe`).

```bash
pip install -r requirements.txt
# Optional: retrain Dual-Layer ML models on UNSW-NB15 + IoT-23 datasets
python -m backend.ml.train_and_evaluate
# Start DSP Host Platform (auto-opens http://127.0.0.1:8000)
python run.py
```

### 10.3 Automated End-to-End Verification (`tests/test_e2e.py`)
Running `set PYTHONPATH=.` (or `$env:PYTHONPATH="."` in PowerShell) followed by `python -W default tests/test_e2e.py` exercises 16 automated assertions via FastAPI `TestClient` with zero runtime warnings:
- Web UI serving (`GET / -> 200 OK`) and static asset delivery
- Live real-only discovery (`GET /api/dashboard`) asserting **zero** dummy `00:1A:2B:3C:4D:5E` entries and accurate workstation vs. camera classification
- Live 4-hop L3 upstream traceroute (`POST /api/topology/trace`)
- Persisted UNSW-NB15 + IoT-23 evaluation metrics retrieval (`177,591` train / `83,082` test / `0.9639` OvR ROC-AUC)
- Controlled `BOTNET_C2_MIRAI` simulation & detection through the trained `.joblib` pipeline
- Synthetic 65-packet Scapy `.pcap` upload, feature extraction, and classification
- Dry-Run VLAN 999 quarantine & restoration persistence lifecycle
- PowerShell/WinRM LAN Deploy checks: `/api/lan/interfaces`, `/api/lan/targets`, `/api/lan/register` HTTP client onboarding, `/api/lan/onboarding` script generation, `/api/lan/hub` discovery, `/api/lan/upload-staging` nested & software upload (`Lab01\notes.txt`), `/api/lan/browse-local`, WinRM settings persistence, and history retrieval.

---

## 11. Known Research Boundaries & Future Work
1. **Severe Class Imbalance in UNSW-NB15 Rare Attacks:** While `NORMAL` (`F1 = 0.8399`), `BRUTE_FORCE` (`F1 = 0.8872`), and `NETWORK_SCANNING` (`F1 = 0.6970`) perform strongly across `83,082` unseen test flows, `BOTNET_C2_MIRAI` (`support = 1,160`, `F1 = 0.2492`) and `DOS_DDOS` (`F1 = 0.3988`) exhibit overlap in cross-dataset UNSW mapping. Future iterations can incorporate cost-sensitive focal weighting, SMOTE/ADASYN oversampling, and pure native IoT-23 PCAP flow captures alongside UNSW-NB15.
2. **Host-Only Layer-2 Physical Cabling Blindness:** Without managed switch **SNMP MAC-address tables, LLDP, or CDP**, a single host sensor accurately sees all L2 broadcast endpoints and L3 upstream hops, not hidden switch-to-switch port topologies. Integrating read-only SNMPv3/LLDP polling bridges logical and physical maps.
3. **WinRM-HTTPS PKI & Multi-Node `.ova` Stress Testing:** Live WinRM `PSSession` staging has been verified at `10.31 MB/s` (`SOSMESS_026`, `172.30.100.29`); scheduled classroom extensions add internal PKI certificates for encrypted WinRM over Port `5986` and $N \ge 10$ simultaneous multi-gigabyte `.ova` import benchmarks.
4. **High-Speed Kernel Capture:** Extending Scapy `sniff` with eBPF / XDP or NetFlow/sFlow collector ingestion will eliminate packet drop ceilings above gigabit wire speeds.
