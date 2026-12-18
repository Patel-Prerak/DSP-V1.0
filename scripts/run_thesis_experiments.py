"""
Reproducible Thesis Experimental Suite & Publication Figure Generator
=====================================================================
Executes controlled empirical benchmarks strictly on DSP's verified datasets
and subsystems without modifying production models:
  1. 7-Model Comparative Baseline & Cost-Sensitive Balancing Ablation (177,591 train / 83,082 test)
  2. Multi-Class OvR ROC Curves & Level-1 Isolation Forest Threshold Sweep
  3. Controlled 5-Profile Risk Fusion & Baseline Deviation Analysis
  4. Real Host PC Discovery, L3 Traceroute, PCAP Ingestion, & Local Disk SHA-256 Micro-Benchmarks
Generates high-resolution (300 DPI) PNG plots in NFSU_MTech_Thesis_DSP/images/
and persists exact observed measurements to models/thesis_extended_benchmarks.json.
"""

import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np
import pandas as pd
import seaborn as sns
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    RandomForestClassifier,
    VotingClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import label_binarize
from sklearn.tree import DecisionTreeClassifier

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.core.discovery import DeviceDiscoveryEngine
from backend.core.lan_deploy import compute_sha256
from backend.core.risk_engine import combine_risk_scores, compute_static_risk
from backend.ml.dual_layer_funnel import DualLayerMLFunnel
from backend.ml.feature_extractor import FEATURE_NAMES
from backend.ml.pcap_analyzer import analyze_pcap_file, simulate_attack_traffic
from backend.ml.train_and_evaluate import (
    ATTACK_CLASSES,
    generate_iot23_calibration,
    map_unsw_to_features,
)

THESIS_IMG_DIR = BASE_DIR / "NFSU_MTech_Thesis_DSP" / "images"
THESIS_IMG_DIR.mkdir(parents=True, exist_ok=True)
OUT_JSON = BASE_DIR / "models" / "thesis_extended_benchmarks.json"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 11.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "figure.dpi": 300,
    "savefig.dpi": 300,
})


def load_exact_splits():
    datasets_dir = BASE_DIR / "data" / "datasets"
    df_train = pd.read_csv(datasets_dir / "UNSW_NB15_training-set.csv")
    df_test = pd.read_csv(datasets_dir / "UNSW_NB15_testing-set.csv")

    X_unsw_tr, y_unsw_tr = map_unsw_to_features(df_train)
    X_unsw_te, y_unsw_te = map_unsw_to_features(df_test)

    X_iot, y_iot = generate_iot23_calibration(n_per_class=600, seed=42)
    perm = np.random.default_rng(42).permutation(len(X_iot))
    X_iot, y_iot = X_iot[perm], y_iot[perm]

    X_train = np.vstack([X_unsw_tr, X_iot[:2250]])
    y_train = np.concatenate([y_unsw_tr, y_iot[:2250]])
    X_test = np.vstack([X_unsw_te, X_iot[2250:]])
    y_test = np.concatenate([y_unsw_te, y_iot[2250:]])

    funnel = DualLayerMLFunnel(base_dir=BASE_DIR)
    bundle = {
        "scaler": funnel.scaler,
        "level1_isolation_forest": funnel.level1_iso,
        "level2_ensemble": funnel.level2_ensemble,
    }
    scaler = funnel.scaler
    X_train_scaled = scaler.transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    return X_train_scaled, y_train, X_test_scaled, y_test, bundle


def eval_classifier(name, clf, X_train, y_train, X_test, y_test, prefit=False, fit_time_override=None):
    if not prefit:
        t0 = time.perf_counter()
        clf.fit(X_train, y_train)
        train_s = round(time.perf_counter() - t0, 2)
    else:
        train_s = fit_time_override

    t_inf = time.perf_counter()
    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)
    inf_ms = round(((time.perf_counter() - t_inf) / len(X_test)) * 1000.0, 4)

    mirai_idx = ATTACK_CLASSES.index("BOTNET_C2_MIRAI")
    mirai_f1 = float(f1_score(y_test == mirai_idx, y_pred == mirai_idx, zero_division=0))
    mirai_rec = float(recall_score(y_test == mirai_idx, y_pred == mirai_idx, zero_division=0))

    return {
        "model": name,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision_weighted": round(float(precision_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "recall_weighted": round(float(recall_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "roc_auc_ovr": round(float(roc_auc_score(y_test, y_prob, multi_class="ovr", average="weighted")), 4),
        "mirai_recall": round(mirai_rec, 4),
        "mirai_f1": round(mirai_f1, 4),
        "train_time_sec": train_s,
        "inference_ms_per_flow": inf_ms,
    }


def run_model_benchmarks(X_tr, y_tr, X_te, y_te, bundle):
    with open(BASE_DIR / "models" / "evaluation_metrics.json", "r", encoding="utf-8") as f:
        orig_metrics = json.load(f)

    results = []
    # 1. Logistic Regression
    results.append(eval_classifier(
        "Logistic Regression (Linear)",
        LogisticRegression(max_iter=300, random_state=42),
        X_tr, y_tr, X_te, y_te,
    ))
    # 2. Decision Tree
    results.append(eval_classifier(
        "Decision Tree (depth=24)",
        DecisionTreeClassifier(max_depth=24, min_samples_leaf=2, random_state=42),
        X_tr, y_tr, X_te, y_te,
    ))
    # 3. Neural Network (MLP)
    results.append(eval_classifier(
        "MLP Neural Network (64-32)",
        MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=50, early_stopping=True, random_state=42),
        X_tr, y_tr, X_te, y_te,
    ))
    # 4. Standalone Random Forest
    results.append(eval_classifier(
        "Random Forest (200 trees)",
        RandomForestClassifier(n_estimators=200, max_depth=24, min_samples_leaf=2, random_state=42, n_jobs=-1),
        X_tr, y_tr, X_te, y_te,
    ))
    # 5. Standalone HistGBM
    results.append(eval_classifier(
        "HistGradientBoosting (300 iter)",
        HistGradientBoostingClassifier(max_iter=300, max_depth=12, learning_rate=0.08, random_state=42),
        X_tr, y_tr, X_te, y_te,
    ))
    # 6. Proposed DSP Level 2 Voting Ensemble (prefit bundle)
    results.append(eval_classifier(
        "DSP Voting Ensemble (RF+HistGBM)",
        bundle["level2_ensemble"],
        X_tr, y_tr, X_te, y_te,
        prefit=True,
        fit_time_override=orig_metrics.get("training_time_sec", 41.04),
    ))
    # 7. Cost-Sensitive Class-Balanced Ensemble Ablation
    bal_rf = RandomForestClassifier(
        n_estimators=200, max_depth=24, min_samples_leaf=2, class_weight="balanced_subsample", random_state=42, n_jobs=-1
    )
    bal_hgb = HistGradientBoostingClassifier(
        max_iter=300, max_depth=12, learning_rate=0.08, class_weight="balanced", random_state=42
    )
    bal_ens = VotingClassifier(estimators=[("rf", bal_rf), ("hgb", bal_hgb)], voting="soft", weights=[1.0, 1.5])
    results.append(eval_classifier(
        "Class-Balanced Ensemble Ablation",
        bal_ens,
        X_tr, y_tr, X_te, y_te,
    ))
    return results, orig_metrics


def run_l1_threshold_sweep(X_te, y_te, bundle):
    iso = bundle["level1_isolation_forest"]
    raw_df = iso.decision_function(X_te)
    l1_pred = iso.predict(X_te)
    scores = np.clip(0.5 - raw_df * 2.2, 0.0, 1.0)
    y_true_bin = (y_te != 0).astype(int)
    mirai_mask = (y_te == ATTACK_CLASSES.index("BOTNET_C2_MIRAI"))

    sweep = []
    for tau in [0.35, 0.45, 0.50, 0.55, 0.65, 0.75]:
        flagged = ((l1_pred == -1) | (scores >= tau)).astype(int)
        pure_thr = (scores >= tau).astype(int)
        # Report pure score threshold metrics as well as hybrid OR rule
        tp = int(np.sum((pure_thr == 1) & (y_true_bin == 1)))
        fp = int(np.sum((pure_thr == 1) & (y_true_bin == 0)))
        tn = int(np.sum((pure_thr == 0) & (y_true_bin == 0)))
        mirai_caught = int(np.sum((pure_thr == 1) & mirai_mask))
        sweep.append({
            "tau": tau,
            "accuracy": round(float(accuracy_score(y_true_bin, pure_thr)), 4),
            "precision": round(float(precision_score(y_true_bin, pure_thr, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true_bin, pure_thr, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true_bin, pure_thr, zero_division=0)), 4),
            "fpr": round(float(fp / max(fp + tn, 1)), 4),
            "mirai_catch_rate": round(float(mirai_caught / max(int(np.sum(mirai_mask)), 1)), 4),
            "hybrid_or_recall": round(float(recall_score(y_true_bin, flagged, zero_division=0)), 4),
        })
    return sweep


def run_risk_profile_study():
    funnel = DualLayerMLFunnel(base_dir=BASE_DIR)
    scenarios = [
        ("Dahua IP Camera", "Dahua Technology", [80, 554, 8000], False),
        ("Workstation / PC", "Intel Corporate", [139, 445, 8000], False),
    ]
    profiles = ["NORMAL", "NETWORK_SCANNING", "BRUTE_FORCE", "DOS_DDOS", "BOTNET_C2_MIRAI"]
    records = []
    for cat, vendor, ports, is_stealth in scenarios:
        dev = {"ip": "192.168.137.50", "category": cat, "vendor": vendor, "open_ports": ports, "is_stealth": is_stealth}
        static_res = compute_static_risk(dev)
        for idx, prof in enumerate(profiles):
            ip_tag = f"10.99.0.{idx + 10 if cat.startswith('Dahua') else idx + 50}"
            ml_res = simulate_attack_traffic(ip_tag, cat, prof, funnel)
            comb = combine_risk_scores(static_res["static_risk_score"], ml_res["behavioral_risk_score"])
            records.append({
                "device_type": cat,
                "profile": prof,
                "l1_anomaly": ml_res["level1_anomaly"],
                "l1_score": ml_res["anomaly_score"],
                "l2_pred": ml_res["level2_class"],
                "l2_conf_pct": ml_res["confidence_pct"],
                "max_shift_ratio": ml_res["baseline_comparison"]["max_deviation_ratio"],
                "static_risk": static_res["static_risk_score"],
                "behavioral_risk": ml_res["behavioral_risk_score"],
                "overall_risk": comb["overall_risk_score"],
                "risk_level": comb["risk_level"],
            })
    return records


def run_operational_microbenchmarks():
    funnel = DualLayerMLFunnel(base_dir=BASE_DIR)
    eng = DeviceDiscoveryEngine()

    t0 = time.perf_counter()
    disc = eng.discover()
    disc_sec = round(time.perf_counter() - t0, 2)

    t1 = time.perf_counter()
    hops = eng.trace_l3_uplink(max_hops=4)
    trace_sec = round(time.perf_counter() - t1, 2)

    # PCAP ingestion latency across 65 and 1,000 packets (explicit MACs avoid Scapy ARP lookup per packet)
    pcap_stats = []
    for n_pkts in (65, 1000):
        pkts = [
            Ether(src="70:CF:49:71:6F:2E", dst="00:11:22:33:44:55")
            / IP(src="10.0.0.99", dst=f"192.168.1.{(i % 200) + 2}")
            / TCP(dport=23 + (i % 50), flags="S")
            for i in range(n_pkts)
        ]
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
            p_path = tmp.name
        wrpcap(p_path, pkts)
        tp0 = time.perf_counter()
        res = analyze_pcap_file(p_path, funnel)
        elapsed_ms = round((time.perf_counter() - tp0) * 1000.0, 2)
        os.remove(p_path)
        pcap_stats.append({"packets": n_pkts, "elapsed_ms": elapsed_ms, "hosts": res["hosts_analyzed"]})

    # Host Local Staging SHA-256 + Atomic Copy Benchmark (1 MB, 10 MB, 25 MB)
    disk_bench = []
    with tempfile.TemporaryDirectory() as td:
        src_dir = Path(td) / "src"
        dst_dir = Path(td) / "dst"
        src_dir.mkdir()
        dst_dir.mkdir()
        rng = np.random.default_rng(7)
        for mb in (1, 10, 25):
            f_src = src_dir / f"payload_{mb}mb.bin"
            f_src.write_bytes(rng.bytes(mb * 1024 * 1024))
            th0 = time.perf_counter()
            h_src = compute_sha256(f_src)
            hash_s = max(time.perf_counter() - th0, 1e-5)

            tc0 = time.perf_counter()
            f_tmp = dst_dir / f".{f_src.name}.dsp_tmp"
            f_dst = dst_dir / f_src.name
            shutil.copy2(f_src, f_tmp)
            os.replace(f_tmp, f_dst)
            h_dst = compute_sha256(f_dst)
            copy_s = max(time.perf_counter() - tc0, 1e-5)
            assert h_src == h_dst
            disk_bench.append({
                "size_mb": mb,
                "sha256_throughput_mbps": round(mb / hash_s, 1),
                "atomic_copy_verify_mbps": round(mb / copy_s, 1),
                "elapsed_ms": round(copy_s * 1000.0, 1),
            })

    return {
        "live_discovery": {
            "subnet": disc["subnet"],
            "gateway": disc["gateway"],
            "local_ip": disc["local_ip"],
            "devices_found": len(disc["devices"]),
            "duration_sec": disc_sec,
        },
        "l3_traceroute": {"hops_measured": len(hops), "duration_sec": trace_sec},
        "pcap_ingestion": pcap_stats,
        "local_staging_sha256": disk_bench,
    }


def make_architecture_figure():
    """Generate 300 DPI Block Architecture schematic (fig_dsp_architecture.png)."""
    fig, ax = plt.subplots(figsize=(11, 5.2))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 52)
    ax.axis("off")
    ax.set_title("Device Surveillance Platform (DSP v1.0) — Autonomous Host-Only Architecture", pad=12, fontsize=13.5, fontweight="bold")

    def draw_box(x, y, w, h, title, body, edge="#008C95", fill="#F2F9FA"):
        box = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.6,rounding_size=1.8", edgecolor=edge, facecolor=fill, linewidth=1.8)
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 3.0, title, ha="center", va="top", fontsize=9.8, fontweight="bold", color=edge)
        ax.text(x + w / 2, y + h / 2 - 1.5, body, ha="center", va="center", fontsize=8.3, color="#1E293B", linespacing=1.35)

    draw_box(2, 28, 28, 19, "Block 1: Host-Only Sensing", "OS Route Table & NIC (psutil)\nScapy ARP + Win SendARP (128T)\n0.35s TCP Scan (16 IoT/OT Ports)\nOUI + LAA Stealth + Banner/TLS\nScapy rdpcap / sniff & Live Watch", "#0284C7", "#F0F9FF")
    draw_box(36, 28, 28, 19, "Block 2: Dual-Layer ML & Risk", "12D Flow Feature Matrix + Scaler\nL1: Isolation Forest (150 Trees)\nL2: RF(200) + HistGBM(300) Ensemble\nPer-Device EMA Baseline (alpha=0.25)\nRisk Fusion (40% Static + 60% ML)", "#008C95", "#E8FBF8")
    draw_box(70, 28, 28, 19, "Block 3: Response & Ops", "Cloud-Optional Gemini / Local XAI\nSDN VLAN 999 + netsh + WoL\nSQLite HistoryDB & CSV/PDF Export\nWinRM Deploy (Port 5985 + Hub)\nSilent SW/OVA + SHA-256 + /register", "#1677E8", "#EFF6FF")

    draw_box(12, 4, 34, 15, "Web SOC Console & Telemetry", "FastAPI + WebSocket (/ws) Live Push\nLive Watch Timeline & Proto Pills\nLogical L2 / Measured L3 SVG Map\nSOC Dashboard & Forensics Modal", "#6D28D9", "#F5F3FF")
    draw_box(54, 4, 34, 15, "Verification & Corpus Storage", "UNSW-NB15 (175.3K + 82.3K Flows)\nSynth. IoT Profiles (3,000 Flows)\nSerialized .joblib Model Bundle\n16-Check Automated E2E Test Suite", "#047857", "#ECFDF5")

    arrow_kw = dict(arrowstyle="-|>,head_width=0.45,head_length=0.7", lw=2.0, color="#008C95")
    ax.annotate("", xy=(35.3, 37.5), xytext=(30.7, 37.5), arrowprops=arrow_kw)
    ax.annotate("", xy=(69.3, 37.5), xytext=(64.7, 37.5), arrowprops=arrow_kw)
    ax.annotate("", xy=(29, 27.3), xytext=(29, 19.7), arrowprops=dict(arrowstyle="<->,head_width=0.4", lw=1.6, color="#6D28D9"))
    ax.annotate("", xy=(71, 27.3), xytext=(71, 19.7), arrowprops=dict(arrowstyle="<->,head_width=0.4", lw=1.6, color="#047857"))
    plt.tight_layout()
    fig.savefig(THESIS_IMG_DIR / "fig_dsp_architecture.png")
    plt.close(fig)


def make_timeline_figure():
    """Generate 300 DPI Phased Project Execution Timeline (fig_project_timeline.png)."""
    phases = [
        ("Phase 1: Problem Framing & Threat Model\n(Oct 9, 2026)", 6.0, 6.0, "[Completed]  Threat taxonomy & initial DSP blueprint", True, "#008C95"),
        ("Phase 2: Literature Survey & Baseline Spec\n(Nov 12, 2026)", 28.0, 11.0, "[Completed]  Baseline platform report & research gaps", True, "#1677E8"),
        ("Phase 3: Dual-Layer ML Funnel Engineering\n(Dec 1 - Dec 3, 2026)", 50.0, 3.5, "[Completed]  177.6k/83.1k split, IsoForest + RF/HistGBM", True, "#008C95"),
        ("Phase 4: Risk Engine, SDN & LAN Orchestrator\n(Dec 3, 2026)", 52.8, 3.5, "[Completed]  40/60 risk fusion, VLAN 999 Dry-Run, LAN Hub", True, "#1677E8"),
        ("Phase 5: Real-Only Discovery & UI/E2E Suite\n(Dec 12 - Dec 13, 2026)", 59.5, 4.2, "[Completed]  SendARP, LAA, L3 trace, Cool-Teal/Black SOC UI", True, "#008C95"),
        ("Phase 6: Ablation, 95-Host & WinRM Validation\n(Dec 14, 2026)", 62.2, 3.3, "[Completed]  4.10x scan, WinRM 10.31 MB/s, Py3.14, 16/16 E2E", True, "#1677E8"),
        ("Phase 7 (Pending): Native IoT-23, SNMPv3,\neBPF, Multi-OVA & PKI Tests (Future Scope)", 66.8, 11.4, "[Pending]  Scheduled post-submission research", False, "#FDBA74"),
    ]

    fig, ax = plt.subplots(figsize=(13.5, 5.8))
    ax.set_facecolor("#FAFCFE")
    ax.set_xlim(0, 107)
    ax.set_ylim(-0.7, 6.8)
    ax.invert_yaxis()

    for idx, (label, start, dur, desc, done, color) in enumerate(phases):
        if done:
            ax.barh(idx, dur, left=start, height=0.56, color=color, edgecolor="#0F172A", linewidth=0.9, zorder=3)
            ax.text(start + dur + 0.9, idx, desc, va="center", ha="left", fontsize=9.2, fontweight="bold", color="#0F172A")
        else:
            ax.barh(idx, dur, left=start, height=0.56, color=color, edgecolor="#B45309", linewidth=1.1, hatch="///", alpha=0.88, zorder=3)
            ax.text(start + dur / 2, idx, "Pending", va="center", ha="center", fontsize=9.0, fontweight="bold", color="#7C2D12",
                    bbox=dict(boxstyle="round,pad=0.22", facecolor="#FFFBEB", edgecolor="none", alpha=0.92), zorder=4)
            ax.text(start + dur + 0.9, idx, desc, va="center", ha="left", fontsize=9.2, fontweight="bold", style="italic", color="#9A3412")

    cutoff_x = 66.0
    ax.axvline(cutoff_x, color="#DC2626", linestyle="--", linewidth=1.6, zorder=2)
    ax.text(cutoff_x - 1.0, -0.45, "Evaluation Cutoff (Dec 14, 2026)", ha="right", va="center", fontsize=9.0, fontweight="bold", color="#DC2626",
            bbox=dict(boxstyle="round,pad=0.28", facecolor="#FEF2F2", edgecolor="#FECACA", linewidth=0.9))

    ax.set_yticks(range(len(phases)))
    ax.set_yticklabels([p[0] for p in phases], fontsize=8.8, fontweight="bold", color="#1E293B")
    tick_x = [0, 14, 27, 40, 52, 64, 78]
    tick_lbl = ["Oct 1", "Oct 15", "Nov 1", "Nov 15", "Dec 1", "Dec 14\n(Current)", "Post-Dec\n2026+"]
    ax.set_xticks(tick_x)
    ax.set_xticklabels(tick_lbl, fontsize=9.0, color="#334155")
    ax.grid(axis="x", linestyle=":", color="#CBD5E1", alpha=0.8, zorder=1)
    ax.set_title("Device Surveillance Platform (DSP v2.0) — Complete Project Execution Timeline & Status", pad=14, fontsize=12.5, color="#0F172A")

    legend_handles = [
        patches.Patch(facecolor="#008C95", edgecolor="#0F172A", label="Completed Milestone (Verified in Codebase / Field Validation)"),
        patches.Patch(facecolor="#FDBA74", edgecolor="#B45309", hatch="///", label="Pending / Future Scope Objective (Post-Submission)"),
    ]
    ax.legend(handles=legend_handles, loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=True, facecolor="#FFFFFF", edgecolor="#E2E8F0", fontsize=9.2)
    plt.tight_layout()
    fig.savefig(THESIS_IMG_DIR / "fig_project_timeline.png", bbox_inches="tight")
    plt.close(fig)


def make_figures(orig_metrics, model_res, X_te, y_te, bundle, l1_sweep, risk_records):
    # 1. System Architecture & Project Timeline Schematics
    make_architecture_figure()
    make_timeline_figure()

    # 2. Confusion Matrix Heatmap (fig_confusion_matrix.png)
    cm = np.array(orig_metrics["level2_ensemble"]["confusion_matrix"])
    short_cls = ["NORMAL", "RECON", "DOS/FUZZ", "EXPLOIT/\nGENERIC", "BACKDOOR/\nWORM"]
    cm_pct = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1) * 100.0
    annot = np.array([[f"{cm[i, j]:,}\n({cm_pct[i, j]:.1f}%)" for j in range(5)] for i in range(5)])
    fig, ax = plt.subplots(figsize=(8.6, 6.6))
    sns.heatmap(cm_pct, annot=annot, fmt="", cmap="YlGnBu", cbar_kws={"label": "Row-Normalized Recall (%)"},
                xticklabels=short_cls, yticklabels=short_cls, linewidths=0.7, linecolor="#E2E8F0",
                annot_kws={"fontsize": 9.2, "fontweight": "bold"}, ax=ax)
    ax.set_xlabel("Predicted Class", fontweight="bold", fontsize=10.5)
    ax.set_ylabel("Ground Truth Class (UNSW-NB15 + Synth. IoT)", fontweight="bold", fontsize=10.5)
    ax.set_title("Level 2 Ensemble Holdout Confusion Matrix (N = 83,082 Flows)", fontsize=12, fontweight="bold", pad=10)
    plt.tight_layout()
    fig.savefig(THESIS_IMG_DIR / "fig_confusion_matrix.png")
    plt.close(fig)

    # 3. Feature Importance Bar Chart (fig_feature_importance.png)
    imps = sorted(orig_metrics["feature_importances"].items(), key=lambda kv: kv[1])
    names = [k for k, _ in imps]
    vals = [v * 100.0 for _, v in imps]
    fig, ax = plt.subplots(figsize=(8.5, 5.2))
    colors = plt.cm.GnBu(np.linspace(0.35, 0.92, len(vals)))
    bars = ax.barh(names, vals, color=colors, edgecolor="#0F4FA8", linewidth=0.5)
    for bar, v in zip(bars, vals):
        ax.text(v + 0.25, bar.get_y() + bar.get_height() / 2, f"{v:.2f}%", va="center", fontsize=8.5, fontweight="bold")
    ax.set_xlim(0, max(vals) * 1.18)
    ax.set_xlabel("Gini Split Importance (%)", fontweight="bold")
    ax.set_title("Random Forest Behavioral Feature Importance Ranking (12D Vector)")
    ax.grid(axis="x", linestyle="--", alpha=0.45)
    plt.tight_layout()
    fig.savefig(THESIS_IMG_DIR / "fig_feature_importance.png")
    plt.close(fig)

    # 4. 7-Model Comparative Benchmark Chart (fig_model_comparison.png)
    short_m = ["LogReg", "DecTree", "MLP(64-32)", "RF(200)", "HistGBM", "DSP Voting\n(Proposed)", "Balanced\nAblation"]
    x = np.arange(len(model_res))
    w = 0.24
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(9.2, 8.2), gridspec_kw={"height_ratios": [1.15, 1.0]})
    ax1.bar(x - w, [r["f1_weighted"] * 100 for r in model_res], width=w, label="Weighted F1 (%)", color="#008C95")
    ax1.bar(x,     [r["f1_macro"] * 100 for r in model_res], width=w, label="Macro F1 (%)", color="#1677E8")
    ax1.bar(x + w, [r["roc_auc_ovr"] * 100 for r in model_res], width=w, label="OvR ROC-AUC (%)", color="#34D399")
    ax1.set_xticks(x)
    ax1.set_xticklabels(short_m, fontsize=8.2)
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Score (%)", fontweight="bold")
    ax1.set_title("Holdout Classification Performance (N = 83,082)")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="lower right", fontsize=8.2)

    mirai_r = [r["mirai_recall"] * 100 for r in model_res]
    mirai_f = [r["mirai_f1"] * 100 for r in model_res]
    ax2.bar(x - 0.18, mirai_r, width=0.36, label="BACKDOOR/WORM Recall (%)", color="#F59E0B")
    ax2.bar(x + 0.18, mirai_f, width=0.36, label="BACKDOOR/WORM F1 (%)", color="#E11D48")
    ax2.set_xticks(x)
    ax2.set_xticklabels(short_m, fontsize=8.5)
    ax2.set_ylabel("Score (%)", fontweight="bold")
    ax2.set_title("BACKDOOR/WORM Rare-Class Ablation", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(fontsize=8.2)
    plt.tight_layout()
    fig.savefig(THESIS_IMG_DIR / "fig_model_comparison.png")
    plt.close(fig)

    # 5. Multi-Class OvR ROC Curves + L1 Threshold Sweep (fig_roc_l1_sensitivity.png)
    y_bin = label_binarize(y_te, classes=list(range(len(ATTACK_CLASSES))))
    y_prob = bundle["level2_ensemble"].predict_proba(X_te)
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(8.8, 8.4))
    cls_cols = ["#008C95", "#1677E8", "#F59E0B", "#10B981", "#E11D48"]
    honest_names = ["NORMAL", "RECON", "DOS/FUZZ", "EXPLOIT/GENERIC", "BACKDOOR/WORM"]
    for i, (cls, col) in enumerate(zip(honest_names, cls_cols)):
        fpr, tpr, _ = roc_curve(y_bin[:, i], y_prob[:, i])
        auc_v = roc_auc_score(y_bin[:, i], y_prob[:, i])
        ax1.plot(fpr, tpr, color=col, lw=1.9, label=f"{cls} (AUC={auc_v:.3f})")
    ax1.plot([0, 1], [0, 1], "k--", lw=1.0, alpha=0.5)
    ax1.set_xlabel("False Positive Rate", fontweight="bold")
    ax1.set_ylabel("True Positive Rate", fontweight="bold")
    ax1.set_title("Per-Class OvR ROC Curves (Level 2 Ensemble)")
    ax1.legend(loc="lower right", fontsize=7.8)
    ax1.grid(alpha=0.35)

    taus = [r["tau"] for r in l1_sweep]
    ax2.plot(taus, [r["precision"] * 100 for r in l1_sweep], "o-", color="#008C95", lw=2, label="Precision (%)")
    ax2.plot(taus, [r["recall"] * 100 for r in l1_sweep], "s-", color="#1677E8", lw=2, label="Recall (%)")
    ax2.plot(taus, [r["f1"] * 100 for r in l1_sweep], "^-", color="#059669", lw=2, label="Binary F1 (%)")
    ax2.plot(taus, [r["fpr"] * 100 for r in l1_sweep], "d--", color="#E11D48", lw=1.8, label="False Positive Rate (%)")
    ax2.axvline(0.55, color="#F59E0B", linestyle=":", lw=1.8, label="DSP Cutoff (0.55)")
    ax2.set_xlabel(r"Level 1 Anomaly Cutoff $\tau_{\mathrm{iso}}$", fontweight="bold")
    ax2.set_ylabel("Percentage (%)", fontweight="bold")
    ax2.set_title("Level 1 Isolation Forest Sensitivity Sweep")
    ax2.legend(fontsize=7.8)
    ax2.grid(alpha=0.35)
    plt.tight_layout()
    fig.savefig(THESIS_IMG_DIR / "fig_roc_l1_sensitivity.png")
    plt.close(fig)

    # 6. Attack Profile Static vs Behavioral vs Fused Risk (fig_attack_risk_profiles.png)
    fig, axes = plt.subplots(2, 1, figsize=(9.0, 8.2), sharex=True)
    for ax, dev_lbl in zip(axes, ["Workstation / PC", "Dahua IP Camera"]):
        sub = [r for r in risk_records if r["device_type"] == dev_lbl]
        px = np.arange(len(sub))
        pw = 0.25
        ax.bar(px - pw, [r["static_risk"] for r in sub], width=pw, label="Static Risk", color="#94A3B8")
        ax.bar(px,      [r["behavioral_risk"] for r in sub], width=pw, label="Behavioral ML Risk", color="#1677E8")
        ax.bar(px + pw, [r["overall_risk"] for r in sub], width=pw, label="Overall Fused (40/60)", color="#008C95")
        ax.axhline(55.0, color="#F59E0B", linestyle="--", lw=1.2, label="High Risk (55)")
        ax.axhline(75.0, color="#E11D48", linestyle="--", lw=1.2, label="Critical (75)")
        ax.set_xticks(px)
        ax.set_xticklabels(["Normal", "Recon", "Exploit / Generic", "DoS / Fuzz", "Backdoor / Worm"], fontsize=9.2)
        ax.set_ylim(0, 112)
        ax.set_ylabel("Risk Score (0 - 100)", fontweight="bold")
        ax.set_title(f"Risk Escalation: {dev_lbl}", fontweight="bold")
        ax.grid(axis="y", linestyle="--", alpha=0.35)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, 0.99), ncol=5, fontsize=8.4, frameon=True)
    plt.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(THESIS_IMG_DIR / "fig_attack_risk_profiles.png")
    plt.close(fig)


def main():
    print("[1/5] Loading exact UNSW-NB15 + IoT-23 splits and DSP joblib bundle...")
    X_tr, y_tr, X_te, y_te, bundle = load_exact_splits()

    print("[2/5] Running 7-model benchmark & class-balanced ablation on 83,082 test flows...")
    model_res, orig_metrics = run_model_benchmarks(X_tr, y_tr, X_te, y_te, bundle)

    print("[3/5] Running Level 1 Isolation Forest threshold sweep...")
    l1_sweep = run_l1_threshold_sweep(X_te, y_te, bundle)

    print("[4/5] Running controlled 5-profile risk fusion & host micro-benchmarks...")
    risk_records = run_risk_profile_study()
    ops_bench = run_operational_microbenchmarks()

    print("[5/5] Generating 300 DPI thesis figures...")
    make_figures(orig_metrics, model_res, X_te, y_te, bundle, l1_sweep, risk_records)

    payload = {
        "model_comparison": model_res,
        "l1_threshold_sweep": l1_sweep,
        "risk_profile_study": risk_records,
        "operational_microbenchmarks": ops_bench,
    }
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
