"""Generate the 16-slide M.Tech Major Project 1 presentation for DSP v1.0
matching the Beamer Madrid-style layout of M__Tech_PPT_Template.pdf.
"""
from __future__ import annotations

import os
from pathlib import Path
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.oxml import parse_xml
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent.parent
IMG_DIR = ROOT / "NFSU_MTech_Thesis_DSP" / "images"
OUT_PPTX = ROOT / "DSP_MTech_Major_Project_1.pptx"

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)

NAVY = RGBColor(25, 55, 91)
NAVY_MID = RGBColor(33, 70, 114)
NAVY_DARK = RGBColor(19, 43, 72)
RED_HDR = RGBColor(185, 28, 28)
GREEN_HDR = RGBColor(15, 81, 50)

BG_BLUE = RGBColor(238, 242, 246)
BG_RED = RGBColor(253, 236, 236)
BG_GREEN = RGBColor(236, 245, 238)
ROW_ALT = RGBColor(244, 247, 251)

TEXT_DARK = RGBColor(28, 34, 44)
TEXT_MUTED = RGBColor(75, 85, 99)
WHITE = RGBColor(255, 255, 255)
BORDER_GRAY = RGBColor(200, 210, 224)

FONT_NAME = "Calibri"
TOTAL_SLIDES = 16


def set_cell_border(cell, top=None, bottom=None, left=None, right=None):
    """Apply clean horizontal-only or custom XML borders to a table cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    for tag, spec in [("lnT", top), ("lnB", bottom), ("lnL", left), ("lnR", right)]:
        for existing in tcPr.findall(qn(f"a:{tag}")):
            tcPr.remove(existing)
        if spec is None:
            ln = parse_xml(f'<a:{tag} xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" w="0"><a:noFill/></a:{tag}>')
        else:
            color_hex, width_pt = spec
            w_emu = int(width_pt * 12700)
            ln = parse_xml(
                f'<a:{tag} xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" w="{w_emu}">'
                f'<a:solidFill><a:srgbClr val="{color_hex}"/></a:solidFill></a:{tag}>'
            )
        tcPr.append(ln)


def add_footer(slide, page_num: int):
    """Add the 3-segment Beamer Madrid-style footer bar."""
    h = Inches(0.28)
    y = SLIDE_H - h
    segments = [
        (Inches(0.0), Inches(4.2), NAVY_DARK, "Prerak Patel (SCSDF)", PP_ALIGN.LEFT),
        (Inches(4.2), Inches(5.333), NAVY_MID, "M.Tech Major Project 1", PP_ALIGN.CENTER),
        (Inches(9.533), Inches(3.8), NAVY_DARK, f"December 16, 2026    {page_num} / {TOTAL_SLIDES}", PP_ALIGN.RIGHT),
    ]
    for x, w, color, text, align in segments:
        box = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, w, h)
        box.fill.solid()
        box.fill.fore_color.rgb = color
        box.line.fill.background()
        tf = box.text_frame
        tf.word_wrap = False
        tf.margin_left = Inches(0.14)
        tf.margin_right = Inches(0.14)
        tf.margin_top = Inches(0.02)
        tf.margin_bottom = Inches(0.02)
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = tf.paragraphs[0]
        p.alignment = align
        r = p.add_run()
        r.text = text
        r.font.name = FONT_NAME
        r.font.size = Pt(10)
        r.font.color.rgb = WHITE


def add_header(slide, title: str, page_num: int):
    """Add the Navy top frame title bar + bottom footer."""
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), SLIDE_W, Inches(0.68))
    bar.fill.solid()
    bar.fill.fore_color.rgb = NAVY
    bar.line.fill.background()
    tf = bar.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.45)
    tf.margin_right = Inches(0.45)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    r = p.add_run()
    r.text = title
    r.font.name = FONT_NAME
    r.font.size = Pt(21)
    r.font.bold = True
    r.font.color.rgb = WHITE
    add_footer(slide, page_num)


def add_card(
    slide,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    hdr_color: RGBColor,
    bg_color: RGBColor,
    items: list[tuple[str, str]] | list[str],
    font_size: int = 13,
    numbered: bool = False,
):
    """Draw a Beamer-style block card with colored header strip and soft body."""
    hdr_h = 0.38
    body = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    body.adjustments[0] = 0.02
    body.fill.solid()
    body.fill.fore_color.rgb = bg_color
    body.line.color.rgb = hdr_color
    body.line.width = Pt(0.75)

    hdr = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(hdr_h))
    hdr.fill.solid()
    hdr.fill.fore_color.rgb = hdr_color
    hdr.line.fill.background()
    htf = hdr.text_frame
    htf.margin_left = Inches(0.18)
    htf.vertical_anchor = MSO_ANCHOR.MIDDLE
    hp = htf.paragraphs[0]
    hr = hp.add_run()
    hr.text = title
    hr.font.name = FONT_NAME
    hr.font.size = Pt(14)
    hr.font.bold = True
    hr.font.color.rgb = WHITE

    tb = slide.shapes.add_textbox(Inches(x + 0.16), Inches(y + hdr_h + 0.08), Inches(w - 0.32), Inches(h - hdr_h - 0.14))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)

    for idx, item in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(5)
        p.line_spacing = 1.15
        prefix = f"{idx + 1}. " if numbered else "\u2022 "
        if isinstance(item, tuple):
            lead, rest = item
            r0 = p.add_run()
            r0.text = prefix + lead + " "
            r0.font.name = FONT_NAME
            r0.font.size = Pt(font_size)
            r0.font.bold = True
            r0.font.color.rgb = TEXT_DARK
            r1 = p.add_run()
            r1.text = rest
            r1.font.name = FONT_NAME
            r1.font.size = Pt(font_size)
            r1.font.color.rgb = TEXT_DARK
        else:
            r0 = p.add_run()
            r0.text = prefix + item
            r0.font.name = FONT_NAME
            r0.font.size = Pt(font_size)
            r0.font.color.rgb = TEXT_DARK


def add_bullets(
    slide,
    x: float,
    y: float,
    w: float,
    h: float,
    items: list[tuple[str, str]],
    font_size: int = 15,
    space_after: int = 12,
):
    """Add clean Navy-bulleted key-value points."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        p.line_spacing = 1.2
        r_b = p.add_run()
        r_b.text = "\u25AA  "
        r_b.font.name = FONT_NAME
        r_b.font.size = Pt(font_size)
        r_b.font.bold = True
        r_b.font.color.rgb = NAVY

        r_l = p.add_run()
        r_l.text = lead + ": "
        r_l.font.name = FONT_NAME
        r_l.font.size = Pt(font_size)
        r_l.font.bold = True
        r_l.font.color.rgb = TEXT_DARK

        r_t = p.add_run()
        r_t.text = body
        r_t.font.name = FONT_NAME
        r_t.font.size = Pt(font_size)
        r_t.font.color.rgb = TEXT_DARK


def add_styled_table(
    slide,
    x: float,
    y: float,
    w: float,
    h: float,
    headers: list[str],
    rows: list[list[str]],
    col_widths: list[float],
    font_size: int = 11,
    highlight_row: int | None = None,
    col_aligns: list[PP_ALIGN] | None = None,
):
    """Create a clean booktabs-inspired table matching the Beamer template."""
    tbl_shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(x), Inches(y), Inches(w), Inches(h))
    tbl = tbl_shape.table
    for ci, cw in enumerate(col_widths):
        tbl.columns[ci].width = Inches(cw)

    # Header row
    for ci, htxt in enumerate(headers):
        cell = tbl.cell(0, ci)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = Inches(0.08)
        cell.margin_right = Inches(0.08)
        cell.margin_top = Inches(0.05)
        cell.margin_bottom = Inches(0.05)
        set_cell_border(cell, top=("19375B", 1.2), bottom=("19375B", 1.2))
        p = cell.text_frame.paragraphs[0]
        p.alignment = col_aligns[ci] if col_aligns else PP_ALIGN.LEFT
        r = p.add_run()
        r.text = htxt
        r.font.name = FONT_NAME
        r.font.size = Pt(font_size)
        r.font.bold = True
        r.font.color.rgb = WHITE

    # Data rows
    for ri, row in enumerate(rows):
        is_hl = highlight_row is not None and ri == highlight_row
        bg = RGBColor(225, 235, 248) if is_hl else (ROW_ALT if ri % 2 == 1 else WHITE)
        is_last = ri == len(rows) - 1
        for ci, val in enumerate(row):
            cell = tbl.cell(ri + 1, ci)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = Inches(0.08)
            cell.margin_right = Inches(0.08)
            cell.margin_top = Inches(0.04)
            cell.margin_bottom = Inches(0.04)
            bot = ("19375B", 1.2) if is_last else ("CBD5E1", 0.5)
            set_cell_border(cell, bottom=bot)
            p = cell.text_frame.paragraphs[0]
            p.alignment = col_aligns[ci] if col_aligns else PP_ALIGN.LEFT
            r = p.add_run()
            r.text = val
            r.font.name = FONT_NAME
            r.font.size = Pt(font_size)
            r.font.bold = is_hl or (ci == 0 and len(headers) <= 3)
            r.font.color.rgb = NAVY if is_hl else TEXT_DARK


def add_picture_fit(slide, img_path: Path, x: float, y: float, max_w: float, max_h: float):
    """Insert an image preserving its native aspect ratio centered within bounds."""
    with Image.open(img_path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    w = iw * ratio
    h = ih * ratio
    px = x + (max_w - w) / 2.0
    py = y + (max_h - h) / 2.0
    slide.shapes.add_picture(str(img_path), Inches(px), Inches(py), width=Inches(w), height=Inches(h))


def build_presentation():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    blank_layout = prs.slide_layouts[6]

    # ------------------------------------------------------------------
    # SLIDE 1: Title Slide
    # ------------------------------------------------------------------
    s1 = prs.slides.add_slide(blank_layout)
    add_footer(s1, 1)

    nfsu_logo = IMG_DIR / "nfsu_logo.png"
    if nfsu_logo.exists():
        add_picture_fit(s1, nfsu_logo, 10.6, 0.25, 2.35, 0.75)

    banner = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.95), Inches(1.25), Inches(11.43), Inches(2.05))
    banner.adjustments[0] = 0.08
    banner.fill.solid()
    banner.fill.fore_color.rgb = NAVY
    banner.line.fill.background()
    btf = banner.text_frame
    btf.word_wrap = True
    btf.margin_left = Inches(0.45)
    btf.margin_right = Inches(0.45)
    btf.vertical_anchor = MSO_ANCHOR.MIDDLE

    bp1 = btf.paragraphs[0]
    bp1.alignment = PP_ALIGN.CENTER
    bp1.space_after = Pt(10)
    br1 = bp1.add_run()
    br1.text = "Device Surveillance Platform (DSP v1.0): Dual-Layer ML Behavioral\nIntrusion Detection, Explainable Risk & Agentless Remediation"
    br1.font.name = FONT_NAME
    br1.font.size = Pt(23)
    br1.font.bold = True
    br1.font.color.rgb = WHITE

    bp2 = btf.add_paragraph()
    bp2.alignment = PP_ALIGN.CENTER
    br2 = bp2.add_run()
    br2.text = "M.Tech. Major Project \u2013 1 Evaluation"
    br2.font.name = FONT_NAME
    br2.font.size = Pt(15)
    br2.font.color.rgb = RGBColor(215, 228, 245)

    meta = s1.shapes.add_textbox(Inches(1.2), Inches(3.65), Inches(10.93), Inches(3.0))
    mtf = meta.text_frame
    mtf.word_wrap = True
    meta_lines = [
        ("Prerak Patel (Enrollment No: 250447007014)", 17, True, TEXT_DARK, 8),
        ("Guided by: Dr. T K Gundoor", 15, False, TEXT_DARK, 16),
        ("School of Cyber Security and Digital Forensics", 14, False, TEXT_MUTED, 3),
        ("National Forensic Sciences University, Goa Campus", 14, False, TEXT_MUTED, 14),
        ("December 16, 2026", 14, True, NAVY, 0),
    ]
    for idx, (txt, sz, bold, col, sa) in enumerate(meta_lines):
        mp = mtf.paragraphs[0] if idx == 0 else mtf.add_paragraph()
        mp.alignment = PP_ALIGN.CENTER
        mp.space_after = Pt(sa)
        mr = mp.add_run()
        mr.text = txt
        mr.font.name = FONT_NAME
        mr.font.size = Pt(sz)
        mr.font.bold = bold
        mr.font.color.rgb = col

    # ------------------------------------------------------------------
    # SLIDE 2: Agenda
    # ------------------------------------------------------------------
    s2 = prs.slides.add_slide(blank_layout)
    add_header(s2, "Agenda", 2)

    agenda_items = [
        "Introduction",
        "Literature Review",
        "Motivation, Problem Statement & Objectives",
        "Methodology",
        "Results & Discussion",
        "Conclusion & Future Work",
        "References",
    ]
    for idx, item in enumerate(agenda_items):
        y = 1.25 + idx * 0.72
        circ = s2.shapes.add_shape(MSO_SHAPE.OVAL, Inches(1.15), Inches(y), Inches(0.42), Inches(0.42))
        circ.fill.solid()
        circ.fill.fore_color.rgb = NAVY
        circ.line.fill.background()
        ctf = circ.text_frame
        ctf.vertical_anchor = MSO_ANCHOR.MIDDLE
        cp = ctf.paragraphs[0]
        cp.alignment = PP_ALIGN.CENTER
        cr = cp.add_run()
        cr.text = str(idx + 1)
        cr.font.name = FONT_NAME
        cr.font.size = Pt(14)
        cr.font.bold = True
        cr.font.color.rgb = WHITE

        tb = s2.shapes.add_textbox(Inches(1.75), Inches(y + 0.02), Inches(9.5), Inches(0.40))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        r = p.add_run()
        r.text = item
        r.font.name = FONT_NAME
        r.font.size = Pt(17)
        r.font.color.rgb = TEXT_DARK

    est = s2.shapes.add_textbox(Inches(1.15), Inches(6.48), Inches(10.5), Inches(0.35))
    ep = est.text_frame.paragraphs[0]
    er = ep.add_run()
    er.text = "Estimated Presentation Time: 10 Minutes (16 Slides)"
    er.font.name = FONT_NAME
    er.font.size = Pt(12)
    er.font.italic = True
    er.font.color.rgb = TEXT_MUTED

    # ------------------------------------------------------------------
    # SLIDE 3: Introduction: Background & Context
    # ------------------------------------------------------------------
    s3 = prs.slides.add_slide(blank_layout)
    add_header(s3, "Introduction: Background & Context", 3)
    add_bullets(
        s3,
        0.75,
        1.15,
        11.8,
        5.5,
        [
            ("Domain Overview", "Institutional LANs host heterogeneous endpoints \u2014 workstations, IP cameras, printers, and headless IoT/OT devices \u2014 that share flat Layer-2 broadcast domains without unified endpoint agents."),
            ("Current Landscape", "Point tools handle fragments in isolation: Nmap/Fing enumerate hosts, Zeek inspects flows passively, PacketFence enforces switch NAC, and Wazuh relies on host agents."),
            ("Key Challenge", "Silent or LAA-randomized endpoints evade static inventories, behavioral drift goes unbaselined, and remediation still forces administrators to visit compromised PCs manually."),
            ("Role of This Project", "DSP v1.0 integrates OT-safe discovery, Dual-Layer ML detection, poison-guarded EMA baselining, offline XAI, VLAN 999 containment, and agentless WinRM remediation in one local SOC platform."),
        ],
        font_size=16,
        space_after=18,
    )

    # ------------------------------------------------------------------
    # SLIDE 4: Introduction: Scope & Key Concepts
    # ------------------------------------------------------------------
    s4 = prs.slides.add_slide(blank_layout)
    add_header(s4, "Introduction: Scope & Key Concepts", 4)
    add_card(
        s4,
        0.55,
        1.15,
        5.95,
        5.5,
        "Core Concepts",
        NAVY,
        BG_BLUE,
        [
            ("OT-Safe Concurrent Discovery:", "Scapy ARP + Windows SendARP paired with a 0.35s 16-port select() probe and OUI/LAA + Banner/TLS fingerprinting."),
            ("Dual-Layer ML Funnel:", "Level 1 Isolation Forest (150 trees) flags out-of-distribution flows; Level 2 RF + HistGBM classifies 5 UNSW-derived classes."),
            ("Poison-Guarded EMA Baseline:", "Per-device normal baselines update via alpha=0.25 EMA only when L1 anomaly is false, preventing attacker-induced drift."),
            ("Explainable 40/60 Risk Fusion:", "Combines 40% static port/CVE exposure with 60% behavioral shift and local plain-English feature-ratio explanations."),
        ],
        font_size=13,
    )
    add_card(
        s4,
        6.83,
        1.15,
        5.95,
        5.5,
        "Project Scope",
        NAVY,
        BG_BLUE,
        [
            ("Cloud-Optional Local Execution:", "All discovery, ML inference, XAI, and SQLite telemetry run locally; optional Gemini enrichment was disabled in all evaluations."),
            ("Containment Modes:", "Zero-spoofing SDN/VLAN 999 isolation via OpenFlow/ONOS REST, Windows netsh host rules, and safe Dry-Run fallback."),
            ("Agentless LAN Remediation:", "PowerShell WinRM (Port 5985) streams EXE/MSI/OVA payloads with SHA-256 verification and silent execution."),
            ("Validation Boundaries:", "Evaluated on 177,591/83,082 train/test splits, a 95-host institutional subnet, Hotspot-Net, and pre-authorized Client-A."),
        ],
        font_size=13,
    )

    # ------------------------------------------------------------------
    # SLIDE 5: Literature Review: Summary of Prior Work
    # ------------------------------------------------------------------
    s5 = prs.slides.add_slide(blank_layout)
    add_header(s5, "Literature Review: Summary of Prior Work", 5)
    add_styled_table(
        s5,
        0.45,
        1.05,
        12.43,
        5.75,
        ["Author (Year)", "Approach / Method", "Key Findings", "Limitations"],
        [
            ["Liu et al. (2008)", "Isolation Forest", "O(n) unsupervised outlier AUC > 0.90", "Binary anomaly only; no attack class labels"],
            ["Moustafa & Slay (2015)", "UNSW-NB15 Flow Benchmark", "257,673 labeled flows across 9 attack families", "Class imbalance; per-flow rows vs live windows"],
            ["Ribeiro / Lundberg (2016\u201317)", "LIME & TreeSHAP XAI", "Local additive feature attributions for alerts", "Perturbation/tree cost per alert at line rate"],
            ["Miettinen et al. (2017)", "IoT Sentinel Fingerprinting", "81.5% device-type acc. on 27 IoT devices", "Setup-phase traffic only; no runtime IDS"],
            ["Meidan et al. (2018)", "N-BaIoT Deep Autoencoders", "~100% Mirai detection across 9 IoT devices", "One model per device; no XAI or containment"],
            ["Mirsky et al. (2018)", "KitNET Online Ensemble", "Online packet-feature ROC-AUC > 0.95", "Unsupervised only; no remediation loop"],
            ["Sivanathan et al. (2019)", "Flow Random Forest ID", "99.88% classification across 28 IoT devices", "Device classification only; no quarantine"],
            ["Neto et al. (2023)", "CICIoT2023 RF/DNN/Ada", "33 attacks across 105 real IoT devices", "Offline benchmark only; no agentless deploy"],
        ],
        col_widths=[2.35, 2.75, 3.63, 3.70],
        font_size=11,
    )

    # ------------------------------------------------------------------
    # SLIDE 6: Literature Review: Identified Research Gaps
    # ------------------------------------------------------------------
    s6 = prs.slides.add_slide(blank_layout)
    add_header(s6, "Literature Review: Identified Research Gaps", 6)
    add_bullets(
        s6,
        0.7,
        1.10,
        11.9,
        5.7,
        [
            ("Gap 1 \u2013 Visibility & Fingerprinting", "Active scanners (Nmap, Fing) lack passive LAA-stealth detection and fast OT-safe concurrency, while passive tools (Zeek) miss silent hosts."),
            ("Gap 2 \u2013 Behavioral Detection & Baselines", "Published IDS models evaluate offline per-flow splits without poison-guarded per-device baselines or explicit known vs. zero-day gating."),
            ("Gap 3 \u2013 Explainability & Unified Response", "Post-hoc XAI (SHAP/LIME) is detached from SOC risk scoring, and NAC/SIEM tools (PacketFence, Wazuh) lack integrated agentless software/VM remediation."),
            ("Comparative Positioning", "DSP v1.0 bridges these gaps in a single local stack: 0.35s 16-port discovery + Dual-Layer ML + EMA + offline XAI + VLAN 999 + WinRM 5985."),
        ],
        font_size=16,
        space_after=18,
    )

    # ------------------------------------------------------------------
    # SLIDE 7: Motivation, Problem Statement & Objectives
    # ------------------------------------------------------------------
    s7 = prs.slides.add_slide(blank_layout)
    add_header(s7, "Motivation, Problem Statement & Objectives", 7)
    add_card(
        s7,
        0.55,
        0.92,
        12.23,
        1.48,
        "Motivation",
        NAVY,
        BG_BLUE,
        [
            "Institutional LANs mix managed PCs with unpatchable IoT/OT devices; security teams need sub-second visibility, explainable behavioral alerts, and remote remediation without cloud lock-in."
        ],
        font_size=13,
    )
    add_card(
        s7,
        0.55,
        2.56,
        12.23,
        1.78,
        "Problem Statement",
        RED_HDR,
        BG_RED,
        [
            ("Four Operational Gaps:", "Fragmented host visibility (silent/LAA devices), lack of poison-guarded behavioral anomaly detection, opaque black-box ML alerts, and disconnected containment/remediation requiring physical host visits.")
        ],
        font_size=13,
    )
    add_card(
        s7,
        0.55,
        4.50,
        12.23,
        2.45,
        "Project Objectives",
        GREEN_HDR,
        BG_GREEN,
        [
            "Implement OT-safe L2/L3 discovery, OUI/LAA stealth detection, and Banner/TLS fingerprinting.",
            "Design a Dual-Layer ML funnel (Isolation Forest L1 + RF/HistGBM L2) with 12D live/PCAP telemetry.",
            "Build poison-guarded EMA baselining (alpha=0.25), 40/60 risk fusion, offline XAI, and SQLite persistence.",
            "Deliver zero-spoofing VLAN 999 containment and agentless WinRM (5985) remediation with SHA-256 verification.",
            "Validate end-to-end via SOC UI, 83,082-flow holdout benchmarks, 95-host institutional scan, and 16 E2E checks.",
        ],
        font_size=12,
        numbered=True,
    )

    # ------------------------------------------------------------------
    # SLIDE 8: Methodology: Proposed System Architecture
    # ------------------------------------------------------------------
    s8 = prs.slides.add_slide(blank_layout)
    add_header(s8, "Methodology: Proposed System Architecture", 8)
    add_picture_fit(s8, IMG_DIR / "fig_dsp_architecture.png", 0.55, 0.88, 12.23, 5.15)
    add_bullets(
        s8,
        0.65,
        6.15,
        12.0,
        0.85,
        [("End-to-End Flow", "L2/L3 Discovery & 16-Port Audit \u2192 12D Flow Extraction \u2192 L1 IsoForest Gate + L2 RF/HistGBM \u2192 EMA Baseline & 40/60 XAI Risk \u2192 VLAN 999 / WinRM 5985 Response.")],
        font_size=13,
        space_after=4,
    )

    # ------------------------------------------------------------------
    # SLIDE 9: Methodology: Technical Details
    # ------------------------------------------------------------------
    s9 = prs.slides.add_slide(blank_layout)
    add_header(s9, "Methodology: Technical Details", 9)
    add_bullets(
        s9,
        0.7,
        1.08,
        11.9,
        5.75,
        [
            ("12D Behavioral Telemetry", "Extracts packets/s, packets/min, KB sent/recv, packet size mean/std, connections/min, unique dest IPs/ports, TCP/UDP ratio, DNS rate, and upload/download ratio."),
            ("Dual-Layer ML Funnel", "StandardScaler feeds L1 Isolation Forest (150 trees, hybrid rule: pred == -1 OR score >= 0.55) and L2 Voting Ensemble (RF 200 trees d=24 + HistGBM 300 iter, lr=0.08)."),
            ("Poison-Guarded EMA & Risk", "Normal baselines update via B_t = 0.25 X_t + 0.75 B_{t-1} only when L1_anomaly=False; fused risk R_overall = 0.40 R_static + 0.60 R_beh drives offline XAI."),
            ("Containment & WinRM Security", "VLAN 999 REST/netsh/Dry-Run blocks unauthorized east-west flows; WinRM (HTTP 5985, Basic/Negotiate + Vault credentials) is scoped to pre-authorized lab subnets (HTTPS 5986 for production)."),
        ],
        font_size=15,
        space_after=16,
    )

    # ------------------------------------------------------------------
    # SLIDE 10: Methodology: Experimental Setup
    # ------------------------------------------------------------------
    s10 = prs.slides.add_slide(blank_layout)
    add_header(s10, "Methodology: Experimental Setup", 10)
    add_styled_table(
        s10,
        0.65,
        1.15,
        12.03,
        5.45,
        ["Component", "Specification & Configuration"],
        [
            ["Dataset", "UNSW-NB15 (175,341 train / 82,332 test) + 3,000 synthetic IoT-profile flows (2,250 train / 750 test) = 177,591 train / 83,082 test across 5 honest classes (NORMAL, RECON, DOS/FUZZ, EXPLOIT/GENERIC, BACKDOOR/WORM)."],
            ["Hardware", "Primary Host B: Intel Core i7-13700, 15.77 GB RAM (Windows 11); Cross-checked on Host A (8-core); Institutional 95-host LAN (172.30.100.0/24) & Client-A."],
            ["Software Stack", "Python 3.14, FastAPI, Uvicorn, Scapy, Scikit-learn, SQLite (HistoryDB), PowerShell WinRM (PSSession), Vanilla JS/SVG SOC Dashboard."],
            ["Model Hyperparameters", "L1: IsolationForest(n_estimators=150, tau_iso=0.55); L2: Soft-Voting RF(200, max_depth=24) + HistGradientBoosting(max_iter=300, lr=0.08); 5-Fold Stratified CV."],
            ["Evaluation Metrics", "Multi-class Accuracy, Weighted/Macro F1, One-vs-Rest Weighted ROC-AUC, per-flow inference latency (ms), 95-host scan speedup, and E2E pass rate."],
        ],
        col_widths=[2.75, 9.28],
        font_size=13,
    )

    # ------------------------------------------------------------------
    # SLIDE 11: Results: Experiment 1 – Comparison with Baselines
    # ------------------------------------------------------------------
    s11 = prs.slides.add_slide(blank_layout)
    add_header(s11, "Results: Experiment 1 \u2013 Comparison with Baselines (This Work)", 11)
    add_styled_table(
        s11,
        0.55,
        1.05,
        12.23,
        4.65,
        ["Model (This Work, Host B)", "Accuracy", "Weighted F1", "OvR ROC-AUC", "Backdoor Rec.", "Inf. (ms/flow)", "Train (s)"],
        [
            ["Logistic Regression", "59.41%", "59.16%", "0.8560", "13.02%", "0.0003", "6.11 s"],
            ["Decision Tree (d=24)", "75.65%", "76.95%", "0.8913", "36.90%", "0.0004", "1.33 s"],
            ["MLP Neural Net (64\u201332)", "74.46%", "74.66%", "0.9492", "20.43%", "0.0016", "42.60 s"],
            ["Random Forest (200)", "77.17%", "78.61%", "0.9606", "39.74%", "0.0090", "4.81 s"],
            ["HistGBM (300 iter)", "77.33%", "78.73%", "0.9639", "38.97%", "0.0506", "11.68 s"],
            ["DSP Voting Ensemble", "77.40%", "78.54%", "0.9642", "36.81%", "0.0536", "21.93 s"],
            ["Class-Balanced Ablation", "72.53%", "76.84%", "0.9602", "80.00%", "0.0533", "23.15 s"],
        ],
        col_widths=[3.15, 1.45, 1.55, 1.65, 1.65, 1.55, 1.23],
        font_size=12,
        highlight_row=5,
        col_aligns=[PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER],
    )
    add_bullets(
        s11,
        0.65,
        5.90,
        12.0,
        0.95,
        [("Key Finding", "DSP Voting Ensemble achieves the highest Accuracy (77.40%) and OvR ROC-AUC (0.9642) at 0.0536 ms/flow (5-fold CV W-F1: 0.7891 \u00b1 0.0033), outperforming linear and MLP baselines.")],
        font_size=14,
        space_after=4,
    )

    # ------------------------------------------------------------------
    # SLIDE 12: Results: Experiment 2 – Ablation & L1 Sensitivity
    # ------------------------------------------------------------------
    s12 = prs.slides.add_slide(blank_layout)
    add_header(s12, "Results: Experiment 2 \u2013 Ablation & Level 1 Sensitivity", 12)
    add_styled_table(
        s12,
        0.45,
        1.08,
        6.15,
        4.35,
        ["Configuration (Host B)", "Metric / Trade-off", "Observed Result"],
        [
            ["L1 Pure (tau_iso = 0.55)", "Prec. / Rec. / F1", "0.8973 / 0.6095 / 0.7259"],
            ["L1 Hybrid (pred==-1 OR >=0.55)", "Prec. / Rec. / F1", "0.8875 / 0.6641 / 0.7597"],
            ["L1 Binary ROC-AUC", "Zero-day Gate", "0.7638 (FPR 0.1041)"],
            ["L2 Standard Ensemble", "Acc / W-F1 / Bk-Rec", "77.40% / 78.54% / 36.81%"],
            ["L2 Class-Balanced Ablation", "Acc / W-F1 / Bk-Rec", "72.53% / 76.84% / 80.00%"],
            ["Per-Class EXPLOIT/GENERIC", "Prec / Rec / F1", "0.8442 / 0.9299 / 0.8850"],
        ],
        col_widths=[2.45, 1.75, 1.95],
        font_size=11,
        highlight_row=1,
    )
    add_bullets(
        s12,
        0.48,
        5.65,
        6.10,
        1.25,
        [("Observation", "Hybrid L1 gating improves anomaly recall by +5.46 pts over pure cutoff; class-balanced weights boost rare BACKDOOR/WORM recall to 80.00% at a 4.87 pt overall accuracy cost.")],
        font_size=12,
        space_after=4,
    )
    add_picture_fit(s12, IMG_DIR / "fig_model_comparison.png", 6.75, 0.95, 6.10, 5.85)

    # ------------------------------------------------------------------
    # SLIDE 13: Results: Experiment 3 – Field Validation & Operations
    # ------------------------------------------------------------------
    s13 = prs.slides.add_slide(blank_layout)
    add_header(s13, "Results: Experiment 3 \u2013 Field Validation & Operational Benchmarks", 13)
    add_styled_table(
        s13,
        0.45,
        1.05,
        6.25,
        4.45,
        ["Operational Benchmark", "Scope", "Measured Result"],
        [
            ["95-Host Discovery", "172.30.100.0/24", "130.29s \u2192 31.75s (4.10\u00d7)"],
            ["Virtual Bridge Leaks", "Primary-NIC Lock", "0 leaked across 95 hosts"],
            ["Scapy PCAP Analysis", "65 / 1,000 pkts", "69.19 ms / 224.40 ms"],
            ["Controlled RECON", "Lab Detect-Contain", "Risk 61.7, 168.64 ms (VLAN 999)"],
            ["Controlled DOS/FUZZ", "Lab Detect-Contain", "Risk 48.9, 134.91 ms (VLAN 999)"],
            ["Controlled BACKDOOR", "Lab Detect-Contain", "Risk 60.5, 141.32 ms (VLAN 999)"],
            ["Live WinRM Staging", "Client-A (Port 5985)", "10.31 MB/s + SHA-256 OK"],
            ["Automated E2E Suite", "Full-Stack API", "16 / 16 PASS"],
        ],
        col_widths=[2.15, 1.85, 2.25],
        font_size=11,
        highlight_row=0,
    )
    add_bullets(
        s13,
        0.48,
        5.68,
        6.20,
        1.20,
        [("Discussion", "20-host OUI audit achieved 20/20 vendor accuracy (19/20 typed; 8 silent L2 APs in 95-host scan). Controlled attacks triggered VLAN 999 dry-run containment in under 170 ms.")],
        font_size=12,
        space_after=4,
    )
    add_picture_fit(s13, IMG_DIR / "fig_field_study_npa.png", 6.82, 0.95, 6.05, 5.85)

    # ------------------------------------------------------------------
    # SLIDE 14: Conclusion & Future Work
    # ------------------------------------------------------------------
    s14 = prs.slides.add_slide(blank_layout)
    add_header(s14, "Conclusion & Future Work", 14)
    add_card(
        s14,
        0.55,
        1.05,
        12.23,
        3.05,
        "Conclusion",
        NAVY,
        BG_BLUE,
        [
            "Unified OT-safe L2/L3 discovery & 16-port concurrency achieved a 4.10\u00d7 speedup (31.75 s on 95 institutional hosts) with zero virtual-bridge leaks.",
            "Dual-Layer ML funnel (IsoForest + RF/HistGBM) reached 0.9642 OvR ROC-AUC and 77.40% accuracy at 0.0536 ms/flow on 83,082 holdout flows.",
            "Poison-guarded EMA baselining and 40/60 offline XAI risk fusion triggered VLAN 999 dry-run containment in 134.91\u2013168.64 ms without cloud dependence.",
            "Agentless WinRM (Port 5985) achieved 10.31 MB/s SHA-256-verified payload staging on Client-A, with 16/16 automated E2E integration checks passing.",
        ],
        font_size=13,
        numbered=True,
    )
    add_card(
        s14,
        0.55,
        4.32,
        12.23,
        2.45,
        "Future Work",
        NAVY_MID,
        BG_BLUE,
        [
            "Retrain Level 1 & Level 2 models on native real-device IoT-23 / CICIoT2023 PCAP captures to eliminate synthetic IoT-profile proxies and raise DOS/FUZZ precision.",
            "Integrate read-only SNMPv3 bridge-table and LLDP queries for physical switch-port mapping of silent/unidentified hosts.",
            "Offload 12D packet feature extraction to eBPF/XDP for multi-gigabit line-rate ingestion and harden WinRM to HTTPS (Port 5986) with automated PKI.",
        ],
        font_size=13,
    )

    # ------------------------------------------------------------------
    # SLIDE 15: References
    # ------------------------------------------------------------------
    s15 = prs.slides.add_slide(blank_layout)
    add_header(s15, "References", 15)
    refs = [
        "[1] F. T. Liu, K. M. Ting, and Z.-H. Zhou, \"Isolation Forest,\" in Proc. IEEE Int. Conf. Data Mining (ICDM), pp. 413\u2013422, 2008.",
        "[2] N. Moustafa and J. Slay, \"UNSW-NB15: A comprehensive data set for network intrusion detection systems,\" in Proc. MilCIS, pp. 1\u20136, 2015.",
        "[3] M. T. Ribeiro, S. Singh, and C. Guestrin, \"\"Why Should I Trust You?\": Explaining the predictions of any classifier,\" in Proc. ACM SIGKDD, pp. 1135\u20131144, 2016.",
        "[4] S. M. Lundberg and S.-I. Lee, \"A unified approach to interpreting model predictions,\" in Advances in Neural Information Processing Systems (NeurIPS), pp. 4765\u20134774, 2017.",
        "[5] M. Miettinen et al., \"IoT SENTINEL: Automated device-type identification for security enforcement in IoT,\" in Proc. IEEE ICDCS, pp. 2177\u20132184, 2017.",
        "[6] Y. Meidan et al., \"N-BaIoT: Network-based detection of IoT botnet attacks using deep autoencoders,\" IEEE Pervasive Computing, vol. 17, no. 3, pp. 12\u201322, 2018.",
        "[7] Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, \"Kitsune: An ensemble of autoencoders for online network intrusion detection,\" in Proc. NDSS, 2018.",
        "[8] A. Sivanathan et al., \"Classifying IoT devices in smart environments using network traffic characteristics,\" IEEE Trans. Mobile Computing, vol. 18, no. 8, 2019.",
        "[9] E. C. P. Neto et al., \"CICIoT2023: A real-time dataset and benchmark for large-scale attacks in IoT environment,\" Sensors, vol. 23, no. 13, p. 5941, 2023.",
    ]
    rtb = s15.shapes.add_textbox(Inches(0.65), Inches(0.98), Inches(12.0), Inches(5.9))
    rtf = rtb.text_frame
    rtf.word_wrap = True
    for idx, ref in enumerate(refs):
        p = rtf.paragraphs[0] if idx == 0 else rtf.add_paragraph()
        p.space_after = Pt(8)
        p.line_spacing = 1.15
        r = p.add_run()
        r.text = ref
        r.font.name = FONT_NAME
        r.font.size = Pt(13)
        r.font.color.rgb = TEXT_DARK

    # ------------------------------------------------------------------
    # SLIDE 16: Thank You!
    # ------------------------------------------------------------------
    s16 = prs.slides.add_slide(blank_layout)
    add_header(s16, "Thank You!", 16)

    ty_box = s16.shapes.add_textbox(Inches(1.5), Inches(2.25), Inches(10.33), Inches(3.0))
    ty_tf = ty_box.text_frame
    ty_tf.word_wrap = True

    p1 = ty_tf.paragraphs[0]
    p1.alignment = PP_ALIGN.CENTER
    p1.space_after = Pt(18)
    r1 = p1.add_run()
    r1.text = "Thank You!"
    r1.font.name = FONT_NAME
    r1.font.size = Pt(40)
    r1.font.bold = True
    r1.font.color.rgb = NAVY

    p2 = ty_tf.add_paragraph()
    p2.alignment = PP_ALIGN.CENTER
    p2.space_after = Pt(22)
    r2 = p2.add_run()
    r2.text = "Questions & Discussion"
    r2.font.name = FONT_NAME
    r2.font.size = Pt(22)
    r2.font.color.rgb = TEXT_DARK

    p3 = ty_tf.add_paragraph()
    p3.alignment = PP_ALIGN.CENTER
    r3 = p3.add_run()
    r3.text = "Prerak Patel  |  patelprerak435@gmail.com"
    r3.font.name = FONT_NAME
    r3.font.size = Pt(14)
    r3.font.color.rgb = TEXT_MUTED

    prs.save(str(OUT_PPTX))
    print(f"Generated {OUT_PPTX} with {len(prs.slides)} slides.")


if __name__ == "__main__":
    build_presentation()
