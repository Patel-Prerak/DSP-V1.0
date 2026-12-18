"""
Presenter-First Keynote Deck Generator for Device Surveillance Platform (DSP v2.0)
Creates a clean, high-contrast, visually diverse 13-slide presenter deck with:
  - Deep Midnight Navy Cover & Closing Hero Slides
  - Clean Warm-Alabaster Content Slides with Soft Drop-Shadow Cards
  - Native PowerPoint Charts (Feature Importances & Per-Class F1 Benchmarks)
  - Big Hero Metric Callouts, Split Comparisons, UI Mockup Wireframe & Flow Diagrams
  - Full Presenter Speaker Notes on every single slide
"""

import json
from pathlib import Path
from lxml import etree
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
from pptx.chart.data import CategoryChartData
from pptx.oxml.ns import qn

# Refined Executive + Pastel Palette
NAVY_DARK = RGBColor(11, 18, 34)        # #0B1222 Cover/Closing Canvas
NAVY_CARD = RGBColor(21, 32, 56)        # #152038 Dark Elevated Card
NAVY_BORDER = RGBColor(44, 62, 99)      # #2C3E63

BG_CLEAN = RGBColor(247, 249, 252)      # #F7F9FC Projector-Friendly Clean Canvas
WHITE = RGBColor(255, 255, 255)
PANEL_TINT = RGBColor(241, 245, 249)    # #F1F5F9
BORDER_LIGHT = RGBColor(226, 232, 240)  # #E2E8F0

TEXT_DARK = RGBColor(15, 23, 42)        # #0F172A
TEXT_BODY = RGBColor(51, 65, 85)        # #334155
TEXT_MUTED = RGBColor(100, 116, 139)    # #64748B

# User's Signature Pastel Accents + High-Contrast Foreground Shades
SKY = RGBColor(117, 189, 224)           # #75BDE0
SKY_SOFT = RGBColor(232, 245, 252)
SKY_DEEP = RGBColor(12, 74, 110)

TEAL = RGBColor(20, 118, 120)           # #147678 Verified / Active Accent
TEAL_SOFT = RGBColor(230, 245, 245)

CREAM = RGBColor(248, 212, 155)         # #F8D49B
CREAM_SOFT = RGBColor(254, 247, 234)
CREAM_DEEP = RGBColor(120, 58, 12)

PEACH = RGBColor(248, 188, 155)         # #F8BC9B
PEACH_SOFT = RGBColor(254, 241, 234)
PEACH_DEEP = RGBColor(124, 45, 18)

CORAL = RGBColor(248, 155, 155)         # #F89B9B
CORAL_BOLD = RGBColor(220, 68, 86)      # #DC4456 Crisp Chart/Alert Coral
CORAL_SOFT = RGBColor(254, 236, 238)
CORAL_DEEP = RGBColor(127, 29, 29)

FONT = "Segoe UI"


def add_shadow(shape):
    spPr = shape._element.spPr
    effectLst = etree.SubElement(spPr, qn("a:effectLst"))
    outerShdw = etree.SubElement(
        effectLst, qn("a:outerShdw"),
        blurRad="68580", dist="20320", dir="5400000", algn="ctr", rotWithShape="0",
    )
    srgb = etree.SubElement(outerShdw, qn("a:srgbClr"), val="0F172A")
    etree.SubElement(srgb, qn("a:alpha"), val="10000")


def set_bg(slide, color):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_notes(slide, text: str):
    notes = slide.notes_slide
    notes.notes_text_frame.text = text


def add_pill(slide, left, top, width, height, text, bg, fg, border=None, size=10.5, bold=True):
    sh = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    sh.adjustments[0] = 0.5
    sh.fill.solid()
    sh.fill.fore_color.rgb = bg
    if border:
        sh.line.color.rgb = border
        sh.line.width = Pt(0.75)
    else:
        sh.line.fill.background()
    tf = sh.text_frame
    tf.margin_left = Inches(0.08)
    tf.margin_right = Inches(0.08)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.text = text
    p.alignment = PP_ALIGN.CENTER
    p.font.name = FONT
    p.font.size = Pt(size)
    p.font.bold = bold
    p.font.color.rgb = fg
    return sh


def add_text(slide, left, top, width, height, text, size=14, bold=False, color=TEXT_DARK, align=PP_ALIGN.LEFT):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = 0
    tf.margin_top = 0
    tf.margin_right = 0
    p = tf.paragraphs[0]
    p.text = text
    p.alignment = align
    p.font.name = FONT
    p.font.size = Pt(size)
    p.font.bold = bold
    p.font.color.rgb = color
    return tb


def add_bullets(slide, left, top, width, height, items, size=14.5, color=TEXT_BODY, space=8):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = 0
    tf.margin_top = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = item
        p.font.name = FONT
        p.font.size = Pt(size)
        p.font.color.rgb = color
        p.space_after = Pt(space)
    return tb


def add_card(slide, left, top, width, height, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05):
    sh = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    sh.adjustments[0] = radius
    sh.fill.solid()
    sh.fill.fore_color.rgb = bg
    if border:
        sh.line.color.rgb = border
        sh.line.width = Pt(0.75)
    else:
        sh.line.fill.background()
    if shadow:
        add_shadow(sh)
    return sh


def add_header(slide, section_tag: str, title: str, subtitle: str, num: int, total: int = 13):
    # Thin subtle top accent line
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(0.45), Inches(0.55), Inches(0.06))
    line.fill.solid()
    line.fill.fore_color.rgb = SKY
    line.line.fill.background()

    add_text(slide, 1.48, 0.34, 4.5, 0.3, section_tag.upper(), size=10.5, bold=True, color=TEAL)
    add_pill(slide, 16.0, 0.32, 0.98, 0.34, f"{num:02d} / {total}", WHITE, TEXT_MUTED, border=BORDER_LIGHT, size=10)

    add_text(slide, 0.8, 0.72, 15.8, 0.65, title, size=32, bold=True, color=TEXT_DARK)
    if subtitle:
        add_text(slide, 0.8, 1.32, 15.8, 0.4, subtitle, size=15, color=TEXT_MUTED)


def add_footer(slide, takeaway: str, dark=False):
    c = RGBColor(148, 163, 184) if dark else TEXT_MUTED
    add_text(slide, 0.8, 9.48, 12.0, 0.34, f"Key Takeaway:  {takeaway}", size=11.5, bold=True, color=c)
    add_text(slide, 13.0, 9.48, 3.98, 0.34, "DSP v2.0  •  AI IoT Security", size=11, color=c, align=PP_ALIGN.RIGHT)


def add_table(slide, left, top, width, height, headers, rows, col_widths=None):
    ts = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(left), Inches(top), Inches(width), Inches(height))
    tbl = ts.table
    if col_widths:
        for idx, cw in enumerate(col_widths):
            tbl.columns[idx].width = Inches(cw)

    for ci, h in enumerate(headers):
        cell = tbl.cell(0, ci)
        cell.fill.solid()
        cell.fill.fore_color.rgb = TEXT_DARK
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.text = h
        p.font.name = FONT
        p.font.size = Pt(13)
        p.font.bold = True
        p.font.color.rgb = WHITE

    for ri, row in enumerate(rows):
        bg = WHITE if ri % 2 == 0 else PANEL_TINT
        for ci, val in enumerate(row):
            cell = tbl.cell(ri + 1, ci)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.text = str(val)
            p.font.name = FONT
            p.font.size = Pt(12.5)
            p.font.bold = (ci == 0)
            p.font.color.rgb = TEXT_DARK if ci == 0 else TEXT_BODY
    return ts


def build_deck():
    base_dir = Path(__file__).resolve().parents[1]
    metrics_path = base_dir / "models" / "evaluation_metrics.json"
    metrics = {}
    if metrics_path.exists():
        with open(metrics_path, "r", encoding="utf-8") as f:
            metrics = json.load(f)

    l1 = metrics.get("level1_isolation_forest", {})
    l2 = metrics.get("level2_ensemble", {})
    train_n = metrics.get("training_samples", 177591)
    test_n = metrics.get("test_samples", 83082)
    inf_ms = metrics.get("inference_ms_per_sample", 0.0763)

    prs = Presentation()
    prs.slide_width = Inches(17.77777777777778)
    prs.slide_height = Inches(10.0)
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLIDE 1: CLEAN PASTEL HERO COVER (No Dark/Black Background)
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    set_bg(s1, SKY_SOFT)

    # Subtle decorative pastel geometric accents on right
    orb = s1.shapes.add_shape(MSO_SHAPE.OVAL, Inches(12.6), Inches(-1.6), Inches(6.8), Inches(6.8))
    orb.fill.solid()
    orb.fill.fore_color.rgb = RGBColor(216, 237, 249)
    orb.line.color.rgb = SKY
    orb.line.width = Pt(1.2)

    orb2 = s1.shapes.add_shape(MSO_SHAPE.OVAL, Inches(14.5), Inches(6.4), Inches(4.6), Inches(4.6))
    orb2.fill.solid()
    orb2.fill.fore_color.rgb = CREAM_SOFT
    orb2.line.color.rgb = CREAM
    orb2.line.width = Pt(1)

    add_pill(s1, 1.1, 1.2, 3.8, 0.42, "PROJECT PRESENTATION  •  DSP v2.0", WHITE, SKY_DEEP, border=SKY, size=11)
    add_text(s1, 1.1, 2.0, 14.5, 1.15, "Device Surveillance Platform", size=54, bold=True, color=TEXT_DARK)
    add_text(s1, 1.1, 3.1, 13.5, 1.25, "AI-Based Malicious IoT Detection, Non-Disruptive SDN Quarantine & Agentless LAN Deploy Manager", size=24, color=TEXT_BODY)

    # 4 Clean Hero Cards
    pillars = [
        ("OT-Safe Discovery", "0.35s probes + LAA stealth", SKY),
        ("Dual-Layer ML", "177K+ flows • 0.964 ROC-AUC", CREAM),
        ("SDN Containment", "Zero-spoof VLAN 999 sinkhole", CORAL),
        ("LAN Deploy Manager", "Host-only WinRM + SW/OVA", PEACH),
    ]
    for i, (t, sub, acc) in enumerate(pillars):
        cx = 1.1 + i * 3.95
        add_card(s1, cx, 5.35, 3.7, 1.9, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.08)
        dot = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(cx + 0.25), Inches(5.62), Inches(0.55), Inches(0.09))
        dot.fill.solid()
        dot.fill.fore_color.rgb = acc
        dot.line.fill.background()
        add_text(s1, cx + 0.25, 5.9, 3.2, 0.4, t, size=17, bold=True, color=TEXT_DARK)
        add_text(s1, cx + 0.25, 6.42, 3.2, 0.55, sub, size=13, color=TEXT_MUTED)

    add_text(s1, 1.1, 8.75, 10.5, 0.4, "Presenter: _______________________   |   Guide: _______________________", size=14, bold=True, color=TEXT_BODY)
    add_notes(s1, "Welcome everyone. Today I am presenting DSP v2.0 — a unified, 100% local cyber-defense and agentless lab deployment platform combining non-disruptive IoT discovery, Dual-Layer ML malware detection, SDN VLAN quarantine, and PowerShell WinRM distribution.")

    # =========================================================================
    # SLIDE 2: THE PROBLEM (4 Big Impact Stat Cards + Compromise Flow)
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    set_bg(s2, BG_CLEAN)
    add_header(s2, "01  Problem Statement", "Why Modern IoT & Lab Networks Need Unified Defense", "Four compounding blind spots across enterprise IoT subnets and computer labs", 2)

    stats = [
        ("Default Creds", "Headless IoT Cameras", "Ship with hardcoded passwords (admin:admin) and outdated firmware.", CORAL_SOFT, CORAL_DEEP),
        ("LAA Ghosting", "Randomized MACs", "Modern OSes mask MACs & drop TCP probes, evading static asset lists.", CREAM_SOFT, CREAM_DEEP),
        ("PLC Crashes", "Aggressive Scanners", "Legacy SYN sweeps lock up OT controllers; cloud tools leak topology.", PEACH_SOFT, PEACH_DEEP),
        ("WinRM Remoting", "Manual Lab USBs", "Classroom provisioning via USB is slow; raw SMB 445 fails under firewall/UAC rules.", SKY_SOFT, SKY_DEEP),
    ]
    for i, (big, head, desc, bgc, fgc) in enumerate(stats):
        cx = 0.8 + i * 4.1
        add_card(s2, cx, 1.95, 3.88, 3.7, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.06)
        add_pill(s2, cx + 0.25, 2.25, 2.2, 0.42, big, bgc, fgc, size=14)
        add_text(s2, cx + 0.25, 2.95, 3.38, 0.45, head, size=18, bold=True, color=TEXT_DARK)
        add_text(s2, cx + 0.25, 3.5, 3.38, 1.8, desc, size=14, color=TEXT_BODY)

    # Bottom compromise chain
    add_card(s2, 0.8, 6.1, 16.18, 2.7, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s2, 1.1, 6.32, 8.0, 0.38, "How an Unmanaged IoT Device Becomes a Network Threat", size=16, bold=True, color=TEXT_DARK)
    chain = ["1. Compromised IoT", "2. Scans Subnet", "3. Contacts C2 Server", "4. Abnormal Traffic", "5. DDoS / Lateral Spread"]
    for i, ch in enumerate(chain):
        sh = s2.shapes.add_shape(MSO_SHAPE.CHEVRON, Inches(1.1 + i * 3.12), Inches(7.05), Inches(2.95), Inches(1.1))
        sh.fill.solid()
        sh.fill.fore_color.rgb = CORAL_BOLD if i == 4 else TEXT_DARK
        sh.line.fill.background()
        p = sh.text_frame.paragraphs[0]
        p.text = ch
        p.alignment = PP_ALIGN.CENTER
        p.font.name = FONT
        p.font.size = Pt(14)
        p.font.bold = True
        p.font.color.rgb = WHITE

    add_footer(s2, "Static inventory and manual USB workflows cannot protect dynamic IoT or lab networks")
    add_notes(s2, "Slide 2 explains the four real-world problems we set out to solve: vulnerable default-credential IoT devices, randomized MAC stealth devices, aggressive scanners that crash OT PLCs, and blocked SMB shares or slow manual USB workflows in classroom labs.")

    # =========================================================================
    # SLIDE 3: BEFORE VS. AFTER (2-Column Split Comparison)
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    set_bg(s3, BG_CLEAN)
    add_header(s3, "02  The Paradigm Shift", "From Fragmented Tools to DSP v2.0", "Replacing reactive static lists and manual USBs with behavioral defense & automation", 3)

    # Left: Traditional
    add_card(s3, 0.8, 1.95, 7.85, 6.8, bg=PANEL_TINT, border=BORDER_LIGHT, shadow=False, radius=0.05)
    add_pill(s3, 1.15, 2.3, 2.8, 0.38, "TRADITIONAL APPROACH", CORAL_SOFT, CORAL_DEEP, size=11)
    add_text(s3, 1.15, 2.85, 7.0, 0.45, "Static, Siloed & Disruptive", size=22, bold=True, color=TEXT_DARK)
    add_bullets(s3, 1.15, 3.6, 7.1, 4.8, [
        "✕  Relies on basic IP/MAC matching — blind to stealth & LAA hosts.",
        "✕  Cannot detect when a known device starts behaving maliciously.",
        "✕  Aggressive port scans crash PLCs; cloud tools leak telemetry.",
        "✕  Uses risky ARP spoofing or manual unplugging for containment.",
        "✕  Requires walking with USB drives or fighting blocked SMB 445 shares.",
    ], size=15.5, color=TEXT_BODY, space=16)

    # Right: DSP v2.0
    add_card(s3, 9.13, 1.95, 7.85, 6.8, bg=WHITE, border=TEAL, shadow=True, radius=0.05)
    s3.shapes[-1].line.width = Pt(2)
    add_pill(s3, 9.48, 2.3, 2.6, 0.38, "DSP v2.0 PLATFORM", TEAL_SOFT, TEAL, size=11)
    add_text(s3, 9.48, 2.85, 7.0, 0.45, "Behavioral, Safe & Unified", size=22, bold=True, color=TEXT_DARK)
    add_bullets(s3, 9.48, 3.6, 7.1, 4.8, [
        "✓  Dual-path ARP + 0.35s OT-safe probes + bitwise LAA stealth check.",
        "✓  Dual-Layer ML Funnel catches zero-day & known botnet attacks.",
        "✓  100% local execution — zero cloud dependency or data leakage.",
        "✓  Standards-based SDN VLAN 999 isolation with Dry-Run safety.",
        "✓  Host-only PowerShell WinRM (5985) Deploy + SHA-256 + .ova & silent SW.",
    ], size=15.5, color=TEXT_DARK, space=16)

    add_footer(s3, "One local console handles discovery, ML detection, VLAN quarantine, and lab deployment")
    add_notes(s3, "This comparison contrasts traditional security and lab workflows with DSP v2.0. Notice how every pain point on the left is directly solved safely and locally on the right.")

    # =========================================================================
    # SLIDE 4: HIGH-LEVEL SYSTEM ARCHITECTURE (Clean 6-Stage + LAN Deploy)
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    set_bg(s4, BG_CLEAN)
    add_header(s4, "03  Architecture", "Six-Stage Intelligent Security & Deployment Pipeline", "Decoupled Host-PC micro-architecture executing in real time over FastAPI & WebSockets", 4)

    stages = [
        ("1", "Discover", "ARP Cache +\n0.35s TCP Scan\n& LAA Stealth", SKY_SOFT, SKY_DEEP, SKY),
        ("2", "Capture", "Scapy Live Sniff\n& .pcap / .pcapng\nIngestion", SKY_SOFT, SKY_DEEP, SKY),
        ("3", "Extract", "12-Feature Matrix\nVolume, Comm\n& Behavior", CREAM_SOFT, CREAM_DEEP, CREAM),
        ("4", "Detect L1", "Isolation Forest\nZero-Day\nOutlier Gate", CREAM_SOFT, CREAM_DEEP, CREAM),
        ("5", "Classify L2", "RF + HistGBM\n5-Class Attack\nEnsemble", PEACH_SOFT, PEACH_DEEP, PEACH),
        ("6", "Respond", "0–100 Risk, XAI\n& SDN VLAN 999\nQuarantine", CORAL_SOFT, CORAL_DEEP, CORAL),
    ]
    for i, (num, st, desc, bbg, bfg, acc) in enumerate(stages):
        cx = 0.8 + i * 2.75
        add_card(s4, cx, 2.05, 2.52, 3.85, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.07)
        add_pill(s4, cx + 0.25, 2.3, 0.52, 0.42, num, bbg, bfg, size=14)
        add_text(s4, cx + 0.25, 2.95, 2.02, 0.42, st, size=18, bold=True, color=TEXT_DARK)
        add_text(s4, cx + 0.25, 3.5, 2.02, 1.9, desc, size=13.5, color=TEXT_BODY)

    add_card(s4, 0.8, 6.25, 16.18, 2.55, bg=TEAL_SOFT, border=TEAL, shadow=False, radius=0.06)
    s4.shapes[-1].line.width = Pt(1.5)
    add_pill(s4, 1.1, 6.55, 2.5, 0.38, "PARALLEL MODULE", WHITE, TEAL, size=10.5)
    add_text(s4, 3.8, 6.55, 12.0, 0.42, "LAN Deploy Manager — Agentless PowerShell WinRM Orchestration", size=19, bold=True, color=TEAL)
    add_bullets(s4, 1.1, 7.15, 15.5, 1.4, [
        "• Runs exclusively on the Host PC alongside DSP surveillance — zero persistent third-party client agents on lab computers.",
        "• Probes WinRM Port 5985, self-registers DHCP clients over HTTP, validates SHA-256, and runs silent installers & VirtualBox .ova imports.",
    ], size=14.5, color=TEXT_DARK, space=6)

    add_footer(s4, "Clean separation of sensing, ML inference, containment, and agentless WinRM deployment")
    add_notes(s4, "Slide 4 walks through the end-to-end architecture. Stages 1 through 6 handle continuous network surveillance and ML threat mitigation, while the parallel LAN Deploy Manager shares the same Host-PC backend to stream software and VMs over PowerShell WinRM without third-party agents.")

    # =========================================================================
    # SLIDE 5: DISCOVERY & STEALTH PROFILING
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    set_bg(s5, BG_CLEAN)
    add_header(s5, "04  Asset Visibility", "OT-Safe Discovery & Bitwise Stealth Profiling", "Detecting hidden, firewalled, and MAC-randomized endpoints without crashing devices", 5)

    add_card(s5, 0.8, 1.95, 8.1, 6.85, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_pill(s5, 1.15, 2.3, 2.5, 0.36, "INGESTION & ENRICHMENT", SKY_SOFT, SKY_DEEP, size=10.5)
    add_text(s5, 1.15, 2.82, 7.4, 0.45, "Dual-Path Layer-2 & 0.35s Probing", size=20, bold=True, color=TEXT_DARK)
    add_bullets(s5, 1.15, 3.45, 7.4, 4.8, [
        "• Passive Kernel ARP Harvest: Reads OS ARP cache with zero wire packets.",
        "• Active Scapy ARP Sweep: Maps newly joined or quiet subnet hosts.",
        "• Conservative 0.35s TCP Timeout: Safely checks 15 IoT/IT/OT ports (22, 80, 443, 445, 554, 3389, 8000, 37777) without locking up PLCs.",
        "• Identity Enrichment: Cross-references 24-bit IEEE OUI prefixes (Hikvision, Dahua, Cisco, Intel) + Fingerbank API + DNS PTR.",
    ], size=14.5, color=TEXT_BODY, space=12)

    # Right: Stealth Heuristic Formula Card (Clean Teal/Sky)
    add_card(s5, 9.25, 1.95, 7.73, 2.6, bg=TEAL_SOFT, border=TEAL, shadow=True, radius=0.06)
    s5.shapes[-1].line.width = Pt(1.5)
    add_pill(s5, 9.55, 2.25, 2.8, 0.34, "IEEE 802 LAA BITWISE CHECK", WHITE, TEAL, border=TEAL, size=10)
    add_text(s5, 9.55, 2.8, 7.1, 0.6, "( int(mac[0], 16)  &  0x02 )  !=  0", size=26, bold=True, color=TEXT_DARK)
    add_text(s5, 9.55, 3.55, 7.1, 0.7, "Flags iOS, Android, and Windows 11 randomized MAC addresses immediately at Layer 2.", size=13.5, color=TEXT_BODY)

    # Right Bottom: 4 Stealth Badges
    add_card(s5, 9.25, 4.85, 7.73, 3.95, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s5, 9.55, 5.1, 7.1, 0.4, "Four Covert Visibility Classifications", size=18, bold=True, color=TEXT_DARK)
    badges5 = [
        ("Randomized MAC", "Bitwise LAA bit = 1 (Private Mode)", CREAM_SOFT, CREAM_DEEP),
        ("Stealth Host", "Replies to ARP, drops all 15 TCP ports, no PTR", CORAL_SOFT, CORAL_DEEP),
        ("Unidentified Host", "Unmapped IEEE OUI & no Fingerbank match", PEACH_SOFT, PEACH_DEEP),
        ("Identified Host", "Known vendor, role, & confidence score (e.g. 88%)", SKY_SOFT, SKY_DEEP),
    ]
    for i, (bt, bd, bbg, bfg) in enumerate(badges5):
        ry = 5.65 + i * 0.75
        add_pill(s5, 9.55, ry, 2.2, 0.46, bt, bbg, bfg, size=11)
        add_text(s5, 11.95, ry + 0.08, 4.8, 0.4, bd, size=13, color=TEXT_BODY)

    add_footer(s5, "0.35s timeouts protect fragile OT equipment while bitwise checks catch evasive nodes")
    add_notes(s5, "Slide 5 covers how DSP discovers devices safely. We use a 0.35-second socket timeout so industrial PLCs never crash. On the right, we highlight our IEEE 802 Locally Administered Address bitwise mask to catch MAC-randomized and firewalled stealth devices.")

    # =========================================================================
    # SLIDE 6: FEATURE MATRIX & BEHAVIORAL BASELINE
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    set_bg(s6, BG_CLEAN)
    add_header(s6, "05  Feature & Baseline Engine", "Packet-to-Feature Translation & Per-Device Baselines", "Turning raw Scapy/PCAP streams into 12 behavioral features and flagging multi-x surges", 6)

    # Left: 12-Feature Matrix
    add_card(s6, 0.8, 1.95, 7.85, 6.85, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s6, 1.15, 2.25, 7.1, 0.45, "Standardized 12-Feature Behavioral Matrix", size=20, bold=True, color=TEXT_DARK)
    groups6 = [
        ("Volume Metrics (6)", "packets_per_min, packets_per_sec, bytes_sent_kb, bytes_recv_kb, packet_size_mean, packet_size_std", SKY_SOFT, SKY_DEEP),
        ("Communication (3)", "connections_per_min, unique_dest_ips, unique_dest_ports", CREAM_SOFT, CREAM_DEEP),
        ("Behavioral (3)", "tcp_udp_ratio, dns_queries_rate, upload_download_ratio", PEACH_SOFT, PEACH_DEEP),
    ]
    for i, (gt, gd, bbg, bfg) in enumerate(groups6):
        gy = 3.0 + i * 1.85
        add_card(s6, 1.15, gy, 7.15, 1.55, bg=bbg, border=None, shadow=False, radius=0.08)
        add_text(s6, 1.4, gy + 0.2, 6.6, 0.35, gt, size=15.5, bold=True, color=bfg)
        add_text(s6, 1.4, gy + 0.62, 6.6, 0.8, gd, size=13, color=TEXT_DARK)

    # Right: Normal vs Botnet Deviation
    add_card(s6, 9.0, 1.95, 7.98, 6.85, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s6, 9.35, 2.25, 7.2, 0.45, "Per-Device EMA Baseline vs. Botnet Surge", size=20, bold=True, color=TEXT_DARK)
    add_text(s6, 9.35, 2.75, 7.2, 0.35, "Updated via Exponential Moving Average (alpha = 0.25) on Normal flows only", size=13, color=TEXT_MUTED)

    add_table(
        s6, 9.35, 3.3, 7.28, 3.3,
        ["Behavioral Metric", "Normal Camera", "Mirai Botnet", "Surge"],
        [
            ["Packets / min", "350", "8,500", "24.3x"],
            ["Connections / min", "8", "650", "81.2x"],
            ["Unique Dest IPs", "3", "75", "25.0x"],
            ["Upload Volume", "1.2 MB/min", "30.7 MB/min", "25.0x"],
        ],
        col_widths=[2.4, 1.6, 1.8, 1.48],
    )

    add_pill(s6, 9.35, 7.05, 7.28, 1.35, "Explainable AI (XAI) Alert:\n\"Botnet C2 / Mirai-like Activity (100% conf.) — Connections surged 26x above baseline.\"", CORAL_SOFT, CORAL_DEEP, size=13)

    add_footer(s6, "Shared 12-feature schema powers UNSW-NB15 training, PCAP uploads, and live sniffing")
    add_notes(s6, "Slide 6 demonstrates how raw packets from Scapy or uploaded PCAP files are converted into 12 numeric features across Volume, Communication, and Behavioral dimensions, and compared against each device's learned normal baseline.")

    # =========================================================================
    # SLIDE 7: DUAL-LAYER ML FUNNEL + NATIVE FEATURE IMPORTANCE CHART
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    set_bg(s7, BG_CLEAN)
    add_header(s7, "06  Machine Learning Engine", "Dual-Layer ML Funnel & Top Feature Predictors", "Combining unsupervised zero-day detection with multi-class attack classification", 7)

    # Left: Funnel Cards
    add_card(s7, 0.8, 1.95, 7.8, 3.2, bg=WHITE, border=SKY, shadow=True, radius=0.06)
    s7.shapes[-1].line.width = Pt(1.5)
    add_pill(s7, 1.1, 2.22, 3.3, 0.36, "LEVEL 1  •  UNSUPERVISED GATE", SKY_SOFT, SKY_DEEP, size=10.5)
    add_text(s7, 1.1, 2.72, 7.2, 0.42, "Isolation Forest (150 Trees)", size=20, bold=True, color=TEXT_DARK)
    add_bullets(s7, 1.1, 3.25, 7.2, 1.7, [
        "• Trained on normal baselines to isolate zero-day behavioral outliers.",
        f"• Binary Precision: {l1.get('binary_precision', 0.8878)*100:.2f}%   |   Accuracy: {l1.get('binary_accuracy', 0.7667)*100:.2f}%",
    ], size=14, space=6)

    add_card(s7, 0.8, 5.45, 7.8, 3.35, bg=WHITE, border=PEACH, shadow=True, radius=0.06)
    s7.shapes[-1].line.width = Pt(1.5)
    add_pill(s7, 1.1, 5.72, 3.8, 0.36, "LEVEL 2  •  SUPERVISED ENSEMBLE", PEACH_SOFT, PEACH_DEEP, size=10.5)
    add_text(s7, 1.1, 6.22, 7.2, 0.42, "Random Forest + HistGradientBoosting", size=20, bold=True, color=TEXT_DARK)
    add_bullets(s7, 1.1, 6.75, 7.2, 1.9, [
        "• Soft-voting classifier across 5 classes: NORMAL, NETWORK_SCANNING, DOS_DDOS, BRUTE_FORCE, BOTNET_C2_MIRAI.",
        f"• Test ROC-AUC (OvR): {l2.get('roc_auc_ovr', 0.9641):.4f}   |   Latency: {inf_ms} ms/sample",
    ], size=14, space=6)

    # Right: Native PowerPoint Bar Chart of Top Feature Importances
    add_card(s7, 8.95, 1.95, 8.03, 6.85, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s7, 9.3, 2.25, 7.3, 0.45, "Random Forest Feature Importances (%)", size=19, bold=True, color=TEXT_DARK)
    add_text(s7, 9.3, 2.7, 7.3, 0.3, "Persisted in models/dsp_ml_bundle.joblib (trained on 177,591 flows)", size=12.5, color=TEXT_MUTED)

    fi = metrics.get("feature_importances", {})
    top_fi = sorted(fi.items(), key=lambda x: x[1], reverse=True)[:7]
    cdata = CategoryChartData()
    cdata.categories = [k for k, _ in reversed(top_fi)]
    cdata.add_series("Importance (%)", [round(v * 100, 1) for _, v in reversed(top_fi)])
    chart_frame = s7.shapes.add_chart(
        XL_CHART_TYPE.BAR_CLUSTERED, Inches(9.2), Inches(3.15), Inches(7.5), Inches(5.3), cdata
    )
    chart = chart_frame.chart
    chart.has_legend = False
    chart.value_axis.has_major_gridlines = True
    chart.category_axis.tick_labels.font.size = Pt(11)
    chart.value_axis.tick_labels.font.size = Pt(11)
    plot = chart.plots[0]
    plot.has_data_labels = True
    plot.data_labels.font.size = Pt(11)
    plot.data_labels.font.bold = True
    plot.series[0].format.fill.solid()
    plot.series[0].format.fill.fore_color.rgb = SKY

    add_footer(s7, "Detection + Explanation: Level 1 catches unknown anomalies; Level 2 identifies the attack type")
    add_notes(s7, "Slide 7 presents our Dual-Layer ML Funnel. Level 1 Isolation Forest achieves 88.8% binary anomaly precision, and Level 2 fuses Random Forest and HistGradientBoosting for 0.9641 ROC-AUC. On the right is the real feature importance chart showing upload/download ratio and DNS rate as top indicators.")

    # =========================================================================
    # SLIDE 8: DYNAMIC RISK SCORING & SDN VLAN 999 QUARANTINE
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    set_bg(s8, BG_CLEAN)
    add_header(s8, "07  Risk & Containment", "Dynamic Risk Fusion & Non-Disruptive SDN Quarantine", "Ethical switchport VLAN 999 isolation with Dry-Run safety and AI security reports", 8)

    # Top Equation Banner (Clean Pastel Sky Card)
    add_card(s8, 0.8, 1.95, 16.18, 1.55, bg=SKY_SOFT, border=SKY, shadow=True, radius=0.08)
    s8.shapes[-1].line.width = Pt(1.5)
    add_text(s8, 1.1, 2.25, 15.58, 0.95, "Overall Risk (0–100)  =  0.40 × Static Posture (CVEs, Ports, Stealth)  +  0.60 × Behavioral ML Risk", size=22, bold=True, color=SKY_DEEP, align=PP_ALIGN.CENTER)

    add_card(s8, 0.8, 3.85, 7.9, 4.95, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_pill(s8, 1.15, 4.18, 2.8, 0.36, "ETHICAL ISOLATION", CORAL_SOFT, CORAL_DEEP, size=10.5)
    add_text(s8, 1.15, 4.7, 7.2, 0.45, "Standards-Compliant SDN VLAN 999", size=20, bold=True, color=TEXT_DARK)
    add_bullets(s8, 1.15, 5.3, 7.2, 3.2, [
        "• Zero Packet Spoofing: Strictly avoids ARP poisoning or 802.11 deauth.",
        "• HTTPS REST Drivers: Cisco DNA-C, Cisco ISE, Aruba, UniFi, pfSense.",
        "• Dry-Run Mode (Default True): Emulates switch isolation before live execution.",
        "• Atomic State & Audit: Persists quarantine_state.json & quarantine_audit.log.",
    ], size=14.5, space=10)

    add_card(s8, 9.08, 3.85, 7.9, 4.95, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_pill(s8, 9.43, 4.18, 2.8, 0.36, "EXECUTIVE REPORTING", SKY_SOFT, SKY_DEEP, size=10.5)
    add_text(s8, 9.43, 4.7, 7.2, 0.45, "Gemini API & Local XAI Reports", size=20, bold=True, color=TEXT_DARK)
    add_bullets(s8, 9.43, 5.3, 7.2, 3.2, [
        "• Translates raw ports, CVEs (Dahua/Hikvision/TP-Link), and ML scores into plain English.",
        "• Generates 3-part advisories: Risk Summary, Impact, & Prioritized Remediation.",
        "• Seamless air-gapped Local XAI fallback when Gemini API key is omitted.",
        "• Risk Tiers: Low (<30) • Medium (30–54) • High (55–74) • Critical (75+).",
    ], size=14.5, space=10)

    add_footer(s8, "Zero Layer-2 spoofing ensures safe compliance on managed enterprise switches")
    add_notes(s8, "Slide 8 explains how DSP turns telemetry into action: 40% static vulnerability risk plus 60% dynamic ML behavior. High-risk hosts can be quarantined to VLAN 999 via REST APIs—never ARP spoofing—with Dry-Run mode on by default.")

    # =========================================================================
    # SLIDE 9: LAN DEPLOY MANAGER (POWERSHELL WINRM + HUB PROVISIONING)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    set_bg(s9, BG_CLEAN)
    add_header(s9, "08  Agentless Lab Deployment", "LAN Deploy Manager: PowerShell WinRM & Hub Provisioning", "Distributing software (.exe/.msi), VirtualBox (.ova) VMs & files over Port 5985", 9)

    steps9 = [
        ("1. WinRM 5985 Scan", "Checks Port 5985,\nmerges Hub JSONs\n& live DHCP DNS.", SKY_SOFT, SKY_DEEP),
        ("2. HTTP Onboard", "1-click Setup_Client\nenables PSRemoting\n& calls /register.", CREAM_SOFT, CREAM_DEEP),
        ("3. Hub & SHA-256", "Streams PSSession\ncopies to C:\\Deploy\n+ SHA-256 check.", PEACH_SOFT, PEACH_DEEP),
        ("4. Silent SW & OVA", "Auto-detects /S,/qn\nflags & multi-user\nVirtualBox import.", CORAL_SOFT, CORAL_DEEP),
    ]
    for i, (st, sd, bbg, bfg) in enumerate(steps9):
        cx = 0.8 + i * 4.1
        add_card(s9, cx, 1.95, 3.88, 2.75, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.07)
        add_pill(s9, cx + 0.25, 2.2, 2.1, 0.36, st, bbg, bfg, size=11)
        add_text(s9, cx + 0.25, 2.75, 3.38, 1.7, sd, size=14, color=TEXT_BODY)

    add_card(s9, 0.8, 5.05, 16.18, 3.75, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s9, 1.15, 5.25, 10.0, 0.4, "Live Multi-Client WinRM Execution, Verification & Hub Status", size=17, bold=True, color=TEXT_DARK)
    add_table(
        s9, 1.15, 5.75, 15.48, 2.8,
        ["Computer", "IP Address", "Transfer & Speed", "SHA-256 & Resolved Path", "Software / OVA Execution Status"],
        [
            ["SOSMESS_026", "172.30.100.29", "Success (10.31 MB/s)", "Transfer OK | SHA-256 | C:\\Deploy", "Hub Registered • Silent Installer Ready"],
            ["LAB-PC-02", "172.30.100.14", "Success (WinRM 5985)", "Transfer OK | SHA-256 | C:\\Deploy", "VirtualBox .ova multi-user import complete"],
            ["LAB-PC-03", "172.30.100.13", "Retry / Check 5985", "WinRM Port 5985 unreachable", "Run Setup_Client.bat / check firewall rule"],
        ],
        col_widths=[2.0, 2.2, 2.8, 4.4, 4.08],
    )

    add_footer(s9, "Replaces SMB 445 failures with WinRM Port 5985 PSSession streaming & SHA-256 verification")
    add_notes(s9, "Slide 9 highlights the upgraded PowerShell WinRM LAN Deploy Manager. It probes WinRM Port 5985, onboarded PCs via Setup_Client.bat and /api/lan/register, reconciles changed DHCP IPs via live DNS (validated at 10.31 MB/s on SOSMESS_026), verifies SHA-256, and executes silent installers and .ova imports.")

    # =========================================================================
    # SLIDE 10: CLEAN PASTEL UI WIREFRAME MOCKUP
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    set_bg(s10, BG_CLEAN)
    add_header(s10, "09  User Experience", "Clean Pastel Dashboard & 'See Other Details' Navigation", "Intuitive Host-PC web interface built with FastAPI, WebSockets & Light/Dark themes", 10)

    # Outer UI Window Frame
    add_card(s10, 0.8, 1.95, 16.18, 6.85, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.04)

    # Simulated Sidebar on Left
    add_card(s10, 1.0, 2.15, 3.2, 6.45, bg=PANEL_TINT, border=BORDER_LIGHT, shadow=False, radius=0.04)
    add_text(s10, 1.25, 2.35, 2.7, 0.4, "🛡️ DSP Platform", size=16, bold=True, color=TEXT_DARK)
    add_pill(s10, 1.2, 3.0, 2.8, 0.44, "🏠  Dashboard", SKY_SOFT, SKY_DEEP, border=SKY, size=12)
    add_pill(s10, 1.2, 3.55, 2.8, 0.44, "💻  Devices", WHITE, TEXT_BODY, size=12)
    add_pill(s10, 1.2, 4.1, 2.8, 0.44, "🚀  LAN Deploy Manager", WHITE, TEXT_BODY, size=12)
    add_text(s10, 1.25, 4.78, 2.7, 0.35, "📂 See Other Details ▾", size=12, bold=True, color=TEAL)
    add_bullets(s10, 1.45, 5.2, 2.5, 2.2, [
        "• Dynamic Malware Lab",
        "• Network Topology",
        "• ML Research Metrics",
        "• Quarantine & Audit",
    ], size=11.5, color=TEXT_MUTED, space=6)
    add_pill(s10, 1.2, 7.9, 2.8, 0.42, "🌓 Switch Light / Dark", WHITE, TEXT_DARK, border=BORDER_LIGHT, size=11)

    # Simulated Main Content on Right
    add_text(s10, 4.55, 2.3, 6.0, 0.45, "Dashboard Overview (Live WebSocket Sync)", size=18, bold=True, color=TEXT_DARK)
    add_pill(s10, 14.3, 2.3, 2.3, 0.42, "🔍 Scan Network", SKY, SKY_DEEP, size=11.5)

    kpis = [
        ("Total Devices", "14", SKY_SOFT, SKY_DEEP),
        ("High Risk", "2", CORAL_SOFT, CORAL_DEEP),
        ("Stealth / LAA", "3", CREAM_SOFT, CREAM_DEEP),
        ("ML Threats", "1", PEACH_SOFT, PEACH_DEEP),
    ]
    for i, (kl, kv, kbg, kfg) in enumerate(kpis):
        kx = 4.55 + i * 3.05
        add_card(s10, kx, 2.95, 2.85, 1.4, bg=kbg, border=None, shadow=False, radius=0.08)
        add_text(s10, kx + 0.2, 3.12, 2.4, 0.3, kl, size=11.5, bold=True, color=kfg)
        add_text(s10, kx + 0.2, 3.48, 2.4, 0.65, kv, size=28, bold=True, color=TEXT_DARK)

    # Highlight features below KPIs
    add_card(s10, 4.55, 4.65, 12.1, 3.95, bg=BG_CLEAN, border=BORDER_LIGHT, shadow=False, radius=0.05)
    add_text(s10, 4.85, 4.9, 11.4, 0.4, "Designed for Effortless Operator Usability", size=16.5, bold=True, color=TEXT_DARK)
    add_bullets(s10, 4.85, 5.45, 11.4, 2.8, [
        "• Clean Primary Sidebar: Keeps daily actions (Dashboard, Devices, LAN Deploy) front and center.",
        "• Collapsible 'See Other Details': Tucks PCAP Lab, SVG Topology, ML Confusion Matrix, and Audit Logs neatly out of the way.",
        "• Signature Pastel Palette: Sky Blue (#75BDE0), Cream Yellow (#F8D49B), Peach (#F8BC9B), and Coral Pink (#F89B9B).",
        "• Drag-and-Drop + Local Host Browser: Pick nested folders or upload .pcap captures in two clicks.",
    ], size=14, color=TEXT_BODY, space=10)

    add_footer(s10, "Primary controls remain clean while deep research metrics sit one click away")
    add_notes(s10, "Slide 10 previews our redesigned UI. Notice the clean sidebar with Dashboard, Devices, and LAN Deploy Manager at the top, and all technical research panels neatly tucked inside the collapsible 'See Other Details' menu.")

    # =========================================================================
    # SLIDE 11: EXPERIMENTAL EVALUATION & NATIVE POWERPOINT CHART
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    set_bg(s11, BG_CLEAN)
    add_header(s11, "10  Empirical Results", "Experimental Evaluation on UNSW-NB15 + IoT-23", f"Trained on {train_n:,} network flows and tested on {test_n:,} unseen records", 11)

    hero_m = [
        (f"{train_n:,}", "Training Flows", SKY_SOFT, SKY_DEEP),
        (f"{test_n:,}", "Unseen Test Flows", CREAM_SOFT, CREAM_DEEP),
        (f"{l2.get('roc_auc_ovr', 0.9639):.4f}", "Level 2 ROC-AUC", TEAL_SOFT, TEAL),
        (f"{inf_ms} ms", "Inference / Flow", PEACH_SOFT, PEACH_DEEP),
    ]
    for i, (val, lbl, bgc, fgc) in enumerate(hero_m):
        mx = 0.8 + i * 4.1
        add_card(s11, mx, 1.9, 3.88, 1.65, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.07)
        add_text(s11, mx + 0.25, 2.12, 3.38, 0.72, val, size=34, bold=True, color=fgc)
        add_text(s11, mx + 0.25, 2.9, 3.38, 0.4, lbl, size=14, bold=True, color=TEXT_MUTED)

    # Bottom Left: Native PowerPoint Column Chart for Per-Class F1
    add_card(s11, 0.8, 3.85, 8.6, 4.95, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s11, 1.15, 4.1, 7.8, 0.4, "Per-Class Test F1-Score (Level 2 Ensemble)", size=18, bold=True, color=TEXT_DARK)

    pc = l2.get("per_class", {})
    cls_order = ["BRUTE_FORCE", "NORMAL", "NETWORK_SCANNING", "DOS_DDOS", "BOTNET_C2_MIRAI"]
    cls_labels = ["Brute Force", "Normal", "Scanning", "DoS / DDoS", "Botnet C2"]
    f1_vals = [round(pc.get(c, {}).get("f1_score", 0.0) * 100, 1) for c in cls_order]

    cd2 = CategoryChartData()
    cd2.categories = cls_labels
    cd2.add_series("F1-Score (%)", f1_vals)
    cf2 = s11.shapes.add_chart(
        XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(1.1), Inches(4.55), Inches(8.0), Inches(4.05), cd2
    )
    ch2 = cf2.chart
    ch2.has_legend = False
    ch2.value_axis.maximum_scale = 100.0
    ch2.category_axis.tick_labels.font.size = Pt(11.5)
    ch2.value_axis.tick_labels.font.size = Pt(11)
    p2 = ch2.plots[0]
    p2.has_data_labels = True
    p2.data_labels.font.size = Pt(11.5)
    p2.data_labels.font.bold = True
    p2.series[0].format.fill.solid()
    p2.series[0].format.fill.fore_color.rgb = TEAL

    # Bottom Right: Aggregate & E2E Pass Card
    add_card(s11, 9.7, 3.85, 7.28, 4.95, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_pill(s11, 10.05, 4.18, 2.5, 0.36, "VERIFIED BENCHMARKS", TEAL_SOFT, TEAL, size=10.5)
    add_text(s11, 10.05, 4.7, 6.6, 0.45, "Aggregate & E2E Validation", size=19, bold=True, color=TEXT_DARK)
    add_bullets(s11, 10.05, 5.3, 6.6, 3.3, [
        f"• Overall Test Accuracy: {l2.get('accuracy', 0.7724)*100:.2f}%  |  Weighted F1: {l2.get('f1_weighted', 0.7867):.4f}",
        f"• 5-Fold Stratified CV F1: {l2.get('cv_5fold_f1_mean', 0.7891):.4f} ± {l2.get('cv_5fold_f1_std', 0.0033):.4f}",
        "• Automated E2E Suite (tests/test_e2e.py): 16 / 16 Passed (0 Python 3.14 Warnings).",
        "• Verified: Discovery, Mirai C2 (100%), Scapy PCAP (65 pkts), Dry-Run VLAN 999, & Live WinRM (10.31 MB/s).",
    ], size=14, space=10)

    add_footer(s11, "Real-world UNSW-NB15 evaluation confirms sub-millisecond inference and strong ROC-AUC")
    add_notes(s11, f"Slide 11 presents our empirical numbers. Trained on {train_n:,} flows and tested on {test_n:,} unseen records, Level 2 achieves {l2.get('roc_auc_ovr', 0.9639):.4f} ROC-AUC and {inf_ms} ms latency per flow, with all 16 end-to-end integration tests passing.")

    # =========================================================================
    # SLIDE 12: TECHNOLOGY STACK & COMPLIANCE
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    set_bg(s12, BG_CLEAN)
    add_header(s12, "11  Implementation Stack", "Technology Stack & Security Governance", "Modular Python stack engineered for portability, privacy, and compliance", 12)

    cols12 = [
        ("Discovery & WinRM", ["OS ARP Cache", "Scapy + SendARP", "0.35s TCP Probing", "WinRM Port 5985", "Fingerbank API"], SKY_SOFT, SKY_DEEP),
        ("AI / ML Engine", ["Scapy PCAP/Live", "Pandas & NumPy", "Scikit-learn 1.9", "Isolation Forest", "RF + HistGBM"], CREAM_SOFT, CREAM_DEEP),
        ("Backend & Security", ["FastAPI + Lifespan", "WebSockets (/ws)", "PSSession Stream", "SHA-256 Checksum", "SDN REST Drivers"], PEACH_SOFT, PEACH_DEEP),
        ("Governance & UI", ["Zero-Cloud Local", "Dry-Run VLAN 999", "Immutable Audits", "Hub SW / OVA Sync", "Pastel Light/Dark UI"], TEAL_SOFT, TEAL),
    ]
    for i, (ct, items, bbg, bfg) in enumerate(cols12):
        cx = 0.8 + i * 4.1
        add_card(s12, cx, 1.95, 3.88, 4.9, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.06)
        add_pill(s12, cx + 0.25, 2.25, 2.4, 0.38, ct, bbg, bfg, size=11.5)
        add_bullets(s12, cx + 0.28, 2.95, 3.3, 3.6, [f"•  {x}" for x in items], size=14.5, color=TEXT_BODY, space=12)

    add_card(s12, 0.8, 7.15, 16.18, 1.65, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.05)
    add_text(s12, 1.15, 7.35, 5.0, 0.35, "Standards & Compliance Alignment", size=16, bold=True, color=TEXT_DARK)
    comp = ["NIST SP 800-137 Monitoring", "CIS Controls v8 (1 & 2)", "Zero-Trust Visibility", "GDPR / HIPAA Air-Gap Ready"]
    for i, cp in enumerate(comp):
        add_pill(s12, 1.15 + i * 3.92, 7.9, 3.7, 0.56, cp, PANEL_TINT, TEXT_DARK, border=BORDER_LIGHT, size=12)

    add_footer(s12, "Zero external telemetry keeps all corporate MACs, IPs, and credentials inside the LAN")
    add_notes(s12, "Slide 12 summarizes the underlying technology stack and governance alignment—including NIST continuous monitoring, CIS Controls, and strict local data privacy.")

    # =========================================================================
    # SLIDE 13: FUTURE ROADMAP & CLOSING Q&A (Clean Pastel Theme)
    # =========================================================================
    s13 = prs.slides.add_slide(blank)
    set_bg(s13, BG_CLEAN)
    add_header(s13, "12  Roadmap & Closing", "Future Scope & Strategic Evolution", "Scaling from the DSP v2.0 baseline toward autonomous enterprise cyber-defense", 13)

    road = [
        ("NOW  •  DSP v2.0 Baseline", [
            "• UNSW-NB15 + IoT-23 Dual-Layer ML",
            "• LAA & Silent Stealth Host Profiling",
            "• SDN VLAN 999 REST Quarantine",
            "• PowerShell WinRM + Hub SW/OVA UI",
        ], SKY, SKY_SOFT, SKY_DEEP),
        ("NEXT  •  Near-Term Integration", [
            "• WinRM-HTTPS (5986) Cert PKI",
            "• OpenFlow / OVSDB Virtual Switches",
            "• Kernel-Bypassing eBPF / XDP Sniffing",
            "• Automated SIEM / Syslog Webhooks",
        ], CREAM, CREAM_SOFT, CREAM_DEEP),
        ("FUTURE  •  Research Horizon", [
            "• Deep Sequence Models (LSTM / GRU)",
            "• Graph Neural Networks (Lateral Flows)",
            "• Privacy-Preserving Federated Learning",
            "• Post-Quantum (ML-KEM / ML-DSA) APIs",
        ], PEACH, PEACH_SOFT, PEACH_DEEP),
    ]
    for i, (rt, rlines, acc, bbg, bfg) in enumerate(road):
        rx = 0.8 + i * 5.5
        add_card(s13, rx, 2.0, 5.18, 4.75, bg=WHITE, border=BORDER_LIGHT, shadow=True, radius=0.06)
        bar = s13.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(rx + 0.3), Inches(2.3), Inches(0.65), Inches(0.09))
        bar.fill.solid()
        bar.fill.fore_color.rgb = acc
        bar.line.fill.background()
        add_text(s13, rx + 0.3, 2.6, 4.6, 0.45, rt, size=18, bold=True, color=bfg)
        add_bullets(s13, rx + 0.3, 3.25, 4.6, 3.1, rlines, size=14.5, color=TEXT_BODY, space=12)

    # Closing Banner (Pastel Sky Blue)
    add_card(s13, 0.8, 7.2, 16.18, 1.6, bg=SKY_SOFT, border=SKY, shadow=True, radius=0.08)
    s13.shapes[-1].line.width = Pt(1.5)
    add_text(s13, 1.1, 7.45, 15.58, 0.55, "Thank You  •  Questions & Live Platform Demonstration", size=24, bold=True, color=SKY_DEEP, align=PP_ALIGN.CENTER)
    add_text(s13, 1.1, 8.1, 15.58, 0.4, "Discover   →   Observe   →   Learn   →   Detect   →   Contain (VLAN 999)   →   Deploy (WinRM + SHA-256)", size=14, bold=True, color=TEAL, align=PP_ALIGN.CENTER)

    add_footer(s13, "Ready for live dashboard demonstration", dark=False)
    add_notes(s13, "To conclude, DSP v2.0 delivers a complete working baseline today, with clear near-term paths for WinRM-HTTPS PKI and OpenFlow, and long-term research directions in GNNs, Federated Learning, and Post-Quantum security. Thank you—I am ready for questions and a live demo.")

    out_path = base_dir / "AI_IoT_Security.pptx"
    try:
        prs.save(str(out_path))
        print(f"Saved Presenter-First Deck to {out_path} ({len(prs.slides)} slides)")
        return out_path
    except PermissionError:
        alt_path = base_dir / "AI_IoT_Security_Light.pptx"
        prs.save(str(alt_path))
        print(f"AI_IoT_Security.pptx is open in PowerPoint; saved updated light deck to {alt_path} ({len(prs.slides)} slides)")
        return alt_path


if __name__ == "__main__":
    build_deck()
