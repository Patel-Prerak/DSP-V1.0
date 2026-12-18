let DASHBOARD_DATA = null;
let CURRENT_FILTER = "all";
let LAN_HOSTS = [];
let LAN_SELECTED_IPS = new Set();
let LAN_SOURCE_ITEMS = [];
let LAN_HUB_DATA = { software_packages: [], virtual_machines: [] };
let LAN_PAYLOAD_MODE = "hub";
let ACTIVE_JOB_ID = null;
let ACTIVE_JOB_STATUS = "Idle";
let LAST_JOB_TYPE = "winrm_file_deploy";
let ONBOARD_BUNDLE = null;
let LAN_HISTORY_CACHE = [];
let LAN_KPI_SNAPSHOT = { targets: 0, ready: 0, active: 0, success: 0 };

function formatBytes(b) {
  if (!b) return "0 B";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(1)} ${u[i]}`;
}

function toggleTheme() {
  const isDark = document.body.classList.toggle("dark");
  document.getElementById("theme-icon").textContent = isDark ? "☀️" : "🌙";
  document.getElementById("theme-label").textContent = isDark ? "Light Mode" : "Dark Mode";
}

function openOtherAndSwitch(id, title) {
  switchView(id, title, document.querySelector(`.nav-item[data-view="${id}"]`));
}

function switchView(id, title, btn) {
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
  document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
  const targetBtn = btn || document.querySelector(`.nav-item[data-view="${id}"]`);
  if (targetBtn) targetBtn.classList.add("active");
  document.getElementById(`view-${id}`).classList.add("active");
  document.getElementById("view-title").innerHTML = title;

  if (id === "ml-metrics") loadMLMetrics();
  if (id === "quarantine") loadAuditLogs();
  if (id === "lan-deploy") loadLanInfo();
}

function filterDevices(filter) {
  CURRENT_FILTER = filter;
  document.getElementById("quick-filter").value = filter;
  switchView("inventory", "Connected Devices", document.querySelectorAll(".nav-item")[1]);
  renderTable();
}

function connectWebSocket() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.event === "dashboard_update") applyDashboard(msg.data);
  };
  ws.onclose = () => setTimeout(connectWebSocket, 3000);
}

async function fetchDashboard() {
  const res = await fetch("/api/dashboard");
  applyDashboard(await res.json());
}

function applyDashboard(data) {
  DASHBOARD_DATA = data;
  document.getElementById("sidebar-subnet").textContent = `Subnet: ${data.subnet || "Auto"}`;
  document.getElementById("sidebar-mode").textContent = data.dry_run
    ? `VLAN ${data.quarantine_vlan}: Dry-Run`
    : `VLAN ${data.quarantine_vlan}: Active`;

  if (data.last_scan) {
    const t = data.last_scan.split("T")[1]?.slice(0, 8) || "Live";
    document.getElementById("last-scan-text").textContent = `Scan: ${t}`;
  }

  document.getElementById("kpi-total").textContent = data.kpis.total_devices;
  document.getElementById("kpi-high").textContent = data.kpis.high_risk;
  document.getElementById("kpi-stealth").textContent = data.kpis.stealth_hosts;
  document.getElementById("kpi-threats").textContent = data.kpis.active_threats;

  const flaggedCount = (data.devices || []).filter((d) => d.quarantined || d.ml_class !== "NORMAL").length;
  const invTot = document.getElementById("inv-kpi-total");
  if (invTot) invTot.textContent = data.kpis.total_devices;
  const invHigh = document.getElementById("inv-kpi-high");
  if (invHigh) invHigh.textContent = data.kpis.high_risk;
  const invStealth = document.getElementById("inv-kpi-stealth");
  if (invStealth) invStealth.textContent = data.kpis.stealth_hosts;
  const invFlag = document.getElementById("inv-kpi-flagged");
  if (invFlag) invFlag.textContent = flaggedCount;

  const tSub = document.getElementById("topo-kpi-subnet");
  if (tSub) tSub.textContent = data.subnet || "Auto";
  const tGw = document.getElementById("topo-kpi-gw");
  if (tGw) tGw.textContent = data.gateway || "-";
  const tHosts = document.getElementById("topo-kpi-hosts");
  if (tHosts) tHosts.textContent = data.kpis.total_devices;
  const tHops = document.getElementById("topo-kpi-hops");
  if (tHops) tHops.textContent = (data.uplink_hops || []).length;

  const audMode = document.getElementById("aud-kpi-mode");
  if (audMode) audMode.textContent = data.dry_run ? "Dry-Run (Safe)" : "Active SDN";
  const audQ = document.getElementById("aud-kpi-qcount");
  if (audQ) audQ.textContent = (data.devices || []).filter((d) => d.quarantined).length;

  const labH = document.getElementById("lab-kpi-hosts");
  if (labH) labH.textContent = data.kpis.total_devices;
  const labT = document.getElementById("lab-kpi-threats");
  if (labT) labT.textContent = data.kpis.active_threats;

  const bellDot = document.getElementById("bell-dot");
  if ((data.alerts || []).length > 0 || data.kpis.high_risk > 0) bellDot.classList.remove("hidden");
  else bellDot.classList.add("hidden");

  const liveTargetSel = document.getElementById("live-cap-target");
  if (liveTargetSel) {
    const prevTgt = liveTargetSel.value;
    liveTargetSel.innerHTML = `<option value="">All LAN Devices (Full Interface Sniff)</option>` +
      data.devices.map((d) => {
        const h = d.hostname && d.hostname !== "Unresolved" ? `${d.hostname} • ` : "";
        return `<option value="${d.ip}">${d.ip} — ${h}${d.category}</option>`;
      }).join("");
    if (prevTgt && data.devices.some((d) => d.ip === prevTgt)) {
      liveTargetSel.value = prevTgt;
    }
  }

  const liveIfaceSel = document.getElementById("live-cap-iface");
  if (liveIfaceSel && Array.isArray(data.capture_interfaces) && data.capture_interfaces.length) {
    const prevIf = liveIfaceSel.value;
    const primary = data.capture_interfaces.find((n) => n.is_primary) || data.capture_interfaces[0];
    liveIfaceSel.innerHTML =
      `<option value="">🌐 Auto-Detect Current OS LAN (${primary ? `${primary.iface} • ${primary.subnet}` : (data.subnet || "Auto")})</option>` +
      data.capture_interfaces.map((n) => {
        const tag = n.is_primary ? "★ Active Route: " : "";
        return `<option value="${n.iface}">${tag}${n.iface} — ${n.subnet} (${n.ip})</option>`;
      }).join("");
    if (prevIf && data.capture_interfaces.some((n) => n.iface === prevIf)) {
      liveIfaceSel.value = prevIf;
    } else {
      liveIfaceSel.value = "";
    }
  }

  const pipeArp = document.getElementById("pipe-arp-sub");
  if (pipeArp) pipeArp.textContent = `${data.kpis.total_devices} live hosts on ${data.subnet || "LAN"}`;

  const openPortsCount = (data.devices || []).reduce((acc, d) => acc + (d.open_ports ? d.open_ports.length : 0), 0);
  const pipeOUI = document.getElementById("pipe-oui-sub");
  if (pipeOUI) pipeOUI.textContent = `${new Set((data.devices || []).map((d) => d.vendor)).size} vendors • ${openPortsCount} open ports`;

  const pipeStealth = document.getElementById("pipe-stealth-sub");
  if (pipeStealth) pipeStealth.textContent = `${data.kpis.stealth_hosts} stealth/LAA host(s) flagged`;

  const cveTotal = (data.devices || []).reduce((acc, d) => acc + (d.cves ? d.cves.length : 0), 0);
  const pipeCVE = document.getElementById("pipe-cve-sub");
  if (pipeCVE) pipeCVE.textContent = `${cveTotal} CVE(s) • ${data.kpis.high_risk} high risk`;

  renderWatcherStatus(data.watcher);
  renderMiniTopology();
  renderDeviceDonut();
  renderTable();
  renderAlerts();
  renderTopology();
}

function _categoryIcon(cat) {
  const c = (cat || "").toLowerCase();
  if (c.includes("gateway") || c.includes("router")) return "📡";
  if (c.includes("camera")) return "📷";
  if (c.includes("printer")) return "🖨️";
  if (c.includes("mobile") || c.includes("smartphone") || c.includes("private")) return "📱";
  if (c.includes("tv")) return "📺";
  if (c.includes("sensor") || c.includes("iot")) return "🌡️";
  return "💻";
}

function renderMiniTopology() {
  const svg = document.getElementById("mini-topology-svg");
  if (!svg || !DASHBOARD_DATA) return;
  const gwIp = DASHBOARD_DATA.gateway || "";
  const localIp = DASHBOARD_DATA.local_ip || "";
  // Avoid drawing a self-loop from gateway to gateway itself; center hub represents the Gateway
  const endpoints = (DASHBOARD_DATA.devices || []).filter((d) => d.ip !== gwIp).slice(0, 6);
  const cx = 190, cy = 82;

  let html = `
    <path d="M0,40 Q100,20 190,55 T380,35" fill="none" stroke="rgba(22,119,232,0.14)" stroke-width="14"/>
    <path d="M0,125 Q130,105 260,130 T380,115" fill="none" stroke="rgba(185,240,232,0.55)" stroke-width="10"/>
  `;

  const pts = endpoints.length === 1
    ? [[305, 82]]
    : endpoints.length === 2
    ? [[74, 82], [306, 82]]
    : [[60, 36], [320, 36], [48, 128], [332, 128], [135, 25], [245, 138]];

  endpoints.forEach((d, i) => {
    const [x, y] = pts[i % pts.length];
    let col = "#008C95";
    if (d.quarantined) col = "#9333EA";
    else if (d.risk_level === "Critical" || d.risk_level === "High" || d.ml_class !== "NORMAL") col = "#E11D48";
    else if (d.is_stealth) col = "#D97706";
    else if (d.ip === localIp) col = "#1677E8";

    html += `
      <path id="mt-link-${i}" d="M${cx},${cy} Q${((cx + x) / 2).toFixed(0)},${(cy - 18).toFixed(0)} ${x},${y}" fill="none" stroke="${col}" stroke-width="1.4" stroke-opacity="0.32"/>
      <path class="topo-stream" d="M${cx},${cy} Q${((cx + x) / 2).toFixed(0)},${(cy - 18).toFixed(0)} ${x},${y}" fill="none" stroke="${col}" stroke-width="1.9" stroke-opacity="0.88" style="animation-delay:${-(i * 0.35).toFixed(2)}s"/>
      <circle r="2.7" fill="${col}">
        <animateMotion dur="${(3.4 + (i % 3) * 0.5).toFixed(2)}s" repeatCount="indefinite" begin="${(i * 0.5).toFixed(2)}s"><mpath href="#mt-link-${i}"/></animateMotion>
      </circle>
      <g style="cursor:pointer" onclick="inspectDevice('${d.ip}')">
        <title>${d.ip} • ${d.category} (${d.vendor})</title>
        <rect x="${x - 18}" y="${y - 14}" width="36" height="28" rx="8" fill="var(--surface)" stroke="${col}" stroke-width="2"/>
        <text x="${x}" y="${y + 5}" fill="currentColor" text-anchor="middle" font-size="12">${_categoryIcon(d.category)}</text>
      </g>
    `;
  });

  const gwClick = (DASHBOARD_DATA.devices || []).some((d) => d.ip === gwIp) ? `onclick="inspectDevice('${gwIp}')"` : "";
  html += `
    <g style="cursor:pointer" ${gwClick}>
      <title>Gateway: ${gwIp || "Local L2"}</title>
      <circle class="topo-aura" cx="${cx}" cy="${cy}" r="22" fill="rgba(0, 140, 149, 0.24)"/>
      <circle cx="${cx}" cy="${cy}" r="17" fill="#008C95" stroke="#FFFFFF" stroke-width="2.5"/>
      <text x="${cx}" y="${cy + 5}" fill="#FFFFFF" text-anchor="middle" font-size="13">📡</text>
    </g>
  `;
  svg.innerHTML = html;
}

function renderDeviceDonut() {
  const svg = document.getElementById("dist-donut-svg");
  const leg = document.getElementById("dist-legend");
  if (!svg || !leg || !DASHBOARD_DATA) return;

  const devices = DASHBOARD_DATA.devices;
  document.getElementById("donut-total").textContent = devices.length;

  const counts = {};
  devices.forEach((d) => {
    const k = d.category || "Other";
    counts[k] = (counts[k] || 0) + 1;
  });

  const palette = ["#008C95", "#1677E8", "#34D399", "#8B5CF6", "#F59E0B"];
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const total = Math.max(devices.length, 1);

  const r = 44, circ = 2 * Math.PI * r;
  let offset = 0;
  let circles = `<circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--border)" stroke-width="14"/>`;

  entries.forEach(([label, cnt], idx) => {
    const col = palette[idx % palette.length];
    const dash = (cnt / total) * circ;
    circles += `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${col}" stroke-width="14" stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 60 60)"/>`;
    offset += dash;
  });
  svg.innerHTML = circles;

  leg.innerHTML = entries
    .slice(0, 4)
    .map(([label, cnt], idx) => `
      <div class="leg-item">
        <span class="leg-left"><span class="leg-dot" style="background:${palette[idx % palette.length]}"></span>${label}</span>
        <strong>${cnt}</strong>
      </div>`)
    .join("");
}

function renderPostureChart(m) {
  const svg = document.getElementById("posture-svg");
  if (!svg) return;
  const l1 = m.level1_isolation_forest || {};
  const l2 = m.level2_ensemble || {};
  const pts = [
    { lbl: "L2 AUC", val: (l2.roc_auc_ovr || 0.9641) * 100, col: "#008C95" },
    { lbl: "L1 Prec", val: (l1.binary_precision || 0.8878) * 100, col: "#1677E8" },
    { lbl: "5-CV F1", val: (l2.cv_5fold_f1_mean || 0.7901) * 100, col: "#0D9488" },
    { lbl: "Test F1", val: (l2.f1_weighted || 0.7874) * 100, col: "#38BDF8" },
    { lbl: "Acc", val: (l2.accuracy || 0.774) * 100, col: "#1677E8" },
  ];

  // Smooth spline + dots over real ML metrics
  const coords = pts.map((p, i) => [35 + i * 70, 112 - (p.val / 100) * 86]);
  let path = `M${coords[0][0]},${coords[0][1]}`;
  for (let i = 1; i < coords.length; i++) {
    const mx = (coords[i - 1][0] + coords[i][0]) / 2;
    path += ` C${mx},${coords[i - 1][1]} ${mx},${coords[i][1]} ${coords[i][0]},${coords[i][1]}`;
  }
  const area = `${path} L${coords[coords.length - 1][0]},114 L${coords[0][0]},114 Z`;

  let html = `
    <defs><linearGradient id="gTrend" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#B9F0E8" stop-opacity="0.65"/><stop offset="100%" stop-color="#008C95" stop-opacity="0"/></linearGradient></defs>
    <line x1="20" y1="26" x2="330" y2="26" stroke="var(--border)" stroke-dasharray="3 3"/>
    <line x1="20" y1="70" x2="330" y2="70" stroke="var(--border)" stroke-dasharray="3 3"/>
    <line x1="20" y1="114" x2="330" y2="114" stroke="var(--border)"/>
    <path d="${area}" fill="url(#gTrend)"/>
    <path d="${path}" fill="none" stroke="#008C95" stroke-width="2.5"/>
  `;
  coords.forEach(([x, y], i) => {
    html += `
      <circle cx="${x}" cy="${y}" r="4.5" fill="#FFFFFF" stroke="#1677E8" stroke-width="2.2"/>
      <text x="${x}" y="${y - 9}" fill="currentColor" text-anchor="middle" font-size="9.5" font-weight="700">${pts[i].val.toFixed(1)}%</text>
      <text x="${x}" y="131" fill="#64748B" text-anchor="middle" font-size="9.5">${pts[i].lbl}</text>
    `;
  });
  svg.innerHTML = html;
}

function renderTable() {
  if (!DASHBOARD_DATA) return;
  const q = (document.getElementById("search-input").value || "").toLowerCase();
  const riskSel = document.getElementById("risk-filter").value;

  const filtered = DASHBOARD_DATA.devices.filter((d) => {
    if (CURRENT_FILTER === "high" && !["High", "Critical"].includes(d.risk_level)) return false;
    if (CURRENT_FILTER === "stealth" && !d.is_stealth) return false;
    if (CURRENT_FILTER === "threats" && d.ml_class === "NORMAL") return false;
    if (CURRENT_FILTER === "quarantined" && !d.quarantined) return false;
    if (riskSel !== "all" && d.risk_level !== riskSel) return false;
    return `${d.ip} ${d.mac} ${d.vendor} ${d.hostname || ""} ${d.category} ${d.ml_label}`.toLowerCase().includes(q);
  });

  document.querySelectorAll("#inv-quick-chips .filter-chip").forEach((ch) => {
    const oc = ch.getAttribute("onclick") || "";
    ch.classList.toggle("active", oc.includes(`'${CURRENT_FILTER}'`));
  });
  const cntBadge = document.getElementById("inv-count-badge");
  if (cntBadge) cntBadge.textContent = `${filtered.length} / ${DASHBOARD_DATA.devices.length} shown`;

  document.getElementById("device-tbody").innerHTML = filtered
    .map((d) => {
      const visBadge = d.is_stealth
        ? `<span class="badge badge-cream">${d.visibility_status}</span>`
        : `<span class="badge badge-sky">${d.visibility_status}</span>`;
      const mlBadge = d.ml_class === "NORMAL"
        ? `<span class="badge badge-sky">Normal</span>`
        : `<span class="badge badge-coral">${d.ml_label}</span>`;
      const riskCls = d.risk_level === "Critical" || d.risk_level === "High" ? "badge-coral" : d.risk_level === "Medium" ? "badge-peach" : "badge-sky";
      const riskCol = d.risk_level === "Critical" || d.risk_level === "High" ? "#E11D48" : d.risk_level === "Medium" ? "#D97706" : "#008C95";
      const riskPct = Math.max(4, Math.min(100, Math.round(d.overall_risk_score || 0)));
      const qBtn = d.quarantined
        ? `<button class="btn btn-cream btn-sm" onclick="restoreDevice('${d.mac}')">Restore</button>`
        : `<button class="btn btn-coral btn-sm" onclick="quarantineDevice('${d.mac}','${d.ip}','${d.vlan}')">Quarantine</button>`;

      const hostCell = (d.hostname && d.hostname !== "Unresolved")
        ? `<strong>${d.hostname}</strong>`
        : `<span style="color:var(--muted);font-style:italic;">Unresolved</span>`;
      const newBadge = d.is_new_device
        ? `<span class="badge badge-cream" style="margin-left:5px;">🆕 New</span>`
        : "";

      return `
        <tr>
          <td class="nowrap-cell"><strong>${d.ip}</strong><br><small style="color:var(--muted)">${d.vlan}</small></td>
          <td class="nowrap-cell"><code>${d.mac}</code></td>
          <td>${d.vendor}</td>
          <td class="nowrap-cell">${hostCell}${newBadge}</td>
          <td class="nowrap-cell">${_categoryIcon(d.category)} ${d.category}</td>
          <td>${d.open_ports.length ? d.open_ports.join(", ") : "Silent"}</td>
          <td class="nowrap-cell">${visBadge}</td>
          <td class="nowrap-cell">${mlBadge}</td>
          <td class="nowrap-cell">
            <div class="risk-inline">
              <div class="risk-mini-track"><div class="risk-mini-fill" style="width:${riskPct}%;background:${riskCol};"></div></div>
              <span class="badge ${riskCls}">${d.overall_risk_score} (${d.risk_level})</span>
            </div>
          </td>
          <td class="nowrap-cell" style="display:flex;gap:5px;">
            <button class="btn btn-outline btn-sm" onclick="inspectDevice('${d.ip}')">Inspect</button>
            ${qBtn}
            <button class="btn btn-outline btn-sm" title="Send Wake-on-LAN magic packet" onclick="wakeDevice('${d.mac}','${d.ip}')">⚡ WoL</button>
          </td>
        </tr>`;
    })
    .join("");
}

function renderAlerts() {
  const list = document.getElementById("alerts-list");
  const alerts = DASHBOARD_DATA?.alerts || [];
  const devices = DASHBOARD_DATA?.devices || [];

  // Build real live findings from discovered devices + ML alerts
  const findings = [];
  alerts.forEach((a) => {
    findings.push({
      cls: a.alert_type === "rogue_device" ? "f-warn" : "f-crit",
      title: `${a.alert_type === "rogue_device" ? "🆕" : "🚨"} ${a.ip} (${a.category}) — ${a.classification}`,
      sub: `${(a.explanations && a.explanations[0]) || "Behavioral anomaly detected"} (${a.confidence}% conf.)`,
      ip: a.ip,
      trustMac: a.alert_type === "rogue_device" ? a.mac : "",
    });
  });

  devices.forEach((d) => {
    if (d.is_stealth) {
      findings.push({
        cls: "f-warn",
        title: `🕵️ ${d.ip} — ${d.visibility_status}`,
        sub: (d.stealth_indicators || []).slice(0, 2).join(" • ") || "Covert/LAA indicator",
        ip: d.ip,
      });
    }
    const hasCve = !!(d.cves && d.cves.length);
    const hasInsecureClearPort = !!(d.open_ports && d.open_ports.some((p) => [21, 23, 554].includes(p)));
    const hasRdpOrService = !!(d.open_ports && d.open_ports.includes(3389));
    if (hasCve || hasInsecureClearPort || (d.overall_risk_score || 0) >= 55) {
      const hTag = (d.hostname && d.hostname !== "Unresolved") ? `${d.hostname} • ${d.vendor}` : d.vendor;
      findings.push({
        cls: "f-crit",
        title: `🔓 ${d.ip} (${hTag}) — ${hasCve ? "Known CVE / Exposure" : "High-Risk Service Exposure"}`,
        sub: `Live TCP ports: ${d.open_ports.join(", ") || "None"} • Risk ${d.overall_risk_score}/100 (${d.risk_level})`,
        ip: d.ip,
      });
    } else if (hasRdpOrService) {
      const hTag = (d.hostname && d.hostname !== "Unresolved") ? `${d.hostname} • ${d.vendor}` : d.vendor;
      findings.push({
        cls: "f-info",
        title: `🔌 ${d.ip} (${hTag}) — Open Service Ports (Low Risk)`,
        sub: `Live TCP probe: ${d.open_ports.join(", ")} • Risk ${d.overall_risk_score}/100 (0 CVEs)`,
        ip: d.ip,
      });
    }
    if (d.quarantined) {
      findings.push({
        cls: "f-info",
        title: `🔒 ${d.ip} — Isolated in ${d.vlan}`,
        sub: `SDN VLAN Quarantine active (${d.mac})`,
        ip: d.ip,
      });
    }
  });

  const hasCrit = alerts.length > 0 || (DASHBOARD_DATA?.kpis?.high_risk || 0) > 0;
  const statusBanner = !hasCrit
    ? `<div class="alert-ok">✅ Live ARP/TCP Scan Complete: ${devices.length} real LAN hosts online, 0 Critical/High threats.</div>`
    : "";

  if (!findings.length) {
    list.innerHTML = `
      ${statusBanner}
      <div class="finding-row f-info" onclick="switchView('inventory', 'Connected Devices', document.querySelectorAll('.nav-item')[1])" style="cursor:pointer;">
        <div><strong>📡 Discovery Summary</strong><div style="color:var(--muted)">Subnet ${DASHBOARD_DATA?.subnet || "LAN"} • Click to inspect hosts</div></div>
        <span class="badge badge-sky">${devices.length} Hosts</span>
      </div>`;
    return;
  }

  list.innerHTML = statusBanner + findings
    .slice(0, hasCrit ? 6 : 4)
    .map((f) => {
      const trustBtn = f.trustMac
        ? `<button type="button" class="btn btn-mint btn-sm" onclick="event.stopPropagation();trustDevice('${f.trustMac}')">✓ Trust</button>`
        : "";
      return `
      <div class="finding-row ${f.cls}" style="cursor:pointer;" onclick="inspectDevice('${f.ip}')">
        <div>
          <strong>${f.title}</strong>
          <div style="color:var(--muted);font-size:0.74rem;">${f.sub}</div>
        </div>
        <div style="display:flex;gap:6px;align-items:center;">${trustBtn}<span class="badge badge-peach">Inspect</span></div>
      </div>`;
    })
    .join("");
}

async function traceL3Uplink() {
  const btn = document.getElementById("btn-trace-l3");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "⏳ Tracing L3 Hops...";
  }
  try {
    const res = await fetch("/api/topology/trace", { method: "POST" });
    const data = await res.json();
    if (data.dashboard) applyDashboard(data.dashboard);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "🔍 Trace L3 Uplink";
    }
  }
}

function renderTopology() {
  const svg = document.getElementById("topology-svg");
  if (!svg || !DASHBOARD_DATA) return;

  const gwIp = DASHBOARD_DATA.gateway || "";
  const localIp = DASHBOARD_DATA.local_ip || "";
  const subnet = DASHBOARD_DATA.subnet || "LAN";
  const allDevices = DASHBOARD_DATA.devices || [];
  const gwDev = allDevices.find((d) => d.ip === gwIp);
  const endpoints = allDevices.filter((d) => d.ip !== gwIp);
  const hops = (DASHBOARD_DATA.uplink_hops || []).filter((h) => h.ip !== gwIp);

  const scopeEl = document.getElementById("topo-scope-note");
  if (scopeEl) {
    const catCounts = {};
    allDevices.forEach((d) => { catCounts[d.category] = (catCounts[d.category] || 0) + 1; });
    const summaryTxt = Object.entries(catCounts).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${v} ${k}`).join(" • ");
    const l3Status = hops.length
      ? `<strong>Measured L3 Uplink:</strong> ${hops.map((h) => `Hop ${h.hop}: ${h.ip} (${h.rtt})`).join(" → ")}`
      : `Click <strong>Trace L3 Uplink</strong> to measure routed hops past your gateway.`;
    scopeEl.innerHTML = `<span><strong>Logical L2 Domain (${subnet}):</strong> <strong>${allDevices.length}</strong> live ARP hosts (${summaryTxt}). ${l3Status}</span>`;
  }

  const maxPerRow = endpoints.length > 8 ? 5 : 4;
  const rowStep = endpoints.length > 8 ? 108 : 116;
  const totalRows = Math.max(1, Math.ceil(endpoints.length / maxPerRow));
  const svgH = endpoints.length === 0 ? 440 : 288 + totalRows * rowStep + 34;
  svg.setAttribute("viewBox", `0 0 1000 ${svgH}`);

  let html = `
    <defs>
      <pattern id="topoGrid" width="24" height="24" patternUnits="userSpaceOnUse">
        <circle cx="2" cy="2" r="1" fill="rgba(0, 140, 149, 0.16)"/>
      </pattern>
      <filter id="topoGlow" x="-40%" y="-40%" width="180%" height="180%">
        <feGaussianBlur stdDeviation="2.5" result="b"/>
        <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
    </defs>
    <rect width="1000" height="${svgH}" fill="url(#topoGrid)"/>
  `;

  // TIER 0 (TOP): MEASURED L3 UPLINK OR L2/L3 BOUNDARY
  const gwX = 500, gwY = 140;
  if (hops.length > 0) {
    const hopNodes = hops.slice(0, 3);
    const totalW = (hopNodes.length - 1) * 215;
    const startX = 500 - totalW / 2;
    let prevX = gwX, prevY = gwY - 32;
    hopNodes.forEach((h, i) => {
      const hx = startX + i * 215;
      const hy = 46;
      const pid = `topo-up-${i}`;
      const col = h.reachable ? "#1677E8" : "#94A3B8";
      html += `
        <path id="${pid}" d="M${prevX},${prevY} C${prevX},${(prevY + hy) / 2} ${hx},${(prevY + hy) / 2} ${hx},${hy + 22}" fill="none" stroke="${col}" stroke-opacity="0.28" stroke-width="2"/>
        <path class="topo-uplink-stream" d="M${prevX},${prevY} C${prevX},${(prevY + hy) / 2} ${hx},${(prevY + hy) / 2} ${hx},${hy + 22}" fill="none" stroke="${col}" stroke-width="2.2"/>
        ${h.reachable ? `<circle r="3.2" fill="#1677E8"><animateMotion dur="2.6s" repeatCount="indefinite" begin="${(i * 0.5).toFixed(1)}s"><mpath href="#${pid}"/></animateMotion></circle>` : ""}
        <rect x="${hx - 86}" y="${hy - 22}" width="172" height="44" rx="11" fill="var(--surface)" stroke="${col}" stroke-width="1.8"/>
        <text x="${hx}" y="${hy - 4}" fill="${col}" text-anchor="middle" font-size="10.5" font-weight="700">L3 HOP ${h.hop} • ${h.rtt}</text>
        <text x="${hx}" y="${hy + 12}" fill="currentColor" text-anchor="middle" font-size="11.5" font-weight="600">${h.reachable ? h.ip : "* (ICMP Blocked)"}</text>
      `;
      prevX = hx;
      prevY = hy - 22;
    });
  } else {
    html += `
      <path id="topo-up-b" d="M500,108 L500,64" fill="none" stroke="#1677E8" stroke-opacity="0.25" stroke-width="2"/>
      <path class="topo-uplink-stream" d="M500,108 L500,64" fill="none" stroke="#1677E8" stroke-width="2"/>
      <circle r="3" fill="#1677E8"><animateMotion dur="2.8s" repeatCount="indefinite"><mpath href="#topo-up-b"/></animateMotion></circle>
      <rect x="310" y="20" width="380" height="44" rx="22" fill="var(--surface)" stroke="#D5E5EF" stroke-width="1.5" stroke-dasharray="5 4" style="cursor:pointer" onclick="traceL3Uplink()"/>
      <text x="500" y="38" fill="#1677E8" text-anchor="middle" font-size="11" font-weight="700">☁️ LAYER-3 UPLINK BOUNDARY (BEYOND L2)</text>
      <text x="500" y="54" fill="#5C7287" text-anchor="middle" font-size="10">Unknown beyond ARP • Click "Trace L3 Uplink" to probe routers</text>
    `;
  }

  // TIER 1: REAL DEFAULT GATEWAY NODE
  const gwCol = gwDev && gwDev.is_stealth ? "#D97706" : "#008C95";
  const gwClickAttr = gwDev ? `onclick="inspectDevice('${gwIp}')"` : "";
  const gwSub = gwDev ? `${gwDev.vendor} • ${gwDev.visibility_status}` : `Default L3 Gateway • ${subnet}`;
  html += `
    <g class="topo-node-group" ${gwClickAttr}>
      <circle cx="${gwX}" cy="${gwY}" r="36" fill="none" stroke="${gwCol}" stroke-opacity="0.22" stroke-width="1.5">
        <animate attributeName="r" values="32;50;32" dur="4s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0.5;0;0.5" dur="4s" repeatCount="indefinite"/>
      </circle>
      <rect x="${gwX - 140}" y="${gwY - 32}" width="280" height="64" rx="14" fill="var(--surface)" stroke="${gwCol}" stroke-width="2.4" filter="url(#topoGlow)"/>
      <text x="${gwX - 118}" y="${gwY + 6}" font-size="21">📡</text>
      <text x="${gwX - 84}" y="${gwY - 10}" fill="${gwCol}" font-size="10.5" font-weight="700">DEFAULT GATEWAY (${subnet})</text>
      <text x="${gwX - 84}" y="${gwY + 7}" fill="currentColor" font-size="13.5" font-weight="700">${gwIp || "Local L2 Domain"}</text>
      <text x="${gwX - 84}" y="${gwY + 22}" fill="#5C7287" font-size="9.8">${gwSub.slice(0, 38)}</text>
    </g>
  `;

  // L2 VIRTUAL BROADCAST DOMAIN SWITCH / SEGMENT BUS (generous pill width)
  const busY = 228;
  html += `
    <path id="topo-trunk" d="M500,${gwY + 32} L500,${busY - 15}" fill="none" stroke="#008C95" stroke-opacity="0.35" stroke-width="2.5"/>
    <path class="topo-stream" d="M500,${gwY + 32} L500,${busY - 15}" fill="none" stroke="#008C95" stroke-width="2.6"/>
    <circle r="3.8" fill="#008C95"><animateMotion dur="2.2s" repeatCount="indefinite"><mpath href="#topo-trunk"/></animateMotion></circle>
    <rect x="200" y="${busY - 15}" width="600" height="30" rx="15" fill="#E8FBF8" stroke="#008C95" stroke-width="1.6"/>
    <text x="500" y="${busY + 4}" fill="#006B72" text-anchor="middle" font-size="11" font-weight="700">LOGICAL L2 BROADCAST DOMAIN • ${subnet} (Physical switch ports hidden)</text>
  `;

  // TIER 2: REAL DISCOVERED ENDPOINT CARDS (clean multi-row trunk for large LANs, max 5 per row)
  if (endpoints.length === 0) {
    html += `
      <rect x="315" y="295" width="370" height="64" rx="14" fill="var(--surface)" stroke="#D5E5EF" stroke-dasharray="5 4"/>
      <text x="500" y="323" fill="currentColor" text-anchor="middle" font-size="12.5" font-weight="700">No additional endpoints detected on ${subnet}</text>
      <text x="500" y="342" fill="#5C7287" text-anchor="middle" font-size="10.5">Only the real Gateway (${gwIp || "N/A"}) answered live ARP</text>
    `;
  } else {
    const cardW = maxPerRow === 5 ? 178 : 198;
    const cardH = maxPerRow === 5 ? 78 : 84;
    const halfW = cardW / 2, halfH = cardH / 2;

    if (totalRows > 1) {
      const lastRailY = 326 + (totalRows - 1) * rowStep - halfH - 14;
      html += `<line x1="500" y1="${busY + 15}" x2="500" y2="${lastRailY}" stroke="#008C95" stroke-opacity="0.35" stroke-width="2.4"/>`;
      html += `<line class="topo-stream" x1="500" y1="${busY + 15}" x2="500" y2="${lastRailY}" stroke="#008C95" stroke-width="2.2"/>`;
    }

    for (let r = 0; r < totalRows; r++) {
      const rowCount = r === totalRows - 1 ? (endpoints.length - r * maxPerRow) : maxPerRow;
      const spacing = Math.min(238, 920 / Math.max(rowCount, 1));
      const rowStartX = 500 - ((rowCount - 1) * spacing) / 2;
      const rowEndX = rowStartX + (rowCount - 1) * spacing;
      const rowY = 326 + r * rowStep;
      if (totalRows > 1 && rowCount > 1) {
        const railY = rowY - halfH - 14;
        html += `<line x1="${rowStartX}" y1="${railY}" x2="${rowEndX}" y2="${railY}" stroke="#008C95" stroke-opacity="0.35" stroke-width="2"/>`;
      }
    }

    endpoints.forEach((d, idx) => {
      const row = Math.floor(idx / maxPerRow);
      const rowCount = row === totalRows - 1 ? (endpoints.length - row * maxPerRow) : maxPerRow;
      const colIdx = idx % maxPerRow;
      const spacing = Math.min(238, 920 / Math.max(rowCount, 1));
      const rowStartX = 500 - ((rowCount - 1) * spacing) / 2;
      const x = rowStartX + colIdx * spacing;
      const y = 326 + row * rowStep;

      let col = "#008C95";
      let badgeTxt = "ONLINE";
      let badgeBg = "#E8FBF8";
      if (d.quarantined) {
        col = "#9333EA"; badgeTxt = "VLAN 999"; badgeBg = "#F3E8FF";
      } else if (d.risk_level === "Critical" || d.risk_level === "High" || d.ml_class !== "NORMAL") {
        col = "#E11D48"; badgeTxt = "THREAT"; badgeBg = "#FFE4E6";
      } else if (d.is_stealth) {
        col = "#D97706"; badgeTxt = "STEALTH/LAA"; badgeBg = "#FEF3C7";
      } else if (d.ip === localIp) {
        col = "#1677E8"; badgeTxt = "THIS HOST"; badgeBg = "#DBEAFE";
      }

      const eid = `topo-edge-${idx}`;
      const railY = y - halfH - 14;
      const startBusX = Math.max(240, Math.min(760, x));
      const pathD = totalRows > 1
        ? `M${x},${railY} L${x},${y - halfH}`
        : `M${startBusX},${busY + 15} C${startBusX},${(busY + 15 + y - halfH) / 2} ${x},${(busY + 15 + y - halfH) / 2} ${x},${y - halfH}`;
      const labelTitle = (d.hostname && d.hostname !== "Unresolved") ? d.hostname : d.category;
      const badgeW = maxPerRow === 5 ? 70 : 80;

      html += `
        <path id="${eid}" d="${pathD}" fill="none" stroke="${col}" stroke-opacity="0.28" stroke-width="2"/>
        <path class="topo-stream" d="${pathD}" fill="none" stroke="${col}" stroke-width="2.1" style="animation-delay:${-(idx % 6 * 0.35).toFixed(2)}s"/>
        ${endpoints.length <= 25 ? `<circle r="3.4" fill="${col}"><animateMotion dur="${(3.2 + (idx % 3) * 0.45).toFixed(2)}s" repeatCount="indefinite" begin="${((idx % 5) * 0.45).toFixed(2)}s"><mpath href="#${eid}"/></animateMotion></circle>` : ""}
        <g class="topo-node-group" onclick="inspectDevice('${d.ip}')">
          <title>Click to inspect ${d.ip} (${d.mac})</title>
          <rect x="${x - halfW}" y="${y - halfH}" width="${cardW}" height="${cardH}" rx="11" fill="var(--surface)" stroke="${col}" stroke-width="2"/>
          <line x1="${x - halfW + 10}" y1="${y - halfH + 3}" x2="${x + halfW - 10}" y2="${y - halfH + 3}" stroke="${col}" stroke-width="3.2" stroke-linecap="round"/>

          <!-- Row 1: Category Icon + Non-overlapping Status Badge -->
          <text x="${x - halfW + 12}" y="${y - 14}" font-size="15">${_categoryIcon(d.category)}</text>
          <rect x="${x + halfW - badgeW - 10}" y="${y - 29}" width="${badgeW}" height="16" rx="8" fill="${badgeBg}"/>
          <text x="${x + halfW - badgeW / 2 - 10}" y="${y - 18}" fill="${col}" text-anchor="middle" font-size="8" font-weight="700">${badgeTxt}</text>

          <!-- Row 2: Full IP Address -->
          <text x="${x - halfW + 12}" y="${y + 4}" fill="currentColor" font-size="12" font-weight="700">${d.ip}</text>

          <!-- Row 3: Hostname / Category -->
          <text x="${x - halfW + 12}" y="${y + 19}" fill="currentColor" font-size="9.8" font-weight="600">${String(labelTitle).slice(0, maxPerRow === 5 ? 21 : 25)}</text>

          <!-- Row 4: Vendor & Risk -->
          <text x="${x - halfW + 12}" y="${y + 32}" fill="#5C7287" font-size="8.8">${String(d.vendor).slice(0, maxPerRow === 5 ? 16 : 19)} • R:${d.risk_score ?? 0}</text>
        </g>
      `;
    });
  }

  html += `
    <text x="984" y="${svgH - 12}" fill="#5C7287" text-anchor="end" font-size="9.5">
      Honest L2 View: Real ARP/OUI hosts only • No synthetic devices
    </text>
  `;
  svg.innerHTML = html;
}

async function triggerScan() {
  const btn = document.getElementById("btn-scan");
  btn.disabled = true;
  btn.innerHTML = `<span>⏳ Scanning...</span>`;
  try {
    const res = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    applyDashboard(await res.json());
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg><span>Scan Network</span>`;
  }
}

// ------------------------------------------------------------------
// LAN DEPLOY MANAGER (PowerShell WinRM + Software/VM Hub)
// ------------------------------------------------------------------
function switchLanTab(tab, btn) {
  document.querySelectorAll("#view-lan-deploy .subtab-bar-wrap .subtab").forEach((b) => b.classList.remove("active"));
  document.querySelectorAll(".lan-tab").forEach((t) => t.classList.remove("active"));
  if (btn) btn.classList.add("active");
  document.getElementById(`lan-tab-${tab}`).classList.add("active");
}

function switchPayloadMode(mode, btn) {
  LAN_PAYLOAD_MODE = mode;
  document.querySelectorAll("#mode-btn-hub, #mode-btn-files").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");

  const isHub = mode === "hub";
  document.getElementById("payload-panel-hub").style.display = isHub ? "block" : "none";
  document.getElementById("payload-panel-files").style.display = isHub ? "none" : "block";
  document.getElementById("file-dest-wrap").style.display = isHub ? "none" : "block";
  const fileBtn = document.getElementById("btn-file-deploy");
  if (fileBtn) fileBtn.style.display = isHub ? "none" : "inline-flex";
  const deployNow = document.getElementById("btn-deploy-now");
  if (deployNow) deployNow.textContent = isHub ? "▶ Deploy Now" : "🚀 Deploy Files Now";
  updatePayloadTotalSize();
}

function triggerPrimaryRepoUpload() {
  if (LAN_PAYLOAD_MODE === "hub") {
    document.getElementById("hub-sw-upload")?.click();
  } else {
    document.getElementById("lan-file-input")?.click();
  }
}

function triggerFilesOrSwitch() {
  if (LAN_PAYLOAD_MODE !== "files") {
    switchPayloadMode("files", document.getElementById("mode-btn-files"));
    return;
  }
  if (LAN_SOURCE_ITEMS.length) startLanDeploy();
  else document.getElementById("lan-file-input")?.click();
}

function executePrimaryDeploy() {
  if (LAN_PAYLOAD_MODE === "hub") runHubPipeline("stage_and_install");
  else startLanDeploy();
}

function updateLanKpis() {
  const totalTargets = LAN_HOSTS.length;
  const readyTargets = LAN_HOSTS.filter((h) => h.winrm_ready).length;
  const activeCount = ACTIVE_JOB_STATUS === "Running" ? 1 : 0;
  const completedRuns = LAN_HISTORY_CACHE.reduce((acc, h) => {
    const cl = Object.values(h.clients || {});
    return acc + cl.filter((c) => c.status === "Success").length;
  }, 0);

  LAN_KPI_SNAPSHOT = { targets: totalTargets, ready: readyTargets, active: activeCount, success: completedRuns };
  const elT = document.getElementById("lan-kpi-targets");
  const elR = document.getElementById("lan-kpi-ready");
  const elA = document.getElementById("lan-kpi-active");
  const elS = document.getElementById("lan-kpi-success");
  if (elT) elT.textContent = totalTargets;
  if (elR) elR.textContent = readyTargets;
  if (elA) elA.textContent = activeCount;
  if (elS) elS.textContent = completedRuns;
}

function updateLanControlSummary() {
  const tCount = document.getElementById("lan-ctrl-targets");
  const tNote = document.getElementById("lan-ctrl-targets-note");
  const pkgTitle = document.getElementById("lan-ctrl-pkg");
  const pkgNote = document.getElementById("lan-ctrl-pkg-note");

  if (tCount) tCount.textContent = `${LAN_SELECTED_IPS.size}`;
  if (tNote) {
    const names = LAN_HOSTS.filter((h) => LAN_SELECTED_IPS.has(h.ip)).map((h) => h.hostname).slice(0, 2);
    tNote.textContent = names.length ? names.join(", ") + (LAN_SELECTED_IPS.size > 2 ? ` +${LAN_SELECTED_IPS.size - 2}` : "") : "Pick endpoints above";
  }

  let selectedNames = [];
  let total = 0;
  if (LAN_PAYLOAD_MODE === "hub") {
    document.querySelectorAll(".hub-sw-chk:checked").forEach((el) => {
      const idx = parseInt(el.dataset.idx, 10);
      const sw = LAN_HUB_DATA.software_packages[idx];
      if (sw) { total += sw.size || 0; selectedNames.push(sw.name); }
    });
    document.querySelectorAll(".hub-vm-chk:checked").forEach((el) => {
      const idx = parseInt(el.dataset.idx, 10);
      const vm = LAN_HUB_DATA.virtual_machines[idx];
      if (vm) { total += vm.size || 0; selectedNames.push(vm.ova_file); }
    });
  } else {
    LAN_SOURCE_ITEMS.forEach((it) => { total += it.size || 0; selectedNames.push(it.name); });
  }

  if (pkgTitle) pkgTitle.textContent = selectedNames.length ? selectedNames[0] + (selectedNames.length > 1 ? ` (+${selectedNames.length - 1})` : "") : "None selected";
  if (pkgNote) pkgNote.textContent = selectedNames.length ? `✓ ${formatBytes(total)} • Ready for WinRM` : "Select software, .ova or files";
}

function updatePayloadTotalSize() {
  let total = 0;
  if (LAN_PAYLOAD_MODE === "hub") {
    document.querySelectorAll(".hub-sw-chk:checked").forEach((el) => {
      const idx = parseInt(el.dataset.idx, 10);
      total += (LAN_HUB_DATA.software_packages[idx]?.size || 0);
    });
    document.querySelectorAll(".hub-vm-chk:checked").forEach((el) => {
      const idx = parseInt(el.dataset.idx, 10);
      total += (LAN_HUB_DATA.virtual_machines[idx]?.size || 0);
    });
  } else {
    LAN_SOURCE_ITEMS.forEach((it) => { total += (it.size || 0); });
  }
  document.getElementById("lan-total-size").textContent = formatBytes(total);
  updateLanControlSummary();
}

async function loadLanInfo() {
  const [res, hubRes] = await Promise.all([fetch("/api/lan/interfaces"), fetch("/api/lan/hub")]);
  if (!res.ok || !hubRes.ok) {
    const swBox = document.getElementById("hub-software-list");
    if (swBox) swBox.innerHTML = `<div class="empty-msg">Backend server on port 8000 needs restart to load WinRM Hub endpoints (/api/lan/hub HTTP ${hubRes.status}).</div>`;
    return;
  }
  const data = await res.json();
  const hub = await hubRes.json();
  LAN_HUB_DATA = hub;

  const winrmBadge = document.getElementById("lan-winrm-badge");
  if (winrmBadge && data.host_winrm) {
    winrmBadge.className = data.host_winrm.winrm_running ? "badge badge-sky" : "badge badge-coral";
    winrmBadge.textContent = `Host WinRM: ${data.host_winrm.winrm_status || "Unknown"} (${data.host_winrm.winrm_port || 5985})`;
  }

  const hubBadge = document.getElementById("lan-hub-badge");
  if (hubBadge) {
    hubBadge.textContent = `Hub: ${data.hub_dir || hub.hub_dir || "DeployShare"}`;
  }

  const sel = document.getElementById("lan-iface-select");
  if (sel && data.interfaces?.length) {
    sel.innerHTML = data.interfaces.map((i) => {
      const tag = i.is_primary ? "★ Primary LAN" : (i.is_virtual ? "Virtual NIC" : "LAN Adapter");
      return `<option value="${i.subnet}">${tag}: ${i.interface} — ${i.subnet} (${i.ip})</option>`;
    }).join("");
    const inp = document.getElementById("lan-subnet-input");
    if (inp && !inp.value) {
      inp.value = data.interfaces[0].subnet;
      inp.placeholder = `Auto: ${data.interfaces[0].subnet}`;
    }
  }

  if (data.settings) {
    document.getElementById("set-subnets").value = (data.settings.authorized_subnets || []).join(", ");
    document.getElementById("set-workers").value = data.settings.max_workers || 4;
    document.getElementById("set-sha256").checked = data.settings.verify_sha256 !== false;
    if (document.getElementById("set-hub-dir")) document.getElementById("set-hub-dir").value = data.settings.deploy_hub_dir || "";
    if (document.getElementById("set-winrm-port")) document.getElementById("set-winrm-port").value = data.settings.winrm_port || 5985;
    if (document.getElementById("set-winrm-auth")) document.getElementById("set-winrm-auth").value = data.settings.winrm_auth || "Auto";
  }

  renderHubPayloads();
  if (LAN_HOSTS.length) {
    renderLanClients();
  }
  updateLanKpis();
  updateLanControlSummary();
  loadLanAnalytics();
}

function renderHubPayloads() {
  const swBox = document.getElementById("hub-software-list");
  const vmBox = document.getElementById("hub-vm-list");
  const swList = LAN_HUB_DATA.software_packages || [];
  const vmList = LAN_HUB_DATA.virtual_machines || [];

  if (swBox) {
    swBox.innerHTML = swList.length
      ? swList.map((sw, i) => `
          <div class="repo-card-row">
            <label class="chk" style="flex:1;min-width:170px;">
              <input type="checkbox" class="hub-sw-chk" data-idx="${i}" checked onchange="updatePayloadTotalSize()" />
              <span class="repo-icon-badge icon-cream">💿</span>
              <span><strong>${sw.name}</strong><br><small style="color:var(--muted)">${sw.size_mb} MB • Installer</small></span>
            </label>
            <input type="text" class="hub-args-inp" id="hub-sw-args-${i}" value="${(sw.silent_args || "").replace(/"/g, "&quot;")}" title="Silent installation arguments" style="width:165px;" />
          </div>`).join("")
      : `<div class="empty-msg">No .exe/.msi installers in Hub\\Software. Upload one or drop into DeployShare\\Software.</div>`;
  }

  if (vmBox) {
    vmBox.innerHTML = vmList.length
      ? vmList.map((vm, i) => `
          <div class="repo-card-row">
            <label class="chk" style="flex:1;min-width:160px;">
              <input type="checkbox" class="hub-vm-chk" data-idx="${i}" onchange="updatePayloadTotalSize()" />
              <span class="repo-icon-badge icon-sky">🖥️</span>
              <span><strong>${vm.ova_file}</strong><br><small style="color:var(--muted)">${vm.size_mb} MB • VirtualBox OVA</small></span>
            </label>
            <div style="display:flex;gap:4px;align-items:center;">
              <input type="text" class="hub-args-inp" id="hub-vm-name-${i}" value="${vm.vm_name}" title="VM Name" style="width:76px;" />
              <input type="number" class="hub-args-inp" id="hub-vm-cpus-${i}" value="${vm.cpus || 2}" min="1" max="16" title="CPUs" style="width:44px;" />
              <input type="number" class="hub-args-inp" id="hub-vm-ram-${i}" value="${vm.memory_mb || 4096}" min="512" step="512" title="RAM MB" style="width:62px;" />
            </div>
          </div>`).join("")
      : `<div class="empty-msg">No .ova appliances in Hub\\VMs.</div>`;
  }

  const hubBytes = [...swList, ...vmList].reduce((acc, x) => acc + (x.size || 0), 0);
  const storeText = document.getElementById("hub-storage-text");
  const storeFill = document.getElementById("hub-storage-fill");
  if (storeText) storeText.textContent = `${formatBytes(hubBytes)} (${swList.length + vmList.length} pkg)`;
  if (storeFill) {
    const pct = hubBytes ? Math.max(8, Math.min(100, Math.round((hubBytes / (10 * 1024 * 1024 * 1024)) * 100))) : 4;
    storeFill.style.width = `${pct}%`;
  }
  updatePayloadTotalSize();
}

async function uploadToHub(targetKind, fileList) {
  if (!fileList?.length) return;
  const fd = new FormData();
  for (const f of fileList) fd.append("files", f, f.name);
  const res = await fetch(`/api/lan/upload-staging?target=${encodeURIComponent(targetKind)}`, { method: "POST", body: fd });
  const data = await res.json();
  if (data.files?.length) {
    await loadLanInfo();
  }
}

async function scanLanClients() {
  const btn = document.getElementById("btn-lan-scan");
  const subnet = document.getElementById("lan-subnet-input").value.trim() || null;
  btn.disabled = true; btn.textContent = "Scanning WinRM...";
  try {
    const res = await fetch("/api/lan/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ subnet }),
    });
    const data = await res.json();
    if (!data.success) return alert(data.error || "WinRM scan failed");
    LAN_HOSTS = data.hosts || [];
    renderLanClients();
  } finally {
    btn.disabled = false; btn.textContent = "Scan WinRM";
  }
}

async function addManualTarget() {
  const inp = document.getElementById("lan-add-ip");
  const ip = inp.value.trim();
  if (!ip) return;
  const res = await fetch("/api/lan/targets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip }),
  });
  const data = await res.json();
  if (!data.success) return alert(data.error || "Failed to add target");
  const idx = LAN_HOSTS.findIndex((h) => h.ip === ip);
  if (idx >= 0) LAN_HOSTS[idx] = data.host;
  else LAN_HOSTS.unshift(data.host);
  if (data.host.winrm_ready) LAN_SELECTED_IPS.add(ip);
  inp.value = "";
  renderLanClients();
}

function renderLanClients() {
  const tbody = document.getElementById("lan-clients-tbody");
  const query = (document.getElementById("lan-search-input")?.value || "").trim().toLowerCase();
  const visible = LAN_HOSTS.filter((h) => !query || `${h.hostname} ${h.ip} ${h.source || ""} ${h.status || ""}`.toLowerCase().includes(query));

  updateLanKpis();
  const connBadge = document.getElementById("lan-conn-badge");
  if (connBadge) {
    const readyN = LAN_HOSTS.filter((h) => h.winrm_ready).length;
    connBadge.innerHTML = `<span class="dot-sm ${readyN ? "dot-green" : "dot-amber"}"></span>${readyN ? `${readyN} Ready` : "Standby"}`;
  }

  if (!visible.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">${LAN_HOSTS.length ? "No matching targets." : "No hosts found."}</td></tr>`;
    document.getElementById("lan-selected-count").textContent = `${LAN_SELECTED_IPS.size} selected`;
    updateLanControlSummary();
    return;
  }
  tbody.innerHTML = visible.map((h) => {
    const ready = !!h.winrm_ready;
    const isHubOnly = (h.status || "").includes("Hub Registered");
    const badge = ready
      ? `<span class="status-pill-dot badge-mint"><span class="dot-sm dot-green"></span>${h.status || "WinRM Ready"}</span>`
      : (h.ping_ok || isHubOnly)
      ? `<span class="status-pill-dot badge-cream"><span class="dot-sm dot-amber"></span>${h.status || "Online / Unscanned"}</span>`
      : `<span class="status-pill-dot badge-coral"><span class="dot-sm dot-red"></span>${h.status || "Offline"}</span>`;
    const checked = LAN_SELECTED_IPS.has(h.ip) ? "checked" : "";
    return `
      <tr>
        <td><input type="checkbox" ${checked} onchange="toggleClientIp('${h.ip}', this.checked)" /></td>
        <td><strong>${h.hostname}</strong><br><small style="color:var(--muted)">${h.source || "WinRM"}</small></td>
        <td><code>${h.ip}</code></td>
        <td>${badge}</td>
        <td><button class="btn btn-outline btn-sm" onclick="testClientAuth('${h.ip}')">Audit</button></td>
      </tr>`;
  }).join("");
  document.getElementById("lan-selected-count").textContent = `${LAN_SELECTED_IPS.size} selected`;
  updateLanControlSummary();
}

function toggleClientIp(ip, checked) {
  if (checked) LAN_SELECTED_IPS.add(ip);
  else LAN_SELECTED_IPS.delete(ip);
  document.getElementById("lan-selected-count").textContent = `${LAN_SELECTED_IPS.size} selected`;
  updateLanControlSummary();
}

function toggleSelectAllClients(checked) {
  LAN_SELECTED_IPS.clear();
  if (checked) LAN_HOSTS.forEach((h) => LAN_SELECTED_IPS.add(h.ip));
  renderLanClients();
}

async function testClientAuth(ip) {
  const logBox = document.getElementById("lan-console-log");
  if (logBox) logBox.textContent = `[Audit] Probing WinRM & installed apps on ${ip}...`;
  const res = await fetch("/api/lan/test-auth", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip }),
  });
  const data = await res.json();
  if (data.success && data.audit) {
    const a = data.audit;
    const drives = (a.drives || []).map((d) => `${d.device} ${d.free_gb}GB free`).join(", ");
    const vms = (a.registered_vms || []).join(", ") || "None";
    const summary = `✅ ${data.message}\nOS: ${a.os}\nActive User: ${a.active_user || "-"}\nDrives: ${drives}\nBrave Installed: ${a.brave_installed}\nVirtualBox: ${a.virtualbox_installed} (VMs: ${vms})`;
    if (logBox) logBox.textContent = summary;
    alert(summary);
  } else {
    if (logBox) logBox.textContent = `❌ ${ip}: ${data.message}`;
    alert(`${ip}: ❌ ${data.message}`);
  }
}

const dz = document.getElementById("drop-zone");
if (dz) {
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault(); dz.classList.remove("dragover");
    if (e.dataTransfer.files?.length) handleFilePick(e.dataTransfer.files);
  });
}

async function handleFilePick(fileList) {
  if (!fileList.length) return;
  const fd = new FormData();
  for (const f of fileList) fd.append("files", f, f.webkitRelativePath || f.name);
  const res = await fetch("/api/lan/upload-staging", { method: "POST", body: fd });
  const data = await res.json();
  data.files.forEach((f) => LAN_SOURCE_ITEMS.push(f));
  renderSelectedFiles();
}

function renderSelectedFiles() {
  const box = document.getElementById("lan-selected-files");
  if (!LAN_SOURCE_ITEMS.length) {
    box.innerHTML = `<div class="empty-msg">No files or folders selected yet.</div>`;
    updatePayloadTotalSize();
    return;
  }
  box.innerHTML = LAN_SOURCE_ITEMS.map((item, idx) => `
      <div class="file-row">
        <span>📄 ${item.name} <small style="color:var(--muted)">(${formatBytes(item.size)})</small></span>
        <button class="btn btn-coral btn-sm" onclick="LAN_SOURCE_ITEMS.splice(${idx},1);renderSelectedFiles()">✕</button>
      </div>`).join("");
  updatePayloadTotalSize();
}

async function openLocalBrowser(path = null) {
  const url = path ? `/api/lan/browse-local?path=${encodeURIComponent(path)}` : "/api/lan/browse-local";
  const res = await fetch(url);
  const data = await res.json();
  document.getElementById("modal-title").textContent = `Host PC Browser — ${data.current}`;
  document.getElementById("modal-body").innerHTML = `
    <div style="margin-bottom:10px;display:flex;gap:8px;">
      <button class="btn btn-outline btn-sm" onclick="openLocalBrowser('${data.parent.replace(/\\/g, "\\\\")}')">⬆ Parent Folder</button>
      <button class="btn btn-sky btn-sm" onclick="addHostItem('${data.current.replace(/\\/g, "\\\\")}', 'Folder: ${data.current.split('\\').pop() || data.current}', 0); closeModal();">➕ Select This Entire Folder</button>
    </div>
    <div class="file-list" style="max-height:360px;">
      ${data.items.map((it) => `
        <div class="file-row">
          <span>${it.is_dir ? "📁" : "📄"} ${it.name}</span>
          <span style="display:flex;gap:6px;">
            ${it.is_dir ? `<button class="btn btn-outline btn-sm" onclick="openLocalBrowser('${it.path.replace(/\\/g, "\\\\")}')">Open</button>` : ""}
            <button class="btn btn-sky btn-sm" onclick="addHostItem('${it.path.replace(/\\/g, "\\\\")}', '${it.name.replace(/'/g, "")}', ${it.size})">Add</button>
          </span>
        </div>`).join("")}
    </div>`;
  document.getElementById("modal-overlay").classList.remove("hidden");
}

function addHostItem(path, name, size) {
  LAN_SOURCE_ITEMS.push({ path, name, size });
  renderSelectedFiles();
}

function collectSelectedHubPayloads() {
  const software_packages = [];
  document.querySelectorAll(".hub-sw-chk:checked").forEach((el) => {
    const i = parseInt(el.dataset.idx, 10);
    const sw = LAN_HUB_DATA.software_packages[i];
    if (sw) {
      software_packages.push({
        ...sw,
        silent_args: document.getElementById(`hub-sw-args-${i}`)?.value.trim() || sw.silent_args,
      });
    }
  });
  const virtual_machines = [];
  document.querySelectorAll(".hub-vm-chk:checked").forEach((el) => {
    const i = parseInt(el.dataset.idx, 10);
    const vm = LAN_HUB_DATA.virtual_machines[i];
    if (vm) {
      virtual_machines.push({
        ...vm,
        vm_name: document.getElementById(`hub-vm-name-${i}`)?.value.trim() || vm.vm_name,
        cpus: parseInt(document.getElementById(`hub-vm-cpus-${i}`)?.value || "2", 10),
        memory_mb: parseInt(document.getElementById(`hub-vm-ram-${i}`)?.value || "4096", 10),
      });
    }
  });
  return { software_packages, virtual_machines };
}

async function runHubPipeline(mode, retryTargets = null) {
  const targets = retryTargets || LAN_HOSTS.filter((h) => LAN_SELECTED_IPS.has(h.ip));
  if (!targets.length) return alert("Select at least one target client PC.");
  const { software_packages, virtual_machines } = collectSelectedHubPayloads();
  if (!software_packages.length && !virtual_machines.length) {
    return alert("Select at least one Software installer or .ova Virtual Machine.");
  }

  LAST_JOB_TYPE = `winrm_${mode}`;
  const res = await fetch("/api/lan/hub/pipeline", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targets, software_packages, virtual_machines, mode }),
  });
  const data = await res.json();
  if (!res.ok || !data.success) {
    const errMsg = data.error || (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || "")) || "WinRM pipeline failed to start.";
    return alert(errMsg);
  }
  ACTIVE_JOB_ID = data.job_id;
  ACTIVE_JOB_STATUS = "Running";
  updateLanKpis();
  document.getElementById("btn-lan-cancel").style.display = "inline-flex";
  pollJobStatus();
}

async function startLanDeploy(retryTargets = null) {
  const targets = retryTargets || LAN_HOSTS.filter((h) => LAN_SELECTED_IPS.has(h.ip));
  if (!targets.length) return alert("Select at least one target client PC.");
  if (!LAN_SOURCE_ITEMS.length) return alert("Select at least one file or folder to deploy.");

  const dest_type = document.getElementById("lan-dest-type").value;
  const custom_path = document.getElementById("lan-custom-path").value.trim();
  const overwrite = document.getElementById("lan-overwrite").checked;

  LAST_JOB_TYPE = "winrm_file_deploy";
  const res = await fetch("/api/lan/deploy", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      targets,
      source_items: LAN_SOURCE_ITEMS.map((i) => i.path),
      dest_type,
      custom_path,
      overwrite,
    }),
  });
  const data = await res.json();
  if (!res.ok || !data.success) {
    const errMsg = data.error || (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || "")) || "Deployment failed to start.";
    return alert(errMsg);
  }
  ACTIVE_JOB_ID = data.job_id;
  ACTIVE_JOB_STATUS = "Running";
  updateLanKpis();
  document.getElementById("btn-lan-cancel").style.display = "inline-flex";
  pollJobStatus();
}

async function pollJobStatus() {
  if (!ACTIVE_JOB_ID) return;
  const res = await fetch(`/api/lan/jobs/${ACTIVE_JOB_ID}`);
  const job = await res.json();
  ACTIVE_JOB_STATUS = job.status || "Idle";
  document.getElementById("lan-job-badge").textContent = `${job.job_id} — ${job.status}`;
  updateLanKpis();

  const logEl = document.getElementById("lan-console-log");
  if (logEl && job.logs?.length) {
    logEl.textContent = job.logs.join("\n");
    logEl.scrollTop = logEl.scrollHeight;
  }

  const clients = Object.values(job.clients || {});
  const hasFailed = clients.some((c) => c.status === "Failed");
  document.getElementById("btn-lan-retry").style.display = hasFailed && job.status !== "Running" ? "inline-flex" : "none";
  if (job.status !== "Running") {
    document.getElementById("btn-lan-cancel").style.display = "none";
    loadLanAnalytics();
  }

  document.getElementById("lan-progress-tbody").innerHTML = clients.map((c) => {
    const badge = c.status === "Success" ? "badge-mint" : c.status === "Failed" ? "badge-coral" : "badge-cream";
    const fillCls = c.status === "Success" ? "prog-ok" : c.status === "Failed" ? "prog-err" : "prog-run";
    const pct = Math.max(0, Math.min(100, c.progress_pct || 0));
    return `
      <tr>
        <td><strong>${c.hostname}</strong></td>
        <td><code>${c.ip}</code></td>
        <td><span class="badge ${badge}">${c.status}</span>${c.error ? `<br><small style="color:#991B1B">${c.error}</small>` : ""}</td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="live-prog-bar"><span class="live-prog-fill ${fillCls}" style="width:${pct}%"></span></span>
            <span>${pct}% (${c.speed_mbps} MB/s)</span>
          </div>
        </td>
        <td><code>${c.resolved_destination || "-"}</code></td>
        <td>${c.transfer_successful ? "✅ Transfer OK" : "⏳"} • ${c.destination_verified ? "✅ SHA-256 / Verified" : "⏳"}</td>
      </tr>`;
  }).join("");

  if (job.status === "Running") setTimeout(pollJobStatus, 800);
}

async function cancelLanDeploy() {
  if (!ACTIVE_JOB_ID) return;
  await fetch(`/api/lan/jobs/${ACTIVE_JOB_ID}/cancel`, { method: "POST" });
}

async function retryFailedClients() {
  if (!ACTIVE_JOB_ID) return;
  const res = await fetch(`/api/lan/jobs/${ACTIVE_JOB_ID}`);
  const job = await res.json();
  const failed = Object.values(job.clients).filter((c) => c.status === "Failed").map((c) => ({ ip: c.ip, hostname: c.hostname }));
  if (!failed.length) return;
  if (LAST_JOB_TYPE === "winrm_file_deploy") startLanDeploy(failed);
  else runHubPipeline(LAST_JOB_TYPE.replace("winrm_", ""), failed);
}

async function loadLanOnboarding() {
  const res = await fetch("/api/lan/onboarding");
  ONBOARD_BUNDLE = await res.json();
  document.getElementById("onboard-host-summary").innerHTML = `
    <div class="metric-row"><span>Primary Host IP</span><strong>${ONBOARD_BUNDLE.primary_host_ip}</strong></div>
    <div class="metric-row"><span>WinRM Service Account</span><strong>${ONBOARD_BUNDLE.admin_username}</strong></div>
    <div class="metric-row"><span>Deployment Hub</span><code>${ONBOARD_BUNDLE.hub_dir}</code></div>`;
  previewOnboardingScript("Setup_Client.ps1");
}

function previewOnboardingScript(name) {
  if (!ONBOARD_BUNDLE?.scripts) return;
  document.getElementById("onboard-preview").textContent = ONBOARD_BUNDLE.scripts[name] || "Script unavailable";
}

async function loadLanAnalytics() {
  const res = await fetch("/api/lan/history");
  if (!res.ok) return;
  const data = await res.json();
  const hist = data.history || [];
  LAN_HISTORY_CACHE = hist;
  updateLanKpis();

  let okTargets = 0;
  let totalTargets = 0;
  hist.forEach((h) => {
    const cl = Object.values(h.clients || {});
    totalTargets += cl.length;
    okTargets += cl.filter((c) => c.status === "Success").length;
  });

  const rate = totalTargets ? Math.round((okTargets / totalTargets) * 100) : 0;
  const arc = document.getElementById("lan-donut-arc");
  if (arc) arc.setAttribute("stroke-dashoffset", (163.36 * (1 - rate / 100)).toFixed(1));
  const pctEl = document.getElementById("lan-donut-pct");
  if (pctEl) pctEl.textContent = `${rate}%`;
  const subEl = document.getElementById("lan-donut-sub");
  if (subEl) subEl.textContent = `${okTargets} / ${totalTargets} targets`;
  const avgEl = document.getElementById("lan-avg-meta");
  if (avgEl) avgEl.textContent = `${hist.length} runs`;
  const lastTypeEl = document.getElementById("lan-last-job-type");
  if (lastTypeEl && hist[0]) lastTypeEl.textContent = hist[0].job_type || "WinRM";

  const recBox = document.getElementById("lan-recent-activity");
  if (recBox) {
    recBox.innerHTML = hist.length
      ? hist.slice(0, 3).map((h) => {
          const cl = Object.values(h.clients || {});
          const ok = cl.filter((c) => c.status === "Success").length;
          const allOk = ok === cl.length && cl.length > 0;
          return `<div class="activity-mini-row"><span><span class="dot-sm ${allOk ? "dot-green" : "dot-amber"}" style="margin-right:5px;"></span><code>${h.job_id}</code></span><strong>${ok}/${cl.length}</strong></div>`;
        }).join("")
      : `<div class="muted" style="margin:0;font-size:0.73rem;">No runs recorded yet.</div>`;
  }

  const trendSvg = document.getElementById("lan-analytics-trend-svg");
  if (trendSvg) {
    const recent = hist.slice(0, 8).reverse();
    if (!recent.length) {
      trendSvg.innerHTML = `<text x="180" y="36" fill="var(--muted)" font-size="10.5" text-anchor="middle">Execute a WinRM deploy job to plot history trend</text>`;
      return;
    }
    const pts = recent.map((h, i) => {
      const cl = Object.values(h.clients || {});
      const ok = cl.filter((c) => c.status === "Success").length;
      const pct = cl.length ? ok / cl.length : 0;
      const x = recent.length === 1 ? 180 : 18 + (i / (recent.length - 1)) * 324;
      const y = 50 - pct * 34;
      return [x, y, h.job_id, Math.round(pct * 100)];
    });
    const dLine = _buildSmoothPath(pts.map((p) => [p[0], p[1]]));
    const dArea = `${dLine} L${pts[pts.length - 1][0].toFixed(1)},64 L${pts[0][0].toFixed(1)},64 Z`;
    trendSvg.innerHTML = `
      <defs>
        <linearGradient id="gLanTrend" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#008C95" stop-opacity="0.32"/><stop offset="100%" stop-color="#008C95" stop-opacity="0.02"/></linearGradient>
      </defs>
      <path d="${dArea}" fill="url(#gLanTrend)"/>
      <path d="${dLine}" fill="none" stroke="#008C95" stroke-width="2.2" stroke-linecap="round"/>
      ${pts.map(([x, y, id, p]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.4" fill="#1677E8" stroke="#FFFFFF" stroke-width="1.2"><title>${id}: ${p}%</title></circle>`).join("")}`;
  }
}

async function loadLanHistory() {
  const res = await fetch("/api/lan/history");
  const data = await res.json();
  LAN_HISTORY_CACHE = data.history || [];
  updateLanKpis();
  const box = document.getElementById("lan-history-list");
  if (!data.history?.length) { box.innerHTML = `<div class="muted">No deployments recorded yet.</div>`; return; }
  box.innerHTML = data.history.map((h) => {
    const clients = Object.values(h.clients || {});
    const okCount = clients.filter((c) => c.status === "Success").length;
    return `<div class="metric-row"><span><strong>${h.job_id}</strong> (${h.started_at}) • ${h.job_type || "WinRM"} • ${h.dest_type} • ${h.total_files} item(s)</span><span class="badge badge-sky">${okCount}/${clients.length} Success (${h.status})</span></div>`;
  }).join("");
}

async function saveLanSettings() {
  const authorized_subnets = document.getElementById("set-subnets").value.split(",").map((s) => s.trim()).filter(Boolean);
  const max_workers = parseInt(document.getElementById("set-workers").value || "4", 10);
  const verify_sha256 = document.getElementById("set-sha256").checked;
  const deploy_hub_dir = document.getElementById("set-hub-dir")?.value.trim() || null;
  const winrm_port = parseInt(document.getElementById("set-winrm-port")?.value || "5985", 10);
  const winrm_auth = document.getElementById("set-winrm-auth")?.value || "Auto";
  await fetch("/api/lan/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ authorized_subnets, max_workers, verify_sha256, deploy_hub_dir, winrm_port, winrm_auth }),
  });
  alert("Settings saved.");
  loadLanInfo();
}

// ------------------------------------------------------------------
// ML LAB, METRICS, QUARANTINE
// ------------------------------------------------------------------
function updatePcapLabel(fileList) {
  const lbl = document.getElementById("pcap-file-label");
  if (!lbl) return;
  lbl.innerHTML = fileList?.length
    ? `📄 Selected: <strong>${fileList[0].name}</strong> (${formatBytes(fileList[0].size)})`
    : `📂 Drop a <code>.pcap</code> / <code>.pcapng</code> capture here or choose a file`;
}

const SCENARIO_HINTS = {
  BOTNET_C2_MIRAI: "🤖 <strong>Mirai C2:</strong> Simulates ~8,500 pkts/min &amp; 75 C2 beacons to verify botnet detection and risk alerting.",
  NETWORK_SCANNING: "🔍 <strong>Port Scan:</strong> Simulates rapid TCP probing across 165 ports &amp; 32 IPs to verify recon detection.",
  DOS_DDOS: "🌊 <strong>DoS / DDoS:</strong> Simulates heavy packet flood &amp; upload surge toward a victim host.",
  BRUTE_FORCE: "🔑 <strong>Brute Force:</strong> Simulates repeated login/SSH credential attempts on 2 service ports.",
  NORMAL: "✅ <strong>Normal Baseline:</strong> Simulates clean day-to-day traffic — clears active alerts &amp; lowers device risk.",
};

function selectAttackProfile(profile, btn) {
  const sel = document.getElementById("sim-profile");
  if (sel && sel.value !== profile) sel.value = profile;
  const grid = document.getElementById("sim-preset-grid");
  if (grid) {
    grid.querySelectorAll(".sim-preset-card").forEach((c) => {
      const oc = c.getAttribute("onclick") || "";
      c.classList.toggle("active", c === btn || oc.includes(`'${profile}'`));
    });
  }
  const hint = document.getElementById("sim-scenario-hint");
  if (hint && SCENARIO_HINTS[profile]) hint.innerHTML = SCENARIO_HINTS[profile];
}

function toggleLabRawJson(forceOpen = null) {
  const wrap = document.getElementById("lab-raw-json-wrap");
  const btn = document.getElementById("btn-toggle-raw-json");
  if (!wrap) return;
  const shouldShow = forceOpen !== null ? forceOpen : wrap.classList.contains("hidden");
  wrap.classList.toggle("hidden", !shouldShow);
  if (btn) btn.textContent = shouldShow ? "</> Hide Raw JSON" : "</> Raw JSON";
}

function resetLabHostToNormal(ip) {
  const simIp = document.getElementById("sim-ip");
  if (simIp && [...simIp.options].some((o) => o.value === ip)) simIp.value = ip;
  selectAttackProfile("NORMAL", null);
  runSimulation(true);
}

const pcapDz = document.getElementById("pcap-drop-zone");
if (pcapDz) {
  pcapDz.addEventListener("dragover", (e) => { e.preventDefault(); pcapDz.classList.add("dragover"); });
  pcapDz.addEventListener("dragleave", () => pcapDz.classList.remove("dragover"));
  pcapDz.addEventListener("drop", (e) => {
    e.preventDefault(); pcapDz.classList.remove("dragover");
    const fi = document.getElementById("pcap-file");
    if (fi && e.dataTransfer.files?.length) {
      fi.files = e.dataTransfer.files;
      updatePcapLabel(fi.files);
    }
  });
}

let LAST_WATCHER_CYCLE = -1;

function renderLabTrafficGraph(resObj, watcher) {
  const panel = document.getElementById("lab-chart-panel");
  const svg = document.getElementById("lab-traffic-svg");
  const titleEl = document.getElementById("lab-chart-title");
  const subEl = document.getElementById("lab-chart-sub");
  const protoEl = document.getElementById("lab-proto-pills");
  if (!panel || !svg) return;

  const wHist = Array.isArray(watcher?.history) ? watcher.history : [];
  const capTl = Array.isArray(resObj?.timeline) ? resObj.timeline : [];
  const useWatcherHist = watcher?.enabled && wHist.length > 0;
  const pts = useWatcherHist
    ? wHist.map((h) => ({ label: h.time, packets: h.packets, threats: h.threats, sub: `${h.max_risk}` }))
    : capTl.map((b) => ({ label: b.label, packets: b.packets, threats: 0, sub: `${b.kb} KB` }));

  if (!pts.length) {
    panel.style.display = "none";
    return;
  }
  panel.style.display = "block";
  if (titleEl) titleEl.textContent = useWatcherHist ? "Live Watch Rolling Traffic (Packets per Cycle)" : "Captured Traffic Timeline (Packets / Window)";
  if (subEl) subEl.textContent = useWatcherHist ? `${wHist.length} cycle(s) • ${watcher.last_packets || 0} pkts latest` : `${resObj?.total_packets || 0} total packets`;

  if (protoEl) {
    const protos = resObj?.protocols || {};
    const badges = Object.entries(protos)
      .filter(([, cnt]) => cnt > 0)
      .map(([k, cnt]) => `<span class="badge ${k === "DNS" ? "badge-purple" : k === "TCP" ? "badge-sky" : k === "UDP" ? "badge-mint" : "badge-cream"}">${k}: ${cnt}</span>`);
    protoEl.innerHTML = badges.join("") || `<span class="badge badge-sky">Total: ${resObj?.total_packets || 0}</span>`;
  }

  const W = 680, H = 128, padL = 34, padR = 14, padT = 14, padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxP = Math.max(5, ...pts.map((p) => p.packets));

  const coords = pts.map((p, i) => {
    const x = pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
    const y = padT + plotH - (p.packets / maxP) * plotH;
    return { ...p, x, y };
  });

  const linePath = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${padT + plotH} L${coords[0].x.toFixed(1)},${padT + plotH} Z`;
  const barW = Math.max(8, Math.min(26, (plotW / Math.max(coords.length, 2)) * 0.42));

  const gridLines = [0, 0.5, 1].map((f) => {
    const gy = (padT + plotH * (1 - f)).toFixed(1);
    const val = Math.round(maxP * f);
    return `<line x1="${padL}" y1="${gy}" x2="${W - padR}" y2="${gy}" stroke="rgba(148,163,184,0.22)" stroke-dasharray="3 3"/>` +
           `<text x="${padL - 6}" y="${Number(gy) + 3}" text-anchor="end" font-size="9" fill="currentColor" opacity="0.65">${val}</text>`;
  }).join("");

  const barsAndDots = coords.map((c, i) => {
    const bh = Math.max(2, padT + plotH - c.y);
    const fill = c.threats > 0 ? "rgba(225,29,72,0.26)" : "rgba(2,132,199,0.18)";
    const dotCol = c.threats > 0 ? "#E11D48" : "#0284C7";
    const showLbl = coords.length <= 12 || i % 2 === 0 || i === coords.length - 1;
    return `<rect x="${(c.x - barW / 2).toFixed(1)}" y="${c.y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="3" fill="${fill}"/>` +
           `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="3.4" fill="${dotCol}" stroke="#fff" stroke-width="1.2"/>` +
           (showLbl ? `<text x="${c.x.toFixed(1)}" y="${H - 5}" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">${c.label}</text>` : "");
  }).join("");

  svg.innerHTML = `
    <defs>
      <linearGradient id="labCapGrad" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#0284C7" stop-opacity="0.28"/>
        <stop offset="100%" stop-color="#0284C7" stop-opacity="0.02"/>
      </linearGradient>
    </defs>
    ${gridLines}
    <path d="${areaPath}" fill="url(#labCapGrad)"/>
    <path d="${linePath}" fill="none" stroke="#0284C7" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
    ${barsAndDots}`;
}

function renderLabSummary(resObj, sourceLabel) {
  const badge = document.getElementById("lab-verdict-badge");
  const grid = document.getElementById("lab-summary-cards");
  const probBox = document.getElementById("lab-prob-panel");
  const insightBox = document.getElementById("lab-insight-panel");
  const tableWrap = document.getElementById("lab-results-table-wrap");
  const dlBtn = document.getElementById("btn-download-pcap");
  if (dlBtn) {
    if (resObj && resObj.pcap_download_url) {
      dlBtn.href = resObj.pcap_download_url;
      dlBtn.style.display = "inline-flex";
    } else {
      dlBtn.style.display = "none";
    }
  }
  renderLabTrafficGraph(resObj, DASHBOARD_DATA?.watcher);
  if (!resObj || !grid) return;

  const resultList = Array.isArray(resObj.results) ? resObj.results : [];
  const ml = resObj.ml_result || resultList[0] || resObj;
  const hasModelOut = !!(ml.level2_class || ml.level2_label || ml.ml_class);

  if (tableWrap) {
    if (resultList.length) {
      tableWrap.style.display = "block";
      tableWrap.innerHTML = `<table>
        <thead><tr><th>Source IP</th><th>Packets</th><th>L1 Zero-Day</th><th>Classification</th><th>Confidence</th><th>Behavioral Risk</th></tr></thead>
        <tbody>${resultList.map((r) => {
          const isNorm = r.level2_class === "NORMAL";
          const riskCls = r.behavioral_risk_score >= 70 ? "badge-coral" : r.behavioral_risk_score >= 40 ? "badge-cream" : "badge-mint";
          return `<tr>
            <td><strong>${r.ip}</strong></td>
            <td>${r.packets_observed || "-"}</td>
            <td>${r.level1_anomaly ? `<span class="badge badge-coral">Anomaly (${r.anomaly_score})</span>` : `<span class="badge badge-mint">Clean (${r.anomaly_score})</span>`}</td>
            <td><span class="badge ${isNorm ? "badge-sky" : "badge-coral"}">${r.level2_label || r.level2_class}</span></td>
            <td>${r.confidence_pct != null ? `${r.confidence_pct}%` : "-"}</td>
            <td><span class="badge ${riskCls}">${r.behavioral_risk_score} / 100</span></td>
          </tr>`;
        }).join("")}</tbody></table>`;
    } else {
      tableWrap.style.display = "none";
      tableWrap.innerHTML = "";
    }
  }

  if (!hasModelOut) {
    const statusTxt = resObj.status === "capture_unavailable"
      ? "Capture Unavailable (Check Npcap / Permissions)"
      : resObj.status === "no_traffic" || resObj.total_packets === 0
      ? (resObj.target_ip ? `${resObj.target_ip} Idle / Clean` : "No IP Packets Observed")
      : resObj.error || "Analysis Error";
    if (badge) {
      badge.className = `badge ${resObj.target_ip && !resObj.error ? "badge-mint" : "badge-cream"}`;
      badge.textContent = `${sourceLabel}: ${statusTxt}`;
    }
    grid.style.display = "grid";
    grid.innerHTML = `
      <div class="kpi-card kpi-row kpi-mint"><div class="kpi-left"><span class="kpi-icon-box icon-mint">📡</span><div class="kpi-text-col"><span class="kpi-title">Status</span><div class="kpi-val" style="font-size:1.05rem;">${resObj.target_ip && !resObj.error ? "Idle / Clean" : (resObj.status || "empty")}</div></div></div></div>
      <div class="kpi-card kpi-row kpi-sky"><div class="kpi-left"><span class="kpi-icon-box icon-sky">📦</span><div class="kpi-text-col"><span class="kpi-title">Total Packets</span><div class="kpi-val" style="font-size:1.3rem;">${resObj.total_packets ?? 0}</div></div></div></div>
      <div class="kpi-card kpi-row kpi-purple"><div class="kpi-left"><span class="kpi-icon-box icon-purple">🖥️</span><div class="kpi-text-col"><span class="kpi-title">Hosts Analyzed</span><div class="kpi-val" style="font-size:1.3rem;">${resObj.hosts_analyzed ?? 0}</div></div></div></div>`;
    if (probBox) {
      probBox.innerHTML = `<div style="font-size:0.82rem;font-weight:700;margin-bottom:6px;">AI Classification Confidence</div>
        <div class="muted" style="margin:0;">${resObj.target_ip ? `No anomalous flows emitted by ${resObj.target_ip} during the 5-second window.` : "No active IP flows observed in this capture window."}</div>`;
    }
    if (insightBox) {
      insightBox.innerHTML = `<div style="font-size:0.82rem;font-weight:700;margin-bottom:6px;">Capture Summary</div>
        <div class="lab-explain-callout is-clean">${resObj.error ? `<strong>Could not analyze input:</strong> ${resObj.error}` : resObj.target_ip ? `✅ <strong>Zero outbound attack or anomalous packets observed</strong> from <code>${resObj.target_ip}</code> on <strong>${resObj.captured_interface || "LAN"}</strong> (${resObj.captured_subnet || "Auto"}).` : "<strong>No active IP flows observed</strong> on this interface during the 5s window. Browse or generate LAN traffic, select a specific device, or scan a Wireshark <code>.pcap</code> file."}</div>`;
    }
    return;
  }

  const cls = ml.level2_label || ml.ml_label || ml.level2_class || ml.ml_class || sourceLabel;
  const rawClass = (ml.level2_class || ml.ml_class || cls || "").toUpperCase();
  const isNormal = rawClass === "NORMAL" && !ml.level1_anomaly;
  const score = ml.behavioral_risk_score ?? ml.overall_risk_score ?? ml.risk_score ?? "-";
  const anom = ml.anomaly_score != null ? Number(ml.anomaly_score).toFixed(3) : "-";
  const confPct = ml.confidence_pct != null ? `${Number(ml.confidence_pct).toFixed(1)}%` : "-";
  const pktsOrRate = resObj.total_packets != null
    ? `${resObj.total_packets} pkts`
    : (ml.flat_features?.packets_per_min != null ? `${Math.round(ml.flat_features.packets_per_min)}/min` : "-");

  if (badge) {
    badge.className = `badge ${isNormal ? "badge-mint" : "badge-coral"}`;
    badge.textContent = `${sourceLabel}: ${cls}`;
  }
  grid.style.display = "grid";
  grid.innerHTML = `
    <div class="kpi-card kpi-row ${isNormal ? "kpi-mint" : "kpi-coral"}"><div class="kpi-left"><span class="kpi-icon-box ${isNormal ? "icon-mint" : "icon-coral"}">🧠</span><div class="kpi-text-col"><span class="kpi-title">Detected Class</span><div class="kpi-val" style="font-size:1.05rem;">${cls}</div></div></div></div>
    <div class="kpi-card kpi-row kpi-sky"><div class="kpi-left"><span class="kpi-icon-box icon-sky">📡</span><div class="kpi-text-col"><span class="kpi-title">L1 Anomaly Score</span><div class="kpi-val" style="font-size:1.3rem;">${anom}</div></div></div></div>
    <div class="kpi-card kpi-row kpi-cream"><div class="kpi-left"><span class="kpi-icon-box icon-cream">🛡️</span><div class="kpi-text-col"><span class="kpi-title">Behavioral Risk</span><div class="kpi-val" style="font-size:1.3rem;">${score}</div></div></div></div>
    <div class="kpi-card kpi-row kpi-purple"><div class="kpi-left"><span class="kpi-icon-box icon-purple">📦</span><div class="kpi-text-col"><span class="kpi-title">Observed Volume</span><div class="kpi-val" style="font-size:1.25rem;">${pktsOrRate}</div></div></div></div>`;

  if (probBox) {
    const probs = ml.class_probabilities || {};
    const entries = Object.entries(probs).sort((a, b) => b[1] - a[1]);
    if (entries.length) {
      probBox.innerHTML = `<div style="font-size:0.82rem;font-weight:700;margin-bottom:8px;">Behavioral Class Distribution</div>` +
        entries.map(([k, v]) => {
          const pct = Math.max(0, Math.min(100, Math.round(Number(v) || 0)));
          return `<div class="prob-row"><div class="prob-top"><span>${k}</span><span>${Number(v).toFixed(1)}%</span></div><div class="prob-track"><div class="prob-fill" style="width:${pct}%"></div></div></div>`;
        }).join("");
    } else {
      probBox.innerHTML = `<div style="font-size:0.82rem;font-weight:700;margin-bottom:6px;">Verdict Telemetry</div>
        <div class="metric-row"><span>Prediction</span><strong>${cls}</strong></div>
        <div class="metric-row"><span>Anomaly Score</span><strong>${anom}</strong></div>
        <div class="metric-row"><span>Behavioral Risk</span><strong>${score}</strong></div>`;
    }
  }

  if (insightBox) {
    const comp = ml.baseline_comparison || {};
    const base = comp.baseline_metrics || {};
    const curr = comp.current_metrics || {};
    const ratios = comp.deviation_ratios || {};
    const hostIp = ml.ip || "Target Host";
    const metricLabels = [
      ["packets_per_min", "Packets / min"],
      ["connections_per_min", "Connections / min"],
      ["unique_dest_ips", "Unique Dest IPs"],
      ["unique_dest_ports", "Unique Dest Ports"],
      ["bytes_sent_kb", "Data Sent (KB)"],
    ];
    const rowsHtml = metricLabels.map(([key, label]) => {
      const ov = curr[key] != null ? Math.round(Number(curr[key])) : "-";
      const bv = base[key] != null ? Math.round(Number(base[key])) : "-";
      const rt = ratios[key] != null ? Number(ratios[key]) : 1;
      const badgeCls = rt >= 5 ? "badge-coral" : rt >= 2 ? "badge-cream" : "badge-mint";
      const ratioTxt = rt >= 1.5 ? `${rt.toFixed(1)}x ↑` : "Normal";
      return `<tr><td><strong>${label}</strong></td><td>${bv}</td><td><strong>${ov}</strong></td><td><span class="badge ${badgeCls}">${ratioTxt}</span></td></tr>`;
    }).join("");

    const ifaceNote = resObj.captured_interface
      ? `<div style="font-size:0.74rem;color:var(--muted);margin-bottom:6px;">🌐 Scanned Network: <strong>${resObj.captured_interface}</strong> (${resObj.captured_subnet || "LAN"})${resObj.target_ip ? ` • Filter: <code>${resObj.target_ip}</code>` : ""}</div>`
      : resObj.simulated_profile
      ? `<div style="font-size:0.74rem;color:var(--muted);margin-bottom:6px;">🧪 Synthetic Classifier Benchmark (${resObj.simulated_profile})</div>`
      : "";

    const isL1Only = rawClass === "NORMAL" && !!ml.level1_anomaly;
    const calloutHtml = isNormal
      ? `<div class="lab-explain-callout is-clean"><strong>✅ Clean Traffic (${confPct} Normal):</strong> Host <code>${hostIp}</code> matches normal device behavior (Risk <strong>${score}/100</strong>).</div>`
      : isL1Only
      ? `<div class="lab-explain-callout is-clean" style="background:#FFFBEB;border-color:#FDE68A;color:#92400E;"><strong>⚠️ Zero-Day L1 Drift (${confPct} Normal):</strong> Host <code>${hostIp}</code> traffic shape slightly drifted from baseline (Risk <strong>${score}/100</strong>), but no attack signature matched.</div>`
      : `<div class="lab-explain-callout is-alert"><strong>🚨 ${cls} (${confPct} match):</strong> Observed traffic for <code>${hostIp}</code> scored Risk <strong>${score}/100</strong>. ${ml.explanations?.[1] || "Anomalous traffic vector detected."}</div>`;

    const devBtn = `<button type="button" class="btn btn-outline btn-sm" onclick="switchView('inventory','Connected Devices',document.querySelectorAll('.nav-item')[1])">🖥️ Open Devices Table</button>`;

    insightBox.innerHTML = `<div style="font-size:0.82rem;font-weight:700;margin-bottom:6px;">Traffic Explanation &amp; Normal Baseline</div>
      ${ifaceNote}${calloutHtml}
      <table class="lab-baseline-table">
        <thead><tr><th>Traffic Metric</th><th>Normal Baseline</th><th>Observed</th><th>Shift</th></tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <div class="lab-insight-actions">${devBtn}</div>`;
  }
}

async function runSimulation() {
  const ip = document.getElementById("sim-ip")?.value || "198.51.100.10";
  const profile = document.getElementById("sim-profile")?.value || "BOTNET_C2_MIRAI";
  const btn = document.getElementById("btn-run-sim");
  if (btn) { btn.disabled = true; btn.textContent = "⏳ Running ML..."; }
  try {
    const res = await fetch("/api/ml/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, attack_profile: profile, apply_to_dashboard: false }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Simulation request failed");
    document.getElementById("lab-output").textContent = JSON.stringify(data.ml_result, null, 2);
    renderLabSummary(data.ml_result, "Benchmark Vector");
    if (data.dashboard) applyDashboard(data.dashboard);
  } catch (err) {
    document.getElementById("lab-output").textContent = `Benchmark Error: ${err.message}`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "⚡ Run Benchmark Vector"; }
  }
}

async function uploadPcap() {
  const fi = document.getElementById("pcap-file");
  if (!fi.files.length) return alert("Select a .pcap or .pcapng file first.");
  const btn = document.getElementById("btn-analyze-pcap");
  if (btn) { btn.disabled = true; btn.textContent = "⏳ Scanning..."; }
  document.getElementById("lab-output").textContent = `Parsing ${fi.files[0].name} via Scapy + Dual-Layer ML Funnel...`;
  try {
    const fd = new FormData();
    fd.append("file", fi.files[0]);
    const res = await fetch("/api/ml/analyze-pcap", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "PCAP analysis failed");
    document.getElementById("lab-output").textContent = JSON.stringify(data.pcap_analysis, null, 2);
    renderLabSummary(data.pcap_analysis, "PCAP Analysis");
    if (data.dashboard) applyDashboard(data.dashboard);
  } catch (err) {
    document.getElementById("lab-output").textContent = `PCAP Analysis Error: ${err.message}`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "🔍 Scan PCAP File"; }
  }
}

async function runLiveCapture() {
  const btn = document.getElementById("btn-live-cap");
  const iface = document.getElementById("live-cap-iface")?.value || "";
  const targetIp = document.getElementById("live-cap-target")?.value || "";
  if (btn) { btn.disabled = true; btn.textContent = "⏳ Capturing 5s..."; }
  document.getElementById("lab-output").textContent = `Sniffing 5 seconds on ${iface || "primary LAN adapter"}${targetIp ? ` (filter: ${targetIp})` : ""} via Scapy...`;
  try {
    const qsParts = ["duration=5"];
    if (iface) qsParts.push(`iface=${encodeURIComponent(iface)}`);
    if (targetIp) qsParts.push(`target_ip=${encodeURIComponent(targetIp)}`);
    const res = await fetch(`/api/ml/live-capture?${qsParts.join("&")}`, { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Live capture failed");
    document.getElementById("lab-output").textContent = JSON.stringify(data.live_capture, null, 2);
    renderLabSummary(data.live_capture, "5s Live Sniff");
    if (data.dashboard) applyDashboard(data.dashboard);
  } catch (err) {
    document.getElementById("lab-output").textContent = `Live Capture Error: ${err.message}`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "📡 Capture 5s Live"; }
  }
}

function renderWatcherStatus(w) {
  const pill = document.getElementById("watcher-status-pill");
  const btn = document.getElementById("btn-watcher-toggle");
  const dlBtn = document.getElementById("btn-download-pcap");
  if (!w) return;
  if (pill) {
    if (w.enabled) {
      pill.className = "badge badge-coral";
      pill.textContent = `Watching • ${w.cycles || 0} cyc (${w.last_packets || 0} pkts)`;
    } else {
      pill.className = "badge badge-sky";
      pill.textContent = w.cycles ? `Watch Stopped (${w.cycles} cyc)` : "Watch: Off";
    }
  }
  if (btn) {
    btn.className = `btn ${w.enabled ? "btn-coral" : "btn-outline"} btn-sm`;
    btn.textContent = w.enabled ? "⏹ Stop Live Watch" : "🟢 Start Live Watch";
  }
  if (dlBtn && w.pcap_download_url && dlBtn.style.display === "none") {
    dlBtn.href = w.pcap_download_url;
    dlBtn.style.display = "inline-flex";
  }
  if (w.enabled && w.latest_capture && w.cycles !== LAST_WATCHER_CYCLE) {
    LAST_WATCHER_CYCLE = w.cycles;
    const outEl = document.getElementById("lab-output");
    if (outEl) outEl.textContent = JSON.stringify(w.latest_capture, null, 2);
    renderLabSummary(w.latest_capture, "Live Watch");
  } else if (w.enabled && Array.isArray(w.history) && w.history.length) {
    renderLabTrafficGraph(w.latest_capture, w);
  }
}

async function toggleWatcher() {
  const isWatching = !!(DASHBOARD_DATA?.watcher?.enabled);
  const btn = document.getElementById("btn-watcher-toggle");
  const pill = document.getElementById("watcher-status-pill");
  if (btn) btn.disabled = true;
  try {
    if (isWatching) {
      const res = await fetch("/api/ml/watcher/stop", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (data.dashboard) applyDashboard(data.dashboard);
    } else {
      const iface = document.getElementById("live-cap-iface")?.value || "";
      const targetIp = document.getElementById("live-cap-target")?.value || "";
      const qs = ["duration=5", "interval=8"];
      if (iface) qs.push(`iface=${encodeURIComponent(iface)}`);
      if (targetIp) qs.push(`target_ip=${encodeURIComponent(targetIp)}`);
      const res = await fetch(`/api/ml/watcher/start?${qs.join("&")}`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (data.dashboard) applyDashboard(data.dashboard);
    }
  } catch (err) {
    if (pill) {
      pill.className = "badge badge-coral";
      pill.textContent = "Reload backend (run.py)";
    }
    const out = document.getElementById("lab-output");
    if (out) out.textContent = `Live Watch Error: ${err.message} (if 404, restart run.py once to load new API routes)`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function trustDevice(mac) {
  await fetch("/api/devices/trust", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac }),
  });
  fetchDashboard();
}

async function quarantineDevice(mac, ip, vlan) {
  await fetch("/api/quarantine", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mac, ip, original_vlan: vlan, reason: "Quarantined from DSP" }) });
  fetchDashboard();
}

async function restoreDevice(mac) {
  await fetch("/api/restore", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mac }) });
  fetchDashboard();
}

async function inspectDevice(ip) {
  const res = await fetch(`/api/devices/${encodeURIComponent(ip)}/report`);
  const data = await res.json();
  const d = data.device || {};
  const ml = data.ml_result || {};
  const rep = data.ai_report || {};
  const risk = rep.risk || { overall_risk_score: d.overall_risk_score || 0, risk_level: d.risk_level || "Low" };

  const riskColor =
    risk.risk_level === "Critical" || risk.risk_level === "High"
      ? "#DC2626"
      : risk.risk_level === "Medium"
      ? "#D97706"
      : "#16A34A";

  const probs = ml.class_probabilities || { NORMAL: 100 };
  const probBars = Object.entries(probs)
    .sort((a, b) => b[1] - a[1])
    .map(([cls, pct]) => `
      <div class="prob-row">
        <div class="prob-top"><span>${cls}</span><span>${pct}%</span></div>
        <div class="prob-track"><div class="prob-fill" style="width:${Math.min(100, pct)}%"></div></div>
      </div>`)
    .join("");

  const findings = [
    ...(ml.explanations || []),
    ...(d.static_findings || []),
  ];
  const findingsHtml = findings.length
    ? findings.map((f) => `<li>${f}</li>`).join("")
    : `<li>No suspicious behavioral or static vulnerabilities detected.</li>`;

  // Extract clean remediation bullets from markdown if Gemini or Local XAI returned them
  const rawMd = rep.report_markdown || "";
  const remLines = rawMd
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => /^\d+\./.test(l) || l.startsWith("- "))
    .map((l) => l.replace(/\*\*/g, "").replace(/^\d+\.\s*/, "").replace(/^-\s*/, ""));
  const remHtml = (remLines.length ? remLines : ["Continue learned baseline monitoring and periodic subnet audits."])
    .map((r) => `<li>${r}</li>`)
    .join("");

  const portsTxt = (d.open_ports && d.open_ports.length) ? d.open_ports.join(", ") : "None (Silent)";
  const qAction = d.quarantined
    ? `<button class="btn btn-cream btn-sm" onclick="restoreDevice('${d.mac}'); closeModal();">🔓 Restore from VLAN 999</button>`
    : `<button class="btn btn-primary-cta btn-sm" onclick="quarantineDevice('${d.mac}','${d.ip}','${d.vlan}'); closeModal();">🔒 Quarantine to VLAN 999</button>`;
  const fwBadge = d.firewall_rule_applied
    ? `<span class="badge badge-coral">🔥 OS Firewall Blocked</span>`
    : "";

  document.getElementById("modal-title").textContent = `Device Forensics — ${d.ip || ip}`;
  document.getElementById("modal-body").innerHTML = `
    <div class="forensic-hero">
      <div>
        <div class="forensic-title">${d.category || "Network Endpoint"} • ${d.vendor || "Unknown Vendor"}</div>
        <div class="forensic-meta">MAC: <code>${d.mac || "-"}</code> &nbsp;|&nbsp; Hostname: ${d.hostname || "Unresolved"} &nbsp;|&nbsp; ${d.vlan || "VLAN 10"}</div>
        <div style="margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge badge-peach">${rep.source || "Local XAI Engine"}</span>
          <span class="badge badge-cream">${d.visibility_status || "Identified"}</span>
          ${fwBadge}
          ${qAction}
          <button class="btn btn-outline btn-sm" onclick="wakeDevice('${d.mac}','${d.ip}')">⚡ Wake-on-LAN</button>
        </div>
      </div>
      <div class="forensic-score-box">
        <div class="forensic-score-val" style="color:${riskColor}">${risk.overall_risk_score}</div>
        <div class="forensic-score-lbl" style="color:${riskColor}">${risk.risk_level} Risk</div>
      </div>
    </div>

    <div class="forensic-chips">
      <span class="f-chip">🔌 Open Ports: ${portsTxt}</span>
      <span class="f-chip">🧠 ML Class: ${ml.level2_label || "Normal Baseline"} (${ml.confidence_pct || 100}%)</span>
      <span class="f-chip">📡 L1 Anomaly Score: ${ml.anomaly_score ?? 0}</span>
      <span class="f-chip">🛡️ Identity Conf: ${d.confidence || 80}%</span>
      ${Object.entries(d.service_banners || {}).map(([k, v]) => `<span class="f-chip">🔖 ${k}: ${v}</span>`).join("")}
      ${d.tls_info?.not_after ? `<span class="f-chip">🔐 TLS Exp: ${d.tls_info.not_after}${d.tls_info.self_signed ? " (Self-Signed)" : ""}</span>` : ""}
      ${d.first_seen ? `<span class="f-chip">⏱️ First Seen: ${d.first_seen}</span>` : ""}
    </div>

    <div class="forensic-grid">
      <div class="f-card">
        <h4>🔍 Findings &amp; Recommended Actions</h4>
        <ul class="f-list">
          ${findingsHtml}
          ${remHtml}
        </ul>
      </div>
      <div class="f-card">
        <h4>📊 ML Class Probabilities</h4>
        ${probBars}
      </div>
    </div>

    <details class="raw-toggle">
      <summary>View Raw Behavioral Telemetry &amp; Markdown Report</summary>
      <pre>${rawMd}</pre>
      <pre>${JSON.stringify(ml, null, 2)}</pre>
    </details>
  `;
  document.getElementById("modal-overlay").classList.remove("hidden");
}

function closeModal() { document.getElementById("modal-overlay").classList.add("hidden"); }

async function loadMLMetrics() {
  const res = await fetch("/api/ml/metrics");
  const m = await res.json();
  const l1 = m.level1_isolation_forest || {};
  const l2 = m.level2_ensemble || {};

  renderPostureChart(m);
  document.getElementById("posture-badge").textContent = `ROC-AUC ${(l2.roc_auc_ovr || 0.9639).toFixed(3)}`;
  document.getElementById("overview-ml-mini").textContent = `${(m.training_samples || 0).toLocaleString()} train / ${(m.test_samples || 0).toLocaleString()} test • Latency ${m.inference_ms_per_sample || "-"} ms`;

  const mlTrain = document.getElementById("ml-kpi-train");
  const mlTest = document.getElementById("ml-kpi-test");
  const mlAuc = document.getElementById("ml-kpi-auc");
  const mlLat = document.getElementById("ml-kpi-lat");
  if (mlTrain) mlTrain.textContent = (m.training_samples || 0).toLocaleString();
  if (mlTest) mlTest.textContent = (m.test_samples || 0).toLocaleString();
  if (mlAuc) mlAuc.textContent = (l2.roc_auc_ovr || 0.9639).toFixed(4);
  if (mlLat) mlLat.textContent = `${m.inference_ms_per_sample || "-"} ms`;
  const labAuc = document.getElementById("lab-kpi-auc");
  if (labAuc) labAuc.textContent = (l2.roc_auc_ovr || 0.9639).toFixed(4);

  document.getElementById("ml-metrics-box").innerHTML = `
    <div class="metric-row"><span>Dataset</span><strong>${m.dataset_source}</strong></div>
    <div class="metric-row"><span>Train / Test</span><strong>${(m.training_samples || 0).toLocaleString()} / ${(m.test_samples || 0).toLocaleString()}</strong></div>
    <div class="metric-row"><span>Level 1 Accuracy / AUC</span><strong>${((l1.binary_accuracy || 0) * 100).toFixed(2)}% / ${l1.roc_auc}</strong></div>
    <div class="metric-row"><span>Level 2 Accuracy / Weighted F1</span><strong>${((l2.accuracy || 0) * 100).toFixed(2)}% / ${l2.f1_weighted}</strong></div>
    <div class="metric-row"><span>ROC-AUC (OvR) / 5-Fold CV</span><strong>${l2.roc_auc_ovr} / ${l2.cv_5fold_f1_mean}</strong></div>`;

  const imps = Object.entries(m.feature_importances || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const maxImp = Math.max(0.01, imps[0]?.[1] || 0.2);
  document.getElementById("feature-imp-box").innerHTML = imps.map(([k, v]) => {
    const pct = Math.round((v / maxImp) * 100);
    return `<div class="imp-bar-row"><div class="imp-bar-top"><span>${k}</span><strong>${(v * 100).toFixed(1)}%</strong></div><div class="imp-track"><div class="imp-fill" style="width:${pct}%"></div></div></div>`;
  }).join("");

  document.getElementById("per-class-box").innerHTML = `<table><thead><tr><th>Class</th><th>Prec</th><th>Rec</th><th>F1</th><th>Support</th></tr></thead><tbody>` +
    Object.entries(l2.per_class || {}).map(([c, s]) => `<tr><td><strong>${c}</strong></td><td>${s.precision}</td><td>${s.recall}</td><td><span class="badge badge-sky">${s.f1_score}</span></td><td>${s.support}</td></tr>`).join("") + `</tbody></table>`;

  const classes = l2.classes || [];
  document.getElementById("confusion-box").innerHTML = `<table><thead><tr><th>True\\Pred</th>${classes.map((c) => `<th>${c.slice(0, 5)}</th>`).join("")}</tr></thead><tbody>` +
    (l2.confusion_matrix || []).map((row, i) => `<tr><td><strong>${(classes[i] || "").slice(0, 7)}</strong></td>${row.map((v, j) => `<td class="${i === j ? "conf-diag" : "conf-off"}">${v.toLocaleString()}</td>`).join("")}</tr>`).join("") + `</tbody></table>`;
}

async function loadAuditLogs() {
  const [res, polRes, histRes] = await Promise.all([
    fetch("/api/audit-logs"),
    fetch("/api/quarantine/policy"),
    fetch("/api/history?limit=12"),
  ]);
  const data = await res.json();
  const polData = await polRes.json();
  const histData = await histRes.json();
  renderQuarantineControls(polData.policy, polData.active_quarantines);
  renderPersistenceHistory(histData);

  const logs = data.logs || [];
  const audTot = document.getElementById("aud-kpi-total");
  if (audTot) audTot.textContent = logs.length;

  const listEl = document.getElementById("audit-structured-list");
  if (listEl) {
    listEl.innerHTML = logs.length
      ? logs.slice(-8).reverse().map((line) => {
          const isWol = /WAKE_ON_LAN/i.test(line);
          const isQ = /ACTION=QUARANTINE/i.test(line);
          const cls = isQ ? "ev-quarantine" : "ev-restore";
          const tag = isWol
            ? `<span class="badge badge-sky">⚡ Wake-on-LAN</span>`
            : isQ
            ? `<span class="badge badge-coral">VLAN 999 Isolated</span>`
            : `<span class="badge badge-mint">Restored</span>`;
          return `<div class="audit-event-row ${cls}"><span>${line}</span>${tag}</div>`;
        }).join("")
      : `<div class="alert-ok">No quarantine or restore events recorded in the current audit trail.</div>`;
  }
  document.getElementById("audit-log-box").textContent = logs.length ? logs.join("\n") : "No quarantine actions recorded yet.";
}

function renderPersistenceHistory(hist) {
  if (!hist) return;
  const badge = document.getElementById("history-known-badge");
  if (badge) badge.textContent = `${hist.known_count || 0} known MACs`;

  const scansEl = document.getElementById("history-scans-list");
  if (scansEl) {
    const scans = hist.scans || [];
    scansEl.innerHTML = scans.length
      ? scans.slice(0, 6).map((s) => `
          <div class="audit-event-row ev-restore">
            <span><strong>${s.timestamp}</strong> • ${s.subnet} • ${s.total_devices} hosts (${s.high_risk} high, ${s.active_threats} threats)</span>
          </div>`).join("")
      : `<div class="alert-ok">No scan history recorded yet.</div>`;
  }

  const alertsEl = document.getElementById("history-alerts-list");
  if (alertsEl) {
    const alerts = hist.alerts || [];
    alertsEl.innerHTML = alerts.length
      ? alerts.slice(0, 6).map((a) => `
          <div class="audit-event-row ev-quarantine">
            <span><strong>${a.timestamp}</strong> • ${a.ip} (${a.classification}) — Risk ${a.risk_score}</span>
          </div>`).join("")
      : `<div class="alert-ok">No persisted security alerts recorded.</div>`;
  }
}

function renderQuarantineControls(policy, activeList) {
  if (policy) {
    const autoEl = document.getElementById("qpol-auto");
    const threshEl = document.getElementById("qpol-threshold");
    const mlEl = document.getElementById("qpol-ml-only");
    const fwEl = document.getElementById("qpol-fw");
    const badgeEl = document.getElementById("qpol-status-badge");
    if (autoEl) autoEl.checked = !!policy.auto_quarantine;
    if (threshEl) threshEl.value = policy.risk_threshold ?? 80;
    if (mlEl) mlEl.checked = policy.require_ml_attack !== false;
    if (fwEl) fwEl.checked = !!policy.firewall_containment;
    if (badgeEl) {
      badgeEl.textContent = policy.auto_quarantine
        ? `Auto-Quarantine ≥ ${policy.risk_threshold}` + (policy.firewall_containment ? " + FW Block" : "")
        : "Manual Policy" + (policy.firewall_containment ? " + FW Block" : "");
      badgeEl.className = `badge ${policy.auto_quarantine ? "badge-coral" : "badge-cream"}`;
    }
  }
  const qListEl = document.getElementById("quarantined-devices-list");
  if (qListEl && Array.isArray(activeList)) {
    qListEl.innerHTML = activeList.length
      ? activeList.map((r) => `
          <div class="audit-event-row ev-quarantine">
            <span>
              <strong>${r.ip}</strong> (<code>${r.mac}</code>) • ${r.reason || "Quarantined"}
              ${r.firewall_rule_applied ? `<span class="badge badge-coral" style="margin-left:6px;">🔥 FW Blocked</span>` : ""}
            </span>
            <div style="display:flex;gap:6px;">
              <button class="btn btn-cream btn-sm" onclick="restoreDevice('${r.mac}').then(loadAuditLogs)">🔓 Release</button>
              <button class="btn btn-outline btn-sm" onclick="wakeDevice('${r.mac}','${r.ip}')">⚡ WoL</button>
            </div>
          </div>`).join("")
      : `<div class="alert-ok">No devices are currently quarantined in VLAN 999.</div>`;
  }
}

async function saveQuarantinePolicy() {
  const payload = {
    auto_quarantine: !!document.getElementById("qpol-auto")?.checked,
    risk_threshold: parseFloat(document.getElementById("qpol-threshold")?.value || "80"),
    require_ml_attack: !!document.getElementById("qpol-ml-only")?.checked,
    firewall_containment: !!document.getElementById("qpol-fw")?.checked,
  };
  const res = await fetch("/api/quarantine/policy", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (data.dashboard) {
    DATA = data.dashboard;
    renderQuarantineControls(data.policy, data.dashboard.quarantined_devices);
  }
}

async function wakeDevice(mac, ip) {
  const res = await fetch("/api/devices/wol", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac, ip }),
  });
  const data = await res.json();
  const msg = data.wol_result?.message || "Wake-on-LAN request completed.";
  if (document.getElementById("view-quarantine")?.classList.contains("active")) {
    await loadAuditLogs();
  }
  alert(msg);
}

function _buildSmoothPath(pts) {
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1];
    const [x1, y1] = pts[i];
    const mx = (x0 + x1) / 2;
    d += ` C${mx.toFixed(1)},${y0.toFixed(1)} ${mx.toFixed(1)},${y1.toFixed(1)} ${x1.toFixed(1)},${y1.toFixed(1)}`;
  }
  return d;
}

function startLiveSparklines() {
  const xStart = 6;
  const xEnd = 126;
  const baseY = 43;
  const drawMs = 1500;
  const holdMs = 1900;
  const cycleMs = drawMs + holdMs;

  const specs = [
    { key: "sky",   color: "#0284C7", barColor: "rgba(56,189,248,0.34)",  gridCol: "rgba(2,132,199,0.08)",  maxRef: 100, countFn: (k) => Math.max(0, Math.round(k.total_devices || 0)) },
    { key: "coral", color: "#E11D48", barColor: "rgba(251,113,133,0.34)", gridCol: "rgba(225,29,72,0.08)",  maxRef: 10,  countFn: (k) => Math.max(0, Math.round(k.high_risk || 0)) },
    { key: "cream", color: "#D97706", barColor: "rgba(251,191,36,0.38)",  gridCol: "rgba(217,119,6,0.08)",  maxRef: 10,  countFn: (k) => Math.max(0, Math.round(k.stealth_hosts || 0)) },
    { key: "mint",  color: "#059669", barColor: "rgba(52,211,153,0.36)",  gridCol: "rgba(5,150,105,0.08)",  maxRef: 10,  countFn: (k) => Math.max(0, Math.round(k.active_threats || 0)) },
  ];

  const lanSpecs = [
    { key: "lan-sky",    color: "#0284C7", barColor: "rgba(56,189,248,0.34)", gridCol: "rgba(2,132,199,0.08)",  maxRef: 40, countFn: (l) => Math.max(0, Math.round(l.targets || 0)) },
    { key: "lan-mint",   color: "#059669", barColor: "rgba(52,211,153,0.36)", gridCol: "rgba(5,150,105,0.08)",  maxRef: 40, countFn: (l) => Math.max(0, Math.round(l.ready || 0)) },
    { key: "lan-cream",  color: "#D97706", barColor: "rgba(251,191,36,0.38)", gridCol: "rgba(217,119,6,0.08)",  maxRef: 4,  countFn: (l) => Math.max(0, Math.round(l.active || 0)) },
    { key: "lan-purple", color: "#9333EA", barColor: "rgba(168,85,247,0.32)", gridCol: "rgba(147,51,234,0.08)", maxRef: 20, countFn: (l) => Math.max(0, Math.round(l.success || 0)) },
  ];

  const invSpecs = [
    { key: "inv-sky",    color: "#0284C7", barColor: "rgba(56,189,248,0.34)",  gridCol: "rgba(2,132,199,0.08)",  maxRef: 100, countFn: (d) => Math.max(0, Math.round(d?.kpis?.total_devices || 0)) },
    { key: "inv-coral",  color: "#E11D48", barColor: "rgba(251,113,133,0.34)", gridCol: "rgba(225,29,72,0.08)",  maxRef: 10,  countFn: (d) => Math.max(0, Math.round(d?.kpis?.high_risk || 0)) },
    { key: "inv-cream",  color: "#D97706", barColor: "rgba(251,191,36,0.38)",  gridCol: "rgba(217,119,6,0.08)",  maxRef: 10,  countFn: (d) => Math.max(0, Math.round(d?.kpis?.stealth_hosts || 0)) },
    { key: "inv-purple", color: "#9333EA", barColor: "rgba(168,85,247,0.32)",  gridCol: "rgba(147,51,234,0.08)", maxRef: 10,  countFn: (d) => (d?.devices || []).filter((x) => x.quarantined || x.ml_class !== "NORMAL").length },
  ];

  const staticGridDone = new Set();

  function renderSparkGroup(groupSpecs, sourceObj, cycleT) {
    const drawFrac = Math.min(1, cycleT / drawMs);

    groupSpecs.forEach((sp) => {
      const lineEl = document.getElementById(`spark-line-${sp.key}`);
      const areaEl = document.getElementById(`spark-area-${sp.key}`);
      const barsEl = document.getElementById(`spark-bars-${sp.key}`);
      const gridEl = document.getElementById(`spark-grid-${sp.key}`);
      const dotEl  = document.getElementById(`spark-dot-${sp.key}`);
      const ringEl = document.getElementById(`spark-ring-${sp.key}`);
      if (!lineEl || !areaEl || !barsEl || !gridEl) return;

      if (!staticGridDone.has(sp.key)) {
        gridEl.innerHTML = `
          <line x1="0" y1="16" x2="130" y2="16" stroke="${sp.gridCol}" stroke-dasharray="2 2"/>
          <line x1="0" y1="30" x2="130" y2="30" stroke="${sp.gridCol}" stroke-dasharray="2 2"/>
        `;
        staticGridDone.add(sp.key);
      }

      const count = sp.countFn(sourceObj);
      const cursorLine = dotEl?.parentElement?.querySelector('line[stroke-dasharray="2 2"]');

      if (count <= 0) {
        const curX = xStart + drawFrac * (xEnd - xStart);
        lineEl.setAttribute("d", `M${xStart},${baseY} L${curX.toFixed(1)},${baseY}`);
        areaEl.setAttribute("d", "");
        barsEl.innerHTML = "";
        if (dotEl) { dotEl.setAttribute("cx", curX.toFixed(1)); dotEl.setAttribute("cy", baseY); }
        if (ringEl) { ringEl.setAttribute("cx", curX.toFixed(1)); ringEl.setAttribute("cy", baseY); }
        if (cursorLine) { cursorLine.setAttribute("x1", curX.toFixed(1)); cursorLine.setAttribute("x2", curX.toFixed(1)); }
        return;
      }

      // Build exact milestone ramp 0 -> count (1 bar per unit up to 16, or 16 clean sampled intervals above 16)
      const steps = count <= 16 ? count : 16;
      const peakFrac = Math.min(0.88, Math.max(0.36, 0.28 + (count / sp.maxRef) * 0.60));
      const allPts = [];
      for (let i = 0; i <= steps; i++) {
        const px = xStart + (i / steps) * (xEnd - xStart);
        const py = baseY - (i / steps) * peakFrac * 34;
        allPts.push([px, py]);
      }

      const exactIdx = drawFrac * steps;
      const fullIdx = Math.floor(exactIdx);
      const fracSeg = exactIdx - fullIdx;

      const visiblePts = allPts.slice(0, fullIdx + 1);
      let tipX = allPts[fullIdx][0];
      let tipY = allPts[fullIdx][1];
      if (fullIdx < steps && fracSeg > 0.005) {
        tipX = allPts[fullIdx][0] + (allPts[fullIdx + 1][0] - allPts[fullIdx][0]) * fracSeg;
        tipY = allPts[fullIdx][1] + (allPts[fullIdx + 1][1] - allPts[fullIdx][1]) * fracSeg;
        visiblePts.push([tipX, tipY]);
      }

      const barW = Math.min(7, Math.max(3.2, 72 / Math.max(steps, 1)));
      let barsSvg = "";
      for (let i = 1; i <= fullIdx; i++) {
        const [bx, by] = allPts[i];
        const bh = Math.max(3, (baseY + 2) - by);
        const op = 0.25 + (i / steps) * 0.55;
        barsSvg += `<rect x="${(bx - barW / 2).toFixed(1)}" y="${by.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="1.5" fill="${sp.barColor}" opacity="${op.toFixed(2)}"/>`;
        if (steps <= 12) {
          barsSvg += `<circle cx="${bx.toFixed(1)}" cy="${by.toFixed(1)}" r="2" fill="${sp.color}" opacity="0.88"/>`;
        }
      }
      if (fullIdx < steps && fracSeg > 0.05) {
        const th = Math.max(3, (baseY + 2) - tipY);
        barsSvg += `<rect x="${(tipX - barW / 2).toFixed(1)}" y="${tipY.toFixed(1)}" width="${barW.toFixed(1)}" height="${th.toFixed(1)}" rx="1.5" fill="${sp.barColor}" opacity="0.55"/>`;
      }
      barsEl.innerHTML = barsSvg;

      const lineD = visiblePts.length > 1
        ? _buildSmoothPath(visiblePts)
        : `M${visiblePts[0][0].toFixed(1)},${visiblePts[0][1].toFixed(1)}`;
      lineEl.setAttribute("d", lineD);
      areaEl.setAttribute("d", visiblePts.length > 1 ? `${lineD} L${tipX.toFixed(1)},48 L${xStart},48 Z` : "");

      if (dotEl) { dotEl.setAttribute("cx", tipX.toFixed(1)); dotEl.setAttribute("cy", tipY.toFixed(1)); }
      if (ringEl) { ringEl.setAttribute("cx", tipX.toFixed(1)); ringEl.setAttribute("cy", tipY.toFixed(1)); }
      if (cursorLine) { cursorLine.setAttribute("x1", tipX.toFixed(1)); cursorLine.setAttribute("x2", tipX.toFixed(1)); }
    });
  }

  let startTs = null;
  function tick(ts) {
    if (startTs === null) startTs = ts;
    const cycleT = (ts - startTs) % cycleMs;

    const overviewEl = document.getElementById("view-overview");
    if (!overviewEl || overviewEl.classList.contains("active")) {
      const kpis = (DASHBOARD_DATA && DASHBOARD_DATA.kpis) ? DASHBOARD_DATA.kpis : {};
      renderSparkGroup(specs, kpis, cycleT);
    }

    const lanEl = document.getElementById("view-lan-deploy");
    if (lanEl && lanEl.classList.contains("active")) {
      renderSparkGroup(lanSpecs, LAN_KPI_SNAPSHOT, cycleT);
    }

    const invEl = document.getElementById("view-inventory");
    if (invEl && invEl.classList.contains("active")) {
      renderSparkGroup(invSpecs, DASHBOARD_DATA || {}, cycleT);
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

const STREAM_PALETTE = {
  sky:    { accent: "#0284C7", soft: "#38BDF8", light: "#BAE6FD", aura: "rgba(56,189,248,0.32)" },
  purple: { accent: "#9333EA", soft: "#A855F7", light: "#E9D5FF", aura: "rgba(168,85,247,0.32)" },
  amber:  { accent: "#D97706", soft: "#F59E0B", light: "#FDE68A", aura: "rgba(245,158,11,0.32)" },
  coral:  { accent: "#E11D48", soft: "#FB7185", light: "#FECDD3", aura: "rgba(251,113,133,0.32)" },
  mint:   { accent: "#059669", soft: "#10B981", light: "#A7F3D0", aura: "rgba(16,185,129,0.32)" },
};
const ALL_STREAM_CLASSES = ["stream-sky", "stream-purple", "stream-amber", "stream-coral", "stream-mint"];

function startBlock1Cascade() {
  const stack = document.getElementById("block1-stack");
  if (!stack) return;
  const nodes = Array.from(stack.querySelectorAll(".input-node[data-stream]"));
  if (!nodes.length) return;

  let idx = 0;
  function fireStep() {
    const overviewEl = document.getElementById("view-overview");
    if (overviewEl && !overviewEl.classList.contains("active")) return;

    nodes.forEach((n) => n.classList.remove("is-bursting"));
    const active = nodes[idx];
    const key = active.dataset.stream;
    const pal = STREAM_PALETTE[key] || STREAM_PALETTE.sky;

    // Force reflow so rapid ::after chunk sweep restarts cleanly each step
    void active.offsetWidth;
    active.classList.add("is-bursting");

    setTimeout(() => {
      try {
        document.getElementById(`burst-fade-${key}`)?.beginElement();
        document.getElementById(`burst-mot-${key}`)?.beginElement();
      } catch {}
    }, 420);

    setTimeout(() => {
      const chip = document.getElementById("pipe-hub-chip");
      const aura = document.getElementById("pipe-hub-aura");
      const outBase = document.getElementById("pw-out");
      const outStream = document.getElementById("pw-out-stream");
      const amb1 = document.getElementById("amb-out-1");
      const amb2 = document.getElementById("amb-out-2");
      const burstHalo = document.getElementById("burst-out-halo");
      const burstCore = document.getElementById("burst-out-core");
      const block2 = document.getElementById("block2-core");

      if (chip) {
        chip.setAttribute("fill", pal.accent);
        chip.classList.add("flash");
      }
      if (aura) aura.setAttribute("fill", pal.aura);
      if (outBase) outBase.setAttribute("stroke", pal.soft);
      if (outStream) outStream.setAttribute("stroke", pal.accent);
      if (amb1) amb1.setAttribute("fill", pal.soft);
      if (amb2) amb2.setAttribute("fill", pal.light);
      if (burstHalo) burstHalo.setAttribute("fill", pal.soft);
      if (burstCore) burstCore.setAttribute("fill", pal.accent);

      try {
        document.getElementById("burst-fade-out")?.beginElement();
        document.getElementById("burst-mot-out")?.beginElement();
      } catch {}

      setTimeout(() => {
        if (chip) chip.classList.remove("flash");
        if (block2) {
          block2.classList.remove(...ALL_STREAM_CLASSES);
          block2.classList.add(`stream-${key}`);
        }
      }, 360);
    }, 1380);

    idx = (idx + 1) % nodes.length;
  }

  setTimeout(fireStep, 500);
  setInterval(fireStep, 2200);
}

window.addEventListener("DOMContentLoaded", () => {
  fetchDashboard();
  connectWebSocket();
  loadMLMetrics();
  startLiveSparklines();
  startBlock1Cascade();

  const params = new URLSearchParams(window.location.search);
  const reqView = params.get("view");
  const viewMap = {
    inventory: ["Connected Devices", 1, false],
    "lan-deploy": ["LAN Deploy Manager", 2, false],
    "malware-lab": ["Dynamic Malware Lab", null, true],
    topology: ["2-Tier Network Topology", null, true],
    "ml-metrics": ["ML Research Metrics", null, true],
    quarantine: ["Quarantine & Audit Logs", null, true],
  };
  if (reqView && viewMap[reqView]) {
    const [title, navIdx, isOther] = viewMap[reqView];
    if (isOther) openOtherAndSwitch(reqView, title);
    else switchView(reqView, title, document.querySelectorAll(".nav-item")[navIdx]);
  }
  if (params.get("theme") === "dark") toggleTheme();
});
