// StreamSmooth v3.1 — Declarative DOM renderer subscribing to headless store (zero inline handlers, zero emoji)

import {
  selectActiveTabMeta,
  selectDnsSummary,
  selectOverviewKpis,
  selectPendingIssues,
} from "../core/store.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_MOON = `<path d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79z"></path>`;
const ICON_SUN = `<circle cx="12" cy="12" r="4"></circle><path d="M12 2v2"></path><path d="M12 20v2"></path><path d="m4.93 4.93 1.41 1.41"></path><path d="m17.66 17.66 1.41 1.41"></path><path d="M2 12h2"></path><path d="M20 12h2"></path><path d="m6.34 17.66-1.41 1.41"></path><path d="m19.07 4.93-1.41 1.41"></path>`;
const ICON_CHECK = `<polyline points="20 6 9 17 4 12"></polyline>`;
const ICON_ALERT = `<circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line>`;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function makeIcon(innerPaths, size = 14) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.innerHTML = innerPaths;
  return svg;
}

function setText(id, text) {
  const node = document.getElementById(id);
  if (node) node.textContent = text;
}

function setPill(id, text, tone = "") {
  const node = document.getElementById(id);
  if (!node) return;
  node.textContent = text;
  node.className = tone ? `pill ${tone}` : "pill";
}

function ensureSegBlocks(container) {
  if (!container || container.childElementCount === 20) return;
  container.innerHTML = "";
  for (let i = 0; i < 20; i++) {
    container.appendChild(el("span", "seg-block"));
  }
}

let renderedToastKey = "";

function renderNotifications(state) {
  // Inline status bar (used prominently by Nothing style)
  const inline = document.getElementById("nothingInlineStatus");
  if (inline) {
    if (state.inlineStatus && state.inlineStatus.text) {
      const prefix = state.inlineStatus.kind === "err" ? "[ERROR]" : "[OK]";
      inline.textContent = `${prefix} ${state.inlineStatus.text}`;
      inline.className = `inline-status visible ${state.inlineStatus.kind === "err" ? "err" : "ok"}`;
    } else {
      inline.textContent = "";
      inline.className = "inline-status";
    }
  }

  // Toast stack (Apple / Material Snackbar / Spatial Glass; hidden via CSS in Nothing style)
  const stack = document.getElementById("toastStack");
  if (!stack) return;
  const key = state.notifications.map((n) => `${n.id}`).join(",");
  if (key === renderedToastKey) return;
  renderedToastKey = key;
  stack.innerHTML = "";
  for (const n of state.notifications) {
    const toast = el("div", `toast ${n.kind === "err" ? "err" : "ok"}`);
    toast.appendChild(makeIcon(n.kind === "err" ? ICON_ALERT : ICON_CHECK, 15));
    toast.appendChild(el("span", "", n.text));
    stack.appendChild(toast);
  }
}

function renderAppearanceControls(state) {
  const isDark = state.themeResolved === "dark";
  const iconHtml = isDark ? ICON_SUN : ICON_MOON;
  for (const id of ["headerThemeIcon", "sidebarThemeIcon", "dockThemeIcon"]) {
    const node = document.getElementById(id);
    if (node) node.innerHTML = iconHtml;
  }
  setText("sidebarThemeLabel", isDark ? "浅色模式" : "深色模式");

  document.querySelectorAll("#themeSegmented .seg-btn").forEach((btn) => {
    const active = btn.dataset.val === state.themePref;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });

  document.querySelectorAll('[data-action="set-style"]').forEach((btn) => {
    const active = btn.dataset.styleVal === state.uiStyle;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });
}

function renderNavigation(state) {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    const active = btn.dataset.tab === state.tab;
    btn.classList.toggle("active", active);
    if (active) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
  document.querySelectorAll(".tab-view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `tab-${state.tab}`);
  });
  const meta = selectActiveTabMeta(state);
  setText("headerTitle", meta.title);
  const ctaLabel = state.auditing && meta.action === "audit" ? "诊断中…" : meta.ctaLabel;
  setText("headerPrimaryLabel", ctaLabel);
  setText("dockPrimaryLabel", ctaLabel);
  const ctaDisabled = state.auditing && meta.action === "audit";
  const cta = document.getElementById("headerPrimaryCta");
  const dockCta = document.getElementById("dockPrimaryCta");
  if (cta) cta.disabled = ctaDisabled;
  if (dockCta) dockCta.disabled = ctaDisabled;
}

function renderDns(state) {
  const ds = selectDnsSummary(state);

  const dnsSwitch = document.getElementById("dnsSwitch");
  if (dnsSwitch) {
    dnsSwitch.disabled = state.busy.has("dns-guard");
    if (!state.busy.has("dns-guard")) dnsSwitch.checked = ds.running;
  }

  const filterV6 = document.getElementById("filterV6Check");
  if (filterV6 && document.activeElement !== filterV6) {
    filterV6.checked = Boolean(state.dnsDraft.filterV6);
  }
  const rulesInput = document.getElementById("customRulesInput");
  if (rulesInput && document.activeElement !== rulesInput && rulesInput.value !== state.dnsDraft.customRulesText) {
    rulesInput.value = state.dnsDraft.customRulesText;
  }

  setPill("dnsPill", ds.pillText, ds.pillTone);
  setText("dnsMetricState", ds.stateText);
  setText("dnsMetricListen", ds.listen);
  setText("dnsMetricTotal", String(ds.totalQueries));
  setText("dnsMetricBlocked", String(ds.blocked));
  setText("dnsMetricV6", String(ds.aaaaFiltered));
  setText("dnsMetricCache", String(ds.cacheHits));
  setText("dnsMetricErr", `超时 ${ds.upstreamErrors}`);
  setText("dnsUpstreamsLabel", ds.upstreamsText);

  const dotCls = ds.running ? "status-dot ok" : "status-dot";
  for (const id of ["navDnsState", "sidebarDot", "dockDot"]) {
    const dot = document.getElementById(id);
    if (dot) dot.className = dotCls;
  }
  setText("sidebarDnsText", ds.sidebarText);
  setText("dockDnsText", ds.sidebarText);

  const tbody = document.getElementById("dnsEventsBody");
  if (!tbody) return;
  tbody.innerHTML = "";
  if (ds.events.length === 0) {
    const tr = el("tr");
    const td = el("td", "empty-state", ds.running ? "等待域名查询…" : "开启 Smart DNS 后实时显示分流与拦截记录");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const ev of ds.events) {
    const tr = el("tr");
    tr.appendChild(el("td", "tabular", ev.time || ""));
    tr.appendChild(el("td", "mono", ev.qtype || ""));
    const tdAct = el("td");
    let tone = "";
    if (ev.action === "BLOCKED_PCDN") tone = "err";
    else if (ev.action === "FILTERED_IPV6") tone = "warn";
    else if (ev.action === "ALLOWED") tone = "ok";
    tdAct.appendChild(el("span", tone ? `pill ${tone}` : "pill", ev.action || ""));
    tr.appendChild(tdAct);
    const tdDom = el("td", "mono", ev.domain || "");
    tdDom.setAttribute("translate", "no");
    tr.appendChild(tdDom);
    tr.appendChild(el("td", "", ev.detail || ""));
    tbody.appendChild(tr);
  }
}

function renderAudit(state) {
  const kpi = selectOverviewKpis(state);
  setText("headerBadge", kpi.badgeText);

  const scoreNode = document.getElementById("kpiScore");
  if (scoreNode) {
    scoreNode.textContent = kpi.scoreText;
    scoreNode.dataset.tone = kpi.scoreTone;
  }
  setText("kpiScoreSub", kpi.scoreSub);
  setText("kpiGateway", kpi.gatewayText);
  setText("kpiGatewaySub", kpi.gatewaySub);
  setText("kpiWifi", kpi.wifiText);
  setText("kpiWifiSub", kpi.wifiSub);
  setText("kpiDisplay", kpi.displayText);
  setText("kpiDisplaySub", kpi.displaySub);

  const segBar = document.getElementById("healthSegBar");
  if (segBar) {
    ensureSegBlocks(segBar);
    const blocks = segBar.children;
    for (let i = 0; i < blocks.length; i++) {
      blocks[i].className = i < kpi.segmentsFilled ? `seg-block filled ${kpi.scoreTone}` : "seg-block";
    }
    segBar.setAttribute("aria-label", `健康分 ${kpi.scoreText} / 100`);
  }

  const a = state.audit;
  if (!a) return;

  const isAdmin = Boolean(a.is_admin);
  setPill("adminPill", isAdmin ? "管理员" : "标准权限", isAdmin ? "ok" : "warn");
  setText("sidebarPriv", isAdmin ? "Admin" : "User");
  const elevBtn = document.getElementById("elevateBtn");
  if (elevBtn) elevBtn.style.display = isAdmin ? "none" : "inline-flex";

  const { items: issues, pendingCount } = selectPendingIssues(state);
  const navCount = document.getElementById("navIssueCount");
  if (navCount) {
    navCount.textContent = String(pendingCount);
    navCount.className = pendingCount > 0 ? "nav-count tabular warn" : "nav-count tabular ok";
  }
  setText("issuesSummary", pendingCount > 0 ? `发现 ${pendingCount} 项可优化` : "当前状态良好");

  const issuesList = document.getElementById("issuesList");
  if (issuesList) {
    issuesList.innerHTML = "";
    if (issues.length === 0) {
      issuesList.appendChild(el("div", "empty-state", "未发现明显瓶颈，当前影音链路状态良好。"));
    } else {
      for (const item of issues) {
        const row = el("div", "control-row");
        const body = el("div", "row-body");
        const titleLine = el("div", "row-title-line");
        titleLine.appendChild(el("span", "row-title", item.title || "检查项"));
        const sev = item.severity === "high" ? "err" : item.severity === "medium" ? "warn" : "ok";
        const sevLabel = item.severity === "high" ? "高优" : item.severity === "medium" ? "建议" : "正常";
        titleLine.appendChild(el("span", `pill ${sev}`, sevLabel));
        body.appendChild(titleLine);
        if (item.detail) body.appendChild(el("p", "row-desc", item.detail));
        row.appendChild(body);
        const fixId = item.action_id || item.fix_id || "";
        if (fixId) {
          const actions = el("div", "row-actions");
          const btn = el("button", "btn btn-sm", item.action_label || item.fix_label || "去处理");
          btn.type = "button";
          btn.dataset.action = "fix-issue";
          btn.dataset.fixId = fixId;
          actions.appendChild(btn);
          row.appendChild(actions);
        }
        issuesList.appendChild(row);
      }
    }
  }

  // CDN probe table
  const cdnBody = document.getElementById("cdnProbeBody");
  const probe = a.probe || {};
  const cdnList = probe.cdn_probes || [];
  if (cdnBody) {
    cdnBody.innerHTML = "";
    if (cdnList.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-state", "无可用 CDN 探测数据");
      td.colSpan = 4;
      tr.appendChild(td);
      cdnBody.appendChild(tr);
    } else {
      for (const p of cdnList) {
        const tr = el("tr");
        const nameTd = el("td", "");
        nameTd.appendChild(el("div", "", p.label || p.name || p.host || ""));
        const hostSpan = el("div", "mono row-desc-inline", p.host || "");
        hostSpan.setAttribute("translate", "no");
        nameTd.appendChild(hostSpan);
        tr.appendChild(nameTd);
        tr.appendChild(el("td", "num tabular", p.dns_ms !== null && p.dns_ms !== undefined ? `${p.dns_ms} ms` : "—"));
        tr.appendChild(el("td", "num tabular", p.tcp_ms !== null && p.tcp_ms !== undefined ? `${p.tcp_ms} ms` : "—"));
        const resTd = el("td");
        const isMcdn = String(p.host || "").toLowerCase().includes("mcdn.");
        const st = String(p.status || "");
        let tone = "";
        let label = st || "未知";
        if (st === "ok") {
          if (isMcdn) {
            tone = "warn";
            label = "未拦截";
          } else if (p.ipv6_first) {
            tone = "warn";
            label = "IPv6 优先";
          } else {
            tone = "ok";
            label = "正常";
          }
        } else if (st === "blocked_fast") {
          tone = "ok";
          label = "已拦截";
        } else if (st === "tcp_timeout") {
          tone = "err";
          label = "TCP 超时";
        } else if (st === "dns_error") {
          tone = "err";
          label = "DNS 失败";
        }
        resTd.appendChild(el("span", tone ? `pill ${tone}` : "pill", label));
        tr.appendChild(resTd);
        cdnBody.appendChild(tr);
      }
    }
  }

  // Top network procs table
  const procsBody = document.getElementById("topProcsBody");
  const procs = a.top_processes || a.top_procs || [];
  if (procsBody) {
    procsBody.innerHTML = "";
    if (procs.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-state", "暂无活跃高占用进程");
      td.colSpan = 4;
      tr.appendChild(td);
      procsBody.appendChild(tr);
    } else {
      for (const pr of procs) {
        const tr = el("tr");
        const tdName = el("td", "mono", pr.name || "");
        tdName.setAttribute("translate", "no");
        tr.appendChild(tdName);
        tr.appendChild(el("td", "num tabular", String(pr.pid ?? "")));
        tr.appendChild(el("td", "num tabular", String(pr.tcp_conns ?? 0)));
        tr.appendChild(el("td", "num tabular", pr.mem_mb !== undefined ? `${pr.mem_mb} MB` : "—"));
        procsBody.appendChild(tr);
      }
    }
  }

  // Tuning switches & pills
  const net = a.network || {};
  const gpu = a.gpu || {};

  const quicDisabled = Boolean(net.chrome_quic_disabled && net.edge_quic_disabled);
  const quicSw = document.getElementById("quicSwitch");
  if (quicSw) {
    quicSw.disabled = state.busy.has("set_browser_quic");
    if (!state.busy.has("set_browser_quic")) quicSw.checked = quicDisabled;
  }
  setPill("quicPill", quicDisabled ? "已禁用" : "系统默认", quicDisabled ? "ok" : "");

  const fwOn = Boolean(net.video_ipv6_fw_blocked);
  const fwStale = Boolean(net.video_ipv6_fw_stale);
  const fwSw = document.getElementById("fwIpv6Switch");
  if (fwSw) {
    fwSw.disabled = state.busy.has("set_video_apps_block_ipv6");
    if (!state.busy.has("set_video_apps_block_ipv6")) fwSw.checked = fwOn;
  }
  setPill(
    "fwIpv6Pill",
    fwStale ? "待同步版本" : fwOn ? "已拦截" : "未启用",
    fwStale ? "warn" : fwOn ? "ok" : ""
  );

  const scanDisabled = net.wlan_autoconfig_enabled === false;
  const scanSw = document.getElementById("wlanScanSwitch");
  if (scanSw) {
    scanSw.disabled = state.busy.has("wlan-scan");
    if (!state.busy.has("wlan-scan")) scanSw.checked = scanDisabled;
  }
  setPill("wlanScanPill", scanDisabled ? "已关闭扫频" : "系统默认", scanDisabled ? "ok" : "");

  const pwrMax = net.wifi_ac_power_index === 0;
  setPill("wlanPowerPill", pwrMax ? "已锁定最高性能" : "可调优", pwrMax ? "ok" : "");

  const tcp = net.tcp || {};
  const rscStr = String(tcp.rsc || "").toLowerCase();
  const pacingStr = String(tcp.pacing || "").toLowerCase();
  const tcpTuned =
    (rscStr.includes("disabled") || rscStr.includes("禁用")) && pacingStr.includes("always");
  const tcpSw = document.getElementById("tcpSwitch");
  if (tcpSw) {
    tcpSw.disabled = state.busy.has("set_tcp_low_jitter");
    if (!state.busy.has("set_tcp_low_jitter")) tcpSw.checked = tcpTuned;
  }
  setPill("tcpPill", tcpTuned ? "低抖动已启用" : "系统默认", tcpTuned ? "ok" : "");

  const clashRunning = Boolean(net.clash_running);
  const clashInstalled = Boolean(net.clash_installed);
  setPill(
    "clashPill",
    clashRunning ? "运行中" : clashInstalled ? "已安装" : "未运行",
    clashRunning ? "ok" : ""
  );

  const mpoOff = Boolean(gpu.mpo_disabled);
  const mpoSw = document.getElementById("mpoSwitch");
  if (mpoSw) {
    mpoSw.disabled = state.busy.has("set_mpo_disabled");
    if (!state.busy.has("set_mpo_disabled")) mpoSw.checked = mpoOff;
  }
  setPill("mpoPill", mpoOff ? "已禁用" : "开启中", mpoOff ? "ok" : "warn");

  const apps = gpu.video_apps || [];
  const isAppBound = (app) =>
    Boolean(app.dgpu_bound) || String(app.gpu_pref || "").includes("GpuPreference=2");
  const allBound = apps.length > 0 && apps.every(isAppBound);
  const dgpuSw = document.getElementById("dgpuSwitch");
  if (dgpuSw) {
    dgpuSw.disabled = state.busy.has("bind_all_dgpu");
    if (!state.busy.has("bind_all_dgpu")) dgpuSw.checked = allBound;
  }
  setPill("dgpuPill", allBound ? "已全部绑定" : apps.length ? "部分未绑定" : "未检测到", allBound ? "ok" : "warn");

  const appsBody = document.getElementById("videoAppsBody");
  if (appsBody) {
    appsBody.innerHTML = "";
    if (apps.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-state", "未检测到支持的影音应用");
      td.colSpan = 4;
      tr.appendChild(td);
      appsBody.appendChild(tr);
    } else {
      for (const app of apps) {
        const tr = el("tr");
        const tdName = el("td", "");
        tdName.appendChild(el("div", "", app.name || ""));
        const pSpan = el("div", "mono row-desc-inline", app.path || "");
        pSpan.setAttribute("translate", "no");
        tdName.appendChild(pSpan);
        tr.appendChild(tdName);

        const tdRun = el("td");
        tdRun.appendChild(el("span", app.running ? "pill ok" : "pill", app.running ? "运行中" : "未运行"));
        tr.appendChild(tdRun);

        const bound = isAppBound(app);
        const tdPref = el("td");
        const prefLabel = bound
          ? "独显高性能"
          : String(app.gpu_pref || "").includes("GpuPreference=1")
            ? "集显省电"
            : "系统默认";
        tdPref.appendChild(el("span", bound ? "pill ok" : "pill", prefLabel));
        tr.appendChild(tdPref);

        const lowerPath = String(app.path || "").toLowerCase();
        const canShortcut = lowerPath.endsWith("chrome.exe") || lowerPath.endsWith("msedge.exe");
        const tdAct = el("td");
        if (canShortcut && app.path) {
          const btn = el("button", "btn btn-sm", "生成优化快捷方式");
          btn.type = "button";
          btn.dataset.action = "create-shortcut";
          btn.dataset.path = app.path;
          tdAct.appendChild(btn);
        } else {
          tdAct.appendChild(el("span", "row-desc-inline", "—"));
        }
        tr.appendChild(tdAct);
        appsBody.appendChild(tr);
      }
    }
  }
}

function renderSettingsAndAutostart(state) {
  const au = state.autostart;
  const auSw = document.getElementById("autostartSwitch");
  if (auSw) {
    auSw.disabled = state.busy.has("autostart");
    if (!state.busy.has("autostart") && au) auSw.checked = Boolean(au.enabled);
  }
  if (au) {
    const modeLabel =
      au.mode === "task_scheduler_admin"
        ? "计划任务（高权限）"
        : au.mode === "registry_user"
          ? "注册表 Run（标准）"
          : "未启用";
    setPill("autostartPill", modeLabel, au.enabled ? "ok" : "");
  }

  const st = state.settings;
  if (st) {
    const sMin = document.getElementById("startMinSwitch");
    const sDns = document.getElementById("autoDnsBootSwitch");
    const sWlan = document.getElementById("autoWlanScanBootSwitch");
    if (sMin) sMin.checked = Boolean(st.start_minimized);
    if (sDns) sDns.checked = Boolean(st.auto_dns_on_boot);
    if (sWlan) sWlan.checked = Boolean(st.auto_disable_wlan_scan_on_boot);
  }
}

function renderClashAndBackups(state) {
  const clashPre = document.getElementById("clashRulesPre");
  if (clashPre && state.clashRules) clashPre.textContent = state.clashRules;

  const confirmBox = document.getElementById("restoreConfirmBox");
  const triggerBtn = document.getElementById("restoreTriggerBtn");
  if (confirmBox && triggerBtn) {
    confirmBox.style.display = state.restoreConfirmOpen ? "inline-flex" : "none";
    triggerBtn.style.display = state.restoreConfirmOpen ? "none" : "inline-flex";
  }

  const backupsPre = document.getElementById("backupsPre");
  if (backupsPre && state.backups !== null) {
    const keys = Object.keys(state.backups);
    backupsPre.textContent = keys.length
      ? JSON.stringify(state.backups, null, 2)
      : "当前暂无修改记录（尚未改动任何系统策略）。";
  }

  const logsBody = document.getElementById("logsBody");
  if (logsBody) {
    logsBody.innerHTML = "";
    if (!state.logs || state.logs.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-state", "暂无操作日志");
      td.colSpan = 4;
      tr.appendChild(td);
      logsBody.appendChild(tr);
    } else {
      for (const lg of state.logs) {
        const tr = el("tr");
        tr.appendChild(el("td", "tabular", lg.time || ""));
        const tdLvl = el("td");
        const lvlTone = lg.level === "ERROR" ? "err" : lg.level === "WARN" ? "warn" : "ok";
        tdLvl.appendChild(el("span", `pill ${lvlTone}`, lg.level || "INFO"));
        tr.appendChild(tdLvl);
        tr.appendChild(el("td", "mono", lg.action || ""));
        tr.appendChild(el("td", "", lg.detail || ""));
        logsBody.appendChild(tr);
      }
    }
  }
}

export function render(state) {
  renderAppearanceControls(state);
  renderNavigation(state);
  renderDns(state);
  renderAudit(state);
  renderSettingsAndAutostart(state);
  renderClashAndBackups(state);
  renderNotifications(state);
}
