// StreamSmooth v3.1 — Pure headless reactive state store & derived selectors (zero DOM coupling)

export const VALID_TABS = ["overview", "dns", "optimize", "settings", "backup"];
export const VALID_STYLES = ["apple", "material", "nothing", "spatial"];
export const VALID_THEMES = ["system", "light", "dark"];

export const STYLE_META = {
  apple: {
    id: "apple",
    shortLabel: "Apple",
    label: "Apple 精致桌面风",
    subtitle: "macOS Source List 半透明侧栏、Inset 分组列表与同心圆角",
    tag: "HIG · macOS",
    themeColor: { light: "#f2f2f7", dark: "#000000" },
  },
  material: {
    id: "material",
    shortLabel: "M3",
    label: "Material 3 现代动态风",
    subtitle: "5 级色调表面阶梯、胶囊指示导航轨与宽轨勾选开关",
    tag: "MD3 · Tonal",
    themeColor: { light: "#faf8ff", dark: "#11131a" },
  },
  nothing: {
    id: "nothing",
    shortLabel: "Nothing",
    label: "Nothing 极客工业风",
    subtitle: "顶部工程横栏、点阵网格、零阴影纯平与克制红色信号点缀",
    tag: "Mono · Flat",
    themeColor: { light: "#f5f5f5", dark: "#000000" },
  },
  spatial: {
    id: "spatial",
    shortLabel: "Spatial",
    label: "Spatial 空间玻璃风",
    subtitle: "悬浮玻璃主窗、左侧胶囊导航与底部 Ornament 控制坞",
    tag: "visionOS · Glass",
    themeColor: { light: "#dce4f0", dark: "#0d111a" },
  },
};

export const TAB_META = {
  overview: { id: "overview", title: "链路总览", shortEn: "OVERVIEW", ctaLabel: "重新诊断", action: "audit" },
  dns: { id: "dns", title: "Smart DNS", shortEn: "SMART DNS", ctaLabel: "测试拦截", action: "probe-pcdn" },
  optimize: { id: "optimize", title: "网络与显卡", shortEn: "OPTIMIZE", ctaLabel: "重新诊断", action: "audit" },
  settings: { id: "settings", title: "启动与偏好", shortEn: "SETTINGS", ctaLabel: "重新诊断", action: "audit" },
  backup: { id: "backup", title: "快照与日志", shortEn: "LOGS", ctaLabel: "刷新数据", action: "refresh-logs" },
};

const TAB_SET = new Set(VALID_TABS);
const STYLE_SET = new Set(VALID_STYLES);
const THEME_SET = new Set(VALID_THEMES);

export function normalizeTab(tabId) {
  return TAB_SET.has(tabId) ? tabId : "overview";
}

export function normalizeStyle(styleId) {
  return STYLE_SET.has(styleId) ? styleId : "apple";
}

export function normalizeThemePref(pref) {
  return THEME_SET.has(pref) ? pref : "system";
}

export function resolveTheme(pref, systemDark) {
  const valid = normalizeThemePref(pref);
  if (valid === "dark") return "dark";
  if (valid === "light") return "light";
  return systemDark ? "dark" : "light";
}

const state = {
  tab: "overview",
  uiStyle: "apple",
  themePref: "system",
  themeResolved: "light",
  systemDark: false,
  audit: null,
  dns: null,
  settings: null,
  autostart: null,
  backups: null,
  logs: [],
  clashRules: "",
  dnsDraft: {
    filterV6: true,
    customRulesText: "",
    dirty: false,
  },
  restoreConfirmOpen: false,
  auditing: false,
  busy: new Set(),
  notifications: [],
  inlineStatus: null,
};

let nextNotifyId = 1;
const listeners = new Set();

export function getState() {
  return state;
}

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify() {
  for (const fn of listeners) fn(state);
}

export function patchState(updater) {
  if (typeof updater === "function") updater(state);
  else if (updater && typeof updater === "object") Object.assign(state, updater);
  notify();
}

export function pushNotification(text, kind = "ok", ms = 3600) {
  const id = nextNotifyId++;
  const ts = Date.now();
  const entry = { id, kind: kind === "err" ? "err" : "ok", text: String(text || ""), ts };
  state.notifications = [...state.notifications.slice(-3), entry];
  state.inlineStatus = entry;
  notify();
  if (ms > 0) {
    setTimeout(() => dismissNotification(id), ms);
  }
  return id;
}

export function dismissNotification(id) {
  const next = state.notifications.filter((n) => n.id !== id);
  if (next.length !== state.notifications.length) {
    state.notifications = next;
    notify();
  }
}

export function clearInlineStatus() {
  if (state.inlineStatus) {
    state.inlineStatus = null;
    notify();
  }
}

// Pure derived selectors
export function selectActiveTabMeta(s = state) {
  return TAB_META[s.tab] || TAB_META.overview;
}

export function selectActiveStyleMeta(s = state) {
  return STYLE_META[s.uiStyle] || STYLE_META.apple;
}

export function selectPendingIssues(s = state) {
  const items = (s.audit && Array.isArray(s.audit.issues)) ? s.audit.issues : [];
  const pendingCount = items.filter((i) => i.severity !== "ok").length;
  return { items, pendingCount };
}

export function selectOverviewKpis(s = state) {
  const a = s.audit;
  if (!a) {
    return {
      score: null,
      scoreText: "—",
      scoreTone: "",
      scoreSub: "待检测",
      segmentsFilled: 0,
      gatewayText: "—",
      gatewaySub: "未探测",
      wifiText: "—",
      wifiSub: "未探测",
      displayText: "—",
      displaySub: "未探测",
      badgeText: "等待诊断…",
    };
  }
  const net = a.network || {};
  const wlan = net.wlan || {};
  const gpu = a.gpu || {};
  const gw = (a.probe && a.probe.gateway_ping) || {};

  const score = Math.max(0, Math.min(100, Number(a.health_score ?? 0)));
  const scoreTone = score >= 85 ? "ok" : score >= 60 ? "warn" : "err";
  const scoreSub = score >= 85 ? "状态良好" : score >= 60 ? "存在可优化项" : "建议立即调优";
  const segmentsFilled = Math.round((score / 100) * 20);

  const gatewayText = gw.avg_ms !== null && gw.avg_ms !== undefined ? `${gw.avg_ms} ms` : "—";
  const gatewaySub =
    gw.avg_ms !== null && gw.avg_ms !== undefined
      ? `丢包 ${gw.loss_pct ?? 0}% · ${gw.min_ms}–${gw.max_ms} ms`
      : gw.gateway || "无默认网关";

  const wifiText = wlan.channel !== undefined ? `CH ${wlan.channel}` : net.link_speed || "有线";
  const wifiSub =
    wlan.channel !== undefined
      ? `${wlan.rx_mbps || "—"} Mbps · 信号 ${wlan.signal || "—"}`
      : net.alias || "—";

  const displayText = `${gpu.primary_refresh_hz || 60} Hz`;
  const displaySub = gpu.mpo_disabled ? "MPO 已禁用" : "MPO 开启中";

  const badgeText = net.alias
    ? `${net.alias}${wlan.band ? ` · ${wlan.band}` : ""}`
    : "网络已就绪";

  return {
    score,
    scoreText: String(score),
    scoreTone,
    scoreSub,
    segmentsFilled,
    gatewayText,
    gatewaySub,
    wifiText,
    wifiSub,
    displayText,
    displaySub,
    badgeText,
  };
}

export function selectDnsSummary(s = state) {
  const d = s.dns || {};
  const running = Boolean(d.running);
  const stats = d.stats || {};
  const blocked = stats.pcdn_blocked ?? 0;
  const upstreams = Array.isArray(d.upstreams) && d.upstreams.length
    ? d.upstreams
    : ["223.5.5.5", "119.29.29.29"];
  return {
    running,
    stateText: running ? "运行中" : "未开启",
    pillText: running ? "守护中" : "未开启",
    pillTone: running ? "ok" : "",
    sidebarText: running ? `守护中（${blocked}）` : "待机中",
    listen: d.listen || "127.0.0.1:53",
    totalQueries: stats.total_queries ?? 0,
    blocked,
    aaaaFiltered: stats.aaaa_filtered ?? 0,
    cacheHits: stats.cache_hits ?? 0,
    upstreamErrors: stats.upstream_errors ?? 0,
    upstreamsText: `上游：${upstreams.join(", ")}`,
    events: Array.isArray(d.recent_events) ? d.recent_events : [],
  };
}
