// StreamSmooth v3.1 — Headless business actions & visibility-aware polling (zero DOM lookups)

import { callApi } from "./api.js";
import {
  getState,
  normalizeStyle,
  normalizeTab,
  normalizeThemePref,
  notify,
  patchState,
  pushNotification,
  resolveTheme,
  STYLE_META,
  TAB_META,
} from "./store.js";

let pollTimer = null;
let visibilityBound = false;

export function parseCustomRulesText(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
}

export function initAppearance({ uiStyle, themePref, systemDark, tab }) {
  patchState((s) => {
    s.systemDark = Boolean(systemDark);
    s.uiStyle = normalizeStyle(uiStyle);
    s.themePref = normalizeThemePref(themePref);
    s.themeResolved = resolveTheme(s.themePref, s.systemDark);
    if (tab !== undefined) s.tab = normalizeTab(tab);
  });
}

export function setTab(tabId) {
  const next = normalizeTab(tabId);
  patchState((s) => {
    s.tab = next;
  });
  if (next === "backup") loadBackupsAndLogs();
  if (next === "dns") refreshDnsStatus();
  if (next === "settings") loadSettingsAndAutostart();
}

export function setUiStyle(styleId, persistBackend = true) {
  const next = normalizeStyle(styleId);
  const changed = getState().uiStyle !== next;
  patchState((s) => {
    s.uiStyle = next;
  });
  if (persistBackend) {
    callApi("save_settings", [{ ui_style: next }]).catch(() => {});
  }
  if (changed) {
    const meta = STYLE_META[next];
    if (meta) pushNotification(`已切换至「${meta.label}」`, "ok", 2200);
  }
}

export function setThemePref(pref, persistBackend = true) {
  const next = normalizeThemePref(pref);
  patchState((s) => {
    s.themePref = next;
    s.themeResolved = resolveTheme(next, s.systemDark);
  });
  if (persistBackend) {
    callApi("save_settings", [{ theme: next }]).catch(() => {});
  }
}

export function toggleLightDark() {
  const next = getState().themeResolved === "dark" ? "light" : "dark";
  setThemePref(next, true);
}

export function syncSystemDark(isDark) {
  patchState((s) => {
    s.systemDark = Boolean(isDark);
    if (s.themePref === "system") {
      s.themeResolved = resolveTheme("system", s.systemDark);
    }
  });
}

export async function runAudit() {
  const s = getState();
  if (s.auditing) return;
  patchState((st) => {
    st.auditing = true;
  });
  try {
    const audit = await callApi("run_audit");
    patchState((st) => {
      st.audit = audit;
    });
  } catch (err) {
    pushNotification(`诊断失败：${err.message}`, "err");
  } finally {
    patchState((st) => {
      st.auditing = false;
    });
  }
}

export async function refreshDnsStatus() {
  try {
    const dns = await callApi("get_dns_status");
    patchState((s) => {
      s.dns = dns;
    });
  } catch (_) {}
}

export async function loadSettingsAndAutostart() {
  try {
    const [st, au] = await Promise.all([
      callApi("get_settings"),
      callApi("get_autostart_status"),
    ]);
    patchState((s) => {
      s.settings = st;
      s.autostart = au;
      if (st && !s.dnsDraft.dirty) {
        s.dnsDraft.filterV6 = st.filter_video_ipv6 !== false;
        s.dnsDraft.customRulesText = Array.isArray(st.custom_rules)
          ? st.custom_rules.join("\n")
          : "";
      }
      if (st && st.theme && st.theme !== s.themePref) {
        s.themePref = normalizeThemePref(st.theme);
        s.themeResolved = resolveTheme(s.themePref, s.systemDark);
      }
      if (st && st.ui_style && st.ui_style !== s.uiStyle) {
        s.uiStyle = normalizeStyle(st.ui_style);
      }
    });
  } catch (_) {}
}

export async function loadClashRules() {
  try {
    const rules = await callApi("get_clash_rules");
    patchState((s) => {
      s.clashRules = typeof rules === "string" ? rules : "";
    });
  } catch (_) {}
}

export async function loadBackupsAndLogs() {
  try {
    const data = await callApi("get_backups_and_logs");
    patchState((s) => {
      s.backups = data.backups || {};
      s.logs = Array.isArray(data.logs) ? data.logs : [];
    });
  } catch (err) {
    pushNotification(`读取快照失败：${err.message}`, "err");
  }
}

export function updateDnsDraft(patch) {
  patchState((s) => {
    Object.assign(s.dnsDraft, patch, { dirty: true });
  });
}

export async function testPcdnProbe() {
  try {
    const res = await callApi("test_pcdn_probe");
    pushNotification(res.message || "探测完成", res.ok ? "ok" : "err");
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function toggleDnsGuard(enable) {
  const s = getState();
  const filterV6 = Boolean(s.dnsDraft.filterV6);
  const customRules = parseCustomRulesText(s.dnsDraft.customRulesText);
  s.busy.add("dns-guard");
  notify();
  try {
    const res = enable
      ? await callApi("enable_dns_guard", [filterV6, customRules])
      : await callApi("disable_dns_guard");
    if (!res.ok) pushNotification(res.message || "操作失败", "err");
    else pushNotification(res.message || (enable ? "Smart DNS 已开启" : "Smart DNS 已关闭"), "ok");
    await refreshDnsStatus();
    await runAudit();
  } catch (err) {
    pushNotification(err.message, "err");
  } finally {
    s.busy.delete("dns-guard");
    notify();
  }
}

export async function saveDnsOptions() {
  const s = getState();
  const filterV6 = Boolean(s.dnsDraft.filterV6);
  const customRules = parseCustomRulesText(s.dnsDraft.customRulesText);
  try {
    const res = await callApi("update_dns_options", [filterV6, customRules]);
    patchState((st) => {
      st.dnsDraft.dirty = false;
    });
    pushNotification(res.message || "选项已保存", "ok");
    await refreshDnsStatus();
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function toggleSwitchFeature(method, enable) {
  const s = getState();
  s.busy.add(method);
  notify();
  try {
    const res = await callApi(method, [Boolean(enable)]);
    if (!res.ok) pushNotification(res.message || "操作失败", "err");
    else pushNotification(res.message || "已应用", "ok");
    await runAudit();
  } catch (err) {
    pushNotification(err.message, "err");
  } finally {
    s.busy.delete(method);
    notify();
  }
}

export async function toggleWlanScan(disable) {
  const s = getState();
  const alias = (s.audit && s.audit.network && s.audit.network.alias) || "";
  s.busy.add("wlan-scan");
  notify();
  try {
    const res = await callApi("set_wlan_background_scan", [Boolean(disable), alias]);
    if (!res.ok) pushNotification(res.message || "操作失败", "err");
    else pushNotification(res.message || "已更新 Wi-Fi 扫频设置", "ok");
    await runAudit();
  } catch (err) {
    pushNotification(err.message, "err");
  } finally {
    s.busy.delete("wlan-scan");
    notify();
  }
}

export async function setWifiPowerMax() {
  try {
    const res = await callApi("set_wlan_power_saving", [true]);
    pushNotification(res.message || "已锁定最高性能", res.ok ? "ok" : "err");
    await runAudit();
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function createOptimizedShortcut(appPath) {
  if (!appPath) return;
  try {
    const res = await callApi("create_browser_shortcut", [appPath, "d3d11on12", true]);
    pushNotification(res.message || "快捷方式已生成", res.ok ? "ok" : "err");
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function toggleAutostart(enable) {
  const s = getState();
  s.busy.add("autostart");
  notify();
  try {
    const res = await callApi("set_autostart", [Boolean(enable)]);
    patchState((st) => {
      st.autostart = res.status || st.autostart;
    });
    if (!res.ok) pushNotification(res.message || "操作失败", "err");
    else pushNotification(res.message || "已更新开机自启", "ok");
  } catch (err) {
    pushNotification(err.message, "err");
  } finally {
    s.busy.delete("autostart");
    notify();
  }
}

export async function updatePreference(key, val) {
  try {
    const updated = await callApi("save_settings", [{ [key]: val }]);
    patchState((s) => {
      s.settings = updated;
    });
    pushNotification("偏好设置已保存", "ok", 2200);
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function syncWebView2() {
  try {
    const res = await callApi("sync_webview2_optimizations");
    pushNotification(
      res.fw_refreshed || res.dgpu_refreshed
        ? "已自动同步最新 WebView2 规则"
        : "当前规则已是最新",
      "ok"
    );
    await runAudit();
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function elevateAdmin() {
  try {
    const res = await callApi("relaunch_as_admin");
    pushNotification(res.message || "正在请求管理员权限…", res.ok ? "ok" : "err");
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function executeIssueFix(fixId) {
  switch (fixId) {
    case "enable_dns_guard":
      setTab("dns");
      break;
    case "sync_webview2":
      await syncWebView2();
      break;
    case "disable_quic":
    case "wifi_tuning":
    case "tcp_tuning":
    case "disable_mpo":
    case "bind_dgpu":
    default:
      setTab("optimize");
      break;
  }
}

export async function runHeaderPrimaryAction() {
  const meta = TAB_META[getState().tab] || TAB_META.overview;
  if (meta.action === "probe-pcdn") await testPcdnProbe();
  else if (meta.action === "refresh-logs") await loadBackupsAndLogs();
  else await runAudit();
}

export function openRestoreConfirm() {
  patchState((s) => {
    s.restoreConfirmOpen = true;
  });
}

export function cancelRestoreConfirm() {
  patchState((s) => {
    s.restoreConfirmOpen = false;
  });
}

export async function confirmRestoreAll() {
  try {
    const res = await callApi("restore_all");
    patchState((s) => {
      s.restoreConfirmOpen = false;
    });
    pushNotification(res.message || "已恢复默认设置", res.ok ? "ok" : "err");
    await Promise.all([runAudit(), refreshDnsStatus(), loadSettingsAndAutostart(), loadBackupsAndLogs()]);
  } catch (err) {
    pushNotification(err.message, "err");
  }
}

export async function copyClashRules() {
  const rules = getState().clashRules || "";
  try {
    await navigator.clipboard.writeText(rules);
    pushNotification("已复制 Clash / FlClash PCDN 拦截规则", "ok");
  } catch (_) {
    pushNotification("剪贴板不可用，请展开规则手动复制", "err");
  }
}

export async function bootstrapApp() {
  await Promise.all([
    loadSettingsAndAutostart(),
    refreshDnsStatus(),
    loadClashRules(),
    runAudit(),
  ]);
  if (getState().tab === "backup") {
    await loadBackupsAndLogs();
  }
}

function handleVisibilityChange() {
  if (typeof document === "undefined") return;
  if (document.hidden) stopPolling();
  else {
    refreshDnsStatus();
    startPolling();
  }
}

export function startPolling(intervalMs = 2500) {
  if (!visibilityBound && typeof document !== "undefined") {
    visibilityBound = true;
    document.addEventListener("visibilitychange", handleVisibilityChange);
  }
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(() => {
    if (typeof document !== "undefined" && document.hidden) return;
    refreshDnsStatus();
  }, intervalMs);
}

export function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}
