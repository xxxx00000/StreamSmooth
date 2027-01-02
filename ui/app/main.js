// StreamSmooth v3.1 — Thin DOM entrypoint wiring headless core actions, theme bridge, and event delegation

import {
  bootstrapApp,
  cancelRestoreConfirm,
  confirmRestoreAll,
  copyClashRules,
  createOptimizedShortcut,
  elevateAdmin,
  executeIssueFix,
  initAppearance,
  loadBackupsAndLogs,
  openRestoreConfirm,
  runAudit,
  runHeaderPrimaryAction,
  saveDnsOptions,
  setTab,
  setThemePref,
  setUiStyle,
  setWifiPowerMax,
  startPolling,
  syncSystemDark,
  syncWebView2,
  testPcdnProbe,
  toggleAutostart,
  toggleDnsGuard,
  toggleLightDark,
  toggleSwitchFeature,
  toggleWlanScan,
  updateDnsDraft,
  updatePreference,
} from "../core/actions.js";
import { getState, subscribe, VALID_TABS } from "../core/store.js";
import { render } from "./render.js";
import { readInitialAppearanceFromDom, syncAppearanceAndUrl } from "./theme-bridge.js";

function wireEvents() {
  document.addEventListener("click", (event) => {
    const target = event.target.closest("[data-action]");
    if (!target) return;
    const action = target.dataset.action;

    if (action === "copy-clash") {
      event.preventDefault();
      event.stopPropagation();
      copyClashRules();
      return;
    }

    switch (action) {
      case "switch-tab":
        setTab(target.dataset.tab);
        break;
      case "set-style":
        setUiStyle(target.dataset.styleVal, true);
        break;
      case "toggle-theme":
        toggleLightDark();
        break;
      case "set-theme":
        setThemePref(target.dataset.val, true);
        break;
      case "header-cta":
        runHeaderPrimaryAction();
        break;
      case "probe-pcdn":
        testPcdnProbe();
        break;
      case "save-dns-options":
        saveDnsOptions();
        break;
      case "sync-webview2":
        syncWebView2();
        break;
      case "lock-wlan-power":
        setWifiPowerMax();
        break;
      case "elevate-admin":
        elevateAdmin();
        break;
      case "fix-issue":
        executeIssueFix(target.dataset.fixId);
        break;
      case "create-shortcut":
        createOptimizedShortcut(target.dataset.path);
        break;
      case "open-restore-confirm":
        openRestoreConfirm();
        break;
      case "cancel-restore":
        cancelRestoreConfirm();
        break;
      case "confirm-restore":
        confirmRestoreAll();
        break;
      case "refresh-logs":
        loadBackupsAndLogs();
        break;
      default:
        break;
    }
  });

  document.addEventListener("change", (event) => {
    const input = event.target;
    if (!input || !input.dataset) return;
    const kind = input.dataset.toggle;
    if (!kind) return;

    switch (kind) {
      case "dns-guard":
        toggleDnsGuard(input.checked);
        break;
      case "dns-options":
        updateDnsDraft({ filterV6: input.checked });
        saveDnsOptions();
        break;
      case "switch-api":
        toggleSwitchFeature(input.dataset.method, input.checked);
        break;
      case "wlan-scan":
        toggleWlanScan(input.checked);
        break;
      case "autostart":
        toggleAutostart(input.checked);
        break;
      case "ui-setting":
        updatePreference(input.dataset.key, input.checked);
        break;
      default:
        break;
    }
  });

  document.addEventListener("input", (event) => {
    const el = event.target;
    if (el && el.id === "customRulesInput") {
      updateDnsDraft({ customRulesText: el.value });
    }
  });

  // Desktop keyboard shortcuts (macOS/Windows HIG convenience)
  document.addEventListener("keydown", (event) => {
    if (event.altKey && !event.ctrlKey && !event.metaKey) {
      const idx = Number(event.key) - 1;
      if (idx >= 0 && idx < VALID_TABS.length) {
        event.preventDefault();
        setTab(VALID_TABS[idx]);
      }
      return;
    }
    if ((event.ctrlKey || event.metaKey) && event.key === ",") {
      event.preventDefault();
      setTab("settings");
      return;
    }
    if ((event.ctrlKey || event.metaKey) && (event.key === "r" || event.key === "R")) {
      event.preventDefault();
      runAudit();
    }
  });

  if (window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    mq.addEventListener("change", (ev) => syncSystemDark(ev.matches));
  }
}

initAppearance(readInitialAppearanceFromDom());
subscribe((s) => {
  syncAppearanceAndUrl(s);
  render(s);
});
wireEvents();
render(getState());
bootstrapApp();
startPolling(2500);
