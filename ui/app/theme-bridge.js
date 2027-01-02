// StreamSmooth v3.1 — Bridge syncing headless appearance/navigation state to DOM & localStorage

import { STYLE_META } from "../core/store.js";

const STYLE_KEY = "app-ui-style";
const THEME_KEY = "app-theme";

let lastStyle = "";
let lastResolved = "";
let lastPref = "";
let lastTab = "";

export function syncAppearanceAndUrl(state) {
  const root = document.documentElement;
  const styleMeta = STYLE_META[state.uiStyle] || STYLE_META.apple;
  const canvasHex = styleMeta.themeColor[state.themeResolved] || "#f2f2f7";

  if (state.uiStyle !== lastStyle || state.themeResolved !== lastResolved || state.themePref !== lastPref) {
    lastStyle = state.uiStyle;
    lastResolved = state.themeResolved;
    lastPref = state.themePref;

    root.dataset.style = state.uiStyle;
    root.dataset.theme = state.themeResolved;
    root.dataset.themePref = state.themePref;
    root.style.colorScheme = state.themeResolved;

    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", canvasHex);

    try {
      localStorage.setItem(STYLE_KEY, state.uiStyle);
      localStorage.setItem(THEME_KEY, state.themePref);
    } catch (_) {}
  }

  if (state.tab !== lastTab) {
    lastTab = state.tab;
    try {
      const url = new URL(window.location.href);
      url.searchParams.set("tab", state.tab);
      history.replaceState(null, "", url.toString());
    } catch (_) {}
  }
}

export function readInitialAppearanceFromDom() {
  const ds = document.documentElement.dataset;
  let tab = "overview";
  try {
    const q = new URLSearchParams(window.location.search).get("tab");
    if (q) tab = q;
  } catch (_) {}
  const systemDark = Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  return {
    uiStyle: ds.style || "apple",
    themePref: ds.themePref || "system",
    systemDark,
    tab,
  };
}
