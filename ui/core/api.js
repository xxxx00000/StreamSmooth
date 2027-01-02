// StreamSmooth v3.1 — Headless loopback RPC client (zero DOM dependency except optional default token reader)

const DEFAULT_TIMEOUT_MS = 25000;

let tokenProvider = () => {
  try {
    const meta = typeof document !== "undefined" ? document.querySelector('meta[name="ss-token"]') : null;
    if (meta && meta.content) return meta.content;
    if (typeof window !== "undefined") {
      return new URLSearchParams(window.location.search).get("token") || "";
    }
  } catch (_) {}
  return "";
};

export function setTokenProvider(fn) {
  if (typeof fn === "function") tokenProvider = fn;
}

export async function callApi(method, args = [], timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`/api/${encodeURIComponent(method)}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Auth-Token": tokenProvider(),
      },
      body: JSON.stringify({ args }),
      signal: controller.signal,
    });
    if (res.status === 403 && typeof window !== "undefined") {
      try {
        const last = Number(sessionStorage.getItem("ss_403_reload_ts") || "0");
        if (!last || Date.now() - last > 4000) {
          sessionStorage.setItem("ss_403_reload_ts", String(Date.now()));
          const tab = new URLSearchParams(window.location.search).get("tab");
          window.location.replace(tab ? `/?tab=${encodeURIComponent(tab)}` : "/");
          return new Promise(() => {});
        }
      } catch (_) {}
    }
    if (!res.ok) {
      throw new Error(`接口 ${method} 返回异常 (${res.status})`);
    }
    return await res.json();
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error(`请求 ${method} 超时，请稍后重试`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
