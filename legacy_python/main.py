"""StreamSmooth desktop entry point, JS API bridge, auto-start, self-test, and GUI smoke test."""

from __future__ import annotations

import ctypes
import json
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from core.autostart import build_launch_command, get_autostart_status, set_autostart
from core.backup_manager import BackupManager
from core.diagnostics import DiagnosticsEngine, is_admin
from core.dns_guard import SmartDnsServer, SystemDnsBinder, build_dns_query
from core.gpu_optimizer import bind_apps_to_dgpu, create_optimized_browser_shortcut, set_mpo_disabled
from core.net_optimizer import (
    generate_clash_pcdn_rules,
    set_browser_quic,
    set_tcp_low_jitter,
    set_video_apps_block_ipv6,
    set_wlan_background_scan,
    set_wlan_power_saving,
)
from core.settings_manager import SettingsManager
from core.tray import SystemTrayIcon


def _resource_root() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def resolve_ui_path() -> Path:
    """Resolve ui/index.html for both source execution and PyInstaller frozen bundles."""
    return _resource_root() / "ui" / "index.html"


def resolve_icon_path() -> Path:
    """Resolve assets/app_icon.ico for both source execution and PyInstaller frozen bundles."""
    return _resource_root() / "assets" / "app_icon.ico"


class StreamSmoothApi:
    """Exposed JS-to-Python bridge for the pywebview dashboard."""

    def __init__(
        self,
        backup_mgr: BackupManager | None = None,
        settings_mgr: SettingsManager | None = None,
    ) -> None:
        self.backup_mgr = backup_mgr or BackupManager()
        self.settings_mgr = settings_mgr or SettingsManager(base_dir=self.backup_mgr.base_dir)
        self.diag = DiagnosticsEngine()
        self.dns_binder = SystemDnsBinder(self.backup_mgr)
        self._window: Any = None
        self._explicit_exit = False

    def attach_window(self, window: Any) -> None:
        self._window = window

    def run_audit(self) -> dict[str, Any]:
        return self.diag.run_full_audit()

    def get_settings(self) -> dict[str, Any]:
        return self.settings_mgr.load()

    def save_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        return self.settings_mgr.update(patch)

    def get_autostart_status(self) -> dict[str, Any]:
        return get_autostart_status()

    def set_autostart(self, enable: bool) -> dict[str, Any]:
        start_minimized = bool(self.settings_mgr.get("start_minimized", True))
        return set_autostart(bool(enable), start_minimized, self.backup_mgr)

    def get_dns_status(self) -> dict[str, Any]:
        return self.dns_binder.get_status()

    def enable_dns_guard(self, filter_video_ipv6: bool = True, custom_rules: list[str] | None = None) -> dict[str, Any]:
        try:
            self.settings_mgr.update(
                {
                    "filter_video_ipv6": bool(filter_video_ipv6),
                    "custom_rules": list(custom_rules or []),
                }
            )
            return self.dns_binder.enable(filter_video_ipv6=filter_video_ipv6, custom_rules=custom_rules)
        except Exception as exc:
            return {"ok": False, "message": str(exc), "status": self.dns_binder.get_status()}

    def disable_dns_guard(self) -> dict[str, Any]:
        try:
            return self.dns_binder.disable()
        except Exception as exc:
            return {"ok": False, "message": str(exc), "status": self.dns_binder.get_status()}

    def update_dns_options(self, filter_video_ipv6: bool = True, custom_rules: list[str] | None = None) -> dict[str, Any]:
        self.settings_mgr.update(
            {
                "filter_video_ipv6": bool(filter_video_ipv6),
                "custom_rules": list(custom_rules or []),
            }
        )
        srv = self.dns_binder.server
        if srv is not None and srv.is_running():
            srv.set_options(filter_video_ipv6=filter_video_ipv6, custom_rules=custom_rules)
            return {"ok": True, "message": "已实时更新 Smart DNS 过滤选项"}
        return {"ok": True, "message": "选项已保存，将在启动 Smart DNS 时生效"}

    def test_pcdn_probe(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        domain = "xy111x111x111x111xy.mcdn.bilivideo.cn"
        try:
            socket.getaddrinfo(domain, 443)
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {"ok": False, "message": f"未拦截：{domain} 仍被解析（耗时 {ms}ms），请先开启 Smart DNS 守护"}
        except socket.gaierror:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {"ok": True, "message": f"拦截生效！{domain} 在 {ms}ms 内被阻断，播放器将自动切换商业 CDN"}

    def set_browser_quic(self, disable: bool) -> dict[str, Any]:
        return set_browser_quic(disable, self.backup_mgr)

    def set_video_apps_block_ipv6(self, enable: bool) -> dict[str, Any]:
        return set_video_apps_block_ipv6(enable, self.backup_mgr)

    def set_tcp_low_jitter(self, enable: bool) -> dict[str, Any]:
        return set_tcp_low_jitter(enable, self.backup_mgr)

    def set_wlan_background_scan(self, disable: bool, interface_name: str) -> dict[str, Any]:
        return set_wlan_background_scan(disable, interface_name, self.backup_mgr)

    def set_wlan_power_saving(self, disable_saving: bool) -> dict[str, Any]:
        return set_wlan_power_saving(disable_saving, self.backup_mgr)

    def get_clash_rules(self) -> str:
        return generate_clash_pcdn_rules()

    def set_mpo_disabled(self, disable: bool) -> dict[str, Any]:
        return set_mpo_disabled(disable, self.backup_mgr)

    def bind_all_dgpu(self, enable: bool) -> dict[str, Any]:
        return bind_apps_to_dgpu(None, enable, self.backup_mgr)

    def create_browser_shortcut(self, path: str, backend: str = "d3d11on12", disable_quic: bool = True) -> dict[str, Any]:
        return create_optimized_browser_shortcut(path, backend, disable_quic)

    def get_backups_and_logs(self) -> dict[str, Any]:
        return {
            "backups": self.backup_mgr.get_all_backups(),
            "logs": self.backup_mgr.get_logs(120),
        }

    def restore_all(self) -> dict[str, Any]:
        """Restore DNS, auto-start, and all backed-up system/user optimizations."""
        messages: list[str] = []
        r_dns = self.disable_dns_guard()
        messages.append(r_dns.get("message", "DNS 已还原"))

        if get_autostart_status().get("enabled"):
            messages.append(set_autostart(False, True, self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("user_gpu_preferences"):
            messages.append(bind_apps_to_dgpu(None, False, self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("wlan_power_ac"):
            messages.append(set_wlan_power_saving(False, self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("browser_quic_policy"):
            messages.append(set_browser_quic(False, self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("fw_block_video_ipv6") and is_admin():
            messages.append(set_video_apps_block_ipv6(False, self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("tcp_global_params"):
            messages.append(set_tcp_low_jitter(False, self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("wlan_autoconfig"):
            orig_w = self.backup_mgr.get_original("wlan_autoconfig") or {}
            messages.append(set_wlan_background_scan(False, orig_w.get("interface", "WLAN"), self.backup_mgr).get("message", ""))
        if self.backup_mgr.has_backup("win11_mpo"):
            messages.append(set_mpo_disabled(False, self.backup_mgr).get("message", ""))

        self.backup_mgr.log("INFO", "RESTORE_ALL", "执行全量恢复默认")
        return {"ok": True, "message": "；".join(m for m in messages if m)}

    def relaunch_as_admin(self) -> dict[str, Any]:
        if is_admin():
            return {"ok": True, "message": "当前已是管理员权限"}
        try:
            exe = sys.executable
            params = "" if getattr(sys, "frozen", False) else f'"{Path(__file__).resolve()}"'
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
            if rc <= 32:
                return {"ok": False, "message": f"UAC 提权请求被取消或失败 (code={rc})"}
            self.dns_binder.emergency_restore()
            self._explicit_exit = True
            if self._window is not None:
                self._window.destroy()
            return {"ok": True, "message": "正在以管理员身份重启..."}
        except Exception as exc:
            return {"ok": False, "message": str(exc)}


def _safe_print(text: str) -> None:
    if sys.stdout is not None:
        try:
            print(text)
        except Exception:
            pass


def _initial_bg_color(theme_pref: str) -> str:
    """Return initial window background color matching Light/Dark preference to prevent flash."""
    resolved = theme_pref
    if resolved not in ("light", "dark"):
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "AppsUseLightTheme")
                resolved = "light" if int(val) == 1 else "dark"
        except OSError:
            resolved = "light"
    return "#f7f7f8" if resolved == "light" else "#0d0d0f"


def run_selftest(output_path: str | None = None) -> int:
    """Run non-destructive headless verification of diagnostics, DNS proxy, icon, settings, and autostart command."""
    diag = DiagnosticsEngine()
    audit = diag.run_full_audit()

    srv = SmartDnsServer(listen_host="127.0.0.1", listen_port=0, filter_video_ipv6=True)
    port = srv.start()
    port6 = srv.bound_port6
    pcdn_rcode = None
    pcdn_v6_rcode = None
    aaaa_rcode = None
    aaaa_ancount = None
    https_rcode = None
    https_ancount = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        try:
            sock.sendto(build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", qtype=1, txid=0x1234), ("127.0.0.1", port))
            resp1, _ = sock.recvfrom(1024)
            _, f1, _, _, _, _ = struct.unpack("!HHHHHH", resp1[:12])
            pcdn_rcode = f1 & 0x0F

            sock.sendto(build_dns_query("upos-sz-mirrorcos.bilivideo.com", qtype=28, txid=0x5678), ("127.0.0.1", port))
            resp2, _ = sock.recvfrom(1024)
            _, f2, _, an2, _, _ = struct.unpack("!HHHHHH", resp2[:12])
            aaaa_rcode = f2 & 0x0F
            aaaa_ancount = an2

            sock.sendto(build_dns_query("v3-web.douyinvod.com", qtype=65, txid=0x7788), ("127.0.0.1", port))
            resp3, _ = sock.recvfrom(1024)
            _, f3, _, an3, _, _ = struct.unpack("!HHHHHH", resp3[:12])
            https_rcode = f3 & 0x0F
            https_ancount = an3
        finally:
            sock.close()

        if port6:
            sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock6.settimeout(2.0)
            try:
                sock6.sendto(build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", qtype=1, txid=0x99AA), ("::1", port6))
                resp6, _ = sock6.recvfrom(1024)
                _, f6, _, _, _, _ = struct.unpack("!HHHHHH", resp6[:12])
                pcdn_v6_rcode = f6 & 0x0F
            finally:
                sock6.close()
    finally:
        srv.stop()

    with tempfile.TemporaryDirectory() as tmp:
        bm = BackupManager(base_dir=tmp)
        bm.save_original("k1", {"x": 1})
        bm.save_original("k1", {"x": 2})
        backup_preserved = bm.get_original("k1") == {"x": 1}

        sm = SettingsManager(base_dir=tmp)
        sm.update({"theme": "light"})
        light_ok = sm.load().get("theme") == "light"
        sm.update({"theme": "dark"})
        dark_ok = sm.load().get("theme") == "dark"
        sm.update({"theme": "system"})
        settings_ok = light_ok and dark_ok and sm.load().get("theme") == "system"

    exe_cmd, arg_cmd = build_launch_command(minimized=True, autostart_flag=True)
    autostart_cmd_ok = bool(exe_cmd) and "--minimized" in arg_cmd and "--autostart" in arg_cmd

    ui_exists = resolve_ui_path().exists()
    icon_exists = resolve_icon_path().exists()
    selftest_ok = (
        pcdn_rcode == 3
        and (port6 is None or pcdn_v6_rcode == 3)
        and aaaa_rcode == 0
        and aaaa_ancount == 0
        and https_rcode == 0
        and https_ancount == 0
        and backup_preserved
        and settings_ok
        and autostart_cmd_ok
        and ui_exists
        and icon_exists
        and 0 <= audit.get("health_score", -1) <= 100
        and len(audit.get("gpu", {}).get("gpus", [])) >= 1
    )

    report = {
        "selftest_ok": selftest_ok,
        "ui_exists": ui_exists,
        "icon_exists": icon_exists,
        "pcdn_rcode": pcdn_rcode,
        "pcdn_v6_rcode": pcdn_v6_rcode,
        "aaaa_rcode": aaaa_rcode,
        "aaaa_ancount": aaaa_ancount,
        "https_rcode": https_rcode,
        "https_ancount": https_ancount,
        "backup_preserved": backup_preserved,
        "settings_ok": settings_ok,
        "autostart_cmd_ok": autostart_cmd_ok,
        "health_score": audit.get("health_score"),
        "detected_apps": [a["name"] for a in audit.get("gpu", {}).get("video_apps", [])],
        "gpus": [g.get("Name") for g in audit.get("gpu", {}).get("gpus", [])],
    }
    payload = json.dumps(report, ensure_ascii=False, indent=2)
    if output_path:
        Path(output_path).write_text(payload, encoding="utf-8")
    _safe_print(payload)
    return 0 if selftest_ok else 1


def run_gui_smoke(output_path: str | None = None) -> int:
    """Launch real pywebview Edge WebView2 window, verify dual-theme desktop UI + JS bridge, and close cleanly."""
    import webview

    api = StreamSmoothApi()
    ui_file = resolve_ui_path()
    icon_file = resolve_icon_path()
    result: dict[str, Any] = {
        "gui_smoke_ok": False,
        "ui_exists": ui_file.exists(),
        "icon_exists": icon_file.exists(),
    }

    win = webview.create_window(
        "StreamSmooth Smoke Test",
        url=str(ui_file),
        js_api=api,
        width=1100,
        height=720,
        hidden=True,
        background_color=_initial_bg_color(str(api.settings_mgr.get("theme", "system"))),
    )
    api.attach_window(win)

    def _on_loaded() -> None:
        def _poll_and_close() -> None:
            try:
                title = win.evaluate_js("document.title")
                clash_text = ""
                has_shell = False
                for _ in range(25):
                    clash_text = str(
                        win.evaluate_js("document.getElementById('clashRulesPre')?.textContent || ''") or ""
                    )
                    has_shell = bool(
                        win.evaluate_js(
                            "Boolean(document.getElementById('appShell') && document.getElementById('themeToggleBtn') && document.getElementById('themeSegmented') && document.getElementById('fwIpv6Switch') && document.getElementById('autoWlanScanBootSwitch'))"
                        )
                    )
                    if "mcdn.bilivideo.cn" in clash_text and has_shell:
                        break
                    time.sleep(0.2)

                no_emoji = bool(
                    win.evaluate_js("!/[\\u2600-\\u27BF\\u{1F300}-\\u{1FAFF}]/u.test(document.body.innerText)")
                )

                win.evaluate_js("window.applyTheme('light', false)")
                light_theme_ok = bool(
                    win.evaluate_js(
                        "document.documentElement.dataset.theme === 'light' && getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim() === '#f7f7f8'"
                    )
                )
                overflow_1100 = bool(
                    win.evaluate_js("document.documentElement.scrollWidth <= window.innerWidth")
                )

                win.evaluate_js("window.applyTheme('dark', false)")
                dark_theme_ok = bool(
                    win.evaluate_js(
                        "document.documentElement.dataset.theme === 'dark' && getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim() === '#0d0d0f'"
                    )
                )

                try:
                    win.resize(900, 640)
                    time.sleep(0.25)
                except Exception:
                    pass
                overflow_900 = bool(
                    win.evaluate_js("document.documentElement.scrollWidth <= window.innerWidth")
                )

                result["title"] = title
                result["has_shell"] = has_shell
                result["no_emoji"] = no_emoji
                result["light_theme_ok"] = light_theme_ok
                result["dark_theme_ok"] = dark_theme_ok
                result["no_overflow"] = overflow_1100 and overflow_900
                result["clash_rules_len"] = len(clash_text)
                result["gui_smoke_ok"] = bool(
                    title
                    and "StreamSmooth" in str(title)
                    and has_shell
                    and no_emoji
                    and light_theme_ok
                    and dark_theme_ok
                    and overflow_1100
                    and overflow_900
                    and "mcdn.bilivideo.cn" in clash_text
                )
            except Exception as exc:
                result["error"] = str(exc)
            finally:
                if output_path:
                    Path(output_path).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
                win.destroy()

        threading.Thread(target=_poll_and_close, daemon=True).start()

    win.events.loaded += _on_loaded
    webview.start(gui="edgechromium", icon=str(icon_file) if icon_file.exists() else None)
    return 0 if result["gui_smoke_ok"] else 1


def main() -> int:
    args = sys.argv[1:]
    if "--selftest" in args:
        idx = args.index("--selftest")
        out = args[idx + 1] if idx + 1 < len(args) and not args[idx + 1].startswith("-") else None
        return run_selftest(out)

    if "--gui-smoke" in args:
        idx = args.index("--gui-smoke")
        out = args[idx + 1] if idx + 1 < len(args) and not args[idx + 1].startswith("-") else None
        return run_gui_smoke(out)

    if "--restore-all" in args:
        api = StreamSmoothApi()
        res = api.restore_all()
        _safe_print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    import webview

    start_minimized = "--minimized" in args
    is_autostart_boot = "--autostart" in args

    api = StreamSmoothApi()
    icon_file = resolve_icon_path()

    win = webview.create_window(
        "StreamSmooth — 影音链路诊断与优化",
        url=str(resolve_ui_path()),
        js_api=api,
        width=1120,
        height=740,
        min_size=(840, 600),
        hidden=start_minimized,
        background_color=_initial_bg_color(str(api.settings_mgr.get("theme", "system"))),
    )
    api.attach_window(win)

    def _show_window() -> None:
        try:
            win.show()
            win.restore()
        except Exception:
            pass

    def _explicit_quit() -> None:
        api._explicit_exit = True
        api.dns_binder.emergency_restore()
        try:
            win.destroy()
        except Exception:
            pass

    tray = SystemTrayIcon(
        on_show=_show_window,
        on_exit=_explicit_quit,
        status_provider=lambda: (
            f"Smart DNS 运行中 (已拦截 {api.dns_binder.get_status()['stats']['pcdn_blocked']} 次)"
            if api.dns_binder.get_status()["running"]
            else "Smart DNS 未开启"
        ),
        icon_path=icon_file if icon_file.exists() else None,
    )

    def _on_closing() -> bool:
        if not api._explicit_exit and (api.dns_binder.get_status()["running"] or get_autostart_status().get("enabled")):
            try:
                win.hide()
            except Exception:
                pass
            return False
        api.dns_binder.emergency_restore()
        tray.stop()
        return True

    win.events.closing += _on_closing
    tray.start()

    if is_autostart_boot:
        def _boot_auto_dns() -> None:
            st = api.settings_mgr.load()
            if not is_admin():
                return
            if st.get("auto_dns_on_boot"):
                api.enable_dns_guard(
                    filter_video_ipv6=bool(st.get("filter_video_ipv6", True)),
                    custom_rules=list(st.get("custom_rules") or []),
                )
            if st.get("auto_disable_wlan_scan_on_boot"):
                try:
                    alias = str(DiagnosticsEngine().get_network_status().get("alias") or "")
                    if alias:
                        set_wlan_background_scan(True, alias, api.backup_mgr)
                except Exception:
                    pass

        threading.Thread(target=_boot_auto_dns, daemon=True).start()

    try:
        webview.start(gui="edgechromium", icon=str(icon_file) if icon_file.exists() else None)
    finally:
        api.dns_binder.emergency_restore()
        tray.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
