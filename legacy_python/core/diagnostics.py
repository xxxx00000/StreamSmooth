"""Read-only Windows 11 hardware, network, Wi-Fi, GPU, and CDN diagnostics engine."""

from __future__ import annotations

import ctypes
import json
import os
import re
import socket
import subprocess
import time
import winreg
from pathlib import Path
from typing import Any

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_ps_json(script: str, timeout: int = 12) -> Any:
    wrapped = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    out = proc.stdout.strip()
    if proc.returncode != 0 or not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def _decode_console_bytes(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("mbcs", errors="replace")


def _run_native(cmd: list[str], timeout: int = 10) -> str:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    return _decode_console_bytes(proc.stdout)


def _read_reg_value(root: int, subkey: str, name: str) -> Any:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except OSError:
        return None


def _read_reg_all_values(root: int, subkey: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    out[name] = val
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass
    return out


class DiagnosticsEngine:
    """Performs non-destructive inspection of system bottlenecks affecting Bilibili & Douyin playback."""

    KNOWN_APP_CANDIDATES: tuple[tuple[str, str], ...] = (
        ("CentBrowser / Chrome", r"%LOCALAPPDATA%\CentBrowser\Application\chrome.exe"),
        ("Google Chrome", r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe"),
        ("Google Chrome (x86)", r"%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe"),
        ("Google Chrome (User)", r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        ("Microsoft Edge", r"%PROGRAMFILES(X86)%\Microsoft\Edge\Application\msedge.exe"),
        ("Microsoft Edge (x64)", r"%PROGRAMFILES%\Microsoft\Edge\Application\msedge.exe"),
        ("MyDouyin 客户端", r"%LOCALAPPDATA%\Programs\MyDouyin\MyDouyin.exe"),
        ("抖音电脑版", r"%LOCALAPPDATA%\Douyin\Douyin.exe"),
        ("哔哩哔哩客户端", r"%LOCALAPPDATA%\Programs\bilibili\哔哩哔哩.exe"),
        ("哔哩哔哩客户端", r"%PROGRAMFILES%\bilibili\哔哩哔哩.exe"),
    )

    def detect_video_apps(self) -> list[dict[str, Any]]:
        """Discover installed or running browsers and Bilibili/Douyin desktop clients."""
        discovered: dict[str, dict[str, Any]] = {}
        gpu_prefs = _read_reg_all_values(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\DirectX\UserGpuPreferences",
        )
        gpu_prefs_lower = {k.lower(): str(v) for k, v in gpu_prefs.items()}

        # 1. Inspect running processes for exact executable paths (catches CentBrowser/custom installs)
        ps_procs = _run_ps_json(
            """
            Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe' OR Name='msedgewebview2.exe' OR Name='MyDouyin.exe' OR Name='Douyin.exe' OR Name='firefox.exe' OR Name='bilibili.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath } |
            Select-Object Name, ExecutablePath -Unique |
            ConvertTo-Json -Compress
            """
        )
        if isinstance(ps_procs, dict):
            ps_procs = [ps_procs]
        if isinstance(ps_procs, list):
            for item in ps_procs:
                exe = str(item.get("ExecutablePath") or "").strip()
                if exe and Path(exe).exists():
                    norm = str(Path(exe))
                    label = self._friendly_app_label(norm)
                    discovered[norm.lower()] = {
                        "name": label,
                        "path": norm,
                        "running": True,
                        "gpu_pref": gpu_prefs_lower.get(norm.lower(), "auto"),
                    }

        # 2. Scan well-known paths (including newest EdgeWebView2 runtime)
        for label, raw_path in self.KNOWN_APP_CANDIDATES:
            expanded = os.path.expandvars(raw_path)
            if Path(expanded).exists():
                norm = str(Path(expanded))
                key = norm.lower()
                if key not in discovered:
                    discovered[key] = {
                        "name": self._friendly_app_label(norm, fallback=label),
                        "path": norm,
                        "running": False,
                        "gpu_pref": gpu_prefs_lower.get(key, "auto"),
                    }

        for wv_root in (
            os.path.expandvars(r"%PROGRAMFILES(X86)%\Microsoft\EdgeWebView\Application"),
            os.path.expandvars(r"%PROGRAMFILES%\Microsoft\EdgeWebView\Application"),
        ):
            root_path = Path(wv_root)
            if root_path.exists():
                candidates = sorted(root_path.glob("*/msedgewebview2.exe"), reverse=True)
                if candidates:
                    norm = str(candidates[0])
                    key = norm.lower()
                    if key not in discovered:
                        discovered[key] = {
                            "name": self._friendly_app_label(norm),
                            "path": norm,
                            "running": False,
                            "gpu_pref": gpu_prefs_lower.get(key, "auto"),
                        }

        for item in discovered.values():
            pref = item["gpu_pref"]
            item["dgpu_bound"] = "GpuPreference=2" in pref
        return sorted(discovered.values(), key=lambda x: (not x["running"], x["name"]))

    @staticmethod
    def _friendly_app_label(exe_path: str, fallback: str | None = None) -> str:
        low = exe_path.lower()
        if "centbrowser" in low:
            return "CentBrowser (百分浏览器)"
        if "msedgewebview2.exe" in low:
            return "Edge WebView2 (MyDouyin 渲染内核)"
        if "msedge.exe" in low:
            return "Microsoft Edge"
        if "mydouyin" in low:
            return "MyDouyin 客户端"
        if "douyin" in low:
            return "抖音电脑版"
        if "bilibili" in low or "哔哩哔哩" in low:
            return "哔哩哔哩客户端"
        if "chrome.exe" in low:
            return "Google Chrome"
        return fallback or Path(exe_path).name

    def get_gpu_and_display_status(self, video_apps: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Inspect GPUs, refresh rate, Win11 MPO, HAGS, and video app GPU bindings."""
        sys_info = _run_ps_json(
            """
            $os = Get-CimInstance Win32_OperatingSystem
            $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
            $gpus = @(Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, CurrentRefreshRate, CurrentHorizontalResolution, CurrentVerticalResolution)
            @{
                os_caption = $os.Caption
                os_build = $os.BuildNumber
                ram_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
                free_ram_gb = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
                cpu_name = ($cpu.Name).Trim()
                gpus = $gpus
            } | ConvertTo-Json -Depth 4 -Compress
            """
        ) or {}

        overlay_mode = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\Dwm",
            "OverlayTestMode",
        )
        hags_mode = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
        )
        apps = video_apps if video_apps is not None else self.detect_video_apps()

        gpus = sys_info.get("gpus") or []
        if isinstance(gpus, dict):
            gpus = [gpus]

        has_virtual_or_igpu = any(
            any(tag in str(g.get("Name", "")).lower() for tag in ("radeon(tm) graphics", "uhd graphics", "gameviewer", "virtual"))
            for g in gpus
        )
        primary_refresh = max((int(g.get("CurrentRefreshRate") or 0) for g in gpus), default=60)

        return {
            "os_caption": sys_info.get("os_caption", "Windows 11"),
            "os_build": sys_info.get("os_build", ""),
            "cpu_name": sys_info.get("cpu_name", "Unknown CPU"),
            "ram_gb": sys_info.get("ram_gb", 0),
            "free_ram_gb": sys_info.get("free_ram_gb", 0),
            "gpus": gpus,
            "primary_refresh_hz": primary_refresh,
            "multi_gpu_detected": len(gpus) > 1 or has_virtual_or_igpu,
            "mpo_disabled": overlay_mode == 5,
            "overlay_test_mode": overlay_mode,
            "hags_enabled": hags_mode == 2,
            "video_apps": apps,
            "unbound_video_apps": [a for a in apps if not a.get("dgpu_bound")],
        }

    def get_network_status(self) -> dict[str, Any]:
        """Inspect active adapter, Wi-Fi radio/DFS channel, DNS, TCP global params, QUIC policy, and Clash."""
        net_info = _run_ps_json(
            """
            $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
            $alias = if ($route) { $route.InterfaceAlias } else { '' }
            $adapter = if ($alias) { Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue } else { $null }
            $v4dns = if ($alias) { @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses } else { @() }
            $v6dns = if ($alias) { @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses } else { @() }
            $v6ip = if ($alias) { @(Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike 'fe80*' }).IPAddress } else { @() }
            $inet = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -ErrorAction SilentlyContinue
            $clash = Get-Process -Name 'Clash Verge','clash-verge','mihomo' -ErrorAction SilentlyContinue | Select-Object -First 1
            $clashInstalled = (Test-Path "$env:ProgramFiles\\Clash Verge\\clash-verge.exe") -or (Test-Path "$env:LOCALAPPDATA\\Programs\\Clash Verge\\clash-verge.exe")
            $fwRules = @(Get-NetFirewallRule -DisplayName 'StreamSmooth IPv6 Block - *' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })
            @{
                alias = $alias
                gateway = if ($route) { $route.NextHop } else { '' }
                description = if ($adapter) { $adapter.InterfaceDescription } else { '' }
                link_speed = if ($adapter) { $adapter.LinkSpeed } else { '' }
                driver_version = if ($adapter) { $adapter.DriverVersion } else { '' }
                v4_dns = @($v4dns)
                v6_dns = @($v6dns)
                has_global_ipv6 = ($v6ip.Count -gt 0)
                proxy_enabled = [bool]($inet.ProxyEnable)
                proxy_server = [string]($inet.ProxyServer)
                clash_running = ($null -ne $clash)
                clash_installed = [bool]$clashInstalled
                video_ipv6_fw_count = $fwRules.Count
                video_ipv6_fw_blocked = ($fwRules.Count -gt 0)
            } | ConvertTo-Json -Depth 3 -Compress
            """
        ) or {}

        wlan_raw = _run_native(["netsh", "wlan", "show", "interfaces"])
        wlan_info = self._parse_wlan_interfaces(wlan_raw)

        tcp_raw = _run_native(["netsh", "int", "tcp", "show", "global"])
        tcp_info = self._parse_tcp_global(tcp_raw)

        autoconfig_raw = _run_native(["netsh", "wlan", "show", "autoconfig"])
        autoconfig_enabled = "enabled" in autoconfig_raw.lower() or "启用" in autoconfig_raw

        chrome_quic = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Google\Chrome", "QuicAllowed")
        edge_quic = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Edge", "QuicAllowed")

        # Check AC Wi-Fi power saving setting
        pwr_raw = _run_native(
            ["powercfg", "/query", "SCHEME_CURRENT", "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a"]
        )
        wifi_pwr_ac = None
        for line in pwr_raw.splitlines():
            if "交流" in line or "AC Power" in line:
                m = re.search(r"0x([0-9a-fA-F]+)", line)
                if m:
                    wifi_pwr_ac = int(m.group(1), 16)
                    break

        desc = str(net_info.get("description", ""))
        is_mt7922 = any(k in desc.upper() for k in ("MT7922", "RZ616", "MEDIATEK"))
        channel = wlan_info.get("channel")
        is_dfs_channel = isinstance(channel, int) and 52 <= channel <= 144

        return {
            **net_info,
            "wlan": wlan_info,
            "is_mt7922": is_mt7922,
            "is_dfs_channel": is_dfs_channel,
            "wlan_autoconfig_enabled": autoconfig_enabled,
            "wifi_ac_power_index": wifi_pwr_ac,
            "tcp": tcp_info,
            "chrome_quic_disabled": chrome_quic == 0,
            "edge_quic_disabled": edge_quic == 0,
        }

    @staticmethod
    def _parse_wlan_interfaces(raw: str) -> dict[str, Any]:
        info: dict[str, Any] = {}
        for line in raw.splitlines():
            parts = re.split(r"[:：]", line, maxsplit=1)
            if len(parts) != 2:
                continue
            k, v = parts
            kl = k.strip().lower()
            val = v.strip()
            if kl in ("ssid",):
                info["ssid"] = val
            elif kl in ("radio type", "无线电类型"):
                info["radio"] = val
            elif kl in ("band", "频带", "波段"):
                info["band"] = val
            elif kl in ("channel", "信道", "通道"):
                try:
                    info["channel"] = int(val)
                except ValueError:
                    info["channel"] = val
            elif kl in ("signal", "信号"):
                info["signal"] = val
            elif kl in ("rssi",):
                info["rssi"] = val
            elif kl.startswith("receive rate") or kl.startswith("接收速率"):
                info["rx_mbps"] = val
            elif kl.startswith("transmit rate") or kl.startswith("传输速率"):
                info["tx_mbps"] = val
        return info

    @staticmethod
    def _parse_tcp_global(raw: str) -> dict[str, str]:
        parsed: dict[str, str] = {}
        for line in raw.splitlines():
            parts = re.split(r"[:：]", line, maxsplit=1)
            if len(parts) != 2:
                continue
            k, v = parts
            kl = k.strip().lower()
            val = v.strip().lower()
            if "receive segment coalescing" in kl or "接收段合并" in kl:
                parsed["rsc"] = val
            elif "pacing profile" in kl or "节奏" in kl or "起搏" in kl:
                parsed["pacing"] = val
            elif "auto-tuning" in kl or "自动调节" in kl or "自动调谐" in kl:
                parsed["autotuning"] = val
            elif "receive-side scaling" in kl or "接收方缩放" in kl:
                parsed["rss"] = val
        return parsed

    def run_latency_and_cdn_probe(self, gateway: str = "") -> dict[str, Any]:
        """Measure gateway ping jitter, DNS resolution IPv4/IPv6 preference, and official CDN TCP latency."""
        gw_stats = {"gateway": gateway, "min_ms": None, "max_ms": None, "avg_ms": None, "loss_pct": None}
        if gateway:
            ping_out = _run_native(["ping", "-n", "5", "-w", "1000", gateway], timeout=8)
            times = [int(m) for m in re.findall(r"[=<]\s*(\d+)\s*ms", ping_out, re.IGNORECASE)]
            loss_m = re.search(r"(\d+)\s*%\s*(?:loss|丢失)", ping_out, re.IGNORECASE)
            if times:
                gw_stats["min_ms"] = min(times)
                gw_stats["max_ms"] = max(times)
                gw_stats["avg_ms"] = round(sum(times) / len(times), 1)
            if loss_m:
                gw_stats["loss_pct"] = int(loss_m.group(1))

        targets = [
            ("B站主站", "www.bilibili.com"),
            ("B站腾讯云CDN", "upos-sz-mirrorcos.bilivideo.com"),
            ("B站阿里云CDN", "upos-sz-mirrorali.bilivideo.com"),
            ("抖音主站", "www.douyin.com"),
            ("B站MCDN(PCDN)", "xy111x111x111x111xy.mcdn.bilivideo.cn"),
        ]
        probes: list[dict[str, Any]] = []
        for label, host in targets:
            t0 = time.perf_counter()
            resolved_ips: list[str] = []
            ipv6_first = False
            tcp_ms: float | None = None
            status = "ok"
            try:
                infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                dns_ms = round((time.perf_counter() - t0) * 1000, 1)
                for fam, _, _, _, sockaddr in infos:
                    ip = sockaddr[0]
                    if ip not in resolved_ips:
                        resolved_ips.append(ip)
                if resolved_ips:
                    ipv6_first = ":" in resolved_ips[0]
                if "mcdn." not in host and infos:
                    t1 = time.perf_counter()
                    fam0, socktype0, proto0, _, addr0 = infos[0]
                    s = socket.socket(fam0, socktype0, proto0)
                    s.settimeout(2.0)
                    try:
                        s.connect(addr0)
                        tcp_ms = round((time.perf_counter() - t1) * 1000, 1)
                    finally:
                        s.close()
            except socket.gaierror:
                dns_ms = round((time.perf_counter() - t0) * 1000, 1)
                status = "blocked_fast" if ("mcdn." in host and dns_ms < 100) else "dns_error"
            except OSError:
                dns_ms = round((time.perf_counter() - t0) * 1000, 1)
                status = "tcp_timeout"

            probes.append(
                {
                    "label": label,
                    "host": host,
                    "dns_ms": dns_ms,
                    "tcp_ms": tcp_ms,
                    "ipv6_first": ipv6_first,
                    "ips": resolved_ips[:3],
                    "status": status,
                }
            )

        return {"gateway_ping": gw_stats, "cdn_probes": probes}

    def get_top_network_processes(self) -> list[dict[str, Any]]:
        """Identify active video/browser/P2P-heavy processes along with TCP connection counts."""
        rows = _run_ps_json(
            """
            $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Group-Object OwningProcess -AsHashTable
            Get-Process | Where-Object { $_.WorkingSet64 -gt 80MB -or ($conns.ContainsKey($_.Id) -and $conns[$_.Id].Count -ge 15) } |
            ForEach-Object {
                $cnt = if ($conns.ContainsKey($_.Id)) { $conns[$_.Id].Count } else { 0 }
                [PSCustomObject]@{
                    name = $_.ProcessName
                    pid = $_.Id
                    mem_mb = [math]::Round($_.WorkingSet64 / 1MB, 1)
                    tcp_conns = $cnt
                }
            } | Sort-Object tcp_conns, mem_mb -Descending | Select-Object -First 12 | ConvertTo-Json -Compress
            """
        )
        if isinstance(rows, dict):
            rows = [rows]
        return rows if isinstance(rows, list) else []

    def run_full_audit(self) -> dict[str, Any]:
        """Execute complete non-destructive diagnostics and compute health score + issue cards."""
        apps = self.detect_video_apps()
        gpu = self.get_gpu_and_display_status(apps)
        net = self.get_network_status()
        probe = self.run_latency_and_cdn_probe(str(net.get("gateway") or ""))
        procs = self.get_top_network_processes()

        issues: list[dict[str, str]] = []
        score = 100

        v4_dns = net.get("v4_dns") or []
        v6_dns = net.get("v6_dns") or []
        dns_guard_active = v4_dns == ["127.0.0.1"]
        ipv6_bypassing = (
            dns_guard_active
            and bool(net.get("has_global_ipv6"))
            and any(addr != "::1" for addr in v6_dns)
        )
        if not dns_guard_active:
            score -= 22
            issues.append(
                {
                    "severity": "high",
                    "title": "未开启 PCDN 泛域名拦截（hosts 无法阻断动态节点）",
                    "detail": "B站 *.mcdn.bilivideo.cn 与抖音 PCDN 节点使用动态随机前缀，导致晚高峰拉流卡顿、无限转圈。",
                    "action_id": "enable_dns_guard",
                    "action_label": "前往开启 Smart DNS 守护",
                }
            )
        elif ipv6_bypassing:
            score -= 16
            issues.append(
                {
                    "severity": "high",
                    "title": "IPv6 DNS 仍在绕过本地 Smart DNS",
                    "detail": "检测到网卡 IPv6 DNS 仍指向路由器（如 fe80::*），导致 MyDouyin 与浏览器绕过 127.0.0.1；请关闭后重新开启 Smart DNS 以接管 [::1]:53。",
                    "action_id": "enable_dns_guard",
                    "action_label": "前往重启守护",
                }
            )

        cdn_ipv6_hits = [p for p in probe.get("cdn_probes", []) if p.get("ipv6_first") and "mcdn" not in p["host"]]
        if cdn_ipv6_hits and not dns_guard_active:
            score -= 12
            issues.append(
                {
                    "severity": "high",
                    "title": "视频 CDN 优先走 IPv6，易命中跨省绕路或边缘节点",
                    "detail": f"检测到 {cdn_ipv6_hits[0]['host']} 优先解析为 IPv6；开启 Smart DNS「仅视频过滤 IPv6」可强制走更稳的 IPv4 商业 CDN。",
                    "action_id": "enable_dns_guard",
                    "action_label": "一键智能分流",
                }
            )

        if not (net.get("chrome_quic_disabled") and net.get("edge_quic_disabled")):
            score -= 14
            issues.append(
                {
                    "severity": "high",
                    "title": "浏览器默认启用 QUIC / HTTP3 (UDP 443)",
                    "detail": "国内宽带对持续大流量 UDP 常有 QoS 限速或路由器 NAT 抖动，禁用 QUIC 回退 TCP HTTP/2 更稳定。",
                    "action_id": "disable_quic",
                    "action_label": "禁用浏览器 QUIC",
                }
            )

        if gpu.get("multi_gpu_detected") and gpu.get("unbound_video_apps"):
            score -= 14
            names = "、".join(a["name"] for a in gpu["unbound_video_apps"][:3])
            issues.append(
                {
                    "severity": "high",
                    "title": f"多显卡共存下，{names} 未绑定独立显卡",
                    "detail": "本机存在 RTX 4070 Ti SUPER、AMD 核显及虚拟显卡，未强制绑定独显易导致跨卡帧拷贝与高刷掉帧。",
                    "action_id": "bind_dgpu",
                    "action_label": "强制绑定 RTX 独显",
                }
            )

        if not gpu.get("mpo_disabled"):
            score -= 12
            issues.append(
                {
                    "severity": "medium",
                    "title": f"Windows 11 MPO 多平面叠加处于开启状态 ({gpu.get('primary_refresh_hz')}Hz)",
                    "detail": "RTX 40 系搭配 4K 高刷屏刷弹幕/瀑布流时，MPO 容易触发微卡顿与浏览器掉帧（关闭需重启生效）。",
                    "action_id": "disable_mpo",
                    "action_label": "优化显卡 MPO",
                }
            )

        if net.get("is_mt7922") and net.get("wlan_autoconfig_enabled"):
            score -= 10
            issues.append(
                {
                    "severity": "medium",
                    "title": "MediaTek MT7922 (RZ616) Wi-Fi 后台周期扫频开启",
                    "detail": "MT7922 周期性扫描周边 Wi-Fi 信道会引发 1~3 秒规律性跳 Ping 与短视频切换卡顿。",
                    "action_id": "wifi_tuning",
                    "action_label": "优化 Wi-Fi 防跳 Ping",
                }
            )

        if net.get("is_dfs_channel"):
            score -= 6
            ch = net.get("wlan", {}).get("channel")
            issues.append(
                {
                    "severity": "medium",
                    "title": f"当前 Wi-Fi 位于 5GHz DFS 雷达信道 (信道 {ch})",
                    "detail": "DFS 信道受雷达避让机制影响偶发降频或瞬断；如条件允许建议在路由器后台固定为 36~48 或 149~165 信道。",
                    "action_id": "wifi_tuning",
                    "action_label": "查看 Wi-Fi 优化",
                }
            )

        tcp_rsc = net.get("tcp", {}).get("rsc", "")
        if "enabled" in tcp_rsc or "启用" in tcp_rsc:
            score -= 6
            issues.append(
                {
                    "severity": "medium",
                    "title": "TCP 接收段合并 (RSC) 开启",
                    "detail": "部分无线网卡开启 RSC 会加剧包合并延迟抖动，关闭后配合 Pacing 可使流媒体缓冲更平滑。",
                    "action_id": "tcp_tuning",
                    "action_label": "TCP 低抖动调优",
                }
            )

        if not issues:
            issues.append(
                {
                    "severity": "ok",
                    "title": "全部关键音视频与网络通道均已处于最佳优化状态",
                    "detail": "PCDN 拦截、QUIC 策略、多显卡绑定与 Wi-Fi 低抖动设置均已就绪。",
                    "action_id": "",
                    "action_label": "",
                }
            )

        return {
            "is_admin": is_admin(),
            "health_score": max(0, min(100, score)),
            "dns_guard_active": dns_guard_active,
            "gpu": gpu,
            "network": net,
            "probe": probe,
            "top_processes": procs,
            "issues": issues,
        }
