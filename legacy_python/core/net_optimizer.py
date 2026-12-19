"""Network protocol stack, browser QUIC policy, Wi-Fi jitter, and Clash rule optimizers."""

from __future__ import annotations

import json
import subprocess
import winreg
from pathlib import Path
from typing import Any

from core.backup_manager import BackupManager
from core.diagnostics import DiagnosticsEngine, is_admin

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
FW_IPV6_RULE_PREFIX = "StreamSmooth IPv6 Block - "
VIDEO_CLIENT_FILENAMES: tuple[str, ...] = (
    "mydouyin.exe",
    "douyin.exe",
    "msedgewebview2.exe",
    "bilibili.exe",
    "哔哩哔哩.exe",
)

QUIC_POLICY_KEYS: tuple[tuple[str, str], ...] = (
    ("Chrome/CentBrowser", r"SOFTWARE\Policies\Google\Chrome"),
    ("Microsoft Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
)


def _decode_console_bytes(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("mbcs", errors="replace")


def _run_cmd(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    out = _decode_console_bytes(proc.stdout).strip()
    err = _decode_console_bytes(proc.stderr).strip()
    return proc.returncode, out, err


def _read_dword(root: int, subkey: str, name: str) -> int | None:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return int(val)
    except OSError:
        return None


def _write_dword(root: int, subkey: str, name: str, value: int) -> None:
    with winreg.CreateKeyEx(root, subkey, 0, winreg.KEY_WRITE) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def _delete_reg_value(root: int, subkey: str, name: str) -> None:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
    except FileNotFoundError:
        pass


def set_browser_quic(disable: bool, backup_mgr: BackupManager) -> dict[str, Any]:
    """Disable or restore Chromium QuicAllowed policy for Chrome/CentBrowser and Edge."""
    if not is_admin():
        return {"ok": False, "message": "修改浏览器系统策略需要管理员权限，请点击顶部「以管理员身份重启」"}

    backup_key = "browser_quic_policy"
    if disable:
        orig_state = {
            path: _read_dword(winreg.HKEY_LOCAL_MACHINE, path, "QuicAllowed")
            for _, path in QUIC_POLICY_KEYS
        }
        backup_mgr.save_original(backup_key, orig_state)
        for _, path in QUIC_POLICY_KEYS:
            _write_dword(winreg.HKEY_LOCAL_MACHINE, path, "QuicAllowed", 0)
        backup_mgr.log("INFO", "QUIC_DISABLE", "已通过策略禁用 Chrome/CentBrowser 与 Edge 的 QUIC/HTTP3")
        return {
            "ok": True,
            "message": "已禁用 Chrome/CentBrowser 与 Edge 的 QUIC (UDP 443)，重启浏览器后强制走稳定 TCP HTTP/2",
            "requires_browser_restart": True,
        }

    orig = backup_mgr.get_original(backup_key)
    for _, path in QUIC_POLICY_KEYS:
        orig_val = orig.get(path) if isinstance(orig, dict) else None
        if orig_val is None:
            _delete_reg_value(winreg.HKEY_LOCAL_MACHINE, path, "QuicAllowed")
        else:
            _write_dword(winreg.HKEY_LOCAL_MACHINE, path, "QuicAllowed", int(orig_val))
    backup_mgr.clear_backup(backup_key)
    backup_mgr.log("INFO", "QUIC_RESTORE", "已恢复浏览器 QUIC/HTTP3 默认策略")
    return {"ok": True, "message": "已恢复浏览器 QUIC 默认策略", "requires_browser_restart": True}


def set_tcp_low_jitter(enable: bool, backup_mgr: BackupManager) -> dict[str, Any]:
    """Tune Windows TCP global parameters (disable RSC, enable Pacing) to reduce Wi-Fi video jitter."""
    if not is_admin():
        return {"ok": False, "message": "调整系统 TCP 协议栈需要管理员权限"}

    backup_key = "tcp_global_params"
    diag = DiagnosticsEngine()
    if enable:
        current = diag.get_network_status().get("tcp", {})
        backup_mgr.save_original(
            backup_key,
            {
                "rsc": "disabled" if "disabled" in current.get("rsc", "") or "禁用" in current.get("rsc", "") else "enabled",
                "pacing": "always" if "always" in current.get("pacing", "") else "off",
            },
        )
        notes: list[str] = []
        rc1, _, err1 = _run_cmd(["netsh", "int", "tcp", "set", "global", "rsc=disabled"])
        notes.append("RSC=已禁用" if rc1 == 0 else f"RSC设置跳过({err1 or rc1})")
        rc2, _, err2 = _run_cmd(["netsh", "int", "tcp", "set", "global", "pacingprofile=always"])
        notes.append("Pacing=always" if rc2 == 0 else f"Pacing跳过({err2 or rc2})")
        detail = "，".join(notes)
        backup_mgr.log("INFO", "TCP_TUNING_ON", detail)
        return {"ok": rc1 == 0 or rc2 == 0, "message": f"TCP 低抖动调优已应用：{detail}"}

    orig = backup_mgr.get_original(backup_key) or {"rsc": "enabled", "pacing": "off"}
    rsc_val = orig.get("rsc", "enabled")
    pacing_val = orig.get("pacing", "off")
    _run_cmd(["netsh", "int", "tcp", "set", "global", f"rsc={rsc_val}"])
    _run_cmd(["netsh", "int", "tcp", "set", "global", f"pacingprofile={pacing_val}"])
    backup_mgr.clear_backup(backup_key)
    backup_mgr.log("INFO", "TCP_TUNING_RESTORE", f"已还原 TCP 参数 (rsc={rsc_val}, pacing={pacing_val})")
    return {"ok": True, "message": f"已恢复 TCP 原始设置 (RSC={rsc_val}, Pacing={pacing_val})"}


def set_wlan_background_scan(disable: bool, interface_name: str, backup_mgr: BackupManager) -> dict[str, Any]:
    """Disable or re-enable Windows WLAN autoconfig periodic background scanning (stops MT7922 jump-ping)."""
    if not is_admin():
        return {"ok": False, "message": "调整 WLAN 后台扫频需要管理员权限"}
    if not interface_name:
        return {"ok": False, "message": "未检测到活动的无线网卡接口"}

    backup_key = "wlan_autoconfig"
    if disable:
        backup_mgr.save_original(backup_key, {"interface": interface_name, "enabled": True})
        rc, out, err = _run_cmd(["netsh", "wlan", "set", "autoconfig", "enabled=no", f"interface={interface_name}"])
        if rc != 0:
            return {"ok": False, "message": f"关闭后台扫频失败: {err or out}"}
        backup_mgr.log("INFO", "WLAN_SCAN_OFF", f"已关闭 {interface_name} 周期后台扫描")
        return {
            "ok": True,
            "message": f"已关闭 {interface_name} 周期后台扫频（可消除 MT7922 跳 Ping；如需切换其他 Wi-Fi，点此恢复即可）",
        }

    orig = backup_mgr.get_original(backup_key)
    target_iface = orig.get("interface", interface_name) if isinstance(orig, dict) else interface_name
    rc, out, err = _run_cmd(["netsh", "wlan", "set", "autoconfig", "enabled=yes", f"interface={target_iface}"])
    backup_mgr.clear_backup(backup_key)
    if rc != 0:
        return {"ok": False, "message": f"恢复后台扫频失败: {err or out}"}
    backup_mgr.log("INFO", "WLAN_SCAN_ON", f"已恢复 {target_iface} WLAN 自动配置扫描")
    return {"ok": True, "message": f"已恢复 {target_iface} WLAN 后台扫描"}


def set_wlan_power_saving(disable_saving: bool, backup_mgr: BackupManager) -> dict[str, Any]:
    """Set AC power profile Wi-Fi adapter mode to Maximum Performance (0) or restore."""
    sub = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1"
    setting = "12bbebe6-58d6-4636-95bb-3217ef867c1a"
    backup_key = "wlan_power_ac"

    if disable_saving:
        diag = DiagnosticsEngine()
        orig_idx = diag.get_network_status().get("wifi_ac_power_index")
        backup_mgr.save_original(backup_key, 0 if orig_idx is None else int(orig_idx))
        rc1, _, err1 = _run_cmd(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", sub, setting, "0"])
        rc2, _, err2 = _run_cmd(["powercfg", "/setactive", "SCHEME_CURRENT"])
        if rc1 != 0 or rc2 != 0:
            return {"ok": False, "message": f"设置无线网卡电源模式失败: {err1 or err2}"}
        backup_mgr.log("INFO", "WLAN_POWER_MAX", "已将无线适配器交流电源策略设为最高性能")
        return {"ok": True, "message": "已将无线网卡交流电源策略锁定为「最高性能」（防止休眠降频断流）"}

    orig = backup_mgr.get_original(backup_key)
    val = str(0 if orig is None else int(orig))
    _run_cmd(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", sub, setting, val])
    _run_cmd(["powercfg", "/setactive", "SCHEME_CURRENT"])
    backup_mgr.clear_backup(backup_key)
    backup_mgr.log("INFO", "WLAN_POWER_RESTORE", f"已还原无线电源策略索引={val}")
    return {"ok": True, "message": "已还原无线网卡电源策略"}


def select_video_client_paths(video_apps: list[dict[str, Any]]) -> list[str]:
    """Select video client and WebView2 executable paths while excluding general browsers."""
    selected: list[str] = []
    seen: set[str] = set()
    for app in video_apps:
        raw_path = str(app.get("path") or "").strip()
        if not raw_path:
            continue
        norm = str(Path(raw_path))
        fname = Path(norm).name.lower()
        key = norm.lower()
        if fname in VIDEO_CLIENT_FILENAMES and key not in seen:
            seen.add(key)
            selected.append(norm)
    return selected


def _run_ps_utf8(script: str, timeout: int = 15) -> tuple[int, str, str]:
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
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def get_video_ipv6_firewall_status() -> dict[str, Any]:
    """Read-only check for active StreamSmooth outbound IPv6 block rules."""
    ps = (
        f"$rules = @(Get-NetFirewallRule -DisplayName '{FW_IPV6_RULE_PREFIX}*' -ErrorAction SilentlyContinue "
        "| Where-Object { $_.Enabled -eq 'True' } | Select-Object -ExpandProperty DisplayName); "
        "@{ count = $rules.Count; rules = $rules } | ConvertTo-Json -Compress"
    )
    rc, out, _ = _run_ps_utf8(ps)
    if rc != 0 or not out:
        return {"enabled": False, "rule_count": 0, "rules": []}
    try:
        data = json.loads(out)
        rules = data.get("rules") or []
        if isinstance(rules, str):
            rules = [rules]
        cnt = int(data.get("count") or len(rules))
        return {"enabled": cnt > 0, "rule_count": cnt, "rules": rules}
    except (json.JSONDecodeError, ValueError, TypeError):
        return {"enabled": False, "rule_count": 0, "rules": []}


def set_video_apps_block_ipv6(
    enable: bool,
    backup_mgr: BackupManager,
    app_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Create or remove Windows Firewall outbound ::/0 block rules for video clients only."""
    if not is_admin():
        return {"ok": False, "message": "配置防火墙拦截规则需要管理员权限，请点击顶部「提权重启」"}

    backup_key = "fw_block_video_ipv6"
    clear_cmd = (
        f"Get-NetFirewallRule -DisplayName '{FW_IPV6_RULE_PREFIX}*' -ErrorAction SilentlyContinue "
        "| Remove-NetFirewallRule -ErrorAction SilentlyContinue"
    )

    if not enable:
        _run_ps_utf8(clear_cmd)
        backup_mgr.clear_backup(backup_key)
        backup_mgr.log("INFO", "FW_VIDEO_IPV6_BLOCK_OFF", "已移除影音软件防火墙 IPv6 出站拦截规则")
        return {"ok": True, "message": "已移除影音软件防火墙 IPv6 拦截规则"}

    targets = (
        [str(Path(p)) for p in app_paths if p]
        if app_paths is not None
        else select_video_client_paths(DiagnosticsEngine().detect_video_apps())
    )
    if not targets:
        return {"ok": False, "message": "未检测到 MyDouyin / WebView2 / B站客户端路径"}

    backup_mgr.save_original(backup_key, {"rules_prefix": FW_IPV6_RULE_PREFIX})

    cmds = [clear_cmd]
    names: list[str] = []
    for path in targets:
        p = Path(path)
        stem = p.stem
        names.append(p.name)
        rule_name = f"{FW_IPV6_RULE_PREFIX}{stem}".replace("'", "''")
        safe_path = str(p).replace("'", "''")
        cmds.append(
            f"New-NetFirewallRule -DisplayName '{rule_name}' -Direction Outbound -Action Block "
            f"-Program '{safe_path}' -RemoteAddress '2000::/3' -Profile Any -Enabled True -ErrorAction Stop | Out-Null"
        )

    rc, out, err = _run_ps_utf8("; ".join(cmds), timeout=20)
    if rc != 0:
        return {"ok": False, "message": f"创建防火墙规则失败: {err or out}"}

    joined = "、".join(names)
    backup_mgr.log("INFO", "FW_VIDEO_IPV6_BLOCK_ON", f"已为 {joined} 启用防火墙 IPv6 出站拦截")
    return {
        "ok": True,
        "message": f"已为 {len(targets)} 个影音组件（{joined}）启用防火墙级 IPv6 出站拦截，强制走本地 IPv4 商业 CDN（不影响其他软件 IPv6）",
    }


def generate_clash_pcdn_rules() -> str:
    """Return Clash Verge Rev / Mihomo prepend-rules YAML snippet for PCDN blocking."""
    return """# StreamSmooth — Clash Verge Rev 全局扩充规则 (Script / YAML prepend-rules)
# 使用方法：Clash Verge -> 订阅 -> 右键当前配置 -> 编辑规则 / 全局扩充脚本中置入以下规则
rules:
  # B站 MCDN / PCDN 节点拦截（强制回退阿里云/腾讯云/华为云商业CDN）
  - DOMAIN-SUFFIX,mcdn.bilivideo.cn,REJECT
  - DOMAIN-SUFFIX,mcdn.bilivideo.com,REJECT
  - DOMAIN-SUFFIX,szbdyd.com,REJECT
  - DOMAIN-SUFFIX,pcdn.bilivideo.cn,REJECT
  - DOMAIN-SUFFIX,pcdn.bilivideo.com,REJECT
  - DOMAIN-REGEX,.*(pcdn|mcdn|xy\\d+x).*\\.(bilivideo|biliapi)\\.(cn|com|net),REJECT
  # 抖音 / 头条系 P2P 边缘节点拦截
  - DOMAIN-SUFFIX,p2p.douyucdn.cn,REJECT
  - DOMAIN,pull-hs-f5-hot.flive.douyincdn.com,REJECT
  - DOMAIN-REGEX,.*pcdn.*\\.(douyincdn|bytefcdn)\\.com,REJECT
  # 放行 B站 / 抖音官方直连商业 CDN（不走代理耗流量）
  - DOMAIN-SUFFIX,bilivideo.com,DIRECT
  - DOMAIN-SUFFIX,bilivideo.cn,DIRECT
  - DOMAIN-SUFFIX,hdslb.com,DIRECT
  - DOMAIN-SUFFIX,douyinvod.com,DIRECT
  - DOMAIN-SUFFIX,douyincdn.com,DIRECT
"""
