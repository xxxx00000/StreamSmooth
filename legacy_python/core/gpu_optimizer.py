"""Windows 11 MPO toggle, multi-GPU dGPU binding, and browser ANGLE shortcut generator."""

from __future__ import annotations

import os
import subprocess
import winreg
from pathlib import Path
from typing import Any

from core.backup_manager import BackupManager
from core.diagnostics import DiagnosticsEngine, is_admin

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DWM_KEY = r"SOFTWARE\Microsoft\Windows\Dwm"
GPU_PREF_KEY = r"Software\Microsoft\DirectX\UserGpuPreferences"


def _read_dword(root: int, subkey: str, name: str) -> int | None:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return int(val)
    except OSError:
        return None


def _read_str(root: int, subkey: str, name: str) -> str | None:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return str(val)
    except OSError:
        return None


def set_mpo_disabled(disable: bool, backup_mgr: BackupManager) -> dict[str, Any]:
    """Enable or disable Windows 11 Multiplane Overlay (MPO) via HKLM\\SOFTWARE\\Microsoft\\Windows\\Dwm\\OverlayTestMode."""
    if not is_admin():
        return {"ok": False, "message": "关闭/恢复 Windows MPO 需要管理员权限"}

    backup_key = "win11_mpo"
    if disable:
        orig = _read_dword(winreg.HKEY_LOCAL_MACHINE, DWM_KEY, "OverlayTestMode")
        backup_mgr.save_original(backup_key, orig)
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, DWM_KEY, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, "OverlayTestMode", 0, winreg.REG_DWORD, 5)
        backup_mgr.log("INFO", "MPO_DISABLE", "已设置 OverlayTestMode=5 禁用 Win11 MPO（重启生效）")
        return {
            "ok": True,
            "message": "已禁用 Windows 11 MPO 多平面叠加（重启电脑后生效，可根治 4K 高刷弹幕/瀑布流微卡顿）",
            "requires_restart": True,
        }

    orig = backup_mgr.get_original(backup_key)
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, DWM_KEY, 0, winreg.KEY_WRITE) as key:
        if orig is None:
            try:
                winreg.DeleteValue(key, "OverlayTestMode")
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(key, "OverlayTestMode", 0, winreg.REG_DWORD, int(orig))
    backup_mgr.clear_backup(backup_key)
    backup_mgr.log("INFO", "MPO_RESTORE", "已恢复 Win11 MPO 默认设置（重启生效）")
    return {"ok": True, "message": "已恢复 Windows 11 MPO 默认设置（重启电脑后生效）", "requires_restart": True}


def bind_apps_to_dgpu(app_paths: list[str] | None, enable: bool, backup_mgr: BackupManager) -> dict[str, Any]:
    """Force browsers and video clients to run on the high-performance RTX dGPU (GpuPreference=2;)."""
    backup_key = "user_gpu_preferences"
    if enable:
        targets = app_paths or [a["path"] for a in DiagnosticsEngine().detect_video_apps()]
        if not targets:
            return {"ok": False, "message": "未检测到需要绑定的浏览器或视频客户端"}

        orig_snapshot: dict[str, str | None] = {}
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, GPU_PREF_KEY, 0, winreg.KEY_ALL_ACCESS) as key:
            for path in targets:
                norm = str(Path(path))
                orig_snapshot[norm] = _read_str(winreg.HKEY_CURRENT_USER, GPU_PREF_KEY, norm)
                winreg.SetValueEx(key, norm, 0, winreg.REG_SZ, "GpuPreference=2;")
        # Merge any newly discovered paths into existing snapshot without overwriting prior originals
        existing_backup = backup_mgr.get_original(backup_key)
        if isinstance(existing_backup, dict):
            for k, v in orig_snapshot.items():
                if k not in existing_backup:
                    existing_backup[k] = v
            backup_mgr.clear_backup(backup_key)
            backup_mgr.save_original(backup_key, existing_backup)
        else:
            backup_mgr.save_original(backup_key, orig_snapshot)

        names = "、".join(Path(p).name for p in targets)
        backup_mgr.log("INFO", "DGPU_BIND", f"已强制绑定独显: {names}")
        return {
            "ok": True,
            "message": f"已为 {len(targets)} 个应用（{names}）强制绑定高性能 RTX 独显，重启对应软件生效",
            "requires_browser_restart": True,
        }

    orig = backup_mgr.get_original(backup_key)
    if isinstance(orig, dict):
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, GPU_PREF_KEY, 0, winreg.KEY_ALL_ACCESS) as key:
            for norm, old_val in orig.items():
                if old_val is None:
                    try:
                        winreg.DeleteValue(key, norm)
                    except FileNotFoundError:
                        pass
                else:
                    winreg.SetValueEx(key, norm, 0, winreg.REG_SZ, str(old_val))
    backup_mgr.clear_backup(backup_key)
    backup_mgr.log("INFO", "DGPU_RESTORE", "已还原应用显卡首选项")
    return {"ok": True, "message": "已恢复所有影音应用的系统默认显卡调度"}


def create_optimized_browser_shortcut(
    browser_path: str,
    angle_backend: str = "d3d11on12",
    disable_quic: bool = True,
) -> dict[str, Any]:
    """Create a desktop shortcut launching the browser with ANGLE backend & QUIC flags."""
    exe = Path(browser_path)
    if not exe.exists():
        return {"ok": False, "message": f"未找到浏览器程序：{browser_path}"}

    allowed_backends = {"d3d11on12", "gl", "d3d11", "vulkan"}
    backend = angle_backend if angle_backend in allowed_backends else "d3d11on12"
    args_parts = [f"--use-angle={backend}"]
    if disable_quic:
        args_parts.append("--disable-quic")
    args_str = " ".join(args_parts)

    desktop = Path(os.path.expandvars(r"%USERPROFILE%\Desktop"))
    if not desktop.exists():
        desktop = Path.home() / "Desktop"
    label = "CentBrowser" if "centbrowser" in str(exe).lower() else exe.stem
    lnk_path = desktop / f"极速影音模式 - {label}.lnk"

    safe_lnk = str(lnk_path).replace("'", "''")
    safe_exe = str(exe).replace("'", "''")
    safe_dir = str(exe.parent).replace("'", "''")
    safe_args = args_str.replace("'", "''")

    ps = (
        f"$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut('{safe_lnk}'); "
        f"$sc.TargetPath = '{safe_exe}'; "
        f"$sc.Arguments = '{safe_args}'; "
        f"$sc.WorkingDirectory = '{safe_dir}'; "
        f"$sc.Description = 'StreamSmooth 影音优化启动模式'; "
        f"$sc.Save()"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        return {"ok": False, "message": f"创建快捷方式失败: {proc.stderr.strip()}"}
    return {
        "ok": True,
        "message": f"已在桌面生成「{lnk_path.name}」（参数：{args_str}）",
        "shortcut_path": str(lnk_path),
    }
