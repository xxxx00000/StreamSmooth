"""Windows logon auto-start manager (silent elevated Task Scheduler + HKCU Run fallback)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import winreg
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from core.backup_manager import BackupManager
from core.diagnostics import is_admin

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TASK_NAME = "StreamSmoothAutoStart"
RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "StreamSmooth"


def _run_cmd(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    return (
        proc.returncode,
        proc.stdout.decode("mbcs", errors="replace").strip(),
        proc.stderr.decode("mbcs", errors="replace").strip(),
    )


def build_launch_command(minimized: bool = True, autostart_flag: bool = True) -> tuple[str, str]:
    """Return (executable, arguments) suitable for Task Scheduler or HKCU Run."""
    flags: list[str] = []
    if minimized:
        flags.append("--minimized")
    if autostart_flag:
        flags.append("--autostart")
    flag_str = " ".join(flags)

    if getattr(sys, "frozen", False):
        return sys.executable, flag_str

    py_exe = Path(sys.executable)
    pythonw = py_exe.with_name("pythonw.exe")
    exe = str(pythonw if pythonw.exists() else py_exe)
    main_py = Path(__file__).resolve().parent.parent / "main.py"
    args = f'"{main_py}"' + (f" {flag_str}" if flag_str else "")
    return exe, args


def _read_hkcu_run() -> str | None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, RUN_VALUE_NAME)
            return str(val)
    except OSError:
        return None


def _delete_hkcu_run() -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUN_VALUE_NAME)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _build_task_xml(executable: str, arguments: str) -> str:
    user_id = os.environ.get("USERNAME", "")
    domain = os.environ.get("USERDOMAIN", "")
    full_user = f"{domain}\\{user_id}" if domain and user_id else user_id
    cmd_xml = escape(executable)
    args_xml = f"\n      <Arguments>{escape(arguments)}</Arguments>" if arguments else ""
    user_xml = f"<UserId>{escape(full_user)}</UserId>" if full_user else ""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>StreamSmooth silent elevated startup for PCDN DNS Guard</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      {user_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd_xml}</Command>{args_xml}
    </Exec>
  </Actions>
</Task>"""


def get_autostart_status() -> dict[str, Any]:
    """Inspect Task Scheduler and HKCU Run without altering OS state."""
    rc, out, _ = _run_cmd(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"])
    if rc == 0 and out:
        cmd_line = ""
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if "task to run" in kl or "要运行的任务" in kl:
                    cmd_line = v.strip()
                    break
        return {
            "enabled": True,
            "mode": "task_scheduler_admin",
            "command": cmd_line or TASK_NAME,
        }

    run_val = _read_hkcu_run()
    if run_val:
        return {
            "enabled": True,
            "mode": "registry_user",
            "command": run_val,
        }

    return {
        "enabled": False,
        "mode": "disabled",
        "command": "",
    }


def set_autostart(enable: bool, start_minimized: bool, backup_mgr: BackupManager) -> dict[str, Any]:
    """Enable or disable Windows logon auto-start cleanly without duplicate entries."""
    if not enable:
        _run_cmd(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
        _delete_hkcu_run()
        backup_mgr.log("INFO", "AUTOSTART_DISABLE", "已关闭开机自启（已清理任务计划与注册表 Run 项）")
        return {
            "ok": True,
            "mode": "disabled",
            "enabled": False,
            "message": "已关闭开机自启",
            "status": get_autostart_status(),
        }

    exe, args = build_launch_command(minimized=start_minimized, autostart_flag=True)

    if is_admin():
        xml_content = _build_task_xml(exe, args)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".xml", encoding="utf-16", delete=False
        ) as tmp:
            tmp.write(xml_content)
            tmp_path = tmp.name
        try:
            rc, out, err = _run_cmd(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", tmp_path, "/F"])
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        if rc != 0:
            return {
                "ok": False,
                "mode": "disabled",
                "enabled": False,
                "message": f"创建高权限开机任务失败: {err or out}",
                "status": get_autostart_status(),
            }

        _delete_hkcu_run()
        backup_mgr.log("INFO", "AUTOSTART_TASK_ON", f"已启用高权限开机自启: {exe} {args}")
        return {
            "ok": True,
            "mode": "task_scheduler_admin",
            "enabled": True,
            "message": "已开启高权限开机自启（登录时零 UAC 弹窗静默运行，可自动拉起 Smart DNS）",
            "status": get_autostart_status(),
        }

    # Standard user fallback via HKCU Run
    _run_cmd(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    full_cmd = f'"{exe}" {args}'.strip() if args else f'"{exe}"'
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, RUN_VALUE_NAME, 0, winreg.REG_SZ, full_cmd)

    backup_mgr.log("INFO", "AUTOSTART_REG_ON", f"已启用标准权限开机自启: {full_cmd}")
    return {
        "ok": True,
        "mode": "registry_user",
        "enabled": True,
        "message": "已开启标准权限开机自启（如需开机自动启用 Smart DNS 守护，请提权后重新开启）",
        "status": get_autostart_status(),
    }
