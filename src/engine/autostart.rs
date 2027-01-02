//! Windows logon auto-start manager (silent elevated Task Scheduler + HKCU Run fallback).

use crate::platform::{xml_escape, HostPort, RegHive};
use crate::store::SnapshotStore;
use serde_json::{json, Value};
use std::fs;

pub const TASK_NAME: &str = "StreamSmoothAutoStart";
const RUN_REG_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE_NAME: &str = "StreamSmooth";

pub fn build_launch_command(
    host: &dyn HostPort,
    minimized: bool,
    autostart_flag: bool,
) -> (String, String) {
    let exe = host.current_exe();
    let mut flags = Vec::new();
    if minimized {
        flags.push("--minimized");
    }
    if autostart_flag {
        flags.push("--autostart");
    }
    (exe, flags.join(" "))
}

fn build_task_xml(host: &dyn HostPort, executable: &str, arguments: &str) -> String {
    let user = host.env_var("USERNAME").unwrap_or_default();
    let domain = host.env_var("USERDOMAIN").unwrap_or_default();
    let full_user = if !domain.is_empty() && !user.is_empty() {
        format!("{}\\{}", domain, user)
    } else {
        user
    };
    let user_xml = if !full_user.is_empty() {
        format!("<UserId>{}</UserId>", xml_escape(&full_user))
    } else {
        String::new()
    };
    let args_xml = if !arguments.is_empty() {
        format!("\n      <Arguments>{}</Arguments>", xml_escape(arguments))
    } else {
        String::new()
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>StreamSmooth silent elevated startup for PCDN DNS Guard</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      {}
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
      <Command>{}</Command>{}
    </Exec>
  </Actions>
</Task>"#,
        user_xml,
        xml_escape(executable),
        args_xml
    )
}

fn write_utf16le_bom(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    let mut bytes = Vec::with_capacity(2 + content.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in content.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(path, bytes)
}

pub fn get_autostart_status(host: &dyn HostPort) -> Value {
    let (rc, out, _) = host.run_cmd("schtasks", &["/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"]);
    if rc == 0 && !out.is_empty() {
        let mut cmd_line = String::new();
        for line in out.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_lowercase();
                if kl.contains("task to run") || kl.contains("要运行的任务") {
                    cmd_line = v.trim().to_string();
                    break;
                }
            }
        }
        return json!({
            "enabled": true,
            "mode": "task_scheduler_admin",
            "command": if cmd_line.is_empty() { TASK_NAME } else { &cmd_line },
        });
    }

    if let Some(run_val) = host.reg_read_string(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME) {
        return json!({
            "enabled": true,
            "mode": "registry_user",
            "command": run_val,
        });
    }

    json!({
        "enabled": false,
        "mode": "disabled",
        "command": "",
    })
}

pub fn set_autostart(
    host: &dyn HostPort,
    enable: bool,
    start_minimized: bool,
    snapshots: &SnapshotStore,
) -> Value {
    if !enable {
        let _ = host.run_cmd("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"]);
        host.reg_delete_value(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME);
        snapshots.log(
            "INFO",
            "AUTOSTART_DISABLE",
            "已关闭开机自启（已清理任务计划与注册表 Run 项）",
        );
        return json!({
            "ok": true,
            "mode": "disabled",
            "enabled": false,
            "message": "已关闭开机自启",
            "status": get_autostart_status(host),
        });
    }

    let (exe, args) = build_launch_command(host, start_minimized, true);
    if host.is_admin() {
        let xml = build_task_xml(host, &exe, &args);
        let tmp_path = std::env::temp_dir().join(format!("ss_autostart_{}.xml", std::process::id()));
        if let Err(e) = write_utf16le_bom(&tmp_path, &xml) {
            return json!({
                "ok": false,
                "mode": "disabled",
                "enabled": false,
                "message": format!("写入临时任务 XML 失败: {}", e),
                "status": get_autostart_status(host),
            });
        }
        let tmp_str = tmp_path.to_string_lossy().into_owned();
        let (rc, out, err) =
            host.run_cmd("schtasks", &["/Create", "/TN", TASK_NAME, "/XML", &tmp_str, "/F"]);
        let _ = fs::remove_file(&tmp_path);
        if rc != 0 {
            return json!({
                "ok": false,
                "mode": "disabled",
                "enabled": false,
                "message": format!("创建高权限开机任务失败: {}", if err.is_empty() { out } else { err }),
                "status": get_autostart_status(host),
            });
        }
        host.reg_delete_value(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME);
        snapshots.log(
            "INFO",
            "AUTOSTART_TASK_ON",
            &format!("已启用高权限开机自启: {} {}", exe, args),
        );
        return json!({
            "ok": true,
            "mode": "task_scheduler_admin",
            "enabled": true,
            "message": "已开启高权限开机自启（登录时零 UAC 弹窗静默运行，可自动拉起 Smart DNS）",
            "status": get_autostart_status(host),
        });
    }

    let _ = host.run_cmd("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"]);
    let full_cmd = if args.is_empty() {
        format!("\"{}\"", exe)
    } else {
        format!("\"{}\" {}", exe, args)
    };
    if let Err(e) = host.reg_write_string(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME, &full_cmd) {
        return json!({
            "ok": false,
            "mode": "disabled",
            "enabled": false,
            "message": format!("写入开机自启注册表失败: {}", e),
            "status": get_autostart_status(host),
        });
    }
    snapshots.log(
        "INFO",
        "AUTOSTART_REG_ON",
        &format!("已启用标准权限开机自启: {}", full_cmd),
    );
    json!({
        "ok": true,
        "mode": "registry_user",
        "enabled": true,
        "message": "已开启标准权限开机自启（如需开机自动启用 Smart DNS 守护，请提权后重新开启）",
        "status": get_autostart_status(host),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake_host::FakeHost;

    #[test]
    fn autostart_switches_cleanly_between_task_and_hkcu_run() {
        let dir = std::env::temp_dir().join(format!("ss_v3_auto_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = SnapshotStore::new(Some(&dir));

        let user_host = FakeHost::new(false);
        user_host.set_cmd_default("schtasks /Query", 1, "", "not found");
        let r_user = set_autostart(&user_host, true, true, &store);
        assert_eq!(r_user["mode"], json!("registry_user"));
        assert!(user_host
            .reg_read_string(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME)
            .unwrap()
            .contains("--minimized --autostart"));

        let admin_host = FakeHost::new(true);
        admin_host
            .reg_write_string(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME, "old")
            .unwrap();
        admin_host.set_cmd_default("schtasks /Query", 0, "Task To Run: C:\\Apps\\StreamSmooth.exe", "");
        let r_admin = set_autostart(&admin_host, true, true, &store);
        assert_eq!(r_admin["mode"], json!("task_scheduler_admin"));
        assert_eq!(
            admin_host.reg_read_string(RegHive::Hkcu, RUN_REG_PATH, RUN_VALUE_NAME),
            None
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
