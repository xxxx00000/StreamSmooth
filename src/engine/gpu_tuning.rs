//! Windows 11 MPO toggle, multi-GPU dGPU binding, WebView2 upgrade sync, and browser shortcut builder.

use crate::engine::diagnostics::detect_video_apps;
use crate::platform::{ps_escape, HostPort, RegHive};
use crate::store::SnapshotStore;
use serde_json::{json, Map, Value};
use std::path::Path;

const DWM_KEY: &str = "SOFTWARE\\Microsoft\\Windows\\Dwm";
const GPU_PREF_KEY: &str = "Software\\Microsoft\\DirectX\\UserGpuPreferences";

pub fn set_mpo_disabled(host: &dyn HostPort, disable: bool, snapshots: &SnapshotStore) -> Value {
    if !host.is_admin() {
        return json!({ "ok": false, "message": "关闭/恢复 Windows MPO 需要管理员权限" });
    }
    let backup_key = "win11_mpo";
    if disable {
        let orig = host.reg_read_dword(RegHive::Hklm, DWM_KEY, "OverlayTestMode");
        snapshots.save_original(backup_key, json!(orig));
        if let Err(e) = host.reg_write_dword(RegHive::Hklm, DWM_KEY, "OverlayTestMode", 5) {
            return json!({ "ok": false, "message": format!("写入 MPO 注册表失败: {}", e) });
        }
        snapshots.log(
            "INFO",
            "MPO_DISABLE",
            "已设置 OverlayTestMode=5 禁用 Win11 MPO（重启生效）",
        );
        return json!({
            "ok": true,
            "message": "已禁用 Windows 11 MPO 多平面叠加（重启电脑后生效，可根治 4K 高刷微卡顿）",
            "requires_restart": true,
        });
    }

    let orig = snapshots.get_original(backup_key);
    match orig.and_then(|v| v.as_u64()) {
        Some(v) => {
            let _ = host.reg_write_dword(RegHive::Hklm, DWM_KEY, "OverlayTestMode", v as u32);
        }
        None => host.reg_delete_value(RegHive::Hklm, DWM_KEY, "OverlayTestMode"),
    }
    snapshots.clear_backup(Some(backup_key));
    snapshots.log("INFO", "MPO_RESTORE", "已恢复 Win11 MPO 默认设置（重启生效）");
    json!({
        "ok": true,
        "message": "已恢复 Windows 11 MPO 默认设置（重启电脑后生效）",
        "requires_restart": true,
    })
}

pub fn bind_apps_to_dgpu(
    host: &dyn HostPort,
    app_paths: Option<Vec<String>>,
    enable: bool,
    snapshots: &SnapshotStore,
) -> Value {
    let backup_key = "user_gpu_preferences";
    if enable {
        let targets = app_paths.unwrap_or_else(|| {
            detect_video_apps(host)
                .into_iter()
                .filter_map(|a| a.get("path").and_then(|v| v.as_str()).map(String::from))
                .collect()
        });
        if targets.is_empty() {
            return json!({ "ok": false, "message": "未检测到需要绑定的浏览器或视频客户端" });
        }

        let mut snapshot = Map::new();
        let mut names = Vec::new();
        for p in &targets {
            let old = host.reg_read_string(RegHive::Hkcu, GPU_PREF_KEY, p);
            snapshot.insert(p.clone(), json!(old));
            if let Err(e) =
                host.reg_write_string(RegHive::Hkcu, GPU_PREF_KEY, p, "GpuPreference=2;")
            {
                return json!({ "ok": false, "message": format!("写入显卡首选项失败: {}", e) });
            }
            if let Some(n) = Path::new(p).file_name().and_then(|s| s.to_str()) {
                names.push(n.to_string());
            }
        }

        if let Some(Value::Object(mut existing)) = snapshots.get_original(backup_key) {
            for (k, v) in snapshot {
                existing.entry(k).or_insert(v);
            }
            snapshots.clear_backup(Some(backup_key));
            snapshots.save_original(backup_key, Value::Object(existing));
        } else {
            snapshots.save_original(backup_key, Value::Object(snapshot));
        }

        let joined = names.join("、");
        snapshots.log("INFO", "DGPU_BIND", &format!("已强制绑定独显: {}", joined));
        return json!({
            "ok": true,
            "message": format!("已为 {} 个应用（{}）强制绑定高性能独显，重启对应软件生效", targets.len(), joined),
            "requires_browser_restart": true,
        });
    }

    if let Some(Value::Object(orig)) = snapshots.get_original(backup_key) {
        for (path, old_val) in orig {
            match old_val.as_str() {
                Some(s) => {
                    let _ = host.reg_write_string(RegHive::Hkcu, GPU_PREF_KEY, &path, s);
                }
                None => host.reg_delete_value(RegHive::Hkcu, GPU_PREF_KEY, &path),
            }
        }
    }
    snapshots.clear_backup(Some(backup_key));
    snapshots.log("INFO", "DGPU_RESTORE", "已还原应用显卡首选项");
    json!({
        "ok": true,
        "message": "已恢复所有影音应用的系统默认显卡调度",
    })
}

pub fn sync_dgpu_for_upgraded_apps(
    host: &dyn HostPort,
    apps: &[Value],
    snapshots: &SnapshotStore,
) -> (bool, usize) {
    let entries = host.reg_enum_string_values(RegHive::Hkcu, GPU_PREF_KEY);
    let active = snapshots.has_backup("user_gpu_preferences")
        || entries.iter().any(|(k, v)| {
            k.to_lowercase().contains("msedgewebview2.exe") && v.contains("GpuPreference=2")
        });
    if !active {
        return (false, 0);
    }

    let mut refreshed = false;
    let has_unbound = apps
        .iter()
        .any(|a| !a.get("dgpu_bound").and_then(|v| v.as_bool()).unwrap_or(false));
    if has_unbound {
        let paths: Vec<String> = apps
            .iter()
            .filter_map(|a| a.get("path").and_then(|v| v.as_str()).map(String::from))
            .collect();
        let res = bind_apps_to_dgpu(host, Some(paths), true, snapshots);
        refreshed = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if refreshed {
            snapshots.log(
                "INFO",
                "AUTO_SYNC_DGPU",
                "检测到新版 WebView2 / 影音应用未绑定独显，已自动补绑高性能独显",
            );
        }
    }

    let mut pruned = 0usize;
    for (k, _) in entries {
        if k.to_lowercase().contains("msedgewebview2.exe") && !host.path_exists(&k) {
            host.reg_delete_value(RegHive::Hkcu, GPU_PREF_KEY, &k);
            pruned += 1;
        }
    }
    if pruned > 0 {
        snapshots.log(
            "INFO",
            "AUTO_PRUNE_DGPU",
            &format!("已清理 {} 条失效的旧版本 WebView2 独显绑定记录", pruned),
        );
    }
    (refreshed, pruned)
}

pub fn create_optimized_browser_shortcut(
    host: &dyn HostPort,
    browser_path: &str,
    angle_backend: &str,
    disable_quic: bool,
) -> Value {
    if !host.path_exists(browser_path) {
        return json!({ "ok": false, "message": format!("未找到浏览器程序：{}", browser_path) });
    }
    let exe = Path::new(browser_path);
    let backend = match angle_backend {
        "d3d11on12" | "gl" | "d3d11" | "vulkan" => angle_backend,
        _ => "d3d11on12",
    };
    let mut args = format!("--use-angle={}", backend);
    if disable_quic {
        args.push_str(" --disable-quic");
    }

    let desktop = host
        .env_var("USERPROFILE")
        .map(|p| Path::new(&p).join("Desktop"))
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    let label = if browser_path.to_lowercase().contains("centbrowser") {
        "CentBrowser"
    } else {
        exe.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Browser")
    };
    let lnk_name = format!("极速影音模式 - {}.lnk", label);
    let lnk_path = desktop.join(&lnk_name);
    let parent_dir = exe
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let ps = format!(
        "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut('{}'); $sc.TargetPath = '{}'; $sc.Arguments = '{}'; $sc.WorkingDirectory = '{}'; $sc.Description = 'StreamSmooth 影音优化启动模式'; $sc.Save()",
        ps_escape(&lnk_path.to_string_lossy()),
        ps_escape(browser_path),
        ps_escape(&args),
        ps_escape(&parent_dir)
    );
    let (rc, _, err) = host.run_ps(&ps);
    if rc != 0 {
        return json!({ "ok": false, "message": format!("创建快捷方式失败: {}", err) });
    }
    json!({
        "ok": true,
        "message": format!("已在桌面生成「{}」（参数：{}）", lnk_name, args),
        "shortcut_path": lnk_path.to_string_lossy(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake_host::FakeHost;
    use std::fs;

    #[test]
    fn syncs_upgraded_webview2_dgpu_and_prunes_dead_entries() {
        let dir = std::env::temp_dir().join(format!("ss_v3_gpu_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = SnapshotStore::new(Some(&dir));
        let host = FakeHost::new(true);

        let old_p = "c:\\program files (x86)\\microsoft\\edgewebview\\application\\159.0.4402.55\\msedgewebview2.exe";
        let new_p = "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\159.0.4402.100\\msedgewebview2.exe";
        host.reg_write_string(RegHive::Hkcu, GPU_PREF_KEY, old_p, "GpuPreference=2;")
            .unwrap();
        host.add_file(new_p);

        let apps = vec![json!({
            "name": "Edge WebView2",
            "path": new_p,
            "dgpu_bound": false,
        })];
        let (refreshed, pruned) = sync_dgpu_for_upgraded_apps(&host, &apps, &store);
        assert!(refreshed);
        assert_eq!(pruned, 1);
        assert_eq!(
            host.reg_read_string(RegHive::Hkcu, GPU_PREF_KEY, new_p),
            Some("GpuPreference=2;".to_string())
        );
        assert_eq!(
            host.reg_read_string(RegHive::Hkcu, GPU_PREF_KEY, old_p),
            None
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
