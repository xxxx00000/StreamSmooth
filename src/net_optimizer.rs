//! Network protocol stack, browser QUIC policy, firewall IPv6 block, Wi-Fi jitter, and Clash rules.

use crate::backup::BackupManager;
use crate::diagnostics::{detect_video_apps, get_network_status, is_wlan_connected_with_gateway, parse_wlan_connected_state};
use crate::util::{
    is_admin, ps_escape, reg_delete_value, reg_read_dword, reg_write_dword, run_cmd, run_ps,
    run_ps_json,
};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;

pub const FW_IPV6_RULE_PREFIX: &str = "StreamSmooth IPv6 Block - ";
pub const VIDEO_CLIENT_FILENAMES: &[&str] = &[
    "mydouyin.exe",
    "douyin.exe",
    "msedgewebview2.exe",
    "bilibili.exe",
    "哔哩哔哩.exe",
];

const QUIC_POLICY_KEYS: &[&str] = &[
    "SOFTWARE\\Policies\\Google\\Chrome",
    "SOFTWARE\\Policies\\Microsoft\\Edge",
];

pub fn set_browser_quic(disable: bool, backup_mgr: &BackupManager) -> Value {
    if !is_admin() {
        return json!({
            "ok": false,
            "message": "修改浏览器系统策略需要管理员权限，请点击顶部「以管理员身份重启」",
        });
    }
    let backup_key = "browser_quic_policy";
    if disable {
        let mut orig = Map::new();
        for path in QUIC_POLICY_KEYS {
            let v = reg_read_dword(HKEY_LOCAL_MACHINE, path, "QuicAllowed");
            orig.insert((*path).to_string(), json!(v));
        }
        backup_mgr.save_original(backup_key, Value::Object(orig));
        for path in QUIC_POLICY_KEYS {
            if let Err(e) = reg_write_dword(HKEY_LOCAL_MACHINE, path, "QuicAllowed", 0) {
                return json!({ "ok": false, "message": format!("写入 QUIC 策略失败: {}", e) });
            }
        }
        backup_mgr.log(
            "INFO",
            "QUIC_DISABLE",
            "已通过策略禁用 Chrome/CentBrowser 与 Edge 的 QUIC/HTTP3",
        );
        return json!({
            "ok": true,
            "message": "已禁用 Chrome/CentBrowser 与 Edge 的 QUIC (UDP 443)，重启浏览器后强制走稳定 TCP HTTP/2",
            "requires_browser_restart": true,
        });
    }

    let orig = backup_mgr.get_original(backup_key);
    for path in QUIC_POLICY_KEYS {
        let orig_val = orig
            .as_ref()
            .and_then(|v| v.as_object())
            .and_then(|m| m.get(*path))
            .and_then(|v| v.as_u64());
        match orig_val {
            Some(v) => {
                let _ = reg_write_dword(HKEY_LOCAL_MACHINE, path, "QuicAllowed", v as u32);
            }
            None => reg_delete_value(HKEY_LOCAL_MACHINE, path, "QuicAllowed"),
        }
    }
    backup_mgr.clear_backup(Some(backup_key));
    backup_mgr.log("INFO", "QUIC_RESTORE", "已恢复浏览器 QUIC/HTTP3 默认策略");
    json!({
        "ok": true,
        "message": "已恢复浏览器 QUIC 默认策略",
        "requires_browser_restart": true,
    })
}

pub fn set_tcp_low_jitter(enable: bool, backup_mgr: &BackupManager) -> Value {
    if !is_admin() {
        return json!({ "ok": false, "message": "调整系统 TCP 协议栈需要管理员权限" });
    }
    let backup_key = "tcp_global_params";
    if enable {
        let current = get_network_status();
        let rsc = current
            .get("tcp")
            .and_then(|t| t.get("rsc"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let pacing = current
            .get("tcp")
            .and_then(|t| t.get("pacing"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let orig_rsc = if rsc.contains("disabled") || rsc.contains("禁用") {
            "disabled"
        } else {
            "enabled"
        };
        let orig_pacing = if pacing.contains("always") {
            "always"
        } else {
            "off"
        };
        backup_mgr.save_original(
            backup_key,
            json!({ "rsc": orig_rsc, "pacing": orig_pacing }),
        );
        let (rc1, _, err1) = run_cmd("netsh", &["int", "tcp", "set", "global", "rsc=disabled"]);
        let note1 = if rc1 == 0 {
            "RSC=已禁用".to_string()
        } else {
            format!("RSC设置跳过({})", if err1.is_empty() { rc1.to_string() } else { err1 })
        };
        let (rc2, _, err2) =
            run_cmd("netsh", &["int", "tcp", "set", "global", "pacingprofile=always"]);
        let note2 = if rc2 == 0 {
            "Pacing=always".to_string()
        } else {
            format!("Pacing跳过({})", if err2.is_empty() { rc2.to_string() } else { err2 })
        };
        let detail = format!("{}，{}", note1, note2);
        backup_mgr.log("INFO", "TCP_TUNING_ON", &detail);
        return json!({
            "ok": rc1 == 0 || rc2 == 0,
            "message": format!("TCP 低抖动调优已应用：{}", detail),
        });
    }

    let orig = backup_mgr.get_original(backup_key);
    let rsc_val = orig
        .as_ref()
        .and_then(|v| v.get("rsc"))
        .and_then(|v| v.as_str())
        .unwrap_or("enabled")
        .to_string();
    let pacing_val = orig
        .as_ref()
        .and_then(|v| v.get("pacing"))
        .and_then(|v| v.as_str())
        .unwrap_or("off")
        .to_string();
    let _ = run_cmd("netsh", &["int", "tcp", "set", "global", &format!("rsc={}", rsc_val)]);
    let _ = run_cmd(
        "netsh",
        &["int", "tcp", "set", "global", &format!("pacingprofile={}", pacing_val)],
    );
    backup_mgr.clear_backup(Some(backup_key));
    backup_mgr.log(
        "INFO",
        "TCP_TUNING_RESTORE",
        &format!("已还原 TCP 参数 (rsc={}, pacing={})", rsc_val, pacing_val),
    );
    json!({
        "ok": true,
        "message": format!("已恢复 TCP 原始设置 (RSC={}, Pacing={})", rsc_val, pacing_val),
    })
}

pub fn set_wlan_background_scan(
    disable: bool,
    interface_name: &str,
    backup_mgr: &BackupManager,
) -> Value {
    if !is_admin() {
        return json!({ "ok": false, "message": "调整 WLAN 后台扫频需要管理员权限" });
    }
    if interface_name.is_empty() {
        return json!({ "ok": false, "message": "未检测到活动的无线网卡接口" });
    }
    let backup_key = "wlan_autoconfig";
    if disable {
        backup_mgr.save_original(
            backup_key,
            json!({ "interface": interface_name, "enabled": true }),
        );
        let iface_arg = format!("interface={}", interface_name);
        let (rc, out, err) =
            run_cmd("netsh", &["wlan", "set", "autoconfig", "enabled=no", &iface_arg]);
        if rc != 0 {
            return json!({
                "ok": false,
                "message": format!("关闭后台扫频失败: {}", if err.is_empty() { out } else { err }),
            });
        }
        backup_mgr.log(
            "INFO",
            "WLAN_SCAN_OFF",
            &format!("已关闭 {} 周期后台扫描", interface_name),
        );
        return json!({
            "ok": true,
            "message": format!("已关闭 {} 周期后台扫频（可消除 MT7922 跳 Ping；如需切换其他 Wi-Fi，点此恢复即可）", interface_name),
        });
    }

    let target = backup_mgr
        .get_original(backup_key)
        .and_then(|v| v.get("interface").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| interface_name.to_string());
    let iface_arg = format!("interface={}", target);
    let (rc, out, err) =
        run_cmd("netsh", &["wlan", "set", "autoconfig", "enabled=yes", &iface_arg]);
    backup_mgr.clear_backup(Some(backup_key));
    if rc != 0 {
        return json!({
            "ok": false,
            "message": format!("恢复后台扫频失败: {}", if err.is_empty() { out } else { err }),
        });
    }
    backup_mgr.log(
        "INFO",
        "WLAN_SCAN_ON",
        &format!("已恢复 {} WLAN 自动配置扫描", target),
    );
    json!({
        "ok": true,
        "message": format!("已恢复 {} WLAN 后台扫描", target),
    })
}

pub fn set_wlan_power_saving(disable_saving: bool, backup_mgr: &BackupManager) -> Value {
    let sub = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1";
    let setting = "12bbebe6-58d6-4636-95bb-3217ef867c1a";
    let backup_key = "wlan_power_ac";

    if disable_saving {
        let orig_idx = get_network_status()
            .get("wifi_ac_power_index")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        backup_mgr.save_original(backup_key, json!(orig_idx));
        let (rc1, _, err1) = run_cmd(
            "powercfg",
            &["/setacvalueindex", "SCHEME_CURRENT", sub, setting, "0"],
        );
        let (rc2, _, err2) = run_cmd("powercfg", &["/setactive", "SCHEME_CURRENT"]);
        if rc1 != 0 || rc2 != 0 {
            return json!({
                "ok": false,
                "message": format!("设置无线网卡电源模式失败: {}", if err1.is_empty() { err2 } else { err1 }),
            });
        }
        backup_mgr.log(
            "INFO",
            "WLAN_POWER_MAX",
            "已将无线适配器交流电源策略设为最高性能",
        );
        return json!({
            "ok": true,
            "message": "已将无线网卡交流电源策略锁定为「最高性能」（防止休眠降频断流）",
        });
    }

    let val = backup_mgr
        .get_original(backup_key)
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .to_string();
    let _ = run_cmd(
        "powercfg",
        &["/setacvalueindex", "SCHEME_CURRENT", sub, setting, &val],
    );
    let _ = run_cmd("powercfg", &["/setactive", "SCHEME_CURRENT"]);
    backup_mgr.clear_backup(Some(backup_key));
    backup_mgr.log(
        "INFO",
        "WLAN_POWER_RESTORE",
        &format!("已还原无线电源策略索引={}", val),
    );
    json!({
        "ok": true,
        "message": "已还原无线网卡电源策略",
    })
}

pub fn select_video_client_paths(video_apps: &[Value]) -> Vec<String> {
    let mut selected = Vec::new();
    let mut seen = HashSet::new();
    for app in video_apps {
        let Some(raw) = app.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let fname = Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        let key = raw.to_lowercase();
        if VIDEO_CLIENT_FILENAMES.contains(&fname.as_str()) && seen.insert(key) {
            selected.push(raw.to_string());
        }
    }
    selected
}

pub fn set_video_apps_block_ipv6(
    enable: bool,
    backup_mgr: &BackupManager,
    app_paths: Option<Vec<String>>,
) -> Value {
    if !is_admin() {
        return json!({
            "ok": false,
            "message": "配置防火墙拦截规则需要管理员权限，请点击顶部「提权重启」",
        });
    }
    let backup_key = "fw_block_video_ipv6";
    let clear_cmd = format!(
        "Get-NetFirewallRule -DisplayName '{}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        FW_IPV6_RULE_PREFIX
    );

    if !enable {
        let _ = run_ps(&clear_cmd);
        backup_mgr.clear_backup(Some(backup_key));
        backup_mgr.log(
            "INFO",
            "FW_VIDEO_IPV6_BLOCK_OFF",
            "已移除影音软件防火墙 IPv6 出站拦截规则",
        );
        return json!({
            "ok": true,
            "message": "已移除影音软件防火墙 IPv6 拦截规则",
        });
    }

    let targets = app_paths.unwrap_or_else(|| select_video_client_paths(&detect_video_apps()));
    if targets.is_empty() {
        return json!({
            "ok": false,
            "message": "未检测到 MyDouyin / WebView2 / B站客户端路径",
        });
    }
    backup_mgr.save_original(backup_key, json!({ "rules_prefix": FW_IPV6_RULE_PREFIX }));

    let mut cmds = vec![clear_cmd];
    let mut names = Vec::new();
    for path in &targets {
        let p = Path::new(path);
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("app");
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app.exe");
        names.push(fname.to_string());
        let rule_name = ps_escape(&format!("{}{}", FW_IPV6_RULE_PREFIX, stem));
        let safe_path = ps_escape(path);
        cmds.push(format!(
            "New-NetFirewallRule -DisplayName '{}' -Direction Outbound -Action Block -Program '{}' -RemoteAddress '2000::/3' -Profile Any -Enabled True -ErrorAction Stop | Out-Null",
            rule_name, safe_path
        ));
    }

    let (rc, out, err) = run_ps(&cmds.join("; "));
    if rc != 0 {
        return json!({
            "ok": false,
            "message": format!("创建防火墙规则失败: {}", if err.is_empty() { out } else { err }),
        });
    }
    let joined = names.join("、");
    backup_mgr.log(
        "INFO",
        "FW_VIDEO_IPV6_BLOCK_ON",
        &format!("已为 {} 启用防火墙 IPv6 出站拦截", joined),
    );
    json!({
        "ok": true,
        "message": format!("已为 {} 个影音组件（{}）启用防火墙级 IPv6 出站拦截，强制走本地 IPv4 商业 CDN（不影响其他软件 IPv6）", targets.len(), joined),
    })
}

/// Query enabled `StreamSmooth IPv6 Block - *` firewall rules' executable `-Program` paths.
pub fn get_active_ipv6_fw_programs() -> Vec<String> {
    let ps = format!(
        "$r = @(Get-NetFirewallRule -DisplayName '{}*' -ErrorAction SilentlyContinue | Where-Object {{ $_.Enabled -eq 'True' }} | ForEach-Object {{ ($_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program }} | Where-Object {{ $_ }}); @{{ programs = @($r) }} | ConvertTo-Json -Compress",
        FW_IPV6_RULE_PREFIX
    );
    run_ps_json(&ps)
        .and_then(|v| {
            v.get("programs").and_then(|a| a.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// Return true if active firewall rule program paths differ from desired video client paths or contain dead paths.
pub fn fw_programs_need_refresh(existing: &[String], desired: &[String]) -> bool {
    if desired.is_empty() {
        return false;
    }
    if existing.iter().any(|p| !Path::new(p).exists()) {
        return true;
    }
    if desired
        .iter()
        .any(|d| !existing.iter().any(|e| e.eq_ignore_ascii_case(d)))
    {
        return true;
    }
    existing
        .iter()
        .any(|e| !desired.iter().any(|d| d.eq_ignore_ascii_case(e)))
}

/// Restore WLAN autoconfig scanning on exit/shutdown/sleep if currently managed by StreamSmooth.
pub fn restore_wlan_autoconfig_if_managed(backup_mgr: &BackupManager) {
    if !is_admin() || !backup_mgr.has_backup("wlan_autoconfig") {
        return;
    }
    let iface = backup_mgr
        .get_original("wlan_autoconfig")
        .and_then(|v| {
            v.get("interface")
                .and_then(|x| x.as_str())
                .map(String::from)
        })
        .unwrap_or_else(|| "WLAN".to_string());
    let iface_arg = format!("interface={}", iface);
    let _ = run_cmd("netsh", &["wlan", "set", "autoconfig", "enabled=yes", &iface_arg]);
    backup_mgr.clear_backup(Some("wlan_autoconfig"));
    backup_mgr.log(
        "INFO",
        "WLAN_SCAN_AUTO_RESTORE",
        &format!("退出/关机/休眠前已自动恢复 {} WLAN 后台扫频，防止下次开机断网", iface),
    );
}

/// If WLAN autoconfig was left disabled while Wi-Fi is NOT connected, immediately re-enable it.
pub fn heal_wlan_autoconfig_if_disconnected(backup_mgr: &BackupManager) -> bool {
    if !is_admin() {
        return false;
    }
    let (_, ac_raw, _) = run_cmd("netsh", &["wlan", "show", "autoconfig"]);
    let ac_low = ac_raw.to_lowercase();
    let is_disabled = ac_low.contains("disabled") || ac_raw.contains("禁用");
    if !is_disabled {
        return false;
    }
    let (_, wlan_raw, _) = run_cmd("netsh", &["wlan", "show", "interfaces"]);
    let (iface_opt, connected) = parse_wlan_connected_state(&wlan_raw);
    if connected {
        return false;
    }
    let iface = backup_mgr
        .get_original("wlan_autoconfig")
        .and_then(|v| {
            v.get("interface")
                .and_then(|x| x.as_str())
                .map(String::from)
        })
        .or(iface_opt)
        .unwrap_or_else(|| "WLAN".to_string());
    let iface_arg = format!("interface={}", iface);
    let _ = run_cmd("netsh", &["wlan", "set", "autoconfig", "enabled=yes", &iface_arg]);
    backup_mgr.clear_backup(Some("wlan_autoconfig"));
    backup_mgr.log(
        "WARN",
        "WLAN_SCAN_SELF_HEAL",
        &format!("检测到 {} 未连接且后台扫频处于禁用状态，已自动恢复 WLAN 连接能力", iface),
    );
    true
}

/// Wait until Wi-Fi is stably connected with a reachable gateway before disabling periodic background scan.
pub fn safe_disable_wlan_scan_after_connected(
    backup_mgr: &BackupManager,
    max_wait_secs: u64,
) -> bool {
    if !is_admin() {
        return false;
    }
    heal_wlan_autoconfig_if_disconnected(backup_mgr);

    let deadline = Instant::now() + Duration::from_secs(max_wait_secs);
    let mut consecutive_ok = 0u8;
    let mut last_iface = String::new();

    while Instant::now() < deadline {
        if let Some((iface, gw)) = is_wlan_connected_with_gateway() {
            let (rc, _, _) = run_cmd("ping", &["-n", "1", "-w", "1000", &gw]);
            if rc == 0 {
                consecutive_ok += 1;
                last_iface = iface;
                if consecutive_ok >= 2 {
                    break;
                }
                thread::sleep(Duration::from_secs(3));
                continue;
            }
        }
        consecutive_ok = 0;
        thread::sleep(Duration::from_secs(2));
    }

    if consecutive_ok < 2 || last_iface.is_empty() {
        backup_mgr.log(
            "WARN",
            "WLAN_SCAN_BOOT_SKIP",
            "开机未检测到稳定 Wi-Fi 连接，已跳过关闭后台扫频以防断网",
        );
        return false;
    }

    // Extra stability grace period before disabling autoconfig
    thread::sleep(Duration::from_secs(5));
    let Some((iface, _)) = is_wlan_connected_with_gateway() else {
        backup_mgr.log(
            "WARN",
            "WLAN_SCAN_BOOT_SKIP",
            "等待稳定期间 Wi-Fi 发生断开，已跳过关闭后台扫频以防断网",
        );
        return false;
    };

    let res = set_wlan_background_scan(true, &iface, backup_mgr);
    res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Detect Edge WebView2 upgrades and automatically refresh Firewall IPv6 rules & dGPU bindings.
pub fn sync_webview2_optimizations(backup_mgr: &BackupManager) -> Value {
    let apps = detect_video_apps();
    let mut fw_refreshed = false;

    if is_admin() {
        let existing = get_active_ipv6_fw_programs();
        if !existing.is_empty() || backup_mgr.has_backup("fw_block_video_ipv6") {
            let desired = select_video_client_paths(&apps);
            if !desired.is_empty() && fw_programs_need_refresh(&existing, &desired) {
                let res = set_video_apps_block_ipv6(true, backup_mgr, Some(desired.clone()));
                fw_refreshed = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                if fw_refreshed {
                    backup_mgr.log(
                        "INFO",
                        "AUTO_SYNC_FW_IPV6",
                        &format!("检测到影音组件/WebView2 版本更新，已自动刷新 {} 条防火墙 IPv6 规则", desired.len()),
                    );
                }
            }
        }
    }

    let (dgpu_refreshed, pruned_stale_dgpu) =
        crate::gpu_optimizer::sync_dgpu_for_upgraded_apps(&apps, backup_mgr);

    json!({
        "ok": true,
        "fw_refreshed": fw_refreshed,
        "dgpu_refreshed": dgpu_refreshed,
        "pruned_stale_dgpu": pruned_stale_dgpu,
    })
}

pub fn generate_clash_pcdn_rules() -> &'static str {
    "# StreamSmooth — Clash Verge Rev 全局扩充规则 (Script / YAML prepend-rules)\n\
# 使用方法：Clash Verge -> 订阅 -> 右键当前配置 -> 编辑规则 / 全局扩充脚本中置入以下规则\n\
rules:\n\
  # B站 MCDN / PCDN 节点拦截（强制回退阿里云/腾讯云/华为云商业CDN）\n\
  - DOMAIN-SUFFIX,mcdn.bilivideo.cn,REJECT\n\
  - DOMAIN-SUFFIX,mcdn.bilivideo.com,REJECT\n\
  - DOMAIN-SUFFIX,szbdyd.com,REJECT\n\
  - DOMAIN-SUFFIX,pcdn.bilivideo.cn,REJECT\n\
  - DOMAIN-SUFFIX,pcdn.bilivideo.com,REJECT\n\
  - DOMAIN-REGEX,.*(pcdn|mcdn|xy\\d+x).*\\.(bilivideo|biliapi)\\.(cn|com|net),REJECT\n\
  # 抖音 / 头条系 P2P 边缘节点拦截\n\
  - DOMAIN-SUFFIX,p2p.douyucdn.cn,REJECT\n\
  - DOMAIN,pull-hs-f5-hot.flive.douyincdn.com,REJECT\n\
  - DOMAIN-REGEX,.*pcdn.*\\.(douyincdn|bytefcdn)\\.com,REJECT\n\
  # 放行 B站 / 抖音官方直连商业 CDN（不走代理耗流量）\n\
  - DOMAIN-SUFFIX,bilivideo.com,DIRECT\n\
  - DOMAIN-SUFFIX,bilivideo.cn,DIRECT\n\
  - DOMAIN-SUFFIX,hdslb.com,DIRECT\n\
  - DOMAIN-SUFFIX,douyinvod.com,DIRECT\n\
  - DOMAIN-SUFFIX,douyincdn.com,DIRECT\n"
}
