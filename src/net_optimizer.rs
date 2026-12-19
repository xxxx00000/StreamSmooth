//! Network protocol stack, browser QUIC policy, firewall IPv6 block, Wi-Fi jitter, and Clash rules.

use crate::backup::BackupManager;
use crate::diagnostics::{detect_video_apps, get_network_status};
use crate::util::{
    is_admin, ps_escape, reg_delete_value, reg_read_dword, reg_write_dword, run_cmd, run_ps,
};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::Path;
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
