//! StreamSmooth v2.0 (Pure Rust) — Low-overhead Windows 11 tray daemon,
//! dual-stack PCDN Smart DNS proxy, and on-demand Edge `--app=` UI.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod autostart;
mod backup;
mod diagnostics;
mod dns_guard;
mod gpu_optimizer;
mod http_ui;
mod net_optimizer;
mod settings;
mod tray;
mod util;
mod webview_win;

use backup::BackupManager;
use dns_guard::{build_dns_query, SmartDnsServer};
use http_ui::{launch_app_window, AppCore, HttpUiServer};
use serde_json::{json, Map, Value};
use settings::SettingsManager;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
#[cfg(test)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tray::{run_tray_loop, TrayCallbacks};
use util::{current_working_set_mb, default_data_dir, is_admin, to_wide};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::Threading::CreateMutexW;

fn write_optional_out(path: Option<&str>, content: &str) {
    if let Some(p) = path {
        let _ = fs::write(p, content);
    }
}

fn run_selftest(out_path: Option<&str>) -> i32 {
    let audit = diagnostics::run_full_audit();

    let mut pcdn_rcode: Option<u16> = None;
    let mut pcdn_v6_rcode: Option<u16> = None;
    let mut aaaa_rcode: Option<u16> = None;
    let mut aaaa_ancount: Option<u16> = None;
    let mut https_rcode: Option<u16> = None;
    let mut https_ancount: Option<u16> = None;
    let mut ipv6_bound = false;

    if let Ok(mut srv) = SmartDnsServer::start("127.0.0.1", 0, vec![], true, vec![], true) {
        let port = srv.bound_port;
        let port6 = srv.bound_port6;
        ipv6_bound = port6.is_some();

        if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
            let _ = sock.set_read_timeout(Some(Duration::from_millis(2000)));
            let mut buf = [0u8; 1024];

            let q1 = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", 1, 0x1234);
            if sock.send_to(&q1, ("127.0.0.1", port)).is_ok() {
                if let Ok((n, _)) = sock.recv_from(&mut buf) {
                    if n >= 12 {
                        pcdn_rcode = Some(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F);
                    }
                }
            }

            let q2 = build_dns_query("upos-sz-mirrorcos.bilivideo.com", 28, 0x5678);
            if sock.send_to(&q2, ("127.0.0.1", port)).is_ok() {
                if let Ok((n, _)) = sock.recv_from(&mut buf) {
                    if n >= 12 {
                        aaaa_rcode = Some(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F);
                        aaaa_ancount = Some(u16::from_be_bytes([buf[6], buf[7]]));
                    }
                }
            }

            let q3 = build_dns_query("v3-web.douyinvod.com", 65, 0x7788);
            if sock.send_to(&q3, ("127.0.0.1", port)).is_ok() {
                if let Ok((n, _)) = sock.recv_from(&mut buf) {
                    if n >= 12 {
                        https_rcode = Some(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F);
                        https_ancount = Some(u16::from_be_bytes([buf[6], buf[7]]));
                    }
                }
            }
        }

        if let Some(p6) = port6 {
            if let Ok(sock6) = UdpSocket::bind("[::1]:0") {
                let _ = sock6.set_read_timeout(Some(Duration::from_millis(2000)));
                let mut buf = [0u8; 1024];
                let q6 = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", 1, 0x99AA);
                if sock6.send_to(&q6, ("::1", p6)).is_ok() {
                    if let Ok((n, _)) = sock6.recv_from(&mut buf) {
                        if n >= 12 {
                            pcdn_v6_rcode = Some(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F);
                        }
                    }
                }
            }
        }
        srv.stop();
    }

    let tmp_dir = std::env::temp_dir().join(format!("ss_rust_selftest_{}", std::process::id()));
    let bm = BackupManager::new(Some(&tmp_dir));
    bm.save_original("k1", json!({"x": 1}));
    bm.save_original("k1", json!({"x": 2}));
    let backup_preserved = bm.get_original("k1") == Some(json!({"x": 1}));

    let sm = SettingsManager::new(Some(&tmp_dir));
    let mut p = Map::new();
    p.insert("theme".into(), json!("light"));
    let light_ok = sm.update(&p).theme == "light";
    p.insert("theme".into(), json!("dark"));
    let dark_ok = sm.update(&p).theme == "dark";
    p.insert("theme".into(), json!("system"));
    let settings_ok = light_ok && dark_ok && sm.update(&p).theme == "system";
    let _ = fs::remove_dir_all(&tmp_dir);

    let (exe_cmd, arg_cmd) = autostart::build_launch_command(true, true);
    let autostart_cmd_ok =
        !exe_cmd.is_empty() && arg_cmd.contains("--minimized") && arg_cmd.contains("--autostart");

    let health = audit
        .get("health_score")
        .and_then(|v| v.as_i64())
        .unwrap_or(-1);
    let gpus_count = audit
        .get("gpu")
        .and_then(|g| g.get("gpus"))
        .and_then(|a| a.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let detected_apps: Vec<String> = audit
        .get("gpu")
        .and_then(|g| g.get("video_apps"))
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.get("name").and_then(|v| v.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let selftest_ok = pcdn_rcode == Some(3)
        && (!ipv6_bound || pcdn_v6_rcode == Some(3))
        && aaaa_rcode == Some(0)
        && aaaa_ancount == Some(0)
        && https_rcode == Some(0)
        && https_ancount == Some(0)
        && backup_preserved
        && settings_ok
        && autostart_cmd_ok
        && (0..=100).contains(&health)
        && gpus_count >= 1;

    let report = json!({
        "selftest_ok": selftest_ok,
        "pcdn_rcode": pcdn_rcode,
        "pcdn_v6_rcode": pcdn_v6_rcode,
        "aaaa_rcode": aaaa_rcode,
        "aaaa_ancount": aaaa_ancount,
        "https_rcode": https_rcode,
        "https_ancount": https_ancount,
        "backup_preserved": backup_preserved,
        "settings_ok": settings_ok,
        "autostart_cmd_ok": autostart_cmd_ok,
        "health_score": health,
        "detected_apps": detected_apps,
        "gpus_count": gpus_count,
    });
    write_optional_out(out_path, &serde_json::to_string_pretty(&report).unwrap_or_default());
    if selftest_ok { 0 } else { 1 }
}

fn http_req(port: u16, req: &str) -> Option<(u16, Vec<u8>)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    s.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((status, raw[split + 4..].to_vec()))
}

fn run_http_smoke(out_path: Option<&str>) -> i32 {
    let core = AppCore::new();
    let mut srv = match HttpUiServer::start(core, Some(0)) {
        Ok(s) => s,
        Err(e) => {
            write_optional_out(out_path, &json!({"http_smoke_ok": false, "error": e}).to_string());
            return 1;
        }
    };
    let port = srv.port;
    let token = srv.token.clone();

    let (st_root, body_root) = http_req(port, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap_or((0, Vec::new()));
    let html = String::from_utf8_lossy(&body_root);
    let has_token_meta = html.contains(&format!("name=\"ss-token\" content=\"{}\"", token));
    let has_dual_theme = html.contains("[data-theme=\"light\"]") && html.contains("[data-theme=\"dark\"]");

    let (st_ico, body_ico) =
        http_req(port, "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap_or((0, Vec::new()));
    let ico_ok = st_ico == 200 && body_ico.len() > 1000 && body_ico[2] == 1;

    let (st_unauth, _) = http_req(
        port,
        "POST /api/get_settings HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
    )
    .unwrap_or((0, Vec::new()));

    let req_clash = format!(
        "POST /api/get_clash_rules HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        token
    );
    let (st_clash, body_clash) = http_req(port, &req_clash).unwrap_or((0, Vec::new()));
    let clash_ok = st_clash == 200 && String::from_utf8_lossy(&body_clash).contains("mcdn.bilivideo.cn");

    let req_dns = format!(
        "POST /api/get_dns_status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        token
    );
    let (st_dns, body_dns) = http_req(port, &req_dns).unwrap_or((0, Vec::new()));
    let dns_ok = st_dns == 200 && serde_json::from_slice::<Value>(&body_dns).is_ok();

    srv.stop();

    let ok = st_root == 200
        && has_token_meta
        && has_dual_theme
        && ico_ok
        && st_unauth == 403
        && clash_ok
        && dns_ok;
    let report = json!({
        "http_smoke_ok": ok,
        "port": port,
        "root_status": st_root,
        "has_token_meta": has_token_meta,
        "has_dual_theme": has_dual_theme,
        "ico_ok": ico_ok,
        "ico_len": body_ico.len(),
        "unauth_status": st_unauth,
        "clash_ok": clash_ok,
        "dns_ok": dns_ok,
    });
    write_optional_out(out_path, &serde_json::to_string_pretty(&report).unwrap_or_default());
    if ok { 0 } else { 1 }
}

fn run_mem_bench(out_path: Option<&str>) -> i32 {
    let core = AppCore::new();
    let mut http = match HttpUiServer::start(core, Some(0)) {
        Ok(s) => s,
        Err(e) => {
            write_optional_out(out_path, &json!({"mem_bench_ok": false, "error": e}).to_string());
            return 1;
        }
    };
    let mut dns = match SmartDnsServer::start("127.0.0.1", 0, vec![], true, vec![], true) {
        Ok(s) => s,
        Err(e) => {
            http.stop();
            write_optional_out(out_path, &json!({"mem_bench_ok": false, "error": e}).to_string());
            return 1;
        }
    };
    // Warm up a DNS packet so worker threads & buffers are paged in realistically
    if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
        let q = build_dns_query("probe.mcdn.bilivideo.cn", 1, 0x5555);
        let _ = sock.send_to(&q, ("127.0.0.1", dns.bound_port));
        let mut buf = [0u8; 512];
        let _ = sock.recv_from(&mut buf);
    }
    thread::sleep(Duration::from_millis(200));
    let ws_mb = (current_working_set_mb() * 100.0).round() / 100.0;
    dns.stop();
    http.stop();
    let report = json!({
        "mem_bench_ok": ws_mb > 0.0,
        "working_set_mb": ws_mb,
        "dns_threads": 18,
    });
    write_optional_out(out_path, &serde_json::to_string_pretty(&report).unwrap_or_default());
    if ws_mb > 0.0 { 0 } else { 1 }
}

fn endpoint_file() -> std::path::PathBuf {
    default_data_dir().join("ui_endpoint.txt")
}

fn find_flag_value<'a>(args: &'a [String], flag: &str) -> Option<Option<&'a str>> {
    let idx = args.iter().position(|a| a == flag)?;
    let val = args
        .get(idx + 1)
        .filter(|s| !s.starts_with('-'))
        .map(|s| s.as_str());
    Some(val)
}

fn resolve_is_dark() -> bool {
    let pref = SettingsManager::new(None).load().theme;
    match pref.as_str() {
        "dark" => true,
        "light" => false,
        _ => util::reg_read_dword(
            windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            "AppsUseLightTheme",
        ) == Some(0),
    }
}

fn run_ui_smoke(out_path: Option<&str>) -> i32 {
    let core = AppCore::new();
    let mut srv = match HttpUiServer::start(core, Some(0)) {
        Ok(s) => s,
        Err(e) => {
            write_optional_out(
                out_path,
                &json!({"ui_smoke_ok": false, "error": e}).to_string(),
            );
            return 1;
        }
    };
    let url = srv.url();
    let res = webview_win::run_ui_window(&url, false, true);
    srv.stop();
    match res {
        Ok(ready) => {
            let report = json!({ "ui_smoke_ok": ready });
            write_optional_out(
                out_path,
                &serde_json::to_string_pretty(&report).unwrap_or_default(),
            );
            if ready { 0 } else { 1 }
        }
        Err(e) => {
            let report = json!({ "ui_smoke_ok": false, "error": e });
            write_optional_out(
                out_path,
                &serde_json::to_string_pretty(&report).unwrap_or_default(),
            );
            1
        }
    }
}

fn emergency_cleanup(core: &AppCore) {
    core.dns_binder.emergency_restore();
    net_optimizer::restore_wlan_autoconfig_if_managed(&core.backup_mgr);
}

fn has_default_ipv4_route() -> bool {
    let ps = r#"
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
if ($r -and $r.NextHop) { @{ ok = $true } | ConvertTo-Json -Compress }
"#;
    util::run_ps_json(ps)
        .and_then(|v| v.get("ok").and_then(|x| x.as_bool()))
        .unwrap_or(false)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if let Some(url_opt) = find_flag_value(&args, "--ui-window") {
        let Some(url) = url_opt else {
            std::process::exit(1);
        };
        let is_dark = resolve_is_dark();
        let res = webview_win::run_ui_window(url, is_dark, false);
        std::process::exit(if res.is_ok() { 0 } else { 1 });
    }
    if let Some(out) = find_flag_value(&args, "--ui-smoke") {
        std::process::exit(run_ui_smoke(out));
    }
    if let Some(out) = find_flag_value(&args, "--selftest") {
        std::process::exit(run_selftest(out));
    }
    if let Some(out) = find_flag_value(&args, "--http-smoke") {
        std::process::exit(run_http_smoke(out));
    }
    if let Some(out) = find_flag_value(&args, "--mem-bench") {
        std::process::exit(run_mem_bench(out));
    }
    if args.iter().any(|a| a == "--restore-all") {
        let core = AppCore::new();
        let res = core.restore_all();
        let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Single-instance guard: second launch opens existing UI endpoint and exits cleanly.
    let mutex_name = to_wide("Local\\StreamSmooth_Rust_v2");
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
    let already_running = unsafe { GetLastError() == ERROR_ALREADY_EXISTS };
    if already_running {
        if let Ok(url) = fs::read_to_string(endpoint_file()) {
            let trimmed = url.trim();
            if trimmed.starts_with("http://127.0.0.1:") {
                launch_app_window(trimmed);
            }
        }
        if !mutex.is_null() {
            unsafe { CloseHandle(mutex) };
        }
        return;
    }

    let start_minimized = args.iter().any(|a| a == "--minimized");
    let is_autostart_boot = args.iter().any(|a| a == "--autostart");

    let core = AppCore::new();
    let mut http = match HttpUiServer::start(core.clone(), None) {
        Ok(s) => s,
        Err(e) => {
            core.backup_mgr.log("ERROR", "HTTP_UI_START", &e);
            if !mutex.is_null() {
                unsafe { CloseHandle(mutex) };
            }
            return;
        }
    };
    let ui_url = http.url();
    let data_dir = default_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    // Remove leftover Edge --app profile created by earlier v2.0 preview
    let old_edge_profile = data_dir.join("UiProfile");
    if old_edge_profile.exists() {
        let _ = fs::remove_dir_all(&old_edge_profile);
    }
    let _ = fs::write(endpoint_file(), &ui_url);

    let daemon_stop = Arc::new(AtomicBool::new(false));

    if is_autostart_boot {
        let core_bg = core.clone();
        let stop_bg = daemon_stop.clone();
        thread::spawn(move || {
            let st = core_bg.settings_mgr.load();
            if !is_admin() {
                return;
            }
            // Immediately heal Wi-Fi if Windows rebooted with autoconfig=no while disconnected
            net_optimizer::heal_wlan_autoconfig_if_disconnected(&core_bg.backup_mgr);

            // Wait up to 30s for default IPv4 route so Smart DNS binding never races Wi-Fi boot
            for _ in 0..15 {
                if stop_bg.load(Ordering::Relaxed) {
                    return;
                }
                if has_default_ipv4_route() {
                    break;
                }
                thread::sleep(Duration::from_secs(2));
            }
            if stop_bg.load(Ordering::Relaxed) {
                return;
            }
            if st.auto_dns_on_boot {
                let _ = core_bg
                    .dns_binder
                    .enable(st.filter_video_ipv6, st.custom_rules.clone());
            }
            if st.auto_disable_wlan_scan_on_boot {
                let _ = net_optimizer::safe_disable_wlan_scan_after_connected(
                    &core_bg.backup_mgr,
                    60,
                );
            }
        });
    }

    // Lightweight Edge WebView2 upgrade watcher (startup + every 30 min pure-Rust directory check)
    {
        let core_watch = core.clone();
        let stop_watch = daemon_stop.clone();
        thread::spawn(move || {
            for _ in 0..1 {
                if stop_watch.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_secs(2));
            }
            if stop_watch.load(Ordering::Relaxed) {
                return;
            }
            let _ = net_optimizer::sync_webview2_optimizations(&core_watch.backup_mgr);
            let mut last_wv2 = diagnostics::find_newest_webview2_path();
            let mut ticks: u32 = 0;
            while !stop_watch.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(2));
                ticks += 1;
                if ticks >= 900 {
                    ticks = 0;
                    let cur = diagnostics::find_newest_webview2_path();
                    if cur.is_some() && cur != last_wv2 {
                        last_wv2 = cur;
                        let _ =
                            net_optimizer::sync_webview2_optimizations(&core_watch.backup_mgr);
                    }
                }
            }
        });
    }

    if !start_minimized {
        let url_open = ui_url.clone();
        thread::spawn(move || launch_app_window(&url_open));
    }

    let url_show = ui_url.clone();
    let core_exit = core.clone();
    let stop_exit = daemon_stop.clone();
    let core_susp = core.clone();
    let core_res = core.clone();
    let stop_res = daemon_stop.clone();
    let core_status = core.clone();
    run_tray_loop(TrayCallbacks {
        on_show: Box::new(move || {
            let u = url_show.clone();
            thread::spawn(move || launch_app_window(&u));
        }),
        on_exit: Box::new(move || {
            stop_exit.store(true, Ordering::SeqCst);
            emergency_cleanup(&core_exit);
        }),
        on_suspend: Box::new(move || {
            net_optimizer::restore_wlan_autoconfig_if_managed(&core_susp.backup_mgr);
        }),
        on_resume: Box::new(move || {
            if is_admin() && core_res.settings_mgr.load().auto_disable_wlan_scan_on_boot {
                let c = core_res.clone();
                let s = stop_res.clone();
                thread::spawn(move || {
                    if !s.load(Ordering::Relaxed) {
                        let _ =
                            net_optimizer::safe_disable_wlan_scan_after_connected(&c.backup_mgr, 60);
                    }
                });
            }
        }),
        status_text: Box::new(move || {
            let st = core_status.dns_binder.get_status();
            if st.running {
                format!("Smart DNS 运行中 (已拦截 {} 次)", st.stats.pcdn_blocked)
            } else {
                "Smart DNS 未开启".to_string()
            }
        }),
    });

    daemon_stop.store(true, Ordering::SeqCst);
    emergency_cleanup(&core);
    http.stop();
    let _ = fs::remove_file(endpoint_file());
    if !mutex.is_null() {
        unsafe { CloseHandle(mutex) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_guard::{
        build_empty_noerror_response, build_nxdomain_response, is_pcdn_domain, parse_dns_question,
        should_filter_aaaa,
    };

    #[test]
    fn backup_first_write_wins_and_log_rotation() {
        let tmp = std::env::temp_dir().join(format!("ss_t_bk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let bm = BackupManager::new(Some(&tmp));
        assert!(bm.save_original("mpo", Value::Null));
        assert!(!bm.save_original("mpo", json!(5)));
        assert_eq!(bm.get_original("mpo"), Some(Value::Null));

        assert!(bm.save_original("dns", json!(["192.168.5.1"])));
        let bm2 = BackupManager::new(Some(&tmp));
        assert_eq!(bm2.get_original("dns"), Some(json!(["192.168.5.1"])));

        bm2.log("info", "TEST_ACTION", "details");
        let logs = bm2.get_logs(10);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action, "TEST_ACTION");

        bm2.clear_backup(Some("dns"));
        assert!(!bm2.has_backup("dns"));
        assert!(bm2.has_backup("mpo"));
        bm2.clear_backup(None);
        assert!(bm2.get_all_backups().is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn settings_persistence_and_theme_validation() {
        let tmp = std::env::temp_dir().join(format!("ss_t_st_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sm = SettingsManager::new(Some(&tmp));
        let init = sm.load();
        assert_eq!(init.theme, "system");
        assert!(init.start_minimized);

        let mut p = Map::new();
        p.insert("theme".into(), json!("light"));
        p.insert("auto_disable_wlan_scan_on_boot".into(), json!(true));
        let upd = sm.update(&p);
        assert_eq!(upd.theme, "light");
        assert!(upd.auto_disable_wlan_scan_on_boot);

        let reloaded = SettingsManager::new(Some(&tmp)).load();
        assert_eq!(reloaded.theme, "light");
        assert!(reloaded.auto_disable_wlan_scan_on_boot);

        p.insert("theme".into(), json!("neon_purple"));
        assert_eq!(sm.update(&p).theme, "system");
        assert_eq!(sm.reset().theme, "system");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dns_pcdn_wildcard_and_whitelist() {
        let custom = vec!["*.example.net".to_string()];
        assert!(is_pcdn_domain("xy111x111x111x111xy.mcdn.bilivideo.cn", &custom));
        assert!(is_pcdn_domain("cn-zjhz-cu-01-02.mcdn.bilivideo.com", &custom));
        assert!(is_pcdn_domain("abc.v1d.szbdyd.com", &custom));
        assert!(is_pcdn_domain("edge-pcdn-01.biliapi.net", &custom));
        assert!(is_pcdn_domain("p2p.douyucdn.cn", &custom));
        assert!(is_pcdn_domain("custom-node.example.net", &custom));
        assert!(is_pcdn_domain("xy99x88x77x66.bilivideo.com", &custom));

        assert!(!is_pcdn_domain("upos-sz-mirrorcos.bilivideo.com", &custom));
        assert!(!is_pcdn_domain("upos-sz-mirrorali.bilivideo.com", &custom));
        assert!(!is_pcdn_domain("www.bilibili.com", &custom));
        assert!(!is_pcdn_domain("api.bilibili.com", &custom));
        assert!(!is_pcdn_domain("www.douyin.com", &custom));
    }

    #[test]
    fn dns_selective_aaaa_filtering() {
        assert!(should_filter_aaaa("upos-sz-mirrorcos.bilivideo.com"));
        assert!(should_filter_aaaa("v3-web.douyinvod.com"));
        assert!(should_filter_aaaa("v3-web.douyinvod.com.queniusy.com"));
        assert!(should_filter_aaaa("v5.toutiaovod.com"));
        assert!(should_filter_aaaa("p3.douyinpic.com"));
        assert!(should_filter_aaaa("sf1.bytefcdn.com"));
        assert!(should_filter_aaaa("pull.zjbyte.net"));
        assert!(should_filter_aaaa("log.snssdk.com"));
        assert!(should_filter_aaaa("i0.hdslb.com"));
        assert!(!should_filter_aaaa("www.github.com"));
        assert!(!should_filter_aaaa("www.google.com"));
    }

    #[test]
    fn dns_packet_encode_decode_and_synthesis() {
        let q = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", 1, 0xABCD);
        let parsed = parse_dns_question(&q).unwrap();
        assert_eq!(parsed.txid, 0xABCD);
        assert_eq!(parsed.qname, "xy111x111x111x111xy.mcdn.bilivideo.cn");
        assert_eq!(parsed.qtype, 1);
        assert_eq!(parsed.qclass, 1);

        let nx = build_nxdomain_response(&q, parsed.qend);
        assert_eq!(u16::from_be_bytes([nx[0], nx[1]]), 0xABCD);
        assert_eq!(u16::from_be_bytes([nx[2], nx[3]]) & 0x0F, 3);
        assert_eq!(u16::from_be_bytes([nx[6], nx[7]]), 0);

        let empty = build_empty_noerror_response(&q, parsed.qend);
        assert_eq!(u16::from_be_bytes([empty[2], empty[3]]) & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);
    }

    #[test]
    fn dns_udp_connreset_survival_and_blocking() {
        let mut srv = SmartDnsServer::start("127.0.0.1", 0, vec![], true, vec![], true).unwrap();
        let port = srv.bound_port;
        let port6 = srv.bound_port6;

        // Trigger Windows WSAECONNRESET (10054) by closing client sockets immediately
        for idx in 0..5u16 {
            if let Ok(c4) = UdpSocket::bind("127.0.0.1:0") {
                let q = build_dns_query("www.douyin.com", 1, 0x2000 + idx);
                let _ = c4.send_to(&q, ("127.0.0.1", port));
            }
            if let Some(p6) = port6 {
                if let Ok(c6) = UdpSocket::bind("[::1]:0") {
                    let q = build_dns_query("v3-web.douyinvod.com", 1, 0x3000 + idx);
                    let _ = c6.send_to(&q, ("::1", p6));
                }
            }
        }
        thread::sleep(Duration::from_millis(120));
        assert!(srv.is_running());

        let s4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        s4.set_read_timeout(Some(Duration::from_millis(2000))).unwrap();
        let mut buf = [0u8; 4096];

        let q_pcdn = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", 1, 0x4001);
        s4.send_to(&q_pcdn, ("127.0.0.1", port)).unwrap();
        let (n1, _) = s4.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 3);
        assert!(n1 >= 12);

        let q_aaaa = build_dns_query("upos-sz-mirrorcos.bilivideo.com", 28, 0x4002);
        s4.send_to(&q_aaaa, ("127.0.0.1", port)).unwrap();
        s4.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        let q_https = build_dns_query("v3-web.douyinvod.com", 65, 0x4003);
        s4.send_to(&q_https, ("127.0.0.1", port)).unwrap();
        s4.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        if let Some(p6) = port6 {
            let s6 = UdpSocket::bind("[::1]:0").unwrap();
            s6.set_read_timeout(Some(Duration::from_millis(2000))).unwrap();
            let q6 = build_dns_query("v3-web.douyinvod.com.queniusy.com", 28, 0x4004);
            s6.send_to(&q6, ("::1", p6)).unwrap();
            s6.recv_from(&mut buf).unwrap();
            assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 0);
            assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);
        }

        // Real upstream A-record forwarding check
        let q_real = build_dns_query("www.douyin.com", 1, 0x4005);
        s4.send_to(&q_real, ("127.0.0.1", port)).unwrap();
        if let Ok((nr, _)) = s4.recv_from(&mut buf) {
            if nr >= 12 {
                assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x4005);
            }
        }
        srv.stop();
    }

    #[test]
    fn chinese_utf8_netsh_parsers() {
        let tcp_sample = "TCP 全局参数\n\
接收方缩放状态          : enabled\n\
接收窗口自动调节级别    : normal\n\
接收段合并状态          : disabled\n\
节奏配置文件            : always\n";
        let tcp = diagnostics::parse_tcp_global(tcp_sample);
        assert_eq!(tcp.get("rss").and_then(|v| v.as_str()), Some("enabled"));
        assert_eq!(tcp.get("autotuning").and_then(|v| v.as_str()), Some("normal"));
        assert_eq!(tcp.get("rsc").and_then(|v| v.as_str()), Some("disabled"));
        assert_eq!(tcp.get("pacing").and_then(|v| v.as_str()), Some("always"));

        let wlan_sample = "    波段                   ： 5 GHz\n\
    通道                   : 52\n\
    信号                   : 80%\n\
    接收速率(Mbps)         : 2402\n\
    传输速率 (Mbps)        : 2402\n";
        let wlan = diagnostics::parse_wlan_interfaces(wlan_sample);
        assert_eq!(wlan.get("band").and_then(|v| v.as_str()), Some("5 GHz"));
        assert_eq!(wlan.get("channel").and_then(|v| v.as_i64()), Some(52));
        assert_eq!(wlan.get("signal").and_then(|v| v.as_str()), Some("80%"));
        assert_eq!(wlan.get("rx_mbps").and_then(|v| v.as_str()), Some("2402"));
        assert_eq!(wlan.get("tx_mbps").and_then(|v| v.as_str()), Some("2402"));
    }

    #[test]
    fn firewall_path_filter_excludes_general_browsers() {
        let sample = vec![
            json!({"name": "MyDouyin", "path": "C:\\Apps\\MyDouyin.exe"}),
            json!({"name": "WebView2", "path": "C:\\Apps\\msedgewebview2.exe"}),
            json!({"name": "Chrome", "path": "C:\\Apps\\chrome.exe"}),
            json!({"name": "Edge", "path": "C:\\Apps\\msedge.exe"}),
            json!({"name": "Bilibili", "path": "C:\\Apps\\bilibili.exe"}),
        ];
        let picked = net_optimizer::select_video_client_paths(&sample);
        assert!(picked.iter().any(|p| p.ends_with("MyDouyin.exe")));
        assert!(picked.iter().any(|p| p.ends_with("msedgewebview2.exe")));
        assert!(picked.iter().any(|p| p.ends_with("bilibili.exe")));
        assert!(!picked.iter().any(|p| p.ends_with("chrome.exe")));
        assert!(!picked.iter().any(|p| p.ends_with("msedge.exe")));
    }

    #[test]
    fn ui_dual_theme_tokens_and_zero_emoji() {
        let html = include_str!("../ui/index.html");
        assert!(html.contains("document.documentElement.dataset.theme"));
        assert!(html.contains("localStorage.getItem(\"app-theme\")"));
        assert!(html.contains("[data-theme=\"light\"]"));
        assert!(html.contains("[data-theme=\"dark\"]"));
        assert!(html.contains("--bg-canvas: #f7f7f8;"));
        assert!(html.contains("--bg-canvas: #0d0d0f;"));
        assert!(html.contains("font-variant-numeric: tabular-nums;"));
        let has_emoji = html.chars().any(|c| {
            let u = c as u32;
            (0x1F300..=0x1FAFF).contains(&u) || (0x2600..=0x27BF).contains(&u)
        });
        assert!(!has_emoji, "UI HTML must contain zero Emoji");
        assert!(Path::new("assets/app_icon.ico").exists());
    }

    #[test]
    fn webview2_numeric_version_parsing() {
        let v55 = diagnostics::parse_version_tuple("159.0.4402.55");
        let v78 = diagnostics::parse_version_tuple("159.0.4402.78");
        let v100 = diagnostics::parse_version_tuple("159.0.4402.100");
        assert!(v100 > v78);
        assert!(v78 > v55);
    }

    #[test]
    fn firewall_version_drift_detection() {
        let tmp = std::env::temp_dir().join(format!("ss_fw_drift_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let d55 = tmp.join("159.0.4402.55");
        let d78 = tmp.join("159.0.4402.78");
        fs::create_dir_all(&d55).unwrap();
        fs::create_dir_all(&d78).unwrap();
        let f55 = d55.join("msedgewebview2.exe");
        let f78 = d78.join("msedgewebview2.exe");
        fs::write(&f55, b"").unwrap();
        fs::write(&f78, b"").unwrap();

        let p55 = f55.to_string_lossy().into_owned();
        let p78 = f78.to_string_lossy().into_owned();
        let p78_upper = p78.to_uppercase();

        assert!(net_optimizer::fw_programs_need_refresh(
            &[p55.clone()],
            &[p78.clone()]
        ));
        assert!(!net_optimizer::fw_programs_need_refresh(
            &[p78_upper],
            &[p78.clone()]
        ));

        let _ = fs::remove_file(&f55);
        assert!(net_optimizer::fw_programs_need_refresh(
            &[p55],
            &[p78.clone()]
        ));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wlan_connected_state_parsing() {
        let en_conn = "    Name                   : WLAN\n    State                  : connected\n";
        assert_eq!(
            diagnostics::parse_wlan_connected_state(en_conn),
            (Some("WLAN".to_string()), true)
        );
        let en_disc = "    Name                   : WLAN\n    State                  : disconnected\n";
        assert_eq!(
            diagnostics::parse_wlan_connected_state(en_disc),
            (Some("WLAN".to_string()), false)
        );
        let zh_conn = "    名称                   ： WLAN\n    状态                   ： 已连接\n";
        assert_eq!(
            diagnostics::parse_wlan_connected_state(zh_conn),
            (Some("WLAN".to_string()), true)
        );
        let zh_disc = "    名称                   : WLAN\n    状态                   : 已断开连接\n";
        assert_eq!(
            diagnostics::parse_wlan_connected_state(zh_disc),
            (Some("WLAN".to_string()), false)
        );
    }

    #[test]
    fn upstream_partition_excludes_lan_router_from_public_race() {
        let raw = vec![
            "192.168.5.1".to_string(),
            "223.5.5.5".to_string(),
            "119.29.29.29".to_string(),
        ];
        let (public, lan) = dns_guard::partition_upstreams(&raw);
        assert_eq!(public, vec!["223.5.5.5", "119.29.29.29"]);
        assert_eq!(lan, vec!["192.168.5.1"]);

        assert!(dns_guard::is_private_lan_ipv4("192.168.5.1"));
        assert!(dns_guard::is_private_lan_ipv4("10.0.0.1"));
        assert!(!dns_guard::is_private_lan_ipv4("223.5.5.5"));

        assert!(!dns_guard::is_local_lan_domain("v11-weba.douyinvod.com"));
        assert!(dns_guard::is_local_lan_domain("nas.local"));
        assert!(dns_guard::is_local_lan_domain("workstation"));
    }
}
