//! Non-destructive CLI verification runners (`--selftest`, `--http-smoke`, `--ui-smoke`, `--mem-bench`).

use crate::dns::{build_dns_query, SmartDnsServer};
use crate::engine::{autostart, diagnostics, AppService};
use crate::platform::win_host::WinHost;
use crate::platform::{current_working_set_mb, webview_win};
use crate::store::{SettingsStore, SnapshotStore};
use crate::transport::http_server::HttpUiServer;
use serde_json::{json, Map, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn write_optional_out(path: Option<&str>, content: &str) {
    if let Some(p) = path {
        let _ = fs::write(p, content);
    }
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

pub fn run_selftest(out_path: Option<&str>) -> i32 {
    let host = WinHost;
    let audit = diagnostics::run_full_audit(&host);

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

    let tmp_dir = std::env::temp_dir().join(format!("ss_v3_selftest_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let snap = SnapshotStore::new(Some(&tmp_dir));
    snap.save_original("k1", json!({"x": 1}));
    snap.save_original("k1", json!({"x": 2}));
    let backup_preserved = snap.get_original("k1") == Some(json!({"x": 1}));

    let st_store = SettingsStore::new(Some(&tmp_dir));
    let mut p = Map::new();
    p.insert("theme".into(), json!("light"));
    let light_ok = st_store.update(&p).theme == "light";
    p.insert("theme".into(), json!("dark"));
    let dark_ok = st_store.update(&p).theme == "dark";
    p.insert("theme".into(), json!("system"));
    let settings_ok = light_ok && dark_ok && st_store.update(&p).theme == "system";
    let _ = fs::remove_dir_all(&tmp_dir);

    let (exe_cmd, arg_cmd) = autostart::build_launch_command(&host, true, true);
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
    write_optional_out(
        out_path,
        &serde_json::to_string_pretty(&report).unwrap_or_default(),
    );
    if selftest_ok { 0 } else { 1 }
}

pub fn run_http_smoke(out_path: Option<&str>) -> i32 {
    let svc = AppService::new(Arc::new(WinHost), None);
    let mut srv = match HttpUiServer::start(svc, Some(0)) {
        Ok(s) => s,
        Err(e) => {
            write_optional_out(
                out_path,
                &json!({"http_smoke_ok": false, "error": e}).to_string(),
            );
            return 1;
        }
    };
    let port = srv.port;
    let token = srv.token.clone();

    let (st_root, body_root) = http_req(port, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap_or((0, Vec::new()));
    let html = String::from_utf8_lossy(&body_root);
    let has_token_meta = html.contains(&format!("name=\"ss-token\" content=\"{}\"", token));

    let mut assets_ok = true;
    for path in [
        "/styles/base.css",
        "/styles/shell.css",
        "/styles/style-apple.css",
        "/styles/style-material.css",
        "/styles/style-nothing.css",
        "/styles/style-spatial.css",
        "/core/api.js",
        "/core/store.js",
        "/core/actions.js",
        "/app/theme-bridge.js",
        "/app/render.js",
        "/app/main.js",
    ] {
        let req = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", path);
        let (st, b) = http_req(port, &req).unwrap_or((0, Vec::new()));
        if st != 200 || b.is_empty() {
            assets_ok = false;
        }
    }

    let mut has_four_styles_dual_theme = true;
    for style_path in [
        "/styles/style-apple.css",
        "/styles/style-material.css",
        "/styles/style-nothing.css",
        "/styles/style-spatial.css",
    ] {
        let req = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", style_path);
        let (st_s, body_s) = http_req(port, &req).unwrap_or((0, Vec::new()));
        let css = String::from_utf8_lossy(&body_s);
        if st_s != 200 || !css.contains("[data-theme=\"light\"]") || !css.contains("[data-theme=\"dark\"]") {
            has_four_styles_dual_theme = false;
        }
    }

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
    let clash_ok =
        st_clash == 200 && String::from_utf8_lossy(&body_clash).contains("mcdn.bilivideo.cn");

    let req_dns = format!(
        "POST /api/get_dns_status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        token
    );
    let (st_dns, body_dns) = http_req(port, &req_dns).unwrap_or((0, Vec::new()));
    let dns_ok = st_dns == 200 && serde_json::from_slice::<Value>(&body_dns).is_ok();

    srv.stop();

    let ok = st_root == 200
        && has_token_meta
        && assets_ok
        && has_four_styles_dual_theme
        && ico_ok
        && st_unauth == 403
        && clash_ok
        && dns_ok;
    let report = json!({
        "http_smoke_ok": ok,
        "port": port,
        "root_status": st_root,
        "has_token_meta": has_token_meta,
        "assets_ok": assets_ok,
        "has_four_styles_dual_theme": has_four_styles_dual_theme,
        "ico_ok": ico_ok,
        "ico_len": body_ico.len(),
        "unauth_status": st_unauth,
        "clash_ok": clash_ok,
        "dns_ok": dns_ok,
    });
    write_optional_out(
        out_path,
        &serde_json::to_string_pretty(&report).unwrap_or_default(),
    );
    if ok { 0 } else { 1 }
}

pub fn run_ui_smoke(out_path: Option<&str>) -> i32 {
    let svc = AppService::new(Arc::new(WinHost), None);
    let mut srv = match HttpUiServer::start(svc, Some(0)) {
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
    let res = webview_win::run_ui_window(&url, false, "apple", true);
    let tray_probe = crate::platform::tray::probe_tray_registration();
    let tray_ok = tray_probe.is_ok();
    let tray_err = tray_probe.err();
    srv.stop();
    match res {
        Ok(ready) => {
            let ok = ready && tray_ok;
            write_optional_out(
                out_path,
                &serde_json::to_string_pretty(&json!({
                    "ui_smoke_ok": ok,
                    "webview_ready": ready,
                    "tray_probe_ok": tray_ok,
                    "tray_probe_error": tray_err,
                }))
                .unwrap_or_default(),
            );
            if ok { 0 } else { 1 }
        }
        Err(e) => {
            write_optional_out(
                out_path,
                &serde_json::to_string_pretty(&json!({
                    "ui_smoke_ok": false,
                    "error": e,
                    "tray_probe_ok": tray_ok,
                    "tray_probe_error": tray_err,
                }))
                .unwrap_or_default(),
            );
            1
        }
    }
}

pub fn run_mem_bench(out_path: Option<&str>) -> i32 {
    let svc = AppService::new(Arc::new(WinHost), None);
    let mut http = match HttpUiServer::start(svc, Some(0)) {
        Ok(s) => s,
        Err(e) => {
            write_optional_out(
                out_path,
                &json!({"mem_bench_ok": false, "error": e}).to_string(),
            );
            return 1;
        }
    };
    let mut dns = match SmartDnsServer::start("127.0.0.1", 0, vec![], true, vec![], true) {
        Ok(s) => s,
        Err(e) => {
            http.stop();
            write_optional_out(
                out_path,
                &json!({"mem_bench_ok": false, "error": e}).to_string(),
            );
            return 1;
        }
    };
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
    write_optional_out(
        out_path,
        &serde_json::to_string_pretty(&report).unwrap_or_default(),
    );
    if ws_mb > 0.0 { 0 } else { 1 }
}
