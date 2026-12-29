//! Lightweight pure-std loopback HTTP server & Edge `--app=` UI launcher.
//! Frees 100% of browser memory when the user closes the dashboard window.

use crate::autostart;
use crate::backup::BackupManager;
use crate::diagnostics;
use crate::dns_guard::SystemDnsBinder;
use crate::gpu_optimizer;
use crate::net_optimizer;
use crate::settings::SettingsManager;
use crate::tray::APP_ICON_BYTES;
use crate::util::{generate_token, is_admin, to_wide};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::UI::Shell::ShellExecuteW;

pub const UI_HTML: &str = include_str!("../ui/index.html");
const DEFAULT_UI_PORT: u16 = 17853;

pub struct AppCore {
    pub backup_mgr: Arc<BackupManager>,
    pub settings_mgr: Arc<SettingsManager>,
    pub dns_binder: Arc<SystemDnsBinder>,
    pub quit_requested: AtomicBool,
}

impl AppCore {
    pub fn new() -> Arc<Self> {
        let backup_mgr = Arc::new(BackupManager::new(None));
        let settings_mgr = Arc::new(SettingsManager::new(Some(&backup_mgr.base_dir)));
        let dns_binder = Arc::new(SystemDnsBinder::new(backup_mgr.clone()));
        Arc::new(Self {
            backup_mgr,
            settings_mgr,
            dns_binder,
            quit_requested: AtomicBool::new(false),
        })
    }

    pub fn restore_all(&self) -> Value {
        let mut messages = Vec::new();
        let r_dns = self.dns_binder.disable();
        if let Some(m) = r_dns.get("message").and_then(|v| v.as_str()) {
            messages.push(m.to_string());
        }
        if autostart::get_autostart_status()
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            if let Some(m) = autostart::set_autostart(false, true, &self.backup_mgr)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("user_gpu_preferences") {
            if let Some(m) = gpu_optimizer::bind_apps_to_dgpu(None, false, &self.backup_mgr)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("wlan_power_ac") {
            if let Some(m) = net_optimizer::set_wlan_power_saving(false, &self.backup_mgr)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("browser_quic_policy") {
            if let Some(m) = net_optimizer::set_browser_quic(false, &self.backup_mgr)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("fw_block_video_ipv6") && is_admin() {
            if let Some(m) =
                net_optimizer::set_video_apps_block_ipv6(false, &self.backup_mgr, None)
                    .get("message")
                    .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("tcp_global_params") {
            if let Some(m) = net_optimizer::set_tcp_low_jitter(false, &self.backup_mgr)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("wlan_autoconfig") {
            let iface = self
                .backup_mgr
                .get_original("wlan_autoconfig")
                .and_then(|v| {
                    v.get("interface")
                        .and_then(|x| x.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| "WLAN".to_string());
            if let Some(m) =
                net_optimizer::set_wlan_background_scan(false, &iface, &self.backup_mgr)
                    .get("message")
                    .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.backup_mgr.has_backup("win11_mpo") {
            if let Some(m) = gpu_optimizer::set_mpo_disabled(false, &self.backup_mgr)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        self.backup_mgr.log("INFO", "RESTORE_ALL", "执行全量恢复默认");
        let joined = messages
            .into_iter()
            .filter(|m| !m.is_empty())
            .collect::<Vec<_>>()
            .join("；");
        json!({ "ok": true, "message": joined })
    }

    pub fn dispatch(&self, method: &str, args: &[Value]) -> Result<Value, String> {
        let arg_bool = |idx: usize, default: bool| {
            args.get(idx).and_then(|v| v.as_bool()).unwrap_or(default)
        };
        let arg_str = |idx: usize, default: &str| {
            args.get(idx)
                .and_then(|v| v.as_str())
                .unwrap_or(default)
                .to_string()
        };
        let arg_str_vec = |idx: usize| -> Vec<String> {
            args.get(idx)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };

        let val = match method {
            "run_audit" => diagnostics::run_full_audit(),
            "get_settings" => serde_json::to_value(self.settings_mgr.load()).unwrap_or(json!({})),
            "save_settings" => {
                let patch = args
                    .first()
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                let updated = self.settings_mgr.update(&patch);
                serde_json::to_value(updated).unwrap_or(json!({}))
            }
            "get_autostart_status" => autostart::get_autostart_status(),
            "set_autostart" => {
                let enable = arg_bool(0, false);
                let start_min = self.settings_mgr.load().start_minimized;
                autostart::set_autostart(enable, start_min, &self.backup_mgr)
            }
            "get_dns_status" => {
                serde_json::to_value(self.dns_binder.get_status()).unwrap_or(json!({}))
            }
            "enable_dns_guard" => {
                let filter_v6 = arg_bool(0, true);
                let rules = arg_str_vec(1);
                let mut patch = Map::new();
                patch.insert("filter_video_ipv6".into(), json!(filter_v6));
                patch.insert("custom_rules".into(), json!(rules));
                self.settings_mgr.update(&patch);
                self.dns_binder.enable(filter_v6, rules)
            }
            "disable_dns_guard" => self.dns_binder.disable(),
            "update_dns_options" => {
                let filter_v6 = arg_bool(0, true);
                let rules = arg_str_vec(1);
                let mut patch = Map::new();
                patch.insert("filter_video_ipv6".into(), json!(filter_v6));
                patch.insert("custom_rules".into(), json!(rules));
                self.settings_mgr.update(&patch);
                if self.dns_binder.set_options(filter_v6, rules) {
                    json!({ "ok": true, "message": "已实时更新 Smart DNS 过滤选项" })
                } else {
                    json!({ "ok": true, "message": "选项已保存，将在启动 Smart DNS 时生效" })
                }
            }
            "test_pcdn_probe" => {
                let domain = "xy111x111x111x111xy.mcdn.bilivideo.cn";
                let t0 = Instant::now();
                let res = (domain, 443u16).to_socket_addrs();
                let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
                match res {
                    Ok(_) => json!({
                        "ok": false,
                        "message": format!("未拦截：{} 仍被解析（耗时 {}ms），请先开启 Smart DNS 守护", domain, ms),
                    }),
                    Err(_) => json!({
                        "ok": true,
                        "message": format!("拦截生效！{} 在 {}ms 内被阻断，播放器将自动切换商业 CDN", domain, ms),
                    }),
                }
            }
            "set_browser_quic" => net_optimizer::set_browser_quic(arg_bool(0, true), &self.backup_mgr),
            "set_video_apps_block_ipv6" => {
                net_optimizer::set_video_apps_block_ipv6(arg_bool(0, true), &self.backup_mgr, None)
            }
            "set_tcp_low_jitter" => {
                net_optimizer::set_tcp_low_jitter(arg_bool(0, true), &self.backup_mgr)
            }
            "set_wlan_background_scan" => net_optimizer::set_wlan_background_scan(
                arg_bool(0, true),
                &arg_str(1, ""),
                &self.backup_mgr,
            ),
            "set_wlan_power_saving" => {
                net_optimizer::set_wlan_power_saving(arg_bool(0, true), &self.backup_mgr)
            }
            "get_clash_rules" => json!(net_optimizer::generate_clash_pcdn_rules()),
            "set_mpo_disabled" => {
                gpu_optimizer::set_mpo_disabled(arg_bool(0, true), &self.backup_mgr)
            }
            "bind_all_dgpu" => {
                gpu_optimizer::bind_apps_to_dgpu(None, arg_bool(0, true), &self.backup_mgr)
            }
            "create_browser_shortcut" => gpu_optimizer::create_optimized_browser_shortcut(
                &arg_str(0, ""),
                &arg_str(1, "d3d11on12"),
                arg_bool(2, true),
            ),
            "get_backups_and_logs" => json!({
                "backups": self.backup_mgr.get_all_backups(),
                "logs": self.backup_mgr.get_logs(120),
            }),
            "sync_webview2_optimizations" => {
                net_optimizer::sync_webview2_optimizations(&self.backup_mgr)
            }
            "restore_all" => self.restore_all(),
            "relaunch_as_admin" => {
                if is_admin() {
                    json!({ "ok": true, "message": "当前已是管理员权限" })
                } else {
                    let exe = std::env::current_exe()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let verb = to_wide("runas");
                    let exe_w = to_wide(&exe);
                    let rc = unsafe {
                        ShellExecuteW(
                            std::ptr::null_mut(),
                            verb.as_ptr(),
                            exe_w.as_ptr(),
                            std::ptr::null(),
                            std::ptr::null(),
                            1,
                        )
                    } as isize;
                    if rc <= 32 {
                        json!({
                            "ok": false,
                            "message": format!("UAC 提权请求被取消或失败 (code={})", rc),
                        })
                    } else {
                        self.dns_binder.emergency_restore();
                        self.quit_requested.store(true, Ordering::SeqCst);
                        std::process::exit(0);
                    }
                }
            }
            other => return Err(format!("Unknown API method: {}", other)),
        };
        Ok(val)
    }
}

pub struct HttpUiServer {
    pub port: u16,
    pub token: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpUiServer {
    pub fn start(core: Arc<AppCore>, preferred_port: Option<u16>) -> Result<Self, String> {
        let port_try = preferred_port.unwrap_or(DEFAULT_UI_PORT);
        let listener = TcpListener::bind(("127.0.0.1", port_try))
            .or_else(|_| TcpListener::bind(("127.0.0.1", 0)))
            .map_err(|e| format!("无法绑定本地 UI HTTP 端口: {}", e))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;

        let token = generate_token();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let token_clone = token.clone();

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let core = core.clone();
                        let tok = token_clone.clone();
                        thread::spawn(move || handle_client(stream, &core, &tok));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(35));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });

        Ok(Self {
            port,
            token,
            stop,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/?token={}", self.port, self.token)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for HttpUiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, core: &AppCore, expected_token: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > 65536 {
                    write_response(&mut stream, "413 Payload Too Large", "text/plain", b"Too large");
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut auth_token = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            } else if kl == "x-auth-token" {
                auth_token = val.to_string();
            }
        }
    }

    let body_start = header_end + 4;
    if content_length > 1024 * 1024 {
        write_response(&mut stream, "413 Payload Too Large", "text/plain", b"Too large");
        return;
    }
    while buf.len() < body_start + content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let body_slice = if buf.len() >= body_start {
        let end = (body_start + content_length).min(buf.len());
        &buf[body_start..end]
    } else {
        &[]
    };

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let meta = format!("<meta name=\"ss-token\" content=\"{}\">", expected_token);
            let html = UI_HTML.replace("</head>", &format!("  {}\n</head>", meta));
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/favicon.ico") => {
            write_response(&mut stream, "200 OK", "image/x-icon", APP_ICON_BYTES);
        }
        ("POST", p) if p.starts_with("/api/") => {
            if auth_token != expected_token {
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"ok":false,"error":"forbidden"}"#,
                );
                return;
            }
            let api_method = &p["/api/".len()..];
            let args: Vec<Value> = if body_slice.is_empty() {
                Vec::new()
            } else {
                match serde_json::from_slice::<Value>(body_slice) {
                    Ok(Value::Object(m)) => m
                        .get("args")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default(),
                    Ok(Value::Array(a)) => a,
                    _ => Vec::new(),
                }
            };
            match core.dispatch(api_method, &args) {
                Ok(val) => {
                    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e }))
                        .unwrap_or_else(|_| b"{}".to_vec());
                    write_response(
                        &mut stream,
                        "404 Not Found",
                        "application/json; charset=utf-8",
                        &body,
                    );
                }
            }
        }
        _ => {
            write_response(&mut stream, "404 Not Found", "text/plain", b"Not found");
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Launch StreamSmooth's own native Win32 WebView2 child window (never launches Edge browser).
/// Closing the window terminates the child process and frees 100% of WebView2 RAM.
pub fn launch_app_window(url: &str) {
    if crate::webview_win::focus_existing_ui_window() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = Command::new(exe)
        .args(["--ui-window", url])
        .creation_flags(crate::util::CREATE_NO_WINDOW)
        .spawn();
}
