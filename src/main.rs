//! StreamSmooth v3.0 (Pure Rust) — Thin entrypoint wiring `WinHost`, `AppService`, `HttpUiServer`, and Tray.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod dns;
mod engine;
mod platform;
mod store;
mod transport;

use engine::AppService;
use platform::tray::{run_tray_loop, TrayCallbacks};
use platform::win_host::WinHost;
use platform::{default_data_dir, to_wide, webview_win, HostPort, RegHive};
use store::SettingsStore;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use transport::http_server::{launch_app_window, HttpUiServer};
use transport::smoke;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::Threading::CreateMutexW;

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

fn resolve_is_dark(host: &dyn HostPort) -> bool {
    let pref = SettingsStore::new(None).load().theme;
    match pref.as_str() {
        "dark" => true,
        "light" => false,
        _ => host.reg_read_dword(
            RegHive::Hkcu,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            "AppsUseLightTheme",
        ) == Some(0),
    }
}

fn main() {
    let _ = webview_win::enable_per_monitor_dpi_awareness();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let host = Arc::new(WinHost);

    if let Some(url_opt) = find_flag_value(&args, "--ui-window") {
        let Some(url) = url_opt else {
            std::process::exit(1);
        };
        let settings = SettingsStore::new(None).load();
        let is_dark = resolve_is_dark(host.as_ref());
        let res = webview_win::run_ui_window(url, is_dark, &settings.ui_style, false);
        std::process::exit(if res.is_ok() { 0 } else { 1 });
    }
    if let Some(out) = find_flag_value(&args, "--ui-smoke") {
        std::process::exit(smoke::run_ui_smoke(out));
    }
    if let Some(out) = find_flag_value(&args, "--selftest") {
        std::process::exit(smoke::run_selftest(out));
    }
    if let Some(out) = find_flag_value(&args, "--http-smoke") {
        std::process::exit(smoke::run_http_smoke(out));
    }
    if let Some(out) = find_flag_value(&args, "--mem-bench") {
        std::process::exit(smoke::run_mem_bench(out));
    }
    if args.iter().any(|a| a == "--restore-all") {
        let svc = AppService::new(host, None);
        let res = svc.restore_all();
        let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Single-instance guard (shared mutex name with v2.x); retry during elevated relaunch handoff
    let relaunch_wait = args.iter().any(|a| a == "--relaunch-wait");
    let mutex_name = to_wide("Local\\StreamSmooth_Rust_v2");
    let max_tries = if relaunch_wait { 40 } else { 1 };
    let mut mutex = std::ptr::null_mut();
    let mut already_running = false;
    for attempt in 0..max_tries {
        mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
        already_running = unsafe { GetLastError() == ERROR_ALREADY_EXISTS };
        if !already_running {
            break;
        }
        if attempt + 1 < max_tries {
            if !mutex.is_null() {
                unsafe { CloseHandle(mutex) };
                mutex = std::ptr::null_mut();
            }
            thread::sleep(Duration::from_millis(150));
        }
    }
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

    let svc = AppService::new(host, None);
    let mut http = match HttpUiServer::start(svc.clone(), None) {
        Ok(s) => s,
        Err(e) => {
            svc.snapshots.log("ERROR", "HTTP_UI_START", &e);
            if !mutex.is_null() {
                unsafe { CloseHandle(mutex) };
            }
            return;
        }
    };

    let ui_url = http.url();
    let data_dir = default_data_dir();
    let _ = fs::create_dir_all(&data_dir);
    let old_edge_profile = data_dir.join("UiProfile");
    if old_edge_profile.exists() {
        let _ = fs::remove_dir_all(&old_edge_profile);
    }
    let _ = fs::write(endpoint_file(), &ui_url);

    let daemon_stop = Arc::new(AtomicBool::new(false));

    // Always run startup sequence: rescues orphaned loopback DNS even in standard mode
    {
        let svc_bg = svc.clone();
        let stop_bg = daemon_stop.clone();
        thread::spawn(move || svc_bg.run_startup_sequence(is_autostart_boot, &stop_bg));
    }

    // Pure-Rust directory watcher for silent Edge WebView2 upgrades (startup + every 30 min)
    {
        let svc_watch = svc.clone();
        let stop_watch = daemon_stop.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(2));
            if stop_watch.load(Ordering::Relaxed) {
                return;
            }
            let _ = svc_watch.sync_webview2_now();
            let mut last_wv2 = svc_watch.find_newest_webview2_path();
            let mut ticks: u32 = 0;
            while !stop_watch.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(2));
                ticks += 1;
                if ticks >= 900 {
                    ticks = 0;
                    let cur = svc_watch.find_newest_webview2_path();
                    if cur.is_some() && cur != last_wv2 {
                        last_wv2 = cur;
                        let _ = svc_watch.sync_webview2_now();
                    }
                }
            }
        });
    }

    if !start_minimized {
        let url_open = ui_url.clone();
        thread::spawn(move || {
            webview_win::close_existing_ui_window();
            thread::sleep(Duration::from_millis(80));
            launch_app_window(&url_open);
        });
    }

    let url_show = ui_url.clone();
    let svc_exit = svc.clone();
    let stop_exit = daemon_stop.clone();
    let svc_susp = svc.clone();
    let svc_res = svc.clone();
    let stop_res = daemon_stop.clone();
    let svc_status = svc.clone();
    run_tray_loop(TrayCallbacks {
        on_show: Box::new(move || {
            let u = url_show.clone();
            thread::spawn(move || launch_app_window(&u));
        }),
        on_exit: Box::new(move || {
            stop_exit.store(true, Ordering::SeqCst);
            svc_exit.emergency_cleanup();
        }),
        on_suspend: Box::new(move || svc_susp.restore_wlan_if_managed()),
        on_resume: Box::new(move || {
            let s = svc_res.clone();
            let st = stop_res.clone();
            thread::spawn(move || s.run_resume_wlan_sequence(&st));
        }),
        status_text: Box::new(move || svc_status.dns_status_summary()),
    });

    daemon_stop.store(true, Ordering::SeqCst);
    webview_win::close_existing_ui_window();
    svc.emergency_cleanup();
    http.stop();
    let _ = fs::remove_file(endpoint_file());
    if !mutex.is_null() {
        unsafe { CloseHandle(mutex) };
    }
}
