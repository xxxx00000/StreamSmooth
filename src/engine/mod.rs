//! Deep application orchestration module (`AppService`).
//! Owns all business workflows behind a single clean interface, decoupled from HTTP/Tray transport.

pub mod autostart;
pub mod diagnostics;
pub mod gpu_tuning;
pub mod network_tuning;

use crate::dns::DnsGuard;
use crate::platform::{to_wide, HostPort};
use crate::store::{SettingsStore, SnapshotStore};
use serde_json::{json, Map, Value};
use std::net::ToSocketAddrs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::UI::Shell::ShellExecuteW;

pub struct AppService {
    pub host: Arc<dyn HostPort>,
    pub snapshots: Arc<SnapshotStore>,
    pub settings: Arc<SettingsStore>,
    pub dns: Arc<DnsGuard>,
    pub quit_requested: AtomicBool,
}

impl AppService {
    pub fn new(host: Arc<dyn HostPort>, data_dir: Option<&Path>) -> Arc<Self> {
        let snapshots = Arc::new(SnapshotStore::new(data_dir));
        let settings = Arc::new(SettingsStore::new(Some(&snapshots.base_dir)));
        let dns = Arc::new(DnsGuard::new(host.clone(), snapshots.clone()));
        Arc::new(Self {
            host,
            snapshots,
            settings,
            dns,
            quit_requested: AtomicBool::new(false),
        })
    }

    pub fn dns_status_summary(&self) -> String {
        let st = self.dns.get_status();
        if st.running {
            format!("Smart DNS 运行中（已拦截 {} 次）", st.stats.pcdn_blocked)
        } else {
            "Smart DNS 未开启".to_string()
        }
    }

    pub fn emergency_cleanup(&self) {
        self.dns.emergency_restore();
        network_tuning::restore_wlan_autoconfig_if_managed(self.host.as_ref(), &self.snapshots);
    }

    pub fn restore_wlan_if_managed(&self) {
        network_tuning::restore_wlan_autoconfig_if_managed(self.host.as_ref(), &self.snapshots);
    }

    pub fn sync_webview2_now(&self) -> Value {
        network_tuning::sync_webview2_optimizations(self.host.as_ref(), &self.snapshots)
    }

    pub fn find_newest_webview2_path(&self) -> Option<String> {
        diagnostics::find_newest_webview2_path(self.host.as_ref())
    }

    pub fn run_startup_sequence(&self, is_autostart_boot: bool, stop: &AtomicBool) {
        let st = self.settings.load();
        if self.host.is_admin() {
            network_tuning::heal_wlan_autoconfig_if_disconnected(
                self.host.as_ref(),
                &self.snapshots,
            );
        }

        let max_wait_iters = if is_autostart_boot { 15 } else { 3 };
        let wait_ms = if is_autostart_boot { 2000 } else { 1000 };
        for _ in 0..max_wait_iters {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if diagnostics::has_default_ipv4_route(self.host.as_ref()) {
                break;
            }
            self.host.sleep_ms(wait_ms);
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }

        // Rescues orphaned 127.0.0.1/::1 DNS even in standard user mode; auto-enables when admin
        self.dns
            .startup_recover_or_enable(st.auto_dns_on_boot, st.filter_video_ipv6, st.custom_rules);

        if is_autostart_boot && self.host.is_admin() && st.auto_disable_wlan_scan_on_boot {
            let _ = network_tuning::safe_disable_wlan_scan_after_connected(
                self.host.as_ref(),
                &self.snapshots,
                30,
            );
        }
    }

    pub fn run_resume_wlan_sequence(&self, stop: &AtomicBool) {
        if !self.host.is_admin() || stop.load(Ordering::Relaxed) {
            return;
        }
        if self.settings.load().auto_disable_wlan_scan_on_boot {
            let _ = network_tuning::safe_disable_wlan_scan_after_connected(
                self.host.as_ref(),
                &self.snapshots,
                30,
            );
        }
    }

    pub fn restore_all(&self) -> Value {
        let h = self.host.as_ref();
        let mut messages = Vec::new();
        let r_dns = self.dns.disable();
        if let Some(m) = r_dns.get("message").and_then(|v| v.as_str()) {
            messages.push(m.to_string());
        }
        if autostart::get_autostart_status(h)
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            if let Some(m) = autostart::set_autostart(h, false, true, &self.snapshots)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("user_gpu_preferences") {
            if let Some(m) = gpu_tuning::bind_apps_to_dgpu(h, None, false, &self.snapshots)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("wlan_power_ac") {
            if let Some(m) = network_tuning::set_wlan_power_saving(h, false, &self.snapshots)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("browser_quic_policy") {
            if let Some(m) = network_tuning::set_browser_quic(h, false, &self.snapshots)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("fw_block_video_ipv6") && h.is_admin() {
            if let Some(m) =
                network_tuning::set_video_apps_block_ipv6(h, false, &self.snapshots, None)
                    .get("message")
                    .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("tcp_global_params") {
            if let Some(m) = network_tuning::set_tcp_low_jitter(h, false, &self.snapshots)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("wlan_autoconfig") {
            let iface = self
                .snapshots
                .get_original("wlan_autoconfig")
                .and_then(|v| {
                    v.get("interface")
                        .and_then(|x| x.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| "WLAN".to_string());
            if let Some(m) =
                network_tuning::set_wlan_background_scan(h, false, &iface, &self.snapshots)
                    .get("message")
                    .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        if self.snapshots.has_backup("win11_mpo") {
            if let Some(m) = gpu_tuning::set_mpo_disabled(h, false, &self.snapshots)
                .get("message")
                .and_then(|v| v.as_str())
            {
                messages.push(m.to_string());
            }
        }
        self.snapshots.log("INFO", "RESTORE_ALL", "执行全量恢复默认");
        let joined = messages
            .into_iter()
            .filter(|m| !m.is_empty())
            .collect::<Vec<_>>()
            .join("；");
        json!({ "ok": true, "message": joined })
    }

    pub fn dispatch(&self, method: &str, args: &[Value]) -> Result<Value, String> {
        let h = self.host.as_ref();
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
            "run_audit" => diagnostics::run_full_audit(h),
            "get_settings" => serde_json::to_value(self.settings.load()).unwrap_or(json!({})),
            "save_settings" => {
                let patch = args
                    .first()
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                let updated = self.settings.update(&patch);
                serde_json::to_value(updated).unwrap_or(json!({}))
            }
            "get_autostart_status" => autostart::get_autostart_status(h),
            "set_autostart" => {
                let enable = arg_bool(0, false);
                let start_min = self.settings.load().start_minimized;
                autostart::set_autostart(h, enable, start_min, &self.snapshots)
            }
            "get_dns_status" => serde_json::to_value(self.dns.get_status()).unwrap_or(json!({})),
            "enable_dns_guard" => {
                let filter_v6 = arg_bool(0, true);
                let rules = arg_str_vec(1);
                let mut patch = Map::new();
                patch.insert("filter_video_ipv6".into(), json!(filter_v6));
                patch.insert("custom_rules".into(), json!(rules));
                self.settings.update(&patch);
                self.dns.enable(filter_v6, rules)
            }
            "disable_dns_guard" => self.dns.disable(),
            "update_dns_options" => {
                let filter_v6 = arg_bool(0, true);
                let rules = arg_str_vec(1);
                let mut patch = Map::new();
                patch.insert("filter_video_ipv6".into(), json!(filter_v6));
                patch.insert("custom_rules".into(), json!(rules));
                self.settings.update(&patch);
                if self.dns.set_options(filter_v6, rules) {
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
                        "message": format!("未拦截：{} 仍被解析（耗时 {} ms），请先开启 Smart DNS 守护", domain, ms),
                    }),
                    Err(_) => json!({
                        "ok": true,
                        "message": format!("拦截生效：{} 在 {} ms 内被阻断，播放器将自动切换商业 CDN", domain, ms),
                    }),
                }
            }
            "set_browser_quic" => {
                network_tuning::set_browser_quic(h, arg_bool(0, true), &self.snapshots)
            }
            "set_video_apps_block_ipv6" => network_tuning::set_video_apps_block_ipv6(
                h,
                arg_bool(0, true),
                &self.snapshots,
                None,
            ),
            "set_tcp_low_jitter" => {
                network_tuning::set_tcp_low_jitter(h, arg_bool(0, true), &self.snapshots)
            }
            "set_wlan_background_scan" => network_tuning::set_wlan_background_scan(
                h,
                arg_bool(0, true),
                &arg_str(1, ""),
                &self.snapshots,
            ),
            "set_wlan_power_saving" => {
                network_tuning::set_wlan_power_saving(h, arg_bool(0, true), &self.snapshots)
            }
            "get_clash_rules" => json!(network_tuning::generate_clash_pcdn_rules()),
            "set_mpo_disabled" => {
                gpu_tuning::set_mpo_disabled(h, arg_bool(0, true), &self.snapshots)
            }
            "bind_all_dgpu" => {
                gpu_tuning::bind_apps_to_dgpu(h, None, arg_bool(0, true), &self.snapshots)
            }
            "create_browser_shortcut" => gpu_tuning::create_optimized_browser_shortcut(
                h,
                &arg_str(0, ""),
                &arg_str(1, "d3d11on12"),
                arg_bool(2, true),
            ),
            "get_backups_and_logs" => json!({
                "backups": self.snapshots.get_all_backups(),
                "logs": self.snapshots.get_logs(120),
            }),
            "sync_webview2_optimizations" => self.sync_webview2_now(),
            "restore_all" => self.restore_all(),
            "relaunch_as_admin" => {
                if h.is_admin() {
                    json!({ "ok": true, "message": "当前已是管理员权限" })
                } else {
                    let exe = h.current_exe();
                    let verb = to_wide("runas");
                    let exe_w = to_wide(&exe);
                    let params_w = to_wide("--relaunch-wait");
                    let rc = unsafe {
                        ShellExecuteW(
                            std::ptr::null_mut(),
                            verb.as_ptr(),
                            exe_w.as_ptr(),
                            params_w.as_ptr(),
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
                        self.quit_requested.store(true, Ordering::SeqCst);
                        let dns_clone = self.dns.clone();
                        let host_clone = self.host.clone();
                        let snap_clone = self.snapshots.clone();
                        thread::spawn(move || {
                            thread::sleep(Duration::from_millis(150));
                            crate::platform::webview_win::close_existing_ui_window();
                            dns_clone.emergency_restore();
                            network_tuning::restore_wlan_autoconfig_if_managed(
                                host_clone.as_ref(),
                                &snap_clone,
                            );
                            std::process::exit(0);
                        });
                        json!({
                            "ok": true,
                            "message": "正在切换至管理员实例…",
                        })
                    }
                }
            }
            other => return Err(format!("Unknown API method: {}", other)),
        };
        Ok(val)
    }
}
