//! Persistent user preferences compatible with v1.x `settings.json`.

use crate::util::default_data_dir;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    pub start_minimized: bool,
    pub auto_dns_on_boot: bool,
    pub auto_disable_wlan_scan_on_boot: bool,
    pub filter_video_ipv6: bool,
    pub custom_rules: Vec<String>,
    pub theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            start_minimized: true,
            auto_dns_on_boot: true,
            auto_disable_wlan_scan_on_boot: false,
            filter_video_ipv6: true,
            custom_rules: Vec::new(),
            theme: "system".to_string(),
        }
    }
}

fn valid_theme(t: &str) -> String {
    match t {
        "system" | "light" | "dark" => t.to_string(),
        _ => "system".to_string(),
    }
}

pub struct SettingsManager {
    pub settings_file: PathBuf,
    lock: Mutex<()>,
}

impl SettingsManager {
    pub fn new(base_dir: Option<&Path>) -> Self {
        let dir = base_dir
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let _ = fs::create_dir_all(&dir);
        Self {
            settings_file: dir.join("settings.json"),
            lock: Mutex::new(()),
        }
    }

    fn load_unlocked(&self) -> Settings {
        let mut st = Settings::default();
        if let Ok(text) = fs::read_to_string(&self.settings_file) {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
                apply_patch(&mut st, &map);
            }
        }
        st.theme = valid_theme(&st.theme);
        st
    }

    fn save_unlocked(&self, st: &Settings) {
        let tmp = self.settings_file.with_extension("tmp");
        if let Ok(text) = serde_json::to_string_pretty(st) {
            if fs::write(&tmp, text).is_ok() {
                let _ = fs::rename(&tmp, &self.settings_file);
            }
        }
    }

    pub fn load(&self) -> Settings {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_unlocked()
    }

    pub fn update(&self, patch: &Map<String, Value>) -> Settings {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut current = self.load_unlocked();
        apply_patch(&mut current, patch);
        current.theme = valid_theme(&current.theme);
        self.save_unlocked(&current);
        current
    }

    #[allow(dead_code)]
    pub fn reset(&self) -> Settings {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let defaults = Settings::default();
        self.save_unlocked(&defaults);
        defaults
    }
}

fn apply_patch(st: &mut Settings, patch: &Map<String, Value>) {
    if let Some(v) = patch.get("start_minimized").and_then(|v| v.as_bool()) {
        st.start_minimized = v;
    }
    if let Some(v) = patch.get("auto_dns_on_boot").and_then(|v| v.as_bool()) {
        st.auto_dns_on_boot = v;
    }
    if let Some(v) = patch
        .get("auto_disable_wlan_scan_on_boot")
        .and_then(|v| v.as_bool())
    {
        st.auto_disable_wlan_scan_on_boot = v;
    }
    if let Some(v) = patch.get("filter_video_ipv6").and_then(|v| v.as_bool()) {
        st.filter_video_ipv6 = v;
    }
    if let Some(arr) = patch.get("custom_rules").and_then(|v| v.as_array()) {
        st.custom_rules = arr
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect();
    }
    if let Some(t) = patch.get("theme").and_then(|v| v.as_str()) {
        st.theme = valid_theme(t);
    }
}
