//! Deep persistence module: `SnapshotStore` (first-write-wins + JSONL logs) and `SettingsStore`.
//! Preserves 100% file compatibility with v1.x/v2.x `%LOCALAPPDATA%\StreamSmooth\` files.

use crate::platform::{default_data_dir, now_datetime, now_iso};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_LOGS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub action: String,
    pub detail: String,
}

pub struct SnapshotStore {
    pub base_dir: PathBuf,
    backup_file: PathBuf,
    log_file: PathBuf,
    lock: Mutex<()>,
}

impl SnapshotStore {
    pub fn new(base_dir: Option<&Path>) -> Self {
        let dir = base_dir
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let _ = fs::create_dir_all(&dir);
        Self {
            backup_file: dir.join("backup_state.json"),
            log_file: dir.join("operations.log"),
            base_dir: dir,
            lock: Mutex::new(()),
        }
    }

    fn read_backups_unlocked(&self) -> Map<String, Value> {
        if !self.backup_file.exists() {
            return Map::new();
        }
        fs::read_to_string(&self.backup_file)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .unwrap_or_default()
    }

    fn write_backups_unlocked(&self, data: &Map<String, Value>) {
        let tmp = self.backup_file.with_extension("tmp");
        if let Ok(text) = serde_json::to_string_pretty(&Value::Object(data.clone())) {
            if fs::write(&tmp, text).is_ok() {
                let _ = fs::rename(&tmp, &self.backup_file);
            }
        }
    }

    /// Persist original value for `key` if not already saved (first-write-wins).
    pub fn save_original(&self, key: &str, value: Value) -> bool {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut data = self.read_backups_unlocked();
        if data.contains_key(key) {
            return false;
        }
        data.insert(
            key.to_string(),
            json!({
                "value": value,
                "saved_at": now_iso(),
            }),
        );
        self.write_backups_unlocked(&data);
        true
    }

    pub fn get_original(&self, key: &str) -> Option<Value> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let data = self.read_backups_unlocked();
        data.get(key)
            .and_then(|entry| entry.as_object())
            .and_then(|obj| obj.get("value").cloned())
    }

    pub fn has_backup(&self, key: &str) -> bool {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.read_backups_unlocked().contains_key(key)
    }

    pub fn get_all_backups(&self) -> Map<String, Value> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.read_backups_unlocked()
    }

    pub fn clear_backup(&self, key: Option<&str>) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        match key {
            None => {
                if self.backup_file.exists() {
                    let _ = fs::remove_file(&self.backup_file);
                }
            }
            Some(k) => {
                let mut data = self.read_backups_unlocked();
                if data.remove(k).is_some() {
                    self.write_backups_unlocked(&data);
                }
            }
        }
    }

    pub fn log(&self, level: &str, action: &str, detail: &str) -> LogEntry {
        let entry = LogEntry {
            time: now_datetime(),
            level: level.to_uppercase(),
            action: action.to_string(),
            detail: detail.to_string(),
        };
        let line = serde_json::to_string(&entry).unwrap_or_default();
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut lines: Vec<String> = fs::read_to_string(&self.log_file)
            .map(|s| s.lines().map(String::from).collect())
            .unwrap_or_default();
        lines.push(line);
        if lines.len() > MAX_LOGS {
            let start = lines.len() - MAX_LOGS;
            lines = lines.split_off(start);
        }
        let mut out = lines.join("\n");
        out.push('\n');
        let _ = fs::write(&self.log_file, out);
        entry
    }

    /// Return most recent log entries (newest first).
    pub fn get_logs(&self, limit: usize) -> Vec<LogEntry> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let text = match fs::read_to_string(&self.log_file) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        text.lines()
            .rev()
            .take(limit.max(1))
            .filter_map(|raw| serde_json::from_str::<LogEntry>(raw).ok())
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    pub start_minimized: bool,
    pub auto_dns_on_boot: bool,
    pub auto_disable_wlan_scan_on_boot: bool,
    pub filter_video_ipv6: bool,
    pub custom_rules: Vec<String>,
    pub theme: String,
    #[serde(default = "default_ui_style")]
    pub ui_style: String,
}

fn default_ui_style() -> String {
    "apple".to_string()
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
            ui_style: default_ui_style(),
        }
    }
}

fn valid_theme(t: &str) -> String {
    match t {
        "system" | "light" | "dark" => t.to_string(),
        _ => "system".to_string(),
    }
}

fn valid_ui_style(s: &str) -> String {
    match s {
        "apple" | "material" | "nothing" | "spatial" => s.to_string(),
        _ => "apple".to_string(),
    }
}

pub struct SettingsStore {
    pub settings_file: PathBuf,
    lock: Mutex<()>,
}

impl SettingsStore {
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
        st.ui_style = valid_ui_style(&st.ui_style);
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
        current.ui_style = valid_ui_style(&current.ui_style);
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
    if let Some(s) = patch.get("ui_style").and_then(|v| v.as_str()) {
        st.ui_style = valid_ui_style(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_first_write_wins_and_log_cap() {
        let tmp = std::env::temp_dir().join(format!("ss_v3_snap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let store = SnapshotStore::new(Some(&tmp));
        assert!(store.save_original("mpo", Value::Null));
        assert!(!store.save_original("mpo", json!(5)));
        assert_eq!(store.get_original("mpo"), Some(Value::Null));

        assert!(store.save_original("dns", json!(["192.168.5.1"])));
        let reloaded = SnapshotStore::new(Some(&tmp));
        assert_eq!(reloaded.get_original("dns"), Some(json!(["192.168.5.1"])));

        for i in 0..510 {
            reloaded.log("info", "ROTATE", &format!("entry-{}", i));
        }
        let all = reloaded.get_logs(600);
        assert_eq!(all.len(), MAX_LOGS);
        assert_eq!(all[0].detail, "entry-509");

        reloaded.clear_backup(Some("dns"));
        assert!(!reloaded.has_backup("dns"));
        assert!(reloaded.has_backup("mpo"));
        reloaded.clear_backup(None);
        assert!(reloaded.get_all_backups().is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn settings_atomic_persistence_and_theme_validation() {
        let tmp = std::env::temp_dir().join(format!("ss_v3_set_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let store = SettingsStore::new(Some(&tmp));
        let init = store.load();
        assert_eq!(init.theme, "system");
        assert_eq!(init.ui_style, "apple");
        assert!(init.start_minimized);

        let mut p = Map::new();
        p.insert("theme".into(), json!("dark"));
        p.insert("ui_style".into(), json!("nothing"));
        p.insert("auto_disable_wlan_scan_on_boot".into(), json!(true));
        p.insert("custom_rules".into(), json!(["*.example.net"]));
        let updated = store.update(&p);
        assert_eq!(updated.theme, "dark");
        assert_eq!(updated.ui_style, "nothing");
        assert!(updated.auto_disable_wlan_scan_on_boot);
        assert_eq!(updated.custom_rules, vec!["*.example.net"]);

        let reloaded = SettingsStore::new(Some(&tmp)).load();
        assert_eq!(reloaded, updated);

        let mut p2 = Map::new();
        p2.insert("ui_style".into(), json!("spatial"));
        assert_eq!(store.update(&p2).ui_style, "spatial");
        p2.insert("ui_style".into(), json!("material"));
        assert_eq!(store.update(&p2).ui_style, "material");

        p.insert("theme".into(), json!("invalid_neon"));
        p.insert("ui_style".into(), json!("invalid_style"));
        let fallback = store.update(&p);
        assert_eq!(fallback.theme, "system");
        assert_eq!(fallback.ui_style, "apple");
        let reset = store.reset();
        assert_eq!(reset.theme, "system");
        assert_eq!(reset.ui_style, "apple");
        let _ = fs::remove_dir_all(&tmp);
    }
}
