//! Persistent snapshot backup and operation log manager compatible with v1.x JSON format.

use crate::util::{default_data_dir, now_datetime, now_iso};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_LOGS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub action: String,
    pub detail: String,
}

pub struct BackupManager {
    pub base_dir: PathBuf,
    backup_file: PathBuf,
    log_file: PathBuf,
    lock: Mutex<()>,
}

impl BackupManager {
    pub fn new(base_dir: Option<&Path>) -> Self {
        let dir = base_dir
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let _ = fs::create_dir_all(&dir);
        let backup_file = dir.join("backup_state.json");
        let log_file = dir.join("operations.log");
        Self {
            base_dir: dir,
            backup_file,
            log_file,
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

    /// Return the raw original value for `key` (returns `Some(Value::Null)` if saved as null).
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

    /// Return the most recent log entries (newest first).
    pub fn get_logs(&self, limit: usize) -> Vec<LogEntry> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let text = match fs::read_to_string(&self.log_file) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let lim = limit.max(1);
        text.lines()
            .rev()
            .take(lim)
            .filter_map(|raw| serde_json::from_str::<LogEntry>(raw).ok())
            .collect()
    }
}
