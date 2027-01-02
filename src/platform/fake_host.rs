//! Deterministic in-memory `HostPort` adapter for offline seam tests.

use crate::platform::{HostPort, RegHive};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

#[derive(Default)]
pub struct FakeState {
    pub admin: bool,
    pub dwords: HashMap<(RegHive, String, String), u32>,
    pub strings: HashMap<(RegHive, String, String), String>,
    pub existing_paths: HashSet<String>,
    pub dirs: HashMap<String, Vec<String>>,
    pub env_vars: HashMap<String, String>,
    pub cmd_handlers: Vec<(String, VecDeque<(i32, String, String)>)>,
    pub cmd_defaults: HashMap<String, (i32, String, String)>,
    pub ps_handlers: Vec<(String, VecDeque<(i32, String, String)>)>,
    pub ps_defaults: HashMap<String, (i32, String, String)>,
    pub recorded_cmds: Vec<String>,
    pub recorded_ps: Vec<String>,
    pub exe_path: String,
}

pub struct FakeHost {
    pub state: Mutex<FakeState>,
}

impl FakeHost {
    pub fn new(admin: bool) -> Self {
        let mut st = FakeState::default();
        st.admin = admin;
        st.exe_path = "C:\\Apps\\StreamSmooth.exe".to_string();
        st.env_vars.insert("USERNAME".into(), "tester".into());
        st.env_vars.insert("USERDOMAIN".into(), "PC".into());
        st.env_vars
            .insert("LOCALAPPDATA".into(), "C:\\Users\\tester\\AppData\\Local".into());
        st.env_vars
            .insert("PROGRAMFILES(X86)".into(), "C:\\Program Files (x86)".into());
        st.env_vars
            .insert("PROGRAMFILES".into(), "C:\\Program Files".into());
        Self {
            state: Mutex::new(st),
        }
    }

    pub fn set_cmd_default(&self, key_substr: &str, rc: i32, out: &str, err: &str) {
        self.state
            .lock()
            .unwrap()
            .cmd_defaults
            .insert(key_substr.to_string(), (rc, out.to_string(), err.to_string()));
    }

    #[allow(dead_code)]
    pub fn push_cmd_reply(&self, key_substr: &str, rc: i32, out: &str, err: &str) {
        let mut st = self.state.lock().unwrap();
        if let Some((_, q)) = st.cmd_handlers.iter_mut().find(|(k, _)| k == key_substr) {
            q.push_back((rc, out.to_string(), err.to_string()));
        } else {
            let mut q = VecDeque::new();
            q.push_back((rc, out.to_string(), err.to_string()));
            st.cmd_handlers.push((key_substr.to_string(), q));
        }
    }

    pub fn set_ps_default(&self, key_substr: &str, rc: i32, out: &str, err: &str) {
        self.state
            .lock()
            .unwrap()
            .ps_defaults
            .insert(key_substr.to_string(), (rc, out.to_string(), err.to_string()));
    }

    pub fn add_file(&self, path: &str) {
        self.state
            .lock()
            .unwrap()
            .existing_paths
            .insert(path.to_lowercase());
    }

    pub fn set_dir(&self, dir: &str, entries: &[&str]) {
        self.state.lock().unwrap().dirs.insert(
            dir.to_lowercase(),
            entries.iter().map(|s| s.to_string()).collect(),
        );
    }

    pub fn recorded_cmds(&self) -> Vec<String> {
        self.state.lock().unwrap().recorded_cmds.clone()
    }

    pub fn recorded_ps(&self) -> Vec<String> {
        self.state.lock().unwrap().recorded_ps.clone()
    }
}

impl HostPort for FakeHost {
    fn is_admin(&self) -> bool {
        self.state.lock().unwrap().admin
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> (i32, String, String) {
        let full = if args.is_empty() {
            program.to_string()
        } else {
            format!("{} {}", program, args.join(" "))
        };
        let mut st = self.state.lock().unwrap();
        st.recorded_cmds.push(full.clone());
        for (k, q) in st.cmd_handlers.iter_mut() {
            if full.contains(k.as_str()) {
                if let Some(reply) = q.pop_front() {
                    return reply;
                }
            }
        }
        for (k, reply) in &st.cmd_defaults {
            if full.contains(k.as_str()) {
                return reply.clone();
            }
        }
        (0, String::new(), String::new())
    }

    fn run_ps(&self, script: &str) -> (i32, String, String) {
        let mut st = self.state.lock().unwrap();
        st.recorded_ps.push(script.to_string());
        for (k, q) in st.ps_handlers.iter_mut() {
            if script.contains(k.as_str()) {
                if let Some(reply) = q.pop_front() {
                    return reply;
                }
            }
        }
        for (k, reply) in &st.ps_defaults {
            if script.contains(k.as_str()) {
                return reply.clone();
            }
        }
        (0, String::new(), String::new())
    }

    fn reg_read_dword(&self, hive: RegHive, subkey: &str, name: &str) -> Option<u32> {
        self.state
            .lock()
            .unwrap()
            .dwords
            .get(&(hive, subkey.to_lowercase(), name.to_lowercase()))
            .copied()
    }

    fn reg_write_dword(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        val: u32,
    ) -> Result<(), String> {
        self.state
            .lock()
            .unwrap()
            .dwords
            .insert((hive, subkey.to_lowercase(), name.to_lowercase()), val);
        Ok(())
    }

    fn reg_read_string(&self, hive: RegHive, subkey: &str, name: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .strings
            .get(&(hive, subkey.to_lowercase(), name.to_lowercase()))
            .cloned()
    }

    fn reg_write_string(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        val: &str,
    ) -> Result<(), String> {
        self.state
            .lock()
            .unwrap()
            .strings
            .insert((hive, subkey.to_lowercase(), name.to_lowercase()), val.to_string());
        Ok(())
    }

    fn reg_delete_value(&self, hive: RegHive, subkey: &str, name: &str) {
        let mut st = self.state.lock().unwrap();
        let k = (hive, subkey.to_lowercase(), name.to_lowercase());
        st.dwords.remove(&k);
        st.strings.remove(&k);
    }

    fn reg_enum_string_values(&self, hive: RegHive, subkey: &str) -> Vec<(String, String)> {
        let target = subkey.to_lowercase();
        self.state
            .lock()
            .unwrap()
            .strings
            .iter()
            .filter(|((h, sk, _), _)| *h == hive && *sk == target)
            .map(|((_, _, name), val)| (name.clone(), val.clone()))
            .collect()
    }

    fn path_exists(&self, path: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .existing_paths
            .contains(&path.to_lowercase())
    }

    fn read_dir_entries(&self, dir: &str) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .dirs
            .get(&dir.to_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.state.lock().unwrap().env_vars.get(key).cloned()
    }

    fn current_exe(&self) -> String {
        self.state.lock().unwrap().exe_path.clone()
    }

    fn sleep_ms(&self, _ms: u64) {}
}
