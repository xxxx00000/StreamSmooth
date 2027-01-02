//! External OS seam (`HostPort`), shared Win32/time/string utilities, and production adapters.

#[cfg(test)]
pub mod fake_host;
pub mod tray;
pub mod webview_win;
pub mod win_host;

use serde_json::Value;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegHive {
    Hkcu,
    Hklm,
}

/// External OS seam enabling deterministic offline tests via `FakeHost` and real Windows via `WinHost`.
pub trait HostPort: Send + Sync {
    fn is_admin(&self) -> bool;
    fn run_cmd(&self, program: &str, args: &[&str]) -> (i32, String, String);
    fn run_ps(&self, script: &str) -> (i32, String, String);
    fn run_ps_json(&self, script: &str) -> Option<Value> {
        let (rc, out, _) = self.run_ps(script);
        if rc != 0 || out.is_empty() {
            return None;
        }
        serde_json::from_str(&out).ok()
    }
    fn reg_read_dword(&self, hive: RegHive, subkey: &str, name: &str) -> Option<u32>;
    fn reg_write_dword(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        val: u32,
    ) -> Result<(), String>;
    fn reg_read_string(&self, hive: RegHive, subkey: &str, name: &str) -> Option<String>;
    fn reg_write_string(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        val: &str,
    ) -> Result<(), String>;
    fn reg_delete_value(&self, hive: RegHive, subkey: &str, name: &str);
    fn reg_enum_string_values(&self, hive: RegHive, subkey: &str) -> Vec<(String, String)>;
    fn path_exists(&self, path: &str) -> bool;
    fn read_dir_entries(&self, dir: &str) -> Vec<String>;
    fn env_var(&self, key: &str) -> Option<String>;
    fn current_exe(&self) -> String;
    fn sleep_ms(&self, ms: u64);
}

/// Encode a Rust `&str` as a null-terminated UTF-16 vector for Win32 `*W` APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Return `%LOCALAPPDATA%\StreamSmooth`, preserving v1.x/v2.x compatibility.
pub fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .map(|p| PathBuf::from(p).join("AppData").join("Local"))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("StreamSmooth")
}

/// Expand `%VAR%` placeholders using the injected `HostPort`.
pub fn expand_env_vars(host: &dyn HostPort, raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var = &after[..end];
            if let Some(val) = host.env_var(var) {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(var);
                out.push('%');
            }
            rest = &after[end + 1..];
        } else {
            out.push('%');
            out.push_str(after);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Decode console bytes as UTF-8 first, falling back to Windows CP_ACP.
pub fn decode_console_bytes(data: &[u8]) -> String {
    match std::str::from_utf8(data) {
        Ok(s) => s.to_string(),
        Err(_) => {
            #[cfg(windows)]
            {
                extern "system" {
                    fn MultiByteToWideChar(
                        code_page: u32,
                        flags: u32,
                        src: *const u8,
                        src_len: i32,
                        dst: *mut u16,
                        dst_len: i32,
                    ) -> i32;
                }
                if !data.is_empty() {
                    let wide_len = unsafe {
                        MultiByteToWideChar(
                            0,
                            0,
                            data.as_ptr(),
                            data.len() as i32,
                            std::ptr::null_mut(),
                            0,
                        )
                    };
                    if wide_len > 0 {
                        let mut buf = vec![0u16; wide_len as usize];
                        let written = unsafe {
                            MultiByteToWideChar(
                                0,
                                0,
                                data.as_ptr(),
                                data.len() as i32,
                                buf.as_mut_ptr(),
                                wide_len,
                            )
                        };
                        if written > 0 {
                            return String::from_utf16_lossy(&buf[..written as usize]);
                        }
                    }
                }
            }
            String::from_utf8_lossy(data).into_owned()
        }
    }
}

pub fn now_datetime() -> String {
    let st = local_time();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

pub fn now_iso() -> String {
    let st = local_time();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

pub fn now_hms() -> String {
    let st = local_time();
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

fn local_time() -> SYSTEMTIME {
    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    st
}

pub fn generate_token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let s1 = RandomState::new().build_hasher().finish();
    let s2 = RandomState::new().build_hasher().finish();
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mixed =
        ((s1 as u128) << 64) ^ (s2 as u128) ^ t ^ (pid.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    format!("{:032x}", mixed)
}

pub fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Case-insensitive wildcard matcher supporting `*` and `?`.
pub fn glob_match_ci(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn current_working_set_mb() -> f64 {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let mut pmc = std::mem::zeroed::<PROCESS_MEMORY_COUNTERS>();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            (pmc.WorkingSetSize as f64) / (1024.0 * 1024.0)
        } else {
            0.0
        }
    }
}
