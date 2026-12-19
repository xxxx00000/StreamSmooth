//! Shared Windows utilities: hidden subprocess execution, UTF-8-first decoding,
//! registry helpers, privilege checks, timestamps, and random token generation.

use serde_json::Value;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use windows_sys::Win32::Foundation::{GetLastError, SYSTEMTIME};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, KEY_ALL_ACCESS, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Encode a Rust `&str` as a null-terminated UTF-16 vector for Win32 `*W` APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Check whether the current process has Administrator privileges.
pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Return `%LOCALAPPDATA%\StreamSmooth`, matching the Python version.
pub fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData").join("Local")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("StreamSmooth")
}

/// Decode console bytes as UTF-8 first, falling back to lossy replacement (handles Chinese Win11 netsh).
pub fn decode_console_bytes(data: &[u8]) -> String {
    match std::str::from_utf8(data) {
        Ok(s) => s.to_string(),
        Err(_) => {
            // Best-effort Windows ANSI (CP_ACP) fallback could be used; for netsh on Win11 Build 26300
            // UTF-8 is standard, and for legacy CP936/GBK output we fall back via PowerShell/from_utf8_lossy.
            #[cfg(windows)]
            {
                let mut wide_len = 0i32;
                let cp_acp = 0u32;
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
                    wide_len = unsafe {
                        MultiByteToWideChar(
                            cp_acp,
                            0,
                            data.as_ptr(),
                            data.len() as i32,
                            std::ptr::null_mut(),
                            0,
                        )
                    };
                }
                if wide_len > 0 {
                    let mut buf = vec![0u16; wide_len as usize];
                    let written = unsafe {
                        MultiByteToWideChar(
                            cp_acp,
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
            String::from_utf8_lossy(data).into_owned()
        }
    }
}

/// Run a native command with `CREATE_NO_WINDOW`. Returns `(exit_code, stdout, stderr)`.
pub fn run_cmd(program: &str, args: &[&str]) -> (i32, String, String) {
    match Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => (
            out.status.code().unwrap_or(-1),
            decode_console_bytes(&out.stdout).trim().to_string(),
            decode_console_bytes(&out.stderr).trim().to_string(),
        ),
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

/// Run a PowerShell script with UTF-8 console output and `CREATE_NO_WINDOW`.
pub fn run_ps(script: &str) -> (i32, String, String) {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {}",
        script
    );
    run_cmd(
        "powershell",
        &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &wrapped],
    )
}

/// Run a PowerShell script expected to emit JSON.
pub fn run_ps_json(script: &str) -> Option<Value> {
    let (rc, out, _) = run_ps(script);
    if rc != 0 || out.is_empty() {
        return None;
    }
    serde_json::from_str(&out).ok()
}

/// Current local timestamp formatted as `YYYY-MM-DD HH:MM:SS`.
pub fn now_datetime() -> String {
    let st = local_time();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

/// Current local timestamp formatted as ISO-8601 `YYYY-MM-DDTHH:MM:SS`.
pub fn now_iso() -> String {
    let st = local_time();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

/// Current local time formatted as `HH:MM:SS`.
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

/// Generate a 32-character hex token using OS/process entropy (no external crate).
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
    let mixed = ((s1 as u128) << 64) ^ (s2 as u128) ^ t ^ (pid.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    format!("{:032x}", mixed)
}

/// Simple escape for single-quoted PowerShell string literals.
pub fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Escape XML special characters.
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

/// Read a REG_DWORD value from Windows Registry.
pub fn reg_read_dword(root: HKEY, subkey: &str, name: &str) -> Option<u32> {
    let sub_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut val: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let mut typ: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            (&mut val as *mut u32).cast::<u8>(),
            &mut size,
        );
        RegCloseKey(hkey);
        if rc == 0 && typ == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }
}

/// Write a REG_DWORD value (creating subkey if missing).
pub fn reg_write_dword(root: HKEY, subkey: &str, name: &str, value: u32) -> Result<(), String> {
    let sub_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        let rc = RegCreateKeyExW(
            root,
            sub_w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("RegCreateKeyExW failed ({})", rc));
        }
        let rc2 = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(hkey);
        if rc2 != 0 {
            Err(format!("RegSetValueExW failed ({})", rc2))
        } else {
            Ok(())
        }
    }
}

/// Read a REG_SZ string value from Windows Registry.
pub fn reg_read_string(root: HKEY, subkey: &str, name: &str) -> Option<String> {
    let sub_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut size: u32 = 0;
        let mut typ: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            std::ptr::null_mut(),
            &mut size,
        );
        if rc != 0 || size == 0 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (size as usize + 1) / 2];
        let rc2 = RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            buf.as_mut_ptr().cast::<u8>(),
            &mut size,
        );
        RegCloseKey(hkey);
        if rc2 != 0 || typ != REG_SZ {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
}

/// Write a REG_SZ string value (creating subkey if missing).
pub fn reg_write_string(root: HKEY, subkey: &str, name: &str, value: &str) -> Result<(), String> {
    let sub_w = to_wide(subkey);
    let name_w = to_wide(name);
    let val_w = to_wide(value);
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        let rc = RegCreateKeyExW(
            root,
            sub_w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("RegCreateKeyExW failed ({})", rc));
        }
        let rc2 = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            val_w.as_ptr().cast::<u8>(),
            (val_w.len() * 2) as u32,
        );
        RegCloseKey(hkey);
        if rc2 != 0 {
            Err(format!("RegSetValueExW failed ({})", rc2))
        } else {
            Ok(())
        }
    }
}

/// Delete a value from a Registry key (ignoring missing key/value errors).
pub fn reg_delete_value(root: HKEY, subkey: &str, name: &str) {
    let sub_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
            let _ = RegDeleteValueW(hkey, name_w.as_ptr());
            RegCloseKey(hkey);
        }
    }
}

/// Enumerate all REG_SZ values in a Registry key.
pub fn reg_enum_string_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let sub_w = to_wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return out;
        }
        let mut idx: u32 = 0;
        let mut name_buf = vec![0u16; 1024];
        let mut data_buf = vec![0u8; 4096];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut typ: u32 = 0;
            let rc = RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut typ,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            if rc != 0 {
                let _ = GetLastError();
                break;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if typ == REG_SZ && data_len >= 2 {
                let u16_slice = std::slice::from_raw_parts(
                    data_buf.as_ptr().cast::<u16>(),
                    (data_len as usize) / 2,
                );
                let end = u16_slice.iter().position(|&c| c == 0).unwrap_or(u16_slice.len());
                let val = String::from_utf16_lossy(&u16_slice[..end]);
                out.push((name, val));
            }
            idx += 1;
        }
        RegCloseKey(hkey);
    }
    out
}

/// Measure current process working set in MB (for `--mem-bench`).
pub fn current_working_set_mb() -> f64 {
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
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
