//! Production Windows implementation of `HostPort`.

use crate::platform::{decode_console_bytes, to_wide, HostPort, RegHive, CREATE_NO_WINDOW};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ,
    KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

pub struct WinHost;

fn hkey_of(hive: RegHive) -> HKEY {
    match hive {
        RegHive::Hkcu => HKEY_CURRENT_USER,
        RegHive::Hklm => HKEY_LOCAL_MACHINE,
    }
}

impl HostPort for WinHost {
    fn is_admin(&self) -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> (i32, String, String) {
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

    fn run_ps(&self, script: &str) -> (i32, String, String) {
        let wrapped = format!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {}",
            script
        );
        self.run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &wrapped,
            ],
        )
    }

    fn reg_read_dword(&self, hive: RegHive, subkey: &str, name: &str) -> Option<u32> {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey: HKEY = std::ptr::null_mut();
        unsafe {
            if RegOpenKeyExW(hkey_of(hive), sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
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

    fn reg_write_dword(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        val: u32,
    ) -> Result<(), String> {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey: HKEY = std::ptr::null_mut();
        unsafe {
            let rc = RegCreateKeyExW(
                hkey_of(hive),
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
                (&val as *const u32).cast::<u8>(),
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

    fn reg_read_string(&self, hive: RegHive, subkey: &str, name: &str) -> Option<String> {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey: HKEY = std::ptr::null_mut();
        unsafe {
            if RegOpenKeyExW(hkey_of(hive), sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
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

    fn reg_write_string(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        val: &str,
    ) -> Result<(), String> {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let val_w = to_wide(val);
        let mut hkey: HKEY = std::ptr::null_mut();
        unsafe {
            let rc = RegCreateKeyExW(
                hkey_of(hive),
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

    fn reg_delete_value(&self, hive: RegHive, subkey: &str, name: &str) {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey: HKEY = std::ptr::null_mut();
        unsafe {
            if RegOpenKeyExW(hkey_of(hive), sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
                let _ = RegDeleteValueW(hkey, name_w.as_ptr());
                RegCloseKey(hkey);
            }
        }
    }

    fn reg_enum_string_values(&self, hive: RegHive, subkey: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let sub_w = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        unsafe {
            if RegOpenKeyExW(hkey_of(hive), sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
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
                    let end = u16_slice
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(u16_slice.len());
                    let val = String::from_utf16_lossy(&u16_slice[..end]);
                    out.push((name, val));
                }
                idx += 1;
            }
            RegCloseKey(hkey);
        }
        out
    }

    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn read_dir_entries(&self, dir: &str) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn current_exe(&self) -> String {
        std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "StreamSmooth.exe".to_string())
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}
