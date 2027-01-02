//! Pure-Rust Win32 System Tray icon using `Shell_NotifyIconW` and embedded `app_icon.ico`.
//! Handles Explorer late start / restart (`TaskbarCreated` + UIPI filter + retry timer),
//! shutdown/logoff (`WM_QUERYENDSESSION`/`WM_ENDSESSION`), and sleep/resume (`WM_POWERBROADCAST`).

use crate::platform::{default_data_dir, to_wide};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_STATE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIS_HIDDEN, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    GetSystemMetrics, KillTimer, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage,
    RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow, SetTimer, TrackPopupMenu,
    TranslateMessage, UnregisterClassW, HICON, IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR,
    LR_LOADFROMFILE, MF_DISABLED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, MSGFLT_ALLOW,
    SM_CXSMICON, SM_CYSMICON, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_COMMAND, WM_CONTEXTMENU,
    WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WM_USER,
    WNDCLASSEXW,
};

pub const APP_ICON_BYTES: &[u8] = include_bytes!("../../assets/app_icon.ico");

const WM_TRAYICON: u32 = WM_USER + 20;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_POWERBROADCAST: u32 = 0x0218;
const PBT_APMSUSPEND: usize = 4;
const PBT_APMRESUMESUSPEND: usize = 7;
const PBT_APMRESUMEAUTOMATIC: usize = 18;
const CMD_SHOW: usize = 1001;
const CMD_STATUS: usize = 1002;
const CMD_EXIT: usize = 1003;
const TIMER_TRAY_RETRY: usize = 1;
const RETRY_FAST_MS: u32 = 1500;
const RETRY_SLOW_MS: u32 = 5000;
const RETRY_FAST_LIMIT: u32 = 40;
const SHOW_DEBOUNCE_MS: u64 = 700;
const TRAY_TOOLTIP: &str = "StreamSmooth 影音流畅优化助手";

pub struct TrayCallbacks {
    pub on_show: Box<dyn Fn() + Send + Sync>,
    pub on_exit: Box<dyn Fn() + Send + Sync>,
    pub on_suspend: Box<dyn Fn() + Send + Sync>,
    pub on_resume: Box<dyn Fn() + Send + Sync>,
    pub status_text: Box<dyn Fn() -> String + Send + Sync>,
}

struct TrayGlobal {
    callbacks: Arc<TrayCallbacks>,
    hicon: HICON,
    loaded_icon: HICON,
    nid_added: bool,
    hwnd: HWND,
    wm_taskbar_created: u32,
    retry_count: u32,
    last_show: Option<Instant>,
}

unsafe impl Send for TrayGlobal {}
unsafe impl Sync for TrayGlobal {}

static TRAY_STATE: OnceLock<std::sync::Mutex<Option<TrayGlobal>>> = OnceLock::new();

fn tray_mutex() -> &'static std::sync::Mutex<Option<TrayGlobal>> {
    TRAY_STATE.get_or_init(|| std::sync::Mutex::new(None))
}

fn ensure_icon_file() -> Option<PathBuf> {
    let dir = default_data_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("app_icon.ico");
    let needs_write = match fs::metadata(&path) {
        Ok(m) => m.len() != APP_ICON_BYTES.len() as u64,
        Err(_) => true,
    };
    if needs_write {
        let _ = fs::write(&path, APP_ICON_BYTES);
    }
    if path.exists() {
        Some(path)
    } else {
        None
    }
}

fn copy_wide_fixed<const N: usize>(dst: &mut [u16; N], text: &str) {
    let mut i = 0;
    for unit in text.encode_utf16() {
        if i + 1 >= N {
            break;
        }
        dst[i] = unit;
        i += 1;
    }
    dst[i] = 0;
}

unsafe fn load_tray_icon(hinst: HMODULE) -> (HICON, HICON) {
    let cx = GetSystemMetrics(SM_CXSMICON).max(16);
    let cy = GetSystemMetrics(SM_CYSMICON).max(16);

    let from_res = LoadImageW(
        hinst,
        1usize as *const u16,
        IMAGE_ICON,
        cx,
        cy,
        LR_DEFAULTCOLOR,
    );
    if !from_res.is_null() {
        return (from_res, from_res);
    }

    if let Some(ico_path) = ensure_icon_file() {
        let p_w = to_wide(&ico_path.to_string_lossy());
        let h = LoadImageW(
            std::ptr::null_mut(),
            p_w.as_ptr(),
            IMAGE_ICON,
            cx,
            cy,
            LR_LOADFROMFILE,
        );
        if !h.is_null() {
            return (h, h);
        }
    }

    let fallback = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    (fallback, std::ptr::null_mut())
}

unsafe fn build_nid(hwnd: HWND, hicon: HICON) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_STATE;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = hicon;
    nid.dwState = 0;
    nid.dwStateMask = NIS_HIDDEN;
    copy_wide_fixed(&mut nid.szTip, TRAY_TOOLTIP);
    nid
}

unsafe fn register_tray_icon(hwnd: HWND, hicon: HICON, delete_first: bool) -> bool {
    let nid = build_nid(hwnd, hicon);
    if delete_first {
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
        return true;
    }
    if !delete_first && Shell_NotifyIconW(NIM_MODIFY, &nid) != 0 {
        return true;
    }
    false
}

unsafe fn allow_uipi_messages(hwnd: HWND, wm_taskbar_created: u32) {
    if wm_taskbar_created != 0 {
        ChangeWindowMessageFilterEx(
            hwnd,
            wm_taskbar_created,
            MSGFLT_ALLOW,
            std::ptr::null_mut(),
        );
    }
    ChangeWindowMessageFilterEx(hwnd, WM_TRAYICON, MSGFLT_ALLOW, std::ptr::null_mut());
}

unsafe fn show_popup_menu(hwnd: HWND) {
    let status = {
        let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .map(|g| (g.callbacks.status_text)())
            .unwrap_or_else(|| "Smart DNS 状态查看".to_string())
    };
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let show_w = to_wide("打开 StreamSmooth 界面");
    let status_short: String = status.chars().take(60).collect();
    let status_w = to_wide(&status_short);
    let exit_w = to_wide("安全退出（自动还原 DNS）");

    AppendMenuW(menu, MF_STRING, CMD_SHOW, show_w.as_ptr());
    AppendMenuW(
        menu,
        MF_STRING | MF_GRAYED | MF_DISABLED,
        CMD_STATUS,
        status_w.as_ptr(),
    );
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(menu, MF_STRING, CMD_EXIT, exit_w.as_ptr());

    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let wm_taskbar_created = {
        let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|g| g.wm_taskbar_created).unwrap_or(0)
    };

    if wm_taskbar_created != 0 && msg == wm_taskbar_created {
        let hicon = {
            let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(|g| g.hicon).unwrap_or(std::ptr::null_mut())
        };
        if !hicon.is_null() {
            let added = register_tray_icon(hwnd, hicon, true);
            {
                let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                if let Some(g) = guard.as_mut() {
                    g.nid_added = added;
                    g.retry_count = 0;
                }
            }
            if added {
                KillTimer(hwnd, TIMER_TRAY_RETRY);
            } else {
                SetTimer(hwnd, TIMER_TRAY_RETRY, RETRY_FAST_MS, None);
            }
        }
        return 0;
    }

    match msg {
        WM_TIMER => {
            if wparam == TIMER_TRAY_RETRY {
                let (already_added, hicon) = {
                    let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                    match guard.as_ref() {
                        Some(g) => (g.nid_added, g.hicon),
                        None => (true, std::ptr::null_mut()),
                    }
                };
                if already_added || hicon.is_null() {
                    KillTimer(hwnd, TIMER_TRAY_RETRY);
                    return 0;
                }
                let added = register_tray_icon(hwnd, hicon, false);
                let retry_count = {
                    let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(g) = guard.as_mut() {
                        if added {
                            g.nid_added = true;
                        } else {
                            g.retry_count = g.retry_count.saturating_add(1);
                        }
                        g.retry_count
                    } else {
                        0
                    }
                };
                if added {
                    KillTimer(hwnd, TIMER_TRAY_RETRY);
                } else if retry_count == RETRY_FAST_LIMIT {
                    SetTimer(hwnd, TIMER_TRAY_RETRY, RETRY_SLOW_MS, None);
                }
            }
            0
        }
        WM_TRAYICON => {
            let ev = (lparam & 0xFFFF) as u32;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                let cb = {
                    let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(g) = guard.as_mut() {
                        let now = Instant::now();
                        let allow = g
                            .last_show
                            .map(|prev| now.duration_since(prev) >= Duration::from_millis(SHOW_DEBOUNCE_MS))
                            .unwrap_or(true);
                        if allow {
                            g.last_show = Some(now);
                            Some(g.callbacks.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(c) = cb {
                    (c.on_show)();
                }
            } else if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                show_popup_menu(hwnd);
            }
            0
        }
        WM_COMMAND => {
            let cmd = wparam & 0xFFFF;
            let cb = {
                let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|g| g.callbacks.clone())
            };
            if let Some(c) = cb {
                if cmd == CMD_SHOW {
                    (c.on_show)();
                } else if cmd == CMD_EXIT {
                    (c.on_exit)();
                    PostQuitMessage(0);
                }
            }
            0
        }
        WM_QUERYENDSESSION => {
            let cb = {
                let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|g| g.callbacks.clone())
            };
            if let Some(c) = cb {
                (c.on_exit)();
            }
            1
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                let cb = {
                    let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                    guard.as_ref().map(|g| g.callbacks.clone())
                };
                if let Some(c) = cb {
                    (c.on_exit)();
                }
            }
            0
        }
        WM_POWERBROADCAST => {
            let cb = {
                let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|g| g.callbacks.clone())
            };
            if let Some(c) = cb {
                if wparam == PBT_APMSUSPEND {
                    (c.on_suspend)();
                } else if wparam == PBT_APMRESUMEAUTOMATIC || wparam == PBT_APMRESUMESUSPEND {
                    (c.on_resume)();
                }
            }
            1
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_TRAY_RETRY);
            let removed = {
                let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(g) = removed {
                if g.nid_added {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = g.hwnd;
                    nid.uID = 1;
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                }
                if !g.loaded_icon.is_null() {
                    DestroyIcon(g.loaded_icon);
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn probe_tray_registration() -> Result<(), String> {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls_name = to_wide("StreamSmoothTrayProbeWnd");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        RegisterClassExW(&wc);

        let title = to_wide("StreamSmoothTrayProbe");
        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            UnregisterClassW(cls_name.as_ptr(), hinst);
            return Err("CreateWindowExW failed for tray probe".into());
        }

        let wm_taskbar_created = RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr());
        if wm_taskbar_created == 0 {
            DestroyWindow(hwnd);
            UnregisterClassW(cls_name.as_ptr(), hinst);
            return Err("RegisterWindowMessageW(TaskbarCreated) returned 0".into());
        }
        allow_uipi_messages(hwnd, wm_taskbar_created);

        let (hicon, loaded_icon) = load_tray_icon(hinst);
        let added = !hicon.is_null() && register_tray_icon(hwnd, hicon, false);
        let result = if added {
            let mut del_nid: NOTIFYICONDATAW = std::mem::zeroed();
            del_nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            del_nid.hWnd = hwnd;
            del_nid.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &del_nid);
            Ok(())
        } else {
            Err("Shell_NotifyIconW(NIM_ADD) failed".into())
        };

        if !loaded_icon.is_null() {
            DestroyIcon(loaded_icon);
        }
        DestroyWindow(hwnd);
        UnregisterClassW(cls_name.as_ptr(), hinst);
        result
    }
}

pub fn run_tray_loop(callbacks: TrayCallbacks) {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls_name = to_wide("StreamSmoothRustTrayWnd");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        RegisterClassExW(&wc);

        let title = to_wide("StreamSmoothTray");
        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }

        let wm_taskbar_created = RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr());
        allow_uipi_messages(hwnd, wm_taskbar_created);

        let (hicon, loaded_icon) = load_tray_icon(hinst);

        {
            let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(TrayGlobal {
                callbacks: Arc::new(callbacks),
                hicon,
                loaded_icon,
                nid_added: false,
                hwnd,
                wm_taskbar_created,
                retry_count: 0,
                last_show: None,
            });
        }

        let added = !hicon.is_null() && register_tray_icon(hwnd, hicon, false);
        {
            let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(g) = guard.as_mut() {
                g.nid_added = added;
            }
        }
        if !added {
            SetTimer(hwnd, TIMER_TRAY_RETRY, RETRY_FAST_MS, None);
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        KillTimer(hwnd, TIMER_TRAY_RETRY);
        let removed = {
            let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(g) = removed {
            if g.nid_added {
                let mut del_nid: NOTIFYICONDATAW = std::mem::zeroed();
                del_nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                del_nid.hWnd = g.hwnd;
                del_nid.uID = 1;
                Shell_NotifyIconW(NIM_DELETE, &del_nid);
            }
            if !g.loaded_icon.is_null() {
                DestroyIcon(g.loaded_icon);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_wide_fixed_truncates_and_nul_terminates() {
        let mut ascii_buf = [0xFFFFu16; 6];
        copy_wide_fixed(&mut ascii_buf, "StreamSmooth");
        assert_eq!(ascii_buf[5], 0);
        assert_eq!(String::from_utf16_lossy(&ascii_buf[..5]), "Strea");

        let mut cjk_buf = [0xFFFFu16; 5];
        copy_wide_fixed(&mut cjk_buf, "影音流畅优化助手");
        assert_eq!(cjk_buf[4], 0);
        assert_eq!(String::from_utf16_lossy(&cjk_buf[..4]), "影音流畅");

        let mut short_buf = [0xFFFFu16; 8];
        copy_wide_fixed(&mut short_buf, "Hi");
        assert_eq!(short_buf[0], b'H' as u16);
        assert_eq!(short_buf[1], b'i' as u16);
        assert_eq!(short_buf[2], 0);
    }

    #[test]
    fn register_taskbar_created_returns_nonzero() {
        let wm = unsafe { RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr()) };
        assert_ne!(wm, 0);
    }
}
