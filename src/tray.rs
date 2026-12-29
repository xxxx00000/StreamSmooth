//! Pure-Rust Win32 System Tray icon using `Shell_NotifyIconW` and embedded `app_icon.ico`.

use crate::util::{default_data_dir, to_wide};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, LoadImageW, PostQuitMessage,
    RegisterClassExW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON,
    IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR, LR_LOADFROMFILE, MF_DISABLED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_COMMAND, WM_DESTROY,
    WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_USER, WNDCLASSEXW,
};

pub const APP_ICON_BYTES: &[u8] = include_bytes!("../assets/app_icon.ico");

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

pub struct TrayCallbacks {
    pub on_show: Box<dyn Fn() + Send + Sync>,
    pub on_exit: Box<dyn Fn() + Send + Sync>,
    pub on_suspend: Box<dyn Fn() + Send + Sync>,
    pub on_resume: Box<dyn Fn() + Send + Sync>,
    pub status_text: Box<dyn Fn() -> String + Send + Sync>,
}

struct TrayGlobal {
    callbacks: Arc<TrayCallbacks>,
    loaded_icon: HICON,
    nid_added: bool,
    hwnd: HWND,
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
    DestroyMenu(menu);
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAYICON => {
            let ev = (lparam & 0xFFFF) as u32;
            if ev == WM_LBUTTONDBLCLK {
                let cb = {
                    let guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
                    guard.as_ref().map(|g| g.callbacks.clone())
                };
                if let Some(c) = cb {
                    (c.on_show)();
                }
            } else if ev == WM_RBUTTONUP {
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
            let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut g) = guard.take() {
                if g.nid_added {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = g.hwnd;
                    nid.uID = 1;
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    g.nid_added = false;
                }
                if !g.loaded_icon.is_null() {
                    DestroyIcon(g.loaded_icon);
                    g.loaded_icon = std::ptr::null_mut();
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Run the Win32 system tray message loop on the current thread until exit.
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

        let mut loaded_icon: HICON = std::ptr::null_mut();
        let from_res = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            16,
            16,
            LR_DEFAULTCOLOR,
        );
        let hicon = if !from_res.is_null() {
            loaded_icon = from_res;
            from_res
        } else if let Some(ico_path) = ensure_icon_file() {
            let p_w = to_wide(&ico_path.to_string_lossy());
            let h = LoadImageW(
                std::ptr::null_mut(),
                p_w.as_ptr(),
                IMAGE_ICON,
                16,
                16,
                LR_LOADFROMFILE,
            );
            if !h.is_null() {
                loaded_icon = h;
                h
            } else {
                LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
            }
        } else {
            LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
        };

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = hicon;
        copy_wide_fixed(&mut nid.szTip, "StreamSmooth 影音流畅优化助手");
        let added = Shell_NotifyIconW(NIM_ADD, &nid) != 0;

        {
            let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(TrayGlobal {
                callbacks: Arc::new(callbacks),
                loaded_icon,
                nid_added: added,
                hwnd,
            });
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // Guarantee cleanup if exited via PostQuitMessage(0)
        let mut guard = tray_mutex().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(g) = guard.take() {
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
