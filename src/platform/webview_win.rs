//! Pure-Rust native Win32 WebView2 host window.
//! Never launches `msedge.exe` browser windows; closing frees 100% of WebView2 RAM.

use crate::platform::tray::APP_ICON_BYTES;
use crate::platform::{default_data_dir, to_wide};
use core::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Graphics::Gdi::CreateSolidBrush;
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, FindWindowW,
    GetClientRect, GetMessageW, GetSystemMetrics, KillTimer, LoadImageW, PostMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow, SetProcessDPIAware,
    SetTimer, SetWindowPos, ShowWindow, TranslateMessage, HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON,
    LR_DEFAULTCOLOR, LR_LOADFROMFILE, MINMAXINFO, MSG, SM_CXICON, SM_CXSCREEN, SM_CXSMICON,
    SM_CYICON, SM_CYSCREEN, SM_CYSMICON, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_RESTORE,
    SW_SHOW, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_GETMINMAXINFO, WM_MOVE, WM_MOVING,
    WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};

pub const UI_WND_CLASS: &str = "StreamSmoothUiWndClass";
const WEBVIEW2_LOADER_BYTES: &[u8] = include_bytes!("../../assets/WebView2Loader.dll");
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
const SMOKE_TIMER_ID: usize = 1;
const S_OK: i32 = 0;
const E_NOINTERFACE: i32 = 0x8000_4002_u32 as i32;

// Match each UI style canvas color (COLORREF = 0x00BBGGRR) to eliminate first-frame flash
pub fn canvas_colorref(ui_style: &str, dark_mode: bool) -> u32 {
    match (ui_style, dark_mode) {
        ("apple", false) => 0x00F7_F2F2,    // #f2f2f7
        ("apple", true) => 0x0000_0000,     // #000000
        ("material", false) => 0x00FF_F8FA, // #faf8ff
        ("material", true) => 0x001A_1311,  // #11131a
        ("nothing", false) => 0x00F5_F5F5,  // #f5f5f5
        ("nothing", true) => 0x0000_0000,   // #000000
        ("spatial", false) => 0x00F0_E4DC,  // #dce4f0
        ("spatial", true) => 0x001A_110D,   // #0d111a
        (_, false) => 0x00F7_F2F2,
        (_, true) => 0x0000_0000,
    }
}

const IID_IUNKNOWN: GUID = GUID {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ENV_HANDLER: GUID = GUID {
    data1: 0x4E8A_3389,
    data2: 0xC9D8,
    data3: 0x4BD2,
    data4: [0xB6, 0xB5, 0x12, 0x4F, 0xEE, 0x6C, 0xC1, 0x4D],
};
const IID_CTRL_HANDLER: GUID = GUID {
    data1: 0x6C48_19F3,
    data2: 0xC9B7,
    data3: 0x4260,
    data4: [0x81, 0x27, 0xC9, 0xF5, 0xBD, 0xE7, 0xF6, 0x8C],
};

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn ensure_file_bytes(name: &str, bytes: &[u8]) -> Option<PathBuf> {
    let dir = default_data_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    let needs_write = match fs::metadata(&path) {
        Ok(m) => m.len() != bytes.len() as u64,
        Err(_) => true,
    };
    if needs_write && fs::write(&path, bytes).is_err() {
        return None;
    }
    if path.exists() {
        Some(path)
    } else {
        None
    }
}

pub fn enable_per_monitor_dpi_awareness() -> bool {
    unsafe {
        let user32_name = to_wide("user32.dll");
        let user32 = GetModuleHandleW(user32_name.as_ptr());
        if !user32.is_null() {
            if let Some(p) = GetProcAddress(user32, b"SetProcessDpiAwarenessContext\0".as_ptr()) {
                let f: unsafe extern "system" fn(isize) -> i32 = std::mem::transmute(p);
                if f(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != 0 {
                    return true;
                }
            }
        }
        SetProcessDPIAware() != 0
    }
}

pub fn current_dpi_for_window(hwnd: HWND) -> u32 {
    unsafe {
        let user32_name = to_wide("user32.dll");
        let user32 = GetModuleHandleW(user32_name.as_ptr());
        if !user32.is_null() {
            if !hwnd.is_null() {
                if let Some(p) = GetProcAddress(user32, b"GetDpiForWindow\0".as_ptr()) {
                    let f: unsafe extern "system" fn(HWND) -> u32 = std::mem::transmute(p);
                    let dpi = f(hwnd);
                    if dpi >= 96 {
                        return dpi;
                    }
                }
            }
            if let Some(p) = GetProcAddress(user32, b"GetDpiForSystem\0".as_ptr()) {
                let f: unsafe extern "system" fn() -> u32 = std::mem::transmute(p);
                let dpi = f();
                if dpi >= 96 {
                    return dpi;
                }
            }
        }
        96
    }
}

fn scale_px(logical_px: i32, dpi: u32) -> i32 {
    ((logical_px as i64) * (dpi.max(96) as i64) / 96) as i32
}

pub fn focus_existing_ui_window() -> bool {
    unsafe {
        let cls = to_wide(UI_WND_CLASS);
        let hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
        if hwnd.is_null() {
            return false;
        }
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
        true
    }
}

pub fn close_existing_ui_window() {
    unsafe {
        let cls = to_wide(UI_WND_CLASS);
        let hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
        if !hwnd.is_null() {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

unsafe fn load_app_icon(cx: i32, cy: i32) -> HICON {
    let hinst = GetModuleHandleW(std::ptr::null());
    let from_res = LoadImageW(
        hinst,
        1usize as *const u16,
        IMAGE_ICON,
        cx,
        cy,
        LR_DEFAULTCOLOR,
    );
    if !from_res.is_null() {
        return from_res;
    }
    if let Some(ico_path) = ensure_file_bytes("app_icon.ico", APP_ICON_BYTES) {
        let p_w = to_wide(&ico_path.to_string_lossy());
        let from_file = LoadImageW(
            std::ptr::null_mut(),
            p_w.as_ptr(),
            IMAGE_ICON,
            cx,
            cy,
            LR_LOADFROMFILE,
        );
        if !from_file.is_null() {
            return from_file;
        }
    }
    std::ptr::null_mut()
}

unsafe fn com_vtbl(obj: *mut c_void) -> *const *const c_void {
    *(obj as *const *const *const c_void)
}

unsafe fn com_add_ref(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*com_vtbl(obj).add(1));
    let _ = f(obj);
}

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*com_vtbl(obj).add(2));
    let _ = f(obj);
}

unsafe fn env_create_controller(env: *mut c_void, hwnd: HWND, handler: *mut c_void) -> i32 {
    let f: extern "system" fn(*mut c_void, HWND, *mut c_void) -> i32 =
        std::mem::transmute(*com_vtbl(env).add(3));
    f(env, hwnd, handler)
}

unsafe fn ctrl_put_is_visible(ctrl: *mut c_void, visible: i32) -> i32 {
    let f: extern "system" fn(*mut c_void, i32) -> i32 =
        std::mem::transmute(*com_vtbl(ctrl).add(4));
    f(ctrl, visible)
}

unsafe fn ctrl_put_bounds(ctrl: *mut c_void, bounds: RECT) -> i32 {
    let f: extern "system" fn(*mut c_void, RECT) -> i32 =
        std::mem::transmute(*com_vtbl(ctrl).add(6));
    f(ctrl, bounds)
}

unsafe fn ctrl_notify_pos_changed(ctrl: *mut c_void) -> i32 {
    let f: extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(*com_vtbl(ctrl).add(23));
    f(ctrl)
}

unsafe fn ctrl_close(ctrl: *mut c_void) -> i32 {
    let f: extern "system" fn(*mut c_void) -> i32 = std::mem::transmute(*com_vtbl(ctrl).add(24));
    f(ctrl)
}

unsafe fn ctrl_get_core_webview2(ctrl: *mut c_void, out: *mut *mut c_void) -> i32 {
    let f: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtbl(ctrl).add(25));
    f(ctrl, out)
}

unsafe fn wv_get_settings(wv: *mut c_void, out: *mut *mut c_void) -> i32 {
    let f: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*com_vtbl(wv).add(3));
    f(wv, out)
}

unsafe fn wv_navigate(wv: *mut c_void, uri: *const u16) -> i32 {
    let f: extern "system" fn(*mut c_void, *const u16) -> i32 =
        std::mem::transmute(*com_vtbl(wv).add(5));
    f(wv, uri)
}

unsafe fn settings_put_status_bar(s: *mut c_void, enabled: i32) -> i32 {
    let f: extern "system" fn(*mut c_void, i32) -> i32 = std::mem::transmute(*com_vtbl(s).add(10));
    f(s, enabled)
}

unsafe fn settings_put_ctx_menu(s: *mut c_void, enabled: i32) -> i32 {
    let f: extern "system" fn(*mut c_void, i32) -> i32 = std::mem::transmute(*com_vtbl(s).add(14));
    f(s, enabled)
}

unsafe fn settings_put_zoom_ctrl(s: *mut c_void, enabled: i32) -> i32 {
    let f: extern "system" fn(*mut c_void, i32) -> i32 = std::mem::transmute(*com_vtbl(s).add(18));
    f(s, enabled)
}

struct UiState {
    hwnd: HWND,
    url_wide: Vec<u16>,
    hidden_smoke: bool,
    controller: *mut c_void,
    ready: bool,
    error: Option<String>,
}

unsafe impl Send for UiState {}

static UI_STATE: OnceLock<Mutex<Option<UiState>>> = OnceLock::new();

fn ui_state() -> &'static Mutex<Option<UiState>> {
    UI_STATE.get_or_init(|| Mutex::new(None))
}

#[repr(C)]
struct ComHandlerVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, i32, *mut c_void) -> i32,
}

#[repr(C)]
struct EnvHandler {
    vtbl: *const ComHandlerVtbl,
    ref_count: AtomicU32,
}

#[repr(C)]
struct CtrlHandler {
    vtbl: *const ComHandlerVtbl,
    ref_count: AtomicU32,
}

unsafe extern "system" fn env_qi(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || ppv.is_null() {
        return E_NOINTERFACE;
    }
    let g = &*riid;
    if guid_eq(g, &IID_IUNKNOWN) || guid_eq(g, &IID_ENV_HANDLER) {
        *ppv = this;
        env_add_ref(this);
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn env_add_ref(this: *mut c_void) -> u32 {
    let h = &*(this as *const EnvHandler);
    h.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn env_release(this: *mut c_void) -> u32 {
    let h = &*(this as *const EnvHandler);
    let prev = h.ref_count.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut EnvHandler));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn env_invoke(_this: *mut c_void, result: i32, env: *mut c_void) -> i32 {
    let hwnd = {
        let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
        let Some(st) = guard.as_mut() else {
            return S_OK;
        };
        if result < 0 || env.is_null() {
            st.error = Some(format!(
                "CreateCoreWebView2Environment failed (HRESULT=0x{:08X})",
                result as u32
            ));
            let h = st.hwnd;
            drop(guard);
            if !h.is_null() {
                PostMessageW(h, WM_CLOSE, 0, 0);
            }
            return S_OK;
        }
        st.hwnd
    };

    let ctrl_handler = Box::into_raw(Box::new(CtrlHandler {
        vtbl: &CTRL_HANDLER_VTBL,
        ref_count: AtomicU32::new(1),
    })) as *mut c_void;

    let hr = env_create_controller(env, hwnd, ctrl_handler);
    com_release(ctrl_handler);
    if hr < 0 {
        let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.as_mut() {
            st.error = Some(format!(
                "CreateCoreWebView2Controller failed (HRESULT=0x{:08X})",
                hr as u32
            ));
        }
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    S_OK
}

static ENV_HANDLER_VTBL: ComHandlerVtbl = ComHandlerVtbl {
    query_interface: env_qi,
    add_ref: env_add_ref,
    release: env_release,
    invoke: env_invoke,
};

unsafe extern "system" fn ctrl_qi(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || ppv.is_null() {
        return E_NOINTERFACE;
    }
    let g = &*riid;
    if guid_eq(g, &IID_IUNKNOWN) || guid_eq(g, &IID_CTRL_HANDLER) {
        *ppv = this;
        ctrl_add_ref(this);
        S_OK
    } else {
        *ppv = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ctrl_add_ref(this: *mut c_void) -> u32 {
    let h = &*(this as *const CtrlHandler);
    h.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn ctrl_release(this: *mut c_void) -> u32 {
    let h = &*(this as *const CtrlHandler);
    let prev = h.ref_count.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut CtrlHandler));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn ctrl_invoke(_this: *mut c_void, result: i32, ctrl: *mut c_void) -> i32 {
    let (hwnd, url_wide, hidden_smoke) = {
        let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
        let Some(st) = guard.as_mut() else {
            return S_OK;
        };
        if result < 0 || ctrl.is_null() {
            st.error = Some(format!(
                "CreateCoreWebView2Controller failed (HRESULT=0x{:08X})",
                result as u32
            ));
            let h = st.hwnd;
            drop(guard);
            if !h.is_null() {
                PostMessageW(h, WM_CLOSE, 0, 0);
            }
            return S_OK;
        }
        com_add_ref(ctrl);
        st.controller = ctrl;
        (st.hwnd, st.url_wide.clone(), st.hidden_smoke)
    };

    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    GetClientRect(hwnd, &mut rect);
    let _ = ctrl_put_bounds(ctrl, rect);
    let _ = ctrl_put_is_visible(ctrl, 1);

    let mut wv: *mut c_void = std::ptr::null_mut();
    let hr_wv = ctrl_get_core_webview2(ctrl, &mut wv);
    let mut nav_ok = false;
    if hr_wv >= 0 && !wv.is_null() {
        let mut settings: *mut c_void = std::ptr::null_mut();
        if wv_get_settings(wv, &mut settings) >= 0 && !settings.is_null() {
            let _ = settings_put_status_bar(settings, 0);
            let _ = settings_put_ctx_menu(settings, 0);
            let _ = settings_put_zoom_ctrl(settings, 0);
            com_release(settings);
        }
        let hr_nav = wv_navigate(wv, url_wide.as_ptr());
        nav_ok = hr_nav >= 0;
        com_release(wv);
    }

    {
        let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.as_mut() {
            st.ready = nav_ok;
            if !nav_ok {
                st.error = Some(format!(
                    "WebView2 Navigate failed (get_CoreWebView2 HRESULT=0x{:08X})",
                    hr_wv as u32
                ));
            }
        }
    }

    if hidden_smoke {
        KillTimer(hwnd, SMOKE_TIMER_ID);
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    S_OK
}

static CTRL_HANDLER_VTBL: ComHandlerVtbl = ComHandlerVtbl {
    query_interface: ctrl_qi,
    add_ref: ctrl_add_ref,
    release: ctrl_release,
    invoke: ctrl_invoke,
};

unsafe extern "system" fn ui_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SIZE => {
            let ctrl = {
                let guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .map(|s| s.controller)
                    .unwrap_or(std::ptr::null_mut())
            };
            if !ctrl.is_null() {
                let mut rc = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                GetClientRect(hwnd, &mut rc);
                let _ = ctrl_put_bounds(ctrl, rc);
            }
            0
        }
        WM_MOVE | WM_MOVING => {
            let ctrl = {
                let guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .map(|s| s.controller)
                    .unwrap_or(std::ptr::null_mut())
            };
            if !ctrl.is_null() {
                let _ = ctrl_notify_pos_changed(ctrl);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_GETMINMAXINFO => {
            if lparam != 0 {
                let dpi = current_dpi_for_window(hwnd);
                let mmi = &mut *(lparam as *mut MINMAXINFO);
                mmi.ptMinTrackSize.x = scale_px(840, dpi);
                mmi.ptMinTrackSize.y = scale_px(600, dpi);
            }
            0
        }
        WM_DPICHANGED => {
            if lparam != 0 {
                let rc = &*(lparam as *const RECT);
                SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    rc.left,
                    rc.top,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            0
        }
        WM_TIMER => {
            if wparam == SMOKE_TIMER_ID {
                KillTimer(hwnd, SMOKE_TIMER_ID);
                let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
                if let Some(st) = guard.as_mut() {
                    if !st.ready && st.error.is_none() {
                        st.error = Some("WebView2 smoke test timed out after 10s".to_string());
                    }
                }
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            0
        }
        WM_CLOSE => {
            let ctrl = {
                let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_mut()
                    .map(|s| {
                        let c = s.controller;
                        s.controller = std::ptr::null_mut();
                        c
                    })
                    .unwrap_or(std::ptr::null_mut())
            };
            if !ctrl.is_null() {
                let _ = ctrl_close(ctrl);
                com_release(ctrl);
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

type CreateEnvFn = unsafe extern "system" fn(
    browser_executable_folder: *const u16,
    user_data_folder: *const u16,
    environment_options: *mut c_void,
    environment_created_handler: *mut c_void,
) -> i32;

pub fn run_ui_window(
    url: &str,
    dark_mode: bool,
    ui_style: &str,
    hidden_smoke: bool,
) -> Result<bool, String> {
    let _ = enable_per_monitor_dpi_awareness();
    let loader_path = ensure_file_bytes("WebView2Loader.dll", WEBVIEW2_LOADER_BYTES)
        .ok_or_else(|| "无法释放 WebView2Loader.dll".to_string())?;
    let user_data_dir = default_data_dir().join("WebView2Data");
    let _ = fs::create_dir_all(&user_data_dir);

    unsafe {
        let _ = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);

        let loader_w = to_wide(&loader_path.to_string_lossy());
        let hmod = LoadLibraryW(loader_w.as_ptr());
        if hmod.is_null() {
            CoUninitialize();
            return Err(format!(
                "加载 WebView2Loader.dll 失败: {}",
                loader_path.to_string_lossy()
            ));
        }
        let proc_addr =
            GetProcAddress(hmod, b"CreateCoreWebView2EnvironmentWithOptions\0".as_ptr());
        let Some(func_ptr) = proc_addr else {
            CoUninitialize();
            return Err(
                "未在 WebView2Loader.dll 中找到 CreateCoreWebView2EnvironmentWithOptions"
                    .to_string(),
            );
        };
        let create_env: CreateEnvFn = std::mem::transmute(func_ptr);

        let hinst = GetModuleHandleW(std::ptr::null());
        let icon_big = load_app_icon(
            GetSystemMetrics(SM_CXICON).max(32),
            GetSystemMetrics(SM_CYICON).max(32),
        );
        let icon_sm = load_app_icon(
            GetSystemMetrics(SM_CXSMICON).max(16),
            GetSystemMetrics(SM_CYSMICON).max(16),
        );
        let bg_color = canvas_colorref(ui_style, dark_mode);
        let bg_brush = CreateSolidBrush(bg_color);

        let cls_w = to_wide(UI_WND_CLASS);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(ui_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon_big,
            hCursor: std::ptr::null_mut(),
            hbrBackground: bg_brush,
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_w.as_ptr(),
            hIconSm: icon_sm,
        };
        RegisterClassExW(&wc);

        let init_dpi = current_dpi_for_window(std::ptr::null_mut());
        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let width = scale_px(1140, init_dpi).min((screen_w - 64).max(scale_px(840, init_dpi)));
        let height = scale_px(760, init_dpi).min((screen_h - 80).max(scale_px(600, init_dpi)));
        let x = ((screen_w - width) / 2).max(0);
        let y = ((screen_h - height) / 2).max(0);

        let title_w = to_wide("StreamSmooth — 影音链路精密仪表台");
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            width,
            height,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            if !icon_big.is_null() {
                DestroyIcon(icon_big);
            }
            if !icon_sm.is_null() {
                DestroyIcon(icon_sm);
            }
            CoUninitialize();
            return Err("创建主窗口失败".to_string());
        }

        let wnd_dpi = current_dpi_for_window(hwnd);
        if wnd_dpi != init_dpi {
            let w2 = scale_px(1140, wnd_dpi).min((screen_w - 64).max(scale_px(840, wnd_dpi)));
            let h2 = scale_px(760, wnd_dpi).min((screen_h - 80).max(scale_px(600, wnd_dpi)));
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                w2,
                h2,
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE,
            );
        }

        if !icon_big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon_big as isize);
        }
        if !icon_sm.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon_sm as isize);
        }
        let is_dark: i32 = if dark_mode { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&is_dark as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );

        {
            let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(UiState {
                hwnd,
                url_wide: to_wide(url),
                hidden_smoke,
                controller: std::ptr::null_mut(),
                ready: false,
                error: None,
            });
        }

        if !hidden_smoke {
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
        } else {
            SetTimer(hwnd, SMOKE_TIMER_ID, 10_000, None);
        }

        let user_data_w = to_wide(&user_data_dir.to_string_lossy());
        let env_handler = Box::into_raw(Box::new(EnvHandler {
            vtbl: &ENV_HANDLER_VTBL,
            ref_count: AtomicU32::new(1),
        })) as *mut c_void;
        let hr = create_env(
            std::ptr::null(),
            user_data_w.as_ptr(),
            std::ptr::null_mut(),
            env_handler,
        );
        com_release(env_handler);
        if hr < 0 {
            DestroyWindow(hwnd);
            if !icon_big.is_null() {
                DestroyIcon(icon_big);
            }
            if !icon_sm.is_null() {
                DestroyIcon(icon_sm);
            }
            CoUninitialize();
            return Err(format!(
                "CreateCoreWebView2EnvironmentWithOptions failed (HRESULT=0x{:08X})",
                hr as u32
            ));
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let (ready, err) = {
            let mut guard = ui_state().lock().unwrap_or_else(|e| e.into_inner());
            match guard.take() {
                Some(st) => {
                    if !st.controller.is_null() {
                        let _ = ctrl_close(st.controller);
                        com_release(st.controller);
                    }
                    (st.ready, st.error)
                }
                None => (false, Some("UI state missing".to_string())),
            }
        };

        if !icon_big.is_null() {
            DestroyIcon(icon_big);
        }
        if !icon_sm.is_null() {
            DestroyIcon(icon_sm);
        }
        CoUninitialize();

        if let Some(e) = err {
            Err(e)
        } else {
            Ok(ready)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_px_scales_standard_dpi_factors() {
        assert_eq!(scale_px(1140, 96), 1140);
        assert_eq!(scale_px(1140, 144), 1710);
        assert_eq!(scale_px(1140, 192), 2280);
        assert_eq!(scale_px(840, 0), 840);
    }

    #[test]
    fn dpi_awareness_enables_and_reports_valid_dpi() {
        let _ = enable_per_monitor_dpi_awareness();
        assert!(current_dpi_for_window(std::ptr::null_mut()) >= 96);
    }
}
