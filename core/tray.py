"""Pure-stdlib Windows System Tray icon using Win32 Shell_NotifyIconW."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from pathlib import Path
import threading
from typing import Callable

user32 = ctypes.windll.user32
shell32 = ctypes.windll.shell32
kernel32 = ctypes.windll.kernel32

WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_COMMAND = 0x0111
WM_DESTROY = 0x0002
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_BOTTOMALIGN = 0x0020
TPM_LEFTALIGN = 0x0000
IDI_APPLICATION = 32512
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010

CMD_SHOW = 1001
CMD_STATUS = 1002
CMD_EXIT = 1003

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.LoadImageW.argtypes = [
    wintypes.HINSTANCE,
    wintypes.LPCWSTR,
    wintypes.UINT,
    ctypes.c_int,
    ctypes.c_int,
    wintypes.UINT,
]
user32.LoadImageW.restype = wintypes.HANDLE
user32.DestroyIcon.argtypes = [wintypes.HICON]
user32.DestroyIcon.restype = wintypes.BOOL


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HICON),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
    ]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class SystemTrayIcon:
    """Manages a lightweight Windows system tray icon on a background message-pump thread."""

    def __init__(
        self,
        on_show: Callable[[], None],
        on_exit: Callable[[], None],
        status_provider: Callable[[], str] | None = None,
        icon_path: str | Path | None = None,
    ) -> None:
        self.on_show = on_show
        self.on_exit = on_exit
        self.status_provider = status_provider
        self.icon_path = Path(icon_path) if icon_path else None
        self._hwnd: wintypes.HWND | None = None
        self._thread: threading.Thread | None = None
        self._wndproc_ref: WNDPROC | None = None
        self._nid: NOTIFYICONDATAW | None = None
        self._loaded_icon: wintypes.HICON | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="StreamSmoothTray", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        hwnd = self._hwnd
        if hwnd:
            try:
                user32.PostMessageW(hwnd, WM_DESTROY, 0, 0)
            except Exception:
                pass

    def _load_tray_icon(self) -> wintypes.HICON:
        if self.icon_path and self.icon_path.exists():
            handle = user32.LoadImageW(
                None,
                str(self.icon_path),
                IMAGE_ICON,
                16,
                16,
                LR_LOADFROMFILE,
            )
            if handle:
                self._loaded_icon = handle
                return handle
        return user32.LoadIconW(0, IDI_APPLICATION)

    def _show_menu(self, hwnd: wintypes.HWND) -> None:
        menu = user32.CreatePopupMenu()
        status_text = self.status_provider() if self.status_provider else "Smart DNS 状态查看"
        user32.AppendMenuW(menu, MF_STRING, CMD_SHOW, "打开 StreamSmooth 主界面")
        user32.AppendMenuW(menu, MF_STRING, CMD_STATUS, status_text[:60])
        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menu, MF_STRING, CMD_EXIT, "安全退出（自动还原 DNS）")

        pt = POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(hwnd)
        user32.TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, None)
        user32.DestroyMenu(menu)

    def _run(self) -> None:
        try:
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = "StreamSmoothTrayWndClass"

            def _wnd_proc(hwnd: wintypes.HWND, msg: int, wparam: int, lparam: int) -> int:
                if msg == WM_TRAYICON:
                    if lparam == WM_LBUTTONDBLCLK:
                        self.on_show()
                    elif lparam == WM_RBUTTONUP:
                        self._show_menu(hwnd)
                    return 0
                if msg == WM_COMMAND:
                    cmd_id = wparam & 0xFFFF
                    if cmd_id in (CMD_SHOW, CMD_STATUS):
                        self.on_show()
                    elif cmd_id == CMD_EXIT:
                        self.on_exit()
                    return 0
                if msg == WM_DESTROY:
                    if self._nid is not None:
                        shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
                    if self._loaded_icon:
                        user32.DestroyIcon(self._loaded_icon)
                        self._loaded_icon = None
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            self._wndproc_ref = WNDPROC(_wnd_proc)
            wc = WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            user32.RegisterClassExW(ctypes.byref(wc))

            hwnd = user32.CreateWindowExW(0, cls_name, "StreamSmoothTray", 0, 0, 0, 0, 0, 0, 0, hinst, None)
            self._hwnd = hwnd
            if not hwnd:
                return

            nid = NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
            nid.uCallbackMessage = WM_TRAYICON
            nid.hIcon = self._load_tray_icon()
            nid.szTip = "StreamSmooth 影音流畅优化助手"
            self._nid = nid
            shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            # Never crash the main application if headless or tray unavailable
            pass
