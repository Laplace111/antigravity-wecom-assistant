"""Pure Win32 (64-bit safe) Windows System Tray Icon with native context menu and balloon tips."""
from __future__ import annotations

import ctypes
import sys
import threading
import time
from collections import deque
from ctypes import wintypes
from pathlib import Path
from typing import Any, Callable

from config_store import append_log
from net_utils import truncate_utf16_units

_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800

if sys.platform == "win32":
    user32 = ctypes.WinDLL("user32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
else:  # pragma: no cover
    user32 = None
    shell32 = None
    kernel32 = None

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_NULL = 0x0000
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_TRAY_UPDATE_TIP = WM_USER + 21
WM_TRAY_BALLOON = WM_USER + 22

WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010
NIIF_INFO = 0x00000001

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
LR_DEFAULTSIZE = 0x00000040
IDI_APPLICATION = 32512
SM_CXSMICON = 49
SM_CYSMICON = 50
MSGFLT_ALLOW = 1

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
MF_CHECKED = 0x00000008
TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080
TPM_RETURNCMD = 0x0100

CMD_OPEN = 1001
CMD_TOGGLE = 1002
CMD_TEST = 1003
CMD_QUIT = 1004
CMD_TOGGLE_REMOTE = 1005
CMD_OPEN_INBOX = 1006

# Max UTF-16 code units excluding the mandatory NUL terminator
MAX_TIP_UTF16 = 127
MAX_INFO_TITLE_UTF16 = 63
MAX_INFO_TEXT_UTF16 = 255


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", WPARAM),
        ("lParam", LPARAM),
        ("time", wintypes.DWORD),
        ("pt", POINT),
    ]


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
        ("hbrBackground", wintypes.HANDLE),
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
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", wintypes.HICON),
    ]


if sys.platform == "win32":
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    user32.RegisterClassExW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    if hasattr(user32, "ChangeWindowMessageFilterEx"):
        user32.ChangeWindowMessageFilterEx.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        user32.ChangeWindowMessageFilterEx.restype = wintypes.BOOL
    user32.LoadImageW.argtypes = [
        wintypes.HINSTANCE,
        wintypes.LPCWSTR,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    user32.LoadIconW.restype = wintypes.HICON
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.LPVOID,
    ]
    user32.TrackPopupMenu.restype = wintypes.BOOL

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL


class WindowsTrayIcon:
    """Self-contained Win32 system tray icon running its own message loop thread."""

    def __init__(
        self,
        tooltip: str,
        icon_path: Path | None,
        on_open: Callable[[], None],
        on_toggle: Callable[[], None],
        on_test: Callable[[], None],
        on_quit: Callable[[], None],
        is_enabled_fn: Callable[[], bool],
        on_toggle_remote: Callable[[], None] | None = None,
        is_remote_enabled_fn: Callable[[], bool] | None = None,
        on_open_inbox: Callable[[], None] | None = None,
    ) -> None:
        self.tooltip = truncate_utf16_units(tooltip or "", MAX_TIP_UTF16)
        self.icon_path = icon_path
        self.on_open = on_open
        self.on_toggle = on_toggle
        self.on_test = on_test
        self.on_quit = on_quit
        self.is_enabled_fn = is_enabled_fn
        self.on_toggle_remote = on_toggle_remote
        self.is_remote_enabled_fn = is_remote_enabled_fn
        self.on_open_inbox = on_open_inbox

        self._hwnd: int = 0
        self._hicon: int = 0
        self._owns_icon = False
        self._msg_taskbar_created: int = 0
        self._class_name = f"AntigravityIMTray_{id(self)}"
        self._wndproc_ref: Any = WNDPROC(self._wndproc)
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False
        self._icon_added = False
        self._lifecycle_started = False
        self._window_destroyed = False
        self._lock = threading.Lock()
        self._pending_balloons: deque[tuple[str, str]] = deque(maxlen=16)

    def start(self) -> bool:
        if sys.platform != "win32":
            return False
        self._stopping.clear()
        self._ready.clear()
        with self._lock:
            self._lifecycle_started = True
        self._thread = threading.Thread(target=self._run_loop, name="Win32TrayThread", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=4.0)
        return self._started

    def is_active(self) -> bool:
        """Thread-safe check whether the Win32 tray icon is currently registered and alive."""
        with self._lock:
            return bool(self._icon_added and self._hwnd)

    def stop(self) -> None:
        with self._lock:
            self._stopping.set()
            self._lifecycle_started = True
            hwnd = self._hwnd
        if hwnd and user32 is not None:
            try:
                user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.5)

    def update_tooltip(self, tooltip: str) -> None:
        safe_tip = truncate_utf16_units(tooltip or "", MAX_TIP_UTF16)
        with self._lock:
            self.tooltip = safe_tip
            hwnd = self._hwnd
        if hwnd and user32 is not None:
            try:
                user32.PostMessageW(hwnd, WM_TRAY_UPDATE_TIP, 0, 0)
            except Exception:
                pass

    def show_balloon(self, title: str, text: str) -> None:
        safe_title = truncate_utf16_units(title or "", MAX_INFO_TITLE_UTF16)
        safe_text = truncate_utf16_units(text or "", MAX_INFO_TEXT_UTF16)
        with self._lock:
            hwnd = self._hwnd
            if self._stopping.is_set() or not hwnd or (self._lifecycle_started and not self._icon_added):
                return
            self._pending_balloons.append((safe_title, safe_text))
        if user32 is not None:
            try:
                user32.PostMessageW(hwnd, WM_TRAY_BALLOON, 0, 0)
            except Exception:
                pass

    def _apply_tooltip_on_thread(self) -> None:
        with self._lock:
            hwnd = self._hwnd
            tip = self.tooltip
        if not hwnd or shell32 is None:
            return
        nid = self._base_nid(hwnd)
        nid.uFlags = NIF_TIP
        nid.szTip = truncate_utf16_units(tip, MAX_TIP_UTF16)
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _flush_balloons_on_thread(self) -> None:
        if shell32 is None:
            return
        with self._lock:
            hwnd = self._hwnd
            if (
                self._stopping.is_set()
                or not hwnd
                or (self._lifecycle_started and not self._icon_added)
                or not self._pending_balloons
            ):
                return
            batch = list(self._pending_balloons)
            self._pending_balloons.clear()
        if len(batch) == 1:
            safe_title, safe_text = batch[0]
        else:
            titles = [t for t, _ in batch if t]
            unique_titles = {t for t in titles}
            base_title = titles[0] if len(unique_titles) == 1 else (titles[-1] if titles else "新通知")
            safe_title = truncate_utf16_units(f"{base_title}（共 {len(batch)} 条）", MAX_INFO_TITLE_UTF16)
            summary_lines: list[str] = []
            for bt, bx in batch[:4]:
                first_line = next((ln.strip() for ln in (bx or "").splitlines() if ln.strip()), "")
                item_txt = first_line or bt or "新通知"
                if len(item_txt) > 48:
                    item_txt = item_txt[:47] + "…"
                summary_lines.append(f"• {item_txt}")
            if len(batch) > 4:
                summary_lines.append(f"…其余 {len(batch) - 4} 条请打开主界面查看")
            safe_text = truncate_utf16_units("\n".join(summary_lines), MAX_INFO_TEXT_UTF16)
        nid = self._base_nid(hwnd)
        nid.uFlags = NIF_INFO
        nid.szInfoTitle = truncate_utf16_units(safe_title, MAX_INFO_TITLE_UTF16)
        nid.szInfo = truncate_utf16_units(safe_text, MAX_INFO_TEXT_UTF16)
        nid.dwInfoFlags = NIIF_INFO
        nid.uTimeoutOrVersion = 4000
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _base_nid(self, hwnd: int | None = None) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd if hwnd is None else int(hwnd)
        nid.uID = 1
        return nid

    def _load_icon(self) -> int:
        if user32 is None:
            return 0
        if self.icon_path and self.icon_path.exists():
            try:
                cx = int(user32.GetSystemMetrics(SM_CXSMICON) or 0)
                cy = int(user32.GetSystemMetrics(SM_CYSMICON) or 0)
            except Exception:
                cx, cy = 0, 0
            flags = LR_LOADFROMFILE | (0 if (cx > 0 and cy > 0) else LR_DEFAULTSIZE)
            h = user32.LoadImageW(
                0,
                str(self.icon_path),
                IMAGE_ICON,
                cx if cx > 0 else 0,
                cy if cy > 0 else 0,
                flags,
            )
            if h:
                self._owns_icon = True
                return int(h)
        return int(user32.LoadIconW(0, ctypes.cast(IDI_APPLICATION, wintypes.LPCWSTR)))

    def _show_menu(self) -> None:
        if user32 is None:
            return
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        try:
            try:
                enabled = bool(self.is_enabled_fn())
            except Exception as exc:
                append_log(f"读取推送开关状态异常: {exc}")
                enabled = True
            user32.AppendMenuW(menu, MF_STRING, CMD_OPEN, "打开主界面")
            user32.AppendMenuW(
                menu,
                MF_STRING | (MF_CHECKED if enabled else 0),
                CMD_TOGGLE,
                "全局自动推送（已启用）" if enabled else "全局自动推送（已暂停）",
            )
            if self.on_toggle_remote and self.is_remote_enabled_fn:
                try:
                    rc_enabled = bool(self.is_remote_enabled_fn())
                except Exception as exc:
                    append_log(f"读取远控开关状态异常: {exc}")
                    rc_enabled = True
                user32.AppendMenuW(
                    menu,
                    MF_STRING | (MF_CHECKED if rc_enabled else 0),
                    CMD_TOGGLE_REMOTE,
                    "企业微信远程控制（已启用）" if rc_enabled else "企业微信远程控制（已暂停）",
                )
            if self.on_open_inbox:
                user32.AppendMenuW(menu, MF_STRING, CMD_OPEN_INBOX, "打开手机接收目录")
            user32.AppendMenuW(menu, MF_STRING, CMD_TEST, "测试发送")
            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, MF_STRING, CMD_QUIT, "退出推送助手")

            pt = POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(self._hwnd)
            cmd = user32.TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                self._hwnd,
                None,
            )
            user32.PostMessageW(self._hwnd, WM_NULL, 0, 0)
            if cmd == CMD_OPEN:
                self._safe_invoke(self.on_open)
            elif cmd == CMD_TOGGLE:
                self._safe_invoke(self.on_toggle)
            elif cmd == CMD_TOGGLE_REMOTE and self.on_toggle_remote:
                self._safe_invoke(self.on_toggle_remote)
            elif cmd == CMD_OPEN_INBOX and self.on_open_inbox:
                self._safe_invoke(self.on_open_inbox)
            elif cmd == CMD_TEST:
                self._safe_invoke(self.on_test)
            elif cmd == CMD_QUIT:
                self._safe_invoke(self.on_quit)
        finally:
            user32.DestroyMenu(menu)

    @staticmethod
    def _safe_invoke(fn: Callable[[], None]) -> None:
        try:
            fn()
        except Exception as exc:
            append_log(f"托盘回调异常: {exc}")

    def _add_icon(self, retries: int = 3, delay_sec: float = 0.25) -> bool:
        if shell32 is None:
            return False
        attempts = max(1, int(retries))
        for idx in range(attempts):
            with self._lock:
                self._lifecycle_started = True
                if self._stopping.is_set():
                    return False
                hwnd = self._hwnd
                hicon = self._hicon
                tip = self.tooltip
            if not hwnd:
                return False
            nid = self._base_nid(hwnd)
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
            nid.uCallbackMessage = WM_TRAYICON
            nid.hIcon = hicon
            nid.szTip = truncate_utf16_units(tip, MAX_TIP_UTF16)
            if bool(shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))):
                with self._lock:
                    self._icon_added = True
                    self._started = True
                return True
            if idx + 1 < attempts and delay_sec > 0:
                if self._stopping.wait(timeout=delay_sec * (idx + 1)):
                    return False
        return False

    def _wndproc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        try:
            if self._msg_taskbar_created and msg == self._msg_taskbar_created:
                self._add_icon(retries=2, delay_sec=0.15)
                return 0
            if msg == WM_TRAY_UPDATE_TIP:
                self._apply_tooltip_on_thread()
                return 0
            if msg == WM_TRAY_BALLOON:
                self._flush_balloons_on_thread()
                return 0
            if msg == WM_TRAYICON:
                evt = lparam & 0xFFFF
                if evt in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._safe_invoke(self.on_open)
                elif evt == WM_RBUTTONUP:
                    self._show_menu()
                return 0
            if msg == WM_CLOSE:
                self._remove_icon()
                if user32 is not None:
                    user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                self._window_destroyed = True
                with self._lock:
                    self._hwnd = 0
                if user32 is not None:
                    user32.PostQuitMessage(0)
                return 0
        except Exception as exc:
            append_log(f"托盘窗口消息处理异常 (msg={msg}): {exc}")
        if user32 is not None:
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)
        return 0

    def _remove_icon(self) -> None:
        with self._lock:
            self._lifecycle_started = True
            hwnd = self._hwnd
            was_added = self._icon_added
            self._icon_added = False
        if hwnd and was_added and shell32 is not None:
            try:
                nid = self._base_nid(hwnd)
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass

    def _run_loop(self) -> None:
        with self._lock:
            self._lifecycle_started = True
        if user32 is None or kernel32 is None or self._stopping.is_set():
            self._ready.set()
            return
        hinst = kernel32.GetModuleHandleW(None)
        class_registered = False
        hwnd = 0
        try:
            wc = WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = hinst
            wc.lpszClassName = self._class_name

            atom = user32.RegisterClassExW(ctypes.byref(wc))
            if not atom:
                append_log("注册系统托盘窗口类失败")
                return
            class_registered = True

            hwnd = int(
                user32.CreateWindowExW(
                    0,
                    self._class_name,
                    "AntigravityIMTrayWindow",
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    hinst,
                    None,
                )
                or 0
            )
            if not hwnd:
                append_log("创建系统托盘隐藏窗口失败")
                return

            with self._lock:
                self._hwnd = hwnd
                self._window_destroyed = False
                stopping_now = self._stopping.is_set()
            if stopping_now:
                return
            self._hicon = self._load_icon()
            self._msg_taskbar_created = int(user32.RegisterWindowMessageW("TaskbarCreated") or 0)
            # Allow TaskbarCreated from Explorer even when running elevated (UIPI bypass for this broadcast only)
            if self._msg_taskbar_created and hasattr(user32, "ChangeWindowMessageFilterEx"):
                try:
                    user32.ChangeWindowMessageFilterEx(hwnd, self._msg_taskbar_created, MSGFLT_ALLOW, None)
                except Exception:
                    pass
            self._started = self._add_icon(retries=3, delay_sec=0.2)
            self._ready.set()

            with self._lock:
                if self._stopping.is_set():
                    return

            msg = MSG()
            while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception as exc:
            append_log(f"系统托盘线程运行异常: {exc}")
        finally:
            self._ready.set()
            self._remove_icon()
            if hwnd and not self._window_destroyed:
                try:
                    user32.DestroyWindow(hwnd)
                except Exception:
                    pass
            with self._lock:
                self._hwnd = 0
                self._pending_balloons.clear()
            if self._owns_icon and self._hicon:
                try:
                    user32.DestroyIcon(self._hicon)
                except Exception:
                    pass
                self._hicon = 0
                self._owns_icon = False
            if class_registered:
                try:
                    user32.UnregisterClassW(self._class_name, hinst)
                except Exception:
                    pass
            # Break reference cycle between instance and ctypes WNDPROC callback after window destruction
            self._wndproc_ref = None
