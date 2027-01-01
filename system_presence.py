"""Windows user presence (lock-screen & idle-time) detection and away-push policy."""
from __future__ import annotations

import ctypes
import math
import sys
import threading
from typing import Any

DEFAULT_AWAY_IDLE_MINUTES = 3
MIN_AWAY_IDLE_MINUTES = 1
MAX_AWAY_IDLE_MINUTES = 120

_DESKTOP_READOBJECTS = 0x0001
_UOI_NAME = 2
_MAX_DESKTOP_NAME_BYTES = 65536
_SPI_GETSCREENSAVERRUNNING = 0x0072

if sys.platform == "win32":
    from ctypes import wintypes as _wintypes

    _UINT = _wintypes.UINT
    _DWORD = _wintypes.DWORD
else:  # pragma: no cover - non-Windows fallback
    _wintypes = None
    _UINT = ctypes.c_uint
    _DWORD = ctypes.c_uint32


class LASTINPUTINFO(ctypes.Structure):
    """Win32 LASTINPUTINFO structure for user32.GetLastInputInfo."""

    _fields_ = [
        ("cbSize", _UINT),
        ("dwTime", _DWORD),
    ]


_WIN32_LOCK = threading.Lock()
_WIN32_APIS: tuple[Any, Any] | None = None


def _get_win32_apis() -> tuple[Any, Any] | None:
    """Lazily load private user32/kernel32 WinDLL handles with 64-bit-safe argtypes/restype."""
    global _WIN32_APIS
    if sys.platform != "win32":
        return None
    if _WIN32_APIS is not None:
        return _WIN32_APIS
    with _WIN32_LOCK:
        if _WIN32_APIS is not None:
            return _WIN32_APIS
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True, winmode=0x00000800)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x00000800)

        user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        user32.OpenInputDesktop.restype = wintypes.HANDLE

        user32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        user32.GetUserObjectInformationW.restype = wintypes.BOOL

        user32.CloseDesktop.argtypes = [wintypes.HANDLE]
        user32.CloseDesktop.restype = wintypes.BOOL

        user32.GetLastInputInfo.argtypes = [ctypes.POINTER(LASTINPUTINFO)]
        user32.GetLastInputInfo.restype = wintypes.BOOL

        user32.SystemParametersInfoW.argtypes = [
            wintypes.UINT,
            wintypes.UINT,
            ctypes.c_void_p,
            wintypes.UINT,
        ]
        user32.SystemParametersInfoW.restype = wintypes.BOOL

        kernel32.GetTickCount.argtypes = []
        kernel32.GetTickCount.restype = wintypes.DWORD

        _WIN32_APIS = (user32, kernel32)
        return _WIN32_APIS


def compute_tick_delta_seconds(now_tick: int, last_input_tick: int) -> float:
    """Compute wrap-safe 32-bit unsigned DWORD tick delta in seconds (clamps minor clock jitter to 0)."""
    delta_ms = (int(now_tick) - int(last_input_tick)) & 0xFFFFFFFF
    # Small negative clock skew (e.g. VM / multi-core jitter up to ~65.5s) wraps near 2^32 - 1; clamp to 0.
    if delta_ms >= 0xFFFF0000:
        return 0.0
    return delta_ms / 1000.0


def clamp_away_idle_minutes(value: Any) -> int:
    """Parse and clamp away idle threshold minutes into [MIN_AWAY_IDLE_MINUTES, MAX_AWAY_IDLE_MINUTES]."""
    if value is None or isinstance(value, bool):
        return DEFAULT_AWAY_IDLE_MINUTES
    try:
        if isinstance(value, float) and not math.isfinite(value):
            return DEFAULT_AWAY_IDLE_MINUTES
        minutes = int(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_AWAY_IDLE_MINUTES
    return max(MIN_AWAY_IDLE_MINUTES, min(MAX_AWAY_IDLE_MINUTES, minutes))


def _coerce_idle_seconds(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        sec = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(sec):
        return None
    return max(0.0, sec)


def is_workstation_locked() -> bool:
    """Return True if the Windows workstation appears locked or on a non-default desktop."""
    if sys.platform != "win32":
        return False
    try:
        apis = _get_win32_apis()
        if apis is None:
            return False
        user32, _ = apis
        hdesk = user32.OpenInputDesktop(0, False, _DESKTOP_READOBJECTS)
        if not hdesk:
            return True
        try:
            buf = ctypes.create_unicode_buffer(256)
            needed = _DWORD(0)
            ok = user32.GetUserObjectInformationW(
                hdesk,
                _UOI_NAME,
                buf,
                ctypes.sizeof(buf),
                ctypes.byref(needed),
            )
            if not ok and needed.value > ctypes.sizeof(buf) and needed.value <= _MAX_DESKTOP_NAME_BYTES:
                buf = ctypes.create_unicode_buffer((needed.value + 1) // 2 + 1)
                ok = user32.GetUserObjectInformationW(
                    hdesk,
                    _UOI_NAME,
                    buf,
                    ctypes.sizeof(buf),
                    ctypes.byref(needed),
                )
            if not ok:
                return False
            name = buf.value.strip().lower()
            if name and name != "default":
                return True
            # Also detect non-password screensavers running on the Default desktop
            ss_running = ctypes.c_int(0)
            if user32.SystemParametersInfoW(_SPI_GETSCREENSAVERRUNNING, 0, ctypes.byref(ss_running), 0):
                return bool(ss_running.value)
            return False
        finally:
            user32.CloseDesktop(hdesk)
    except Exception:
        return False


def get_idle_seconds() -> float | None:
    """Return seconds elapsed since the last keyboard/mouse input on Windows, or None if unavailable."""
    if sys.platform != "win32":
        return None
    try:
        apis = _get_win32_apis()
        if apis is None:
            return None
        user32, kernel32 = apis
        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if not user32.GetLastInputInfo(ctypes.byref(lii)):
            return None
        now_tick = int(kernel32.GetTickCount())
        return compute_tick_delta_seconds(now_tick, int(lii.dwTime))
    except Exception:
        return None


def get_presence_snapshot() -> dict[str, Any]:
    """Capture current platform support, lock-screen state, and keyboard/mouse idle seconds."""
    if sys.platform != "win32":
        return {
            "supported": False,
            "locked": False,
            "idle_seconds": None,
        }
    return {
        "supported": True,
        "locked": is_workstation_locked(),
        "idle_seconds": get_idle_seconds(),
    }


def format_idle_duration(seconds: float | None) -> str:
    """Format an idle duration in seconds as concise human-readable Chinese text."""
    sec = _coerce_idle_seconds(seconds)
    if sec is None:
        return "未知"
    total = int(sec)
    if total < 60:
        return f"{total} 秒"
    if total < 3600:
        mins, rem = divmod(total, 60)
        if rem == 0:
            return f"{mins} 分钟"
        return f"{mins} 分 {rem} 秒"
    hours, rem = divmod(total, 3600)
    mins = rem // 60
    if mins == 0:
        return f"{hours} 小时"
    return f"{hours} 小时 {mins} 分"


def evaluate_away_push_policy(
    cfg: dict[str, Any],
    *,
    force_send: bool = False,
    is_remote_origin: bool = False,
    event: dict[str, Any] | None = None,
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate whether a notification should be pushed under the away/locked-screen policy."""
    _ = event  # Reserved for caller context / future rule extensions.
    safe_cfg = cfg if isinstance(cfg, dict) else {}
    mins = clamp_away_idle_minutes(safe_cfg.get("away_idle_minutes", DEFAULT_AWAY_IDLE_MINUTES))
    threshold_sec = mins * 60

    pre_locked = bool(snapshot.get("locked", False)) if isinstance(snapshot, dict) else False
    pre_idle = _coerce_idle_seconds(snapshot.get("idle_seconds")) if isinstance(snapshot, dict) else None

    if force_send:
        return {
            "should_push": True,
            "reason": "手动或测试发送不受离开模式限制",
            "locked": pre_locked,
            "idle_seconds": pre_idle,
            "threshold_seconds": threshold_sec,
            "bypassed": True,
        }

    if not bool(safe_cfg.get("push_only_when_away", False)):
        return {
            "should_push": True,
            "reason": "未开启离开自动推送",
            "locked": pre_locked,
            "idle_seconds": pre_idle,
            "threshold_seconds": threshold_sec,
            "bypassed": False,
        }

    raw_always_remote = safe_cfg.get("away_always_push_remote_tasks", True)
    always_push_remote = True if raw_always_remote is None else bool(raw_always_remote)
    if is_remote_origin and always_push_remote:
        return {
            "should_push": True,
            "reason": "企业微信远程发起的任务始终回推",
            "locked": pre_locked,
            "idle_seconds": pre_idle,
            "threshold_seconds": threshold_sec,
            "bypassed": True,
        }

    snap = snapshot if snapshot is not None else get_presence_snapshot()
    safe_snap = snap if isinstance(snap, dict) else {}
    supported = bool(safe_snap.get("supported", False))
    locked = bool(safe_snap.get("locked", False))
    idle = _coerce_idle_seconds(safe_snap.get("idle_seconds"))

    if not supported:
        return {
            "should_push": True,
            "reason": "当前系统不支持空闲检测，默认放行推送",
            "locked": locked,
            "idle_seconds": idle,
            "threshold_seconds": threshold_sec,
            "bypassed": True,
        }

    if locked:
        return {
            "should_push": True,
            "reason": "电脑已锁屏，允许自动推送",
            "locked": True,
            "idle_seconds": idle,
            "threshold_seconds": threshold_sec,
            "bypassed": False,
        }

    if idle is None:
        return {
            "should_push": True,
            "reason": "未能读取键鼠空闲时长，默认放行推送",
            "locked": False,
            "idle_seconds": None,
            "threshold_seconds": threshold_sec,
            "bypassed": True,
        }

    if idle >= threshold_sec:
        return {
            "should_push": True,
            "reason": f"电脑已空闲 {format_idle_duration(idle)}（≥ {mins} 分钟），允许自动推送",
            "locked": False,
            "idle_seconds": idle,
            "threshold_seconds": threshold_sec,
            "bypassed": False,
        }

    return {
        "should_push": False,
        "reason": f"电脑使用中（空闲 {format_idle_duration(idle)} < {mins} 分钟），已静默跳过推送",
        "locked": False,
        "idle_seconds": idle,
        "threshold_seconds": threshold_sec,
        "bypassed": False,
    }


def format_presence_summary(
    cfg: dict[str, Any],
    snapshot: dict[str, Any] | None = None,
) -> str:
    """Build a concise Chinese status line describing the away-push setting and current presence."""
    safe_cfg = cfg if isinstance(cfg, dict) else {}
    if not bool(safe_cfg.get("push_only_when_away", False)):
        return "仅离开时推送：未开启"

    mins = clamp_away_idle_minutes(safe_cfg.get("away_idle_minutes", DEFAULT_AWAY_IDLE_MINUTES))
    threshold_sec = mins * 60
    snap = snapshot if snapshot is not None else get_presence_snapshot()
    safe_snap = snap if isinstance(snap, dict) else {}

    if not bool(safe_snap.get("supported", False)):
        state = "当前系统不支持空闲检测"
    elif bool(safe_snap.get("locked", False)):
        idle = _coerce_idle_seconds(safe_snap.get("idle_seconds"))
        if idle is not None:
            state = f"已锁屏，空闲 {format_idle_duration(idle)}"
        else:
            state = "已锁屏"
    else:
        idle = _coerce_idle_seconds(safe_snap.get("idle_seconds"))
        if idle is None:
            state = "空闲时长未知"
        elif idle >= threshold_sec:
            state = f"已离开，空闲 {format_idle_duration(idle)}"
        else:
            state = f"使用中，空闲 {format_idle_duration(idle)}"

    return f"仅离开时推送：已开启（阈值 {mins} 分钟 · 当前：{state}）"


__all__ = [
    "DEFAULT_AWAY_IDLE_MINUTES",
    "MIN_AWAY_IDLE_MINUTES",
    "MAX_AWAY_IDLE_MINUTES",
    "LASTINPUTINFO",
    "clamp_away_idle_minutes",
    "compute_tick_delta_seconds",
    "is_workstation_locked",
    "get_idle_seconds",
    "get_presence_snapshot",
    "format_idle_duration",
    "evaluate_away_push_policy",
    "format_presence_summary",
]
