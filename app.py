"""Antigravity IM 推送助手 - 企业微信双向控制桌面设置与系统托盘软件。"""
from __future__ import annotations

import ctypes
from collections import deque
from ctypes import wintypes
import hashlib
import hmac
import inspect
import json
import os
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

IS_FROZEN = bool(getattr(sys, "frozen", False))
APP_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent
if not IS_FROZEN and str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import agy_controller  # noqa: E402
from agy_controller import AgyController, detect_agy_exe  # noqa: E402
from bridge_client import get_json_loopback, post_json_loopback  # noqa: E402
from config_store import (  # noqa: E402
    APP_NAME,
    GEMINI_CONFIG_DIR,
    GLOBAL_HOOKS_PATH,
    LOG_PATH,
    REMOTE_SELECTION_FIELDS,
    add_history_entry,
    add_wecom_undelivered,
    append_log,
    assign_conv_slot,
    claim_wecom_undelivered_for_sending,
    clear_history,
    ensure_app_icon,
    find_project_bot_by_bot_id,
    get_conversation_meta,
    get_conversation_route,
    get_global_hook_status,
    get_or_create_bridge_token,
    get_wecom_ask_skill_status,
    install_global_hook,
    install_wecom_ask_skill,
    is_choice_sync_allowed,
    is_conv_backgrounded,
    load_config,
    load_history,
    load_ls_session,
    load_wecom_undelivered,
    make_bot_chat_key,
    merge_and_save_config,
    normalize_project_bots_list,
    record_conversation_meta,
    record_recent_pushed_conv,
    remove_wecom_undelivered,
    reset_stale_sending_undelivered,
    resolve_inbound_save_dir,
    save_config,
    save_file_card_snapshot,
    try_auto_bind_unbound_bot_conv,
    try_auto_bind_unbound_conv,
    uninstall_global_hook,
    update_background_conv_status,
    update_config_fields,
    update_wecom_undelivered,
    validate_config_values,
)
from hook_dispatch import (  # noqa: E402
    ASK_QUESTION_SYNC_MAX_REASON_CHARS,
    format_ask_question_sync_reason,
)
from interactive_gate import (  # noqa: E402
    InteractiveGateManager,
    WaitingForUserWatcher,
    classify_tool_risk,
    format_multi_select_example,
)
from path_security import (  # noqa: E402
    get_windows_desktop_dir,
    has_unsafe_windows_path_syntax,
    safe_resolve_path,
)
from project_bot_ui import (  # noqa: E402
    ProjectBotsPanel,
    resolve_notification_route,
)
from push_modes import (  # noqa: E402
    PUSH_MODE_DESCRIPTIONS,
    PUSH_MODE_LABELS,
    PUSH_MODE_PRESET_DESKTOP_UPDATES,
    VALID_PUSH_MODES,
    build_effective_push_cfg,
    build_push_mode_override_key,
    format_push_mode_label,
    normalize_push_mode,
    resolve_effective_push_policy,
)
from system_presence import (  # noqa: E402
    evaluate_away_push_policy,
    format_presence_summary,
)
from transcript_parser import (  # noqa: E402
    _pick_safe_privacy_status_label,
    build_event_from_hook,
    compute_waiting_choice_fingerprint,
    find_latest_transcript,
    format_file_size,
    format_notification_text,
    is_ask_question_tool_name,
    is_sensitive_file,
    is_undelivered_item_private,
    list_live_conversations,
    parse_ask_question_tool_args,
    render_undelivered_item_for_send,
    resolve_visible_event_fields,
    sanitize_undelivered_reason,
)
from tray_icon import WindowsTrayIcon  # noqa: E402
import ui_theme as ut  # noqa: E402
from wecom_bot import (  # noqa: E402
    DEFAULT_WECOM_WS_URL,
    MAX_WECOM_FILE_BYTES,
    WeComBotManager,
    WeComBotPool,
    resolve_wecom_media_type,
)
from wecom_cards import (  # noqa: E402
    build_approval_card,
    build_ask_user_card,
    build_compact_waiting_choice_card,
    build_push_action_card,
    build_waiting_choice_card,
    build_waiting_reminder_card,
    decode_card_action,
    should_send_push_action_card,
)
from plan1_smart_push import (  # noqa: E402
    analyze_push_context,
    build_adaptive_push_buttons,
    build_single_bubble_push_card,
    can_use_single_bubble_push,
    extract_single_sendable_file_entry,
    options_visible_in_text,
)
from plan2_advanced_cards import (  # noqa: E402
    build_ask_vote_card,
    build_waiting_choice_vote_card,
)
from plan4_mobile_settings import (  # noqa: E402
    evaluate_dnd_policy,
    get_dnd_status,
)
from plan8_coalesce_feedback import (  # noqa: E402
    NotificationBurstCoalescer,
    build_coalesced_notification,
    is_urgent_package,
)

MAX_BRIDGE_BODY_BYTES = 2 * 1024 * 1024
MAX_UI_LOG_LINES = 600
ERROR_ALREADY_EXISTS = 183
_COALESCER_LOCK_INIT = threading.Lock()


def _acquire_single_instance_mutex(name: str = "Local\\AntigravityIMNotifierSingleInstance") -> tuple[int, bool]:
    """Acquire a Windows named mutex to prevent concurrent duplicate instances. Returns (handle, already_exists)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        handle = kernel32.CreateMutexW(None, False, name)
        err = ctypes.get_last_error()
        return int(handle or 0), err == ERROR_ALREADY_EXISTS
    except Exception:
        return 0, False


def _release_mutex(handle: int) -> None:
    if not handle:
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(handle)
    except Exception:
        pass


def _ps_single_quote(value: str) -> str:
    """Escape a string safely for PowerShell single-quoted literals (including Unicode curly quotes)."""
    s = str(value).replace("\x00", "")
    for q in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        s = s.replace(q, q + q)
    return s


def _enable_dpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _ping_existing_instance(port: int) -> bool:
    ok, _code, _data, _err = post_json_loopback(port, "/show", {}, timeout=0.6)
    return ok


def _vbs_quote(value: str) -> str:
    cleaned = str(value or "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return '"' + cleaned.replace('"', '""') + '"'


def _create_windows_shortcut(
    shortcut_path: Path,
    target_vbs: Path,
    icon_path: Path,
    arguments: str = "",
    description: str = "Antigravity IM 推送助手",
) -> None:
    target_str = str(target_vbs)
    if target_str.lower().endswith(".vbs"):
        target_path_val = "wscript.exe"
        extra = f" {arguments}" if arguments else ""
        arg_str = f'"{target_str}"{extra}'
    else:
        target_path_val = target_str
        arg_str = str(arguments or "")
    ico_str = str(icon_path) if (icon_path and icon_path.exists()) else target_str
    vbs_lines = [
        'Set sh = CreateObject("WScript.Shell")',
        f"Set s = sh.CreateShortcut({_vbs_quote(str(shortcut_path))})",
        f"s.TargetPath = {_vbs_quote(target_path_val)}",
        f"s.Arguments = {_vbs_quote(arg_str)}",
        f"s.WorkingDirectory = {_vbs_quote(str(APP_DIR))}",
        f"s.IconLocation = {_vbs_quote(f'{ico_str},0')}",
        f"s.Description = {_vbs_quote(description)}",
        "s.Save",
    ]
    fd, tmp_vbs = tempfile.mkstemp(prefix="agy_mklnk_", suffix=".vbs")
    os.close(fd)
    tmp_p = Path(tmp_vbs)
    try:
        tmp_p.write_bytes(("\r\n".join(vbs_lines) + "\r\n").encode("utf-16"))
        subprocess.run(
            ["cscript.exe", "//Nologo", str(tmp_p)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=15,
        )
    finally:
        try:
            tmp_p.unlink(missing_ok=True)
        except OSError:
            pass


def _startup_shortcut_path() -> Path:
    appdata = os.environ.get("APPDATA", "")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "Antigravity IM 推送助手.lnk"


def _desktop_shortcut_path() -> Path:
    return get_windows_desktop_dir() / "Antigravity IM 推送助手.lnk"


def _sendto_shortcut_path() -> Path:
    appdata = os.environ.get("APPDATA", "")
    return Path(appdata) / "Microsoft" / "Windows" / "SendTo" / "推送到企业微信.lnk"


def _resolve_gui_launch_target() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    return APP_DIR / "启动推送助手.vbs"


def install_sendto_shortcut(icon_path: Path | None = None) -> Path:
    """Create the Windows Explorer SendTo shortcut ('发送到 -> 推送到企业微信')."""
    dst = _sendto_shortcut_path()
    dst.parent.mkdir(parents=True, exist_ok=True)
    ico = icon_path if icon_path is not None else ensure_app_icon()
    if getattr(sys, "frozen", False):
        exe_target = Path(sys.executable).resolve()
        _create_windows_shortcut(
            dst,
            exe_target,
            ico,
            arguments="--send-file --auto-start --gui-feedback --",
            description="推送选中的图片、文件或文件夹到企业微信",
        )
        return dst
    vbs = APP_DIR / "sendto_wecom.vbs"
    if not vbs.is_file():
        raise FileNotFoundError(f"找不到右键发送到启动脚本：{vbs}")
    _create_windows_shortcut(
        dst,
        vbs,
        ico,
        description="推送选中的图片、文件或文件夹到企业微信",
    )
    return dst


def uninstall_sendto_shortcut() -> bool:
    """Remove the Windows Explorer SendTo shortcut if present."""
    dst = _sendto_shortcut_path()
    if dst.exists():
        dst.unlink()
        return True
    return False


_INBOUND_MODE_CODE_TO_LABEL: dict[str, str] = {
    "stage": "暂存（可存电脑/问AI）",
    "save_only": "直存电脑（不触发AI）",
}
_INBOUND_MODE_LABEL_TO_CODE: dict[str, str] = {v: k for k, v in _INBOUND_MODE_CODE_TO_LABEL.items()}


_UNDELIVERED_STATE_LABELS: dict[str, str] = {
    "unsent": "未发送",
    "sending": "发送中",
    "confirmed": "已确认",
    "unconfirmed": "未确认",
}


def _safe_first_line(text: Any, fallback: str = "", max_len: int = 60) -> str:
    """Safely extract the first non-empty line without ever raising IndexError on empty text."""
    raw = str(text or "").strip()
    if raw:
        for ln in raw.splitlines():
            s = ln.strip()
            if s:
                return s[:max_len]
    fb = str(fallback or "").strip()
    return fb[:max_len]


def _is_group_chat_target(
    chatid: str,
    cfg: dict[str, Any] | None = None,
    route_info: dict[str, Any] | None = None,
) -> bool:
    """Best-effort detection of whether a WeCom target chatid is a group chat."""
    cid = str(chatid or "").strip()
    if not cid:
        return False
    if isinstance(route_info, dict):
        ct = str(route_info.get("chattype") or "").strip().lower()
        if ct == "group":
            return True
        if ct == "single":
            return False
        sender = str(route_info.get("sender_userid") or "").strip()
        src = str(route_info.get("source_chatid") or "").strip()
        if src and cid == src and sender and src.lower() != sender.lower():
            return True
    low = cid.lower()
    if low.startswith(("wr", "chat:", "group:")):
        return True
    if isinstance(cfg, dict):
        raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
        wl_set = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_wl) if x.strip()}
        if wl_set and low not in wl_set and len(cid) >= 16:
            return True
    return False


def _format_recipient_display(
    chatid: str,
    cfg: dict[str, Any] | None = None,
    route_info: dict[str, Any] | None = None,
) -> tuple[str, bool]:
    """Return `(display_label, is_group)` clearly marking group chats."""
    cid = str(chatid or "").strip()
    if not cid:
        return "未绑定", False
    is_grp = _is_group_chat_target(cid, cfg=cfg, route_info=route_info)
    if is_grp:
        return f"【群聊】{cid}", True
    return f"【私聊/个人】{cid}", False


def _mask_bot_id(bot_id: str) -> str:
    bid = str(bot_id or "").strip()
    if not bid:
        return "未配置"
    if len(bid) <= 10:
        return bid
    return f"{bid[:6]}…{bid[-4:]}"


def _compute_pretool_route_badge(
    cfg: dict[str, Any],
    wecom_connected: bool,
) -> tuple[str, str]:
    """Return `(badge_text, ttk_style)` explicitly showing where high-risk approvals go."""
    if not cfg.get("pretool_approval_enabled", False):
        return "高危审批: 已关闭(宿主默认)", "Muted.TLabel"
    if not cfg.get("remote_control_enabled", True):
        return "高危审批: 转桌面(远控暂停)", "Warn.TLabel"
    raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
    wl_set = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_wl) if x.strip()}
    if not wl_set:
        return "高危审批: 转桌面(未配对白名单)", "Warn.TLabel"
    has_primary_target = bool(str(cfg.get("wecom_bot_default_chatid") or "").strip())
    has_project_target = any(
        b.get("enabled", True)
        and b.get("bot_id")
        and b.get("secret")
        and bool(str(b.get("default_chatid") or "").strip())
        for b in normalize_project_bots_list(cfg.get("wecom_project_bots"))
    )
    has_target = has_primary_target or has_project_target
    if not wecom_connected:
        return "高危审批: 转桌面(企微离线)", "Warn.TLabel"
    if not has_target:
        return "高危审批: 转桌面(未绑收件人)", "Warn.TLabel"
    if bool(cfg.get("push_only_when_away", False)) and bool(cfg.get("pretool_respect_away_policy", True)):
        return "高危审批: 离开企微/在桌确认", "Good.TLabel"
    return "高危审批: 企微远程审批", "Good.TLabel"


def _inbound_mode_to_label(code: str | None) -> str:
    return _INBOUND_MODE_CODE_TO_LABEL.get(str(code or "stage").strip().lower(), _INBOUND_MODE_CODE_TO_LABEL["stage"])


def _inbound_mode_to_code(raw: str | None) -> str:
    s = str(raw or "").strip()
    if s in _INBOUND_MODE_LABEL_TO_CODE:
        return _INBOUND_MODE_LABEL_TO_CODE[s]
    low = s.lower()
    if low in _INBOUND_MODE_CODE_TO_LABEL:
        return low
    return s or "stage"


def select_batch_retry_candidates(
    history_items: list[dict[str, Any]],
    max_batch: int = 10,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select ONLY strictly '失败' entries with verified target_chatid & resend_message.

    Excludes '成功', '跳过', '暂存待补发', '断线暂存', '部分成功', '未确认', etc.
    Returns (eligible_items[:max_batch], legacy_failed_missing_target_or_body).
    """
    eligible: list[dict[str, Any]] = []
    legacy_failed: list[dict[str, Any]] = []
    for item in history_items:
        if str(item.get("status") or "").strip() != "失败":
            continue
        target = str(item.get("target_chatid") or "").strip()
        body = str(item.get("resend_message") or "").strip()
        if target and body:
            eligible.append(item)
        else:
            legacy_failed.append(item)
    return eligible[: max(1, int(max_batch))], legacy_failed


def resolve_notification_target(
    event: dict[str, Any],
    cfg: dict[str, Any],
    explicit_target: str = "",
) -> str:
    """Resolve recipient chatid: explicit override > conversation originating route > project bot > default chatid."""
    route = resolve_notification_route(event, cfg, explicit_target=explicit_target)
    return str(route.get("chatid") or "").strip()


def _is_bot_pool(bot_obj: Any) -> bool:
    if isinstance(bot_obj, WeComBotPool):
        return True
    cls = type(bot_obj)
    return any("resolve_send_manager" in base.__dict__ for base in cls.__mro__)


def _has_method_on_class(obj: Any, method_name: str) -> bool:
    return any(method_name in base.__dict__ for base in type(obj).__mro__)


def _supports_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return kwarg_name in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _bot_get_primary_status(bot_obj: Any) -> tuple[bool, str]:
    """Return `(primary_connected, primary_status_text)` with graceful fallback for mocks / single-bot managers."""
    if bot_obj is None:
        return False, "未初始化"
    inst_dict = getattr(bot_obj, "__dict__", {})
    if _has_method_on_class(bot_obj, "get_primary_status") or callable(inst_dict.get("get_primary_status")):
        try:
            st = bot_obj.get_primary_status()
            if isinstance(st, tuple) and len(st) >= 2:
                return bool(st[0]), str(st[1] or "")
        except Exception:
            pass
    if isinstance(bot_obj, WeComBotPool):
        st = bot_obj.primary.get_status()
        return bool(st[0]), str(st[1] or "")
    st = bot_obj.get_status()
    return bool(st[0]), str(st[1] or "")


def _bot_get_online_bot_ids(bot_obj: Any, cfg: dict[str, Any] | None = None) -> list[str]:
    """Return list of currently connected bot_ids across primary + project bots, compatible with mocks."""
    if bot_obj is None:
        return []
    inst_dict = getattr(bot_obj, "__dict__", {})
    if _has_method_on_class(bot_obj, "get_online_bot_ids") or callable(inst_dict.get("get_online_bot_ids")):
        try:
            fn = bot_obj.get_online_bot_ids
            if _supports_kwarg(fn, "cfg"):
                res = fn(cfg=cfg)
            else:
                res = fn()
            if isinstance(res, (list, tuple, set)):
                return [str(x).strip() for x in res if str(x or "").strip()]
        except Exception:
            pass
    out: list[str] = []
    if _has_method_on_class(bot_obj, "get_bot_statuses") or callable(inst_dict.get("get_bot_statuses")):
        try:
            rows = bot_obj.get_bot_statuses(cfg)
            if isinstance(rows, (list, tuple)):
                for r in rows:
                    if isinstance(r, dict) and r.get("connected"):
                        bid = str(r.get("bot_id") or "").strip()
                        if bid and bid not in out:
                            out.append(bid)
                return out
        except Exception:
            pass
    if bool(bot_obj.get_status()[0]):
        bid = str((cfg or {}).get("wecom_bot_id") or "").strip()
        if bid:
            out.append(bid)
    return out


def _bot_is_connected(
    bot_obj: Any,
    bot_id: str = "",
    *,
    allow_primary_fallback: bool = True,
    cfg: dict[str, Any] | None = None,
) -> bool:
    if isinstance(bot_obj, WeComBotPool) or _has_method_on_class(bot_obj, "is_bot_connected"):
        return bool(bot_obj.is_bot_connected(bot_id, allow_primary_fallback=allow_primary_fallback, cfg=cfg))
    return bool(bot_obj.get_status()[0])


def _bot_resolve_live_id(
    bot_obj: Any,
    bot_id: str = "",
    *,
    allow_primary_fallback: bool = True,
    cfg: dict[str, Any] | None = None,
) -> str:
    if _is_bot_pool(bot_obj):
        mgr, used_bid, _ = bot_obj.resolve_send_manager(bot_id, allow_primary_fallback=allow_primary_fallback, cfg=cfg)
        if mgr is None:
            return ""
        return str(used_bid or "").strip()
    return str(bot_id or (cfg or {}).get("wecom_bot_id") or "").strip()


def _bot_send_proactive_detailed(
    bot_obj: Any,
    text: str,
    *,
    chatid_override: str = "",
    conv_id: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
) -> dict[str, Any]:
    if _is_bot_pool(bot_obj):
        return bot_obj.send_proactive_detailed(
            text,
            chatid_override=chatid_override,
            conv_id=conv_id,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
    res = bot_obj.send_proactive_detailed(text, chatid_override=chatid_override, conv_id=conv_id)
    if isinstance(res, dict):
        res.setdefault("bot_id", bot_id)
    return res


def _bot_send_proactive(
    bot_obj: Any,
    text: str,
    *,
    chatid_override: str = "",
    conv_id: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
) -> tuple[bool, str]:
    if _is_bot_pool(bot_obj):
        return bot_obj.send_proactive(
            text,
            chatid_override=chatid_override,
            conv_id=conv_id,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
    if conv_id:
        return bot_obj.send_proactive(text, chatid_override=chatid_override, conv_id=conv_id)
    return bot_obj.send_proactive(text, chatid_override=chatid_override)


def _bot_send_file(
    bot_obj: Any,
    file_path: str | Path,
    *,
    chatid_override: str = "",
    media_type: str = "file",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
) -> tuple[bool, str]:
    if _is_bot_pool(bot_obj):
        return bot_obj.send_file(
            file_path,
            chatid_override=chatid_override,
            media_type=media_type,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
    return bot_obj.send_file(file_path, chatid_override=chatid_override, media_type=media_type)


def _bot_send_file_with_bot_id(
    bot_obj: Any,
    file_path: str | Path,
    *,
    chatid_override: str = "",
    media_type: str = "file",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
) -> tuple[bool, str, str]:
    """Send file and return `(ok, detail, actual_bot_id)` reflecting any 846607 primary fallback."""
    inst_dict = getattr(bot_obj, "__dict__", {})
    has_patched_send_file = "send_file" in inst_dict
    has_explicit_detailed = callable(inst_dict.get("send_file_detailed")) or (
        (not isinstance(bot_obj, WeComBotManager))
        and _has_method_on_class(bot_obj, "send_file_detailed")
        and not has_patched_send_file
    )
    if has_explicit_detailed:
        fn = bot_obj.send_file_detailed
        kwargs: dict[str, Any] = {
            "chatid_override": chatid_override,
            "media_type": media_type,
        }
        if _supports_kwarg(fn, "bot_id"):
            kwargs["bot_id"] = bot_id
        if _supports_kwarg(fn, "allow_primary_fallback"):
            kwargs["allow_primary_fallback"] = allow_primary_fallback
        res = fn(file_path, **kwargs)
        if isinstance(res, dict):
            actual_bid = str(res.get("bot_id") or bot_id or "").strip()
            return bool(res.get("ok")), str(res.get("detail") or ""), actual_bid
        if isinstance(res, tuple) and len(res) >= 2:
            return bool(res[0]), str(res[1] or ""), str(bot_id or "").strip()
    ok, det = _bot_send_file(
        bot_obj,
        file_path,
        chatid_override=chatid_override,
        media_type=media_type,
        bot_id=bot_id,
        allow_primary_fallback=allow_primary_fallback,
    )
    return bool(ok), str(det or ""), str(bot_id or "").strip()


def _bot_send_proactive_with_outcome(
    bot_obj: Any,
    text: str,
    *,
    chatid_override: str = "",
    conv_id: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
) -> tuple[bool, str, str, dict[str, Any] | None]:
    """Send proactive text and return `(ok, detail, actual_bot_id, detailed_res)` preserving `_FakePool` compat."""
    if (
        isinstance(bot_obj, WeComBotPool)
        and hasattr(bot_obj, "send_proactive_detailed")
        and "send_proactive" not in getattr(bot_obj, "__dict__", {})
        and type(bot_obj).send_proactive is WeComBotPool.send_proactive
    ):
        res = _bot_send_proactive_detailed(
            bot_obj,
            text,
            chatid_override=chatid_override,
            conv_id=conv_id,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        if isinstance(res, dict):
            return (
                bool(res.get("ok")),
                str(res.get("detail") or ""),
                str(res.get("bot_id") or bot_id or "").strip(),
                res,
            )
    ok, det = _bot_send_proactive(
        bot_obj,
        text,
        chatid_override=chatid_override,
        conv_id=conv_id,
        bot_id=bot_id,
        allow_primary_fallback=allow_primary_fallback,
    )
    return bool(ok), str(det or ""), str(bot_id or "").strip(), None


def _bot_send_proactive_with_bot_id(
    bot_obj: Any,
    text: str,
    *,
    chatid_override: str = "",
    conv_id: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
) -> tuple[bool, str, str]:
    """Send proactive text and return `(ok, detail, actual_bot_id)` reflecting any 846607 primary fallback."""
    ok, det, actual_bid, _res = _bot_send_proactive_with_outcome(
        bot_obj,
        text,
        chatid_override=chatid_override,
        conv_id=conv_id,
        bot_id=bot_id,
        allow_primary_fallback=allow_primary_fallback,
    )
    return ok, det, actual_bid


def _bot_send_template_card(
    bot_obj: Any,
    card: dict[str, Any],
    *,
    chatid_override: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
    allow_auto_fallback: bool = True,
) -> tuple[bool, str]:
    fn = bot_obj.send_template_card
    kwargs: dict[str, Any] = {"chatid_override": chatid_override}
    if _is_bot_pool(bot_obj):
        kwargs["bot_id"] = bot_id
        kwargs["allow_primary_fallback"] = allow_primary_fallback
    if (not allow_auto_fallback) and _supports_kwarg(fn, "allow_auto_fallback"):
        kwargs["allow_auto_fallback"] = False
    return fn(card, **kwargs)


def _bot_send_template_card_with_outcome(
    bot_obj: Any,
    card: dict[str, Any],
    *,
    chatid_override: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
    allow_auto_fallback: bool = True,
) -> tuple[bool, str, str, dict[str, Any] | None]:
    """Send template_card and return `(ok, detail, actual_bot_id, detailed_res)` preserving `_FakePool` compat."""
    if (
        isinstance(bot_obj, WeComBotPool)
        and hasattr(bot_obj, "send_template_card_detailed")
        and "send_template_card" not in getattr(bot_obj, "__dict__", {})
        and type(bot_obj).send_template_card is WeComBotPool.send_template_card
    ):
        fn_det = bot_obj.send_template_card_detailed
        det_kwargs: dict[str, Any] = {
            "chatid_override": chatid_override,
            "bot_id": bot_id,
            "allow_primary_fallback": allow_primary_fallback,
        }
        if (not allow_auto_fallback) and _supports_kwarg(fn_det, "allow_auto_fallback"):
            det_kwargs["allow_auto_fallback"] = False
        res = fn_det(card, **det_kwargs)
        if isinstance(res, dict):
            return (
                bool(res.get("ok")),
                str(res.get("detail") or ""),
                str(res.get("bot_id") or bot_id or "").strip(),
                res,
            )
    ok, det = _bot_send_template_card(
        bot_obj,
        card,
        chatid_override=chatid_override,
        bot_id=bot_id,
        allow_primary_fallback=allow_primary_fallback,
        allow_auto_fallback=allow_auto_fallback,
    )
    return bool(ok), str(det or ""), str(bot_id or "").strip(), None


def _bot_send_template_card_with_bot_id(
    bot_obj: Any,
    card: dict[str, Any],
    *,
    chatid_override: str = "",
    bot_id: str = "",
    allow_primary_fallback: bool = True,
    allow_auto_fallback: bool = True,
) -> tuple[bool, str, str]:
    """Send template_card and return `(ok, detail, actual_bot_id)` reflecting any 846607 primary fallback."""
    ok, det, actual_bid, _res = _bot_send_template_card_with_outcome(
        bot_obj,
        card,
        chatid_override=chatid_override,
        bot_id=bot_id,
        allow_primary_fallback=allow_primary_fallback,
        allow_auto_fallback=allow_auto_fallback,
    )
    return ok, det, actual_bid


def _call_build_push_action_card(
    event: dict[str, Any],
    *,
    was_condensed: bool = False,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    include_task_desc: bool = True,
    adaptive: bool = True,
    new_files: list[dict[str, Any]] | None = None,
    allow_option_buttons: bool = True,
    compact: bool = False,
) -> dict[str, Any] | None:
    """Invoke `build_push_action_card` passing `adaptive`/`new_files`/`allow_option_buttons`/`compact` when supported."""
    kwargs: dict[str, Any] = {
        "was_condensed": was_condensed,
        "privacy_mode": privacy_mode,
        "include_workspace": include_workspace,
        "include_task_desc": include_task_desc,
    }
    passed_compact = False
    try:
        params = inspect.signature(build_push_action_card).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if has_varkw or "adaptive" in params:
            kwargs["adaptive"] = adaptive
        if has_varkw or "new_files" in params:
            kwargs["new_files"] = new_files
        if has_varkw or "allow_option_buttons" in params:
            kwargs["allow_option_buttons"] = allow_option_buttons
        if has_varkw or "compact" in params:
            kwargs["compact"] = compact
            passed_compact = True
    except (TypeError, ValueError):
        kwargs["adaptive"] = adaptive
        kwargs["new_files"] = new_files
        kwargs["allow_option_buttons"] = allow_option_buttons
    card = build_push_action_card(event, **kwargs)
    if compact and (not passed_compact) and isinstance(card, dict) and (not privacy_mode):
        eff_priv = bool(event.get("enqueued_privacy_mode") or event.get("privacy_mode")) if isinstance(event, dict) else False
        if not eff_priv:
            compact_btns = build_adaptive_push_buttons(
                event,
                was_condensed=was_condensed,
                privacy_mode=False,
                adaptive=adaptive,
                new_files=new_files,
                allow_option_buttons=allow_option_buttons,
                compact=True,
            )
            if compact_btns:
                card["button_list"] = compact_btns
    return card


def _validate_bridge_recipient_target(
    cfg: dict[str, Any],
    chatid: str,
    conv_id: str = "",
    *,
    log_tag: str = "Bridge",
    action_label: str = "执行该操作",
) -> tuple[bool, int, dict[str, Any]]:
    """Enforce pairing-only lock and explicit chatid allowlist for local HTTP bridge endpoints."""
    raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
    wl_set = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_wl) if x.strip()}
    default_chat = str(cfg.get("wecom_bot_default_chatid") or "").strip()
    if not wl_set:
        return (
            False,
            403,
            {
                "ok": False,
                "status": "forbidden",
                "error": f"安全锁定：当前处于「仅配对模式」（尚未配置安全白名单），禁止通过接口{action_label}，请先完成配对",
            },
        )

    explicit_chat = str(chatid or "").strip()
    if not explicit_chat:
        return True, 200, {}

    allowed_targets = set(wl_set)
    if default_chat:
        allowed_targets.add(default_chat.lower())
    for pb in normalize_project_bots_list(cfg.get("wecom_project_bots")):
        pb_chat = str(pb.get("default_chatid") or "").strip()
        if pb_chat:
            allowed_targets.add(pb_chat.lower())
    cid = str(conv_id or "").strip()
    if cid:
        conv_route = get_conversation_route(cid)
        src_chat = str(conv_route.get("source_chatid") or "").strip()
        if src_chat:
            allowed_targets.add(src_chat.lower())
    if explicit_chat.lower() not in allowed_targets:
        append_log(f"[{log_tag}] 安全拦截未授权目标 chatid: {explicit_chat}")
        return (
            False,
            403,
            {
                "ok": False,
                "status": "forbidden",
                "error": f"安全拦截：目标收件人 {explicit_chat} 不在已授权白名单或默认绑定目标中",
            },
        )
    return True, 200, {}


def filter_history_items(
    items: list[dict[str, Any]],
    status_filter: str = "全部",
    workspace_filter: str = "全部",
    time_filter: str = "全部",
    keyword: str = "",
    now_dt: datetime | None = None,
) -> list[dict[str, Any]]:
    """Filter history entries by status, workspace/project, time window, and free-text search."""
    now = now_dt or datetime.now()
    kw = (keyword or "").strip().lower()
    st_f = (status_filter or "全部").strip()
    ws_f = (workspace_filter or "全部").strip()
    tm_f = (time_filter or "全部").strip()

    out: list[dict[str, Any]] = []
    for item in items:
        if st_f and st_f != "全部" and str(item.get("status") or "").strip() != st_f:
            continue
        if ws_f and ws_f != "全部" and str(item.get("workspace") or "").strip() != ws_f:
            continue
        if tm_f and tm_f != "全部":
            raw_ts = str(item.get("timestamp") or "").strip()
            try:
                dt = datetime.strptime(raw_ts[:19], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                dt = None
            if dt is None:
                continue
            if tm_f == "今天" and dt.date() != now.date():
                continue
            if tm_f == "最近7天" and (now - dt) > timedelta(days=7):
                continue
            if tm_f == "最近30天" and (now - dt) > timedelta(days=30):
                continue
        if kw:
            hay = " ".join(
                str(item.get(k) or "")
                for k in ("workspace", "summary", "detail", "message", "resend_message", "target_chatid", "conversation_id", "status")
            ).lower()
            if kw not in hay:
                continue
        out.append(item)
    return out


def run_connection_self_check(
    cfg: dict[str, Any],
    http_port: int,
    http_ok: bool,
    tray_ok: bool,
    wecom_connected: bool,
    wecom_status_text: str,
    last_hook_at: str = "",
    last_wcb_at: str = "",
    active_bot_id: str = "",
    bot_statuses: list[dict[str, Any]] | None = None,
    primary_connected: bool | None = None,
    primary_status_text: str = "",
) -> list[dict[str, str]]:
    """Run a non-destructive end-to-end health diagnostic WITHOUT sending any real WeCom message."""
    checks: list[dict[str, str]] = []

    # 1. Global Hook (granular per-hook check: Stop / SessionStart / PreToolUse / PreToolUseAsk)
    hook_st = get_global_hook_status()
    hooks_map = hook_st.get("hooks") if isinstance(hook_st.get("hooks"), dict) else {}
    per_hook_parts: list[str] = []
    for hname, hlabel in (
        ("Stop", "Stop"),
        ("SessionStart", "SessionStart"),
        ("PreToolUse", "PreToolUse"),
        ("PreToolUseAsk", "AskQuestion"),
    ):
        hi = hooks_map.get(hname) if isinstance(hooks_map.get(hname), dict) else {}
        present = bool(hi.get("present"))
        wanted = bool(hi.get("wanted"))
        if hname == "PreToolUseAsk" and (not present) and (not wanted):
            continue
        cmd_ok = bool(hi.get("command_matches", True))
        if present and cmd_ok:
            if hname in ("PreToolUse", "PreToolUseAsk") and wanted and not (
                hi.get("matcher_matches", True) and hi.get("timeout_ok", True)
            ):
                per_hook_parts.append(f"{hlabel}=需同步")
            elif hname in ("PreToolUse", "PreToolUseAsk") and not wanted:
                per_hook_parts.append(f"{hlabel}=残留")
            else:
                per_hook_parts.append(f"{hlabel}=正常")
        elif present:
            per_hook_parts.append(f"{hlabel}=路径不一致")
        elif wanted:
            per_hook_parts.append(f"{hlabel}=缺失")
        else:
            per_hook_parts.append(f"{hlabel}=未启用")
    per_hook_str = "，".join(per_hook_parts)

    missing_hooks = list(hook_st.get("missing_hooks") or [])
    mismatched_hooks = list(hook_st.get("mismatched_hooks") or [])
    if (
        hook_st.get("enabled")
        and hook_st.get("command_matches", True)
        and not hook_st.get("needs_sync", False)
        and not missing_hooks
        and not mismatched_hooks
    ):
        checks.append(
            {
                "name": "Antigravity 全局 Hook",
                "level": "ok",
                "detail": f"{hook_st['detail']} [{per_hook_str}] ({hook_st['path']})",
            }
        )
    elif hook_st.get("installed"):
        checks.append(
            {
                "name": "Antigravity 全局 Hook",
                "level": "warn",
                "detail": f"{hook_st['detail']} [{per_hook_str}]（建议在系统集成页或此处一键修复/同步）",
            }
        )
    else:
        checks.append(
            {
                "name": "Antigravity 全局 Hook",
                "level": "fail",
                "detail": f"未安装：{hook_st['detail']} [{per_hook_str}]",
            }
        )

    # 2. Local HTTP bridge (proxy-bypassed)
    ping_ok = False
    if http_ok:
        ok_p, _code_p, _data_p, _err_p = get_json_loopback(http_port, "/ping", timeout=1.0)
        ping_ok = bool(ok_p)
    if http_ok and ping_ok:
        checks.append({"name": "本地 Hook 监听服务", "level": "ok", "detail": f"127.0.0.1:{http_port} 正常响应 (/ping OK)"})
    else:
        checks.append({"name": "本地 Hook 监听服务", "level": "fail", "detail": f"127.0.0.1:{http_port} 未就绪或端口被占用"})

    # 3. System Tray
    checks.append(
        {
            "name": "Windows 系统托盘",
            "level": "ok" if tray_ok else "warn",
            "detail": "托盘图标运行正常" if tray_ok else "托盘初始化失败（关闭窗口不会静默隐藏）",
        }
    )

    # 4. WeCom credentials, gateway & WebSocket status (distinguish primary bot vs project bots)
    ws_url = str(cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip()
    is_official_ws = ws_url == DEFAULT_WECOM_WS_URL
    cfg_bot_id = str(cfg.get("wecom_bot_id") or "").strip()
    shown_bot_id = str(active_bot_id or cfg_bot_id).strip()
    bot_tag = f"BotID={_mask_bot_id(shown_bot_id)}" if shown_bot_id else "BotID=未配置"
    proj_bots = normalize_project_bots_list(cfg.get("wecom_project_bots"))
    has_primary_creds = bool(cfg_bot_id and str(cfg.get("wecom_bot_secret") or "").strip())
    has_proj_creds = any(
        b.get("enabled", True) and b.get("bot_id") and b.get("secret") for b in proj_bots
    )
    primary_row = next(
        (r for r in (bot_statuses or []) if isinstance(r, dict) and r.get("is_primary")),
        None,
    )
    if primary_connected is not None:
        prim_ok = bool(primary_connected)
    elif primary_row is not None:
        prim_ok = bool(primary_row.get("connected"))
    else:
        prim_ok = bool(wecom_connected)
    prim_txt = (
        str(primary_status_text or "").strip()
        or str((primary_row or {}).get("status_text") or "").strip()
        or wecom_status_text
    )

    if prim_ok:
        mismatch_note = ""
        if active_bot_id and cfg_bot_id and active_bot_id != cfg_bot_id:
            mismatch_note = f"（⚠️ 配置已改为 {_mask_bot_id(cfg_bot_id)}，请保存/重连）"
        checks.append(
            {
                "name": "企业微信长连接",
                "level": "ok" if (is_official_ws and not mismatch_note) else "warn",
                "detail": f"主机器人在线（{prim_txt}，{bot_tag}{mismatch_note}，网关：{'官方' if is_official_ws else ws_url}）",
            }
        )
    elif has_primary_creds:
        proj_note = "；当前仅项目专属机器人在线，默认/兜底与测试推送不可用" if wecom_connected else ""
        checks.append(
            {
                "name": "企业微信长连接",
                "level": "warn",
                "detail": f"主机器人未在线（{prim_txt}，{bot_tag}{proj_note}）",
            }
        )
    elif has_proj_creds:
        checks.append(
            {
                "name": "企业微信长连接",
                "level": "ok" if wecom_connected else "warn",
                "detail": f"主机器人未配置（纯项目专属机器人模式；当前汇总：{wecom_status_text}）",
            }
        )
    else:
        checks.append({"name": "企业微信长连接", "level": "fail", "detail": "尚未填写 BotID 或 Secret"})

    if proj_bots:
        st_by_id = {
            str(r.get("profile_id") or ""): r
            for r in (bot_statuses or [])
            if isinstance(r, dict) and not r.get("is_primary")
        }
        en_cnt = sum(1 for b in proj_bots if b.get("enabled", True))
        on_cnt = 0
        tags: list[str] = []
        for b in proj_bots:
            st_row = st_by_id.get(str(b.get("id") or ""))
            if not b.get("enabled", True):
                tags.append(f"{b['name']}[停用]")
            elif st_row and st_row.get("connected"):
                on_cnt += 1
                tags.append(f"{b['name']}→{b.get('project_name') or '项目'}[在线]")
            else:
                tags.append(f"{b['name']}→{b.get('project_name') or '项目'}[未在线]")
        pb_level = "ok" if (en_cnt == 0 or on_cnt == en_cnt) else "warn"
        checks.append(
            {
                "name": "项目专属机器人",
                "level": pb_level,
                "detail": f"共 {len(proj_bots)} 个（启用 {en_cnt} · 在线 {on_cnt}/{en_cnt}）：" + "、".join(tags[:6]),
            }
        )

    # 4b. Companion wecom-ask-user skill installation/sync status
    try:
        ask_skill_st = get_wecom_ask_skill_status()
    except Exception:
        ask_skill_st = {"installed": False, "synced": False, "path": ""}
    if ask_skill_st.get("installed") and ask_skill_st.get("synced"):
        checks.append(
            {
                "name": "主动提问 Skill (wecom-ask-user)",
                "level": "ok",
                "detail": f"已安装且与当前目录同步 ({ask_skill_st.get('path', '')})",
            }
        )
    elif ask_skill_st.get("installed"):
        checks.append(
            {
                "name": "主动提问 Skill (wecom-ask-user)",
                "level": "warn",
                "detail": f"已安装但路径或版本需同步（请在「Hook 与系统」页重新同步：{ask_skill_st.get('path', '')}）",
            }
        )
    else:
        ask_on = bool(cfg.get("wecom_ask_enabled", True))
        checks.append(
            {
                "name": "主动提问 Skill (wecom-ask-user)",
                "level": "warn" if ask_on else "ok",
                "detail": (
                    f"未安装（如需 Agent 主动向企微提问，请在「Hook 与系统」页一键安装：{ask_skill_st.get('path', '')}）"
                    if ask_on
                    else "未安装（当前已关闭主动提问功能）"
                ),
            }
        )

    # 5. Whitelist & default recipient
    raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
    wl_set = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_wl) if x.strip()}
    target_chat = str(cfg.get("wecom_bot_default_chatid") or "").strip()
    if not wl_set:
        checks.append({"name": "安全白名单", "level": "warn", "detail": "未配置（当前处于仅配对模式，远程执行与传文件已锁定）"})
    else:
        checks.append({"name": "安全白名单", "level": "ok", "detail": f"已锁定 {len(wl_set)} 个授权 UserID"})

    if not target_chat:
        checks.append({"name": "默认推送收件人", "level": "warn", "detail": "尚未绑定（请手机发「配对」后在电脑端核对并确认绑定）"})
    elif wl_set and target_chat.lower() in wl_set:
        checks.append({"name": "默认推送收件人", "level": "ok", "detail": f"已绑定 {target_chat}（在白名单内）"})
    else:
        tgt_label, is_grp = _format_recipient_display(target_chat, cfg)
        checks.append(
            {
                "name": "默认推送收件人",
                "level": "warn" if is_grp else "ok",
                "detail": f"已绑定 {tgt_label}（{'群聊收件人，请确认群成员范围' if is_grp else '若为群聊 chatid 请确认成员范围'}）",
            }
        )

    # 6. Switches, Desktop LS, CLI, Undelivered buffer & recent events
    ls_addr, ls_csrf = load_ls_session()
    agy_exe = detect_agy_exe()
    checks.append(
        {
            "name": "Antigravity 执行引擎",
            "level": "ok" if (ls_addr and ls_csrf) else "warn",
            "detail": (
                f"当前引擎={cfg.get('remote_exec_engine', 'desktop')}；"
                f"桌面服务={'已记录 (' + ls_addr + ')' if (ls_addr and ls_csrf) else '尚未捕获会话'}；"
                f"CLI={agy_exe}"
            ),
        }
    )
    undeliv_items = load_wecom_undelivered()
    undeliv = len(undeliv_items)
    st_counts = {"unsent": 0, "sending": 0, "confirmed": 0, "unconfirmed": 0}
    for u in undeliv_items:
        s = str(u.get("delivery_state") or "unsent").strip().lower()
        st_counts[s if s in st_counts else "unsent"] += 1
    undeliv_detail = (
        f"{undeliv} 条(未发{st_counts['unsent']}/发中{st_counts['sending']}/未确{st_counts['unconfirmed']})"
        if undeliv
        else "0 条"
    )
    presence_summary = format_presence_summary(cfg)
    apv_route_txt, _ = _compute_pretool_route_badge(cfg, wecom_connected)
    card_policy = str(cfg.get("wecom_bot_push_action_card") or "smart").strip().lower()
    card_status = f"开({card_policy})" if cfg.get("wecom_bot_interactive_cards", True) else "关"
    media_status = "开" if cfg.get("wecom_bot_accept_inbound_media", True) else "关"
    inbound_mode_txt = "直存电脑" if str(cfg.get("inbound_media_mode") or "stage").strip().lower() == "save_only" else "暂存合并"
    sendto_txt = "已添加" if _sendto_shortcut_path().exists() else "未添加"
    wait_txt = f"开({int(cfg.get('waiting_reminder_delay_sec', 15))}s)" if cfg.get("waiting_reminder_enabled", True) else "关"
    pretool_txt = (
        f"开({int(cfg.get('pretool_timeout_sec', 120))}s/{cfg.get('pretool_timeout_action', 'deny')})"
        if cfg.get("pretool_approval_enabled", False)
        else "关"
    )
    ask_txt = (
        f"开({int(cfg.get('wecom_ask_default_timeout_sec', 300))}s)"
        if cfg.get("wecom_ask_enabled", True)
        else "关"
    )
    ask_sync_txt = (
        f"开({int(cfg.get('ask_question_sync_timeout_sec', 300))}s)"
        if cfg.get("ask_question_sync_enabled", False)
        else "关"
    )
    pm_global = normalize_push_mode(cfg.get("push_mode", "standard"), allow_empty=False, default="standard")
    pm_label = format_push_mode_label(pm_global)
    pm_group = normalize_push_mode(cfg.get("push_mode_group", "minimal"), allow_empty=True, default="minimal")
    pm_grp_label = format_push_mode_label(pm_group) if pm_group else "跟随全局"
    raw_pm_ov = cfg.get("push_mode_overrides")
    ov_cnt = len(raw_pm_ov) if isinstance(raw_pm_ov, dict) else 0
    checks.append(
        {
            "name": "运行开关与暂存统计",
            "level": "ok" if undeliv == 0 else "warn",
            "detail": (
                f"推送={'开' if cfg.get('enabled', True) else '暂停'} · "
                f"推送模式={pm_label}(群:{pm_grp_label}, 覆盖:{ov_cnt}) · "
                f"远控={'开' if cfg.get('remote_control_enabled', True) else '暂停'} · "
                f"{apv_route_txt} · "
                f"隐私={'开' if cfg.get('privacy_mode', False) else '关'} · "
                f"{presence_summary} · "
                f"交互卡片={card_status} · "
                f"等待提醒={wait_txt} · "
                f"选择同步(ask_question)={ask_sync_txt} · "
                f"高危审批(PreToolUse)={pretool_txt} · "
                f"主动提问(/ask)={ask_txt} · "
                f"反向收图/文件={media_status}({inbound_mode_txt}) · "
                f"右键发送到={sendto_txt} · "
                f"外目录传文件={'开' if cfg.get('file_send_allow_outside_workspace', False) else '关'} · "
                f"断线暂存={undeliv_detail} · "
                f"最近Hook={last_hook_at or '无'} · 最近企微={last_wcb_at or '无'}"
            ),
        }
    )
    dnd_st = get_dnd_status(cfg)
    if dnd_st.get("active"):
        dnd_txt = (
            f"生效中(至 {dnd_st.get('until_label') or ''}"
            f"{'/紧急穿透' if dnd_st.get('allow_urgent', True) else '/全静音'})"
        )
    else:
        dnd_txt = "关"
    enh_flags: list[str] = []
    if cfg.get("wecom_bot_single_bubble_push", False):
        enh_flags.append("单气泡")
    if cfg.get("wecom_bot_advanced_cards", True):
        enh_flags.append("高级卡片")
    if cfg.get("wecom_bot_stream_progress_enabled", True):
        enh_flags.append("实时进度")
    if cfg.get("push_coalesce_enabled", False):
        try:
            coal_s = int(cfg.get("push_coalesce_window_sec", 6))
        except (TypeError, ValueError):
            coal_s = 6
        enh_flags.append(f"防轰炸聚合({coal_s}s)")
    if cfg.get("wecom_bot_feedback_enabled", True):
        enh_flags.append("反馈闭环")
    enh_txt = "、".join(enh_flags) if enh_flags else "无"
    checks.append(
        {
            "name": "免打扰与增强体验",
            "level": "warn" if dnd_st.get("active") else "ok",
            "detail": f"临时免打扰={dnd_txt} · 已启用增强特性：{enh_txt}",
        }
    )
    return checks


def _is_manual_edited_pkg(pkg: dict[str, Any]) -> bool:
    """Return True only when the user explicitly edited & confirmed the resend message body in the GUI."""
    return bool(pkg.get("manual_edited"))


def _is_preserved_body_pkg(pkg: dict[str, Any]) -> bool:
    """Return True when the package carries a pre-rendered/resend body that must not be reformatted."""
    return (
        _is_manual_edited_pkg(pkg)
        or bool(pkg.get("preserve_message"))
        or bool(str(pkg.get("undelivered_id") or "").strip())
        or bool(str(pkg.get("resend_id") or "").strip())
    )


_UNCONFIRMED_DETAIL_KEYWORDS = (
    "未确认",
    "未收到企微回执",
    "未收到企业微信回执",
    "等待回执超时",
    "未全部确认",
)


def _is_unconfirmed_delivery(
    detail: str = "",
    res: dict[str, Any] | None = None,
) -> bool:
    """Return True when a send outcome is unconfirmed/partial (message already sent on wire)."""
    if isinstance(res, dict):
        if res.get("ok"):
            return False
        st = str(res.get("status") or "").strip()
        if st in ("未确认", "部分成功"):
            return True
        try:
            if int(res.get("unconfirmed_chunks") or 0) > 0:
                return True
        except (TypeError, ValueError):
            pass
        try:
            if int(res.get("confirmed_chunks") or 0) > 0:
                return True
        except (TypeError, ValueError):
            pass
        if not detail:
            detail = str(res.get("detail") or "")
    text = str(detail or "")
    return any(k in text for k in _UNCONFIRMED_DETAIL_KEYWORDS)


def _is_unconfirmed_card_detail(detail: str) -> bool:
    """Return True when a card send error detail indicates an unconfirmed ACK timeout (already sent on wire)."""
    return _is_unconfirmed_delivery(detail)


def _resolve_effective_pkg_privacy(
    pkg: dict[str, Any],
    event: dict[str, Any],
    cfg: dict[str, Any],
) -> tuple[bool, dict[str, Any]]:
    """Privacy applies if enabled either at enqueue time OR at current delivery/save time."""
    enq_priv = is_undelivered_item_private(pkg) or is_undelivered_item_private(event)
    cur_priv = bool(cfg.get("privacy_mode", False))
    eff_priv = enq_priv or cur_priv
    if eff_priv and not cur_priv:
        eff_cfg = dict(cfg)
        eff_cfg["privacy_mode"] = True
    else:
        eff_cfg = cfg
    return eff_priv, eff_cfg


def _compute_undelivered_chunk_update(
    send_res: dict[str, Any],
    full_text: str,
    *,
    prior_state: str = "unsent",
    prior_chunks: list[str] | None = None,
    prior_chunk_states: list[str] | None = None,
) -> tuple[str, list[str], list[str]]:
    """Compute `(delivery_state, kept_chunks, kept_chunk_states)` for undelivered persistence/update.

    Drops `"confirmed"` chunks; retains `"unconfirmed"` and `"unsent"` chunks with 1:1 `chunk_states`.
    """
    res = send_res if isinstance(send_res, dict) else {}
    prior_norm = "unconfirmed" if str(prior_state or "").strip().lower() == "unconfirmed" else "unsent"
    clean_prior_chunks = [str(c) for c in (prior_chunks or []) if str(c or "").strip()]
    clean_prior_states: list[str] = []
    if clean_prior_chunks:
        raw_ps = list(prior_chunk_states or [])
        for idx in range(len(clean_prior_chunks)):
            st_p = str(raw_ps[idx] if idx < len(raw_ps) else prior_norm).strip().lower()
            clean_prior_states.append("unconfirmed" if st_p == "unconfirmed" else "unsent")

    status_str = str(res.get("status") or "").strip()
    detail_str = str(res.get("detail") or "")

    def _int_field(key: str) -> int:
        try:
            v = res.get(key)
            return 0 if isinstance(v, bool) or v is None else max(0, int(v))
        except (TypeError, ValueError):
            return 0

    confirmed_cnt = _int_field("confirmed_chunks")
    unconfirmed_cnt = _int_field("unconfirmed_chunks")

    raw_all_chunks = res.get("all_chunks")
    raw_chunk_states = res.get("chunk_states")
    has_structured = (
        isinstance(raw_all_chunks, list)
        and len(raw_all_chunks) > 0
        and isinstance(raw_chunk_states, list)
        and len(raw_chunk_states) == len(raw_all_chunks)
    )

    kept_chunks: list[str] = []
    kept_states: list[str] = []

    if has_structured:
        struct_confirmed = 0
        struct_unconfirmed = 0
        for c_raw, s_raw in zip(raw_all_chunks, raw_chunk_states):
            c_txt = str(c_raw or "")
            s_norm = str(s_raw or "unsent").strip().lower()
            if s_norm == "confirmed":
                struct_confirmed += 1
                continue
            if not c_txt.strip():
                continue
            if s_norm == "unconfirmed":
                struct_unconfirmed += 1
                kept_chunks.append(c_txt)
                kept_states.append("unconfirmed")
            else:
                kept_chunks.append(c_txt)
                kept_states.append("unsent")
        confirmed_cnt = max(confirmed_cnt, struct_confirmed)
        unconfirmed_cnt = max(unconfirmed_cnt, struct_unconfirmed)
    else:
        rem_chunks = [str(c) for c in (res.get("remaining_chunks") or []) if str(c or "").strip()]
        if rem_chunks:
            kept_chunks = rem_chunks
            if unconfirmed_cnt > 0 or status_str == "未确认":
                if status_str == "未确认" and unconfirmed_cnt == 0:
                    kept_states = ["unconfirmed"] * len(rem_chunks)
                else:
                    kept_states = [
                        "unconfirmed" if i < unconfirmed_cnt else "unsent"
                        for i in range(len(rem_chunks))
                    ]
            else:
                kept_states = ["unsent"] * len(rem_chunks)

    no_wire_activity = confirmed_cnt == 0 and unconfirmed_cnt == 0 and status_str != "未确认"
    if no_wire_activity and prior_norm == "unconfirmed":
        if clean_prior_chunks:
            return ("unconfirmed", clean_prior_chunks, clean_prior_states)
        if kept_chunks:
            return ("unconfirmed", kept_chunks, ["unconfirmed"] * len(kept_chunks))
        ft = str(full_text or "").strip()
        return ("unconfirmed", [ft] if ft else [], ["unconfirmed"] if ft else [])

    has_unconfirmed_chunk = any(s == "unconfirmed" for s in kept_states)
    explicit_unconf_detail = (
        status_str == "未确认"
        or (
            status_str != "部分成功"
            and any(k in detail_str for k in ("未确认", "未收到企微回执", "未收到企业微信回执", "等待回执超时"))
        )
    )
    if has_unconfirmed_chunk or unconfirmed_cnt > 0 or explicit_unconf_detail:
        if not kept_chunks:
            if clean_prior_chunks:
                kept_chunks = clean_prior_chunks
                kept_states = ["unconfirmed"] * len(kept_chunks)
            else:
                ft = str(full_text or "").strip()
                if ft:
                    kept_chunks = [ft]
                    kept_states = ["unconfirmed"]
        elif not has_unconfirmed_chunk:
            kept_states = ["unconfirmed"] * len(kept_chunks)
        return ("unconfirmed", kept_chunks, kept_states)

    if not kept_chunks:
        ft = str(full_text or "").strip()
        if ft:
            kept_chunks = [ft]
            kept_states = ["unsent"]
    return ("unsent", kept_chunks, kept_states)


def _split_unsent_and_unconfirmed_chunks(item: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Split aligned `chunks`/`chunk_states` into `(unsent_chunks, unconfirmed_chunks)`."""
    raw_chunks = item.get("chunks") if isinstance(item.get("chunks"), list) else []
    raw_states = item.get("chunk_states") if isinstance(item.get("chunk_states"), list) else []
    if raw_chunks and len(raw_chunks) == len(raw_states):
        unsent_c: list[str] = []
        unconf_c: list[str] = []
        for c, s in zip(raw_chunks, raw_states):
            c_txt = str(c or "")
            if not c_txt.strip():
                continue
            if str(s or "").strip().lower() == "unconfirmed":
                unconf_c.append(c_txt)
            else:
                unsent_c.append(c_txt)
        return unsent_c, unconf_c
    return [], []


def _item_has_unsent_chunks(item: dict[str, Any]) -> bool:
    """Return True when an undelivered record is 'unsent' or is 'unconfirmed' with remaining 'unsent' chunks."""
    st = str(item.get("delivery_state") or "unsent").strip().lower()
    if st == "unsent":
        return True
    if st == "unconfirmed":
        unsent_c, _unconf_c = _split_unsent_and_unconfirmed_chunks(item)
        return bool(unsent_c)
    return False


def _build_undelivered_resend_pkg(
    it: dict[str, Any],
    cur_cfg: dict[str, Any],
    *,
    prior_state: str = "unsent",
    unsent_only: bool = False,
) -> dict[str, Any]:
    """Build a delivery-queue package for desktop Offline Replay Center resend."""
    it_priv = is_undelivered_item_private(it, cur_cfg)
    preserved_unconfirmed_it: list[str] = []
    eff_prior_state = "unconfirmed" if str(prior_state or "").strip().lower() == "unconfirmed" else "unsent"
    if it_priv:
        redacted_body, _red_chunks, _safe_r, _ = render_undelivered_item_for_send(it, cur_cfg)
        body_send = redacted_body
        raw_chunks_it: list[str] = []
        raw_cstates_it: list[str] = []
    else:
        rem_chunks = it.get("chunks") if isinstance(it.get("chunks"), list) else []
        raw_cstates_full = list(it.get("chunk_states") or []) if isinstance(it.get("chunk_states"), list) else []
        if unsent_only:
            unsent_c, unconf_c = _split_unsent_and_unconfirmed_chunks(it)
            if unsent_c and unconf_c:
                body_send = "\n\n".join(unsent_c)
                raw_chunks_it = list(unsent_c)
                raw_cstates_it = ["unsent"] * len(unsent_c)
                preserved_unconfirmed_it = list(unconf_c)
                eff_prior_state = "unsent"
            elif unsent_c:
                body_send = "\n\n".join(unsent_c)
                raw_chunks_it = list(unsent_c)
                raw_cstates_it = ["unsent"] * len(unsent_c)
                eff_prior_state = "unsent"
            else:
                body_send = "\n\n".join(str(c) for c in rem_chunks) if rem_chunks else str(it.get("text") or "")
                raw_chunks_it = list(rem_chunks)
                raw_cstates_it = raw_cstates_full
        else:
            body_send = "\n\n".join(str(c) for c in rem_chunks) if rem_chunks else str(it.get("text") or "")
            raw_chunks_it = list(rem_chunks)
            raw_cstates_it = raw_cstates_full
    uid_it = str(it.get("id") or "")
    safe_sl_it = (
        _pick_safe_privacy_status_label(it)
        if it_priv
        else str(it.get("status_label") or "任务更新")
    )
    return {
        "title": (safe_sl_it if it_priv else (it.get("title") or "断线补发通知")),
        "message": body_send,
        "target_chatid": str(it.get("target_chatid") or ""),
        "target_bot_id": str(it.get("bot_id") or "").strip(),
        "force_send": True,
        "preserve_message": True,
        "undelivered_id": uid_it,
        "prior_delivery_state": eff_prior_state,
        "prior_chunks": raw_chunks_it,
        "prior_chunk_states": raw_cstates_it,
        "preserved_unconfirmed_chunks": preserved_unconfirmed_it,
        "enqueued_privacy_mode": it_priv,
        "privacy_mode": it_priv,
        "privacy_masked": it_priv,
        "event": {
            "event_name": it.get("event_name", "Stop"),
            "workspace_name": "" if it_priv else it.get("workspace", ""),
            "task_desc": "" if it_priv else it.get("summary", ""),
            "status_label": safe_sl_it,
            "conversation_id": it.get("conversation_id", ""),
            "enqueued_privacy_mode": it_priv,
            "privacy_mode": it_priv,
            "privacy_masked": it_priv,
        },
    }


_GROUP_PUSH_MODE_CODE_TO_LABEL: dict[str, str] = {
    "minimal": "极简(推荐防刷屏)",
    "standard": "标准",
    "detailed": "详细",
    "": "跟随全局",
}
_GROUP_PUSH_MODE_LABEL_TO_CODE: dict[str, str] = {
    v: k for k, v in _GROUP_PUSH_MODE_CODE_TO_LABEL.items()
}


def _group_push_mode_to_label(val: Any) -> str:
    if val is None:
        return _GROUP_PUSH_MODE_CODE_TO_LABEL["minimal"]
    code = normalize_push_mode(val, allow_empty=True, default="minimal")
    return _GROUP_PUSH_MODE_CODE_TO_LABEL.get(code, _GROUP_PUSH_MODE_CODE_TO_LABEL["minimal"])


def _group_push_mode_to_code(val: Any) -> str:
    if val is None:
        return "minimal"
    s = str(val).strip()
    if s in _GROUP_PUSH_MODE_LABEL_TO_CODE:
        return _GROUP_PUSH_MODE_LABEL_TO_CODE[s]
    return normalize_push_mode(s, allow_empty=True, default="minimal")


def _norm_mobile_str_field(cfg_key: str, raw_val: Any, default_str: str) -> str:
    if cfg_key == "push_mode_group":
        return _group_push_mode_to_code(raw_val)
    if cfg_key == "push_mode":
        return normalize_push_mode(raw_val, allow_empty=False, default=default_str)
    return str(raw_val or "").strip() or default_str


def _sanitize_file_privacy_text(
    text: str,
    *,
    file_path: Path,
    shown_name: str = "",
    source_path: str = "",
) -> str:
    """Strip real filenames and local paths from status/detail strings when privacy_mode is enabled."""
    out = str(text or "")
    if not out:
        return out
    path_tokens = [str(file_path), str(file_path.parent)]
    if source_path:
        path_tokens.append(source_path)
    for tok in sorted({t for t in path_tokens if t}, key=len, reverse=True):
        if tok in out:
            out = out.replace(tok, "隐私路径")
    name_tokens = [shown_name, file_path.name]
    if source_path:
        sp_name = Path(source_path).name
        if sp_name:
            name_tokens.append(sp_name)
    for tok in sorted({t for t in name_tokens if t}, key=len, reverse=True):
        if tok in out:
            out = out.replace(f"文件「{tok}」", "隐私文件")
            out = out.replace(f"图片「{tok}」", "隐私图片")
            out = out.replace(f"「{tok}」", "隐私文件")
            out = out.replace(tok, "隐私文件")
    return out


def switch_http_bridge_and_save(
    current_http: LocalBridgeServer | None,
    new_cfg: dict[str, Any],
    on_notify: Callable[[dict[str, Any]], None],
    on_show: Callable[[], None],
    on_send_file: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
    on_notify_balloon: Callable[[str, str], bool] | None = None,
    get_status: Callable[[], dict[str, Any]] | None = None,
    on_pretool: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
    on_ask: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
    *,
    partial_updates: dict[str, Any] | None = None,
    selection_updates: dict[str, Any] | None = None,
    expected_selection_version: int | None = None,
    save_result: dict[str, Any] | None = None,
) -> tuple[bool, LocalBridgeServer | None, str]:
    """Validate config, bind new HTTP port BEFORE stopping old listener or writing disk, then commit atomically."""
    validate_config_values(new_cfg)
    old_port = current_http.port if current_http else int(load_config().get("server_port", 18765))
    new_port = int(new_cfg.get("server_port", 18765))

    def _commit_config() -> None:
        if partial_updates is not None:
            saved_cfg, sel_applied = merge_and_save_config(
                partial_updates,
                selection_updates=selection_updates,
                expected_selection_version=expected_selection_version,
            )
            if isinstance(save_result, dict):
                save_result["saved_cfg"] = saved_cfg
                save_result["selection_applied"] = sel_applied
        else:
            save_config(new_cfg)

    if current_http is None or (old_port == new_port and current_http.is_running()):
        _commit_config()
        return True, current_http, ""

    send_file_handler = on_send_file if on_send_file is not None else current_http.on_send_file
    balloon_handler = on_notify_balloon if on_notify_balloon is not None else current_http.on_notify_balloon
    status_handler = get_status if get_status is not None else current_http.get_status
    pretool_handler = on_pretool if on_pretool is not None else current_http.on_pretool
    ask_handler = on_ask if on_ask is not None else current_http.on_ask
    new_srv = LocalBridgeServer(
        port=new_port,
        on_notify=on_notify,
        on_show=on_show,
        on_send_file=send_file_handler,
        on_notify_balloon=balloon_handler,
        get_status=status_handler,
        on_pretool=pretool_handler,
        on_ask=ask_handler,
    )
    if not new_srv.start():
        return False, current_http, f"端口 {new_port} 启动失败（可能被占用或无权限），原监听端口 {old_port} 与配置均保持不变。"

    try:
        _commit_config()
    except Exception as exc:
        new_srv.stop()
        return False, current_http, f"保存配置失败（已回滚端口切换）：{exc}"

    current_http.stop()
    append_log(f"本地监听端口已热切换为 {new_port}")
    return True, new_srv, ""


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that prevents Windows SO_REUSEADDR dual-bind port hijacking."""

    allow_reuse_address = False

    def server_bind(self) -> None:
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _is_loopback_host_header(host_header: str | None) -> bool:
    """Validate that an HTTP Host header points exclusively to a loopback address (prevents DNS rebinding)."""
    raw = str(host_header or "").strip()
    if not raw:
        return True
    low = raw.lower()
    if low.startswith("["):
        end = low.find("]")
        if end <= 0:
            return False
        host_part = low[: end + 1]
        rest = low[end + 1 :]
        if rest and (not rest.startswith(":") or not rest[1:].isdigit()):
            return False
        return host_part == "[::1]"
    if ":" in low:
        host_part, port_part = low.rsplit(":", 1)
        if not port_part.isdigit():
            return False
    else:
        host_part = low
    return host_part in ("127.0.0.1", "localhost")


class LocalBridgeServer:
    """Localhost HTTP bridge receiving instant events, PreToolUse approvals, /ask, and file-send requests."""

    def __init__(
        self,
        port: int,
        on_notify,
        on_show,
        on_send_file=None,
        on_notify_balloon=None,
        get_status=None,
        on_pretool=None,
        on_ask=None,
    ) -> None:
        self.port = port
        self.on_notify = on_notify
        self.on_show = on_show
        self.on_send_file = on_send_file
        self.on_notify_balloon = on_notify_balloon
        self.get_status = get_status
        self.on_pretool = on_pretool
        self.on_ask = on_ask
        self._server: _ExclusiveThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._send_file_sem = threading.Semaphore(4)
        self._pretool_sem = threading.Semaphore(16)
        self._ask_sem = threading.Semaphore(16)

    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        app_notify = self.on_notify
        app_show = self.on_show
        app_send_file = self.on_send_file
        app_balloon = self.on_notify_balloon
        app_get_status = self.get_status
        app_pretool = self.on_pretool
        app_ask = self.on_ask
        send_file_sem = self._send_file_sem
        pretool_sem = self._pretool_sem
        ask_sem = self._ask_sem
        expected_token = get_or_create_bridge_token()

        class Handler(BaseHTTPRequestHandler):
            def setup(self) -> None:
                super().setup()
                try:
                    self.connection.settimeout(10.0)
                except OSError:
                    pass

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                if self.close_connection:
                    # Flush + half-close write + bounded 50ms/4KB drain so Windows Winsock
                    # sends FIN instead of TCP RST (WinError 10054) when rejecting POST bodies,
                    # while remaining strictly immune to Slowloris/body-flooding attacks.
                    try:
                        self.wfile.flush()
                    except OSError:
                        pass
                    try:
                        self.connection.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    try:
                        self.connection.settimeout(0.05)
                        self.connection.recv(4096)
                    except OSError:
                        pass

            def do_GET(self) -> None:
                if self.path == "/ping":
                    if not _is_loopback_host_header(self.headers.get("Host")):
                        self.close_connection = True
                        self._send_json(403, {"ok": False, "error": "invalid host"})
                        return
                    resp: dict[str, Any] = {"ok": True, "app": APP_NAME}
                    if callable(app_get_status):
                        try:
                            extra = app_get_status()
                            if isinstance(extra, dict):
                                resp.update(extra)
                        except Exception:
                            pass
                    self._send_json(200, resp)
                else:
                    self._send_json(404, {"ok": False})

            def do_POST(self) -> None:
                # Reject cross-origin browser requests immediately without draining untrusted body
                if self.headers.get("Origin"):
                    self.close_connection = True
                    self._send_json(403, {"ok": False, "error": "cross-origin forbidden"})
                    return
                req_token = (self.headers.get("X-Bridge-Token") or "").strip()
                if not hmac.compare_digest(req_token, expected_token):
                    self.close_connection = True
                    self._send_json(403, {"ok": False, "error": "forbidden"})
                    return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if length < 0:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if length > MAX_BRIDGE_BODY_BYTES:
                    self.close_connection = True
                    self._send_json(413, {"ok": False, "error": "payload too large"})
                    return
                try:
                    body = self.rfile.read(length) if length > 0 else b"{}"
                except OSError:
                    self.close_connection = True
                    return
                if self.path == "/show":
                    app_show()
                    self._send_json(200, {"ok": True})
                    return
                if self.path == "/notify":
                    try:
                        payload = json.loads(body.decode("utf-8", errors="replace"))
                        if not isinstance(payload, dict):
                            raise ValueError("payload must be a JSON object")
                        # Whitelist ONLY non-privileged notification fields so clients cannot forge
                        # force_send=True, target_chatid, or resend_id to bypass away/pause policies!
                        safe_event = payload.get("event") if isinstance(payload.get("event"), dict) else {}
                        msg_str = str(payload.get("message") or "")
                        has_event_content = bool(
                            safe_event
                            and any(
                                str(safe_event.get(k) or "").strip()
                                for k in ("conversation_id", "status_label", "latest_reply", "conversation_title", "task_desc")
                            )
                        )
                        if not msg_str.strip() and not has_event_content:
                            self._send_json(400, {"ok": False, "error": "缺少有效的消息正文或事件内容"})
                            return
                        enq_priv = bool(payload.get("enqueued_privacy_mode", False)) or bool(
                            safe_event.get("enqueued_privacy_mode", False)
                        )
                        if enq_priv:
                            safe_event = dict(safe_event)
                            safe_event["enqueued_privacy_mode"] = True
                        safe_pkg: dict[str, Any] = {
                            "title": str(payload.get("title") or "").strip() or "Antigravity 消息通知",
                            "message": msg_str,
                            "event": safe_event,
                            "force_send": False,
                            "enqueued_privacy_mode": enq_priv,
                        }
                        app_notify(safe_pkg)
                        self._send_json(200, {"ok": True})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if self.path == "/notify_balloon":
                    try:
                        payload = json.loads(body.decode("utf-8", errors="replace"))
                        if not isinstance(payload, dict):
                            raise ValueError("payload must be a JSON object")
                        title = str(payload.get("title") or APP_NAME).strip()
                        text = str(payload.get("text") or "").strip()
                        shown = bool(app_balloon(title, text)) if callable(app_balloon) else False
                        self._send_json(200, {"ok": True, "shown": shown})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if self.path == "/send_file":
                    if app_send_file is None:
                        self._send_json(501, {"ok": False, "error": "send_file handler not configured"})
                        return
                    try:
                        payload = json.loads(body.decode("utf-8", errors="replace"))
                        if not isinstance(payload, dict):
                            raise ValueError("payload must be a JSON object")
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    if not send_file_sem.acquire(blocking=False):
                        self._send_json(429, {"ok": False, "error": "并发发送文件请求过多，请稍后重试"})
                        return
                    try:
                        try:
                            self.connection.settimeout(180.0)
                        except OSError:
                            pass
                        res = app_send_file(payload)
                        if isinstance(res, tuple) and len(res) == 2:
                            code, resp_obj = int(res[0]), res[1]
                        elif isinstance(res, dict):
                            code, resp_obj = (200 if res.get("ok") else 400), res
                        else:
                            code, resp_obj = 500, {"ok": False, "error": "invalid send_file handler response"}
                        self._send_json(code, resp_obj)
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "error": str(exc)})
                    finally:
                        send_file_sem.release()
                    return
                if self.path == "/pretool":
                    if app_pretool is None:
                        self._send_json(501, {"ok": False, "error": "pretool handler not configured"})
                        return
                    try:
                        payload = json.loads(body.decode("utf-8", errors="replace"))
                        if not isinstance(payload, dict):
                            raise ValueError("payload must be a JSON object")
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    if not pretool_sem.acquire(blocking=False):
                        self._send_json(429, {"ok": False, "decision": "ask", "error": "并发审批请求过多，请稍后重试"})
                        return
                    try:
                        try:
                            self.connection.settimeout(660.0)
                        except OSError:
                            pass
                        res = app_pretool(payload)
                        if isinstance(res, tuple) and len(res) == 2:
                            code, resp_obj = int(res[0]), res[1]
                        elif isinstance(res, dict):
                            code, resp_obj = (200 if res.get("ok", True) else 400), res
                        else:
                            code, resp_obj = 500, {"ok": False, "error": "invalid pretool handler response"}
                        self._send_json(code, resp_obj)
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "error": str(exc)})
                    finally:
                        pretool_sem.release()
                    return
                if self.path == "/ask":
                    if app_ask is None:
                        self._send_json(501, {"ok": False, "error": "ask handler not configured"})
                        return
                    try:
                        payload = json.loads(body.decode("utf-8", errors="replace"))
                        if not isinstance(payload, dict):
                            raise ValueError("payload must be a JSON object")
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    if not ask_sem.acquire(blocking=False):
                        self._send_json(429, {"ok": False, "status": "busy", "error": "并发主动提问请求过多，请稍后重试"})
                        return
                    try:
                        try:
                            self.connection.settimeout(1860.0)
                        except OSError:
                            pass
                        res = app_ask(payload)
                        if isinstance(res, tuple) and len(res) == 2:
                            code, resp_obj = int(res[0]), res[1]
                        elif isinstance(res, dict):
                            code, resp_obj = (200 if res.get("ok") else 400), res
                        else:
                            code, resp_obj = 500, {"ok": False, "error": "invalid ask handler response"}
                        self._send_json(code, resp_obj)
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "error": str(exc)})
                    finally:
                        ask_sem.release()
                    return
                self._send_json(404, {"ok": False})

        try:
            self._server = _ExclusiveThreadingHTTPServer(("127.0.0.1", self.port), Handler)
            self._server.daemon_threads = True
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="LocalBridgeHTTP",
                daemon=True,
            )
            self._thread.start()
            return True
        except OSError as exc:
            append_log(f"本地监听端口 {self.port} 启动失败: {exc}")
            return False

    def stop(self) -> None:
        if self._server:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None


class NotifierApp:
    def __init__(self, start_minimized: bool = False) -> None:
        self.cfg = load_config()
        self.icon_path = ensure_app_icon()
        self._stop_event = threading.Event()
        self._send_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        self._history_cache: list[dict[str, Any]] = []
        self._filtered_history_cache: list[dict[str, Any]] = []
        self._tray: WindowsTrayIcon | None = None
        self._http: LocalBridgeServer | None = None
        self._tray_ok: bool = False
        self._http_ok: bool = False
        self._last_hook_event_at: str = ""
        self._last_wcb_event_at: str = ""
        self._last_wcb_sender: str = ""
        self._pairing_candidate: dict[str, str] = {}
        self._remote_ui_snapshot: dict[str, str] = {}
        self._remote_disk_snapshot: dict[str, str] = {}
        self._remote_selection_version_snapshot: int = int(self.cfg.get("remote_selection_version") or 0)
        self._coalescer_lock = threading.Lock()
        self._coalescer: NotificationBurstCoalescer | None = None
        self._coalescer_closed: bool = False
        self._delivery_worker_thread: threading.Thread | None = None
        self._undelivered_dlg: tk.Toplevel | None = None
        self._undelivered_refresh_cb: Callable[[], None] | None = None
        self._batch_retry_busy: bool = False
        self._inflight_resend_lock = threading.Lock()
        self._inflight_resend_ids: set[str] = set()
        self._ui_timers: dict[str, str] = {}
        self._ui_queue_after_id: str | None = None
        self._ui_queue_depth: int = 0
        self._ui_closing: bool = False
        self._tasks_cache: list[dict[str, Any]] = []
        self._tasks_live_desktop_cache: list[dict[str, Any]] = []
        self._tasks_live_fetch_lock = threading.Lock()
        self._tasks_live_fetch_inflight: bool = False
        self._tasks_live_fetch_at: float = 0.0
        self._active_wcb_bot_id: str = ""
        self._bot_op_lock = threading.Lock()
        self._bot_op_queue: deque[tuple[str, Callable[[], None], Callable[[Exception | None], None] | None, threading.Event]] = deque()
        self._bot_op_running: bool = False
        self._bot_op_busy: bool = False
        self._wcb_pool_desired_running: bool = bool(self.cfg.get("wecom_bot_auto_start", True))
        self._wcb_user_stopped: bool = False

        self._shared_ctrl = AgyController(
            on_log=lambda line: self._post_ui(lambda l=line: self._append_wcb_log(l)),
            on_inbound_saved=lambda files, dest: self._post_ui(
                lambda f=files, d=dest: self._on_inbound_media_saved(f, d)
            ),
        )
        self._gate = InteractiveGateManager(on_log=append_log)
        self._shared_ctrl.set_gate_manager(self._gate)
        watcher_kwargs: dict[str, Any] = {
            "has_active_gate_fn": self._gate.has_active_gate_for_conv,
        }
        if _supports_kwarg(WaitingForUserWatcher.__init__, "on_desktop_resolved"):
            watcher_kwargs["on_desktop_resolved"] = self._on_waiting_desktop_resolved
        self._waiting_watcher = WaitingForUserWatcher(**watcher_kwargs)
        pool_kwargs: dict[str, Any] = {
            "controller": self._shared_ctrl,
            "on_status": lambda ok, txt: self._post_ui(lambda o=ok, t=txt: self._on_wcb_status(o, t)),
            "on_pool_change": lambda: self._post_ui(self._refresh_project_bots_status),
            "on_log": lambda line: self._post_ui(lambda l=line: self._append_wcb_log(l)),
            "on_sender_seen": lambda sid: self._post_ui(lambda s=sid: self._on_wcb_sender_seen(s)),
            "on_chatid_bound": lambda cid: self._post_ui(lambda c=cid: self._on_wcb_chatid_bound(c)),
            "on_pairing_candidate": lambda u, c, t: self._post_ui(
                lambda uu=u, cc=c, tt=t: self._on_wcb_pairing_candidate(uu, cc, tt)
            ),
            "on_activity": lambda _ev: self._post_ui(self._on_wcb_activity),
            "on_inbound_saved": lambda files, dest: self._post_ui(
                lambda f=files, d=dest: self._on_inbound_media_saved(f, d)
            ),
            "gate_manager": self._gate,
        }
        cfg_changed_cb = lambda: self._post_ui(self._on_remote_config_changed)
        if _supports_kwarg(WeComBotPool.__init__, "on_config_changed"):
            pool_kwargs["on_config_changed"] = cfg_changed_cb
        self._wecom_bot = WeComBotPool(**pool_kwargs)
        if (
            "on_config_changed" not in pool_kwargs
            and callable(getattr(self._wecom_bot, "set_config_changed_callback", None))
        ):
            self._wecom_bot.set_config_changed_callback(cfg_changed_cb)

        self.root = tk.Tk()
        if start_minimized:
            self.root.withdraw()
        self.root.title(APP_NAME)
        self._dpi_scale: float = 1.0
        self._setup_styles()
        ut.fit_window_geometry(self.root, 1140, 780, min_w=860, min_h=600)
        if self.icon_path.exists():
            try:
                self.root.iconbitmap(str(self.icon_path))
            except Exception:
                pass
        ut.apply_window_titlebar_style(self.root)

        self._init_vars()
        self._build_ui()
        self._refresh_all_status()
        self._reload_history_table()
        self._update_preview()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close_window)
        self.root.bind("<Destroy>", self._on_root_destroy, add="+")

        self._start_services()
        self._schedule_ui_after("ui_queue", 80, self._drain_ui_queue)
        if start_minimized:
            self.root.withdraw()
        else:
            self._schedule_ui_after("show_window", 150, self._show_window)

    def _ensure_inflight_resend_state(self) -> tuple[threading.Lock, set[str]]:
        lock = getattr(self, "_inflight_resend_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._inflight_resend_lock = lock
        ids = getattr(self, "_inflight_resend_ids", None)
        if ids is None:
            ids = set()
            self._inflight_resend_ids = ids
        return lock, ids

    def _try_claim_resend_id(self, resend_id: Any) -> bool:
        rid = str(resend_id or "").strip()
        if not rid:
            return True
        lock, ids = self._ensure_inflight_resend_state()
        with lock:
            if rid in ids:
                return False
            ids.add(rid)
            return True

    def _release_resend_id(self, resend_id: Any) -> None:
        rid = str(resend_id or "").strip()
        if not rid:
            return
        lock, ids = self._ensure_inflight_resend_state()
        with lock:
            ids.discard(rid)

    def _is_resend_id_inflight(self, resend_id: Any) -> bool:
        rid = str(resend_id or "").strip()
        if not rid:
            return False
        lock, ids = self._ensure_inflight_resend_state()
        with lock:
            return rid in ids

    def _schedule_ui_after(self, key: str, delay_ms: int, callback: Callable[[], None]) -> str | None:
        """Register a tracked Tk `after` callback so teardown cleanly cancels every pending timer."""
        if getattr(self, "_ui_closing", False) or self._stop_event.is_set():
            return None
        root = getattr(self, "root", None)
        if root is None:
            return None
        try:
            if not root.winfo_exists():
                return None
        except tk.TclError:
            return None

        timers = getattr(self, "_ui_timers", None)
        if timers is None:
            timers = {}
            self._ui_timers = timers
        prev_id = timers.pop(key, None)
        if prev_id:
            try:
                root.after_cancel(prev_id)
            except tk.TclError:
                pass
        try:
            after_id = root.after(delay_ms, callback)
        except tk.TclError:
            return None
        if after_id:
            timers[key] = str(after_id)
            if key == "ui_queue":
                self._ui_queue_after_id = str(after_id)
        return after_id

    def cleanup_ui_timers(self) -> None:
        """Cancel all tracked Tk `after` timers before window destruction."""
        self._ui_closing = True
        root = getattr(self, "root", None)
        timers = getattr(self, "_ui_timers", None)
        pending_ids: list[str] = []
        if isinstance(timers, dict):
            pending_ids.extend(str(tid) for tid in timers.values() if tid)
            timers.clear()
        uid = getattr(self, "_ui_queue_after_id", None)
        if uid and str(uid) not in pending_ids:
            pending_ids.append(str(uid))
        self._ui_queue_after_id = None
        if root is not None:
            for tid in pending_ids:
                try:
                    root.after_cancel(tid)
                except tk.TclError:
                    pass

    def _on_root_destroy(self, event: tk.Event | None = None) -> None:
        if event is None or getattr(event, "widget", None) is getattr(self, "root", None):
            self.cleanup_ui_timers()
            self._close_and_persist_coalescer()

    def _post_ui(self, fn: Callable[[], None]) -> None:
        """Thread-safe dispatch to the Tkinter main thread (never calls root.after from worker threads)."""
        if not self._stop_event.is_set() and not getattr(self, "_ui_closing", False):
            self._ui_queue.put(fn)

    def _drain_ui_queue(self) -> None:
        timers = getattr(self, "_ui_timers", None)
        if isinstance(timers, dict):
            timers.pop("ui_queue", None)
        self._ui_queue_after_id = None
        if getattr(self, "_ui_closing", False) or self._stop_event.is_set():
            return
        try:
            if not self.root.winfo_exists():
                return
        except tk.TclError:
            return
        # Schedule the next pump tick BEFORE executing callbacks so a modal messagebox
        # entering a nested Tk event loop never stalls tray actions, status updates, or quit.
        self._schedule_ui_after("ui_queue", 80, self._drain_ui_queue)
        depth = int(getattr(self, "_ui_queue_depth", 0))
        if depth >= 4:
            return
        self._ui_queue_depth = depth + 1
        try:
            for _ in range(80):
                if getattr(self, "_ui_closing", False) or self._stop_event.is_set():
                    break
                try:
                    fn = self._ui_queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    fn()
                except tk.TclError as exc:
                    append_log(f"UI 回调 TclError(已跳过并保持事件泵存活): {exc}")
                    try:
                        if not self.root.winfo_exists():
                            return
                    except tk.TclError:
                        return
                except Exception as exc:
                    append_log(f"UI 回调执行异常: {exc}")
        finally:
            self._ui_queue_depth = max(0, int(getattr(self, "_ui_queue_depth", 1)) - 1)

    # ------------------------------------------------------------------
    # Styles & Variables
    # ------------------------------------------------------------------
    def _setup_styles(self) -> None:
        self._dpi_scale = ut.apply_theme(self.root)

    def _init_vars(self) -> None:
        c = self.cfg
        self.var_enabled = tk.BooleanVar(value=bool(c["enabled"]))
        self.var_remote_control = tk.BooleanVar(value=bool(c.get("remote_control_enabled", True)))

        # Trigger & message format vars
        self.var_notify_stop = tk.BooleanVar(value=bool(c["notify_on_stop"]))
        self.var_notify_start = tk.BooleanVar(value=bool(c["notify_on_session_start"]))
        self.var_skip_canceled = tk.BooleanVar(value=bool(c["skip_user_canceled"]))
        self.var_skip_subagent = tk.BooleanVar(value=bool(c.get("skip_subagent_hooks", True)))
        self.var_skip_non_idle_stop = tk.BooleanVar(value=bool(c.get("skip_non_idle_stop", True)))
        self.var_push_only_away = tk.BooleanVar(value=bool(c.get("push_only_when_away", False)))
        self.var_away_idle_minutes = tk.IntVar(value=int(c.get("away_idle_minutes", 3)))
        self.var_away_push_remote = tk.BooleanVar(value=bool(c.get("away_always_push_remote_tasks", True)))
        self.var_waiting_reminder = tk.BooleanVar(value=bool(c.get("waiting_reminder_enabled", True)))
        self.var_waiting_delay_sec = tk.IntVar(value=int(c.get("waiting_reminder_delay_sec", 15)))
        self.var_pretool_enabled = tk.BooleanVar(value=bool(c.get("pretool_approval_enabled", False)))
        self.var_pretool_timeout_sec = tk.IntVar(value=int(c.get("pretool_timeout_sec", 120)))
        self.var_pretool_timeout_action = tk.StringVar(value=str(c.get("pretool_timeout_action") or "deny"))
        self.var_pretool_respect_away = tk.BooleanVar(value=bool(c.get("pretool_respect_away_policy", True)))
        self.var_pretool_custom_rules = tk.StringVar(value=str(c.get("pretool_custom_rules") or ""))
        self.var_wecom_ask_enabled = tk.BooleanVar(value=bool(c.get("wecom_ask_enabled", True)))
        self.var_wecom_ask_timeout_sec = tk.IntVar(value=int(c.get("wecom_ask_default_timeout_sec", 300)))
        self.var_ask_question_sync_enabled = tk.BooleanVar(value=bool(c.get("ask_question_sync_enabled", False)))
        self.var_ask_question_sync_timeout_sec = tk.IntVar(value=int(c.get("ask_question_sync_timeout_sec", 300)))
        self.var_ask_question_sync_respect_away = tk.BooleanVar(
            value=bool(c.get("ask_question_sync_respect_away_policy", True))
        )
        self.var_privacy_mode = tk.BooleanVar(value=bool(c.get("privacy_mode", False)))
        self.var_push_mode = tk.StringVar(
            value=normalize_push_mode(c.get("push_mode", "standard"), allow_empty=False, default="standard")
        )
        init_group_mode = _group_push_mode_to_code(c.get("push_mode_group", "minimal"))
        self.var_push_mode_group = tk.StringVar(value=init_group_mode)
        self.var_push_mode_group_label = tk.StringVar(value=_group_push_mode_to_label(init_group_mode))
        self._syncing_push_group_var = False

        def _on_group_label_changed(*_a: Any) -> None:
            if getattr(self, "_syncing_push_group_var", False):
                return
            self._syncing_push_group_var = True
            try:
                self.var_push_mode_group.set(_group_push_mode_to_code(self.var_push_mode_group_label.get()))
            finally:
                self._syncing_push_group_var = False

        def _on_group_code_changed(*_a: Any) -> None:
            if getattr(self, "_syncing_push_group_var", False):
                return
            self._syncing_push_group_var = True
            try:
                self.var_push_mode_group_label.set(_group_push_mode_to_label(self.var_push_mode_group.get()))
            finally:
                self._syncing_push_group_var = False

        self.var_push_mode_group_label.trace_add("write", _on_group_label_changed)
        self.var_push_mode_group.trace_add("write", _on_group_code_changed)
        self.var_msg_style = tk.StringVar(value=str(c.get("message_style") or "card"))
        self.var_digest_mode = tk.StringVar(value=str(c.get("reply_digest_mode") or "summary"))
        self.var_inc_workspace = tk.BooleanVar(value=bool(c["include_workspace"]))
        self.var_inc_model = tk.BooleanVar(value=bool(c["include_model"]))
        self.var_inc_task = tk.BooleanVar(value=bool(c["include_task_desc"]))
        self.var_inc_reply = tk.BooleanVar(value=bool(c["include_latest_reply"]))
        self.var_inc_footer = tk.BooleanVar(value=bool(c.get("include_footer_hint", False)))
        self.var_title_prefix = tk.StringVar(value=str(c.get("title_prefix") or ""))
        self.var_max_task = tk.IntVar(value=int(c["max_task_chars"]))
        self.var_max_reply = tk.IntVar(value=int(c["max_reply_chars"]))

        # Antigravity remote execution vars
        self.var_remote_cwd = tk.StringVar(value=str(c.get("remote_cwd", "")))
        self.var_remote_agy_mode = tk.StringVar(value=str(c.get("remote_mode_agy", "auto")))
        self.var_remote_model = tk.StringVar(value=str(c.get("remote_model", "")))
        self.var_remote_model_presets = tk.StringVar(value=str(c.get("remote_model_presets", "")))
        self.var_remote_skip_perm = tk.BooleanVar(value=bool(c.get("remote_skip_permissions", False)))
        self.var_remote_timeout = tk.IntVar(value=int(c.get("remote_timeout_sec", 300)))
        self.var_remote_engine = tk.StringVar(value=str(c.get("remote_exec_engine", "desktop")))
        self.var_lock_slots = tk.BooleanVar(value=bool(c.get("lock_conv_slots", False)))

        # WeCom (企业微信) AI Bot WebSocket long-connection vars
        self.var_wcb_auto = tk.BooleanVar(value=bool(c.get("wecom_bot_auto_start", True)))
        self.var_wcb_push_hooks = tk.BooleanVar(value=bool(c.get("wecom_bot_push_hooks", True)))
        self.var_wcb_ws_url = tk.StringVar(value=str(c.get("wecom_bot_ws_url", DEFAULT_WECOM_WS_URL)))
        self.var_wcb_id = tk.StringVar(value=str(c.get("wecom_bot_id", "")))
        self.var_wcb_secret = tk.StringVar(value=str(c.get("wecom_bot_secret", "")))
        self.var_wcb_allowed = tk.StringVar(value=str(c.get("wecom_bot_allowed_users", "")))
        self.var_wcb_chatid = tk.StringVar(value=str(c.get("wecom_bot_default_chatid", "")))
        self.var_wcb_interactive_cards = tk.BooleanVar(value=bool(c.get("wecom_bot_interactive_cards", True)))
        self.var_wcb_push_action_card = tk.StringVar(value=str(c.get("wecom_bot_push_action_card") or "smart"))
        self.var_wcb_single_bubble = tk.BooleanVar(value=bool(c.get("wecom_bot_single_bubble_push", False)))
        self.var_wcb_adaptive_buttons = tk.BooleanVar(value=bool(c.get("wecom_bot_adaptive_push_buttons", True)))
        self.var_wcb_advanced_cards = tk.BooleanVar(value=bool(c.get("wecom_bot_advanced_cards", True)))
        self.var_wcb_stream_progress = tk.BooleanVar(value=bool(c.get("wecom_bot_stream_progress_enabled", True)))
        self.var_push_coalesce = tk.BooleanVar(value=bool(c.get("push_coalesce_enabled", False)))
        self.var_wcb_feedback = tk.BooleanVar(value=bool(c.get("wecom_bot_feedback_enabled", True)))
        self.var_wcb_accept_media = tk.BooleanVar(value=bool(c.get("wecom_bot_accept_inbound_media", True)))
        self.var_inbound_media_mode = tk.StringVar(value=_inbound_mode_to_label(c.get("inbound_media_mode", "stage")))
        self.var_inbound_media_save_dir = tk.StringVar(value=str(c.get("inbound_media_save_dir") or ""))
        self._record_remote_ui_snapshot()

        # History filters
        self.var_hist_status = tk.StringVar(value="全部")
        self.var_hist_ws = tk.StringVar(value="全部")
        self.var_hist_time = tk.StringVar(value="全部")
        self.var_hist_kw = tk.StringVar(value="")

        # System preferences
        self.var_min_tray = tk.BooleanVar(value=bool(c["minimize_to_tray"]))
        self.var_balloon = tk.BooleanVar(value=bool(c["show_tray_balloon"]))
        self.var_port = tk.StringVar(value=str(int(c["server_port"])))

        for v in (
            self.var_privacy_mode,
            self.var_push_mode,
            self.var_msg_style,
            self.var_digest_mode,
            self.var_inc_workspace,
            self.var_inc_model,
            self.var_inc_task,
            self.var_inc_reply,
            self.var_inc_footer,
            self.var_title_prefix,
            self.var_max_task,
            self.var_max_reply,
        ):
            v.trace_add("write", self._schedule_preview_update)

        self.var_remote_engine.trace_add("write", lambda *_: self._update_engine_labels())

    # ------------------------------------------------------------------
    # UI Layout
    # ------------------------------------------------------------------
    def _dp(self, px: float) -> int:
        return ut.dp(self._dpi_scale, px)

    def _build_ui(self) -> None:
        d = self._dp

        # ── Sticky Top Header Bar (clean white surface + 1px bottom hairline) ──
        header_shell = tk.Frame(self.root, background=ut.PALETTE["surface"], bd=0)
        header_shell.pack(side=tk.TOP, fill=tk.X)

        top = ttk.Frame(header_shell, style="Header.TFrame", padding=(d(16), d(12), d(16), d(10)))
        top.pack(fill=tk.X)

        top_row1 = ttk.Frame(top, style="Header.TFrame")
        top_row1.pack(fill=tk.X)

        title_wrap = ttk.Frame(top_row1, style="Header.TFrame")
        title_wrap.pack(side=tk.LEFT, anchor=tk.W)
        ttk.Label(title_wrap, text=APP_NAME, style="Header.TLabel").pack(side=tk.LEFT, anchor=tk.W)

        right = ttk.Frame(top_row1, style="Header.TFrame")
        right.pack(side=tk.RIGHT)
        gap = d(4)
        self.btn_toggle = ttk.Button(right, text="暂停推送", style="Subtle.TButton", command=self._toggle_enabled)
        self.btn_toggle.pack(side=tk.LEFT, padx=gap)
        self.btn_toggle_remote = ttk.Button(right, text="暂停远控", style="Subtle.TButton", command=self._toggle_remote_control)
        self.btn_toggle_remote.pack(side=tk.LEFT, padx=gap)
        self.btn_self_check = ttk.Button(right, text="一键自检", command=self._on_run_self_check)
        self.btn_self_check.pack(side=tk.LEFT, padx=gap)
        self.btn_refresh_status = ttk.Button(right, text="刷新状态", command=self._refresh_all_status)
        self.btn_refresh_status.pack(side=tk.LEFT, padx=gap)
        self.btn_test_send = ttk.Button(right, text="测试发送", style="Primary.TButton", command=self._on_test_send)
        self.btn_test_send.pack(side=tk.LEFT, padx=(gap, 0))

        # Status pills strip
        status_row = ttk.Frame(top, style="Header.TFrame")
        status_row.pack(fill=tk.X, pady=(d(8), 0))
        chip_gap = d(6)
        self.lbl_master = ttk.Label(status_row, text="● 普通推送: 开", style="Good.TLabel")
        self.lbl_master.pack(side=tk.LEFT, padx=(0, chip_gap))
        self.lbl_remote_ctl = ttk.Label(status_row, text="● 远控: 开", style="Good.TLabel")
        self.lbl_remote_ctl.pack(side=tk.LEFT, padx=(0, chip_gap))
        self.lbl_approval_route = ttk.Label(status_row, text="高危审批: 检测中...", style="Muted.TLabel")
        self.lbl_approval_route.pack(side=tk.LEFT, padx=(0, chip_gap))
        self.lbl_hook = ttk.Label(status_row, text="Hook: 检测中...", style="Muted.TLabel")
        self.lbl_hook.pack(side=tk.LEFT, padx=(0, chip_gap))
        self.lbl_http = ttk.Label(status_row, text="监听: 检测中...", style="Muted.TLabel")
        self.lbl_http.pack(side=tk.LEFT, padx=(0, chip_gap))
        self.lbl_wcb_top = ttk.Label(status_row, text="企业微信: 未配置", style="Muted.TLabel")
        self.lbl_wcb_top.pack(side=tk.LEFT)

        self.lbl_health_sub = ttk.Label(
            top,
            text="收件人: 检测中... · 最近事件: 暂无",
            style="Muted.TLabel",
            anchor=tk.W,
            justify=tk.LEFT,
        )
        self.lbl_health_sub.pack(fill=tk.X, anchor=tk.W, pady=(d(5), 0))
        ut.bind_dynamic_wrap(self.lbl_health_sub, top, margin_dp=32)

        tk.Frame(header_shell, height=1, background=ut.PALETTE["border"], bd=0).pack(fill=tk.X)

        # ── Sticky Bottom Footer Bar (packed BEFORE notebook so it NEVER disappears!) ──
        footer_shell = tk.Frame(self.root, background=ut.PALETTE["surface"], bd=0)
        footer_shell.pack(side=tk.BOTTOM, fill=tk.X)
        tk.Frame(footer_shell, height=1, background=ut.PALETTE["border"], bd=0).pack(fill=tk.X)

        footer = ttk.Frame(footer_shell, style="Footer.TFrame", padding=(d(16), d(9), d(16), d(9)))
        footer.pack(fill=tk.X)
        self.lbl_footer = ttk.Label(footer, text="● 就绪", style="Footer.TLabel")
        self.lbl_footer.pack(side=tk.LEFT)
        ttk.Button(
            footer,
            text="保存全部设置",
            style="Primary.TButton",
            command=self._save_from_ui,
        ).pack(side=tk.RIGHT, padx=(d(8), 0))
        ttk.Button(
            footer,
            text="抓取最近对话并发送",
            command=self._on_send_latest_conv,
        ).pack(side=tk.RIGHT)

        # ── Main Content Notebook ──
        main_area = ttk.Frame(self.root, style="App.TFrame", padding=(d(14), d(10), d(14), d(8)))
        main_area.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.nb = ttk.Notebook(main_area)
        self.nb.pack(fill=tk.BOTH, expand=True)

        tab_pad = d(10)
        self.tab_wecom_bot = ttk.Frame(self.nb, style="App.TFrame", padding=tab_pad)
        self.tab_tasks = ttk.Frame(self.nb, style="App.TFrame", padding=tab_pad)
        self.tab_history = ttk.Frame(self.nb, style="App.TFrame", padding=tab_pad)
        self.tab_format = ttk.Frame(self.nb, style="App.TFrame", padding=tab_pad)
        self.tab_system = ttk.Frame(self.nb, style="App.TFrame", padding=tab_pad)

        self.nb.add(self.tab_wecom_bot, text="企业微信控制")
        self.nb.add(self.tab_tasks, text="任务与审批 (0)")
        self.nb.add(self.tab_history, text="推送记录")
        self.nb.add(self.tab_format, text="消息与触发")
        self.nb.add(self.tab_system, text="Hook 与系统")

        self._build_tab_wecom_bot()
        self._build_tab_tasks()
        self._build_tab_history()
        self._build_tab_format()
        self._build_tab_system()

    def _build_tab_wecom_bot(self) -> None:
        d = self._dp
        sf = ut.ScrollableFrame(self.tab_wecom_bot, pad_x=2, pad_y=2)
        sf.pack(fill=tk.BOTH, expand=True)
        body = sf.body
        card_gap = d(10)

        # ── Card 1: Connection Status & Quick Preferences ──
        def _conn_hdr_right(box: ttk.Frame) -> None:
            self.lbl_wcb_status = ttk.Label(
                box,
                text="○ 未配置（填写 BotID 与 Secret 后可连接）",
                style="Warn.TLabel",
            )
            self.lbl_wcb_status.pack(side=tk.RIGHT)

        c_conn, _hdr_conn, b_conn = ut.make_card(
            body,
            "企业微信智能机器人长连接",
            subtitle="官方协议 · 无回复过期限制 · 零弹窗 · 免公网 IP",
            header_right=_conn_hdr_right,
        )
        c_conn.pack(fill=tk.X, pady=(0, card_gap))

        self.lbl_onboarding_next = ttk.Label(
            b_conn,
            text="开通步骤：① 连接机器人 → ② 手机发「配对」→ ③ 电脑核对身份并授权绑定 → ④ 点顶栏「测试发送」",
            style="Info.TLabel",
            justify=tk.LEFT,
        )
        self.lbl_onboarding_next.pack(fill=tk.X, anchor=tk.W, pady=(0, d(10)))
        ut.bind_dynamic_wrap(self.lbl_onboarding_next, b_conn, margin_dp=24)

        btn_bar = ttk.Frame(b_conn, style="Card.TFrame")
        btn_bar.pack(fill=tk.X, pady=(0, d(10)))
        bgap = d(6)
        self.btn_wcb_toggle = ttk.Button(
            btn_bar,
            text="启动企业微信长连接",
            style="Primary.TButton",
            command=self._toggle_wecom_bot,
        )
        self.btn_wcb_toggle.pack(side=tk.LEFT, padx=(0, bgap))
        ttk.Button(btn_bar, text="一键连接自检", command=self._on_run_self_check).pack(side=tk.LEFT, padx=(0, bgap))
        self.btn_cancel_task = ttk.Button(btn_bar, text="中止后台 CLI 任务", command=self._cancel_agy_task)
        self.btn_cancel_task.pack(side=tk.LEFT, padx=(0, bgap))
        ttk.Button(btn_bar, text="保存当前配置", command=self._save_from_ui).pack(side=tk.LEFT)

        # Clean 2-column grid for checkboxes (never truncates horizontally!)
        chk_grid = ttk.Frame(b_conn, style="Card.TFrame")
        chk_grid.pack(fill=tk.X, pady=(0, d(8)))
        chk_grid.columnconfigure(0, weight=1, uniform="wcb_chk")
        chk_grid.columnconfigure(1, weight=1, uniform="wcb_chk")

        ttk.Checkbutton(
            chk_grid,
            text="打开软件时自动连接企业微信",
            variable=self.var_wcb_auto,
        ).grid(row=0, column=0, sticky=tk.W, pady=d(3), padx=(0, d(12)))
        ttk.Checkbutton(
            chk_grid,
            text="任务完成 / 报错时通过企微静默推送",
            variable=self.var_wcb_push_hooks,
        ).grid(row=0, column=1, sticky=tk.W, pady=d(3))
        ttk.Checkbutton(
            chk_grid,
            text="启用交互按钮卡片（企微 App 推荐）",
            variable=self.var_wcb_interactive_cards,
        ).grid(row=1, column=0, sticky=tk.W, pady=d(3), padx=(0, d(12)))
        ttk.Checkbutton(
            chk_grid,
            text="接收手机发图 / 文件并自动解密",
            variable=self.var_wcb_accept_media,
        ).grid(row=1, column=1, sticky=tk.W, pady=d(3))
        ttk.Checkbutton(
            chk_grid,
            text="单气泡卡片推送（正文按钮合一）",
            variable=self.var_wcb_single_bubble,
        ).grid(row=2, column=0, sticky=tk.W, pady=d(3), padx=(0, d(12)))
        ttk.Checkbutton(
            chk_grid,
            text="上下文自适应快捷按钮（报错/选项）",
            variable=self.var_wcb_adaptive_buttons,
        ).grid(row=2, column=1, sticky=tk.W, pady=d(3))
        ttk.Checkbutton(
            chk_grid,
            text="启用高级多选与表单交互卡片",
            variable=self.var_wcb_advanced_cards,
        ).grid(row=3, column=0, sticky=tk.W, pady=d(3), padx=(0, d(12)))
        ttk.Checkbutton(
            chk_grid,
            text="远控任务实时进度流（自动更新）",
            variable=self.var_wcb_stream_progress,
        ).grid(row=3, column=1, sticky=tk.W, pady=d(3))
        ttk.Checkbutton(
            chk_grid,
            text="防轰炸短窗口聚合推送（批量合并）",
            variable=self.var_push_coalesce,
        ).grid(row=4, column=0, sticky=tk.W, pady=d(3), padx=(0, d(12)))
        ttk.Checkbutton(
            chk_grid,
            text="启用消息赞/踩反馈闭环",
            variable=self.var_wcb_feedback,
        ).grid(row=4, column=1, sticky=tk.W, pady=d(3))

        lbl_adv_cards_note = ttk.Label(
            b_conn,
            text="说明：「启用高级多选与表单交互卡片」需同时勾选「启用交互按钮卡片」才会生效。",
            style="CardSub.TLabel",
            justify=tk.LEFT,
        )
        lbl_adv_cards_note.pack(fill=tk.X, anchor=tk.W, pady=(0, d(4)))
        ut.bind_dynamic_wrap(lbl_adv_cards_note, b_conn, margin_dp=24)

        # Card & inbound media options (clean 2-row layout, zero overflow)
        opt_row1 = ttk.Frame(b_conn, style="Card.TFrame")
        opt_row1.pack(fill=tk.X, pady=(d(2), d(6)))
        ttk.Label(opt_row1, text="推送快捷卡片：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            opt_row1,
            textvariable=self.var_wcb_push_action_card,
            values=("smart", "always", "off"),
            state="readonly",
            width=9,
        ).pack(side=tk.LEFT, padx=(d(4), d(18)))
        ttk.Label(opt_row1, text="手机收图模式：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            opt_row1,
            textvariable=self.var_inbound_media_mode,
            values=tuple(_INBOUND_MODE_CODE_TO_LABEL.values()),
            state="readonly",
            width=22,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        media_bar = ttk.Frame(b_conn, style="Card.TFrame")
        media_bar.pack(fill=tk.X)
        ttk.Label(media_bar, text="收图保存目录：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(media_bar, textvariable=self.var_inbound_media_save_dir).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(d(6), d(6))
        )
        ttk.Button(media_bar, text="选择...", style="Compact.TButton", command=self._browse_inbound_save_dir).pack(
            side=tk.LEFT, padx=(0, d(4))
        )
        ttk.Button(media_bar, text="打开目录", style="Compact.TButton", command=self._open_inbound_save_dir).pack(
            side=tk.LEFT
        )
        ttk.Label(
            b_conn,
            text="留空默认保存到 桌面\\企微接收",
            style="CardSub.TLabel",
        ).pack(anchor=tk.W, pady=(d(3), 0))

        # ── Card 2: Primary Bot Credentials & Security Whitelist ──
        c_cred, _hdr_cred, b_cred = ut.make_card(
            body,
            "主机器人凭证与安全白名单",
            subtitle="总控兜底 · 直连官方 wss://openws.work.weixin.qq.com",
        )
        c_cred.pack(fill=tk.X, pady=(0, card_gap))
        b_cred.columnconfigure(1, weight=1)
        fpy = d(4)
        fpx = (d(10), 0)

        ttk.Label(b_cred, text="BotID：", style="FormLabel.TLabel").grid(row=0, column=0, sticky=tk.W, pady=fpy)
        ttk.Entry(b_cred, textvariable=self.var_wcb_id).grid(row=0, column=1, sticky=tk.EW, padx=fpx, pady=fpy)

        ttk.Label(b_cred, text="Secret：", style="FormLabel.TLabel").grid(row=1, column=0, sticky=tk.W, pady=fpy)
        sec_row = ttk.Frame(b_cred, style="Card.TFrame")
        sec_row.grid(row=1, column=1, sticky=tk.EW, padx=fpx, pady=fpy)
        self.ent_wcb_secret = ttk.Entry(sec_row, textvariable=self.var_wcb_secret, show="*")
        self.ent_wcb_secret.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.btn_wcb_show_sec = ttk.Button(
            sec_row,
            text="显示",
            style="Compact.TButton",
            command=self._toggle_wcb_secret_visibility,
        )
        self.btn_wcb_show_sec.pack(side=tk.LEFT, padx=(d(6), 0))

        ttk.Label(b_cred, text="UserID 白名单：", style="FormLabel.TLabel").grid(row=2, column=0, sticky=tk.W, pady=fpy)
        allow_row = ttk.Frame(b_cred, style="Card.TFrame")
        allow_row.grid(row=2, column=1, sticky=tk.EW, padx=fpx, pady=fpy)
        ttk.Entry(allow_row, textvariable=self.var_wcb_allowed).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(
            allow_row,
            text="确认授权并绑定目标",
            style="Success.TButton",
            command=self._fill_last_wcb_sender,
        ).pack(side=tk.LEFT, padx=(d(6), 0))

        ttk.Label(b_cred, text="默认推送目标：", style="FormLabel.TLabel").grid(row=3, column=0, sticky=tk.W, pady=fpy)
        ttk.Entry(b_cred, textvariable=self.var_wcb_chatid).grid(row=3, column=1, sticky=tk.EW, padx=fpx, pady=fpy)

        ttk.Label(b_cred, text="长连接网关：", style="FormLabel.TLabel").grid(row=4, column=0, sticky=tk.W, pady=fpy)
        ttk.Entry(b_cred, textvariable=self.var_wcb_ws_url).grid(row=4, column=1, sticky=tk.EW, padx=fpx, pady=fpy)

        self.lbl_wcb_candidate = ttk.Label(
            b_cred,
            text="待配对/核验来源：暂无（未配对白名单时禁止远程执行与传文件，仅支持配对；被拦截消息不会更新候选人）",
            style="Muted.TLabel",
            justify=tk.LEFT,
        )
        self.lbl_wcb_candidate.grid(row=5, column=0, columnspan=2, sticky=tk.EW, pady=(d(6), 0))
        ut.bind_dynamic_wrap(self.lbl_wcb_candidate, b_cred, margin_dp=24)

        # ── Card 3: Project-bound Dedicated Bots ──
        self._project_bots_panel = ProjectBotsPanel(
            body,
            get_cfg=self._get_cfg_for_project_bots,
            on_bots_changed=self._on_project_bots_changed,
            on_test_bot=self._test_project_bot_proactive,
        )
        self._project_bots_panel.frame.pack(fill=tk.X, pady=(0, card_gap))
        self._project_bots_panel.set_bots(self.cfg.get("wecom_project_bots") or [])

        # ── Card 4: Antigravity Remote Execution Settings ──
        c_exec, _hdr_exec, b_exec = ut.make_card(
            body,
            "本机 Antigravity 远程执行参数",
            subtitle="配置手机远程下发任务时的工作目录、执行引擎与超时保护",
        )
        c_exec.pack(fill=tk.X, pady=(0, card_gap))
        b_exec.columnconfigure(1, weight=1)

        ttk.Label(b_exec, text="默认项目目录：", style="FormLabel.TLabel").grid(row=0, column=0, sticky=tk.W, pady=fpy)
        cwd_row = ttk.Frame(b_exec, style="Card.TFrame")
        cwd_row.grid(row=0, column=1, sticky=tk.EW, padx=fpx, pady=fpy)
        ttk.Entry(cwd_row, textvariable=self.var_remote_cwd).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(cwd_row, text="选择目录...", style="Compact.TButton", command=self._browse_remote_cwd).pack(
            side=tk.LEFT, padx=(d(6), 0)
        )

        # Two clean spacious parameter rows so controls NEVER truncate at any DPI
        r_exec1 = ttk.Frame(b_exec, style="Card.TFrame")
        r_exec1.grid(row=1, column=0, columnspan=2, sticky=tk.W, pady=(d(6), d(3)))
        ttk.Label(r_exec1, text="执行引擎：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            r_exec1,
            textvariable=self.var_remote_engine,
            values=("desktop", "cli"),
            state="readonly",
            width=10,
        ).pack(side=tk.LEFT, padx=(d(4), d(18)))
        ttk.Label(r_exec1, text="CLI 模式：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            r_exec1,
            textvariable=self.var_remote_agy_mode,
            values=("auto", "accept-edits", "plan"),
            state="readonly",
            width=13,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        r_exec2 = ttk.Frame(b_exec, style="Card.TFrame")
        r_exec2.grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=(d(3), d(4)))
        ttk.Label(r_exec2, text="模型 (留空/default=默认)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(r_exec2, textvariable=self.var_remote_model, width=18).pack(side=tk.LEFT, padx=(d(4), d(18)))
        ttk.Label(r_exec2, text="超时 (秒)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_exec2,
            from_=30,
            to=1800,
            increment=30,
            textvariable=self.var_remote_timeout,
            width=6,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        ttk.Label(b_exec, text="可选模型列表：", style="FormLabel.TLabel").grid(
            row=3, column=0, sticky=tk.W, pady=(d(3), d(1))
        )
        ttk.Entry(b_exec, textvariable=self.var_remote_model_presets).grid(
            row=3, column=1, sticky=tk.EW, padx=fpx, pady=(d(3), d(1))
        )
        lbl_presets_hint = ttk.Label(
            b_exec,
            text="手机端「提任务 / 设置→切换模型」的快捷选项，逗号分隔，支持 模型ID=显示名（留空使用默认，如 gemini-2.5-pro, gemini-2.5-flash）",
            style="Muted.TLabel",
            justify=tk.LEFT,
        )
        lbl_presets_hint.grid(row=4, column=0, columnspan=2, sticky=tk.EW, pady=(0, d(4)))
        ut.bind_dynamic_wrap(lbl_presets_hint, b_exec, margin_dp=24)

        r_exec3 = ttk.Frame(b_exec, style="Card.TFrame")
        r_exec3.grid(row=5, column=0, columnspan=2, sticky=tk.W, pady=(d(4), d(2)))
        self.chk_remote_skip_perm = ttk.Checkbutton(
            r_exec3,
            text="CLI 放行权限",
            variable=self.var_remote_skip_perm,
        )
        self.chk_remote_skip_perm.pack(side=tk.LEFT, padx=(0, d(18)))
        self.chk_lock_slots = ttk.Checkbutton(
            r_exec3,
            text="锁定对话编号防后台覆盖",
            variable=self.var_lock_slots,
        )
        self.chk_lock_slots.pack(side=tk.LEFT)

        self.lbl_engine_hint = ttk.Label(b_exec, text="", style="Muted.TLabel", justify=tk.LEFT)
        self.lbl_engine_hint.grid(row=6, column=0, columnspan=2, sticky=tk.EW, pady=(d(6), 0))
        ut.bind_dynamic_wrap(self.lbl_engine_hint, b_exec, margin_dp=24)
        self._update_engine_labels()

        # ── Card 5: Live Bidirectional Log Console ──
        def _log_hdr_right(box: ttk.Frame) -> None:
            ttk.Button(box, text="清空日志", style="Compact.TButton", command=self._clear_wcb_log).pack(side=tk.RIGHT)

        c_log, _hdr_log, b_log = ut.make_card(
            body,
            "企业微信双向控制实时日志",
            subtitle="显示长连接状态、远程命令与推送回调",
            header_right=_log_hdr_right,
        )
        c_log.pack(fill=tk.BOTH, expand=True, pady=(0, card_gap))
        self.txt_wcb_log = scrolledtext.ScrolledText(b_log, height=8, wrap=tk.WORD)
        self.txt_wcb_log.pack(fill=tk.BOTH, expand=True)
        ut.style_text_widget(self.txt_wcb_log, dark=True, mono=True, font_size=9, scale=self._dpi_scale)
        self.txt_wcb_log.configure(state=tk.DISABLED)

        # ── Card 6: Collapsible 4-step Onboarding Guide ──
        already_paired = bool(
            str(self.cfg.get("wecom_bot_allowed_users") or "").strip()
            and str(self.cfg.get("wecom_bot_default_chatid") or "").strip()
        )
        c_guide, _hdr_guide, b_guide = ut.make_card(
            body,
            "3 分钟开通指南",
            subtitle="连接机器人 → 手机发配对 → 电脑核对授权 → 测试发送",
            collapsible=True,
            initially_collapsed=already_paired,
        )
        c_guide.pack(fill=tk.X, pady=(0, d(4)))
        guide_txt = (
            "1. 创建并连接机器人：在企业微信管理后台 work.weixin.qq.com → 安全与管理 → 管理工具 → 智能机器人，选择「API 模式」→「使用长连接」，填入 BotID 和 Secret 后点击「启动企业微信长连接」。\n"
            "2. 手机发配对：在企业微信（或微信「企业微信微工作台」）给机器人发一句「配对」（白名单为空时不会自动放权，只会记录配对候选人）。\n"
            "3. 电脑核对身份与收件人：在上方确认发起人 UserID 与会话目标（单聊/群聊），点击「确认授权并绑定目标」保存白名单与默认推送收件人。\n"
            "4. 测试发送：点击顶部「测试发送」验证推送链路。日常可发「提任务」「项目」或「对 项目名 新建对话 你的要求」（默认跟随客户端模型）。"
        )
        lbl_guide = ttk.Label(b_guide, text=guide_txt, style="Muted.TLabel", justify=tk.LEFT)
        lbl_guide.pack(fill=tk.X, anchor=tk.W)
        ut.bind_dynamic_wrap(lbl_guide, b_guide, margin_dp=24)

    def _clear_wcb_log(self) -> None:
        if not hasattr(self, "txt_wcb_log"):
            return
        self.txt_wcb_log.configure(state=tk.NORMAL)
        self.txt_wcb_log.delete("1.0", tk.END)
        self.txt_wcb_log.configure(state=tk.DISABLED)

    def _build_tab_tasks(self) -> None:
        """Unified multi-task panel showing pending approvals, pending asks, and running CLI/Desktop tasks."""
        d = self._dp

        # ── Toolbar Card ──
        def _tasks_hdr_right(box: ttk.Frame) -> None:
            ttk.Button(box, text="刷新列表", style="Compact.TButton", command=self._refresh_tasks_panel).pack(side=tk.RIGHT)

        c_bar, _hdr_bar, b_bar = ut.make_card(
            self.tab_tasks,
            "任务与交互审批中心",
            subtitle="电脑端处理审批后会同步通知企微原卡片失效 · 助手未启动时 Hook 返回空策略交回宿主",
            header_right=_tasks_hdr_right,
            pad_dp=(14, 10),
        )
        c_bar.pack(fill=tk.X, pady=(0, d(8)))

        self.lbl_tasks_summary = ttk.Label(
            b_bar,
            text="待审批: 0 · 待回答: 0 · 运行/等待中任务: 0",
            style="Info.TLabel",
        )
        self.lbl_tasks_summary.pack(anchor=tk.W, pady=(0, d(8)))

        act_bar = ttk.Frame(b_bar, style="Card.TFrame")
        act_bar.pack(fill=tk.X)
        gap = d(6)
        ttk.Button(
            act_bar,
            text="放行选中审批",
            style="Success.TButton",
            command=lambda: self._desktop_resolve_selected_approval("allow"),
        ).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(
            act_bar,
            text="拒绝选中审批",
            style="Danger.TButton",
            command=lambda: self._desktop_resolve_selected_approval("deny"),
        ).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(
            act_bar,
            text="转桌面确认",
            command=lambda: self._desktop_resolve_selected_approval("handoff_desktop"),
        ).pack(side=tk.LEFT, padx=(0, d(14)))
        ttk.Button(
            act_bar,
            text="取消选中提问",
            style="Danger.TButton",
            command=self._desktop_cancel_selected_ask,
        ).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(
            act_bar,
            text="中止后台 CLI 任务",
            command=self._cancel_agy_task,
        ).pack(side=tk.LEFT)

        # ── Resizable Splitter: Table + Detail ──
        pane = ttk.PanedWindow(self.tab_tasks, orient=tk.VERTICAL)
        pane.pack(fill=tk.BOTH, expand=True)

        list_outer = tk.Frame(
            pane,
            background=ut.PALETTE["surface"],
            highlightthickness=1,
            highlightbackground=ut.PALETTE["border"],
            bd=0,
        )
        list_inner = ttk.Frame(list_outer, style="Card.TFrame", padding=d(8))
        list_inner.pack(fill=tk.BOTH, expand=True)

        cols = ("kind", "req_id", "workspace", "status", "summary", "target")
        self.tasks_tree = ttk.Treeview(list_inner, columns=cols, show="headings", height=10)
        ut.scale_tree_columns(
            self.tasks_tree,
            [
                ("kind", "类型", 96, 76, False),
                ("req_id", "请求 / 会话 ID", 130, 95, False),
                ("workspace", "项目", 130, 90, False),
                ("status", "状态 / 剩余", 115, 85, False),
                ("summary", "任务 / 问题 / 风险摘要", 320, 160, True),
                ("target", "目标会话", 130, 90, False),
            ],
            self._dpi_scale,
        )
        ut.configure_tree_tags(self.tasks_tree)

        t_scroll = ttk.Scrollbar(list_inner, orient=tk.VERTICAL, command=self.tasks_tree.yview)
        self.tasks_tree.configure(yscrollcommand=t_scroll.set)
        self.tasks_tree.bind("<<TreeviewSelect>>", self._on_select_task_row)
        self.tasks_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        t_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        c_det, _hdr_det, b_det = ut.make_card(pane, "选中项详情", pad_dp=(12, 8))
        self.txt_task_detail = scrolledtext.ScrolledText(b_det, height=6, wrap=tk.WORD)
        self.txt_task_detail.pack(fill=tk.BOTH, expand=True)
        ut.style_text_widget(self.txt_task_detail, dark=False, font_size=9, scale=self._dpi_scale)
        self.txt_task_detail.insert("1.0", "在上方列表选中任意任务、高危审批或主动提问即可查看详情。")
        self.txt_task_detail.configure(state=tk.DISABLED)

        pane.add(list_outer, weight=3)
        pane.add(c_det, weight=1)

    def _append_wcb_log(self, line: str) -> None:
        if not hasattr(self, "txt_wcb_log"):
            return
        ts = datetime.now().strftime("%H:%M:%S")
        self.txt_wcb_log.configure(state=tk.NORMAL)
        self.txt_wcb_log.insert(tk.END, f"[{ts}] {line}\n")
        line_count = int(self.txt_wcb_log.index("end-1c").split(".")[0])
        if line_count > MAX_UI_LOG_LINES:
            self.txt_wcb_log.delete("1.0", f"{line_count - MAX_UI_LOG_LINES + 1}.0")
        self.txt_wcb_log.see(tk.END)
        self.txt_wcb_log.configure(state=tk.DISABLED)

    def _get_active_bot_id(self, cfg: dict[str, Any] | None = None) -> str:
        c = cfg if isinstance(cfg, dict) else self.cfg
        bot = getattr(self, "_wecom_bot", None)
        if bot is not None:
            primary_mgr = getattr(bot, "primary", bot)
            for attr in ("active_bot_id", "get_active_bot_id", "get_effective_bot_id"):
                val = getattr(primary_mgr, attr, None)
                if callable(val):
                    try:
                        res = str(val(c) if attr == "get_effective_bot_id" else val() or "").strip()
                        if res:
                            return res
                    except Exception:
                        pass
                elif isinstance(val, str) and val.strip():
                    return val.strip()
        return str(getattr(self, "_active_wcb_bot_id", "") or c.get("wecom_bot_id") or "").strip()

    def _refresh_onboarding_hint(self) -> None:
        lbl = getattr(self, "lbl_onboarding_next", None)
        if lbl is None:
            return
        cfg = self.cfg
        has_creds = (
            bool(self._wecom_bot.has_credentials(cfg))
            if getattr(self, "_wecom_bot", None)
            else bool(str(cfg.get("wecom_bot_id") or "").strip() and str(cfg.get("wecom_bot_secret") or "").strip())
        )
        connected = bool(self._wecom_bot.get_status()[0]) if getattr(self, "_wecom_bot", None) else False
        has_wl = bool(str(cfg.get("wecom_bot_allowed_users") or "").strip())
        has_target = bool(str(cfg.get("wecom_bot_default_chatid") or "").strip())
        if not has_creds:
            lbl.configure(
                text="下一步（1/4）：请先填写下方 BotID 与 Secret，再点击「启动企业微信长连接」。",
                style="Warn.TLabel",
            )
        elif not connected:
            lbl.configure(
                text="下一步（1/4）：点击「启动企业微信长连接」上线机器人（上线后再由手机发「配对」）。",
                style="Warn.TLabel",
            )
        elif not has_wl or not has_target:
            cand = self._pairing_candidate or (self._wecom_bot.get_pairing_candidate() if getattr(self, "_wecom_bot", None) else {})
            if cand and cand.get("userid"):
                lbl.configure(
                    text=f"下一步（3/4）：已收到 {cand.get('userid')} 的配对请求，请核对下方信息并点击「确认授权并绑定目标」。",
                    style="Warn.TLabel",
                )
            else:
                lbl.configure(
                    text="下一步（2/4）：请用手机在企业微信给机器人发一句「配对」，然后回电脑点击「确认授权并绑定目标」。",
                    style="Warn.TLabel",
                )
        else:
            lbl.configure(
                text="✅ 已完成连接与配对授权！可点击顶栏「测试发送」验证推送，或「一键自检」排查各项状态。",
                style="Good.TLabel",
            )

    def _on_wcb_status(self, connected: bool, text: str) -> None:
        if not hasattr(self, "lbl_wcb_status"):
            return
        agg_ok, agg_txt, _ = self._wecom_bot.get_status()
        bot_id_now = self._get_active_bot_id(self.cfg)
        if agg_ok and bot_id_now:
            self._active_wcb_bot_id = bot_id_now
        elif not agg_ok and not self._wecom_bot.is_running():
            self._active_wcb_bot_id = ""
        bot_badge = f" [{_mask_bot_id(bot_id_now)}]" if bot_id_now else ""
        if agg_ok:
            raw_statuses = (
                self._wecom_bot.get_bot_statuses(self.cfg)
                if hasattr(self._wecom_bot, "get_bot_statuses")
                else []
            )
            proj_rows = (
                [r for r in raw_statuses if isinstance(r, dict) and not r.get("is_primary")]
                if isinstance(raw_statuses, (list, tuple))
                else []
            )
            if proj_rows:
                on_proj = sum(1 for r in proj_rows if r.get("connected"))
                p_ok = (
                    self._wecom_bot.get_primary_status()[0]
                    if hasattr(self._wecom_bot, "get_primary_status")
                    else connected
                )
                top_txt = f"企业微信: 在线(主+{on_proj}专属)" if p_ok else f"企业微信: 在线({on_proj}专属)"
                self.lbl_wcb_status.configure(text=f"● 当前状态：{agg_txt}", style="Good.TLabel")
                self.lbl_wcb_top.configure(text=top_txt, style="Good.TLabel")
            else:
                self.lbl_wcb_status.configure(text=f"● 当前状态：{agg_txt}{bot_badge}", style="Good.TLabel")
                self.lbl_wcb_top.configure(text=f"企业微信: 在线{bot_badge}", style="Good.TLabel")
        elif self._wecom_bot.is_running():
            self.lbl_wcb_status.configure(text=f"◐ 当前状态：{agg_txt}{bot_badge}", style="Warn.TLabel")
            self.lbl_wcb_top.configure(text="企业微信: 连接中", style="Warn.TLabel")
        else:
            self.lbl_wcb_status.configure(text=f"○ 当前状态：{agg_txt}", style="Warn.TLabel")
            self.lbl_wcb_top.configure(
                text="企业微信: 未连接" if self._wecom_bot.has_credentials(self.cfg) else "企业微信: 未配置",
                style="Muted.TLabel",
            )
        if not getattr(self, "_bot_op_busy", False):
            self.btn_wcb_toggle.configure(
                text="断开企业微信长连接" if self._wecom_bot.is_running() else "启动企业微信长连接",
                style="Danger.TButton" if self._wecom_bot.is_running() else "Primary.TButton",
            )
        self._refresh_project_bots_status()
        self._refresh_master_badge()
        self._refresh_onboarding_hint()

    def _get_cfg_for_project_bots(self) -> dict[str, Any]:
        c = dict(load_config())
        if hasattr(self, "var_wcb_id"):
            c["wecom_bot_id"] = self.var_wcb_id.get().strip()
        if hasattr(self, "var_wcb_secret"):
            c["wecom_bot_secret"] = self.var_wcb_secret.get().strip()
        if hasattr(self, "var_wcb_chatid"):
            c["wecom_bot_default_chatid"] = self.var_wcb_chatid.get().strip()
        if hasattr(self, "_project_bots_panel"):
            c["wecom_project_bots"] = self._project_bots_panel.get_bots()
        return c

    def _refresh_project_bots_status(self) -> None:
        panel = getattr(self, "_project_bots_panel", None)
        if panel is None or not hasattr(self._wecom_bot, "get_bot_statuses"):
            return
        status_map: dict[str, tuple[bool, str, bool]] = {}
        for row in self._wecom_bot.get_bot_statuses(self.cfg):
            if row.get("is_primary"):
                continue
            status_map[str(row.get("profile_id") or "")] = (
                bool(row.get("connected")),
                str(row.get("status_text") or ""),
                bool(row.get("running")),
            )
        panel.refresh_statuses(status_map)

    def _ensure_bot_op_state(
        self,
    ) -> tuple[
        threading.Lock,
        deque[tuple[str, Callable[[], None], Callable[[Exception | None], None] | None, threading.Event]],
    ]:
        lock = getattr(self, "_bot_op_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._bot_op_lock = lock
        q = getattr(self, "_bot_op_queue", None)
        if q is None:
            q = deque()
            self._bot_op_queue = q
        return lock, q

    def _set_wcb_toggle_busy(self, busy: bool, busy_text: str = "") -> None:
        self._bot_op_busy = bool(busy)
        btn = getattr(self, "btn_wcb_toggle", None)
        if btn is None:
            return
        try:
            if busy:
                btn.configure(state=tk.DISABLED)
                if busy_text:
                    btn.configure(text=busy_text)
            else:
                btn.configure(state=tk.NORMAL)
                if getattr(self, "_wecom_bot", None) is not None:
                    running = bool(self._wecom_bot.is_running())
                    btn.configure(
                        text="断开企业微信长连接" if running else "启动企业微信长连接",
                        style="Danger.TButton" if running else "Primary.TButton",
                    )
        except tk.TclError:
            pass

    def _enqueue_bot_lifecycle_op(
        self,
        label: str,
        fn: Callable[[], None],
        *,
        on_done: Callable[[Exception | None], None] | None = None,
        wait_if_mock: bool = False,
    ) -> threading.Event:
        """Run potentially blocking WeComBotPool start/stop/sync calls off the Tk main thread in strict FIFO order."""
        lock, q = self._ensure_bot_op_state()
        done_evt = threading.Event()
        should_spawn = False
        with lock:
            q.append((label, fn, on_done, done_evt))
            if not getattr(self, "_bot_op_running", False):
                self._bot_op_running = True
                should_spawn = True
        self._set_wcb_toggle_busy(True, label)

        if should_spawn:
            def _runner() -> None:
                while True:
                    with lock:
                        if not q:
                            self._bot_op_running = False
                            break
                        cur_label, cur_fn, cur_on_done, cur_evt = q.popleft()
                    if cur_label:
                        self._post_ui(lambda lbl=cur_label: self._set_wcb_toggle_busy(True, lbl))
                    err: Exception | None = None
                    try:
                        cur_fn()
                    except Exception as exc:
                        err = exc
                        append_log(f"企业微信连接操作异常 ({cur_label}): {exc}")
                    finally:
                        cur_evt.set()
                    if callable(cur_on_done):
                        self._post_ui(lambda cb=cur_on_done, e=err: cb(e))

                def _finish_ui() -> None:
                    self._set_wcb_toggle_busy(False)
                    if getattr(self, "_wecom_bot", None) is not None:
                        try:
                            ok_s, txt_s, _ = self._wecom_bot.get_status()
                            self._on_wcb_status(ok_s, txt_s)
                        except Exception:
                            pass

                self._post_ui(_finish_ui)

            threading.Thread(target=_runner, name="WeComBotLifecycleOp", daemon=True).start()

        if wait_if_mock and not isinstance(getattr(self, "_wecom_bot", None), (WeComBotPool, WeComBotManager)):
            done_evt.wait(timeout=0.08)
        return done_evt

    def _should_auto_start_project_bots(self, cfg: dict[str, Any], *, was_running: bool) -> bool:
        if was_running:
            return True
        if bool(getattr(self, "_wcb_user_stopped", False)):
            return False
        return bool(cfg.get("wecom_bot_auto_start", True)) or bool(getattr(self, "_wcb_pool_desired_running", False))

    def _on_project_bots_changed(self, bots: list[dict[str, Any]]) -> bool:
        """Independently persist `wecom_project_bots` without committing or validating drafts from other tabs."""
        try:
            disk_cfg = load_config()
            norm_bots = normalize_project_bots_list(bots)
            test_cfg = dict(disk_cfg)
            test_cfg["wecom_project_bots"] = norm_bots
            validate_config_values(test_cfg)
            saved_cfg = update_config_fields({"wecom_project_bots": norm_bots})
            self.cfg = dict(saved_cfg)
        except Exception as exc:
            panel = getattr(self, "_project_bots_panel", None)
            if panel is not None and hasattr(panel, "set_bots"):
                panel.set_bots(list((self.cfg or {}).get("wecom_project_bots") or []))
            messagebox.showwarning(APP_NAME, f"保存项目专属机器人配置失败：{exc}")
            return False

        panel = getattr(self, "_project_bots_panel", None)
        if panel is not None and hasattr(panel, "set_bots"):
            panel.set_bots(list(self.cfg.get("wecom_project_bots") or []))

        bot = getattr(self, "_wecom_bot", None)
        if bot is not None and hasattr(bot, "sync_project_bots"):
            was_running = bool(bot.is_running())
            auto_start = self._should_auto_start_project_bots(self.cfg, was_running=was_running)
            if auto_start:
                self._wcb_pool_desired_running = True
            cfg_snap = dict(self.cfg)
            self._enqueue_bot_lifecycle_op(
                "正在同步项目机器人...",
                lambda b=bot, c=cfg_snap, a=auto_start: b.sync_project_bots(c, auto_start=a),
                on_done=lambda _e: (
                    self._refresh_project_bots_status(),
                    self._refresh_master_badge(),
                    self.lbl_footer.configure(
                        text=f"项目专属机器人配置已保存并生效 ({datetime.now().strftime('%H:%M:%S')})"
                    ),
                ),
                wait_if_mock=True,
            )
        else:
            self._refresh_project_bots_status()
            self._refresh_master_badge()
            self.lbl_footer.configure(text=f"项目专属机器人配置已保存并生效 ({datetime.now().strftime('%H:%M:%S')})")
        return True

    def _test_project_bot_proactive(self, bot_entry: dict[str, Any]) -> None:
        self.cfg = load_config()
        bid = str(bot_entry.get("bot_id") or "").strip()
        bname = str(bot_entry.get("name") or "项目专属机器人").strip()
        pname = str(bot_entry.get("project_name") or "已绑定项目").strip()
        if not bot_entry.get("enabled", True):
            messagebox.showwarning(APP_NAME, f"专属机器人「{bname}」当前处于停用状态，请先点击「启用 / 停用」开启。")
            return
        if not _bot_is_connected(self._wecom_bot, bid, allow_primary_fallback=False, cfg=self.cfg):
            messagebox.showwarning(
                APP_NAME,
                f"专属机器人「{bname}」尚未在线，请先启动企业微信长连接并等待其状态变为「已在线」。",
            )
            return
        sample = {
            "event_name": "Test",
            "conversation_id": "00000000-0000-4000-8000-000000000001",
            "conv_slot": 1,
            "conversation_title": f"{bname} 专属通道验证",
            "workspace_name": pname,
            "status_label": "连通性测试",
            "last_user_input": f"验证项目专属机器人「{bname}」绑定 📁{pname}",
            "latest_reply": f"如果你在「{bname}」单聊窗口收到这条消息，说明该项目专属通道已打通！之后在这个窗口直接说话、发语音或甩文件都会锁定在 📁{pname} 内执行。",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        msg = format_notification_text(sample, self.cfg, readonly=True)
        chatid_ovr = str(bot_entry.get("default_chatid") or self.var_wcb_chatid.get()).strip()
        self.lbl_footer.configure(text=f"正在通过专属机器人「{bname}」发送测试消息...")

        def _worker() -> None:
            res = _bot_send_proactive_detailed(
                self._wecom_bot,
                msg,
                chatid_override=chatid_ovr,
                bot_id=bid,
                allow_primary_fallback=False,
            )

            def _done() -> None:
                self.lbl_footer.configure(text=f"专属测试 [{res['status']}] - {res['detail']}")
                if res["ok"]:
                    messagebox.showinfo(APP_NAME, res["detail"])
                else:
                    messagebox.showwarning(APP_NAME, f"状态：{res['status']}\n{res['detail']}")

            self._post_ui(_done)

        threading.Thread(target=_worker, name="WeComProjectBotTestPush", daemon=True).start()

    def _trigger_live_tasks_refresh_async(self, ctrl: Any) -> None:
        """Fetch live desktop conversations off the Tk main thread to avoid UI stalls when LS RPC is slow."""
        if getattr(self, "_ui_closing", False) or self._stop_event.is_set():
            return
        lock = getattr(self, "_tasks_live_fetch_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._tasks_live_fetch_lock = lock
        now = time.monotonic()
        with lock:
            if getattr(self, "_tasks_live_fetch_inflight", False):
                return
            if now - float(getattr(self, "_tasks_live_fetch_at", 0.0)) < 3.0:
                return
            self._tasks_live_fetch_inflight = True

        def _worker() -> None:
            try:
                snap = list(ctrl.get_running_tasks_snapshot(include_live_desktop=True) or [])
                desktop_rows = [r for r in snap if str(r.get("kind") or "") != "cli_running"]
                prev_rows = list(getattr(self, "_tasks_live_desktop_cache", None) or [])
                self._tasks_live_desktop_cache = desktop_rows
                if desktop_rows != prev_rows:
                    self._post_ui(lambda: self._refresh_tasks_panel(trigger_live_fetch=False))
            except Exception:
                pass
            finally:
                with lock:
                    self._tasks_live_fetch_inflight = False
                    self._tasks_live_fetch_at = time.monotonic()

        threading.Thread(target=_worker, name="TasksLiveRefresh", daemon=True).start()

    def _refresh_tasks_panel(self, *, trigger_live_fetch: bool = True) -> None:
        """Refresh the unified pending approvals / pending asks / running tasks manager."""
        tree = getattr(self, "tasks_tree", None)
        if tree is None:
            return
        pending = self._gate.list_pending_items() if getattr(self, "_gate", None) else {"approvals": [], "asks": []}
        apvs = list(pending.get("approvals") or [])
        asks = list(pending.get("asks") or [])
        running_tasks: list[dict[str, Any]] = []
        ctrl = getattr(self, "_shared_ctrl", None)
        if ctrl is not None and callable(getattr(ctrl, "get_running_tasks_snapshot", None)):
            is_real_ctrl_method = (
                isinstance(ctrl, AgyController)
                and "get_running_tasks_snapshot" not in getattr(ctrl, "__dict__", {})
                and type(ctrl).get_running_tasks_snapshot is AgyController.get_running_tasks_snapshot
            )
            if is_real_ctrl_method:
                try:
                    cli_rows = list(ctrl.get_running_tasks_snapshot(include_live_desktop=False) or [])
                except Exception:
                    cli_rows = []
                desktop_cached = list(getattr(self, "_tasks_live_desktop_cache", None) or [])
                running_tasks = cli_rows + desktop_cached
                if trigger_live_fetch:
                    self._trigger_live_tasks_refresh_async(ctrl)
            else:
                try:
                    running_tasks = list(ctrl.get_running_tasks_snapshot(include_live_desktop=True) or [])
                except Exception:
                    running_tasks = []
        elif ctrl is not None and callable(getattr(ctrl, "is_busy", None)):
            try:
                if ctrl.is_busy():
                    running_tasks.append(
                        {
                            "kind": "cli_running",
                            "id": "cli",
                            "workspace": Path(str(self.cfg.get("remote_cwd") or "")).name or "CLI",
                            "title": "后台 CLI 任务执行中",
                            "status": "CLI 运行中",
                            "target": str(self.cfg.get("wecom_bot_default_chatid") or ""),
                        }
                    )
            except Exception:
                pass

        rows: list[dict[str, Any]] = []
        priv_global = bool(self.cfg.get("privacy_mode", False))
        for it in apvs:
            priv = priv_global or bool(it.get("privacy_mode"))
            rows.append(
                {
                    "row_type": "approval",
                    "kind_label": "● 待审批",
                    "req_id": str(it.get("req_id") or ""),
                    "workspace": "隐私保护" if priv else str(it.get("workspace_name") or ""),
                    "status": f"剩余 {int(it.get('remaining_sec') or 0)}s",
                    "summary": (
                        f"{it.get('category', '高危操作')}（隐私模式）"
                        if priv
                        else f"[{it.get('category', '高危操作')}] {it.get('summary') or it.get('tool_name', '')}"
                    ),
                    "target": str(it.get("chatid") or ""),
                    "raw": it,
                }
            )
        for it in asks:
            priv = priv_global or bool(it.get("privacy_mode"))
            is_sync_item = str(it.get("source_kind") or "ask") == "ask_question_sync"
            rows.append(
                {
                    "row_type": "ask",
                    "kind_label": "● 待选择" if is_sync_item else "● 待回答",
                    "req_id": str(it.get("req_id") or ""),
                    "workspace": "隐私保护" if priv else str(it.get("workspace_name") or ""),
                    "status": f"剩余 {int(it.get('remaining_sec') or 0)}s",
                    "summary": (
                        ("隐私保护选择" if is_sync_item else "隐私保护提问")
                        if priv
                        else f"{it.get('title', '')} · {it.get('question', '')}"
                    ),
                    "target": str(it.get("chatid") or ""),
                    "raw": it,
                }
            )
        for it in running_tasks:
            kind_k = str(it.get("kind") or "running")
            klabel = (
                "● CLI 运行"
                if kind_k == "cli_running"
                else ("◐ 桌面等待" if kind_k == "desktop_waiting" else "● 桌面运行")
            )
            rows.append(
                {
                    "row_type": kind_k,
                    "kind_label": klabel,
                    "req_id": str(it.get("id") or ""),
                    "workspace": str(it.get("workspace") or ""),
                    "status": str(it.get("status") or "运行中"),
                    "summary": str(it.get("title") or ""),
                    "target": str(it.get("target") or ""),
                    "raw": it,
                }
            )

        prev_task_keys: set[tuple[str, str]] = set()
        prev_cache = list(getattr(self, "_tasks_cache", None) or [])
        for sel_iid in tree.selection():
            try:
                p_idx = int(sel_iid)
            except (TypeError, ValueError):
                continue
            if 0 <= p_idx < len(prev_cache):
                prev_row = prev_cache[p_idx]
                prev_task_keys.add((str(prev_row.get("row_type") or ""), str(prev_row.get("req_id") or "")))

        self._tasks_cache = rows
        for iid in tree.get_children():
            tree.delete(iid)
        restored_iids: list[str] = []
        for idx, r in enumerate(rows):
            rt = r["row_type"]
            row_tags = ["odd" if idx % 2 else "even"]
            if rt == "approval":
                row_tags.append("status_bad")
            elif rt == "ask":
                row_tags.append("status_info")
            elif rt == "desktop_waiting":
                row_tags.append("status_warn")
            else:
                row_tags.append("status_good")
            tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(
                    r["kind_label"],
                    r["req_id"],
                    r["workspace"],
                    r["status"],
                    r["summary"][:80],
                    r["target"],
                ),
                tags=tuple(row_tags),
            )
            if (str(rt), str(r.get("req_id") or "")) in prev_task_keys:
                restored_iids.append(str(idx))
        if restored_iids:
            try:
                tree.selection_set(restored_iids)
                tree.focus(restored_iids[0])
            except tk.TclError:
                pass

        total_pending = len(apvs) + len(asks)
        if hasattr(self, "lbl_tasks_summary"):
            self.lbl_tasks_summary.configure(
                text=f"待审批: {len(apvs)} · 待回答: {len(asks)} · 运行/等待中任务: {len(running_tasks)}",
                style="Warn.TLabel" if total_pending > 0 else "Info.TLabel",
            )
        if hasattr(self, "nb") and hasattr(self, "tab_tasks"):
            badge_cnt = total_pending + len(running_tasks)
            try:
                self.nb.tab(self.tab_tasks, text=f"任务与审批 ({badge_cnt})")
            except tk.TclError:
                pass

    def _on_select_task_row(self, _evt=None) -> None:
        tree = getattr(self, "tasks_tree", None)
        det = getattr(self, "txt_task_detail", None)
        if tree is None or det is None:
            return
        sel = tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx >= len(self._tasks_cache):
            return
        row = self._tasks_cache[idx]
        raw = row.get("raw") or {}
        lines = [
            f"类型：{row['kind_label']}",
            f"标识：{row['req_id']}",
            f"项目：{row['workspace']}",
            f"状态：{row['status']}",
            f"目标：{row['target'] or '(无)'}",
            f"摘要：{row['summary']}",
        ]
        if row["row_type"] == "ask" and raw.get("options"):
            lines.append("选项：" + " / ".join(str(o) for o in raw["options"]))
        det.configure(state=tk.NORMAL)
        det.delete("1.0", tk.END)
        det.insert("1.0", "\n".join(lines))
        det.configure(state=tk.DISABLED)

    def _desktop_resolve_selected_approval(self, decision: str) -> None:
        tree = getattr(self, "tasks_tree", None)
        if tree is None:
            return
        sel = tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "请先在列表中选中一条「待审批」项。")
            return
        idx = int(sel[0])
        if idx >= len(self._tasks_cache):
            return
        row = self._tasks_cache[idx]
        if row.get("row_type") != "approval":
            messagebox.showinfo(APP_NAME, "当前选中项不是高危审批请求。")
            return
        ok, label, item = self._gate.resolve_approval(
            row["req_id"],
            decision,
            responder_userid="desktop_user",
            reason="由电脑端任务管理器直接处理",
        )
        self._refresh_tasks_panel()
        self.lbl_footer.configure(text=f"桌面审批处理：{label}")
        if ok:
            self._notify_wecom_desktop_approval_resolved(item, row, label)
        else:
            messagebox.showinfo(APP_NAME, label)

    def _notify_wecom_desktop_approval_resolved(
        self,
        item: Any,
        row: dict[str, Any],
        label: str,
    ) -> None:
        """Send a non-blocking proactive invalidation notice to WeCom after desktop approval resolution."""
        try:
            bot = getattr(self, "_wecom_bot", None)
            if bot is None:
                return
            raw = row.get("raw") if isinstance(row, dict) and isinstance(row.get("raw"), dict) else {}
            req_id = str(getattr(item, "req_id", None) or row.get("req_id") or "").strip()
            target_chatid = str(
                getattr(item, "chatid", None) or raw.get("chatid") or row.get("target") or ""
            ).strip()
            target_bot_id = str(
                getattr(item, "bot_id", None) or raw.get("bot_id") or ""
            ).strip()
            conv_id = str(
                getattr(item, "conv_id", None) or raw.get("conv_id") or ""
            ).strip()
            if not target_chatid:
                return
            try:
                cfg = load_config()
            except Exception:
                cfg = getattr(self, "cfg", None) or {}
            if not _bot_is_connected(bot, target_bot_id, allow_primary_fallback=True, cfg=cfg):
                return
            # Privacy-safe notice: only opaque req_id and action label (never workspace/command details)
            _privacy_mode = bool(
                getattr(item, "privacy_mode", False)
                or raw.get("privacy_mode", False)
                or cfg.get("privacy_mode", False)
            )
            _ = _privacy_mode
            if req_id:
                notice_text = f"🖥️ 审批 `{req_id}` 已在电脑端处理（{label}），原审批卡片已失效。"
            else:
                notice_text = f"🖥️ 高危审批已在电脑端处理（{label}），原审批卡片已失效。"

            def _send_notice() -> None:
                try:
                    _bot_send_proactive(
                        bot,
                        notice_text,
                        chatid_override=target_chatid,
                        conv_id=conv_id,
                        bot_id=target_bot_id,
                        allow_primary_fallback=True,
                    )
                except Exception as exc:
                    append_log(f"[PreToolUse] 发送电脑端审批失效通知失败（不影响审批结果）: {exc}")

            threading.Thread(
                target=_send_notice,
                name=f"desktop-apv-notice-{req_id or 'item'}",
                daemon=True,
            ).start()
        except Exception as exc:
            append_log(f"[PreToolUse] 准备电脑端审批失效通知异常: {exc}")

    def _desktop_cancel_selected_ask(self) -> None:
        tree = getattr(self, "tasks_tree", None)
        if tree is None:
            return
        sel = tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "请先在列表中选中一条「待回答」项。")
            return
        idx = int(sel[0])
        if idx >= len(self._tasks_cache):
            return
        row = self._tasks_cache[idx]
        if row.get("row_type") != "ask":
            messagebox.showinfo(APP_NAME, "当前选中项不是主动提问请求。")
            return
        ok, label, item = self._gate.resolve_ask_button(
            row["req_id"],
            "cancel",
            responder_userid="desktop_user",
        )
        self._refresh_tasks_panel()
        is_sync_row = str((row.get("raw") or {}).get("source_kind") or "") == "ask_question_sync"
        self.lbl_footer.configure(
            text=f"桌面选择处理：{label}" if is_sync_row else f"桌面提问处理：{label}"
        )
        if ok and is_sync_row:
            self._notify_wecom_desktop_ask_handoff(item, row)
        elif not ok:
            messagebox.showinfo(APP_NAME, label)

    def _notify_wecom_desktop_ask_handoff(self, item: Any, row: dict[str, Any]) -> None:
        """Send a non-blocking notice to WeCom when a synced ask_question is handed back from Desktop."""
        try:
            bot = getattr(self, "_wecom_bot", None)
            if bot is None:
                return
            raw = row.get("raw") if isinstance(row, dict) and isinstance(row.get("raw"), dict) else {}
            req_id = str(getattr(item, "req_id", None) or row.get("req_id") or "").strip()
            target_chatid = str(
                getattr(item, "chatid", None) or raw.get("chatid") or row.get("target") or ""
            ).strip()
            target_bot_id = str(getattr(item, "bot_id", None) or raw.get("bot_id") or "").strip()
            conv_id = str(getattr(item, "conv_id", None) or raw.get("conv_id") or "").strip()
            if not target_chatid:
                return
            try:
                cfg = load_config()
            except Exception:
                cfg = getattr(self, "cfg", None) or {}
            if not _bot_is_connected(bot, target_bot_id, allow_primary_fallback=True, cfg=cfg):
                return
            notice_text = (
                f"🖥️ 选择请求 `{req_id}` 已在电脑端转回桌面处理，原选择卡片已失效。"
                if req_id
                else "🖥️ 选择请求已在电脑端转回桌面处理，原选择卡片已失效。"
            )

            def _send_notice() -> None:
                try:
                    _bot_send_proactive(
                        bot,
                        notice_text,
                        chatid_override=target_chatid,
                        conv_id=conv_id,
                        bot_id=target_bot_id,
                        allow_primary_fallback=True,
                    )
                except Exception as exc:
                    append_log(f"[AskQuestionSync] 发送电脑端转回桌面通知失败: {exc}")

            threading.Thread(
                target=_send_notice,
                name=f"desktop-ask-handoff-{req_id or 'item'}",
                daemon=True,
            ).start()
        except Exception as exc:
            append_log(f"[AskQuestionSync] 准备电脑端转回桌面通知异常: {exc}")

    def _on_wcb_sender_seen(self, userid: str) -> None:
        self._last_wcb_sender = userid

    def _on_wcb_activity(self) -> None:
        self._last_wcb_event_at = datetime.now().strftime("%H:%M:%S")
        self._refresh_health_sub_label()

    def _on_wcb_pairing_candidate(self, userid: str, chatid: str, chattype: str) -> None:
        self._pairing_candidate = {"userid": userid, "chatid": chatid, "chattype": chattype}
        self._last_wcb_sender = userid
        if hasattr(self, "lbl_wcb_candidate"):
            kind = "群聊" if chattype == "group" else "单聊"
            self.lbl_wcb_candidate.configure(
                text=f"待配对/核验来源：UserID={userid} · 会话目标={chatid} ({kind}) — 核对无误后请点击上方「确认授权并绑定目标」",
                style="Warn.TLabel",
            )
        self._refresh_onboarding_hint()

    def _update_engine_labels(self) -> None:
        eng = (self.var_remote_engine.get() or "desktop").strip().lower()
        if hasattr(self, "btn_cancel_task"):
            self.btn_cancel_task.configure(
                text="中止后台 CLI 任务" if eng == "cli" else "中止 CLI 任务"
            )
        if hasattr(self, "lbl_engine_hint"):
            if eng == "desktop":
                self.lbl_engine_hint.configure(
                    text="说明：当前为 desktop 模式，远程「续聊」会在桌面端新建携带精简摘要与原对话日志路径的续聊对话；「中止 CLI 任务」仅对 CLI 引擎生效，桌面任务请在客户端停止。"
                )
            else:
                self.lbl_engine_hint.configure(
                    text="说明：当前为 cli 模式，任务在后台 agy.exe 执行，可通过「中止后台 CLI 任务」或企业微信发「停」中止。"
                )

    def _on_wcb_chatid_bound(self, chatid: str) -> None:
        if chatid and not self.var_wcb_chatid.get().strip():
            self.var_wcb_chatid.set(chatid)
            self._remote_ui_snapshot["wecom_bot_default_chatid"] = chatid

    def _toggle_wcb_secret_visibility(self) -> None:
        cur = self.ent_wcb_secret.cget("show")
        if cur:
            self.ent_wcb_secret.configure(show="")
            self.btn_wcb_show_sec.configure(text="隐藏")
        else:
            self.ent_wcb_secret.configure(show="*")
            self.btn_wcb_show_sec.configure(text="显示")

    def _fill_last_wcb_sender(self) -> None:
        cand = self._pairing_candidate or self._wecom_bot.get_pairing_candidate()
        uid = str(cand.get("userid") or self._last_wcb_sender or "").strip()
        cid = str(cand.get("chatid") or uid).strip()
        ctype = "群聊" if cand.get("chattype") == "group" else "单聊"
        if not uid:
            messagebox.showinfo(
                APP_NAME,
                "尚未收到可配对/核验的企业微信消息。\n请先连上企业微信并在企业微信里给机器人发一句「配对」，再点此按钮核对并确认授权。",
            )
            return
        bind_target = not bool(self.var_wcb_chatid.get().strip())
        confirm_msg = (
            f"请核对来自企业微信的身份信息：\n\n"
            f"• 发起人 UserID：{uid}\n"
            f"• 会话目标 ({ctype})：{cid}\n\n"
            f"确认将 UserID 加入安全白名单"
            + (f"，并将「{cid}」设为默认推送目标吗？" if bind_target else "？（默认推送目标已有值，将保持不变）")
        )
        if not messagebox.askyesno(APP_NAME, confirm_msg):
            return

        old_allowed = self.var_wcb_allowed.get()
        old_chatid = self.var_wcb_chatid.get()
        items = [x.strip() for x in old_allowed.split(",") if x.strip()]
        if uid not in items:
            items.append(uid)
        self.var_wcb_allowed.set(", ".join(items))
        if bind_target and cid:
            self.var_wcb_chatid.set(cid)

        if not self._save_from_ui(silent=True):
            self.var_wcb_allowed.set(old_allowed)
            self.var_wcb_chatid.set(old_chatid)
            return

        self._pairing_candidate = {}
        if hasattr(self, "lbl_wcb_candidate"):
            self.lbl_wcb_candidate.configure(
                text=f"已完成核验与授权：UserID={uid} · 默认目标={self.var_wcb_chatid.get().strip() or '未设置'}",
                style="Good.TLabel",
            )
        self._refresh_all_status()
        messagebox.showinfo(
            APP_NAME,
            f"已确认授权 UserID ({uid})"
            + (f" 并绑定默认推送目标 ({cid})" if bind_target and cid else "")
            + "！配置已成功保存。",
        )

    def _browse_remote_cwd(self) -> None:
        d = filedialog.askdirectory(title="选择 Antigravity 远程执行默认工作目录")
        if d:
            self.var_remote_cwd.set(d)

    def _cancel_agy_task(self) -> None:
        _, detail = self._shared_ctrl.cancel_running()
        self._append_wcb_log(detail)
        messagebox.showinfo(APP_NAME, detail)

    def _toggle_wecom_bot(self) -> None:
        if getattr(self, "_bot_op_busy", False):
            return
        if self._wecom_bot.is_running():
            self._wcb_user_stopped = True
            self._wcb_pool_desired_running = False
            self.lbl_footer.configure(text="正在断开企业微信长连接...")
            bot = self._wecom_bot
            self._enqueue_bot_lifecycle_op(
                "正在断开...",
                lambda b=bot: b.stop(),
                on_done=lambda _e: self.lbl_footer.configure(text="已断开企业微信长连接"),
            )
            return
        if not self._save_from_ui(silent=True):
            return
        if not self._wecom_bot.has_credentials(self.cfg):
            messagebox.showwarning(
                APP_NAME,
                "请先填写企业微信智能机器人的 BotID 和 Secret（在企业微信管理后台 → 安全与管理 → 管理工具 → 智能机器人 → API长连接模式 中获取）。",
            )
            return
        self._wcb_user_stopped = False
        self._wcb_pool_desired_running = True
        self.lbl_footer.configure(text="正在启动企业微信长连接...")
        bot = self._wecom_bot
        cfg_snap = dict(self.cfg)
        self._enqueue_bot_lifecycle_op(
            "正在连接...",
            lambda b=bot, c=cfg_snap: b.start(c),
            on_done=lambda _e: self.lbl_footer.configure(text="已触发企业微信长连接启动"),
        )

    def _test_wcb_proactive(self) -> None:
        """Unified test-send entrypoint (shared with top bar '测试发送')."""
        self._on_test_send()

    def _build_tab_format(self) -> None:
        d = self._dp
        pane = ttk.PanedWindow(self.tab_format, orient=tk.HORIZONTAL)
        pane.pack(fill=tk.BOTH, expand=True)

        # ── Left Pane: Scrollable Settings Cards ──
        left_wrap = ttk.Frame(pane, style="App.TFrame")
        sf = ut.ScrollableFrame(left_wrap, pad_x=2, pad_y=2)
        sf.pack(fill=tk.BOTH, expand=True)
        body = sf.body
        cgap = d(10)

        # Card 0: Three-Tier Push Mode Presets (UX 3)
        c_pm, _h0, b_pm = ut.make_card(
            body,
            "推送模式预设（三级分层）",
            subtitle="一键切换极简/标准/详细预设，支持群聊默认档位与按对话/项目/群聊局部覆盖",
        )
        c_pm.pack(fill=tk.X, pady=(0, cgap))

        r_pm1 = ttk.Frame(b_pm, style="Card.TFrame")
        r_pm1.pack(fill=tk.X, pady=(0, d(4)))
        ttk.Label(r_pm1, text="全局模式：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        for pm_val, pm_txt in (
            ("minimal", "极简"),
            ("standard", "标准(推荐)"),
            ("detailed", "详细"),
        ):
            ttk.Radiobutton(
                r_pm1,
                text=pm_txt,
                variable=self.var_push_mode,
                value=pm_val,
                command=lambda m=pm_val: self._apply_push_mode_preset_to_ui(m),
            ).pack(side=tk.LEFT, padx=(d(4), d(10)))

        cur_pm_code = normalize_push_mode(self.var_push_mode.get(), allow_empty=False, default="standard")
        self.lbl_push_mode_desc = ttk.Label(
            b_pm,
            text=f"当前档位说明：{PUSH_MODE_DESCRIPTIONS.get(cur_pm_code, '')}",
            style="CardSub.TLabel",
            justify=tk.LEFT,
        )
        self.lbl_push_mode_desc.pack(fill=tk.X, anchor=tk.W, pady=(0, d(6)))
        ut.bind_dynamic_wrap(self.lbl_push_mode_desc, b_pm, margin_dp=24)

        r_pm2 = ttk.Frame(b_pm, style="Card.TFrame")
        r_pm2.pack(fill=tk.X, pady=(0, d(6)))
        ttk.Label(r_pm2, text="群聊默认：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        self.cmb_push_mode_group = ttk.Combobox(
            r_pm2,
            textvariable=self.var_push_mode_group_label,
            values=tuple(_GROUP_PUSH_MODE_CODE_TO_LABEL.values()),
            state="readonly",
            width=18,
        )
        self.cmb_push_mode_group.pack(side=tk.LEFT, padx=(d(4), 0))

        r_pm3 = ttk.Frame(b_pm, style="Card.TFrame")
        r_pm3.pack(fill=tk.X)
        raw_ov_init = self.cfg.get("push_mode_overrides") if isinstance(self.cfg, dict) else {}
        ov_init_cnt = len(raw_ov_init) if isinstance(raw_ov_init, dict) else 0
        self.lbl_push_mode_overrides = ttk.Label(
            r_pm3,
            text=f"局部作用域覆盖：{ov_init_cnt} 条",
            style="FormLabel.TLabel",
        )
        self.lbl_push_mode_overrides.pack(side=tk.LEFT, padx=(0, d(10)))
        self.btn_manage_push_overrides = ttk.Button(
            r_pm3,
            text="管理作用域覆盖...",
            style="Compact.TButton",
            command=self._open_push_mode_overrides_dialog,
        )
        self.btn_manage_push_overrides.pack(side=tk.LEFT)

        # Card 1: Trigger timing & Away policy
        c_trig, _h1, b_trig = ut.make_card(
            body,
            "触发时机与离开免打扰",
            subtitle="控制哪些 Hook 触发推送，以及人在电脑前时自动静音",
        )
        c_trig.pack(fill=tk.X, pady=(0, cgap))

        g_chk = ttk.Frame(b_trig, style="Card.TFrame")
        g_chk.pack(fill=tk.X, pady=(0, d(6)))
        g_chk.columnconfigure(0, weight=1, uniform="trig_chk")
        g_chk.columnconfigure(1, weight=1, uniform="trig_chk")
        ttk.Checkbutton(g_chk, text="任务完成 / 停止 / 出错时推送 (Stop)", variable=self.var_notify_stop).grid(
            row=0, column=0, sticky=tk.W, pady=d(3), padx=(0, d(10))
        )
        ttk.Checkbutton(g_chk, text="新对话启动时推送 (SessionStart)", variable=self.var_notify_start).grid(
            row=0, column=1, sticky=tk.W, pady=d(3)
        )
        ttk.Checkbutton(g_chk, text="跳过手动取消的任务", variable=self.var_skip_canceled).grid(
            row=1, column=0, sticky=tk.W, pady=d(3), padx=(0, d(10))
        )
        ttk.Checkbutton(g_chk, text="跳过子代理 Hook", variable=self.var_skip_subagent).grid(
            row=1, column=1, sticky=tk.W, pady=d(3)
        )
        ttk.Checkbutton(
            g_chk,
            text="跳过中间等待步骤（全部后台/子代理完成后再推）",
            variable=self.var_skip_non_idle_stop,
        ).grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=d(3))

        tk.Frame(b_trig, height=1, background=ut.PALETTE["border"], bd=0).pack(fill=tk.X, pady=d(6))

        ttk.Checkbutton(
            b_trig,
            text="仅电脑离开或锁屏时自动推送（人在电脑前免打扰）",
            variable=self.var_push_only_away,
        ).pack(anchor=tk.W, pady=(0, d(4)))

        r_away = ttk.Frame(b_trig, style="Card.TFrame")
        r_away.pack(fill=tk.X, pady=(0, d(6)), padx=(d(18), 0))
        ttk.Label(r_away, text="空闲阈值 (分)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_away,
            from_=1,
            to=120,
            increment=1,
            textvariable=self.var_away_idle_minutes,
            width=5,
        ).pack(side=tk.LEFT, padx=(d(4), d(16)))
        ttk.Checkbutton(
            r_away,
            text="企微远程发起的任务始终回推",
            variable=self.var_away_push_remote,
        ).pack(side=tk.LEFT)

        r_wait = ttk.Frame(b_trig, style="Card.TFrame")
        r_wait.pack(fill=tk.X)
        ttk.Checkbutton(
            r_wait,
            text="提醒我有任务等待（等待用户输入提醒）",
            variable=self.var_waiting_reminder,
        ).pack(side=tk.LEFT, padx=(0, d(12)))
        ttk.Label(r_wait, text="延迟 (秒)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_wait,
            from_=5,
            to=600,
            increment=5,
            textvariable=self.var_waiting_delay_sec,
            width=5,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        # Card 2: Interactive Ask & PreTool Approval
        c_gate, _h2, b_gate = ut.make_card(
            body,
            "主动提问与高危远程审批",
            subtitle="允许 Agent 去企微询问决策，或拦截高危工具调用等待审批",
        )
        c_gate.pack(fill=tk.X, pady=(0, cgap))

        r_ask = ttk.Frame(b_gate, style="Card.TFrame")
        r_ask.pack(fill=tk.X, pady=(0, d(6)))
        ttk.Checkbutton(
            r_ask,
            text="允许 Agent 主动去企微提问 (/ask)",
            variable=self.var_wecom_ask_enabled,
        ).pack(side=tk.LEFT, padx=(0, d(12)))
        ttk.Label(r_ask, text="默认超时 (秒)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_ask,
            from_=15,
            to=1800,
            increment=30,
            textvariable=self.var_wecom_ask_timeout_sec,
            width=6,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        r_aq = ttk.Frame(b_gate, style="Card.TFrame")
        r_aq.pack(fill=tk.X, pady=(0, d(4)))
        ttk.Checkbutton(
            r_aq,
            text="允许发送题目和选项到企业微信 (ask_question 选择同步)",
            variable=self.var_ask_question_sync_enabled,
        ).pack(side=tk.LEFT)
        r_aq2 = ttk.Frame(b_gate, style="Card.TFrame")
        r_aq2.pack(fill=tk.X, pady=(0, d(4)), padx=(d(18), 0))
        ttk.Label(r_aq2, text="超时 (秒)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_aq2,
            from_=15,
            to=1800,
            increment=30,
            textvariable=self.var_ask_question_sync_timeout_sec,
            width=6,
        ).pack(side=tk.LEFT, padx=(d(4), d(12)))
        ttk.Checkbutton(
            r_aq2,
            text="遵循离开免打扰",
            variable=self.var_ask_question_sync_respect_away,
        ).pack(side=tk.LEFT)
        lbl_aq_note = ttk.Label(
            b_gate,
            text="说明：关闭时等待巡检只发送通用等待提醒，绝不推送真实题目、选项或选择卡片；开启后才会同步发送题目与选项（包含 ask_question 实时拦截回传，以及已处于等待态对话的选项提取）。",
            style="CardSub.TLabel",
            justify=tk.LEFT,
        )
        lbl_aq_note.pack(fill=tk.X, anchor=tk.W, pady=(0, d(6)))
        ut.bind_dynamic_wrap(lbl_aq_note, b_gate, margin_dp=24)

        r_pt1 = ttk.Frame(b_gate, style="Card.TFrame")
        r_pt1.pack(fill=tk.X, pady=(0, d(4)))
        ttk.Checkbutton(
            r_pt1,
            text="高危操作远程审批 (PreToolUse)",
            variable=self.var_pretool_enabled,
        ).pack(side=tk.LEFT, padx=(0, d(12)))
        ttk.Label(r_pt1, text="审批超时 (秒)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_pt1,
            from_=15,
            to=600,
            increment=15,
            textvariable=self.var_pretool_timeout_sec,
            width=5,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        r_pt2 = ttk.Frame(b_gate, style="Card.TFrame")
        r_pt2.pack(fill=tk.X, pady=(0, d(6)), padx=(d(18), 0))
        ttk.Label(r_pt2, text="超时策略：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Radiobutton(
            r_pt2, text="自动拦截", variable=self.var_pretool_timeout_action, value="deny"
        ).pack(side=tk.LEFT, padx=(d(4), d(10)))
        ttk.Radiobutton(
            r_pt2, text="转桌面确认", variable=self.var_pretool_timeout_action, value="ask"
        ).pack(side=tk.LEFT, padx=(0, d(14)))
        ttk.Checkbutton(
            r_pt2,
            text="遵循离开免打扰",
            variable=self.var_pretool_respect_away,
        ).pack(side=tk.LEFT)

        r_pt3 = ttk.Frame(b_gate, style="Card.TFrame")
        r_pt3.pack(fill=tk.X)
        ttk.Label(r_pt3, text="自定义高危规则：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(r_pt3, textvariable=self.var_pretool_custom_rules).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(d(6), 0)
        )
        lbl_pt_note = ttk.Label(
            b_gate,
            text="说明：可选，使用分号分隔正则表达式或关键词。推送助手未启动时，PreToolUse Hook 会返回空策略交回宿主（Antigravity 默认处理）；电脑端处理待审批项后会同步通知企微原卡片失效。",
            style="CardSub.TLabel",
            justify=tk.LEFT,
        )
        lbl_pt_note.pack(fill=tk.X, anchor=tk.W, pady=(d(3), 0))
        ut.bind_dynamic_wrap(lbl_pt_note, b_gate, margin_dp=24)

        # Card 3: Style, Digest, Fields & Privacy
        c_sty, _h3, b_sty = ut.make_card(
            body,
            "消息排版与隐私保护",
            subtitle="调整推送风格、摘要长度与展示字段，右侧实时预览效果",
        )
        c_sty.pack(fill=tk.X, pady=(0, d(4)))

        r_s1 = ttk.Frame(b_sty, style="Card.TFrame")
        r_s1.pack(fill=tk.X, pady=(0, d(5)))
        ttk.Label(r_s1, text="排版风格：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Radiobutton(
            r_s1, text="高辨识极简卡片（推荐）", variable=self.var_msg_style, value="card"
        ).pack(side=tk.LEFT, padx=(d(4), d(14)))
        ttk.Radiobutton(
            r_s1, text="经典三栏", variable=self.var_msg_style, value="classic"
        ).pack(side=tk.LEFT)

        r_s2 = ttk.Frame(b_sty, style="Card.TFrame")
        r_s2.pack(fill=tk.X, pady=(0, d(6)))
        ttk.Label(r_s2, text="正文精简：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Radiobutton(
            r_s2,
            text="精简摘要 (~400字)",
            variable=self.var_digest_mode,
            value="summary",
            command=lambda: self.var_max_reply.set(400),
        ).pack(side=tk.LEFT, padx=(d(4), d(10)))
        ttk.Radiobutton(
            r_s2,
            text="极简卡片 (~150字)",
            variable=self.var_digest_mode,
            value="brief",
            command=lambda: self.var_max_reply.set(150),
        ).pack(side=tk.LEFT, padx=(0, d(10)))
        ttk.Radiobutton(
            r_s2,
            text="完整正文",
            variable=self.var_digest_mode,
            value="full",
            command=lambda: self.var_max_reply.set(3000),
        ).pack(side=tk.LEFT)

        ttk.Label(b_sty, text="包含字段：", style="FormLabel.TLabel").pack(anchor=tk.W, pady=(d(2), d(2)))
        f_grid = ttk.Frame(b_sty, style="Card.TFrame")
        f_grid.pack(fill=tk.X, pady=(0, d(6)))
        for idx_f, (flbl, fvar) in enumerate(
            [
                ("项目名称", self.var_inc_workspace),
                ("最新回复消息", self.var_inc_reply),
                ("单行任务指令", self.var_inc_task),
                ("模型名称", self.var_inc_model),
                ("末尾操作提示", self.var_inc_footer),
            ]
        ):
            r_f, c_f = divmod(idx_f, 3)
            ttk.Checkbutton(f_grid, text=flbl, variable=fvar).grid(
                row=r_f, column=c_f, sticky=tk.W, padx=(0, d(14)), pady=d(2)
            )

        ttk.Checkbutton(
            b_sty,
            text="隐私模式（隐藏项目名、任务内容、回复正文与路径）",
            variable=self.var_privacy_mode,
        ).pack(anchor=tk.W, pady=(d(2), d(6)))

        r_lim1 = ttk.Frame(b_sty, style="Card.TFrame")
        r_lim1.pack(fill=tk.X, pady=(0, d(4)))
        ttk.Label(r_lim1, text="自定义前缀 (留空清爽)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(r_lim1, textvariable=self.var_title_prefix, width=16).pack(side=tk.LEFT, padx=(d(4), 0))

        r_lim2 = ttk.Frame(b_sty, style="Card.TFrame")
        r_lim2.pack(fill=tk.X)
        ttk.Label(r_lim2, text="指令字数上限：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_lim2,
            from_=30,
            to=20000,
            increment=20,
            textvariable=self.var_max_task,
            width=7,
        ).pack(side=tk.LEFT, padx=(d(4), d(16)))
        ttk.Label(r_lim2, text="回复字数上限：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(
            r_lim2,
            from_=100,
            to=50000,
            increment=50,
            textvariable=self.var_max_reply,
            width=7,
        ).pack(side=tk.LEFT, padx=(d(4), 0))

        # ── Right Pane: Sticky Live Preview Card ──
        c_pv, _h_pv, b_pv = ut.make_card(
            pane,
            "消息格式实时预览",
            subtitle="企业微信端展示效果 · 随左侧选项实时更新",
        )
        pv_wrap = ttk.Frame(b_pv, style="Card.TFrame")
        pv_wrap.pack(fill=tk.BOTH, expand=True)
        self.txt_preview = tk.Text(pv_wrap, width=38, height=16, wrap=tk.WORD)
        pv_scroll = ttk.Scrollbar(pv_wrap, orient=tk.VERTICAL, command=self.txt_preview.yview)
        self.txt_preview.configure(yscrollcommand=pv_scroll.set)
        self.txt_preview.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        pv_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        ut.style_text_widget(self.txt_preview, dark=False, font_size=9, scale=self._dpi_scale)
        self.txt_preview.configure(state=tk.DISABLED)

        pane.add(left_wrap, weight=3)
        pane.add(c_pv, weight=2)

    def _build_tab_history(self) -> None:
        d = self._dp

        # ── Toolbar & Filters Card ──
        c_bar, _hb, b_bar = ut.make_card(
            self.tab_history,
            "推送历史与补发管理",
            pad_dp=(14, 10),
        )
        c_bar.pack(fill=tk.X, pady=(0, d(8)))

        bar = ttk.Frame(b_bar, style="Card.TFrame")
        bar.pack(fill=tk.X, pady=(0, d(8)))
        gap = d(6)
        ttk.Button(bar, text="刷新记录", command=self._reload_history_table).pack(side=tk.LEFT, padx=(0, gap))
        self.btn_resend_selected = ttk.Button(
            bar,
            text="重发选中消息",
            style="Primary.TButton",
            command=self._resend_selected,
        )
        self.btn_resend_selected.pack(side=tk.LEFT, padx=(0, gap))
        self.btn_retry_failed = ttk.Button(
            bar,
            text="重试筛选失败项",
            command=lambda: self._retry_all_failed(scope="filtered"),
        )
        self.btn_retry_failed.pack(side=tk.LEFT, padx=(0, gap))
        self.btn_retry_all_history = ttk.Button(
            bar,
            text="重试全部失败项",
            command=lambda: self._retry_all_failed(scope="all"),
        )
        self.btn_retry_all_history.pack(side=tk.LEFT, padx=(0, gap))
        self.btn_undelivered = ttk.Button(
            bar,
            text="断线补发中心 (0)",
            style="Subtle.TButton",
            command=self._open_undelivered_center,
        )
        self.btn_undelivered.pack(side=tk.LEFT)

        # Filter row
        fbar = ttk.Frame(b_bar, style="Card.TFrame")
        fbar.pack(fill=tk.X)
        ttk.Label(fbar, text="状态：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        self.cmb_hist_status = ttk.Combobox(
            fbar,
            textvariable=self.var_hist_status,
            values=("全部", "成功", "失败", "未确认", "部分成功", "断线暂存", "跳过"),
            state="readonly",
            width=9,
        )
        self.cmb_hist_status.pack(side=tk.LEFT, padx=(d(2), d(10)))
        self.cmb_hist_status.bind("<<ComboboxSelected>>", lambda _e: self._apply_history_filter())

        ttk.Label(fbar, text="项目：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        self.cmb_hist_ws = ttk.Combobox(
            fbar,
            textvariable=self.var_hist_ws,
            values=("全部",),
            state="readonly",
            width=14,
        )
        self.cmb_hist_ws.pack(side=tk.LEFT, padx=(d(2), d(10)))
        self.cmb_hist_ws.bind("<<ComboboxSelected>>", lambda _e: self._apply_history_filter())

        ttk.Label(fbar, text="时间：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        self.cmb_hist_time = ttk.Combobox(
            fbar,
            textvariable=self.var_hist_time,
            values=("全部", "今天", "最近7天", "最近30天"),
            state="readonly",
            width=9,
        )
        self.cmb_hist_time.pack(side=tk.LEFT, padx=(d(2), d(10)))
        self.cmb_hist_time.bind("<<ComboboxSelected>>", lambda _e: self._apply_history_filter())

        ttk.Label(fbar, text="搜索：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ent_kw = ttk.Entry(fbar, textvariable=self.var_hist_kw, width=16)
        ent_kw.pack(side=tk.LEFT, padx=(d(2), d(6)), fill=tk.X, expand=True)
        ent_kw.bind("<KeyRelease>", lambda _e: self._apply_history_filter())
        ttk.Button(fbar, text="重置", style="Compact.TButton", command=self._reset_history_filter).pack(side=tk.LEFT)

        # ── Resizable Splitter: History Table + Detail Preview ──
        pane = ttk.PanedWindow(self.tab_history, orient=tk.VERTICAL)
        pane.pack(fill=tk.BOTH, expand=True)

        tbl_outer = tk.Frame(
            pane,
            background=ut.PALETTE["surface"],
            highlightthickness=1,
            highlightbackground=ut.PALETTE["border"],
            bd=0,
        )
        tbl_inner = ttk.Frame(tbl_outer, style="Card.TFrame", padding=d(8))
        tbl_inner.pack(fill=tk.BOTH, expand=True)

        cols = ("time", "status", "target", "workspace", "summary", "detail")
        self.tree = ttk.Treeview(tbl_inner, columns=cols, show="headings", height=9)
        ut.scale_tree_columns(
            self.tree,
            [
                ("time", "时间", 140, 105, False),
                ("status", "状态", 78, 62, False),
                ("target", "收件目标", 118, 86, False),
                ("workspace", "项目", 120, 86, False),
                ("summary", "任务摘要", 210, 130, True),
                ("detail", "执行详情", 230, 140, True),
            ],
            self._dpi_scale,
        )
        ut.configure_tree_tags(self.tree)

        t_scroll = ttk.Scrollbar(tbl_inner, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=t_scroll.set)
        self.tree.bind("<<TreeviewSelect>>", self._on_select_history)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        t_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        def _det_hdr_right(box: ttk.Frame) -> None:
            ttk.Button(box, text="清空历史", style="Danger.TButton", command=self._clear_all_history).pack(
                side=tk.RIGHT, padx=(d(6), 0)
            )
            ttk.Button(box, text="打开运行日志", style="Compact.TButton", command=self._open_log_file).pack(
                side=tk.RIGHT, padx=(d(6), 0)
            )
            ttk.Button(box, text="复制正文", style="Compact.TButton", command=self._copy_selected_history_text).pack(
                side=tk.RIGHT
            )

        c_det, _hd, b_det = ut.make_card(
            pane,
            "选中消息完整正文",
            header_right=_det_hdr_right,
            pad_dp=(12, 8),
        )
        self.txt_hist_detail = scrolledtext.ScrolledText(b_det, height=7, wrap=tk.WORD)
        self.txt_hist_detail.pack(fill=tk.BOTH, expand=True)
        ut.style_text_widget(self.txt_hist_detail, dark=False, font_size=9, scale=self._dpi_scale)
        self.txt_hist_detail.configure(state=tk.DISABLED)

        pane.add(tbl_outer, weight=3)
        pane.add(c_det, weight=1)

    def _build_tab_system(self) -> None:
        d = self._dp
        sf = ut.ScrollableFrame(self.tab_system, pad_x=2, pad_y=2)
        sf.pack(fill=tk.BOTH, expand=True)
        body = sf.body
        cgap = d(10)

        # ── Card 1: Antigravity Global Hook ──
        c1, _h1, b1_card = ut.make_card(
            body,
            "Antigravity 全局 Hook 集成",
            subtitle="自动挂载 Stop / SessionStart / PreToolUse 事件与主动提问 Skill",
        )
        c1.pack(fill=tk.X, pady=(0, cgap))

        self.lbl_hook_path = ttk.Label(b1_card, text=f"配置文件：{GLOBAL_HOOKS_PATH}", style="FormLabel.TLabel", justify=tk.LEFT)
        self.lbl_hook_path.pack(fill=tk.X, anchor=tk.W, pady=(0, d(3)))
        ut.bind_dynamic_wrap(self.lbl_hook_path, b1_card, margin_dp=24)

        self.lbl_hook_detail = ttk.Label(b1_card, text="状态：检测中...", style="Muted.TLabel", justify=tk.LEFT)
        self.lbl_hook_detail.pack(fill=tk.X, anchor=tk.W, pady=(0, d(3)))
        ut.bind_dynamic_wrap(self.lbl_hook_detail, b1_card, margin_dp=24)

        self.lbl_hook_breakdown = ttk.Label(
            b1_card,
            text="分项检测：Stop / SessionStart / PreToolUse 检测中...",
            style="Muted.TLabel",
            justify=tk.LEFT,
        )
        self.lbl_hook_breakdown.pack(fill=tk.X, anchor=tk.W, pady=(0, d(10)))
        ut.bind_dynamic_wrap(self.lbl_hook_breakdown, b1_card, margin_dp=24)

        b1 = ttk.Frame(b1_card, style="Card.TFrame")
        b1.pack(fill=tk.X)
        gap = d(6)
        ttk.Button(
            b1,
            text="一键安装 / 修复全局 Hook",
            style="Primary.TButton",
            command=self._install_hook_ui,
        ).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(b1, text="安装 / 同步主动提问 Skill", command=self._install_ask_skill_ui).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(b1, text="打开配置目录", command=self._open_gemini_config_dir).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(b1, text="卸载全局 Hook", style="Danger.TButton", command=self._uninstall_hook_ui).pack(side=tk.RIGHT)

        # ── Card 2: Tray, Port & Shortcuts ──
        c2, _h2, b2_card = ut.make_card(
            body,
            "托盘、监听端口与系统快捷入口",
            subtitle="后台驻留、开机自启与右键一键发文件到企业微信",
        )
        c2.pack(fill=tk.X, pady=(0, cgap))

        ttk.Checkbutton(
            b2_card,
            text="点击右上角关闭按钮时最小化到系统托盘",
            variable=self.var_min_tray,
        ).pack(anchor=tk.W, pady=(0, d(4)))
        ttk.Checkbutton(
            b2_card,
            text="推送完成时显示 Windows 托盘气泡提示",
            variable=self.var_balloon,
        ).pack(anchor=tk.W, pady=(0, d(10)))

        r2 = ttk.Frame(b2_card, style="Card.TFrame")
        r2.pack(fill=tk.X, pady=(0, d(8)))
        ttk.Label(r2, text="本地监听端口：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Spinbox(r2, from_=10000, to=65000, textvariable=self.var_port, width=8).pack(side=tk.LEFT, padx=(d(4), d(16)))
        ttk.Button(r2, text="创建桌面快捷方式", command=self._create_desktop_shortcut).pack(side=tk.LEFT, padx=(0, gap))
        self.btn_autostart = ttk.Button(r2, text="开启开机自启", command=self._toggle_autostart)
        self.btn_autostart.pack(side=tk.LEFT)

        r3 = ttk.Frame(b2_card, style="Card.TFrame")
        r3.pack(fill=tk.X, pady=(0, d(4)))
        self.btn_sendto = ttk.Button(r3, text="添加右键「发送到企业微信」", command=self._toggle_sendto)
        self.btn_sendto.pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(r3, text="打开手机接收目录", command=self._open_inbound_save_dir).pack(side=tk.LEFT)
        ttk.Button(r3, text="退出程序", style="Danger.TButton", command=self._quit_app).pack(side=tk.RIGHT)

        lbl_sendto_tip = ttk.Label(
            b2_card,
            text="选中任意文件 / 图片 / 文件夹右键 → 发送到 → 推送到企业微信（Windows 11 可按 Shift+右键）",
            style="CardSub.TLabel",
            justify=tk.LEFT,
        )
        lbl_sendto_tip.pack(fill=tk.X, anchor=tk.W, pady=(d(2), 0))
        ut.bind_dynamic_wrap(lbl_sendto_tip, b2_card, margin_dp=24)

        # ── Card 3: Usage Tips ──
        c3, _h3, b3_card = ut.make_card(
            body,
            "企业微信双向控制使用小贴士",
            subtitle="手机端高频操作速查",
        )
        c3.pack(fill=tk.X, pady=(0, d(4)))
        tips = (
            "1. 精准续聊：在企业微信里长按「引用」任意一条历史推送消息并回复，系统会自动锁定该原对话（支持续聊、看内容、发文件、新开对话）。\n"
            "2. 右键秒发到企微：开启上方「右键发送到企业微信」后，在资源管理器选中任意图片、文件或文件夹右键 →「发送到」→「推送到企业微信」即可直接推送（多选/文件夹自动打包，助手未启动时会自动拉起）。\n"
            "3. 手机发图/文件到电脑：连发多张图自动合并汇总（单批最多 20 个）；可点卡片「存到电脑/存到桌面」直接保存不触发 AI，也可在企微发「直存模式」或在首页切换到「直存电脑」免确认落盘。\n"
            "4. 常用指令：发「项目」查看全部项目，发数字「1~9」查看对应项目或对话，发「文件」列出关联文件，发「发文件 1」直接回传附件，发「停」中止任务。\n"
            "5. 后台驻留：点击右上角「×」默认隐藏到右下角系统托盘，右键托盘图标可一键打开手机接收目录、暂停/恢复推送、测试发送或彻底退出。"
        )
        lbl_tips = ttk.Label(b3_card, text=tips, style="Muted.TLabel", justify=tk.LEFT)
        lbl_tips.pack(fill=tk.X, anchor=tk.W)
        ut.bind_dynamic_wrap(lbl_tips, b3_card, margin_dp=24)

    # ------------------------------------------------------------------
    # Services: Tray, HTTP Bridge, Serialized Delivery Worker
    # ------------------------------------------------------------------
    def _start_services(self) -> None:
        # Recover any stale 'sending' records left behind after a previous crash or forced exit
        try:
            reset_cnt = reset_stale_sending_undelivered()
            if reset_cnt:
                append_log(f"启动恢复：已将 {reset_cnt} 条上次中断的「发送中」断线暂存记录重置为可核对状态")
        except Exception as exc:
            append_log(f"恢复断线暂存状态失败: {exc}")

        # Auto-update global hooks.json if directory moved or Stop/SessionStart/PreToolUse hooks need syncing
        try:
            hook_st = get_global_hook_status()
            if hook_st.get("installed") and hook_st.get("raw_enabled", hook_st.get("enabled")) and (
                not hook_st.get("command_matches", True)
                or hook_st.get("needs_sync", False)
                or bool(hook_st.get("missing_hooks"))
            ):
                install_global_hook(enabled=True)
                append_log("已自动同步更新全局 hooks.json（路径与 Stop/SessionStart/PreToolUse 配置）")
        except Exception as exc:
            append_log(f"自动校正全局 Hook 配置失败: {exc}")

        # Clean startup without scanning legacy dead queue directories; wecom_undelivered.json stays intact.

        self._tray = WindowsTrayIcon(
            tooltip=f"{APP_NAME}（{'已启用' if self.cfg['enabled'] else '已暂停'}）",
            icon_path=self.icon_path,
            on_open=lambda: self._post_ui(self._show_window),
            on_toggle=lambda: self._post_ui(self._toggle_enabled),
            on_test=lambda: self._post_ui(self._on_test_send),
            on_quit=lambda: self._post_ui(self._quit_app),
            is_enabled_fn=lambda: bool(self.cfg.get("enabled", True)),
            on_toggle_remote=lambda: self._post_ui(self._toggle_remote_control),
            is_remote_enabled_fn=lambda: bool(self.cfg.get("remote_control_enabled", True)),
            on_open_inbox=lambda: self._post_ui(self._open_inbound_save_dir),
        )
        self._tray_ok = self._tray.start()
        if not self._tray_ok:
            append_log("警告：Windows 系统托盘图标初始化失败")

        self._http = LocalBridgeServer(
            port=int(self.cfg.get("server_port", 18765)),
            on_notify=self._enqueue_from_http,
            on_show=lambda: self._post_ui(self._show_window),
            on_send_file=self._handle_bridge_send_file,
            on_notify_balloon=self._handle_bridge_notify_balloon,
            get_status=self._get_bridge_ping_status,
            on_pretool=self._handle_bridge_pretool,
            on_ask=self._handle_bridge_ask,
        )
        self._http_ok = self._http.start()
        if not self._http_ok:
            append_log(f"警告：本地 Hook HTTP 服务启动失败 (端口 {self._http.port})")

        self._refresh_all_status()
        if not self._http_ok:
            self._schedule_ui_after(
                "http_port_warn",
                350,
                lambda p=self._http.port: messagebox.showwarning(
                    APP_NAME,
                    f"本地 Hook 监听端口 {p} 启动失败（可能被其他程序占用）。\n请在「Hook 与系统集成」页更换端口，或点击「一键自检」排查。",
                ),
            )

        self._delivery_worker_thread = threading.Thread(
            target=self._delivery_worker_loop, name="DeliveryWorker", daemon=True
        )
        self._delivery_worker_thread.start()
        threading.Thread(target=self._waiting_watcher_loop, name="WaitingWatcher", daemon=True).start()
        if self._wecom_bot.has_credentials(self.cfg) and self.cfg.get("wecom_bot_auto_start", True):
            self._wecom_bot.start(self.cfg)
        self._schedule_ui_after("periodic_status", 15000, self._periodic_status_tick)

    def _get_bridge_ping_status(self) -> dict[str, Any]:
        cfg = load_config()
        connected, status_txt, _ = self._wecom_bot.get_status()
        primary_connected, _ = _bot_get_primary_status(self._wecom_bot)
        online_bot_ids = _bot_get_online_bot_ids(self._wecom_bot, cfg)
        gate_counts = self._gate.get_pending_counts() if getattr(self, "_gate", None) else {}
        proj_rows = (
            [r for r in self._wecom_bot.get_bot_statuses(cfg) if not r.get("is_primary")]
            if hasattr(self._wecom_bot, "get_bot_statuses")
            else []
        )
        return {
            "wecom_connected": bool(connected),
            "primary_connected": bool(primary_connected),
            "online_bot_ids": online_bot_ids,
            "wecom_configured": bool(self._wecom_bot.has_credentials(cfg)),
            "wecom_status": status_txt,
            "project_bots_total": len(proj_rows),
            "project_bots_online": sum(1 for r in proj_rows if r.get("connected")),
            "waiting_reminder_enabled": bool(cfg.get("waiting_reminder_enabled", True)),
            "pretool_approval_enabled": bool(cfg.get("pretool_approval_enabled", False)),
            "wecom_ask_enabled": bool(cfg.get("wecom_ask_enabled", True)),
            "pending_gates": gate_counts,
        }

    def _handle_bridge_notify_balloon(self, title: str, text: str) -> bool:
        cfg = load_config()
        if not cfg.get("show_tray_balloon", True) or not self._tray:
            return False
        self._tray.show_balloon(title or APP_NAME, text or "")
        return True

    def _on_inbound_media_saved(self, files: list[dict[str, Any]], dest_dir: Path) -> None:
        if not files:
            return
        names = [str(it.get("name") or Path(str(it.get("path") or "")).name) for it in files]
        preview = "、".join(names[:3]) + (f" 等 {len(names)} 个" if len(names) > 3 else "")
        dest_str = str(dest_dir)
        cfg = load_config()
        privacy_mode = bool(cfg.get("privacy_mode", False))
        if cfg.get("show_tray_balloon", True) and self._tray:
            if privacy_mode:
                self._tray.show_balloon(
                    f"📥 收到手机发来的 {len(files)} 个文件",
                    "已安全保存到本地接收目录（隐私模式已隐藏文件名与路径）",
                )
            else:
                self._tray.show_balloon(
                    f"📥 收到手机发来的 {len(files)} 个文件",
                    f"{preview}\n已保存至：{dest_str}",
                )
        msg_lines = [f"📂 保存目录：{dest_str}"]
        for idx, it in enumerate(files[:15], 1):
            sz = f" ({it['size_text']})" if it.get("size_text") else ""
            msg_lines.append(f"[{idx}] {it.get('name', '文件')}{sz} — {it.get('path', '')}")
        add_history_entry(
            {
                "event_name": "InboundMedia",
                "status": "成功",
                "channel": "企业微信长连接",
                "workspace": "隐私保护" if privacy_mode else (dest_dir.name or "企微接收"),
                "summary": f"手机直存 {len(files)} 个附件" if privacy_mode else f"手机直存 {len(files)} 个附件 ({preview[:32]})",
                "detail": "隐私模式已隐藏保存路径" if privacy_mode else f"已保存到 {dest_str}",
                "title": f"手机发来 {len(files)} 个附件",
                "message": "🔒 隐私模式已隐藏文件名与路径" if privacy_mode else "\n".join(msg_lines),
                "resend_message": "",
                "target_chatid": str(cfg.get("wecom_bot_default_chatid") or "").strip(),
                "source_chatid": "",
                "sender_userid": "",
                "bot_id": self._get_active_bot_id(cfg),
                "conversation_id": "",
                "remaining_chunks": [],
                "pending_retry": False,
            }
        )
        self._reload_history_table()
        self.lbl_footer.configure(
            text=f"已接收手机发来的 {len(files)} 个文件" if privacy_mode else f"已接收手机发来的 {len(files)} 个文件，保存至：{dest_str}"
        )

    def _handle_bridge_send_file(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Synchronously upload & push a specified local file over the live WeCom WebSocket."""
        cfg = load_config()
        chatid = str(payload.get("chatid") or "").strip()
        conv_id_sf = str(payload.get("conversation_id") or "").strip()
        explicit_bot_sf = str(payload.get("bot_id") or "").strip()
        ws_hint_sf = str(payload.get("source_path") or payload.get("workspace_path") or "").strip()
        ws_name_sf = str(payload.get("workspace_name") or "").strip()

        ok_rcpt, rcpt_code, rcpt_err = _validate_bridge_recipient_target(
            cfg,
            chatid,
            conv_id_sf,
            log_tag="SendFile",
            action_label="发送文件",
        )
        if not ok_rcpt:
            return rcpt_code, rcpt_err

        def _send_caption_with_status(
            text: str,
            *,
            chatid_override: str,
            bot_id: str,
            allow_primary_fallback: bool,
        ) -> tuple[bool, str, str, bool, str]:
            if _has_method_on_class(self._wecom_bot, "send_proactive_detailed"):
                res = _bot_send_proactive_detailed(
                    self._wecom_bot,
                    text,
                    chatid_override=chatid_override,
                    bot_id=bot_id,
                    allow_primary_fallback=allow_primary_fallback,
                )
                ok_c = bool(res.get("ok"))
                st_c = str(res.get("status") or ("成功" if ok_c else "失败"))
                det_c = str(res.get("detail") or "")
                actual_c_bid = str(res.get("bot_id") or bot_id or "").strip()
                unconf_c = (not ok_c) and _is_unconfirmed_delivery(det_c, res)
                return ok_c, st_c, det_c, unconf_c, actual_c_bid
            ok_c, det_c = _bot_send_proactive(
                self._wecom_bot,
                text,
                chatid_override=chatid_override,
                bot_id=bot_id,
                allow_primary_fallback=allow_primary_fallback,
            )
            unconf_c = (not ok_c) and _is_unconfirmed_delivery(det_c)
            st_c = "成功" if ok_c else ("未确认" if unconf_c else "失败")
            return bool(ok_c), st_c, str(det_c or ""), unconf_c, str(bot_id or "").strip()

        # Optional caption-only fallback (used by multi-file send_file.py when final file fails or inline caption fails)
        if bool(payload.get("caption_only")):
            caption_txt = str(payload.get("caption") or payload.get("note") or "").strip()
            if not caption_txt:
                return 400, {"ok": False, "error": "缺少附带说明内容 caption"}
            cap_route = resolve_notification_route(
                {"conversation_id": conv_id_sf, "workspace_path": ws_hint_sf, "workspace_name": ws_name_sf},
                cfg,
                explicit_target=chatid,
                explicit_bot_id=explicit_bot_sf,
            )
            if not cap_route.get("valid", True):
                return 400, {"ok": False, "error": str(cap_route.get("error") or f"指定的机器人无效：{explicit_bot_sf}")}
            cap_target = str(cap_route.get("chatid") or "").strip()
            cap_bot_id = str(cap_route.get("bot_id") or "").strip()
            if not cap_target:
                return 400, {"ok": False, "error": "尚未绑定企业微信接收人（请先在推送助手完成配对并绑定目标）"}
            allow_fb_cap = not bool(explicit_bot_sf)
            if not _bot_is_connected(self._wecom_bot, cap_bot_id, allow_primary_fallback=allow_fb_cap, cfg=cfg):
                err_off = (
                    f"指定的机器人「{cap_route.get('bot_name') or cap_bot_id}」长连接未在线，请先在推送助手中连接后再试"
                    if explicit_bot_sf
                    else "企业微信智能机器人长连接未在线，请先在推送助手中连接企业微信"
                )
                return 503, {"ok": False, "error": err_off}
            used_cap_bot_id = _bot_resolve_live_id(
                self._wecom_bot,
                cap_bot_id,
                allow_primary_fallback=allow_fb_cap,
                cfg=cfg,
            )
            cap_ok, cap_status, cap_detail, cap_unconf, actual_cap_bid = _send_caption_with_status(
                caption_txt,
                chatid_override=cap_target,
                bot_id=used_cap_bot_id,
                allow_primary_fallback=allow_fb_cap,
            )
            if cap_ok and actual_cap_bid:
                used_cap_bot_id = actual_cap_bid
            cap_resp: dict[str, Any] = {
                "ok": cap_ok,
                "status": cap_status,
                "unconfirmed": cap_unconf,
                "detail": cap_detail,
                "chatid": cap_target,
                "bot_id": used_cap_bot_id,
            }
            if not cap_ok:
                cap_resp["error"] = cap_detail or "附带说明发送失败"
            return (200 if cap_ok else 502), cap_resp

        raw_path = str(payload.get("path") or payload.get("file_path") or "").strip()
        if not raw_path:
            return 400, {"ok": False, "error": "缺少文件路径参数 path"}

        unsafe = has_unsafe_windows_path_syntax(raw_path)
        if unsafe is not None:
            append_log(f"[SendFile] 安全拦截非法路径格式 ({unsafe}): {raw_path[:120]}")
            return 403, {"ok": False, "error": f"安全拦截：禁止发送不安全路径格式（{unsafe}）"}

        p_in = Path(raw_path)
        if not p_in.is_absolute():
            return 400, {"ok": False, "error": "请传入文件的绝对路径（相对路径请在调用方先展开）"}

        p = safe_resolve_path(p_in)
        if p is None:
            return 400, {"ok": False, "error": "文件路径无效或无法安全解析"}

        block_reason = is_sensitive_file(p)
        if block_reason:
            append_log(f"[SendFile] 安全拦截敏感文件: {p} ({block_reason})")
            return 403, {"ok": False, "error": f"安全拦截：出于凭证保护策略，禁止通过聊天软件发送敏感文件（{block_reason}）"}

        if not p.is_file():
            return 404, {"ok": False, "error": f"文件不存在或不是普通文件：{p}"}

        try:
            fsize = p.stat().st_size
        except OSError as exc:
            return 400, {"ok": False, "error": f"无法读取文件大小：{exc}"}

        if fsize < 5:
            return 400, {"ok": False, "error": f"文件过小（{fsize} 字节，企业微信要求文件至少 5 字节）"}
        if fsize > MAX_WECOM_FILE_BYTES:
            return 413, {
                "ok": False,
                "error": f"文件过大（{format_file_size(fsize)}），超过企业微信智能机器人 20 MB 单文件上限",
            }

        raw_media_type = str(payload.get("media_type") or "auto").strip().lower() or "auto"
        try:
            resolved_type = resolve_wecom_media_type(p, raw_media_type)
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}

        sf_route = resolve_notification_route(
            {
                "conversation_id": conv_id_sf,
                "workspace_path": ws_hint_sf or str(p.parent),
                "workspace_name": ws_name_sf,
            },
            cfg,
            explicit_target=chatid,
            explicit_bot_id=explicit_bot_sf,
        )
        if not sf_route.get("valid", True):
            return 400, {"ok": False, "error": str(sf_route.get("error") or f"指定的机器人无效：{explicit_bot_sf}")}
        effective_chatid = str(sf_route.get("chatid") or "").strip()
        target_bot_id = str(sf_route.get("bot_id") or "").strip()
        if not effective_chatid:
            return 400, {"ok": False, "error": "尚未绑定企业微信接收人（请先在推送助手完成配对并绑定目标）"}

        allow_fb_sf = not bool(explicit_bot_sf)
        if not _bot_is_connected(self._wecom_bot, target_bot_id, allow_primary_fallback=allow_fb_sf, cfg=cfg):
            err_off = (
                f"指定的机器人「{sf_route.get('bot_name') or target_bot_id}」长连接未在线，请先在推送助手中连接后再试"
                if explicit_bot_sf
                else "企业微信智能机器人长连接未在线，请先在推送助手中连接企业微信"
            )
            return 503, {"ok": False, "error": err_off}

        used_bot_id = _bot_resolve_live_id(
            self._wecom_bot,
            target_bot_id,
            allow_primary_fallback=allow_fb_sf,
            cfg=cfg,
        )
        # Always pass the resolved effective_chatid explicitly so project bots with a different
        # default_chatid (e.g. a group chat) never override a resolved personal recipient.
        send_chat_arg = effective_chatid

        caption = str(payload.get("caption") or payload.get("note") or "").strip()
        raw_display_name = str(payload.get("display_name") or "").strip()
        shown_name = Path(raw_display_name).name if raw_display_name else p.name
        source_path = str(payload.get("source_path") or "").strip()
        notify_balloon = bool(payload.get("notify_balloon", False))
        privacy_mode = bool(cfg.get("privacy_mode", False))

        ok, detail, actual_file_bot_id = _bot_send_file_with_bot_id(
            self._wecom_bot,
            p,
            chatid_override=send_chat_arg,
            media_type=raw_media_type,
            bot_id=used_bot_id,
            allow_primary_fallback=allow_fb_sf,
        )
        if ok and actual_file_bot_id:
            used_bot_id = actual_file_bot_id

        caption_ok: bool | None = None
        caption_status = ""
        caption_detail = ""
        caption_unconfirmed = False
        if ok and caption:
            # Keep caption strictly on the same bot & recipient that delivered the file
            caption_ok, caption_status, caption_detail, caption_unconfirmed, _ = _send_caption_with_status(
                caption,
                chatid_override=send_chat_arg,
                bot_id=used_bot_id,
                allow_primary_fallback=False,
            )

        sz_txt = format_file_size(fsize)
        if privacy_mode:
            visible_detail = _sanitize_file_privacy_text(
                detail,
                file_path=p,
                shown_name=shown_name,
                source_path=source_path,
            )
            msg_lines = [f"🔒 隐私模式已隐藏文件名与本地路径 ({sz_txt})"]
            hist_summary = f"隐私文件 ({sz_txt})"
            hist_title = "主动发送文件（隐私模式）"
            ws_label = "隐私保护"
            hist_file_path = ""
            hist_source_path = ""
            hist_display_name = ""
        else:
            visible_detail = detail
            msg_lines = [f"📄 文件：{shown_name} ({sz_txt})"]
            if source_path:
                msg_lines.append(f"📂 来源目录：{source_path}")
            else:
                msg_lines.append(f"📂 路径：{p}")
            if caption:
                msg_lines.append(f"📝 说明：{caption}")
            hist_summary = f"{shown_name} ({sz_txt})"
            hist_title = f"主动发送文件 · {shown_name}"
            ws_label = Path(source_path).name if source_path else p.parent.name
            hist_file_path = str(p)
            hist_source_path = source_path
            hist_display_name = shown_name

        status_label = "成功" if ok else "失败"
        add_history_entry(
            {
                "event_name": "SendFile",
                "status": status_label,
                "channel": "企业微信长连接",
                "workspace": ws_label,
                "summary": hist_summary,
                "detail": visible_detail,
                "title": hist_title,
                "message": "\n".join(msg_lines),
                "resend_message": "",
                "file_path": hist_file_path,
                "source_path": hist_source_path,
                "display_name": hist_display_name,
                "media_type": resolved_type,
                "target_chatid": effective_chatid,
                "source_chatid": "",
                "sender_userid": "",
                "bot_id": used_bot_id,
                "conversation_id": conv_id_sf,
                "remaining_chunks": [],
                "pending_retry": False,
            }
        )
        self._post_ui(self._reload_history_table)
        self._post_ui(lambda d=visible_detail, s=status_label: self.lbl_footer.configure(text=f"主动发文件 [{s}]：{d}"))
        if notify_balloon and cfg.get("show_tray_balloon", True) and getattr(self, "_tray", None):
            balloon_body = (
                f"隐私文件 ({sz_txt})\n{visible_detail}"
                if privacy_mode
                else f"{shown_name} ({sz_txt})\n{visible_detail}"
            )
            self._tray.show_balloon(
                f"发送文件{status_label} · 企业微信",
                balloon_body,
            )

        resp_body: dict[str, Any] = {
            "ok": ok,
            "detail": visible_detail,
            "path": source_path or str(p),
            "filename": shown_name,
            "size": fsize,
            "size_text": sz_txt,
            "media_type": resolved_type,
            "chatid": effective_chatid,
            "bot_id": used_bot_id,
        }
        if not ok:
            resp_body["error"] = visible_detail
        if caption:
            resp_body["caption_ok"] = bool(caption_ok)
            if ok:
                resp_body["caption_status"] = "sent" if caption_ok else ("unconfirmed" if caption_unconfirmed else "failed")
                resp_body["caption_unconfirmed"] = bool(caption_unconfirmed)
            if caption_detail and not caption_ok:
                resp_body["caption_detail"] = caption_detail
        return (200 if ok else 502), resp_body

    def _handle_bridge_pretool(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Block on a high-risk PreToolUse hook or ask_question sync until resolved on WeCom or timed out."""
        tool_call_peek = payload.get("tool_call") if isinstance(payload.get("tool_call"), dict) else {}
        if str(payload.get("kind") or "").strip().lower() == "ask_question" or is_ask_question_tool_name(
            tool_call_peek.get("name")
        ):
            return self._handle_bridge_pretool_ask_question(payload)

        cfg = load_config()
        if not cfg.get("pretool_approval_enabled", False):
            return 200, {"ok": True, "skipped": True}

        conv_id = str(payload.get("conversation_id") or "").strip()
        cwd = str(payload.get("cwd") or "").strip()
        ws_paths = payload.get("workspace_paths") if isinstance(payload.get("workspace_paths"), list) else []
        artifact_dir = str(payload.get("artifact_dir") or "").strip()
        tool_call = payload.get("tool_call") if isinstance(payload.get("tool_call"), dict) else {}
        tool_name = str(tool_call.get("name") or "").strip()
        tool_args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}

        risk = payload.get("risk") if isinstance(payload.get("risk"), dict) else None
        if not risk or "is_risky" not in risk:
            risk = classify_tool_risk(
                tool_name,
                tool_args,
                cwd=cwd,
                workspace_paths=[str(p) for p in ws_paths if str(p or "").strip()],
                artifact_dir=artifact_dir,
                custom_rules=str(cfg.get("pretool_custom_rules") or ""),
            )
        if not risk.get("is_risky"):
            return 200, {"ok": True, "skipped": True}

        # P0 #2: When remote control is paused, NEVER allow WeCom approval — hand off to desktop confirmation!
        if not cfg.get("remote_control_enabled", True):
            append_log(f"[PreToolUse] 电脑端已暂停远程控制，高危操作转回桌面确认: {risk.get('summary', '')}")
            return 200, {
                "ok": True,
                "decision": "ask",
                "reason": "电脑端已暂停远程控制，高危操作已转回电脑端确认",
            }

        # P0 #3: Pairing-only mode (empty whitelist) must NEVER send an approval card that blocks the Agent
        raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
        wl_set = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_wl) if x.strip()}
        if not wl_set:
            append_log(f"[PreToolUse] 当前处于仅配对模式（未配置白名单），高危操作转回桌面确认: {risk.get('summary', '')}")
            return 200, {
                "ok": True,
                "decision": "ask",
                "reason": "当前处于仅配对模式（未配置白名单），高危操作已转回电脑端确认",
            }

        route_info = get_conversation_route(conv_id) if conv_id else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
        ev_meta = get_conversation_meta(conv_id) if conv_id else None
        ws_name = str(
            (ev_meta or {}).get("project_name")
            or (Path(ws_paths[0]).name if ws_paths else "")
            or (Path(cwd).name if cwd else "")
            or "当前项目"
        ).strip()
        conv_title = _safe_first_line((ev_meta or {}).get("title") or payload.get("last_user_input") or "", "", 60)
        pt_route = resolve_notification_route(
            {
                "conversation_id": conv_id,
                "project_id": str((ev_meta or {}).get("project_id") or "").strip(),
                "workspace_path": str(ws_paths[0] if ws_paths else cwd).strip(),
                "workspace_name": ws_name,
            },
            cfg,
        )
        target_chatid = str(pt_route.get("chatid") or "").strip()
        target_bot_id = str(pt_route.get("bot_id") or "").strip()
        pt_bot_connected = _bot_is_connected(self._wecom_bot, target_bot_id, allow_primary_fallback=True, cfg=cfg)
        eff_bot_id = (
            _bot_resolve_live_id(self._wecom_bot, target_bot_id, allow_primary_fallback=True, cfg=cfg)
            if pt_bot_connected
            else target_bot_id
        )

        if conv_id and self._gate.is_session_exempt(
            conv_id,
            bot_id=eff_bot_id,
            chatid=target_chatid,
            allowed_users=wl_set,
        ):
            append_log(f"[PreToolUse] 会话 #{conv_id[:8]} 已开启本会话免审，自动放行: {risk.get('summary', '')}")
            return 200, {"ok": True, "decision": "allow", "session_exempt": True}

        is_remote_origin = bool(route_info.get("source_chatid") or route_info.get("sender_userid"))
        if bool(cfg.get("pretool_respect_away_policy", True)):
            away_res = evaluate_away_push_policy(
                cfg,
                force_send=False,
                is_remote_origin=is_remote_origin,
            )
            if not away_res["should_push"]:
                # P0 #2: User is at the PC -> hand off to desktop confirmation ('ask'), NEVER auto-allow!
                append_log(f"[PreToolUse] {away_res['reason']}，高危操作转回桌面确认: {risk.get('summary', '')}")
                return 200, {
                    "ok": True,
                    "decision": "ask",
                    "reason": f"{away_res['reason']}，高危操作已转回电脑端确认",
                }

        dnd_pt = evaluate_dnd_policy(cfg, event={"event_name": "PreToolUse"}, is_urgent=True)
        if dnd_pt.get("suppressed"):
            dnd_pt_reason = str(dnd_pt.get("reason") or "临时免打扰已关闭紧急穿透，转桌面确认")
            append_log(f"[PreToolUse] {dnd_pt_reason}: {risk.get('summary', '')}")
            return 200, {
                "ok": True,
                "decision": "ask",
                "status": "dnd_handoff",
                "reason": dnd_pt_reason,
            }

        if not pt_bot_connected or not target_chatid:
            append_log("[PreToolUse] 企业微信未在线或未绑定收件人，高危操作转回桌面确认")
            return 200, {"ok": True, "decision": "ask", "reason": "企业微信未在线或未绑定收件人，请改在电脑端确认"}

        used_bot_id = eff_bot_id
        timeout_sec = max(15, min(600, int(payload.get("timeout_sec") or cfg.get("pretool_timeout_sec", 120))))
        timeout_action = str(cfg.get("pretool_timeout_action") or "deny").strip().lower()
        if timeout_action not in ("deny", "ask"):
            timeout_action = "deny"
        privacy_mode = bool(cfg.get("privacy_mode", False))
        include_ws = (not privacy_mode) and bool(cfg.get("include_workspace", True))
        ws_display = ws_name if include_ws else ""

        pending = self._gate.create_approval(
            conv_id=conv_id,
            chatid=target_chatid,
            risk=risk,
            workspace_name=ws_name,
            conv_title=conv_title,
            bot_id=used_bot_id,
            timeout_sec=timeout_sec,
            timeout_action=timeout_action,
            privacy_mode=privacy_mode,
        )
        self._post_ui(self._refresh_tasks_panel)

        sid = conv_id[:8] if conv_id else ""
        detail_txt = str(risk.get("detail") or risk.get("summary") or "").strip()
        category = str(risk.get("category") or "高危操作").strip()
        use_cards = bool(cfg.get("wecom_bot_interactive_cards", True))
        expires_at = getattr(pending, "deadline", None)
        deadline_hhmmss = ""
        if isinstance(expires_at, (int, float)) and expires_at > 0:
            try:
                deadline_hhmmss = datetime.fromtimestamp(float(expires_at)).strftime("%H:%M:%S")
            except (OSError, OverflowError, ValueError):
                deadline_hhmmss = ""
        deadline_tail = f"（截止 {deadline_hhmmss}）" if deadline_hhmmss else ""
        delivery_unconfirmed = False

        try:
            md_sent = False
            md_unconfirmed = False
            md_detail = ""
            card_sent = False
            card_unconfirmed = False
            card_err = ""
            need_markdown = (not use_cards) or ((not privacy_mode) and (len(detail_txt) > 90 or "\n" in detail_txt))
            if need_markdown and time.time() < getattr(pending, "deadline", float("inf")):
                if privacy_mode:
                    md_lines = [
                        f"⚠️ **高危操作远程审批** · `{pending.req_id}`{f' (#{sid})' if sid else ''}",
                        f"• 工具：`{risk.get('tool_name', '')}` · 风险：{category}",
                        f"• 超时：{timeout_sec} 秒后自动{'拦截' if timeout_action == 'deny' else '转桌面确认'}{deadline_tail}",
                        f"👉 请点击卡片按钮，或回复 `#{pending.req_id} 放行本次` / `本会话免审` / `拒绝执行`",
                    ]
                else:
                    snippet = detail_txt[:700] + ("…" if len(detail_txt) > 700 else "")
                    ws_part = f" · 📁{ws_display}" if ws_display else ""
                    md_lines = [
                        f"⚠️ **高危操作远程审批**{ws_part} · `{pending.req_id}`{f' (#{sid})' if sid else ''}",
                        f"• 风险类别：**{category}** · 工具：`{risk.get('tool_name', '')}`",
                        f"```\n{snippet}\n```",
                        f"👉 请点击下方卡片，或回复「放行本次」「本会话免审」「拒绝执行」（多任务时带 `#{pending.req_id}`，{timeout_sec}秒未确认将自动{'拦截' if timeout_action == 'deny' else '转桌面'}{deadline_tail}）",
                    ]
                ok_md, md_detail, actual_md_bid, md_res = _bot_send_proactive_with_outcome(
                    self._wecom_bot,
                    "\n".join(md_lines),
                    chatid_override=target_chatid,
                    conv_id=conv_id,
                    bot_id=used_bot_id,
                )
                md_sent = bool(ok_md)
                md_unconfirmed = (not md_sent) and _is_unconfirmed_delivery(md_detail, md_res)
                if (md_sent or md_unconfirmed) and actual_md_bid and actual_md_bid != used_bot_id:
                    used_bot_id = actual_md_bid
                    self._gate.update_approval_bot_id(pending.req_id, used_bot_id)

            if (
                use_cards
                and hasattr(self._wecom_bot, "send_template_card")
                and time.time() < getattr(pending, "deadline", float("inf"))
            ):
                apv_card_kwargs: dict[str, Any] = {
                    "workspace_name": ws_display,
                    "conv_title": conv_title,
                    "short_conv_id": sid,
                    "timeout_sec": timeout_sec,
                    "timeout_action": timeout_action,
                    "privacy_mode": privacy_mode,
                    "include_workspace": include_ws,
                }
                if _supports_kwarg(build_approval_card, "expires_at"):
                    apv_card_kwargs["expires_at"] = expires_at
                card = build_approval_card(pending.req_id, risk, **apv_card_kwargs)
                pending.card_task_id = str(card.get("task_id") or "")
                card_sent, card_err, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                    self._wecom_bot,
                    card,
                    chatid_override=target_chatid,
                    bot_id=used_bot_id,
                )
                card_unconfirmed = (not card_sent) and _is_unconfirmed_delivery(card_err, card_res)
                if (card_sent or card_unconfirmed) and actual_card_bid and actual_card_bid != used_bot_id:
                    used_bot_id = actual_card_bid
                    self._gate.update_approval_bot_id(pending.req_id, used_bot_id)
                if (
                    not card_sent
                    and not card_unconfirmed
                    and not md_sent
                    and not md_unconfirmed
                    and time.time() < getattr(pending, "deadline", float("inf"))
                ):
                    ws_part = f" · 📁{ws_display}" if ws_display else ""
                    fallback_md = (
                        f"⚠️ **高危操作远程审批**{ws_part} · `{pending.req_id}`{f' (#{sid})' if sid else ''}\n"
                        f"• 风险：{category} · 工具：`{risk.get('tool_name', '')}`\n"
                        + ("" if privacy_mode else f"• 内容：`{str(risk.get('summary') or '')[:300]}`\n")
                        + f"👉 卡片发送失败({card_err})，请直接回复「放行本次」「本会话免审」或「拒绝执行」（多任务时带 `#{pending.req_id}`{deadline_tail}）"
                    )
                    md_sent, fb_detail, actual_fb_bid, fb_res = _bot_send_proactive_with_outcome(
                        self._wecom_bot,
                        fallback_md,
                        chatid_override=target_chatid,
                        conv_id=conv_id,
                        bot_id=used_bot_id,
                    )
                    if fb_detail:
                        md_detail = fb_detail
                    md_unconfirmed = (not md_sent) and _is_unconfirmed_delivery(fb_detail, fb_res)
                    if (md_sent or md_unconfirmed) and actual_fb_bid and actual_fb_bid != used_bot_id:
                        used_bot_id = actual_fb_bid
                        self._gate.update_approval_bot_id(pending.req_id, used_bot_id)

            md_accepted = bool(md_sent or md_unconfirmed)
            card_accepted = bool(card_sent or card_unconfirmed)
            if not md_accepted and not card_accepted:
                if time.time() >= getattr(pending, "deadline", float("inf")):
                    self._gate.cancel_approval(pending.req_id, status="timeout", reason="审批请求在发出前已超时")
                    self._post_ui(self._refresh_tasks_panel)
                    to_dec = "ask" if timeout_action == "ask" else "deny"
                    return 200, {
                        "ok": True,
                        "decision": to_dec,
                        "status": "timeout",
                        "request_id": pending.req_id,
                        "reason": f"企微远程审批在发出前已超时（{timeout_sec}秒）",
                    }
                # P1 #7: Only abort if the approval wasn't already resolved concurrently
                if self._gate.cancel_approval(pending.req_id, status="error", reason="企微发送审批失败"):
                    self._post_ui(self._refresh_tasks_panel)
                    return 200, {"ok": True, "decision": "ask", "reason": "推送企微审批卡片失败，请改在电脑端确认"}

            delivery_unconfirmed = (not md_sent and not card_sent) and (md_unconfirmed or card_unconfirmed)
            if delivery_unconfirmed:
                append_log(
                    f"[PreToolUse] 审批已发出但企微回执未确认，继续等待用户审批至超时 ({pending.req_id}): {card_err or md_detail}"
                )

            if time.time() < getattr(pending, "deadline", float("inf")):
                if cfg.get("show_tray_balloon", True) and getattr(self, "_tray", None):
                    if privacy_mode:
                        self._tray.show_balloon(
                            "⚠️ 等待企业微信高危审批",
                            f"隐私模式 · {category}（详情已隐藏）",
                        )
                    else:
                        head = f"{ws_display} · {category}" if ws_display else category
                        self._tray.show_balloon(
                            "⚠️ 等待企业微信高危审批",
                            f"{head}\n{str(risk.get('summary') or '')[:90]}",
                        )
                if delivery_unconfirmed:
                    self._post_ui(
                        lambda c=category: self.lbl_footer.configure(
                            text=f"高危审批 [已发出待核对（未确认）]：等待企业微信确认 {c}..."
                        )
                    )
                else:
                    self._post_ui(lambda c=category: self.lbl_footer.configure(text=f"正在等待企业微信高危审批：{c}..."))

            # P1 #7: Pass the PendingApproval object directly so fast replies before wait_approval() never return status='missing'
            wait_res = self._gate.wait_approval(pending, timeout_sec=timeout_sec)
        except Exception as exc:
            self._gate.cancel_approval(pending.req_id, status="error", reason=f"审批流程异常: {exc}")
            self._post_ui(self._refresh_tasks_panel)
            append_log(f"[PreToolUse] 远程审批异常，转回桌面确认: {exc}")
            return 200, {"ok": True, "decision": "ask", "reason": f"企微远程审批异常({exc})，已转回电脑端确认"}
        st = str(wait_res.get("status") or "timeout")
        resp_user = str(wait_res.get("responder_userid") or "")
        custom_reason = str(wait_res.get("reason") or "").strip()

        if st in ("allow", "session"):
            decision = "allow"
            reason = ""
            hist_status = "成功"
            hist_detail = f"企业微信已{'开启本会话免审并放行' if st == 'session' else '放行本次'}（{resp_user or '授权用户'}）"
        elif st == "deny":
            decision = "deny"
            reason = custom_reason or "已被用户在企业微信远程拒绝执行"
            hist_status = "跳过"
            hist_detail = f"企业微信已拒绝执行（{resp_user or '授权用户'}）" + (f"：{custom_reason}" if custom_reason else "")
        elif st == "handoff_desktop":
            decision = "ask"
            reason = custom_reason or "电脑端已暂停远程控制，高危操作已转回桌面确认"
            hist_status = "跳过"
            hist_detail = reason
        elif st == "shutdown":
            decision = "ask"
            reason = "推送助手正在退出，转回桌面确认"
            hist_status = "跳过"
            hist_detail = reason
        else:
            decision = "ask" if timeout_action == "ask" else "deny"
            reason = (
                f"企微远程审批超时（{timeout_sec}秒未确认），已转回桌面确认"
                if decision == "ask"
                else f"企微远程审批超时（{timeout_sec}秒未确认），已自动拦截高危操作"
            )
            hist_status = "未确认" if delivery_unconfirmed else "失败"
            hist_detail = f"已发出待核对（未确认），{reason}" if delivery_unconfirmed else reason
            try:
                _bot_send_proactive(
                    self._wecom_bot,
                    f"⏱️ 高危操作审批已超时（`{pending.req_id}`，{timeout_sec} 秒未确认）：\n• 类别：{category}\n• 结果：已自动{'转回桌面确认' if decision == 'ask' else '拦截执行'}",
                    chatid_override=target_chatid,
                    conv_id=conv_id,
                    bot_id=used_bot_id,
                )
            except Exception:
                pass

        add_history_entry(
            {
                "event_name": "PreToolApproval",
                "status": hist_status,
                "channel": "企业微信长连接",
                "workspace": "隐私保护" if privacy_mode else ws_name,
                "summary": f"[{category}] 隐私模式" if privacy_mode else f"[{category}] {str(risk.get('summary') or '')[:48]}",
                "detail": hist_detail,
                "title": f"高危操作审批 · {category}",
                "message": (
                    f"审批ID：{pending.req_id}\n工具：{risk.get('tool_name', '')}\n风险：{category}\n"
                    + ("内容：隐私模式已隐藏\n" if privacy_mode else f"内容：{detail_txt}\n")
                    + f"决策：{decision} ({hist_detail})"
                ),
                "resend_message": "",
                "target_chatid": target_chatid,
                "source_chatid": route_info.get("source_chatid", ""),
                "sender_userid": resp_user,
                "bot_id": used_bot_id,
                "conversation_id": conv_id,
                "remaining_chunks": [],
                "pending_retry": False,
            }
        )
        self._post_ui(self._reload_history_table)
        self._post_ui(self._refresh_tasks_panel)
        if hist_status == "未确认":
            self._post_ui(lambda d=hist_detail: self.lbl_footer.configure(text=f"高危审批 [已发出待核对（未确认）]：{d}"))
        else:
            self._post_ui(lambda d=hist_detail: self.lbl_footer.configure(text=f"高危审批完成：{d}"))

        out: dict[str, Any] = {
            "ok": True,
            "decision": decision,
            "status": st,
            "request_id": pending.req_id,
            "elapsed_sec": wait_res.get("elapsed_sec", 0.0),
        }
        if reason:
            out["reason"] = reason
        return 200, out

    def _handle_bridge_pretool_ask_question(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Sync an Antigravity `ask_question` tool call to WeCom so the user can pick in-place.

        Strictly fail-open: offline/paused/away/DND/cancel/timeout returns `decision="allow"`
        (or `skipped=True`) so Antigravity Desktop always falls back cleanly to its native UI.
        """
        cfg = load_config()
        if not cfg.get("ask_question_sync_enabled", False):
            return 200, {"ok": True, "skipped": True}

        conv_id = str(payload.get("conversation_id") or "").strip()
        cwd = str(payload.get("cwd") or "").strip()
        ws_paths = payload.get("workspace_paths") if isinstance(payload.get("workspace_paths"), list) else []
        tool_call = payload.get("tool_call") if isinstance(payload.get("tool_call"), dict) else {}
        tool_args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}

        raw_questions = payload.get("questions")
        questions = (
            parse_ask_question_tool_args({"questions": raw_questions})
            if isinstance(raw_questions, list)
            else parse_ask_question_tool_args(tool_args)
        )
        if not questions:
            return 200, {"ok": True, "skipped": True}

        if not cfg.get("remote_control_enabled", True):
            append_log("[AskQuestionSync] 电脑端已暂停远程控制，选择已交回桌面端")
            return 200, {"ok": True, "decision": "allow", "status": "paused", "handoff_desktop": True}

        raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
        wl_set = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_wl) if x.strip()}
        if not wl_set:
            append_log("[AskQuestionSync] 当前处于仅配对模式（未配置白名单），选择已交回桌面端")
            return 200, {"ok": True, "decision": "allow", "status": "pairing_only", "handoff_desktop": True}

        route_info = (
            get_conversation_route(conv_id)
            if conv_id
            else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
        )
        is_remote_origin = bool(route_info.get("source_chatid") or route_info.get("sender_userid"))
        if bool(cfg.get("ask_question_sync_respect_away_policy", True)):
            away_res = evaluate_away_push_policy(
                cfg,
                force_send=False,
                is_remote_origin=is_remote_origin,
            )
            if not away_res["should_push"]:
                append_log(f"[AskQuestionSync] {away_res['reason']}，选择直接交回桌面端显示")
                return 200, {"ok": True, "decision": "allow", "status": "at_pc", "handoff_desktop": True}

        dnd_aq = evaluate_dnd_policy(cfg, event={"event_name": "AskQuestionSync"}, is_urgent=True)
        if dnd_aq.get("suppressed"):
            append_log(f"[AskQuestionSync] {dnd_aq.get('reason') or '临时免打扰已抑制'}，选择交回桌面端")
            return 200, {"ok": True, "decision": "allow", "status": "dnd_handoff", "handoff_desktop": True}

        ev_meta = get_conversation_meta(conv_id) if conv_id else None
        ws_name = str(
            (ev_meta or {}).get("project_name")
            or (Path(ws_paths[0]).name if ws_paths else "")
            or (Path(cwd).name if cwd else "")
            or "当前项目"
        ).strip()
        conv_title = _safe_first_line((ev_meta or {}).get("title") or payload.get("last_user_input") or "", "", 60)
        aq_route = resolve_notification_route(
            {
                "conversation_id": conv_id,
                "project_id": str((ev_meta or {}).get("project_id") or "").strip(),
                "workspace_path": str(ws_paths[0] if ws_paths else cwd).strip(),
                "workspace_name": ws_name,
            },
            cfg,
        )
        target_chatid = str(aq_route.get("chatid") or "").strip()
        target_bot_id = str(aq_route.get("bot_id") or "").strip()

        if not _bot_is_connected(self._wecom_bot, target_bot_id, allow_primary_fallback=True, cfg=cfg) or not target_chatid:
            append_log("[AskQuestionSync] 企业微信未在线或未绑定收件人，选择已交回桌面端")
            return 200, {"ok": True, "decision": "allow", "status": "offline", "handoff_desktop": True}

        used_bot_id = _bot_resolve_live_id(self._wecom_bot, target_bot_id, allow_primary_fallback=True, cfg=cfg)
        is_group_q = _is_group_chat_target(target_chatid, cfg=cfg, route_info=route_info)
        initiator_uid = str(payload.get("initiator_userid") or route_info.get("sender_userid") or "").strip()
        allow_group_collab = bool(payload.get("allow_group_collab", False))
        try:
            raw_to = int(payload.get("timeout_sec") or cfg.get("ask_question_sync_timeout_sec", 300))
        except (TypeError, ValueError):
            raw_to = int(cfg.get("ask_question_sync_timeout_sec", 300))
        total_timeout_sec = max(15, min(1800, raw_to))
        privacy_mode = bool(cfg.get("privacy_mode", False))
        include_ws = (not privacy_mode) and bool(cfg.get("include_workspace", True))
        ws_display = ws_name if include_ws else ""
        sid = conv_id[:8] if conv_id else ""
        sid_tag = f" (#{sid})" if sid else ""
        total_q = len(questions)
        overall_deadline = time.monotonic() + float(total_timeout_sec)

        collected: list[tuple[dict[str, Any], dict[str, Any]]] = []
        last_responder = ""

        for q_idx, q_item in enumerate(questions, 1):
            remaining_sec = int(overall_deadline - time.monotonic())
            if remaining_sec < 5:
                append_log(f"[AskQuestionSync] 多题同步总超时（第 {q_idx}/{total_q} 题前），已交回桌面端")
                return 200, {"ok": True, "decision": "allow", "status": "timeout", "handoff_desktop": True}
            step_timeout = max(15, remaining_sec) if q_idx == 1 else max(5, remaining_sec)

            q_text = str(q_item.get("question") or "").strip()
            q_header = str(q_item.get("header") or "").strip()
            q_options = list(q_item.get("options") or [])
            q_multi = bool(q_item.get("multi_select", False)) and len(q_options) >= 2
            step_title = (
                f"{q_header} ({q_idx}/{total_q})"
                if (q_header and total_q > 1)
                else (q_header or (f"对话需要你做选择 ({q_idx}/{total_q})" if total_q > 1 else "对话需要你做选择"))
            )
            step_context = conv_title if conv_title else ""

            ask_kwargs: dict[str, Any] = {
                "question": q_text,
                "title": step_title,
                "context": step_context,
                "options": q_options,
                "allow_free_text": True,
                "chatid": target_chatid,
                "conv_id": conv_id,
                "workspace_name": ws_name,
                "bot_id": used_bot_id,
                "timeout_sec": step_timeout,
                "privacy_mode": privacy_mode,
                "multi_select": q_multi,
                "source_kind": "ask_question_sync",
                "initiator_userid": initiator_uid,
                "chat_type": "group" if is_group_q else "single",
                "is_group": is_group_q,
                "allow_group_collab": allow_group_collab,
            }
            try:
                ask_params = inspect.signature(self._gate.create_ask).parameters
                has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in ask_params.values())
                if not has_varkw:
                    ask_kwargs = {k: v for k, v in ask_kwargs.items() if k in ask_params}
            except (TypeError, ValueError):
                pass
            pending = self._gate.create_ask(**ask_kwargs)
            self._post_ui(self._refresh_tasks_panel)

            group_hint = (
                (
                    f"（群内授权成员可答，请点卡片、引用或带 #{pending.req_id} 作答）"
                    if allow_group_collab
                    else f"（群内请点卡片、引用本消息或带 #{pending.req_id} 作答）"
                )
                if is_group_q
                else ""
            )

            if privacy_mode:
                md_lines = [
                    f"💬 **对话需要你做选择** · `{pending.req_id}`{sid_tag}",
                    "🔒 当前已开启隐私模式，项目名称与问题选项已隐藏。",
                    f"👉 请点击下方卡片「查看提问内容」，或回复 `查看 {pending.req_id}` 展开选择（{step_timeout}秒超时将自动转回电脑端，回复「转回电脑端」立即交回桌面）。{group_hint}",
                ]
            else:
                ws_tag = f" · 📁{ws_display}" if ws_display else ""
                md_lines = [f"💬 **{step_title}**{ws_tag}{sid_tag} · `{pending.req_id}`"]
                if step_context:
                    md_lines.append(f"> 对话：{step_context}")
                md_lines.append(f"\n{q_text}")
                if q_options:
                    md_lines.append("")
                    for o_idx, opt in enumerate(q_options, 1):
                        md_lines.append(f"{o_idx}. {opt}")
                use_vote_now = (
                    bool(cfg.get("wecom_bot_interactive_cards", True))
                    and bool(cfg.get("wecom_bot_advanced_cards", True))
                    and len(q_options) >= 2
                    and (q_multi or len(q_options) > 5)
                )
                multi_ex = format_multi_select_example(len(q_options))
                if q_multi and q_options:
                    if use_vote_now:
                        hint = (
                            f"👉 请在下方多选卡片中勾选后提交，或回复逗号分隔序号（如 `{multi_ex}`）/ 自定义文字；"
                            f"回复「转回电脑端」或 {step_timeout}秒超时后将自动在桌面弹窗显示"
                        )
                    else:
                        hint = (
                            f"👉 请回复逗号分隔序号（如 `{multi_ex}`）或自定义文字；"
                            f"回复「转回电脑端」或 {step_timeout}秒超时后将自动在桌面弹窗显示"
                        )
                elif q_options:
                    if use_vote_now:
                        hint = (
                            f"👉 请在下方单选卡片中勾选后提交，或直接回复序号 1~{len(q_options)} / 自定义文字；"
                            f"回复「转回电脑端」或 {step_timeout}秒超时后将自动在桌面弹窗显示"
                        )
                    else:
                        hint = (
                            f"👉 点击下方卡片选项，或直接回复序号 1~{len(q_options)} / 自定义文字或语音；"
                            f"点「转回电脑端」或 {step_timeout}秒超时后将自动在桌面弹窗显示"
                        )
                else:
                    hint = (
                        f"👉 请直接回复文字或语音作答；"
                        f"回复「转回电脑端」或 {step_timeout}秒超时后将自动在桌面弹窗显示"
                    )
                if group_hint:
                    hint = f"{hint}{group_hint}"
                md_lines.append(f"\n{hint}")

            delivery_unconfirmed = False
            try:
                md_sent, md_detail, actual_bid, md_res = _bot_send_proactive_with_outcome(
                    self._wecom_bot,
                    "\n".join(md_lines),
                    chatid_override=target_chatid,
                    conv_id=conv_id,
                    bot_id=used_bot_id,
                    allow_primary_fallback=True,
                )
                md_unconfirmed = (not md_sent) and _is_unconfirmed_delivery(md_detail, md_res)
                md_accepted = bool(md_sent or md_unconfirmed)
                if md_accepted and actual_bid and actual_bid != used_bot_id:
                    used_bot_id = actual_bid
                    self._gate.update_ask_bot_id(pending.req_id, used_bot_id)

                card_sent = False
                card_unconfirmed = False
                card_detail = ""
                card_res: dict[str, Any] | None = None
                should_send_card = bool(cfg.get("wecom_bot_interactive_cards", True)) and (
                    bool(q_options) or privacy_mode
                )
                if should_send_card and hasattr(self._wecom_bot, "send_template_card"):
                    actual_card_bid = ""
                    want_vote = (
                        (not privacy_mode)
                        and bool(cfg.get("wecom_bot_advanced_cards", True))
                        and len(q_options) >= 2
                        and (q_multi or len(q_options) > 5)
                    )
                    use_compact_choice = (
                        (not privacy_mode)
                        and (not q_multi)
                        and (1 <= len(q_options) <= 5)
                    )
                    if want_vote:
                        vote_card = build_ask_vote_card(
                            pending.req_id,
                            q_text,
                            q_options,
                            title=f"💬 {step_title}",
                            workspace_name=ws_display,
                            conv_title=conv_title,
                            timeout_sec=step_timeout,
                            remaining_sec=step_timeout,
                            allow_free_text=True,
                            multi_select=q_multi,
                            privacy_mode=False,
                            include_workspace=include_ws,
                        )
                        pending.card_task_id = str(vote_card.get("task_id") or "")
                        try:
                            card_sent, vote_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                                self._wecom_bot,
                                vote_card,
                                chatid_override=target_chatid,
                                bot_id=used_bot_id,
                                allow_primary_fallback=True,
                                allow_auto_fallback=False,
                            )
                        except Exception as vote_exc:
                            card_sent, vote_detail, actual_card_bid, card_res = False, str(vote_exc), "", None
                        card_detail = vote_detail
                        if (not card_sent) and _is_unconfirmed_delivery(vote_detail, card_res):
                            card_unconfirmed = True
                        elif not card_sent:
                            fallback_card = build_ask_user_card(
                                pending.req_id,
                                q_text,
                                q_options,
                                title=f"💬 {step_title}",
                                workspace_name=ws_display,
                                timeout_sec=step_timeout,
                                allow_free_text=True,
                                privacy_mode=privacy_mode,
                                include_workspace=include_ws,
                                cancel_text="转回电脑端",
                                multi_select=q_multi,
                                is_group=is_group_q,
                                allow_group_collab=allow_group_collab,
                            )
                            pending.card_task_id = str(fallback_card.get("task_id") or "")
                            card_sent, card_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                                self._wecom_bot,
                                fallback_card,
                                chatid_override=target_chatid,
                                bot_id=used_bot_id,
                                allow_primary_fallback=True,
                            )
                            card_unconfirmed = (not card_sent) and _is_unconfirmed_delivery(card_detail, card_res)
                    elif use_compact_choice:
                        card = build_compact_waiting_choice_card(
                            workspace_name=ws_display,
                            conv_id=conv_id,
                            conv_title=conv_title,
                            question=q_text,
                            options=q_options,
                            req_id=pending.req_id,
                            remaining_sec=step_timeout,
                            multi_select=q_multi,
                            privacy_mode=False,
                            is_group=is_group_q,
                            allow_group_collab=allow_group_collab,
                        )
                        pending.card_task_id = str(card.get("task_id") or "")
                        card_sent, card_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                            self._wecom_bot,
                            card,
                            chatid_override=target_chatid,
                            bot_id=used_bot_id,
                            allow_primary_fallback=True,
                        )
                        card_unconfirmed = (not card_sent) and _is_unconfirmed_delivery(card_detail, card_res)
                    else:
                        card = build_ask_user_card(
                            pending.req_id,
                            q_text,
                            q_options,
                            title=f"💬 {step_title}",
                            workspace_name=ws_display,
                            timeout_sec=step_timeout,
                            allow_free_text=True,
                            privacy_mode=privacy_mode,
                            include_workspace=include_ws,
                            cancel_text="转回电脑端",
                            multi_select=q_multi,
                            is_group=is_group_q,
                            allow_group_collab=allow_group_collab,
                        )
                        pending.card_task_id = str(card.get("task_id") or "")
                        card_sent, card_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                            self._wecom_bot,
                            card,
                            chatid_override=target_chatid,
                            bot_id=used_bot_id,
                            allow_primary_fallback=True,
                        )
                        card_unconfirmed = (not card_sent) and _is_unconfirmed_delivery(card_detail, card_res)
                    card_accepted = bool(card_sent or card_unconfirmed)
                    if card_accepted and actual_card_bid and actual_card_bid != used_bot_id:
                        used_bot_id = actual_card_bid
                        self._gate.update_ask_bot_id(pending.req_id, used_bot_id)
                else:
                    card_accepted = False

                if not md_accepted and not card_accepted:
                    if self._gate.cancel_ask(pending.req_id, status="error"):
                        self._post_ui(self._refresh_tasks_panel)
                        append_log(f"[AskQuestionSync] 发送选择卡片失败({md_detail or card_detail})，已交回桌面端")
                        return 200, {
                            "ok": True,
                            "decision": "allow",
                            "status": "send_error",
                            "handoff_desktop": True,
                        }

                delivery_unconfirmed = (not md_sent and not card_sent) and (md_unconfirmed or card_unconfirmed)
                if cfg.get("show_tray_balloon", True) and getattr(self, "_tray", None):
                    if privacy_mode:
                        self._tray.show_balloon(
                            "💬 对话需要你做选择（已同步企微）",
                            f"隐私模式已隐藏详情（{pending.req_id}）",
                        )
                    else:
                        head_b = f"{ws_display} · {step_title}" if ws_display else step_title
                        self._tray.show_balloon(
                            "💬 对话需要你做选择（已同步企微）",
                            f"{head_b}\n{q_text[:90]}",
                        )
                self._post_ui(
                    lambda t=("隐私选择" if privacy_mode else step_title): self.lbl_footer.configure(
                        text=f"对话选择已同步企微，等待回复：{t}..."
                    )
                )

                wait_res = self._gate.wait_ask(pending, timeout_sec=step_timeout)
            except Exception as exc:
                self._gate.cancel_ask(pending.req_id, status="error")
                self._post_ui(self._refresh_tasks_panel)
                append_log(f"[AskQuestionSync] 同步选择异常，已交回桌面端: {exc}")
                return 200, {"ok": True, "decision": "allow", "status": "error", "handoff_desktop": True}

            st = str(wait_res.get("status") or "timeout")
            if st != "answered":
                if st == "timeout" and not delivery_unconfirmed:
                    try:
                        to_msg = (
                            f"⏱️ 对话选择已超时（`{pending.req_id}`），已自动转回电脑端等待选择。"
                            if privacy_mode
                            else f"⏱️ 对话选择已超时（`{pending.req_id}`）：**{step_title}**，已自动转回电脑端显示选择弹窗。"
                        )
                        _bot_send_proactive(
                            self._wecom_bot,
                            to_msg,
                            chatid_override=target_chatid,
                            conv_id=conv_id,
                            bot_id=used_bot_id,
                            allow_primary_fallback=True,
                        )
                    except Exception:
                        pass
                hist_st = "跳过" if st in ("cancelled", "shutdown") else ("未确认" if delivery_unconfirmed else "失败")
                hist_det = (
                    "已转回电脑端选择"
                    if st == "cancelled"
                    else (f"等待企微选择超时（已转回电脑端）" if st == "timeout" else str(wait_res.get("error") or st))
                )
                add_history_entry(
                    {
                        "event_name": "AskQuestionSync",
                        "status": hist_st,
                        "channel": "企业微信长连接",
                        "workspace": "隐私保护" if privacy_mode else ws_name,
                        "summary": f"隐私选择 ({pending.req_id})" if privacy_mode else f"{step_title} · {q_text[:36]}",
                        "detail": hist_det,
                        "title": "对话选择同步（转回电脑端）",
                        "message": (
                            f"请求ID：{pending.req_id}\n状态：{st}\n说明：{hist_det}（隐私模式已隐藏详情）"
                            if privacy_mode
                            else f"请求ID：{pending.req_id}\n问题：{q_text}\n状态：{st}\n说明：{hist_det}"
                        ),
                        "resend_message": "",
                        "target_chatid": target_chatid,
                        "source_chatid": target_chatid,
                        "sender_userid": str(wait_res.get("responder_userid") or ""),
                        "bot_id": used_bot_id,
                        "conversation_id": conv_id,
                        "remaining_chunks": [],
                        "pending_retry": False,
                    }
                )
                self._post_ui(self._reload_history_table)
                self._post_ui(self._refresh_tasks_panel)
                self._post_ui(lambda d=hist_det: self.lbl_footer.configure(text=f"对话选择同步结束：{d}"))
                return 200, {
                    "ok": True,
                    "decision": "allow",
                    "status": st,
                    "handoff_desktop": True,
                    "request_id": pending.req_id,
                }

            collected.append((q_item, wait_res))
            if wait_res.get("responder_userid"):
                last_responder = str(wait_res.get("responder_userid") or "")

        # All questions answered on WeCom -> inject user's exact selection back into the conversation in-place!
        answers_summary: list[dict[str, Any]] = []
        for qi, (q_obj, ans_res) in enumerate(collected, 1):
            q_one = " ".join(str(q_obj.get("question") or "").split())[:140]
            ans_txt = str(ans_res.get("answer") or "").strip()
            rmode = str(ans_res.get("reply_mode") or "")
            answers_summary.append(
                {
                    "question": q_one,
                    "answer": ans_txt,
                    "selected_index": ans_res.get("selected_index"),
                    "selected_indices": list(ans_res.get("selected_indices") or []),
                    "reply_mode": rmode,
                }
            )
        ok_fit, final_reason = format_ask_question_sync_reason(
            answers_summary,
            max_chars=ASK_QUESTION_SYNC_MAX_REASON_CHARS,
        )
        if not ok_fit:
            overflow_notice = (
                f"⚠️ 本次多题回复总长度超过电脑端同步上限（{ASK_QUESTION_SYNC_MAX_REASON_CHARS} 字），"
                "为避免遗漏答案，已转回电脑端弹窗继续确认。"
            )
            try:
                _bot_send_proactive(
                    self._wecom_bot,
                    overflow_notice,
                    chatid_override=target_chatid,
                    conv_id=conv_id,
                    bot_id=used_bot_id,
                    allow_primary_fallback=True,
                )
            except Exception:
                pass
            overflow_detail = "回复超长已转回电脑端，未截断"
            add_history_entry(
                {
                    "event_name": "AskQuestionSync",
                    "status": "转回电脑",
                    "channel": "企业微信长连接",
                    "workspace": "隐私保护" if privacy_mode else ws_name,
                    "summary": (
                        f"隐私选择超长已转回电脑 ({total_q}题)"
                        if privacy_mode
                        else f"回复超长已转回电脑端 ({total_q}题)"
                    ),
                    "detail": overflow_detail,
                    "title": "对话选择同步（转回电脑端）",
                    "message": (
                        f"{overflow_notice}（隐私模式已隐藏问题与回答）"
                        if privacy_mode
                        else overflow_notice
                    ),
                    "resend_message": "",
                    "target_chatid": target_chatid,
                    "source_chatid": target_chatid,
                    "sender_userid": last_responder,
                    "bot_id": used_bot_id,
                    "conversation_id": conv_id,
                    "remaining_chunks": [],
                    "pending_retry": False,
                }
            )
            self._post_ui(self._reload_history_table)
            self._post_ui(self._refresh_tasks_panel)
            self._post_ui(lambda d=overflow_detail: self.lbl_footer.configure(text=f"对话选择同步结束：{d}"))
            append_log(
                f"[AskQuestionSync] 多题回复总长度超过 {ASK_QUESTION_SYNC_MAX_REASON_CHARS} 字上限，已转回电脑端避免截断"
            )
            return 200, {
                "ok": True,
                "decision": "allow",
                "status": "reason_too_long",
                "handoff_desktop": True,
                "answers": answers_summary,
            }

        first_ans_preview = str(collected[0][1].get("answer") or "")[:40]
        hist_detail = f"已在企业微信完成 {total_q} 项选择并回传原对话"

        add_history_entry(
            {
                "event_name": "AskQuestionSync",
                "status": "成功",
                "channel": "企业微信长连接",
                "workspace": "隐私保护" if privacy_mode else ws_name,
                "summary": (
                    f"隐私选择已完成 ({total_q}题)"
                    if privacy_mode
                    else f"企微已选：{first_ans_preview}" + (f" 等{total_q}题" if total_q > 1 else "")
                ),
                "detail": hist_detail,
                "title": "对话选择同步（隐私模式）" if privacy_mode else f"对话选择同步 · {ws_display or ws_name}",
                "message": (
                    f"已完成 {total_q} 项选择并回传原对话（隐私模式已隐藏问题与选项）"
                    if privacy_mode
                    else final_reason
                ),
                "resend_message": "",
                "target_chatid": target_chatid,
                "source_chatid": target_chatid,
                "sender_userid": last_responder,
                "bot_id": used_bot_id,
                "conversation_id": conv_id,
                "remaining_chunks": [],
                "pending_retry": False,
            }
        )
        self._post_ui(self._reload_history_table)
        self._post_ui(self._refresh_tasks_panel)
        self._post_ui(lambda d=hist_detail: self.lbl_footer.configure(text=f"对话选择同步完成：{d}"))

        return 200, {
            "ok": True,
            "decision": "deny",
            "status": "answered",
            "answers": answers_summary,
            "reason": final_reason,
        }

    def _handle_bridge_ask(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Send an active Agent-to-user question to WeCom and block until answered, cancelled, or timed out."""
        cfg = load_config()
        if not cfg.get("wecom_ask_enabled", True):
            return 403, {"ok": False, "status": "disabled", "error": "电脑端已关闭 Agent 主动去企微提问 (/ask) 功能"}
        if not cfg.get("remote_control_enabled", True):
            return 403, {"ok": False, "status": "paused", "error": "电脑端已暂停企业微信远程控制，已拒绝主动提问 (/ask)"}

        dnd_ask = evaluate_dnd_policy(cfg, event={"event_name": "WeComAsk"}, is_urgent=True)
        if dnd_ask.get("suppressed"):
            return 409, {
                "ok": False,
                "status": "dnd",
                "error": str(dnd_ask.get("reason") or "当前处于临时免打扰且已关闭紧急穿透"),
            }

        conv_id = str(payload.get("conversation_id") or "").strip()
        explicit_chat = str(payload.get("chatid") or "").strip()
        ok_rcpt, rcpt_code, rcpt_err = _validate_bridge_recipient_target(
            cfg,
            explicit_chat,
            conv_id,
            log_tag="WeComAsk",
            action_label="发送主动提问 (/ask)",
        )
        if not ok_rcpt:
            return rcpt_code, rcpt_err

        question = str(payload.get("question") or "").strip()
        if not question:
            return 400, {"ok": False, "status": "error", "error": "缺少提问内容参数 question"}
        if len(question) > 3000:
            question = question[:3000] + "…"

        title = str(payload.get("title") or "").strip() or "Agent 向你提问"
        context = str(payload.get("context") or "").strip()[:1200]
        raw_opts = payload.get("options")
        options: list[str] = []
        if isinstance(raw_opts, list):
            for o in raw_opts:
                s = str(o or "").strip()
                if s:
                    options.append(s[:160])
        allow_free_text = bool(payload.get("allow_free_text", True))
        if (not allow_free_text) and (not options):
            return 400, {"ok": False, "status": "error", "error": "allow_free_text=false 时必须至少提供一个选项"}
        multi_select = bool(payload.get("multi_select", False))
        if multi_select and len(options) < 2:
            return 400, {"ok": False, "status": "error", "error": "multi_select=true 时至少需要提供 2 个选项"}

        raw_timeout = payload.get("timeout_sec")
        if raw_timeout is None:
            timeout_sec = int(cfg.get("wecom_ask_default_timeout_sec", 300))
        else:
            try:
                timeout_sec = int(raw_timeout)
            except (TypeError, ValueError):
                return 400, {"ok": False, "status": "error", "error": "timeout_sec 必须是整数"}
        timeout_sec = max(15, min(1800, timeout_sec))

        explicit_ask_bot = str(payload.get("bot_id") or "").strip()
        ask_ws_path = str(payload.get("workspace_path") or "").strip()
        ws_name = str(payload.get("workspace_name") or "").strip()
        if not ws_name and conv_id:
            meta = get_conversation_meta(conv_id) or {}
            ws_name = str(meta.get("project_name") or "").strip()

        ask_route = resolve_notification_route(
            {
                "conversation_id": conv_id,
                "workspace_path": ask_ws_path,
                "workspace_name": ws_name,
            },
            cfg,
            explicit_target=explicit_chat,
            explicit_bot_id=explicit_ask_bot,
        )
        if not ask_route.get("valid", True):
            return 400, {
                "ok": False,
                "status": "error",
                "error": str(ask_route.get("error") or f"指定的机器人无效：{explicit_ask_bot}"),
            }
        target_chatid = str(ask_route.get("chatid") or "").strip()
        target_bot_id = str(ask_route.get("bot_id") or "").strip()
        allow_fb_ask = not bool(explicit_ask_bot)

        if not _bot_is_connected(self._wecom_bot, target_bot_id, allow_primary_fallback=allow_fb_ask, cfg=cfg):
            err_off = (
                f"指定的机器人「{ask_route.get('bot_name') or target_bot_id}」长连接未在线，请先在推送助手中连接后再试"
                if explicit_ask_bot
                else "企业微信智能机器人长连接未在线，请先在推送助手中连接企业微信"
            )
            return 503, {"ok": False, "status": "offline", "error": err_off}

        if not target_chatid:
            return 400, {"ok": False, "status": "error", "error": "尚未绑定企业微信接收人（请先完成配对并绑定默认收件人）"}

        used_bot_id = _bot_resolve_live_id(
            self._wecom_bot,
            target_bot_id,
            allow_primary_fallback=allow_fb_ask,
            cfg=cfg,
        )
        route_info = (
            get_conversation_route(conv_id)
            if conv_id
            else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
        )
        is_group_q = _is_group_chat_target(target_chatid, cfg=cfg, route_info=route_info)
        initiator_uid = str(payload.get("initiator_userid") or route_info.get("sender_userid") or "").strip()
        allow_group_collab = bool(payload.get("allow_group_collab", False))
        privacy_mode = bool(cfg.get("privacy_mode", False))
        include_ws = (not privacy_mode) and bool(cfg.get("include_workspace", True))
        ws_display = ws_name if include_ws else ""

        ask_kwargs: dict[str, Any] = {
            "question": question,
            "title": title,
            "context": context,
            "options": options,
            "allow_free_text": allow_free_text,
            "chatid": target_chatid,
            "conv_id": conv_id,
            "workspace_name": ws_name,
            "bot_id": used_bot_id,
            "timeout_sec": timeout_sec,
            "privacy_mode": privacy_mode,
            "multi_select": multi_select,
            "initiator_userid": initiator_uid,
            "chat_type": "group" if is_group_q else "single",
            "is_group": is_group_q,
            "allow_group_collab": allow_group_collab,
        }
        try:
            ask_params = inspect.signature(self._gate.create_ask).parameters
            has_ask_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in ask_params.values())
            if not has_ask_varkw:
                ask_kwargs = {k: v for k, v in ask_kwargs.items() if k in ask_params}
        except (TypeError, ValueError):
            pass
        pending = self._gate.create_ask(**ask_kwargs)
        self._post_ui(self._refresh_tasks_panel)

        sid = conv_id[:8] if conv_id else ""
        sid_tag = f" (#{sid})" if sid else ""
        group_hint = (
            (
                f"（群内授权成员可答，请点卡片、引用或带 #{pending.req_id} 作答）"
                if allow_group_collab
                else f"（群内请点卡片、引用本消息或带 #{pending.req_id} 作答）"
            )
            if is_group_q
            else ""
        )
        if privacy_mode:
            # P1 #8: Privacy mode sends a no-content alert; user explicitly taps card or replies '查看 <req_id>'
            md_lines = [
                f"❓ **Agent 有一条新提问** · `{pending.req_id}`{sid_tag}",
                "🔒 当前已开启隐私模式，项目名称、背景上下文和问题正文已隐藏。",
                f"👉 请点击下方卡片「查看提问内容」，或回复 `查看 {pending.req_id}` 展开并作答（{timeout_sec}秒超时，回复「取消提问」放弃）。{group_hint}",
            ]
        else:
            ws_tag = f" · 📁{ws_display}" if ws_display else ""
            md_lines = [f"❓ **{title}**{ws_tag}{sid_tag} · `{pending.req_id}`"]
            if context:
                md_lines.append(f"> {context}")
            md_lines.append(f"\n{question}")
            if options:
                md_lines.append("")
                for idx, opt in enumerate(options, 1):
                    md_lines.append(f"{idx}. {opt}")
            multi_ex = format_multi_select_example(len(options))
            if multi_select and options:
                will_use_vote_card = bool(cfg.get("wecom_bot_interactive_cards", True)) and bool(
                    cfg.get("wecom_bot_advanced_cards", True)
                )
                if will_use_vote_card:
                    if allow_free_text:
                        hint = f"👉 请在下方多选复选框卡片中勾选后提交，或回复逗号分隔序号（如 `{multi_ex}`）/ 自定义文字（多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
                    else:
                        hint = f"👉 请在下方多选复选框卡片中勾选后提交，或回复逗号分隔序号（如 `{multi_ex}`，范围 1~{len(options)}，多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
                else:
                    if allow_free_text:
                        hint = f"👉 请回复逗号分隔序号（如 `{multi_ex}`）或自定义文字（多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
                    else:
                        hint = f"👉 请回复逗号分隔序号（如 `{multi_ex}`，范围 1~{len(options)}，多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
            elif options and allow_free_text:
                hint = f"👉 点击下方卡片选项，或直接回复序号 / 文字 / 语音（多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
            elif options:
                hint = f"👉 请点击下方卡片选项或回复序号 1~{len(options)}（多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
            else:
                hint = f"👉 请直接发送文字或语音回复该问题（多任务时带 `#{pending.req_id}`，{timeout_sec}秒超时，回复「取消提问」放弃）"
            if group_hint:
                hint = f"{hint}{group_hint}"
            md_lines.append(f"\n{hint}")

        delivery_unconfirmed = False
        try:
            md_sent, md_detail, actual_ask_bid, md_res = _bot_send_proactive_with_outcome(
                self._wecom_bot,
                "\n".join(md_lines),
                chatid_override=target_chatid,
                conv_id=conv_id,
                bot_id=used_bot_id,
                allow_primary_fallback=allow_fb_ask,
            )
            md_unconfirmed = (not md_sent) and _is_unconfirmed_delivery(md_detail, md_res)
            md_accepted = bool(md_sent or md_unconfirmed)
            if md_accepted and actual_ask_bid and actual_ask_bid != used_bot_id:
                used_bot_id = actual_ask_bid
                self._gate.update_ask_bot_id(pending.req_id, used_bot_id)

            card_sent = False
            card_unconfirmed = False
            card_detail = ""
            card_res: dict[str, Any] | None = None
            should_send_card = bool(cfg.get("wecom_bot_interactive_cards", True)) and (bool(options) or privacy_mode)
            if should_send_card and hasattr(self._wecom_bot, "send_template_card"):
                actual_card_bid = ""
                if multi_select and (not privacy_mode) and bool(cfg.get("wecom_bot_advanced_cards", True)):
                    vote_card = build_ask_vote_card(
                        pending.req_id,
                        question,
                        options,
                        title=title,
                        workspace_name=ws_display,
                        timeout_sec=timeout_sec,
                        allow_free_text=allow_free_text,
                        multi_select=True,
                        privacy_mode=False,
                        include_workspace=include_ws,
                    )
                    pending.card_task_id = str(vote_card.get("task_id") or "")
                    try:
                        card_sent, vote_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                            self._wecom_bot,
                            vote_card,
                            chatid_override=target_chatid,
                            bot_id=used_bot_id,
                            allow_primary_fallback=allow_fb_ask,
                            allow_auto_fallback=False,
                        )
                    except Exception as vote_exc:
                        card_sent, vote_detail, actual_card_bid, card_res = False, str(vote_exc), "", None
                    card_detail = vote_detail
                    if (not card_sent) and _is_unconfirmed_delivery(vote_detail, card_res):
                        card_unconfirmed = True
                        append_log(
                            f"[WeComAsk] 多选投票卡片已发出但回执未确认，保留原卡片避免重复发送: {vote_detail}"
                        )
                    elif not card_sent:
                        append_log(
                            f"[WeComAsk] 多选投票卡片发送失败，自动回退为按钮卡片: {vote_detail}"
                        )
                        fallback_card = build_ask_user_card(
                            pending.req_id,
                            question,
                            options,
                            title=title,
                            workspace_name=ws_display,
                            timeout_sec=timeout_sec,
                            allow_free_text=allow_free_text,
                            privacy_mode=privacy_mode,
                            include_workspace=include_ws,
                            multi_select=multi_select,
                            is_group=is_group_q,
                            allow_group_collab=allow_group_collab,
                        )
                        pending.card_task_id = str(fallback_card.get("task_id") or "")
                        card_sent, card_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                            self._wecom_bot,
                            fallback_card,
                            chatid_override=target_chatid,
                            bot_id=used_bot_id,
                            allow_primary_fallback=allow_fb_ask,
                        )
                        card_unconfirmed = (not card_sent) and _is_unconfirmed_delivery(card_detail, card_res)
                else:
                    card = build_ask_user_card(
                        pending.req_id,
                        question,
                        options,
                        title=title,
                        workspace_name=ws_display,
                        timeout_sec=timeout_sec,
                        allow_free_text=allow_free_text,
                        privacy_mode=privacy_mode,
                        include_workspace=include_ws,
                        multi_select=multi_select,
                        is_group=is_group_q,
                        allow_group_collab=allow_group_collab,
                    )
                    pending.card_task_id = str(card.get("task_id") or "")
                    card_sent, card_detail, actual_card_bid, card_res = _bot_send_template_card_with_outcome(
                        self._wecom_bot,
                        card,
                        chatid_override=target_chatid,
                        bot_id=used_bot_id,
                        allow_primary_fallback=allow_fb_ask,
                    )
                    card_unconfirmed = (not card_sent) and _is_unconfirmed_delivery(card_detail, card_res)
                card_accepted = bool(card_sent or card_unconfirmed)
                if card_accepted and actual_card_bid and actual_card_bid != used_bot_id:
                    used_bot_id = actual_card_bid
                    self._gate.update_ask_bot_id(pending.req_id, used_bot_id)
            else:
                card_accepted = False

            if not md_accepted and not card_accepted:
                # P1 #7: Only cancel/error if the ask wasn't already answered concurrently
                if self._gate.cancel_ask(pending.req_id, status="error"):
                    self._post_ui(self._refresh_tasks_panel)
                    err_det = md_detail or card_detail or "发送失败"
                    return 502, {"ok": False, "status": "error", "error": f"向企业微信发送提问失败：{err_det}"}

            delivery_unconfirmed = (not md_sent and not card_sent) and (md_unconfirmed or card_unconfirmed)
            if delivery_unconfirmed:
                append_log(
                    f"[WeComAsk] 提问已发出但企微回执未确认，继续等待用户回复至超时 ({pending.req_id}): {md_detail or card_detail}"
                )

            if cfg.get("show_tray_balloon", True) and getattr(self, "_tray", None):
                if privacy_mode:
                    self._tray.show_balloon(
                        "❓ Agent 正在企业微信向你提问",
                        f"隐私模式已隐藏提问内容（请求 {pending.req_id}）",
                    )
                else:
                    self._tray.show_balloon(
                        "❓ Agent 正在企业微信向你提问",
                        f"{title}\n{question[:90]}",
                    )
            ask_footer_t = "隐私提问" if privacy_mode else title
            if delivery_unconfirmed:
                self._post_ui(
                    lambda t=ask_footer_t: self.lbl_footer.configure(
                        text=f"主动提问 [已发出待核对（未确认）]：等待企业微信回复 {t}..."
                    )
                )
            else:
                self._post_ui(
                    lambda t=ask_footer_t: self.lbl_footer.configure(
                        text=f"正在等待企业微信回复提问：{t}..."
                    )
                )

            # P1 #7: Pass PendingAsk object directly so instant mobile replies never return status='missing'
            wait_res = self._gate.wait_ask(pending, timeout_sec=timeout_sec)
        except Exception as exc:
            self._gate.cancel_ask(pending.req_id, status="error")
            self._post_ui(self._refresh_tasks_panel)
            append_log(f"[WeComAsk] 主动提问流程异常: {exc}")
            return 500, {"ok": False, "status": "error", "error": f"企业微信主动提问异常：{exc}"}
        st = str(wait_res.get("status") or "timeout")
        if st == "timeout" and not delivery_unconfirmed:
            try:
                to_msg = (
                    f"⏱️ 提问已超时关闭（`{pending.req_id}`，{timeout_sec} 秒未回复）"
                    if privacy_mode
                    else f"⏱️ 提问已超时关闭（`{pending.req_id}`，{timeout_sec} 秒未回复）：**{title}**"
                )
                _bot_send_proactive(
                    self._wecom_bot,
                    to_msg,
                    chatid_override=target_chatid,
                    conv_id=conv_id,
                    bot_id=used_bot_id,
                    allow_primary_fallback=allow_fb_ask,
                )
            except Exception:
                pass
        elif st == "timeout" and delivery_unconfirmed:
            append_log(f"[WeComAsk] 原提问回执未确认且等待超时 ({pending.req_id})，跳过超时关闭推送")

        if st == "answered":
            hist_status = "成功"
            hist_detail = f"已收到回复（{wait_res.get('reply_mode') or 'text'}）"
        elif st in ("cancelled", "shutdown"):
            hist_status = "跳过"
            hist_detail = str(wait_res.get("error") or st)
        elif delivery_unconfirmed:
            hist_status = "未确认"
            hist_detail = f"已发出待核对（未确认），等待回复超时（{wait_res.get('error') or st}）"
        else:
            hist_status = "失败"
            hist_detail = str(wait_res.get("error") or st)
        add_history_entry(
            {
                "event_name": "WeComAsk",
                "status": hist_status,
                "channel": "企业微信长连接",
                "workspace": "隐私保护" if privacy_mode else (ws_name or "主动提问"),
                "summary": f"隐私提问 ({pending.req_id})" if privacy_mode else f"{title} · {question[:40]}",
                "detail": hist_detail,
                "title": "Agent 主动提问（隐私模式）" if privacy_mode else f"Agent 主动提问 · {title}",
                "message": (
                    f"提问ID：{pending.req_id}\n状态：{st}\n说明：{hist_detail}（隐私模式已隐藏问题与回答）"
                    if privacy_mode
                    else (
                        f"提问ID：{pending.req_id}\n问题：{question}\n"
                        + (f"选项：{', '.join(options)}\n" if options else "")
                        + f"状态：{st}\n"
                        + (f"回复：{wait_res.get('answer', '')}" if wait_res.get("answer") else f"说明：{hist_detail}")
                    )
                ),
                "resend_message": "",
                "target_chatid": target_chatid,
                "source_chatid": target_chatid,
                "sender_userid": str(wait_res.get("responder_userid") or ""),
                "bot_id": used_bot_id,
                "conversation_id": conv_id,
                "remaining_chunks": [],
                "pending_retry": False,
            }
        )
        self._post_ui(self._reload_history_table)
        self._post_ui(self._refresh_tasks_panel)
        if hist_status == "未确认":
            self._post_ui(lambda d=hist_detail: self.lbl_footer.configure(text=f"主动提问结束 [已发出待核对（未确认）]：{d}"))
        else:
            self._post_ui(lambda d=hist_detail: self.lbl_footer.configure(text=f"主动提问结束：{d}"))

        out_res = dict(wait_res) if isinstance(wait_res, dict) else {}
        out_res["multi_select"] = multi_select
        out_res["selected_indices"] = list(out_res.get("selected_indices") or [])
        http_code = 408 if st == "timeout" else 200
        return http_code, out_res

    def _on_waiting_desktop_resolved(self, conv_id: str) -> None:
        """Forward desktop-resolved waiting conversations to AgyController so stale choice cards invalidate."""
        ctrl = getattr(self, "_shared_ctrl", None)
        fn = getattr(ctrl, "mark_waiting_choices_desktop_answered", None) if ctrl is not None else None
        if callable(fn):
            try:
                fn(conv_id)
            except Exception as exc:
                append_log(f"[WaitingWatcher] 标记桌面端已处理选项快照失败: {exc}")

    def _bind_send_newfile_card_snapshot(
        self,
        card: dict[str, Any] | None,
        event: dict[str, Any],
        *,
        cfg: dict[str, Any],
        bot_id: str,
        chatid: str,
    ) -> None:
        """Persist an immutable file snapshot bound to `card['task_id']` whenever a push card has a `send_newfile` button."""
        if not isinstance(card, dict):
            return
        task_id = str(card.get("task_id") or "").strip()
        if not task_id:
            return
        btns = card.get("button_list")
        if not isinstance(btns, list):
            return
        has_send_newfile = False
        for b in btns:
            if not isinstance(b, dict):
                continue
            bkey = str(b.get("key") or "").strip()
            if bkey.startswith("agy:send_newfile:") or decode_card_action(bkey)[0] == "send_newfile":
                has_send_newfile = True
                break
        if not has_send_newfile:
            return

        single_file = extract_single_sendable_file_entry(
            event.get("produced_files") if isinstance(event, dict) else None
        )
        if single_file is None and isinstance(event, dict):
            single_file = extract_single_sendable_file_entry(event)
        if not isinstance(single_file, dict) or not str(single_file.get("path") or "").strip():
            return

        snap_items: dict[str, dict[str, Any]] = {}
        builder = getattr(agy_controller, "_build_file_snapshot_items", None)
        if callable(builder):
            try:
                snap_items = dict(builder([(1, single_file)]) or {})
            except Exception:
                snap_items = {}
        if not snap_items:
            fpath_fb = str(single_file.get("path") or "").strip()
            fname_fb = str(single_file.get("name") or Path(fpath_fb).name or "文件1").strip()
            snap_items = {
                "1": {
                    "path": fpath_fb,
                    "name": fname_fb,
                    "size_text": str(single_file.get("size_text") or "").strip(),
                    "source": str(single_file.get("source") or "").strip(),
                    "outside_workspace": bool(single_file.get("outside_workspace", False)),
                }
            }
        item1 = snap_items.get("1")
        if isinstance(item1, dict):
            fpath = str(item1.get("path") or "").strip()
            if fpath:
                try:
                    st = os.stat(fpath)
                    item1.setdefault("mtime_ns", int(st.st_mtime_ns))
                    item1.setdefault("size", int(st.st_size))
                    if getattr(st, "st_ino", None) is not None:
                        item1.setdefault("ino", int(st.st_ino))
                    if getattr(st, "st_dev", None) is not None:
                        item1.setdefault("dev", int(st.st_dev))
                    if "sha256" not in item1 and int(st.st_size) <= MAX_WECOM_FILE_BYTES:
                        h = hashlib.sha256()
                        with open(fpath, "rb") as fp:
                            while True:
                                chunk = fp.read(65536)
                                if not chunk:
                                    break
                                h.update(chunk)
                        item1["sha256"] = h.hexdigest()
                except OSError:
                    pass

        clean_chatid = str(chatid or "").strip()
        clean_bot_id = str(bot_id or "").strip()
        eff_chat_key = make_bot_chat_key(clean_chatid, clean_bot_id, cfg) or clean_chatid
        try:
            save_file_card_snapshot(
                task_id,
                snap_items,
                conv_id=str(event.get("conversation_id") or "").strip(),
                cwd=str(event.get("workspace_path") or "").strip(),
                project_id=str(event.get("project_id") or "").strip(),
                chat_key=eff_chat_key,
                bot_id=clean_bot_id,
                chat_id=clean_chatid,
                kind="send_newfile",
            )
        except Exception as exc:
            append_log(f"[SendNewFile] 绑定卡片文件快照失败: {exc}")

    def _waiting_watcher_loop(self) -> None:
        """Background lightweight poller sending reminders when tasks wait in RUN_STATE_WAITING_FOR_USER."""
        while not self._stop_event.wait(5.0):
            try:
                if not self._wecom_bot.get_status()[0]:
                    continue
                cfg = load_config()
                # P1 #9: Do NOT pre-mark notified before delivery succeeds!
                reminders = self._waiting_watcher.poll_once(cfg=cfg, auto_mark_notified=False)
                for rem in reminders:
                    self._send_waiting_reminder(rem, cfg)
            except Exception as exc:
                append_log(f"等待输入巡检异常: {exc}")

    def _send_waiting_reminder(self, rem: dict[str, Any], cfg: dict[str, Any]) -> None:
        dnd_rem = evaluate_dnd_policy(cfg, event={"event_name": "WaitingReminder"}, is_urgent=True)
        if dnd_rem.get("suppressed"):
            append_log(
                f"[WaitingReminder] {dnd_rem.get('reason') or '临时免打扰已关闭紧急穿透，已跳过等待输入提醒'}"
            )
            return
        conv_id = str(rem.get("conversation_id") or "").strip()
        sig = str(rem.get("waiting_sig") or "waiting")
        sid = str(rem.get("short_conv_id") or conv_id[:8]).strip()
        slot = rem.get("conv_slot")
        vis = resolve_visible_event_fields(rem, cfg)
        privacy_mode = bool(vis["privacy_mode"])
        include_ws = bool(vis["include_workspace"])
        include_task = bool(vis["include_task_desc"])
        ws_name = str(vis["workspace_name"] or "").strip()
        conv_title = str(vis["conversation_title"] or "当前对话").strip()
        wait_sec = int(rem.get("waiting_sec") or 15)
        rem_route = resolve_notification_route(rem, cfg)
        target_chatid = str(rem_route.get("chatid") or "").strip()
        target_bot_id = str(rem_route.get("bot_id") or "").strip()
        if not target_chatid:
            if getattr(self, "_waiting_watcher", None):
                self._waiting_watcher.mark_reminder_failed(conv_id, sig, max_retries=3, retry_backoff_sec=20.0)
            return

        slot_tag = f"[{slot}] " if slot else ""
        allow_choice_sync = is_choice_sync_allowed(cfg)
        waiting_choice = rem.get("waiting_choice") if isinstance(rem.get("waiting_choice"), dict) else None
        wc_questions = (
            waiting_choice.get("questions")
            if isinstance(waiting_choice, dict) and isinstance(waiting_choice.get("questions"), list)
            else []
        )
        wc_q0 = wc_questions[0] if (wc_questions and isinstance(wc_questions[0], dict)) else None
        wc_opts = (
            [str(o or "").strip() for o in (wc_q0.get("options") or []) if str(o or "").strip()]
            if isinstance(wc_q0, dict) and isinstance(wc_q0.get("options"), list)
            else []
        )
        has_choice_options = allow_choice_sync and (not privacy_mode) and bool(wc_q0) and bool(wc_opts)

        if privacy_mode:
            msg = (
                f"⏸️ **等待用户输入提醒** · {slot_tag}会话 #{sid}\n"
                f"• 该任务已进入「等待确认」状态约 {wait_sec} 秒，可能需要你介入继续执行。\n"
                f"• 隐私模式已隐藏标题与正文（引用本消息或点下方卡片可查看）"
            )
        elif has_choice_options and wc_q0 is not None:
            ws_part = f"📁{ws_name} " if (include_ws and ws_name) else ""
            q0_text = str(wc_q0.get("question") or "").strip()
            q0_multi = bool(wc_q0.get("multi_select")) and len(wc_opts) >= 2
            wc_kind = str((waiting_choice or {}).get("kind") or "ask_question")
            head_label = "计划等待你确认" if wc_kind == "plan_feedback" else "对话等待你做选择"
            msg_lines = [
                f"💬 **{head_label}** · {slot_tag}{ws_part}(#{sid})",
                f"• 对话：{conv_title}（已等待约 {wait_sec} 秒）",
            ]
            if q0_text:
                msg_lines.append(f"\n{q0_text}")
            msg_lines.append("")
            for o_idx, opt in enumerate(wc_opts, 1):
                msg_lines.append(f"{o_idx}. {opt}")
            if len(wc_questions) > 1:
                msg_lines.append(f"\n> ℹ️ 共检测到 {len(wc_questions)} 个问题，下方先展示第 1 题；也可长按引用本消息一并回复。")
            if q0_multi:
                msg_lines.append(
                    f"\n👉 请在下方多选卡片中勾选提交，或长按引用本消息回复序号（如 `{format_multi_select_example(len(wc_opts))}`）/ 自定义内容"
                )
            else:
                msg_lines.append(
                    "\n👉 点击下方卡片选项直接继续，或长按引用本消息回复序号 / 自定义内容"
                )
            msg = "\n".join(msg_lines)
        else:
            ws_part = f"📁{ws_name} " if (include_ws and ws_name) else ""
            msg = (
                f"⏸️ **等待用户输入提醒** · {slot_tag}{ws_part}(#{sid})\n"
                f"• 对话：{conv_title}\n"
                f"• 已等待约 {wait_sec} 秒未继续，可能正在等待你的确认、审批或回答。\n"
                f"👉 长按引用本消息可直接回复，或点击下方卡片查看最新内容"
            )

        send_res = _bot_send_proactive_detailed(
            self._wecom_bot,
            msg,
            chatid_override=target_chatid,
            conv_id=conv_id,
            bot_id=target_bot_id,
        )
        used_bot_id = str(send_res.get("bot_id") or target_bot_id or "").strip()
        actual_chatid = str(send_res.get("chatid") or target_chatid).strip()
        status_txt = str(send_res.get("status") or ("成功" if send_res.get("ok") else "失败"))
        # P1 #9: Mark watcher state strictly after send outcome (confirmed / unconfirmed / bounded retry on fail)
        watcher = getattr(self, "_waiting_watcher", None)
        if watcher is not None:
            if send_res.get("ok"):
                watcher.mark_reminder_sent(conv_id, sig)
            elif status_txt in ("未确认", "部分成功"):
                watcher.mark_reminder_unconfirmed(conv_id, sig)
            else:
                watcher.mark_reminder_failed(conv_id, sig, max_retries=3, retry_backoff_sec=15.0)

        if send_res.get("ok") and bool(cfg.get("wecom_bot_interactive_cards", True)):
            card: dict[str, Any] | None = None
            if has_choice_options and wc_q0 is not None:
                q0_multi = bool(wc_q0.get("multi_select")) and len(wc_opts) >= 2
                want_vote_card = bool(cfg.get("wecom_bot_advanced_cards", True)) and len(wc_opts) >= 2 and (
                    q0_multi or len(wc_opts) > 5
                )
                if want_vote_card:
                    vote_conv_title = str(
                        rem.get("conversation_title")
                        or rem.get("title")
                        or rem.get("task_desc")
                        or conv_title
                        or ""
                    ).strip()
                    card = build_waiting_choice_vote_card(
                        rem,
                        waiting_sec=wait_sec,
                        conv_title=vote_conv_title,
                        privacy_mode=False,
                        include_workspace=include_ws,
                        include_task_desc=include_task,
                    )
                if card is None:
                    card = build_waiting_choice_card(
                        rem,
                        waiting_sec=wait_sec,
                        privacy_mode=False,
                        include_workspace=include_ws,
                        include_task_desc=include_task,
                    )
                # Cache verbatim option labels & stale-card metadata on shared controller
                ctrl = getattr(self, "_shared_ctrl", None)
                reg_fn = getattr(ctrl, "register_waiting_choice_snapshot", None) if ctrl is not None else None
                if callable(reg_fn) and isinstance(card, dict):
                    try:
                        scope_key = make_bot_chat_key(actual_chatid, used_bot_id, cfg)
                        wc_kind = str((waiting_choice or {}).get("kind") or "ask_question").strip() or "ask_question"
                        raw_step_idx = (waiting_choice or {}).get("step_index")
                        try:
                            wc_step_idx = (
                                -1
                                if isinstance(raw_step_idx, bool) or raw_step_idx is None
                                else int(raw_step_idx)
                            )
                        except (TypeError, ValueError):
                            wc_step_idx = -1
                        q0_question_txt = str(wc_q0.get("question") or "")
                        q_fp = compute_waiting_choice_fingerprint(
                            wc_kind,
                            wc_step_idx,
                            q0_question_txt,
                            wc_opts,
                            q0_multi,
                        )
                        snap_kwargs: dict[str, Any] = {
                            "conv_id": conv_id,
                            "question": q0_question_txt,
                            "options": wc_opts,
                            "multi_select": q0_multi,
                            "chat_key": scope_key,
                            "bot_id": used_bot_id,
                            "waiting_sig": str(rem.get("waiting_sig") or ""),
                            "step_index": wc_step_idx,
                            "choice_kind": wc_kind,
                            "chat_id": actual_chatid,
                            "question_fingerprint": q_fp,
                        }
                        try:
                            reg_params = inspect.signature(reg_fn).parameters
                            has_varkw = any(
                                p.kind == inspect.Parameter.VAR_KEYWORD for p in reg_params.values()
                            )
                            if not has_varkw:
                                snap_kwargs = {k: v for k, v in snap_kwargs.items() if k in reg_params}
                        except (TypeError, ValueError):
                            pass
                        reg_fn(str(card.get("task_id") or ""), **snap_kwargs)
                    except Exception:
                        pass
            else:
                card = build_waiting_reminder_card(
                    rem,
                    waiting_sec=wait_sec,
                    privacy_mode=privacy_mode,
                    include_workspace=include_ws,
                    include_task_desc=include_task,
                )
            if card and hasattr(self._wecom_bot, "send_template_card"):
                try:
                    _bot_send_template_card(
                        self._wecom_bot,
                        card,
                        chatid_override=actual_chatid,
                        bot_id=used_bot_id,
                    )
                except Exception as exc:
                    append_log(f"[WaitingReminder] 附带快捷卡片发送失败: {exc}")

        detail_txt = str(send_res.get("detail") or "")
        add_history_entry(
            {
                "event_name": "WaitingReminder",
                "status": status_txt,
                "channel": "企业微信长连接",
                "workspace": "隐私保护" if privacy_mode else (ws_name or str(rem.get("workspace_name") or "")),
                "summary": f"等待输入({wait_sec}s) · #{sid}" if privacy_mode else f"等待输入({wait_sec}s) · {conv_title[:42]}",
                "detail": detail_txt,
                "title": "等待用户输入提醒" if privacy_mode else (f"等待用户输入提醒 · {ws_name}" if ws_name else "等待用户输入提醒"),
                "message": msg,
                "resend_message": msg,
                "target_chatid": str(send_res.get("chatid") or target_chatid),
                "source_chatid": "",
                "sender_userid": "",
                "bot_id": used_bot_id or self._get_active_bot_id(cfg),
                "conversation_id": conv_id,
                "remaining_chunks": [],
                "pending_retry": False,
            }
        )
        self._post_ui(self._reload_history_table)
        self._post_ui(lambda d=detail_txt, s=status_txt: self.lbl_footer.configure(text=f"等待输入提醒 [{s}]：{d}"))
        if cfg.get("show_tray_balloon", True) and getattr(self, "_tray", None) and send_res.get("ok"):
            if privacy_mode:
                self._tray.show_balloon(
                    "⏸️ Antigravity 等待用户输入",
                    f"会话 #{sid} 已等待约 {wait_sec} 秒（隐私模式已隐藏详情）",
                )
            else:
                b_head = f"{ws_name} · {conv_title[:50]}" if (include_ws and ws_name) else conv_title[:50]
                self._tray.show_balloon(
                    "⏸️ Antigravity 等待用户输入",
                    f"{b_head}\n已等待约 {wait_sec} 秒",
                )

    def _enqueue_from_http(self, pkg: dict[str, Any]) -> None:
        self._last_hook_event_at = datetime.now().strftime("%H:%M:%S")
        self._send_queue.put(pkg)
        self._post_ui(
            lambda: (
                self._refresh_health_sub_label(),
                self.lbl_footer.configure(text="收到来自 Antigravity 的新推送请求，正在处理..."),
            )
        )

    def _ensure_coalescer_lock(self) -> threading.Lock:
        lock = getattr(self, "_coalescer_lock", None)
        if lock is None:
            with _COALESCER_LOCK_INIT:
                lock = getattr(self, "_coalescer_lock", None)
                if lock is None:
                    lock = threading.Lock()
                    self._coalescer_lock = lock
        return lock

    def _is_coalescer_shutting_down(self) -> bool:
        stop_ev = getattr(self, "_stop_event", None)
        return bool(getattr(self, "_coalescer_closed", False)) or bool(
            stop_ev is not None and stop_ev.is_set()
        )

    def _ensure_coalescer(self) -> NotificationBurstCoalescer:
        with self._ensure_coalescer_lock():
            coal = getattr(self, "_coalescer", None)
            if coal is None:
                coal_kwargs: dict[str, Any] = {"flush_batch_cb": self._deliver_coalesced_batch}
                if _supports_kwarg(NotificationBurstCoalescer.__init__, "on_flush_error"):
                    coal_kwargs["on_flush_error"] = self._handle_coalesced_flush_error
                coal = NotificationBurstCoalescer(**coal_kwargs)
                if self._is_coalescer_shutting_down():
                    coal.close_and_drain(wait_timeout_sec=0.0)
                self._coalescer = coal
            return coal

    def _handle_coalesced_flush_error(
        self, batch: list[dict[str, Any]], exc: Exception
    ) -> None:
        """Persist every unsent notification in a coalesced batch if flushing raises unexpectedly."""
        append_log(f"[Coalesce] 聚合推送刷新异常，将 {len(batch or [])} 条通知转入待补发队列: {exc}")
        try:
            cfg = load_config()
        except Exception:
            cfg = getattr(self, "cfg", None) or {}
        persisted = False
        for pkg in (batch or []):
            if not isinstance(pkg, dict):
                continue
            try:
                self._persist_unsent_package_to_undelivered(
                    pkg,
                    cfg,
                    reason=f"聚合推送刷新异常：{exc}",
                )
                persisted = True
            except Exception as p_exc:
                append_log(f"[Coalesce] 转存未发出聚合通知失败: {p_exc}")
        if persisted:
            try:
                refresh_cb = getattr(self, "_undelivered_refresh_cb", None)
                if callable(refresh_cb):
                    self._post_ui(refresh_cb)
                self._post_ui(self._refresh_health_sub_label)
            except Exception:
                pass

    def _persist_unsent_package_to_undelivered(
        self,
        pending_pkg: dict[str, Any],
        cfg_exit: dict[str, Any],
        *,
        reason: str = "推送助手退出时队列中尚未发出",
        delivery_state: str = "unsent",
        chunks: list[str] | None = None,
        default_title: str = "未发出通知",
    ) -> None:
        if not isinstance(pending_pkg, dict):
            return
        try:
            self._release_resend_id(pending_pkg.get("resend_id"))
        except Exception:
            pass
        if pending_pkg.get("undelivered_id"):
            return  # Already stored in wecom_undelivered.json
        msg_txt = str(pending_pkg.get("message") or "").strip()
        orig_msg_txt = msg_txt
        ev = pending_pkg.get("event") if isinstance(pending_pkg.get("event"), dict) else {}
        ev_name_persist = str(ev.get("event_name") or "Stop").strip()
        if ev_name_persist == "Test":
            return
        eff_priv, eff_cfg = _resolve_effective_pkg_privacy(pending_pkg, ev, cfg_exit)
        coal_safe_label = ""
        if ev_name_persist == "CoalescedStop":
            raw_coal_lbl = str(ev.get("status_label") or pending_pkg.get("title") or default_title or "").strip()
            m_coal = re.search(r"(\d{1,4})", raw_coal_lbl)
            coal_safe_label = f"聚合通知（{m_coal.group(1)} 项）" if m_coal else "隐私保护通知"
        re_redacted = False
        if eff_priv and not _is_manual_edited_pkg(pending_pkg):
            if ev_name_persist == "CoalescedStop":
                coal_item = {
                    "event_name": "CoalescedStop",
                    "status_label": coal_safe_label,
                    "title": coal_safe_label,
                    "privacy_mode": True,
                    "privacy_masked": True,
                    "conversation_id": str(ev.get("conversation_id") or "").strip(),
                    "timestamp": str(ev.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                }
                msg_txt = render_undelivered_item_for_send(coal_item, eff_cfg)[0]
                re_redacted = msg_txt != orig_msg_txt
            else:
                msg_txt = format_notification_text(ev, eff_cfg, readonly=True)
                re_redacted = msg_txt != orig_msg_txt
        elif (not msg_txt) and (
            ev.get("status_label") or ev.get("latest_reply") or ev.get("conversation_title")
        ):
            msg_txt = format_notification_text(ev, eff_cfg, readonly=True)
        if not msg_txt:
            return
        try:
            allow_fb = bool(pending_pkg.get("allow_primary_fallback", True))
            explicit_tgt = str(pending_pkg.get("target_chatid") or "").strip()
            explicit_bid = str(pending_pkg.get("target_bot_id") or "").strip()
            exit_route = resolve_notification_route(
                ev,
                cfg_exit,
                explicit_target=explicit_tgt,
                explicit_bot_id=explicit_bid,
            )
            if (not exit_route.get("valid", True)) and allow_fb:
                exit_route = resolve_notification_route(
                    ev,
                    cfg_exit,
                    explicit_target=explicit_tgt,
                    explicit_bot_id="",
                )
            vis_exit = resolve_visible_event_fields(ev, eff_cfg)
            priv_exit = bool(vis_exit["privacy_mode"] or eff_priv)
            resolved_chatid = str(exit_route.get("chatid") or explicit_tgt or "").strip()
            if exit_route.get("valid", True):
                resolved_bot_id = str(exit_route.get("bot_id") or explicit_bid or "").strip()
                if not resolved_bot_id and allow_fb:
                    raw_ab = self._get_active_bot_id(cfg_exit)
                    resolved_bot_id = str(raw_ab).strip() if isinstance(raw_ab, str) else ""
            else:
                resolved_bot_id = explicit_bid
            norm_state = str(delivery_state or "unsent").strip().lower()
            if norm_state not in ("unsent", "unconfirmed", "sending", "confirmed"):
                norm_state = "unsent"
            clean_chunks = (
                []
                if (priv_exit and re_redacted and not _is_manual_edited_pkg(pending_pkg))
                else [str(c) for c in (chunks or []) if str(c or "").strip()]
            )
            safe_status_label = (
                coal_safe_label
                if ev_name_persist == "CoalescedStop"
                else str(vis_exit["status_label"] or "任务更新")
            )
            safe_reason = sanitize_undelivered_reason(reason, privacy_mode=priv_exit)
            ud_rec: dict[str, Any] = {
                "event_name": ev_name_persist,
                "workspace": "" if priv_exit else str(ev.get("workspace_name") or ""),
                "summary": (
                    (coal_safe_label if ev_name_persist == "CoalescedStop" else vis_exit["summary"])
                    if priv_exit
                    else _safe_first_line(
                        ev.get("conversation_title") or ev.get("task_desc") or msg_txt,
                        fallback=vis_exit["status_label"],
                    )
                ),
                "title": safe_status_label if priv_exit else str(pending_pkg.get("title") or default_title),
                "status_label": safe_status_label,
                "text": msg_txt,
                "target_chatid": resolved_chatid,
                "bot_id": resolved_bot_id,
                "delivery_state": norm_state,
                "privacy_mode": priv_exit,
                "privacy_masked": priv_exit,
                "conversation_id": str(ev.get("conversation_id") or "").strip(),
                "reason": safe_reason,
            }
            if clean_chunks:
                ud_rec["chunks"] = clean_chunks
                ud_rec["chunk_states"] = [
                    "unconfirmed" if norm_state == "unconfirmed" else "unsent"
                ] * len(clean_chunks)
            add_wecom_undelivered(ud_rec)
        except Exception:
            pass

    def _close_and_persist_coalescer(
        self, cfg_exit: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        with self._ensure_coalescer_lock():
            self._coalescer_closed = True
            coal = getattr(self, "_coalescer", None)
        if coal is None:
            return []
        drained: list[dict[str, Any]] = []
        try:
            if hasattr(coal, "close_and_drain"):
                drained = list(coal.close_and_drain() or [])
            else:
                coal.close(flush=False)
        except Exception:
            drained = []
        if drained:
            eff_cfg_exit = cfg_exit if isinstance(cfg_exit, dict) else load_config()
            for pkg_item in drained:
                if isinstance(pkg_item, dict):
                    self._persist_unsent_package_to_undelivered(
                        pkg_item,
                        eff_cfg_exit,
                        reason="推送助手退出时聚合缓冲区尚未发出",
                    )
        return drained

    def _deliver_coalesced_batch(self, batch: list[dict[str, Any]]) -> None:
        valid_batch = [it for it in (batch or []) if isinstance(it, dict)]
        if not valid_batch:
            return
        if len(valid_batch) == 1:
            self._process_delivery_package(valid_batch[0])
            return

        cfg = load_config()
        handled_ids: set[int] = set()

        def _safe_active_bot_id() -> str:
            try:
                raw_ab = self._get_active_bot_id(cfg)
                return str(raw_ab).strip() if isinstance(raw_ab, str) else ""
            except Exception:
                return ""

        def _persist_fallback_item(
            pkg_item: dict[str, Any],
            reason_txt: str,
            *,
            delivery_state: str = "unsent",
            chunks: list[str] | None = None,
            default_title: str = "未发出通知",
        ) -> None:
            persist_fn = getattr(self, "_persist_unsent_package_to_undelivered", None)
            if callable(persist_fn):
                try:
                    if _supports_kwarg(persist_fn, "delivery_state"):
                        persist_fn(
                            pkg_item,
                            cfg,
                            reason=reason_txt,
                            delivery_state=delivery_state,
                            chunks=chunks,
                            default_title=default_title,
                        )
                    else:
                        persist_fn(pkg_item, cfg, reason=reason_txt)
                    return
                except Exception as p_exc:
                    append_log(f"[Coalesce] 调用 _persist_unsent_package_to_undelivered 失败，回退直接写入: {p_exc}")
            NotifierApp._persist_unsent_package_to_undelivered(
                self,
                pkg_item,
                cfg,
                reason=reason_txt,
                delivery_state=delivery_state,
                chunks=chunks,
                default_title=default_title,
            )

        def _notify_undelivered_ui() -> None:
            try:
                refresh_cb = getattr(self, "_undelivered_refresh_cb", None)
                if callable(refresh_cb):
                    self._post_ui(refresh_cb)
                self._post_ui(self._refresh_health_sub_label)
            except Exception:
                pass

        try:
            deliverable_entries: list[tuple[dict[str, Any], str, str, bool, bool, dict[str, Any]]] = []
            skipped_any = False
            for it in valid_batch:
                force_send = bool(it.get("force_send"))
                ev = dict(it.get("event") or {})
                ev_cid = str(ev.get("conversation_id") or "").strip()
                ev_name = str(ev.get("event_name") or "Stop").strip()
                ev_pid = str(ev.get("project_id") or "").strip()
                eff_priv, eff_cfg = _resolve_effective_pkg_privacy(it, ev, cfg)
                route_info = get_conversation_route(ev_cid) if ev_cid else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
                item_allow_fb = bool(it.get("allow_primary_fallback", True))
                item_route = resolve_notification_route(
                    ev,
                    cfg,
                    explicit_target=str(it.get("target_chatid") or ""),
                    explicit_bot_id=str(it.get("target_bot_id") or ""),
                )
                item_valid = bool(item_route.get("valid", True))
                if (not item_valid) and item_allow_fb:
                    item_route = resolve_notification_route(
                        ev,
                        cfg,
                        explicit_target=str(it.get("target_chatid") or ""),
                        explicit_bot_id="",
                    )
                    item_valid = bool(item_route.get("valid", True))
                item_chatid = str(item_route.get("chatid") or "").strip()
                item_bot_id = str(item_route.get("bot_id") or "").strip()
                item_record_bot_id = item_bot_id or _safe_active_bot_id()
                item_is_bg = bool(ev_cid) and is_conv_backgrounded(ev_cid, bot_id=item_record_bot_id)
                item_policy = resolve_effective_push_policy(
                    eff_cfg,
                    conv_id=ev_cid,
                    chat_id=item_chatid,
                    bot_id=item_record_bot_id,
                    project_id=ev_pid,
                    route_info=route_info,
                    is_backgrounded=item_is_bg,
                )
                eff_cfg = build_effective_push_cfg(eff_cfg, item_policy)
                vis = resolve_visible_event_fields(ev, eff_cfg)
                privacy_mode = bool(vis["privacy_mode"])
                title = vis["status_label"] if privacy_mode else (str(it.get("title") or "").strip() or "Antigravity 消息通知")
                msg_it = (
                    format_notification_text(ev, eff_cfg, readonly=True)
                    if (privacy_mode and not _is_manual_edited_pkg(it))
                    else str(it.get("message") or "")
                )
                raw_summary = _safe_first_line(
                    ev.get("conversation_title") or ev.get("task_desc") or msg_it or title,
                    fallback=vis["status_label"],
                    max_len=60,
                )
                summary_txt = vis["summary"] if privacy_mode else raw_summary
                ws_for_record = "" if privacy_mode else str(ev.get("workspace_name") or "")

                if (not item_valid) and (not item_allow_fb):
                    deliverable_entries.append((it, item_bot_id, item_chatid, item_allow_fb, item_valid, item_policy))
                    continue

                ev_status_lbl = str(ev.get("status_label") or "").strip()
                ev_run_state = str(ev.get("run_state") or "").strip().upper()
                is_err_it = bool(str(ev.get("error") or "").strip()) or any(
                    k in ev_status_lbl for k in ("出错", "失败", "异常", "报错", "错误")
                )
                is_conf_it = (
                    ev_name in ("WaitingForUser", "WaitingReminder", "PreToolUse", "WeComAsk", "AskQuestionSync")
                    or ev_run_state == "RUN_STATE_WAITING_FOR_USER"
                    or any(k in ev_status_lbl for k in ("等待", "确认", "审批"))
                )
                is_routine_it = (
                    (not is_err_it)
                    and (not is_conf_it)
                    and (ev_name in ("SessionStart", "Progress") or bool(ev.get("is_intermediate_stop")))
                )

                skip_reason = ""
                if not force_send:
                    if item_is_bg and is_routine_it:
                        skip_reason = "后台运行中，过程进度已静默"
                    elif (
                        ev_name == "SessionStart"
                        and (not is_err_it)
                        and (not is_conf_it)
                        and (not bool(item_policy.get("allow_session_start", False)))
                    ):
                        handled_ids.add(id(it))
                        continue
                    elif (
                        ev_name == "Stop"
                        and (not is_err_it)
                        and (not is_conf_it)
                        and bool(item_policy.get("skip_non_idle_stop", True))
                        and bool(ev.get("is_intermediate_stop"))
                    ):
                        handled_ids.add(id(it))
                        continue
                    elif not cfg.get("enabled", True) or not cfg.get("wecom_bot_push_hooks", True):
                        skip_reason = "全局自动推送已暂停" if not cfg.get("enabled", True) else "已关闭企业微信自动推送 Hook"
                    else:
                        is_remote_origin = bool(route_info.get("source_chatid") or route_info.get("sender_userid"))
                        away_res = evaluate_away_push_policy(
                            cfg,
                            force_send=False,
                            is_remote_origin=is_remote_origin,
                            event=ev,
                        )
                        if not away_res["should_push"]:
                            skip_reason = str(away_res.get("reason") or "在电脑前已跳过推送")
                        else:
                            dnd_res = evaluate_dnd_policy(cfg, event=ev, force_send=False)
                            if dnd_res.get("suppressed"):
                                skip_reason = str(dnd_res.get("reason") or "临时免打扰已跳过推送")

                if skip_reason:
                    add_history_entry(
                        {
                            "event_name": ev.get("event_name", "Stop"),
                            "status": "跳过",
                            "channel": "企业微信长连接",
                            "workspace": ws_for_record,
                            "summary": summary_txt,
                            "detail": skip_reason,
                            "title": vis["status_label"] if privacy_mode else title,
                            "message": msg_it,
                            "resend_message": msg_it,
                            "target_chatid": item_chatid,
                            "source_chatid": route_info.get("source_chatid", ""),
                            "sender_userid": route_info.get("sender_userid", ""),
                            "bot_id": item_record_bot_id,
                            "conversation_id": ev_cid,
                            "pending_retry": False,
                        }
                    )
                    handled_ids.add(id(it))
                    skipped_any = True
                else:
                    deliverable_entries.append((it, item_bot_id, item_chatid, item_allow_fb, item_valid, item_policy))

            if skipped_any:
                self._post_ui(self._reload_history_table)
            if not deliverable_entries:
                return

            subgroups: dict[tuple[str, str, bool], list[tuple[dict[str, Any], dict[str, Any]]]] = {}
            for item_pkg, item_bot_id, item_chatid, item_allow_fb, item_valid, item_policy in deliverable_entries:
                if (not item_valid) and (not item_allow_fb):
                    self._process_delivery_package(item_pkg)
                    handled_ids.add(id(item_pkg))
                    continue
                if not item_valid:
                    self._process_delivery_package(item_pkg)
                    handled_ids.add(id(item_pkg))
                    continue
                sg_key = (item_bot_id, item_chatid, item_allow_fb)
                subgroups.setdefault(sg_key, []).append((item_pkg, item_policy))

            for (target_bot_id, target_chatid, allow_fb), group_pairs in subgroups.items():
                group = [p[0] for p in group_pairs]
                if len(group) == 1:
                    self._process_delivery_package(group[0])
                    handled_ids.add(id(group[0]))
                    continue
                cur_bot_id = target_bot_id or _safe_active_bot_id()
                if not _bot_is_connected(self._wecom_bot, target_bot_id, allow_primary_fallback=allow_fb, cfg=cfg):
                    for it in group:
                        self._process_delivery_package(it)
                        handled_ids.add(id(it))
                    continue

                try:
                    is_project_bot_group = bool(
                        target_bot_id
                        and find_project_bot_by_bot_id(cfg, target_bot_id, enabled_only=False) is not None
                    )
                    prepared: list[dict[str, Any]] = []
                    for it in group:
                        pkg_copy = dict(it)
                        ev = dict(it.get("event") or {})
                        ev_cid = str(ev.get("conversation_id") or "").strip()
                        ev_ws = str(ev.get("workspace_path") or "").strip()
                        ev_name = str(ev.get("event_name") or "Stop")
                        if is_project_bot_group:
                            ev["conv_slot"] = 0
                            ev["suppress_global_slot"] = True
                        if (
                            ev_cid
                            and (not bool(it.get("force_send")))
                            and ev_name in ("Stop", "SessionStart")
                            and not ev.get("is_subagent")
                        ):
                            record_conversation_meta(
                                conv_id=ev_cid,
                                workspace_name=str(ev.get("workspace_name") or ""),
                                workspace_path=ev_ws,
                                title=str(ev.get("conversation_title") or ""),
                                project_id=str(ev.get("project_id") or ""),
                            )
                            if not is_project_bot_group:
                                assigned_slot = assign_conv_slot(ev_cid)
                                if assigned_slot:
                                    ev["conv_slot"] = assigned_slot
                        pkg_copy["event"] = ev
                        prepared.append(pkg_copy)

                    group_policy = group_pairs[0][1] if group_pairs else resolve_effective_push_policy(
                        cfg,
                        chat_id=target_chatid,
                        bot_id=cur_bot_id,
                    )
                    group_eff_cfg = build_effective_push_cfg(cfg, group_policy)
                    agg_md, agg_card, meta = build_coalesced_notification(prepared, cfg=group_eff_cfg)
                    if not agg_md:
                        for it in group:
                            self._process_delivery_package(it)
                            handled_ids.add(id(it))
                        continue
                    conv_ids_meta = list(meta.get("conv_ids") or [])
                    first_cid = str(conv_ids_meta[0] if conv_ids_meta else "").strip()
                    send_res = _bot_send_proactive_detailed(
                        self._wecom_bot,
                        agg_md,
                        chatid_override=target_chatid,
                        conv_id=first_cid,
                        bot_id=target_bot_id,
                        allow_primary_fallback=allow_fb,
                    )
                    used_bot_id = str(send_res.get("bot_id") or cur_bot_id or "").strip()
                    eff_chatid = str(send_res.get("chatid") or target_chatid or "").strip()
                    agg_status = str(send_res.get("status") or "失败")
                    agg_detail = str(send_res.get("detail") or "")
                    is_unconf = (not send_res.get("ok")) and _is_unconfirmed_delivery(agg_detail, send_res)

                    if send_res.get("ok") or is_unconf:
                        eff_chat_key = make_bot_chat_key(eff_chatid, used_bot_id, cfg)
                        for pkg_p in prepared:
                            ev_p = pkg_p.get("event") if isinstance(pkg_p.get("event"), dict) else {}
                            cid_p = str(ev_p.get("conversation_id") or "").strip()
                            ws_p = str(ev_p.get("workspace_path") or "").strip()
                            if cid_p and ev_p.get("event_name") != "Test":
                                item_bg_p = is_conv_backgrounded(cid_p, bot_id=used_bot_id)
                                if send_res.get("ok") and not item_bg_p:
                                    if find_project_bot_by_bot_id(cfg, used_bot_id, enabled_only=False) is not None:
                                        try_auto_bind_unbound_bot_conv(used_bot_id, cid_p, workspace_path=ws_p)
                                    else:
                                        try_auto_bind_unbound_conv(cid_p, workspace_path=ws_p)
                                if item_bg_p:
                                    st_lbl_p = str(ev_p.get("status_label") or "").strip()
                                    is_err_p = bool(str(ev_p.get("error") or "").strip()) or any(
                                        k in st_lbl_p for k in ("出错", "失败", "异常", "报错", "错误")
                                    )
                                    bg_st_p = "error" if is_err_p else "done"
                                    try:
                                        update_background_conv_status(
                                            cid_p,
                                            bg_st_p,
                                            summary="" if bool(meta.get("any_privacy")) else str(ev_p.get("conversation_title") or ""),
                                        )
                                    except Exception:
                                        pass
                                ev_meta = get_conversation_meta(cid_p) or {}
                                record_recent_pushed_conv(
                                    cid_p,
                                    project_name=str(ev_p.get("workspace_name") or ev_meta.get("project_name") or "").strip(),
                                    title=str(ev_p.get("conversation_title") or ev_meta.get("title") or "").strip(),
                                    workspace_path=ws_p or str(ev_meta.get("workspace_path") or "").strip(),
                                    project_id=str(ev_p.get("project_id") or ev_meta.get("project_id") or "").strip(),
                                    chat_key=eff_chat_key,
                                    background=item_bg_p,
                                )

                    if (
                        send_res.get("ok")
                        and agg_card
                        and bool(cfg.get("wecom_bot_interactive_cards", True))
                        and hasattr(self._wecom_bot, "send_template_card")
                    ):
                        try:
                            card_ok, card_detail = _bot_send_template_card(
                                self._wecom_bot,
                                agg_card,
                                chatid_override=eff_chatid,
                                bot_id=used_bot_id,
                                allow_primary_fallback=allow_fb,
                            )
                        except Exception as card_exc:
                            card_ok, card_detail = False, str(card_exc)
                        if not card_ok:
                            append_log(f"[WeComCard] 聚合通知附带快捷卡片失败（不影响正文送达）: {card_detail}")

                    any_privacy = bool(meta.get("any_privacy", False))
                    workspaces = list(meta.get("workspaces") or [])
                    ws_record = "隐私保护" if any_privacy else (" / ".join(workspaces[:3]) if workspaces else "")
                    agg_count = int(meta.get("count") or len(prepared))
                    agg_summary = f"聚合通知（{agg_count} 项）"
                    if not send_res.get("ok"):
                        new_state, kept_chunks, kept_chunk_states = _compute_undelivered_chunk_update(
                            send_res,
                            agg_md,
                            prior_state="unsent",
                        )
                        raw_agg_reason = (
                            (agg_detail or "聚合推送未收到企微回执，请核对后再补发")
                            if new_state == "unconfirmed"
                            else (f"聚合推送发送失败：{agg_detail}" if agg_detail else "聚合推送发送失败，已暂存待补发")
                        )
                        safe_agg_reason = sanitize_undelivered_reason(raw_agg_reason, privacy_mode=any_privacy)
                        ud_entry: dict[str, Any] = {
                            "event_name": "CoalescedStop",
                            "workspace": "" if any_privacy else ws_record,
                            "summary": agg_summary,
                            "title": agg_summary,
                            "status_label": agg_summary,
                            "text": agg_md,
                            "target_chatid": eff_chatid,
                            "bot_id": used_bot_id,
                            "delivery_state": new_state,
                            "privacy_mode": any_privacy,
                            "privacy_masked": any_privacy,
                            "conversation_id": first_cid,
                            "reason": safe_agg_reason,
                        }
                        if kept_chunks:
                            ud_entry["chunks"] = kept_chunks
                            ud_entry["chunk_states"] = kept_chunk_states
                        add_wecom_undelivered(ud_entry)
                        _notify_undelivered_ui()
                    for it in group:
                        handled_ids.add(id(it))
                    add_history_entry(
                        {
                            "event_name": "CoalescedStop",
                            "status": agg_status,
                            "channel": "企业微信长连接",
                            "workspace": ws_record,
                            "summary": agg_summary,
                            "detail": agg_detail,
                            "title": agg_summary,
                            "message": agg_md,
                            "resend_message": agg_md,
                            "target_chatid": eff_chatid,
                            "source_chatid": "",
                            "sender_userid": "",
                            "bot_id": used_bot_id,
                            "conversation_id": first_cid,
                            "remaining_chunks": send_res.get("remaining_chunks") or [],
                            "pending_retry": False,
                        }
                    )
                    self._post_ui(self._reload_history_table)
                    self._post_ui(self._refresh_health_sub_label)
                    self._post_ui(lambda d=agg_detail, s=agg_status: self.lbl_footer.configure(text=f"最近发送 [{s}]：{d}"))
                    if cfg.get("show_tray_balloon", True) and getattr(self, "_tray", None):
                        balloon_head = (
                            agg_summary
                            if any_privacy
                            else (f"[{ws_record}] {agg_summary}" if ws_record else agg_summary)
                        )
                        self._tray.show_balloon(
                            f"Antigravity 推送{agg_status}",
                            f"{balloon_head}\n{agg_detail}",
                        )
                except Exception as exc:
                    append_log(f"[Coalesce] 聚合推送发送前/发送中异常，正在将未处理通知转入待补发队列: {exc}")
                    persisted_any = False
                    for pkg_rem in group:
                        if id(pkg_rem) in handled_ids:
                            continue
                        handled_ids.add(id(pkg_rem))
                        try:
                            _persist_fallback_item(
                                pkg_rem,
                                f"聚合推送发送前异常：{exc}",
                                delivery_state="unsent",
                            )
                            persisted_any = True
                        except Exception as p_exc:
                            append_log(f"[Coalesce] 转存未处理聚合通知失败: {p_exc}")
                    if persisted_any:
                        _notify_undelivered_ui()
        except Exception as outer_exc:
            append_log(f"[Coalesce] 聚合推送批处理异常，正在转存剩余未处理通知: {outer_exc}")
            persisted_outer = False
            for pkg_rem in valid_batch:
                if id(pkg_rem) in handled_ids:
                    continue
                handled_ids.add(id(pkg_rem))
                try:
                    _persist_fallback_item(
                        pkg_rem,
                        f"聚合推送预处理异常：{outer_exc}",
                        delivery_state="unsent",
                    )
                    persisted_outer = True
                except Exception as p_exc:
                    append_log(f"[Coalesce] 预处理异常转存失败: {p_exc}")
            if persisted_outer:
                _notify_undelivered_ui()

    def _delivery_worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                pkg = self._send_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            try:
                if pkg is None:
                    continue
                if self._stop_event.is_set():
                    if isinstance(pkg, dict):
                        self._persist_unsent_package_to_undelivered(
                            pkg,
                            load_config(),
                            reason="推送助手退出前未及发出，已暂存（可在断线补发中心补发）",
                        )
                    continue
                if isinstance(pkg, dict) and not is_urgent_package(pkg):
                    cfg_c = load_config()
                    ev_c = dict(pkg.get("event") or {})
                    ev_cid_c = str(ev_c.get("conversation_id") or "").strip()
                    ev_pid_c = str(ev_c.get("project_id") or "").strip()
                    route = resolve_notification_route(
                        ev_c,
                        cfg_c,
                        explicit_target=str(pkg.get("target_chatid") or ""),
                        explicit_bot_id=str(pkg.get("target_bot_id") or ""),
                    )
                    route_info_c = (
                        get_conversation_route(ev_cid_c)
                        if ev_cid_c
                        else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
                    )
                    b_bot_id = str(route.get("bot_id") or self._get_active_bot_id(cfg_c) or "").strip()
                    b_chatid = str(route.get("chatid") or "").strip()
                    is_bg_c = bool(ev_cid_c) and is_conv_backgrounded(ev_cid_c, bot_id=b_bot_id)
                    policy_c = resolve_effective_push_policy(
                        cfg_c,
                        conv_id=ev_cid_c,
                        chat_id=b_chatid,
                        bot_id=b_bot_id,
                        project_id=ev_pid_c,
                        route_info=route_info_c,
                        is_backgrounded=is_bg_c,
                    )
                    coal_on = bool(policy_c.get("coalesce_enabled", False))
                    try:
                        coal_win = int(policy_c.get("coalesce_window_sec", 6))
                    except (TypeError, ValueError):
                        coal_win = 0
                    can_buffer = (
                        (not self._is_coalescer_shutting_down())
                        and coal_on
                        and coal_win > 0
                        and bool(cfg_c.get("enabled", True))
                        and bool(cfg_c.get("wecom_bot_push_hooks", True))
                    )
                    if can_buffer:
                        if route.get("valid", True):
                            allow_fb = bool(pkg.get("allow_primary_fallback", True))
                            b_key = (b_bot_id, f"{b_chatid}|fb={int(allow_fb)}")
                            state = self._ensure_coalescer().submit(
                                pkg,
                                bucket_key=b_key,
                                window_sec=float(coal_win),
                            )
                            if state in ("buffered", "flushed_full"):
                                continue
                    else:
                        coal_existing = getattr(self, "_coalescer", None)
                        if (
                            (not self._is_coalescer_shutting_down())
                            and coal_existing is not None
                            and coal_existing.pending_count() > 0
                        ):
                            if policy_c.get("source") == "global":
                                coal_existing.flush_all()
                            elif route.get("valid", True):
                                for fb_suffix in ("|fb=1", "|fb=0", ""):
                                    coal_existing.flush_bucket((b_bot_id, f"{b_chatid}{fb_suffix}"))
                elif isinstance(pkg, dict):
                    coal_existing = getattr(self, "_coalescer", None)
                    if (
                        (not self._is_coalescer_shutting_down())
                        and coal_existing is not None
                        and coal_existing.pending_count() > 0
                    ):
                        cfg_u = load_config()
                        u_route = resolve_notification_route(
                            dict(pkg.get("event") or {}),
                            cfg_u,
                            explicit_target=str(pkg.get("target_chatid") or ""),
                            explicit_bot_id=str(pkg.get("target_bot_id") or ""),
                        )
                        if u_route.get("valid", True):
                            u_bot_id = str(u_route.get("bot_id") or self._get_active_bot_id(cfg_u) or "")
                            u_chatid = str(u_route.get("chatid") or "")
                            for fb_suffix in ("|fb=1", "|fb=0", ""):
                                coal_existing.flush_bucket((u_bot_id, f"{u_chatid}{fb_suffix}"))
                if self._stop_event.is_set():
                    if isinstance(pkg, dict):
                        self._persist_unsent_package_to_undelivered(
                            pkg,
                            load_config(),
                            reason="推送助手退出前未及发出，已暂存（可在断线补发中心补发）",
                        )
                    continue
                self._process_delivery_package(pkg)
            except Exception as exc:
                append_log(f"发送工作线程异常: {exc}")
                # P1 #10: Never silently drop a failed delivery package — record failure history & update undelivered state
                try:
                    p_dict = pkg if isinstance(pkg, dict) else {}
                    ev = p_dict.get("event") if isinstance(p_dict.get("event"), dict) else {}
                    undeliv_id = str(p_dict.get("undelivered_id") or "").strip()
                    cur_cfg = load_config()
                    eff_priv, eff_cfg = _resolve_effective_pkg_privacy(p_dict, ev, cur_cfg)
                    if undeliv_id:
                        restore_st = (
                            "unconfirmed"
                            if str(p_dict.get("prior_delivery_state") or "").lower() == "unconfirmed"
                            else "unsent"
                        )
                        safe_exc_reason = sanitize_undelivered_reason(
                            f"发送异常: {exc}",
                            privacy_mode=eff_priv,
                        )
                        update_wecom_undelivered(
                            undeliv_id,
                            {
                                "delivery_state": restore_st,
                                "reason": safe_exc_reason,
                                "sending_started_at": 0.0,
                                "privacy_mode": eff_priv,
                                "privacy_masked": eff_priv,
                            },
                        )
                    vis_err = resolve_visible_event_fields(ev, eff_cfg)
                    err_msg_body = (
                        format_notification_text(ev, eff_cfg, readonly=True)
                        if (eff_priv and not _is_manual_edited_pkg(p_dict))
                        else str(p_dict.get("message") or "")
                    )
                    err_entry: dict[str, Any] = {
                        "event_name": str(ev.get("event_name") or "Stop"),
                        "status": "失败",
                        "channel": "企业微信长连接",
                        "workspace": "" if eff_priv else str(ev.get("workspace_name") or ""),
                        "summary": (
                            vis_err["summary"]
                            if eff_priv
                            else _safe_first_line(
                                ev.get("conversation_title") or ev.get("task_desc") or p_dict.get("title") or p_dict.get("message"),
                                fallback="推送处理异常",
                            )
                        ),
                        "detail": f"发送工作线程异常: {exc}",
                        "title": (
                            vis_err["status_label"]
                            if eff_priv
                            else str(p_dict.get("title") or "Antigravity 消息通知")
                        ),
                        "message": err_msg_body,
                        "resend_message": err_msg_body,
                        "target_chatid": str(p_dict.get("target_chatid") or ""),
                        "source_chatid": "",
                        "sender_userid": "",
                        "bot_id": self._get_active_bot_id(cur_cfg),
                        "conversation_id": str(ev.get("conversation_id") or ""),
                        "remaining_chunks": [],
                        "pending_retry": False,
                    }
                    if p_dict.get("resend_id"):
                        err_entry["id"] = p_dict["resend_id"]
                    add_history_entry(err_entry)
                    self._post_ui(self._reload_history_table)
                    refresh_cb = getattr(self, "_undelivered_refresh_cb", None)
                    if callable(refresh_cb):
                        self._post_ui(refresh_cb)
                except Exception:
                    pass
            finally:
                if isinstance(pkg, dict):
                    self._release_resend_id(pkg.get("resend_id"))
                self._send_queue.task_done()

        coal_exit = getattr(self, "_coalescer", None)
        if coal_exit is not None and not bool(getattr(self, "_coalescer_closed", False)):
            try:
                coal_exit.flush_all()
            except Exception as exc:
                append_log(f"[Coalesce] 退出前刷新聚合缓冲失败: {exc}")

    def _process_delivery_package(self, pkg: dict[str, Any]) -> None:
        try:
            self._process_delivery_package_impl(pkg)
        finally:
            if isinstance(pkg, dict):
                self._release_resend_id(pkg.get("resend_id"))

    def _process_delivery_package_impl(self, pkg: dict[str, Any]) -> None:
        cfg = load_config()
        force_send = bool(pkg.get("force_send"))
        title = str(pkg.get("title") or "").strip() or "Antigravity 消息通知"
        message = str(pkg.get("message") or "")
        event = dict(pkg.get("event") or {})
        ev_cid = str(event.get("conversation_id") or "").strip()
        ev_ws = str(event.get("workspace_path") or "").strip()
        ev_name = str(event.get("event_name") or "Stop")
        # Resolve route BEFORE slot assignment so project-bound bots never pollute global conv_slots.json
        allow_fb = bool(pkg.get("allow_primary_fallback", True))
        delivery_route = resolve_notification_route(
            event,
            cfg,
            explicit_target=str(pkg.get("target_chatid") or ""),
            explicit_bot_id=str(pkg.get("target_bot_id") or ""),
        )
        if (not delivery_route.get("valid", True)) and allow_fb:
            delivery_route = resolve_notification_route(
                event,
                cfg,
                explicit_target=str(pkg.get("target_chatid") or ""),
                explicit_bot_id="",
            )
        route_bot_id = str(delivery_route.get("bot_id") or "").strip()
        is_project_bot_route = bool(
            delivery_route.get("valid", True)
            and route_bot_id
            and find_project_bot_by_bot_id(cfg, route_bot_id, enabled_only=False) is not None
        )

        # Assign conversation metadata & slot strictly inside the single main app process (not in hook_dispatch)
        has_reformat_src = bool(
            event.get("status_label") or event.get("latest_reply") or event.get("conversation_title")
        )
        has_body_reformat_src = (
            ("latest_reply" in event)
            or bool(event.get("error"))
            or (ev_name == "SessionStart")
        )
        preserved_body = _is_preserved_body_pkg(pkg)
        undeliv_id = str(pkg.get("undelivered_id") or "").strip()
        if is_project_bot_route:
            prev_slot = int(event.get("conv_slot") or 0)
            event["conv_slot"] = 0
            event["suppress_global_slot"] = True
            needs_slot_reformat = bool(event.pop("_needs_slot_reformat", False))
            if ev_cid and (not force_send) and ev_name in ("Stop", "SessionStart") and not event.get("is_subagent"):
                record_conversation_meta(
                    conv_id=ev_cid,
                    workspace_name=str(event.get("workspace_name") or ""),
                    workspace_path=ev_ws,
                    title=str(event.get("conversation_title") or ""),
                    project_id=str(event.get("project_id") or ""),
                )
            if (needs_slot_reformat or prev_slot != 0) and (not preserved_body) and has_body_reformat_src:
                message = format_notification_text(event, cfg, readonly=True)
        elif ev_cid and (not force_send) and ev_name in ("Stop", "SessionStart") and not event.get("is_subagent"):
            record_conversation_meta(
                conv_id=ev_cid,
                workspace_name=str(event.get("workspace_name") or ""),
                workspace_path=ev_ws,
                title=str(event.get("conversation_title") or ""),
                project_id=str(event.get("project_id") or ""),
            )
            prev_slot = int(event.get("conv_slot") or 0)
            assigned_slot = assign_conv_slot(ev_cid)
            needs_slot_reformat = bool(event.pop("_needs_slot_reformat", False))
            if assigned_slot and assigned_slot != prev_slot:
                event["conv_slot"] = assigned_slot
                if needs_slot_reformat and (not preserved_body) and has_body_reformat_src:
                    message = format_notification_text(event, cfg, readonly=True)
        if (not message.strip()) and has_reformat_src:
            message = format_notification_text(event, cfg, readonly=True)

        # Effective privacy applies if enabled either at enqueue time OR currently;
        # re-format non-manually-edited notifications so queued plaintext never leaks after enabling privacy mode.
        eff_priv, eff_cfg = _resolve_effective_pkg_privacy(pkg, event, cfg)

        if not delivery_route.get("valid", True):
            vis_inv = resolve_visible_event_fields(event, eff_cfg)
            priv_inv = bool(vis_inv["privacy_mode"])
            if priv_inv and not _is_manual_edited_pkg(pkg):
                if undeliv_id:
                    ud_inv_item = {
                        "event_name": ev_name,
                        "status_label": event.get("status_label") or "",
                        "title": pkg.get("title") or "",
                        "conversation_id": ev_cid,
                        "timestamp": event.get("timestamp") or "",
                        "privacy_mode": True,
                        "enqueued_privacy_mode": True,
                    }
                    safe_sl_inv = _pick_safe_privacy_status_label(ud_inv_item)
                    event["status_label"] = safe_sl_inv
                    vis_inv = resolve_visible_event_fields(event, eff_cfg)
                    message, _, _, _ = render_undelivered_item_for_send(ud_inv_item, eff_cfg)
                    title = safe_sl_inv
                else:
                    message = format_notification_text(event, eff_cfg, readonly=True)
                    title = vis_inv["status_label"]
            raw_sum_inv = _safe_first_line(
                event.get("conversation_title") or event.get("task_desc") or message or title,
                fallback=vis_inv["status_label"],
                max_len=60,
            )
            err_route = str(delivery_route.get("error") or "指定的机器人无效")
            err_entry: dict[str, Any] = {
                "event_name": event.get("event_name", "Stop"),
                "status": "失败",
                "channel": "企业微信长连接",
                "workspace": "" if priv_inv else str(event.get("workspace_name") or ""),
                "summary": vis_inv["summary"] if priv_inv else "发送失败",
                "detail": err_route,
                "title": vis_inv["status_label"] if priv_inv else title,
                "message": message,
                "resend_message": message,
                "target_chatid": str(pkg.get("target_chatid") or ""),
                "source_chatid": "",
                "sender_userid": "",
                "bot_id": str(pkg.get("target_bot_id") or ""),
                "conversation_id": ev_cid,
                "pending_retry": False,
            }
            if pkg.get("resend_id"):
                err_entry["id"] = pkg["resend_id"]
            add_history_entry(err_entry)
            self._post_ui(self._reload_history_table)
            return

        target_chatid = str(delivery_route.get("chatid") or "").strip()
        target_bot_id = str(delivery_route.get("bot_id") or "").strip()
        route_info = get_conversation_route(ev_cid) if ev_cid else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
        cur_bot_id = target_bot_id or self._get_active_bot_id(cfg)

        # UX 2 (backgrounded task) & UX 3 (three-tier push mode policy), evaluated AFTER sticky privacy check
        is_bg = bool(ev_cid) and is_conv_backgrounded(ev_cid, bot_id=cur_bot_id)
        ev_pid = str(event.get("project_id") or "").strip()
        policy = resolve_effective_push_policy(
            eff_cfg,
            conv_id=ev_cid,
            chat_id=target_chatid,
            bot_id=cur_bot_id,
            project_id=ev_pid,
            route_info=route_info,
            is_backgrounded=is_bg,
        )
        eff_cfg = build_effective_push_cfg(eff_cfg, policy)
        vis = resolve_visible_event_fields(event, eff_cfg)
        privacy_mode = bool(vis["privacy_mode"])
        include_ws = bool(vis["include_workspace"])
        include_task = bool(vis["include_task_desc"])
        if privacy_mode and not _is_manual_edited_pkg(pkg):
            if undeliv_id:
                ud_priv_item = {
                    "event_name": ev_name,
                    "status_label": event.get("status_label") or "",
                    "title": pkg.get("title") or "",
                    "conversation_id": ev_cid,
                    "timestamp": event.get("timestamp") or "",
                    "privacy_mode": True,
                    "enqueued_privacy_mode": True,
                }
                safe_sl_ud = _pick_safe_privacy_status_label(ud_priv_item)
                event["status_label"] = safe_sl_ud
                vis = resolve_visible_event_fields(event, eff_cfg)
                message, _, _, _ = render_undelivered_item_for_send(ud_priv_item, eff_cfg)
                title = safe_sl_ud
            else:
                message = format_notification_text(event, eff_cfg, readonly=True)
                title = vis["status_label"]
        elif policy.get("mode_overrides_format") and (not preserved_body) and has_body_reformat_src:
            message = format_notification_text(event, eff_cfg, readonly=True)

        raw_summary = _safe_first_line(
            event.get("conversation_title") or event.get("task_desc") or message or title,
            fallback=vis["status_label"],
            max_len=60,
        )
        summary_txt = vis["summary"] if privacy_mode else raw_summary
        ws_for_record = "" if privacy_mode else str(event.get("workspace_name") or "")

        ev_status_lbl = str(event.get("status_label") or "").strip()
        ev_run_state = str(event.get("run_state") or "").strip().upper()
        is_error_ev = bool(str(event.get("error") or "").strip()) or any(
            k in ev_status_lbl for k in ("出错", "失败", "异常", "报错", "错误")
        )
        is_confirm_ev = (
            ev_name in ("WaitingForUser", "WaitingReminder", "PreToolUse", "WeComAsk", "AskQuestionSync")
            or ev_run_state == "RUN_STATE_WAITING_FOR_USER"
            or any(k in ev_status_lbl for k in ("等待", "确认", "审批"))
        )
        is_routine_progress_ev = (
            (not is_error_ev)
            and (not is_confirm_ev)
            and (ev_name in ("SessionStart", "Progress") or bool(event.get("is_intermediate_stop")))
        )
        is_completion_ev = (
            ev_name == "Stop"
            and (not is_routine_progress_ev)
            and (not is_error_ev)
            and (not is_confirm_ev)
        )

        if is_bg and is_routine_progress_ev and (not force_send):
            add_history_entry(
                {
                    "event_name": ev_name,
                    "status": "跳过",
                    "channel": "企业微信长连接",
                    "workspace": ws_for_record,
                    "summary": summary_txt,
                    "detail": "后台运行中，过程进度已静默",
                    "title": vis["status_label"] if privacy_mode else title,
                    "message": message,
                    "resend_message": message,
                    "target_chatid": target_chatid,
                    "source_chatid": route_info.get("source_chatid", ""),
                    "sender_userid": route_info.get("sender_userid", ""),
                    "bot_id": cur_bot_id,
                    "conversation_id": ev_cid,
                    "pending_retry": False,
                }
            )
            self._post_ui(self._reload_history_table)
            return

        if (
            (not force_send)
            and ev_name == "SessionStart"
            and (not is_error_ev)
            and (not is_confirm_ev)
            and (not bool(policy.get("allow_session_start", False)))
        ):
            return

        if (
            (not force_send)
            and ev_name == "Stop"
            and (not is_error_ev)
            and (not is_confirm_ev)
            and bool(policy.get("skip_non_idle_stop", True))
            and bool(event.get("is_intermediate_stop"))
        ):
            return

        if not force_send and (not cfg.get("enabled", True) or not cfg.get("wecom_bot_push_hooks", True)):
            skip_reason = "全局自动推送已暂停" if not cfg.get("enabled", True) else "已关闭企业微信自动推送 Hook"
            add_history_entry(
                {
                    "event_name": event.get("event_name", "Stop"),
                    "status": "跳过",
                    "channel": "企业微信长连接",
                    "workspace": ws_for_record,
                    "summary": summary_txt,
                    "detail": skip_reason,
                    "title": vis["status_label"] if privacy_mode else title,
                    "message": message,
                    "resend_message": message,
                    "target_chatid": target_chatid,
                    "source_chatid": route_info.get("source_chatid", ""),
                    "sender_userid": route_info.get("sender_userid", ""),
                    "bot_id": cur_bot_id,
                    "conversation_id": ev_cid,
                    "pending_retry": False,
                }
            )
            self._post_ui(self._reload_history_table)
            return

        if not force_send:
            is_remote_origin = bool(route_info.get("source_chatid") or route_info.get("sender_userid"))
            away_res = evaluate_away_push_policy(
                cfg,
                force_send=force_send,
                is_remote_origin=is_remote_origin,
                event=event,
            )
            if not away_res["should_push"]:
                add_history_entry(
                    {
                        "event_name": event.get("event_name", "Stop"),
                        "status": "跳过",
                        "channel": "企业微信长连接",
                        "workspace": ws_for_record,
                        "summary": summary_txt,
                        "detail": away_res["reason"],
                        "title": vis["status_label"] if privacy_mode else title,
                        "message": message,
                        "resend_message": message,
                        "target_chatid": target_chatid,
                        "source_chatid": route_info.get("source_chatid", ""),
                        "sender_userid": route_info.get("sender_userid", ""),
                        "bot_id": cur_bot_id,
                        "conversation_id": ev_cid,
                        "pending_retry": False,
                    }
                )
                self._post_ui(self._reload_history_table)
                return

            dnd_res = evaluate_dnd_policy(cfg, event=event, force_send=force_send)
            if dnd_res.get("suppressed"):
                add_history_entry(
                    {
                        "event_name": event.get("event_name", "Stop"),
                        "status": "跳过",
                        "channel": "企业微信长连接",
                        "workspace": ws_for_record,
                        "summary": summary_txt,
                        "detail": str(dnd_res.get("reason") or "临时免打扰已跳过推送"),
                        "title": vis["status_label"] if privacy_mode else title,
                        "message": message,
                        "resend_message": message,
                        "target_chatid": target_chatid,
                        "source_chatid": route_info.get("source_chatid", ""),
                        "sender_userid": route_info.get("sender_userid", ""),
                        "bot_id": cur_bot_id,
                        "conversation_id": ev_cid,
                        "pending_retry": False,
                    }
                )
                self._post_ui(self._reload_history_table)
                return

        bg_tag = ""
        if is_bg and (is_completion_ev or is_error_ev or is_confirm_ev):
            bg_st = "error" if is_error_ev else ("waiting" if is_confirm_ev else "done")
            try:
                update_background_conv_status(ev_cid, bg_st, summary=summary_txt)
            except Exception as bg_exc:
                append_log(f"[Background] 更新后台任务状态失败: {bg_exc}")
            if not privacy_mode:
                bg_tag = (
                    "🔴 后台任务异常"
                    if is_error_ev
                    else ("🟠 后台任务等你确认" if is_confirm_ev else "🔇 后台任务已完成")
                )
                is_chunk_resend = bool(undeliv_id) and bool(pkg.get("prior_chunks"))
                if (not preserved_body) and (not is_chunk_resend) and message and not message.startswith(bg_tag):
                    message = f"{bg_tag}\n{message}"

        compact_btns = bool(policy.get("compact_buttons", False))
        if _bot_is_connected(self._wecom_bot, target_bot_id, allow_primary_fallback=allow_fb, cfg=cfg):
            was_condensed = (
                bool(event["reply_was_condensed"])
                if "reply_was_condensed" in event
                else ("已精简，原文共" in message)
            )
            new_files = event.get("produced_files") if isinstance(event.get("produced_files"), list) else None
            has_card_reply_src = bool(str(event.get("latest_reply") or event.get("error") or "").strip())
            use_single_bubble = (
                (not force_send)
                and (not undeliv_id)
                and (not _is_manual_edited_pkg(pkg))
                and (privacy_mode or has_card_reply_src or not message.strip())
                and can_use_single_bubble_push(event, eff_cfg, message=message)
                and hasattr(self._wecom_bot, "send_template_card")
            )
            single_bubble_sent = False
            send_res: dict[str, Any] | None = None
            if use_single_bubble:
                sb_card = build_single_bubble_push_card(
                    event,
                    cfg=eff_cfg,
                    was_condensed=was_condensed,
                    adaptive=bool(eff_cfg.get("wecom_bot_adaptive_push_buttons", True)),
                    new_files=new_files,
                    compact=compact_btns,
                )
                if sb_card:
                    if bg_tag and not privacy_mode:
                        old_sub = str(sb_card.get("sub_title_text") or "").strip()
                        merged_sub = f"{bg_tag} · {old_sub}" if old_sub else bg_tag
                        sb_card["sub_title_text"] = merged_sub[:112]
                    init_sb_bid = target_bot_id or cur_bot_id
                    self._bind_send_newfile_card_snapshot(
                        sb_card,
                        event,
                        cfg=cfg,
                        bot_id=init_sb_bid,
                        chatid=target_chatid,
                    )
                    try:
                        card_ok, card_detail, actual_bid, sb_res = _bot_send_template_card_with_outcome(
                            self._wecom_bot,
                            sb_card,
                            chatid_override=target_chatid,
                            bot_id=target_bot_id,
                            allow_primary_fallback=allow_fb,
                        )
                    except Exception as sb_exc:
                        card_ok, card_detail, actual_bid, sb_res = False, str(sb_exc), "", None
                    actual_sb_bid = actual_bid or cur_bot_id
                    actual_sb_chatid = str((sb_res or {}).get("chatid") or target_chatid or "").strip()
                    if (card_ok or _is_unconfirmed_card_detail(card_detail)) and (
                        actual_sb_bid != init_sb_bid or actual_sb_chatid != target_chatid
                    ):
                        self._bind_send_newfile_card_snapshot(
                            sb_card,
                            event,
                            cfg=cfg,
                            bot_id=actual_sb_bid,
                            chatid=actual_sb_chatid,
                        )
                    if card_ok:
                        single_bubble_sent = True
                        send_res = {
                            "ok": True,
                            "status": "成功",
                            "detail": card_detail or "单气泡卡片已送达",
                            "chatid": actual_sb_chatid,
                            "bot_id": actual_sb_bid,
                            "remaining_chunks": [],
                        }
                    elif _is_unconfirmed_card_detail(card_detail):
                        single_bubble_sent = True
                        send_res = {
                            "ok": False,
                            "status": "未确认",
                            "detail": card_detail,
                            "chatid": actual_sb_chatid,
                            "bot_id": actual_sb_bid,
                            "remaining_chunks": [],
                        }
                        append_log(
                            f"[WeComCard] 单气泡卡片已发出但回执未确认，跳过正文回退以防重复推送: {card_detail}"
                        )
                    else:
                        append_log(
                            f"[WeComCard] 单气泡卡片发送失败，自动回退为正文+卡片模式: {card_detail}"
                        )
            if send_res is None:
                send_res = _bot_send_proactive_detailed(
                    self._wecom_bot,
                    message,
                    chatid_override=target_chatid,
                    conv_id=ev_cid,
                    bot_id=target_bot_id,
                    allow_primary_fallback=allow_fb,
                )
            used_bot_id = str(send_res.get("bot_id") or cur_bot_id or "").strip()
            cur_bot_id = used_bot_id
            # Only auto-bind active conversation if state is initial 'unbound' and NOT backgrounded
            if send_res.get("ok") and ev_cid and (not is_bg):
                if find_project_bot_by_bot_id(cfg, used_bot_id, enabled_only=False) is not None:
                    try_auto_bind_unbound_bot_conv(used_bot_id, ev_cid, workspace_path=ev_ws)
                else:
                    try_auto_bind_unbound_conv(ev_cid, workspace_path=ev_ws)
            if ev_cid and event.get("event_name") != "Test" and (
                send_res.get("ok") or send_res.get("status") in ("未确认", "部分成功")
            ):
                ev_meta = get_conversation_meta(ev_cid) or {}
                eff_chat_key = make_bot_chat_key(
                    str(send_res.get("chatid") or target_chatid or "").strip(),
                    used_bot_id,
                    cfg,
                )
                record_recent_pushed_conv(
                    ev_cid,
                    project_name=str(event.get("workspace_name") or ev_meta.get("project_name") or "").strip(),
                    title=str(event.get("conversation_title") or raw_summary or ev_meta.get("title") or "").strip(),
                    workspace_path=ev_ws or str(ev_meta.get("workspace_path") or "").strip(),
                    project_id=str(event.get("project_id") or ev_meta.get("project_id") or "").strip(),
                    chat_key=eff_chat_key,
                    background=is_bg,
                )
            if (
                (not single_bubble_sent)
                and send_res.get("ok")
                and bool(cfg.get("wecom_bot_interactive_cards", True))
                and str(event.get("event_name") or "") != "Test"
            ):
                card_policy = str(eff_cfg.get("wecom_bot_push_action_card") or "smart").strip().lower()
                if should_send_push_action_card(
                    card_policy,
                    event,
                    was_condensed=was_condensed,
                    privacy_mode=privacy_mode,
                ):
                    allow_opt_btns = True
                    if not privacy_mode and bool(eff_cfg.get("wecom_bot_adaptive_push_buttons", True)):
                        push_ctx = analyze_push_context(
                            event,
                            was_condensed=was_condensed,
                            new_files=new_files,
                        )
                        det_opts = list(push_ctx.get("detected_options") or [])
                        if det_opts and not options_visible_in_text(message, det_opts):
                            allow_opt_btns = False
                    action_card = _call_build_push_action_card(
                        event,
                        was_condensed=was_condensed,
                        privacy_mode=privacy_mode,
                        include_workspace=include_ws,
                        include_task_desc=include_task,
                        adaptive=bool(eff_cfg.get("wecom_bot_adaptive_push_buttons", True)),
                        new_files=new_files,
                        allow_option_buttons=allow_opt_btns,
                        compact=compact_btns,
                    )
                    if action_card and hasattr(self._wecom_bot, "send_template_card"):
                        card_target_chatid = str(send_res.get("chatid") or target_chatid or "").strip()
                        self._bind_send_newfile_card_snapshot(
                            action_card,
                            event,
                            cfg=cfg,
                            bot_id=used_bot_id,
                            chatid=card_target_chatid,
                        )
                        try:
                            card_ok, card_detail, actual_ac_bid, ac_res = _bot_send_template_card_with_outcome(
                                self._wecom_bot,
                                action_card,
                                chatid_override=card_target_chatid,
                                bot_id=used_bot_id,
                                allow_primary_fallback=allow_fb,
                            )
                        except Exception as card_exc:
                            card_ok, card_detail, actual_ac_bid, ac_res = False, str(card_exc), "", None
                        actual_card_bid = actual_ac_bid or used_bot_id
                        actual_card_chatid = str((ac_res or {}).get("chatid") or card_target_chatid or "").strip()
                        if (card_ok or _is_unconfirmed_card_detail(card_detail)) and (
                            actual_card_bid != used_bot_id or actual_card_chatid != card_target_chatid
                        ):
                            self._bind_send_newfile_card_snapshot(
                                action_card,
                                event,
                                cfg=cfg,
                                bot_id=actual_card_bid,
                                chatid=actual_card_chatid,
                            )
                        if not card_ok:
                            append_log(
                                f"[WeComCard] 推送附带快捷卡片失败（不影响正文送达）: {card_detail}"
                            )
            res = {
                "ok": bool(send_res.get("ok")),
                "status": str(send_res.get("status") or "失败"),
                "detail": str(send_res.get("detail") or ""),
                "chatid": str(send_res.get("chatid") or target_chatid),
                "remaining_chunks": send_res.get("remaining_chunks") or [],
            }
            # P1 #6 & #9 & Bug 8: Update 4-state undelivered record strictly by per-chunk delivery outcome
            preserved_unconfirmed = [
                str(c) for c in (pkg.get("preserved_unconfirmed_chunks") or []) if str(c or "").strip()
            ]
            if undeliv_id:
                if res["ok"]:
                    if preserved_unconfirmed:
                        safe_part_reason = sanitize_undelivered_reason(
                            "未发送分段已补发完成，仍有未确认分段待核对",
                            privacy_mode=privacy_mode,
                        )
                        update_wecom_undelivered(
                            undeliv_id,
                            {
                                "delivery_state": "unconfirmed",
                                "chunks": preserved_unconfirmed,
                                "chunk_states": ["unconfirmed"] * len(preserved_unconfirmed),
                                "text": "\n\n".join(preserved_unconfirmed),
                                "reason": safe_part_reason,
                                "sending_started_at": 0.0,
                                "privacy_mode": privacy_mode,
                                "privacy_masked": privacy_mode,
                            },
                        )
                    else:
                        remove_wecom_undelivered({undeliv_id})
                else:
                    existing_ud = next(
                        (x for x in load_wecom_undelivered() if str(x.get("id") or "").strip() == undeliv_id),
                        None,
                    )
                    prior_st_raw = (
                        str(pkg.get("prior_delivery_state") or "").strip().lower()
                        or str((existing_ud or {}).get("prior_delivery_state") or "").strip().lower()
                    )
                    if prior_st_raw not in ("unsent", "unconfirmed"):
                        prior_st_raw = "unsent"
                    prior_ck = (
                        pkg.get("prior_chunks")
                        if isinstance(pkg.get("prior_chunks"), list)
                        else (list((existing_ud or {}).get("chunks") or []) if isinstance(existing_ud, dict) else None)
                    )
                    prior_cs = (
                        pkg.get("prior_chunk_states")
                        if isinstance(pkg.get("prior_chunk_states"), list)
                        else (
                            list((existing_ud or {}).get("chunk_states") or [])
                            if isinstance(existing_ud, dict)
                            else None
                        )
                    )
                    new_state, kept_chunks, kept_chunk_states = _compute_undelivered_chunk_update(
                        send_res,
                        message,
                        prior_state=prior_st_raw,
                        prior_chunks=prior_ck,
                        prior_chunk_states=prior_cs,
                    )
                    if preserved_unconfirmed:
                        kept_chunks = list(preserved_unconfirmed) + list(kept_chunks)
                        kept_chunk_states = (["unconfirmed"] * len(preserved_unconfirmed)) + list(kept_chunk_states)
                        new_state = "unconfirmed"
                    raw_ud_reason = res["detail"] or (
                        "已发出但未收到企微回执，请核对后再决定是否重发"
                        if new_state == "unconfirmed"
                        else "补发失败，可重试"
                    )
                    safe_ud_reason = sanitize_undelivered_reason(raw_ud_reason, privacy_mode=privacy_mode)
                    upd: dict[str, Any] = {
                        "delivery_state": new_state,
                        "reason": safe_ud_reason,
                        "sending_started_at": 0.0,
                        "privacy_mode": privacy_mode,
                        "privacy_masked": privacy_mode,
                    }
                    if kept_chunks:
                        upd["chunks"] = kept_chunks
                        upd["chunk_states"] = kept_chunk_states
                    update_wecom_undelivered(undeliv_id, upd)
                refresh_cb = getattr(self, "_undelivered_refresh_cb", None)
                if callable(refresh_cb):
                    self._post_ui(refresh_cb)
            elif (not res["ok"]) and (not force_send) and str(event.get("event_name") or "") != "Test":
                new_state, kept_chunks, kept_chunk_states = _compute_undelivered_chunk_update(
                    send_res,
                    message,
                    prior_state="unsent",
                )
                raw_fail_reason = res["detail"] or (
                    "推送已发出但未收到企微回执，请核对后再补发"
                    if new_state == "unconfirmed"
                    else "推送发送失败，已暂存待补发"
                )
                safe_fail_reason = sanitize_undelivered_reason(raw_fail_reason, privacy_mode=privacy_mode)
                safe_sl = str(vis["status_label"] or "任务更新")
                ud_fail_rec: dict[str, Any] = {
                    "event_name": event.get("event_name", "Stop"),
                    "workspace": "" if privacy_mode else (vis["workspace_name"] if include_ws else ""),
                    "summary": vis["summary"] if privacy_mode else summary_txt,
                    "title": safe_sl if privacy_mode else title,
                    "status_label": safe_sl,
                    "text": message,
                    "target_chatid": res["chatid"] or target_chatid,
                    "bot_id": cur_bot_id,
                    "delivery_state": new_state,
                    "privacy_mode": privacy_mode,
                    "privacy_masked": privacy_mode,
                    "conversation_id": ev_cid,
                    "reason": safe_fail_reason,
                }
                if kept_chunks:
                    ud_fail_rec["chunks"] = kept_chunks
                    ud_fail_rec["chunk_states"] = kept_chunk_states
                add_wecom_undelivered(ud_fail_rec)
                refresh_cb = getattr(self, "_undelivered_refresh_cb", None)
                if callable(refresh_cb):
                    self._post_ui(refresh_cb)
        elif force_send:
            res = {
                "ok": False,
                "status": "失败",
                "detail": "企业微信长连接未在线，请先连接后再发送",
                "chatid": target_chatid,
                "remaining_chunks": [],
            }
            if undeliv_id:
                preserved_unconfirmed_off = [
                    str(c) for c in (pkg.get("preserved_unconfirmed_chunks") or []) if str(c or "").strip()
                ]
                restore_st = (
                    "unconfirmed"
                    if (
                        preserved_unconfirmed_off
                        or str(pkg.get("prior_delivery_state") or "").lower() == "unconfirmed"
                    )
                    else "unsent"
                )
                safe_off_reason = sanitize_undelivered_reason(res["detail"], privacy_mode=privacy_mode)
                update_wecom_undelivered(
                    undeliv_id,
                    {
                        "delivery_state": restore_st,
                        "reason": safe_off_reason,
                        "sending_started_at": 0.0,
                        "privacy_mode": privacy_mode,
                        "privacy_masked": privacy_mode,
                    },
                )
                refresh_cb = getattr(self, "_undelivered_refresh_cb", None)
                if callable(refresh_cb):
                    self._post_ui(refresh_cb)
        else:
            # P0 #1 & P1 #8: Store bot_id, original target_chatid, delivery_state='unsent', and privacy-safe metadata
            safe_sl_off = str(vis["status_label"] or "任务更新")
            add_wecom_undelivered(
                {
                    "event_name": event.get("event_name", "Stop"),
                    "workspace": "" if privacy_mode else (vis["workspace_name"] if include_ws else ""),
                    "summary": vis["summary"] if privacy_mode else summary_txt,
                    "title": safe_sl_off if privacy_mode else title,
                    "status_label": safe_sl_off,
                    "text": message,
                    "target_chatid": target_chatid,
                    "bot_id": cur_bot_id,
                    "delivery_state": "unsent",
                    "privacy_mode": privacy_mode,
                    "privacy_masked": privacy_mode,
                    "conversation_id": ev_cid,
                    "reason": sanitize_undelivered_reason(
                        "企业微信断线期间暂存（未自动重放）",
                        privacy_mode=privacy_mode,
                    ),
                }
            )
            res = {
                "ok": False,
                "status": "断线暂存",
                "detail": "企业微信未在线，已保存到「断线补发中心」（恢复后可手动选择补发）",
                "chatid": target_chatid,
                "remaining_chunks": [],
            }

        entry: dict[str, Any] = {
            "event_name": event.get("event_name", "Stop"),
            "status": res["status"],
            "channel": "企业微信长连接",
            "workspace": ws_for_record,
            "summary": summary_txt,
            "detail": res["detail"],
            "title": vis["status_label"] if privacy_mode else title,
            "message": message,
            "resend_message": message,
            "target_chatid": res["chatid"],
            "source_chatid": route_info.get("source_chatid", ""),
            "sender_userid": route_info.get("sender_userid", ""),
            "bot_id": cur_bot_id,
            "conversation_id": ev_cid,
            "remaining_chunks": res.get("remaining_chunks") or [],
            "pending_retry": False,
        }
        if pkg.get("resend_id"):
            entry["id"] = pkg["resend_id"]
        add_history_entry(entry)

        self._post_ui(self._reload_history_table)
        self._post_ui(self._refresh_health_sub_label)
        self._post_ui(lambda d=res["detail"], s=res["status"]: self.lbl_footer.configure(text=f"最近发送 [{s}]：{d}"))
        if cfg.get("show_tray_balloon", True) and self._tray and res["status"] != "断线暂存":
            if privacy_mode:
                balloon_head = vis["status_label"]
            else:
                ws_b = str(vis["workspace_name"] or "").strip() if include_ws else ""
                sum_b = str(summary_txt or "").strip()
                if ws_b and sum_b and ws_b not in sum_b:
                    balloon_head = f"[{ws_b}] {sum_b}"
                else:
                    balloon_head = sum_b or title
            self._tray.show_balloon(
                f"Antigravity 推送{res['status']}",
                f"{balloon_head}\n{res['detail']}",
            )

    # ------------------------------------------------------------------
    # Actions & Event Handlers
    # ------------------------------------------------------------------
    # Mobile-toggleable settings guarded against accidental Desktop Save overwrite
    _MOBILE_SYNC_BOOL_FIELDS: tuple[tuple[str, str, bool], ...] = (
        ("privacy_mode", "var_privacy_mode", False),
        ("push_only_when_away", "var_push_only_away", False),
        ("pretool_approval_enabled", "var_pretool_enabled", False),
        ("wecom_bot_single_bubble_push", "var_wcb_single_bubble", False),
        ("wecom_bot_adaptive_push_buttons", "var_wcb_adaptive_buttons", True),
        ("wecom_bot_advanced_cards", "var_wcb_advanced_cards", True),
        ("wecom_bot_stream_progress_enabled", "var_wcb_stream_progress", True),
        ("push_coalesce_enabled", "var_push_coalesce", False),
        ("wecom_bot_feedback_enabled", "var_wcb_feedback", True),
    )
    _MOBILE_SYNC_STR_FIELDS: tuple[tuple[str, str, str], ...] = (
        ("remote_exec_engine", "var_remote_engine", "desktop"),
        ("reply_digest_mode", "var_digest_mode", "summary"),
        ("push_mode", "var_push_mode", "standard"),
        ("push_mode_group", "var_push_mode_group", "minimal"),
    )
    _MOBILE_SYNC_INT_FIELDS: tuple[tuple[str, str, int], ...] = (
        ("max_reply_chars", "var_max_reply", 400),
    )

    def _remote_sync_var_map(self) -> dict[str, tk.StringVar]:
        return {
            "remote_cwd": self.var_remote_cwd,
            "remote_mode_agy": self.var_remote_agy_mode,
            "remote_model": self.var_remote_model,
            "wecom_bot_default_chatid": self.var_wcb_chatid,
        }

    def _record_remote_ui_snapshot(self, disk_cfg: dict[str, Any] | None = None) -> None:
        self._remote_ui_snapshot = {
            k: var.get().strip() for k, var in self._remote_sync_var_map().items()
        }
        src_cfg = disk_cfg if isinstance(disk_cfg, dict) else getattr(self, "cfg", None)
        if not isinstance(src_cfg, dict):
            src_cfg = load_config()
        disk_snap: dict[str, str] = {}
        var_mode = getattr(self, "var_inbound_media_mode", None)
        if var_mode is not None:
            self._remote_ui_snapshot["inbound_media_mode"] = _inbound_mode_to_code(var_mode.get())
        var_lock_slots = getattr(self, "var_lock_slots", None)
        if var_lock_slots is not None:
            self._remote_ui_snapshot["lock_conv_slots"] = "1" if var_lock_slots.get() else "0"
        for cfg_key, attr_name, default_bool in self._MOBILE_SYNC_BOOL_FIELDS:
            var_b = getattr(self, attr_name, None)
            if var_b is not None:
                self._remote_ui_snapshot[cfg_key] = "1" if bool(var_b.get()) else "0"
                disk_snap[cfg_key] = "1" if bool(src_cfg.get(cfg_key, default_bool)) else "0"
        for cfg_key, attr_name, default_str in self._MOBILE_SYNC_STR_FIELDS:
            var_s = getattr(self, attr_name, None)
            if var_s is not None:
                self._remote_ui_snapshot[cfg_key] = _norm_mobile_str_field(cfg_key, var_s.get(), default_str)
                raw_disk_s = src_cfg[cfg_key] if cfg_key in src_cfg else default_str
                disk_snap[cfg_key] = _norm_mobile_str_field(cfg_key, raw_disk_s, default_str)
        for cfg_key, attr_name, default_int in self._MOBILE_SYNC_INT_FIELDS:
            var_i = getattr(self, attr_name, None)
            if var_i is not None:
                try:
                    ui_i = str(int(var_i.get()))
                except (TypeError, ValueError, tk.TclError):
                    ui_i = str(default_int)
                try:
                    disk_i = str(int(src_cfg.get(cfg_key, default_int)))
                except (TypeError, ValueError):
                    disk_i = str(default_int)
                self._remote_ui_snapshot[cfg_key] = ui_i
                disk_snap[cfg_key] = disk_i
        self._remote_disk_snapshot = disk_snap
        self._remote_selection_version_snapshot = int(src_cfg.get("remote_selection_version") or 0)

    def _on_remote_config_changed(self) -> None:
        """Triggered immediately via WeComBotPool.on_config_changed when mobile updates settings."""
        if getattr(self, "_ui_closing", False):
            return
        try:
            self._sync_remote_fields_from_disk()
            self._refresh_master_badge()
            self._refresh_health_sub_label()
            self._update_preview()
        except Exception as exc:
            append_log(f"移动端配置变更同步桌面 UI 异常: {exc}")

    def _sync_remote_fields_from_disk(self) -> None:
        """Pull remotely updated fields into UI vars and in-memory `self.cfg` without clobbering local edits."""
        disk_cfg = load_config()
        mem_cfg = getattr(self, "cfg", None)
        if not isinstance(mem_cfg, dict):
            mem_cfg = dict(disk_cfg)
            self.cfg = mem_cfg
        for passthrough_k in (
            "remote_conv_id",
            "remote_conv_state",
            "remote_project_id",
            "remote_project_name",
            "remote_selection_version",
            "dnd_until_ts",
            "dnd_allow_urgent",
            "push_mode_overrides",
        ):
            if passthrough_k in disk_cfg:
                mem_cfg[passthrough_k] = disk_cfg[passthrough_k]
        snap_map = getattr(self, "_remote_ui_snapshot", None)
        if not isinstance(snap_map, dict):
            snap_map = {}
            self._remote_ui_snapshot = snap_map
        disk_snap_map = getattr(self, "_remote_disk_snapshot", None)
        if not isinstance(disk_snap_map, dict):
            disk_snap_map = {}
            self._remote_disk_snapshot = disk_snap_map
        cwd_edited_in_ui = False
        for key, var in self._remote_sync_var_map().items():
            cur_ui = var.get().strip()
            snap = snap_map.get(key, cur_ui)
            disk_val = str(disk_cfg.get(key) or "").strip()
            mem_cfg[key] = disk_val
            if cur_ui == snap:
                if disk_val != cur_ui:
                    var.set(disk_val)
                    snap_map[key] = disk_val
            elif key == "remote_cwd":
                cwd_edited_in_ui = True
        if not cwd_edited_in_ui:
            self._remote_selection_version_snapshot = int(disk_cfg.get("remote_selection_version") or 0)
        var_mode = getattr(self, "var_inbound_media_mode", None)
        disk_mode = _inbound_mode_to_code(disk_cfg.get("inbound_media_mode", "stage"))
        mem_cfg["inbound_media_mode"] = disk_mode
        if var_mode is not None:
            cur_mode_code = _inbound_mode_to_code(var_mode.get())
            snap_mode = snap_map.get("inbound_media_mode", cur_mode_code)
            if cur_mode_code == snap_mode and disk_mode != cur_mode_code:
                var_mode.set(_inbound_mode_to_label(disk_mode))
                snap_map["inbound_media_mode"] = disk_mode
        var_lock_slots = getattr(self, "var_lock_slots", None)
        disk_lock_bool = bool(disk_cfg.get("lock_conv_slots", False))
        mem_cfg["lock_conv_slots"] = disk_lock_bool
        if var_lock_slots is not None:
            cur_lock = "1" if var_lock_slots.get() else "0"
            snap_lock = snap_map.get("lock_conv_slots", cur_lock)
            disk_lock = "1" if disk_lock_bool else "0"
            if cur_lock == snap_lock and disk_lock != cur_lock:
                var_lock_slots.set(disk_lock == "1")
                snap_map["lock_conv_slots"] = disk_lock
        snap_pt = disk_snap_map.get(
            "pretool_approval_enabled",
            snap_map.get("pretool_approval_enabled"),
        )
        if snap_pt is None:
            var_pt = getattr(self, "var_pretool_enabled", None)
            if var_pt is not None:
                snap_pt = "1" if bool(var_pt.get()) else "0"
        disk_pt = "1" if bool(disk_cfg.get("pretool_approval_enabled", False)) else "0"
        for cfg_key, attr_name, default_bool in self._MOBILE_SYNC_BOOL_FIELDS:
            disk_b = bool(disk_cfg.get(cfg_key, default_bool))
            mem_cfg[cfg_key] = disk_b
            var_b = getattr(self, attr_name, None)
            if var_b is None:
                continue
            cur_val = "1" if bool(var_b.get()) else "0"
            snap_val = snap_map.get(cfg_key, cur_val)
            disk_val = "1" if disk_b else "0"
            if cur_val == snap_val:
                if disk_val != cur_val:
                    var_b.set(disk_b)
                snap_map[cfg_key] = disk_val
                disk_snap_map[cfg_key] = disk_val
        if snap_pt is not None and snap_pt != disk_pt:
            if getattr(self, "var_pretool_enabled", None) is None:
                disk_snap_map["pretool_approval_enabled"] = disk_pt
            try:
                hk = get_global_hook_status()
                if hk.get("installed") and hk.get("raw_enabled", hk.get("enabled")) and hk.get("needs_sync"):
                    install_global_hook(enabled=True)
                    append_log(
                        f"检测到手机端切换高危操作审批（{'开启' if disk_pt == '1' else '关闭'}），已自动同步更新全局 hooks.json"
                    )
            except Exception as exc:
                append_log(f"手机端切换高危操作审批后自动同步全局 Hook 失败: {exc}")
        elif "pretool_approval_enabled" not in disk_snap_map and getattr(self, "var_pretool_enabled", None) is None:
            disk_snap_map["pretool_approval_enabled"] = disk_pt
        for cfg_key, attr_name, default_str in self._MOBILE_SYNC_STR_FIELDS:
            raw_disk_s = disk_cfg[cfg_key] if cfg_key in disk_cfg else default_str
            disk_val = _norm_mobile_str_field(cfg_key, raw_disk_s, default_str)
            mem_cfg[cfg_key] = disk_val
            var_s = getattr(self, attr_name, None)
            if var_s is None:
                continue
            cur_val = _norm_mobile_str_field(cfg_key, var_s.get(), default_str)
            snap_val = snap_map.get(cfg_key, cur_val)
            if cur_val == snap_val:
                if disk_val != cur_val:
                    var_s.set(disk_val)
                snap_map[cfg_key] = disk_val
                disk_snap_map[cfg_key] = disk_val
        self._refresh_push_mode_override_label()
        if hasattr(self, "lbl_push_mode_desc") and hasattr(self, "var_push_mode"):
            try:
                pm_now = normalize_push_mode(self.var_push_mode.get(), allow_empty=False, default="standard")
                self.lbl_push_mode_desc.configure(text=f"当前档位说明：{PUSH_MODE_DESCRIPTIONS.get(pm_now, '')}")
            except tk.TclError:
                pass
        for cfg_key, attr_name, default_int in self._MOBILE_SYNC_INT_FIELDS:
            try:
                disk_i = int(disk_cfg.get(cfg_key, default_int))
            except (TypeError, ValueError):
                disk_i = default_int
            mem_cfg[cfg_key] = disk_i
            var_i = getattr(self, attr_name, None)
            if var_i is None:
                continue
            try:
                cur_i = int(var_i.get())
            except (TypeError, ValueError, tk.TclError):
                cur_i = default_int
            cur_tok = str(cur_i)
            snap_tok = snap_map.get(cfg_key, cur_tok)
            disk_tok = str(disk_i)
            if cur_tok == snap_tok:
                if disk_tok != cur_tok:
                    var_i.set(disk_i)
                snap_map[cfg_key] = disk_tok
                disk_snap_map[cfg_key] = disk_tok

    def _collect_ui_config_patch(
        self,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], int | None]:
        """Collect UI-managed settings separately from remote selection fields so saving never clobbers
        concurrent mobile conversation/project switches.

        Returns `(preview_cfg, non_selection_updates, selection_updates, expected_selection_version)`.
        """
        c = dict(load_config())
        try:
            port_val = int(str(self.var_port.get()).strip())
        except (TypeError, ValueError, tk.TclError) as exc:
            raise ValueError("本地监听端口必须是 1024 ~ 65535 之间的整数") from exc
        try:
            max_task_val = int(self.var_max_task.get())
            max_reply_val = int(self.var_max_reply.get())
            timeout_val = int(self.var_remote_timeout.get())
        except (TypeError, ValueError, tk.TclError) as exc:
            raise ValueError("字数上限与超时时间必须填写有效整数") from exc
        try:
            away_idle_val = int(self.var_away_idle_minutes.get())
        except (TypeError, ValueError, tk.TclError) as exc:
            raise ValueError("离开判定空闲分钟数必须是 1 ~ 120 之间的整数") from exc

        updates: dict[str, Any] = {
            "enabled": self.var_enabled.get(),
            "remote_control_enabled": self.var_remote_control.get(),
            "server_port": port_val,
            "notify_on_stop": self.var_notify_stop.get(),
            "notify_on_session_start": self.var_notify_start.get(),
            "skip_user_canceled": self.var_skip_canceled.get(),
            "skip_subagent_hooks": self.var_skip_subagent.get(),
            "away_idle_minutes": away_idle_val,
            "away_always_push_remote_tasks": self.var_away_push_remote.get(),
            "message_style": self.var_msg_style.get().strip() or "card",
            "include_workspace": self.var_inc_workspace.get(),
            "include_model": self.var_inc_model.get(),
            "include_task_desc": self.var_inc_task.get(),
            "include_latest_reply": self.var_inc_reply.get(),
            "include_footer_hint": self.var_inc_footer.get(),
            "title_prefix": self.var_title_prefix.get().strip(),
            "max_task_chars": max_task_val,
            "remote_skip_permissions": self.var_remote_skip_perm.get(),
            "remote_timeout_sec": timeout_val,
            "wecom_bot_auto_start": self.var_wcb_auto.get(),
            "wecom_bot_push_hooks": self.var_wcb_push_hooks.get(),
            "wecom_bot_interactive_cards": self.var_wcb_interactive_cards.get(),
            "wecom_bot_push_action_card": self.var_wcb_push_action_card.get().strip() or "smart",
            "wecom_bot_accept_inbound_media": self.var_wcb_accept_media.get(),
            "wecom_bot_ws_url": self.var_wcb_ws_url.get().strip() or DEFAULT_WECOM_WS_URL,
            "wecom_bot_id": self.var_wcb_id.get().strip(),
            "wecom_bot_secret": self.var_wcb_secret.get().strip(),
            "wecom_bot_allowed_users": self.var_wcb_allowed.get().strip(),
            "minimize_to_tray": self.var_min_tray.get(),
            "show_tray_balloon": self.var_balloon.get(),
        }
        selection_updates: dict[str, Any] = {}
        snap_map = getattr(self, "_remote_ui_snapshot", None)
        if not isinstance(snap_map, dict):
            snap_map = {}
        disk_snap_map = getattr(self, "_remote_disk_snapshot", None)
        if not isinstance(disk_snap_map, dict):
            disk_snap_map = {}
        # Only overwrite remotely-mutable fields if the user actually modified them in the GUI
        for key, var in self._remote_sync_var_map().items():
            cur_ui = var.get().strip()
            if cur_ui != snap_map.get(key):
                if key in REMOTE_SELECTION_FIELDS:
                    selection_updates[key] = cur_ui
                else:
                    updates[key] = cur_ui
        var_model_presets = getattr(self, "var_remote_model_presets", None)
        if var_model_presets is not None:
            updates["remote_model_presets"] = var_model_presets.get().strip()
        var_skip_non_idle = getattr(self, "var_skip_non_idle_stop", None)
        if var_skip_non_idle is not None:
            updates["skip_non_idle_stop"] = bool(var_skip_non_idle.get())
        var_in_mode = getattr(self, "var_inbound_media_mode", None)
        if var_in_mode is not None:
            cur_in_mode = _inbound_mode_to_code(var_in_mode.get())
            if cur_in_mode != snap_map.get("inbound_media_mode"):
                updates["inbound_media_mode"] = cur_in_mode
            elif "inbound_media_mode" not in c:
                updates["inbound_media_mode"] = cur_in_mode
        var_lock_slots = getattr(self, "var_lock_slots", None)
        if var_lock_slots is not None:
            cur_lock = "1" if var_lock_slots.get() else "0"
            if cur_lock != snap_map.get("lock_conv_slots"):
                updates["lock_conv_slots"] = cur_lock == "1"
        for cfg_key, attr_name, default_bool in self._MOBILE_SYNC_BOOL_FIELDS:
            var_b = getattr(self, attr_name, None)
            if var_b is None:
                continue
            cur_bool = bool(var_b.get())
            cur_tok = "1" if cur_bool else "0"
            snap_ui = snap_map.get(cfg_key)
            snap_disk = disk_snap_map.get(cfg_key)
            disk_now = "1" if bool(c.get(cfg_key, default_bool)) else "0"
            if (snap_ui is None) or (cur_tok != snap_ui) or (
                snap_disk is not None and disk_now == snap_disk and cur_tok != disk_now
            ):
                updates[cfg_key] = cur_bool
        for cfg_key, attr_name, default_str in self._MOBILE_SYNC_STR_FIELDS:
            var_s = getattr(self, attr_name, None)
            if var_s is None:
                continue
            cur_str = _norm_mobile_str_field(cfg_key, var_s.get(), default_str)
            snap_ui = snap_map.get(cfg_key)
            snap_disk = disk_snap_map.get(cfg_key)
            raw_disk_now = c[cfg_key] if cfg_key in c else default_str
            disk_now = _norm_mobile_str_field(cfg_key, raw_disk_now, default_str)
            if (snap_ui is None) or (cur_str != snap_ui) or (
                snap_disk is not None and disk_now == snap_disk and cur_str != disk_now
            ):
                updates[cfg_key] = cur_str
        for cfg_key, attr_name, default_int in self._MOBILE_SYNC_INT_FIELDS:
            var_i = getattr(self, attr_name, None)
            if var_i is None:
                continue
            cur_int = max_reply_val if cfg_key == "max_reply_chars" else int(var_i.get())
            cur_tok = str(cur_int)
            snap_ui = snap_map.get(cfg_key)
            snap_disk = disk_snap_map.get(cfg_key)
            try:
                disk_now = str(int(c.get(cfg_key, default_int)))
            except (TypeError, ValueError):
                disk_now = str(default_int)
            if (snap_ui is None) or (cur_tok != snap_ui) or (
                snap_disk is not None and disk_now == snap_disk and cur_tok != disk_now
            ):
                updates[cfg_key] = cur_int
        var_in_dir = getattr(self, "var_inbound_media_save_dir", None)
        if var_in_dir is not None:
            updates["inbound_media_save_dir"] = var_in_dir.get().strip()

        # P0-1 & P0-4 settings (collected defensively for partial-UI unit tests)
        var_wait_en = getattr(self, "var_waiting_reminder", None)
        if var_wait_en is not None:
            updates["waiting_reminder_enabled"] = bool(var_wait_en.get())
        var_wait_sec = getattr(self, "var_waiting_delay_sec", None)
        if var_wait_sec is not None:
            try:
                updates["waiting_reminder_delay_sec"] = int(var_wait_sec.get())
            except (TypeError, ValueError, tk.TclError) as exc:
                raise ValueError("等待用户输入提醒延迟必须是 5 ~ 600 之间的整数") from exc
        var_pt_to = getattr(self, "var_pretool_timeout_sec", None)
        if var_pt_to is not None:
            try:
                updates["pretool_timeout_sec"] = int(var_pt_to.get())
            except (TypeError, ValueError, tk.TclError) as exc:
                raise ValueError("高危审批超时时间必须是 15 ~ 600 之间的整数") from exc
        var_pt_act = getattr(self, "var_pretool_timeout_action", None)
        if var_pt_act is not None:
            updates["pretool_timeout_action"] = str(var_pt_act.get() or "deny").strip().lower() or "deny"
        var_pt_away = getattr(self, "var_pretool_respect_away", None)
        if var_pt_away is not None:
            updates["pretool_respect_away_policy"] = bool(var_pt_away.get())
        var_pt_rules = getattr(self, "var_pretool_custom_rules", None)
        if var_pt_rules is not None:
            updates["pretool_custom_rules"] = str(var_pt_rules.get() or "").strip()
        var_ask_en = getattr(self, "var_wecom_ask_enabled", None)
        if var_ask_en is not None:
            updates["wecom_ask_enabled"] = bool(var_ask_en.get())
        var_ask_to = getattr(self, "var_wecom_ask_timeout_sec", None)
        if var_ask_to is not None:
            try:
                updates["wecom_ask_default_timeout_sec"] = int(var_ask_to.get())
            except (TypeError, ValueError, tk.TclError) as exc:
                raise ValueError("主动提问默认超时时间必须是 15 ~ 1800 之间的整数") from exc
        var_aq_en = getattr(self, "var_ask_question_sync_enabled", None)
        if var_aq_en is not None:
            updates["ask_question_sync_enabled"] = bool(var_aq_en.get())
        var_aq_to = getattr(self, "var_ask_question_sync_timeout_sec", None)
        if var_aq_to is not None:
            try:
                updates["ask_question_sync_timeout_sec"] = int(var_aq_to.get())
            except (TypeError, ValueError, tk.TclError) as exc:
                raise ValueError("对话选择同步超时时间必须是 15 ~ 1800 之间的整数") from exc
        var_aq_away = getattr(self, "var_ask_question_sync_respect_away", None)
        if var_aq_away is not None:
            updates["ask_question_sync_respect_away_policy"] = bool(var_aq_away.get())

        panel_pb = getattr(self, "_project_bots_panel", None)
        if panel_pb is not None:
            updates["wecom_project_bots"] = panel_pb.get_bots()

        c.update(updates)
        c.update(selection_updates)
        validate_config_values(c)
        expected_ver = getattr(self, "_remote_selection_version_snapshot", None)
        if expected_ver is None:
            expected_ver = int(c.get("remote_selection_version") or 0)
        return c, updates, selection_updates, int(expected_ver)

    def _collect_cfg_from_ui(self) -> dict[str, Any]:
        preview_cfg, _, _, _ = self._collect_ui_config_patch()
        return preview_cfg

    def _save_from_ui(self, silent: bool = False) -> bool:
        try:
            old_cfg = dict(self.cfg or load_config())
            old_creds = (
                str(old_cfg.get("wecom_bot_id") or "").strip(),
                str(old_cfg.get("wecom_bot_secret") or "").strip(),
                str(old_cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip(),
            )
            old_port = self._http.port if self._http else int(old_cfg.get("server_port", 18765))
            new_cfg, partial_updates, selection_updates, expected_sel_ver = self._collect_ui_config_patch()
            save_result: dict[str, Any] = {}
            ok, new_http, err_msg = switch_http_bridge_and_save(
                self._http,
                new_cfg,
                on_notify=self._enqueue_from_http,
                on_show=lambda: self._post_ui(self._show_window),
                on_send_file=self._handle_bridge_send_file,
                on_notify_balloon=self._handle_bridge_notify_balloon,
                get_status=self._get_bridge_ping_status,
                on_pretool=self._handle_bridge_pretool,
                on_ask=self._handle_bridge_ask,
                partial_updates=partial_updates,
                selection_updates=selection_updates,
                expected_selection_version=expected_sel_ver,
                save_result=save_result,
            )
            if not ok:
                self.var_port.set(str(old_port))
                messagebox.showwarning(APP_NAME, err_msg)
                return False
            self._http = new_http
            self._http_ok = bool(new_http is not None and new_http.is_running())
            self.cfg = load_config()

            # Desktop P1 #1 & P1-16: Credential or gateway change avoids primary/project state split & never blocks Tk
            new_creds = (
                str(self.cfg.get("wecom_bot_id") or "").strip(),
                str(self.cfg.get("wecom_bot_secret") or "").strip(),
                str(self.cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip(),
            )
            creds_changed = new_creds != old_creds
            has_primary_creds = bool(new_creds[0] and new_creds[1])
            was_running = bool(self._wecom_bot.is_running()) if getattr(self, "_wecom_bot", None) else False
            explicitly_stopped = bool(getattr(self, "_wcb_user_stopped", False))
            had_any_old_creds = bool(old_creds[0] and old_creds[1]) or any(
                b.get("enabled", True) and b.get("bot_id") and b.get("secret")
                for b in normalize_project_bots_list(old_cfg.get("wecom_project_bots"))
            )
            should_connect = was_running or (
                bool(self.cfg.get("wecom_bot_auto_start", True))
                and (not explicitly_stopped)
                and (
                    bool(getattr(self, "_wcb_pool_desired_running", False))
                    or (creds_changed and has_primary_creds and not had_any_old_creds)
                )
            )
            reconn_note = ""
            bot_ref = getattr(self, "_wecom_bot", None)
            cfg_for_bot = dict(self.cfg)
            if creds_changed and bot_ref is not None:
                self._active_wcb_bot_id = ""
                self._pairing_candidate = {}
                if hasattr(self, "lbl_wcb_candidate"):
                    self.lbl_wcb_candidate.configure(
                        text="待配对状态：凭据已变更，请先连接机器人并由手机发「配对」重新核验。",
                        style="Muted.TLabel",
                    )
                if isinstance(bot_ref, WeComBotPool):
                    if has_primary_creds and should_connect:
                        self._wcb_pool_desired_running = True
                        self._enqueue_bot_lifecycle_op(
                            "正在重连...",
                            lambda b=bot_ref, c=cfg_for_bot: (
                                b.primary.stop(),
                                b.primary.start(c),
                                b.sync_project_bots(c, auto_start=True),
                            ),
                            wait_if_mock=True,
                        )
                        reconn_note = f"（主机器人凭据/网关已变更，正使用 {_mask_bot_id(new_creds[0])} 重新连接）"
                    elif has_primary_creds:
                        self._enqueue_bot_lifecycle_op(
                            "正在更新配置...",
                            lambda b=bot_ref, c=cfg_for_bot: (
                                b.primary.stop() if b.primary.is_running() else None,
                                b.sync_project_bots(c, auto_start=False),
                            ),
                            wait_if_mock=True,
                        )
                        reconn_note = f"（主机器人凭据/网关已更新，连接池当前离线，点击「启动企业微信长连接」后生效）"
                    else:
                        self._enqueue_bot_lifecycle_op(
                            "正在断开主机器人...",
                            lambda b=bot_ref, c=cfg_for_bot, a=should_connect: (
                                b.primary.stop(),
                                b.sync_project_bots(c, auto_start=a),
                            ),
                            wait_if_mock=True,
                        )
                        reconn_note = "（主机器人凭据已清空，已断开并保持离线）"
                elif has_primary_creds and should_connect:
                    self._wcb_pool_desired_running = True
                    self._enqueue_bot_lifecycle_op(
                        "正在重连...",
                        lambda b=bot_ref, c=cfg_for_bot: (b.stop(), b.start(c)),
                        wait_if_mock=True,
                    )
                    reconn_note = f"（凭据/网关已变更，正使用 {_mask_bot_id(new_creds[0])} 重新连接）"
                elif has_primary_creds:
                    if hasattr(bot_ref, "sync_project_bots"):
                        self._enqueue_bot_lifecycle_op(
                            "正在更新配置...",
                            lambda b=bot_ref, c=cfg_for_bot: b.sync_project_bots(c, auto_start=False),
                            wait_if_mock=True,
                        )
                    reconn_note = "（凭据/网关已更新，连接当前离线，点击「启动企业微信长连接」后生效）"
                else:
                    self._enqueue_bot_lifecycle_op(
                        "正在断开...",
                        lambda b=bot_ref, c=cfg_for_bot, a=should_connect: (
                            b.stop(),
                            b.sync_project_bots(c, auto_start=a) if hasattr(b, "sync_project_bots") else None,
                        ),
                        wait_if_mock=True,
                    )
                    reconn_note = "（主机器人凭据已清空，已断开并保持离线）"
            elif bot_ref is not None and hasattr(bot_ref, "sync_project_bots"):
                self._enqueue_bot_lifecycle_op(
                    "正在同步机器人...",
                    lambda b=bot_ref, c=cfg_for_bot, a=should_connect: b.sync_project_bots(c, auto_start=a),
                    wait_if_mock=True,
                )

            if selection_updates and save_result.get("selection_applied") is False:
                # Phone updated conversation/workspace concurrently; keep phone's newer selection & refresh GUI field
                self.var_remote_cwd.set(str(self.cfg.get("remote_cwd") or "").strip())
                reconn_note += "（检测到手机端刚切换了对话/工作目录，已保留手机端最新选择）"

            # Automatically keep hooks.json in sync when Stop / SessionStart / PreToolUse settings changed
            try:
                hk = get_global_hook_status()
                if hk.get("installed") and hk.get("raw_enabled", hk.get("enabled")) and (
                    hk.get("needs_sync") or bool(hk.get("missing_hooks"))
                ):
                    install_global_hook(enabled=True)
            except Exception as exc:
                append_log(f"保存设置后同步全局 Hook 失败: {exc}")
            self._sync_remote_fields_from_disk()
            self._record_remote_ui_snapshot(self.cfg)
            self._update_preview()
            self._refresh_all_status()
            self.lbl_footer.configure(text=f"设置已保存 ({datetime.now().strftime('%H:%M:%S')}){reconn_note}")
            if not silent:
                messagebox.showinfo(APP_NAME, f"设置已保存并立即生效。{reconn_note}")
            return True
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"保存设置失败：{exc}")
            return False

    def _save_single_toggle(
        self,
        field_name: str,
        var: tk.BooleanVar,
        *,
        label: str,
        on_after: Callable[[bool], str] | None = None,
    ) -> bool:
        """Desktop P1 #2: Persist a single pause/resume switch independently of unrelated form validation errors."""
        old_val = bool(self.cfg.get(field_name, True))
        new_val = not old_val
        var.set(new_val)
        try:
            update_config_fields({field_name: new_val})
            self.cfg = load_config()
        except Exception as exc:
            var.set(old_val)
            self._refresh_master_badge()
            messagebox.showerror(APP_NAME, f"保存「{label}」状态失败，已恢复原状态：{exc}")
            return False

        extra = ""
        if callable(on_after):
            try:
                extra = str(on_after(new_val) or "")
            except Exception:
                extra = ""
        self._refresh_master_badge()
        self._refresh_health_sub_label()
        state_word = "已启用" if new_val else "已暂停"
        if hasattr(self, "lbl_footer"):
            self.lbl_footer.configure(text=f"{label}{state_word}{extra}")
        return True

    def _toggle_enabled(self) -> None:
        self._save_single_toggle("enabled", self.var_enabled, label="普通推送")

    def _toggle_remote_control(self) -> None:
        def _after_remote_toggle(is_enabled: bool) -> str:
            if not is_enabled and getattr(self, "_gate", None) is not None:
                handed = self._gate.handoff_pending_approvals_to_desktop(
                    "电脑端已暂停远程控制，高危操作已转回电脑端确认"
                )
                cancelled_asks = self._gate.cancel_pending_asks_on_pause(
                    "电脑端已暂停远程控制，主动提问已取消"
                )
                self._refresh_tasks_panel()
                parts: list[str] = []
                if handed:
                    parts.append(f"已将 {len(handed)} 项待审批高危操作立即转回桌面确认")
                if cancelled_asks:
                    parts.append(f"已取消 {len(cancelled_asks)} 项进行中的主动提问")
                if parts:
                    return f"（{'，'.join(parts)}）"
            self._refresh_tasks_panel()
            return ""

        self._save_single_toggle(
            "remote_control_enabled",
            self.var_remote_control,
            label="远程控制",
            on_after=_after_remote_toggle,
        )

    def _refresh_master_badge(self) -> None:
        enabled = bool(self.cfg.get("enabled", True))
        if hasattr(self, "lbl_master"):
            if enabled:
                self.lbl_master.configure(text="● 普通推送: 开", style="Good.TLabel")
                self.btn_toggle.configure(text="暂停推送", style="Subtle.TButton")
            else:
                self.lbl_master.configure(text="○ 普通推送: 停", style="Warn.TLabel")
                self.btn_toggle.configure(text="恢复推送", style="Success.TButton")

        rc_enabled = bool(self.cfg.get("remote_control_enabled", True))
        if hasattr(self, "lbl_remote_ctl"):
            if rc_enabled:
                self.lbl_remote_ctl.configure(text="● 远控: 开", style="Good.TLabel")
                self.btn_toggle_remote.configure(text="暂停远控", style="Subtle.TButton")
            else:
                self.lbl_remote_ctl.configure(text="○ 远控: 停", style="Warn.TLabel")
                self.btn_toggle_remote.configure(text="恢复远控", style="Success.TButton")

        if hasattr(self, "lbl_approval_route"):
            wcb_connected = bool(self._wecom_bot.get_status()[0]) if getattr(self, "_wecom_bot", None) else False
            apv_txt, apv_style = _compute_pretool_route_badge(self.cfg, wcb_connected)
            self.lbl_approval_route.configure(text=apv_txt, style=apv_style)

        if self._tray:
            self._tray.update_tooltip(
                f"{APP_NAME}（推送{'开' if enabled else '停'} · 远控{'开' if rc_enabled else '停'}）"
            )

    def _refresh_health_sub_label(self) -> None:
        if not hasattr(self, "lbl_health_sub"):
            return
        cfg = self.cfg
        raw_target = str(cfg.get("wecom_bot_default_chatid") or "").strip()
        if raw_target:
            short_t = raw_target if len(raw_target) <= 26 else f"{raw_target[:22]}…"
            is_grp = _is_group_chat_target(raw_target, cfg)
            target_disp = f"【群聊】{short_t}" if is_grp else short_t
        else:
            target_disp = "未绑定"
        wl = "已锁定" if str(cfg.get("wecom_bot_allowed_users") or "").strip() else "未配对"
        undeliv_cnt = len(load_wecom_undelivered())
        if hasattr(self, "btn_undelivered"):
            self.btn_undelivered.configure(text=f"断线补发中心 ({undeliv_cnt})")
        self.lbl_health_sub.configure(
            text=(
                f"收件人: {target_disp} · 白名单: {wl} · 暂存: {undeliv_cnt} · "
                f"最近事件: Hook {self._last_hook_event_at or '无'} / 企微 {self._last_wcb_event_at or '无'}"
            )
        )

    def _refresh_all_status(self) -> None:
        self._sync_remote_fields_from_disk()
        self.cfg = load_config()
        self._refresh_master_badge()

        hook_st = get_global_hook_status()
        missing_h = list(hook_st.get("missing_hooks") or [])
        mismatched_h = list(hook_st.get("mismatched_hooks") or [])
        if hook_st.get("enabled") and not missing_h and not mismatched_h and not hook_st.get("needs_sync"):
            self.lbl_hook.configure(text="Hook: 已接入", style="Good.TLabel")
        elif hook_st.get("installed"):
            if missing_h:
                self.lbl_hook.configure(text=f"Hook: 缺{'/'.join(missing_h)}", style="Warn.TLabel")
            elif mismatched_h or hook_st.get("needs_sync"):
                self.lbl_hook.configure(text="Hook: 需同步", style="Warn.TLabel")
            else:
                self.lbl_hook.configure(text="Hook: 已禁用", style="Warn.TLabel")
        else:
            self.lbl_hook.configure(text="Hook: 未接入", style="Bad.TLabel")
        self.lbl_hook_detail.configure(text=f"状态：{hook_st['detail']}")
        if hasattr(self, "lbl_hook_breakdown"):
            hooks_map = hook_st.get("hooks") if isinstance(hook_st.get("hooks"), dict) else {}
            parts = []
            for hname, hlabel in (
                ("Stop", "Stop"),
                ("SessionStart", "SessionStart"),
                ("PreToolUse", "PreToolUse"),
                ("PreToolUseAsk", "AskQuestion"),
            ):
                hi = hooks_map.get(hname) if isinstance(hooks_map.get(hname), dict) else {}
                pres = bool(hi.get("present"))
                want = bool(hi.get("wanted"))
                cmd_ok = bool(hi.get("command_matches", True))
                if pres and cmd_ok:
                    if hname in ("PreToolUse", "PreToolUseAsk") and want and not (
                        hi.get("matcher_matches", True) and hi.get("timeout_ok", True)
                    ):
                        icon = "◐"
                        st_word = "需同步"
                    elif hname in ("PreToolUse", "PreToolUseAsk") and not want:
                        icon = "◐"
                        st_word = "残留(已关闭)"
                    else:
                        icon = "●"
                        st_word = "正常"
                elif pres:
                    icon = "◐"
                    st_word = "命令需同步"
                elif want:
                    icon = "✕"
                    st_word = "缺失(当前功能已启用)"
                else:
                    icon = "○"
                    st_word = "未启用"
                parts.append(f"{icon} {hlabel}: {st_word}")
            self.lbl_hook_breakdown.configure(
                text="分项检测：" + "   ".join(parts),
                style="Warn.TLabel" if (missing_h or mismatched_h or hook_st.get("needs_sync")) else "Muted.TLabel",
            )

        if hasattr(self, "lbl_http"):
            port_now = self._http.port if self._http else int(self.cfg.get("server_port", 18765))
            if self._http_ok:
                self.lbl_http.configure(text=f"监听: :{port_now}", style="Good.TLabel")
            else:
                self.lbl_http.configure(text=f"监听: :{port_now}失败", style="Bad.TLabel")

        connected, status_txt, _ = self._wecom_bot.get_status()
        self._on_wcb_status(connected, status_txt)
        self._refresh_health_sub_label()
        self._refresh_tasks_panel()
        self._refresh_onboarding_hint()

        self.btn_autostart.configure(
            text="取消开机自启" if _startup_shortcut_path().exists() else "开启开机自启"
        )
        if hasattr(self, "btn_sendto"):
            self.btn_sendto.configure(
                text="移除右键「发送到企业微信」" if _sendto_shortcut_path().exists() else "添加右键「发送到企业微信」"
            )

    def _on_run_self_check(self) -> None:
        """Run a non-destructive one-click connection self-check without sending any real WeCom message."""
        self.lbl_footer.configure(text="正在执行一键连接自检（不发送真实消息）...")
        cfg_snap = dict(load_config())
        port_now = self._http.port if self._http else int(cfg_snap.get("server_port", 18765))
        http_ok = bool(self._http_ok)
        tray_ok = self._is_tray_active()
        wcb_ok, wcb_txt, _ = self._wecom_bot.get_status()
        prim_ok, prim_txt = _bot_get_primary_status(self._wecom_bot)
        active_bid = self._get_active_bot_id(cfg_snap)
        bot_statuses = (
            self._wecom_bot.get_bot_statuses(cfg_snap) if hasattr(self._wecom_bot, "get_bot_statuses") else None
        )
        last_hook = self._last_hook_event_at
        last_wcb = self._last_wcb_event_at

        def _worker() -> None:
            results = run_connection_self_check(
                cfg=cfg_snap,
                http_port=port_now,
                http_ok=http_ok,
                tray_ok=tray_ok,
                wecom_connected=wcb_ok,
                wecom_status_text=wcb_txt,
                last_hook_at=last_hook,
                last_wcb_at=last_wcb,
                active_bot_id=active_bid,
                bot_statuses=bot_statuses,
                primary_connected=prim_ok,
                primary_status_text=prim_txt,
            )

            def _show() -> None:
                self.lbl_footer.configure(text="一键自检完成")
                icons = {"ok": "✅", "warn": "⚠️", "fail": "❌"}
                lines = ["【一键连接自检报告（只读检查，未发送真实企业微信消息）】\n"]
                fail_cnt = 0
                warn_cnt = 0
                for item in results:
                    lv = item["level"]
                    if lv == "fail":
                        fail_cnt += 1
                    elif lv == "warn":
                        warn_cnt += 1
                    lines.append(f"{icons.get(lv, '•')} {item['name']}：{item['detail']}")
                lines.append(f"\n汇总：异常 {fail_cnt} 项 · 提示 {warn_cnt} 项")
                report = "\n".join(lines)
                hook_missing = any(r["name"] == "Antigravity 全局 Hook" and r["level"] != "ok" for r in results)
                if hook_missing:
                    if messagebox.askyesno(APP_NAME, report + "\n\n检测到全局 Hook 未完善，是否立即一键安装/修复？"):
                        self._install_hook_ui()
                else:
                    messagebox.showinfo(APP_NAME, report)

            self._post_ui(_show)

        threading.Thread(target=_worker, name="SelfCheckThread", daemon=True).start()

    def _periodic_status_tick(self) -> None:
        timers = getattr(self, "_ui_timers", None)
        if isinstance(timers, dict):
            timers.pop("periodic_status", None)
        if getattr(self, "_ui_closing", False) or self._stop_event.is_set():
            return
        try:
            if not self.root.winfo_exists():
                return
        except tk.TclError:
            return
        try:
            self._refresh_all_status()
        except Exception:
            pass
        self._schedule_ui_after("periodic_status", 15000, self._periodic_status_tick)

    def _schedule_preview_update(self, *_args: Any) -> None:
        if getattr(self, "_ui_closing", False) or not hasattr(self, "txt_preview"):
            return
        if hasattr(self, "root"):
            self._schedule_ui_after("preview_update", 80, self._update_preview)
        else:
            self._update_preview()

    def _apply_push_mode_preset_to_ui(self, mode: str) -> None:
        """Apply a three-tier push mode preset onto desktop GUI variables and refresh live preview."""
        norm = normalize_push_mode(mode, allow_empty=False, default="standard")
        preset = PUSH_MODE_PRESET_DESKTOP_UPDATES.get(norm) or {}
        var_map: dict[str, str] = {
            "push_mode": "var_push_mode",
            "reply_digest_mode": "var_digest_mode",
            "max_reply_chars": "var_max_reply",
            "wecom_bot_stream_progress_enabled": "var_wcb_stream_progress",
            "push_coalesce_enabled": "var_push_coalesce",
            "wecom_bot_push_action_card": "var_wcb_push_action_card",
            "include_task_desc": "var_inc_task",
            "include_model": "var_inc_model",
            "notify_on_session_start": "var_notify_start",
            "skip_non_idle_stop": "var_skip_non_idle_stop",
        }
        for cfg_k, attr_name in var_map.items():
            if cfg_k not in preset:
                continue
            var = getattr(self, attr_name, None)
            if var is None:
                continue
            try:
                var.set(preset[cfg_k])
            except Exception:
                pass
        if hasattr(self, "lbl_push_mode_desc"):
            try:
                self.lbl_push_mode_desc.configure(
                    text=f"当前档位说明：{PUSH_MODE_DESCRIPTIONS.get(norm, '')}"
                )
            except tk.TclError:
                pass
        self._schedule_preview_update()

    def _refresh_push_mode_override_label(self) -> None:
        lbl = getattr(self, "lbl_push_mode_overrides", None)
        if lbl is None:
            return
        cur_cfg = getattr(self, "cfg", None)
        raw_ov = cur_cfg.get("push_mode_overrides") if isinstance(cur_cfg, dict) else {}
        cnt = len(raw_ov) if isinstance(raw_ov, dict) else 0
        try:
            lbl.configure(text=f"局部作用域覆盖：{cnt} 条")
        except tk.TclError:
            pass

    def _open_push_mode_overrides_dialog(self) -> None:
        """Manage per-conversation / per-chat / per-project / per-bot push mode overrides."""
        d = self._dp
        dlg = tk.Toplevel(self.root)
        dlg.title("管理推送模式作用域覆盖")
        dlg.configure(background=ut.PALETTE["bg"])
        ut.fit_window_geometry(dlg, 660, 440, min_w=520, min_h=360, parent=self.root)
        dlg.transient(self.root)
        dlg.grab_set()
        ut.apply_window_titlebar_style(dlg)

        outer = ttk.Frame(dlg, style="App.TFrame", padding=(d(14), d(12)))
        outer.pack(fill=tk.BOTH, expand=True)

        lbl_tip = ttk.Label(
            outer,
            text="按优先级生效：对话 (conv) > 后台静默 > 会话/群聊 (chat) > 项目 (project) > 机器人 (bot) > 群聊默认 > 全局模式。更改将立即持久化，不影响其他未保存表单项。",
            style="Info.TLabel",
            justify=tk.LEFT,
        )
        lbl_tip.pack(fill=tk.X, anchor=tk.W, pady=(0, d(8)))
        ut.bind_dynamic_wrap(lbl_tip, outer, margin_dp=28)

        t_frame = ttk.Frame(outer, style="Card.TFrame", padding=d(6))
        t_frame.pack(fill=tk.BOTH, expand=True, pady=(0, d(8)))
        ov_tree = ttk.Treeview(t_frame, columns=("key", "mode"), show="headings", height=8, selectmode="extended")
        ut.scale_tree_columns(
            ov_tree,
            [
                ("key", "作用域键 (scope:id)", 390, 220, True),
                ("mode", "推送档位", 120, 90, False),
            ],
            self._dpi_scale,
        )
        ov_scroll = ttk.Scrollbar(t_frame, orient=tk.VERTICAL, command=ov_tree.yview)
        ov_tree.configure(yscrollcommand=ov_scroll.set)
        ov_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ov_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        state: dict[str, dict[str, str]] = {"overrides": {}}

        def _reload_overrides() -> None:
            disk_c = load_config()
            self.cfg = disk_c
            raw = disk_c.get("push_mode_overrides")
            state["overrides"] = dict(raw) if isinstance(raw, dict) else {}
            for iid in ov_tree.get_children():
                ov_tree.delete(iid)
            for idx, (k, v) in enumerate(sorted(state["overrides"].items())):
                ov_tree.insert("", tk.END, iid=str(idx), values=(k, f"{format_push_mode_label(v)} ({v})"))
            self._refresh_push_mode_override_label()

        add_row = ttk.Frame(outer, style="App.TFrame")
        add_row.pack(fill=tk.X, pady=(0, d(8)))
        var_sc = tk.StringVar(value="chat")
        var_id = tk.StringVar(value="")
        var_md = tk.StringVar(value="minimal")
        ttk.Label(add_row, text="作用域：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            add_row,
            textvariable=var_sc,
            values=("conv", "chat", "project", "bot"),
            state="readonly",
            width=8,
        ).pack(side=tk.LEFT, padx=(d(4), d(8)))
        ttk.Label(add_row, text="标识：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(add_row, textvariable=var_id, width=22).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(d(4), d(8)))
        ttk.Label(add_row, text="档位：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Combobox(
            add_row,
            textvariable=var_md,
            values=VALID_PUSH_MODES,
            state="readonly",
            width=9,
        ).pack(side=tk.LEFT, padx=(d(4), d(8)))

        def _add_or_update() -> None:
            k = build_push_mode_override_key(var_sc.get(), var_id.get(), cfg=self.cfg)
            if not k:
                messagebox.showwarning(APP_NAME, "请输入有效的标识（对话ID / 群或单聊 chatid / 项目ID / BotID）。", parent=dlg)
                return
            m = normalize_push_mode(var_md.get(), allow_empty=False, default="standard")
            new_ov = dict(state["overrides"])
            new_ov[k] = m
            try:
                test_c = dict(load_config(), push_mode_overrides=new_ov)
                validate_config_values(test_c)
                update_config_fields({"push_mode_overrides": new_ov})
            except Exception as exc:
                messagebox.showerror(APP_NAME, f"保存覆盖规则失败：{exc}", parent=dlg)
                return
            var_id.set("")
            _reload_overrides()

        def _delete_selected() -> None:
            sel = ov_tree.selection()
            if not sel:
                return
            keys_sorted = sorted(state["overrides"].keys())
            new_ov = dict(state["overrides"])
            for iid in sel:
                try:
                    idx = int(iid)
                    if 0 <= idx < len(keys_sorted):
                        new_ov.pop(keys_sorted[idx], None)
                except (TypeError, ValueError):
                    pass
            update_config_fields({"push_mode_overrides": new_ov})
            _reload_overrides()

        def _clear_all_ov() -> None:
            if not state["overrides"]:
                return
            if not messagebox.askyesno(APP_NAME, "确定清空全部推送模式局部覆盖规则吗？", parent=dlg):
                return
            update_config_fields({"push_mode_overrides": {}})
            _reload_overrides()

        ttk.Button(add_row, text="添加/更新", style="Primary.TButton", command=_add_or_update).pack(side=tk.LEFT)

        b_row = ttk.Frame(outer, style="App.TFrame")
        b_row.pack(fill=tk.X)
        ttk.Button(b_row, text="删除选中", style="Danger.TButton", command=_delete_selected).pack(side=tk.LEFT, padx=(0, d(6)))
        ttk.Button(b_row, text="清空全部", style="Danger.TButton", command=_clear_all_ov).pack(side=tk.LEFT)
        ttk.Button(b_row, text="关闭", command=dlg.destroy).pack(side=tk.RIGHT)
        _reload_overrides()

    def _build_preview_cfg_from_memory(self) -> dict[str, Any]:
        """Build lightweight in-memory formatting config without disk load or DPAPI decryption."""
        cfg = dict(getattr(self, "cfg", None) or {})
        bool_vars = (
            ("privacy_mode", "var_privacy_mode"),
            ("include_workspace", "var_inc_workspace"),
            ("include_model", "var_inc_model"),
            ("include_task_desc", "var_inc_task"),
            ("include_latest_reply", "var_inc_reply"),
            ("include_footer_hint", "var_inc_footer"),
        )
        for key, attr in bool_vars:
            var = getattr(self, attr, None)
            if var is not None:
                try:
                    cfg[key] = bool(var.get())
                except (TypeError, ValueError, tk.TclError):
                    pass
        str_vars = (
            ("push_mode", "var_push_mode", "standard"),
            ("message_style", "var_msg_style", "card"),
            ("reply_digest_mode", "var_digest_mode", "summary"),
            ("title_prefix", "var_title_prefix", ""),
        )
        for key, attr, fallback in str_vars:
            var = getattr(self, attr, None)
            if var is not None:
                try:
                    val = str(var.get() or "").strip()
                    cfg[key] = val if (val or key == "title_prefix") else fallback
                except (TypeError, ValueError, tk.TclError):
                    pass
        int_vars = (
            ("max_task_chars", "var_max_task"),
            ("max_reply_chars", "var_max_reply"),
        )
        for key, attr in int_vars:
            var = getattr(self, attr, None)
            if var is not None:
                try:
                    cfg[key] = max(20, int(var.get()))
                except (TypeError, ValueError, tk.TclError):
                    pass
        return cfg

    def _update_preview(self) -> None:
        timers = getattr(self, "_ui_timers", None)
        if isinstance(timers, dict):
            prev_tid = timers.pop("preview_update", None)
            if prev_tid:
                root = getattr(self, "root", None)
                if root is not None:
                    try:
                        root.after_cancel(prev_tid)
                    except tk.TclError:
                        pass
        if getattr(self, "_ui_closing", False) or not hasattr(self, "txt_preview"):
            return
        cfg = self._build_preview_cfg_from_memory()
        sample = {
            "event_name": "Stop",
            "conversation_id": "00000000-0000-4000-8000-000000000001",
            "short_conv_id": "00000000",
            "conv_slot": 1,
            "conversation_title": "修复登录接口 500 错误与单元测试补充",
            "title_from_user_input": False,
            "workspace_name": "my-project",
            "workspace_path": r"D:\work\my-project",
            "status_label": "已完成",
            "last_user_input": "排查 auth.py 空指针并补齐单元测试",
            "task_desc": "修复登录接口 500 错误与单元测试补充\n最新指令：排查 auth.py 空指针并补齐单元测试",
            "latest_reply": (
                "已定位并修复 `auth.py` 中的空指针异常，补充了 3 个单元测试且全部通过。\n\n"
                "| 文件 | 改动摘要 | 测试结果 |\n"
                "| :--- | :--- | :--- |\n"
                "| auth.py | 校验 token 为空时提前返回 401 | 通过 |\n"
                "| test_auth.py | 新增 3 组边界回归用例 | 3/3 通过 |\n\n"
                "是否需要我顺便把该修复打包并推送到测试环境？"
            ),
            "model": "gemini-2.5-pro",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        text = format_notification_text(sample, cfg, readonly=True)
        try:
            self.txt_preview.configure(state=tk.NORMAL)
            self.txt_preview.delete("1.0", tk.END)
            self.txt_preview.insert("1.0", text)
            self.txt_preview.configure(state=tk.DISABLED)
        except tk.TclError:
            pass

    def _dispatch_manual_pkg(self, pkg: dict[str, Any], *, already_saved: bool = False) -> None:
        if not already_saved and not self._save_from_ui(silent=True):
            return
        target_bid = str(pkg.get("target_bot_id") or "").strip()
        allow_fb = bool(pkg.get("allow_primary_fallback", True))
        if not _bot_is_connected(self._wecom_bot, target_bid, allow_primary_fallback=allow_fb, cfg=self.cfg):
            primary_bid = str((self.cfg or {}).get("wecom_bot_id") or "").strip()
            is_primary_target = (not target_bid) or target_bid == "primary" or (
                bool(primary_bid) and target_bid == primary_bid
            )
            if not is_primary_target:
                msg_off = (
                    f"目标机器人（{_mask_bot_id(target_bid)}）及其主机器人回退通道均未在线，请先在「企业微信控制」页连接后再发送。"
                    if allow_fb
                    else f"目标机器人（{_mask_bot_id(target_bid)}）当前未在线，请先连接该机器人后再发送。"
                )
            else:
                msg_off = "主机器人长连接当前未在线，请先在「企业微信控制」页启动连接并确认主机器人已在线。"
            messagebox.showwarning(APP_NAME, msg_off)
            return
        resend_id = pkg.get("resend_id")
        if resend_id and not self._try_claim_resend_id(resend_id):
            messagebox.showinfo(APP_NAME, "该条历史消息已在重发队列或发送中，请等待本次发送完成，避免重复发送。")
            return
        self.lbl_footer.configure(text="正在通过企业微信长连接发送消息...")
        try:
            self._send_queue.put(pkg)
        except Exception:
            self._release_resend_id(resend_id)
            raise

    def _on_test_send(self) -> None:
        if not self._save_from_ui(silent=True):
            return
        sample = {
            "event_name": "Test",
            "conversation_title": "连通性测试对话",
            "workspace_name": "antigravity-im-notifier",
            "status_label": "连通性测试",
            "last_user_input": "测试 Antigravity 与企业微信的双向消息推送链路",
            "task_desc": "测试 Antigravity 与企业微信的双向消息推送链路",
            "latest_reply": "如果你看到了这条消息，说明 Antigravity 企业微信推送助手已经配置成功！以后每次任务完成或出错时都会自动推送到这里。",
            "model": "test",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        msg = format_notification_text(sample, self.cfg, readonly=True)
        pref = str(self.cfg.get("title_prefix") or "").strip()
        self._dispatch_manual_pkg(
            {
                "title": f"{pref} · 连通性测试" if pref else "antigravity-im-notifier · 连通性测试",
                "message": msg,
                "event": sample,
                "force_send": True,
                "target_chatid": str(self.cfg.get("wecom_bot_default_chatid") or "").strip(),
                "target_bot_id": str(self.cfg.get("wecom_bot_id") or "").strip() or "primary",
                "allow_primary_fallback": False,
            },
            already_saved=True,
        )

    def _open_latest_conv_confirm_dialog(
        self,
        *,
        conv_id: str,
        event: dict[str, Any],
        msg_preview: str,
        cfg_snap: dict[str, Any],
    ) -> None:
        """Desktop P1 #3: Explicitly display & lock the actual recipient (highlighting group chats) before sending."""
        route_info = get_conversation_route(conv_id) if conv_id else {"source_chatid": "", "sender_userid": "", "bot_id": ""}
        resolved_route = resolve_notification_route(event, cfg_snap)
        route_target = str(resolved_route.get("chatid") or "").strip()
        route_bot = str(resolved_route.get("bot_id") or "").strip()
        default_target = str(cfg_snap.get("wecom_bot_default_chatid") or "").strip()
        default_bot = self._get_active_bot_id(cfg_snap)

        has_diff_targets = bool(route_target and default_target and route_target != default_target)
        initial_target = route_target or default_target

        d = self._dp
        dlg = tk.Toplevel(self.root)
        dlg.title("确认发送最近一次 Antigravity 对话")
        dlg.configure(background=ut.PALETTE["surface"])
        ut.fit_window_geometry(dlg, 720, 540, min_w=560, min_h=440, parent=self.root)
        dlg.transient(self.root)
        dlg.grab_set()
        ut.apply_window_titlebar_style(dlg)

        wrap = ttk.Frame(dlg, style="Card.TFrame", padding=(d(16), d(14)))
        wrap.pack(fill=tk.BOTH, expand=True)

        lbl_head = ttk.Label(
            wrap,
            text=f"已读取最近一次 Antigravity 对话快照（状态：{event.get('status_label', '对话快照')}），请核对收件人后发送：",
            style="Muted.TLabel",
            justify=tk.LEFT,
        )
        lbl_head.pack(fill=tk.X, anchor=tk.W, pady=(0, d(8)))
        ut.bind_dynamic_wrap(lbl_head, wrap, margin_dp=32)

        choice_var = tk.StringVar(value="route" if route_target else "default")
        lbl_warn = ttk.Label(wrap, text="", style="Warn.TLabel", justify=tk.LEFT)
        lbl_warn.pack(fill=tk.X, anchor=tk.W, pady=(0, d(8)))
        ut.bind_dynamic_wrap(lbl_warn, wrap, margin_dp=32)

        c_tgt, _ht, tgt_box = ut.make_card(wrap, "实际收件人（确认后锁定）", pad_dp=(12, 10))
        c_tgt.pack(fill=tk.X, pady=(0, d(10)))

        def _selected_target_and_bot() -> tuple[str, str, bool]:
            if has_diff_targets:
                if choice_var.get() == "default":
                    disp, is_g = _format_recipient_display(default_target, cfg_snap)
                    return default_target, default_bot, is_g
                disp, is_g = _format_recipient_display(route_target, cfg_snap, route_info)
                return route_target, route_bot or default_bot, is_g
            disp, is_g = _format_recipient_display(initial_target, cfg_snap, route_info if initial_target == route_target else None)
            return initial_target, route_bot or default_bot, is_g

        def _update_group_warning() -> None:
            tgt, _bid, is_g = _selected_target_and_bot()
            if not tgt:
                lbl_warn.configure(text="尚未绑定任何收件目标，请先在首页完成配对绑定。", style="Bad.TLabel")
            elif is_g:
                lbl_warn.configure(
                    text=f"群聊提醒：即将发送到【群聊】{tgt}，群内所有成员都将可见！",
                    style="Bad.TLabel",
                )
            else:
                lbl_warn.configure(text=f"● 当前收件人为个人私聊：{tgt}", style="Good.TLabel")

        if has_diff_targets:
            r_disp, r_grp = _format_recipient_display(route_target, cfg_snap, route_info)
            d_disp, d_grp = _format_recipient_display(default_target, cfg_snap)
            ttk.Radiobutton(
                tgt_box,
                text=f"原对话来源会话：{r_disp}" + (" 【群聊】" if r_grp else ""),
                variable=choice_var,
                value="route",
                command=_update_group_warning,
            ).pack(anchor=tk.W, pady=d(2))
            ttk.Radiobutton(
                tgt_box,
                text=f"顶部默认收件人：{d_disp}" + (" 【群聊】" if d_grp else ""),
                variable=choice_var,
                value="default",
                command=_update_group_warning,
            ).pack(anchor=tk.W, pady=d(2))
        else:
            disp_only, is_g_only = _format_recipient_display(initial_target, cfg_snap, route_info)
            ttk.Label(
                tgt_box,
                text=f"锁定收件目标：{disp_only}" + ("  【群聊】" if is_g_only else ""),
                style="Bad.TLabel" if is_g_only else "Good.TLabel",
            ).pack(anchor=tk.W)
        _update_group_warning()

        ttk.Label(wrap, text="消息正文预览：", style="FormLabel.TLabel").pack(anchor=tk.W, pady=(0, d(4)))
        pv = scrolledtext.ScrolledText(wrap, height=12, wrap=tk.WORD)
        pv.pack(fill=tk.BOTH, expand=True, pady=(0, d(10)))
        ut.style_text_widget(pv, dark=False, font_size=9, scale=self._dpi_scale)
        pv.insert("1.0", msg_preview)
        pv.configure(state=tk.DISABLED)

        btns = ttk.Frame(wrap, style="Card.TFrame")
        btns.pack(fill=tk.X)

        def _do_send() -> None:
            chosen_tgt, chosen_bot, _ = _selected_target_and_bot()
            if not chosen_tgt:
                messagebox.showwarning(APP_NAME, "当前没有可用的收件目标，请先完成配对绑定。", parent=dlg)
                return
            dlg.destroy()
            is_project_bot_chosen = bool(
                chosen_bot
                and find_project_bot_by_bot_id(cfg_snap, chosen_bot, enabled_only=False) is not None
            )
            if conv_id and not event.get("is_subagent"):
                record_conversation_meta(
                    conv_id=conv_id,
                    workspace_name=str(event.get("workspace_name") or ""),
                    workspace_path=str(event.get("workspace_path") or ""),
                    title=str(event.get("conversation_title") or ""),
                    project_id=str(event.get("project_id") or ""),
                )
                if is_project_bot_chosen:
                    event["conv_slot"] = 0
                    event["suppress_global_slot"] = True
                else:
                    event["conv_slot"] = assign_conv_slot(conv_id)
            elif is_project_bot_chosen:
                event["conv_slot"] = 0
                event["suppress_global_slot"] = True
            final_msg = format_notification_text(event, cfg_snap, readonly=True)
            pref = str(cfg_snap.get("title_prefix") or "").strip()
            vis = resolve_visible_event_fields(event, cfg_snap)
            ws_t = str(vis["workspace_name"] or "").strip()
            st_t = str(vis["status_label"] or "对话快照").strip()
            title_t = " · ".join(p for p in (pref, ws_t, st_t) if p) or st_t
            self._dispatch_manual_pkg(
                {
                    "title": title_t,
                    "message": final_msg,
                    "event": event,
                    "target_chatid": chosen_tgt,
                    "target_bot_id": chosen_bot,
                    "force_send": True,
                },
                already_saved=True,
            )

        ttk.Button(btns, text="确认发送到锁定目标", style="Primary.TButton", command=_do_send).pack(side=tk.RIGHT, padx=(d(8), 0))
        ttk.Button(btns, text="取消", command=dlg.destroy).pack(side=tk.RIGHT)

    def _on_send_latest_conv(self) -> None:
        if not self._save_from_ui(silent=True):
            return
        cfg_snap = dict(self.cfg)
        self.lbl_footer.configure(text="正在读取最近一次 Antigravity 对话...")

        def _worker() -> None:
            found = find_latest_transcript()
            if not found:
                self._post_ui(
                    lambda: (
                        self.lbl_footer.configure(text="就绪"),
                        messagebox.showwarning(
                            APP_NAME, "未在本机找到 Antigravity 对话记录（~/.gemini/antigravity/brain）。"
                        ),
                    )
                )
                return
            conv_id, tpath = found
            # Read-only Snapshot preview: never fabricates '已完成' and never mutates conv_slots before confirmation!
            event = build_event_from_hook(
                {
                    "hookEventName": "Snapshot",
                    "conversationId": conv_id,
                    "transcriptPath": str(tpath),
                },
                readonly=True,
            )
            msg_preview = format_notification_text(event, cfg_snap, readonly=True)

            def _confirm() -> None:
                self.lbl_footer.configure(text="就绪")
                self._open_latest_conv_confirm_dialog(
                    conv_id=conv_id,
                    event=event,
                    msg_preview=msg_preview,
                    cfg_snap=cfg_snap,
                )

            self._post_ui(_confirm)

        threading.Thread(target=_worker, name="LoadLatestConvThread", daemon=True).start()

    # ------------------------------------------------------------------
    # History Tab handlers (Filter, Copy, Safe Resend, Undelivered Center)
    # ------------------------------------------------------------------
    def _reload_history_table(self) -> None:
        self._history_cache = load_history(200)
        workspaces = sorted(
            {str(x.get("workspace") or "").strip() for x in self._history_cache if str(x.get("workspace") or "").strip()}
        )
        if hasattr(self, "cmb_hist_ws"):
            cur_ws = self.var_hist_ws.get()
            vals = ("全部",) + tuple(workspaces)
            self.cmb_hist_ws.configure(values=vals)
            if cur_ws not in vals:
                self.var_hist_ws.set("全部")
        self._apply_history_filter()
        self._refresh_health_sub_label()

    @staticmethod
    def _history_row_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
        rid = str(item.get("id") or "").strip()
        if rid:
            return ("id", rid, "", "")
        return (
            "fallback",
            str(item.get("timestamp") or ""),
            str(item.get("event_name") or ""),
            str(item.get("summary") or ""),
        )

    def _apply_history_filter(self) -> None:
        prev_keys: set[tuple[str, str, str, str]] = set()
        prev_filtered = list(getattr(self, "_filtered_history_cache", None) or [])
        for sel_iid in self.tree.selection():
            try:
                p_idx = int(sel_iid)
            except (TypeError, ValueError):
                continue
            if 0 <= p_idx < len(prev_filtered):
                prev_keys.add(self._history_row_key(prev_filtered[p_idx]))

        self._filtered_history_cache = filter_history_items(
            self._history_cache,
            status_filter=self.var_hist_status.get() if hasattr(self, "var_hist_status") else "全部",
            workspace_filter=self.var_hist_ws.get() if hasattr(self, "var_hist_ws") else "全部",
            time_filter=self.var_hist_time.get() if hasattr(self, "var_hist_time") else "全部",
            keyword=self.var_hist_kw.get() if hasattr(self, "var_hist_kw") else "",
        )
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        restored_iids: list[str] = []
        for idx, item in enumerate(self._filtered_history_cache):
            st_val = str(item.get("status", "") or "").strip()
            row_tags = ["odd" if idx % 2 else "even"]
            if st_val == "成功":
                row_tags.append("status_good")
            elif st_val == "失败":
                row_tags.append("status_bad")
            elif st_val in ("未确认", "部分成功", "断线暂存", "转回电脑"):
                row_tags.append("status_warn")
            elif st_val == "跳过":
                row_tags.append("status_muted")
            self.tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(
                    item.get("timestamp", ""),
                    st_val,
                    item.get("target_chatid", "") or "(旧记录未记录)",
                    item.get("workspace", ""),
                    item.get("summary", ""),
                    item.get("detail", ""),
                ),
                tags=tuple(row_tags),
            )
            if self._history_row_key(item) in prev_keys:
                restored_iids.append(str(idx))
        if restored_iids:
            try:
                self.tree.selection_set(restored_iids)
                self.tree.focus(restored_iids[0])
                self._on_select_history()
            except tk.TclError:
                pass
        else:
            btn_rs = getattr(self, "btn_resend_selected", None)
            if btn_rs is not None:
                try:
                    btn_rs.configure(text="重发选中消息")
                except tk.TclError:
                    pass

    def _reset_history_filter(self) -> None:
        self.var_hist_status.set("全部")
        self.var_hist_ws.set("全部")
        self.var_hist_time.set("全部")
        self.var_hist_kw.set("")
        self._apply_history_filter()

    def _on_select_history(self, _evt=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx >= len(self._filtered_history_cache):
            return
        item = self._filtered_history_cache[idx]
        self.txt_hist_detail.configure(state=tk.NORMAL)
        self.txt_hist_detail.delete("1.0", tk.END)
        self.txt_hist_detail.insert("1.0", item.get("message") or "")
        self.txt_hist_detail.configure(state=tk.DISABLED)

        # Desktop P2 #4: Adapt action button label strictly by history record type
        btn_rs = getattr(self, "btn_resend_selected", None)
        if btn_rs is not None:
            ev_name = str(item.get("event_name") or "").strip()
            if ev_name == "SendFile":
                btn_rs.configure(text="重新发送文件")
            elif ev_name in ("PreToolApproval", "WeComApproval", "WeComAsk", "WeComAskReply", "InboundMedia"):
                btn_rs.configure(text="查看记录详情")
            else:
                btn_rs.configure(text="重发选中消息")

    @staticmethod
    def _extract_history_file_path(item: dict[str, Any]) -> str:
        fp = str(item.get("file_path") or "").strip()
        if fp:
            return fp
        msg = str(item.get("message") or "")
        for ln in msg.splitlines():
            s = ln.strip()
            if s.startswith("📂 路径："):
                return s.split("：", 1)[1].strip()
        return ""

    def _open_readonly_detail_dialog(self, item: dict[str, Any]) -> None:
        """Read-only inspection dialog for approval / ask / inbound-media records that must not be blindly re-sent as text."""
        ev_name = str(item.get("event_name") or "")
        kind_hint = {
            "PreToolApproval": "高危操作审批记录仅支持查看结果，不可通过重发文本重复审批。",
            "WeComApproval": "企业微信审批操作记录仅支持查看结果，不可通过重发文本重复审批。",
            "WeComAsk": "Agent 主动提问记录仅支持查看问答结果，不可通过重发文本重新发起提问。",
            "WeComAskReply": "企业微信提问回复记录仅支持查看结果，不可通过重发文本重新作答。",
            "InboundMedia": "手机发往电脑的接收记录仅支持查看保存路径，不可作为文本重发。",
        }.get(ev_name, "该类型记录仅支持查看结果。")

        d = self._dp
        dlg = tk.Toplevel(self.root)
        dlg.title(f"查看记录详情 · {item.get('title') or ev_name}")
        dlg.configure(background=ut.PALETTE["surface"])
        ut.fit_window_geometry(dlg, 640, 440, min_w=500, min_h=340, parent=self.root)
        dlg.transient(self.root)
        dlg.grab_set()
        ut.apply_window_titlebar_style(dlg)

        wrap = ttk.Frame(dlg, style="Card.TFrame", padding=(d(16), d(14)))
        wrap.pack(fill=tk.BOTH, expand=True)

        lbl_hint = ttk.Label(wrap, text=kind_hint, style="Info.TLabel", justify=tk.LEFT)
        lbl_hint.pack(fill=tk.X, anchor=tk.W, pady=(0, d(10)))
        ut.bind_dynamic_wrap(lbl_hint, wrap, margin_dp=32)

        info_txt = (
            f"时间：{item.get('timestamp', '')}\n"
            f"类型：{ev_name} · 状态：{item.get('status', '')}\n"
            f"目标：{item.get('target_chatid', '') or '(未记录)'} · 项目：{item.get('workspace', '')}\n"
            f"详情：{item.get('detail', '')}\n\n"
            f"{item.get('message', '')}"
        )
        box = scrolledtext.ScrolledText(wrap, height=14, wrap=tk.WORD)
        box.pack(fill=tk.BOTH, expand=True, pady=(0, d(10)))
        ut.style_text_widget(box, dark=False, font_size=9, scale=self._dpi_scale)
        box.insert("1.0", info_txt)
        box.configure(state=tk.DISABLED)
        ttk.Button(wrap, text="关闭", style="Primary.TButton", command=dlg.destroy).pack(side=tk.RIGHT)

    def _open_file_resend_dialog(self, item: dict[str, Any]) -> None:
        """Desktop P2 #4 & P1-16: Real file re-send dialog with bot selector, live path trace, and absolute path check."""
        cfg_now = dict(load_config())
        orig_path = self._extract_history_file_path(item)
        orig_target = str(item.get("target_chatid") or "").strip()
        default_target = str(cfg_now.get("wecom_bot_default_chatid") or "").strip()
        media_type = str(item.get("media_type") or "auto").strip() or "auto"
        orig_bot_id = str(item.get("bot_id") or "").strip()

        # Build selectable bot options: (label, bot_id, usable, online, unusable_reason)
        primary_bid = str(cfg_now.get("wecom_bot_id") or "").strip()
        primary_has_creds = bool(primary_bid and str(cfg_now.get("wecom_bot_secret") or "").strip())
        primary_online, _ = _bot_get_primary_status(getattr(self, "_wecom_bot", None))
        bot_options: list[tuple[str, str, bool, bool, str]] = []
        if primary_has_creds:
            p_lbl = f"主机器人 ({_mask_bot_id(primary_bid)}) [{'在线' if primary_online else '离线'}]"
            bot_options.append((p_lbl, primary_bid, True, primary_online, ""))

        proj_bots = normalize_project_bots_list(cfg_now.get("wecom_project_bots"))
        matched_orig_label = ""
        if orig_bot_id and primary_has_creds and orig_bot_id in ("primary", primary_bid):
            matched_orig_label = bot_options[0][0]

        for pb in proj_bots:
            pb_bid = str(pb.get("bot_id") or "").strip()
            pb_name = str(pb.get("name") or "项目专属机器人").strip()
            pb_en = bool(pb.get("enabled", True))
            pb_has_creds = bool(pb_bid and str(pb.get("secret") or "").strip())
            pb_on = pb_en and pb_has_creds and _bot_is_connected(
                getattr(self, "_wecom_bot", None),
                pb_bid,
                allow_primary_fallback=False,
                cfg=cfg_now,
            )
            if pb_en and pb_has_creds:
                lbl = f"{pb_name} ({_mask_bot_id(pb_bid)}) [{'在线' if pb_on else '离线'}]"
                bot_options.append((lbl, pb_bid, True, pb_on, ""))
                if orig_bot_id and orig_bot_id == pb_bid:
                    matched_orig_label = lbl
            elif orig_bot_id and orig_bot_id == pb_bid:
                reason = "已停用" if not pb_en else "凭证不完整"
                lbl = f"原机器人：{pb_name} ({_mask_bot_id(pb_bid)}) [{reason} - 请切换]"
                bot_options.insert(0, (lbl, pb_bid, False, False, reason))
                matched_orig_label = lbl

        if orig_bot_id and not matched_orig_label:
            lbl = f"原机器人 ({_mask_bot_id(orig_bot_id)}) [已移除/不存在 - 请切换]"
            bot_options.insert(0, (lbl, orig_bot_id, False, False, "已移除/不存在"))
            matched_orig_label = lbl

        if not bot_options:
            bot_options.append(("自动路由（未配置可用机器人）", "", False, False, "未配置可用机器人"))

        default_bot_label = matched_orig_label or next(
            (opt[0] for opt in bot_options if opt[2] and opt[3]),
            bot_options[0][0],
        )
        bot_meta_by_label = {opt[0]: opt for opt in bot_options}

        d = self._dp
        dlg = tk.Toplevel(self.root)
        dlg.title("确认重新发送文件")
        dlg.configure(background=ut.PALETTE["surface"])
        ut.fit_window_geometry(dlg, 680, 420, min_w=540, min_h=340, parent=self.root)
        dlg.transient(self.root)
        dlg.grab_set()
        ut.apply_window_titlebar_style(dlg)

        wrap = ttk.Frame(dlg, style="Card.TFrame", padding=(d(16), d(14)))
        wrap.pack(fill=tk.BOTH, expand=True)

        var_path = tk.StringVar(value=orig_path)
        var_tgt = tk.StringVar(value=orig_target or default_target)
        var_bot_choice = tk.StringVar(value=default_bot_label)

        lbl_intro = ttk.Label(
            wrap,
            text="将作为真实企业微信附件重新上传发送（不会将路径当文字发出）。请核对文件、发送机器人与收件目标：",
            style="Muted.TLabel",
            justify=tk.LEFT,
        )
        lbl_intro.pack(fill=tk.X, anchor=tk.W, pady=(0, d(10)))
        ut.bind_dynamic_wrap(lbl_intro, wrap, margin_dp=32)

        f_row = ttk.Frame(wrap, style="Card.TFrame")
        f_row.pack(fill=tk.X, pady=d(4))
        ttk.Label(f_row, text="本地文件路径：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(f_row, textvariable=var_path).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(d(6), d(6)))

        def _pick_file() -> None:
            chosen = filedialog.askopenfilename(title="选择要重新发送的文件", parent=dlg)
            if chosen:
                var_path.set(chosen)

        ttk.Button(f_row, text="浏览...", style="Compact.TButton", command=_pick_file).pack(side=tk.LEFT)

        b_row = ttk.Frame(wrap, style="Card.TFrame")
        b_row.pack(fill=tk.X, pady=d(4))
        ttk.Label(b_row, text="发送机器人：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        cmb_bot = ttk.Combobox(
            b_row,
            textvariable=var_bot_choice,
            values=tuple(opt[0] for opt in bot_options),
            state="readonly",
        )
        cmb_bot.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(d(6), 0))

        t_row = ttk.Frame(wrap, style="Card.TFrame")
        t_row.pack(fill=tk.X, pady=d(4))
        ttk.Label(t_row, text="收件目标 (chatid/userid)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        ttk.Entry(t_row, textvariable=var_tgt).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(d(6), 0))

        lbl_check = ttk.Label(wrap, text="", style="Muted.TLabel", justify=tk.LEFT)
        lbl_check.pack(fill=tk.X, anchor=tk.W, pady=(d(8), d(12)))
        ut.bind_dynamic_wrap(lbl_check, wrap, margin_dp=32)

        def _update_status(*_a: Any) -> None:
            p_raw = var_path.get().strip()
            t_raw = var_tgt.get().strip()
            bot_info = bot_meta_by_label.get(var_bot_choice.get()) or ("", "", False, False, "未选择机器人")
            notes: list[str] = []
            style_use = "Good.TLabel"
            if not p_raw:
                notes.append("❌ 该旧记录未保存原始文件路径（可能开启了隐私模式），请点「浏览...」重新选择文件。")
                style_use = "Bad.TLabel"
            else:
                p_obj = Path(p_raw)
                if not p_obj.is_absolute():
                    notes.append(f"❌ 必须填写本地绝对路径（不支持相对路径）：{p_raw}")
                    style_use = "Bad.TLabel"
                elif not p_obj.is_file():
                    notes.append(f"❌ 原文件不存在或已移动：{p_raw}")
                    style_use = "Bad.TLabel"
                else:
                    try:
                        sz = format_file_size(p_obj.stat().st_size)
                    except OSError:
                        sz = "未知大小"
                    notes.append(f"✅ 文件就绪：{p_obj.name} ({sz})")
            if not bot_info[2]:
                notes.append(f"❌ 所选机器人不可用（{bot_info[4]}），请在上方下拉框切换为当前在线的主机器人或其他可用机器人。")
                style_use = "Bad.TLabel"
            elif not bot_info[3]:
                notes.append(f"⚠️ 所选机器人当前离线，请先连接或切换为在线机器人。")
                if style_use == "Good.TLabel":
                    style_use = "Warn.TLabel"
            if t_raw:
                t_disp, is_g = _format_recipient_display(t_raw, cfg_now)
                if is_g:
                    notes.append(f"⚠️ 群聊提醒：收件目标为 {t_disp}，群成员均可见！")
                    if style_use == "Good.TLabel":
                        style_use = "Warn.TLabel"
                else:
                    notes.append(f"收件目标：{t_disp}")
            else:
                notes.append("❌ 请填写收件目标。")
                style_use = "Bad.TLabel"
            lbl_check.configure(text="\n".join(notes), style=style_use)

        var_path.trace_add("write", _update_status)
        var_tgt.trace_add("write", _update_status)
        var_bot_choice.trace_add("write", _update_status)
        _update_status()

        btns = ttk.Frame(wrap, style="Card.TFrame")
        btns.pack(side=tk.BOTTOM, fill=tk.X, pady=(d(6), 0))

        def _do_resend_file() -> None:
            p_raw = var_path.get().strip()
            t_raw = var_tgt.get().strip()
            bot_info = bot_meta_by_label.get(var_bot_choice.get()) or ("", "", False, False, "未选择机器人")
            if not p_raw:
                messagebox.showwarning(APP_NAME, "请先选择要发送的本地文件。", parent=dlg)
                return
            p_obj = Path(p_raw)
            if not p_obj.is_absolute():
                messagebox.showwarning(APP_NAME, "请填写文件的绝对路径（相对路径无法发送）。", parent=dlg)
                return
            if not p_obj.is_file():
                messagebox.showwarning(APP_NAME, "请确认本地文件存在后再发送。", parent=dlg)
                return
            if not bot_info[2]:
                messagebox.showwarning(
                    APP_NAME,
                    f"当前所选发送机器人不可用（{bot_info[4]}），请切换为主机器人或其他已启用的机器人。",
                    parent=dlg,
                )
                return
            if not t_raw:
                messagebox.showwarning(APP_NAME, "请填写明确的收件目标。", parent=dlg)
                return
            chosen_bot_id = bot_info[1]
            dlg.destroy()
            priv_now = bool(load_config().get("privacy_mode", False))
            self.lbl_footer.configure(
                text="正在重新上传并发送隐私文件..." if priv_now else f"正在重新上传并发送文件：{p_obj.name}..."
            )

            def _worker() -> None:
                code, resp = self._handle_bridge_send_file(
                    {
                        "path": p_raw,
                        "chatid": t_raw,
                        "media_type": media_type,
                        "bot_id": chosen_bot_id,
                    }
                )
                ok_f = bool(resp.get("ok")) and code < 400
                det_f = str(resp.get("detail") or resp.get("error") or f"HTTP {code}")
                self._post_ui(
                    lambda: messagebox.showinfo(APP_NAME, f"文件重发成功：{det_f}")
                    if ok_f
                    else messagebox.showwarning(APP_NAME, f"文件重发失败：{det_f}")
                )

            threading.Thread(target=_worker, name="HistoryResendFileThread", daemon=True).start()

        # Expose key controls on dialog for deterministic verification in automated tests
        dlg._resend_vars = {  # type: ignore[attr-defined]
            "path": var_path,
            "target": var_tgt,
            "bot": var_bot_choice,
            "bot_combo": cmb_bot,
            "status_label": lbl_check,
        }
        ttk.Button(btns, text="确认重新发送文件", style="Primary.TButton", command=_do_resend_file).pack(side=tk.RIGHT, padx=(d(8), 0))
        ttk.Button(btns, text="取消", command=dlg.destroy).pack(side=tk.RIGHT)

    def _copy_selected_history_text(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "请先在列表中选中一条消息。")
            return
        idx = int(sel[0])
        if idx >= len(self._filtered_history_cache):
            return
        item = self._filtered_history_cache[idx]
        body = str(item.get("resend_message") or item.get("message") or "")
        self.root.clipboard_clear()
        self.root.clipboard_append(body)
        self.lbl_footer.configure(text="已复制选中消息正文到剪贴板")

    def _open_resend_confirm_dialog(self, item: dict[str, Any]) -> None:
        """Show explicit target & message confirmation before resending (protects legacy/private/partial entries!)."""
        orig_target = str(item.get("target_chatid") or "").strip()
        default_target = str(self.cfg.get("wecom_bot_default_chatid") or "").strip()
        item_bot_id = str(item.get("bot_id") or "").strip()
        bot_scope_disp = _mask_bot_id(item_bot_id) if item_bot_id else "当前主机器人"
        has_resend_body = bool(str(item.get("resend_message") or "").strip())
        remaining = item.get("remaining_chunks") or []
        is_legacy = (not orig_target) or (not has_resend_body)
        item_is_private = (
            bool(self.cfg.get("privacy_mode", False))
            or is_undelivered_item_private(item, self.cfg)
            or str(item.get("workspace") or "").strip() == "隐私保护"
        )

        d = self._dp
        dlg = tk.Toplevel(self.root)
        dlg.title("确认重发目标与正文")
        dlg.configure(background=ut.PALETTE["surface"])
        ut.fit_window_geometry(dlg, 720, 560, min_w=560, min_h=460, parent=self.root)
        dlg.transient(self.root)
        dlg.grab_set()
        ut.apply_window_titlebar_style(dlg)

        wrap = ttk.Frame(dlg, style="Card.TFrame", padding=(d(16), d(14)))
        wrap.pack(fill=tk.BOTH, expand=True)

        static_warns: list[str] = []
        if is_legacy:
            static_warns.append("该条缺少原收件人或独立发送正文，以下仅作为【纯文字转发】，请人工核对收件人和正文后再发送！")
        if str(item.get("status") or "") == "未确认":
            static_warns.append("原记录状态为「未确认」（可能已送达但未收到企微回执），重发可能造成重复消息。")
        if str(item.get("status") or "") == "部分成功" and remaining:
            static_warns.append(f"原记录为「部分成功」，已保留未送达的 {len(remaining)} 段，可勾选下方「仅补发未送达分段」。")
        if orig_target and default_target and orig_target != default_target:
            static_warns.append(f"原收件人 ({orig_target}) 与当前默认收件人 ({default_target}) 不同，默认按原收件人发回。")

        lbl_w = ttk.Label(wrap, text="", style="Warn.TLabel", justify=tk.LEFT)
        lbl_w.pack(fill=tk.X, anchor=tk.W, pady=(0, d(8)))
        ut.bind_dynamic_wrap(lbl_w, wrap, margin_dp=32)

        row_t = ttk.Frame(wrap, style="Card.TFrame")
        row_t.pack(fill=tk.X, pady=(0, d(8)))
        ttk.Label(row_t, text="发送目标 (chatid/userid)：", style="FormLabel.TLabel").pack(side=tk.LEFT)
        var_tgt = tk.StringVar(value=orig_target or default_target)
        ttk.Entry(row_t, textvariable=var_tgt, width=32).pack(side=tk.LEFT, padx=(d(6), d(8)), fill=tk.X, expand=True)
        if orig_target and default_target and orig_target != default_target:
            ttk.Button(row_t, text="用原目标", style="Compact.TButton", command=lambda: var_tgt.set(orig_target)).pack(side=tk.LEFT, padx=d(2))
            ttk.Button(row_t, text="用默认目标", style="Compact.TButton", command=lambda: var_tgt.set(default_target)).pack(side=tk.LEFT, padx=d(2))

        var_priv_confirm = tk.BooleanVar(value=not item_is_private)

        def _update_target_warn(*_a: Any) -> None:
            cur_tgt = var_tgt.get().strip()
            lines = list(static_warns)
            if not cur_tgt:
                lines.insert(0, "❌ 请填写明确的收件目标 (chatid/userid)。")
                if item_is_private:
                    lines.insert(
                        1,
                        f"🔒 隐私警告：当前处于隐私模式或该记录为隐私保护记录（机器人={bot_scope_disp}）。手动编辑并发送将直接按明文传输（不自动脱敏），请核对收件范围并勾选下方明确确认！",
                    )
                lbl_w.configure(text="\n".join(lines), style="Bad.TLabel")
                return
            t_disp, is_g = _format_recipient_display(cur_tgt, self.cfg)
            if item_is_private:
                lines.insert(
                    0,
                    f"🔒 隐私明文发送警告：将通过【{bot_scope_disp}】向【{t_disp}】发送当前编辑框正文，手动编辑/重发会以明文传输未脱敏内容，请核对接收范围并勾选下方确认！",
                )
            if is_g:
                lines.insert(0, f"⚠️ 群聊提醒：当前目标为 {t_disp}，群内所有成员均可看到此消息！")
                lbl_w.configure(text="\n".join(lines), style="Bad.TLabel")
            elif item_is_private:
                lbl_w.configure(text="\n".join(lines), style="Bad.TLabel")
            elif lines:
                lines.append(f"当前收件目标：{t_disp}")
                lbl_w.configure(text="\n".join(lines), style="Warn.TLabel")
            else:
                lbl_w.configure(text=f"● 当前收件目标：{t_disp}", style="Good.TLabel")

        var_tgt.trace_add("write", _update_target_warn)
        _update_target_warn()
        dlg._resend_confirm_vars = {  # type: ignore[attr-defined]
            "target": var_tgt,
            "warn_label": lbl_w,
            "privacy_confirm": var_priv_confirm,
        }

        var_only_rem = tk.BooleanVar(value=bool(remaining))
        txt_box = scrolledtext.ScrolledText(wrap, height=13, wrap=tk.WORD)
        ut.style_text_widget(txt_box, dark=False, font_size=9, scale=self._dpi_scale)

        def _fill_body() -> None:
            body_txt = (
                "\n\n".join(str(x) for x in remaining)
                if (remaining and var_only_rem.get())
                else str(item.get("resend_message") or item.get("message") or "")
            )
            txt_box.delete("1.0", tk.END)
            txt_box.insert("1.0", body_txt)

        if remaining:
            ttk.Checkbutton(
                wrap,
                text=f"仅补发剩余未送达的 {len(remaining)} 段（避免重复发送前面已确认的内容）",
                variable=var_only_rem,
                command=_fill_body,
            ).pack(anchor=tk.W, pady=(0, d(6)))

        ttk.Label(wrap, text="即将发送的正文（可编辑核对）：", style="FormLabel.TLabel").pack(anchor=tk.W, pady=(0, d(4)))
        txt_box.pack(fill=tk.BOTH, expand=True, pady=(0, d(8)))
        _fill_body()

        if item_is_private:
            ttk.Checkbutton(
                wrap,
                text="我已核对上方收件目标与机器人范围，明确确认按当前正文以明文发送（不再自动脱敏）",
                variable=var_priv_confirm,
            ).pack(anchor=tk.W, pady=(0, d(8)))

        btns = ttk.Frame(wrap, style="Card.TFrame")
        btns.pack(fill=tk.X)

        def _confirm_send() -> None:
            chosen_tgt = var_tgt.get().strip()
            chosen_body = txt_box.get("1.0", tk.END).strip()
            if not chosen_tgt:
                messagebox.showwarning(APP_NAME, "请填写明确的收件目标 (chatid/userid)。", parent=dlg)
                return
            if not chosen_body:
                messagebox.showwarning(APP_NAME, "发送正文不能为空。", parent=dlg)
                return
            if item_is_private and not var_priv_confirm.get():
                messagebox.showwarning(
                    APP_NAME,
                    "当前处于隐私模式或该记录为隐私保护记录：请先勾选明文发送确认框，核对收件目标与机器人后再发送。",
                    parent=dlg,
                )
                return
            dlg.destroy()
            self._dispatch_manual_pkg(
                {
                    "title": item.get("title") or "Antigravity 重发消息",
                    "message": chosen_body,
                    "resend_id": item.get("id"),
                    "target_chatid": chosen_tgt,
                    "target_bot_id": item_bot_id,
                    "force_send": True,
                    "manual_edited": True,
                    "enqueued_privacy_mode": item_is_private,
                    "privacy_mode": item_is_private,
                    "privacy_masked": item_is_private,
                    "event": {
                        "event_name": item.get("event_name", "Stop"),
                        "workspace_name": "" if item_is_private else item.get("workspace", ""),
                        "task_desc": "" if item_is_private else item.get("summary", ""),
                        "conversation_id": item.get("conversation_id", ""),
                        "privacy_mode": item_is_private,
                        "privacy_masked": item_is_private,
                    },
                }
            )

        ttk.Button(btns, text="确认发送", style="Primary.TButton", command=_confirm_send).pack(side=tk.RIGHT, padx=(d(8), 0))
        ttk.Button(btns, text="取消", command=dlg.destroy).pack(side=tk.RIGHT)

    def _resend_selected(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "请先在列表中选中一条消息。")
            return
        idx = int(sel[0])
        if idx >= len(self._filtered_history_cache):
            return
        item = self._filtered_history_cache[idx]
        ev_name = str(item.get("event_name") or "").strip()
        if ev_name == "SendFile":
            self._open_file_resend_dialog(item)
            return
        if ev_name in ("PreToolApproval", "WeComApproval", "WeComAsk", "WeComAskReply", "InboundMedia"):
            self._open_readonly_detail_dialog(item)
            return
        self._open_resend_confirm_dialog(item)

    def _set_batch_retry_busy(self, busy: bool) -> None:
        self._batch_retry_busy = bool(busy)
        state = tk.DISABLED if busy else tk.NORMAL
        for attr in ("btn_retry_failed", "btn_retry_all_history"):
            btn = getattr(self, attr, None)
            if btn is not None:
                try:
                    btn.configure(state=state)
                except tk.TclError:
                    pass

    def _retry_all_failed(self, scope: str = "filtered") -> None:
        """Desktop P2 #3: Default to retrying ONLY the current filtered rows; explicit 'all' option for full history."""
        if getattr(self, "_batch_retry_busy", False):
            messagebox.showinfo(APP_NAME, "批量重试正在提交中，请稍候，避免重复发送。")
            return
        if not self._wecom_bot.get_status()[0]:
            messagebox.showwarning(APP_NAME, "请先在「企业微信双向控制」页启动长连接并确认状态为已在线。")
            return

        use_all = str(scope or "filtered").strip().lower() == "all"
        source_items = list(self._history_cache) if use_all else list(self._filtered_history_cache)
        scope_label = "全部历史" if use_all else "当前筛选结果"
        eligible_raw, legacy_failed = select_batch_retry_candidates(source_items, max_batch=10)
        eligible = [x for x in eligible_raw if not self._is_resend_id_inflight(x.get("id"))]
        already_inflight_cnt = len(eligible_raw) - len(eligible)
        if not eligible:
            if already_inflight_cnt > 0:
                msg = (
                    f"{scope_label}中满足条件的 {already_inflight_cnt} 条失败记录均已在重发队列或发送中，"
                    "请等待当前批次发送完成，无需重复提交。"
                )
            else:
                msg = f"{scope_label}中没有满足批量重试条件的明确「失败」记录（已自动跳过「跳过」「断线暂存」「部分成功」「未确认」等状态）。"
            if legacy_failed:
                msg += f"\n\n另有 {len(legacy_failed)} 条旧版失败记录缺少原收件人或独立正文，请在列表中逐条选中后人工确认。"
            messagebox.showinfo(APP_NAME, msg)
            return

        projects_preview = ", ".join(sorted({str(x.get("workspace") or "未标注项目") for x in eligible}))
        target_labels = sorted(
            {_format_recipient_display(str(x.get("target_chatid") or ""), self.cfg)[0] for x in eligible}
        )
        confirm_txt = (
            f"将从【{scope_label}】中批量重试 {len(eligible)} 条明确「失败」且原收件人已知的记录：\n\n"
            f"• 涉及项目：{projects_preview}\n"
            f"• 收件目标：{', '.join(target_labels)}\n"
            + (f"\n（已自动跳过 {already_inflight_cnt} 条已在重发队列/发送中的记录）\n" if already_inflight_cnt else "")
            + (f"\n（另有 {len(legacy_failed)} 条缺少原收件人的旧失败记录已排除，需逐条手动确认）\n" if legacy_failed else "")
            + "\n确认加入重发队列吗？"
        )
        if not messagebox.askyesno(APP_NAME, confirm_txt):
            return

        self._set_batch_retry_busy(True)
        try:
            enqueued_cnt = 0
            skipped_dup_cnt = 0
            cur_cfg = load_config()
            cur_priv = bool(cur_cfg.get("privacy_mode", False))
            for item in reversed(eligible):
                rid = item.get("id")
                if not self._try_claim_resend_id(rid):
                    skipped_dup_cnt += 1
                    continue
                item_priv = cur_priv or is_undelivered_item_private(item, cur_cfg)
                try:
                    self._send_queue.put(
                        {
                            "title": "隐私保护通知" if item_priv else (item.get("title") or "Antigravity 重发消息"),
                            "message": str(item.get("resend_message") or ""),
                            "resend_id": rid,
                            "target_chatid": str(item.get("target_chatid") or ""),
                            "target_bot_id": str(item.get("bot_id") or "").strip(),
                            "force_send": True,
                            "preserve_message": True,
                            "privacy_mode": item_priv,
                            "enqueued_privacy_mode": item_priv,
                            "privacy_masked": item_priv,
                            "event": {
                                "event_name": item.get("event_name", "Stop"),
                                "workspace_name": "" if item_priv else item.get("workspace", ""),
                                "task_desc": "" if item_priv else item.get("summary", ""),
                                "conversation_id": item.get("conversation_id", ""),
                                "privacy_mode": item_priv,
                                "enqueued_privacy_mode": item_priv,
                                "privacy_masked": item_priv,
                            },
                        }
                    )
                    enqueued_cnt += 1
                except Exception:
                    self._release_resend_id(rid)
                    raise
            skip_note = f"（跳过 {skipped_dup_cnt} 条已在发送中的重复项）" if skipped_dup_cnt else ""
            self.lbl_footer.configure(
                text=f"已将【{scope_label}】中的 {enqueued_cnt} 条明确失败消息加入原目标重发队列{skip_note}"
            )
        finally:
            if hasattr(self, "root") and not getattr(self, "_ui_closing", False):
                if self._schedule_ui_after("batch_retry_busy", 1200, lambda: self._set_batch_retry_busy(False)) is None:
                    self._set_batch_retry_busy(False)
            else:
                self._set_batch_retry_busy(False)

    def _open_undelivered_center(self) -> None:
        """Interactive Offline Replay Center showing 4-state tracking (未发送/发送中/已确认/未确认) & strict scope."""
        existing_dlg = getattr(self, "_undelivered_dlg", None)
        if existing_dlg is not None:
            try:
                if existing_dlg.winfo_exists():
                    existing_dlg.lift()
                    existing_dlg.focus_force()
                    if callable(self._undelivered_refresh_cb):
                        self._undelivered_refresh_cb()
                    return
            except tk.TclError:
                pass
            self._undelivered_dlg = None
            self._undelivered_refresh_cb = None

        d = self._dp
        items = load_wecom_undelivered()
        dlg = tk.Toplevel(self.root)
        self._undelivered_dlg = dlg
        dlg.title(f"断线补发中心（共 {len(items)} 条未送达记录）")
        dlg.configure(background=ut.PALETTE["bg"])
        ut.fit_window_geometry(dlg, 940, 580, min_w=760, min_h=460, parent=self.root)
        dlg.transient(self.root)
        ut.apply_window_titlebar_style(dlg)

        state: dict[str, list[dict[str, Any]]] = {"items": items}

        outer = ttk.Frame(dlg, style="App.TFrame", padding=(d(14), d(12)))
        outer.pack(fill=tk.BOTH, expand=True)

        lbl_ud_info = ttk.Label(
            outer,
            text="企业微信断线期间的通知默认不会自动重放。每条记录独立跟踪「未发送 / 发送中 / 已确认 / 未确认」四态，仅全部回执确认后才移除；「发送中」自动防重复点击，「未确认」补发前会提醒可能重复。",
            style="Info.TLabel",
            justify=tk.LEFT,
        )
        lbl_ud_info.pack(fill=tk.X, anchor=tk.W, pady=(0, d(10)))
        ut.bind_dynamic_wrap(lbl_ud_info, outer, margin_dp=32)

        upane = ttk.PanedWindow(outer, orient=tk.VERTICAL)
        upane.pack(fill=tk.BOTH, expand=True, pady=(0, d(10)))

        t_outer = tk.Frame(
            upane,
            background=ut.PALETTE["surface"],
            highlightthickness=1,
            highlightbackground=ut.PALETTE["border"],
            bd=0,
        )
        t_inner = ttk.Frame(t_outer, style="Card.TFrame", padding=d(8))
        t_inner.pack(fill=tk.BOTH, expand=True)

        cols = ("time", "state", "bot", "target", "workspace", "reason", "summary")
        utree = ttk.Treeview(t_inner, columns=cols, show="headings", height=9, selectmode="extended")
        ut.scale_tree_columns(
            utree,
            [
                ("time", "时间", 132, 100, False),
                ("state", "状态", 74, 58, False),
                ("bot", "机器人", 104, 80, False),
                ("target", "原目标", 136, 95, False),
                ("workspace", "项目", 106, 80, False),
                ("reason", "暂存 / 状态说明", 150, 100, False),
                ("summary", "摘要", 210, 130, True),
            ],
            self._dpi_scale,
        )
        ut.configure_tree_tags(utree)
        uscroll = ttk.Scrollbar(t_inner, orient=tk.VERTICAL, command=utree.yview)
        utree.configure(yscrollcommand=uscroll.set)
        utree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        uscroll.pack(side=tk.RIGHT, fill=tk.Y)

        c_pv, _hpv, b_pv = ut.make_card(upane, "选中暂存消息正文", pad_dp=(12, 8))
        preview = scrolledtext.ScrolledText(b_pv, height=6, wrap=tk.WORD)
        preview.pack(fill=tk.BOTH, expand=True)
        ut.style_text_widget(preview, dark=False, font_size=9, scale=self._dpi_scale)
        preview.configure(state=tk.DISABLED)

        upane.add(t_outer, weight=3)
        upane.add(c_pv, weight=1)

        def _refresh_list() -> None:
            try:
                if not dlg.winfo_exists():
                    return
            except tk.TclError:
                return
            prev_ids: set[str] = set()
            for sel_iid in utree.selection():
                try:
                    p_idx = int(sel_iid)
                except (TypeError, ValueError):
                    continue
                if 0 <= p_idx < len(state["items"]):
                    pid = str(state["items"][p_idx].get("id") or "").strip()
                    if pid:
                        prev_ids.add(pid)
            state["items"] = load_wecom_undelivered()
            dlg.title(f"断线补发中心（共 {len(state['items'])} 条未送达记录）")
            for iid in utree.get_children():
                utree.delete(iid)
            restored_u: list[str] = []
            cur_cfg_list = load_config()
            for idx, it in enumerate(state["items"]):
                st_code = str(it.get("delivery_state") or "unsent").strip().lower()
                st_lbl = _UNDELIVERED_STATE_LABELS.get(st_code, "未发送")
                it_priv_list = is_undelivered_item_private(it, cur_cfg_list)
                raw_tgt = str(it.get("target_chatid") or "").strip()
                raw_bot = str(it.get("bot_id") or "").strip()
                if raw_tgt:
                    tgt_disp, _ = _format_recipient_display(raw_tgt, self.cfg)
                else:
                    tgt_disp = "(旧记录缺归属)"
                bot_disp = _mask_bot_id(raw_bot) if raw_bot else "(未记录)"
                u_tags = ["odd" if idx % 2 else "even"]
                if st_code == "confirmed":
                    u_tags.append("status_good")
                elif st_code == "sending":
                    u_tags.append("status_info")
                elif st_code == "unconfirmed":
                    u_tags.append("status_warn")
                else:
                    u_tags.append("status_bad")
                ws_disp_u = "隐私保护" if it_priv_list else it.get("workspace", "")
                reason_disp_u = (
                    sanitize_undelivered_reason(it.get("reason", "断线暂存"), privacy_mode=True, item=it)
                    if it_priv_list
                    else it.get("reason", "断线暂存")
                )
                sum_disp_u = (
                    str(it.get("status_label") or "隐私保护通知")
                    if it_priv_list
                    else (it.get("summary", "") or it.get("title", ""))
                )
                utree.insert(
                    "",
                    tk.END,
                    iid=str(idx),
                    values=(
                        it.get("timestamp", ""),
                        st_lbl,
                        bot_disp,
                        tgt_disp,
                        ws_disp_u,
                        reason_disp_u,
                        sum_disp_u,
                    ),
                    tags=tuple(u_tags),
                )
                if str(it.get("id") or "").strip() in prev_ids:
                    restored_u.append(str(idx))
            if restored_u:
                try:
                    utree.selection_set(restored_u)
                except tk.TclError:
                    pass
            self._refresh_health_sub_label()

        self._undelivered_refresh_cb = _refresh_list

        def _on_close_dlg() -> None:
            self._undelivered_dlg = None
            self._undelivered_refresh_cb = None
            try:
                dlg.destroy()
            except tk.TclError:
                pass

        dlg.protocol("WM_DELETE_WINDOW", _on_close_dlg)

        def _on_sel(_e=None) -> None:
            sel = utree.selection()
            if not sel:
                return
            idx = int(sel[0])
            if idx < len(state["items"]):
                it_sel = state["items"][idx]
                cur_cfg_pv = load_config()
                if is_undelivered_item_private(it_sel, cur_cfg_pv):
                    pv_txt = render_undelivered_item_for_send(it_sel, cur_cfg_pv)[0]
                else:
                    pv_txt = str(it_sel.get("text") or "")
                preview.configure(state=tk.NORMAL)
                preview.delete("1.0", tk.END)
                preview.insert("1.0", pv_txt)
                preview.configure(state=tk.DISABLED)

        utree.bind("<<TreeviewSelect>>", _on_sel)

        def _enqueue_undelivered(chosen: list[dict[str, Any]], *, unsent_only: bool = False) -> None:
            if unsent_only:
                chosen = [x for x in chosen if _item_has_unsent_chunks(x)]
            if not chosen:
                messagebox.showinfo(APP_NAME, "请先选择要补发的记录。", parent=dlg)
                return
            primary_online, _ = _bot_get_primary_status(self._wecom_bot)
            sendable: list[dict[str, Any]] = []
            unsendable: list[dict[str, Any]] = []
            cross_bot: list[dict[str, Any]] = []
            for x in chosen:
                x_bid = str(x.get("bot_id") or "").strip()
                direct_ok = _bot_is_connected(
                    self._wecom_bot,
                    x_bid,
                    allow_primary_fallback=False,
                    cfg=self.cfg,
                )
                if direct_ok:
                    sendable.append(x)
                elif x_bid and primary_online and _bot_is_connected(
                    self._wecom_bot,
                    x_bid,
                    allow_primary_fallback=True,
                    cfg=self.cfg,
                ):
                    sendable.append(x)
                    cross_bot.append(x)
                else:
                    unsendable.append(x)

            if not sendable:
                messagebox.showwarning(
                    APP_NAME,
                    "所选记录对应的目标机器人及主机器人回退通道均未在线，请先在「企业微信控制」页连接后再补发。",
                    parent=dlg,
                )
                return

            active_bid = self._get_active_bot_id(self.cfg)
            cur_cfg_warn = load_config()
            unconf_items = [
                x
                for x in sendable
                if str(x.get("delivery_state") or "").lower() == "unconfirmed"
                and (not unsent_only or is_undelivered_item_private(x, cur_cfg_warn))
            ]
            unowned = [x for x in sendable if not str(x.get("target_chatid") or "").strip()]
            warn_parts: list[str] = []
            if unsendable:
                warn_parts.append(
                    f"⚠️ 其中 {len(unsendable)} 条记录的原属机器人及主机器人均不在线，本次将跳过，仅补发其余 {len(sendable)} 条可用记录。"
                )
            if unconf_items:
                warn_parts.append(f"⚠️ 其中 {len(unconf_items)} 条状态为「未确认」（可能已送达但未收到企微回执），补发可能导致重复消息。")
            if cross_bot:
                warn_parts.append(f"⚠️ 其中 {len(cross_bot)} 条原属机器人当前不在线，将尝试通过当前在线主机器人（{_mask_bot_id(active_bid)}）代发，请确认发送权限。")
            if unowned:
                warn_parts.append(f"⚠️ 其中 {len(unowned)} 条为缺少原目标的旧记录，将按当前默认收件人发出。")
            if warn_parts:
                if not messagebox.askyesno(APP_NAME, "\n".join(warn_parts) + "\n\n确认继续补发吗？", parent=dlg):
                    return

            prior_states = {
                str(x.get("id") or "").strip(): (
                    "unconfirmed" if str(x.get("delivery_state") or "").lower() == "unconfirmed" else "unsent"
                )
                for x in sendable
                if str(x.get("id") or "").strip()
            }
            chosen_ids = list(prior_states.keys())
            claimed, skipped_sending = claim_wecom_undelivered_for_sending(chosen_ids)
            if skipped_sending and not claimed:
                messagebox.showinfo(APP_NAME, "所选记录当前正处于「发送中」，已拦截重复发送，请等待回执确认。", parent=dlg)
                _refresh_list()
                return

            cur_cfg_enq = load_config()
            for it in claimed:
                uid_it = str(it.get("id") or "")
                pkg_it = _build_undelivered_resend_pkg(
                    it,
                    cur_cfg_enq,
                    prior_state=prior_states.get(uid_it, "unsent"),
                    unsent_only=unsent_only,
                )
                self._send_queue.put(pkg_it)
            skip_note = f"（已跳过 {len(skipped_sending)} 条发送中项）" if skipped_sending else ""
            self.lbl_footer.configure(text=f"已将 {len(claimed)} 条断线暂存通知加入补发队列{skip_note}")
            _refresh_list()

        def _delete_sel() -> None:
            sel = utree.selection()
            if not sel:
                return
            ids_del = {str(state["items"][int(i)].get("id") or "") for i in sel if int(i) < len(state["items"])}
            remove_wecom_undelivered(ids_del)
            _refresh_list()

        def _clear_all() -> None:
            if state["items"] and messagebox.askyesno(APP_NAME, "确定清空全部断线暂存记录吗？", parent=dlg):
                remove_wecom_undelivered(None)
                _refresh_list()

        bbar = ttk.Frame(outer, style="App.TFrame")
        bbar.pack(fill=tk.X)
        gap = d(6)
        ttk.Button(
            bbar,
            text="补发选中项",
            style="Primary.TButton",
            command=lambda: _enqueue_undelivered([state["items"][int(i)] for i in utree.selection() if int(i) < len(state["items"])]),
        ).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(
            bbar,
            text="仅补发未发送项",
            command=lambda: _enqueue_undelivered(
                [x for x in state["items"] if _item_has_unsent_chunks(x)],
                unsent_only=True,
            ),
        ).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(bbar, text="补发全部", command=lambda: _enqueue_undelivered(list(state["items"]))).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(bbar, text="删除选中", style="Danger.TButton", command=_delete_sel).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(bbar, text="清空全部", style="Danger.TButton", command=_clear_all).pack(side=tk.LEFT)
        ttk.Button(bbar, text="关闭", command=_on_close_dlg).pack(side=tk.RIGHT)
        _refresh_list()

    def _clear_all_history(self) -> None:
        if messagebox.askyesno(APP_NAME, "确定要清空全部推送历史记录吗？"):
            clear_history()
            self._reload_history_table()
            self.txt_hist_detail.configure(state=tk.NORMAL)
            self.txt_hist_detail.delete("1.0", tk.END)
            self.txt_hist_detail.configure(state=tk.DISABLED)

    def _open_log_file(self) -> None:
        if not LOG_PATH.exists():
            LOG_PATH.write_text("", encoding="utf-8")
        os.startfile(str(LOG_PATH))

    # ------------------------------------------------------------------
    # System / Hook / Tray Window Controls
    # ------------------------------------------------------------------
    def _install_hook_ui(self) -> None:
        try:
            st = install_global_hook(enabled=True)
            self._refresh_all_status()
            messagebox.showinfo(APP_NAME, f"已成功写入 Antigravity 全局钩子！\n\n路径：{st['path']}\n状态：{st['detail']}")
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"安装全局 Hook 失败：{exc}")

    def _install_ask_skill_ui(self) -> None:
        try:
            st = install_wecom_ask_skill()
            messagebox.showinfo(
                APP_NAME,
                f"已成功安装/同步「Agent 主动去企微提问」Skill！\n\n路径：{st['path']}\nAntigravity 在新对话中即可自动发现并调用 ask_wecom.py。",
            )
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"安装主动提问 Skill 失败：{exc}")

    def _uninstall_hook_ui(self) -> None:
        if not messagebox.askyesno(APP_NAME, "确定要从全局 hooks.json 移除本推送助手的钩子吗？"):
            return
        try:
            uninstall_global_hook()
            self._refresh_all_status()
            messagebox.showinfo(APP_NAME, "已移除全局 Hook。")
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"卸载失败：{exc}")

    def _create_desktop_shortcut(self) -> None:
        self.lbl_footer.configure(text="正在创建桌面快捷方式...")

        def _worker() -> None:
            try:
                target = _resolve_gui_launch_target()
                dst = _desktop_shortcut_path()
                _create_windows_shortcut(dst, target, self.icon_path)
                self._post_ui(lambda: messagebox.showinfo(APP_NAME, f"已创建桌面快捷方式：\n{dst}"))
            except Exception as exc:
                self._post_ui(lambda e=exc: messagebox.showerror(APP_NAME, f"创建桌面快捷方式失败：{e}"))
            finally:
                self._post_ui(lambda: self.lbl_footer.configure(text="就绪"))

        threading.Thread(target=_worker, name="DesktopShortcutThread", daemon=True).start()

    def _toggle_autostart(self) -> None:
        sp = _startup_shortcut_path()
        self.lbl_footer.configure(text="正在更新开机自启设置...")

        def _worker() -> None:
            try:
                if sp.exists():
                    sp.unlink()
                    msg = "已取消开机自启。"
                else:
                    target = _resolve_gui_launch_target()
                    _create_windows_shortcut(sp, target, self.icon_path, arguments="--minimized")
                    msg = "已开启开机自启（下次开机自动静默驻留托盘）。"
                self._post_ui(lambda m=msg: (self._refresh_all_status(), messagebox.showinfo(APP_NAME, m)))
            except Exception as exc:
                self._post_ui(lambda e=exc: messagebox.showerror(APP_NAME, f"设置开机自启失败：{e}"))
            finally:
                self._post_ui(lambda: self.lbl_footer.configure(text="就绪"))

        threading.Thread(target=_worker, name="AutostartShortcutThread", daemon=True).start()

    def _toggle_sendto(self) -> None:
        sp = _sendto_shortcut_path()
        self.lbl_footer.configure(text="正在更新右键「发送到企业微信」菜单...")

        def _worker() -> None:
            try:
                if sp.exists():
                    uninstall_sendto_shortcut()
                    msg = "已移除资源管理器右键「发送到 → 推送到企业微信」。"
                else:
                    dst = install_sendto_shortcut(self.icon_path)
                    msg = (
                        "已添加右键「发送到 → 推送到企业微信」快捷入口！\n\n"
                        "使用方法：在任意文件夹选中 1 个或多个图片、文件或文件夹，右键 →「发送到」→「推送到企业微信」即可直接发送。\n"
                        "（Windows 11 可按住 Shift + 右键，或点击「显示更多选项」→「发送到」）\n\n"
                        f"快捷方式路径：{dst}"
                    )
                self._post_ui(lambda m=msg: (self._refresh_all_status(), messagebox.showinfo(APP_NAME, m)))
            except Exception as exc:
                self._post_ui(lambda e=exc: messagebox.showerror(APP_NAME, f"更新右键「发送到」失败：{e}"))
            finally:
                self._post_ui(lambda: self.lbl_footer.configure(text="就绪"))

        threading.Thread(target=_worker, name="SendToShortcutThread", daemon=True).start()

    def _open_gemini_config_dir(self) -> None:
        try:
            GEMINI_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            os.startfile(str(GEMINI_CONFIG_DIR))
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"无法打开配置目录：\n{GEMINI_CONFIG_DIR}\n\n{exc}")

    def _browse_inbound_save_dir(self) -> None:
        cur = self.var_inbound_media_save_dir.get().strip() or str(resolve_inbound_save_dir(load_config()))
        init_dir = cur if Path(cur).is_dir() else str(get_windows_desktop_dir())
        chosen = filedialog.askdirectory(title="选择手机发图/文件的默认保存目录", initialdir=init_dir)
        if chosen:
            self.var_inbound_media_save_dir.set(chosen)
            self.lbl_footer.configure(text=f"已选择手机保存目录：{chosen}（点击「保存当前配置」生效）")

    def _open_inbound_save_dir(self) -> None:
        cfg_now = load_config()
        var_dir = getattr(self, "var_inbound_media_save_dir", None)
        if var_dir is not None and var_dir.get().strip():
            target = Path(var_dir.get().strip()).expanduser()
        else:
            target = resolve_inbound_save_dir(cfg_now)
        try:
            target.mkdir(parents=True, exist_ok=True)
            os.startfile(str(target))
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"无法打开手机接收目录：\n{target}\n\n{exc}")

    def _show_window(self) -> None:
        timers = getattr(self, "_ui_timers", None)
        if isinstance(timers, dict):
            timers.pop("show_window", None)
        if getattr(self, "_ui_closing", False):
            return
        self.root.deiconify()
        self.root.state("normal")
        self.root.attributes("-topmost", True)
        self.root.lift()
        self.root.focus_force()
        self._schedule_ui_after("topmost_reset", 450, lambda: self.root.attributes("-topmost", False))

    def _is_tray_active(self) -> bool:
        tray = getattr(self, "_tray", None)
        if tray is not None and callable(getattr(tray, "is_active", None)):
            try:
                return bool(tray.is_active())
            except Exception:
                return False
        return bool(getattr(self, "_tray_ok", False))

    def _on_close_window(self) -> None:
        if self.var_min_tray.get():
            if not self._is_tray_active():
                if messagebox.askyesno(
                    APP_NAME,
                    "系统托盘图标未成功启动，隐藏窗口后将无法从托盘恢复。\n是否直接退出推送助手？（选「否」则保持窗口打开）",
                ):
                    self._quit_app()
                return
            self.root.withdraw()
            if self._tray and self.var_balloon.get():
                self._tray.show_balloon(APP_NAME, "已最小化到右下角系统托盘，继续在后台监听 Antigravity 消息。")
        else:
            self._quit_app()

    def _quit_app(self) -> None:
        self._stop_event.set()
        self.cleanup_ui_timers()
        # Stop accepting new local bridge requests BEFORE shutting down gates and draining _send_queue
        if self._http:
            try:
                self._http.stop()
            except Exception:
                pass
        cfg_exit = load_config()
        # Non-blocking UI quit drain: close coalescer & persist any buffered items to wecom_undelivered
        self._close_and_persist_coalescer(cfg_exit)
        if getattr(self, "_gate", None) is not None:
            try:
                self._gate.shutdown()
            except Exception:
                pass
        # Terminate any running background CLI process tree cleanly on exit
        try:
            if self._shared_ctrl.is_busy():
                self._shared_ctrl.cancel_running()
        except Exception:
            pass
        # Preserve any unsent queued notifications into the undelivered buffer so none are silently lost
        while True:
            try:
                pending_pkg = self._send_queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(pending_pkg, dict):
                self._persist_unsent_package_to_undelivered(pending_pkg, cfg_exit)
        # Wake DeliveryWorker from blocking queue.get and wait briefly for clean shutdown
        try:
            self._send_queue.put_nowait(None)
        except Exception:
            pass
        worker_t = getattr(self, "_delivery_worker_thread", None)
        if worker_t is not None and worker_t.is_alive() and worker_t is not threading.current_thread():
            try:
                worker_t.join(timeout=0.8)
            except Exception:
                pass
        lock_rf, ids_rf = self._ensure_inflight_resend_state()
        with lock_rf:
            ids_rf.clear()
        try:
            self._wecom_bot.stop()
        except Exception:
            pass
        if self._tray:
            self._tray.stop()
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    _enable_dpi_awareness()
    cfg = load_config()
    port = int(cfg.get("server_port", 18765))
    mutex_handle, already_exists = _acquire_single_instance_mutex()
    if already_exists:
        # Retry briefly in case the existing instance is still initializing its HTTP bridge
        for _ in range(4):
            if _ping_existing_instance(port):
                break
            time.sleep(0.25)
        _release_mutex(mutex_handle)
        return
    if _ping_existing_instance(port):
        _release_mutex(mutex_handle)
        return
    try:
        start_minimized = "--minimized" in sys.argv
        app = NotifierApp(start_minimized=start_minimized)
        app.run()
    finally:
        _release_mutex(mutex_handle)


if __name__ == "__main__":
    main()
