"""Configuration, history, queue, icon, and Antigravity hook management."""
from __future__ import annotations

import json
import math
import os
import re
import secrets
import shutil
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from net_utils import redact_secrets, validate_loopback_host_port, validate_ws_url
from path_security import get_windows_desktop_dir, is_safe_inbound_save_dir_path
from win_security import (
    DPAPI_PREFIX,
    get_last_dpapi_error,
    harden_private_path_acl,
    interprocess_file_lock,
    protect_secret_dpapi,
    unprotect_secret_dpapi,
)

APP_NAME = "Antigravity IM 推送助手"
HOOK_KEY = "antigravity-im-notifier"

IS_FROZEN = bool(getattr(sys, "frozen", False))
APP_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR)).resolve() if IS_FROZEN else APP_DIR
DATA_DIR = APP_DIR / "data"
QUEUE_DIR = DATA_DIR / "queue"
ASSETS_DIR = APP_DIR / "assets"
CONFIG_PATH = DATA_DIR / "config.json"
HISTORY_PATH = DATA_DIR / "history.json"
CONV_REGISTRY_PATH = DATA_DIR / "conv_registry.json"
CONV_SLOTS_PATH = DATA_DIR / "conv_slots.json"
LS_SESSION_PATH = DATA_DIR / "ls_session.json"
LAST_PROJECTS_PATH = DATA_DIR / "last_projects.json"
LAST_FILES_PATH = DATA_DIR / "last_files.json"
CLI_RESUME_MAP_PATH = DATA_DIR / "cli_resume_map.json"
WECOM_UNDELIVERED_PATH = DATA_DIR / "wecom_undelivered.json"
UI_STATE_PATH = DATA_DIR / "ui_state.json"
BRIDGE_TOKEN_PATH = DATA_DIR / "bridge_token"
LOG_PATH = DATA_DIR / "runtime.log"
ICON_PATH = ASSETS_DIR / "app.ico"

DEFAULT_INBOUND_SAVE_DIR_NAME = "企微接收"
MAX_LOG_BYTES = 2 * 1024 * 1024

GEMINI_CONFIG_DIR = Path.home() / ".gemini" / "config"
GLOBAL_HOOKS_PATH = GEMINI_CONFIG_DIR / "hooks.json"
ANTIGRAVITY_BRAIN_DIR = Path.home() / ".gemini" / "antigravity" / "brain"

PRETOOL_HOOK_MATCHER = (
    "run_command|send_command_input|edit_file|write_file|write_to_file|delete_file|"
    "replace_file_content|multi_replace_file_content|mcp_agy-fast_fast_apply_edits|"
    "mcp_agy-fast_fast_run_checks"
)
ASK_QUESTION_HOOK_MATCHER = "ask_question|AskUserQuestion"
WECOM_ASK_SKILL_NAME = "wecom-ask-user"
WECOM_ASK_SKILL_SRC = APP_DIR / "skills" / WECOM_ASK_SKILL_NAME / "SKILL.md"
WECOM_ASK_SKILL_DST = GEMINI_CONFIG_DIR / "skills" / WECOM_ASK_SKILL_NAME / "SKILL.md"

_FILE_LOCK = threading.RLock()
_ORDER_SEQ_LOCK = threading.Lock()
_ORDER_SEQ_COUNTER = 0
_VALID_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/()-]{0,80}$")
_SENSITIVE_DATA_FILENAMES = frozenset({"config.json", "bridge_token", "ls_session.json"})
_VALID_PUSH_MODES = frozenset({"minimal", "standard", "detailed"})
_VALID_PUSH_MODES_OPTIONAL = frozenset({"", "minimal", "standard", "detailed"})
_PUSH_MODE_OVERRIDE_KEY_RE = re.compile(r"^(conv|chat|project|bot):[^\x00-\x1f\x7f]{1,140}$")
MAX_PUSH_MODE_OVERRIDES = 200
MAX_FOREGROUND_SELECTIONS = 120
MAX_BACKGROUND_TASKS_PER_SCOPE = 50
BACKGROUND_TASK_TERMINAL_TTL_SEC = 24 * 3600.0
_BACKGROUND_VALID_STATUSES = frozenset({"running", "waiting", "done", "error"})
_BACKGROUND_TERMINAL_STATUSES = frozenset({"done", "error", "removed"})


def is_choice_sync_allowed(cfg: dict[str, Any] | None) -> bool:
    """Single source of truth for whether conversation choice sync to WeCom is allowed."""
    if not isinstance(cfg, dict):
        return False
    return bool(cfg.get("ask_question_sync_enabled", False))


def _next_order_seq(min_floor: int = 0) -> int:
    """Return a strictly increasing in-process order sequence number."""
    global _ORDER_SEQ_COUNTER
    with _ORDER_SEQ_LOCK:
        try:
            floor = int(min_floor or 0)
        except (TypeError, ValueError):
            floor = 0
        if floor > _ORDER_SEQ_COUNTER:
            _ORDER_SEQ_COUNTER = floor
        _ORDER_SEQ_COUNTER += 1
        return _ORDER_SEQ_COUNTER


def _data_lock(*, fail_open: bool = False):
    """Return a cross-process named-mutex + in-process RLock scoped to the active DATA_DIR."""
    return interprocess_file_lock(DATA_DIR, fail_open=fail_open)


def _read_text_with_retry(path: Path, *, retries: int = 5) -> str:
    last_err: OSError | None = None
    attempts = max(1, retries)
    for attempt in range(attempts):
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except OSError as exc:
            last_err = exc
            if attempt + 1 < attempts:
                time.sleep(min(0.1, 0.02 * (attempt + 1)))
    if last_err is not None:
        raise last_err
    return path.read_text(encoding="utf-8")


def _backup_corrupt_file(path: Path) -> None:
    try:
        if path.exists():
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            dst = path.with_name(f"{path.name}.corrupt.{ts}")
            if not dst.exists():
                shutil.copy2(path, dst)
    except OSError:
        pass


def sanitize_utf8_text(text: Any) -> str:
    """Repair valid UTF-16 surrogate pairs and replace lone surrogates so JSON/UTF-8 I/O never fails."""
    if text is None:
        return ""
    s = text if isinstance(text, str) else str(text)
    if not s:
        return ""
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return s.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def atomic_write_text(path: Path, text: str) -> None:
    """Write text atomically with fsync using a unique per-process/thread temp file and Windows replace retries."""
    path.parent.mkdir(parents=True, exist_ok=True)
    safe_text = sanitize_utf8_text(text)
    is_sensitive = path.name.lower() in _SENSITIVE_DATA_FILENAMES
    tmp = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}.tmp"
    try:
        if is_sensitive:
            # Create empty file and lock down DACL BEFORE writing plaintext secrets to disk
            tmp.touch(exist_ok=True)
            harden_private_path_acl(tmp, is_dir=False, force=True, cache=False)
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(safe_text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        last_err: OSError | None = None
        for attempt in range(6):
            try:
                tmp.replace(path)
                if is_sensitive:
                    harden_private_path_acl(path, is_dir=False, force=True, cache=False)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def atomic_write_json(path: Path, data: Any, trailing_newline: bool = False) -> None:
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    if trailing_newline:
        raw += "\n"
    atomic_write_text(path, raw)


def get_or_create_bridge_token() -> str:
    """Return a persistent per-install secret token for authenticating local HTTP bridge calls."""
    ensure_dirs()
    with _data_lock():
        if BRIDGE_TOKEN_PATH.exists():
            try:
                tok = _read_text_with_retry(BRIDGE_TOKEN_PATH, retries=10).strip()
            except FileNotFoundError:
                tok = ""
            # Never swallow non-ENOENT OSError (e.g. AV lock / sharing violation) and overwrite live token!
            if len(tok) >= 16:
                return tok
        tok = secrets.token_hex(24)
        atomic_write_text(BRIDGE_TOKEN_PATH, tok)
        return tok


def get_launcher_display_path() -> str:
    """Return the user-facing launcher path (.exe when frozen, else 启动推送助手.vbs)."""
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve())
    return str(APP_DIR / "启动推送助手.vbs")


def detect_python_exe(gui: bool = False) -> str:
    """Return pythonw.exe (for GUI) or python.exe (for hooks)."""
    exe = Path(sys.executable)
    if getattr(sys, "frozen", False):
        target_name = "pythonw.exe" if gui else "python.exe"
        venv_cand = APP_DIR / ".venv" / "Scripts" / target_name
        if venv_cand.exists():
            return str(venv_cand)
        found = shutil.which("pythonw" if gui else "python")
        if found:
            return found
        return str(exe)
    if gui:
        pyw = exe.with_name("pythonw.exe")
        if pyw.exists():
            return str(pyw)
        found = shutil.which("pythonw")
        if found:
            return found
    else:
        py = exe.with_name("python.exe")
        if py.exists():
            return str(py)
        found = shutil.which("python")
        if found:
            return found
    return str(exe)


_LEGACY_REMOTE_KEY_MAP: dict[str, str] = {
    "qq_remote_cwd": "remote_cwd",
    "qq_remote_mode_agy": "remote_mode_agy",
    "qq_remote_model": "remote_model",
    "qq_remote_skip_permissions": "remote_skip_permissions",
    "qq_remote_timeout_sec": "remote_timeout_sec",
    "qq_remote_conv_id": "remote_conv_id",
}

DEFAULT_REMOTE_MODEL = "default"
STRONG_REMOTE_MODEL = "pro"

_REMOTE_MODEL_ALIASES: dict[str, str] = {
    "default": DEFAULT_REMOTE_MODEL,
    "默认": DEFAULT_REMOTE_MODEL,
    "恢复默认": DEFAULT_REMOTE_MODEL,
    "客户端默认": DEFAULT_REMOTE_MODEL,
    "auto": DEFAULT_REMOTE_MODEL,
    "自动": DEFAULT_REMOTE_MODEL,
    "pro": "pro",
    "强模型": "pro",
    "高": "pro",
    "flash": "flash",
    "快速": "flash",
    "快": "flash",
    "flash-lite": "flash_lite",
    "flash_lite": "flash_lite",
    "flashlite": "flash_lite",
    "轻量": "flash_lite",
    "2.5pro": "gemini-2.5-pro",
    "gemini2.5pro": "gemini-2.5-pro",
    "gemini-2.5-pro": "gemini-2.5-pro",
    "2.5flash": "gemini-2.5-flash",
    "gemini2.5flash": "gemini-2.5-flash",
    "gemini-2.5-flash": "gemini-2.5-flash",
}

_MODEL_DISPLAY_NAMES: dict[str, str] = {
    "default": "客户端默认",
    "pro": "Pro 强模型",
    "flash": "Flash 快速",
    "flash_lite": "Flash-Lite 轻量",
    "gemini-2.5-pro": "Gemini 2.5 Pro",
    "gemini-2.5-flash": "Gemini 2.5 Flash",
}

_DEFAULT_MODEL_PRESETS: tuple[tuple[str, str], ...] = (
    ("default", "客户端默认"),
    ("pro", "Pro"),
    ("flash", "Flash"),
)

_MODEL_PRESET_SPLIT_RE = re.compile(r"[,，;；\r\n]+")


def is_valid_remote_model_id(value: str | None) -> bool:
    """Return True if value is a safe, non-flag Antigravity model ID (blocks CLI option injection)."""
    raw = str(value or "").strip()
    if not raw:
        return True
    compact = "".join(raw.lower().split())
    if compact in _REMOTE_MODEL_ALIASES:
        return True
    return bool(_VALID_MODEL_ID_RE.fullmatch(raw))


def normalize_remote_model(value: str | None) -> str:
    """Resolve empty/default/human aliases to canonical Antigravity model ID (default: 'default')."""
    raw = str(value or "").strip()
    if not raw:
        return DEFAULT_REMOTE_MODEL
    compact = "".join(raw.lower().split())
    if compact in _REMOTE_MODEL_ALIASES:
        return _REMOTE_MODEL_ALIASES[compact]
    if not _VALID_MODEL_ID_RE.fullmatch(raw):
        return DEFAULT_REMOTE_MODEL
    return raw


def model_for_dispatch(value: str | None) -> str:
    """Return model ID to pass to Desktop/CLI dispatch, or '' to follow client default."""
    mid = normalize_remote_model(value)
    return "" if mid == DEFAULT_REMOTE_MODEL else mid


def format_model_display(model_id: str | None, short: bool = False) -> str:
    """Format canonical model ID for readable WeCom status and confirmation messages."""
    mid = normalize_remote_model(model_id)
    if mid == DEFAULT_REMOTE_MODEL:
        return _MODEL_DISPLAY_NAMES[DEFAULT_REMOTE_MODEL]
    label = _MODEL_DISPLAY_NAMES.get(mid)
    if not label:
        return mid
    if short:
        return label.replace("Gemini ", "")
    return f"{label} ({mid})"


def parse_remote_model_presets(
    cfg_or_raw: dict[str, Any] | str | list[Any] | tuple[Any, ...] | None = None,
) -> list[tuple[str, str]]:
    """Parse user-configured selectable models into `(model_id, label)` pairs.

    Always starts with `("default", "客户端默认")`. Accepts comma/semicolon/newline
    separated entries (`model_id` or `model_id=显示名`), validates each ID, deduplicates,
    and falls back to generic public defaults (`default`, `pro`, `flash`) when empty.
    """
    raw: Any = cfg_or_raw.get("remote_model_presets", "") if isinstance(cfg_or_raw, dict) else cfg_or_raw
    tokens: list[tuple[str, str]] = []
    if isinstance(raw, (list, tuple)):
        for entry in raw:
            if isinstance(entry, (list, tuple)) and len(entry) >= 2:
                tokens.append((str(entry[0] or "").strip(), str(entry[1] or "").strip()))
            elif isinstance(entry, str):
                tok = entry.strip()
                if not tok:
                    continue
                if "=" in tok:
                    left, _, right = tok.partition("=")
                    tokens.append((left.strip(), right.strip()))
                else:
                    tokens.append((tok, ""))
    elif isinstance(raw, str):
        for piece in _MODEL_PRESET_SPLIT_RE.split(raw):
            tok = piece.strip()
            if not tok:
                continue
            if "=" in tok:
                left, _, right = tok.partition("=")
                tokens.append((left.strip(), right.strip()))
            else:
                tokens.append((tok, ""))

    custom: list[tuple[str, str]] = []
    seen: set[str] = {DEFAULT_REMOTE_MODEL}
    for raw_id, custom_label in tokens:
        if not raw_id or not is_valid_remote_model_id(raw_id):
            continue
        mid = normalize_remote_model(raw_id)
        if not mid or mid in seen:
            continue
        seen.add(mid)
        label = custom_label[:40].strip() if custom_label else format_model_display(mid, short=True)
        custom.append((mid, label or mid))

    if custom:
        return [("default", _MODEL_DISPLAY_NAMES[DEFAULT_REMOTE_MODEL]), *custom]
    return list(_DEFAULT_MODEL_PRESETS)


def resolve_strong_model(cfg: dict[str, Any] | None = None) -> str:
    """Pick the strong model for retries: first non-default user preset, else STRONG_REMOTE_MODEL."""
    for mid, _label in parse_remote_model_presets(cfg):
        if mid and mid != DEFAULT_REMOTE_MODEL:
            return mid
    return STRONG_REMOTE_MODEL


def default_config() -> dict[str, Any]:
    return {
        "enabled": True,
        "remote_control_enabled": True,
        "server_port": 18765,
        # Antigravity remote execution settings
        "remote_cwd": str(Path.home() / ".gemini" / "antigravity" / "scratch"),
        "remote_mode_agy": "auto",  # "auto" | "accept-edits" | "plan"
        "remote_model": DEFAULT_REMOTE_MODEL,
        "remote_model_presets": "",
        "remote_skip_permissions": False,
        "remote_timeout_sec": 300,
        "remote_conv_id": "",
        "remote_project_id": "",
        "remote_project_name": "",
        "remote_conv_state": "unbound",  # "unbound" | "bound" | "awaiting_new"
        "remote_selection_version": 0,
        "remote_selection_at": 0.0,
        "remote_exec_engine": "desktop",  # "desktop" (ConversationService, live in Desktop App) | "cli" (agy.exe)
        "file_send_allow_outside_workspace": False,
        "lock_conv_slots": False,
        # WeCom (企业微信) AI Bot official WebSocket long-connection (no token expiry, no public IP)
        "wecom_bot_auto_start": True,
        "wecom_bot_push_hooks": True,
        "wecom_bot_ws_url": "wss://openws.work.weixin.qq.com",
        "wecom_bot_id": "",
        "wecom_bot_secret": "",
        "wecom_bot_allowed_users": "",
        "wecom_bot_default_chatid": "",
        "wecom_bot_interactive_cards": True,
        "wecom_bot_push_action_card": "smart",  # "smart" | "always" | "off"
        "wecom_bot_single_bubble_push": False,
        "wecom_bot_adaptive_push_buttons": True,
        "wecom_bot_advanced_cards": True,
        "wecom_bot_stream_progress_enabled": True,
        "wecom_bot_progress_poll_interval_sec": 3,
        "wecom_bot_feedback_enabled": True,
        "wecom_bot_accept_inbound_media": True,
        "wecom_project_bots": [],  # list[{id, name, bot_id, secret, project_id, project_name, workspace_path, enabled, default_chatid}]
        "inbound_media_mode": "stage",  # "stage" (暂存合并，可存电脑或问AI) | "save_only" (直存电脑，不触发AI)
        "inbound_media_save_dir": "",  # 留空默认使用 Desktop\企微接收
        # Temporary Do-Not-Disturb (DND) & burst notification coalescing (Plans 4 & 8)
        "dnd_until_ts": 0.0,
        "dnd_allow_urgent": True,
        "push_coalesce_enabled": False,
        "push_coalesce_window_sec": 6,
        # Away / lock-screen smart push policy
        "push_only_when_away": False,
        "away_idle_minutes": 3,
        "away_always_push_remote_tasks": True,
        # Waiting-for-user reminder & PreToolUse remote high-risk approval (P0-1)
        "waiting_reminder_enabled": True,
        "waiting_reminder_delay_sec": 15,
        "pretool_approval_enabled": False,
        "pretool_timeout_sec": 120,
        "pretool_timeout_action": "deny",  # "deny" | "ask"
        "pretool_respect_away_policy": True,
        "pretool_custom_rules": "",
        # Active Agent-to-user WeCom questioning (/ask, P0-4)
        "wecom_ask_enabled": True,
        "wecom_ask_default_timeout_sec": 300,
        # Conversation choice sync to WeCom (PreToolUse ask_question + WaitingForUser choice sync)
        "ask_question_sync_enabled": False,
        "ask_question_sync_timeout_sec": 300,
        "ask_question_sync_respect_away_policy": True,
        # Trigger & message content
        "notify_on_stop": True,
        "notify_on_session_start": False,
        "skip_user_canceled": False,
        "skip_subagent_hooks": True,
        "skip_non_idle_stop": True,
        "privacy_mode": False,
        "push_mode": "standard",  # "minimal" | "standard" | "detailed"
        "push_mode_group": "minimal",  # "" | "minimal" | "standard" | "detailed"
        "push_mode_overrides": {},  # dict[scope_key, "minimal" | "standard" | "detailed"]
        "message_style": "card",  # "card" (极简高辨识卡片) | "classic" (经典三栏)
        "reply_digest_mode": "summary",  # "summary" (精简摘要) | "brief" (极简卡片) | "full" (完整正文)
        "include_workspace": True,
        "include_model": False,
        "include_task_desc": False,
        "include_latest_reply": True,
        "include_footer_hint": False,
        "max_task_chars": 80,
        "max_reply_chars": 400,
        "title_prefix": "",
        # UI preferences
        "minimize_to_tray": True,
        "show_tray_balloon": True,
    }


def validate_config_values(cfg: dict[str, Any]) -> None:
    """Validate critical config ranges before persisting to disk."""
    try:
        port = int(cfg.get("server_port", 18765))
    except (TypeError, ValueError) as exc:
        raise ValueError("本地监听端口必须是整数") from exc
    if not (1024 <= port <= 65535):
        raise ValueError(f"本地监听端口 {port} 超出有效范围（允许 1024 ~ 65535）")

    try:
        max_task = int(cfg.get("max_task_chars", 80))
    except (TypeError, ValueError) as exc:
        raise ValueError("任务描述字数上限必须是整数") from exc
    if not (30 <= max_task <= 20000):
        raise ValueError(f"任务描述字数上限 {max_task} 超出有效范围（允许 30 ~ 20000）")

    try:
        max_reply = int(cfg.get("max_reply_chars", 400))
    except (TypeError, ValueError) as exc:
        raise ValueError("最新回复字数上限必须是整数") from exc
    if not (100 <= max_reply <= 50000):
        raise ValueError(f"最新回复字数上限 {max_reply} 超出有效范围（允许 100 ~ 50000）")

    style = str(cfg.get("message_style") or "card").strip().lower()
    if style not in ("card", "classic"):
        raise ValueError(f"无效的消息排版风格：{style}（允许 card / classic）")

    digest_mode = str(cfg.get("reply_digest_mode") or "summary").strip().lower()
    if digest_mode not in ("summary", "brief", "full"):
        raise ValueError(f"无效的正文精简模式：{digest_mode}（允许 summary / brief / full）")

    try:
        timeout_sec = int(cfg.get("remote_timeout_sec", 300))
    except (TypeError, ValueError) as exc:
        raise ValueError("远程执行超时时间必须是整数") from exc
    if not (30 <= timeout_sec <= 3600):
        raise ValueError(f"远程执行超时时间 {timeout_sec} 超出有效范围（允许 30 ~ 3600 秒）")

    ws_url = str(cfg.get("wecom_bot_ws_url") or "").strip()
    ok_ws, ws_err = validate_ws_url(ws_url)
    if not ok_ws:
        raise ValueError(ws_err)

    remote_mode = str(cfg.get("remote_mode_agy") or "auto").strip().lower()
    if remote_mode not in ("auto", "accept-edits", "plan"):
        raise ValueError(f"无效的远程执行模式：{remote_mode}（允许 auto / accept-edits / plan）")

    exec_engine = str(cfg.get("remote_exec_engine") or "desktop").strip().lower()
    if exec_engine not in ("desktop", "cli"):
        raise ValueError(f"无效的远程执行引擎：{exec_engine}（允许 desktop / cli）")

    conv_state = str(cfg.get("remote_conv_state") or "unbound").strip().lower()
    if conv_state not in ("unbound", "bound", "awaiting_new"):
        raise ValueError(f"无效的对话绑定状态：{conv_state}（允许 unbound / bound / awaiting_new）")

    raw_model = str(cfg.get("remote_model") or "").strip()
    if raw_model and not is_valid_remote_model_id(raw_model):
        raise ValueError(f"无效的模型名称（仅允许字母/数字/._:/()- 且不能以 - 开头）：{raw_model[:40]}")

    raw_presets = cfg.get("remote_model_presets", "")
    if raw_presets is not None and not isinstance(raw_presets, str):
        raise ValueError("可选模型列表必须是文本格式")
    presets_str = str(raw_presets or "").strip()
    if len(presets_str) > 2000:
        raise ValueError("可选模型列表过长（最多 2000 字符）")
    for item in _MODEL_PRESET_SPLIT_RE.split(presets_str):
        tok = item.strip()
        if not tok:
            continue
        raw_id = tok.partition("=")[0].strip() if "=" in tok else tok
        if not raw_id or not is_valid_remote_model_id(raw_id):
            raise ValueError(f"可选模型列表中包含无效的模型 ID：{raw_id[:40] or tok[:40]}")

    raw_away_mins = cfg.get("away_idle_minutes", 3)
    if isinstance(raw_away_mins, bool):
        raise ValueError("离开判定空闲分钟数必须是整数")
    try:
        away_mins = int(raw_away_mins)
    except (TypeError, ValueError) as exc:
        raise ValueError("离开判定空闲分钟数必须是整数") from exc
    if not (1 <= away_mins <= 120):
        raise ValueError(f"离开判定空闲分钟数 {away_mins} 超出有效范围（允许 1 ~ 120 分钟）")

    action_card_mode = str(cfg.get("wecom_bot_push_action_card") or "smart").strip().lower()
    if action_card_mode not in ("smart", "always", "off"):
        raise ValueError(f"无效的推送快捷卡片策略：{action_card_mode}（允许 smart / always / off）")

    inbound_mode = str(cfg.get("inbound_media_mode") or "stage").strip().lower()
    if inbound_mode not in ("stage", "save_only"):
        raise ValueError(f"无效的手机收图/文件模式：{inbound_mode}（允许 stage / save_only）")

    raw_save_dir = str(cfg.get("inbound_media_save_dir") or "").strip()
    if raw_save_dir:
        ok_save_dir, save_dir_err = is_safe_inbound_save_dir_path(
            raw_save_dir,
            app_dir=APP_DIR,
            data_dir=DATA_DIR,
            gemini_config_dir=GEMINI_CONFIG_DIR,
        )
        if not ok_save_dir:
            raise ValueError(f"无效的企微接收保存目录：{save_dir_err}")

    raw_wait_delay = cfg.get("waiting_reminder_delay_sec", 15)
    if isinstance(raw_wait_delay, bool):
        raise ValueError("等待用户输入提醒延迟必须是整数")
    try:
        wait_delay = int(raw_wait_delay)
    except (TypeError, ValueError) as exc:
        raise ValueError("等待用户输入提醒延迟必须是整数") from exc
    if not (5 <= wait_delay <= 600):
        raise ValueError(f"等待用户输入提醒延迟 {wait_delay} 超出有效范围（允许 5 ~ 600 秒）")

    raw_pt_timeout = cfg.get("pretool_timeout_sec", 120)
    if isinstance(raw_pt_timeout, bool):
        raise ValueError("高危审批超时时间必须是整数")
    try:
        pt_timeout = int(raw_pt_timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("高危审批超时时间必须是整数") from exc
    if not (15 <= pt_timeout <= 600):
        raise ValueError(f"高危审批超时时间 {pt_timeout} 超出有效范围（允许 15 ~ 600 秒）")

    pt_timeout_action = str(cfg.get("pretool_timeout_action") or "deny").strip().lower()
    if pt_timeout_action not in ("deny", "ask"):
        raise ValueError(f"无效的高危审批超时策略：{pt_timeout_action}（允许 deny / ask）")

    raw_ask_timeout = cfg.get("wecom_ask_default_timeout_sec", 300)
    if isinstance(raw_ask_timeout, bool):
        raise ValueError("主动提问默认超时时间必须是整数")
    try:
        ask_timeout = int(raw_ask_timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("主动提问默认超时时间必须是整数") from exc
    if not (15 <= ask_timeout <= 1800):
        raise ValueError(f"主动提问默认超时时间 {ask_timeout} 超出有效范围（允许 15 ~ 1800 秒）")

    raw_ask_sync_timeout = cfg.get("ask_question_sync_timeout_sec", 300)
    if isinstance(raw_ask_sync_timeout, bool):
        raise ValueError("对话选择同步超时时间必须是整数")
    try:
        ask_sync_timeout = int(raw_ask_sync_timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("对话选择同步超时时间必须是整数") from exc
    if not (15 <= ask_sync_timeout <= 1800):
        raise ValueError(f"对话选择同步超时时间 {ask_sync_timeout} 超出有效范围（允许 15 ~ 1800 秒）")

    raw_poll_interval = cfg.get("wecom_bot_progress_poll_interval_sec", 3)
    if isinstance(raw_poll_interval, bool):
        raise ValueError("实时进度刷新间隔必须是整数")
    try:
        poll_interval = int(raw_poll_interval)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("实时进度刷新间隔必须是整数") from exc
    if not (2 <= poll_interval <= 15):
        raise ValueError(f"实时进度刷新间隔 {poll_interval} 超出有效范围（允许 2 ~ 15 秒）")

    raw_dnd_ts = cfg.get("dnd_until_ts", 0.0)
    if isinstance(raw_dnd_ts, bool):
        raise ValueError("临时免打扰截止时间必须是数值")
    try:
        dnd_ts = float(raw_dnd_ts)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("临时免打扰截止时间必须是数值") from exc
    if (not math.isfinite(dnd_ts)) or dnd_ts < 0.0 or dnd_ts > 4102444800.0:
        raise ValueError("临时免打扰截止时间超出有效范围")

    raw_coalesce_win = cfg.get("push_coalesce_window_sec", 6)
    if isinstance(raw_coalesce_win, bool):
        raise ValueError("推送聚合防轰炸窗口秒数必须是整数")
    try:
        coalesce_win = int(raw_coalesce_win)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("推送聚合防轰炸窗口秒数必须是整数") from exc
    if not (0 <= coalesce_win <= 60):
        raise ValueError(f"推送聚合防轰炸窗口秒数 {coalesce_win} 超出有效范围（允许 0 ~ 60 秒）")

    if "push_mode" in cfg:
        raw_pm = cfg.get("push_mode")
        if not isinstance(raw_pm, str):
            raise ValueError(f"无效的推送内容档位：{raw_pm!r}（允许 minimal / standard / detailed）")
        push_mode = raw_pm.strip().lower()
    else:
        push_mode = "standard"
    if push_mode not in _VALID_PUSH_MODES:
        raise ValueError(f"无效的推送内容档位：{push_mode}（允许 minimal / standard / detailed）")

    if "push_mode_group" in cfg:
        raw_pmg = cfg.get("push_mode_group")
        if raw_pmg is None:
            push_mode_group = ""
        elif not isinstance(raw_pmg, str):
            raise ValueError(f"无效的群聊推送档位：{raw_pmg!r}（允许 空 / minimal / standard / detailed）")
        else:
            push_mode_group = raw_pmg.strip().lower()
    else:
        push_mode_group = "minimal"
    if push_mode_group not in _VALID_PUSH_MODES_OPTIONAL:
        raise ValueError(f"无效的群聊推送档位：{push_mode_group}（允许 空 / minimal / standard / detailed）")

    raw_pm_ov = cfg.get("push_mode_overrides", {})
    if not isinstance(raw_pm_ov, dict):
        raise ValueError("推送档位局部覆写配置必须是字典格式")
    if len(raw_pm_ov) > MAX_PUSH_MODE_OVERRIDES:
        raise ValueError(f"推送档位局部覆写条目过多（最多允许 {MAX_PUSH_MODE_OVERRIDES} 条）")
    for ov_k, ov_v in raw_pm_ov.items():
        if not isinstance(ov_k, str) or not _PUSH_MODE_OVERRIDE_KEY_RE.fullmatch(ov_k):
            raise ValueError(f"无效的推送档位覆写键：{ov_k!r}")
        if not isinstance(ov_v, str) or ov_v.strip().lower() not in _VALID_PUSH_MODES:
            raise ValueError(
                f"推送档位覆写键 {ov_k!r} 的值无效：{ov_v!r}（允许 minimal / standard / detailed）"
            )

    raw_proj_bots = cfg.get("wecom_project_bots", [])
    if not isinstance(raw_proj_bots, list):
        raise ValueError("项目专属机器人配置必须是列表格式")
    primary_bid = str(cfg.get("wecom_bot_id") or "").strip()
    seen_bids: dict[str, str] = {}
    if primary_bid:
        seen_bids[primary_bid] = "主机器人"
    seen_enabled_projects: dict[str, str] = {}
    seen_enabled_paths: dict[str, str] = {}
    for idx, item in enumerate(raw_proj_bots, 1):
        if not isinstance(item, dict):
            raise ValueError(f"第 {idx} 个项目专属机器人配置格式无效")
        if "push_mode" in item and item.get("push_mode") is not None:
            raw_bpm = item.get("push_mode")
            if not isinstance(raw_bpm, str) or raw_bpm.strip().lower() not in _VALID_PUSH_MODES_OPTIONAL:
                raise ValueError(
                    f"项目专属机器人「{item.get('name') or f'专属机器人#{idx}'}」的推送档位无效："
                    f"{raw_bpm!r}（允许 空 / minimal / standard / detailed）"
                )
        norm_item = normalize_project_bot_entry(item)
        label = norm_item["name"] or f"专属机器人#{idx}"
        bid = norm_item["bot_id"]
        sec = norm_item["secret"]
        pid = norm_item["project_id"]
        wpath = norm_item["workspace_path"]
        en = bool(norm_item["enabled"])
        if bid:
            if bid in seen_bids:
                raise ValueError(
                    f"项目专属机器人「{label}」与「{seen_bids[bid]}」使用了相同的 BotID ({bid[:12]}...)，"
                    "同一 BotID 同时建立多条长连接会互相踢下线"
                )
            seen_bids[bid] = label
        if en:
            if not bid or not sec:
                raise ValueError(f"已启用的项目专属机器人「{label}」必须填写 BotID 和 Secret")
            if not pid and not wpath:
                raise ValueError(f"已启用的项目专属机器人「{label}」必须绑定一个项目或工作目录")
            if pid:
                if pid in seen_enabled_projects:
                    raise ValueError(
                        f"项目专属机器人「{label}」与「{seen_enabled_projects[pid]}」同时启用并绑定了同一个项目，"
                        "请停用其中一个或改绑其他项目"
                    )
                seen_enabled_projects[pid] = label
            if wpath:
                nw = os.path.normcase(os.path.normpath(wpath))
                if nw in seen_enabled_paths:
                    raise ValueError(
                        f"项目专属机器人「{label}」与「{seen_enabled_paths[nw]}」同时启用并绑定了同一个目录"
                    )
                seen_enabled_paths[nw] = label


def normalize_project_bot_entry(raw: Any) -> dict[str, Any]:
    """Normalize a single project-bound WeCom bot profile dictionary."""
    d = raw if isinstance(raw, dict) else {}
    entry_id = str(d.get("id") or "").strip() or f"pbot_{uuid.uuid4().hex[:8]}"
    name = str(d.get("name") or "").strip()
    bot_id = str(d.get("bot_id") or "").strip()
    secret = str(d.get("secret") or "").strip()
    project_id = str(d.get("project_id") or "").strip()
    project_name = str(d.get("project_name") or "").strip()
    workspace_path = str(d.get("workspace_path") or "").strip()
    default_chatid = str(d.get("default_chatid") or "").strip()
    raw_pm = d.get("push_mode")
    if isinstance(raw_pm, str):
        pm_low = raw_pm.strip().lower()
        push_mode = pm_low if pm_low in _VALID_PUSH_MODES else ""
    else:
        push_mode = ""
    raw_en = d.get("enabled", True)
    if isinstance(raw_en, str):
        enabled = raw_en.strip().lower() not in ("false", "0", "no", "off")
    else:
        enabled = bool(raw_en)
    if not project_name and workspace_path:
        project_name = Path(workspace_path).name or workspace_path
    if not name:
        name = f"AGY·{project_name}" if project_name else "项目专属机器人"
    return {
        "id": entry_id,
        "name": name,
        "bot_id": bot_id,
        "secret": secret,
        "project_id": project_id,
        "project_name": project_name,
        "workspace_path": workspace_path,
        "enabled": enabled,
        "default_chatid": default_chatid,
        "push_mode": push_mode,
    }


def normalize_project_bots_list(raw: Any) -> list[dict[str, Any]]:
    """Normalize a list of project-bound WeCom bot profiles safely."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        norm = normalize_project_bot_entry(item)
        while norm["id"] in seen_ids:
            norm["id"] = f"pbot_{uuid.uuid4().hex[:8]}"
        seen_ids.add(norm["id"])
        out.append(norm)
    return out


def find_project_bot_by_id(cfg: dict[str, Any] | None, profile_id: str) -> dict[str, Any] | None:
    """Lookup a project bot profile by its internal profile id."""
    pid = str(profile_id or "").strip()
    if not pid:
        return None
    data = cfg if isinstance(cfg, dict) else load_config()
    for item in normalize_project_bots_list(data.get("wecom_project_bots")):
        if item["id"] == pid:
            return item
    return None


def find_project_bot_by_bot_id(
    cfg: dict[str, Any] | None,
    bot_id: str,
    *,
    enabled_only: bool = False,
) -> dict[str, Any] | None:
    """Lookup a project bot profile by its WeCom BotID."""
    bid = str(bot_id or "").strip()
    if not bid:
        return None
    data = cfg if isinstance(cfg, dict) else load_config()
    primary_bid = str(data.get("wecom_bot_id") or "").strip()
    if primary_bid and bid == primary_bid:
        return None
    for item in normalize_project_bots_list(data.get("wecom_project_bots")):
        if item["bot_id"] == bid:
            if enabled_only and not item.get("enabled", True):
                return None
            return item
    return None


def resolve_project_bot_workspace(entry: dict[str, Any]) -> dict[str, str]:
    """Return enriched {project_id, project_name, workspace_path} for a project bot entry."""
    norm = normalize_project_bot_entry(entry)
    pid = norm["project_id"]
    pname = norm["project_name"]
    wpath = norm["workspace_path"]
    if pid == "outside-of-project":
        scratch_dir = str(Path.home() / ".gemini" / "antigravity" / "scratch")
        return {
            "project_id": "outside-of-project",
            "project_name": pname or "独立对话（无所属项目）",
            "workspace_path": wpath or scratch_dir,
        }
    if pid:
        pinfo = load_antigravity_projects().get(pid)
        if pinfo:
            if pinfo.get("name"):
                pname = str(pinfo["name"]).strip()
            pp = str(pinfo.get("primary_path") or "").strip()
            if pp and Path(pp).is_dir():
                wpath = pp
    if not pname and wpath:
        pname = Path(wpath).name or wpath
    return {
        "project_id": pid,
        "project_name": pname or "已绑定项目",
        "workspace_path": wpath,
    }


def find_project_bot_for_project(
    cfg: dict[str, Any] | None,
    *,
    project_id: str = "",
    workspace_path: str = "",
    workspace_name: str = "",
    enabled_only: bool = True,
    require_credentials: bool = True,
) -> dict[str, Any] | None:
    """Find the best matching project-bound WeCom bot for a given Antigravity project/workspace."""
    data = cfg if isinstance(cfg, dict) else load_config()
    bots = normalize_project_bots_list(data.get("wecom_project_bots"))
    if not bots:
        return None
    want_pid = str(project_id or "").strip()
    want_ws = str(workspace_path or "").strip()
    want_name = str(workspace_name or "").strip().lower()
    norm_want_ws = os.path.normcase(os.path.normpath(want_ws)) if want_ws else ""
    live_projects = load_antigravity_projects() if (norm_want_ws or want_pid or want_name) else {}

    def _path_in_folder(path_norm: str, folder_norm: str) -> tuple[bool, bool]:
        if not (path_norm and folder_norm):
            return False, False
        if path_norm == folder_norm:
            return True, True
        prefix = folder_norm.rstrip(os.sep) + os.sep
        if path_norm.startswith(prefix):
            return True, False
        return False, False

    best_item: dict[str, Any] | None = None
    best_score = -1
    best_ws_match_len = -1
    name_candidates: list[dict[str, Any]] = []

    for item in bots:
        if enabled_only and not item.get("enabled", True):
            continue
        if require_credentials and not (item.get("bot_id") and item.get("secret")):
            continue
        b_pid = str(item.get("project_id") or "").strip()
        b_ws = str(item.get("workspace_path") or "").strip()
        b_name = str(item.get("project_name") or "").strip().lower()
        score = -1
        matched_len = -1

        direct_folders: list[str] = []
        extra_folders: list[str] = []
        if b_ws:
            direct_folders.append(b_ws)
        if b_pid and b_pid in live_projects:
            pinfo = live_projects[b_pid]
            pp = str(pinfo.get("primary_path") or "").strip()
            if pp and pp not in direct_folders:
                direct_folders.append(pp)
            for f in list(pinfo.get("folders") or []):
                if f and f not in direct_folders and f not in extra_folders:
                    extra_folders.append(f)

        if want_pid and b_pid:
            if want_pid == b_pid:
                score = 30000
            else:
                # Two distinct Antigravity projects must never cross-match via shared/parent folders.
                continue
        elif norm_want_ws:
            for folder in direct_folders:
                nf = os.path.normcase(os.path.normpath(folder))
                matched, is_exact = _path_in_folder(norm_want_ws, nf)
                if matched:
                    cand_s = (20000 if is_exact else 10000) + len(nf)
                    if cand_s > score:
                        score, matched_len = cand_s, len(nf)
            for folder in extra_folders:
                nf = os.path.normcase(os.path.normpath(folder))
                matched, is_exact = _path_in_folder(norm_want_ws, nf)
                if matched:
                    cand_s = (15000 if is_exact else 8000) + len(nf)
                    if cand_s > score:
                        score, matched_len = cand_s, len(nf)
            if score < 0:
                # Caller provided an explicit workspace_path that did not match this bot's paths:
                # NEVER fall back to project_name (prevents D:\Beta\backend matching D:\Alpha\backend!).
                continue
        elif want_pid:
            # Caller provided an explicit project_id (bot had no project_id and caller gave no path):
            # try matching via live project paths if registered, NEVER by bare name.
            want_pinfo = live_projects.get(want_pid) if isinstance(live_projects, dict) else None
            if isinstance(want_pinfo, dict):
                w_paths = [str(want_pinfo.get("primary_path") or "").strip()] + list(want_pinfo.get("folders") or [])
                for wp in w_paths:
                    nwp = os.path.normcase(os.path.normpath(wp)) if wp else ""
                    if not nwp:
                        continue
                    for folder in direct_folders:
                        nf = os.path.normcase(os.path.normpath(folder))
                        matched, is_exact = _path_in_folder(nwp, nf)
                        if matched:
                            cand_s = (20000 if is_exact else 10000) + len(nf)
                            if cand_s > score:
                                score, matched_len = cand_s, len(nf)
            if score < 0:
                continue
        elif want_name:
            live_name = str((live_projects.get(b_pid) or {}).get("name") or "").strip().lower() if b_pid else ""
            if (b_name and want_name == b_name) or (live_name and want_name == live_name):
                name_candidates.append(item)
            continue

        if score > best_score:
            best_score = score
            best_item = item
            best_ws_match_len = matched_len

    # Name-only fallback is allowed ONLY when both project_id and workspace_path are absent
    # AND the name uniquely identifies a single bot and single registered project.
    if best_item is None and (not want_pid) and (not norm_want_ws) and want_name:
        if len(name_candidates) == 1:
            matching_live_pids: set[str] = set()
            for lp_id, lp_info in (live_projects or {}).items():
                if not isinstance(lp_info, dict):
                    continue
                lp_name = str(lp_info.get("name") or "").strip().lower()
                if lp_name == want_name:
                    matching_live_pids.add(str(lp_id))
            if len(matching_live_pids) <= 1:
                cand_pid = str(name_candidates[0].get("project_id") or "").strip()
                if not matching_live_pids or not cand_pid or cand_pid in matching_live_pids:
                    best_item = name_candidates[0]

    # When only workspace_path is supplied (no project_id), avoid hijacking a more specific
    # registered Antigravity project that lives inside a bound bot's parent folder.
    if (
        best_item is not None
        and not want_pid
        and norm_want_ws
        and 8000 <= best_score < 15000
        and best_ws_match_len >= 0
        and live_projects
    ):
        best_pid = str(best_item.get("project_id") or "").strip()
        for other_pid, pinfo in live_projects.items():
            if other_pid == best_pid or not isinstance(pinfo, dict):
                continue
            other_folders = [str(pinfo.get("primary_path") or "").strip()] + list(pinfo.get("folders") or [])
            for of in other_folders:
                if not of:
                    continue
                nof = os.path.normcase(os.path.normpath(of))
                if _path_in_folder(norm_want_ws, nof)[0] and len(nof) > best_ws_match_len:
                    return None

    return best_item


def make_bot_chat_key(
    chatid: str,
    bot_id: str = "",
    cfg: dict[str, Any] | None = None,
    *,
    is_primary: bool | None = None,
) -> str:
    """Build an isolated per-bot state key while keeping primary bot keys 100% legacy-compatible."""
    cid = str(chatid or "").strip()
    bid = str(bot_id or "").strip()
    if not bid:
        return cid
    if is_primary is True:
        return cid
    if is_primary is False:
        return f"bot:{bid}:{cid}" if cid else f"bot:{bid}"
    if find_project_bot_by_bot_id(cfg, bid, enabled_only=False) is not None:
        return f"bot:{bid}:{cid}" if cid else f"bot:{bid}"
    return cid


def make_focus_scope_key(
    bot_id: str,
    chatid: str,
    userid: str = "",
    *,
    cfg: dict[str, Any] | None = None,
) -> str:
    """Build an isolated foreground focus scope key for (bot_id, chatid[, userid])."""
    cid = str(chatid or "").strip()
    if not cid:
        return ""
    uid = str(userid or "").strip()
    base = make_bot_chat_key(cid, str(bot_id or "").strip(), cfg)
    if uid and cid.lower() != uid.lower():
        return f"{base}::u:{uid.lower()}"
    return base


def resolve_inbound_save_dir(cfg: dict[str, Any] | None = None) -> Path:
    """Resolve the destination directory for direct-saved mobile WeCom images/files."""
    data = cfg if isinstance(cfg, dict) else load_config()
    raw = str(data.get("inbound_media_save_dir") or "").strip()
    if raw:
        try:
            return Path(raw).expanduser()
        except Exception:
            pass
    return get_windows_desktop_dir() / DEFAULT_INBOUND_SAVE_DIR_NAME


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    harden_private_path_acl(DATA_DIR, is_dir=True)
    QUEUE_DIR.mkdir(parents=True, exist_ok=True)
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)


def append_log(message: str) -> None:
    ensure_dirs()
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    safe_msg = redact_secrets(sanitize_utf8_text(message))
    line = sanitize_utf8_text(f"[{ts}] {safe_msg}\n")
    try:
        with _data_lock(fail_open=True):
            if LOG_PATH.exists() and LOG_PATH.stat().st_size >= MAX_LOG_BYTES:
                backup = LOG_PATH.with_name(LOG_PATH.name + ".1")
                try:
                    LOG_PATH.replace(backup)
                except OSError:
                    pass
            with LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(line)
    except OSError:
        pass


def _coerce_config_field(key: str, raw_val: Any, default_val: Any) -> Any:
    """Coerce hand-edited config field values safely back to default types without crashing startup."""
    if raw_val is None:
        if isinstance(default_val, dict):
            return dict(default_val)
        if isinstance(default_val, list):
            return list(default_val)
        return default_val
    if isinstance(default_val, bool):
        if isinstance(raw_val, bool):
            return raw_val
        if isinstance(raw_val, str):
            low = raw_val.strip().lower()
            if low in ("true", "1", "yes", "on"):
                return True
            if low in ("false", "0", "no", "off"):
                return False
            return default_val
        return bool(raw_val)
    if isinstance(default_val, int):
        if isinstance(raw_val, bool):
            return default_val
        try:
            return int(raw_val)
        except (TypeError, ValueError, OverflowError):
            return default_val
    if isinstance(default_val, float):
        if isinstance(raw_val, bool):
            return default_val
        try:
            val = float(raw_val)
        except (TypeError, ValueError, OverflowError):
            return default_val
        if not math.isfinite(val):
            return default_val
        if key == "dnd_until_ts" and (val < 0.0 or val > 4102444800.0):
            return default_val
        return val
    if key == "wecom_project_bots":
        return normalize_project_bots_list(raw_val)
    if isinstance(default_val, dict):
        if not isinstance(raw_val, dict):
            return dict(default_val)
        if key == "push_mode_overrides":
            clean_ov: dict[str, str] = {}
            for ov_k, ov_v in raw_val.items():
                if not isinstance(ov_k, str) or not isinstance(ov_v, str):
                    continue
                k_clean = ov_k.strip()
                v_clean = ov_v.strip().lower()
                if (
                    k_clean
                    and _PUSH_MODE_OVERRIDE_KEY_RE.fullmatch(k_clean)
                    and v_clean in _VALID_PUSH_MODES
                ):
                    clean_ov[k_clean] = v_clean
                    if len(clean_ov) >= MAX_PUSH_MODE_OVERRIDES:
                        break
            return clean_ov
        return dict(raw_val)
    if isinstance(default_val, str):
        return str(raw_val) if not isinstance(raw_val, (dict, list)) else default_val
    return raw_val


def _load_config_unlocked(*, strict: bool = False) -> dict[str, Any]:
    base = default_config()
    if CONFIG_PATH.exists():
        try:
            raw = json.loads(_read_text_with_retry(CONFIG_PATH))
            if not isinstance(raw, dict):
                raise ValueError("config.json 根节点不是 JSON 对象")
            for old_key, new_key in _LEGACY_REMOTE_KEY_MAP.items():
                if new_key not in raw and old_key in raw:
                    base[new_key] = _coerce_config_field(new_key, raw[old_key], base[new_key])
            for k, def_v in list(base.items()):
                if k in raw:
                    base[k] = _coerce_config_field(k, raw[k], def_v)
            if base.get("wecom_bot_secret"):
                raw_main_sec = str(base["wecom_bot_secret"])
                dec_main_sec = unprotect_secret_dpapi(raw_main_sec)
                if raw_main_sec.startswith(DPAPI_PREFIX) and not dec_main_sec:
                    if strict:
                        raise RuntimeError("主机器人 DPAPI 加密 Secret 解密失败")
                    append_log("警告：主机器人 DPAPI Secret 解密失败（可能是跨用户或系统凭证变更），已拒绝静默清除")
                base["wecom_bot_secret"] = dec_main_sec
            if isinstance(base.get("wecom_project_bots"), list):
                decrypted_bots: list[dict[str, Any]] = []
                for b_item in normalize_project_bots_list(base["wecom_project_bots"]):
                    if b_item.get("secret"):
                        raw_b_sec = str(b_item["secret"])
                        dec_b_sec = unprotect_secret_dpapi(raw_b_sec)
                        if raw_b_sec.startswith(DPAPI_PREFIX) and not dec_b_sec:
                            if strict:
                                raise RuntimeError(f"项目机器人「{b_item.get('name') or b_item.get('id')}」DPAPI Secret 解密失败")
                            append_log(
                                f"警告：项目机器人「{b_item.get('name') or b_item.get('id')}」DPAPI Secret 解密失败"
                            )
                        b_item["secret"] = dec_b_sec
                    decrypted_bots.append(b_item)
                base["wecom_project_bots"] = decrypted_bots
            if "remote_conv_state" not in raw and str(base.get("remote_conv_id") or "").strip():
                base["remote_conv_state"] = "bound"
        except Exception as exc:
            if isinstance(exc, (json.JSONDecodeError, ValueError)):
                _backup_corrupt_file(CONFIG_PATH)
            append_log(f"读取配置失败({'严格模式中止覆盖' if strict else '回退默认配置'}): {exc}")
            if strict:
                raise RuntimeError(f"读取 config.json 失败，已拒绝回退覆盖以防凭证丢失: {exc}") from exc
    return base


def load_config() -> dict[str, Any]:
    ensure_dirs()
    with _data_lock():
        return _load_config_unlocked(strict=False)


def save_config(cfg: dict[str, Any]) -> None:
    ensure_dirs()
    merged = default_config()
    for old_key, new_key in _LEGACY_REMOTE_KEY_MAP.items():
        if new_key not in cfg and old_key in cfg:
            merged[new_key] = cfg[old_key]
    for k in merged:
        if k in cfg:
            merged[k] = cfg[k]
    validate_config_values(merged)
    merged["push_mode"] = str(merged.get("push_mode") or "standard").strip().lower()
    merged["push_mode_group"] = str(merged.get("push_mode_group") or "").strip().lower()
    merged["push_mode_overrides"] = {
        str(k): str(v).strip().lower()
        for k, v in (merged.get("push_mode_overrides") or {}).items()
    }
    merged["wecom_project_bots"] = normalize_project_bots_list(merged.get("wecom_project_bots"))
    disk_payload = dict(merged)
    dpapi_downgraded: list[tuple[str, int]] = []
    if disk_payload.get("wecom_bot_secret"):
        raw_main_sec = str(disk_payload["wecom_bot_secret"])
        enc_main_sec = protect_secret_dpapi(raw_main_sec)
        if sys.platform == "win32" and raw_main_sec and not enc_main_sec.startswith(DPAPI_PREFIX):
            dpapi_downgraded.append(("主机器人", get_last_dpapi_error()))
        disk_payload["wecom_bot_secret"] = enc_main_sec
    disk_bots: list[dict[str, Any]] = []
    for idx, b_item in enumerate(merged["wecom_project_bots"], 1):
        b_copy = dict(b_item)
        if b_copy.get("secret"):
            raw_b_sec = str(b_copy["secret"])
            enc_b_sec = protect_secret_dpapi(raw_b_sec)
            if sys.platform == "win32" and raw_b_sec and not enc_b_sec.startswith(DPAPI_PREFIX):
                b_label = str(b_copy.get("name") or b_copy.get("id") or f"专属机器人#{idx}")
                dpapi_downgraded.append((f"项目机器人「{b_label}」", get_last_dpapi_error()))
            b_copy["secret"] = enc_b_sec
        disk_bots.append(b_copy)
    disk_payload["wecom_project_bots"] = disk_bots
    with _data_lock():
        atomic_write_json(CONFIG_PATH, disk_payload)
    for target_label, winerr in dpapi_downgraded:
        append_log(
            f"警告：{target_label} Secret DPAPI 加密失败（winerr={winerr}），已降级为明文落盘；"
            "请检查 Windows 用户凭证服务状态"
        )


def get_dpapi_secret_health(cfg_raw_dict: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read-only diagnostic helper checking whether stored config secrets are DPAPI-protected (never exposes secrets)."""
    raw: dict[str, Any] = {}
    read_error = ""
    if isinstance(cfg_raw_dict, dict):
        raw = cfg_raw_dict
    elif CONFIG_PATH.exists():
        try:
            with _data_lock():
                loaded = json.loads(_read_text_with_retry(CONFIG_PATH))
            if isinstance(loaded, dict):
                raw = loaded
            else:
                read_error = "config.json 根节点不是 JSON 对象"
        except Exception as exc:
            read_error = str(exc)

    total_secrets = 0
    protected_count = 0
    plaintext_targets: list[str] = []

    main_sec = str(raw.get("wecom_bot_secret") or "")
    if main_sec:
        total_secrets += 1
        if main_sec.startswith(DPAPI_PREFIX):
            protected_count += 1
        else:
            plaintext_targets.append("主机器人")

    raw_bots = raw.get("wecom_project_bots")
    if isinstance(raw_bots, list):
        for idx, item in enumerate(raw_bots, 1):
            if not isinstance(item, dict):
                continue
            b_sec = str(item.get("secret") or "")
            if not b_sec:
                continue
            total_secrets += 1
            if b_sec.startswith(DPAPI_PREFIX):
                protected_count += 1
            else:
                b_label = str(item.get("name") or item.get("id") or f"专属机器人#{idx}").strip()
                plaintext_targets.append(f"项目机器人:{b_label}")

    all_protected = (not read_error) and (len(plaintext_targets) == 0)
    dpapi_supported = sys.platform == "win32"
    if read_error:
        status = "error"
        detail = f"读取配置失败：{read_error}"
    elif total_secrets == 0:
        status = "empty"
        detail = "未配置机器人 Secret"
    elif all_protected:
        status = "ok"
        detail = f"全部 {protected_count} 项 Secret 均已通过 DPAPI 加密保护"
    else:
        status = "plaintext_downgraded"
        detail = (
            f"检测到 {len(plaintext_targets)}/{total_secrets} 项 Secret 未经 DPAPI 加密"
            f"（{', '.join(plaintext_targets[:5])}）"
        )

    return {
        "ok": all_protected,
        "status": status,
        "dpapi_supported": dpapi_supported,
        "all_protected": all_protected,
        "total_secrets": total_secrets,
        "protected_count": protected_count,
        "plaintext_count": len(plaintext_targets),
        "plaintext_targets": plaintext_targets,
        "last_dpapi_error": get_last_dpapi_error(),
        "detail": detail,
    }


check_secrets_dpapi_status = get_dpapi_secret_health


REMOTE_SELECTION_FIELDS = frozenset(
    {
        "remote_conv_id",
        "remote_project_id",
        "remote_project_name",
        "remote_conv_state",
        "remote_cwd",
        "remote_selection_version",
        "remote_selection_at",
    }
)


def update_config_fields(updates: dict[str, Any]) -> dict[str, Any]:
    """Atomically read-modify-write config.json under cross-process lock (refuses clobbering on read failure)."""
    ensure_dirs()
    with _data_lock():
        cfg = _load_config_unlocked(strict=True)
        cfg.update(updates)
        save_config(cfg)
        canonical = default_config()
        return {k: cfg[k] for k in canonical if k in cfg}


def merge_and_save_config(
    updates: dict[str, Any],
    *,
    selection_updates: dict[str, Any] | None = None,
    expected_selection_version: int | None = None,
) -> tuple[dict[str, Any], bool]:
    """Atomically reload the latest config under lock, merge explicit UI updates,
    and guard remote selection fields with compare-and-swap version checking.

    Returns `(saved_cfg, selection_applied)`.
    """
    ensure_dirs()
    clean_updates = dict(updates or {})
    sel_updates = dict(selection_updates or {})
    for key in list(clean_updates.keys()):
        if key in REMOTE_SELECTION_FIELDS:
            val = clean_updates.pop(key)
            if key not in ("remote_selection_version", "remote_selection_at") and key not in sel_updates:
                sel_updates[key] = val

    with _data_lock():
        latest = _load_config_unlocked(strict=True)
        merged = dict(latest)
        merged.update(clean_updates)

        selection_applied = True
        if sel_updates:
            cur_ver = int(latest.get("remote_selection_version") or 0)
            if expected_selection_version is not None and cur_ver != int(expected_selection_version):
                selection_applied = False
            else:
                merged.update(sel_updates)
                merged["remote_selection_version"] = cur_ver + 1
                if "remote_selection_at" not in sel_updates:
                    merged["remote_selection_at"] = time.time()

        validate_config_values(merged)
        save_config(merged)
        return merged, selection_applied


def bump_selection_updates(updates: dict[str, Any]) -> dict[str, Any]:
    """Atomically apply a user-driven target/project/conversation selection and bump version."""
    ensure_dirs()
    with _data_lock():
        cfg = _load_config_unlocked(strict=True)
        ver = int(cfg.get("remote_selection_version") or 0) + 1
        cfg.update(updates)
        cfg["remote_selection_version"] = ver
        if "remote_selection_at" not in updates:
            cfg["remote_selection_at"] = time.time()
        save_config(cfg)
        return cfg


def update_selection_if_version(expected_version: int, updates: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Compare-and-swap target selection updates only if user has not changed selection since expected_version."""
    ensure_dirs()
    with _data_lock():
        cfg = _load_config_unlocked(strict=True)
        cur_ver = int(cfg.get("remote_selection_version") or 0)
        if cur_ver != int(expected_version):
            return False, cfg
        cfg.update(updates)
        cfg["remote_selection_version"] = cur_ver + 1
        if "remote_selection_at" not in updates:
            cfg["remote_selection_at"] = time.time()
        save_config(cfg)
        return True, cfg


def try_auto_bind_unbound_conv(conv_id: str, workspace_path: str = "") -> bool:
    """Bind conv_id ONLY when state is initial 'unbound' (never hijacks explicit 'awaiting_new' or user selection)."""
    cid = (conv_id or "").strip()
    if not cid:
        return False
    ensure_dirs()
    with _data_lock():
        cfg = _load_config_unlocked(strict=True)
        if str(cfg.get("remote_conv_id") or "").strip():
            return False
        if str(cfg.get("remote_conv_state") or "unbound") != "unbound":
            return False
        if int(cfg.get("remote_selection_version") or 0) != 0:
            return False
        cfg["remote_conv_id"] = cid
        cfg["remote_conv_state"] = "bound"
        cfg["remote_selection_at"] = time.time()
        if workspace_path and Path(workspace_path).is_dir():
            cfg["remote_cwd"] = workspace_path
        save_config(cfg)
        return True


def load_history(limit: int = 200) -> list[dict[str, Any]]:
    ensure_dirs()
    if not HISTORY_PATH.exists():
        return []
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(HISTORY_PATH))
        if isinstance(data, list):
            return data[:limit]
    except Exception as exc:
        append_log(f"读取历史记录失败: {exc}")
    return []


def add_history_entry(entry: dict[str, Any], max_items: int = 200) -> dict[str, Any]:
    ensure_dirs()
    item = dict(entry)
    item.setdefault("id", uuid.uuid4().hex[:10])
    item.setdefault("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    with _data_lock():
        items: list[dict[str, Any]] = []
        if HISTORY_PATH.exists():
            try:
                loaded = json.loads(_read_text_with_retry(HISTORY_PATH))
                if not isinstance(loaded, list):
                    raise ValueError("history.json is not a list")
                items = loaded[:max_items]
            except PermissionError as exc:
                append_log(f"历史记录文件被锁定，跳过本次写入以防覆盖丢失: {exc}")
                return item
            except Exception as exc:
                _backup_corrupt_file(HISTORY_PATH)
                append_log(f"历史记录文件损坏已备份，重新初始化: {exc}")
                items = []
        # Update existing id if resent, else prepend
        items = [x for x in items if x.get("id") != item["id"]]
        items.insert(0, item)
        items = items[:max_items]
        atomic_write_json(HISTORY_PATH, items)
    return item


def clear_history() -> None:
    ensure_dirs()
    with _data_lock():
        atomic_write_text(HISTORY_PATH, "[]")


def load_conversation_registry() -> dict[str, dict[str, Any]]:
    ensure_dirs()
    if not CONV_REGISTRY_PATH.exists():
        return {}
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(CONV_REGISTRY_PATH))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def _normalize_chattype(val: Any) -> str:
    s = str(val or "").strip().lower()
    return s if s in ("single", "group") else ""


def batch_record_conversation_metas(entries: list[dict[str, Any]]) -> None:
    """Atomically upsert multiple conversation metadata records in a SINGLE read + write."""
    if not entries:
        return
    ensure_dirs()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _data_lock():
        reg: dict[str, dict[str, Any]] = {}
        if CONV_REGISTRY_PATH.exists():
            try:
                loaded = json.loads(_read_text_with_retry(CONV_REGISTRY_PATH))
                if isinstance(loaded, dict):
                    reg = loaded
                else:
                    _backup_corrupt_file(CONV_REGISTRY_PATH)
            except PermissionError:
                return
            except Exception:
                _backup_corrupt_file(CONV_REGISTRY_PATH)
                reg = {}

        max_seq = 0
        for existing_v in reg.values():
            if isinstance(existing_v, dict):
                try:
                    sv = int(existing_v.get("updated_seq") or 0)
                    if sv > max_seq:
                        max_seq = sv
                except (TypeError, ValueError):
                    pass

        changed = False
        for raw_item in entries:
            if not isinstance(raw_item, dict):
                continue
            cid = str(raw_item.get("conv_id") or raw_item.get("id") or "").strip()
            if not cid:
                continue
            clean_parent = str(raw_item.get("continued_from") or "").strip()
            if clean_parent == cid:
                clean_parent = ""
            existing = reg.get(cid) or {}
            existing_parent = str(existing.get("continued_from") or "").strip()
            if existing_parent == cid:
                existing_parent = ""
            incoming_ct = _normalize_chattype(raw_item.get("chattype"))
            existing_ct = _normalize_chattype(existing.get("chattype"))
            now_ts = time.time()
            seq_val = _next_order_seq(max_seq)
            max_seq = seq_val
            entry = {
                "id": cid,
                "project_id": (str(raw_item.get("project_id") or "") or str(existing.get("project_id") or "")).strip(),
                "project_name": (
                    str(raw_item.get("workspace_name") or raw_item.get("project_name") or "")
                    or str(existing.get("project_name") or "")
                ).strip(),
                "workspace_path": (
                    str(raw_item.get("workspace_path") or "") or str(existing.get("workspace_path") or "")
                ).strip(),
                "title": (str(raw_item.get("title") or "") or str(existing.get("title") or "")).strip(),
                "source_chatid": (
                    str(raw_item.get("source_chatid") or "") or str(existing.get("source_chatid") or "")
                ).strip(),
                "sender_userid": (
                    str(raw_item.get("sender_userid") or "") or str(existing.get("sender_userid") or "")
                ).strip(),
                "bot_id": (str(raw_item.get("bot_id") or "") or str(existing.get("bot_id") or "")).strip(),
                "chattype": incoming_ct or existing_ct,
                "continued_from": (clean_parent or existing_parent).strip(),
                "updated_at": now_str,
                "updated_at_ts": now_ts,
                "updated_seq": seq_val,
            }
            reg[cid] = entry
            changed = True

        if not changed:
            return
        if len(reg) > 300:
            ordered = sorted(
                reg.items(),
                key=lambda kv: (
                    str(kv[1].get("updated_at") or ""),
                    float(kv[1].get("updated_at_ts") or 0.0),
                    int(kv[1].get("updated_seq") or 0),
                ),
                reverse=True,
            )[:300]
            reg = dict(ordered)
        atomic_write_json(CONV_REGISTRY_PATH, reg)


def record_conversation_meta(
    conv_id: str,
    workspace_name: str = "",
    workspace_path: str = "",
    title: str = "",
    project_id: str = "",
    source_chatid: str = "",
    sender_userid: str = "",
    bot_id: str = "",
    continued_from: str = "",
    chattype: str = "",
) -> None:
    cid = (conv_id or "").strip()
    if not cid:
        return
    batch_record_conversation_metas(
        [
            {
                "conv_id": cid,
                "workspace_name": workspace_name,
                "workspace_path": workspace_path,
                "title": title,
                "project_id": project_id,
                "source_chatid": source_chatid,
                "sender_userid": sender_userid,
                "bot_id": bot_id,
                "continued_from": continued_from,
                "chattype": chattype,
            }
        ]
    )


def get_conversation_route(conv_id: str) -> dict[str, str]:
    """Return originating (source_chatid, sender_userid, bot_id, chattype) associated with a conversation, if any."""
    meta = get_conversation_meta(conv_id)
    if not meta:
        return {"source_chatid": "", "sender_userid": "", "bot_id": "", "chattype": ""}
    return {
        "source_chatid": str(meta.get("source_chatid") or "").strip(),
        "sender_userid": str(meta.get("sender_userid") or "").strip(),
        "bot_id": str(meta.get("bot_id") or "").strip(),
        "chattype": _normalize_chattype(meta.get("chattype")),
    }


def get_conversation_meta(conv_id_or_prefix: str) -> dict[str, Any] | None:
    key = (conv_id_or_prefix or "").strip().lstrip("#＃").strip().lower()
    if not key:
        return None
    reg = load_conversation_registry()
    if key in reg:
        return reg[key]
    for k, v in reg.items():
        if k.lower() == key:
            return v
    matches = [v for k, v in reg.items() if k.lower().startswith(key)]
    if not matches:
        return None
    matches.sort(
        key=lambda x: (
            str(x.get("updated_at") or ""),
            float(x.get("updated_at_ts") or 0.0),
            int(x.get("updated_seq") or 0),
        ),
        reverse=True,
    )
    return matches[0]


def get_continuation_chain(conv_id: str, max_depth: int = 4) -> list[str]:
    """Return predecessor conversation IDs (nearest first) for multi-hop continuations."""
    cur = (conv_id or "").strip()
    if not cur or max_depth <= 0:
        return []
    reg = load_conversation_registry()
    seen: set[str] = {cur}
    chain: list[str] = []
    while len(chain) < max_depth:
        entry = reg.get(cur)
        if not isinstance(entry, dict):
            break
        parent = str(entry.get("continued_from") or "").strip()
        if not parent or parent in seen:
            break
        seen.add(parent)
        chain.append(parent)
        cur = parent
    return chain


def _load_conv_slots_full(
    *, strict: bool = False
) -> tuple[dict[str, str], set[str], dict[str, dict[str, Any]]]:
    ensure_dirs()
    if not CONV_SLOTS_PATH.exists():
        return {}, set(), {}
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(CONV_SLOTS_PATH))
        if isinstance(data, dict):
            slots = {str(k): str(v) for k, v in data.items() if str(k).isdigit() and v}
            raw_pinned = data.get("_pinned")
            pinned = {
                str(x)
                for x in (raw_pinned if isinstance(raw_pinned, list) else [])
                if str(x).isdigit() and str(x) in slots
            }
            raw_meta = data.get("_slot_meta")
            if not isinstance(raw_meta, dict):
                raw_meta = data.get("slot_meta")
            slot_meta: dict[str, dict[str, Any]] = {}
            if isinstance(raw_meta, dict):
                for mk, mv in raw_meta.items():
                    sk = str(mk).strip()
                    if not (sk.isdigit() and sk in slots and isinstance(mv, dict)):
                        continue
                    mcid = str(mv.get("conv_id") or "").strip()
                    if mcid and mcid != slots[sk]:
                        continue
                    try:
                        assigned_at = float(mv.get("assigned_at") or 0.0)
                    except (TypeError, ValueError):
                        assigned_at = 0.0
                    try:
                        seq_val = int(mv.get("seq") or 0)
                    except (TypeError, ValueError):
                        seq_val = 0
                    slot_meta[sk] = {
                        "conv_id": slots[sk],
                        "assigned_at": assigned_at,
                        "seq": seq_val,
                        "source": str(mv.get("source") or "").strip(),
                    }
            return slots, pinned, slot_meta
        raise ValueError("conv_slots.json root is not an object")
    except PermissionError:
        if strict:
            raise
    except (json.JSONDecodeError, ValueError) as exc:
        if strict:
            _backup_corrupt_file(CONV_SLOTS_PATH)
            append_log(f"对话槽位文件损坏已备份，重新初始化: {exc}")
    except Exception:
        if strict:
            raise
    return {}, set(), {}


def _load_conv_slots_raw(*, strict: bool = False) -> tuple[dict[str, str], set[str]]:
    slots, pinned, _meta = _load_conv_slots_full(strict=strict)
    return slots, pinned


def _save_conv_slots_raw(
    slots: dict[str, str],
    pinned: set[str],
    slot_meta: dict[str, dict[str, Any]] | None = None,
) -> None:
    ensure_dirs()
    payload: dict[str, Any] = {str(k): str(v) for k, v in slots.items() if str(k).isdigit() and v}
    clean_pinned = sorted(k for k in pinned if k in payload)
    if clean_pinned:
        payload["_pinned"] = clean_pinned
    if isinstance(slot_meta, dict):
        clean_meta: dict[str, dict[str, Any]] = {}
        for mk, mv in slot_meta.items():
            sk = str(mk).strip()
            if not (sk.isdigit() and sk in payload and isinstance(mv, dict)):
                continue
            mcid = str(mv.get("conv_id") or "").strip()
            if mcid and mcid != payload[sk]:
                continue
            try:
                assigned_at = float(mv.get("assigned_at") or 0.0)
            except (TypeError, ValueError):
                assigned_at = 0.0
            try:
                seq_val = int(mv.get("seq") or 0)
            except (TypeError, ValueError):
                seq_val = 0
            clean_meta[sk] = {
                "conv_id": payload[sk],
                "assigned_at": assigned_at,
                "seq": seq_val,
                "source": str(mv.get("source") or "").strip(),
            }
        if clean_meta:
            payload["_slot_meta"] = clean_meta
    with _data_lock():
        atomic_write_json(CONV_SLOTS_PATH, payload)


def _max_slot_meta_seq(slot_meta: dict[str, dict[str, Any]]) -> int:
    best = 0
    for mv in (slot_meta or {}).values():
        if isinstance(mv, dict):
            try:
                sv = int(mv.get("seq") or 0)
            except (TypeError, ValueError):
                sv = 0
            if sv > best:
                best = sv
    return best


def load_conv_slots() -> dict[str, str]:
    slots, _ = _load_conv_slots_raw()
    return slots


def load_pinned_slots() -> set[int]:
    _, pinned = _load_conv_slots_raw()
    return {int(k) for k in pinned if k.isdigit()}


def get_conv_slot_meta(slot: int) -> dict[str, Any]:
    """Return metadata `{conv_id, assigned_at, seq, source}` for a slot, or `{}` if unavailable."""
    try:
        sn = int(slot)
    except (TypeError, ValueError):
        return {}
    if not (1 <= sn <= 9):
        return {}
    key = str(sn)
    slots, _pinned, slot_meta = _load_conv_slots_full(strict=False)
    if key not in slots:
        return {}
    entry = slot_meta.get(key)
    if not isinstance(entry, dict):
        return {}
    return dict(entry)


def pin_conv_slot(slot_num: int, conv_id: str = "") -> tuple[bool, str]:
    """Pin slot 1..9 so background Hook notifications never overwrite or recycle it."""
    sn = int(slot_num)
    if not (1 <= sn <= 9):
        return False, "编号仅支持 1 ~ 9"
    key = str(sn)
    with _data_lock():
        try:
            slots, pinned, slot_meta = _load_conv_slots_full(strict=True)
        except PermissionError as exc:
            append_log(f"对话槽位文件被锁定，跳过固定写入以防覆盖丢失: {exc}")
            return False, "对话槽位文件暂时被锁定，请稍后再试"
        cid = (conv_id or "").strip()
        if cid:
            for k, v in list(slots.items()):
                if v == cid and k != key:
                    slots.pop(k, None)
                    slot_meta.pop(k, None)
            slots[key] = cid
        elif key not in slots:
            return False, f"编号 [{sn}] 当前未绑定任何对话"
        pinned.add(key)
        slot_meta[key] = {
            "conv_id": slots[key],
            "assigned_at": time.time(),
            "seq": _next_order_seq(min_floor=_max_slot_meta_seq(slot_meta)),
            "source": "pin",
        }
        _save_conv_slots_raw(slots, pinned, slot_meta)
        return True, slots[key]


def unpin_conv_slot(slot_num: int) -> tuple[bool, str]:
    sn = int(slot_num)
    if not (1 <= sn <= 9):
        return False, "编号仅支持 1 ~ 9"
    key = str(sn)
    with _data_lock():
        try:
            slots, pinned, slot_meta = _load_conv_slots_full(strict=True)
        except PermissionError as exc:
            append_log(f"对话槽位文件被锁定，跳过取消固定写入以防覆盖丢失: {exc}")
            return False, "对话槽位文件暂时被锁定，请稍后再试"
        if key not in pinned:
            return False, f"编号 [{sn}] 当前未处于固定状态"
        pinned.discard(key)
        _save_conv_slots_raw(slots, pinned, slot_meta)
        return True, slots.get(key, "")


def assign_conv_slot(conv_id: str, allow_evict: bool | None = None) -> int:
    """Assign a stable short 1..9 slot number to a conversation ID without evicting pinned slots."""
    cid = (conv_id or "").strip()
    if not cid:
        return 0
    with _data_lock():
        try:
            slots, pinned, slot_meta = _load_conv_slots_full(strict=True)
        except PermissionError as exc:
            append_log(f"对话槽位文件被锁定，跳过自动分配写入以防覆盖丢失: {exc}")
            return 0
        for k, v in slots.items():
            if v == cid:
                slot_meta[k] = {
                    "conv_id": cid,
                    "assigned_at": time.time(),
                    "seq": _next_order_seq(min_floor=_max_slot_meta_seq(slot_meta)),
                    "source": "assign",
                }
                _save_conv_slots_raw(slots, pinned, slot_meta)
                return int(k)
        for n in range(1, 10):
            if str(n) not in slots:
                key = str(n)
                slots[key] = cid
                slot_meta[key] = {
                    "conv_id": cid,
                    "assigned_at": time.time(),
                    "seq": _next_order_seq(min_floor=_max_slot_meta_seq(slot_meta)),
                    "source": "assign",
                }
                _save_conv_slots_raw(slots, pinned, slot_meta)
                return n
        if allow_evict is None:
            allow_evict = not bool(load_config().get("lock_conv_slots", False))
        if not allow_evict:
            return 0
        evictable = [k for k in slots.keys() if k not in pinned]
        if not evictable:
            return 0
        # Recycle the oldest-updated unpinned slot
        reg = load_conversation_registry()
        oldest_k = min(
            evictable,
            key=lambda k: (reg.get(slots[k]) or {}).get("updated_at", ""),
        )
        slots[oldest_k] = cid
        slot_meta[oldest_k] = {
            "conv_id": cid,
            "assigned_at": time.time(),
            "seq": _next_order_seq(min_floor=_max_slot_meta_seq(slot_meta)),
            "source": "assign",
        }
        _save_conv_slots_raw(slots, pinned, slot_meta)
        return int(oldest_k)


def get_conv_slot(conv_id: str) -> int:
    cid = (conv_id or "").strip()
    if not cid:
        return 0
    for k, v in load_conv_slots().items():
        if v == cid:
            return int(k)
    return 0


def resolve_conv_slot(slot_num: int | str) -> str:
    return load_conv_slots().get(str(slot_num).strip(), "")


def batch_set_conv_slots(
    mappings: list[tuple[int, str]],
    respect_pinned: bool = False,
) -> dict[int, bool]:
    """Atomically bind multiple 1..9 slots in a SINGLE read + write."""
    results: dict[int, bool] = {}
    if not mappings:
        return results
    with _data_lock():
        try:
            slots, pinned, slot_meta = _load_conv_slots_full(strict=True)
        except PermissionError as exc:
            append_log(f"对话槽位文件被锁定，跳过批量写入以防覆盖丢失: {exc}")
            return {int(sn): False for sn, _ in mappings}
        changed = False
        now_ts = time.time()
        floor_seq = _max_slot_meta_seq(slot_meta)
        for raw_sn, raw_cid in mappings:
            sn = int(raw_sn)
            cid = (raw_cid or "").strip()
            if not (1 <= sn <= 9) or not cid:
                results[sn] = False
                continue
            key = str(sn)
            if respect_pinned and key in pinned and slots.get(key) != cid:
                results[sn] = False
                continue
            blocked = False
            new_slots: dict[str, str] = {}
            evicted_keys: list[str] = []
            for k, v in slots.items():
                if v == cid and k != key:
                    if respect_pinned and k in pinned:
                        blocked = True
                        break
                    evicted_keys.append(k)
                    continue
                new_slots[k] = v
            if blocked:
                results[sn] = False
                continue
            for ek in evicted_keys:
                slot_meta.pop(ek, None)
            new_slots[key] = cid
            slots = new_slots
            next_seq = _next_order_seq(min_floor=floor_seq)
            floor_seq = next_seq
            slot_meta[key] = {
                "conv_id": cid,
                "assigned_at": now_ts,
                "seq": next_seq,
                "source": "batch",
            }
            changed = True
            results[sn] = True
        if changed:
            _save_conv_slots_raw(slots, pinned, slot_meta)
    return results


def set_conv_slot(slot_num: int, conv_id: str, respect_pinned: bool = False) -> bool:
    """Explicitly bind slot 1..9 to a conversation ID (or 'proj:<project_id>' marker)."""
    sn = int(slot_num)
    return bool(batch_set_conv_slots([(sn, conv_id)], respect_pinned=respect_pinned).get(sn, False))


def save_ls_session(ls_address: str, csrf_token: str) -> None:
    addr = (ls_address or "").strip()
    csrf = (csrf_token or "").strip()
    if not (addr and csrf):
        return
    if validate_loopback_host_port(addr) is None:
        return
    ensure_dirs()
    with _data_lock():
        if LS_SESSION_PATH.exists():
            try:
                cur = json.loads(_read_text_with_retry(LS_SESSION_PATH))
                if (
                    isinstance(cur, dict)
                    and str(cur.get("ls_address") or "").strip() == addr
                    and str(cur.get("csrf_token") or "").strip() == csrf
                ):
                    return
            except Exception:
                pass
        atomic_write_json(
            LS_SESSION_PATH,
            {
                "ls_address": addr,
                "csrf_token": csrf,
                "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            },
        )


def load_ls_session() -> tuple[str, str]:
    """Prefer live ls_session.json (refreshed by hooks) over stale inherited process env vars."""
    if LS_SESSION_PATH.exists():
        try:
            with _data_lock():
                d = json.loads(_read_text_with_retry(LS_SESSION_PATH))
            if isinstance(d, dict):
                f_addr = str(d.get("ls_address") or "").strip()
                f_csrf = str(d.get("csrf_token") or "").strip()
                if f_addr and f_csrf:
                    return f_addr, f_csrf
        except Exception:
            pass
    addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if addr and csrf:
        return addr, csrf
    return "", ""


def _folder_uri_to_path(uri: str) -> str:
    raw = urllib.parse.unquote(str(uri or "").strip())
    if raw.lower().startswith("file:///"):
        raw = raw[8:]
        if len(raw) >= 2 and raw[1] == ":":
            raw = raw.replace("/", "\\")
        return raw
    if raw.lower().startswith("file://"):
        rest = raw[7:]
        if rest.lower().startswith("localhost/"):
            rest = rest[len("localhost/"):]
            if len(rest) >= 2 and rest[1] == ":":
                return rest.replace("/", "\\")
            return "/" + rest.lstrip("/")
        if len(rest) >= 2 and rest[1] == ":":
            return rest.replace("/", "\\")
        return "\\\\" + rest.lstrip("/").replace("/", "\\")
    if len(raw) >= 2 and raw[1] == ":":
        raw = raw.replace("/", "\\")
    return raw


def load_antigravity_projects() -> dict[str, dict[str, Any]]:
    """Read real Antigravity projects from ~/.gemini/config/projects/*.json (excluding sidecars)."""
    proj_dir = GEMINI_CONFIG_DIR / "projects"
    projects: dict[str, dict[str, Any]] = {}
    if not proj_dir.is_dir():
        return projects
    for pfile in sorted(proj_dir.glob("*.json")):
        try:
            data = json.loads(pfile.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict) or data.get("sidecar"):
            continue
        pid = str(data.get("id") or pfile.stem).strip()
        if pid == "default-cli-project":
            continue
        name = str(data.get("name") or pid).strip()
        res_list = ((data.get("projectResources") or {}).get("resources")) or []
        folders = [_folder_uri_to_path(r.get("folderUri", "")) for r in res_list if isinstance(r, dict) and r.get("folderUri")]
        folders = [f for f in folders if f]
        projects[pid] = {
            "id": pid,
            "name": name,
            "folders": folders,
            "primary_path": folders[0] if folders else "",
        }
    return projects


FILE_LIST_TTL_SEC = 1800.0


def save_last_projects(rows: list[dict[str, Any]], chat_key: str = "") -> None:
    ensure_dirs()
    ck = (chat_key or "").strip()
    with _data_lock():
        by_chat: dict[str, list[dict[str, Any]]] = {}
        default_rows: list[dict[str, Any]] = rows
        if LAST_PROJECTS_PATH.exists():
            try:
                old = json.loads(_read_text_with_retry(LAST_PROJECTS_PATH))
                if isinstance(old, dict):
                    if isinstance(old.get("by_chat"), dict):
                        by_chat = dict(old["by_chat"])
                    if ck and isinstance(old.get("default"), list):
                        default_rows = old["default"]
            except PermissionError as exc:
                append_log(f"last_projects.json 被锁定，跳过写入以防覆盖丢失: {exc}")
                return
            except (json.JSONDecodeError, ValueError) as exc:
                _backup_corrupt_file(LAST_PROJECTS_PATH)
                append_log(f"last_projects.json 损坏已备份，重新初始化: {exc}")
            except Exception:
                pass
        if not ck:
            if by_chat:
                atomic_write_json(LAST_PROJECTS_PATH, {"default": rows, "by_chat": by_chat})
            else:
                atomic_write_json(LAST_PROJECTS_PATH, rows)
            return
        by_chat[ck] = rows
        if len(by_chat) > 30:
            for k in list(by_chat.keys())[:-30]:
                by_chat.pop(k, None)
        atomic_write_json(LAST_PROJECTS_PATH, {"default": default_rows, "by_chat": by_chat})


def load_last_projects(chat_key: str = "") -> list[dict[str, Any]]:
    if not LAST_PROJECTS_PATH.exists():
        return []
    ck = (chat_key or "").strip()
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(LAST_PROJECTS_PATH))
        if isinstance(data, list):
            if ck.startswith("bot:"):
                return []
            return data
        if isinstance(data, dict):
            by_chat = data.get("by_chat")
            if ck.startswith("bot:"):
                if isinstance(by_chat, dict):
                    rows = by_chat.get(ck)
                    return rows if isinstance(rows, list) else []
                return []
            if ck and isinstance(by_chat, dict) and by_chat:
                rows = by_chat.get(ck)
                return rows if isinstance(rows, list) else []
            default_rows = data.get("default")
            return default_rows if isinstance(default_rows, list) else []
        return []
    except Exception:
        return []


MAX_FILE_CARD_SNAPSHOTS = 80


def save_last_files(rows: list[dict[str, Any]], conv_id: str = "", chat_key: str = "") -> None:
    ensure_dirs()
    cid = (conv_id or "").strip()
    ck = (chat_key or "").strip()
    scope_key = f"{ck}::{cid}"
    now_ts = time.time()
    with _data_lock():
        by_scope: dict[str, dict[str, Any]] = {}
        latest_by_chat: dict[str, str] = {}
        by_card_id: dict[str, dict[str, Any]] = {}
        try:
            old = json.loads(_read_text_with_retry(LAST_FILES_PATH))
            if isinstance(old, dict):
                if isinstance(old.get("by_scope"), dict):
                    by_scope = dict(old["by_scope"])
                if isinstance(old.get("latest_by_chat"), dict):
                    latest_by_chat = {str(k): str(v) for k, v in old["latest_by_chat"].items()}
                if isinstance(old.get("by_card_id"), dict):
                    by_card_id = dict(old["by_card_id"])
        except FileNotFoundError:
            pass
        except PermissionError as exc:
            append_log(f"last_files.json 被锁定，跳过写入以防覆盖丢失: {exc}")
            return
        except (json.JSONDecodeError, ValueError) as exc:
            _backup_corrupt_file(LAST_FILES_PATH)
            append_log(f"last_files.json 损坏已备份，重新初始化: {exc}")
        except Exception:
            pass
        by_scope[scope_key] = {
            "chat_key": ck,
            "conv_id": cid,
            "saved_at": now_ts,
            "files": rows,
        }
        latest_by_chat[ck] = scope_key
        if len(by_scope) > 40:
            ordered = sorted(by_scope.items(), key=lambda kv: float((kv[1] or {}).get("saved_at") or 0), reverse=True)[:40]
            by_scope = dict(ordered)
        payload: dict[str, Any] = {
            "conv_id": cid,
            "chat_key": ck,
            "saved_at": now_ts,
            "files": rows,
            "by_scope": by_scope,
            "latest_by_chat": latest_by_chat,
        }
        if by_card_id:
            payload["by_card_id"] = by_card_id
        atomic_write_json(LAST_FILES_PATH, payload)


def _conv_id_matches(cid_a: str, cid_b: str) -> bool:
    """Case-insensitive exact match OR 8+-char prefix match between conversation IDs."""
    a = str(cid_a or "").strip().lower()
    b = str(cid_b or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    if len(a) >= 8 and b.startswith(a):
        return True
    if len(b) >= 8 and a.startswith(b):
        return True
    return False


def save_file_card_snapshot(
    card_task_id: str,
    items_by_idx: dict[str, dict[str, Any]] | list[dict[str, Any]],
    *,
    conv_id: str = "",
    cwd: str = "",
    project_id: str = "",
    chat_key: str = "",
    bot_id: str = "",
    chat_id: str = "",
    kind: str = "",
    owner_userid: str = "",
) -> None:
    """Persist an immutable per-card file snapshot under `last_files.json['by_card_id']` (LRU 80)."""
    tid = str(card_task_id or "").strip()
    if not tid:
        return
    normalized_items: dict[str, dict[str, Any]] = {}
    if isinstance(items_by_idx, list):
        for idx, item in enumerate(items_by_idx, 1):
            if isinstance(item, dict):
                normalized_items[str(idx)] = dict(item)
    elif isinstance(items_by_idx, dict):
        for raw_k, raw_v in items_by_idx.items():
            k_str = str(raw_k or "").strip()
            if k_str and isinstance(raw_v, dict):
                normalized_items[k_str] = dict(raw_v)
    else:
        return

    ensure_dirs()
    cid = (conv_id or "").strip()
    ck = (chat_key or "").strip()
    clean_cwd = (cwd or "").strip()
    clean_pid = (project_id or "").strip()
    clean_bot_id = str(bot_id or "").strip()
    clean_chat_id = str(chat_id or "").strip()
    clean_kind = str(kind or "").strip()
    clean_owner_userid = str(owner_userid or "").strip()
    now_ts = time.time()

    with _data_lock():
        payload: dict[str, Any] = {}
        by_card_id: dict[str, dict[str, Any]] = {}
        try:
            old = json.loads(_read_text_with_retry(LAST_FILES_PATH))
            if isinstance(old, dict):
                payload = dict(old)
                if isinstance(old.get("by_card_id"), dict):
                    by_card_id = dict(old["by_card_id"])
        except FileNotFoundError:
            pass
        except PermissionError as exc:
            append_log(f"last_files.json 被锁定，跳过卡片快照写入以防覆盖丢失: {exc}")
            return
        except (json.JSONDecodeError, ValueError) as exc:
            _backup_corrupt_file(LAST_FILES_PATH)
            append_log(f"last_files.json 损坏已备份，重新初始化: {exc}")
        except Exception:
            pass

        by_card_id.pop(tid, None)
        by_card_id[tid] = {
            "saved_at": now_ts,
            "conv_id": cid,
            "cwd": clean_cwd,
            "project_id": clean_pid,
            "chat_key": ck,
            "bot_id": clean_bot_id,
            "chat_id": clean_chat_id,
            "kind": clean_kind,
            "owner_userid": clean_owner_userid,
            "items_by_idx": normalized_items,
        }
        if len(by_card_id) > MAX_FILE_CARD_SNAPSHOTS:
            ranked = sorted(
                enumerate(by_card_id.items()),
                key=lambda pair: (
                    float((pair[1][1] or {}).get("saved_at") or 0.0)
                    if isinstance(pair[1][1], dict)
                    else 0.0,
                    pair[0],
                ),
            )
            by_card_id = dict(kv for _pos, kv in ranked[-MAX_FILE_CARD_SNAPSHOTS:])

        payload["by_card_id"] = by_card_id
        atomic_write_json(LAST_FILES_PATH, payload)


def load_file_card_snapshot(
    card_task_id: str,
    *,
    chat_key: str = "",
    conv_id: str = "",
    bot_id: str = "",
    chat_id: str = "",
    kind: str = "",
    sender_userid: str = "",
    max_age_sec: float = FILE_LIST_TTL_SEC,
) -> tuple[str, dict[str, Any] | None]:
    """Load a per-card file snapshot bound to `card_task_id`.

    Returns `("ok", entry)` | `("expired", None)` | `("mismatch", None)` | `("owner_mismatch", None)` | `("missing", None)`.
    """
    tid = str(card_task_id or "").strip()
    if not tid:
        return "missing", None
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(LAST_FILES_PATH))
    except Exception:
        return "missing", None

    if not isinstance(data, dict):
        return "missing", None
    by_card_id = data.get("by_card_id")
    if not isinstance(by_card_id, dict):
        return "missing", None
    entry = by_card_id.get(tid)
    if not isinstance(entry, dict):
        return "missing", None

    ck = str(chat_key or "").strip()
    entry_ck = str(entry.get("chat_key") or "").strip()
    bid = str(bot_id or "").strip()
    entry_bid = str(entry.get("bot_id") or "").strip()
    ch_id = str(chat_id or "").strip()
    entry_ch_id = str(entry.get("chat_id") or "").strip()
    kd = str(kind or "").strip().lower()
    entry_kd = str(entry.get("kind") or "").strip().lower()
    cid = str(conv_id or "").strip().lower()
    entry_cid = str(entry.get("conv_id") or "").strip().lower()

    if entry_kd and kd and kd != entry_kd:
        return "mismatch", None
    if kd == "send_newfile" and entry_kd != "send_newfile":
        return "mismatch", None

    if entry_bid:
        if not bid or bid.lower() != entry_bid.lower():
            return "mismatch", None
    elif entry_kd == "send_newfile" and bid:
        return "mismatch", None

    if entry_ch_id and ch_id and ch_id != entry_ch_id:
        return "mismatch", None

    if entry_ck:
        if ck:
            if ck != entry_ck:
                return "mismatch", None
        elif entry_kd == "send_newfile" or entry_bid or entry_ch_id:
            return "mismatch", None

    if entry_kd == "send_newfile" and entry_cid:
        if not cid or not _conv_id_matches(cid, entry_cid):
            return "mismatch", None
    elif cid and entry_cid and not _conv_id_matches(cid, entry_cid):
        return "mismatch", None

    sender_uid = str(sender_userid or "").strip()
    entry_owner = str(entry.get("owner_userid") or "").strip()
    if sender_uid and entry_owner and sender_uid.lower() != entry_owner.lower():
        return "owner_mismatch", None

    try:
        saved_at = float(entry.get("saved_at") or 0.0)
    except (TypeError, ValueError):
        saved_at = 0.0
    if max_age_sec > 0 and saved_at > 0 and (time.time() - saved_at) > max_age_sec:
        return "expired", None

    raw_items = entry.get("items_by_idx")
    items_copy: dict[str, dict[str, Any]] = {}
    if isinstance(raw_items, dict):
        for k, v in raw_items.items():
            if isinstance(v, dict):
                items_copy[str(k)] = dict(v)
    result = dict(entry)
    result["items_by_idx"] = items_copy
    return "ok", result


def load_last_files_for_scope(
    conv_id: str = "",
    chat_key: str = "",
    max_age_sec: float = FILE_LIST_TTL_SEC,
) -> tuple[str, list[dict[str, Any]], str]:
    """Return (state, files, cached_conv_id) strictly scoped to (chat_key, conv_id) with TTL check.

    state is one of: 'ok', 'expired', 'mismatch', 'empty'.
    """
    if not LAST_FILES_PATH.exists():
        return "empty", [], ""
    cid = (conv_id or "").strip()
    ck = (chat_key or "").strip()
    scope_key = f"{ck}::{cid}"
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(LAST_FILES_PATH))
    except Exception:
        return "empty", [], ""

    if not isinstance(data, dict):
        return "empty", [], ""

    by_scope = data.get("by_scope")
    if isinstance(by_scope, dict):
        entry = by_scope.get(scope_key)
        if isinstance(entry, dict) and isinstance(entry.get("files"), list):
            saved_at = float(entry.get("saved_at") or 0)
            if max_age_sec > 0 and saved_at > 0 and (time.time() - saved_at) > max_age_sec:
                return "expired", [], cid
            return "ok", entry["files"], cid
        latest_by_chat = data.get("latest_by_chat")
        if isinstance(latest_by_chat, dict) and ck in latest_by_chat:
            other_entry = by_scope.get(str(latest_by_chat[ck]))
            if isinstance(other_entry, dict) and other_entry.get("files"):
                return "mismatch", [], str(other_entry.get("conv_id") or "")
        return "empty", [], ""

    # Legacy file format (single global dict)
    if ck.startswith("bot:"):
        return "empty", [], ""
    legacy_cid = str(data.get("conv_id") or "").strip()
    legacy_files = data.get("files") if isinstance(data.get("files"), list) else []
    if not legacy_files:
        return "empty", [], ""
    if legacy_cid != cid:
        return "mismatch", [], legacy_cid
    saved_at = float(data.get("saved_at") or 0)
    if max_age_sec > 0 and saved_at > 0 and (time.time() - saved_at) > max_age_sec:
        return "expired", [], legacy_cid
    return "ok", legacy_files, legacy_cid


def load_last_files_meta(chat_key: str = "") -> tuple[str, list[dict[str, Any]]]:
    if not LAST_FILES_PATH.exists():
        return "", []
    ck = (chat_key or "").strip()
    try:
        with _data_lock():
            data = json.loads(_read_text_with_retry(LAST_FILES_PATH))
        if isinstance(data, dict):
            by_scope = data.get("by_scope")
            latest_by_chat = data.get("latest_by_chat")
            if ck.startswith("bot:"):
                if isinstance(by_scope, dict) and isinstance(latest_by_chat, dict) and ck in latest_by_chat:
                    entry = by_scope.get(str(latest_by_chat[ck]))
                    if isinstance(entry, dict) and isinstance(entry.get("files"), list):
                        return str(entry.get("conv_id") or "").strip(), entry["files"]
                return "", []
            if ck and isinstance(by_scope, dict) and isinstance(latest_by_chat, dict) and latest_by_chat:
                if ck in latest_by_chat:
                    entry = by_scope.get(str(latest_by_chat[ck]))
                    if isinstance(entry, dict) and isinstance(entry.get("files"), list):
                        return str(entry.get("conv_id") or "").strip(), entry["files"]
                return "", []
            files = data.get("files")
            return str(data.get("conv_id") or "").strip(), (files if isinstance(files, list) else [])
        if isinstance(data, list):
            if ck.startswith("bot:"):
                return "", []
            return "", data
        return "", []
    except Exception:
        return "", []


def load_last_files(chat_key: str = "") -> list[dict[str, Any]]:
    _, files = load_last_files_meta(chat_key=chat_key)
    return files


def save_cli_resume_id(desktop_cid: str, cli_cid: str, max_items: int = 200) -> None:
    dc = (desktop_cid or "").strip()
    cc = (cli_cid or "").strip()
    if not (dc and cc):
        return
    ensure_dirs()
    with _data_lock():
        mapping: dict[str, str] = {}
        if CLI_RESUME_MAP_PATH.exists():
            try:
                loaded = json.loads(_read_text_with_retry(CLI_RESUME_MAP_PATH))
                if isinstance(loaded, dict):
                    mapping = {str(k): str(v) for k, v in loaded.items() if k and v}
            except Exception:
                mapping = {}
        mapping.pop(dc, None)
        mapping[dc] = cc
        if len(mapping) > max_items:
            for old_k in list(mapping.keys())[:-max_items]:
                mapping.pop(old_k, None)
        atomic_write_json(CLI_RESUME_MAP_PATH, mapping)


def get_cli_resume_id(desktop_cid: str) -> str:
    dc = (desktop_cid or "").strip()
    if not dc or not CLI_RESUME_MAP_PATH.exists():
        return ""
    try:
        with _data_lock():
            mapping = json.loads(_read_text_with_retry(CLI_RESUME_MAP_PATH))
        return str(mapping.get(dc) or "").strip()
    except Exception:
        return ""


_UNDELIVERED_STATES = frozenset({"unsent", "sending", "confirmed", "unconfirmed"})


def _normalize_undelivered_item(item: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Ensure every buffered undelivered item has stable ID, scope fields, privacy flags, and 4-state tracking."""
    rec = dict(item)
    mutated = False
    if not str(rec.get("id") or "").strip():
        rec["id"] = uuid.uuid4().hex[:10]
        mutated = True
    state = str(rec.get("delivery_state") or "").strip().lower()
    if state not in _UNDELIVERED_STATES:
        rec["delivery_state"] = "unsent"
        mutated = True
    elif rec.get("delivery_state") != state:
        rec["delivery_state"] = state
        mutated = True
    if "bot_id" not in rec:
        rec["bot_id"] = ""
        mutated = True
    if "target_chatid" not in rec:
        rec["target_chatid"] = ""
        mutated = True
    if "chunks" not in rec or not isinstance(rec.get("chunks"), list):
        rec["chunks"] = []
        mutated = True
    if "chunk_states" not in rec or not isinstance(rec.get("chunk_states"), list):
        rec["chunk_states"] = []
        mutated = True

    is_private = bool(
        rec.get("privacy_mode")
        or rec.get("privacy_masked")
        or rec.get("enqueued_privacy_mode")
    )
    if rec.get("privacy_mode") is not is_private:
        rec["privacy_mode"] = is_private
        mutated = True
    if rec.get("privacy_masked") is not is_private:
        rec["privacy_masked"] = is_private
        mutated = True
    if "enqueued_privacy_mode" in rec:
        epm = bool(rec.get("enqueued_privacy_mode"))
        if rec.get("enqueued_privacy_mode") is not epm:
            rec["enqueued_privacy_mode"] = epm
            mutated = True

    if "status_label" in rec:
        clean_label = str(rec.get("status_label") or "").strip()
        if rec.get("status_label") != clean_label:
            rec["status_label"] = clean_label
            mutated = True

    if "prior_delivery_state" in rec:
        prior_st = str(rec.get("prior_delivery_state") or "").strip().lower()
        if prior_st in ("unsent", "unconfirmed"):
            if rec.get("prior_delivery_state") != prior_st:
                rec["prior_delivery_state"] = prior_st
                mutated = True
        else:
            rec.pop("prior_delivery_state", None)
            mutated = True

    return rec, mutated


def _load_wecom_undelivered_unlocked(*, strict: bool = False) -> list[dict[str, Any]]:
    if not WECOM_UNDELIVERED_PATH.exists():
        return []
    try:
        raw = json.loads(_read_text_with_retry(WECOM_UNDELIVERED_PATH))
        if not isinstance(raw, list):
            raise ValueError("wecom_undelivered.json is not a list")
        mutated = False
        out: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            norm, chg = _normalize_undelivered_item(item)
            if chg:
                mutated = True
            out.append(norm)
        if mutated:
            atomic_write_json(WECOM_UNDELIVERED_PATH, out)
        return out
    except PermissionError:
        if strict:
            raise
        return []
    except (json.JSONDecodeError, ValueError) as exc:
        if strict:
            _backup_corrupt_file(WECOM_UNDELIVERED_PATH)
            append_log(f"断线暂存文件损坏已备份，重新初始化: {exc}")
        return []
    except Exception:
        if strict:
            raise
        return []


def load_wecom_undelivered() -> list[dict[str, Any]]:
    """Read buffered offline/undelivered WeCom notifications without erasing them."""
    if not WECOM_UNDELIVERED_PATH.exists():
        return []
    with _data_lock():
        return _load_wecom_undelivered_unlocked(strict=False)


def filter_wecom_undelivered_for_chat(
    items: list[dict[str, Any]],
    *,
    chat_key: str = "",
    bot_id: str = "",
) -> tuple[list[dict[str, Any]], int]:
    """Strictly isolate undelivered items to the active (bot_id, target_chatid) scope.

    Legacy items missing ownership (`target_chatid` or `bot_id` when a bot_id is active)
    are never exposed or mutated from remote chats; they stay for manual desktop review.
    Returns `(matching_items, unowned_legacy_count)`.
    """
    ck = str(chat_key or "").strip()
    bid = str(bot_id or "").strip()
    matched: list[dict[str, Any]] = []
    unowned_legacy = 0
    for it in items:
        if not isinstance(it, dict):
            continue
        it_target = str(it.get("target_chatid") or "").strip()
        it_bot = str(it.get("bot_id") or "").strip()
        if ck:
            if not it_target:
                unowned_legacy += 1
                continue
            if it_target != ck:
                continue
            if bid:
                if not it_bot:
                    unowned_legacy += 1
                    continue
                if it_bot != bid:
                    continue
            elif it_bot:
                # Item belongs to a specific bot, caller has no bot_id -> do not cross-leak
                continue
            matched.append(it)
        else:
            # Direct non-chat invocation (no source_chatid): only match items with empty target_chatid
            if it_target:
                continue
            if bid and it_bot != bid:
                continue
            if (not bid) and it_bot:
                continue
            matched.append(it)
    return matched, unowned_legacy


def add_wecom_undelivered(item: dict[str, Any], max_items: int = 100) -> dict[str, Any]:
    """Append an offline/undelivered notification into the manual replay buffer."""
    ensure_dirs()
    rec, _ = _normalize_undelivered_item(item)
    rec.setdefault("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    with _data_lock():
        try:
            items = _load_wecom_undelivered_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"断线暂存文件被锁定，跳过追加写入以防覆盖丢失: {exc}")
            return rec
        items = [x for x in items if x.get("id") != rec["id"]]
        items.append(rec)
        if len(items) > max_items:
            items = items[-max_items:]
        atomic_write_json(WECOM_UNDELIVERED_PATH, items)
    return rec


def update_wecom_undelivered(item_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
    """Atomically update delivery_state / chunk_states / error metadata for one buffered item."""
    iid = str(item_id or "").strip()
    if not iid or not WECOM_UNDELIVERED_PATH.exists():
        return None
    with _data_lock():
        try:
            items = _load_wecom_undelivered_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"断线暂存文件被锁定，跳过状态更新以防覆盖丢失: {exc}")
            return None
        updated_rec: dict[str, Any] | None = None
        for idx, it in enumerate(items):
            if str(it.get("id") or "") == iid:
                merged = dict(it)
                merged.update(updates or {})
                merged, _ = _normalize_undelivered_item(merged)
                items[idx] = merged
                updated_rec = merged
                break
        if updated_rec is not None:
            atomic_write_json(WECOM_UNDELIVERED_PATH, items)
        return updated_rec


def claim_wecom_undelivered_for_sending(
    item_ids: list[str],
    *,
    stale_sending_sec: float = 120.0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Atomically transition eligible items to 'sending' to prevent duplicate concurrent replays.

    Returns `(claimed_items, skipped_sending_items)`.
    """
    ordered_ids: list[str] = []
    seen_ids: set[str] = set()
    for x in item_ids:
        sx = str(x or "").strip()
        if sx and sx not in seen_ids:
            seen_ids.add(sx)
            ordered_ids.append(sx)
    if not ordered_ids or not WECOM_UNDELIVERED_PATH.exists():
        return [], []
    now_ts = time.time()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    claimed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    with _data_lock():
        try:
            items = _load_wecom_undelivered_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"断线暂存文件被锁定，跳过占用以防覆盖丢失: {exc}")
            return [], []
        changed = False
        by_id: dict[str, int] = {str(it.get("id") or ""): i for i, it in enumerate(items)}
        for iid in ordered_ids:
            if iid not in by_id:
                continue
            idx = by_id[iid]
            it = dict(items[idx])
            st = str(it.get("delivery_state") or "unsent").strip().lower()
            if st == "confirmed":
                skipped.append(it)
                continue
            sending_at = float(it.get("sending_started_at") or 0.0)
            if st == "sending" and sending_at > 0 and (now_ts - sending_at) < stale_sending_sec:
                skipped.append(it)
                continue
            if st in ("unsent", "unconfirmed"):
                it["prior_delivery_state"] = st
            it["delivery_state"] = "sending"
            it["sending_started_at"] = now_ts
            it["last_attempt_at"] = now_str
            items[idx] = it
            claimed.append(it)
            changed = True
        if changed:
            atomic_write_json(WECOM_UNDELIVERED_PATH, items)
    return claimed, skipped


def reset_stale_sending_undelivered(stale_sending_sec: float = 0.0) -> int:
    """Reset any 'sending' items left behind after crash/restart back to 'unconfirmed' or 'unsent'."""
    if not WECOM_UNDELIVERED_PATH.exists():
        return 0
    now_ts = time.time()
    reset_cnt = 0
    with _data_lock():
        try:
            items = _load_wecom_undelivered_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"断线暂存文件被锁定，跳过状态恢复以防覆盖丢失: {exc}")
            return 0
        for idx, it in enumerate(items):
            if str(it.get("delivery_state") or "").strip().lower() != "sending":
                continue
            started = float(it.get("sending_started_at") or 0.0)
            if stale_sending_sec > 0 and started > 0 and (now_ts - started) < stale_sending_sec:
                continue
            rec = dict(it)
            cstates = [str(s) for s in (rec.get("chunk_states") or [])]
            prior_st = str(rec.get("prior_delivery_state") or "").strip().lower()
            rec["delivery_state"] = (
                "unconfirmed"
                if (
                    prior_st == "unconfirmed"
                    or any(s in ("confirmed", "unconfirmed", "sending") for s in cstates)
                )
                else "unsent"
            )
            rec.pop("sending_started_at", None)
            rec.pop("prior_delivery_state", None)
            items[idx] = rec
            reset_cnt += 1
        if reset_cnt:
            atomic_write_json(WECOM_UNDELIVERED_PATH, items)
    return reset_cnt


def remove_wecom_undelivered(item_ids: set[str] | None = None) -> int:
    """Remove specific buffered items (or all if item_ids is None). Returns number removed."""
    if not WECOM_UNDELIVERED_PATH.exists():
        return 0
    with _data_lock():
        try:
            items = _load_wecom_undelivered_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"断线暂存文件被锁定，跳过删除以防覆盖丢失: {exc}")
            return 0
        if item_ids is None:
            removed = len(items)
            if removed:
                atomic_write_text(WECOM_UNDELIVERED_PATH, "[]")
            return removed
        clean_ids = {str(x).strip() for x in item_ids if str(x or "").strip()}
        if not clean_ids:
            return 0
        kept = [x for x in items if str(x.get("id") or "") not in clean_ids]
        removed = len(items) - len(kept)
        if removed:
            atomic_write_json(WECOM_UNDELIVERED_PATH, kept)
        return removed


def _load_ui_state_unlocked(*, strict: bool = False) -> dict[str, Any]:
    if not UI_STATE_PATH.exists():
        return {}
    try:
        loaded = json.loads(_read_text_with_retry(UI_STATE_PATH))
        if not isinstance(loaded, dict):
            raise ValueError("ui_state.json root is not a JSON object")
        return loaded
    except PermissionError:
        if strict:
            raise
        return {}
    except (json.JSONDecodeError, ValueError) as exc:
        if strict:
            _backup_corrupt_file(UI_STATE_PATH)
            append_log(f"ui_state.json 损坏已备份，重新初始化: {exc}")
        return {}
    except Exception:
        if strict:
            raise
        return {}


def save_last_list_mode(mode: str, chat_key: str = "") -> None:
    ensure_dirs()
    ck = (chat_key or "").strip()
    now_ts = time.time()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 last_list_mode 写入以防覆盖丢失: {exc}")
            return
        floor_seq = 0
        raw_default_meta = state.get("last_list_mode_meta")
        if isinstance(raw_default_meta, dict):
            try:
                floor_seq = max(floor_seq, int(raw_default_meta.get("seq") or 0))
            except (TypeError, ValueError):
                pass
        raw_meta_by_chat = state.get("last_list_mode_meta_by_chat")
        if isinstance(raw_meta_by_chat, dict):
            for mv in raw_meta_by_chat.values():
                if isinstance(mv, dict):
                    try:
                        floor_seq = max(floor_seq, int(mv.get("seq") or 0))
                    except (TypeError, ValueError):
                        pass
        seq_val = _next_order_seq(min_floor=floor_seq)
        meta_entry = {"mode": str(mode or "convs"), "updated_at": now_ts, "seq": seq_val}
        if not ck:
            state["last_list_mode"] = mode
            state["last_list_mode_meta"] = meta_entry
        else:
            state.setdefault("last_list_mode", mode)
            modes = state.get("last_list_mode_by_chat")
            if not isinstance(modes, dict):
                modes = {}
            modes[ck] = mode
            state["last_list_mode_by_chat"] = modes
            meta_by_chat = state.get("last_list_mode_meta_by_chat")
            if not isinstance(meta_by_chat, dict):
                meta_by_chat = {}
            meta_by_chat[ck] = meta_entry
            state["last_list_mode_meta_by_chat"] = meta_by_chat
            state.setdefault("last_list_mode_meta", meta_entry)
        atomic_write_json(UI_STATE_PATH, state)


def load_last_list_mode_meta(chat_key: str = "") -> dict[str, Any]:
    """Return `{"mode": str, "updated_at": float, "seq": int}` for `chat_key`."""
    default_meta: dict[str, Any] = {"mode": "convs", "updated_at": 0.0, "seq": 0}
    if not UI_STATE_PATH.exists():
        return default_meta
    ck = (chat_key or "").strip()

    def _build_meta(mode_val: Any, raw_meta: Any) -> dict[str, Any]:
        if isinstance(mode_val, dict):
            mode_str = str(mode_val.get("mode") or "convs")
            if not isinstance(raw_meta, dict):
                raw_meta = mode_val
        else:
            mode_str = str(mode_val or "convs")
        updated_at = 0.0
        seq_val = 0
        if isinstance(raw_meta, dict):
            try:
                updated_at = float(raw_meta.get("updated_at") or 0.0)
            except (TypeError, ValueError):
                updated_at = 0.0
            try:
                seq_val = int(raw_meta.get("seq") or 0)
            except (TypeError, ValueError):
                seq_val = 0
        return {"mode": mode_str, "updated_at": updated_at, "seq": seq_val}

    try:
        with _data_lock():
            state = _load_ui_state_unlocked(strict=False)
        if ck:
            modes = state.get("last_list_mode_by_chat")
            meta_by_chat = state.get("last_list_mode_meta_by_chat")
            meta_map = meta_by_chat if isinstance(meta_by_chat, dict) else {}
            if ck.startswith("bot:"):
                if isinstance(modes, dict) and ck in modes:
                    return _build_meta(modes.get(ck), meta_map.get(ck))
                return default_meta
            if isinstance(modes, dict) and modes:
                if ck in modes:
                    return _build_meta(modes.get(ck), meta_map.get(ck))
                return default_meta
        return _build_meta(state.get("last_list_mode"), state.get("last_list_mode_meta"))
    except Exception:
        return default_meta


def load_last_list_mode_with_ts(chat_key: str = "") -> tuple[str, float]:
    """Return `(mode, updated_at)` for `chat_key` (backward-compatible with plain-string entries)."""
    meta = load_last_list_mode_meta(chat_key=chat_key)
    mode = str(meta.get("mode") or "convs")
    try:
        updated_at = float(meta.get("updated_at") or 0.0)
        if not math.isfinite(updated_at) or updated_at < 0.0:
            updated_at = 0.0
    except (TypeError, ValueError):
        updated_at = 0.0
    return mode, updated_at


def load_last_list_mode(chat_key: str = "") -> str:
    return str(load_last_list_mode_meta(chat_key=chat_key).get("mode") or "convs")


def save_last_convs(rows: list[dict[str, Any]], chat_key: str = "") -> None:
    ensure_dirs()
    ck = (chat_key or "").strip()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 last_convs 写入以防覆盖丢失: {exc}")
            return
        if not ck:
            state["last_convs"] = rows
        else:
            state.setdefault("last_convs", rows)
            by_chat = state.get("last_convs_by_chat")
            if not isinstance(by_chat, dict):
                by_chat = {}
            by_chat[ck] = rows
            state["last_convs_by_chat"] = by_chat
        atomic_write_json(UI_STATE_PATH, state)


def load_last_convs(chat_key: str = "") -> list[dict[str, Any]]:
    if not UI_STATE_PATH.exists():
        return []
    ck = (chat_key or "").strip()
    try:
        with _data_lock():
            state = _load_ui_state_unlocked(strict=False)
        if ck:
            by_chat = state.get("last_convs_by_chat")
            if ck.startswith("bot:"):
                if isinstance(by_chat, dict):
                    rows_c = by_chat.get(ck)
                    return rows_c if isinstance(rows_c, list) else []
                return []
            if isinstance(by_chat, dict) and by_chat:
                rows_c = by_chat.get(ck)
                return rows_c if isinstance(rows_c, list) else []
        rows = state.get("last_convs")
        return rows if isinstance(rows, list) else []
    except Exception:
        return []


def record_recent_pushed_conv(
    conv_id: str,
    project_name: str = "",
    title: str = "",
    workspace_path: str = "",
    project_id: str = "",
    chat_key: str = "",
    pushed_at: float | None = None,
    max_items: int = 8,
    background: bool = False,
) -> None:
    """Record a recently pushed conversation for anti-misroute bare-message detection."""
    cid = (conv_id or "").strip()
    if not cid:
        return
    ensure_dirs()
    ck = (chat_key or "").strip()
    ts = float(pushed_at if pushed_at is not None else time.time())
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 recent_pushed 写入以防覆盖丢失: {exc}")
            return

        def _upsert(rows: list[Any]) -> list[dict[str, Any]]:
            existing_item: dict[str, Any] = {}
            kept: list[dict[str, Any]] = []
            for it in rows:
                if not isinstance(it, dict):
                    continue
                if str(it.get("id") or "").strip() == cid:
                    existing_item = it
                else:
                    kept.append(it)
            rec = {
                "id": cid,
                "project_id": (project_id or "").strip() or str(existing_item.get("project_id") or "").strip(),
                "project_name": (project_name or "").strip() or str(existing_item.get("project_name") or "").strip(),
                "workspace_path": (workspace_path or "").strip() or str(existing_item.get("workspace_path") or "").strip(),
                "title": (title or "").strip() or str(existing_item.get("title") or "").strip(),
                "pushed_at": ts,
                "background": bool(background),
            }
            kept.insert(0, rec)
            kept.sort(key=lambda x: float(x.get("pushed_at") or 0.0), reverse=True)
            return kept[: max(1, max_items)]

        global_rows = state.get("recent_pushed")
        state["recent_pushed"] = _upsert(global_rows if isinstance(global_rows, list) else [])
        if ck:
            by_chat = state.get("recent_pushed_by_chat")
            if not isinstance(by_chat, dict):
                by_chat = {}
            chat_rows = by_chat.get(ck)
            by_chat[ck] = _upsert(chat_rows if isinstance(chat_rows, list) else [])
            state["recent_pushed_by_chat"] = by_chat
        atomic_write_json(UI_STATE_PATH, state)


def load_recent_pushed_convs(chat_key: str = "", limit: int = 8) -> list[dict[str, Any]]:
    """Load recently pushed conversations (most-recent-first), scoped by chat_key when available."""
    if not UI_STATE_PATH.exists():
        return []
    ck = (chat_key or "").strip()
    try:
        with _data_lock():
            state = _load_ui_state_unlocked(strict=False)
        rows: Any = None
        if ck:
            by_chat = state.get("recent_pushed_by_chat")
            if ck.startswith("bot:"):
                rows = (by_chat.get(ck) or []) if isinstance(by_chat, dict) else []
            elif isinstance(by_chat, dict) and by_chat:
                rows = by_chat.get(ck) or []
        if rows is None:
            rows = state.get("recent_pushed") or []
        if not isinstance(rows, list):
            return []
        clean = [r for r in rows if isinstance(r, dict) and str(r.get("id") or "").strip()]
        return clean[: max(1, limit)]
    except Exception:
        return []


def _default_bot_selection() -> dict[str, Any]:
    return {
        "remote_conv_id": "",
        "remote_conv_state": "unbound",
        "remote_project_id": "",
        "remote_project_name": "",
        "remote_cwd": "",
        "remote_selection_version": 0,
        "remote_selection_at": 0.0,
    }


def load_bot_selection(bot_id: str) -> dict[str, Any]:
    """Load isolated active conversation/selection state for a project-bound bot."""
    bid = str(bot_id or "").strip()
    base = _default_bot_selection()
    if not bid or not UI_STATE_PATH.exists():
        return base
    try:
        with _data_lock():
            state = _load_ui_state_unlocked(strict=False)
        sels = state.get("bot_selections")
        if isinstance(sels, dict) and isinstance(sels.get(bid), dict):
            raw = sels[bid]
            for k in base:
                if k in raw:
                    base[k] = raw[k]
    except Exception:
        pass
    return base


def bump_bot_selection_updates(bot_id: str, updates: dict[str, Any]) -> dict[str, Any]:
    """Atomically apply selection updates for a project-bound bot and increment its version."""
    bid = str(bot_id or "").strip()
    if not bid:
        return _default_bot_selection()
    ensure_dirs()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 bot_selection 更新以防覆盖丢失: {exc}")
            return _default_bot_selection()
        sels = state.get("bot_selections")
        if not isinstance(sels, dict):
            sels = {}
        cur = _default_bot_selection()
        if isinstance(sels.get(bid), dict):
            cur.update(sels[bid])
        ver = int(cur.get("remote_selection_version") or 0) + 1
        cur.update(updates)
        cur["remote_selection_version"] = ver
        if "remote_selection_at" not in updates:
            cur["remote_selection_at"] = time.time()
        sels[bid] = cur
        state["bot_selections"] = sels
        atomic_write_json(UI_STATE_PATH, state)
        return dict(cur)


def update_bot_selection_if_version(
    bot_id: str,
    expected_version: int,
    updates: dict[str, Any],
) -> tuple[bool, dict[str, Any]]:
    """CAS selection update for a project-bound bot."""
    bid = str(bot_id or "").strip()
    if not bid:
        return False, _default_bot_selection()
    ensure_dirs()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 bot_selection CAS 更新以防覆盖丢失: {exc}")
            return False, _default_bot_selection()
        sels = state.get("bot_selections")
        if not isinstance(sels, dict):
            sels = {}
        cur = _default_bot_selection()
        if isinstance(sels.get(bid), dict):
            cur.update(sels[bid])
        cur_ver = int(cur.get("remote_selection_version") or 0)
        if cur_ver != int(expected_version):
            return False, dict(cur)
        cur.update(updates)
        cur["remote_selection_version"] = cur_ver + 1
        if "remote_selection_at" not in updates:
            cur["remote_selection_at"] = time.time()
        sels[bid] = cur
        state["bot_selections"] = sels
        atomic_write_json(UI_STATE_PATH, state)
        return True, dict(cur)


def try_auto_bind_unbound_bot_conv(bot_id: str, conv_id: str, workspace_path: str = "") -> bool:
    """Auto-bind initial conversation for a project-bound bot ONLY when in initial 'unbound' state."""
    bid = str(bot_id or "").strip()
    cid = str(conv_id or "").strip()
    if not (bid and cid):
        return False
    ensure_dirs()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 bot 自动绑定以防覆盖丢失: {exc}")
            return False
        sels = state.get("bot_selections")
        if not isinstance(sels, dict):
            sels = {}
        cur = _default_bot_selection()
        if isinstance(sels.get(bid), dict):
            cur.update(sels[bid])
        if str(cur.get("remote_conv_id") or "").strip():
            return False
        if str(cur.get("remote_conv_state") or "unbound") != "unbound":
            return False
        if int(cur.get("remote_selection_version") or 0) != 0:
            return False
        cur["remote_conv_id"] = cid
        cur["remote_conv_state"] = "bound"
        cur["remote_selection_at"] = time.time()
        if workspace_path and Path(workspace_path).is_dir():
            cur["remote_cwd"] = workspace_path
        sels[bid] = cur
        state["bot_selections"] = sels
        atomic_write_json(UI_STATE_PATH, state)
        return True


def _normalize_scope_selection(raw: Any) -> dict[str, Any]:
    base = _default_bot_selection()
    if isinstance(raw, dict):
        base["remote_conv_id"] = str(raw.get("remote_conv_id") or "").strip()
        st = str(raw.get("remote_conv_state") or "unbound").strip().lower()
        base["remote_conv_state"] = st if st in ("unbound", "bound", "awaiting_new") else "unbound"
        base["remote_project_id"] = str(raw.get("remote_project_id") or "").strip()
        base["remote_project_name"] = str(raw.get("remote_project_name") or "").strip()
        base["remote_cwd"] = str(raw.get("remote_cwd") or "").strip()
        try:
            base["remote_selection_version"] = int(raw.get("remote_selection_version") or 0)
        except (TypeError, ValueError):
            base["remote_selection_version"] = 0
        try:
            sat = float(raw.get("remote_selection_at") or 0.0)
            base["remote_selection_at"] = sat if math.isfinite(sat) else 0.0
        except (TypeError, ValueError):
            base["remote_selection_at"] = 0.0
    return base


def _seed_scope_selection_unlocked(
    *,
    bot_id: str = "",
    bound_bot: dict[str, Any] | None = None,
    cfg: dict[str, Any] | None = None,
    ui_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if bound_bot:
        eff_bid = str(bot_id or (bound_bot.get("bot_id") if isinstance(bound_bot, dict) else "") or "").strip()
        if isinstance(ui_state, dict):
            sels = ui_state.get("bot_selections")
            if eff_bid and isinstance(sels, dict) and isinstance(sels.get(eff_bid), dict):
                return _normalize_scope_selection(sels[eff_bid])
        return _normalize_scope_selection(load_bot_selection(eff_bid))
    src = cfg if isinstance(cfg, dict) else _load_config_unlocked(strict=False)
    return _normalize_scope_selection(src)


def _prune_foreground_selections(fg: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    if len(fg) <= MAX_FOREGROUND_SELECTIONS:
        return fg
    ranked = sorted(
        enumerate(fg.items()),
        key=lambda pair: (
            float((pair[1][1] or {}).get("remote_selection_at") or 0.0)
            if isinstance(pair[1][1], dict)
            else 0.0,
            pair[0],
        ),
    )
    return dict(kv for _pos, kv in ranked[-MAX_FOREGROUND_SELECTIONS:])


def load_scope_selection(
    scope_key: str,
    *,
    bot_id: str = "",
    bound_bot: dict[str, Any] | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Load foreground focus selection for `scope_key`, falling back to legacy bot/primary selection."""
    sk = str(scope_key or "").strip()
    if sk and UI_STATE_PATH.exists():
        try:
            with _data_lock():
                state = _load_ui_state_unlocked(strict=False)
            fg = state.get("foreground_selections")
            if isinstance(fg, dict) and isinstance(fg.get(sk), dict):
                return _normalize_scope_selection(fg[sk])
        except Exception:
            pass
    if bound_bot:
        eff_bid = str(bot_id or (bound_bot.get("bot_id") if isinstance(bound_bot, dict) else "") or "").strip()
        return _normalize_scope_selection(load_bot_selection(eff_bid))
    src = cfg if isinstance(cfg, dict) else load_config()
    return _normalize_scope_selection(src)


def bump_scope_selection_updates(
    scope_key: str,
    updates: dict[str, Any],
    *,
    bot_id: str = "",
    bound_bot: dict[str, Any] | None = None,
    cfg: dict[str, Any] | None = None,
    mirror_legacy: bool = True,
) -> dict[str, Any]:
    """Atomically apply foreground focus updates to `scope_key` and optionally mirror to legacy selection."""
    sk = str(scope_key or "").strip()
    eff_bid = str(bot_id or (bound_bot.get("bot_id") if isinstance(bound_bot, dict) else "") or "").strip()
    should_mirror = bool(mirror_legacy) and ("::u:" not in sk)
    clean_updates = dict(updates or {})

    if not sk:
        if should_mirror:
            if bound_bot:
                return _normalize_scope_selection(
                    bump_bot_selection_updates(eff_bid, clean_updates) if eff_bid else _default_bot_selection()
                )
            return _normalize_scope_selection(bump_selection_updates(clean_updates))
        cur = load_scope_selection("", bot_id=eff_bid, bound_bot=bound_bot, cfg=cfg)
        ver = int(cur.get("remote_selection_version") or 0) + 1
        cur.update(clean_updates)
        cur = _normalize_scope_selection(cur)
        cur["remote_selection_version"] = ver
        if "remote_selection_at" not in clean_updates:
            cur["remote_selection_at"] = time.time()
        return cur

    ensure_dirs()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 foreground_selection 更新以防覆盖丢失: {exc}")
            return _default_bot_selection()
        fg = state.get("foreground_selections")
        if not isinstance(fg, dict):
            fg = {}
        if isinstance(fg.get(sk), dict):
            cur = _normalize_scope_selection(fg[sk])
        else:
            cur = _seed_scope_selection_unlocked(bot_id=eff_bid, bound_bot=bound_bot, cfg=cfg, ui_state=state)
        ver = int(cur.get("remote_selection_version") or 0) + 1
        cur.update(clean_updates)
        cur = _normalize_scope_selection(cur)
        cur["remote_selection_version"] = ver
        if "remote_selection_at" not in clean_updates:
            cur["remote_selection_at"] = time.time()
        fg.pop(sk, None)
        fg[sk] = cur
        state["foreground_selections"] = _prune_foreground_selections(fg)
        atomic_write_json(UI_STATE_PATH, state)
        if should_mirror:
            if bound_bot:
                if eff_bid:
                    bump_bot_selection_updates(eff_bid, clean_updates)
            else:
                bump_selection_updates(clean_updates)
        return dict(cur)


def update_scope_selection_if_version(
    scope_key: str,
    expected_version: int,
    updates: dict[str, Any],
    *,
    bot_id: str = "",
    bound_bot: dict[str, Any] | None = None,
    cfg: dict[str, Any] | None = None,
    mirror_legacy: bool = True,
) -> tuple[bool, dict[str, Any]]:
    """CAS foreground selection update for `scope_key`, mirroring legacy only on non-group scopes."""
    sk = str(scope_key or "").strip()
    eff_bid = str(bot_id or (bound_bot.get("bot_id") if isinstance(bound_bot, dict) else "") or "").strip()
    should_mirror = bool(mirror_legacy) and ("::u:" not in sk)
    clean_updates = dict(updates or {})

    if not sk:
        if should_mirror:
            if bound_bot:
                if not eff_bid:
                    return False, _default_bot_selection()
                ok_b, res_b = update_bot_selection_if_version(eff_bid, expected_version, clean_updates)
                return ok_b, _normalize_scope_selection(res_b)
            ok_p, res_p = update_selection_if_version(expected_version, clean_updates)
            return ok_p, _normalize_scope_selection(res_p)
        cur = load_scope_selection("", bot_id=eff_bid, bound_bot=bound_bot, cfg=cfg)
        cur_ver = int(cur.get("remote_selection_version") or 0)
        if cur_ver != int(expected_version):
            return False, cur
        cur.update(clean_updates)
        cur = _normalize_scope_selection(cur)
        cur["remote_selection_version"] = cur_ver + 1
        if "remote_selection_at" not in clean_updates:
            cur["remote_selection_at"] = time.time()
        return True, cur

    ensure_dirs()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 foreground_selection CAS 更新以防覆盖丢失: {exc}")
            return False, _default_bot_selection()
        fg = state.get("foreground_selections")
        if not isinstance(fg, dict):
            fg = {}
        if isinstance(fg.get(sk), dict):
            cur = _normalize_scope_selection(fg[sk])
        else:
            cur = _seed_scope_selection_unlocked(bot_id=eff_bid, bound_bot=bound_bot, cfg=cfg, ui_state=state)
        cur_ver = int(cur.get("remote_selection_version") or 0)
        if cur_ver != int(expected_version):
            return False, dict(cur)
        cur.update(clean_updates)
        cur = _normalize_scope_selection(cur)
        cur["remote_selection_version"] = cur_ver + 1
        if "remote_selection_at" not in clean_updates:
            cur["remote_selection_at"] = time.time()
        fg.pop(sk, None)
        fg[sk] = cur
        state["foreground_selections"] = _prune_foreground_selections(fg)
        atomic_write_json(UI_STATE_PATH, state)
        if should_mirror:
            if bound_bot:
                if eff_bid:
                    bump_bot_selection_updates(eff_bid, clean_updates)
            else:
                bump_selection_updates(clean_updates)
        return True, dict(cur)


def _bg_conv_matches(entry_cid: str, query_cid: str) -> bool:
    ec = str(entry_cid or "").strip().lower()
    qc = str(query_cid or "").strip().lower().lstrip("#＃").strip()
    if not ec or not qc:
        return False
    if ec == qc:
        return True
    if len(qc) >= 4 and ec.startswith(qc):
        return True
    if len(ec) >= 4 and qc.startswith(ec):
        return True
    return False


def _bg_scope_matches(entry: dict[str, Any], *, scope_key: str = "", bot_id: str = "") -> bool:
    sk = str(scope_key or "").strip()
    bid = str(bot_id or "").strip()
    e_sk = str(entry.get("scope_key") or "").strip()
    e_bid = str(entry.get("bot_id") or "").strip()
    if sk:
        if e_sk != sk:
            return False
        if bid and e_bid and e_bid.lower() != bid.lower():
            return False
        return True
    if bid:
        return bool(e_bid) and e_bid.lower() == bid.lower()
    return True


def _is_bg_entry_expired(entry: dict[str, Any], now_ts: float) -> bool:
    st = str(entry.get("status") or "").strip().lower()
    if st == "removed":
        return True
    if st in _BACKGROUND_TERMINAL_STATUSES:
        try:
            upd = float(entry.get("updated_at") or entry.get("marked_at") or 0.0)
        except (TypeError, ValueError):
            upd = 0.0
        if upd > 0 and (now_ts - upd) > BACKGROUND_TASK_TERMINAL_TTL_SEC:
            return True
    return False


def _prune_background_tasks(tasks: dict[str, Any], now_ts: float) -> dict[str, dict[str, Any]]:
    by_scope: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for k, v in tasks.items():
        if not isinstance(v, dict):
            continue
        cid = str(v.get("conv_id") or "").strip()
        if not cid:
            continue
        if _is_bg_entry_expired(v, now_ts):
            continue
        sk = str(v.get("scope_key") or "").strip()
        by_scope.setdefault(sk, []).append((str(k), dict(v)))

    cleaned: dict[str, dict[str, Any]] = {}
    for _sk, pairs in by_scope.items():
        if len(pairs) > MAX_BACKGROUND_TASKS_PER_SCOPE:
            pairs.sort(
                key=lambda kv: (
                    1 if str(kv[1].get("status") or "").strip().lower() in ("running", "waiting") else 0,
                    float(kv[1].get("updated_at") or kv[1].get("marked_at") or 0.0),
                    int(kv[1].get("bg_num") or 0),
                ),
                reverse=True,
            )
            pairs = pairs[:MAX_BACKGROUND_TASKS_PER_SCOPE]
        for k, v in pairs:
            cleaned[k] = v
    return cleaned


def mark_conv_background(
    conv_id: str,
    *,
    scope_key: str = "",
    bot_id: str = "",
    chat_key: str = "",
    owner_userid: str = "",
    project_id: str = "",
    project_name: str = "",
    title: str = "",
) -> dict[str, Any]:
    """Mark a conversation as running in the background for a given scope/bot."""
    cid = str(conv_id or "").strip()
    if not cid:
        return {}
    ensure_dirs()
    sk = str(scope_key or "").strip()
    bid = str(bot_id or "").strip()
    ck = str(chat_key or "").strip()
    uid = str(owner_userid or "").strip()
    pid = str(project_id or "").strip()
    pname = str(project_name or "").strip()
    clean_title = str(title or "").strip()
    entry_key = f"{sk}|{cid}" if sk else cid
    now_ts = time.time()

    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 background_tasks 写入以防覆盖丢失: {exc}")
            return {}
        raw_tasks = state.get("background_tasks")
        tasks = _prune_background_tasks(raw_tasks if isinstance(raw_tasks, dict) else {}, now_ts)

        existing = tasks.get(entry_key)
        max_bg_num = max(
            [int(state.get("background_tasks_seq") or 0)]
            + [int(v.get("bg_num") or 0) for v in tasks.values() if isinstance(v, dict)]
        )
        if isinstance(existing, dict) and str(existing.get("status") or "").strip().lower() != "removed" and int(existing.get("bg_num") or 0) > 0:
            bg_num = int(existing["bg_num"])
            marked_at = float(existing.get("marked_at") or now_ts)
            last_summary = str(existing.get("last_summary") or "")
        else:
            bg_num = max_bg_num + 1
            state["background_tasks_seq"] = bg_num
            marked_at = now_ts
            last_summary = ""
        if bg_num > int(state.get("background_tasks_seq") or 0):
            state["background_tasks_seq"] = bg_num

        prev = existing if isinstance(existing, dict) else {}
        entry = {
            "key": entry_key,
            "conv_id": cid,
            "short_id": cid[:8],
            "scope_key": sk,
            "bot_id": bid or str(prev.get("bot_id") or "").strip(),
            "chat_key": ck or str(prev.get("chat_key") or "").strip(),
            "owner_userid": uid or str(prev.get("owner_userid") or "").strip(),
            "project_id": pid or str(prev.get("project_id") or "").strip(),
            "project_name": pname or str(prev.get("project_name") or "").strip(),
            "title": clean_title or str(prev.get("title") or "").strip(),
            "bg_num": bg_num,
            "status": "running",
            "last_summary": last_summary,
            "marked_at": marked_at,
            "updated_at": now_ts,
        }
        tasks[entry_key] = entry
        state["background_tasks"] = _prune_background_tasks(tasks, now_ts)
        atomic_write_json(UI_STATE_PATH, state)
        return dict(entry)


def unmark_conv_background(conv_id: str, *, scope_key: str = "", bot_id: str = "") -> bool:
    """Remove matching background task entries by exact conv_id or prefix short_id."""
    cid = str(conv_id or "").strip()
    if not cid or not UI_STATE_PATH.exists():
        return False
    now_ts = time.time()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 background_tasks 移除以防覆盖丢失: {exc}")
            return False
        raw_tasks = state.get("background_tasks")
        if not isinstance(raw_tasks, dict) or not raw_tasks:
            return False
        tasks = dict(raw_tasks)
        to_remove: list[str] = []
        for k, v in tasks.items():
            if not isinstance(v, dict):
                continue
            if str(v.get("status") or "").strip().lower() == "removed":
                continue
            if _bg_conv_matches(str(v.get("conv_id") or ""), cid) and _bg_scope_matches(
                v, scope_key=scope_key, bot_id=bot_id
            ):
                to_remove.append(k)
        if not to_remove:
            return False
        for k in to_remove:
            tasks.pop(k, None)
        state["background_tasks"] = _prune_background_tasks(tasks, now_ts)
        atomic_write_json(UI_STATE_PATH, state)
        return True


def is_conv_backgrounded(conv_id: str, *, scope_key: str = "", bot_id: str = "") -> bool:
    """Return True if an active (non-removed, non-expired) background entry exists for `conv_id`."""
    cid = str(conv_id or "").strip()
    if not cid or not UI_STATE_PATH.exists():
        return False
    now_ts = time.time()
    try:
        with _data_lock():
            state = _load_ui_state_unlocked(strict=False)
        raw_tasks = state.get("background_tasks")
        if not isinstance(raw_tasks, dict):
            return False
        for v in raw_tasks.values():
            if not isinstance(v, dict):
                continue
            if _is_bg_entry_expired(v, now_ts):
                continue
            if _bg_conv_matches(str(v.get("conv_id") or ""), cid) and _bg_scope_matches(
                v, scope_key=scope_key, bot_id=bot_id
            ):
                return True
        return False
    except Exception:
        return False


def list_background_convs(*, scope_key: str = "", bot_id: str = "") -> list[dict[str, Any]]:
    """List backgrounded conversations scoped by `scope_key`/`bot_id` (active/newest first)."""
    if not UI_STATE_PATH.exists():
        return []
    now_ts = time.time()
    try:
        with _data_lock():
            state = _load_ui_state_unlocked(strict=False)
        raw_tasks = state.get("background_tasks")
        if not isinstance(raw_tasks, dict):
            return []
        matched: list[dict[str, Any]] = []
        for v in raw_tasks.values():
            if not isinstance(v, dict):
                continue
            if _is_bg_entry_expired(v, now_ts):
                continue
            if _bg_scope_matches(v, scope_key=scope_key, bot_id=bot_id):
                matched.append(dict(v))
        matched.sort(
            key=lambda item: (
                1 if str(item.get("status") or "").strip().lower() in ("running", "waiting") else 0,
                float(item.get("updated_at") or item.get("marked_at") or 0.0),
                int(item.get("bg_num") or 0),
            ),
            reverse=True,
        )
        return matched
    except Exception:
        return []


def update_background_conv_status(conv_id: str, status: str, *, summary: str = "") -> None:
    """Update status/last_summary/updated_at for all active background entries matching `conv_id`."""
    cid = str(conv_id or "").strip()
    st = str(status or "").strip().lower()
    if not cid or st not in _BACKGROUND_VALID_STATUSES or not UI_STATE_PATH.exists():
        return
    clean_summary = str(summary or "").strip()[:300]
    now_ts = time.time()
    with _data_lock():
        try:
            state = _load_ui_state_unlocked(strict=True)
        except PermissionError as exc:
            append_log(f"ui_state.json 被锁定，跳过 background_tasks 状态更新以防覆盖丢失: {exc}")
            return
        raw_tasks = state.get("background_tasks")
        if not isinstance(raw_tasks, dict) or not raw_tasks:
            return
        tasks = dict(raw_tasks)
        changed = False
        for k, v in list(tasks.items()):
            if not isinstance(v, dict):
                continue
            if str(v.get("status") or "").strip().lower() == "removed":
                continue
            if _bg_conv_matches(str(v.get("conv_id") or ""), cid):
                rec = dict(v)
                rec["status"] = st
                rec["updated_at"] = now_ts
                if clean_summary:
                    rec["last_summary"] = clean_summary
                tasks[k] = rec
                changed = True
        if changed:
            state["background_tasks"] = _prune_background_tasks(tasks, now_ts)
            atomic_write_json(UI_STATE_PATH, state)


def ensure_app_icon() -> Path:
    """Create or unpack a crisp multi-resolution .ico icon for GUI & Windows tray."""
    ensure_dirs()
    if ICON_PATH.exists() and ICON_PATH.stat().st_size > 0:
        return ICON_PATH
    bundled_ico = BUNDLE_DIR / "assets" / "app.ico"
    if bundled_ico != ICON_PATH and bundled_ico.is_file() and bundled_ico.stat().st_size > 0:
        try:
            ICON_PATH.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bundled_ico, ICON_PATH)
            if ICON_PATH.exists() and ICON_PATH.stat().st_size > 0:
                return ICON_PATH
        except OSError:
            return bundled_ico
    try:
        from PIL import Image, ImageDraw

        size = 64
        img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        # Rounded teal/blue chat-badge background
        draw.rounded_rectangle((4, 4, 60, 56), radius=14, fill=(24, 144, 255, 255))
        # Chat tail
        draw.polygon([(16, 54), (28, 54), (14, 62)], fill=(24, 144, 255, 255))
        # Inner white "A" / spark chevron
        draw.polygon([(32, 14), (47, 44), (40, 44), (32, 27), (24, 44), (17, 44)], fill=(255, 255, 255, 255))
        draw.rectangle((25, 35, 39, 40), fill=(255, 255, 255, 255))
        # Green notification dot
        draw.ellipse((44, 4, 60, 20), fill=(7, 193, 96, 255), outline=(255, 255, 255, 255), width=2)
        img.save(ICON_PATH, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])
    except Exception as exc:
        append_log(f"生成图标失败: {exc}")
    return ICON_PATH


def is_our_hook_command(cmd: str) -> bool:
    """Return True if a hooks.json command invokes our hook_dispatch (script or frozen EXE)."""
    s = str(cmd or "")
    return ("hook_dispatch.py" in s) or ("--hook-dispatch" in s)


def get_hook_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{Path(sys.executable).resolve()}" --hook-dispatch'
    py_exe = detect_python_exe(gui=False)
    hook_script = APP_DIR / "hook_dispatch.py"
    return f'"{py_exe}" -X utf8 "{hook_script}"'


def get_global_hook_status() -> dict[str, Any]:
    """Check whether ~/.gemini/config/hooks.json has Stop, SessionStart, and PreToolUse hooks properly configured."""
    expected_cmd = get_hook_command()
    cfg = load_config()
    want_stop = bool(cfg.get("notify_on_stop", True))
    want_session_start = bool(cfg.get("notify_on_session_start", False))
    want_pretool = bool(cfg.get("pretool_approval_enabled", False))
    want_pretool_timeout = max(180, int(cfg.get("pretool_timeout_sec", 120)) + 45)
    want_ask_sync = bool(cfg.get("ask_question_sync_enabled", False))
    want_ask_sync_timeout = max(180, int(cfg.get("ask_question_sync_timeout_sec", 300)) + 45)

    def _empty_hooks_detail() -> dict[str, dict[str, Any]]:
        return {
            "Stop": {"present": False, "command_matches": False, "wanted": want_stop},
            "SessionStart": {"present": False, "command_matches": False, "wanted": want_session_start},
            "PreToolUse": {
                "present": False,
                "command_matches": False,
                "matcher_matches": False,
                "timeout_ok": False,
                "wanted": want_pretool,
            },
            "PreToolUseAsk": {
                "present": False,
                "command_matches": False,
                "matcher_matches": False,
                "timeout_ok": False,
                "wanted": want_ask_sync,
            },
        }

    if not GLOBAL_HOOKS_PATH.exists():
        missing = [k for k, v in _empty_hooks_detail().items() if v["wanted"]]
        return {
            "installed": False,
            "enabled": False,
            "command_matches": False,
            "has_stop": False,
            "has_session_start": False,
            "has_pretool": False,
            "has_ask_question_hook": False,
            "hooks": _empty_hooks_detail(),
            "missing_hooks": missing,
            "mismatched_hooks": [],
            "needs_sync": False,
            "path": str(GLOBAL_HOOKS_PATH),
            "detail": "尚未创建全局 hooks.json",
        }
    try:
        data = json.loads(GLOBAL_HOOKS_PATH.read_text(encoding="utf-8"))
        spec = data.get(HOOK_KEY)
        if not isinstance(spec, dict):
            missing = [k for k, v in _empty_hooks_detail().items() if v["wanted"]]
            return {
                "installed": False,
                "enabled": False,
                "command_matches": False,
                "has_stop": False,
                "has_session_start": False,
                "has_pretool": False,
                "has_ask_question_hook": False,
                "hooks": _empty_hooks_detail(),
                "missing_hooks": missing,
                "mismatched_hooks": [],
                "needs_sync": False,
                "path": str(GLOBAL_HOOKS_PATH),
                "detail": "hooks.json 存在，但未注册推送钩子",
            }
        enabled = spec.get("enabled", True) is not False

        stop_list = spec.get("Stop") or []
        has_stop = any(
            isinstance(h, dict) and is_our_hook_command(str(h.get("command", "")))
            for h in stop_list
        )
        stop_cmd_match = any(
            isinstance(h, dict) and str(h.get("command", "")) == expected_cmd
            for h in stop_list
        )

        ss_list = spec.get("SessionStart") or []
        has_session_start = any(
            isinstance(h, dict) and is_our_hook_command(str(h.get("command", "")))
            for h in ss_list
        )
        ss_cmd_match = any(
            isinstance(h, dict) and str(h.get("command", "")) == expected_cmd
            for h in ss_list
        )

        pretool_groups = spec.get("PreToolUse") or []
        has_pretool = False
        pretool_cmd_match = False
        pretool_matcher_match = False
        pretool_timeout_ok = False
        pretool_matches = False

        has_ask_question_hook = False
        ask_cmd_match = False
        ask_matcher_match = False
        ask_timeout_ok = False
        ask_matches = False

        for grp in pretool_groups:
            if not isinstance(grp, dict):
                continue
            grp_matcher = str(grp.get("matcher", ""))
            is_ask_grp = (
                grp_matcher == ASK_QUESTION_HOOK_MATCHER
                or ("ask_question" in grp_matcher.lower() and "run_command" not in grp_matcher.lower())
            )
            hooks_list = grp.get("hooks") or []
            for h in hooks_list:
                if isinstance(h, dict) and is_our_hook_command(str(h.get("command", ""))):
                    try:
                        h_to = int(h.get("timeout") or 0)
                    except (TypeError, ValueError):
                        h_to = 0
                    c_ok = str(h.get("command", "")) == expected_cmd
                    if is_ask_grp:
                        has_ask_question_hook = True
                        m_ok = grp_matcher == ASK_QUESTION_HOOK_MATCHER
                        t_ok = h_to >= want_ask_sync_timeout
                        if c_ok:
                            ask_cmd_match = True
                        if m_ok:
                            ask_matcher_match = True
                        if t_ok:
                            ask_timeout_ok = True
                        if c_ok and m_ok and t_ok:
                            ask_matches = True
                    else:
                        has_pretool = True
                        m_ok = grp_matcher == PRETOOL_HOOK_MATCHER
                        t_ok = h_to >= want_pretool_timeout
                        if c_ok:
                            pretool_cmd_match = True
                        if m_ok:
                            pretool_matcher_match = True
                        if t_ok:
                            pretool_timeout_ok = True
                        if c_ok and m_ok and t_ok:
                            pretool_matches = True

        hooks_info: dict[str, dict[str, Any]] = {
            "Stop": {
                "present": has_stop,
                "command_matches": stop_cmd_match,
                "wanted": want_stop,
            },
            "SessionStart": {
                "present": has_session_start,
                "command_matches": ss_cmd_match,
                "wanted": want_session_start,
            },
            "PreToolUse": {
                "present": has_pretool,
                "command_matches": pretool_cmd_match,
                "matcher_matches": pretool_matcher_match,
                "timeout_ok": pretool_timeout_ok,
                "wanted": want_pretool,
            },
            "PreToolUseAsk": {
                "present": has_ask_question_hook,
                "command_matches": ask_cmd_match,
                "matcher_matches": ask_matcher_match,
                "timeout_ok": ask_timeout_ok,
                "wanted": want_ask_sync,
            },
        }

        missing_hooks: list[str] = []
        mismatched_hooks: list[str] = []
        if want_stop and not has_stop:
            missing_hooks.append("Stop")
        elif has_stop and not stop_cmd_match:
            mismatched_hooks.append("Stop(命令路径不一致)")
        if want_session_start and not has_session_start:
            missing_hooks.append("SessionStart")
        elif has_session_start and not ss_cmd_match:
            mismatched_hooks.append("SessionStart(命令路径不一致)")
        if want_pretool and not has_pretool:
            missing_hooks.append("PreToolUse")
        elif want_pretool and has_pretool and not pretool_matches:
            mismatched_hooks.append("PreToolUse(命令/规则/超时需同步)")
        elif (not want_pretool) and has_pretool:
            mismatched_hooks.append("PreToolUse(已关闭但仍残留)")
        if want_ask_sync and not has_ask_question_hook:
            missing_hooks.append("PreToolUseAsk")
        elif want_ask_sync and has_ask_question_hook and not ask_matches:
            mismatched_hooks.append("PreToolUseAsk(命令/规则/超时需同步)")
        elif (not want_ask_sync) and has_ask_question_hook:
            mismatched_hooks.append("PreToolUseAsk(已关闭但仍残留)")

        installed_any = bool(has_stop or has_session_start or has_pretool or has_ask_question_hook)
        all_required_present = not missing_hooks
        cmd_match = bool(
            (not has_stop or stop_cmd_match)
            and (not has_session_start or ss_cmd_match)
            and (not has_pretool or pretool_cmd_match)
            and (not has_ask_question_hook or ask_cmd_match)
        )
        needs_sync = bool(
            installed_any
            and enabled
            and (bool(missing_hooks) or bool(mismatched_hooks))
        )

        present_names = [
            name
            for name, present in (
                ("Stop", has_stop),
                ("SessionStart", has_session_start),
                ("PreToolUse", has_pretool),
                ("AskQuestion", has_ask_question_hook),
            )
            if present
        ]
        if installed_any and enabled and all_required_present and not mismatched_hooks:
            detail = f"已全局接入 ({' + '.join(present_names)})"
        elif installed_any and enabled:
            issues = []
            if missing_hooks:
                issues.append("缺失 " + "/".join(missing_hooks))
            if mismatched_hooks:
                issues.append("需同步 " + "/".join(mismatched_hooks))
            present_s = " + ".join(present_names) if present_names else "无"
            detail = f"部分接入 (现有: {present_s}；{'；'.join(issues)})"
        elif installed_any:
            detail = f"已接入但当前为禁用状态 ({' + '.join(present_names)})"
        else:
            detail = "钩子配置不完整（未找到 Stop / SessionStart / PreToolUse）"

        return {
            "installed": installed_any,
            "enabled": bool(installed_any and enabled and all_required_present),
            "raw_enabled": bool(installed_any and enabled),
            "command_matches": cmd_match,
            "has_stop": has_stop,
            "has_session_start": has_session_start,
            "has_pretool": has_pretool,
            "has_ask_question_hook": has_ask_question_hook,
            "hooks": hooks_info,
            "missing_hooks": missing_hooks,
            "mismatched_hooks": mismatched_hooks,
            "needs_sync": needs_sync,
            "path": str(GLOBAL_HOOKS_PATH),
            "detail": detail,
        }
    except Exception as exc:
        return {
            "installed": False,
            "enabled": False,
            "command_matches": False,
            "has_stop": False,
            "has_session_start": False,
            "has_pretool": False,
            "has_ask_question_hook": False,
            "hooks": _empty_hooks_detail(),
            "missing_hooks": [],
            "mismatched_hooks": [],
            "needs_sync": False,
            "path": str(GLOBAL_HOOKS_PATH),
            "detail": f"hooks.json 解析异常: {exc}",
        }


def install_global_hook(
    enabled: bool = True,
    *,
    include_pretool: bool | None = None,
    pretool_timeout_sec: int | None = None,
    include_ask_question: bool | None = None,
    ask_question_timeout_sec: int | None = None,
) -> dict[str, Any]:
    """Safely merge our hook entry into ~/.gemini/config/hooks.json under lock without touching other hooks."""
    GEMINI_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    cfg = load_config()
    use_pretool = bool(cfg.get("pretool_approval_enabled", False)) if include_pretool is None else bool(include_pretool)
    pt_sec = int(cfg.get("pretool_timeout_sec", 120)) if pretool_timeout_sec is None else int(pretool_timeout_sec)
    hook_pretool_timeout = max(180, pt_sec + 45)
    use_ask_sync = (
        bool(cfg.get("ask_question_sync_enabled", False))
        if include_ask_question is None
        else bool(include_ask_question)
    )
    ask_sec = (
        int(cfg.get("ask_question_sync_timeout_sec", 300))
        if ask_question_timeout_sec is None
        else int(ask_question_timeout_sec)
    )
    hook_ask_timeout = max(180, ask_sec + 45)
    cmd = get_hook_command()

    with interprocess_file_lock(GEMINI_CONFIG_DIR):
        data: dict[str, Any] = {}
        if GLOBAL_HOOKS_PATH.exists():
            raw_text = _read_text_with_retry(GLOBAL_HOOKS_PATH).strip()
            if raw_text:
                parsed = json.loads(raw_text)
                if not isinstance(parsed, dict):
                    raise ValueError("现有的 hooks.json 根节点不是 JSON 对象，已中止写入以防覆盖。")
                data = parsed

        entry: dict[str, Any] = {
            "enabled": bool(enabled),
            "Stop": [
                {
                    "type": "command",
                    "command": cmd,
                    "timeout": 12,
                }
            ],
            "SessionStart": [
                {
                    "type": "command",
                    "command": cmd,
                    "timeout": 10,
                }
            ],
        }
        pretool_groups: list[dict[str, Any]] = []
        if use_pretool:
            pretool_groups.append(
                {
                    "matcher": PRETOOL_HOOK_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": hook_pretool_timeout,
                        }
                    ],
                }
            )
        if use_ask_sync:
            pretool_groups.append(
                {
                    "matcher": ASK_QUESTION_HOOK_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": hook_ask_timeout,
                        }
                    ],
                }
            )
        if pretool_groups:
            entry["PreToolUse"] = pretool_groups
        data[HOOK_KEY] = entry
        atomic_write_json(GLOBAL_HOOKS_PATH, data, trailing_newline=True)
    append_log(
        f"已写入全局 Antigravity Hook: {GLOBAL_HOOKS_PATH} "
        f"(PreToolUse={'开' if use_pretool else '关'}, AskQuestion={'开' if use_ask_sync else '关'})"
    )
    return get_global_hook_status()


_SKILL_DEFAULT_APP_DIR_RE = re.compile(r"<APP_DIR>")
_SKILL_DEFAULT_ASK_CMD_RE = re.compile(r'(?i)python\s+"<APP_DIR>\\ask_wecom\.py"')
_SKILL_DEFAULT_ASK_PATH_RE = re.compile(r"(?i)<APP_DIR>\\ask_wecom\.py")
_SKILL_DEFAULT_VBS_PATH_RE = re.compile(r"(?i)<APP_DIR>\\启动推送助手\.vbs")


def _resolve_wecom_ask_skill_src() -> Path:
    if WECOM_ASK_SKILL_SRC.is_file():
        return WECOM_ASK_SKILL_SRC
    if getattr(sys, "frozen", False):
        bundled = BUNDLE_DIR / "skills" / WECOM_ASK_SKILL_NAME / "SKILL.md"
        if bundled.is_file():
            return bundled
    return WECOM_ASK_SKILL_SRC


def _render_wecom_ask_skill_content() -> str:
    src = _resolve_wecom_ask_skill_src()
    raw = src.read_text(encoding="utf-8")
    if getattr(sys, "frozen", False) and not (APP_DIR / "ask_wecom.py").is_file():
        exe_str = str(Path(sys.executable).resolve())
        exe_ask_cmd = f'& "{exe_str}" --ask-wecom'
        rendered = _SKILL_DEFAULT_ASK_CMD_RE.sub(lambda _m: exe_ask_cmd, raw)
        rendered = _SKILL_DEFAULT_ASK_PATH_RE.sub(lambda _m: f'"{exe_str}" --ask-wecom', rendered)
        rendered = _SKILL_DEFAULT_VBS_PATH_RE.sub(lambda _m: exe_str, rendered)
        return _SKILL_DEFAULT_APP_DIR_RE.sub(lambda _m: str(APP_DIR), rendered)
    target_dir = str(APP_DIR)
    return _SKILL_DEFAULT_APP_DIR_RE.sub(lambda _m: target_dir, raw)


def get_wecom_ask_skill_status() -> dict[str, Any]:
    """Check whether the companion wecom-ask-user Antigravity skill is installed."""
    src = _resolve_wecom_ask_skill_src()
    src_exists = src.is_file()
    dst_exists = WECOM_ASK_SKILL_DST.is_file()
    synced = False
    if src_exists and dst_exists:
        try:
            synced = _render_wecom_ask_skill_content() == WECOM_ASK_SKILL_DST.read_text(encoding="utf-8")
        except OSError:
            synced = False
    return {
        "installed": dst_exists,
        "synced": synced,
        "source_path": str(src),
        "path": str(WECOM_ASK_SKILL_DST),
    }


def install_wecom_ask_skill() -> dict[str, Any]:
    """Install/sync the wecom-ask-user Antigravity skill into ~/.gemini/config/skills/."""
    src = _resolve_wecom_ask_skill_src()
    if not src.is_file():
        raise FileNotFoundError(f"找不到内置 Skill 模板：{src}")
    content = _render_wecom_ask_skill_content()
    with interprocess_file_lock(GEMINI_CONFIG_DIR):
        atomic_write_text(WECOM_ASK_SKILL_DST, content)
    append_log(f"已安装/同步主动提问 Skill: {WECOM_ASK_SKILL_DST}")
    return get_wecom_ask_skill_status()


def uninstall_global_hook() -> dict[str, Any]:
    """Remove only our hook entry from ~/.gemini/config/hooks.json under lock."""
    if not GLOBAL_HOOKS_PATH.exists():
        return get_global_hook_status()
    with interprocess_file_lock(GEMINI_CONFIG_DIR):
        if not GLOBAL_HOOKS_PATH.exists():
            return get_global_hook_status()
        data = json.loads(_read_text_with_retry(GLOBAL_HOOKS_PATH))
        if isinstance(data, dict) and HOOK_KEY in data:
            del data[HOOK_KEY]
            atomic_write_json(GLOBAL_HOOKS_PATH, data, trailing_newline=True)
            append_log("已从全局 hooks.json 移除推送钩子")
    return get_global_hook_status()
