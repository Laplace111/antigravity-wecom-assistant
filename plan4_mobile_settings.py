"""Plan 4: Mobile Remote Settings Center & Temporary Do-Not-Disturb (DND) engine.

Standard-library only module (reusing internal `wecom_cards` and `config_store`
helpers) providing:
1. Strict security allowlist for mobile-editable configuration keys.
2. Temporary Do-Not-Disturb (DND) duration calculation, status inspection,
   urgency detection, and push-suppression policy evaluation.
3. Natural Chinese & slash command parser for DND controls.
4. Schema-safe WeCom `button_interaction` cards (5 views with in-place refresh)
   and action dispatcher for the Mobile Settings Center.
"""
from __future__ import annotations

import math
import re
import time
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Callable

from config_store import (
    DEFAULT_REMOTE_MODEL,
    default_config,
    format_model_display,
    is_valid_remote_model_id,
    load_config,
    normalize_remote_model,
    parse_remote_model_presets,
    update_config_fields,
)
from push_modes import (
    MAX_PUSH_MODE_OVERRIDES,
    PUSH_MODE_ALIASES,
    PUSH_MODE_DESCRIPTIONS,
    PUSH_MODE_PRESET_MOBILE_UPDATES,
    VALID_PUSH_MODES,
    build_push_mode_override_key,
    format_push_mode_label,
    normalize_push_mode,
    resolve_effective_push_policy,
)
from wecom_cards import (
    MAX_BUTTONS,
    MAX_BUTTON_TEXT_CHARS,
    MAX_DESC_CHARS,
    MAX_HITEM_VALUE_CHARS,
    MAX_TITLE_CHARS,
    _build_button_card,
    clamp_button_text,
    clamp_text,
    decode_card_action,
    encode_card_action,
)

__all__ = [
    "ALLOWED_MOBILE_SETTING_KEYS",
    "PUSH_MODE_SETTING_KEYS",
    "MOBILE_MODEL_CHOICES",
    "VALID_MOBILE_SETTINGS_VIEWS",
    "get_dnd_status",
    "compute_dnd_until",
    "is_event_urgent_for_dnd",
    "evaluate_dnd_policy",
    "parse_mobile_dnd_command",
    "parse_mobile_push_mode_command",
    "is_mobile_push_mode_readonly_command",
    "build_mobile_push_mode_status_text",
    "classify_pretool_status",
    "build_mobile_settings_card",
    "build_mobile_settings_summary_text",
    "build_mobile_settings_text_and_card",
    "apply_mobile_setting_action",
]

# ---------------------------------------------------------------------------
# 1. Strict Security Allowlist & Constants
# ---------------------------------------------------------------------------

ALLOWED_MOBILE_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "dnd_until_ts",
        "dnd_allow_urgent",
        "remote_model",
        "remote_exec_engine",
        "remote_mode_agy",
        "reply_digest_mode",
        "max_reply_chars",
        "privacy_mode",
        "push_only_when_away",
        "pretool_approval_enabled",
        "inbound_media_mode",
        "wecom_bot_single_bubble_push",
        "wecom_bot_advanced_cards",
        "push_coalesce_enabled",
        "wecom_bot_stream_progress_enabled",
        "wecom_bot_feedback_enabled",
    }
)

PUSH_MODE_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "push_mode",
        "push_mode_group",
        "push_mode_overrides",
    }
)

# Defense-in-depth denylist for security-critical keys that must NEVER be
# mutated from mobile callbacks even if future refactors touch action maps.
_SECURITY_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "wecom_bot_allowed_users",
        "wecom_bot_secret",
        "wecom_bot_id",
        "server_port",
        "remote_skip_permissions",
        "file_send_allow_outside_workspace",
        "wecom_project_bots",
        "remote_control_enabled",
    }
)

VALID_MOBILE_SETTINGS_VIEWS: tuple[str, ...] = (
    "main",
    "dnd",
    "model",
    "display",
    "safety",
)

_ALL_MOBILE_SETTINGS_VIEWS: tuple[str, ...] = VALID_MOBILE_SETTINGS_VIEWS + (
    "push",
    "pretool_diag",
    "pretool_off_confirm",
)

MOBILE_MODEL_CHOICES: tuple[tuple[str, str], ...] = (
    ("default", "客户端默认"),
    ("pro", "Pro"),
    ("flash", "Flash"),
)

_MOBILE_SETTING_FALLBACK_DEFAULTS: MappingProxyType[str, Any] = MappingProxyType(
    {
        "dnd_until_ts": 0.0,
        "dnd_allow_urgent": True,
        "remote_model": DEFAULT_REMOTE_MODEL,
        "remote_exec_engine": "desktop",
        "remote_mode_agy": "auto",
        "reply_digest_mode": "summary",
        "max_reply_chars": 400,
        "privacy_mode": False,
        "push_only_when_away": False,
        "pretool_approval_enabled": False,
        "inbound_media_mode": "stage",
        "wecom_bot_single_bubble_push": False,
        "wecom_bot_advanced_cards": True,
        "push_coalesce_enabled": False,
        "wecom_bot_stream_progress_enabled": True,
        "wecom_bot_feedback_enabled": True,
        "push_mode": "standard",
        "push_mode_group": "minimal",
        "push_mode_overrides": MappingProxyType({}),
    }
)

_URGENT_STATUS_KEYWORDS: tuple[str, ...] = (
    "出错",
    "失败",
    "异常",
    "等待确认",
    "等待输入",
    "报错",
    "拦截",
)
_URGENT_EVENT_NAMES_LOWER: frozenset[str] = frozenset(
    {
        "pretooluse",
        "wecomask",
        "test",
        "waitingreminder",
        "waitingforuser",
        "pretoolapproval",
    }
)
_URGENT_TERMINATION_REASONS: frozenset[str] = frozenset(
    {
        "ERROR",
        "FAILED",
        "EXECUTION_ERROR",
        "TERMINATION_REASON_ERROR",
    }
)

# Safe timestamp bounds (1970-01-02 .. 2100-01-01) to prevent Windows fromtimestamp OSError/OverflowError.
_MIN_SAFE_TIMESTAMP = 86400.0
_MAX_SAFE_TIMESTAMP = 4102444800.0
_MAX_SAFE_NOW_TIMESTAMP = _MAX_SAFE_TIMESTAMP - 86400.0
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_DND_PRESET_DURATION_RE = re.compile(r"^([1-9]\d{0,3})([mh])$", re.ASCII)
_MOBILE_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/()-]{0,80}$", re.ASCII)

# Natural Chinese & slash command patterns (strictly anchored to avoid false positives).
_DND_OFF_CMD_RE = re.compile(
    r"^(?:"
    r"(?:取消|关闭|解除)(?:静音|免打扰)"
    r"|恢复(?:通知|推送)"
    r"|开启通知"
    r"|(?:静音|免打扰)(?:\s*(?:关闭|取消|关|off|0|cancel))"
    r"|/(?:unmute)"
    r"|/(?:mute|dnd)\s+(?:off|0|cancel)"
    r")$"
)
_DND_MENU_CMD_RE = re.compile(
    r"^(?:静音|免打扰|临时免打扰|免打扰设置|/mute|/dnd)$"
)
_DND_TOMORROW_CMD_RE = re.compile(
    r"^(?:"
    r"(?:静音|免打扰)(?:到|至)(?:明天|明早|明天早上|明天8点半|明天08:30)"
    r"|今晚(?:静音|免打扰)"
    r"|/(?:mute|dnd)\s+tomorrow"
    r")$"
)
_DND_HALF_HOUR_CMD_RE = re.compile(r"^(?:静音|免打扰)\s*半(?:个)?小时$")
_DND_CN_HOURS_CMD_RE = re.compile(
    r"^(?:静音|免打扰)\s*([一两二三四])\s*(?:个)?(?:小时|钟头)$"
)
_DND_NUMERIC_CMD_RE = re.compile(
    r"^(?:(?:静音|免打扰)\s*|/(?:mute|dnd)\s+)"
    r"([1-9]\d{0,3})\s*"
    r"(分钟|分|个小时|小时|个钟头|钟头|时|minutes|minute|mins|min|hours|hour|hrs|hr|m|h)$",
    re.ASCII,
)
_CN_HOUR_MAP: MappingProxyType[str, int] = MappingProxyType(
    {"一": 1, "两": 2, "二": 2, "三": 3, "四": 4}
)

_VIEW_TOAST_LABELS: MappingProxyType[str, str] = MappingProxyType(
    {
        "main": "已刷新设置面板",
        "dnd": "已打开临时免打扰",
        "model": "已打开模型切换",
        "display": "已打开推送与显示",
        "safety": "已打开安全与开关",
        "push": "已打开推送模式",
        "pretool_diag": "已刷新高危审批诊断",
        "pretool_off_confirm": "请确认关闭高危审批",
    }
)

_PUSH_MODE_SOURCE_LABELS: MappingProxyType[str, str] = MappingProxyType(
    {
        "global": "全局默认",
        "group": "群聊默认",
        "bot": "机器人设置",
        "project": "项目覆盖",
        "chat": "本会话覆盖",
        "conv": "本对话覆盖",
        "background": "后台运行",
    }
)

_PUSH_MODE_SHORT_HINTS: MappingProxyType[str, str] = MappingProxyType(
    {
        "minimal": "仅完成/异常/待确认",
        "standard": "关键阶段/结果摘要",
        "detailed": "实时进度/详细结果",
    }
)

_PUSH_MODE_RESET_TOKENS: frozenset[str] = frozenset(
    {
        "恢复默认",
        "恢复",
        "默认",
        "清除",
        "重置",
        "取消",
        "跟随",
        "跟随默认",
        "跟随全局",
        "继承",
        "继承默认",
        "reset",
        "clear",
        "default",
        "inherit",
    }
)

_PUSH_MODE_VIEW_CMD_RE = re.compile(
    r"^(?:推送模式|查看推送模式|/push_mode|/pushmode)$"
)
_PUSH_MODE_SHORTCUT_MAP: MappingProxyType[str, str] = MappingProxyType(
    {
        "极简推送": "minimal",
        "极简推送模式": "minimal",
        "标准推送": "standard",
        "标准推送模式": "standard",
        "详细推送": "detailed",
        "详细推送模式": "detailed",
    }
)
_PUSH_MODE_SCOPED_CN_PREFIXES: tuple[tuple[str, str], ...] = (
    ("当前会话推送模式", "chat"),
    ("本会话推送模式", "chat"),
    ("当前群推送模式", "chat"),
    ("本群推送模式", "chat"),
    ("本聊推送模式", "chat"),
    ("本机器人推送模式", "bot"),
    ("机器人推送模式", "bot"),
    ("当前对话推送模式", "conv"),
    ("本对话推送模式", "conv"),
    ("对话推送模式", "conv"),
    ("群聊推送模式", "group"),
    ("群推送模式", "group"),
    ("项目推送模式", "project"),
    ("全局推送模式", "global"),
    ("推送模式", "global"),
)
_PUSH_MODE_SLASH_CMD_RE = re.compile(
    r"^/(?:push_mode|pushmode)(?:\s+(.+))?$",
    re.IGNORECASE,
)
_PUSH_MODE_VALID_SCOPES: frozenset[str] = frozenset(
    {"global", "group", "chat", "project", "bot", "conv"}
)
_PUSH_MODE_CYCLE_ORDER: tuple[str, ...] = ("minimal", "standard", "detailed", "reset")

# Toggle aliases: action_value -> (config_key, zh_label, target_view)
_TOGGLE_SPECS: MappingProxyType[str, tuple[str, str, str]] = MappingProxyType(
    {
        "privacy": ("privacy_mode", "隐私模式", "safety"),
        "away": ("push_only_when_away", "离开才推", "safety"),
        "pretool": ("pretool_approval_enabled", "高危审批", "safety"),
        "single_bubble": ("wecom_bot_single_bubble_push", "单气泡推送", "display"),
        "coalesce": ("push_coalesce_enabled", "防轰炸合并", "display"),
        "advanced_cards": ("wecom_bot_advanced_cards", "高级交互卡", "display"),
        "dnd_allow_urgent": ("dnd_allow_urgent", "紧急穿透", "dnd"),
        "progress": ("wecom_bot_stream_progress_enabled", "实时进度", "safety"),
        "feedback": ("wecom_bot_feedback_enabled", "反馈按钮", "display"),
    }
)

# Cycle aliases: action_value -> (config_key, options_tuple, label_map, target_view)
_CYCLE_SPECS: MappingProxyType[str, tuple[str, tuple[str, ...], dict[str, str], str]] = (
    MappingProxyType(
        {
            "engine": (
                "remote_exec_engine",
                ("desktop", "cli"),
                {"desktop": "引擎：桌面直连", "cli": "引擎：CLI 命令行"},
                "display",
            ),
            "digest": (
                "reply_digest_mode",
                ("brief", "summary", "full"),
                {
                    "brief": "摘要：极简卡片",
                    "summary": "摘要：精简摘要",
                    "full": "摘要：完整正文",
                },
                "display",
            ),
            "inbound_mode": (
                "inbound_media_mode",
                ("stage", "save_only"),
                {"stage": "收图：暂存待选", "save_only": "收图：直存电脑"},
                "safety",
            ),
            "mode": (
                "remote_mode_agy",
                ("auto", "accept-edits", "plan"),
                {
                    "auto": "模式：自动执行",
                    "accept-edits": "模式：自动接受编辑",
                    "plan": "模式：仅规划",
                },
                "display",
            ),
        }
    )
)

_UNSUPPORTED_ACTION_TOAST = "不支持的设置项"
_REMOTE_PAUSED_TOAST = "远控已暂停"


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _as_bool(value: Any, *, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return default
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("1", "true", "yes", "on", "开"):
            return True
        if norm in ("0", "false", "no", "off", "关"):
            return False
        return default
    return bool(value)


def _as_timestamp(value: Any) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(ts) or ts <= 0.0 or ts > _MAX_SAFE_TIMESTAMP:
        return 0.0
    return ts


def _resolve_now(now: float | None) -> float:
    if now is None or isinstance(now, bool):
        return time.time()
    try:
        ts = float(now)
    except (TypeError, ValueError):
        return time.time()
    if not math.isfinite(ts) or not (_MIN_SAFE_TIMESTAMP <= ts <= _MAX_SAFE_NOW_TIMESTAMP):
        return time.time()
    return ts


def _safe_fromtimestamp(ts: float) -> datetime:
    try:
        return datetime.fromtimestamp(ts)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"无效的时间戳：{ts}") from exc


def _get_setting(cfg: dict[str, Any] | None, key: str) -> Any:
    if isinstance(cfg, dict) and key in cfg and cfg[key] is not None:
        return cfg[key]
    defaults = default_config()
    if key in defaults and defaults[key] is not None:
        return defaults[key]
    return _MOBILE_SETTING_FALLBACK_DEFAULTS.get(key)


def _format_until_label(until_ts: float, now_ts: float) -> str:
    try:
        now_dt = datetime.fromtimestamp(now_ts)
        until_dt = datetime.fromtimestamp(until_ts)
    except (OverflowError, OSError, ValueError):
        return ""
    day_diff = (until_dt.date() - now_dt.date()).days
    hhmm = until_dt.strftime("%H:%M")
    if day_diff == 0:
        return f"今日 {hhmm}"
    if day_diff == 1:
        return f"明日 {hhmm}"
    return until_dt.strftime("%m-%d %H:%M")


def _format_remaining_duration(remaining_sec: int) -> str:
    secs = max(0, int(remaining_sec))
    if secs <= 0:
        return "0 分钟"
    if secs < 60:
        return f"{secs} 秒"
    total_mins = (secs + 59) // 60 if secs % 60 else secs // 60
    hours, mins = divmod(total_mins, 60)
    if hours and mins:
        return f"{hours} 小时 {mins} 分钟"
    if hours:
        return f"{hours} 小时"
    return f"{mins} 分钟"


def _assert_allowed_mobile_updates(updates: dict[str, Any]) -> None:
    if not isinstance(updates, dict) or not updates:
        raise ValueError("mobile setting updates must be a non-empty dict")
    allowed = ALLOWED_MOBILE_SETTING_KEYS | PUSH_MODE_SETTING_KEYS
    for key in updates:
        if key in _SECURITY_SENSITIVE_KEYS or key not in allowed:
            raise PermissionError(f"Disallowed mobile setting key: {key}")


# ---------------------------------------------------------------------------
# 2. Temporary Do-Not-Disturb (DND) Engine
# ---------------------------------------------------------------------------


def get_dnd_status(
    cfg: dict[str, Any],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Inspect current Temporary DND state from configuration.

    Returns:
        {
            "active": bool,
            "until_ts": float,       # 0.0 when inactive/expired
            "remaining_sec": int,    # 0 when inactive/expired
            "until_label": str,      # e.g. "今日 15:30", "明日 08:30", "MM-DD HH:MM", or ""
            "allow_urgent": bool,    # defaults to True
        }
    """
    now_ts = _resolve_now(now)
    raw_until = _as_timestamp(cfg.get("dnd_until_ts") if isinstance(cfg, dict) else 0.0)
    allow_urgent = _as_bool(
        cfg.get("dnd_allow_urgent") if isinstance(cfg, dict) else None,
        default=True,
    )

    if raw_until <= now_ts:
        return {
            "active": False,
            "until_ts": 0.0,
            "remaining_sec": 0,
            "until_label": "",
            "allow_urgent": allow_urgent,
        }

    until_label = _format_until_label(raw_until, now_ts)
    if not until_label:
        return {
            "active": False,
            "until_ts": 0.0,
            "remaining_sec": 0,
            "until_label": "",
            "allow_urgent": allow_urgent,
        }

    remaining_sec = max(1, int(raw_until - now_ts))
    return {
        "active": True,
        "until_ts": raw_until,
        "remaining_sec": remaining_sec,
        "until_label": until_label,
        "allow_urgent": allow_urgent,
    }


def compute_dnd_until(
    preset: str,
    *,
    now: float | None = None,
) -> tuple[float, str]:
    """Compute `(until_ts, human_label)` for a DND preset string.

    Supported presets:
        - "off" | "0" | "cancel" -> (0.0, "已关闭免打扰")
        - "30m", "1h", "2h", "4h"
        - "tomorrow" -> local next 08:30 (today 08:30 if now < 08:30, else tomorrow 08:30)
        - Custom "Nm" (1..1440 minutes) or "Nh" (1..24 hours)

    Raises:
        ValueError: if `preset` is invalid or out of allowed bounds.
    """
    if not isinstance(preset, str):
        raise ValueError(f"无效的免打扰预设：{preset!r}")
    norm = preset.strip().lower()
    if not norm:
        raise ValueError("免打扰预设不能为空")

    if norm in ("off", "0", "cancel"):
        return (0.0, "已关闭免打扰")

    now_ts = _resolve_now(now)
    now_dt = _safe_fromtimestamp(now_ts)

    if norm == "tomorrow":
        today_0830 = now_dt.replace(hour=8, minute=30, second=0, microsecond=0)
        if now_dt < today_0830:
            return (today_0830.timestamp(), "已静音至今日 08:30")
        tomorrow_0830 = (now_dt + timedelta(days=1)).replace(
            hour=8, minute=30, second=0, microsecond=0
        )
        return (tomorrow_0830.timestamp(), "已静音至明日 08:30")

    match = _DND_PRESET_DURATION_RE.fullmatch(norm)
    if not match:
        raise ValueError(f"不支持的免打扰预设：{preset}")

    amount = int(match.group(1))
    unit = match.group(2)
    if unit == "m":
        if not (1 <= amount <= 1440):
            raise ValueError(f"免打扰分钟数超出范围（允许 1~1440）：{amount}")
        target_ts = now_ts + amount * 60.0
        target_dt = _safe_fromtimestamp(target_ts)
        hhmm = target_dt.strftime("%H:%M")
        end_label = f"明日 {hhmm}" if target_dt.date() != now_dt.date() else hhmm
        return (target_ts, f"已静音 {amount} 分钟（至 {end_label}）")

    # unit == "h"
    if not (1 <= amount <= 24):
        raise ValueError(f"免打扰小时数超出范围（允许 1~24）：{amount}")
    target_ts = now_ts + amount * 3600.0
    target_dt = _safe_fromtimestamp(target_ts)
    hhmm = target_dt.strftime("%H:%M")
    end_label = f"明日 {hhmm}" if target_dt.date() != now_dt.date() else hhmm
    return (target_ts, f"已静音 {amount} 小时（至 {end_label}）")


def is_event_urgent_for_dnd(event: dict[str, Any] | None) -> bool:
    """Return True if an event qualifies as urgent for DND bypass."""
    if not isinstance(event, dict) or not event:
        return False

    err = event.get("error")
    if isinstance(err, str):
        if err.strip():
            return True
    elif err:
        return True

    run_state = str(event.get("run_state") or "").strip().upper()
    if run_state == "RUN_STATE_WAITING_FOR_USER":
        return True

    status_label = str(event.get("status_label") or "")
    if any(kw in status_label for kw in _URGENT_STATUS_KEYWORDS):
        return True

    event_name = str(event.get("event_name") or "").strip().lower()
    if event_name in _URGENT_EVENT_NAMES_LOWER:
        return True

    termination_reason = str(event.get("termination_reason") or "").strip().upper()
    if termination_reason in _URGENT_TERMINATION_REASONS:
        return True

    return False


def evaluate_dnd_policy(
    cfg: dict[str, Any],
    *,
    event: dict[str, Any] | None = None,
    force_send: bool = False,
    is_urgent: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Evaluate whether a push should be suppressed under Temporary DND.

    Returns:
        {
            "suppressed": bool,
            "reason": str,
            "until_label": str,
            "active": bool,
        }
    """
    status = get_dnd_status(cfg, now=now)
    active = bool(status["active"])
    until_label = str(status["until_label"])

    if not active:
        return {
            "suppressed": False,
            "reason": "",
            "until_label": "",
            "active": False,
        }

    if force_send:
        return {
            "suppressed": False,
            "reason": "强制发送跳过临时免打扰",
            "until_label": until_label,
            "active": True,
        }

    if bool(status["allow_urgent"]) and (bool(is_urgent) or is_event_urgent_for_dnd(event)):
        return {
            "suppressed": False,
            "reason": "紧急通知穿透临时免打扰",
            "until_label": until_label,
            "active": True,
        }

    return {
        "suppressed": True,
        "reason": f"临时免打扰生效中（至 {until_label}），已静默跳过推送",
        "until_label": until_label,
        "active": True,
    }


# ---------------------------------------------------------------------------
# 3. Natural Chinese DND Command Parser
# ---------------------------------------------------------------------------


def parse_mobile_dnd_command(raw_text: str) -> tuple[bool, str, str]:
    """Parse a natural Chinese or slash DND command into `(matched, preset, label)`.

    Returns `(False, "", "")` for any non-matching or out-of-range message.
    """
    if not isinstance(raw_text, str):
        return (False, "", "")
    if _CONTROL_CHAR_RE.search(raw_text):
        return (False, "", "")
    norm = re.sub(r"\s+", " ", raw_text.strip()).lower()
    if not norm.startswith("/"):
        norm = norm.rstrip("。.!！").strip()
    if not norm:
        return (False, "", "")

    if _DND_OFF_CMD_RE.fullmatch(norm):
        return (True, "off", "取消静音")

    if _DND_MENU_CMD_RE.fullmatch(norm):
        return (True, "menu", "打开免打扰面板")

    if _DND_TOMORROW_CMD_RE.fullmatch(norm):
        return (True, "tomorrow", "静音到明天")

    if _DND_HALF_HOUR_CMD_RE.fullmatch(norm):
        return (True, "30m", "静音 30 分钟")

    cn_hour_match = _DND_CN_HOURS_CMD_RE.fullmatch(norm)
    if cn_hour_match:
        hours = _CN_HOUR_MAP[cn_hour_match.group(1)]
        return (True, f"{hours}h", f"静音 {hours} 小时")

    num_match = _DND_NUMERIC_CMD_RE.fullmatch(norm)
    if num_match:
        amount = int(num_match.group(1))
        raw_unit = num_match.group(2)
        if raw_unit in ("m", "min", "mins", "minute", "minutes", "分", "分钟"):
            if 1 <= amount <= 1440:
                return (True, f"{amount}m", f"静音 {amount} 分钟")
            return (False, "", "")
        if 1 <= amount <= 24:
            return (True, f"{amount}h", f"静音 {amount} 小时")
        return (False, "", "")

    return (False, "", "")


def _parse_push_mode_value_token(token: str, *, scope: str) -> str:
    """Parse a single push-mode value token for `scope` into canonical mode, `"reset"`, or `""`."""
    norm = str(token or "").strip().lower()
    if not norm:
        return ""
    if scope != "global" and norm in _PUSH_MODE_RESET_TOKENS:
        return "reset"
    if scope == "global" and norm in ("恢复默认", "重置", "reset", "default", "默认"):
        return "standard"
    if norm in VALID_PUSH_MODES:
        return norm
    if norm in PUSH_MODE_ALIASES:
        return PUSH_MODE_ALIASES[norm]
    if norm.endswith("模式") and norm[:-2] in PUSH_MODE_ALIASES:
        return PUSH_MODE_ALIASES[norm[:-2]]
    return ""


def parse_mobile_push_mode_command(text: str) -> dict[str, Any] | None:
    """Parse natural Chinese or slash push-mode commands into a structured dict, or `None`."""
    if not isinstance(text, str):
        return None
    if _CONTROL_CHAR_RE.search(text):
        return None
    raw = text.strip()
    if not raw:
        return None
    collapsed = re.sub(r"\s+", " ", raw)
    is_slash = collapsed.startswith("/")
    if not is_slash:
        if any(q in collapsed for q in ("?", "？")):
            return None
        collapsed = collapsed.rstrip("。.!！").strip()
    if not collapsed:
        return None
    low = collapsed.lower()

    if _PUSH_MODE_VIEW_CMD_RE.fullmatch(low):
        return {"kind": "view", "scope": "global", "mode": ""}

    shortcut_mode = _PUSH_MODE_SHORTCUT_MAP.get(low)
    if shortcut_mode:
        return {"kind": "set", "scope": "global", "mode": shortcut_mode}

    if is_slash:
        m_slash = _PUSH_MODE_SLASH_CMD_RE.fullmatch(collapsed)
        if not m_slash:
            return None
        rest = (m_slash.group(1) or "").strip()
        if not rest:
            return {"kind": "view", "scope": "global", "mode": ""}
        tokens = rest.split()
        first_low = tokens[0].lower()
        if first_low in _PUSH_MODE_VALID_SCOPES:
            scope = first_low
            rem_tokens = tokens[1:]
            if not rem_tokens:
                res: dict[str, Any] = {"kind": "view", "scope": scope, "mode": ""}
                if scope == "project":
                    res["target"] = ""
                return res
            if scope == "project":
                if len(rem_tokens) == 1:
                    parsed_mode = _parse_push_mode_value_token(rem_tokens[0], scope="project")
                    if not parsed_mode:
                        return None
                    return {"kind": "set", "scope": "project", "target": "", "mode": parsed_mode}
                if len(rem_tokens) == 2:
                    target_name = rem_tokens[0].strip()
                    parsed_mode = _parse_push_mode_value_token(rem_tokens[1], scope="project")
                    if not target_name or not parsed_mode or len(target_name) > 64:
                        return None
                    return {
                        "kind": "set",
                        "scope": "project",
                        "target": target_name,
                        "mode": parsed_mode,
                    }
                return None
            if len(rem_tokens) != 1:
                return None
            parsed_mode = _parse_push_mode_value_token(rem_tokens[0], scope=scope)
            if not parsed_mode:
                return None
            return {"kind": "set", "scope": scope, "mode": parsed_mode}

        if len(tokens) == 1:
            parsed_mode = _parse_push_mode_value_token(tokens[0], scope="global")
            if parsed_mode:
                return {"kind": "set", "scope": "global", "mode": parsed_mode}
        return None

    # Natural Chinese scoped & global commands
    for prefix, scope in _PUSH_MODE_SCOPED_CN_PREFIXES:
        if not collapsed.startswith(prefix):
            continue
        rest = collapsed[len(prefix) :].strip()
        if rest.startswith((":", "：")):
            rest = rest[1:].strip()
        if not rest:
            res_view: dict[str, Any] = {"kind": "view", "scope": scope, "mode": ""}
            if scope == "project":
                res_view["target"] = ""
            return res_view
        tokens = rest.split()
        if scope == "project":
            if len(tokens) == 1:
                parsed_mode = _parse_push_mode_value_token(tokens[0], scope="project")
                if parsed_mode:
                    return {"kind": "set", "scope": "project", "target": "", "mode": parsed_mode}
                return None
            if len(tokens) == 2:
                target_name = tokens[0].strip()
                parsed_mode = _parse_push_mode_value_token(tokens[1], scope="project")
                if target_name and parsed_mode and len(target_name) <= 64 and not any(
                    ch in target_name for ch in ("，", ",", "。", "!", "！")
                ):
                    return {
                        "kind": "set",
                        "scope": "project",
                        "target": target_name,
                        "mode": parsed_mode,
                    }
            return None

        if len(tokens) != 1:
            return None
        parsed_mode = _parse_push_mode_value_token(tokens[0], scope=scope)
        if not parsed_mode:
            return None
        return {"kind": "set", "scope": scope, "mode": parsed_mode}

    return None


def is_mobile_push_mode_readonly_command(parsed: dict[str, Any] | None) -> bool:
    """Return True if a parsed push-mode command is a read-only menu/status query."""
    return isinstance(parsed, dict) and str(parsed.get("kind") or "").strip().lower() == "view"


def _extract_push_scope_info(
    cfg: dict[str, Any] | None,
    scope_ctx: dict[str, Any] | None,
) -> dict[str, Any]:
    """Extract normalized push-mode scope context & override states without exposing raw secrets."""
    data = cfg if isinstance(cfg, dict) else {}
    ctx = scope_ctx if isinstance(scope_ctx, dict) else {}
    raw_ov = data.get("push_mode_overrides")
    overrides = dict(raw_ov) if isinstance(raw_ov, dict) else {}

    raw_chat_key = str(ctx.get("chat_key") or "").strip()
    raw_chat_id = str(ctx.get("chat_id") or "").strip()
    raw_bot_id = str(ctx.get("bot_id") or "").strip()
    raw_project_id = str(ctx.get("project_id") or "").strip()
    raw_conv_id = str(ctx.get("conv_id") or "").strip()
    raw_chat_type = str(ctx.get("chat_type") or ctx.get("chattype") or "").strip()
    raw_sender = str(ctx.get("sender_userid") or "").strip()
    route_info = ctx.get("route_info") if isinstance(ctx.get("route_info"), dict) else None
    is_bg = _as_bool(ctx.get("is_backgrounded"), default=False)

    chat_ov_key = build_push_mode_override_key(
        "chat",
        raw_chat_key or raw_chat_id,
        bot_id=raw_bot_id,
        cfg=data,
    )
    conv_ov_key = build_push_mode_override_key("conv", raw_conv_id)
    proj_ov_key = build_push_mode_override_key("project", raw_project_id)
    bot_ov_key = build_push_mode_override_key("bot", raw_bot_id)

    chat_override = normalize_push_mode(overrides.get(chat_ov_key), allow_empty=True, default="") if chat_ov_key else ""
    conv_override = normalize_push_mode(overrides.get(conv_ov_key), allow_empty=True, default="") if conv_ov_key else ""
    proj_override = normalize_push_mode(overrides.get(proj_ov_key), allow_empty=True, default="") if proj_ov_key else ""
    bot_override = normalize_push_mode(overrides.get(bot_ov_key), allow_empty=True, default="") if bot_ov_key else ""

    policy = resolve_effective_push_policy(
        data,
        conv_id=raw_conv_id,
        chat_id=raw_chat_key or raw_chat_id,
        chat_type=raw_chat_type,
        bot_id=raw_bot_id,
        project_id=raw_project_id,
        route_info=route_info,
        sender_userid=raw_sender,
        is_backgrounded=is_bg,
    )

    return {
        "overrides": overrides,
        "has_chat_scope": bool(chat_ov_key),
        "chat_ov_key": chat_ov_key,
        "conv_ov_key": conv_ov_key,
        "proj_ov_key": proj_ov_key,
        "bot_ov_key": bot_ov_key,
        "chat_override": chat_override,
        "conv_override": conv_override,
        "proj_override": proj_override,
        "bot_override": bot_override,
        "policy": policy,
    }


def _next_push_mode_cycle(current_mode: str) -> str:
    norm = normalize_push_mode(current_mode, allow_empty=True, default="")
    if not norm:
        return "minimal"
    if norm == "minimal":
        return "standard"
    if norm == "standard":
        return "detailed"
    return "reset"


def build_mobile_push_mode_status_text(
    cfg: dict[str, Any],
    *,
    scope_ctx: dict[str, Any] | None = None,
) -> str:
    """Build a readable Markdown status text for Push Modes (never leaks secrets or workspace names)."""
    g_mode = normalize_push_mode(_get_setting(cfg, "push_mode"), allow_empty=False, default="standard")
    raw_grp = _get_setting(cfg, "push_mode_group")
    grp_mode = normalize_push_mode(raw_grp, allow_empty=True, default="minimal")
    g_label = format_push_mode_label(g_mode)
    grp_label = "跟随全局" if not grp_mode else format_push_mode_label(grp_mode)

    info = _extract_push_scope_info(cfg, scope_ctx)
    policy = info["policy"]
    eff_label = format_push_mode_label(policy["mode"])
    src_label = _PUSH_MODE_SOURCE_LABELS.get(policy["source"], "全局默认")

    lines = [
        "**推送模式设置**",
        f"- 全局默认：{g_label}（{PUSH_MODE_DESCRIPTIONS[g_mode]}）",
        f"- 群聊默认：{grp_label}",
        f"- 当前生效：{eff_label}（来源：{src_label}）",
    ]
    if info["chat_override"]:
        lines.append(f"- 本会话覆盖：{format_push_mode_label(info['chat_override'])}")
    if info["conv_override"]:
        lines.append(f"- 本对话覆盖：{format_push_mode_label(info['conv_override'])}")
    lines.append(f"- 局部覆盖：共 {len(info['overrides'])} 项")
    lines.append(
        "> 快捷指令：发送「推送模式 极简/标准/详细」「群推送模式 极简/标准/详细/恢复默认」"
        "「本会话推送模式 极简/标准/详细/恢复默认」或点击下方卡片切换。"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 4. Interactive Mobile Settings Center
# ---------------------------------------------------------------------------


def _read_effective_settings(cfg: dict[str, Any] | None, *, now: float | None = None) -> dict[str, Any]:
    dnd = get_dnd_status(cfg if isinstance(cfg, dict) else {}, now=now)
    model_id = normalize_remote_model(_get_setting(cfg, "remote_model"))

    engine = str(_get_setting(cfg, "remote_exec_engine") or "desktop").strip().lower()
    if engine not in ("desktop", "cli"):
        engine = "desktop"

    remote_mode = str(_get_setting(cfg, "remote_mode_agy") or "auto").strip().lower()
    if remote_mode not in ("auto", "accept-edits", "plan"):
        remote_mode = "auto"

    digest = str(_get_setting(cfg, "reply_digest_mode") or "summary").strip().lower()
    if digest not in ("brief", "summary", "full"):
        digest = "summary"

    inbound_mode = str(_get_setting(cfg, "inbound_media_mode") or "stage").strip().lower()
    if inbound_mode not in ("stage", "save_only"):
        inbound_mode = "stage"

    push_mode = normalize_push_mode(
        _get_setting(cfg, "push_mode"), allow_empty=False, default="standard"
    )
    raw_push_mode_group = _get_setting(cfg, "push_mode_group")
    push_mode_group = normalize_push_mode(
        raw_push_mode_group, allow_empty=True, default="minimal"
    )
    raw_push_overrides = _get_setting(cfg, "push_mode_overrides")
    push_mode_overrides = dict(raw_push_overrides) if isinstance(raw_push_overrides, dict) else {}

    return {
        "dnd": dnd,
        "remote_model": model_id,
        "remote_exec_engine": engine,
        "remote_mode_agy": remote_mode,
        "reply_digest_mode": digest,
        "inbound_media_mode": inbound_mode,
        "push_mode": push_mode,
        "push_mode_group": push_mode_group,
        "push_mode_overrides": push_mode_overrides,
        "privacy_mode": _as_bool(_get_setting(cfg, "privacy_mode"), default=False),
        "push_only_when_away": _as_bool(_get_setting(cfg, "push_only_when_away"), default=False),
        "pretool_approval_enabled": _as_bool(
            _get_setting(cfg, "pretool_approval_enabled"), default=False
        ),
        "wecom_bot_single_bubble_push": _as_bool(
            _get_setting(cfg, "wecom_bot_single_bubble_push"), default=False
        ),
        "wecom_bot_advanced_cards": _as_bool(
            _get_setting(cfg, "wecom_bot_advanced_cards"), default=True
        ),
        "push_coalesce_enabled": _as_bool(
            _get_setting(cfg, "push_coalesce_enabled"), default=False
        ),
        "wecom_bot_stream_progress_enabled": _as_bool(
            _get_setting(cfg, "wecom_bot_stream_progress_enabled"), default=True
        ),
        "wecom_bot_feedback_enabled": _as_bool(
            _get_setting(cfg, "wecom_bot_feedback_enabled"), default=True
        ),
    }


def classify_pretool_status(
    cfg: dict[str, Any],
    hook_status: dict[str, Any] | None = None,
    *,
    sync_error: str = "",
    hook_sync_error: str = "",
) -> dict[str, str]:
    """Classify truthful PreToolUse approval status without ever exposing local file paths.

    Returns dict with keys: `state` (`off|active|saved_inactive|needs_pc_fix`),
    `hitem` (<=26 chars), `main_tag`, `main_short`, `btn_text` (<=10 chars, no ellipsis),
    `toast` (<=40 chars), `summary_line`, `summary`.
    """
    enabled = _as_bool(_get_setting(cfg, "pretool_approval_enabled"), default=False)
    err_str = str(sync_error or hook_sync_error or "").strip()

    def _pack(
        *,
        state: str,
        hitem: str,
        main_tag: str,
        btn_text: str,
        toast: str,
        summary_line: str,
    ) -> dict[str, str]:
        return {
            "state": state,
            "hitem": hitem,
            "main_tag": main_tag,
            "main_short": main_tag,
            "btn_text": btn_text,
            "toast": toast,
            "summary_line": summary_line,
            "summary": summary_line,
        }

    if not enabled:
        if err_str:
            return _pack(
                state="off",
                hitem=clamp_text("已关闭(清理Hook需修复)", MAX_HITEM_VALUE_CHARS),
                main_tag="高危关",
                btn_text="高危审批:关",
                toast=clamp_text("高危审批已关闭，清理Hook需电脑端修复", MAX_DESC_CHARS),
                summary_line="关闭（清理Hook需电脑端修复）",
            )
        if (
            isinstance(hook_status, dict)
            and bool(hook_status.get("has_pretool"))
            and hook_status.get("raw_enabled", True) is not False
        ):
            return _pack(
                state="off",
                hitem=clamp_text("已关闭(待清Hook)", MAX_HITEM_VALUE_CHARS),
                main_tag="高危关",
                btn_text="高危审批:关",
                toast="高危审批已关闭",
                summary_line="关闭（Hook仍有残留，请电脑端同步）",
            )
        return _pack(
            state="off",
            hitem="已关闭",
            main_tag="高危关",
            btn_text="高危审批:关",
            toast="高危审批已关闭",
            summary_line="关闭",
        )

    # Config-only deterministic fallback when caller did not provide live hook_status
    if hook_status is None and not err_str:
        return _pack(
            state="active",
            hitem="已开启",
            main_tag="高危开",
            btn_text="高危审批:开",
            toast="高危审批已开启",
            summary_line="开启",
        )

    hk = hook_status if isinstance(hook_status, dict) else {}
    detail_text = str(hk.get("detail") or "")
    if err_str or ("解析异常" in detail_text):
        return _pack(
            state="needs_pc_fix",
            hitem=clamp_text("需电脑端修复(Hook异常)", MAX_HITEM_VALUE_CHARS),
            main_tag="高危需修复",
            btn_text="高危:需修复",
            toast=clamp_text("已保存，Hook异常需电脑端修复", MAX_DESC_CHARS),
            summary_line="已保存，需电脑端修复（Hook异常）",
        )

    if not hk.get("installed"):
        return _pack(
            state="saved_inactive",
            hitem=clamp_text("已保存未生效(缺全局Hook)", MAX_HITEM_VALUE_CHARS),
            main_tag="高危未生效",
            btn_text="高危:未生效",
            toast=clamp_text("已保存但未生效，请电脑端接入Hook", MAX_DESC_CHARS),
            summary_line="已保存但未生效（缺全局Hook，请电脑端接入）",
        )

    raw_disabled = (hk.get("raw_enabled") is False) or (
        "raw_enabled" not in hk and hk.get("enabled") is False and bool(hk.get("has_pretool"))
    )
    if raw_disabled:
        return _pack(
            state="saved_inactive",
            hitem=clamp_text("已保存未生效(Hook已禁用)", MAX_HITEM_VALUE_CHARS),
            main_tag="高危未生效",
            btn_text="高危:未生效",
            toast=clamp_text("已保存但未生效，请电脑端启用Hook", MAX_DESC_CHARS),
            summary_line="已保存但未生效（Hook已禁用，请电脑端启用）",
        )

    if not hk.get("has_pretool"):
        return _pack(
            state="saved_inactive",
            hitem=clamp_text("已保存未生效(缺PreToolUse)", MAX_HITEM_VALUE_CHARS),
            main_tag="高危未生效",
            btn_text="高危:未生效",
            toast=clamp_text("已保存但未生效，请电脑端同步Hook", MAX_DESC_CHARS),
            summary_line="已保存但未生效（缺PreToolUse，请电脑端同步）",
        )

    hooks_map = hk.get("hooks")
    pt_info = hooks_map.get("PreToolUse") if isinstance(hooks_map, dict) else None
    if isinstance(pt_info, dict) and (
        pt_info.get("command_matches") is False
        or pt_info.get("matcher_matches") is False
        or pt_info.get("timeout_ok") is False
    ):
        return _pack(
            state="needs_pc_fix",
            hitem=clamp_text("需电脑端修复(Hook待同步)", MAX_HITEM_VALUE_CHARS),
            main_tag="高危需修复",
            btn_text="高危:需修复",
            toast=clamp_text("已保存，Hook配置不匹配需电脑端修复", MAX_DESC_CHARS),
            summary_line="已保存，需电脑端修复（Hook配置不匹配）",
        )

    return _pack(
        state="active",
        hitem="已开启（已生效）",
        main_tag="高危开",
        btn_text="高危审批:开",
        toast="高危审批已开启",
        summary_line="已开启（已生效）",
    )


def _describe_pretool_diagnostic(
    cfg: dict[str, Any],
    hook_status: dict[str, Any] | None = None,
    *,
    sync_error: str = "",
    hook_sync_error: str = "",
) -> str:
    """Return a concise, path-free diagnostic summary for PreToolUse Hook status."""
    enabled = _as_bool(_get_setting(cfg, "pretool_approval_enabled"), default=False)
    err_str = str(sync_error or hook_sync_error or "").strip()
    hk = hook_status if isinstance(hook_status, dict) else {}

    if not enabled:
        if err_str:
            return "清理Hook失败，请电脑端修复"
        if (
            isinstance(hook_status, dict)
            and bool(hook_status.get("has_pretool"))
            and hook_status.get("raw_enabled", True) is not False
        ):
            return "Hook仍有残留，建议电脑端同步"
        return "当前未开启，无需同步 Hook"

    if hook_status is None and not err_str:
        return "已开启（暂未读取Hook明细）"

    detail_text = str(hk.get("detail") or "")
    if "解析异常" in detail_text:
        return "全局Hook配置解析异常"
    if err_str:
        return "Hook同步或检查失败，需修复"
    if not hk.get("installed"):
        return "未安装全局 Hook"

    raw_disabled = (hk.get("raw_enabled") is False) or (
        "raw_enabled" not in hk and hk.get("enabled") is False and bool(hk.get("has_pretool"))
    )
    if raw_disabled:
        return "全局 Hook 处于禁用状态"
    if not hk.get("has_pretool"):
        return "缺少 PreToolUse 钩子项"

    hooks_map = hk.get("hooks")
    pt_info = hooks_map.get("PreToolUse") if isinstance(hooks_map, dict) else None
    if isinstance(pt_info, dict):
        mismatch_parts: list[str] = []
        if pt_info.get("command_matches") is False:
            mismatch_parts.append("命令")
        if pt_info.get("matcher_matches") is False:
            mismatch_parts.append("匹配规则")
        if pt_info.get("timeout_ok") is False:
            mismatch_parts.append("超时")
        if mismatch_parts:
            return clamp_text(
                f"PreToolUse{'/'.join(mismatch_parts)}不匹配",
                MAX_HITEM_VALUE_CHARS,
            )

    return "全局 Hook 正常，已接入审批"


def _with_pretool_scope_note(text: str) -> str:
    """Append global scope reminder to PreToolUse toast/status notes safely within limits."""
    clean = str(text or "").strip()
    if not clean:
        return "影响所有项目"
    if "影响所有项目" in clean:
        return clamp_text(clean, MAX_DESC_CHARS)
    return clamp_text(f"{clean}（影响所有项目）", MAX_DESC_CHARS)


def _digest_mode_updates(base_cfg: dict[str, Any], next_val: str) -> dict[str, Any]:
    updates: dict[str, Any] = {"reply_digest_mode": next_val}
    try:
        cur_max = int(_get_setting(base_cfg, "max_reply_chars") or 400)
    except (TypeError, ValueError):
        cur_max = 400
    cur_max = max(100, min(50000, cur_max))
    if next_val == "full":
        updates["max_reply_chars"] = max(cur_max, 3000)
    elif next_val == "brief":
        updates["max_reply_chars"] = 150 if cur_max > 200 else cur_max
    elif next_val == "summary":
        updates["max_reply_chars"] = 400 if (cur_max < 250 or cur_max >= 3000) else cur_max
    return updates


def build_mobile_settings_summary_text(
    cfg: dict[str, Any],
    *,
    now: float | None = None,
    hook_status: dict[str, Any] | None = None,
    hook_sync_error: str = "",
) -> str:
    """Build a readable Markdown summary of mobile settings (never leaks secrets or paths)."""
    state = _read_effective_settings(cfg, now=now)
    dnd = state["dnd"]
    pt_status = classify_pretool_status(
        cfg, hook_status=hook_status, hook_sync_error=hook_sync_error
    )

    if dnd["active"]:
        dnd_text = (
            f"已开启（至 {dnd['until_label']}，剩余 "
            f"{_format_remaining_duration(dnd['remaining_sec'])}）"
        )
    else:
        dnd_text = "已关闭"
    urgent_text = "开启（出错/等待审批仍推）" if dnd["allow_urgent"] else "关闭（全部静音）"

    mode_text = {
        "auto": "自动执行",
        "accept-edits": "自动接受编辑",
        "plan": "仅规划",
    }[state["remote_mode_agy"]]
    if state["remote_exec_engine"] == "desktop":
        engine_line = f"- 执行引擎：桌面直连（CLI 模式：{mode_text}，桌面直连暂不生效）"
    else:
        engine_line = f"- 执行引擎：CLI 命令行（模式：{mode_text}）"
    digest_text = {
        "brief": "极简卡片",
        "summary": "精简摘要",
        "full": "完整正文",
    }[state["reply_digest_mode"]]
    inbound_text = "直存电脑" if state["inbound_media_mode"] == "save_only" else "暂存待选"

    g_label = format_push_mode_label(state["push_mode"])
    grp_label = format_push_mode_label(state["push_mode_group"])

    on_off = lambda v: "开启" if v else "关闭"
    lines = [
        "**远程设置中心**",
        f"- 临时免打扰：{dnd_text}",
        f"- 紧急穿透：{urgent_text}",
        f"- 默认模型：{format_model_display(state['remote_model'])}",
        engine_line,
        f"- 回复摘要：{digest_text}",
        (
            f"- 推送优化：单气泡 {on_off(state['wecom_bot_single_bubble_push'])} ｜ "
            f"防轰炸 {on_off(state['push_coalesce_enabled'])} ｜ "
            f"高级卡 {on_off(state['wecom_bot_advanced_cards'])} ｜ "
            f"反馈 {on_off(state['wecom_bot_feedback_enabled'])}"
        ),
        (
            f"- 安全开关：隐私模式 {on_off(state['privacy_mode'])} ｜ "
            f"离开才推 {on_off(state['push_only_when_away'])} ｜ "
            f"高危审批 {pt_status['summary_line']}"
        ),
        (
            f"- 交互偏好：收图 {inbound_text} ｜ "
            f"实时进度 {on_off(state['wecom_bot_stream_progress_enabled'])}"
        ),
        f"- 推送模式：{g_label}（群聊默认：{grp_label}）",
        "> 注：凭据、白名单与高危权限项仅支持电脑端修改；高危审批依赖全局 Hook，助手离线时按默认策略兜底。",
    ]
    return "\n".join(lines)


def build_mobile_settings_card(
    cfg: dict[str, Any],
    view: str = "main",
    *,
    task_id: str = "",
    status_note: str = "",
    now: float | None = None,
    hook_status: dict[str, Any] | None = None,
    hook_sync_error: str = "",
    scope_ctx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a schema-safe WeCom `button_interaction` card for the Mobile Settings Center.

    Preserves `task_id` for seamless in-place `aibot_respond_update_msg` refresh.
    Never exposes secrets, tokens, workspace names, or local file paths.
    """
    norm_view = str(view or "main").strip().lower()
    if norm_view not in _ALL_MOBILE_SETTINGS_VIEWS:
        norm_view = "main"

    state = _read_effective_settings(cfg, now=now)
    dnd = state["dnd"]
    pt_status = classify_pretool_status(
        cfg, hook_status=hook_status, hook_sync_error=hook_sync_error
    )
    clean_note = clamp_text(status_note, MAX_DESC_CHARS) if status_note else ""

    engine_short = "桌面" if state["remote_exec_engine"] == "desktop" else "CLI"
    engine_desc = "桌面直连" if state["remote_exec_engine"] == "desktop" else "CLI 命令行"
    digest_short = {"brief": "极简", "summary": "摘", "full": "全"}[state["reply_digest_mode"]]
    digest_desc = {
        "brief": "极简卡片",
        "summary": "精简摘要",
        "full": "完整正文",
    }[state["reply_digest_mode"]]
    inbound_short = "直存" if state["inbound_media_mode"] == "save_only" else "暂存"
    inbound_desc = "直存电脑" if state["inbound_media_mode"] == "save_only" else "暂存待选"
    model_short = format_model_display(state["remote_model"], short=True)
    g_mode = state["push_mode"]
    grp_mode = state["push_mode_group"]
    g_short = format_push_mode_label(g_mode, short=True)
    grp_short = format_push_mode_label(grp_mode, short=True)

    if norm_view == "main":
        title = "远程设置中心"
        desc = clean_note or (
            f"免打扰中（至 {dnd['until_label']}）" if dnd["active"] else "手机端快捷开关与临时免打扰"
        )
        sub_title = (
            f"临时免打扰生效中（至 {dnd['until_label']}），点击下方按钮进入子面板"
            if dnd["active"]
            else "点击下方按钮快速调整常用设置（仅开放安全白名单项）"
        )
        hitems = [
            ("免打扰", f"静音至 {dnd['until_label']}" if dnd["active"] else "已关闭"),
            ("模型", model_short),
            ("引擎", f"{engine_desc} · {digest_desc}"),
            (
                "隐私",
                f"{'已开' if state['privacy_mode'] else '已关'} · 离开推:{'开' if state['push_only_when_away'] else '关'}",
            ),
            (
                "审批",
                f"{pt_status['main_tag']} · 收图:{inbound_short}",
            ),
            ("推送模式", f"{g_short}·群:{grp_short}"),
        ]
        buttons = [
            {
                "text": clamp_button_text("免打扰", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if dnd["active"] else 2,
                "key": encode_card_action("cfg", "view:dnd"),
            },
            {
                "text": clamp_button_text("切换模型", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:model"),
            },
            {
                "text": clamp_button_text("推送与显示", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:display"),
            },
            {
                "text": clamp_button_text("安全与开关", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:safety"),
            },
            {
                "text": clamp_button_text("活跃看板", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cmd", "dashboard"),
            },
            {
                "text": clamp_button_text("推送模式", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:push"),
            },
        ]

    elif norm_view == "push":
        title = "推送模式设置"
        info = _extract_push_scope_info(cfg, scope_ctx)
        policy = info["policy"]
        eff_label = format_push_mode_label(policy["mode"])
        src_label = _PUSH_MODE_SOURCE_LABELS.get(policy["source"], "全局默认")
        grp_desc = "跟随全局" if not grp_mode else f"{format_push_mode_label(grp_mode)}模式"
        desc = clean_note or f"全局:{g_short} · 群聊:{grp_short}"
        sub_title = "三档推送层级（优先级：对话 > 本聊 > 项目 > 机器人 > 群聊 > 全局）"
        hitems = [
            ("全局默认", f"{g_short}（{_PUSH_MODE_SHORT_HINTS[g_mode]}）"),
            ("群聊默认", grp_desc),
            ("当前生效", f"{eff_label}（{src_label}）"),
        ]
        if info["chat_override"]:
            hitems.append(("本聊覆盖", f"{format_push_mode_label(info['chat_override'])}模式"))
        if info["conv_override"]:
            hitems.append(("对话覆盖", f"{format_push_mode_label(info['conv_override'])}模式"))
        hitems.append(("覆盖项数", f"共 {len(info['overrides'])} 项"))

        next_grp = _next_push_mode_cycle(grp_mode)
        if info["has_chat_scope"]:
            chat_short = format_push_mode_label(info["chat_override"], short=True)
            next_chat = _next_push_mode_cycle(info["chat_override"])
            fifth_btn = {
                "text": clamp_button_text(f"本聊:{chat_short}", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if info["chat_override"] else 2,
                "key": encode_card_action("cfg", f"pmode:chat:{next_chat}"),
            }
        else:
            fifth_btn = {
                "text": clamp_button_text("推送与显示", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:display"),
            }

        buttons = [
            {
                "text": clamp_button_text("极简模式", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if g_mode == "minimal" else 2,
                "key": encode_card_action("cfg", "pmode:global:minimal"),
            },
            {
                "text": clamp_button_text("标准模式", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if g_mode == "standard" else 2,
                "key": encode_card_action("cfg", "pmode:global:standard"),
            },
            {
                "text": clamp_button_text("详细模式", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if g_mode == "detailed" else 2,
                "key": encode_card_action("cfg", "pmode:global:detailed"),
            },
            {
                "text": clamp_button_text(f"群聊:{grp_short}", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if grp_mode else 2,
                "key": encode_card_action("cfg", f"pmode:group:{next_grp}"),
            },
            fifth_btn,
            {
                "text": clamp_button_text("返回设置", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:main"),
            },
        ]

    elif norm_view == "dnd":
        title = "临时免打扰设置"
        desc = clean_note or (
            f"当前静音至 {dnd['until_label']}" if dnd["active"] else "当前未开启免打扰"
        )
        sub_title = "开启后在到期前静默跳过普通推送，到期后自动恢复"
        hitems = [
            ("状态", f"静音至 {dnd['until_label']}" if dnd["active"] else "未开启"),
            (
                "剩余",
                _format_remaining_duration(dnd["remaining_sec"]) if dnd["active"] else "未静音",
            ),
            (
                "紧急穿透",
                "已开（出错/审批仍推）" if dnd["allow_urgent"] else "已关（全部静音）",
            ),
        ]
        buttons = [
            {
                "text": clamp_button_text("静音30分钟", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "dnd:30m"),
            },
            {
                "text": clamp_button_text("静音2小时", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "dnd:2h"),
            },
            {
                "text": clamp_button_text("静音到明天", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "dnd:tomorrow"),
            },
            {
                "text": clamp_button_text("关闭静音", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if dnd["active"] else 2,
                "key": encode_card_action("cfg", "dnd:off"),
            },
            {
                "text": clamp_button_text(
                    f"紧急穿透:{'开' if dnd['allow_urgent'] else '关'}",
                    MAX_BUTTON_TEXT_CHARS,
                ),
                "style": 1 if dnd["allow_urgent"] else 2,
                "key": encode_card_action(
                    "cfg", f"set:dnd_allow_urgent:{'off' if dnd['allow_urgent'] else 'on'}"
                ),
            },
            {
                "text": clamp_button_text("返回设置", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:main"),
            },
        ]

    elif norm_view == "model":
        title = "切换默认模型"
        desc = clean_note or f"当前：{model_short}"
        sub_title = "点击切换模型（可在电脑端自定义列表，或发 /model 指定任意模型）"
        hitems = [
            ("当前模型", model_short),
            ("模型ID", state["remote_model"]),
        ]
        raw_presets = str(_get_setting(cfg, "remote_model_presets") or "").strip()
        model_choices: list[tuple[str, str]] = (
            parse_remote_model_presets(cfg) if raw_presets else list(MOBILE_MODEL_CHOICES)
        )
        buttons = []
        for model_id, label in model_choices[: MAX_BUTTONS - 1]:
            buttons.append(
                {
                    "text": clamp_button_text(label, MAX_BUTTON_TEXT_CHARS),
                    "style": 1 if state["remote_model"] == model_id else 2,
                    "key": encode_card_action("cfg", f"model:{model_id}"),
                }
            )
        buttons.append(
            {
                "text": clamp_button_text("返回设置", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:main"),
            }
        )

    elif norm_view == "display":
        title = "推送与显示设置"
        desc = clean_note or "调整执行引擎、回复摘要与推送形态"
        sub_title = "点击按钮立即生效并原地刷新当前设置卡片"
        sb_on = state["wecom_bot_single_bubble_push"]
        co_on = state["push_coalesce_enabled"]
        ac_on = state["wecom_bot_advanced_cards"]
        fb_on = state["wecom_bot_feedback_enabled"]
        next_engine = "cli" if state["remote_exec_engine"] == "desktop" else "desktop"
        digest_opts = _CYCLE_SPECS["digest"][1]
        try:
            next_digest = digest_opts[(digest_opts.index(state["reply_digest_mode"]) + 1) % len(digest_opts)]
        except ValueError:
            next_digest = digest_opts[0]
        hitems = [
            ("执行引擎", engine_desc),
            ("回复摘要", digest_desc),
            ("推送形态", f"单气泡:{'开' if sb_on else '关'} · 防轰炸:{'开' if co_on else '关'}"),
            ("高级卡片", "已开启" if ac_on else "已关闭"),
            ("反馈按钮", "已开启" if fb_on else "已关闭"),
        ]
        buttons = [
            {
                "text": clamp_button_text(f"引擎:{engine_short}", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", f"set:engine:{next_engine}"),
            },
            {
                "text": clamp_button_text(f"摘要:{digest_short}", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", f"set:digest:{next_digest}"),
            },
            {
                "text": clamp_button_text(f"单气泡:{'开' if sb_on else '关'}", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if sb_on else 2,
                "key": encode_card_action("cfg", f"set:single_bubble:{'off' if sb_on else 'on'}"),
            },
            {
                "text": clamp_button_text(f"防轰炸:{'开' if co_on else '关'}", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if co_on else 2,
                "key": encode_card_action("cfg", f"set:coalesce:{'off' if co_on else 'on'}"),
            },
            {
                "text": clamp_button_text(f"高级卡:{'开' if ac_on else '关'}", MAX_BUTTON_TEXT_CHARS),
                "style": 1 if ac_on else 2,
                "key": encode_card_action("cfg", f"set:advanced_cards:{'off' if ac_on else 'on'}"),
            },
            {
                "text": clamp_button_text("返回设置", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:main"),
            },
        ]

    elif norm_view == "pretool_diag":
        pretool_on = state["pretool_approval_enabled"]
        pt_state = pt_status["state"]
        is_pending_fix = pt_state in ("saved_inactive", "needs_pc_fix")
        diag_summary = _describe_pretool_diagnostic(
            cfg, hook_status=hook_status, hook_sync_error=hook_sync_error
        )
        if is_pending_fix:
            title = "高危审批已保存，尚未生效"
            desc = clean_note or "需在电脑同步 Hook，影响所有项目"
            sub_title = "手机已保存开启状态，但全局 Hook 未就绪；请先在电脑端同步 Hook 后点击「重新检查」"
            pt_live_label = "已保存，尚未生效"
            repair_step = "在电脑端打开推送助手→重新勾选/同步 Hook"
        elif pt_state == "active":
            title = "高危审批诊断"
            desc = clean_note or "全局生效，影响所有项目"
            sub_title = "全局高危操作审批运行正常，所有项目的高危命令均需手机确认（助手离线按默认策略兜底）"
            pt_live_label = "生效中"
            repair_step = "当前正常，无需修复"
        else:
            title = "高危审批诊断"
            desc = clean_note or "全局生效，影响所有项目"
            sub_title = "当前未启用高危审批；开启后全局生效，影响所有项目与机器人"
            pt_live_label = "已关闭"
            repair_step = "在电脑端打开推送助手→重新勾选/同步 Hook"

        hitems = [
            ("高危审批", pt_live_label),
            ("作用范围", "影响所有项目"),
            ("诊断结果", clamp_text(diag_summary, MAX_HITEM_VALUE_CHARS)),
            ("修复步骤", clamp_text(repair_step, MAX_HITEM_VALUE_CHARS)),
        ]
        buttons = [
            {
                "text": clamp_button_text("重新检查", MAX_BUTTON_TEXT_CHARS),
                "style": 1,
                "key": encode_card_action("cfg", "view:pretool_diag"),
            },
        ]
        if pretool_on:
            buttons.append(
                {
                    "text": clamp_button_text("关闭高危审批", MAX_BUTTON_TEXT_CHARS),
                    "style": 3,
                    "key": encode_card_action("cfg", "view:pretool_off_confirm"),
                }
            )
        else:
            buttons.append(
                {
                    "text": clamp_button_text("开启高危审批", MAX_BUTTON_TEXT_CHARS),
                    "style": 1,
                    "key": encode_card_action("cfg", "set:pretool:on"),
                }
            )
        buttons.append(
            {
                "text": clamp_button_text("返回安全设置", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:safety"),
            }
        )

    elif norm_view == "pretool_off_confirm":
        pt_state = pt_status["state"]
        title = "确认关闭高危审批？"
        desc = clean_note or "关闭后全局生效，影响所有项目与机器人"
        sub_title = "关闭后将不再拦截高危命令与工具调用；若仅需修复 Hook 请取消并返回查看修复步骤"
        if pt_state in ("saved_inactive", "needs_pc_fix"):
            cur_pt_label = "已保存，尚未生效"
        elif pt_state == "active":
            cur_pt_label = "生效中（全局高危审批）"
        else:
            cur_pt_label = "已关闭"
        hitems = [
            ("当前状态", cur_pt_label),
            ("影响范围", "所有项目（关闭后高危操作不再远程确认）"),
        ]
        buttons = [
            {
                "text": clamp_button_text("确认关闭审批", MAX_BUTTON_TEXT_CHARS),
                "style": 3,
                "key": encode_card_action("cfg", "set:pretool:off"),
            },
            {
                "text": clamp_button_text("取消返回", MAX_BUTTON_TEXT_CHARS),
                "style": 2,
                "key": encode_card_action("cfg", "view:safety"),
            },
        ]

    else:  # norm_view == "safety"
        priv_on = state["privacy_mode"]
        away_on = state["push_only_when_away"]
        prog_on = state["wecom_bot_stream_progress_enabled"]
        next_inbound = "stage" if state["inbound_media_mode"] == "save_only" else "save_only"
        pt_state = pt_status["state"]
        is_pending_fix = pt_state in ("saved_inactive", "needs_pc_fix")

        title = "安全与开关设置"
        if is_pending_fix:
            desc = clean_note or "高危审批尚未生效，需在电脑同步 Hook，影响所有项目"
            sub_title = "高危审批已保存但尚未生效：需在电脑同步 Hook，影响所有项目；点击状态按钮查看修复步骤"
        else:
            desc = clean_note or "管理隐私脱敏、离开策略与审批开关"
            sub_title = "高危审批全局生效，影响所有项目（离线按默认策略兜底）；凭据与白名单仅支持电脑端修改"

        privacy_btn = {
            "text": clamp_button_text("关闭隐私" if priv_on else "开启隐私", MAX_BUTTON_TEXT_CHARS),
            "style": 1 if priv_on else 2,
            "key": encode_card_action("cfg", f"set:privacy:{'off' if priv_on else 'on'}"),
        }
        away_btn = {
            "text": clamp_button_text("关闭离开推" if away_on else "开启离开推", MAX_BUTTON_TEXT_CHARS),
            "style": 1 if away_on else 2,
            "key": encode_card_action("cfg", f"set:away:{'off' if away_on else 'on'}"),
        }
        inbound_btn = {
            "text": clamp_button_text(
                "收图切直存" if next_inbound == "save_only" else "收图切暂存",
                MAX_BUTTON_TEXT_CHARS,
            ),
            "style": 2,
            "key": encode_card_action("cfg", f"set:inbound_mode:{next_inbound}"),
        }
        progress_btn = {
            "text": clamp_button_text("关闭实时进度" if prog_on else "开启实时进度", MAX_BUTTON_TEXT_CHARS),
            "style": 1 if prog_on else 2,
            "key": encode_card_action("cfg", f"set:progress:{'off' if prog_on else 'on'}"),
        }
        back_btn = {
            "text": clamp_button_text("返回设置", MAX_BUTTON_TEXT_CHARS),
            "style": 2,
            "key": encode_card_action("cfg", "view:main"),
        }

        if is_pending_fix:
            hitems = [
                ("隐私模式", "已开启（隐藏详情）" if priv_on else "已关闭"),
                ("离开才推", "已开启" if away_on else "已关闭"),
                ("高危审批", "已保存，尚未生效"),
                ("审批提示", "需在电脑同步 Hook，影响所有项目"),
                ("收图模式", inbound_desc),
                ("实时进度", "已开启" if prog_on else "已关闭"),
            ]
            buttons = [
                {
                    "text": clamp_button_text(pt_status["btn_text"], MAX_BUTTON_TEXT_CHARS),
                    "style": 1,
                    "key": encode_card_action("cfg", "view:pretool_diag"),
                },
                {
                    "text": clamp_button_text("重新检查", MAX_BUTTON_TEXT_CHARS),
                    "style": 2,
                    "key": encode_card_action("cfg", "recheck:pretool"),
                },
                {
                    "text": clamp_button_text("关闭高危审批", MAX_BUTTON_TEXT_CHARS),
                    "style": 3,
                    "key": encode_card_action("cfg", "view:pretool_off_confirm"),
                },
                privacy_btn,
                away_btn,
                back_btn,
            ]
        elif pt_state == "active":
            hitems = [
                ("隐私模式", "已开启（隐藏详情）" if priv_on else "已关闭"),
                ("离开才推", "已开启" if away_on else "已关闭"),
                ("高危审批", "生效中（影响所有项目）"),
                ("收图模式", inbound_desc),
                ("实时进度", "已开启" if prog_on else "已关闭"),
            ]
            buttons = [
                privacy_btn,
                away_btn,
                {
                    "text": clamp_button_text("关闭高危审批", MAX_BUTTON_TEXT_CHARS),
                    "style": 1,
                    "key": encode_card_action("cfg", "view:pretool_off_confirm"),
                },
                inbound_btn,
                progress_btn,
                back_btn,
            ]
        else:  # pt_state == "off"
            hitems = [
                ("隐私模式", "已开启（隐藏详情）" if priv_on else "已关闭"),
                ("离开才推", "已开启" if away_on else "已关闭"),
                ("高危审批", pt_status["hitem"]),
                ("收图模式", inbound_desc),
                ("实时进度", "已开启" if prog_on else "已关闭"),
            ]
            buttons = [
                privacy_btn,
                away_btn,
                {
                    "text": clamp_button_text("开启高危审批", MAX_BUTTON_TEXT_CHARS),
                    "style": 2,
                    "key": encode_card_action("cfg", "set:pretool:on"),
                },
                inbound_btn,
                progress_btn,
                back_btn,
            ]

    return _build_button_card(
        title=clamp_text(title, MAX_TITLE_CHARS),
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons[:MAX_BUTTONS],
        task_id=task_id,
        task_prefix="cfg",
    )


def build_mobile_settings_text_and_card(
    cfg: dict[str, Any],
    *,
    view: str = "main",
    task_id: str = "",
    status_note: str = "",
    now: float | None = None,
    hook_status: dict[str, Any] | None = None,
    hook_sync_error: str = "",
    scope_ctx: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Return `(summary_markdown, settings_card)` for opening the Mobile Settings Center."""
    summary = build_mobile_settings_summary_text(
        cfg,
        now=now,
        hook_status=hook_status,
        hook_sync_error=hook_sync_error,
    )
    card = build_mobile_settings_card(
        cfg,
        view=view,
        task_id=task_id,
        status_note=status_note,
        now=now,
        hook_status=hook_status,
        hook_sync_error=hook_sync_error,
        scope_ctx=scope_ctx,
    )
    return (summary, card)


def _reject_mobile_action(
    current_cfg: dict[str, Any],
    *,
    task_id: str,
    now: float | None,
    hook_status: dict[str, Any] | None = None,
    hook_sync_error: str = "",
    scope_ctx: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    card = build_mobile_settings_card(
        current_cfg,
        view="main",
        task_id=task_id,
        status_note=_UNSUPPORTED_ACTION_TOAST,
        now=now,
        hook_status=hook_status,
        hook_sync_error=hook_sync_error,
        scope_ctx=scope_ctx,
    )
    return (card, _UNSUPPORTED_ACTION_TOAST, {})


def apply_mobile_setting_action(
    action_arg: str,
    cfg: dict[str, Any] | None = None,
    *,
    persist_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    task_id: str = "",
    now: float | None = None,
    hook_status: dict[str, Any] | None = None,
    hook_sync_error: str = "",
    remote_control_enabled: bool | None = None,
    scope_ctx: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Dispatch a `cfg` callback action_arg safely and return `(updated_card, toast_label, updates)`.

    Supported `action_arg` formats:
        - `view:{main|dnd|model|display|safety|push|pretool_diag|pretool_off_confirm}`
        - `recheck:pretool` (read-only live Hook recheck; returns `safety` if active else `pretool_diag`)
        - `pmode:{global|group|chat|project|bot|conv}:{minimal|standard|detailed|reset}`
        - `dnd:{off|0|cancel|30m|1h|2h|4h|tomorrow|Nm|Nh}`
        - `model:{valid_model_id}`
        - `cycle:{engine|digest|inbound_mode|mode}`
        - `toggle:{privacy|away|pretool|single_bubble|coalesce|advanced_cards|dnd_allow_urgent|progress|feedback}`
        - `set:{toggle_alias}:{on|off}` (idempotent explicit target; never flips stale cards)
        - `set:{cycle_alias}:{target_value}` (idempotent explicit target; never flips stale cards)

    Any unknown or disallowed action returns `(main_card, "不支持的设置项", {})`
    without invoking `persist_fn` or mutating config.
    """
    base_cfg = load_config() if cfg is None else (dict(cfg) if isinstance(cfg, dict) else {})

    if not isinstance(action_arg, str) or _CONTROL_CHAR_RE.search(action_arg):
        return _reject_mobile_action(
            base_cfg,
            task_id=task_id,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
            scope_ctx=scope_ctx,
        )

    raw = action_arg.strip()
    if raw.startswith("agy:"):
        decoded_action, decoded_arg = decode_card_action(raw)
        if decoded_action != "cfg" or not decoded_arg:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
                scope_ctx=scope_ctx,
            )
        raw = decoded_arg

    kind, sep, value = raw.partition(":")
    kind = kind.strip().lower()
    value = value.strip()
    if not sep or not kind or not value:
        return _reject_mobile_action(
            base_cfg,
            task_id=task_id,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
            scope_ctx=scope_ctx,
        )

    if kind == "view":
        target_view = value.lower()
        if target_view not in _ALL_MOBILE_SETTINGS_VIEWS:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
                scope_ctx=scope_ctx,
            )
        toast = _VIEW_TOAST_LABELS[target_view]
        status_note_for_view = ""
        if target_view == "pretool_diag":
            pt_diag = classify_pretool_status(
                base_cfg,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )
            if pt_diag["state"] == "needs_pc_fix":
                status_note_for_view = "尚未生效（需修复），需在电脑同步 Hook，影响所有项目"
            elif pt_diag["state"] == "saved_inactive":
                status_note_for_view = "尚未生效，需在电脑同步 Hook，影响所有项目"
            elif pt_diag["state"] == "active":
                status_note_for_view = "高危审批生效中，全局生效，影响所有项目"
            else:
                status_note_for_view = "高危审批已关闭，全局设置，影响所有项目"
            toast = clamp_text(status_note_for_view, MAX_DESC_CHARS)
        card = build_mobile_settings_card(
            base_cfg,
            view=target_view,
            task_id=task_id,
            status_note=status_note_for_view,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
            scope_ctx=scope_ctx,
        )
        return (card, toast, {})

    if kind == "recheck":
        if value.lower() != "pretool":
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
                scope_ctx=scope_ctx,
            )
        pt_now = classify_pretool_status(
            base_cfg,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
        )
        if pt_now["state"] == "active":
            recheck_view = "safety"
            recheck_toast = "重新检查通过：高危审批生效中（影响所有项目）"
        elif pt_now["state"] in ("saved_inactive", "needs_pc_fix"):
            recheck_view = "pretool_diag"
            recheck_toast = "重新检查：尚未生效，需在电脑同步 Hook，影响所有项目"
        else:
            recheck_view = "pretool_diag"
            recheck_toast = "重新检查：高危审批当前已关闭（影响所有项目）"
        recheck_toast = clamp_text(recheck_toast, MAX_DESC_CHARS)
        recheck_card = build_mobile_settings_card(
            base_cfg,
            view=recheck_view,
            task_id=task_id,
            status_note=recheck_toast,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
            scope_ctx=scope_ctx,
        )
        return (recheck_card, recheck_toast, {})

    cfg_rc_enabled = _as_bool(_get_setting(base_cfg, "remote_control_enabled"), default=True)
    rc_allowed = cfg_rc_enabled if remote_control_enabled is None else (bool(remote_control_enabled) and cfg_rc_enabled)
    if not rc_allowed:
        paused_card = build_mobile_settings_card(
            base_cfg,
            view="main",
            task_id=task_id,
            status_note=_REMOTE_PAUSED_TOAST,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
            scope_ctx=scope_ctx,
        )
        return (paused_card, _REMOTE_PAUSED_TOAST, {})

    updates: dict[str, Any] = {}
    toast = ""
    target_view = "main"
    touched_pretool = False

    if kind == "pmode":
        pm_scope, pm_sep, pm_val = value.partition(":")
        pm_scope = pm_scope.strip().lower()
        pm_val = pm_val.strip().lower()
        if (
            not pm_sep
            or pm_scope not in _PUSH_MODE_VALID_SCOPES
            or pm_val not in _PUSH_MODE_CYCLE_ORDER
        ):
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
                scope_ctx=scope_ctx,
            )
        target_view = "push"
        if pm_scope == "global":
            target_mode = "standard" if pm_val == "reset" else pm_val
            updates = dict(PUSH_MODE_PRESET_MOBILE_UPDATES[target_mode])
            toast = f"推送模式：{format_push_mode_label(target_mode)}"
        elif pm_scope == "group":
            if pm_val == "reset":
                updates = {"push_mode_group": ""}
                toast = "群聊推送模式：跟随全局"
            else:
                updates = {"push_mode_group": pm_val}
                toast = f"群聊推送模式：{format_push_mode_label(pm_val)}"
        else:
            ctx = scope_ctx if isinstance(scope_ctx, dict) else {}
            scope_zh_map = {
                "chat": "本会话",
                "project": "本项目",
                "bot": "本机器人",
                "conv": "本对话",
            }
            scope_zh = scope_zh_map[pm_scope]
            if pm_scope == "chat":
                raw_ident = str(ctx.get("chat_key") or ctx.get("chat_id") or "").strip()
                raw_bot = str(ctx.get("bot_id") or "").strip()
                ov_key = build_push_mode_override_key("chat", raw_ident, bot_id=raw_bot, cfg=base_cfg)
            elif pm_scope == "project":
                ov_key = build_push_mode_override_key("project", str(ctx.get("project_id") or "").strip())
            elif pm_scope == "bot":
                ov_key = build_push_mode_override_key("bot", str(ctx.get("bot_id") or "").strip())
            else:
                ov_key = build_push_mode_override_key("conv", str(ctx.get("conv_id") or "").strip())

            if not ov_key:
                missing_toast = f"缺少{scope_zh}上下文，无法设置"
                missing_card = build_mobile_settings_card(
                    base_cfg,
                    view="push",
                    task_id=task_id,
                    status_note=missing_toast,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                    scope_ctx=scope_ctx,
                )
                return (missing_card, missing_toast, {})

            raw_ov = base_cfg.get("push_mode_overrides")
            new_overrides = dict(raw_ov) if isinstance(raw_ov, dict) else {}
            if pm_val == "reset":
                new_overrides.pop(ov_key, None)
                toast = f"{scope_zh}推送模式：跟随默认"
            else:
                if ov_key not in new_overrides and len(new_overrides) >= MAX_PUSH_MODE_OVERRIDES:
                    cap_toast = f"覆盖项已达上限（{MAX_PUSH_MODE_OVERRIDES}）"
                    cap_card = build_mobile_settings_card(
                        base_cfg,
                        view="push",
                        task_id=task_id,
                        status_note=cap_toast,
                        now=now,
                        hook_status=hook_status,
                        hook_sync_error=hook_sync_error,
                        scope_ctx=scope_ctx,
                    )
                    return (cap_card, cap_toast, {})
                new_overrides[ov_key] = pm_val
                toast = f"{scope_zh}推送模式：{format_push_mode_label(pm_val)}"
            updates = {"push_mode_overrides": new_overrides}

    elif kind == "dnd":
        try:
            until_ts, toast = compute_dnd_until(value, now=now)
        except ValueError:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )
        updates = {"dnd_until_ts": until_ts}
        target_view = "dnd"

    elif kind == "model":
        if not _MOBILE_MODEL_ID_RE.fullmatch(value) or not is_valid_remote_model_id(value):
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )
        canonical_model = normalize_remote_model(value)
        updates = {"remote_model": canonical_model}
        toast = f"已切模型：{format_model_display(canonical_model, short=True)}"
        target_view = "model"

    elif kind == "cycle":
        spec = _CYCLE_SPECS.get(value.lower())
        if spec is None:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )
        config_key, options, labels, target_view = spec
        current_val = str(_get_setting(base_cfg, config_key) or options[0]).strip().lower()
        try:
            idx = options.index(current_val)
            next_val = options[(idx + 1) % len(options)]
        except ValueError:
            next_val = options[0]
        if config_key == "reply_digest_mode":
            updates = _digest_mode_updates(base_cfg, next_val)
        else:
            updates = {config_key: next_val}
        toast = labels[next_val]

    elif kind == "toggle":
        spec = _TOGGLE_SPECS.get(value.lower())
        if spec is None:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )
        config_key, zh_label, target_view = spec
        default_val = _MOBILE_SETTING_FALLBACK_DEFAULTS.get(config_key, False)
        current_val = _as_bool(_get_setting(base_cfg, config_key), default=bool(default_val))
        new_val = not current_val
        updates = {config_key: new_val}
        touched_pretool = config_key == "pretool_approval_enabled"
        toast = f"{zh_label}已{'开启' if new_val else '关闭'}"
        if touched_pretool:
            toast = _with_pretool_scope_note(toast)

    elif kind == "set":
        sub_alias, sub_sep, raw_target = value.partition(":")
        sub_alias = sub_alias.strip().lower()
        raw_target = raw_target.strip().lower()
        if not sub_sep or not sub_alias or not raw_target:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )

        toggle_spec = _TOGGLE_SPECS.get(sub_alias)
        cycle_spec = _CYCLE_SPECS.get(sub_alias) if toggle_spec is None else None
        if toggle_spec is not None:
            if raw_target in ("on", "1", "true"):
                desired = True
            elif raw_target in ("off", "0", "false"):
                desired = False
            else:
                return _reject_mobile_action(
                    base_cfg,
                    task_id=task_id,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                )
            config_key, zh_label, target_view = toggle_spec
            try:
                _assert_allowed_mobile_updates({config_key: desired})
            except (PermissionError, ValueError):
                return _reject_mobile_action(
                    base_cfg,
                    task_id=task_id,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                )
            default_val = _MOBILE_SETTING_FALLBACK_DEFAULTS.get(config_key, False)
            current_val = _as_bool(_get_setting(base_cfg, config_key), default=bool(default_val))
            touched_pretool = config_key == "pretool_approval_enabled"
            if current_val == desired:
                if touched_pretool and desired and (hook_status is not None or bool(hook_sync_error)):
                    pt_now = classify_pretool_status(
                        base_cfg, hook_status=hook_status, hook_sync_error=hook_sync_error
                    )
                    if pt_now["state"] != "active":
                        toast = _with_pretool_scope_note(pt_now["toast"])
                    else:
                        toast = f"{zh_label}已是开启（影响所有项目）"
                elif touched_pretool:
                    toast = f"{zh_label}已是{'开启' if desired else '关闭'}（影响所有项目）"
                else:
                    toast = f"{zh_label}已是{'开启' if desired else '关闭'}（已刷新）"
                refreshed_card = build_mobile_settings_card(
                    base_cfg,
                    view=target_view,
                    task_id=task_id,
                    status_note=toast,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                    scope_ctx=scope_ctx,
                )
                return (refreshed_card, toast, {})
            updates = {config_key: desired}
            toast = f"{zh_label}已{'开启' if desired else '关闭'}"
            if touched_pretool:
                toast = _with_pretool_scope_note(toast)

        elif cycle_spec is not None:
            config_key, options, labels, target_view = cycle_spec
            if raw_target not in options:
                return _reject_mobile_action(
                    base_cfg,
                    task_id=task_id,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                )
            try:
                _assert_allowed_mobile_updates({config_key: raw_target})
            except (PermissionError, ValueError):
                return _reject_mobile_action(
                    base_cfg,
                    task_id=task_id,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                )
            current_val = str(_get_setting(base_cfg, config_key) or options[0]).strip().lower()
            if current_val == raw_target:
                toast = clamp_text(f"{labels[raw_target]}（已刷新）", MAX_DESC_CHARS)
                refreshed_card = build_mobile_settings_card(
                    base_cfg,
                    view=target_view,
                    task_id=task_id,
                    status_note=toast,
                    now=now,
                    hook_status=hook_status,
                    hook_sync_error=hook_sync_error,
                )
                return (refreshed_card, toast, {})
            if config_key == "reply_digest_mode":
                updates = _digest_mode_updates(base_cfg, raw_target)
            else:
                updates = {config_key: raw_target}
            toast = labels[raw_target]

        else:
            return _reject_mobile_action(
                base_cfg,
                task_id=task_id,
                now=now,
                hook_status=hook_status,
                hook_sync_error=hook_sync_error,
            )

    else:
        return _reject_mobile_action(
            base_cfg,
            task_id=task_id,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
        )

    # Strict allowlist enforcement before ANY persistence call.
    try:
        _assert_allowed_mobile_updates(updates)
    except (PermissionError, ValueError):
        return _reject_mobile_action(
            base_cfg,
            task_id=task_id,
            now=now,
            hook_status=hook_status,
            hook_sync_error=hook_sync_error,
        )

    saver = update_config_fields if persist_fn is None else persist_fn
    persisted = saver(dict(updates))

    merged_cfg = dict(base_cfg)
    if isinstance(persisted, dict):
        merged_cfg.update(persisted)
    merged_cfg.update(updates)

    if touched_pretool and (hook_status is not None or bool(hook_sync_error)):
        pt_after = classify_pretool_status(
            merged_cfg, hook_status=hook_status, hook_sync_error=hook_sync_error
        )
        toast = _with_pretool_scope_note(pt_after["toast"])

    updated_card = build_mobile_settings_card(
        merged_cfg,
        view=target_view,
        task_id=task_id,
        status_note=toast,
        now=now,
        hook_status=hook_status,
        hook_sync_error=hook_sync_error,
        scope_ctx=scope_ctx,
    )
    return (updated_card, toast, updates)
