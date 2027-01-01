"""Schema-safe WeCom AI Bot template_card builders, action-key codec, and card updater.

Standard-library only module designed for WeCom AI Bot persistent WebSocket
(`aibot_send_msg`, `aibot_respond_msg`, `aibot_respond_update_msg`, and
`aibot_event_callback` / `template_card_event`).
"""
from __future__ import annotations

import inspect
import math
import os
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from net_utils import truncate_utf8_bytes as _truncate_utf8_bytes

CARD_KEY_PREFIX = "agy:"
MAX_BUTTONS = 6

MAX_TASK_ID_CHARS = 128
MAX_KEY_BYTES = 128
MAX_BUTTON_TEXT_CHARS = 10
MAX_TITLE_CHARS = 30
MAX_DESC_CHARS = 40
MAX_SUB_TITLE_CHARS = 112
MAX_HITEMS = 6
MAX_HITEM_KEY_CHARS = 5
MAX_HITEM_VALUE_CHARS = 26
MAX_REPLACE_TEXT_CHARS = 18
MAX_SOURCE_DESC_CHARS = 24
MAX_EMPHASIS_TITLE_CHARS = 14
MAX_EMPHASIS_DESC_CHARS = 22
MAX_QUOTE_TITLE_CHARS = 30
MAX_QUOTE_TEXT_CHARS = 240
MAX_QUOTE_LINES = 4

VALID_BUTTON_STYLES = (1, 2, 3, 4)
DEFAULT_SOURCE: dict[str, Any] = {"desc": "Antigravity 助手", "desc_color": 0}

_TASK_ID_DISALLOWED_RE = re.compile(r"[^A-Za-z0-9_@-]+")
_WHITESPACE_RE = re.compile(r"\s+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_CONTROL_CHAR_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_UNICODE_NL_RE = re.compile(r"(?:\r\n|\r|\x85|\u2028|\u2029)")
_HORIZ_WS_RE = re.compile(r"[ \t]+")
_ACTION_DISALLOWED_RE = re.compile(r"[\s:]+")
_REC_PREFIX_RE = re.compile(
    r"^\s*(?:[(（]\s*(?:recommended|推荐|首选)\s*[)）]|[\[【]\s*(?:recommended|推荐|首选)\s*[\]】])\s*",
    re.IGNORECASE,
)


def sanitize_task_id(raw: str) -> str:
    """Sanitize a task_id to WeCom's `[A-Za-z0-9_@-]` charset, non-empty, <= 128 chars."""
    cleaned = _TASK_ID_DISALLOWED_RE.sub("", str(raw or ""))
    if not cleaned:
        return make_task_id("card")
    return cleaned[:MAX_TASK_ID_CHARS]


def make_task_id(prefix: str = "card") -> str:
    """Generate a unique WeCom-compliant task_id (`agy_{prefix}_{uuid12}`)."""
    clean_prefix = _TASK_ID_DISALLOWED_RE.sub("", str(prefix or "").strip()).strip("_-")
    if not clean_prefix:
        clean_prefix = "card"
    # Reserve 17 chars for "agy_" (4) + "_" (1) + 12-char hex UUID suffix
    clean_prefix = clean_prefix[: MAX_TASK_ID_CHARS - 17]
    return f"agy_{clean_prefix}_{uuid.uuid4().hex[:12]}"


def clamp_text(text: str, max_chars: int) -> str:
    """Normalize whitespace/newlines cleanly and truncate with '…' when exceeding max_chars."""
    if max_chars <= 0:
        return ""
    raw = _CONTROL_CHAR_RE.sub(" ", str(text or ""))
    norm = _WHITESPACE_RE.sub(" ", raw).strip()
    if not norm or len(norm) <= max_chars:
        return norm
    if max_chars == 1:
        return "…"
    head = norm[: max_chars - 1].rstrip(" \u200d")
    if not head:
        head = norm[: max_chars - 1]
    return f"{head}…"


def clamp_button_text(text: str, max_chars: int = MAX_BUTTON_TEXT_CHARS) -> str:
    """Clamp a WeCom button label cleanly to <= 10 chars (or smaller max_chars)."""
    limit = min(int(max_chars), MAX_BUTTON_TEXT_CHARS) if int(max_chars) > 0 else 0
    return clamp_text(text, limit)


def encode_card_action(action: str, arg: str = "") -> str:
    """Encode `agy:{action}` or `agy:{action}:{arg}` safely within 128 UTF-8 bytes."""
    clean_action = _ACTION_DISALLOWED_RE.sub("_", str(action or "").strip()).strip("_")
    if not clean_action:
        clean_action = "noop"
    raw_arg = "" if arg is None else str(arg)
    clean_arg = _WHITESPACE_RE.sub(" ", _CONTROL_CHAR_RE.sub(" ", raw_arg)).strip()
    if not clean_arg:
        return _truncate_utf8_bytes(f"{CARD_KEY_PREFIX}{clean_action}", MAX_KEY_BYTES)
    prefix = f"{CARD_KEY_PREFIX}{clean_action}:"
    prefix_bytes = len(prefix.encode("utf-8"))
    if prefix_bytes >= MAX_KEY_BYTES:
        return _truncate_utf8_bytes(f"{CARD_KEY_PREFIX}{clean_action}", MAX_KEY_BYTES)
    trimmed_arg = _truncate_utf8_bytes(clean_arg, MAX_KEY_BYTES - prefix_bytes)
    if not trimmed_arg:
        return _truncate_utf8_bytes(f"{CARD_KEY_PREFIX}{clean_action}", MAX_KEY_BYTES)
    return f"{prefix}{trimmed_arg}"


def decode_card_action(event_key: str) -> tuple[str, str]:
    """Decode an `agy:` button event_key back into `(action, arg)`, or `("", "")`."""
    if not isinstance(event_key, str):
        return ("", "")
    key = event_key.strip()
    if not key.startswith(CARD_KEY_PREFIX):
        return ("", "")
    rest = key[len(CARD_KEY_PREFIX) :]
    if not rest:
        return ("", "")
    action, _sep, arg = rest.partition(":")
    action = action.strip()
    if not action:
        return ("", "")
    return (action, arg.strip())


def _normalize_style(style: Any, default: int = 2) -> int:
    try:
        val = int(style)
    except (TypeError, ValueError):
        return default
    return val if val in VALID_BUTTON_STYLES else default


def _normalize_horizontal_items(
    items: list[tuple[str, str]] | list[dict[str, Any]] | None,
) -> list[dict[str, str]]:
    if not items:
        return []
    result: list[dict[str, str]] = []
    for raw in items:
        if isinstance(raw, dict):
            k_raw = raw.get("keyname")
            v_raw = raw.get("value")
        elif isinstance(raw, (tuple, list)) and len(raw) >= 2:
            k_raw, v_raw = raw[0], raw[1]
        else:
            continue
        k = clamp_text(str(k_raw or ""), MAX_HITEM_KEY_CHARS)
        v = clamp_text(str(v_raw or ""), MAX_HITEM_VALUE_CHARS)
        if not k or not v:
            continue
        result.append({"keyname": k, "value": v})
        if len(result) >= MAX_HITEMS:
            break
    return result


def _normalize_buttons(buttons: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for btn in buttons:
        if not isinstance(btn, dict):
            continue
        if btn.get("key") is not None and str(btn.get("key")).strip():
            key = _truncate_utf8_bytes(str(btn["key"]).strip(), MAX_KEY_BYTES)
        elif btn.get("action") is not None:
            key = encode_card_action(str(btn.get("action") or ""), str(btn.get("arg") or ""))
        else:
            continue
        if not key or key in seen_keys:
            continue
        seen_keys.add(key)
        text = clamp_button_text(str(btn.get("text") or ""), MAX_BUTTON_TEXT_CHARS) or "操作"
        style = _normalize_style(btn.get("style"), default=2)
        normalized.append({"text": text, "style": style, "key": key})
        if len(normalized) >= MAX_BUTTONS:
            break
    if not normalized:
        raise ValueError("button_list must contain at least 1 valid button")
    return normalized


def _build_button_card(
    *,
    title: str,
    buttons: list[dict[str, Any]],
    desc: str = "",
    sub_title: str = "",
    horizontal_items: list[tuple[str, str]] | list[dict[str, Any]] | None = None,
    quote_area: dict[str, Any] | None = None,
    task_id: str = "",
    task_prefix: str = "card",
    source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a schema-safe WeCom `button_interaction` template_card dictionary."""
    tid = sanitize_task_id(task_id) if task_id else make_task_id(task_prefix)
    clean_title = clamp_text(title, MAX_TITLE_CHARS) or "Antigravity 助手"
    clean_desc = clamp_text(desc, MAX_DESC_CHARS)
    main_title: dict[str, str] = {"title": clean_title}
    if clean_desc:
        main_title["desc"] = clean_desc

    card: dict[str, Any] = {
        "card_type": "button_interaction",
        "task_id": tid,
        "source": dict(source) if isinstance(source, dict) and source else dict(DEFAULT_SOURCE),
        "main_title": main_title,
    }

    clean_sub = clamp_text(sub_title, MAX_SUB_TITLE_CHARS)
    if clean_sub:
        card["sub_title_text"] = clean_sub

    q_area = _normalize_quote_area(quote_area)
    if q_area:
        card["quote_area"] = q_area

    hlist = _normalize_horizontal_items(horizontal_items)
    if hlist:
        card["horizontal_content_list"] = hlist

    card["button_list"] = _normalize_buttons(buttons)
    return card


def _extract_item_name(item: dict[str, Any], *keys: str, fallback: str = "") -> str:
    if isinstance(item, dict):
        for k in keys:
            val = str(item.get(k) or "").strip()
            if val:
                return val
        path_val = str(item.get("path") or item.get("workspace_path") or "").strip()
        if path_val:
            return Path(path_val).name or path_val
    return fallback


# ---------------------------------------------------------------------------
# Concrete card builders
# ---------------------------------------------------------------------------


def _clamp_multiline_text(text: str, max_chars: int, max_lines: int = MAX_QUOTE_LINES) -> str:
    """Clean control chars and clamp multiline text cleanly within max_lines and max_chars."""
    if max_chars <= 0 or max_lines <= 0:
        return ""
    raw = _UNICODE_NL_RE.sub("\n", str(text or ""))
    raw = _CONTROL_CHAR_KEEP_NL_RE.sub(" ", raw)
    lines: list[str] = []
    for ln in raw.split("\n"):
        cleaned = _HORIZ_WS_RE.sub(" ", ln).strip()
        if cleaned:
            lines.append(cleaned)
    if not lines:
        return ""
    truncated_lines = len(lines) > max_lines
    lines = lines[:max_lines]
    joined = "\n".join(lines)
    if len(joined) > max_chars:
        if max_chars == 1:
            return "…"
        head = joined[: max_chars - 1].rstrip(" \n\u200d")
        if not head:
            head = joined[: max_chars - 1]
        return f"{head}…"
    if truncated_lines and not joined.endswith("…"):
        if len(joined) < max_chars:
            return f"{joined}…"
        if max_chars == 1:
            return "…"
        head = joined[: max_chars - 1].rstrip(" \n\u200d") or joined[: max_chars - 1]
        return f"{head}…"
    return joined


def _normalize_source(source: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(source, dict) or not source:
        return dict(DEFAULT_SOURCE)
    out: dict[str, Any] = {}
    icon_url = str(source.get("icon_url") or "").strip()
    if icon_url.startswith(("http://", "https://")) and not _WHITESPACE_RE.search(icon_url):
        out["icon_url"] = icon_url
    desc = clamp_text(str(source.get("desc") or ""), MAX_SOURCE_DESC_CHARS)
    if desc:
        out["desc"] = desc
    if "desc_color" in source:
        raw_color = source["desc_color"]
        if isinstance(raw_color, bool):
            color = 0
        else:
            try:
                color = int(raw_color)
            except (TypeError, ValueError):
                color = 0
        out["desc_color"] = color if color in (0, 1, 2, 3) else 0
    if "desc" not in out and "icon_url" not in out:
        return dict(DEFAULT_SOURCE)
    return out


def _normalize_quote_area(quote_area: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(quote_area, dict) or not quote_area:
        return None
    q_title = clamp_text(str(quote_area.get("title") or ""), MAX_QUOTE_TITLE_CHARS)
    q_text = _clamp_multiline_text(
        str(quote_area.get("quote_text") or ""),
        MAX_QUOTE_TEXT_CHARS,
        MAX_QUOTE_LINES,
    )
    if not q_title and not q_text:
        return None

    raw_type = quote_area.get("type", 0)
    if isinstance(raw_type, bool):
        q_type = 0
    else:
        try:
            q_type = int(raw_type)
        except (TypeError, ValueError):
            q_type = 0

    out: dict[str, Any] = {"type": 0}
    if q_type == 1:
        q_url = str(quote_area.get("url") or "").strip()
        if q_url.startswith(("http://", "https://")) and not _WHITESPACE_RE.search(q_url):
            out["type"] = 1
            out["url"] = q_url
    elif q_type == 2:
        q_appid = str(quote_area.get("appid") or "").strip()
        if q_appid and not _WHITESPACE_RE.search(q_appid):
            out["type"] = 2
            out["appid"] = q_appid
            q_pagepath = str(quote_area.get("pagepath") or "").strip()
            if q_pagepath:
                out["pagepath"] = q_pagepath

    if q_title:
        out["title"] = q_title
    if q_text:
        out["quote_text"] = q_text
    return out


def build_text_notice_card(
    title: str,
    desc: str = "",
    *,
    sub_title: str = "",
    emphasis_title: str = "",
    emphasis_desc: str = "",
    horizontal_items: list[tuple[str, str]] | list[dict[str, Any]] | None = None,
    quote_area: dict[str, Any] | None = None,
    source: dict[str, Any] | None = None,
    task_prefix: str = "notice",
    task_id: str = "",
) -> dict[str, Any]:
    """Build a schema-safe WeCom `text_notice` light notification template_card (zero buttons)."""
    tid = sanitize_task_id(task_id) if str(task_id or "").strip() else make_task_id(task_prefix)
    clean_title = clamp_text(title, MAX_TITLE_CHARS) or "Antigravity 助手"
    clean_desc = clamp_text(desc, MAX_DESC_CHARS)
    main_title: dict[str, str] = {"title": clean_title}
    if clean_desc:
        main_title["desc"] = clean_desc

    card: dict[str, Any] = {
        "card_type": "text_notice",
        "task_id": tid,
        "source": _normalize_source(source),
        "main_title": main_title,
    }

    clean_emph_title = clamp_text(emphasis_title, MAX_EMPHASIS_TITLE_CHARS)
    clean_emph_desc = clamp_text(emphasis_desc, MAX_EMPHASIS_DESC_CHARS)
    if clean_emph_title or clean_emph_desc:
        emph: dict[str, str] = {}
        if clean_emph_title:
            emph["title"] = clean_emph_title
        if clean_emph_desc:
            emph["desc"] = clean_emph_desc
        card["emphasis_content"] = emph

    norm_quote = _normalize_quote_area(quote_area)
    if norm_quote:
        card["quote_area"] = norm_quote

    clean_sub = clamp_text(sub_title, MAX_SUB_TITLE_CHARS)
    if clean_sub:
        card["sub_title_text"] = clean_sub

    hlist = _normalize_horizontal_items(horizontal_items)
    if hlist:
        card["horizontal_content_list"] = hlist

    # Explicit non-link action (type=0): light display without fabricating a jump URL.
    card["card_action"] = {"type": 0}
    return card


def build_project_bot_activation_card(project_name: str = "") -> dict[str, Any]:
    """Build a zero-button `text_notice` activation guidance card for newly opened project bots.

    Prevents premature button clicks before the user sends a first message (which trigger WeCom 846607).
    """
    pname = clamp_text(str(project_name or ""), 64)
    if pname:
        suffix = " 专属助手待激活"
        title = f"{clamp_text(pname, max(1, MAX_TITLE_CHARS - len(suffix)))}{suffix}"
        hitems: list[tuple[str, str]] = [
            ("绑定项目", pname),
            ("激活方式", "直接回复「状态」或「激活」"),
            ("激活效果", "自动弹出完整快捷操作面板"),
        ]
    else:
        title = "项目专属助手待激活"
        hitems = [
            ("激活方式", "直接回复「状态」或「激活」"),
            ("激活效果", "自动弹出完整快捷操作面板"),
        ]

    return build_text_notice_card(
        title=title,
        desc="首次使用请先发「状态」或「激活」启用本机器人",
        sub_title="首次使用请直接回复「状态」即可激活并打开快捷操作面板（发送「激活」同样生效）",
        emphasis_title="待激活",
        emphasis_desc="回复「状态」或「激活」",
        horizontal_items=hitems,
        task_prefix="activate",
    )


def build_welcome_card(
    project_name: str = "",
    *,
    needs_activation_hint: bool = False,
) -> dict[str, Any]:
    """Build the welcome quick-action card shown when entering chat."""
    pname = str(project_name or "").strip()
    if pname:
        desc = (
            "首次使用请先发「状态」激活 · 已锁定本项目"
            if needs_activation_hint
            else "已锁定本项目（不串台），直接打字、发语音或传图"
        )
        sub_title = (
            "💡 企微要求新机器人须先收到你发的 1 条消息（推荐发「状态」）才允许回复卡片与自动推送"
            if needs_activation_hint
            else ""
        )
        return _build_button_card(
            title=clamp_text(f"{pname} 专属助手", 26),
            desc=desc,
            sub_title=sub_title,
            buttons=[
                {"text": "本项目新开", "style": 1, "key": encode_card_action("cmd", "task")},
                {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
                {"text": "本项目对话", "style": 2, "key": encode_card_action("cmd", "list")},
                {"text": "查看文件", "style": 2, "key": encode_card_action("cmd", "files")},
                {"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")},
                {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
            ],
            task_prefix="welcome",
        )
    sub_title = (
        "💡 若点按钮无回复(846607)，请先发一句「状态」激活企微推送权限"
        if needs_activation_hint
        else ""
    )
    return _build_button_card(
        title="Antigravity 助手已就绪",
        desc="点击快捷操作，也可直接打字、发语音或传图",
        sub_title=sub_title,
        buttons=[
            {"text": "提任务", "style": 1, "key": encode_card_action("cmd", "task")},
            {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            {"text": "查看项目", "style": 2, "key": encode_card_action("cmd", "projects")},
            {"text": "最近对话", "style": 2, "key": encode_card_action("cmd", "list")},
            {"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")},
            {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
        ],
        task_prefix="welcome",
    )


def _format_hhmmss(ts: float | None) -> str:
    """Safely format a finite positive UNIX timestamp as `HH:MM:SS`, or `""`."""
    if ts is None or isinstance(ts, bool):
        return ""
    try:
        val = float(ts)
    except (TypeError, ValueError):
        return ""
    if not math.isfinite(val) or val < 86400.0 or val > 4102444800.0:
        return ""
    try:
        return datetime.fromtimestamp(val).strftime("%H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def _format_mmdd_hhmm(ts: float | None) -> str:
    """Safely format a finite positive UNIX timestamp as `MM-DD HH:MM`, or `""`."""
    if ts is None or isinstance(ts, bool):
        return ""
    try:
        val = float(ts)
    except (TypeError, ValueError):
        return ""
    if not math.isfinite(val) or val < 86400.0 or val > 4102444800.0:
        return ""
    try:
        return datetime.fromtimestamp(val).strftime("%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


def _format_cn_countdown(sec: int | float) -> str:
    """Format duration in seconds as Chinese countdown (`X 小时 Y 分` / `X 分 Y 秒` / `X 秒`)."""
    if isinstance(sec, bool):
        total = 0
    else:
        try:
            fval = float(sec)
            total = max(0, int(fval)) if math.isfinite(fval) else 0
        except (TypeError, ValueError):
            total = 0
    if total >= 3600:
        hours = total // 3600
        mins = (total % 3600) // 60
        return f"{hours} 小时 {mins} 分"
    if total >= 60:
        mins = total // 60
        rem_s = total % 60
        if rem_s == 0:
            return f"{mins} 分"
        return f"{mins} 分 {rem_s} 秒"
    return f"{total} 秒"


def _format_compact_countdown(sec: Any) -> str:
    """Format optional remaining seconds as compact badge (`45s` / `2m` / `1h`), or `""`."""
    if sec is None or isinstance(sec, bool):
        return ""
    try:
        fval = float(sec)
    except (TypeError, ValueError):
        return ""
    if not math.isfinite(fval) or fval < 0:
        return ""
    total = int(fval)
    if total >= 3600:
        return f"{total // 3600}h"
    if total >= 60:
        return f"{total // 60}m"
    return f"{total}s"


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return default


def build_home_status_card(
    *,
    project_name: str = "",
    conv_id: str = "",
    conv_title: str = "",
    running_count: int = 0,
    pending_count: int = 0,
    error_count: int = 0,
    bound_project_name: str = "",
    read_only: bool = False,
    privacy_mode: bool = False,
    needs_activation_hint: bool = False,
    task_id: str = "",
) -> dict[str, Any]:
    """Build the unified UX-1 home status & quick-entry card (6 buttons, 3x2)."""
    run_n = _safe_nonneg_int(running_count)
    pend_n = _safe_nonneg_int(pending_count)
    err_n = _safe_nonneg_int(error_count)
    clean_bound = str(bound_project_name or "").strip()
    clean_proj = str(project_name or "").strip() or clean_bound
    sid = str(conv_id or "").strip()[:8].lower()
    clean_ctitle = str(conv_title or "").strip()

    if clean_bound and not privacy_mode:
        title = clamp_text(f"🤖 {clean_bound} 助手", MAX_TITLE_CHARS)
    else:
        title = "🤖 Antigravity 助手"

    desc = f"🟢 运行中 {run_n}  🟠 待确认 {pend_n}  🔴 异常 {err_n}"

    hitems: list[tuple[str, str]] = [
        ("当前项目", "隐私模式" if privacy_mode else (clean_proj or "未选择项目")),
        (
            "当前对话",
            f"#{sid}" if (privacy_mode and sid) else (f"#{sid} {clean_ctitle}".strip() if sid else "未绑定"),
        ),
    ]
    if needs_activation_hint:
        hitems.append(("激活提示", "先发「状态」解锁推送"))

    if read_only:
        sub_title = "远控已暂停，当前仅支持只读查看与刷新；恢复后可继续派发任务"
    elif needs_activation_hint:
        sub_title = "首次使用请先发「状态」解锁推送；下一条普通消息将发往当前对话"
    else:
        sub_title = "下一条普通消息将发往当前对话；点击下方按钮快速处理"

    pend_style = 3 if (pend_n > 0 and err_n > 0) else (1 if pend_n > 0 else 2)
    pend_text = clamp_button_text(f"待我处理 {pend_n}" if pend_n > 0 else "待我处理")

    if read_only:
        buttons: list[dict[str, Any]] = [
            {"text": "刷新状态", "style": 1, "key": encode_card_action("cmd", "status")},
            {"text": pend_text, "style": pend_style, "key": encode_card_action("cmd", "pending")},
            {"text": "查看进度", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            {"text": "后台任务", "style": 2, "key": encode_card_action("cmd", "bgtasks")},
            {"text": "更多设置", "style": 2, "key": encode_card_action("cmd", "settings")},
            {"text": "使用说明", "style": 2, "key": encode_card_action("cmd", "help")},
        ]
    else:
        buttons = [
            {
                "text": "本项目新开" if clean_bound else "提任务",
                "style": 1,
                "key": encode_card_action("cmd", "task"),
            },
            {"text": pend_text, "style": pend_style, "key": encode_card_action("cmd", "pending")},
            {"text": "查看进度", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            {"text": "切换对话", "style": 2, "key": encode_card_action("cmd", "switch_menu")},
            {"text": "文件中心", "style": 2, "key": encode_card_action("cmd", "files")},
            {"text": "更多设置", "style": 2, "key": encode_card_action("cmd", "settings")},
        ]

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="home",
        source={"desc": "Antigravity 助手", "desc_color": 0},
    )


def build_pending_actions_card(
    items: list[dict[str, Any]],
    *,
    project_name: str = "",
    read_only: bool = False,
    privacy_mode: bool = False,
    page: int = 1,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a paginated UX-1 pending-actions inbox card (approvals, choices, unconfirmed deliveries)."""
    item_list = [it for it in (items or []) if isinstance(it, dict)]
    pname = str(project_name or "").strip()

    if not item_list:
        return _build_button_card(
            title="✅ 暂无待我处理事项",
            desc="所有审批、选择与投递均已处理",
            sub_title="远控已暂停，当前仅支持只读查看与刷新" if read_only else "",
            buttons=[
                {"text": "刷新待办", "style": 1, "key": encode_card_action("cmd", "pending")},
                {"text": "查看进度", "style": 2, "key": encode_card_action("cmd", "dashboard")},
                {"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")},
            ],
            task_id=task_id,
            task_prefix="pend",
        )

    def _kind_meta(it: dict[str, Any]) -> tuple[str, str, str]:
        k = str(it.get("kind") or it.get("type") or "").strip().lower()
        if k in ("approval", "apv"):
            return ("🛡", "审批", "高危审批")
        if k == "ask":
            return ("❓", "提问", "Agent提问")
        if k in ("choice", "waiting", "waiting_choice", "desktop_waiting"):
            return ("💬", "选择", "等你选择")
        if k in ("unconfirmed", "delivery", "undelivered", "unread"):
            return ("📬", "未确认", "待核对投递")
        if k == "route":
            return ("🔀", "路由", "确认目标")
        if k == "media":
            return ("📎", "附件", "暂存附件")
        custom_short = clamp_text(str(it.get("short_label") or it.get("label") or "待办"), 3) or "待办"
        return ("🟠", custom_short, str(it.get("full_label") or "待处理").strip() or "待处理")

    def _format_pend_hitem(idx: int, it: dict[str, Any]) -> tuple[str, str]:
        icon, _short_lbl, full_lbl = _kind_meta(it)
        item_priv = bool(privacy_mode) or bool(it.get("privacy_mode"))
        rem_tag = _format_compact_countdown(it.get("remaining_sec"))
        rem_suffix = f" 剩{rem_tag}" if rem_tag else ""
        cid = str(it.get("conv_id") or it.get("conversation_id") or "").strip()
        sid = cid[:8].lower() if cid else ""
        if item_priv:
            sid_part = f" #{sid}" if sid else ""
            return (f"待办{idx}", f"{icon} {full_lbl}{sid_part}{rem_suffix}")
        ws = str(it.get("workspace") or it.get("project_name") or "").strip()
        summary = str(
            it.get("title")
            or it.get("summary")
            or it.get("question")
            or it.get("category")
            or full_lbl
        ).strip()
        prefix = f"{ws}·" if (ws and ws != pname) else ""
        return (f"待办{idx}", f"{icon} {prefix}{summary}{rem_suffix}")

    def _format_pend_btn(idx: int, it: dict[str, Any]) -> str:
        icon, short_lbl, _full_lbl = _kind_meta(it)
        item_priv = bool(privacy_mode) or bool(it.get("privacy_mode"))
        if not item_priv:
            explicit = str(it.get("button_text") or "").strip()
            if explicit:
                return clamp_button_text(explicit)
        rem_tag = _format_compact_countdown(it.get("remaining_sec"))
        with_icon = f"{idx}.{icon}{short_lbl}{rem_tag}"
        if len(with_icon) <= MAX_BUTTON_TEXT_CHARS:
            return with_icon
        plain = f"{idx}.{short_lbl}{rem_tag}"
        return clamp_button_text(plain)

    base_title = (
        f"{clamp_text(pname, 12)} · 待我处理 ({len(item_list)})"
        if (pname and not privacy_mode)
        else f"🟠 待我处理 ({len(item_list)})"
    )
    desc = f"共 {len(item_list)} 项待确认 · 按剩余时间排序"

    if read_only:
        ro_entries, cur_page, total_pages = _paginate_items(
            item_list,
            page=page,
            max_buttons=MAX_HITEMS,
            reserved_buttons=0,
        )
        hitems_ro = [_format_pend_hitem(idx, it) for idx, it in ro_entries[:MAX_HITEMS]]
        buttons_ro: list[dict[str, Any]] = []
        if cur_page > 1:
            buttons_ro.append(
                {
                    "text": "◀ 上一页",
                    "style": 2,
                    "key": encode_card_action("pending_page", str(cur_page - 1)),
                }
            )
        if cur_page < total_pages:
            buttons_ro.append(
                {
                    "text": f"下一页 {cur_page + 1}/{total_pages}",
                    "style": 2,
                    "key": encode_card_action("pending_page", str(cur_page + 1)),
                }
            )
        buttons_ro.append({"text": "刷新待办", "style": 1, "key": encode_card_action("cmd", "pending")})
        buttons_ro.append({"text": "查看进度", "style": 2, "key": encode_card_action("cmd", "dashboard")})
        buttons_ro.append({"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")})
        if total_pages > 1:
            page_suffix = f" ({cur_page}/{total_pages})"
            title_ro = f"{clamp_text(base_title, max(1, MAX_TITLE_CHARS - len(page_suffix)))}{page_suffix}"
        else:
            title_ro = clamp_text(base_title, MAX_TITLE_CHARS)
        return _build_button_card(
            title=title_ro,
            desc=desc,
            sub_title="远控已暂停，当前仅支持只读查看与刷新",
            horizontal_items=hitems_ro,
            buttons=buttons_ro,
            task_id=task_id,
            task_prefix="pend",
        )

    page_entries, cur_page, total_pages = _paginate_items(
        item_list,
        page=page,
        max_buttons=MAX_BUTTONS,
        reserved_buttons=2,
    )

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    for pos_in_page, (idx, it) in enumerate(page_entries):
        item_key = str(it.get("item_key") or it.get("key") or it.get("id") or idx).strip()
        buttons.append(
            {
                "text": _format_pend_btn(idx, it),
                "style": 1 if (cur_page == 1 and pos_in_page == 0) else 2,
                "key": encode_card_action("pend_open", item_key),
            }
        )
        hitems.append(_format_pend_hitem(idx, it))

    if cur_page > 1:
        buttons.append(
            {
                "text": "◀ 上一页",
                "style": 2,
                "key": encode_card_action("pending_page", str(cur_page - 1)),
            }
        )
    if cur_page < total_pages:
        buttons.append(
            {
                "text": f"下一页 {cur_page + 1}/{total_pages}",
                "style": 2,
                "key": encode_card_action("pending_page", str(cur_page + 1)),
            }
        )
    buttons.append({"text": "刷新", "style": 2, "key": encode_card_action("cmd", "pending")})
    buttons.append({"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")})

    if total_pages > 1:
        page_suffix = f" ({cur_page}/{total_pages})"
        title = f"{clamp_text(base_title, max(1, MAX_TITLE_CHARS - len(page_suffix)))}{page_suffix}"
    else:
        title = clamp_text(base_title, MAX_TITLE_CHARS)

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title="点击下方按钮直接打开对应处理卡片，点「刷新」获取最新待办",
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="pend",
    )


def build_background_tasks_card(
    items: list[dict[str, Any]],
    *,
    foreground_banner: str = "",
    read_only: bool = False,
    privacy_mode: bool = False,
    page: int = 1,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a paginated UX-2 background tasks card keeping foreground conversation unchanged."""
    item_list = [it for it in (items or []) if isinstance(it, dict)]
    sub_title = str(foreground_banner or "").strip() or "查看后台结果不会改变当前前台目标"

    if not item_list:
        return _build_button_card(
            title="📋 暂无后台任务",
            desc="当前没有挂入后台运行的任务",
            sub_title=sub_title,
            buttons=[
                {"text": "刷新后台", "style": 1, "key": encode_card_action("cmd", "bgtasks")},
                {"text": "查看进度", "style": 2, "key": encode_card_action("cmd", "dashboard")},
                {"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")},
            ],
            task_id=task_id,
            task_prefix="bgtask",
        )

    def _status_badge(it: dict[str, Any]) -> str:
        raw_state = str(it.get("run_state") or "").strip().upper()
        raw_status = str(it.get("status") or it.get("state") or "").strip().lower()
        if (
            it.get("error")
            or raw_state in ("RUN_STATE_ERROR", "RUN_STATE_FAILED")
            or raw_status in ("error", "failed", "fail", "异常", "失败")
        ):
            return "🔴异常"
        if (
            raw_state == "RUN_STATE_WAITING_FOR_USER"
            or raw_status in ("waiting", "pending", "approval", "ask", "待确认", "等待确认", "待处理")
        ):
            return "🟠待确认"
        if (
            raw_state in ("RUN_STATE_IDLE", "RUN_STATE_COMPLETED", "RUN_STATE_DONE")
            or raw_status in ("done", "completed", "idle", "finished", "已完成", "完成")
        ):
            return "✅已完成"
        return "🟢运行中"

    def _bg_tag(idx: int, it: dict[str, Any]) -> str:
        raw = str(it.get("bg_id") or it.get("slot") or "").strip()
        if raw:
            if raw.startswith("#"):
                return clamp_text(raw, MAX_HITEM_KEY_CHARS)
            if raw.upper().startswith("B"):
                return clamp_text(f"#{raw.upper()}", MAX_HITEM_KEY_CHARS)
            return clamp_text(f"#B{raw}", MAX_HITEM_KEY_CHARS)
        return f"#B{idx}"

    def _sid_btn_text(prefix: str, sid: str, fallback: str) -> str:
        if not sid:
            return clamp_button_text(fallback)
        spaced = f"{prefix} #{sid}"
        if len(spaced) <= MAX_BUTTON_TEXT_CHARS:
            return spaced
        tight = f"{prefix}#{sid}"
        return clamp_button_text(tight)

    run_cnt = wait_cnt = done_cnt = err_cnt = 0
    for it in item_list:
        badge = _status_badge(it)
        if badge == "🔴异常":
            err_cnt += 1
        elif badge == "🟠待确认":
            wait_cnt += 1
        elif badge == "✅已完成":
            done_cnt += 1
        else:
            run_cnt += 1

    chips: list[str] = []
    if run_cnt:
        chips.append(f"🟢{run_cnt}")
    if wait_cnt:
        chips.append(f"🟠{wait_cnt}")
    if done_cnt:
        chips.append(f"✅{done_cnt}")
    if err_cnt:
        chips.append(f"🔴{err_cnt}")
    desc = f"共 {len(item_list)} 项 · {' '.join(chips)}" if chips else f"共 {len(item_list)} 项后台任务"

    page_entries, cur_page, total_pages = _paginate_items(
        item_list,
        page=page,
        max_buttons=MAX_BUTTONS,
        reserved_buttons=2,
    )

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    dual_buttons = (not read_only) and total_pages == 1 and len(page_entries) <= 2

    for pos_in_page, (idx, it) in enumerate(page_entries):
        tag = _bg_tag(idx, it)
        badge = _status_badge(it)
        cid = str(it.get("conv_id") or it.get("conversation_id") or it.get("id") or "").strip()
        sid = cid[:8].lower() if cid else ""
        item_priv = bool(privacy_mode) or bool(it.get("privacy_mode"))

        if item_priv:
            hval = f"{badge} · #{sid}" if sid else f"{badge} · 隐私任务"
        else:
            ws = str(it.get("project_name") or it.get("workspace") or it.get("workspace_name") or "").strip()
            ctitle = str(it.get("title") or it.get("conv_title") or it.get("conversation_title") or it.get("summary") or "").strip()
            label = f"{ws}·{ctitle}" if (ws and ctitle) else (ctitle or ws or (f"#{sid}" if sid else "后台任务"))
            hval = f"{badge} {label}"
        hitems.append((tag, hval))

        if sid:
            want_use = (not read_only) and str(it.get("action") or "").strip().lower() == "use"
            if want_use:
                buttons.append(
                    {
                        "text": _sid_btn_text("切", sid, f"切 {tag}"),
                        "style": 1 if (cur_page == 1 and pos_in_page == 0) else 2,
                        "key": encode_card_action("conv_use", sid),
                    }
                )
            else:
                buttons.append(
                    {
                        "text": _sid_btn_text("看", sid, f"看 {tag}"),
                        "style": 1 if (cur_page == 1 and pos_in_page == 0) else 2,
                        "key": encode_card_action("conv_prog", sid),
                    }
                )
                if dual_buttons:
                    buttons.append(
                        {
                            "text": _sid_btn_text("切", sid, f"切 {tag}"),
                            "style": 2,
                            "key": encode_card_action("conv_use", sid),
                        }
                    )

    if cur_page > 1:
        buttons.append(
            {
                "text": "◀ 上一页",
                "style": 2,
                "key": encode_card_action("bgtasks_page", str(cur_page - 1)),
            }
        )
    if cur_page < total_pages:
        buttons.append(
            {
                "text": f"下一页 {cur_page + 1}/{total_pages}",
                "style": 2,
                "key": encode_card_action("bgtasks_page", str(cur_page + 1)),
            }
        )
    buttons.append({"text": "刷新", "style": 2, "key": encode_card_action("cmd", "bgtasks")})
    buttons.append({"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")})

    base_title = f"📋 后台任务 ({len(item_list)})"
    if total_pages > 1:
        page_suffix = f" ({cur_page}/{total_pages})"
        title = f"{clamp_text(base_title, max(1, MAX_TITLE_CHARS - len(page_suffix)))}{page_suffix}"
    else:
        title = clamp_text(base_title, MAX_TITLE_CHARS)

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="bgtask",
    )


def build_task_progress_card(
    *,
    title: str = "",
    project_name: str = "",
    conv_id: str = "",
    elapsed_text: str = "",
    checklist_items: list[dict[str, str]] | tuple[dict[str, str], ...] = (),
    run_state: str = "RUN_STATE_RUNNING",
    target_token: str = "",
    is_backgrounded: bool = False,
    read_only: bool = False,
    privacy_mode: bool = False,
    include_refresh: bool = False,
    can_stop: bool = True,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a UX-4 live task progress card with quote_area checklist and control buttons."""
    st = str(run_state or "RUN_STATE_RUNNING").strip().upper()
    is_completed = st in ("RUN_STATE_IDLE", "IDLE", "RUN_STATE_COMPLETED", "RUN_STATE_DONE", "DONE", "COMPLETED")
    is_waiting = st in ("RUN_STATE_WAITING_FOR_USER", "WAITING", "PENDING", "DESKTOP_WAITING")
    is_error = st in ("RUN_STATE_ERROR", "RUN_STATE_FAILED", "ERROR", "FAILED")
    is_finished = is_completed or is_error

    if is_completed:
        icon, priv_title, default_title = "✅", "✅ 任务已完成", "任务已完成"
    elif is_waiting:
        icon, priv_title, default_title = "🟠", "🟠 任务等待确认", "任务等待确认"
    elif is_error:
        icon, priv_title, default_title = "⚠️", "⚠️ 任务异常", "任务异常"
    else:
        icon, priv_title, default_title = "🟢", "🟢 任务执行中", "任务执行中"

    sid = str(conv_id or "").strip()[:8].lower()
    proj = str(project_name or "").strip()
    clean_elapsed = clamp_text(str(elapsed_text or "").strip(), 16)
    elapsed_disp = (
        (clean_elapsed if clean_elapsed.startswith("已运行") else f"已运行 {clean_elapsed}")
        if clean_elapsed
        else ""
    )

    if privacy_mode:
        if (not is_finished) and (not is_waiting) and elapsed_disp:
            card_title = clamp_text(f"{priv_title} · {elapsed_disp}", MAX_TITLE_CHARS)
        else:
            card_title = priv_title
        card_desc = f"会话 #{sid}" if sid else "隐私保护模式"
    else:
        raw_title = str(title or "").strip()
        if (not is_finished) and (not is_waiting):
            if raw_title:
                with_elapsed = f"{icon} {raw_title} · {elapsed_disp}" if elapsed_disp else ""
                if with_elapsed and len(with_elapsed) <= MAX_TITLE_CHARS:
                    card_title = with_elapsed
                else:
                    clean_title = clamp_text(raw_title, MAX_TITLE_CHARS - 2)
                    card_title = clamp_text(f"{icon} {clean_title}", MAX_TITLE_CHARS)
            else:
                card_title = (
                    clamp_text(f"{priv_title} · {elapsed_disp}", MAX_TITLE_CHARS)
                    if elapsed_disp
                    else priv_title
                )
        else:
            clean_title = clamp_text(raw_title or default_title, MAX_TITLE_CHARS - 2)
            card_title = clamp_text(f"{icon} {clean_title}", MAX_TITLE_CHARS)
        if proj and sid:
            proj_budget = max(4, MAX_DESC_CHARS - len(sid) - 6)
            card_desc = f"📁 {clamp_text(proj, proj_budget)} · #{sid}"
        elif proj:
            card_desc = clamp_text(f"📁 {proj}", MAX_DESC_CHARS)
        elif sid:
            card_desc = f"会话 #{sid}"
        else:
            card_desc = ""

    lines: list[str] = []
    for idx, raw_item in enumerate(checklist_items or (), 1):
        if len(lines) >= MAX_QUOTE_LINES:
            break
        if isinstance(raw_item, dict):
            raw_st = str(raw_item.get("status") or raw_item.get("state") or "").strip().lower()
            raw_lbl = str(
                raw_item.get("label")
                or raw_item.get("text")
                or raw_item.get("title")
                or raw_item.get("name")
                or ""
            ).strip()
        else:
            raw_st = ""
            raw_lbl = str(raw_item or "").strip()
        if not raw_lbl and not raw_st:
            continue
        if raw_st in ("done", "completed", "ok", "pass", "✅"):
            mark = "✅"
        elif raw_st in ("running", "active", "in_progress", "current", "doing", "🔵"):
            mark = "🔵"
        elif raw_st in ("error", "failed", "fail", "🔴"):
            mark = "🔴"
        else:
            mark = "⬜"
        if privacy_mode:
            lines.append(f"{mark} 步骤 {idx}")
        else:
            lines.append(f"{mark} {clamp_text(raw_lbl or f'步骤 {idx}', 52)}")

    quote_area: dict[str, Any] | None = None
    if lines or clean_elapsed:
        q_title = f"进度清单 · {clean_elapsed}" if clean_elapsed else "进度清单"
        if lines:
            q_text = "\n".join(lines[:MAX_QUOTE_LINES])
        elif privacy_mode:
            q_text = (
                "✅ 隐私模式已隐藏步骤详情"
                if is_completed
                else ("⚠️ 隐私模式已隐藏步骤详情" if is_error else "🔵 隐私模式已隐藏步骤详情")
            )
        elif is_completed:
            q_text = "✅ 任务已结束"
        elif is_error:
            q_text = "⚠️ 任务已异常结束"
        else:
            q_text = "🔵 任务推进中…"
        quote_area = {
            "type": 0,
            "title": q_title,
            "quote_text": q_text,
        }

    clean_tok = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(target_token or ""))).strip()
    tok = clean_tok or sid or "current"

    hitems: list[tuple[str, str]] | None = None
    if is_finished:
        if read_only:
            buttons: list[dict[str, Any]] = [
                {
                    "text": "对话记录",
                    "style": 1,
                    "key": encode_card_action("conv_detail", sid) if sid else encode_card_action("task_detail", tok),
                },
            ]
            if sid:
                buttons.append({"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)})
            buttons.append({"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")})
        else:
            buttons = [
                {
                    "text": "对话记录",
                    "style": 1,
                    "key": encode_card_action("conv_detail", sid) if sid else encode_card_action("task_detail", tok),
                },
            ]
            if sid:
                buttons.append({"text": "展开全文", "style": 2, "key": encode_card_action("conv_full", sid)})
                buttons.append({"text": clamp_button_text("📁相关文件"), "style": 2, "key": encode_card_action("conv_fsend", sid)})
            if is_backgrounded:
                buttons.append({"text": "取消后台", "style": 2, "key": encode_card_action("conv_fg", sid or tok)})
            elif len(buttons) < 4:
                buttons.append({"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")})
    elif read_only:
        buttons = [
            {
                "text": "刷新进度",
                "style": 1,
                "key": encode_card_action("conv_prog", sid) if sid else encode_card_action("cmd", "running"),
            },
            {"text": "查看详情", "style": 2, "key": encode_card_action("task_detail", tok)},
            {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
        ]
    else:
        buttons = [
            {
                "text": "查看详情",
                "style": 1,
                "key": encode_card_action("conv_detail", sid) if sid else encode_card_action("task_detail", tok),
            },
            (
                {"text": "取消后台", "style": 2, "key": encode_card_action("conv_fg", sid or tok)}
                if is_backgrounded
                else {"text": "后台运行", "style": 2, "key": encode_card_action("task_bg", tok)}
            ),
        ]
        if can_stop:
            buttons.append({"text": "停止任务", "style": 3, "key": encode_card_action("task_stop", tok)})
        else:
            hitems = [("停止方式", "桌面端任务请在电脑窗口停止")]
        if include_refresh or not can_stop:
            buttons.append(
                {
                    "text": "刷新进度",
                    "style": 2,
                    "key": encode_card_action("conv_prog", sid) if sid else encode_card_action("cmd", "running"),
                }
            )

    return _build_button_card(
        title=card_title,
        desc=card_desc,
        horizontal_items=hitems,
        quote_area=quote_area,
        buttons=buttons,
        task_id=task_id,
        task_prefix="tprog",
    )


def _is_media_item_image(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    if bool(item.get("is_image")):
        return True
    kind = str(item.get("kind") or item.get("type") or item.get("media_type") or "").strip().lower()
    if kind in ("image", "img", "photo", "picture"):
        return True
    fname = _extract_item_name(item, "name", "filename", fallback="")
    if fname:
        return Path(fname).suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
    return False


def _options_visible_in_rendered_text(detected_options: list[str], rendered_text: str) -> bool:
    """Return True only when every detected option is actually visible in `rendered_text`."""
    if not detected_options:
        return True
    raw_text = str(rendered_text or "")
    if not raw_text.strip():
        return False
    try:
        import plan1_smart_push as _p1

        checker = getattr(_p1, "options_visible_in_text", None)
        if callable(checker):
            try:
                params = list(inspect.signature(checker).parameters.values())
            except (TypeError, ValueError):
                params = []
            if params and "opt" in params[0].name.lower():
                return bool(checker(detected_options, raw_text))
            return bool(checker(raw_text, detected_options))
    except Exception:
        pass

    norm_rendered = _WHITESPACE_RE.sub(" ", re.sub(r"[*_`~]+", "", raw_text)).strip().lower()
    if not norm_rendered:
        return False
    for opt in detected_options:
        clean_opt = _WHITESPACE_RE.sub(" ", re.sub(r"[*_`~]+", "", str(opt or ""))).strip().lower()
        if not clean_opt:
            continue
        if clean_opt in norm_rendered:
            continue
        probe_len = min(len(clean_opt), 12)
        if probe_len >= 4 and clean_opt[:probe_len] in norm_rendered:
            continue
        return False
    return True


def build_route_confirm_card(
    reason: str,
    prompt: str,
    candidates: list[dict[str, Any]],
    active_proj_name: str = "",
    *,
    privacy_mode: bool = False,
) -> dict[str, Any]:
    """Build a 1-tap routing confirmation card with up to 4 candidates + New + Cancel."""
    r_code = str(reason or "").strip()
    proj_hint = "" if privacy_mode else clamp_text(active_proj_name, 14)

    if r_code == "deleted_bound":
        title = "原默认对话已删除"
        desc = f"原绑定：{proj_hint}，请重选目标" if proj_hint else "请重新选择要发往的对话"
    elif r_code == "deleted_quoted":
        title = "引用的对话已删除"
        desc = "原上下文不可续接，请选择目标或新开"
    elif r_code == "multi_quoted":
        title = "引用了多任务汇总"
        desc = "已保留你的要求，请选择目标对话"
    elif r_code == "slot_conflict":
        title = "编号存在多个候选"
        desc = "已保留你的要求，请确认发送目标"
    elif r_code == "media_target_conflict":
        title = "多个暂存图片目标"
        desc = "已保留你的说明，请选择要附带的对话"
    elif r_code == "interleaved_push":
        title = "请确认消息发送目标"
        desc = f"期间有新推送（原：{proj_hint}）" if proj_hint else "期间有其他对话推送，请确认目标"
    elif r_code == "stale_binding":
        title = "默认绑定较久未操作"
        desc = f"请确认目标（原：{proj_hint}）" if proj_hint else "有其他活跃对话，请确认发送目标"
    elif r_code and any(ord(ch) > 127 for ch in r_code):
        title = "请确认消息发送目标"
        desc = "请选择要发往的目标对话" if privacy_mode else r_code
    else:
        title = "请确认消息发送目标"
        desc = f"当前项目：{proj_hint}，请选择目标对话" if proj_hint else "当前未固定默认对话，请选择目标"

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    for idx, cand in enumerate((candidates or [])[:4], 1):
        if privacy_mode:
            raw_cid = (
                str(
                    cand.get("id")
                    or cand.get("conv_id")
                    or cand.get("conversation_id")
                    or ""
                ).strip()
                if isinstance(cand, dict)
                else ""
            )
            sid = raw_cid[:8].lower()
            btn_lbl = f"{idx}.#{sid[:6]}" if sid else f"{idx}.隐私会话"
            detail = f"隐私会话 #{sid}" if sid else f"隐私会话 {idx}"
        else:
            proj_short = _extract_item_name(cand, "project_name", "name", "title", fallback=f"对话{idx}")
            cand_title = _extract_item_name(cand, "title", "conversation_title", fallback="")
            btn_lbl = f"{idx}.{proj_short}"
            detail = f"{proj_short} · {cand_title}" if cand_title and cand_title != proj_short else proj_short
        buttons.append(
            {
                "text": clamp_button_text(btn_lbl),
                "style": 1 if idx == 1 else 2,
                "key": encode_card_action("route", str(idx)),
            }
        )
        hitems.append((f"候选{idx}", detail))

    buttons.append({"text": "新开对话", "style": 2, "key": encode_card_action("route", "new")})
    buttons.append({"text": "取消", "style": 3, "key": encode_card_action("route", "cancel")})

    if privacy_mode:
        sub_title = "隐私保护模式（已保留你的输入）"
    else:
        prompt_preview = clamp_text(prompt, 96)
        sub_title = f"待发指令：{prompt_preview}" if prompt_preview else ""

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_prefix="route",
    )


def _paginate_items(
    items: list[Any],
    page: int = 1,
    *,
    max_buttons: int = MAX_BUTTONS,
    reserved_buttons: int = 1,
) -> tuple[list[tuple[int, Any]], int, int]:
    """Slice items into card pages respecting WeCom's button budget.

    Returns `(page_entries, current_page, total_pages)` where `page_entries`
    contains `(1_based_index, item)` pairs.
    """
    all_items = list(items or [])
    if not all_items:
        return ([], 1, 1)

    single_cap = max(1, int(max_buttons) - int(reserved_buttons))
    if len(all_items) <= single_cap:
        return ([(i, it) for i, it in enumerate(all_items, 1)], 1, 1)

    first_cap = max(1, single_cap - 1)  # room for Next + reserved
    last_cap = max(1, single_cap - 1)   # room for Prev + reserved
    mid_cap = max(1, single_cap - 2)    # room for Prev + Next + reserved

    pages: list[list[tuple[int, Any]]] = []
    pos = 0
    total = len(all_items)

    end_first = min(total, pos + first_cap)
    pages.append([(i, all_items[i - 1]) for i in range(pos + 1, end_first + 1)])
    pos = end_first

    while total - pos > last_cap:
        end_mid = min(total, pos + mid_cap)
        pages.append([(i, all_items[i - 1]) for i in range(pos + 1, end_mid + 1)])
        pos = end_mid

    if pos < total:
        pages.append([(i, all_items[i - 1]) for i in range(pos + 1, total + 1)])

    try:
        req_page = int(page)
    except (TypeError, ValueError):
        req_page = 1
    cur_page = max(1, min(req_page, len(pages)))
    return (pages[cur_page - 1], cur_page, len(pages))


def build_project_task_picker_card(
    projects: list[dict[str, Any]],
    pending_prompt: str = "",
    header: str = "",
    *,
    model_short: str = "",
    page: int = 1,
    task_id: str = "",
    include_task_form: bool = False,
) -> dict[str, Any]:
    """Build a self-contained, paginated project picker card for starting a new task."""
    proj_list = list(projects or [])
    show_task_form = bool(include_task_form)
    page_entries, cur_page, total_pages = _paginate_items(
        proj_list,
        page=page,
        max_buttons=MAX_BUTTONS,
        reserved_buttons=2 if show_task_form else 1,
    )

    base_title = str(header or "").strip() or "选择项目新建任务"
    if total_pages > 1:
        page_suffix = f" ({cur_page}/{total_pages})"
        title = f"{clamp_text(base_title, max(1, MAX_TITLE_CHARS - len(page_suffix)))}{page_suffix}"
    else:
        title = clamp_text(base_title, MAX_TITLE_CHARS)

    clean_model = clamp_text(model_short, 14)
    if not proj_list:
        desc = "暂未检测到可用项目"
    elif total_pages > 1:
        desc = (
            f"共 {len(proj_list)} 个项目 · 模型 {clean_model}"
            if clean_model
            else f"共 {len(proj_list)} 个项目，点击选择或翻页"
        )
    else:
        desc = (
            f"共 {len(proj_list)} 个项目 · 模型 {clean_model}"
            if clean_model
            else "点击项目立即新建独立对话"
        )

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    for idx, proj in page_entries:
        pname = _extract_item_name(proj, "project_name", "name", "project_id", fallback=f"项目{idx}")
        buttons.append(
            {
                "text": clamp_button_text(f"{idx}.{pname}"),
                "style": 1 if idx == 1 else 2,
                "key": encode_card_action("ptask", str(idx)),
            }
        )
        hitems.append((f"项目{idx}", pname))

    if cur_page > 1:
        buttons.append(
            {
                "text": "◀ 上一页",
                "style": 2,
                "key": encode_card_action("ptask_page", str(cur_page - 1)),
            }
        )
    if cur_page < total_pages:
        buttons.append(
            {
                "text": f"下一页 {cur_page + 1}/{total_pages}",
                "style": 2,
                "key": encode_card_action("ptask_page", str(cur_page + 1)),
            }
        )

    if show_task_form:
        buttons.append(
            {
                "text": clamp_button_text("⚙️任务表单"),
                "style": 2,
                "key": encode_card_action("cmd", "task_form"),
            }
        )

    buttons.append({"text": "取消", "style": 3, "key": encode_card_action("ptask", "cancel")})

    prompt_preview = clamp_text(pending_prompt, 96)
    if prompt_preview:
        sub_title = f"待提任务：{prompt_preview}"
    elif proj_list:
        sub_title = "点选项目，或直接回复「编号 任务内容」（如：1 跑单测）一步新建"
    else:
        sub_title = ""

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="ptask",
    )


def build_projects_list_card(
    projects: list[dict[str, Any]],
    *,
    page: int = 1,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a self-contained, paginated project list card."""
    proj_list = list(projects or [])
    page_entries, cur_page, total_pages = _paginate_items(
        proj_list,
        page=page,
        max_buttons=MAX_BUTTONS,
        reserved_buttons=1,
    )

    title = f"切换项目与对话 ({cur_page}/{total_pages})" if total_pages > 1 else "切换项目与对话"
    if not proj_list:
        desc = "暂无已检测项目，可点击新建任务"
    elif total_pages > 1:
        desc = f"共 {len(proj_list)} 个项目 · 点击展开或翻页"
    else:
        desc = f"共 {len(proj_list)} 个项目，点击快速展开对话"

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    for idx, proj in page_entries:
        pname = _extract_item_name(proj, "project_name", "name", "project_id", fallback=f"项目{idx}")
        latest_title = _extract_item_name(proj, "title", "conversation_title", fallback="")
        run_prefix = ""
        if isinstance(proj, dict):
            if proj.get("running"):
                run_prefix = "⏳"
            elif proj.get("waiting"):
                run_prefix = "⏸️"
        buttons.append(
            {
                "text": clamp_button_text(f"{idx}.{pname}"),
                "style": 2,
                "key": encode_card_action("proj", str(idx)),
            }
        )
        base_val = f"{run_prefix}{pname}"
        val = f"{base_val} · {latest_title}" if latest_title and latest_title != pname else base_val
        hitems.append((f"项目{idx}", val))

    if cur_page > 1:
        buttons.append(
            {
                "text": "◀ 上一页",
                "style": 2,
                "key": encode_card_action("proj_page", str(cur_page - 1)),
            }
        )
    if cur_page < total_pages:
        buttons.append(
            {
                "text": f"下一页 {cur_page + 1}/{total_pages}",
                "style": 2,
                "key": encode_card_action("proj_page", str(cur_page + 1)),
            }
        )

    buttons.append({"text": "新建任务", "style": 1, "key": encode_card_action("cmd", "task")})

    sub_title = "也可直接回复「编号」看对话，或「编号 新对话 要求」直达" if proj_list else ""

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="projects",
    )


def build_files_list_card(
    files: list[dict[str, Any]],
    title: str = "一键回传文件",
    *,
    back_conv_id: str = "",
    include_back: bool = False,
    allow_multi_select: bool = False,
    allow_project_browse: bool = False,
) -> dict[str, Any]:
    """Build a compact file-send card with up to 6 buttons (reserving slots for multi-select/project browse/back)."""
    file_list = list(files or [])
    buttons: list[dict[str, Any]] = []
    show_multi_select = bool(allow_multi_select) and len(file_list) >= 2
    show_project_browse = bool(allow_project_browse) and bool(file_list)
    reserved = (
        (1 if include_back else 0)
        + (1 if show_multi_select else 0)
        + (1 if show_project_browse else 0)
    )
    file_cap = max(1, MAX_BUTTONS - reserved)
    sid = str(back_conv_id or "").strip()[:8].lower()

    for idx, item in enumerate(file_list[:file_cap], 1):
        fname = _extract_item_name(item, "name", "filename", fallback=f"文件{idx}")
        file_arg = f"{idx}:{sid}" if sid else str(idx)
        buttons.append(
            {
                "text": clamp_button_text(f"{idx}.{fname}"),
                "style": 1 if idx == 1 else 2,
                "key": encode_card_action("file", file_arg),
            }
        )

    if not buttons:
        if allow_project_browse:
            buttons.append(
                {
                    "text": clamp_button_text("📁项目目录"),
                    "style": 1,
                    "key": encode_card_action("conv_pfiles", sid) if sid else encode_card_action("cmd", "proj_files"),
                }
            )
            desc = "对话暂未识别到文件，可点下方浏览项目目录"
        else:
            desc = "暂未识别到可回传文件"
        buttons.append({"text": "刷新文件", "style": 2, "key": encode_card_action("cmd", "files")})
    elif len(file_list) > file_cap:
        desc = f"展示前 {file_cap} 个（共 {len(file_list)} 个，也可回复编号）"
    else:
        desc = f"共 {len(file_list)} 个文件，点击即可回传到企业微信"

    if show_multi_select:
        buttons.append(
            {
                "text": clamp_button_text("☑️多选批量发"),
                "style": 2,
                "key": encode_card_action("cmd", "vfiles"),
            }
        )

    if show_project_browse:
        buttons.append(
            {
                "text": clamp_button_text("📁发项目文件"),
                "style": 2,
                "key": (
                    encode_card_action("conv_pfiles_send", sid)
                    if sid
                    else encode_card_action("cmd", "proj_send_files")
                ),
            }
        )

    if include_back:
        if sid:
            buttons.append({"text": "← 返回对话", "style": 2, "key": encode_card_action("conv_detail", sid)})
        else:
            buttons.append({"text": "← 返回项目", "style": 2, "key": encode_card_action("cmd", "projects")})

    return _build_button_card(
        title=title or "一键回传文件",
        desc=desc,
        buttons=buttons,
        task_prefix="files",
    )


def _norm_file_path_key(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    return os.path.normcase(os.path.normpath(s))


def build_file_browser_card(
    entries: list[dict[str, Any]],
    *,
    source_mode: str = "conv",
    conv_id: str = "",
    project_name: str = "",
    conv_title: str = "",
    subdir: str = "",
    selected_paths: list[str] | set[str] | None = None,
    page: int = 1,
    can_switch_mode: bool = True,
    allow_vote_card: bool = False,
    auto_switched_note: str = "",
    task_id: str = "",
    purpose: str = "pick",
    view_rev: int = 1,
    allow_purpose_switch: bool = True,
) -> dict[str, Any]:
    """Build an in-place paginated file browser card (`purpose="pick"` or `"send"`).

    Supports both conversation-related files (`source_mode="conv"`) and project directory
    browsing with subdirectory drill-down (`source_mode="proj"`), keeping total buttons
    strictly within WeCom's `MAX_BUTTONS = 6` limit.

    - `purpose="pick"`: multi-toggle selector for attaching `@文件` context or sending.
    - `purpose="send"`: 1-tap direct-send browser where tapping a file sends it straight to WeCom,
      with in-place directory drill-down, optional `☑️多选发我` batch checkbox card, and in-place
      switch to `📎选引用` (`purpose="pick"`).
    """
    mode = "proj" if str(source_mode or "").strip().lower() == "proj" else "conv"
    eff_purpose = "send" if str(purpose or "").strip().lower() == "send" else "pick"
    try:
        rev = max(1, int(view_rev or 1))
    except (TypeError, ValueError):
        rev = 1
    sid = str(conv_id or "").strip()[:8].lower()
    clean_subdir = str(subdir or "").strip().strip("/\\")
    pname = str(project_name or "").strip()
    ctitle = str(conv_title or "").strip()
    all_entries = [e for e in (entries or []) if isinstance(e, dict)]
    has_any_file = any(str(e.get("kind") or "file").lower() != "dir" for e in all_entries)

    sel_keys: list[str] = []
    sel_set: set[str] = set()
    sel_names: list[str] = []
    if eff_purpose == "pick":
        for raw_p in selected_paths or []:
            k = _norm_file_path_key(raw_p)
            if k and k not in sel_set:
                sel_set.add(k)
                sel_keys.append(k)
                sel_names.append(Path(str(raw_p)).name or str(raw_p))
    sel_count = len(sel_keys)

    has_up = mode == "proj" and bool(clean_subdir)
    if eff_purpose == "send":
        has_action_slot = bool(allow_vote_card) and has_any_file
    else:
        has_action_slot = (sel_count > 0) or (bool(allow_vote_card) and has_any_file)
    has_nav_slot = has_up or bool(can_switch_mode)
    has_purpose_slot = (
        bool(allow_purpose_switch)
        and bool(all_entries)
        and (eff_purpose == "send" or sel_count == 0)
    )
    end_controls = (
        (1 if has_action_slot else 0)
        + (1 if has_nav_slot else 0)
        + (1 if has_purpose_slot else 0)
    )

    if end_controls <= 2 or not all_entries:
        page_entries, cur_page, total_pages = _paginate_items(
            all_entries,
            page=page,
            max_buttons=MAX_BUTTONS,
            reserved_buttons=end_controls,
        )
    else:
        # 3 controls (action + nav + purpose switch) fit on single/first/last pages;
        # middle pages omit the purpose switch so they keep 2 items per page.
        single_cap = max(1, MAX_BUTTONS - end_controls)
        first_cap = max(1, MAX_BUTTONS - 1 - end_controls)
        last_cap = max(1, MAX_BUTTONS - 1 - end_controls)
        mid_cap = max(1, MAX_BUTTONS - 2 - 2)
        total_items = len(all_entries)
        if total_items <= single_cap:
            pages_list = [[(i, all_entries[i - 1]) for i in range(1, total_items + 1)]]
        else:
            pages_list = []
            pos = 0
            end_first = min(total_items, pos + first_cap)
            pages_list.append([(i, all_entries[i - 1]) for i in range(pos + 1, end_first + 1)])
            pos = end_first
            while total_items - pos > last_cap:
                end_mid = min(total_items, pos + mid_cap)
                pages_list.append([(i, all_entries[i - 1]) for i in range(pos + 1, end_mid + 1)])
                pos = end_mid
            if pos < total_items:
                pages_list.append([(i, all_entries[i - 1]) for i in range(pos + 1, total_items + 1)])
        try:
            req_page = int(page)
        except (TypeError, ValueError):
            req_page = 1
        total_pages = len(pages_list)
        cur_page = max(1, min(req_page, total_pages))
        page_entries = pages_list[cur_page - 1]

    show_purpose_btn = has_purpose_slot and (
        end_controls <= 2 or cur_page == 1 or cur_page == total_pages
    )

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []

    if eff_purpose == "pick" and sel_count > 0:
        preview = ", ".join(sel_names[:2])
        if sel_count > 2:
            preview = f"{preview} 等{sel_count}个"
        hitems.append((f"已选{sel_count}", preview))

    first_send_file_highlighted = False
    for idx, item in page_entries:
        is_dir = str(item.get("kind") or "file").lower() == "dir"
        fname = _extract_item_name(item, "name", "filename", fallback=f"项{idx}")
        size_text = str(item.get("size_text") or "").strip()
        src_tag = str(item.get("source") or "").strip()
        if is_dir:
            buttons.append(
                {
                    "text": clamp_button_text(f"📁{fname}/"),
                    "style": 2,
                    "key": encode_card_action("fbr", f"dir:{idx}"),
                }
            )
            hitems.append((f"目录{idx}", f"📁 {fname}/"))
        elif eff_purpose == "send":
            send_arg = f"{idx}:{rev}:{sid}" if sid else f"{idx}:{rev}"
            btn_style = 1 if not first_send_file_highlighted else 2
            first_send_file_highlighted = True
            buttons.append(
                {
                    "text": clamp_button_text(f"📤{idx}.{fname}"),
                    "style": btn_style,
                    "key": encode_card_action("fbr_send", send_arg),
                }
            )
            detail_parts = [p for p in (size_text, "产物" if src_tag == "对话产物" else "") if p]
            val = f"📄 {fname} ({'·'.join(detail_parts)})" if detail_parts else f"📄 {fname}"
            hitems.append((f"文件{idx}", val))
        else:
            is_sel = _norm_file_path_key(item.get("path")) in sel_set
            mark = "☑" if is_sel else "☐"
            buttons.append(
                {
                    "text": clamp_button_text(f"{mark}{idx}.{fname}"),
                    "style": 1 if is_sel else 2,
                    "key": encode_card_action("fbr", f"tog:{idx}"),
                }
            )
            detail_parts = [p for p in (size_text, "产物" if src_tag == "对话产物" else "") if p]
            val = f"{mark} {fname} ({'·'.join(detail_parts)})" if detail_parts else f"{mark} {fname}"
            hitems.append((f"文件{idx}", val))

    if cur_page > 1:
        buttons.append(
            {
                "text": "◀上一页",
                "style": 2,
                "key": encode_card_action("fbr", f"page:{cur_page - 1}"),
            }
        )
    if cur_page < total_pages:
        buttons.append(
            {
                "text": clamp_button_text(f"下页{cur_page + 1}/{total_pages}"),
                "style": 2,
                "key": encode_card_action("fbr", f"page:{cur_page + 1}"),
            }
        )

    if eff_purpose == "send":
        if allow_vote_card and has_any_file:
            buttons.append(
                {
                    "text": clamp_button_text("☑️多选发我"),
                    "style": 1 if not first_send_file_highlighted else 2,
                    "key": encode_card_action("fbr_open", f"vsend:{sid}" if sid else "vsend"),
                }
            )
    else:
        if sel_count > 0:
            buttons.append(
                {
                    "text": clamp_button_text(f"确认已选({sel_count})"),
                    "style": 1,
                    "key": encode_card_action("fbr_open", f"done:{sid}" if sid else "done"),
                }
            )
        elif allow_vote_card and has_any_file:
            buttons.append(
                {
                    "text": clamp_button_text("☑️多选卡"),
                    "style": 1,
                    "key": encode_card_action("fbr_open", f"vote:{sid}" if sid else "vote"),
                }
            )

    if show_purpose_btn:
        if eff_purpose == "send":
            buttons.append(
                {
                    "text": clamp_button_text("📎选引用"),
                    "style": 2,
                    "key": encode_card_action("fbr", "purpose:pick"),
                }
            )
        else:
            buttons.append(
                {
                    "text": clamp_button_text("📤直发模式"),
                    "style": 2,
                    "key": encode_card_action("fbr", "purpose:send"),
                }
            )

    if has_up:
        buttons.append(
            {
                "text": "⬆上级目录",
                "style": 2,
                "key": encode_card_action("fbr", "up"),
            }
        )
    elif can_switch_mode:
        if mode == "conv":
            buttons.append(
                {
                    "text": clamp_button_text("📁项目目录"),
                    "style": 2,
                    "key": encode_card_action("fbr", "mode:proj"),
                }
            )
        else:
            buttons.append(
                {
                    "text": clamp_button_text("💬对话文件"),
                    "style": 2,
                    "key": encode_card_action("fbr", "mode:conv"),
                }
            )

    # Opportunistic helpful controls when spare button slots remain (< MAX_BUTTONS)
    if eff_purpose == "pick" and sel_count > 0 and len(buttons) < MAX_BUTTONS:
        buttons.append(
            {
                "text": clamp_button_text(f"📤发给我({sel_count})"),
                "style": 2,
                "key": encode_card_action("fbr_open", f"send:{sid}" if sid else "send"),
            }
        )
    if eff_purpose == "pick" and sel_count > 0 and allow_vote_card and has_any_file and len(buttons) < MAX_BUTTONS:
        buttons.append(
            {
                "text": clamp_button_text("☑️多选卡"),
                "style": 2,
                "key": encode_card_action("fbr_open", f"vote:{sid}" if sid else "vote"),
            }
        )
    if has_up and can_switch_mode and len(buttons) < MAX_BUTTONS:
        buttons.append(
            {
                "text": clamp_button_text("💬对话文件"),
                "style": 2,
                "key": encode_card_action("fbr", "mode:conv"),
            }
        )
    if not all_entries:
        if len(buttons) < MAX_BUTTONS:
            buttons.append(
                {
                    "text": "刷新列表",
                    "style": 2,
                    "key": encode_card_action("fbr", "refresh"),
                }
            )
        if sid and len(buttons) < MAX_BUTTONS:
            buttons.append(
                {
                    "text": "← 返回对话",
                    "style": 2,
                    "key": encode_card_action("conv_detail", sid),
                }
            )
    elif eff_purpose == "send" and sid and len(buttons) < MAX_BUTTONS:
        buttons.append(
            {
                "text": "← 返回对话",
                "style": 2,
                "key": encode_card_action("conv_detail", sid),
            }
        )

    page_suffix = f" ({cur_page}/{total_pages})" if total_pages > 1 else ""
    if eff_purpose == "send":
        if mode == "proj":
            loc_label = f"/{clean_subdir}" if clean_subdir else (pname or "项目目录")
            prefix_lbl = "发项目文件·"
            loc_budget = max(4, MAX_TITLE_CHARS - len(prefix_lbl) - len(page_suffix))
            title = f"{prefix_lbl}{clamp_text(loc_label, loc_budget)}{page_suffix}"
        else:
            title = f"发对话文件{page_suffix}"
    elif mode == "proj":
        loc_label = f"/{clean_subdir}" if clean_subdir else (pname or "项目目录")
        loc_budget = max(4, MAX_TITLE_CHARS - len("项目文件·") - len(page_suffix))
        title = f"项目文件·{clamp_text(loc_label, loc_budget)}{page_suffix}"
    else:
        title = f"对话相关文件{page_suffix}"

    note_clean = str(auto_switched_note or "").strip()
    if eff_purpose == "send":
        if note_clean:
            desc = note_clean
        elif not all_entries:
            desc = "当前暂无可发送文件，可切换来源或返回"
        else:
            desc = f"共 {len(all_entries)} 项 · 点击文件直接发给你，点目录进入"
    elif sel_count > 0:
        desc = f"已选 {sel_count} 个 · 点文件增减、直接发我或点「确认已选」"
    elif note_clean:
        desc = note_clean
    elif not all_entries:
        desc = "当前暂无可选文件，可切换来源或返回"
    else:
        desc = f"共 {len(all_entries)} 项 · 点击勾选文件或切换目录"

    ctx_parts: list[str] = []
    if pname:
        ctx_parts.append(f"📁{pname}")
    if ctitle:
        ctx_parts.append(ctitle)
    if sid:
        ctx_parts.append(f"#{sid}")
    ctx_head = " · ".join(ctx_parts)
    if eff_purpose == "send":
        if allow_purpose_switch:
            sub_title = (
                f"{ctx_head} · 点文件直接发企微，点「选引用」可挂上下文"
                if ctx_head
                else "点击文件直接发到企业微信，点「选引用」可勾选为上下文"
            )
        else:
            sub_title = (
                f"{ctx_head} · 点击文件直接发到企微，多文件点「多选发我」"
                if ctx_head
                else "点击文件直接发到企业微信，点目录进入子目录"
            )
    else:
        sub_title = (
            f"{ctx_head} · 选定后可设为 @文件 上下文或直接发到企微"
            if ctx_head
            else "选定相关文件后，可设为对话上下文（@文件）或回传到企微"
        )

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems[:MAX_HITEMS],
        buttons=buttons[:MAX_BUTTONS],
        task_id=task_id,
        task_prefix="fbr",
    )


def build_file_selection_action_card(
    selected_files: list[dict[str, Any]],
    *,
    conv_id: str = "",
    project_name: str = "",
    conv_title: str = "",
    staged_as_context: bool = False,
    task_id: str = "",
) -> dict[str, Any]:
    """Build the post-selection action card to attach files as `@文件` context and/or send to WeCom."""
    files = [f for f in (selected_files or []) if isinstance(f, dict)]
    sid = str(conv_id or "").strip()[:8].lower()
    pname = str(project_name or "").strip()
    ctitle = str(conv_title or "").strip()
    count = len(files)

    hitems: list[tuple[str, str]] = []
    max_list = MAX_HITEMS if count <= MAX_HITEMS else (MAX_HITEMS - 1)
    for idx, item in enumerate(files[:max_list], 1):
        fname = _extract_item_name(item, "rel_path", "name", "filename", fallback=f"文件{idx}")
        size_text = str(item.get("size_text") or "").strip()
        val = f"{fname} ({size_text})" if size_text else fname
        hitems.append((f"文件{idx}", val))
    if count > max_list:
        hitems.append(("更多", f"其余 {count - max_list} 个已选文件"))

    def _fsel_key(verb: str) -> str:
        return encode_card_action("fsel", f"{verb}:{sid}" if sid else verb)

    if staged_as_context:
        title = f"已挂载 {count} 个参考文件"
        desc = "直接发消息即自动附带这些文件，也可立即分析或回传"
        buttons = [
            {"text": clamp_button_text("🔍立即分析"), "style": 1, "key": _fsel_key("analyze")},
            {"text": clamp_button_text("📤回传企微"), "style": 2, "key": _fsel_key("send")},
            {"text": clamp_button_text("调整已选"), "style": 2, "key": _fsel_key("more")},
            {"text": clamp_button_text("清空引用"), "style": 3, "key": _fsel_key("clear")},
        ]
    else:
        title = f"已选 {count} 个相关文件"
        desc = "请选择用途：设为对话上下文，或回传到企微"
        buttons = [
            {"text": clamp_button_text("📎设为上下文"), "style": 1, "key": _fsel_key("ctx")},
            {"text": clamp_button_text("📤回传企微"), "style": 2, "key": _fsel_key("send")},
            {"text": clamp_button_text("🔍立即分析"), "style": 2, "key": _fsel_key("analyze")},
            {"text": clamp_button_text("继续选文件"), "style": 2, "key": _fsel_key("more")},
            {"text": clamp_button_text("清空已选"), "style": 3, "key": _fsel_key("clear")},
        ]

    ctx_parts: list[str] = []
    if pname:
        ctx_parts.append(f"📁{pname}")
    if ctitle:
        ctx_parts.append(ctitle)
    if sid:
        ctx_parts.append(f"#{sid}")
    sub_parts = ["目标：" + " · ".join(ctx_parts)] if ctx_parts else []
    if count > 5:
        sub_parts.append("回传企微单次最多发前 5 个")
    sub_title = " · ".join(sub_parts)

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="fsel",
    )


def build_file_confirm_card(
    filename: str,
    size_text: str,
    full_path: str,
    *,
    req_id: str = "",
    is_group: bool = False,
    target_label: str = "",
    project_label: str = "",
    conv_id: str = "",
    privacy_mode: bool = False,
    allow_reselect: bool = False,
) -> dict[str, Any]:
    """Build a confirmation card before sending an out-of-workspace, large, or group-visible file."""
    clean_size = clamp_text(size_text, MAX_HITEM_VALUE_CHARS) or "未知大小"
    rid = str(req_id or "").strip()
    yes_arg = f"yes:{rid}" if rid else "yes"
    no_arg = f"no:{rid}" if rid else "no"
    sid = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(conv_id or ""))).strip()[:8].lower()

    if is_group:
        clean_target = clamp_text(target_label, MAX_TITLE_CHARS - 6)
        title = f"即将发到「{clean_target}」" if clean_target else "即将发到群聊"
        desc = "全群可见 · 隐私已隐藏，请私聊核对" if privacy_mode else "全群可见 · 请确认后再发送"
        clean_proj = clamp_text(project_label, 16)
        hitems: list[tuple[str, str]] = []
        if clean_proj or sid:
            if privacy_mode:
                src_val = f"#{sid}" if sid else "当前会话"
            else:
                src_val = f"{clean_proj} #{sid}".strip() if sid else clean_proj
            hitems.append(("来源会话", src_val))
        hitems.append(
            (
                "文件名称",
                "隐私模式已隐藏" if privacy_mode else (clamp_text(filename, MAX_HITEM_VALUE_CHARS) or "待发送文件"),
            )
        )
        hitems.append(("文件大小", clean_size))

        buttons: list[dict[str, Any]] = [
            {"text": "确认发到群", "style": 1, "key": encode_card_action("fconfirm", yes_arg)},
        ]
        if allow_reselect:
            buttons.append(
                {
                    "text": "重新选",
                    "style": 2,
                    "key": encode_card_action("conv_files", sid) if sid else encode_card_action("cmd", "files"),
                }
            )
        buttons.append({"text": "取消", "style": 2, "key": encode_card_action("fconfirm", no_arg)})
        return _build_button_card(
            title=title,
            desc=desc,
            horizontal_items=hitems,
            buttons=buttons,
            task_prefix="fconfirm",
        )

    if privacy_mode:
        clean_name = "隐私模式已隐藏"
        sub_title = "隐私模式已隐藏完整路径"
    else:
        clean_name = clamp_text(filename, MAX_DESC_CHARS) or "待发送文件"
        clean_path = clamp_text(full_path, 102)
        sub_title = f"完整路径：{clean_path}" if clean_path else ""
    hitems = [
        ("文件名", clean_name),
        ("大小", clean_size),
    ]
    if rid:
        hitems.append(("请求ID", rid))
    return _build_button_card(
        title="确认回传文件",
        desc=clean_name,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=[
            {"text": "确认发送", "style": 1, "key": encode_card_action("fconfirm", yes_arg)},
            {"text": "取消发送", "style": 3, "key": encode_card_action("fconfirm", no_arg)},
        ],
        task_prefix="fconfirm",
    )


def build_manual_retry_card(
    reason: str,
    prompt_preview: str = "",
    *,
    req_id: str = "",
    privacy_mode: bool = False,
) -> dict[str, Any]:
    """Build a fallback/retry card when desktop dispatch fails or times out."""
    if privacy_mode:
        clean_reason = "任务派发未完成，请选择重试方式"
        sub_title = ""
    else:
        clean_reason = clamp_text(reason, MAX_DESC_CHARS) or "请选择重试或切换执行方式"
        clean_preview = clamp_text(prompt_preview, 96)
        sub_title = f"原指令：{clean_preview}" if clean_preview else ""
    rid = str(req_id or "").strip()
    hitems = [("请求ID", rid)] if rid else None
    desktop_arg = f"desktop:{rid}" if rid else "desktop"
    cli_arg = f"cli:{rid}" if rid else "cli"
    return _build_button_card(
        title="任务派发未完成",
        desc=clean_reason,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=[
            {"text": "重试桌面", "style": 1, "key": encode_card_action("retry", desktop_arg)},
            {"text": "改用CLI", "style": 2, "key": encode_card_action("retry", cli_arg)},
            {"text": "查看项目", "style": 2, "key": encode_card_action("cmd", "projects")},
        ],
        task_prefix="retry",
    )


def build_undelivered_card(
    count: int,
    latest_summary: str = "",
    *,
    privacy_mode: bool = False,
    snapshot_token: str = "",
) -> dict[str, Any]:
    """Build an offline/undelivered queue recovery card."""
    try:
        n = max(0, int(count))
    except (TypeError, ValueError):
        n = 0
    if privacy_mode:
        sub_title = "隐私模式已隐藏摘要，仅操作当前会话暂存记录"
    else:
        clean_summary = clamp_text(latest_summary, 96)
        sub_title = f"最新摘要：{clean_summary}" if clean_summary else ""
    clean_tok = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(snapshot_token or ""))).strip()
    all_arg = f"all:{clean_tok}" if clean_tok else "all"
    clear_arg = f"clear:{clean_tok}" if clean_tok else "clear"
    return _build_button_card(
        title=f"有 {n} 条未读推送",
        desc="离线期间暂存了当前会话推送记录，可一键补发",
        sub_title=sub_title,
        buttons=[
            {"text": "补发全部", "style": 1, "key": encode_card_action("unread", all_arg)},
            {"text": "清空未读", "style": 3, "key": encode_card_action("unread", clear_arg)},
        ],
        task_prefix="unread",
    )


def _classify_delivery_chunk_state(raw_state: Any) -> str:
    st = str(raw_state or "").strip().lower()
    if st in ("confirmed", "sent", "ok", "delivered", "done", "acked"):
        return "confirmed"
    if st in ("unconfirmed", "sent_unconfirmed", "unknown", "uncertain", "maybe_sent"):
        return "unconfirmed"
    return "unsent"


def build_task_result_delivery_card(
    item_id: str,
    *,
    total_chunks: int,
    confirmed_chunks: int = 0,
    unsent_chunks: int = 0,
    unconfirmed_chunks: int = 0,
    chunk_states: list[str] | tuple[str, ...] = (),
    chunk_indices: list[int] | tuple[int, ...] = (),
    conv_id: str = "",
    project_name: str = "",
    summary: str = "",
    privacy_mode: bool = False,
    verify_mode: bool = False,
    rerun_req_id: str = "",
    task_id: str = "",
) -> dict[str, Any]:
    """Build a delivery-recovery or delivery-verification card for a completed task's chunks."""
    clean_id = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(item_id or ""))).strip() or "item"
    clean_rerun = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(rerun_req_id or ""))).strip()
    sid = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(conv_id or ""))).strip()[:8].lower()

    norm_states = [_classify_delivery_chunk_state(s) for s in (chunk_states or ())]
    raw_idx_list: list[int] = []
    for raw_i in (chunk_indices or ()):
        try:
            raw_idx_list.append(int(raw_i))
        except (TypeError, ValueError):
            continue
    zero_based = bool(raw_idx_list) and any(i == 0 for i in raw_idx_list)
    seg_pairs: list[tuple[int, str]] = []
    for pos, st in enumerate(norm_states):
        if pos < len(raw_idx_list):
            seg_no = raw_idx_list[pos] + 1 if zero_based else max(1, raw_idx_list[pos])
        else:
            seg_no = pos + 1
        seg_pairs.append((seg_no, st))

    try:
        total = max(1, int(total_chunks))
    except (TypeError, ValueError):
        total = max(1, len(seg_pairs))
    try:
        confirmed = max(0, int(confirmed_chunks))
    except (TypeError, ValueError):
        confirmed = 0
    try:
        unsent = max(0, int(unsent_chunks))
    except (TypeError, ValueError):
        unsent = 0
    try:
        unconfirmed = max(0, int(unconfirmed_chunks))
    except (TypeError, ValueError):
        unconfirmed = 0

    if seg_pairs and confirmed == 0 and unsent == 0 and unconfirmed == 0:
        confirmed = sum(1 for _, st in seg_pairs if st == "confirmed")
        unconfirmed = sum(1 for _, st in seg_pairs if st == "unconfirmed")
        unsent = sum(1 for _, st in seg_pairs if st == "unsent")
    confirmed = min(total, confirmed)

    hitems: list[tuple[str, str]] = [
        ("执行状态", "执行完成"),
        ("送达进度", f"已确认 {confirmed}/{total} 段"),
    ]
    if sid:
        hitems.append(("会话编号", f"#{sid}"))
    if (not privacy_mode) and str(project_name or "").strip():
        hitems.append(("所属项目", clamp_text(str(project_name).strip(), MAX_HITEM_VALUE_CHARS)))

    if verify_mode:
        title = clamp_text(f"送达核对 · 已确认 {confirmed}/{total} 段", MAX_TITLE_CHARS)
        desc = "重发未确认段可能重复，已收到可点确认"
        tail = "若手机已收到对应分段，请直接点「我已收到」避免重复。"
        seg_budget = MAX_SUB_TITLE_CHARS - len(tail) - 1

        if seg_pairs:
            full_parts: list[str] = []
            for seg_no, st in seg_pairs:
                if st == "confirmed":
                    full_parts.append(f"第{seg_no}段 ✅ 已确认")
                elif st == "unconfirmed":
                    full_parts.append(f"第{seg_no}段 ⚠️ 发送未确认（可能已送达）")
                else:
                    full_parts.append(f"第{seg_no}段 ❌ 未发送")
            full_breakdown = "；".join(full_parts) + "。"
            if len(full_breakdown) <= seg_budget:
                seg_text = full_breakdown
            else:
                compact_parts: list[str] = []
                for seg_no, st in seg_pairs:
                    if st == "unconfirmed":
                        compact_parts.append(f"第{seg_no}段 ⚠️ 发送未确认（可能已送达）")
                    elif st == "unsent":
                        compact_parts.append(f"第{seg_no}段 ❌ 未发送")
                    elif st == "confirmed":
                        compact_parts.append(f"第{seg_no}段 ✅ 已确认")
                seg_text = clamp_text("；".join(compact_parts), max(8, seg_budget))
        else:
            count_parts: list[str] = []
            if confirmed > 0:
                count_parts.append(f"✅ 已确认 {confirmed} 段")
            if unconfirmed > 0:
                count_parts.append(f"⚠️ 发送未确认（可能已送达）{unconfirmed} 段")
            if unsent > 0:
                count_parts.append(f"❌ 未发送 {unsent} 段")
            seg_text = clamp_text("；".join(count_parts) + ("。" if count_parts else ""), max(8, seg_budget))

        sub_title = f"{seg_text}{tail}" if seg_text else tail

        buttons: list[dict[str, Any]] = []
        if unsent > 0:
            buttons.append(
                {
                    "text": "补发未发段",
                    "style": 1,
                    "key": encode_card_action("unread", f"resend_unsent:{clean_id}"),
                }
            )
        if unconfirmed > 0:
            buttons.append(
                {
                    "text": "确认重发结果",
                    "style": 2,
                    "key": encode_card_action("unread", f"resend_all:{clean_id}"),
                }
            )
        buttons.append(
            {
                "text": "我已收到",
                "style": 1 if unsent == 0 else 2,
                "key": encode_card_action("unread", f"ack:{clean_id}"),
            }
        )
        if sid:
            buttons.append(
                {
                    "text": "查看详情",
                    "style": 2,
                    "key": encode_card_action("conv_detail", sid),
                }
            )
        return _build_button_card(
            title=title,
            desc=desc,
            sub_title=sub_title,
            horizontal_items=hitems,
            buttons=buttons,
            task_id=task_id,
            task_prefix="tres",
        )

    # Normal delivery-recovery mode
    if total > 1:
        title = clamp_text(f"电脑已完成 · 结果确认 {confirmed}/{total} 段", MAX_TITLE_CHARS)
    elif unconfirmed > 0:
        title = "电脑已完成 · 发送未确认"
    else:
        title = "电脑已完成 · 结果未送达"

    issue_parts: list[str] = []
    for seg_no, st in seg_pairs:
        if st == "unconfirmed":
            issue_parts.append(f"第 {seg_no} 段未确认")
        elif st == "unsent":
            issue_parts.append(f"第 {seg_no} 段未发送")
    if issue_parts:
        if len(issue_parts) > 3:
            desc = "，".join(issue_parts[:3]) + "等"
        else:
            desc = "，".join(issue_parts)
    else:
        desc = "结果未完全送达，无需重新执行"

    if privacy_mode:
        sub_title = ""
    else:
        clean_summary = clamp_text(summary, MAX_SUB_TITLE_CHARS - 5)
        sub_title = f"结果摘要：{clean_summary}" if clean_summary else ""

    buttons = []
    if unsent > 0:
        buttons.append(
            {
                "text": clamp_button_text(f"补发剩余 {unsent} 段" if total > 1 else "重发结果", MAX_BUTTON_TEXT_CHARS),
                "style": 1,
                "key": encode_card_action("unread", f"resend_unsent:{clean_id}"),
            }
        )
    if unconfirmed > 0:
        buttons.append(
            {
                "text": "核对送达",
                "style": 2,
                "key": encode_card_action("unread", f"verify:{clean_id}"),
            }
        )
    buttons.append(
        {
            "text": "查看详情",
            "style": 2,
            "key": encode_card_action("conv_detail", sid) if sid else encode_card_action("cmd", "unread"),
        }
    )
    if clean_rerun:
        buttons.append(
            {
                "text": "重新执行",
                "style": 2,
                "key": encode_card_action("retry", f"desktop:{clean_rerun}"),
            }
        )

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="tres",
    )


def build_media_wait_timeout_card(
    gen_id: int | str,
    *,
    privacy_mode: bool = False,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a one-shot timeout decision card when inbound image download exceeds 12 seconds."""
    del privacy_mode  # No user-private fields are rendered on this card
    gid = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(gen_id if gen_id is not None else ""))).strip() or "0"
    return _build_button_card(
        title="⏳ 图片仍在下载中",
        desc="等待已超过 12 秒，请选择如何处理",
        sub_title="选择「继续等」延长等待，或「只发文字」立即提交说明（迟到图片不再并入），或「取消」",
        buttons=[
            {"text": "继续等", "style": 1, "key": encode_card_action("media_wait", f"wait:{gid}")},
            {"text": "只发文字", "style": 2, "key": encode_card_action("media_wait", f"text_only:{gid}")},
            {"text": "取消", "style": 3, "key": encode_card_action("media_wait", f"cancel:{gid}")},
        ],
        task_id=task_id,
        task_prefix="mwait",
    )


def build_inbound_media_card(
    files: list[dict[str, Any]],
    project_name: str = "",
    *,
    save_dir_label: str = "",
    target_label: str = "",
    failed_count: int = 0,
    privacy_mode: bool = False,
) -> dict[str, Any]:
    """Build a staged inbound image/file action card (supports direct save to PC without triggering AI)."""
    file_list = list(files or [])
    cnt = len(file_list)
    try:
        fail_n = max(0, int(failed_count or 0))
    except (TypeError, ValueError):
        fail_n = 0

    if fail_n > 0:
        title = f"已暂存 {cnt} 个附件（{fail_n} 个失败）" if cnt > 0 else f"附件暂存失败（{fail_n} 个失败）"
    else:
        title = f"已暂存 {cnt} 个文件" if cnt > 0 else "已暂存媒体文件"

    if privacy_mode:
        sid_match = re.search(r"#[0-9a-fA-F]{6,12}", str(target_label or ""))
        desc = f"隐私保护模式 · {sid_match.group(0).lower()}" if sid_match else "隐私保护模式"
        sub_title = "隐私保护模式已隐藏项目、目录与文件名；可点「让AI分析」或「存到电脑」"
    else:
        clean_target = clamp_text(target_label, 30)
        clean_proj = clamp_text(project_name, 24)
        if clean_target:
            desc = f"引用目标：{clean_target}"
        elif clean_proj:
            desc = f"当前项目：{clean_proj}"
        else:
            desc = "可直存电脑或发文字让 AI 分析"
        clean_dir = clamp_text(save_dir_label, 30)
        sub_title = f"「存到电脑」默认保存至：{clean_dir}（不触发 AI）" if clean_dir else "点「存到电脑 / 存到桌面」可直接保存，不触发 AI"

    hitems: list[tuple[str, str]] = []
    preview_cap = 3 if cnt > 4 else 4
    for idx, item in enumerate(file_list[:preview_cap], 1):
        size_text = str(item.get("size_text") or "").strip() if isinstance(item, dict) else ""
        if privacy_mode:
            kind_lbl = "图片" if _is_media_item_image(item) else "文件"
            val = f"{kind_lbl} ({size_text})" if size_text else kind_lbl
        else:
            fname = _extract_item_name(item, "name", "filename", fallback=f"附件{idx}")
            val = f"{fname} ({size_text})" if size_text else fname
        hitems.append((f"附件{idx}", val))
    if cnt > preview_cap:
        unit = "附件" if privacy_mode else "文件"
        hitems.append(("其余", f"另有 {cnt - preview_cap} 个{unit}已合并"))

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=[
            {"text": "让AI分析", "style": 1, "key": encode_card_action("media", "analyze")},
            {"text": "存到电脑", "style": 2, "key": encode_card_action("media", "save")},
            {"text": "存到桌面", "style": 2, "key": encode_card_action("media", "save_desktop")},
            {"text": "选项目新开", "style": 2, "key": encode_card_action("media", "newtask")},
            {"text": "取消暂存", "style": 3, "key": encode_card_action("media", "cancel")},
        ],
        task_prefix="media",
    )


def build_inbound_saved_card(
    files: list[dict[str, Any]],
    *,
    dest_dir_name: str = "",
    direct_mode: bool = False,
    failed_count: int = 0,
    privacy_mode: bool = False,
) -> dict[str, Any]:
    """Build a compact confirmation card after saving mobile files directly to PC (without triggering AI)."""
    file_list = list(files or [])
    cnt = len(file_list)
    try:
        fail_n = max(0, int(failed_count or 0))
    except (TypeError, ValueError):
        fail_n = 0

    if fail_n > 0:
        title = f"已存 {cnt} 个附件（{fail_n} 个失败）" if cnt > 0 else f"保存附件失败（{fail_n} 个失败）"
    else:
        title = f"已存 {cnt} 个文件到电脑" if cnt > 0 else "已保存到电脑"

    if privacy_mode:
        desc = "隐私保护模式（已保存本地，未触发 AI）"
    else:
        clean_dir = clamp_text(dest_dir_name, 26)
        desc = f"目录：{clean_dir}（未触发 AI）" if clean_dir else "已保存本地（未触发 AI）"

    hitems: list[tuple[str, str]] = []
    preview_cap = 3 if cnt > 4 else 4
    for idx, item in enumerate(file_list[:preview_cap], 1):
        size_text = str(item.get("size_text") or "").strip() if isinstance(item, dict) else ""
        if privacy_mode:
            kind_lbl = "图片" if _is_media_item_image(item) else "文件"
            val = f"{kind_lbl} ({size_text})" if size_text else kind_lbl
            hitems.append((f"附件{idx}", val))
        else:
            fname = _extract_item_name(item, "name", "filename", fallback=f"文件{idx}")
            val = f"{fname} ({size_text})" if size_text else fname
            hitems.append((f"文件{idx}", val))
    if cnt > preview_cap:
        unit = "附件" if privacy_mode else "文件"
        hitems.append(("其余", f"另有 {cnt - preview_cap} 个{unit}已保存"))

    buttons: list[dict[str, Any]] = [
        {"text": "让AI分析", "style": 2, "key": encode_card_action("media", "analyze_saved")},
        {"text": "选项目新开", "style": 2, "key": encode_card_action("media", "newtask_saved")},
    ]
    if direct_mode:
        buttons.append({"text": "切回暂存", "style": 2, "key": encode_card_action("media", "mode_stage")})
    else:
        buttons.append({"text": "开启直存", "style": 2, "key": encode_card_action("media", "mode_save")})

    return _build_button_card(
        title=title,
        desc=desc,
        horizontal_items=hitems,
        buttons=buttons,
        task_prefix="msave",
    )


def build_earlier_pages_card(
    remain_pages: int,
    *,
    conv_id: str = "",
    project_id: str = "",
    page_token: str = "",
) -> dict[str, Any]:
    """Build a pagination card for browsing earlier conversation history."""
    try:
        pages = max(0, int(remain_pages))
    except (TypeError, ValueError):
        pages = 0
    desc = f"还有约 {pages} 页更早记录可继续查看" if pages > 0 else "可继续查看对话记录或关联文件"
    sid = str(conv_id or "").strip()[:8].lower()
    pid = str(project_id or "").strip()
    ptok = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(page_token or ""))).strip()
    if sid or ptok:
        more_arg = f"{sid}:{ptok}" if (sid and ptok) else (sid or ptok)
        more_key = encode_card_action("conv_more", more_arg)
    else:
        more_key = encode_card_action("cmd", "more")
    buttons: list[dict[str, Any]] = [
        {"text": "看更早记录", "style": 1, "key": more_key},
        {
            "text": "关联文件",
            "style": 2,
            "key": encode_card_action("conv_files", sid) if sid else encode_card_action("cmd", "files"),
        },
    ]
    if pid:
        buttons.append({"text": "← 同项目", "style": 2, "key": encode_card_action("proj_id", pid)})
    if pid or sid:
        buttons.append({"text": "全部项目", "style": 2, "key": encode_card_action("cmd", "projects")})
    return _build_button_card(
        title="查看更早对话记录",
        desc=desc,
        buttons=buttons,
        task_prefix="pages",
    )


def build_conv_followup_card(
    conv_id: str,
    *,
    workspace_name: str = "",
    conv_title: str = "",
    project_id: str = "",
    exclude_action: str = "",
    remain_pages: int = 0,
    foreground_banner: str = "",
    is_foreground: bool = False,
    is_backgrounded: bool = False,
    read_only: bool = False,
    page_token: str = "",
) -> dict[str, Any] | None:
    """Build a sibling/back navigation card after viewing full reply or conversation history."""
    cid = str(conv_id or "").strip()
    if not cid:
        return None
    sid = cid[:8].lower()
    pid = str(project_id or "").strip()
    excl = str(exclude_action or "").strip().lower()
    ptok = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(page_token or ""))).strip()
    try:
        pages = max(0, int(remain_pages))
    except (TypeError, ValueError):
        pages = 0

    ws_label = clamp_text(str(workspace_name or "").strip() or "对话", MAX_TITLE_CHARS - 6)
    title_text = str(conv_title or "").strip() or "当前对话"
    buttons: list[dict[str, Any]] = []

    if pages > 0:
        title = "查看更早记录 / 快捷切换"
        desc = f"还有约 {pages} 页更早记录 · #{sid}"
        more_arg = f"{sid}:{ptok}" if (sid and ptok) else (sid or ptok)
        more_key = encode_card_action("conv_more", more_arg) if more_arg else encode_card_action("cmd", "more")
        buttons.append({"text": "看更早记录", "style": 1, "key": more_key})
        buttons.append({"text": clamp_button_text("📁相关文件"), "style": 2, "key": encode_card_action("conv_fsend", sid)})
        if pid:
            buttons.append({"text": "← 同项目", "style": 2, "key": encode_card_action("proj_id", pid)})
        buttons.append({"text": "全部项目", "style": 2, "key": encode_card_action("cmd", "projects")})
    elif excl == "conv_full":
        title = f"{ws_label} · 继续操作"
        suffix = f" · #{sid}"
        desc = f"{clamp_text(title_text, max(4, MAX_DESC_CHARS - len(suffix)))}{suffix}"
        buttons.append({"text": "对话记录", "style": 2, "key": encode_card_action("conv_detail", sid)})
        buttons.append({"text": clamp_button_text("📁相关文件"), "style": 2, "key": encode_card_action("conv_fsend", sid)})
        if not read_only:
            if not is_foreground:
                buttons.append({"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", sid)})
            else:
                buttons.append(
                    {"text": "取消后台", "style": 2, "key": encode_card_action("conv_fg", sid)}
                    if is_backgrounded
                    else {"text": "后台运行", "style": 2, "key": encode_card_action("conv_bg", sid)}
                )
        if pid:
            buttons.append({"text": "← 同项目", "style": 2, "key": encode_card_action("proj_id", pid)})
            buttons.append({"text": "全部项目", "style": 2, "key": encode_card_action("cmd", "projects")})
        else:
            buttons.append({"text": "← 项目列表", "style": 2, "key": encode_card_action("cmd", "projects")})
    elif excl == "conv_peek":
        title = f"{ws_label} · 后台查看"
        suffix = f" · #{sid}"
        desc = f"{clamp_text(title_text, max(4, MAX_DESC_CHARS - len(suffix)))}{suffix}"
        buttons.append({"text": "对话记录", "style": 2, "key": encode_card_action("conv_detail", sid)})
        buttons.append({"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)})
        if not read_only:
            if not is_foreground:
                buttons.append({"text": "切到此对话", "style": 1, "key": encode_card_action("conv_use", sid)})
            buttons.append(
                {"text": "取消后台", "style": 2, "key": encode_card_action("conv_fg", sid)}
                if is_backgrounded
                else {"text": "后台运行", "style": 2, "key": encode_card_action("conv_bg", sid)}
            )
        buttons.append({"text": "后台任务", "style": 2, "key": encode_card_action("cmd", "bgtasks")})
        if pid:
            buttons.append({"text": "← 同项目", "style": 2, "key": encode_card_action("proj_id", pid)})
        else:
            buttons.append({"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")})
    else:
        title = f"{ws_label} · 快捷切换"
        suffix = f" · #{sid}"
        desc = f"{clamp_text(title_text, max(4, MAX_DESC_CHARS - len(suffix)))}{suffix}"
        buttons.append({"text": clamp_button_text("📁相关文件"), "style": 1, "key": encode_card_action("conv_fsend", sid)})
        if pid:
            buttons.append({"text": "← 同项目", "style": 2, "key": encode_card_action("proj_id", pid)})
        buttons.append({"text": "全部项目", "style": 2, "key": encode_card_action("cmd", "projects")})
        if pid:
            buttons.append({"text": "此项目新开", "style": 2, "key": encode_card_action("ptask_proj", pid)})
        else:
            buttons.append({"text": "提任务", "style": 2, "key": encode_card_action("cmd", "task")})

    if not read_only:
        existing_keys = {str(b.get("key") or "") for b in buttons}
        use_key = encode_card_action("conv_use", sid)
        bg_key = encode_card_action("conv_bg", sid)
        fg_key = encode_card_action("conv_fg", sid)
        if (not is_foreground) and len(buttons) < MAX_BUTTONS and use_key not in existing_keys:
            buttons.append({"text": "切到此对话", "style": 2, "key": use_key})
            existing_keys.add(use_key)
        if len(buttons) < MAX_BUTTONS and bg_key not in existing_keys and fg_key not in existing_keys:
            buttons.append(
                {"text": "取消后台", "style": 2, "key": fg_key}
                if is_backgrounded
                else {"text": "后台运行", "style": 2, "key": bg_key}
            )

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=str(foreground_banner or "").strip(),
        buttons=buttons,
        task_prefix="cnav",
    )


def build_project_conversations_card(
    project_name: str,
    project_id: str,
    conversations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a compact drill-down card for a project's conversations with 1-tap open, new task, and Back."""
    pname = str(project_name or "").strip() or "项目"
    pid = str(project_id or "").strip()
    conv_list = list(conversations or [])
    buttons: list[dict[str, Any]] = []

    for idx, conv in enumerate(conv_list[:4], 1):
        cid = str(conv.get("id") or "").strip()
        if not cid:
            continue
        ctitle = _extract_item_name(conv, "title", "conversation_title", fallback=f"对话{idx}")
        buttons.append(
            {
                "text": clamp_button_text(f"{idx}.{ctitle}"),
                "style": 1 if idx == 1 else 2,
                "key": encode_card_action("conv_use", cid[:8].lower()),
            }
        )

    if pid:
        buttons.append(
            {
                "text": "此项目新开",
                "style": 1 if not buttons else 2,
                "key": encode_card_action("ptask_proj", pid),
            }
        )
    else:
        buttons.append({"text": "新建任务", "style": 1 if not buttons else 2, "key": encode_card_action("cmd", "task")})

    buttons.append({"text": "← 返回项目", "style": 2, "key": encode_card_action("cmd", "projects")})

    sub_title = ""
    if not conv_list:
        desc = "暂无历史对话，可新开任务或返回项目列表"
        sub_title = "已切到该项目，直接发消息就会在此项目新建对话"
    elif len(conv_list) > 4:
        desc = f"点选前 4 条快捷进入（共 {len(conv_list)} 条，也可回复编号）"
    else:
        desc = f"共 {len(conv_list)} 条对话，点击进入或返回项目"

    return _build_button_card(
        title=f"项目：{pname}",
        desc=desc,
        sub_title=sub_title,
        buttons=buttons,
        task_prefix="pconvs",
    )


def build_project_selected_card(
    project_name: str,
    project_id: str = "",
    *,
    model_short: str = "",
) -> dict[str, Any]:
    """Build a self-contained reversible confirmation card when awaiting task prompt for a chosen project."""
    pname = str(project_name or "").strip() or "默认工作区"
    pid = str(project_id or "").strip()
    clean_model = clamp_text(model_short, 16)
    desc = f"将新建独立对话 · {clean_model}" if clean_model else "将在此项目新建独立对话"
    buttons: list[dict[str, Any]] = [
        {"text": "← 重选项目", "style": 2, "key": encode_card_action("cmd", "task")},
    ]
    if pid:
        buttons.append({"text": "看该项目", "style": 2, "key": encode_card_action("proj_id", pid)})
    buttons.append({"text": "取消新建", "style": 3, "key": encode_card_action("ptask", "cancel")})
    return _build_button_card(
        title=f"已选项目：{pname}",
        desc=desc,
        sub_title="请直接发文字、语音或图片说明任务，选错可重选或取消",
        buttons=buttons,
        task_prefix="psel",
    )


def build_post_file_send_card(
    sent_filename: str,
    remaining_files: list[tuple[int, dict[str, Any]]],
    *,
    conv_id: str = "",
    project_id: str = "",
    allow_project_browse: bool = False,
    resume_browser: bool = False,
) -> dict[str, Any]:
    """Build a continuation card after sending a file so users can send more files or go back."""
    clean_name = clamp_text(str(sent_filename or "").strip() or "文件", MAX_TITLE_CHARS - 4)
    sid = str(conv_id or "").strip()[:8].lower()
    pid = str(project_id or "").strip()
    rem = list(remaining_files or [])
    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    browse_btn_key = (
        encode_card_action("fbr_open", f"resume_send:{sid}" if sid else "resume_send")
        if resume_browser
        else (encode_card_action("conv_fsend", sid) if sid else encode_card_action("cmd", "send_files"))
    )

    if rem:
        desc = "可继续点击回传其他文件，或返回对话"
        rem_cap = 3 if (allow_project_browse or resume_browser) else 4
        for orig_idx, item in rem[:rem_cap]:
            fname = _extract_item_name(item, "name", "filename", fallback=f"文件{orig_idx}")
            size_text = str(item.get("size_text") or "").strip() if isinstance(item, dict) else ""
            file_arg = f"{orig_idx}:{sid}" if sid else str(orig_idx)
            buttons.append(
                {
                    "text": clamp_button_text(f"{orig_idx}.{fname}"),
                    "style": 2,
                    "key": encode_card_action("file", file_arg),
                }
            )
            val = f"{fname} ({size_text})" if size_text else fname
            hitems.append((f"文件{orig_idx}", val))
        if (allow_project_browse or resume_browser) and len(buttons) < MAX_BUTTONS:
            buttons.append(
                {
                    "text": clamp_button_text("📂继续挑文件"),
                    "style": 1 if resume_browser else 2,
                    "key": browse_btn_key,
                }
            )
        elif len(rem) > rem_cap and len(buttons) < MAX_BUTTONS:
            buttons.append(
                {
                    "text": "全部文件",
                    "style": 2,
                    "key": encode_card_action("conv_files", sid) if sid else encode_card_action("cmd", "files"),
                }
            )
        if sid:
            if len(buttons) < MAX_BUTTONS:
                buttons.append({"text": "← 返回对话", "style": 2, "key": encode_card_action("conv_detail", sid)})
            if len(buttons) < MAX_BUTTONS:
                buttons.append(
                    {
                        "text": "← 同项目" if pid else "全部项目",
                        "style": 2,
                        "key": encode_card_action("proj_id", pid) if pid else encode_card_action("cmd", "projects"),
                    }
                )
        elif len(buttons) < MAX_BUTTONS:
            buttons.append({"text": "← 返回项目", "style": 2, "key": encode_card_action("cmd", "projects")})
    else:
        desc = "文件已发送，可继续挑选其他文件或返回"
        if allow_project_browse or resume_browser:
            buttons.append(
                {
                    "text": clamp_button_text("📂继续挑文件"),
                    "style": 1,
                    "key": browse_btn_key,
                }
            )
        else:
            buttons.append(
                {
                    "text": "关联文件",
                    "style": 2,
                    "key": encode_card_action("conv_files", sid) if sid else encode_card_action("cmd", "files"),
                }
            )
        if sid:
            buttons.append({"text": "← 返回对话", "style": 2, "key": encode_card_action("conv_detail", sid)})
        if pid and len(buttons) < MAX_BUTTONS:
            buttons.append({"text": "← 同项目", "style": 2, "key": encode_card_action("proj_id", pid)})
        if len(buttons) < MAX_BUTTONS:
            buttons.append({"text": "全部项目", "style": 2, "key": encode_card_action("cmd", "projects")})

    return _build_button_card(
        title=f"已发送：{clean_name}",
        desc=desc,
        horizontal_items=hitems,
        buttons=buttons,
        task_prefix="fnext",
    )


def build_recent_convs_card(convs: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a compact quick-switch card for recent conversations (/list)."""
    conv_list = list(convs or [])
    buttons: list[dict[str, Any]] = []

    for idx, conv in enumerate(conv_list[:4], 1):
        cid = str(conv.get("id") or "").strip()
        if not cid:
            continue
        pname = _extract_item_name(conv, "project_name", "name", fallback="")
        ctitle = _extract_item_name(conv, "title", "conversation_title", fallback=f"对话{idx}")
        btn_label = f"{idx}.{ctitle}" if ctitle else f"{idx}.{pname or '对话'}"
        buttons.append(
            {
                "text": clamp_button_text(btn_label),
                "style": 2,
                "key": encode_card_action("conv_use", cid[:8].lower()),
            }
        )

    buttons.append({"text": "查看项目", "style": 2, "key": encode_card_action("cmd", "projects")})
    buttons.append({"text": "提任务", "style": 1, "key": encode_card_action("cmd", "task")})

    desc = (
        f"点选前 4 条直达（共 {len(conv_list)} 条，也可回复编号）"
        if len(conv_list) > 4
        else "点击直达对应对话，或切换项目/提任务"
    )
    return _build_button_card(
        title="切换最近对话",
        desc=desc,
        buttons=buttons,
        task_prefix="recent",
    )


def build_status_action_card(
    *,
    conv_id: str = "",
    project_id: str = "",
    read_only: bool = False,
) -> dict[str, Any]:
    """Build a quick-action navigation card accompanying /status."""
    sid = str(conv_id or "").strip()[:8].lower()
    pid = str(project_id or "").strip()
    if read_only:
        return _build_button_card(
            title="当前状态快捷操作",
            desc="远控已暂停，当前仅支持只读查询",
            buttons=[
                {"text": "刷新状态", "style": 2, "key": encode_card_action("cmd", "status")},
                {"text": "进行中任务", "style": 2, "key": encode_card_action("cmd", "running")},
                {"text": "使用说明", "style": 2, "key": encode_card_action("cmd", "help")},
            ],
            task_prefix="status",
        )

    if sid:
        buttons: list[dict[str, Any]] = [
            {"text": "对话记录", "style": 2, "key": encode_card_action("conv_detail", sid)},
            {"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)},
        ]
        if pid:
            buttons.append({"text": "同项目对话", "style": 2, "key": encode_card_action("proj_id", pid)})
        buttons.append({"text": "进行中任务", "style": 2, "key": encode_card_action("cmd", "running")})
        buttons.append({"text": "全部项目", "style": 2, "key": encode_card_action("cmd", "projects")})
        buttons.append({"text": "提任务", "style": 1, "key": encode_card_action("cmd", "task")})
        desc = f"当前会话 #{sid}，点击快捷切换或回看"
    else:
        buttons = [
            {"text": "查看项目", "style": 1, "key": encode_card_action("cmd", "projects")},
            {"text": "进行中任务", "style": 2, "key": encode_card_action("cmd", "running")},
            {"text": "最近对话", "style": 2, "key": encode_card_action("cmd", "list")},
            {"text": "提任务", "style": 2, "key": encode_card_action("cmd", "task")},
            {"text": "使用说明", "style": 2, "key": encode_card_action("cmd", "help")},
        ]
        desc = "点击快捷浏览项目、对话或发起新任务"

    return _build_button_card(
        title="快捷导航",
        desc=desc,
        buttons=buttons,
        task_prefix="status",
    )


def _short_quota_group_tag(group_name: str) -> str:
    low = str(group_name or "").strip().lower()
    if "gemini" in low:
        return "Gem"
    if "claude" in low or "gpt" in low or "3p" in low or "third" in low:
        return "C/G"
    clean = re.sub(r"\s+", "", str(group_name or "").strip())
    return clean[:3] or "模型"


def _short_quota_window_tag(window: str, bucket_name: str = "") -> str:
    w = str(window or "").strip().lower()
    bn = str(bucket_name or "").strip().lower()
    if w in ("weekly", "week", "7d") or "week" in bn or "周" in bn:
        return "周"
    if w in ("5h", "5hour", "5-hour", "five_hour") or "5h" in bn or "five hour" in bn or "5小时" in bn or "5 小时" in bn:
        return "5h"
    if w in ("daily", "day", "24h", "1d") or "day" in bn or "daily" in bn or "日" in bn:
        return "日"
    if w:
        return w[:2]
    return "额"


def build_quota_card(
    groups: list[dict[str, Any]] | None = None,
    *,
    queried_at: float | None = None,
    error_msg: str = "",
    read_only: bool = False,
    task_id: str = "",
) -> dict[str, Any]:
    """Build an interactive WeCom `button_interaction` card displaying Antigravity quota remaining."""
    clean_err = clamp_text(str(error_msg or "").strip(), MAX_SUB_TITLE_CHARS)
    group_list = [g for g in (groups or []) if isinstance(g, dict)]
    hitems: list[tuple[str, str]] = []
    desc_parts: list[str] = []

    flat_buckets: list[tuple[str, dict[str, Any]]] = []
    for g in group_list:
        g_name = str(g.get("name") or "模型组").strip()
        g_tag = _short_quota_group_tag(g_name)
        g_buckets = [b for b in (g.get("buckets") or []) if isinstance(b, dict)]
        g_chips: list[str] = []
        for b in g_buckets:
            flat_buckets.append((g_tag, b))
            w_tag = _short_quota_window_tag(str(b.get("window") or ""), str(b.get("name") or ""))
            pct = max(0, min(100, _safe_nonneg_int(b.get("remaining_pct"), 0)))
            g_chips.append(f"{w_tag}{pct}%")
        if g_chips:
            desc_parts.append(f"{g_tag} {'/'.join(g_chips[:2])}")

    if not clean_err and flat_buckets:
        if len(flat_buckets) <= MAX_HITEMS - 1:
            for g_tag, b in flat_buckets:
                w_tag = _short_quota_window_tag(str(b.get("window") or ""), str(b.get("name") or ""))
                pct = max(0, min(100, _safe_nonneg_int(b.get("remaining_pct"), 0)))
                reset_short = str(b.get("reset_short") or "").strip()
                if reset_short:
                    val_str = f"{pct}% · {reset_short}重置"
                elif pct >= 100:
                    val_str = f"{pct}% · 满额"
                else:
                    val_str = f"{pct}%"
                hitems.append((clamp_text(f"{g_tag}{w_tag}", MAX_HITEM_KEY_CHARS), val_str))
        else:
            for g in group_list[: MAX_HITEMS - 1]:
                g_name = str(g.get("name") or "模型组").strip()
                g_tag = _short_quota_group_tag(g_name)
                g_buckets = [b for b in (g.get("buckets") or []) if isinstance(b, dict)]
                parts_val: list[str] = []
                for b in g_buckets[:3]:
                    w_tag = _short_quota_window_tag(str(b.get("window") or ""), str(b.get("name") or ""))
                    pct = max(0, min(100, _safe_nonneg_int(b.get("remaining_pct"), 0)))
                    parts_val.append(f"{w_tag} {pct}%")
                if parts_val:
                    hitems.append((clamp_text(f"{g_tag}模型", MAX_HITEM_KEY_CHARS), " · ".join(parts_val)))

    q_time = _format_hhmmss(queried_at if queried_at is not None else time.time())
    if q_time and len(hitems) < MAX_HITEMS:
        hitems.append(("查询时间", q_time))

    if clean_err:
        title = "⚠️ 账户额度查询失败"
        desc = "获取额度信息失败，可点击下方按钮重试"
        sub_title = clean_err
    else:
        title = "🔋 账户额度剩余"
        desc = clamp_text(" · ".join(desc_parts), MAX_DESC_CHARS) if desc_parts else "已获取最新账户额度信息"
        if read_only:
            sub_title = "远控已暂停（只读模式仍可查询与刷新额度）；同组模型共享周额度与 5 小时额度"
        else:
            sub_title = "同组模型共享周额度与 5 小时额度，点击「刷新额度」可随时重新查询"

    buttons: list[dict[str, Any]] = [
        {"text": "重试查询" if clean_err else "刷新额度", "style": 1, "key": encode_card_action("cmd", "quota")},
        {"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")},
        {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
        {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
    ]

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="quota",
        source={"desc": "Antigravity 额度", "desc_color": 0},
    )


def build_running_tasks_card(
    tasks: list[dict[str, Any]],
    *,
    project_name: str = "",
    read_only: bool = False,
    privacy_mode: bool = False,
    ls_offline: bool = False,
    page: int = 1,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a self-contained, paginated card showing in-progress desktop/CLI tasks and pending gates."""
    task_list = [t for t in (tasks or []) if isinstance(t, dict)]
    pname = str(project_name or "").strip()

    apv_cnt = 0
    ask_cnt = 0
    cli_cnt = 0
    wait_cnt = 0
    run_cnt = 0
    for it in task_list:
        kind = str(it.get("kind") or "").strip().lower()
        if kind == "approval":
            apv_cnt += 1
        elif kind == "ask":
            ask_cnt += 1
        elif kind == "cli_running":
            cli_cnt += 1
        elif kind == "desktop_waiting":
            wait_cnt += 1
        else:
            run_cnt += 1

    desktop_items = [
        it
        for it in task_list
        if str(it.get("kind") or "").strip().lower() in ("desktop_waiting", "desktop_running")
    ]
    gate_and_cli_items = [
        it
        for it in task_list
        if str(it.get("kind") or "").strip().lower() in ("approval", "ask", "cli_running")
    ]

    clickable_convs: list[dict[str, Any]] = []
    seen_sids: set[str] = set()
    non_conv_items: list[dict[str, Any]] = []

    for it in desktop_items:
        cid = str(it.get("conv_id") or "").strip()
        if cid:
            sid = cid[:8].lower()
            if sid not in seen_sids:
                seen_sids.add(sid)
                clickable_convs.append(it)

    for it in gate_and_cli_items:
        cid = str(it.get("conv_id") or "").strip()
        sid = cid[:8].lower() if cid else ""
        if sid and sid not in seen_sids:
            seen_sids.add(sid)
            clickable_convs.append(it)
        else:
            non_conv_items.append(it)

    def _item_icon(it: dict[str, Any]) -> str:
        k = str(it.get("kind") or "").strip().lower()
        if k == "approval":
            return "🛡️"
        if k == "ask":
            return "❓"
        if k == "cli_running":
            return "⚡"
        if k == "desktop_waiting":
            return "⏸️"
        return "⏳"

    def _format_hitem(it: dict[str, Any], *, idx_label: str = "") -> tuple[str, str]:
        k = str(it.get("kind") or "").strip().lower()
        icon = _item_icon(it)
        item_priv = bool(privacy_mode) or bool(it.get("privacy_mode"))
        ws = str(it.get("workspace") or it.get("project_name") or "").strip()
        title_t = str(it.get("title") or it.get("summary") or "").strip()
        cid = str(it.get("conv_id") or "").strip()
        sid = cid[:8].lower() if cid else ""
        rem = it.get("remaining_sec")
        rem_tag = f" {int(rem)}s" if isinstance(rem, (int, float)) and int(rem) >= 0 else ""

        if k == "approval":
            cat = str(it.get("category") or "高危操作").strip()
            key_lbl = idx_label or "待审批"
            if item_priv:
                return (key_lbl, f"{icon} {cat}{rem_tag}")
            val = (
                f"{icon} {ws}·{cat}{rem_tag}"
                if (ws and not pname)
                else f"{icon} {cat}·{title_t or '待确认'}{rem_tag}"
            )
            return (key_lbl, val)
        if k == "ask":
            req_id = str(it.get("req_id") or "").strip()
            key_lbl = idx_label or "待回答"
            if item_priv:
                return (key_lbl, f"{icon} 提问 {req_id[:10]}{rem_tag}".strip())
            label = title_t or str(it.get("question") or "Agent 提问").strip()
            val = f"{icon} {ws}·{label}{rem_tag}" if (ws and not pname) else f"{icon} {label}{rem_tag}"
            return (key_lbl, val)
        if k == "cli_running":
            key_lbl = idx_label or "CLI"
            status_t = str(it.get("status") or "运行中").strip()
            if item_priv:
                return (key_lbl, f"{icon} {status_t}")
            val = (
                f"{icon} {ws}·{title_t or status_t}"
                if (ws and not pname)
                else f"{icon} {title_t or status_t}"
            )
            return (key_lbl, val)

        key_lbl = idx_label or ("待确认" if k == "desktop_waiting" else "运行中")
        if item_priv:
            st_lbl = "等待确认" if k == "desktop_waiting" else "运行中"
            return (key_lbl, f"{icon} {st_lbl} · #{sid}" if sid else f"{icon} {st_lbl}")
        base_t = title_t or "未命名对话"
        val = f"{icon}{ws}·{base_t}" if (ws and not pname) else f"{icon}{base_t}"
        return (key_lbl, val)

    if not task_list:
        empty_title = (
            f"{clamp_text(pname, 14)} · 暂无进行中任务"
            if (pname and not privacy_mode)
            else "暂无进行中的任务"
        )
        if ls_offline:
            empty_desc = "未检测到桌面服务，CLI 与挂起项均为空"
        elif pname and not privacy_mode:
            empty_desc = "本项目当前无运行中或等待处理的任务"
        else:
            empty_desc = "桌面端、后台 CLI 及审批/提问均空闲"

        if read_only:
            empty_btns = [
                {"text": "刷新任务", "style": 1, "key": encode_card_action("cmd", "running")},
                {"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")},
                {"text": "使用说明", "style": 2, "key": encode_card_action("cmd", "help")},
            ]
            empty_sub = "远控已暂停，当前仅支持只读查看与刷新"
        else:
            empty_btns = [
                {"text": "刷新任务", "style": 2, "key": encode_card_action("cmd", "running")},
                {
                    "text": "本项目新开" if pname else "提任务",
                    "style": 1,
                    "key": encode_card_action("cmd", "task"),
                },
                {
                    "text": "本项目对话" if pname else "查看项目",
                    "style": 2,
                    "key": encode_card_action("cmd", "list" if pname else "projects"),
                },
            ]
            if not pname:
                empty_btns.append({"text": "最近对话", "style": 2, "key": encode_card_action("cmd", "list")})
            empty_btns.append({"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")})
            empty_sub = ""

        return _build_button_card(
            title=empty_title,
            desc=empty_desc,
            sub_title=empty_sub,
            buttons=empty_btns,
            task_id=task_id,
            task_prefix="running",
        )

    chips: list[str] = []
    if apv_cnt:
        chips.append(f"{apv_cnt}待审批")
    if ask_cnt:
        chips.append(f"{ask_cnt}待回答")
    if cli_cnt:
        chips.append(f"{cli_cnt}CLI")
    if wait_cnt:
        chips.append(f"{wait_cnt}待确认")
    if run_cnt:
        chips.append(f"{run_cnt}运行中")
    desc_summary = f"共 {len(task_list)} 项 · {' · '.join(chips)}" if chips else f"共 {len(task_list)} 项进行中"

    base_title = (
        f"{clamp_text(pname, 14)} · 进行中任务"
        if (pname and not privacy_mode)
        else "进行中的任务"
    )

    if read_only:
        hitems_ro = [_format_hitem(it) for it in task_list[:MAX_HITEMS]]
        return _build_button_card(
            title=base_title,
            desc=desc_summary,
            sub_title="远控已暂停，当前仅支持只读查看与刷新",
            horizontal_items=hitems_ro,
            buttons=[
                {"text": "刷新任务", "style": 1, "key": encode_card_action("cmd", "running")},
                {"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")},
                {"text": "使用说明", "style": 2, "key": encode_card_action("cmd", "help")},
            ],
            task_id=task_id,
            task_prefix="running",
        )

    buttons: list[dict[str, Any]] = []
    hitems: list[tuple[str, str]] = []
    cur_page = 1
    total_pages = 1

    if clickable_convs:
        page_entries, cur_page, total_pages = _paginate_items(
            clickable_convs,
            page=page,
            max_buttons=MAX_BUTTONS,
            reserved_buttons=2,
        )
        if cur_page == 1 and non_conv_items:
            non_conv_budget = max(0, MAX_HITEMS - len(page_entries))
            for item in non_conv_items[:non_conv_budget]:
                hitems.append(_format_hitem(item))

        for pos_in_page, (idx, item) in enumerate(page_entries):
            cid = str(item.get("conv_id") or "").strip()
            sid = cid[:8].lower()
            icon = _item_icon(item)
            item_priv = bool(privacy_mode) or bool(item.get("privacy_mode"))
            if item_priv:
                btn_lbl = f"{idx}.会话#{sid[:4]}"
            else:
                raw_lbl = str(
                    item.get("title")
                    or item.get("workspace")
                    or item.get("project_name")
                    or f"任务{idx}"
                ).strip()
                btn_lbl = f"{idx}.{icon}{raw_lbl}"
            buttons.append(
                {
                    "text": clamp_button_text(btn_lbl),
                    "style": 1 if (cur_page == 1 and pos_in_page == 0) else 2,
                    "key": encode_card_action("conv_use", sid),
                }
            )
            hitems.append(_format_hitem(item, idx_label=f"任务{idx}"))

        if cur_page > 1:
            buttons.append(
                {
                    "text": "◀ 上一页",
                    "style": 2,
                    "key": encode_card_action("running_page", str(cur_page - 1)),
                }
            )
        if cur_page < total_pages:
            buttons.append(
                {
                    "text": f"下一页 {cur_page + 1}/{total_pages}",
                    "style": 2,
                    "key": encode_card_action("running_page", str(cur_page + 1)),
                }
            )
        buttons.append({"text": "刷新", "style": 2, "key": encode_card_action("cmd", "running")})
        buttons.append(
            {
                "text": "本项目对话" if pname else "查看项目",
                "style": 2,
                "key": encode_card_action("cmd", "list" if pname else "projects"),
            }
        )
        sub_title = "点任务直达对应对话并查看进度，点「刷新」获取最新状态"
    else:
        for item in task_list[:MAX_HITEMS]:
            hitems.append(_format_hitem(item))
        buttons = [
            {"text": "刷新任务", "style": 1, "key": encode_card_action("cmd", "running")},
            {"text": "当前状态", "style": 2, "key": encode_card_action("cmd", "status")},
            {
                "text": "本项目对话" if pname else "查看项目",
                "style": 2,
                "key": encode_card_action("cmd", "list" if pname else "projects"),
            },
            {
                "text": "本项目新开" if pname else "提任务",
                "style": 2,
                "key": encode_card_action("cmd", "task"),
            },
        ]
        sub_title = "点「刷新任务」获取最新进度；待审批/提问可直接回复或点击原卡片处理"

    if total_pages > 1:
        page_suffix = f" ({cur_page}/{total_pages})"
        title = f"{clamp_text(base_title, max(1, MAX_TITLE_CHARS - len(page_suffix)))}{page_suffix}"
    else:
        title = clamp_text(base_title, MAX_TITLE_CHARS)

    return _build_button_card(
        title=title,
        desc=desc_summary,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="running",
    )


def build_push_action_card(
    event: dict[str, Any],
    *,
    was_condensed: bool = False,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    include_task_desc: bool = True,
    adaptive: bool = True,
    new_files: list[dict[str, Any]] | None = None,
    rendered_text: str | None = None,
    allow_option_buttons: bool = True,
) -> dict[str, Any] | None:
    """Build a companion quick-action card for a pushed Antigravity task notification."""
    if not isinstance(event, dict):
        return None
    conv_id = str(event.get("conversation_id") or "").strip()
    if not conv_id:
        return None
    sid = conv_id[:8].lower()

    effective_privacy = bool(
        privacy_mode
        or event.get("enqueued_privacy_mode")
        or event.get("privacy_mode")
    )
    if effective_privacy:
        return _build_button_card(
            title="快捷操作",
            desc=f"会话 #{sid}",
            buttons=[
                {"text": "查看详情", "style": 1, "key": encode_card_action("conv_detail", sid)},
            ],
            task_prefix="push",
        )

    ws_name = str(event.get("workspace_name") or event.get("workspace") or "").strip() if include_workspace else ""
    conv_title = str(event.get("conversation_title") or event.get("title") or "对话").strip()
    if (not include_task_desc) and event.get("title_from_user_input"):
        conv_title = "当前对话"

    ws_label = clamp_text(ws_name or "任务", MAX_TITLE_CHARS - 4)
    title = f"{ws_label}快捷操作"

    suffix = f" · #{sid}"
    title_budget = max(4, MAX_DESC_CHARS - len(suffix))
    desc = f"{clamp_text(conv_title, title_budget)}{suffix}"

    buttons: list[dict[str, Any]] | None = None
    options_suppressed = False
    if adaptive:
        from plan1_smart_push import analyze_push_context, build_adaptive_push_buttons

        ctx = analyze_push_context(event, was_condensed=was_condensed, new_files=new_files)
        eff_allow_opts = bool(allow_option_buttons)
        detected_opts = list(ctx.get("detected_options") or [])
        if detected_opts and eff_allow_opts and rendered_text is not None:
            if not _options_visible_in_rendered_text(detected_opts, rendered_text):
                eff_allow_opts = False
        options_suppressed = bool(detected_opts and not eff_allow_opts)

        if ctx.get("has_adaptive_actions"):
            try:
                sig_params = inspect.signature(build_adaptive_push_buttons).parameters
            except (TypeError, ValueError):
                sig_params = {}
            if "allow_option_buttons" in sig_params:
                adaptive_btns = build_adaptive_push_buttons(
                    event,
                    was_condensed=was_condensed,
                    privacy_mode=False,
                    adaptive=True,
                    new_files=new_files,
                    allow_option_buttons=eff_allow_opts,
                )
            else:
                adaptive_btns = build_adaptive_push_buttons(
                    event,
                    was_condensed=was_condensed,
                    privacy_mode=False,
                    adaptive=True,
                    new_files=new_files,
                )
                if not eff_allow_opts and adaptive_btns:
                    filtered: list[dict[str, Any]] = []
                    seen_k: set[str] = set()
                    for b in adaptive_btns:
                        act, arg = decode_card_action(str(b.get("key") or ""))
                        if act == "push_act" and arg.startswith(("opt1:", "opt2:", "opt3:")):
                            continue
                        bk = str(b.get("key") or "")
                        if bk and bk not in seen_k:
                            seen_k.add(bk)
                            filtered.append(b)
                    has_primary = any(b.get("style") == 1 for b in filtered)
                    has_newfiles = any(
                        decode_card_action(str(b.get("key") or ""))[1].startswith("newfiles:")
                        for b in filtered
                    )
                    promote_full = bool(was_condensed or options_suppressed)
                    for text_c, style_c, key_c in (
                        ("展开全文", 1 if (promote_full and not has_primary) else 2, encode_card_action("conv_full", sid)),
                        ("对话记录", 2, encode_card_action("conv_detail", sid)),
                        *([] if has_newfiles else [("关联文件", 2, encode_card_action("conv_files", sid))]),
                        ("切到此对话", 2, encode_card_action("conv_use", sid)),
                    ):
                        if len(filtered) >= MAX_BUTTONS:
                            break
                        if key_c not in seen_k:
                            seen_k.add(key_c)
                            filtered.append({"text": text_c, "style": style_c, "key": key_c})
                    adaptive_btns = filtered
            if adaptive_btns:
                buttons = adaptive_btns

    if not buttons:
        buttons = [
            {
                "text": "展开全文",
                "style": 1 if (was_condensed or options_suppressed) else 2,
                "key": encode_card_action("conv_full", sid),
            },
            {"text": "对话记录", "style": 2, "key": encode_card_action("conv_detail", sid)},
            {"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)},
            {"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", sid)},
            {"text": "进行中任务", "style": 2, "key": encode_card_action("cmd", "running")},
        ]

    return _build_button_card(
        title=title,
        desc=desc,
        buttons=buttons,
        task_prefix="push",
    )


def should_send_push_action_card(
    policy: str,
    event: dict[str, Any],
    *,
    was_condensed: bool = False,
    privacy_mode: bool = False,
) -> bool:
    """Decide whether to send a companion action card under policy (`off`/`always`/`smart`)."""
    pol = str(policy or "smart").strip().lower()
    if pol == "off":
        return False
    if not isinstance(event, dict):
        return False
    has_conv = bool(str(event.get("conversation_id") or "").strip())
    if not has_conv:
        return False
    if pol == "always":
        return True

    status_label = str(event.get("status_label") or "")
    run_state = str(event.get("run_state") or "").strip()
    return (
        bool(was_condensed)
        or bool(privacy_mode)
        or bool(event.get("error"))
        or run_state == "RUN_STATE_WAITING_FOR_USER"
        or "等待确认" in status_label
        or "出错" in status_label
        or "失败" in status_label
    )


def build_approval_card(
    req_id: str,
    risk_info: dict[str, Any],
    *,
    workspace_name: str = "",
    conv_title: str = "",
    short_conv_id: str = "",
    timeout_sec: int = 120,
    timeout_action: str = "deny",
    privacy_mode: bool = False,
    include_workspace: bool = True,
    expires_at: float | None = None,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a one-shot PreToolUse remote approval card with Allow / Session Exempt / Deny buttons."""
    rid = str(req_id or "").strip()
    risk = risk_info if isinstance(risk_info, dict) else {}
    tool_name = str(risk.get("tool_name") or "tool").strip()
    category = str(risk.get("category") or "高危操作").strip()
    summary = str(risk.get("summary") or "").strip()

    ws = "" if (privacy_mode or not include_workspace) else str(workspace_name or "").strip()
    title = "⚠️ 高危操作远程审批"
    desc = f"{ws} · {category}" if ws else f"命中规则：{category}"

    if privacy_mode:
        sub_title = f"检测到高危工具调用（{tool_name}），隐私模式下已隐藏具体命令细节"
    else:
        sub_title = summary or f"准备执行高危工具：{tool_name}"

    hitems: list[tuple[str, str]] = [
        ("工具", tool_name),
        ("风险", category),
    ]
    if rid:
        hitems.append(("审批ID", rid))
    clean_short_cid = str(short_conv_id or "").strip()
    if clean_short_cid:
        conv_val = f"#{clean_short_cid}" if privacy_mode else f"#{clean_short_cid} {conv_title}".strip()
        hitems.append(("会话", conv_val))
    to_label = "自动拦截" if str(timeout_action or "deny").strip().lower() == "deny" else "转桌面确认"
    hhmmss = _format_hhmmss(expires_at)
    if hhmmss:
        hitems.append(("截止", clamp_text(f"{hhmmss}（{int(timeout_sec)}s后{to_label}）", MAX_HITEM_VALUE_CHARS)))
    else:
        hitems.append(("超时", f"{int(timeout_sec)}秒后{to_label}"))

    buttons: list[dict[str, Any]] = [
        {"text": "✅ 放行本次", "style": 1, "key": encode_card_action("apv", f"allow:{rid}")},
    ]
    if clean_short_cid:
        buttons.append(
            {"text": "🔓 本会话免审", "style": 2, "key": encode_card_action("apv", f"session:{rid}")}
        )
    buttons.append(
        {"text": "⛔ 拒绝执行", "style": 3, "key": encode_card_action("apv", f"deny:{rid}")}
    )

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="apv",
    )


def build_approval_session_confirm_card(
    req_id: str,
    *,
    workspace_name: str = "",
    conv_title: str = "",
    short_conv_id: str = "",
    remaining_sec: int = 0,
    expires_at: float | None = None,
    exempt_until: float | None = None,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    task_id: str = "",
) -> dict[str, Any]:
    """Build the Step-2 in-place confirmation card before enabling 8h session exemption."""
    rid = str(req_id or "").strip()
    rem = max(0, int(remaining_sec or 0))
    hhmmss = _format_hhmmss(expires_at)

    eff_exempt_until = (
        time.time() + 8 * 3600
        if (exempt_until is None or isinstance(exempt_until, bool))
        else exempt_until
    )
    exempt_until_str = _format_mmdd_hhmm(eff_exempt_until) or _format_mmdd_hhmm(time.time() + 8 * 3600)

    title = "⚠️ 二次确认：开启本会话免审"
    desc = "本会话 8h 内高危操作将自动放行"
    if hhmmss:
        sub_title = (
            f"点「⚠️ 确认免审」仅对本会话开启 8 小时免审（至 {exempt_until_str}）；"
            f"本次审批约剩 {rem} 秒（{hhmmss} 截止），优先建议「✅ 仅放行本次」"
        )
    else:
        sub_title = (
            f"点「⚠️ 确认免审」仅对本会话开启 8 小时免审（至 {exempt_until_str}）；"
            f"本次审批约剩 {rem} 秒，优先建议「✅ 仅放行本次」"
        )

    hitems: list[tuple[str, str]] = []
    ws = "" if (privacy_mode or not include_workspace) else str(workspace_name or "").strip()
    if privacy_mode:
        if include_workspace:
            hitems.append(("工作区", "隐私模式"))
    elif ws:
        hitems.append(("工作区", ws))
    clean_short_cid = str(short_conv_id or "").strip()
    if clean_short_cid:
        conv_val = f"#{clean_short_cid}" if privacy_mode else f"#{clean_short_cid} {conv_title}".strip()
        hitems.append(("会话", conv_val))
    elif privacy_mode:
        hitems.append(("会话", "隐私模式"))
    hitems.append(("免审至", f"{exempt_until_str} (8小时)"))
    hitems.append(("撤销方式", "随时发「恢复审批」收回"))
    if rid:
        hitems.append(("审批ID", rid))
    rem_val = f"约{rem}秒（{hhmmss}截止）" if hhmmss else f"约{rem}秒"
    hitems.append(("剩余", rem_val))

    buttons: list[dict[str, Any]] = [
        {"text": "✅ 仅放行本次", "style": 1, "key": encode_card_action("apv", f"allow:{rid}")},
        {"text": "↩️ 返回原选项", "style": 2, "key": encode_card_action("apv", f"session_cancel:{rid}")},
        {"text": "⛔ 拒绝执行", "style": 2, "key": encode_card_action("apv", f"deny:{rid}")},
        {"text": "⚠️ 确认免审", "style": 3, "key": encode_card_action("apv", f"session_confirm:{rid}")},
    ]

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_id=task_id,
        task_prefix="apv",
    )


def build_waiting_reminder_card(
    event: dict[str, Any],
    *,
    waiting_sec: int = 15,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    include_task_desc: bool = True,
) -> dict[str, Any] | None:
    """Build a quick-action card for a conversation stuck in RUN_STATE_WAITING_FOR_USER."""
    if not isinstance(event, dict):
        return None
    cid = str(event.get("conversation_id") or "").strip()
    if not cid:
        return None
    sid = cid[:8]
    wait_s = max(1, int(waiting_sec))

    if privacy_mode:
        title = "⏸️ 任务等待确认"
        desc = f"会话 #{sid} · 已等待约 {wait_s} 秒"
        sub_title = "隐私模式已隐藏标题与正文，点击下方按钮可查看或切换对话"
    else:
        ws_name = str(event.get("workspace_name") or "").strip() if include_workspace else ""
        conv_title = str(event.get("conversation_title") or "当前对话").strip()
        if (not include_task_desc) and event.get("title_from_user_input"):
            conv_title = "当前对话"
        title = f"⏸️ {clamp_text(ws_name, 12)}等待输入" if ws_name else "⏸️ 任务等待用户输入"
        suffix = f" · #{sid}"
        desc = f"{clamp_text(conv_title, max(4, MAX_DESC_CHARS - len(suffix)))}{suffix}"
        sub_title = f"该任务已等待约 {wait_s} 秒未继续，可能需要你在电脑端确认或回答问题"

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        buttons=[
            {"text": "对话记录", "style": 1, "key": encode_card_action("conv_detail", sid)},
            {"text": "展开全文", "style": 2, "key": encode_card_action("conv_full", sid)},
            {"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", sid)},
        ],
        task_prefix="wait",
    )


def build_compact_waiting_choice_card(
    *,
    workspace_name: str = "",
    conv_id: str = "",
    conv_title: str = "",
    question: str = "",
    options: list[str] | tuple[str, ...] = (),
    req_id: str = "",
    remaining_sec: int | float | None = None,
    waiting_sec: int | float = 0,
    multi_select: bool = False,
    privacy_mode: bool = False,
    is_group: bool = False,
    allow_group_collab: bool = False,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a compact UX-1 waiting-choice card (`<项目> · 等你选择 · 还剩/已等 ...`)."""
    rid = str(req_id or "").strip()
    cid = str(conv_id or "").strip()
    sid = cid[:8].lower() if cid else ""

    if privacy_mode:
        if rid:
            eff_to = _safe_nonneg_int(remaining_sec, default=300) if remaining_sec is not None else 300
            card = build_ask_user_card(
                rid,
                question,
                list(options or ()),
                workspace_name=workspace_name,
                timeout_sec=eff_to or 300,
                privacy_mode=True,
                multi_select=multi_select,
                is_group=is_group,
                allow_group_collab=allow_group_collab,
            )
            if str(task_id or "").strip():
                card["task_id"] = sanitize_task_id(task_id)
            return card
        if cid:
            card = build_waiting_reminder_card(
                {
                    "conversation_id": cid,
                    "workspace_name": workspace_name,
                    "conversation_title": conv_title,
                },
                waiting_sec=max(1, _safe_nonneg_int(waiting_sec, default=15) or 15),
                privacy_mode=True,
            )
            if isinstance(card, dict):
                if str(task_id or "").strip():
                    card["task_id"] = sanitize_task_id(task_id)
                return card
        return _build_button_card(
            title="⏸️ 任务等待确认",
            desc="隐私保护模式",
            sub_title="隐私模式已隐藏项目、题目与选项，请在桌面端查看或先切换会话",
            buttons=[
                {"text": "查看待办", "style": 1, "key": encode_card_action("cmd", "pending")},
                {"text": "返回首页", "style": 2, "key": encode_card_action("cmd", "status")},
            ],
            task_id=task_id,
            task_prefix="wait",
        )

    ws = str(workspace_name or "").strip() or "任务"
    has_rem = (remaining_sec is not None) and (not isinstance(remaining_sec, bool))
    if has_rem:
        tail = f" · 等你选择 · 还剩 {_format_cn_countdown(remaining_sec)}"
    else:
        tail = f" · 等你选择 · 已等{_format_cn_countdown(waiting_sec)}"
    ws_budget = MAX_TITLE_CHARS - len(tail)
    if ws_budget >= 2:
        title = f"{clamp_text(ws, ws_budget)}{tail}"
    else:
        title = clamp_text(tail.lstrip(" ·"), MAX_TITLE_CHARS)

    clean_ctitle = str(conv_title or "").strip()
    clean_opts = [str(o or "").strip() for o in (options or ()) if str(o or "").strip()]
    hitems: list[tuple[str, str]] = []
    q_clean = clamp_text(str(question or "").strip(), 200)

    # Degraded multi-select ask fallback: NEVER emit single-tap ask:{rid}:{idx} buttons!
    if multi_select and rid:
        ex = "1,2" if len(clean_opts) <= 2 else "1,3"
        reply_hint = f"多选题：请回复编号组合（如 #{rid} {ex}）提交，超时转回电脑。"
        if is_group and allow_group_collab:
            desc = clamp_text(
                f"群内授权成员可答 · 任务 #{sid}" if sid else "群内授权成员可答 · 多选题",
                MAX_DESC_CHARS,
            )
        elif sid:
            desc = clamp_text(f"多选 · 任务 #{sid} {clean_ctitle}".strip(), MAX_DESC_CHARS)
        elif clean_ctitle:
            desc = clamp_text(f"多选题 · {clean_ctitle}", MAX_DESC_CHARS)
        else:
            desc = clamp_text(f"多选题：请回复编号组合（如 #{rid} {ex}）", MAX_DESC_CHARS)

        if q_clean:
            q_budget = MAX_SUB_TITLE_CHARS - len(reply_hint) - 1
            if q_budget >= 8:
                sub_title = f"{clamp_text(q_clean, q_budget)} {reply_hint}"
            else:
                sub_title = clamp_text(reply_hint, MAX_SUB_TITLE_CHARS)
        else:
            sub_title = clamp_text(reply_hint, MAX_SUB_TITLE_CHARS)

        for idx, opt in enumerate(clean_opts[:MAX_HITEMS], 1):
            hitems.append((f"选项{idx}", opt))

        cancel_key = encode_card_action("ask", f"{rid}:cancel")
        buttons = [{"text": "转回电脑", "style": 3, "key": cancel_key}]
        return _build_button_card(
            title=title,
            desc=desc,
            sub_title=sub_title,
            horizontal_items=hitems or None,
            buttons=buttons,
            task_id=task_id,
            task_prefix="ask",
        )

    if sid:
        desc = clamp_text(f"任务 #{sid} {clean_ctitle}".strip(), MAX_DESC_CHARS)
    elif clean_ctitle:
        desc = clamp_text(clean_ctitle, MAX_DESC_CHARS)
    elif multi_select:
        desc = "支持多选，可直接回复序号或点击选项"
    else:
        desc = ""

    hint = "也可引用这条消息回复。超时后回到电脑选择。"
    if q_clean:
        if len(q_clean) + 1 + len(hint) <= MAX_SUB_TITLE_CHARS:
            sub_title = f"{q_clean} {hint}"
        else:
            sub_title = clamp_text(q_clean, MAX_SUB_TITLE_CHARS)
            hitems.append(("提示", "可引用回复，超时转回电脑"))
    else:
        sub_title = hint

    buttons = []
    for idx, opt in enumerate(clean_opts[:5], 1):
        btn_raw = _REC_PREFIX_RE.sub("", opt).strip() or opt
        if len(btn_raw) <= MAX_BUTTON_TEXT_CHARS:
            btn_text = btn_raw
        else:
            btn_text = clamp_button_text(f"{idx}.{btn_raw}")
            hitems.append((f"选项{idx}", opt))
        key = (
            encode_card_action("ask", f"{rid}:{idx}")
            if rid
            else encode_card_action("wait_pick", f"{sid}:{idx}" if sid else str(idx))
        )
        buttons.append({"text": btn_text, "style": 1 if idx == 1 else 2, "key": key})

    cancel_key = (
        encode_card_action("ask", f"{rid}:cancel")
        if rid
        else encode_card_action("wait_pick", f"{sid}:pc" if sid else "pc")
    )
    buttons.append({"text": "转回电脑", "style": 3, "key": cancel_key})

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems or None,
        buttons=buttons,
        task_id=task_id,
        task_prefix="ask" if rid else "wait",
    )


def build_waiting_choice_card(
    event: dict[str, Any],
    *,
    waiting_sec: int = 15,
    remaining_sec: int | float | None = None,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    include_task_desc: bool = True,
    task_id: str = "",
) -> dict[str, Any] | None:
    """Build an interactive choice card for a conversation stuck in RUN_STATE_WAITING_FOR_USER with options."""
    if not isinstance(event, dict):
        return None
    if privacy_mode:
        return build_waiting_reminder_card(
            event,
            waiting_sec=waiting_sec,
            privacy_mode=True,
            include_workspace=include_workspace,
            include_task_desc=include_task_desc,
        )
    cid = str(event.get("conversation_id") or "").strip()
    if not cid:
        return None
    choice = event.get("waiting_choice")
    questions = choice.get("questions") if isinstance(choice, dict) else None
    if not isinstance(questions, list) or not questions or not isinstance(questions[0], dict):
        return build_waiting_reminder_card(
            event,
            waiting_sec=waiting_sec,
            privacy_mode=False,
            include_workspace=include_workspace,
            include_task_desc=include_task_desc,
        )

    q0 = questions[0]
    q_text = str(q0.get("question") or "").strip()
    raw_opts = q0.get("options") if isinstance(q0.get("options"), list) else []
    clean_opts = [str(o or "").strip() for o in raw_opts if str(o or "").strip()]
    if not clean_opts:
        return build_waiting_reminder_card(
            event,
            waiting_sec=waiting_sec,
            privacy_mode=False,
            include_workspace=include_workspace,
            include_task_desc=include_task_desc,
        )

    sid = cid[:8]
    ws_name = str(event.get("workspace_name") or "").strip() if include_workspace else ""
    conv_title = str(event.get("conversation_title") or "当前对话").strip()
    if (not include_task_desc) and event.get("title_from_user_input"):
        conv_title = "当前对话"
    header = str(q0.get("header") or "").strip()

    has_rem = (remaining_sec is not None) and (not isinstance(remaining_sec, bool))
    if has_rem:
        tail = f" · 等你选择 · 还剩 {_format_cn_countdown(remaining_sec)}"
    else:
        tail = f" · 等你选择 · 已等{_format_cn_countdown(max(1, _safe_nonneg_int(waiting_sec, default=15)))}"
    prefix = ws_name or header or "任务"
    prefix_budget = MAX_TITLE_CHARS - len(tail)
    if prefix_budget >= 2:
        title = f"{clamp_text(prefix, prefix_budget)}{tail}"
    else:
        title = clamp_text(tail.lstrip(" ·"), MAX_TITLE_CHARS)

    desc = clamp_text(f"任务 #{sid} {conv_title}".strip(), MAX_DESC_CHARS)

    hitems: list[tuple[str, str]] = []
    hint = "也可引用这条消息回复。超时后回到电脑选择。"
    q_clean = clamp_text(q_text, 200)
    if q_clean:
        if len(q_clean) + 1 + len(hint) <= MAX_SUB_TITLE_CHARS:
            sub_title = f"{q_clean} {hint}"
        else:
            sub_title = clamp_text(q_clean, MAX_SUB_TITLE_CHARS)
            hitems.append(("提示", "可引用回复，超时转回电脑"))
    else:
        sub_title = hint

    max_opt_btns = min(5, len(clean_opts))
    buttons: list[dict[str, Any]] = []
    rec_idx = q0.get("recommended_index")
    for idx, opt in enumerate(clean_opts[:max_opt_btns], 1):
        btn_raw = _REC_PREFIX_RE.sub("", opt).strip() or opt
        is_primary = (rec_idx == idx) if isinstance(rec_idx, int) else (idx == 1)
        if len(btn_raw) <= MAX_BUTTON_TEXT_CHARS:
            btn_text = btn_raw
        else:
            btn_text = clamp_button_text(f"{idx}.{btn_raw}")
            hitems.append((f"选项{idx}", opt))
        buttons.append(
            {
                "text": btn_text,
                "style": 1 if is_primary else 2,
                "key": encode_card_action("wait_pick", f"{sid}:{idx}"),
            }
        )

    buttons.append({"text": "转回电脑", "style": 3, "key": encode_card_action("wait_pick", f"{sid}:pc")})

    return _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems or None,
        buttons=buttons,
        task_id=task_id,
        task_prefix="wait",
    )


def build_ask_user_card(
    req_id: str,
    question: str,
    options: list[str] | None = None,
    *,
    title: str = "",
    workspace_name: str = "",
    timeout_sec: int = 300,
    allow_free_text: bool = True,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    cancel_text: str = "取消提问",
    multi_select: bool = False,
    is_group: bool = False,
    allow_group_collab: bool = False,
) -> dict[str, Any]:
    """Build a one-shot interactive card for an Agent-initiated /ask question."""
    rid = str(req_id or "").strip()
    clean_cancel = clamp_button_text(str(cancel_text or "取消提问").strip() or "取消提问")
    if privacy_mode:
        if is_group:
            sub_title = (
                "提问详情已隐藏（群内授权成员可答）。点「到私聊查看」仅发给你本人私聊；如需在群里公开请点「发到本群」并二次确认。"
                if allow_group_collab
                else "提问详情已隐藏。点「到私聊查看」仅发给你本人私聊；如需在群里公开请点「发到本群」并二次确认。"
            )
            return _build_button_card(
                title="❓ Agent 向你提问",
                desc="隐私保护 · 点「到私聊查看」仅本人可见",
                sub_title=sub_title,
                horizontal_items=[("提问ID", rid), ("超时", f"{int(timeout_sec)}秒")],
                buttons=[
                    {"text": "到私聊查看", "style": 1, "key": encode_card_action("ask_view_dm", rid)},
                    {"text": "发到本群", "style": 2, "key": encode_card_action("ask_view_pub", rid)},
                    {"text": clean_cancel, "style": 2, "key": encode_card_action("ask", f"{rid}:cancel")},
                ],
                task_prefix="ask",
            )
        return _build_button_card(
            title="❓ Agent 向你提问",
            desc=f"隐私模式 · {rid} ({int(timeout_sec)}s)",
            sub_title="当前已开启隐私模式，项目与问题内容已隐藏，请点击下方按钮主动查看并作答",
            horizontal_items=[("提问ID", rid), ("超时", f"{int(timeout_sec)}秒")],
            buttons=[
                {"text": "查看提问内容", "style": 1, "key": encode_card_action("ask_view", rid)},
                {"text": clean_cancel, "style": 3, "key": encode_card_action("ask", f"{rid}:cancel")},
            ],
            task_prefix="ask",
        )

    clean_opts = [str(o).strip() for o in (options or []) if str(o or "").strip()]
    ws = str(workspace_name or "").strip() if include_workspace else ""
    card_title = clamp_text(title or "❓ Agent 向你提问", MAX_TITLE_CHARS)

    if multi_select:
        ex = "1,2" if len(clean_opts) <= 2 else "1,3"
        reply_hint = (
            f"多选题：请回复编号组合（如 #{rid} {ex}）提交"
            if rid
            else f"多选题：请回复编号组合（如 {ex}）提交"
        )
        if is_group and allow_group_collab:
            desc_tail = f"群内授权成员可答 · 多选 ({int(timeout_sec)}s)"
        else:
            desc_tail = f"多选题 · 请回复编号组合 ({int(timeout_sec)}s)"
        desc = f"{clamp_text(ws, 10)} · {desc_tail}" if ws else desc_tail

        q_raw = clamp_text(question, 200)
        if q_raw:
            q_budget = MAX_SUB_TITLE_CHARS - len(reply_hint) - 1
            if q_budget >= 8:
                sub_title = f"{clamp_text(q_raw, q_budget)} {reply_hint}"
            else:
                sub_title = clamp_text(reply_hint, MAX_SUB_TITLE_CHARS)
        else:
            sub_title = clamp_text(reply_hint, MAX_SUB_TITLE_CHARS)

        hitems = [(f"选项{idx}", opt) for idx, opt in enumerate(clean_opts[:MAX_HITEMS], 1)]
        buttons = [
            {
                "text": clean_cancel,
                "style": 3,
                "key": encode_card_action("ask", f"{rid}:cancel"),
            }
        ]
        return _build_button_card(
            title=card_title,
            desc=desc,
            sub_title=sub_title,
            horizontal_items=hitems,
            buttons=buttons,
            task_prefix="ask",
        )

    if is_group and allow_group_collab:
        desc_tail = f"群内授权成员可答 ({int(timeout_sec)}s)"
        desc = f"{clamp_text(ws, 10)} · {desc_tail}" if ws else f"群内授权成员可答 · 请选择 ({int(timeout_sec)}s)"
    else:
        if allow_free_text:
            desc_tail = f"点击选项或直接回复 ({int(timeout_sec)}s)"
        else:
            desc_tail = f"请选择一项 ({int(timeout_sec)}s)"
        desc = f"{clamp_text(ws, 12)} · {desc_tail}" if ws else desc_tail

    buttons = []
    hitems = []
    if clean_opts:
        max_opt_btns = 6 if len(clean_opts) == 6 else 5
        for idx, opt in enumerate(clean_opts[:max_opt_btns], 1):
            btn_raw = re.sub(
                r"^\s*(?:[(（]\s*(?:recommended|推荐|首选)\s*[)）]|[\[【]\s*(?:recommended|推荐|首选)\s*[\]】])\s*",
                "",
                opt,
                flags=re.IGNORECASE,
            ).strip() or opt
            buttons.append(
                {
                    "text": clamp_button_text(f"{idx}.{btn_raw}"),
                    "style": 1 if idx == 1 else 2,
                    "key": encode_card_action("ask", f"{rid}:{idx}"),
                }
            )
            hitems.append((f"选项{idx}", opt))
        if len(buttons) < MAX_BUTTONS:
            buttons.append(
                {
                    "text": clean_cancel,
                    "style": 3,
                    "key": encode_card_action("ask", f"{rid}:cancel"),
                }
            )
    else:
        buttons.append(
            {
                "text": clean_cancel,
                "style": 3,
                "key": encode_card_action("ask", f"{rid}:cancel"),
            }
        )

    return _build_button_card(
        title=card_title,
        desc=desc,
        sub_title=clamp_text(question, MAX_SUB_TITLE_CHARS),
        horizontal_items=hitems,
        buttons=buttons,
        task_prefix="ask",
    )


def build_ask_public_reveal_confirm_card(
    req_id: str,
    *,
    task_id: str = "",
) -> dict[str, Any]:
    """Build Step-2 confirmation card before revealing a privacy-masked ask card publicly in a group."""
    rid = _WHITESPACE_RE.sub("", _CONTROL_CHAR_RE.sub("", str(req_id or ""))).strip() or "ask"
    return _build_button_card(
        title="确认将提问内容发到本群？",
        desc="确认后群内所有成员都将看到详情",
        sub_title="若仅需自己查看，请点「取消」后改用「到私聊查看」。",
        horizontal_items=[("提问ID", rid)],
        buttons=[
            {"text": "确认发到本群", "style": 3, "key": encode_card_action("ask_view_pub_confirm", rid)},
            {"text": "取消", "style": 2, "key": encode_card_action("ask_view_pub_cancel", rid)},
        ],
        task_id=task_id,
        task_prefix="askpub",
    )


# ---------------------------------------------------------------------------
# In-place card updater, lock policy & event callback parser
# ---------------------------------------------------------------------------

_REUSABLE_CARD_ACTIONS = frozenset({
    "cmd",
    "proj",
    "proj_id",
    "proj_page",
    "ptask_proj",
    "ptask_page",
    "running_page",
    "pending_page",
    "pend_open",
    "bgtasks_page",
    "conv_full",
    "conv_detail",
    "conv_files",
    "conv_fpick",
    "conv_pfiles",
    "conv_fsend",
    "conv_pfiles_send",
    "conv_use",
    "conv_prog",
    "conv_peek",
    "conv_bg",
    "conv_fg",
    "task_bg",
    "task_stop",
    "task_detail",
    "cfg",
    "file",
    "fbr",
    "fbr_open",
    "fbr_send",
    "send_newfile",
})


_APV_LOCKING_CMD_MARKERS: tuple[str, ...] = (
    "暂停",
    "失败",
    "失效",
    "过期",
    "超时",
    "锁定",
    "已处理",
    "拦截",
    "拒绝",
    "无效",
    "仅发起人",
    "不可用",
)


def should_lock_card_after_action(
    action: str,
    arg: str = "",
    *,
    cmd_text: str = "",
    rc_enabled: bool = True,
) -> bool:
    """Return True when a clicked card should freeze with `replace_text`, False to keep buttons clickable.

    - One-shot confirmations / destructive dispatches (`route`, `fconfirm`, `retry`, `unread`, `media`, `ptask`,
      `vfiles`, `vask`, `vwait`, `wait_pick`, `mtask`, `fb_act`, oneshot `push_act`, final `apv` allow/session_confirm/deny),
      expired/noop clicks, and paused-remote-control rejections return True.
    - Multi-option browsing & navigation cards (`cmd`, `proj`, `proj_id`, `ptask_proj`, `conv_*`, `cfg`, `file`,
      reusable `push_act` such as `newfiles:*`, and in-place `apv` Step-1/Step-2 toggles `session:`/`session_cancel:`)
      return False so cards stay interactive.
    """
    act = str(action or "").strip().lower()
    val = str(arg or "").strip().lower()
    if not rc_enabled:
        paused_readonly = (
            (act, val) in (
                ("cmd", "status"),
                ("cmd", "help"),
                ("cmd", "running"),
                ("cmd", "dashboard"),
                ("cmd", "settings"),
                ("cmd", "pending"),
                ("cmd", "bgtasks"),
                ("cmd", "quota"),
            )
            or act in ("conv_prog", "pending_page", "bgtasks_page", "conv_peek", "task_detail")
            or (act == "cfg" and val.startswith("view:"))
        )
        if not paused_readonly:
            return True
    clean_cmd = str(cmd_text or "").strip()
    if not clean_cmd:
        return True
    if act == "apv":
        if val.startswith(("session:", "session_cancel:")):
            if any(marker in clean_cmd for marker in _APV_LOCKING_CMD_MARKERS):
                return True
            return False
        return True
    if act == "push_act":
        from plan1_smart_push import is_oneshot_push_action

        return bool(is_oneshot_push_action(arg))
    if act == "fsel":
        sub = val.partition(":")[0]
        return sub in ("analyze", "clear")
    if act == "unread":
        return not val.startswith("verify:")
    if act in ("ask_view_dm", "ask_view_pub", "ask_view_pub_cancel"):
        return False
    if act == "conv_more":
        return True
    return act not in _REUSABLE_CARD_ACTIONS


def build_updated_card(
    task_id: str,
    *,
    original_card: dict[str, Any] | None = None,
    replace_text: str = "已处理",
    status_title: str = "",
    status_desc: str = "",
    title_override: str = "",
    desc_override: str = "",
    sub_title_override: str = "",
    lock_buttons: bool = True,
    clicked_key: str = "",
    buttons_override: list[dict[str, Any]] | None = None,
    horizontal_items_override: list[tuple[str, str]] | list[dict[str, Any]] | None = None,
    quote_area_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct an updated `button_interaction` card for in-place refresh.

    When `lock_buttons=True` (default), sets `replace_text` to freeze all buttons cleanly.
    When `lock_buttons=False` and `original_card` (or `buttons_override`) has valid buttons,
    omits `replace_text` so buttons remain clickable and records the latest action in `sub_title_text`.
    """
    clean_tid = sanitize_task_id(task_id)
    orig = original_card if isinstance(original_card, dict) else {}

    orig_source = orig.get("source")
    source = dict(orig_source) if isinstance(orig_source, dict) and orig_source else dict(DEFAULT_SOURCE)

    orig_mt = orig.get("main_title") if isinstance(orig.get("main_title"), dict) else {}
    effective_title = title_override if str(title_override or "").strip() else status_title
    effective_desc = desc_override if str(desc_override or "").strip() else status_desc
    title = (
        clamp_text(effective_title, MAX_TITLE_CHARS)
        if str(effective_title or "").strip()
        else clamp_text(str(orig_mt.get("title") or ""), MAX_TITLE_CHARS)
    ) or "操作已处理"
    desc = (
        clamp_text(effective_desc, MAX_DESC_CHARS)
        if str(effective_desc or "").strip()
        else clamp_text(str(orig_mt.get("desc") or ""), MAX_DESC_CHARS)
    )
    main_title: dict[str, str] = {"title": title}
    if desc:
        main_title["desc"] = desc

    clean_replace = clamp_text(replace_text, MAX_REPLACE_TEXT_CHARS) or "已处理"
    clean_clicked = str(clicked_key or "").strip()

    raw_btn_src = (
        list(buttons_override)
        if isinstance(buttons_override, list)
        else (orig.get("button_list") if isinstance(orig.get("button_list"), list) else [])
    )
    updated_buttons: list[dict[str, Any]] = []
    if raw_btn_src:
        if lock_buttons:
            btn_inputs = [
                {
                    "text": b.get("text", "操作"),
                    "style": 2,
                    "key": b.get("key", ""),
                }
                for b in raw_btn_src
                if isinstance(b, dict)
            ]
        else:
            btn_inputs = []
            for b in raw_btn_src:
                if not isinstance(b, dict):
                    continue
                b_key = str(b.get("key") or "").strip()
                b_style = _normalize_style(b.get("style"), default=2)
                if buttons_override is None and clean_clicked and b_key == clean_clicked and b_style == 1:
                    b_style = 2
                btn_inputs.append(
                    {
                        "text": b.get("text", "操作"),
                        "style": b_style,
                        "key": b_key,
                    }
                )
        try:
            updated_buttons = _normalize_buttons(btn_inputs)
        except ValueError:
            updated_buttons = []

    effective_lock = bool(lock_buttons) or (not updated_buttons)
    if not updated_buttons:
        updated_buttons = [
            {
                "text": clamp_button_text(clean_replace, MAX_BUTTON_TEXT_CHARS) or "已处理",
                "style": 2,
                "key": encode_card_action("done", clean_tid[:32]),
            }
        ]

    card: dict[str, Any] = {
        "card_type": "button_interaction",
        "task_id": clean_tid,
        "source": source,
        "main_title": main_title,
    }

    orig_sub = clamp_text(str(orig.get("sub_title_text") or ""), MAX_SUB_TITLE_CHARS)
    clean_sub_override = clamp_text(str(sub_title_override or ""), MAX_SUB_TITLE_CHARS)
    if clean_sub_override:
        card["sub_title_text"] = clean_sub_override
    elif not effective_lock:
        if (not orig_sub) or orig_sub.startswith("最近操作："):
            card["sub_title_text"] = clamp_text(
                f"最近操作：{clean_replace} · 可继续点其他选项",
                MAX_SUB_TITLE_CHARS,
            )
        else:
            card["sub_title_text"] = orig_sub
    elif orig_sub:
        card["sub_title_text"] = orig_sub

    if quote_area_override is not None:
        q_area = _normalize_quote_area(quote_area_override)
        if q_area:
            card["quote_area"] = q_area
    else:
        orig_quote = orig.get("quote_area")
        if isinstance(orig_quote, dict) and orig_quote:
            card["quote_area"] = dict(orig_quote)

    if horizontal_items_override is not None:
        hlist = _normalize_horizontal_items(horizontal_items_override)
        if hlist:
            card["horizontal_content_list"] = hlist
    else:
        orig_hlist = orig.get("horizontal_content_list")
        if isinstance(orig_hlist, list) and orig_hlist:
            hlist = _normalize_horizontal_items(orig_hlist)
            if hlist:
                card["horizontal_content_list"] = hlist

    card["button_list"] = updated_buttons
    if effective_lock:
        card["replace_text"] = clean_replace
    return card


def build_update_msg_frame(
    req_id: str,
    updated_card: dict[str, Any],
    userids: list[str] | None = None,
) -> dict[str, Any]:
    """Build the exact WeCom AI Bot `aibot_respond_update_msg` WebSocket frame."""
    body: dict[str, Any] = {
        "response_type": "update_template_card",
        "template_card": dict(updated_card),
    }
    if userids:
        clean_users = [str(u).strip() for u in userids if str(u or "").strip()]
        if clean_users:
            body["userids"] = clean_users
    return {
        "cmd": "aibot_respond_update_msg",
        "headers": {"req_id": str(req_id or "").strip()},
        "body": body,
    }


def _normalize_selected_items(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        for key in ("selected_item", "SelectedItem"):
            if key in raw and raw[key] is not None:
                inner = raw[key]
                if isinstance(inner, list):
                    return [item for item in inner if isinstance(item, dict)]
                if isinstance(inner, dict):
                    return [inner]
                return []
        return [raw] if raw else []
    return []


def extract_template_card_event(body: dict[str, Any]) -> dict[str, Any] | None:
    """Extract `event_key`, `task_id`, `card_type`, `selected_items` from callback body.

    Supports both official nested `body["event"]["template_card_event"]` and flat
    `body["event"]` / `body` layouts for maximum protocol resilience.
    """
    if not isinstance(body, dict):
        return None

    event_obj = body.get("event") if isinstance(body.get("event"), dict) else {}
    event_type = str(
        event_obj.get("eventtype")
        or event_obj.get("event_type")
        or body.get("eventtype")
        or body.get("event_type")
        or ""
    ).strip().lower()
    if event_type and event_type != "template_card_event":
        return None

    nested_sources: list[dict[str, Any]] = []
    for candidate in (
        event_obj.get("template_card_event"),
        body.get("template_card_event"),
        event_obj,
        body,
    ):
        if isinstance(candidate, dict) and candidate:
            nested_sources.append(candidate)

    def _pick_str(*names: str) -> str:
        for src in nested_sources:
            for name in names:
                val = src.get(name)
                if val is not None and str(val).strip():
                    return str(val).strip()
        return ""

    def _pick_raw(*names: str) -> Any:
        for src in nested_sources:
            for name in names:
                if name in src and src[name] is not None:
                    return src[name]
        return None

    event_key = _pick_str("event_key", "EventKey")
    task_id = _pick_str("task_id", "TaskId")
    card_type = _pick_str("card_type", "CardType")
    raw_selected = _pick_raw("selected_items", "SelectedItems")

    if not event_key and not task_id:
        return None

    return {
        "event_key": event_key,
        "task_id": task_id,
        "card_type": card_type,
        "selected_items": _normalize_selected_items(raw_selected),
    }
