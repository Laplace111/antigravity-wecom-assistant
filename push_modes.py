"""UX 3: Three-Tier Push Modes (三级推送模式) policy engine.

Standard-library only module (zero local imports, zero circular imports) serving as
the single source of truth for minimal / standard / detailed push modes, chat-type
inference, hierarchical scope overrides, effective config synthesis, and fast hook
dispatch checks.
"""
from __future__ import annotations

import math
import re
from typing import Any

__all__ = [
    "VALID_PUSH_MODES",
    "VALID_OVERRIDE_SCOPES",
    "MAX_PUSH_MODE_OVERRIDES",
    "PUSH_MODE_LABELS",
    "PUSH_MODE_SHORT_LABELS",
    "PUSH_MODE_DESCRIPTIONS",
    "PUSH_MODE_ALIASES",
    "PUSH_MODE_PRESET_MOBILE_UPDATES",
    "PUSH_MODE_PRESET_DESKTOP_UPDATES",
    "normalize_push_mode",
    "format_push_mode_label",
    "build_push_mode_override_key",
    "infer_chat_type",
    "resolve_effective_push_policy",
    "build_effective_push_cfg",
    "has_detailed_push_mode_for_event",
]

VALID_PUSH_MODES: tuple[str, ...] = ("minimal", "standard", "detailed")
VALID_OVERRIDE_SCOPES: tuple[str, ...] = ("conv", "chat", "project", "bot")
MAX_PUSH_MODE_OVERRIDES: int = 200

PUSH_MODE_LABELS: dict[str, str] = {
    "minimal": "极简",
    "standard": "标准",
    "detailed": "详细",
}

PUSH_MODE_SHORT_LABELS: dict[str, str] = {
    "minimal": "极简",
    "standard": "标准",
    "detailed": "详细",
}

PUSH_MODE_DESCRIPTIONS: dict[str, str] = {
    "minimal": "仅完成、异常、待确认（日常后台运行）",
    "standard": "关键阶段、结果摘要、产物（推荐默认）",
    "detailed": "实时进度、工具活动、详细结果（调试/重要任务）",
}

PUSH_MODE_ALIASES: dict[str, str] = {
    # minimal
    "极简": "minimal",
    "精简": "minimal",
    "仅结果": "minimal",
    "静默": "minimal",
    "minimal": "minimal",
    "min": "minimal",
    "quiet": "minimal",
    # standard
    "标准": "standard",
    "默认": "standard",
    "关键进度": "standard",
    "均衡": "standard",
    "standard": "standard",
    "std": "standard",
    "normal": "standard",
    "default": "standard",
    # detailed
    "详细": "detailed",
    "完整": "detailed",
    "全量": "detailed",
    "调试": "detailed",
    "实时": "detailed",
    "detailed": "detailed",
    "detail": "detailed",
    "full": "detailed",
    "verbose": "detailed",
    "debug": "detailed",
}

PUSH_MODE_PRESET_MOBILE_UPDATES: dict[str, dict[str, Any]] = {
    "minimal": {
        "push_mode": "minimal",
        "reply_digest_mode": "brief",
        "max_reply_chars": 150,
        "wecom_bot_stream_progress_enabled": False,
        "push_coalesce_enabled": True,
    },
    "standard": {
        "push_mode": "standard",
        "reply_digest_mode": "summary",
        "max_reply_chars": 400,
        "wecom_bot_stream_progress_enabled": True,
        "push_coalesce_enabled": False,
    },
    "detailed": {
        "push_mode": "detailed",
        "reply_digest_mode": "full",
        "max_reply_chars": 3000,
        "wecom_bot_stream_progress_enabled": True,
        "push_coalesce_enabled": False,
    },
}

PUSH_MODE_PRESET_DESKTOP_UPDATES: dict[str, dict[str, Any]] = {
    "minimal": {
        **PUSH_MODE_PRESET_MOBILE_UPDATES["minimal"],
        "wecom_bot_push_action_card": "smart",
        "include_task_desc": False,
        "include_model": False,
        "notify_on_session_start": False,
        "skip_non_idle_stop": True,
    },
    "standard": {
        **PUSH_MODE_PRESET_MOBILE_UPDATES["standard"],
        "wecom_bot_push_action_card": "smart",
        "include_task_desc": False,
        "include_model": False,
        "notify_on_session_start": False,
        "skip_non_idle_stop": True,
    },
    "detailed": {
        **PUSH_MODE_PRESET_MOBILE_UPDATES["detailed"],
        "wecom_bot_push_action_card": "always",
        "include_task_desc": True,
        "include_model": True,
        "notify_on_session_start": True,
        "skip_non_idle_stop": False,
    },
}

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_INHERIT_TOKENS: frozenset[str] = frozenset(
    {"inherit", "跟随", "跟随默认", "跟随全局", "继承", "继承默认"}
)
_GROUP_TYPE_ALIASES: frozenset[str] = frozenset({"group", "groupchat", "群", "群聊"})
_SINGLE_TYPE_ALIASES: frozenset[str] = frozenset({"single", "private", "dm", "私聊", "单聊"})
_WL_SPLIT_RE = re.compile(r"[,，\s]+")


def _clean_token(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    return _CONTROL_CHAR_RE.sub("", str(value)).strip()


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


def _as_int(value: Any, default: int, min_val: int, max_val: int) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        num = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(min_val, min(max_val, num))


def _make_bot_chat_key(
    chatid: str,
    bot_id: str = "",
    cfg: dict[str, Any] | None = None,
) -> str:
    """Pure stdlib mirror of `config_store.make_bot_chat_key` without circular imports."""
    cid = _clean_token(chatid)
    bid = _clean_token(bot_id)
    if not cid:
        return ""
    if cid.startswith("bot:"):
        return cid
    if not bid or bid == "primary":
        return cid
    if isinstance(cfg, dict):
        primary_bid = _clean_token(cfg.get("wecom_bot_id"))
        if primary_bid and bid == primary_bid:
            return cid
        raw_bots = cfg.get("wecom_project_bots")
        if isinstance(raw_bots, list):
            for item in raw_bots:
                if isinstance(item, dict) and _clean_token(item.get("bot_id")) == bid:
                    return f"bot:{bid}:{cid}"
    return cid


def normalize_push_mode(
    value: Any,
    *,
    allow_empty: bool = False,
    default: str = "standard",
) -> str:
    """Normalize any Chinese/English push mode token into a canonical mode or `""`."""
    if allow_empty and default == "":
        fallback = ""
    elif isinstance(default, str) and default.strip().lower() in VALID_PUSH_MODES:
        fallback = default.strip().lower()
    else:
        fallback = "" if allow_empty else "standard"

    if value is None or isinstance(value, bool):
        return "" if allow_empty else fallback

    raw = str(value)
    if _CONTROL_CHAR_RE.search(raw):
        return fallback
    norm = raw.strip().lower()
    if not norm:
        return "" if allow_empty else fallback

    if allow_empty and norm in _INHERIT_TOKENS:
        return ""
    if norm in VALID_PUSH_MODES:
        return norm
    if norm in PUSH_MODE_ALIASES:
        return PUSH_MODE_ALIASES[norm]
    if norm.endswith("模式") and norm[:-2] in PUSH_MODE_ALIASES:
        return PUSH_MODE_ALIASES[norm[:-2]]
    return fallback


def format_push_mode_label(mode: str, *, short: bool = False) -> str:
    """Return human-friendly Chinese label for a push mode (or empty inherit sentinel)."""
    if not isinstance(mode, str) or not mode.strip():
        return "跟随" if short else "跟随默认"
    norm = normalize_push_mode(mode, allow_empty=True, default="")
    if not norm:
        return "跟随" if short else "跟随默认"
    return PUSH_MODE_SHORT_LABELS[norm] if short else PUSH_MODE_LABELS[norm]


def build_push_mode_override_key(
    scope: str,
    identifier: str,
    *,
    bot_id: str = "",
    cfg: dict[str, Any] | None = None,
) -> str:
    """Build a canonical override dictionary key (`conv|chat|project|bot:<id>`), or `""` if invalid."""
    sc = _clean_token(scope).lower()
    if sc not in VALID_OVERRIDE_SCOPES:
        return ""
    ident = _clean_token(identifier)
    if not ident:
        return ""
    if sc == "conv":
        body = ident.lower()
    elif sc == "chat":
        body = ident if ident.startswith("bot:") else _make_bot_chat_key(ident, bot_id, cfg)
    else:
        body = ident
    if not body or len(body) > 140:
        return ""
    return f"{sc}:{body}"


def infer_chat_type(
    chat_id: str = "",
    cfg: dict[str, Any] | None = None,
    route_info: dict[str, Any] | None = None,
    *,
    explicit_chat_type: str = "",
    sender_userid: str = "",
) -> str:
    """Infer whether a WeCom target is a `"group"` or `"single"` chat."""
    exp = _clean_token(explicit_chat_type).lower()
    if exp in _GROUP_TYPE_ALIASES:
        return "group"
    if exp in _SINGLE_TYPE_ALIASES:
        return "single"

    if isinstance(route_info, dict):
        rt_ct = _clean_token(route_info.get("chattype") or route_info.get("chat_type")).lower()
        if rt_ct in _GROUP_TYPE_ALIASES:
            return "group"
        if rt_ct in _SINGLE_TYPE_ALIASES:
            return "single"

    cid = _clean_token(chat_id)
    if cid.startswith("bot:") and cid.count(":") >= 2:
        raw_cid = cid.split(":", 2)[2].strip()
    else:
        raw_cid = cid

    snd = _clean_token(sender_userid)
    if raw_cid and snd and raw_cid.lower() != snd.lower():
        return "group"

    if isinstance(route_info, dict):
        r_sender = _clean_token(route_info.get("sender_userid"))
        r_src = _clean_token(route_info.get("source_chatid"))
        if r_src and r_sender and r_src.lower() != r_sender.lower():
            if not raw_cid or raw_cid == r_src:
                return "group"

    low = raw_cid.lower()
    if low.startswith(("wr", "chat:", "group:")):
        return "group"

    if raw_cid and isinstance(cfg, dict):
        raw_wl = str(cfg.get("wecom_bot_allowed_users") or "").strip()
        wl_set = {x.strip().lower() for x in _WL_SPLIT_RE.split(raw_wl) if x.strip()}
        if wl_set and low not in wl_set and len(raw_cid) >= 16:
            return "group"

    return "single"


def _lookup_override(overrides: dict[str, Any], key: str) -> str:
    if not key or not overrides:
        return ""
    val = overrides.get(key)
    if val is not None:
        return normalize_push_mode(val, allow_empty=True, default="")
    if key.startswith("conv:"):
        target_low = key.lower()
        for k, v in overrides.items():
            if isinstance(k, str) and k.strip().lower() == target_low:
                return normalize_push_mode(v, allow_empty=True, default="")
    return ""


def _lookup_project_bot_mode(cfg: dict[str, Any], bot_id: str) -> str:
    bid = _clean_token(bot_id)
    if not bid or not isinstance(cfg, dict):
        return ""
    raw_bots = cfg.get("wecom_project_bots")
    if not isinstance(raw_bots, list):
        return ""
    for item in raw_bots:
        if not isinstance(item, dict):
            continue
        if _clean_token(item.get("bot_id")) == bid or _clean_token(item.get("id")) == bid:
            return normalize_push_mode(item.get("push_mode"), allow_empty=True, default="")
    return ""


def resolve_effective_push_policy(
    cfg: dict[str, Any] | None,
    *,
    conv_id: str = "",
    chat_id: str = "",
    chat_type: str = "",
    bot_id: str = "",
    project_id: str = "",
    route_info: dict[str, Any] | None = None,
    sender_userid: str = "",
    is_backgrounded: bool = False,
) -> dict[str, Any]:
    """Resolve the effective push mode and behavioral policy for a specific delivery scope.

    Precedence:
        1. Explicit `conv:<conv_id_lower>` override in `push_mode_overrides`
        2. `is_backgrounded=True` (forces `"minimal"`, `source="background"`)
        3. `chat:<bot_chat_key>` (and fallback `chat:<chat_id>`) in `push_mode_overrides`
        4. `project:<project_id>` in `push_mode_overrides`
        5. `bot:<bot_id>` in `push_mode_overrides` OR matching `wecom_project_bots[*]["push_mode"]`
        6. `chat_type == "group"` -> `cfg.get("push_mode_group", "minimal")` (empty inherits global)
        7. Global `cfg.get("push_mode", "standard")`
    """
    data = cfg if isinstance(cfg, dict) else {}
    raw_ov = data.get("push_mode_overrides")
    overrides = raw_ov if isinstance(raw_ov, dict) else {}

    resolved_chat_type = infer_chat_type(
        chat_id=chat_id,
        cfg=data,
        route_info=route_info,
        explicit_chat_type=chat_type,
        sender_userid=sender_userid,
    )

    mode = ""
    source = "global"

    # 1. Explicit conversation override (even overrides backgrounded state)
    conv_key = build_push_mode_override_key("conv", conv_id)
    conv_mode = _lookup_override(overrides, conv_key)
    if conv_mode:
        mode = conv_mode
        source = "conv"
    # 2. Backgrounded task forces minimal unless conv override was explicitly set
    elif bool(is_backgrounded):
        mode = "minimal"
        source = "background"
    else:
        # 3. Chat override (bot-prefixed key first, then bare chat_id fallback)
        clean_chat = _clean_token(chat_id)
        chat_key = build_push_mode_override_key("chat", clean_chat, bot_id=bot_id, cfg=data)
        chat_mode = _lookup_override(overrides, chat_key)
        if not chat_mode and clean_chat:
            bare_key = f"chat:{clean_chat}"
            if bare_key != chat_key:
                chat_mode = _lookup_override(overrides, bare_key)
            if not chat_mode and clean_chat.startswith("bot:") and clean_chat.count(":") >= 2:
                bare_cid = clean_chat.split(":", 2)[2].strip()
                if bare_cid:
                    chat_mode = _lookup_override(overrides, f"chat:{bare_cid}")
        if chat_mode:
            mode = chat_mode
            source = "chat"

        # 4. Project override
        if not mode:
            proj_key = build_push_mode_override_key("project", project_id)
            proj_mode = _lookup_override(overrides, proj_key)
            if proj_mode:
                mode = proj_mode
                source = "project"

        # 5. Bot override (overrides dict or matching wecom_project_bots[*]["push_mode"])
        if not mode:
            bot_key = build_push_mode_override_key("bot", bot_id)
            bot_mode = _lookup_override(overrides, bot_key)
            if not bot_mode:
                bot_mode = _lookup_project_bot_mode(data, bot_id)
            if bot_mode:
                mode = bot_mode
                source = "bot"

        # 6. Group chat default (empty string inherits global)
        if not mode and resolved_chat_type == "group":
            raw_group = data.get("push_mode_group", "minimal")
            group_mode = normalize_push_mode(raw_group, allow_empty=True, default="minimal")
            if group_mode:
                mode = group_mode
                source = "group"

        # 7. Global fallback
        if not mode:
            mode = normalize_push_mode(data.get("push_mode", "standard"), allow_empty=False, default="standard")
            source = "global"

    # Base config values (used for backward-compatible standard global mode and bounds)
    privacy_on = _as_bool(data.get("privacy_mode"), default=False)
    base_digest = str(data.get("reply_digest_mode") or "summary").strip().lower()
    if base_digest not in ("brief", "summary", "full"):
        base_digest = "summary"
    base_max_reply = _as_int(data.get("max_reply_chars"), 400, 100, 50000)
    base_stream = _as_bool(data.get("wecom_bot_stream_progress_enabled"), default=True)
    base_poll = float(_as_int(data.get("wecom_bot_progress_poll_interval_sec"), 3, 2, 15))
    base_coalesce = _as_bool(data.get("push_coalesce_enabled"), default=False)
    base_coalesce_win = _as_int(data.get("push_coalesce_window_sec"), 6, 0, 60)
    base_include_task = _as_bool(data.get("include_task_desc"), default=False)
    base_include_model = _as_bool(data.get("include_model"), default=False)
    base_include_latest = _as_bool(data.get("include_latest_reply"), default=True)
    base_include_footer = _as_bool(data.get("include_footer_hint"), default=False)
    base_interactive = _as_bool(data.get("wecom_bot_interactive_cards"), default=True)
    base_action_card = str(data.get("wecom_bot_push_action_card") or "smart").strip().lower()
    if base_action_card not in ("smart", "always", "off"):
        base_action_card = "smart"
    base_session_start = _as_bool(data.get("notify_on_session_start"), default=False)
    base_skip_non_idle = _as_bool(data.get("skip_non_idle_stop"), default=True)

    if mode == "minimal":
        stream_enabled = False
        progress_granularity = "off"
        progress_max_steps = 0
        progress_include_thinking = False
        progress_poll_interval_sec = max(base_poll, 5.0)
        reply_digest_mode = "brief"
        max_reply_chars = max(100, min(base_max_reply, 150))
        include_latest_reply = base_include_latest
        include_task_desc = False
        include_model = False
        include_footer_hint = False
        compact_buttons = True
        push_action_card = "off" if (not base_interactive or base_action_card == "off") else "smart"
        allow_session_start = False
        skip_non_idle_stop = True
        coalesce_enabled = base_coalesce if source in ("global", "group") else (base_coalesce_win > 0)
        coalesce_window_sec = base_coalesce_win
        mode_overrides_format = True

    elif mode == "detailed":
        stream_enabled = base_stream if source == "global" else True
        progress_granularity = "full" if stream_enabled else "off"
        progress_max_steps = 6 if stream_enabled else 0
        progress_include_thinking = stream_enabled
        progress_poll_interval_sec = base_poll
        reply_digest_mode = "full"
        max_reply_chars = max(base_max_reply, 3000)
        include_latest_reply = True
        include_task_desc = False if privacy_on else True
        include_model = False if privacy_on else True
        include_footer_hint = base_include_footer
        compact_buttons = False
        push_action_card = "always" if base_interactive else "off"
        allow_session_start = True
        skip_non_idle_stop = False
        coalesce_enabled = False
        coalesce_window_sec = base_coalesce_win
        mode_overrides_format = True

    elif source == "global":
        # CRITICAL BACKWARD COMPATIBILITY: default global "standard" preserves every individual cfg flag.
        stream_enabled = base_stream
        progress_granularity = "milestone" if stream_enabled else "off"
        progress_max_steps = 5 if stream_enabled else 0
        progress_include_thinking = stream_enabled
        progress_poll_interval_sec = base_poll
        reply_digest_mode = base_digest
        max_reply_chars = base_max_reply
        include_latest_reply = base_include_latest
        include_task_desc = False if privacy_on else base_include_task
        include_model = False if privacy_on else base_include_model
        include_footer_hint = base_include_footer
        compact_buttons = False
        push_action_card = base_action_card
        allow_session_start = base_session_start
        skip_non_idle_stop = base_skip_non_idle
        coalesce_enabled = base_coalesce
        coalesce_window_sec = base_coalesce_win
        mode_overrides_format = False

    else:
        # Scoped override explicitly set to "standard" (even when global is minimal/detailed).
        stream_enabled = True
        progress_granularity = "milestone"
        progress_max_steps = 2
        progress_include_thinking = True
        progress_poll_interval_sec = max(base_poll, 3.0)
        reply_digest_mode = "summary"
        max_reply_chars = 400
        include_latest_reply = True
        include_task_desc = False
        include_model = False
        include_footer_hint = False
        compact_buttons = False
        push_action_card = "off" if (not base_interactive or base_action_card == "off") else "smart"
        allow_session_start = False
        skip_non_idle_stop = True
        coalesce_enabled = False
        coalesce_window_sec = base_coalesce_win
        mode_overrides_format = True

    return {
        "mode": mode,
        "label": format_push_mode_label(mode),
        "source": source,
        "chat_type": resolved_chat_type,
        "stream_progress_enabled": stream_enabled,
        "progress_granularity": progress_granularity,
        "progress_max_steps": progress_max_steps,
        "progress_include_thinking": progress_include_thinking,
        "progress_poll_interval_sec": progress_poll_interval_sec,
        "reply_digest_mode": reply_digest_mode,
        "max_reply_chars": max_reply_chars,
        "include_latest_reply": include_latest_reply,
        "include_task_desc": include_task_desc,
        "include_model": include_model,
        "include_footer_hint": include_footer_hint,
        "compact_buttons": compact_buttons,
        "push_action_card": push_action_card,
        "allow_session_start": allow_session_start,
        "skip_non_idle_stop": skip_non_idle_stop,
        "coalesce_enabled": coalesce_enabled,
        "coalesce_window_sec": coalesce_window_sec,
        "mode_overrides_format": mode_overrides_format,
    }


def build_effective_push_cfg(
    cfg: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Return a shallow copy of `cfg` with `policy` applied, strictly enforcing sticky privacy."""
    base = dict(cfg) if isinstance(cfg, dict) else {}
    pol = policy if isinstance(policy, dict) else {}

    if "stream_progress_enabled" in pol:
        base["wecom_bot_stream_progress_enabled"] = bool(pol["stream_progress_enabled"])
    if "progress_poll_interval_sec" in pol:
        try:
            base["wecom_bot_progress_poll_interval_sec"] = max(
                2, min(15, int(round(float(pol["progress_poll_interval_sec"]))))
            )
        except (TypeError, ValueError):
            pass
    if pol.get("reply_digest_mode") in ("brief", "summary", "full"):
        base["reply_digest_mode"] = str(pol["reply_digest_mode"])
    if "max_reply_chars" in pol:
        base["max_reply_chars"] = _as_int(pol["max_reply_chars"], 400, 100, 50000)
    if "include_latest_reply" in pol:
        base["include_latest_reply"] = bool(pol["include_latest_reply"])
    if "include_task_desc" in pol:
        base["include_task_desc"] = bool(pol["include_task_desc"])
    if "include_model" in pol:
        base["include_model"] = bool(pol["include_model"])
    if "include_footer_hint" in pol:
        base["include_footer_hint"] = bool(pol["include_footer_hint"])
    if pol.get("push_action_card") in ("smart", "always", "off"):
        base["wecom_bot_push_action_card"] = str(pol["push_action_card"])
    if "allow_session_start" in pol:
        base["notify_on_session_start"] = bool(pol["allow_session_start"])
    if "skip_non_idle_stop" in pol:
        base["skip_non_idle_stop"] = bool(pol["skip_non_idle_stop"])
    if "coalesce_enabled" in pol:
        base["push_coalesce_enabled"] = bool(pol["coalesce_enabled"])
    if "coalesce_window_sec" in pol:
        base["push_coalesce_window_sec"] = _as_int(pol["coalesce_window_sec"], 6, 0, 60)

    # STICKY PRIVACY INVARIANT: privacy_mode=True must NEVER be relaxed by any push mode.
    if _as_bool(cfg.get("privacy_mode") if isinstance(cfg, dict) else False, default=False):
        base["privacy_mode"] = True
        base["include_task_desc"] = False
        base["include_model"] = False
        base["include_workspace"] = False

    return base


def has_detailed_push_mode_for_event(
    cfg: dict[str, Any] | None,
    event: dict[str, Any] | None = None,
) -> bool:
    """Fast O(N) check for `hook_dispatch.py`: True if any active scope uses `"detailed"`."""
    if not isinstance(cfg, dict):
        return False

    if normalize_push_mode(cfg.get("push_mode", "standard"), allow_empty=False, default="standard") == "detailed":
        return True

    if normalize_push_mode(cfg.get("push_mode_group", "minimal"), allow_empty=True, default="") == "detailed":
        return True

    raw_ov = cfg.get("push_mode_overrides")
    if isinstance(raw_ov, dict):
        for val in raw_ov.values():
            if normalize_push_mode(val, allow_empty=True, default="") == "detailed":
                return True

    raw_bots = cfg.get("wecom_project_bots")
    if isinstance(raw_bots, list):
        for item in raw_bots:
            if not isinstance(item, dict):
                continue
            if not _as_bool(item.get("enabled"), default=True):
                continue
            if normalize_push_mode(item.get("push_mode"), allow_empty=True, default="") == "detailed":
                return True

    _ = event  # Reserved for future per-event short-circuiting.
    return False
