"""Official WeCom (企业微信) AI Bot WebSocket Long-Connection bidirectional client."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import math
import os
import random
import re
import threading
import time
import urllib.parse
import uuid
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, Callable

import aiohttp

from agy_controller import AgyController
import config_store
from config_store import (
    CONFIG_PATH,
    add_history_entry,
    add_wecom_undelivered,
    append_log,
    find_project_bot_by_id,
    get_conversation_meta,
    is_conv_backgrounded,
    is_valid_remote_model_id,
    load_antigravity_projects,
    load_bot_selection,
    load_config,
    load_conversation_registry,
    load_scope_selection,
    load_wecom_undelivered,
    make_bot_chat_key,
    make_focus_scope_key,
    normalize_project_bots_list,
    resolve_inbound_save_dir,
    resolve_project_bot_workspace,
    update_config_fields,
    update_wecom_undelivered,
)
from net_utils import (
    LOOPBACK_HOSTS,
    async_validate_media_download_url,
    create_ssrf_safe_connector,
    redact_secrets,
    truncate_utf8_bytes,
    validate_ws_url,
)
from push_modes import resolve_effective_push_policy
from transcript_parser import (
    UNASSIGNED_PROJECT_NAME,
    format_file_size,
    is_undelivered_item_private,
    list_live_conversations,
    render_undelivered_item_for_send,
    sanitize_undelivered_reason,
)
from plan2_advanced_cards import (
    _is_valid_project_id,
    build_ask_vote_card,
    build_locked_advanced_card,
    convert_advanced_card_to_button_fallback,
    extract_ask_indices_from_selection,
    extract_file_indices_from_selection,
    extract_task_form_selection,
)
from plan3_progress_dashboard import TranscriptProgressTracker, snapshot_brain_conv_ids
from plan4_mobile_settings import (
    apply_mobile_setting_action,
    build_mobile_push_mode_status_text,
    build_mobile_settings_card,
    build_mobile_settings_summary_text,
    build_mobile_settings_text_and_card,
    classify_pretool_status,
    get_dnd_status,
    is_mobile_push_mode_readonly_command,
    parse_mobile_dnd_command,
    parse_mobile_push_mode_command,
)
from plan8_coalesce_feedback import (
    FeedbackContextStore,
    build_feedback_correction_card,
    build_receipt_line,
    extract_feedback_event,
    format_action_receipt_label,
    is_confirmed_terminal_receipt,
    resolve_feedback_action_command,
)
import wecom_cards
from wecom_cards import (
    build_approval_card,
    build_approval_session_confirm_card,
    build_ask_public_reveal_confirm_card,
    build_ask_user_card,
    build_compact_waiting_choice_card,
    build_home_status_card,
    build_media_wait_timeout_card,
    build_task_result_delivery_card,
    build_update_msg_frame,
    build_updated_card,
    build_welcome_card,
    decode_card_action,
    extract_template_card_event,
    make_task_id,
    should_lock_card_after_action,
)
from wecom_crypto import (
    DEFAULT_INBOUND_DIR,
    download_and_decrypt_wecom_media,
    is_safe_inbound_save_dir,
)

DEFAULT_WECOM_WS_URL = "wss://openws.work.weixin.qq.com"
WECOM_ERR_PROACTIVE_LIMIT = 846607
_PENDING_POST_ACTIVATION_WELCOME_MAX = 256
_VFILES_CONV_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_VASK_REQ_ID_RE = re.compile(r"^[A-Za-z0-9_@-]{3,64}$")
_NEW_CONV_CMD_RE = re.compile(r"^(?:新对话|/new\b|提任务|/proj_task\b)", re.IGNORECASE)
_LEADING_CONV_HASH_RE = re.compile(r"^[#＃]([0-9a-fA-F-]{6,64})(?:\s+|$)")
_FILE_SEND_CMD_RE = re.compile(
    r"^(?:[#＃][A-Za-z0-9_-]{4,64}\s+|[\[\【][1-9][\]\】]\s+)?"
    r"(?:/(?:vfiles_send|send_newfile|card_file_send|fsel_send|fbr_send|fsend_apply|send_files|proj_send_files|fbr_resume_send|fsend_vote)(?:\s|$)|(?:发文件|发送文件|传文件|发附件|发送附件|多选文件|多选发文件|批量发文件|挑文件发我|挑文件发给我|选文件发我|选文件发给我|发项目文件|发送项目文件|挑项目文件)(?:\s|[:：]|$))",
    re.IGNORECASE,
)
_FILE_UPLOAD_LOCK_BYPASS_RE = re.compile(
    r"^(?:[#＃][A-Za-z0-9_-]{4,64}\s+|[\[\【][1-9][\]\】]\s+)?"
    r"(?:/(?:vfiles_send|send_newfile|card_file_send|fsel_send|fbr_send|fsend_apply|fconfirm_yes)(?:\s|$)|(?:发文件|发送文件|传文件|发附件|发送附件|批量发文件|确认发送|确认发文件|确认传文件)(?:\s|[:：]|$))",
    re.IGNORECASE,
)
_MD_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")


def format_wecom_send_error(
    prefix: str,
    errcode: Any,
    errmsg: Any = "",
    *,
    chat_activated: bool = False,
) -> str:
    """Format WeCom send failure with actionable Chinese guidance for errcode 846607."""
    raw_msg = str(errmsg or "").strip()
    try:
        code_int = int(errcode)
    except (TypeError, ValueError):
        code_int = 0
    if code_int == WECOM_ERR_PROACTIVE_LIMIT:
        if chat_activated:
            hint = "企微发送频率超限（单会话上限 30条/分钟、1000条/小时），请稍后重试"
        else:
            hint = (
                "企微拦截主动发送：当前会话尚未激活（企微要求你先在企微单聊/群里给本机器人主动发任意一条消息如「状态」，"
                "才能发送推送和卡片回复），或触发了 30条/分钟 频控"
            )
        return f"{prefix} (846607): {hint}" + (f" [{raw_msg}]" if raw_msg else "")
    return f"{prefix} ({errcode}): {raw_msg}"


class UnconfirmedSendError(ConnectionError):
    """Raised when a WeCom frame was written to the socket, but disconnect/cancel occurred before ACK arrived."""


def _is_unconfirmed_detail_text(detail: str) -> bool:
    txt = str(detail or "")
    return any(
        tok in txt
        for tok in ("未确认", "未收到企微回执", "未收到企业微信回执", "等待回执超时", "未全部确认")
    )


def _res_has_wire_activity(res: dict[str, Any] | None) -> bool:
    if not isinstance(res, dict):
        return False
    if res.get("ok"):
        return True
    if str(res.get("status") or "").strip() in ("未确认", "部分成功"):
        return True
    try:
        if int(res.get("confirmed_chunks") or 0) > 0 or int(res.get("unconfirmed_chunks") or 0) > 0:
            return True
    except (TypeError, ValueError):
        pass
    return _is_unconfirmed_detail_text(str(res.get("detail") or ""))


def _build_text_notice_card_compat(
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
) -> dict[str, Any]:
    """Build a schema-safe WeCom `text_notice` card (zero buttons), delegating to `wecom_cards` when available."""
    builder = getattr(wecom_cards, "build_text_notice_card", None)
    if callable(builder):
        return builder(
            title,
            desc,
            sub_title=sub_title,
            emphasis_title=emphasis_title,
            emphasis_desc=emphasis_desc,
            horizontal_items=horizontal_items,
            quote_area=quote_area,
            source=source,
            task_prefix=task_prefix,
        )

    clamp_fn = getattr(wecom_cards, "clamp_text", None)

    def _clamp(val: str, limit: int) -> str:
        if callable(clamp_fn):
            return str(clamp_fn(val, limit))
        clean = " ".join(str(val or "").split())
        if len(clean) <= limit:
            return clean
        return (clean[: max(0, limit - 1)].rstrip() + "…") if limit > 1 else "…"

    clean_title = _clamp(title, getattr(wecom_cards, "MAX_TITLE_CHARS", 30)) or "Antigravity 通知"
    clean_desc = _clamp(desc, getattr(wecom_cards, "MAX_DESC_CHARS", 40))
    main_title: dict[str, str] = {"title": clean_title}
    if clean_desc:
        main_title["desc"] = clean_desc

    default_src = getattr(wecom_cards, "DEFAULT_SOURCE", {"desc": "Antigravity 助手", "desc_color": 0})
    card: dict[str, Any] = {
        "card_type": "text_notice",
        "task_id": make_task_id(task_prefix),
        "source": dict(source) if isinstance(source, dict) and source else dict(default_src),
        "main_title": main_title,
    }

    clean_emp_t = _clamp(emphasis_title, 10)
    clean_emp_d = _clamp(emphasis_desc, 20)
    if clean_emp_t:
        emp: dict[str, str] = {"title": clean_emp_t}
        if clean_emp_d:
            emp["desc"] = clean_emp_d
        card["emphasis_content"] = emp

    clean_sub = _clamp(sub_title, getattr(wecom_cards, "MAX_SUB_TITLE_CHARS", 112))
    if clean_sub:
        card["sub_title_text"] = clean_sub

    if horizontal_items:
        norm_fn = getattr(wecom_cards, "_normalize_horizontal_items", None)
        if callable(norm_fn):
            hlist = norm_fn(horizontal_items)
        else:
            hlist = []
            for raw in horizontal_items:
                if isinstance(raw, dict):
                    k_raw, v_raw = raw.get("keyname"), raw.get("value")
                elif isinstance(raw, (tuple, list)) and len(raw) >= 2:
                    k_raw, v_raw = raw[0], raw[1]
                else:
                    continue
                ks = _clamp(str(k_raw or ""), 5)
                vs = _clamp(str(v_raw or ""), 26)
                if ks and vs:
                    hlist.append({"keyname": ks, "value": vs})
                if len(hlist) >= 6:
                    break
        if hlist:
            card["horizontal_content_list"] = hlist

    if isinstance(quote_area, dict) and quote_area:
        card["quote_area"] = dict(quote_area)
    card["card_action"] = {"type": 0}
    return card


def _build_project_bot_activation_card_compat(project_name: str = "") -> dict[str, Any]:
    """Build a zero-button `text_notice` activation guide card for an unactivated project bot."""
    builder = getattr(wecom_cards, "build_project_bot_activation_card", None)
    if callable(builder):
        return builder(project_name=project_name)
    pname = str(project_name or "").strip()
    clamp_fn = getattr(wecom_cards, "clamp_text", None)
    title_raw = f"{pname} 专属助手" if pname else "项目专属助手"
    title = str(clamp_fn(title_raw, 26)) if callable(clamp_fn) else title_raw[:26]
    hitems: list[tuple[str, str]] = [("激活方式", "发「状态」或「激活」")]
    if pname:
        hitems.insert(0, ("绑定项目", pname))
    return _build_text_notice_card_compat(
        title=title,
        desc="首次使用请先发「状态」或「激活」启用专属推送",
        sub_title="💡 企微要求新机器人须先收到你主动发的 1 条消息（推荐发「状态」或「激活」），激活后将自动送上完整快捷操作卡",
        horizontal_items=hitems,
        task_prefix="activate",
    )


def _build_dnd_receipt_notice_card(
    dnd_toast: str,
    dnd_preset: str,
    cfg: dict[str, Any],
) -> dict[str, Any]:
    """Build a lightweight zero-button `text_notice` receipt card for mobile DND text shortcuts."""
    is_off = str(dnd_preset or "").strip().lower() == "off"
    privacy_mode = bool(cfg.get("privacy_mode", False))
    dnd_st = get_dnd_status(cfg)
    allow_urgent = bool(dnd_st.get("allow_urgent", True))
    until_label = str(dnd_st.get("until_label") or "").strip()
    toast_clean = str(dnd_toast or "").strip()

    if is_off:
        title = "已恢复通知提醒"
        desc = toast_clean or "已关闭免打扰"
        emp_title = "正常推送"
        emp_desc = "通知已恢复"
        sub_title = (
            "隐私模式已开启 · 已恢复正常推送，发「静音」可随时重新设置"
            if privacy_mode
            else "常规与紧急通知均将正常送达，发「静音」可随时重新设置"
        )
        hitems: list[tuple[str, str]] = [
            ("免打扰", "已关闭"),
            ("快捷操作", "发「静音」重设"),
        ]
        if privacy_mode:
            hitems.append(("隐私保护", "已开启"))
    else:
        title = "已开启临时免打扰"
        desc = toast_clean or (f"已静音至 {until_label}" if until_label else "免打扰已生效")
        emp_title = "静音中"
        emp_desc = f"至 {until_label}" if until_label else "免打扰生效中"
        if privacy_mode:
            sub_title = (
                "隐私模式已开启 · 常规通知已静默，发「取消静音」可随时恢复"
                if allow_urgent
                else "隐私模式已开启 · 全部通知已静默，发「取消静音」可随时恢复"
            )
        else:
            sub_title = (
                "常规通知将静默跳过，报错/审批等紧急提醒仍会穿透；发「取消静音」随时恢复"
                if allow_urgent
                else "全部通知（含紧急提醒）均已静默跳过；发「取消静音」随时恢复"
            )
        hitems = [
            ("免打扰至", until_label or "已生效"),
            ("紧急穿透", "允许" if allow_urgent else "已静默"),
        ]
        if privacy_mode:
            hitems.append(("隐私保护", "已开启"))

    return _build_text_notice_card_compat(
        title=title,
        desc=desc,
        sub_title=sub_title,
        emphasis_title=emp_title,
        emphasis_desc=emp_desc,
        horizontal_items=hitems,
        task_prefix="dnd_notice",
    )


def _format_text_notice_fallback_markdown(
    title: str,
    desc: str = "",
    *,
    sub_title: str = "",
    emphasis_title: str = "",
    emphasis_desc: str = "",
    horizontal_items: list[tuple[str, str]] | list[dict[str, Any]] | None = None,
) -> str:
    """Build a clean Markdown fallback string for a `text_notice` notification."""
    lines: list[str] = []
    t_clean = str(title or "").strip()
    d_clean = str(desc or "").strip()
    if t_clean:
        lines.append(f"**{t_clean}**")
    if d_clean:
        lines.append(d_clean)
    emp_t = str(emphasis_title or "").strip()
    emp_d = str(emphasis_desc or "").strip()
    if emp_t:
        lines.append(f"> **{emp_t}**" + (f"（{emp_d}）" if emp_d else ""))
    sub_clean = str(sub_title or "").strip()
    if sub_clean:
        lines.append(sub_clean)
    if horizontal_items:
        for raw in horizontal_items:
            if isinstance(raw, dict):
                k_raw, v_raw = raw.get("keyname"), raw.get("value")
            elif isinstance(raw, (tuple, list)) and len(raw) >= 2:
                k_raw, v_raw = raw[0], raw[1]
            else:
                continue
            ks = str(k_raw or "").strip()
            vs = str(v_raw or "").strip()
            if ks and vs:
                lines.append(f"• {ks}：{vs}")
    return "\n".join(lines).strip() or "ℹ️ Antigravity 通知"


MAX_WECOM_FILE_BYTES = 20 * 1024 * 1024
MAX_WECOM_MEDIA_BYTES: dict[str, int] = {
    "file": 20 * 1024 * 1024,
    "image": 10 * 1024 * 1024,
    "video": 10 * 1024 * 1024,
    "voice": 2 * 1024 * 1024,
}
_AUTO_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif"})
UPLOAD_CHUNK_BYTES = 512 * 1024


def resolve_wecom_media_type(file_path: Path | str, requested_type: str = "file") -> str:
    """Resolve requested media type ('auto'|'file'|'image'|'video'|'voice') to a concrete WeCom type."""
    req = (requested_type or "file").strip().lower()
    if req == "auto":
        p = Path(file_path)
        if p.suffix.lower() in _AUTO_IMAGE_EXTS:
            try:
                if p.stat().st_size <= MAX_WECOM_MEDIA_BYTES["image"]:
                    return "image"
            except OSError:
                pass
        return "file"
    if req in MAX_WECOM_MEDIA_BYTES:
        return req
    raise ValueError(f"不支持的媒体类型：{requested_type}（仅支持 auto/file/image/video/voice）")
_AT_PREFIX_RE = re.compile(r"^(?:@\S+\s+)+")
_LEAD_SLOT_RE = re.compile(
    r"(?:^|\n)(?:\s*(?:(?:#{1,6}\s+)|\*{1,2})?(?:(?:[✅⏸❌⚠⏹🚀⏳🔔📌🔒📄]\ufe0f?)\s*[^\n]*?\s+|(?:>\s*)?💬\s*\*{0,2}(?:桌面对话|新建续聊对话[^\n]*?|新对话|对话)?\*{0,2}[：:]?\s*))?\[([1-9])\](?=\s|\*|$)"
)
_QUOTE_CONV_HASH_RE = re.compile(
    r"(?:(?:^|\n)\s*(?:>\s*)?💬[^\n]*(?:[\(（\[`:：]|\s)|【(?:续\s*)?第\s*\d+/\d+\s*段[^】\n]*[\(（\[`])#([0-9a-fA-F]{6,36})(?:[\)）\]`]|(?=\s|·|$))"
)
_HASH_RE = re.compile(r"[\(（\[`]?#([0-9a-fA-F]{6,36})[\)）\]`]?")
_QUOTE_GATE_REQ_RE = re.compile(r"\b((?:apv|ask)_[0-9a-fA-F]{6,24})\b", re.IGNORECASE)
_QUOTE_CONV_LINE_RE = re.compile(
    r"(?:^|\n)\s*(?:>\s*)?💬\s*(?:\*{0,2}(?:桌面对话|新建续聊对话[^\n]*?|新对话|对话)\*{0,2}[：:]\s*)?(?:\[[1-9]\]\s*)?([^\n]+)"
)
_QUOTE_PROJ_LINE_RE = re.compile(r"📁\s*\*{0,2}项目\*{0,2}[：:]\s*([^\n]+)")
_CARD_HEADER_PROJ_RE = re.compile(
    r"^\s*(?:(?:#{1,6}\s+)|\*{1,2})?(?:[✅⏸❌⚠⏹🚀⏳🔔📌🔒📄]\ufe0f?)\s*(?:【[^】\n]+】\s*)?([^\n·]+?)\s*·\s*([^\n]+)$",
    re.MULTILINE,
)
_EXPLICIT_TARGET_PREFIX_RE = re.compile(
    r"^(?:[#＃]?(?:apv|ask)_[0-9a-fA-F]{6,24}(?:[\s:：,，]|$)|[#＃][0-9a-fA-F]{4,36}(?:[\s:：]|$)|[\[\【][1-9][\]\】](?:[\s:：]|$)|/(?:use|cd|help|h|status|stop|cancel|projects|list|task|newtask|quota|usage)\b)",
    re.IGNORECASE,
)
_GLOBAL_NAV_CMDS = {
    "/help", "/h", "help", "帮助", "用法", "怎么用", "菜单", "指令",
    "/projects", "项目", "查项目", "项目列表", "有哪些项目", "所有项目",
    "/list", "列表", "对话列表", "最近对话",
    "/task", "/newtask", "提任务", "发任务", "建任务", "新建任务", "对项目新建对话", "给项目新建对话", "给项目提任务", "对项目提任务",
    "未读", "查看未读", "断线暂存", "补发", "补发全部", "清空未读",
    "编号", "固定编号", "固定列表", "槽位",
    "状态", "/status", "进行中", "看板", "任务看板", "活跃看板",
    "/quota", "/usage", "quota", "usage", "额度剩余", "剩余额度", "额度", "查额度", "查看额度", "额度查询", "查询额度", "查额度剩余", "查看额度剩余", "模型额度", "配额", "剩余配额", "配额剩余", "查配额", "查看配额",
    "设置", "设置中心", "任务表单",
    "静音", "免打扰", "取消静音", "取消免打扰",
    "审批状态", "恢复审批",
    "待我处理", "待办", "待处理", "待确认", "/pending", "pending",
    "后台任务", "查看后台", "后台运行",
    "推送模式", "/pushmode", "pushmode",
}
_STRIP_PUNCT_CHARS = " \t\r\n?？!！。.,，、~～:："
_MEDIA_WAIT_CANCEL_CMDS = {
    "/stop", "stop", "停止", "停止任务", "中止", "中止任务",
    "取消", "取消任务", "取消暂存", "清空暂存", "清空附件",
}
_MEDIA_WAIT_CHOICE_WAIT_CMDS = {"继续等", "继续等待", "再等等", "等一下", "等待"}
_MEDIA_WAIT_CHOICE_TEXT_ONLY_CMDS = {"只发文字", "仅发文字", "不带图片", "不带附件", "直接发文字"}
_MEDIA_WAIT_CHOICE_CANCEL_CMDS = {"取消", "取消发送", "取消暂存", "取消本次"}
_MEDIA_WAIT_BYPASS_CMDS = _GLOBAL_NAV_CMDS | _MEDIA_WAIT_CANCEL_CMDS | {
    "进行中任务", "实时进度", "/progress", "免审状态", "取消免审", "重置免审",
}
_LEADING_SLOT_OR_HASH_RE = re.compile(
    r"^(?:[#＃][0-9a-fA-F]{4,36}\s+|[\[\【][1-9][\]\】]\s+)"
)


def _normalize_media_barrier_cmd(text: str) -> str:
    raw = str(text or "").strip()
    raw = _LEADING_SLOT_OR_HASH_RE.sub("", raw, count=1).strip()
    return raw.lower().strip(_STRIP_PUNCT_CHARS)


def _is_media_wait_cancel_command(text: str) -> bool:
    norm = _normalize_media_barrier_cmd(text)
    return bool(norm) and norm in _MEDIA_WAIT_CANCEL_CMDS


def _parse_media_wait_text_choice(text: str) -> str:
    """Return 'wait' | 'text_only' | 'cancel' | '' for a reply to the 12s slow-download prompt."""
    norm = _normalize_media_barrier_cmd(text)
    if not norm:
        return ""
    if norm in _MEDIA_WAIT_CHOICE_WAIT_CMDS:
        return "wait"
    if norm in _MEDIA_WAIT_CHOICE_TEXT_ONLY_CMDS:
        return "text_only"
    if norm in _MEDIA_WAIT_CHOICE_CANCEL_CMDS:
        return "cancel"
    return ""


def _should_skip_media_wait_barrier(text: str) -> bool:
    norm = _normalize_media_barrier_cmd(text)
    if not norm:
        return True
    if norm in _MEDIA_WAIT_BYPASS_CMDS:
        return True
    dnd_ok, _, _ = parse_mobile_dnd_command(norm)
    if dnd_ok:
        return True
    if parse_mobile_push_mode_command(str(text or "").strip()) is not None:
        return True
    return False


def extract_conv_short_id(text: str) -> str:
    """Extract immutable conversation #short_id from a notification or reply header (matches last #hex on header line)."""
    s = text or ""
    # Prefer the 💬 header line and take the LAST #hex on that line (immune to CSS colors inside titles)
    for ln in s.splitlines():
        if "💬" in ln or ("第" in ln and "段" in ln and "【" in ln):
            matches = list(_QUOTE_CONV_HASH_RE.finditer(ln))
            if matches:
                return matches[-1].group(1).lower()
    m = _QUOTE_CONV_HASH_RE.search(s)
    return m.group(1).lower() if m else ""


def extract_conv_context_tag(text: str) -> str:
    """Extract a concise project label for multi-part continuation headers so every chunk stays identifiable."""
    s = text or ""
    mp = _QUOTE_PROJ_LINE_RE.search(s)
    if mp:
        proj = mp.group(1).strip().strip("`*_ ")
        if proj:
            return proj[:24]
    mc = _CARD_HEADER_PROJ_RE.search(s)
    if mc:
        proj = mc.group(1).strip().strip("`*_ ")
        if proj:
            return proj[:24]
    return "对话"


def split_proactive_chunks(text: str, max_bytes: int = 3600, conv_id: str = "") -> list[str]:
    """Split proactive push text under max_bytes and stamp project + (#short_id) onto EVERY chunk when multi-part."""
    raw = (text or "").strip()
    if not raw:
        return ["（无文本输出）"]
    if len(raw.encode("utf-8")) <= max_bytes:
        return [raw]

    short_id = (conv_id or "").strip()[:8].lower() or extract_conv_short_id(raw)
    ctx_tag = extract_conv_context_tag(raw)
    tag_reserve = len(ctx_tag.encode("utf-8")) + (72 if short_id else 44)
    body_chunks = split_utf8_chunks(raw, max_bytes=max(800, max_bytes - tag_reserve))
    total = len(body_chunks)
    if total <= 1:
        return body_chunks

    stamped: list[str] = []
    for idx, ch in enumerate(body_chunks):
        if idx == 0:
            if short_id and not _QUOTE_CONV_HASH_RE.search(ch):
                stamped.append(f"【第 1/{total} 段 · {ctx_tag} (#{short_id})】\n{ch}")
            else:
                stamped.append(ch)
        else:
            if short_id:
                stamped.append(f"【续 第 {idx + 1}/{total} 段 · {ctx_tag} (#{short_id})】\n{ch}")
            else:
                stamped.append(f"【续 第 {idx + 1}/{total} 段 · {ctx_tag}】\n{ch}")
    return stamped


def _split_chunks_for_response_url(
    chunks: list[str],
    *,
    tip_suffix: str = "",
    max_bytes: int = 3900,
    conv_id: str = "",
) -> tuple[str, list[str], int]:
    """Pack leading unsent chunks cleanly into `<= max_bytes` UTF-8 bytes for `response_url`.

    Never silently truncates bytes past `max_bytes`: if all chunks fit with `tip_suffix`, returns
    `(payload, [], len(chunks))`; otherwise packs as many leading whole chunks as fit (or cleanly
    splits the first chunk at UTF-8/line boundary so zero bytes are lost) and returns
    `(payload_with_overflow_notice, still_unsent_chunks, carried_whole_chunk_count)`.
    """
    clean_chunks = [str(c).strip() for c in (chunks or ()) if str(c or "").strip()]
    if not clean_chunks:
        return "", [], 0

    tip = str(tip_suffix or "")
    joined_all = "\n\n".join(clean_chunks)
    if len((joined_all + tip).encode("utf-8")) <= max_bytes:
        return joined_all + tip, [], len(clean_chunks)

    tip_bytes = len(tip.encode("utf-8"))
    overflow_reserve = len("\n\n⚠️ 剩余 999 段已暂存，请发「未读」补发剩余分段。".encode("utf-8"))
    body_budget = max(200, max_bytes - tip_bytes - overflow_reserve)

    packed: list[str] = []
    used_bytes = 0
    idx = 0
    while idx < len(clean_chunks):
        cand = clean_chunks[idx]
        sep_b = 2 if packed else 0
        cand_b = len(cand.encode("utf-8"))
        if used_bytes + sep_b + cand_b <= body_budget:
            packed.append(cand)
            used_bytes += sep_b + cand_b
            idx += 1
        else:
            break

    if packed:
        body = "\n\n".join(packed)
        still_unsent = list(clean_chunks[idx:])
        carried_n = idx
    else:
        pieces = split_proactive_chunks(clean_chunks[0], max_bytes=body_budget, conv_id=conv_id)
        if (not pieces) or len(pieces[0].encode("utf-8")) > body_budget:
            pieces = split_utf8_chunks(clean_chunks[0], max_bytes=body_budget)
        body = pieces[0] if pieces else ""
        still_unsent = list(pieces[1:]) + list(clean_chunks[1:])
        carried_n = 1 if (not pieces[1:]) else 0

    overflow_note = (
        f"\n\n⚠️ 剩余 {len(still_unsent)} 段已暂存，请发「未读」补发剩余分段。"
        if still_unsent
        else ""
    )
    payload = f"{body}{overflow_note}{tip}"
    if len(payload.encode("utf-8")) > max_bytes:
        # Shrink only the advisory tip if overflow_note digits pushed slightly past max_bytes; never clip body!
        rem_for_tip = max_bytes - len((body + overflow_note).encode("utf-8"))
        safe_tip = truncate_utf8_bytes(tip, max(0, rem_for_tip), suffix="") if rem_for_tip > 0 else ""
        payload = f"{body}{overflow_note}{safe_tip}"
    return payload, still_unsent, carried_n


def _step_markdown_fence_state(
    line: str,
    open_marker: str,
    open_header: str,
) -> tuple[str, str]:
    """Track Markdown fenced code block state (` ``` ` / `~~~`) line-by-line."""
    stripped_nl = line.rstrip("\r\n")
    m = _MD_FENCE_LINE_RE.match(stripped_nl)
    if not m:
        return open_marker, open_header
    marker = m.group(1)
    rest = m.group(2)
    if not open_marker:
        # Ignore inline backtick spans such as ```foo``` on a single line
        if marker[0] == "`" and "`" in rest:
            return "", ""
        raw_hdr = f"{marker}{rest.strip()}"
        safe_hdr = truncate_utf8_bytes(raw_hdr, 48, suffix="") or marker
        return marker, safe_hdr
    s = stripped_nl.strip()
    if s and s[0] == open_marker[0] and len(s) >= len(open_marker) and s == open_marker[0] * len(s):
        return "", ""
    return open_marker, open_header


def split_utf8_chunks(text: str, max_bytes: int = 3600) -> list[str]:
    """Split text into chunks safely under WeCom's 4096-byte markdown limit, balancing fenced code blocks."""
    raw = (text or "").strip()
    if not raw:
        return ["（无文本输出）"]
    if len(raw.encode("utf-8")) <= max_bytes:
        return [raw]

    balance_fences = max_bytes >= 64
    chunks: list[str] = []
    cur_lines: list[str] = []
    cur_bytes = 0
    open_marker = ""
    open_header = ""

    def _flush_current(close_open_fence: bool) -> None:
        nonlocal cur_lines, cur_bytes
        if not cur_lines:
            return
        flushed = "".join(cur_lines).rstrip()
        if flushed:
            if close_open_fence and balance_fences and open_marker:
                # Avoid emitting an empty reopened fence-only chunk
                if flushed.strip() != open_header.strip():
                    close_str = f"\n{open_marker}"
                    if len((flushed + close_str).encode("utf-8")) <= max_bytes:
                        flushed = flushed + close_str
                    chunks.append(flushed)
            else:
                chunks.append(flushed)
        cur_lines, cur_bytes = [], 0

    for line in raw.splitlines(keepends=True):
        next_marker, next_header = _step_markdown_fence_state(line, open_marker, open_header)
        close_reserve = len(f"\n{next_marker}".encode("utf-8")) if (balance_fences and next_marker) else 0
        reopen_prefix = f"{open_header}\n" if (balance_fences and open_marker) else ""
        reopen_bytes = len(reopen_prefix.encode("utf-8"))
        lb = len(line.encode("utf-8"))

        if lb + close_reserve > max_bytes or (reopen_bytes + lb + close_reserve > max_bytes and not cur_lines):
            _flush_current(close_open_fence=True)
            close_suffix = f"\n{next_marker}" if (balance_fences and next_marker) else ""
            piece_budget = max(16, max_bytes - reopen_bytes - len(close_suffix.encode("utf-8")))
            buf_chars: list[str] = []
            buf_bytes = 0
            pieces: list[str] = []
            for ch in line:
                cb = len(ch.encode("utf-8"))
                if buf_chars and buf_bytes + cb > piece_budget:
                    pieces.append("".join(buf_chars))
                    buf_chars = [ch]
                    buf_bytes = cb
                else:
                    buf_chars.append(ch)
                    buf_bytes += cb
            if buf_chars:
                pieces.append("".join(buf_chars))
            for piece in pieces[:-1]:
                if piece:
                    body = f"{reopen_prefix}{piece.rstrip()}" if reopen_prefix else piece
                    if close_suffix and len((body + close_suffix).encode("utf-8")) <= max_bytes:
                        body = body + close_suffix
                    chunks.append(body)
            if pieces:
                tail_piece = pieces[-1]
                cur_lines = ([reopen_prefix] if reopen_prefix else []) + [tail_piece]
                cur_bytes = reopen_bytes + len(tail_piece.encode("utf-8"))
            open_marker, open_header = next_marker, next_header
            continue

        if cur_bytes + lb + close_reserve > max_bytes and cur_lines:
            # If this exact line is the closing fence for an open block, closing the flushed chunk
            # already terminates the fence cleanly without spawning an empty fence chunk.
            if balance_fences and open_marker and not next_marker:
                _flush_current(close_open_fence=True)
                open_marker, open_header = "", ""
                continue
            _flush_current(close_open_fence=True)
            if balance_fences and open_marker:
                cur_lines = [reopen_prefix, line]
                cur_bytes = reopen_bytes + lb
            else:
                cur_lines = [line]
                cur_bytes = lb
        else:
            cur_lines.append(line)
            cur_bytes += lb
        open_marker, open_header = next_marker, next_header

    _flush_current(close_open_fence=False)
    return chunks or [truncate_utf8_bytes(raw, max_bytes) or "（无文本输出）"]


def split_wecom_reply_chunks(
    text: str,
    first_max_bytes: int = 16000,
    next_max_bytes: int = 3400,
    conv_id: str = "",
) -> list[str]:
    """Use up to ~16KB for the first stream reply (limit 20480B) and ~3.4KB per markdown follow-up (limit 4096B).

    Stamps immutable (#short_id) onto every continuation chunk so quoting ANY segment routes accurately,
    and closes/reopens fenced code blocks cleanly across chunk boundaries.
    """
    raw = (text or "").strip()
    if not raw:
        return ["（无文本输出）"]
    if len(raw.encode("utf-8")) <= first_max_bytes:
        return [raw]

    short_id = (conv_id or "").strip()[:8].lower() or extract_conv_short_id(raw)
    ctx_tag = extract_conv_context_tag(raw)
    cont_overhead = len(ctx_tag.encode("utf-8")) + (96 if short_id else 64)
    first_budget = max(1000, first_max_bytes - 160 - len(ctx_tag.encode("utf-8")))
    lines = raw.splitlines(keepends=True)
    first_lines: list[str] = []
    cur_b = 0
    cut_idx = 0
    open_marker = ""
    open_header = ""
    for i, ln in enumerate(lines):
        next_marker, next_header = _step_markdown_fence_state(ln, open_marker, open_header)
        close_reserve = len(f"\n{next_marker}".encode("utf-8")) if next_marker else 0
        lb = len(ln.encode("utf-8"))
        if first_lines and cur_b + lb + close_reserve > first_budget:
            if open_marker and not next_marker:
                # Closing fence line: consume it as part of closing chunk 0
                cut_idx = i + 1
                open_marker, open_header = "", ""
            break
        if lb + close_reserve > first_budget and not first_lines:
            eff_first_cap = max(16, first_budget - close_reserve)
            buf_chars: list[str] = []
            buf_bytes = 0
            for ch in ln:
                cb = len(ch.encode("utf-8"))
                if buf_chars and buf_bytes + cb > eff_first_cap:
                    break
                buf_chars.append(ch)
                buf_bytes += cb
            buf = "".join(buf_chars)
            first_lines.append(buf)
            rest_first_line = ln[len(buf):]
            first_part = "".join(first_lines).rstrip()
            rest_text = rest_first_line + "".join(lines[i + 1 :])
            if next_marker and rest_text.strip():
                first_part = f"{first_part}\n{next_marker}"
                rest_text = f"{next_header}\n{rest_text}"
            rest_chunks = (
                split_utf8_chunks(rest_text, max_bytes=max(800, next_max_bytes - cont_overhead))
                if rest_text.strip()
                else []
            )
            chunks = [first_part] + rest_chunks
            total = len(chunks)
            if total > 1:
                if short_id and not _QUOTE_CONV_HASH_RE.search(chunks[0]):
                    chunks[0] = f"【第 1/{total} 段 · {ctx_tag} (#{short_id})】\n{chunks[0]}"
                chunks[0] = f"{chunks[0]}\n\n（第 1/{total} 段，后续内容紧接发送...）"
                for k in range(1, total):
                    if short_id:
                        chunks[k] = f"【续 第 {k + 1}/{total} 段 · {ctx_tag} (#{short_id})】\n{chunks[k]}"
                    else:
                        chunks[k] = f"【续 第 {k + 1}/{total} 段 · {ctx_tag}】\n{chunks[k]}"
            return chunks
        first_lines.append(ln)
        cur_b += lb
        cut_idx = i + 1
        open_marker, open_header = next_marker, next_header

    first_part = "".join(first_lines).rstrip()
    rest_text = "".join(lines[cut_idx:]).strip()
    if open_marker and rest_text:
        first_part = f"{first_part}\n{open_marker}"
        rest_text = f"{open_header}\n{rest_text}"
    rest_chunks = (
        split_utf8_chunks(rest_text, max_bytes=max(800, next_max_bytes - cont_overhead))
        if rest_text
        else []
    )
    chunks = [first_part] + rest_chunks
    total = len(chunks)
    if total > 1:
        if short_id and not _QUOTE_CONV_HASH_RE.search(chunks[0]):
            chunks[0] = f"【第 1/{total} 段 · {ctx_tag} (#{short_id})】\n{chunks[0]}"
        chunks[0] = f"{chunks[0]}\n\n（第 1/{total} 段，后续内容紧接发送...）"
        for k in range(1, total):
            if short_id:
                chunks[k] = f"【续 第 {k + 1}/{total} 段 · {ctx_tag} (#{short_id})】\n{chunks[k]}"
            else:
                chunks[k] = f"【续 第 {k + 1}/{total} 段 · {ctx_tag}】\n{chunks[k]}"
    return chunks


class WeComBotManager:
    """Persistent aiohttp WebSocket manager for WeCom AI Bot (aibot_subscribe / aibot_msg_callback / aibot_send_msg)."""

    _UNAWAITED_ACK_SKIP_TTL_SEC = 60.0
    _UNAWAITED_ACK_SKIP_WAIT_GRACE_SEC = 10.0
    _UNAWAITED_ACK_SKIP_MAX_ITEMS = 256
    _UNAWAITED_ACK_SKIP_PER_REQ_MAX = 16
    _MEDIA_WAIT_TIMEOUT_SEC = 12.0
    _MEDIA_WAIT_EXTEND_SEC: float | None = None
    _MEDIA_WAIT_PENDING_TTL_SEC = 600.0
    _REQ_CARD_ATTACHED_MAX = 512
    _FAST_CARD_VERIFY_BUDGET_SEC = 2.5

    def __init__(
        self,
        controller: AgyController | None = None,
        on_status: Callable[[bool, str], None] | None = None,
        on_log: Callable[[str], None] | None = None,
        on_sender_seen: Callable[[str], None] | None = None,
        on_chatid_bound: Callable[[str], None] | None = None,
        on_pairing_candidate: Callable[[str, str, str], None] | None = None,
        on_activity: Callable[[str], None] | None = None,
        on_inbound_saved: Callable[[list[dict[str, Any]], Path], None] | None = None,
        on_activation_needed: Callable[[str, str, str], None] | None = None,
        on_config_changed: Callable[[], None] | None = None,
        gate_manager: Any = None,
        *,
        profile_id: str = "primary",
        bot_label: str = "主机器人",
        is_primary: bool = True,
        fixed_bot_id: str = "",
        fixed_secret: str = "",
        default_chatid_override: str = "",
        bound_project: dict[str, str] | None = None,
    ) -> None:
        self._on_status = on_status or (lambda _ok, _txt: None)
        self._on_log = on_log or (lambda _m: None)
        self._on_sender_seen = on_sender_seen or (lambda _u: None)
        self._on_chatid_bound = on_chatid_bound or (lambda _c: None)
        self._on_pairing_candidate = on_pairing_candidate or (lambda _u, _c, _t: None)
        self._on_activity = on_activity or (lambda _e: None)
        self._on_inbound_saved = on_inbound_saved
        self._on_activation_needed = on_activation_needed
        self._on_config_changed = on_config_changed
        self.gate_manager = gate_manager
        self.profile_id = str(profile_id or "primary").strip() or "primary"
        self.bot_label = str(bot_label or ("主机器人" if is_primary else "项目专属机器人")).strip()
        self.is_primary = bool(is_primary)
        self._fixed_bot_id = str(fixed_bot_id or "").strip()
        self._fixed_secret = str(fixed_secret or "").strip()
        self._default_chatid_override = str(default_chatid_override or "").strip()
        self._bound_project: dict[str, str] | None = dict(bound_project) if isinstance(bound_project, dict) else None
        self.controller = controller or AgyController(
            on_log=self._emit_log,
            on_inbound_saved=on_inbound_saved,
            gate_manager=gate_manager,
        )
        if on_inbound_saved is not None and getattr(self.controller, "_on_inbound_saved", None) is None:
            self.controller._on_inbound_saved = on_inbound_saved
        set_gate_fn = getattr(self.controller, "set_gate_manager", None)
        if gate_manager is not None and callable(set_gate_fn) and getattr(self.controller, "_gate_manager", None) is None:
            set_gate_fn(gate_manager)

        self._lifecycle_lock = threading.RLock()
        self._run_gen: int = 0
        self._run_stop = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._connected = False
        self._active_bot_id: str = ""
        self._status_text = "未配置"
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._http_session: aiohttp.ClientSession | None = None
        self._ws_send_lock: asyncio.Lock | None = None
        self._pending_acks: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._unawaited_ack_skips: OrderedDict[str, int] = OrderedDict()
        self._unawaited_ack_skip_times: dict[str, deque[float]] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._seen_ids: deque[str] = deque(maxlen=500)
        self._seen_set: set[str] = set()
        self._consumed_oneshot_cards: deque[str] = deque(maxlen=400)
        self._consumed_oneshot_set: set[str] = set()
        self._chat_locks: dict[str, asyncio.Lock] = {}
        self._chat_locks_loop: asyncio.AbstractEventLoop | None = None
        self._file_send_locks: dict[str, asyncio.Lock] = {}
        self._file_send_locks_loop: asyncio.AbstractEventLoop | None = None
        self._dnd_write_lock = threading.Lock()
        self._config_write_lock = self._dnd_write_lock
        self._cfg_write_async_lock: asyncio.Lock | None = None
        self._cfg_write_async_lock_loop: asyncio.AbstractEventLoop | None = None
        self._sent_cards: dict[str, dict[str, Any]] = {}
        self._sent_card_order: deque[str] = deque(maxlen=200)
        self._approval_orig_cards: dict[str, dict[str, Any]] = {}
        self._ask_orig_cards: dict[str, dict[str, Any]] = {}
        self._last_sender_id: str = ""
        self._pairing_candidate: dict[str, str] = {}
        self._kicked_by_other: bool = False
        self._warned_open_whitelist: bool = False
        self._media_burst_lock = threading.Lock()
        self._media_burst_seq: dict[str, int] = {}
        self._media_inflight: dict[str, int] = {}
        self._media_batch_consumed: dict[str, int] = {}
        self._media_caption_waiting: dict[str, int] = {}
        self._media_wait_cancel_seq: dict[str, int] = {}
        self._media_active_gen: dict[str, int] = {}
        self._media_closed_upto_gen: dict[str, int] = {}
        self._media_cancelled_gens: dict[str, set[int]] = {}
        self._media_gen_inflight: dict[tuple[str, int], int] = {}
        self._media_gen_consumed: dict[str, set[int]] = {}
        self._media_wait_pending: dict[str, dict[str, Any]] = {}
        self.media_burst_debounce_sec: float = 0.75
        self._known_chat_types: dict[str, str] = {}
        self._bg_detach_events: dict[str, asyncio.Event] = {}
        self._bg_detach_events_loop: asyncio.AbstractEventLoop | None = None
        self._req_card_attached: OrderedDict[str, str] = OrderedDict()
        self._last_proactive_send_mono: float = 0.0
        self.allow_insecure_loopback_media: bool = False
        self._activated_chats: set[str] = set()
        self._needs_activation_chats: set[str] = set()
        self._activation_notice_ts: dict[str, float] = {}
        self._pending_welcome_lock = threading.Lock()
        self._pending_post_activation_welcome: set[str] = set()
        self._pending_post_activation_welcome_order: deque[str] = deque()
        self._last_bound_bot_id: str = self._fixed_bot_id
        self._feedback_store = FeedbackContextStore()

    def get_feedback_store(self) -> FeedbackContextStore:
        return self._feedback_store

    @staticmethod
    def _conv_matches_bound_project(
        conv_id: str,
        bound_proj: dict[str, str],
        bot_id: str = "",
    ) -> bool:
        """Fail-closed check that `conv_id` belongs to `bound_proj` (and `bot_id` when tagged)."""
        cid = str(conv_id or "").strip()
        if not cid or not isinstance(bound_proj, dict) or not bound_proj:
            return False
        try:
            meta = get_conversation_meta(cid)
        except Exception:
            meta = None
        if not isinstance(meta, dict) or not meta:
            return False
        eff_bid = str(bot_id or "").strip()
        m_bid = str(meta.get("bot_id") or "").strip()
        if eff_bid and m_bid and m_bid != eff_bid:
            return False
        b_pid = str(bound_proj.get("project_id") or "").strip()
        b_ws = str(bound_proj.get("workspace_path") or "").strip()
        b_name = str(bound_proj.get("project_name") or "").strip()
        m_pid = str(meta.get("project_id") or "").strip()
        m_ws = str(meta.get("workspace_path") or "").strip()
        m_name = str(meta.get("project_name") or meta.get("workspace_name") or "").strip()
        if b_pid and m_pid:
            return b_pid == m_pid
        if b_ws and m_ws:
            n_b = os.path.normcase(os.path.normpath(b_ws))
            n_m = os.path.normcase(os.path.normpath(m_ws))
            if n_m == n_b or n_m.startswith(n_b.rstrip(os.sep) + os.sep):
                return True
            return False
        if b_name and m_name:
            return b_name.lower() == m_name.lower()
        return False

    def _get_config_write_lock(self) -> threading.Lock:
        """Shared threading lock serializing all disk config mutations (cfg card + fast DND + fast push-mode)."""
        lock = getattr(self, "_config_write_lock", None)
        if lock is None:
            lock = getattr(self, "_dnd_write_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._dnd_write_lock = lock
        self._config_write_lock = lock
        return lock

    def _get_cfg_write_async_lock(self) -> asyncio.Lock:
        """Loop-local asyncio.Lock serializing async `cfg` writes without touching per-chat task locks."""
        cur_loop = asyncio.get_running_loop()
        lock = getattr(self, "_cfg_write_async_lock", None)
        if lock is None or getattr(self, "_cfg_write_async_lock_loop", None) is not cur_loop:
            lock = asyncio.Lock()
            self._cfg_write_async_lock = lock
            self._cfg_write_async_lock_loop = cur_loop
        return lock

    @staticmethod
    def _classify_wait_choice_outcome(
        replies: list[str] | None,
        next_card: dict[str, Any] | None,
        cmd_err: Any = None,
    ) -> str:
        """Classify waiting-choice submission result into 'confirmed' | 'uncertain' | 'failed'."""
        if cmd_err is not None:
            return "failed"
        full_txt = "\n".join(str(r or "") for r in (replies or ())).strip()
        uncertain_markers = (
            "无法确认桌面端是否已受理",
            "请求超时",
            "待核对",
            "状态未确认",
            "未收到桌面端确认",
        )
        if any(tok in full_txt for tok in uncertain_markers):
            return "uncertain"
        fail_markers = (
            "桌面端拒绝",
            "桌面端已拒绝",
            "已拒收",
            "提交失败",
            "连不上电脑",
            "未在线",
        )
        if any(tok in full_txt for tok in fail_markers):
            return "failed"
        stripped_lines = [ln.lstrip() for ln in full_txt.splitlines() if ln.strip()]
        if stripped_lines and stripped_lines[0].startswith(("❌", "⛔")):
            return "failed"
        if isinstance(next_card, dict) and next_card:
            nc_tid = str(next_card.get("task_id") or "").strip().lower()
            if nc_tid.startswith(("retry_", "agy_retry_")):
                return "failed"
            for btn in (next_card.get("button_list") or ()):
                if isinstance(btn, dict):
                    b_key = str(btn.get("key") or "").strip().lower()
                    if b_key.startswith("retry:"):
                        return "failed"
        return "confirmed"

    async def _finalize_wait_choice(self, task_id: str, outcome: str) -> dict[str, Any]:
        """Notify controller of waiting-choice submission outcome if supported."""
        fin_fn = getattr(self.controller, "finalize_waiting_choice_submission", None)
        if not (task_id and callable(fin_fn)):
            return {}
        try:
            res = await asyncio.to_thread(
                self._call_with_optional_kwargs,
                fin_fn,
                task_id,
                outcome,
            )
            return res if isinstance(res, dict) else {}
        except Exception as exc:
            self._emit_log(f"更新等待选择提交终态异常 (task_id={task_id}, outcome={outcome}): {exc}")
            return {}

    async def _deliver_dm_ask_reveal(
        self,
        gate_mgr: Any,
        meta: dict[str, Any],
        *,
        userid: str,
        cur_cfg: dict[str, Any],
        cur_bot_id: str,
    ) -> str:
        """Deliver a group privacy-masked ask reveal strictly to the requester's DM (`chatid_override=userid`).

        NEVER echoes private question text into the group chat! Returns the safe group notice reply.
        """
        dm_uid = str(meta.get("reveal_dm_userid") or userid or "").strip()
        rev_text = str(meta.get("reveal_text") or "").strip()
        rev_rid = str(meta.get("reveal_req_id") or "").strip()
        # Prevent outer post-delivery hook from double-marking with default target="chat"
        meta["reveal_req_id"] = ""

        if not dm_uid or not rev_text:
            return "⚠️ 无法发送到你的私聊，请先私聊机器人发送「状态」激活后再试。"

        entry_obj: Any = None
        if rev_rid and gate_mgr is not None:
            reveal_fn = getattr(gate_mgr, "reveal_ask", None)
            if callable(reveal_fn):
                try:
                    _ok_e, _txt_e, entry_obj = self._call_with_optional_kwargs(
                        reveal_fn,
                        rev_rid,
                        chatid=dm_uid,
                        bot_id=cur_bot_id,
                        userid=dm_uid,
                        target="dm",
                        commit=False,
                    )
                except Exception:
                    entry_obj = None

        dm_res = await self._async_send_proactive_detailed(
            rev_text,
            chatid_override=dm_uid,
            conv_id=(getattr(entry_obj, "conv_id", "") if entry_obj is not None else ""),
        )
        if not bool(dm_res.get("ok")):
            self._emit_log(
                f"群聊文本查看隐私提问转私聊失败 ({dm_uid}, req_id={rev_rid}): {dm_res.get('detail')}"
            )
            return "⚠️ 无法发送到你的私聊，请先私聊机器人发送「状态」激活后再试。"

        mark_rev_fn = getattr(gate_mgr, "mark_ask_revealed", None)
        if rev_rid and callable(mark_rev_fn):
            try:
                self._call_with_optional_kwargs(
                    mark_rev_fn,
                    rev_rid,
                    userid=dm_uid,
                    target="dm",
                )
            except Exception as exc:
                self._emit_log(f"标记群聊私密提问已私聊查看异常: {exc}")

        if (
            entry_obj is not None
            and getattr(entry_obj, "options", None)
            and cur_cfg.get("wecom_bot_interactive_cards", True)
        ):
            rem_s = max(1, int(entry_obj.timeout_sec - max(0.0, time.time() - entry_obj.created_at)))
            is_sync_rev = getattr(entry_obj, "source_kind", "") == "ask_question_sync"
            rev_cancel_lbl = "转回电脑端" if is_sync_rev else "取消提问"
            is_multi = bool(getattr(entry_obj, "multi_select", False))
            allow_collab = bool(getattr(entry_obj, "allow_group_collab", False))
            use_vote_rev = (
                cur_cfg.get("wecom_bot_advanced_cards", True)
                and len(entry_obj.options or []) >= 2
                and (is_multi or len(entry_obj.options or []) > 5)
            )
            if use_vote_rev:
                opt_card = self._call_with_optional_kwargs(
                    build_ask_vote_card,
                    entry_obj.req_id,
                    entry_obj.question,
                    entry_obj.options,
                    title=entry_obj.title,
                    workspace_name=entry_obj.workspace_name,
                    timeout_sec=rem_s,
                    allow_free_text=entry_obj.allow_free_text,
                    multi_select=is_multi,
                    privacy_mode=False,
                    include_workspace=bool(cur_cfg.get("include_workspace", True)),
                    is_group=False,
                    allow_group_collab=allow_collab,
                )
            else:
                opt_card = self._call_with_optional_kwargs(
                    build_ask_user_card,
                    entry_obj.req_id,
                    entry_obj.question,
                    entry_obj.options,
                    title=entry_obj.title,
                    workspace_name=entry_obj.workspace_name,
                    timeout_sec=rem_s,
                    allow_free_text=entry_obj.allow_free_text,
                    privacy_mode=False,
                    include_workspace=bool(cur_cfg.get("include_workspace", True)),
                    cancel_text=rev_cancel_lbl,
                    multi_select=is_multi,
                    is_group=False,
                    allow_group_collab=allow_collab,
                )
            await self._async_send_template_card(opt_card, chatid_override=dm_uid)

        return "🔒 提问详情已发送至你的私聊，请在私聊中查看并回复。"

    def _resolve_progress_tracker_target(
        self,
        cur_cfg: dict[str, Any],
        cur_bot_id: str,
        *,
        text: str = "",
        quoted_target_prefix: str = "",
        chatid: str = "",
        userid: str = "",
        scope_key: str = "",
        chattype: str = "",
    ) -> tuple[str, Callable[[str], bool] | None]:
        """Resolve `(active_conv_id, conv_filter_fn)` for Plan 3 live progress tracking."""
        bp = self.get_live_bound_project(cur_cfg)
        bp_filter: Callable[[str], bool] | None = None
        if bp is not None:
            bp_snap = dict(bp)
            bid_snap = str(cur_bot_id or "").strip()
            bp_filter = lambda cid, _bp=bp_snap, _bid=bid_snap: self._conv_matches_bound_project(
                cid, _bp, _bid
            )

        clean_text = str(text or "").strip()
        if _NEW_CONV_CMD_RE.match(clean_text):
            return "", bp_filter

        short_hint = str(quoted_target_prefix or "").strip().lstrip("#＃").strip()
        if not short_hint:
            m_lead = _LEADING_CONV_HASH_RE.match(clean_text)
            if m_lead:
                short_hint = m_lead.group(1).strip()

        has_explicit_target = bool(short_hint) or bool(
            re.match(r"^[\[\【][1-9][\]\】](?:\s|$)", clean_text)
        )

        active_cid = ""
        from_quote = False
        if short_hint:
            try:
                q_meta = get_conversation_meta(short_hint)
            except Exception:
                q_meta = None
            if isinstance(q_meta, dict) and q_meta:
                active_cid = str(q_meta.get("id") or q_meta.get("conv_id") or "").strip()
                from_quote = bool(active_cid)

        if not active_cid and not has_explicit_target:
            bid_clean = str(cur_bot_id or "").strip()
            clean_chat = str(chatid or "").strip()
            clean_uid = str(userid or "").strip()
            fsk = (
                make_focus_scope_key(bid_clean, clean_chat, clean_uid, cfg=cur_cfg)
                if clean_chat
                else str(scope_key or "").strip()
            )
            if fsk:
                bound_bot_obj: dict[str, Any] | None = dict(bp) if isinstance(bp, dict) else None
                if bound_bot_obj is not None and bid_clean:
                    bound_bot_obj.setdefault("bot_id", bid_clean)
                try:
                    sel = load_scope_selection(
                        fsk,
                        bot_id=bid_clean,
                        bound_bot=bound_bot_obj,
                        cfg=cur_cfg,
                    )
                except Exception:
                    sel = {}
                active_cid = str((sel or {}).get("remote_conv_id") or "").strip()
            elif bp is not None:
                if bid_clean:
                    try:
                        sel = load_bot_selection(bid_clean)
                    except Exception:
                        sel = {}
                    active_cid = str((sel or {}).get("remote_conv_id") or "").strip()
                else:
                    active_cid = ""
            else:
                active_cid = str(cur_cfg.get("remote_conv_id") or "").strip()

        if active_cid and bp_filter is not None:
            if from_quote:
                if not bp_filter(active_cid):
                    active_cid = ""
            else:
                try:
                    sel_meta = get_conversation_meta(active_cid)
                except Exception:
                    sel_meta = None
                if isinstance(sel_meta, dict) and sel_meta and not bp_filter(active_cid):
                    active_cid = ""

        return active_cid, bp_filter

    async def _send_proactive_card_with_response_fallback(
        self,
        template_card: dict[str, Any],
        *,
        chatid: str,
        bot_id: str = "",
        response_url: str = "",
        context_label: str = "交互卡片",
    ) -> tuple[bool, str]:
        if "_async_send_template_card" in self.__dict__:
            card_ok, card_detail = await self._async_send_template_card(
                template_card,
                chatid_override=chatid,
            )
            card_errcode = WECOM_ERR_PROACTIVE_LIMIT if "846607" in str(card_detail) else 0
        else:
            card_ok, card_detail, card_errcode = await self._async_send_template_card_detailed(
                template_card,
                chatid_override=chatid,
            )
        if card_ok:
            return True, card_detail
        if card_errcode == WECOM_ERR_PROACTIVE_LIMIT:
            if response_url:
                ru_ok, ru_detail = await self._async_send_via_response_url(
                    response_url,
                    template_card=template_card,
                )
                if ru_ok:
                    return True, ru_detail
                self._emit_log(f"{context_label} response_url 回退失败: {ru_detail}")
                self._notify_activation_needed(chatid, bot_id)
            else:
                self._emit_log(f"{context_label}发送失败: {card_detail}")
                self._notify_activation_needed(chatid, bot_id)
        else:
            self._emit_log(f"{context_label}发送失败: {card_detail}")
        return False, card_detail

    @staticmethod
    def _resolve_callback_chat(body: dict[str, Any], userid: str) -> tuple[str, str]:
        raw_ct = str(body.get("chattype") or "").strip().lower()
        raw_chatid = str(body.get("chatid") or "").strip()
        chattype = raw_ct or ("group" if raw_chatid and raw_chatid != userid else "single")
        if raw_ct == "group" or (not raw_ct and raw_chatid):
            chatid = raw_chatid or userid
        else:
            chatid = userid
        return chattype, (chatid or userid)

    @staticmethod
    def _build_locked_advanced_card_compat(
        task_id: str,
        *,
        original_card: dict[str, Any] | None = None,
        replace_text: str = "已提交",
        selected_items: Any = None,
        expected_card_type: str = "",
        allow_cross_type_fallback: bool = False,
    ) -> dict[str, Any] | None:
        kwargs: dict[str, Any] = {
            "original_card": original_card,
            "replace_text": replace_text,
        }
        try:
            sig = inspect.signature(build_locked_advanced_card)
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
            if has_var_kw or "selected_items" in sig.parameters:
                kwargs["selected_items"] = selected_items
            if has_var_kw or "expected_card_type" in sig.parameters:
                kwargs["expected_card_type"] = expected_card_type
            if has_var_kw or "allow_cross_type_fallback" in sig.parameters:
                kwargs["allow_cross_type_fallback"] = allow_cross_type_fallback
        except (TypeError, ValueError):
            pass
        return build_locked_advanced_card(task_id, **kwargs)

    def _emit_config_changed(self) -> None:
        cb = getattr(self, "_on_config_changed", None)
        if callable(cb):
            try:
                cb()
            except Exception as exc:
                self._emit_log(f"触发配置变更回调失败: {exc}")

    def _get_file_send_lock(self, chatid: str) -> asyncio.Lock:
        """Per-chat file-upload serialization lock independent of `chat_lock` so batch uploads never block chat interactions."""
        cur_loop = asyncio.get_running_loop()
        locks = getattr(self, "_file_send_locks", None)
        if not isinstance(locks, dict):
            locks = {}
            self._file_send_locks = locks
        if getattr(self, "_file_send_locks_loop", None) is not cur_loop:
            locks.clear()
            self._file_send_locks_loop = cur_loop
        key = str(chatid or "_default")
        lock = locks.get(key)
        if lock is None:
            if len(locks) >= 256:
                for k_old, lk_old in list(locks.items()):
                    if not lk_old.locked():
                        locks.pop(k_old, None)
                        if len(locks) < 200:
                            break
            lock = asyncio.Lock()
            locks[key] = lock
        return lock

    @staticmethod
    def _call_with_optional_kwargs(fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            filtered = kwargs if has_var_kw else {k: v for k, v in kwargs.items() if k in params}
        except (TypeError, ValueError):
            filtered = kwargs
        return fn(*args, **filtered)

    def _drain_reply_card(
        self,
        scope_key: str,
        cur_cfg: dict[str, Any],
        *,
        suppress: bool = False,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Always drain controller's pending reply card so stale cards never linger when cards are disabled."""
        ctrl = getattr(self, "controller", None)
        consume_fn = getattr(ctrl, "consume_reply_card", None) if ctrl is not None else None
        if not callable(consume_fn):
            return None, False
        cand_card = consume_fn(scope_key)
        card_only = False
        if isinstance(cand_card, dict) and cand_card:
            only_fn = getattr(ctrl, "is_reply_card_only", None)
            if callable(only_fn):
                only_val = only_fn(str(cand_card.get("task_id") or ""))
                if isinstance(only_val, bool):
                    card_only = only_val
            if (not suppress) and bool(cur_cfg.get("wecom_bot_interactive_cards", True)):
                return cand_card, card_only
        return None, False

    def _get_media_burst_state(
        self,
    ) -> tuple[
        threading.Lock,
        dict[str, int],
        dict[str, int],
        dict[str, int],
        dict[str, int],
        dict[str, int],
    ]:
        lock = getattr(self, "_media_burst_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._media_burst_lock = lock
        seq_map = getattr(self, "_media_burst_seq", None)
        if not isinstance(seq_map, dict):
            seq_map = {}
            self._media_burst_seq = seq_map
        inflight_map = getattr(self, "_media_inflight", None)
        if not isinstance(inflight_map, dict):
            inflight_map = {}
            self._media_inflight = inflight_map
        consumed_map = getattr(self, "_media_batch_consumed", None)
        if not isinstance(consumed_map, dict):
            consumed_map = {}
            self._media_batch_consumed = consumed_map
        waiting_map = getattr(self, "_media_caption_waiting", None)
        if not isinstance(waiting_map, dict):
            waiting_map = {}
            self._media_caption_waiting = waiting_map
        cancel_map = getattr(self, "_media_wait_cancel_seq", None)
        if not isinstance(cancel_map, dict):
            cancel_map = {}
            self._media_wait_cancel_seq = cancel_map
        return lock, seq_map, inflight_map, consumed_map, waiting_map, cancel_map

    def _get_media_gen_state(
        self,
    ) -> tuple[
        dict[str, int],
        dict[str, int],
        dict[str, set[int]],
        dict[tuple[str, int], int],
        dict[str, set[int]],
        dict[str, dict[str, Any]],
    ]:
        active_gen = getattr(self, "_media_active_gen", None)
        if not isinstance(active_gen, dict):
            active_gen = {}
            self._media_active_gen = active_gen
        closed_upto = getattr(self, "_media_closed_upto_gen", None)
        if not isinstance(closed_upto, dict):
            closed_upto = {}
            self._media_closed_upto_gen = closed_upto
        cancelled_gens = getattr(self, "_media_cancelled_gens", None)
        if not isinstance(cancelled_gens, dict):
            cancelled_gens = {}
            self._media_cancelled_gens = cancelled_gens
        gen_inflight = getattr(self, "_media_gen_inflight", None)
        if not isinstance(gen_inflight, dict):
            gen_inflight = {}
            self._media_gen_inflight = gen_inflight
        gen_consumed = getattr(self, "_media_gen_consumed", None)
        if not isinstance(gen_consumed, dict):
            gen_consumed = {}
            self._media_gen_consumed = gen_consumed
        wait_pending = getattr(self, "_media_wait_pending", None)
        if not isinstance(wait_pending, dict):
            wait_pending = {}
            self._media_wait_pending = wait_pending
        return active_gen, closed_upto, cancelled_gens, gen_inflight, gen_consumed, wait_pending

    def _prune_media_wait_pending_unlocked(
        self,
        wait_pending: dict[str, dict[str, Any]],
        *,
        now_ts: float | None = None,
    ) -> None:
        now_v = time.time() if now_ts is None else float(now_ts)
        ttl = max(10.0, float(getattr(self, "_MEDIA_WAIT_PENDING_TTL_SEC", 600.0)))
        for k in list(wait_pending.keys()):
            entry = wait_pending.get(k)
            if not isinstance(entry, dict):
                wait_pending.pop(k, None)
                continue
            created = float(entry.get("created_at") or 0.0)
            if created <= 0.0 or (now_v - created) > ttl:
                wait_pending.pop(k, None)

    def _is_media_gen_cancelled_unlocked(self, media_key: str, gen: int) -> bool:
        _g_active, g_closed, g_cancelled, _g_inf, _g_cons, _g_pend = self._get_media_gen_state()
        if gen <= 0:
            return False
        if gen <= int(g_closed.get(media_key, 0)):
            return True
        return gen in g_cancelled.get(media_key, set())

    def _close_media_gen_unlocked(
        self,
        media_key: str,
        *,
        up_to_gen: int | None = None,
        close_all_inflight: bool = False,
    ) -> int:
        """Close/cancel media batch generation(s) under `_media_burst_lock` and advance active generation."""
        _lk, _seq, _inf, _cons, _wait, cancel_map = self._get_media_burst_state()
        g_active, g_closed, g_cancelled, g_inflight, _g_cons, _g_pend = self._get_media_gen_state()
        cur_active = int(g_active.get(media_key, 1))
        prev_closed = int(g_closed.get(media_key, 0))
        inflight_gens = [
            int(g)
            for (mk, g), cnt in g_inflight.items()
            if mk == media_key and int(cnt or 0) > 0
        ]
        max_inf = max(inflight_gens, default=0)
        target_upto = max(prev_closed, int(up_to_gen or 0))
        if close_all_inflight or up_to_gen is None:
            target_upto = max(target_upto, cur_active, max_inf)
        g_closed[media_key] = target_upto
        c_set = g_cancelled.setdefault(media_key, set())
        if up_to_gen is not None and int(up_to_gen) > 0:
            c_set.add(int(up_to_gen))
        if close_all_inflight or up_to_gen is None:
            if cur_active > 0:
                c_set.add(cur_active)
            for ig in inflight_gens:
                if ig > 0:
                    c_set.add(ig)
        if len(c_set) > 64:
            # All gens <= target_upto are already covered by g_closed[media_key]
            g_cancelled[media_key] = {g for g in c_set if g > target_upto}
        if cur_active <= target_upto:
            g_active[media_key] = target_upto + 1
        else:
            g_active[media_key] = cur_active + 1
        cancel_map[media_key] = cancel_map.get(media_key, 0) + 1
        return target_upto

    def _record_chat_type(self, chatid: str, chattype: str) -> None:
        cid = str(chatid or "").strip()
        ct = str(chattype or "").strip().lower()
        if not cid or ct not in ("single", "group"):
            return
        ct_map = getattr(self, "_known_chat_types", None)
        if not isinstance(ct_map, dict):
            ct_map = {}
            self._known_chat_types = ct_map
        if len(ct_map) >= 512 and cid not in ct_map:
            ct_map.pop(next(iter(ct_map)), None)
        ct_map[cid] = ct

    def _get_bg_detach_event(self, scope_key: str) -> asyncio.Event:
        cur_loop = asyncio.get_running_loop()
        ev_map = getattr(self, "_bg_detach_events", None)
        if not isinstance(ev_map, dict):
            ev_map = {}
            self._bg_detach_events = ev_map
        if getattr(self, "_bg_detach_events_loop", None) is not cur_loop:
            ev_map.clear()
            self._bg_detach_events_loop = cur_loop
        key = str(scope_key or "").strip()
        ev = ev_map.get(key)
        if ev is None:
            if len(ev_map) >= 256:
                ev_map.pop(next(iter(ev_map)), None)
            ev = asyncio.Event()
            ev_map[key] = ev
        return ev

    def _signal_bg_detach(self, scope_key: str) -> None:
        key = str(scope_key or "").strip()
        if not key:
            return
        ev_map = getattr(self, "_bg_detach_events", None)
        if isinstance(ev_map, dict):
            ev = ev_map.get(key)
            if isinstance(ev, asyncio.Event):
                ev.set()

    def _try_mark_req_card_attached(self, req_id: str, task_id: str = "") -> bool:
        """Enforce WeCom's single-template-card-per-req_id protocol limit."""
        rid = str(req_id or "").strip()
        if not rid:
            return True
        attached = getattr(self, "_req_card_attached", None)
        if not isinstance(attached, OrderedDict):
            attached = OrderedDict()
            self._req_card_attached = attached
        if rid in attached:
            return False
        cap = max(32, int(getattr(self, "_REQ_CARD_ATTACHED_MAX", 512)))
        while len(attached) >= cap:
            attached.popitem(last=False)
        attached[rid] = str(task_id or "card")
        return True

    def _unmark_req_card_attached(self, req_id: str) -> None:
        """Release per-req_id card lock ONLY on explicit synchronous errcode != 0 (never on timeout/unconfirmed)."""
        rid = str(req_id or "").strip()
        if not rid:
            return
        attached = getattr(self, "_req_card_attached", None)
        if isinstance(attached, dict):
            attached.pop(rid, None)

    def _stash_approval_orig_card(
        self,
        confirm_card: dict[str, Any] | None,
        *,
        gate_mgr: Any = None,
        req_id: str = "",
        chatid: str = "",
        bot_id: str = "",
    ) -> None:
        """Remember a Step-2 approval confirm card and link its original approval card if available."""
        if not isinstance(confirm_card, dict) or not confirm_card:
            return
        self._remember_card(confirm_card)
        c_tid = str(confirm_card.get("task_id") or "").strip()
        if not c_tid:
            return
        apv_orig_map = getattr(self, "_approval_orig_cards", None)
        if not isinstance(apv_orig_map, dict):
            apv_orig_map = {}
            self._approval_orig_cards = apv_orig_map
        if c_tid in apv_orig_map:
            return
        rid = str(req_id or "").strip()
        if rid and gate_mgr is not None:
            get_apv = getattr(gate_mgr, "get_pending_approval", None)
            apv_obj = None
            if callable(get_apv):
                try:
                    apv_obj = get_apv(rid, chatid=chatid, bot_id=bot_id)
                except Exception:
                    apv_obj = None
            orig_tid = str(getattr(apv_obj, "card_task_id", "") or "").strip() if apv_obj is not None else ""
            orig_card = self._get_remembered_card(orig_tid) if orig_tid else None
            if isinstance(orig_card, dict) and orig_card:
                if len(apv_orig_map) >= 200:
                    apv_orig_map.pop(next(iter(apv_orig_map)), None)
                apv_orig_map[c_tid] = dict(orig_card)

    async def _send_notice_with_response_fallback(
        self,
        text: str,
        *,
        chatid: str,
        bot_id: str = "",
        response_url: str = "",
        conv_id: str = "",
    ) -> tuple[bool, str]:
        """Send a concise proactive text notice with 846607 response_url fallback."""
        clean = str(text or "").strip()
        if not clean:
            return False, "空通知"
        try:
            res = await self._async_send_proactive_detailed(
                clean,
                chatid_override=chatid,
                conv_id=conv_id,
            )
            if res.get("ok"):
                return True, str(res.get("detail") or "ok")
            if int(res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                if response_url:
                    return await self._async_send_via_response_url(response_url, text=clean)
                if not self._is_chat_activated(chatid):
                    self._notify_activation_needed(chatid, bot_id)
            return False, str(res.get("detail") or "发送失败")
        except Exception as exc:
            return False, str(exc)

    async def _respond_update_card_inplace(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        *,
        req_id: str,
        task_id: str,
        updated_card: dict[str, Any] | None = None,
        replace_text: str = "已处理",
        lock_buttons: bool = True,
        clicked_key: str = "",
        userids: list[str] | None = None,
        cb_card_type: str = "",
        selected_items: Any = None,
        chatid: str = "",
        bot_id: str = "",
        response_url: str = "",
        fallback_new_card: dict[str, Any] | None = None,
        wait_ack: bool | None = None,
        timeout: float = 2.5,
        log_prefix: str = "更新企业微信卡片状态失败",
    ) -> str:
        """Unified in-place `aibot_respond_update_msg` helper preserving `card_type` and avoiding timeout duplicates.

        Returns one of: `"confirmed" | "unconfirmed" | "fallback_sent" | "failed"`.
        """
        if ws is None or getattr(ws, "closed", False) or not req_id or not task_id:
            return "failed"

        orig_card = self._get_remembered_card(task_id)
        orig_ctype = str((orig_card or {}).get("card_type") or "").strip().lower()
        eff_ctype = orig_ctype or str(cb_card_type or "").strip().lower()
        eff_fallback_card = fallback_new_card

        card_to_send: dict[str, Any] | None = None
        if isinstance(updated_card, dict) and updated_card:
            upd_ctype = str(updated_card.get("card_type") or "").strip().lower()
            if orig_ctype and upd_ctype and upd_ctype != orig_ctype:
                # Never attempt cross-type in-place card updates (WeCom rejects them).
                if eff_fallback_card is None:
                    eff_fallback_card = dict(updated_card)
                if orig_ctype in ("vote_interaction", "multiple_interaction"):
                    card_to_send = self._build_locked_advanced_card_compat(
                        task_id,
                        original_card=orig_card,
                        replace_text=replace_text or "已处理",
                        selected_items=selected_items,
                        expected_card_type=orig_ctype,
                        allow_cross_type_fallback=False,
                    )
                else:
                    card_to_send = build_updated_card(
                        task_id,
                        original_card=orig_card,
                        replace_text=replace_text or "已处理",
                        lock_buttons=True,
                        clicked_key=clicked_key,
                    )
                lock_buttons = True
            else:
                card_to_send = dict(updated_card)
                card_to_send["task_id"] = task_id
        elif eff_ctype in ("vote_interaction", "multiple_interaction"):
            card_to_send = self._build_locked_advanced_card_compat(
                task_id,
                original_card=orig_card,
                replace_text=replace_text or "已处理",
                selected_items=selected_items,
                expected_card_type=eff_ctype,
                allow_cross_type_fallback=False,
            )
            if not isinstance(card_to_send, dict):
                self._emit_log(
                    f"未找到高级卡片原始骨架 (task_id={task_id}, card_type={eff_ctype})，已安全跳过跨类型更新"
                )
                return "failed"
            lock_buttons = True
        else:
            eff_lock = True if (lock_buttons or not orig_card) else False
            card_to_send = build_updated_card(
                task_id,
                original_card=orig_card,
                replace_text=replace_text or "已处理",
                lock_buttons=eff_lock,
                clicked_key=clicked_key,
            )
            lock_buttons = eff_lock

        if not isinstance(card_to_send, dict):
            return "failed"

        eff_wait_ack = (not lock_buttons) or (eff_fallback_card is not None) if wait_ack is None else bool(wait_ack)
        upd_frame = build_update_msg_frame(req_id, card_to_send, userids=userids)
        try:
            ack = await self._send_frame(ws, upd_frame, wait_ack=eff_wait_ack, timeout=timeout)
        except (asyncio.TimeoutError, UnconfirmedSendError):
            # Card update was written to the socket; NEVER send a duplicate proactive card on timeout/unconfirmed!
            if (not lock_buttons) or isinstance(updated_card, dict):
                self._remember_card(card_to_send)
            return "unconfirmed"
        except Exception as exc:
            self._emit_log(f"{log_prefix}: {exc}")
            return "failed"

        if eff_wait_ack and isinstance(ack, dict) and ack.get("errcode", 0) != 0:
            self._emit_log(
                f"企业微信原地更新卡片返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，尝试安全回退"
            )
            if not lock_buttons:
                fb_locked = build_updated_card(
                    task_id,
                    original_card=orig_card,
                    replace_text=replace_text or "已处理",
                    lock_buttons=True,
                    clicked_key=clicked_key,
                )
                try:
                    await self._send_frame(
                        ws,
                        build_update_msg_frame(req_id, fb_locked, userids=userids),
                        wait_ack=False,
                        timeout=2.5,
                    )
                except Exception:
                    pass
                if isinstance(eff_fallback_card, dict) and eff_fallback_card and chatid:
                    fresh = dict(eff_fallback_card)
                    fresh["task_id"] = make_task_id("card")
                    fb_ok, _fb_det = await self._send_proactive_card_with_response_fallback(
                        fresh,
                        chatid=chatid,
                        bot_id=bot_id,
                        response_url=response_url,
                        context_label="原地更新失败回退卡片",
                    )
                    return "fallback_sent" if fb_ok else "failed"
                return "fallback_sent"
            return "failed"

        if (not lock_buttons) or isinstance(updated_card, dict):
            self._remember_card(card_to_send)
        if isinstance(eff_fallback_card, dict) and eff_fallback_card and orig_ctype and str(eff_fallback_card.get("card_type") or "").strip().lower() != orig_ctype and chatid:
            fresh = dict(eff_fallback_card)
            fresh["task_id"] = make_task_id("card")
            await self._send_proactive_card_with_response_fallback(
                fresh,
                chatid=chatid,
                bot_id=bot_id,
                response_url=response_url,
                context_label="跨类型新卡片",
            )
            return "fallback_sent"
        return "confirmed"

    def _find_pending_ask_for_chat(
        self,
        chatid: str,
        bot_id: str = "",
        *,
        userid: str = "",
        chattype: str = "",
    ) -> tuple[bool, str]:
        """Return `(has_pending_ask, req_id)` for the given chat without mutating gate state.

        In group chats, ignores pending asks belonging to other members so bare media+text from
        another participant is neither hijacked nor blocked by someone else's pending ask.
        """
        gm = self.gate_manager
        if gm is None:
            return False, ""
        is_group_ctx = str(chattype or "").strip().lower() == "group"
        clean_uid = str(userid or "").strip().lower()
        has_ask_fn = getattr(gm, "has_pending_ask", None)
        has_ask_explicit: bool | None = None
        if callable(has_ask_fn):
            try:
                res = has_ask_fn(chatid, bot_id=bot_id)
                if isinstance(res, bool):
                    has_ask_explicit = res
            except TypeError:
                try:
                    res = has_ask_fn(chatid)
                    if isinstance(res, bool):
                        has_ask_explicit = res
                except Exception:
                    pass
            except Exception:
                pass
        if has_ask_explicit is False:
            return False, ""

        pending_fn = getattr(gm, "_pending_asks_for_chat", None)
        if callable(pending_fn):
            try:
                asks = pending_fn(chatid, bot_id=bot_id)
                if isinstance(asks, (list, tuple)) and asks:
                    matched_asks = []
                    for item in asks:
                        item_is_group = bool(getattr(item, "is_group", False)) or is_group_ctx
                        if item_is_group:
                            owner = str(getattr(item, "initiator_userid", "") or "").strip().lower()
                            if owner and ((not clean_uid) or owner != clean_uid):
                                continue
                        matched_asks.append(item)
                    if matched_asks:
                        req_id = str(getattr(matched_asks[0], "req_id", "") or "").strip()
                        return True, req_id
                    return False, ""
                if isinstance(asks, (list, tuple)):
                    return (True, "") if (has_ask_explicit is True and not is_group_ctx) else (False, "")
            except Exception:
                pass
        return (True, "") if (has_ask_explicit is True and not is_group_ctx) else (False, "")

    def _prune_unawaited_ack_skips(self, now_mono: float | None = None) -> None:
        skips = getattr(self, "_unawaited_ack_skips", None)
        if not isinstance(skips, dict):
            return
        times_map = getattr(self, "_unawaited_ack_skip_times", None)
        if not isinstance(times_map, dict):
            times_map = {}
            self._unawaited_ack_skip_times = times_map
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        cutoff = now_m - float(self._UNAWAITED_ACK_SKIP_TTL_SEC)
        for rid in list(times_map.keys()):
            if rid not in skips:
                times_map.pop(rid, None)
                continue
            dq = times_map.get(rid)
            if not isinstance(dq, deque):
                times_map.pop(rid, None)
                continue
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                times_map.pop(rid, None)
                skips.pop(rid, None)
            else:
                cur_cnt = skips.get(rid, 0)
                if isinstance(cur_cnt, int):
                    skips[rid] = min(cur_cnt, len(dq))
                    if skips[rid] <= 0:
                        skips.pop(rid, None)
                        times_map.pop(rid, None)

    def _record_unawaited_ack_skip(self, req_id: str, *, now_mono: float | None = None) -> None:
        rid = str(req_id or "").strip()
        if not rid:
            return
        skips = getattr(self, "_unawaited_ack_skips", None)
        if not isinstance(skips, dict):
            return
        times_map = getattr(self, "_unawaited_ack_skip_times", None)
        if not isinstance(times_map, dict):
            times_map = {}
            self._unawaited_ack_skip_times = times_map
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        self._prune_unawaited_ack_skips(now_m)
        if rid not in skips:
            while len(skips) >= int(self._UNAWAITED_ACK_SKIP_MAX_ITEMS):
                if isinstance(skips, OrderedDict):
                    old_k, _ = skips.popitem(last=False)
                else:
                    old_k = next(iter(skips))
                    skips.pop(old_k, None)
                times_map.pop(old_k, None)
        dq = times_map.get(rid)
        if not isinstance(dq, deque):
            dq = deque(maxlen=int(self._UNAWAITED_ACK_SKIP_PER_REQ_MAX))
            times_map[rid] = dq
        dq.append(now_m)
        skips[rid] = len(dq)
        if isinstance(skips, OrderedDict):
            skips.move_to_end(rid)

    def _consume_unawaited_ack_skip(
        self,
        req_id: str,
        *,
        has_active_waiter: bool = False,
        now_mono: float | None = None,
    ) -> bool:
        rid = str(req_id or "").strip()
        if not rid:
            return False
        skips = getattr(self, "_unawaited_ack_skips", None)
        if not isinstance(skips, dict):
            return False
        times_map = getattr(self, "_unawaited_ack_skip_times", None)
        now_m = time.monotonic() if now_mono is None else float(now_mono)
        self._prune_unawaited_ack_skips(now_m)
        if rid not in skips:
            return False

        # When a wait_ack=True Future is actively waiting on this req_id, drop stale older
        # unawaited timestamps (> wait grace window) so ancient un-ACKed stream frames never
        # swallow the real final-frame ACK.
        if has_active_waiter and isinstance(times_map, dict) and rid in times_map:
            dq = times_map.get(rid)
            if isinstance(dq, deque):
                wait_cutoff = now_m - float(self._UNAWAITED_ACK_SKIP_WAIT_GRACE_SEC)
                while dq and dq[0] < wait_cutoff:
                    dq.popleft()
                if not dq:
                    times_map.pop(rid, None)
                    skips.pop(rid, None)
                    return False
                skips[rid] = min(int(skips.get(rid, 0)), len(dq))

        cnt = skips.get(rid, 0)
        if not isinstance(cnt, int) or cnt <= 0:
            skips.pop(rid, None)
            if isinstance(times_map, dict):
                times_map.pop(rid, None)
            return False

        if isinstance(times_map, dict) and isinstance(times_map.get(rid), deque) and times_map[rid]:
            times_map[rid].popleft()
        rem = cnt - 1
        if rem <= 0:
            skips.pop(rid, None)
            if isinstance(times_map, dict):
                times_map.pop(rid, None)
        else:
            skips[rid] = rem
        return True

    def _handle_incoming_ack_frame(self, data: dict[str, Any], *, now_mono: float | None = None) -> bool:
        """Process an incoming non-callback gateway ACK frame; return True if consumed."""
        cmd = str(data.get("cmd") or "")
        hdr_req = str((data.get("headers") or {}).get("req_id") or "")
        if not hdr_req or cmd in ("aibot_msg_callback", "aibot_event_callback"):
            return False
        has_waiter = hdr_req in self._pending_acks
        if self._consume_unawaited_ack_skip(hdr_req, has_active_waiter=has_waiter, now_mono=now_mono):
            if data.get("errcode", 0) != 0:
                self._emit_log(
                    f"⚠️ 跳过异步帧回执时收到企业微信网关错误 (cmd={cmd or '?'}, req_id={hdr_req}, errcode={data.get('errcode')}): {str(data.get('errmsg') or '')[:120]}"
                )
            return True
        if has_waiter:
            fut = self._pending_acks.get(hdr_req)
            if fut and not fut.done():
                fut.set_result(data)
            return True
        return False

    @property
    def _stop_flag(self) -> bool:
        return self._run_stop.is_set()

    @_stop_flag.setter
    def _stop_flag(self, val: bool) -> None:
        if val:
            self._run_stop.set()
        else:
            self._run_stop.clear()

    def _try_consume_oneshot_card(self, task_id: str) -> bool:
        """Atomically mark a one-shot card task_id as consumed before any await (returns False on duplicate click)."""
        tid = str(task_id or "").strip()
        if not tid:
            return True
        c_set = getattr(self, "_consumed_oneshot_set", None)
        c_q = getattr(self, "_consumed_oneshot_cards", None)
        if not isinstance(c_set, set) or not isinstance(c_q, deque):
            c_q = deque(maxlen=400)
            c_set = set()
            self._consumed_oneshot_cards = c_q
            self._consumed_oneshot_set = c_set
        if tid in c_set:
            return False
        if len(c_q) == c_q.maxlen:
            old = c_q.popleft()
            c_set.discard(old)
        c_q.append(tid)
        c_set.add(tid)
        return True

    def _unconsume_oneshot_card(self, task_id: str) -> None:
        tid = str(task_id or "").strip()
        if not tid:
            return
        c_set = getattr(self, "_consumed_oneshot_set", None)
        if isinstance(c_set, set):
            c_set.discard(tid)

    def _get_chat_lock(self, chatid: str) -> asyncio.Lock:
        """Return a per-chat asyncio.Lock bound to the currently running event loop."""
        cur_loop = asyncio.get_running_loop()
        locks = getattr(self, "_chat_locks", None)
        if not isinstance(locks, dict):
            locks = {}
            self._chat_locks = locks
        if getattr(self, "_chat_locks_loop", None) is not cur_loop:
            locks.clear()
            self._chat_locks_loop = cur_loop
        key = str(chatid or "").strip()
        lock = locks.get(key)
        if lock is None:
            if len(locks) >= 256:
                for k_old, lk_old in list(locks.items()):
                    if not lk_old.locked():
                        locks.pop(k_old, None)
                        if len(locks) < 200:
                            break
            lock = asyncio.Lock()
            locks[key] = lock
        return lock

    async def _pace_proactive_send(self, min_interval: float = 0.2) -> None:
        now_m = time.monotonic()
        wait = (self._last_proactive_send_mono + min_interval) - now_m
        if wait > 0:
            await asyncio.sleep(min(wait, 1.0))
        self._last_proactive_send_mono = time.monotonic()

    def _remember_card(self, card: dict[str, Any] | None) -> None:
        if not isinstance(card, dict):
            return
        tid = str(card.get("task_id") or "").strip()
        if not tid:
            return
        sent_cards = getattr(self, "_sent_cards", None)
        sent_order = getattr(self, "_sent_card_order", None)
        if not isinstance(sent_cards, dict) or not isinstance(sent_order, deque):
            sent_cards = {}
            sent_order = deque(maxlen=200)
            self._sent_cards = sent_cards
            self._sent_card_order = sent_order
        if tid not in sent_cards:
            if len(sent_order) == sent_order.maxlen:
                old_tid = sent_order.popleft()
                sent_cards.pop(old_tid, None)
            sent_order.append(tid)
        sent_cards[tid] = dict(card)

    def _get_remembered_card(self, task_id: str) -> dict[str, Any] | None:
        tid = str(task_id or "").strip()
        if not tid:
            return None
        sent_cards = getattr(self, "_sent_cards", None)
        if not isinstance(sent_cards, dict):
            return None
        card = sent_cards.get(tid)
        return dict(card) if isinstance(card, dict) else None

    def get_pairing_candidate(self) -> dict[str, str]:
        return dict(self._pairing_candidate)

    def _spawn_task(self, coro: Any) -> asyncio.Task[Any]:
        """Keep a strong reference to background tasks and log any unhandled errors."""
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task[Any]) -> None:
            self._bg_tasks.discard(t)
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                self._emit_log(f"企业微信后台任务异常: {exc}")

        task.add_done_callback(_done)
        return task

    def update_profile(
        self,
        *,
        bot_label: str | None = None,
        fixed_bot_id: str | None = None,
        fixed_secret: str | None = None,
        default_chatid_override: str | None = None,
        bound_project: dict[str, str] | None = None,
    ) -> None:
        if bot_label is not None:
            self.bot_label = str(bot_label).strip() or self.bot_label
        if fixed_bot_id is not None:
            new_bid = str(fixed_bot_id).strip()
            if new_bid != self._fixed_bot_id:
                self._activated_chats.clear()
                self._needs_activation_chats.clear()
                self._activation_notice_ts.clear()
            self._fixed_bot_id = new_bid
        if fixed_secret is not None:
            self._fixed_secret = str(fixed_secret).strip()
        if default_chatid_override is not None:
            self._default_chatid_override = str(default_chatid_override).strip()
        if bound_project is not None:
            self._bound_project = dict(bound_project)

    def _get_live_profile(self, cfg: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if self.is_primary:
            return None
        c = cfg if isinstance(cfg, dict) else load_config()
        return find_project_bot_by_id(c, self.profile_id)

    def get_effective_bot_id(self, cfg: dict[str, Any] | None = None) -> str:
        c = cfg if isinstance(cfg, dict) else load_config()
        if self.is_primary:
            return str(c.get("wecom_bot_id") or "").strip()
        prof = self._get_live_profile(c)
        if prof and prof.get("bot_id"):
            return str(prof["bot_id"]).strip()
        return self._fixed_bot_id

    def get_effective_secret(self, cfg: dict[str, Any] | None = None) -> str:
        c = cfg if isinstance(cfg, dict) else load_config()
        if self.is_primary:
            return str(c.get("wecom_bot_secret") or "").strip()
        prof = self._get_live_profile(c)
        if prof and prof.get("secret"):
            return str(prof["secret"]).strip()
        return self._fixed_secret

    def get_effective_default_chatid(self, cfg: dict[str, Any] | None = None) -> str:
        c = cfg if isinstance(cfg, dict) else load_config()
        if not self.is_primary:
            prof = self._get_live_profile(c)
            p_chat = str((prof or {}).get("default_chatid") or self._default_chatid_override or "").strip()
            if p_chat:
                return p_chat
        return str(c.get("wecom_bot_default_chatid") or "").strip()

    def get_live_bound_project(self, cfg: dict[str, Any] | None = None) -> dict[str, str] | None:
        if self.is_primary:
            return None
        c = cfg if isinstance(cfg, dict) else load_config()
        prof = self._get_live_profile(c)
        if prof:
            return resolve_project_bot_workspace(prof)
        if self._bound_project:
            return dict(self._bound_project)
        return None

    def _reset_activation_state_if_bot_changed(self, bot_id: str) -> None:
        new_bid = str(bot_id or "").strip()
        prev_bid = str(getattr(self, "_last_bound_bot_id", "") or "").strip()
        if new_bid and prev_bid and new_bid != prev_bid:
            self._activated_chats.clear()
            self._needs_activation_chats.clear()
            self._activation_notice_ts.clear()
            with self._pending_welcome_lock:
                self._pending_post_activation_welcome.clear()
                self._pending_post_activation_welcome_order.clear()
        if new_bid:
            self._last_bound_bot_id = new_bid

    def _mark_pending_post_activation_welcome(self, userid: str) -> None:
        """Record a user who saw a zero-button activation guide and should receive the full welcome card upon first reply."""
        uid = str(userid or "").strip()
        if not uid:
            return
        with self._pending_welcome_lock:
            if uid in self._pending_post_activation_welcome:
                return
            while len(self._pending_post_activation_welcome) >= _PENDING_POST_ACTIVATION_WELCOME_MAX:
                if self._pending_post_activation_welcome_order:
                    oldest = self._pending_post_activation_welcome_order.popleft()
                    self._pending_post_activation_welcome.discard(oldest)
                else:
                    self._pending_post_activation_welcome.pop()
            self._pending_post_activation_welcome.add(uid)
            self._pending_post_activation_welcome_order.append(uid)

    def _consume_pending_post_activation_welcome(self, *ids: str) -> bool:
        """Atomically consume pending post-activation welcome marker for any matching userid/chatid."""
        clean_ids = [str(x or "").strip() for x in ids if str(x or "").strip()]
        if not clean_ids:
            return False
        matched = False
        with self._pending_welcome_lock:
            for cid in clean_ids:
                if cid in self._pending_post_activation_welcome:
                    self._pending_post_activation_welcome.discard(cid)
                    matched = True
            if matched and len(self._pending_post_activation_welcome_order) > _PENDING_POST_ACTIVATION_WELCOME_MAX * 2:
                self._pending_post_activation_welcome_order = deque(
                    x for x in self._pending_post_activation_welcome_order
                    if x in self._pending_post_activation_welcome
                )
        return matched

    @staticmethod
    def _is_welcome_card(card: dict[str, Any] | None) -> bool:
        """Return True if `card` is already a full interactive welcome card."""
        if not isinstance(card, dict) or not card:
            return False
        if str(card.get("card_type") or "").strip().lower() != "button_interaction":
            return False
        return str(card.get("task_id") or "").strip().lower().startswith("agy_welcome_")

    async def _maybe_send_post_activation_welcome(
        self,
        *,
        chatid: str,
        cur_cfg: dict[str, Any],
        bp: dict[str, str] | None,
        already_has_welcome_card: bool = False,
    ) -> bool:
        """Push the full project welcome card once after an unactivated project bot receives its first user reply."""
        if self.is_primary or not bp or already_has_welcome_card:
            return False
        if not cur_cfg.get("wecom_bot_interactive_cards", True):
            return False
        priv_mode = bool(cur_cfg.get("privacy_mode", False))
        raw_bp_name = str(bp.get("project_name") or "已绑定项目").strip()
        bp_name = "已绑定项目" if priv_mode else raw_bp_name
        try:
            post_card = build_welcome_card(project_name=bp_name, needs_activation_hint=False)
            ok, detail = await self._async_send_template_card(post_card, chatid_override=chatid)
            if not ok:
                self._emit_log(f"专属机器人激活后补发完整欢迎卡失败（不影响主回复）: {detail}")
                return False
            self._emit_log(f"专属机器人激活成功，已自动补发完整欢迎卡 ({chatid})")
            return True
        except Exception as exc:
            self._emit_log(f"专属机器人激活后补发完整欢迎卡异常（不影响主回复）: {exc}")
            return False

    def _mark_chat_activated(self, chatid: str) -> None:
        cid = str(chatid or "").strip()
        if not cid:
            return
        was_blocked = cid in self._needs_activation_chats
        self._activated_chats.add(cid)
        self._needs_activation_chats.discard(cid)
        if was_blocked:
            self._emit_log(f"会话 {cid} 已解除 846607 限制并激活企业微信主动推送权限")

    def _mark_chat_needs_activation(self, chatid: str) -> None:
        cid = str(chatid or "").strip()
        if cid and cid not in self._activated_chats:
            self._needs_activation_chats.add(cid)

    def _is_chat_activated(self, chatid: str) -> bool:
        return str(chatid or "").strip() in self._activated_chats

    def _chat_needs_activation(self, chatid: str) -> bool:
        cid = str(chatid or "").strip()
        return bool(cid) and (cid in self._needs_activation_chats) and (cid not in self._activated_chats)

    def _notify_activation_needed(self, chatid: str, bot_id: str = "") -> None:
        cb = self._on_activation_needed
        cid = str(chatid or "").strip()
        if not callable(cb) or not cid:
            return
        now_m = time.monotonic()
        last_m = float(self._activation_notice_ts.get(cid) or 0.0)
        if last_m > 0.0 and (now_m - last_m) < 60.0:
            return
        self._activation_notice_ts[cid] = now_m
        try:
            cb(self.bot_label, str(bot_id or self.get_effective_bot_id()).strip(), cid)
        except Exception as exc:
            self._emit_log(f"触发未激活提示回调异常: {exc}")

    async def _validate_wecom_response_url(self, url: str) -> tuple[bool, str]:
        raw = str(url or "").strip()
        if not raw:
            return False, "空的 response_url"
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            return False, "response_url 格式无效"
        host = (parsed.hostname or "").strip().lower()
        is_wecom_host = host == "qyapi.weixin.qq.com" or host.endswith(".weixin.qq.com")
        is_test_loopback = bool(self.allow_insecure_loopback_media) and host in LOOPBACK_HOSTS
        if not (is_wecom_host or is_test_loopback):
            return False, f"拒绝非企业微信域名的 response_url ({host or 'empty'})"
        return await async_validate_media_download_url(
            raw,
            allow_insecure_loopback=bool(self.allow_insecure_loopback_media),
            allow_fakeip_tun=is_wecom_host,
        )

    async def _async_send_via_response_url(
        self,
        response_url: str,
        *,
        text: str = "",
        template_card: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        ok_url, err_url = await self._validate_wecom_response_url(response_url)
        if not ok_url:
            return False, err_url

        if isinstance(template_card, dict) and template_card and not str(text or "").strip():
            payload: dict[str, Any] = {
                "msgtype": "template_card",
                "template_card": template_card,
            }
        else:
            md_text = truncate_utf8_bytes(
                str(text or "").strip(),
                3900,
                suffix="\n\n...(内容较长，请先发一句「状态」激活完整分段回复)",
            )
            if not md_text:
                return False, "response_url 回复内容为空"
            payload = {
                "msgtype": "markdown",
                "markdown": {"content": md_text},
            }

        own_session: aiohttp.ClientSession | None = None
        session = self._http_session
        # Use a DNS-pinned SSRF-safe ClientSession for real connections (still allow injected test mocks)
        if session is None or isinstance(session, aiohttp.ClientSession) or getattr(session, "closed", False):
            host_chk = (urllib.parse.urlsplit(str(response_url or "").strip()).hostname or "").strip().lower()
            is_wecom_host = host_chk == "qyapi.weixin.qq.com" or host_chk.endswith(".weixin.qq.com")
            own_session = aiohttp.ClientSession(
                connector=create_ssrf_safe_connector(
                    allow_insecure_loopback=bool(self.allow_insecure_loopback_media),
                    allow_fakeip_tun=is_wecom_host,
                )
            )
            session = own_session

        try:
            async with session.post(
                response_url,
                json=payload,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=10.0),
            ) as resp:
                raw_body = await resp.text()
                if resp.status != 200:
                    return False, redact_secrets(f"response_url 返回 HTTP {resp.status}: {raw_body[:160]}")
                try:
                    jdata = json.loads(raw_body) if raw_body.strip() else {}
                except json.JSONDecodeError:
                    jdata = {}
                if isinstance(jdata, dict) and int(jdata.get("errcode", 0) or 0) != 0:
                    return False, format_wecom_send_error(
                        "response_url 回复失败",
                        jdata.get("errcode"),
                        jdata.get("errmsg", ""),
                        chat_activated=False,
                    )
                if isinstance(template_card, dict) and template_card and payload.get("msgtype") == "template_card":
                    self._remember_card(template_card)
                return True, "已通过回调 response_url 送达"
        except Exception as exc:
            return False, redact_secrets(f"response_url 请求异常：{exc}")
        finally:
            if own_session is not None:
                await own_session.close()

    def _scope_chat_key(self, chatid: str, cfg: dict[str, Any] | None = None) -> str:
        return make_bot_chat_key(
            chatid,
            self.get_effective_bot_id(cfg),
            cfg,
            is_primary=self.is_primary,
        )

    def _emit_log(self, msg: str) -> None:
        prefix = "" if self.is_primary else f"[{self.bot_label}] "
        safe_msg = redact_secrets(f"{prefix}{msg}")
        append_log(f"[WeComBot] {safe_msg}")
        try:
            self._on_log(safe_msg)
        except Exception:
            pass

    def _set_status(self, connected: bool, text: str) -> None:
        self._connected = connected
        self._status_text = text
        try:
            self._on_status(connected, text)
        except Exception:
            pass

    def get_active_bot_id(self) -> str:
        return self._active_bot_id if self._connected else ""

    def _mark_disconnected_now(self, reason: str = "连接已断开", ws_ref: Any = None) -> None:
        """Immediately mark connection offline on disconnect paths so status/routing never sees stale online state."""
        if ws_ref is not None and self._ws is not None and self._ws is not ws_ref:
            return
        self._active_bot_id = ""
        if ws_ref is None or self._ws is ws_ref:
            self._ws = None
        if self._connected:
            self._set_status(False, reason)
        else:
            self._connected = False

    def get_status(self) -> tuple[bool, str, str]:
        ws = self._ws
        if self._connected and ws is not None and getattr(ws, "closed", False):
            return False, "连接已断开", self._last_sender_id
        return self._connected, self._status_text, self._last_sender_id

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def has_credentials(self, cfg: dict[str, Any] | None = None) -> bool:
        c = cfg or load_config()
        return bool(self.get_effective_bot_id(c) and self.get_effective_secret(c))

    def start(self, cfg: dict[str, Any] | None = None) -> None:
        self.stop()
        run_cfg = dict(cfg or load_config())
        if not self.has_credentials(run_cfg):
            self._set_status(False, "未填写 BotID 或 Secret")
            return
        self._reset_activation_state_if_bot_changed(self.get_effective_bot_id(run_cfg))
        ws_url = str(run_cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip()
        ok_ws, ws_err = validate_ws_url(ws_url)
        if not ok_ws:
            self._emit_log(f"已拒绝不安全的企业微信长连接地址：{ws_err}")
            self._set_status(False, f"WS地址不安全: {ws_err[:36]}")
            return
        with self._lifecycle_lock:
            self._run_gen += 1
            gen = self._run_gen
            stop_ev = threading.Event()
            self._run_stop = stop_ev
            thread = threading.Thread(
                target=self._thread_main,
                args=(run_cfg, gen, stop_ev),
                name=f"WeComBotAsyncThread-{gen}",
                daemon=True,
            )
            self._thread = thread
        thread.start()

    def request_stop(self) -> threading.Thread | None:
        """Phase 1 of non-blocking shutdown: signal stop, close ws/cancel tasks on loop, return thread."""
        with self._lifecycle_lock:
            self._run_gen += 1
            self._run_stop.set()
            loop = self._loop
            thread = self._thread
            ws = self._ws
        if loop and loop.is_running():
            def _cancel_and_close() -> None:
                if ws is not None and not ws.closed:
                    try:
                        asyncio.ensure_future(ws.close(), loop=loop)
                    except Exception:
                        pass
                self._cancel_all_tasks(loop)

            try:
                loop.call_soon_threadsafe(_cancel_and_close)
            except Exception:
                pass
        return thread

    def join_stopped(
        self,
        thread: threading.Thread | None = None,
        *,
        timeout: float = 3.0,
        post_status: str = "",
    ) -> None:
        """Phase 2 of shutdown: wait up to `timeout` seconds for the worker thread and finalize offline state."""
        with self._lifecycle_lock:
            target_thread = thread if thread is not None else self._thread
        if (
            target_thread is not None
            and target_thread.is_alive()
            and target_thread is not threading.current_thread()
        ):
            target_thread.join(timeout=max(0.0, float(timeout)))
        with self._lifecycle_lock:
            if target_thread is None or self._thread is target_thread:
                self._thread = None
                self._loop = None
                self._ws = None
                self._active_bot_id = ""
                self._chat_locks.clear()
                self._chat_locks_loop = None
                self._file_send_locks.clear()
                self._file_send_locks_loop = None
        final_status = post_status or ("已断开" if self.has_credentials() else "未配置")
        self._set_status(False, final_status)

    def stop(self) -> None:
        thread = self.request_stop()
        self.join_stopped(thread, timeout=3.0)

    @staticmethod
    def _cancel_all_tasks(loop: asyncio.AbstractEventLoop) -> None:
        for task in asyncio.all_tasks(loop):
            task.cancel()

    def send_proactive_detailed(
        self,
        text: str,
        chatid_override: str = "",
        conv_id: str = "",
    ) -> dict[str, Any]:
        """Thread-safe proactive push returning structured per-chunk ACK confirmation status."""
        loop = self._loop
        if not loop or not loop.is_running():
            return {
                "ok": False,
                "status": "失败",
                "detail": "企业微信长连接尚未启动",
                "chatid": chatid_override,
                "total_chunks": 0,
                "confirmed_chunks": 0,
                "unconfirmed_chunks": 0,
                "failed_chunks": 0,
                "chunk_results": [],
                "remaining_chunks": [],
            }
        est_chunks = split_proactive_chunks(text, max_bytes=3600, conv_id=conv_id)
        outer_timeout = max(25.0, len(est_chunks) * 12.0 + 5.0)
        coro = self._async_send_proactive_detailed(text, chatid_override=chatid_override, conv_id=conv_id)
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
        except Exception as exc:
            coro.close()
            return {
                "ok": False,
                "status": "失败",
                "detail": f"企业微信主动推送异常：{exc}",
                "chatid": chatid_override,
                "total_chunks": len(est_chunks),
                "confirmed_chunks": 0,
                "unconfirmed_chunks": 0,
                "failed_chunks": len(est_chunks),
                "chunk_results": [],
                "remaining_chunks": [],
            }
        try:
            return fut.result(timeout=outer_timeout)
        except TimeoutError:
            fut.cancel()
            return {
                "ok": False,
                "status": "未确认",
                "detail": f"企业微信主动推送等待回执超时（>{int(outer_timeout)}s），已取消后续分段发送以防重复",
                "chatid": chatid_override,
                "total_chunks": len(est_chunks),
                "confirmed_chunks": 0,
                "unconfirmed_chunks": len(est_chunks),
                "failed_chunks": 0,
                "chunk_results": [],
                "remaining_chunks": [],
            }
        except Exception as exc:
            fut.cancel()
            return {
                "ok": False,
                "status": "失败",
                "detail": f"企业微信主动推送异常：{exc}",
                "chatid": chatid_override,
                "total_chunks": len(est_chunks),
                "confirmed_chunks": 0,
                "unconfirmed_chunks": 0,
                "failed_chunks": len(est_chunks),
                "chunk_results": [],
                "remaining_chunks": [],
            }

    def send_proactive(self, text: str, chatid_override: str = "", conv_id: str = "") -> tuple[bool, str]:
        """Thread-safe proactive silent push over the live WeCom AI Bot WebSocket (returns True only when ACK confirmed)."""
        res = self.send_proactive_detailed(text, chatid_override=chatid_override, conv_id=conv_id)
        return bool(res.get("ok")), str(res.get("detail") or "")

    def send_file_detailed(
        self,
        file_path: str | Path,
        chatid_override: str = "",
        media_type: str = "file",
    ) -> tuple[bool, str, int]:
        """Thread-safe upload & send a local file returning `(ok, detail, errcode)`."""
        loop = self._loop
        if not loop or not loop.is_running():
            return False, "企业微信长连接尚未启动", 0
        coro = self._async_send_file_detailed(file_path, chatid_override=chatid_override, media_type=media_type)
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
        except Exception as exc:
            coro.close()
            return False, f"企业微信发送文件异常：{exc}", 0
        try:
            return fut.result(timeout=120)
        except TimeoutError:
            fut.cancel()
            return False, "企业微信发送文件等待回执超时（状态未确认）", 0
        except Exception as exc:
            fut.cancel()
            return False, f"企业微信发送文件异常：{exc}", 0

    def send_file(self, file_path: str | Path, chatid_override: str = "", media_type: str = "file") -> tuple[bool, str]:
        """Thread-safe upload & send a local file over WeCom AI Bot WebSocket (up to 20MB)."""
        ok, detail, _code = self.send_file_detailed(file_path, chatid_override=chatid_override, media_type=media_type)
        return ok, detail

    def send_template_card_detailed(
        self,
        template_card: dict[str, Any],
        chatid_override: str = "",
        *,
        allow_auto_fallback: bool = True,
    ) -> tuple[bool, str, int]:
        """Thread-safe proactive interactive template_card push returning `(ok, detail, errcode)`."""
        if not isinstance(template_card, dict) or not template_card:
            return False, "无效的卡片内容", 0
        loop = self._loop
        if not loop or not loop.is_running():
            return False, "企业微信长连接尚未启动", 0
        coro = self._async_send_template_card_detailed(
            template_card,
            chatid_override=chatid_override,
            allow_auto_fallback=allow_auto_fallback,
        )
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
        except Exception as exc:
            coro.close()
            return False, f"企业微信交互卡片发送异常：{exc}", 0
        try:
            return fut.result(timeout=15.0)
        except TimeoutError:
            fut.cancel()
            return False, "企业微信交互卡片发送等待回执超时（状态未确认）", 0
        except Exception as exc:
            fut.cancel()
            return False, f"企业微信交互卡片发送异常：{exc}", 0

    def send_template_card(
        self,
        template_card: dict[str, Any],
        chatid_override: str = "",
        *,
        allow_auto_fallback: bool = True,
    ) -> tuple[bool, str]:
        """Thread-safe proactive interactive template_card push over WeCom AI Bot WebSocket."""
        ok, detail, _code = self.send_template_card_detailed(
            template_card,
            chatid_override=chatid_override,
            allow_auto_fallback=allow_auto_fallback,
        )
        return ok, detail

    def send_text_notice(
        self,
        title: str,
        desc: str = "",
        *,
        sub_title: str = "",
        emphasis_title: str = "",
        emphasis_desc: str = "",
        horizontal_items: list[tuple[str, str]] | list[dict[str, Any]] | None = None,
        quote_area: dict[str, Any] | None = None,
        fallback_markdown: str = "",
        chatid_override: str = "",
    ) -> tuple[bool, str]:
        """Thread-safe proactive `text_notice` light-notification push with automatic Markdown fallback."""
        loop = self._loop
        if not loop or not loop.is_running():
            return False, "企业微信长连接尚未启动"
        notice_card = _build_text_notice_card_compat(
            title=title,
            desc=desc,
            sub_title=sub_title,
            emphasis_title=emphasis_title,
            emphasis_desc=emphasis_desc,
            horizontal_items=horizontal_items,
            quote_area=quote_area,
            task_prefix="notice",
        )
        fb_md = str(fallback_markdown or "").strip() or _format_text_notice_fallback_markdown(
            title=title,
            desc=desc,
            sub_title=sub_title,
            emphasis_title=emphasis_title,
            emphasis_desc=emphasis_desc,
            horizontal_items=horizontal_items,
        )
        coro = self._send_text_notice_or_markdown(
            ws=None,
            notice_card=notice_card,
            fallback_markdown=fb_md,
            chatid_override=chatid_override,
        )
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
        except Exception as exc:
            coro.close()
            return False, f"企业微信轻通知发送异常：{exc}"
        try:
            ok, detail, _mode = fut.result(timeout=15.0)
            return ok, detail
        except TimeoutError:
            fut.cancel()
            return False, "企业微信轻通知发送等待回执超时"
        except Exception as exc:
            fut.cancel()
            return False, f"企业微信轻通知发送异常：{exc}"

    # ------------------------------------------------------------------
    # Asyncio WebSocket Lifecycle
    # ------------------------------------------------------------------
    def _thread_main(
        self,
        cfg: dict[str, Any],
        gen: int | None = None,
        stop_ev: threading.Event | None = None,
    ) -> None:
        my_gen = self._run_gen if gen is None else gen
        my_stop = self._run_stop if stop_ev is None else stop_ev
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._lifecycle_lock:
            if my_gen != self._run_gen or my_stop.is_set():
                loop.close()
                return
            self._loop = loop
            self._ws_send_lock = asyncio.Lock()
        try:
            loop.run_until_complete(self._ws_loop(cfg, gen=my_gen, stop_ev=my_stop))
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            if my_gen == self._run_gen:
                self._emit_log(f"企业微信长连接线程异常退出: {exc}")
                self._set_status(False, f"异常: {exc}")
        finally:
            try:
                pending_tasks = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for pt in pending_tasks:
                    pt.cancel()
                if pending_tasks:
                    loop.run_until_complete(
                        asyncio.wait_for(
                            asyncio.gather(*pending_tasks, return_exceptions=True),
                            timeout=2.0,
                        )
                    )
            except Exception:
                pass
            for bt in list(self._bg_tasks):
                try:
                    if bt.get_loop() is loop:
                        self._bg_tasks.discard(bt)
                except Exception:
                    self._bg_tasks.discard(bt)
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()
            with self._lifecycle_lock:
                is_current = my_gen == self._run_gen
                if is_current:
                    self._loop = None
                    self._ws = None
                    self._chat_locks.clear()
                    self._chat_locks_loop = None
            if is_current and my_stop.is_set():
                self._set_status(False, "已断开")

    async def _send_frame(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        frame: dict[str, Any],
        wait_ack: bool = False,
        timeout: float = 10.0,
    ) -> dict[str, Any] | None:
        req_id = str((frame.get("headers") or {}).get("req_id") or "")
        cmd_name = str(frame.get("cmd") or "")
        fut: asyncio.Future[dict[str, Any]] | None = None
        if wait_ack and req_id:
            fut = asyncio.get_running_loop().create_future()
            self._pending_acks[req_id] = fut
        sent = False
        try:
            assert self._ws_send_lock is not None
            async with self._ws_send_lock:
                await ws.send_json(frame)
                sent = True
                # Track unawaited reply frames (e.g., stream finish=False) sharing req_id so their
                # late gateway ACK never resolves a subsequent finish=True waiter on the same req_id.
                if (not wait_ack) and req_id and cmd_name in ("aibot_respond_msg", "aibot_respond_update_msg"):
                    self._record_unawaited_ack_skip(req_id)
            if fut is not None:
                return await asyncio.wait_for(fut, timeout=timeout)
            return None
        except asyncio.TimeoutError:
            if sent and req_id:
                self._record_unawaited_ack_skip(req_id)
            raise
        except ConnectionError as exc:
            if sent and wait_ack:
                raise UnconfirmedSendError(f"消息已写入连接但断开前未收到企业微信回执：{exc}") from exc
            raise
        except asyncio.CancelledError:
            if sent and wait_ack and not self._stop_flag:
                raise UnconfirmedSendError("消息已写入连接但等待回执期间连接被中断")
            raise
        finally:
            if req_id and fut is not None and self._pending_acks.get(req_id) is fut:
                self._pending_acks.pop(req_id, None)

    async def _ws_loop(
        self,
        cfg: dict[str, Any],
        gen: int | None = None,
        stop_ev: threading.Event | None = None,
    ) -> None:
        my_gen = self._run_gen if gen is None else gen
        my_stop = self._run_stop if stop_ev is None else stop_ev
        init_ws_url = str(cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip()
        init_bot_id = self.get_effective_bot_id(cfg)
        init_secret = self.get_effective_secret(cfg)
        start_cfg_exists = CONFIG_PATH.exists()
        try:
            start_cfg_mtime = CONFIG_PATH.stat().st_mtime_ns if start_cfg_exists else 0
        except OSError:
            start_cfg_mtime = 0
        init_disk_cfg = load_config() if start_cfg_exists else {}
        if self.is_primary:
            disk_had_creds_at_start = bool(
                str(init_disk_cfg.get("wecom_bot_id") or "").strip()
                or str(init_disk_cfg.get("wecom_bot_secret") or "").strip()
            )
        else:
            init_prof = self._get_live_profile(init_disk_cfg) if start_cfg_exists else None
            disk_had_creds_at_start = bool(
                init_prof and (str(init_prof.get("bot_id") or "").strip() or str(init_prof.get("secret") or "").strip())
            )
        backoff = 3.0
        auth_backoff = 15.0

        client_timeout = aiohttp.ClientTimeout(connect=15.0, sock_connect=15.0)
        async with aiohttp.ClientSession(timeout=client_timeout) as session:
            self._http_session = session
            try:
                while (not my_stop.is_set()) and my_gen == self._run_gen:
                    # Re-read credentials on reconnect so GUI edits take effect and cleared creds stay offline!
                    cfg_exists_now = CONFIG_PATH.exists()
                    try:
                        cfg_mtime_now = CONFIG_PATH.stat().st_mtime_ns if cfg_exists_now else 0
                    except OSError:
                        cfg_mtime_now = 0
                    trust_disk_creds = cfg_exists_now and (
                        disk_had_creds_at_start or (cfg_mtime_now != start_cfg_mtime) or (not start_cfg_exists)
                    )
                    live_cfg = load_config()
                    ws_url = str(live_cfg.get("wecom_bot_ws_url") or init_ws_url or DEFAULT_WECOM_WS_URL).strip()
                    if self.is_primary:
                        disk_bid = str(live_cfg.get("wecom_bot_id") or "").strip()
                        disk_sec = str(live_cfg.get("wecom_bot_secret") or "").strip()
                        if trust_disk_creds:
                            bot_id, secret = disk_bid, disk_sec
                        else:
                            bot_id = disk_bid or init_bot_id
                            secret = disk_sec or init_secret
                    else:
                        prof = self._get_live_profile(live_cfg)
                        if prof is not None:
                            if not prof.get("enabled", True):
                                self._active_bot_id = ""
                                self._set_status(False, "已停用")
                                break
                            bot_id = str(prof.get("bot_id") or "").strip()
                            secret = str(prof.get("secret") or "").strip()
                        elif trust_disk_creds:
                            self._active_bot_id = ""
                            self._set_status(False, "已停用")
                            break
                        else:
                            bot_id = init_bot_id
                            secret = init_secret
                    if not (bot_id and secret):
                        self._active_bot_id = ""
                        self._set_status(False, "未填写 BotID 或 Secret")
                        break
                    self._reset_activation_state_if_bot_changed(bot_id)
                    ok_ws, ws_err = validate_ws_url(ws_url)
                    if not ok_ws:
                        self._emit_log(f"已拒绝不安全的企业微信长连接地址：{ws_err}")
                        self._set_status(False, f"WS地址不安全: {ws_err[:36]}")
                        break

                    hb_task: asyncio.Task[Any] | None = None
                    reader_task: asyncio.Task[Any] | None = None
                    self._kicked_by_other = False
                    try:
                        self._set_status(False, "正在连接企业微信长连接网关...")
                        async with session.ws_connect(ws_url, timeout=5.0, autoping=True, heartbeat=30.0) as ws:
                            self._ws = ws
                            sub_req_id = f"sub_{uuid.uuid4().hex[:12]}"
                            sub_frame = {
                                "cmd": "aibot_subscribe",
                                "headers": {"req_id": sub_req_id},
                                "body": {"bot_id": bot_id, "secret": secret},
                            }
                            # Start receiver loop concurrently so ACK resolves cleanly
                            recv_ready = asyncio.Event()
                            sub_result: dict[str, Any] = {}

                            async def _reader() -> None:
                                try:
                                    async for msg in ws:
                                        if msg.type == aiohttp.WSMsgType.TEXT:
                                            try:
                                                data = json.loads(msg.data)
                                            except json.JSONDecodeError:
                                                continue
                                            if not isinstance(data, dict):
                                                continue
                                            cmd = str(data.get("cmd") or "")
                                            hdr_req = str((data.get("headers") or {}).get("req_id") or "")

                                            # Resolve waiting request ACKs first (skipping fresh ACKs from earlier unawaited frames)
                                            if self._handle_incoming_ack_frame(data):
                                                continue
                                            if hdr_req == sub_req_id and not recv_ready.is_set():
                                                sub_result.update(data)
                                                recv_ready.set()
                                                continue

                                            if cmd == "aibot_msg_callback":
                                                self._spawn_task(self._handle_msg_callback(ws, data))
                                            elif cmd == "aibot_event_callback":
                                                # Detect disconnected_event synchronously BEFORE reading buffered CLOSE frame
                                                ev_body = data.get("body") or {}
                                                ev_obj = ev_body.get("event") if isinstance(ev_body, dict) else None
                                                if isinstance(ev_obj, dict) and str(ev_obj.get("eventtype") or "").strip().lower() == "disconnected_event":
                                                    self._kicked_by_other = True
                                                self._spawn_task(self._handle_event_callback(ws, data))
                                            elif data.get("errcode", 0) != 0:
                                                self._emit_log(
                                                    f"收到企业微信网关未匹配错误响应 (cmd={cmd or '?'}, req_id={hdr_req or '?'}, errcode={data.get('errcode')}): {str(data.get('errmsg') or '')[:120]}"
                                                )
                                        elif msg.type == aiohttp.WSMsgType.ERROR:
                                            ws_exc = ws.exception()
                                            raise ws_exc if isinstance(ws_exc, BaseException) else RuntimeError("WebSocket 传输错误")
                                        elif msg.type in (
                                            aiohttp.WSMsgType.CLOSE,
                                            aiohttp.WSMsgType.CLOSING,
                                            aiohttp.WSMsgType.CLOSED,
                                        ):
                                            break
                                finally:
                                    # Unblock auth waiter & immediately mark offline when socket closes/errors!
                                    recv_ready.set()
                                    if my_gen == self._run_gen:
                                        self._mark_disconnected_now(
                                            "检测到多端顶号，连接已断开" if self._kicked_by_other else "连接已断开，准备重连...",
                                            ws_ref=ws,
                                        )
                                        for fut_p in list(self._pending_acks.values()):
                                            if not fut_p.done():
                                                fut_p.set_exception(ConnectionError("企业微信长连接已断开"))
                                        self._pending_acks.clear()
                                        if isinstance(getattr(self, "_unawaited_ack_skips", None), dict):
                                            self._unawaited_ack_skips.clear()
                                        if isinstance(getattr(self, "_unawaited_ack_skip_times", None), dict):
                                            self._unawaited_ack_skip_times.clear()

                            reader_task = asyncio.create_task(_reader())
                            try:
                                assert self._ws_send_lock is not None
                                async with self._ws_send_lock:
                                    await ws.send_json(sub_frame)
                                await asyncio.wait_for(recv_ready.wait(), timeout=12.0)
                            except asyncio.TimeoutError:
                                reader_task.cancel()
                                await asyncio.gather(reader_task, return_exceptions=True)
                                raise RuntimeError("企业微信鉴权订阅超时（未收到 aibot_subscribe 响应）")

                            if not sub_result:
                                reader_task.cancel()
                                await asyncio.gather(reader_task, return_exceptions=True)
                                raise RuntimeError("企业微信鉴权阶段连接意外关闭")

                            errcode = sub_result.get("errcode", 0)
                            if errcode != 0:
                                reader_task.cancel()
                                await asyncio.gather(reader_task, return_exceptions=True)
                                errmsg = str(sub_result.get("errmsg") or str(sub_result))
                                self._emit_log(f"企业微信鉴权失败 (errcode={errcode}，{int(auth_backoff)}s后重试): {errmsg}")
                                self._set_status(False, f"鉴权失败({errcode}): {errmsg[:40]}")
                                # Exponential backoff so invalid credentials never spam the gateway
                                await asyncio.sleep(auth_backoff)
                                auth_backoff = min(120.0, auth_backoff * 2.0)
                                continue

                            backoff = 3.0
                            auth_backoff = 15.0
                            self._active_bot_id = bot_id
                            if self.is_primary:
                                self._emit_log(f"企业微信智能机器人长连接已上线 (BotID: {bot_id[:12]}...)")
                                self._set_status(True, f"企业微信长连接已在线 ({bot_id[:10]}...)")
                            else:
                                bp = self.get_live_bound_project(live_cfg) or {}
                                bp_name = str(bp.get("project_name") or "").strip()
                                bp_tag = f" · 📁{bp_name}" if bp_name else ""
                                self._emit_log(f"项目专属机器人已上线 (BotID: {bot_id[:12]}...{bp_tag})")
                                self._set_status(True, f"已在线 ({bot_id[:10]}...)")
                            if self.is_primary:
                                pending_buf = load_wecom_undelivered()
                                if pending_buf:
                                    self._emit_log(
                                        f"检测到 {len(pending_buf)} 条断线期间暂存通知（默认不自动重放，可在电脑端「断线补发中心」或企微发「未读」选择补发）"
                                    )

                            async def _heartbeat() -> None:
                                missed_pings = 0
                                while (not my_stop.is_set()) and (my_gen == self._run_gen) and not ws.closed:
                                    await asyncio.sleep(28.0)
                                    if my_stop.is_set() or my_gen != self._run_gen or ws.closed:
                                        break
                                    try:
                                        await self._send_frame(
                                            ws,
                                            {"cmd": "ping", "headers": {"req_id": f"ping_{uuid.uuid4().hex[:8]}"}},
                                            wait_ack=True,
                                            timeout=10.0,
                                        )
                                        missed_pings = 0
                                    except asyncio.TimeoutError:
                                        missed_pings += 1
                                        if missed_pings >= 2:
                                            self._emit_log("企业微信应用层心跳连续超时，主动关闭连接以触发重连")
                                            self._mark_disconnected_now("心跳超时，正在重连...", ws_ref=ws)
                                            await ws.close()
                                            return
                                    except asyncio.CancelledError:
                                        raise
                                    except Exception as hb_exc:
                                        if not my_stop.is_set():
                                            self._emit_log(f"企业微信心跳发送失败，触发重连: {hb_exc}")
                                            self._mark_disconnected_now("心跳异常，正在重连...", ws_ref=ws)
                                            try:
                                                await ws.close()
                                            except Exception:
                                                pass
                                        return

                            hb_task = asyncio.create_task(_heartbeat())
                            await reader_task
                    except asyncio.CancelledError:
                        break
                    except Exception as exc:
                        if my_stop.is_set() or my_gen != self._run_gen:
                            break
                        self._emit_log(f"企业微信长连接断开（{int(backoff)}秒后重连）: {exc}")
                        self._set_status(False, f"重连中: {str(exc)[:45]}")
                    finally:
                        if my_gen == self._run_gen:
                            self._ws = None
                            self._active_bot_id = ""
                            was_connected = self._connected
                            self._connected = False
                            if was_connected and (not my_stop.is_set()) and (not self._kicked_by_other):
                                self._emit_log(f"企业微信长连接已被对端关闭（{int(backoff)}秒后重连）")
                                self._set_status(False, "连接已断开，准备重连...")
                        if hb_task:
                            hb_task.cancel()
                            await asyncio.gather(hb_task, return_exceptions=True)
                        if reader_task and not reader_task.done():
                            reader_task.cancel()
                            await asyncio.gather(reader_task, return_exceptions=True)
                        if my_gen == self._run_gen:
                            for fut in list(self._pending_acks.values()):
                                if not fut.done():
                                    fut.set_exception(ConnectionError("企业微信长连接已断开"))
                            self._pending_acks.clear()
                            if isinstance(getattr(self, "_unawaited_ack_skips", None), dict):
                                self._unawaited_ack_skips.clear()
                            if isinstance(getattr(self, "_unawaited_ack_skip_times", None), dict):
                                self._unawaited_ack_skip_times.clear()

                    if (not my_stop.is_set()) and my_gen == self._run_gen:
                        if self._kicked_by_other:
                            wait_sec = 60.0
                            self._set_status(False, "检测到多端冲突（60秒后尝试重连）")
                            self._emit_log("因另一端使用同一 BotID 顶号，已暂停 60 秒防止无限互踢")
                        else:
                            wait_sec = max(1.0, backoff * random.uniform(0.8, 1.2))
                        await asyncio.sleep(wait_sec)
                        if not self._kicked_by_other:
                            backoff = min(30.0, backoff * 1.6)
            finally:
                if my_gen == self._run_gen:
                    self._http_session = None

    # ------------------------------------------------------------------
    # Inbound Message & Event Handling
    # ------------------------------------------------------------------
    def _remember_seen(self, key: str) -> bool:
        if not key:
            return False
        if key in self._seen_set:
            return True
        if len(self._seen_ids) == self._seen_ids.maxlen:
            old = self._seen_ids.popleft()
            self._seen_set.discard(old)
        self._seen_ids.append(key)
        self._seen_set.add(key)
        return False

    def _authorize_message(self, userid: str, chatid: str, chattype: str) -> tuple[str, str]:
        """Strictly validate sender identity & whitelist BEFORE updating candidates or executing commands.

        Returns (decision, detail):
          - ('deny', reason): missing userid or non-whitelisted sender (never mutates candidates or default_chatid!)
          - ('pairing_only', userid): whitelist is empty -> pairing-only mode (forbids execution & file transfer!)
          - ('allow', userid): explicitly whitelisted sender
        """
        uid = (userid or "").strip()
        cid = (chatid or uid).strip()
        if not uid:
            return "deny", "缺失发送人身份 (userid)"

        cfg = load_config()
        raw_allow = str(cfg.get("wecom_bot_allowed_users") or "").strip()
        if not raw_allow:
            self._pairing_candidate = {
                "userid": uid,
                "chatid": cid,
                "chattype": chattype or "single",
            }
            self._last_sender_id = uid
            try:
                self._on_pairing_candidate(uid, cid, chattype or "single")
                self._on_sender_seen(uid)
            except Exception:
                pass
            if not self._warned_open_whitelist:
                self._warned_open_whitelist = True
                self._emit_log(
                    f"🔐 尚未设置企业微信白名单，当前处于「仅配对模式」，已拦截远程执行并记录候选人 ({uid} / {cid})"
                )
            return "pairing_only", uid

        allowed = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_allow) if x.strip()}
        if uid.lower() not in allowed:
            return "deny", f"非白名单用户 ({uid})"

        self._last_sender_id = uid
        try:
            self._on_sender_seen(uid)
        except Exception:
            pass
        if not str(cfg.get("wecom_bot_default_chatid") or "").strip():
            self._pairing_candidate = {
                "userid": uid,
                "chatid": cid,
                "chattype": chattype or "single",
            }
            try:
                self._on_pairing_candidate(uid, cid, chattype or "single")
            except Exception:
                pass
        return "allow", uid

    def _is_user_allowed(self, userid: str) -> bool:
        """Return True ONLY when userid is present AND explicitly listed in a non-empty whitelist."""
        uid = (userid or "").strip()
        if not uid:
            return False
        cfg = load_config()
        raw_allow = str(cfg.get("wecom_bot_allowed_users") or "").strip()
        if not raw_allow:
            return False
        allowed = {x.strip().lower() for x in re.split(r"[,，\s]+", raw_allow) if x.strip()}
        return uid.lower() in allowed

    @staticmethod
    def _extract_quote_text(quote: dict[str, Any]) -> str:
        parts: list[str] = []

        def _append_template_card(tc: dict[str, Any]) -> None:
            has_conv_line = False
            mt = tc.get("main_title")
            mt_desc = ""
            if isinstance(mt, dict):
                t_val = str(mt.get("title") or "").strip()
                d_val = str(mt.get("desc") or "").strip()
                if t_val:
                    parts.append(t_val)
                if d_val:
                    mt_desc = d_val
                    parts.append(d_val)
            emp = tc.get("emphasis_content")
            if isinstance(emp, dict):
                e_title = str(emp.get("title") or "").strip()
                e_desc = str(emp.get("desc") or "").strip()
                if e_title:
                    parts.append(e_title)
                if e_desc:
                    parts.append(e_desc)
            sub = str(tc.get("sub_title_text") or "").strip()
            if sub:
                parts.append(sub)
            hlist = tc.get("horizontal_content_list")
            if isinstance(hlist, list):
                for item in hlist:
                    if not isinstance(item, dict):
                        continue
                    kn = str(item.get("keyname") or "").strip()
                    val = str(item.get("value") or "").strip()
                    if not val:
                        continue
                    if kn in ("会话", "对话"):
                        parts.append(f"💬 {kn}：{val}")
                        has_conv_line = True
                    elif kn == "项目":
                        parts.append(f"📁 项目：{val}")
                    elif kn:
                        parts.append(f"{kn}：{val}")
                    else:
                        parts.append(val)
            if (not has_conv_line) and mt_desc and _HASH_RE.search(mt_desc):
                parts.append(f"💬 {mt_desc}")
            qa = tc.get("quote_area")
            if isinstance(qa, dict):
                qa_title = str(qa.get("title") or "").strip()
                qa_text = str(qa.get("quote_text") or "").strip()
                if qa_title:
                    parts.append(qa_title)
                if qa_text:
                    parts.append(qa_text)

        qtype = str(quote.get("msgtype") or "").lower()
        if qtype == "text" and isinstance(quote.get("text"), dict):
            parts.append(str(quote["text"].get("content") or ""))
        elif qtype == "markdown" and isinstance(quote.get("markdown"), dict):
            parts.append(str(quote["markdown"].get("content") or ""))
        elif qtype == "voice" and isinstance(quote.get("voice"), dict):
            parts.append(str(quote["voice"].get("content") or ""))
        elif qtype == "template_card" and isinstance(quote.get("template_card"), dict):
            _append_template_card(quote["template_card"])
        elif qtype == "mixed" and isinstance(quote.get("mixed"), dict):
            for it in quote["mixed"].get("msg_item") or []:
                if isinstance(it, dict):
                    if isinstance(it.get("text"), dict):
                        parts.append(str(it["text"].get("content") or ""))
                    elif isinstance(it.get("markdown"), dict):
                        parts.append(str(it["markdown"].get("content") or ""))
                    elif isinstance(it.get("voice"), dict):
                        parts.append(str(it["voice"].get("content") or ""))
                    elif isinstance(it.get("template_card"), dict):
                        _append_template_card(it["template_card"])
        if not parts:
            for k in ("text", "markdown", "stream", "voice"):
                v = quote.get(k)
                if isinstance(v, dict) and v.get("content"):
                    parts.append(str(v["content"]))
            if not parts and isinstance(quote.get("template_card"), dict):
                _append_template_card(quote["template_card"])
        joined = "\n".join(p.strip() for p in parts if p and p.strip()).strip()
        return joined

    def _resolve_quoted_conv_targets(
        self, quote: dict[str, Any]
    ) -> tuple[str, list[dict[str, str]]]:
        """Resolve a quoted WeCom message to either a single target prefix or a list of candidate targets."""
        qtext = self._extract_quote_text(quote)

        # Priority 1a: Immutable #short_id stamped on 💬 or 【第 X/Y 段 header lines.
        # Only auto-resolve immediately if there is a single distinct header conversation ID!
        header_sids: list[str] = []
        seen_hdr_sids: set[str] = set()
        for ln in (qtext or "").splitlines():
            if "💬" in ln or ("第" in ln and "段" in ln and "【" in ln):
                matches = list(_QUOTE_CONV_HASH_RE.finditer(ln))
                if matches:
                    sid_h = matches[-1].group(1).lower()
                    if sid_h not in seen_hdr_sids:
                        seen_hdr_sids.add(sid_h)
                        header_sids.append(sid_h)
        if len(header_sids) == 1:
            self._emit_log(f"引用消息精准命中不可变会话ID: #{header_sids[0]}")
            return f"#{header_sids[0]}", []
        if not header_sids:
            sid_hdr = extract_conv_short_id(qtext)
            if sid_hdr:
                self._emit_log(f"引用消息精准命中不可变会话ID: #{sid_hdr}")
                return f"#{sid_hdr}", []

        # Priority 2 metadata hints: explicit 💬 对话 & 📁 项目 (or new card header) lines
        proj_hint = ""
        mp = _QUOTE_PROJ_LINE_RE.search(qtext)
        if mp:
            proj_hint = mp.group(1).strip().strip("`*_ ")
        else:
            mc = _CARD_HEADER_PROJ_RE.search(qtext)
            if mc:
                proj_hint = mc.group(1).strip().strip("`*_ ")

        title_hint = ""
        mt = _QUOTE_CONV_LINE_RE.search(qtext)
        if mt:
            raw_t = mt.group(1).strip()
            raw_t = re.sub(r"\s*·\s*`?#[0-9a-fA-F]{6,36}`?.*$", "", raw_t)
            raw_t = re.sub(r"\s*[\(（\[`]#([0-9a-fA-F]{6,36})[\)）\]`].*$", "", raw_t)
            raw_t = re.sub(r"\s*·\s*\d{2}-\d{2}\s+\d{2}:\d{2}.*$", "", raw_t)
            title_hint = raw_t.strip().strip("`*_ ")

        reg = load_conversation_registry()
        live_convs = list_live_conversations(page_size=100)
        projects = load_antigravity_projects()

        # Build unified searchable list of conversations (live first, then registry)
        candidates: list[dict[str, str]] = []
        seen_cids: set[str] = set()
        for c in live_convs:
            cid = str(c.get("id") or "").strip()
            if not cid or cid in seen_cids:
                continue
            seen_cids.add(cid)
            meta_c = c.get("metadata") or {}
            ann = c.get("annotations") or {}
            st = c.get("state") or {}
            pid = str(meta_c.get("projectId") or "").strip()
            pinfo = projects.get(pid) or {}
            pname = str(pinfo.get("name") or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else ""))
            ws_p = str(pinfo.get("primary_path") or "").strip()
            ctitle = str(ann.get("title") or st.get("summary") or "").strip()
            candidates.append(
                {
                    "id": cid,
                    "title": ctitle,
                    "project": pname,
                    "project_id": pid,
                    "project_name": pname,
                    "workspace_path": ws_p,
                    "updated": str(st.get("updateTime") or ""),
                }
            )

        for meta in sorted(reg.values(), key=lambda x: x.get("updated_at", ""), reverse=True):
            cid = str(meta.get("id") or "").strip()
            if not cid or cid in seen_cids:
                continue
            seen_cids.add(cid)
            pname = str(meta.get("project_name") or "").strip()
            candidates.append(
                {
                    "id": cid,
                    "title": str(meta.get("title") or "").strip(),
                    "project": pname,
                    "project_id": str(meta.get("project_id") or "").strip(),
                    "project_name": pname,
                    "workspace_path": str(meta.get("workspace_path") or "").strip(),
                    "updated": str(meta.get("updated_at") or ""),
                }
            )

        # Priority 1b: Collect ALL distinct verified conversations referenced via #hex in quoted text!
        matched: list[dict[str, str]] = []
        matched_ids: set[str] = set()
        for mh in _HASH_RE.finditer(qtext):
            sid = mh.group(1).lower()
            for item in candidates:
                if item["id"].lower().startswith(sid):
                    if item["id"] not in matched_ids:
                        matched_ids.add(item["id"])
                        matched.append(item)
                    break
        if len(matched) == 1:
            self._emit_log(f"引用消息正文命中已验证会话ID: #{matched[0]['id'][:8]}")
            return f"#{matched[0]['id'][:8]}", []
        if len(matched) >= 2:
            self._emit_log(
                f"引用消息包含 {len(matched)} 个不同会话ID，需用户确认目标: "
                + ", ".join(f"#{m['id'][:8]}" for m in matched[:6])
            )
            return "", matched[:6]
        if len(header_sids) >= 2:
            fallback_targets = [
                {"id": s, "title": f"对话 #{s[:8]}", "project": "", "project_id": "", "project_name": "", "workspace_path": ""}
                for s in header_sids[:6]
            ]
            self._emit_log(
                f"引用消息头部包含 {len(header_sids)} 个不同会话ID，需用户确认目标: "
                + ", ".join(f"#{s[:8]}" for s in header_sids[:6])
            )
            return "", fallback_targets

        # Helper to compare project names cleanly (including legacy "scratch" <-> UNASSIGNED_PROJECT_NAME)
        def _proj_match_score(it_proj_low: str, ph_low: str) -> int:
            if not (it_proj_low and ph_low):
                return 0
            if it_proj_low == ph_low:
                return 80
            unassigned_aliases = {"scratch", UNASSIGNED_PROJECT_NAME.lower()}
            if it_proj_low in unassigned_aliases and ph_low in unassigned_aliases:
                return 70
            if ph_low in it_proj_low or it_proj_low in ph_low:
                return 40
            return 0

        if title_hint:
            th_low = title_hint.lower()
            ph_low = proj_hint.lower()
            best_cid = ""
            best_score = 0
            for item in candidates:
                it_title = item["title"].lower()
                it_proj = item["project"].lower()
                if not it_title:
                    continue
                score = 0
                if it_title == th_low:
                    score = 100
                elif len(th_low) >= 6 and (th_low in it_title or it_title in th_low):
                    score = 70
                elif len(th_low) >= 10 and it_title[:16] == th_low[:16]:
                    score = 60
                if score > 0:
                    score += _proj_match_score(it_proj, ph_low)
                    if score > best_score:
                        best_score = score
                        best_cid = item["id"]
            if best_cid:
                self._emit_log(f"引用消息按标题/项目精准定位到对话: #{best_cid[:8]} ({proj_hint or '?'} / {title_hint[:28]})")
                return f"#{best_cid[:8]}", []

        # Fallback title scan anywhere inside quoted text
        for item in candidates:
            t = item["title"]
            if len(t) >= 8 and t[:20] in qtext:
                if not proj_hint or not item["project"] or _proj_match_score(item["project"].lower(), proj_hint.lower()) > 0:
                    self._emit_log(f"引用消息正文匹配定位到对话: #{item['id'][:8]} ({item['project']} / {t[:28]})")
                    return f"#{item['id'][:8]}", []

        # Priority 3: Explicit 📁 项目 match (exact project match first, then alias/substring)
        if proj_hint:
            ph_low = proj_hint.lower()
            best_proj_item: dict[str, str] | None = None
            best_proj_score = 0
            for item in candidates:
                ps = _proj_match_score(item["project"].lower(), ph_low)
                if ps > best_proj_score:
                    best_proj_score = ps
                    best_proj_item = item
                    if ps >= 80:
                        break
            if best_proj_item:
                self._emit_log(f"引用消息按项目名定位到最新对话: #{best_proj_item['id'][:8]} ({best_proj_item['project']})")
                return f"#{best_proj_item['id'][:8]}", []

        # Priority 4: Last-resort slot number at message header/对话 line
        ms = _LEAD_SLOT_RE.search(qtext)
        if ms:
            self._emit_log(f"引用消息未找到固定ID/标题，回退使用编号 [{ms.group(1)}]")
            return f"[{ms.group(1)}]", []
        self._emit_log(f"收到引用字段但未定位到目标会话 (preview={redact_secrets(qtext)[:140]})")
        return "", []

    def _resolve_quoted_conv_prefix(self, quote: dict[str, Any]) -> str:
        """Resolve a quoted WeCom message to an immutable #short_id first (immune to [1]-[9] slot rotation!)."""
        prefix, _multi = self._resolve_quoted_conv_targets(quote)
        return prefix

    def _extract_inbound_payload(self, body: dict[str, Any]) -> dict[str, Any]:
        """Extract text, voice transcription, media descriptors, quote routing, and unsupported msgtype."""
        msgtype = str(body.get("msgtype") or "text").strip().lower()
        parts: list[str] = []
        voice_text = ""
        media_items: list[dict[str, Any]] = []

        def _collect_media(kind: str, obj: Any) -> None:
            if not isinstance(obj, dict):
                return
            url = str(obj.get("url") or "").strip()
            if not url:
                return
            aeskey = str(obj.get("aeskey") or obj.get("aes_key") or "").strip()
            fname = str(obj.get("filename") or obj.get("file_name") or obj.get("name") or "").strip()
            media_items.append(
                {
                    "kind": kind,
                    "url": url,
                    "aeskey": aeskey,
                    "filename": fname,
                }
            )

        if msgtype == "text":
            t = str((body.get("text") or {}).get("content") or "").strip()
            if t:
                parts.append(t)
        elif msgtype == "voice":
            vt = str((body.get("voice") or {}).get("content") or "").strip()
            if vt:
                voice_text = vt
                parts.append(vt)
        elif msgtype == "image":
            _collect_media("image", body.get("image"))
        elif msgtype == "file":
            _collect_media("file", body.get("file"))
        elif msgtype == "mixed":
            for it in (body.get("mixed") or {}).get("msg_item") or []:
                if not isinstance(it, dict):
                    continue
                it_type = str(it.get("msgtype") or "").strip().lower()
                if it_type == "text":
                    t = str((it.get("text") or {}).get("content") or "").strip()
                    if t:
                        parts.append(t)
                elif it_type == "voice":
                    vt = str((it.get("voice") or {}).get("content") or "").strip()
                    if vt:
                        voice_text = f"{voice_text}\n{vt}".strip() if voice_text else vt
                        parts.append(vt)
                elif it_type == "image":
                    _collect_media("image", it.get("image"))
                elif it_type == "file":
                    _collect_media("file", it.get("file"))
        elif isinstance(body.get("text"), dict):
            t = str(body["text"].get("content") or "").strip()
            if t:
                parts.append(t)

        text = "\n".join(parts).strip()
        if str(body.get("chattype") or "").strip().lower() == "group":
            text = _AT_PREFIX_RE.sub("", text).strip()
            if voice_text:
                voice_text = _AT_PREFIX_RE.sub("", voice_text).strip()

        unresolved_quote = False
        quoted_target_prefix = ""
        quoted_multi_targets: list[dict[str, str]] = []
        quoted_req_id = ""
        quoted_text = ""
        quote = body.get("quote")
        if isinstance(quote, dict):
            quoted_text = self._extract_quote_text(quote)
            found_reqs = list(
                dict.fromkeys(m.lower() for m in _QUOTE_GATE_REQ_RE.findall(quoted_text))
            )
            ambiguous_gate_quote = len(found_reqs) > 1
            if len(found_reqs) == 1:
                quoted_req_id = found_reqs[0]
            if text and not _EXPLICIT_TARGET_PREFIX_RE.match(text):
                if ambiguous_gate_quote:
                    # Multi-approval / multi-ask summary quote: NEVER prepend #conv of item 1!
                    norm = text.lower().strip(_STRIP_PUNCT_CHARS)
                    if norm not in _GLOBAL_NAV_CMDS:
                        unresolved_quote = True
                else:
                    target_prefix, multi_targets = self._resolve_quoted_conv_targets(quote)
                    if target_prefix:
                        quoted_target_prefix = target_prefix
                        text = f"{target_prefix} {text}"
                    else:
                        norm = text.lower().strip(_STRIP_PUNCT_CHARS)
                        if norm not in _GLOBAL_NAV_CMDS and not quoted_req_id:
                            unresolved_quote = True
                            if len(multi_targets) >= 2:
                                quoted_multi_targets = multi_targets
            elif (not text) and media_items:
                if ambiguous_gate_quote:
                    unresolved_quote = True
                else:
                    target_prefix, multi_targets = self._resolve_quoted_conv_targets(quote)
                    if target_prefix:
                        quoted_target_prefix = target_prefix
                    else:
                        unresolved_quote = True
                        if len(multi_targets) >= 2:
                            quoted_multi_targets = multi_targets

        unsupported_msgtype = ""
        if not text and not media_items and msgtype not in ("", "text", "voice", "image", "file", "mixed"):
            unsupported_msgtype = msgtype

        return {
            "text": text,
            "unresolved_quote": unresolved_quote,
            "quoted_target_prefix": quoted_target_prefix,
            "quoted_multi_targets": quoted_multi_targets,
            "quoted_req_id": quoted_req_id,
            "quoted_text": quoted_text[:2000],
            "voice_text": voice_text,
            "media_items": media_items,
            "unsupported_msgtype": unsupported_msgtype,
        }

    def _extract_inbound_message(self, body: dict[str, Any]) -> tuple[str, bool]:
        """Extract inbound text (including voice transcription) and resolve quote prefix."""
        payload = self._extract_inbound_payload(body)
        return str(payload["text"]), bool(payload["unresolved_quote"])

    def _extract_inbound_text(self, body: dict[str, Any]) -> str:
        text, _ = self._extract_inbound_message(body)
        return text

    async def _download_inbound_media_items(
        self,
        media_items: list[dict[str, Any]],
        *,
        target_dir: Path | str | None = None,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Download and AES-decrypt inbound WeCom image/file items to target_dir (or DEFAULT_INBOUND_DIR)."""
        saved_files: list[dict[str, Any]] = []
        errors: list[str] = []
        if not media_items:
            return saved_files, errors

        dest_dir = target_dir if target_dir is not None else DEFAULT_INBOUND_DIR
        own_session: aiohttp.ClientSession | None = None
        session = self._http_session
        # Use a DNS-pinned SSRF-safe ClientSession for real downloads (allow injected mock sessions in tests)
        if session is None or isinstance(session, aiohttp.ClientSession) or getattr(session, "closed", False):
            own_session = aiohttp.ClientSession(
                connector=create_ssrf_safe_connector(
                    allow_insecure_loopback=bool(self.allow_insecure_loopback_media),
                    allow_fakeip_tun=True,
                )
            )
            session = own_session

        try:
            for idx, item in enumerate(media_items, 1):
                kind = str(item.get("kind") or "file").strip().lower()
                url = str(item.get("url") or "").strip()
                aeskey = str(item.get("aeskey") or "").strip()
                fname_hint = str(item.get("filename") or "").strip()
                try:
                    res = await download_and_decrypt_wecom_media(
                        session,
                        url,
                        aeskey=aeskey,
                        target_dir=dest_dir,
                        filename_hint=fname_hint,
                        kind=kind,
                        allow_insecure_loopback=bool(self.allow_insecure_loopback_media),
                    )
                except Exception as dl_exc:
                    res = {"ok": False, "error": f"下载或解密异常：{dl_exc}"}
                if res.get("ok"):
                    enriched = dict(res)
                    enriched["size_text"] = format_file_size(int(res.get("size") or 0))
                    saved_files.append(enriched)
                else:
                    err = str(res.get("error") or "下载或解密失败")
                    label = fname_hint or ("图片" if kind == "image" else f"附件{idx}")
                    errors.append(f"{label}：{err}")
        finally:
            if own_session is not None:
                await own_session.close()

        return saved_files, errors

    async def _send_stream_reply(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        req_id: str,
        stream_id: str,
        content: str,
        finish: bool,
        wait_ack: bool = False,
        timeout: float = 4.0,
        template_card: dict[str, Any] | None = None,
        *,
        thinking_content: str = "",
        feedback_id: str = "",
    ) -> dict[str, Any] | None:
        stream_obj: dict[str, Any] = {
            "id": stream_id,
            "finish": bool(finish),
            "content": content,
        }
        clean_thinking = str(thinking_content or "").strip()
        if clean_thinking:
            stream_obj["thinking_content"] = clean_thinking
        clean_fb_id = str(feedback_id or "").strip()
        if clean_fb_id:
            stream_obj["feedback"] = {"id": clean_fb_id}

        if finish and isinstance(template_card, dict) and template_card:
            if not self._try_mark_req_card_attached(req_id, str(template_card.get("task_id") or "")):
                self._emit_log(
                    f"同一 req_id ({req_id}) 已附加过模板卡片，自动降级为纯流式回复以避免重复附加卡片"
                )
            else:
                self._remember_card(template_card)
                card_frame = {
                    "cmd": "aibot_respond_msg",
                    "headers": {"req_id": req_id},
                    "body": {
                        "msgtype": "stream_with_template_card",
                        "stream": dict(stream_obj),
                        "template_card": template_card,
                    },
                }
                ack = await self._send_frame(ws, card_frame, wait_ack=wait_ack, timeout=timeout)
                if wait_ack and isinstance(ack, dict) and ack.get("errcode", 0) != 0:
                    tid = str(template_card.get("task_id") or "").strip()
                    if tid:
                        self._sent_cards.pop(tid, None)
                    effective_stream = dict(stream_obj)
                    if "feedback" in effective_stream:
                        self._emit_log(
                            f"stream_with_template_card 附带 feedback 返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动去掉 feedback 字段重试"
                        )
                        effective_stream.pop("feedback", None)
                        self._remember_card(template_card)
                        no_fb_frame = {
                            "cmd": "aibot_respond_msg",
                            "headers": {"req_id": req_id},
                            "body": {
                                "msgtype": "stream_with_template_card",
                                "stream": dict(effective_stream),
                                "template_card": template_card,
                            },
                        }
                        ack = await self._send_frame(ws, no_fb_frame, wait_ack=wait_ack, timeout=timeout)
                        if not (isinstance(ack, dict) and ack.get("errcode", 0) != 0):
                            return ack
                        if tid:
                            self._sent_cards.pop(tid, None)

                    # Only advanced interactive cards degrade to button_interaction;
                    # zero-button `text_notice` cards must NEVER be downgraded to button cards.
                    ctype = str(template_card.get("card_type") or "").strip().lower()
                    if ctype in ("vote_interaction", "multiple_interaction"):
                        fb_card = convert_advanced_card_to_button_fallback(template_card)
                        if isinstance(fb_card, dict) and fb_card:
                            self._emit_log(
                                f"高级卡片返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动回退为 button_interaction 卡片"
                            )
                            self._remember_card(fb_card)
                            fb_frame = {
                                "cmd": "aibot_respond_msg",
                                "headers": {"req_id": req_id},
                                "body": {
                                    "msgtype": "stream_with_template_card",
                                    "stream": dict(effective_stream),
                                    "template_card": fb_card,
                                },
                            }
                            fb_ack = await self._send_frame(ws, fb_frame, wait_ack=wait_ack, timeout=timeout)
                            if isinstance(fb_ack, dict) and fb_ack.get("errcode", 0) != 0:
                                fb_tid = str(fb_card.get("task_id") or "").strip()
                                if fb_tid:
                                    self._sent_cards.pop(fb_tid, None)
                                self._unmark_req_card_attached(req_id)
                            return fb_ack
                    self._unmark_req_card_attached(req_id)
                return ack

        frame = {
            "cmd": "aibot_respond_msg",
            "headers": {"req_id": req_id},
            "body": {
                "msgtype": "stream",
                "stream": dict(stream_obj),
            },
        }
        ack = await self._send_frame(ws, frame, wait_ack=wait_ack, timeout=timeout)
        if (
            wait_ack
            and finish
            and "feedback" in stream_obj
            and isinstance(ack, dict)
            and ack.get("errcode", 0) != 0
        ):
            self._emit_log(
                f"流式回复附带 feedback 返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动去掉 feedback 字段重试"
            )
            retry_stream = dict(stream_obj)
            retry_stream.pop("feedback", None)
            retry_frame = {
                "cmd": "aibot_respond_msg",
                "headers": {"req_id": req_id},
                "body": {
                    "msgtype": "stream",
                    "stream": retry_stream,
                },
            }
            return await self._send_frame(ws, retry_frame, wait_ack=wait_ack, timeout=timeout)
        return ack

    async def _send_card_reply(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        req_id: str,
        template_card: dict[str, Any],
        wait_ack: bool = True,
        timeout: float = 4.0,
    ) -> dict[str, Any] | None:
        if not self._try_mark_req_card_attached(req_id, str(template_card.get("task_id") or "")):
            self._emit_log(
                f"同一 req_id ({req_id}) 已附加过模板卡片，已将重复 template_card 降级为纯流式文本"
            )
            mt = template_card.get("main_title") if isinstance(template_card.get("main_title"), dict) else {}
            fb_parts = [
                str(mt.get("title") or "").strip(),
                str(mt.get("desc") or "").strip(),
                str(template_card.get("sub_title_text") or "").strip(),
            ]
            fb_txt = "\n".join(p for p in fb_parts if p) or "📥 已收到处理结果。"
            return await self._send_stream_reply(
                ws,
                req_id,
                f"card_dg_{uuid.uuid4().hex[:10]}",
                fb_txt,
                finish=True,
                wait_ack=wait_ack,
                timeout=timeout,
                template_card=None,
            )
        self._remember_card(template_card)
        frame = {
            "cmd": "aibot_respond_msg",
            "headers": {"req_id": req_id},
            "body": {
                "msgtype": "template_card",
                "template_card": template_card,
            },
        }
        try:
            ack = await self._send_frame(ws, frame, wait_ack=wait_ack, timeout=timeout)
        except (asyncio.TimeoutError, UnconfirmedSendError):
            # Do NOT unmark _req_card_attached on timeout/unconfirmed: frame may already have been accepted!
            raise
        except Exception:
            tid = str(template_card.get("task_id") or "").strip()
            if tid:
                self._sent_cards.pop(tid, None)
            self._unmark_req_card_attached(req_id)
            raise
        if wait_ack and isinstance(ack, dict) and ack.get("errcode", 0) != 0:
            tid = str(template_card.get("task_id") or "").strip()
            if tid:
                self._sent_cards.pop(tid, None)
            # Only advanced interactive cards degrade to button_interaction;
            # zero-button `text_notice` cards must NEVER be downgraded to button cards.
            ctype = str(template_card.get("card_type") or "").strip().lower()
            if ctype in ("vote_interaction", "multiple_interaction"):
                fb_card = convert_advanced_card_to_button_fallback(template_card)
                if isinstance(fb_card, dict) and fb_card:
                    self._emit_log(
                        f"高级卡片返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动回退为 button_interaction 卡片"
                    )
                    self._remember_card(fb_card)
                    fb_frame = {
                        "cmd": "aibot_respond_msg",
                        "headers": {"req_id": req_id},
                        "body": {
                            "msgtype": "template_card",
                            "template_card": fb_card,
                        },
                    }
                    try:
                        fb_ack = await self._send_frame(ws, fb_frame, wait_ack=wait_ack, timeout=timeout)
                    except (asyncio.TimeoutError, UnconfirmedSendError):
                        raise
                    except Exception:
                        fb_tid = str(fb_card.get("task_id") or "").strip()
                        if fb_tid:
                            self._sent_cards.pop(fb_tid, None)
                        self._unmark_req_card_attached(req_id)
                        raise
                    if isinstance(fb_ack, dict) and fb_ack.get("errcode", 0) != 0:
                        fb_tid = str(fb_card.get("task_id") or "").strip()
                        if fb_tid:
                            self._sent_cards.pop(fb_tid, None)
                        self._unmark_req_card_attached(req_id)
                    return fb_ack
            self._unmark_req_card_attached(req_id)
        return ack

    async def _send_text_notice_or_markdown(
        self,
        ws: aiohttp.ClientWebSocketResponse | None = None,
        notice_card: dict[str, Any] | None = None,
        fallback_markdown: str = "",
        *,
        req_id: str = "",
        chatid_override: str = "",
        stream_id: str = "",
        cfg: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> tuple[bool, str, str]:
        """Prefer a native `text_notice` card when interactive cards are enabled; safely degrade to Markdown.

        Never downgrades `text_notice` into a `button_interaction` card.
        Returns `(ok, detail, used_mode)` where `used_mode` is `"text_notice"`, `"markdown"`, or `"failed"`.
        """
        cur_cfg = cfg if isinstance(cfg, dict) else load_config()
        cards_enabled = bool(cur_cfg.get("wecom_bot_interactive_cards", True))
        valid_notice = (
            isinstance(notice_card, dict)
            and bool(notice_card)
            and str(notice_card.get("card_type") or "").strip().lower() == "text_notice"
        )
        md_text = str(fallback_markdown or "").strip()
        clean_req_id = str(req_id or "").strip()

        # Mode 1: Callback reply frame via `aibot_respond_msg`
        if clean_req_id and ws is not None and not ws.closed:
            reply_timeout = min(float(timeout or 4.0), 4.0)
            if cards_enabled and valid_notice:
                try:
                    ack = await self._send_card_reply(
                        ws,
                        clean_req_id,
                        notice_card,  # type: ignore[arg-type]
                        wait_ack=True,
                        timeout=reply_timeout,
                    )
                    if not (isinstance(ack, dict) and ack.get("errcode", 0) != 0):
                        return True, "已通过 text_notice 轻通知卡片回复", "text_notice"
                    self._emit_log(
                        f"text_notice 轻通知回复返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动安全降级为 Markdown 文本"
                    )
                except (asyncio.TimeoutError, UnconfirmedSendError):
                    return False, "text_notice 轻通知卡片已发出但未收到企业微信回执（状态未确认）", "failed"
                except Exception as exc:
                    self._emit_log(f"text_notice 轻通知回复异常，自动安全降级为 Markdown 文本: {exc}")

            if not md_text:
                return False, "text_notice 降级 Markdown 内容为空", "failed"
            eff_sid = str(stream_id or "").strip() or f"nt_{uuid.uuid4().hex[:10]}"
            try:
                md_ack = await self._send_stream_reply(
                    ws,
                    clean_req_id,
                    eff_sid,
                    md_text,
                    finish=True,
                    wait_ack=True,
                    timeout=reply_timeout,
                    template_card=None,
                )
                if isinstance(md_ack, dict) and md_ack.get("errcode", 0) != 0:
                    return (
                        False,
                        f"Markdown 降级回复返回 ({md_ack.get('errcode')}): {md_ack.get('errmsg', '')}",
                        "failed",
                    )
                return True, "已通过 Markdown 文本回复", "markdown"
            except (asyncio.TimeoutError, UnconfirmedSendError):
                return False, "Markdown 降级回复已发出但未收到企业微信回执（状态未确认）", "failed"
            except Exception as exc:
                return False, f"Markdown 降级回复异常：{exc}", "failed"

        # Mode 2: Proactive push via `aibot_send_msg`
        eff_chatid = str(chatid_override or self.get_effective_default_chatid(cur_cfg)).strip()
        if cards_enabled and valid_notice:
            ok_card, det_card, code_card = await self._async_send_template_card_detailed(
                notice_card,  # type: ignore[arg-type]
                chatid_override=eff_chatid,
                allow_auto_fallback=False,
            )
            if ok_card:
                return True, det_card, "text_notice"
            if code_card == WECOM_ERR_PROACTIVE_LIMIT:
                return False, det_card, "failed"
            if ("未确认" in det_card) or ("未收到" in det_card) or ("未在线" in det_card) or ("尚未绑定" in det_card):
                return False, det_card, "failed"
            self._emit_log(
                f"text_notice 轻通知推送返回 errcode={code_card}，自动安全降级为 Markdown 文本: {det_card}"
            )

        if not md_text:
            return False, "text_notice 降级 Markdown 内容为空", "failed"
        res = await self._async_send_proactive_detailed(md_text, chatid_override=eff_chatid)
        ok_md = bool(res.get("ok"))
        return ok_md, str(res.get("detail") or ""), ("markdown" if ok_md else "failed")

    async def _send_welcome_reply(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        req_id: str,
        text: str,
        template_card: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if isinstance(template_card, dict) and template_card:
            self._remember_card(template_card)
            card_frame = {
                "cmd": "aibot_respond_welcome_msg",
                "headers": {"req_id": req_id},
                "body": {
                    "msgtype": "template_card",
                    "template_card": template_card,
                },
            }
            try:
                ack = await self._send_frame(ws, card_frame, wait_ack=True, timeout=4.0)
                if not (isinstance(ack, dict) and ack.get("errcode", 0) != 0):
                    return ack
                tid = str(template_card.get("task_id") or "").strip()
                if tid:
                    self._sent_cards.pop(tid, None)
                self._emit_log(
                    f"欢迎卡片返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动回退纯文本欢迎语"
                )
            except asyncio.TimeoutError:
                return None
            except Exception as exc:
                tid = str(template_card.get("task_id") or "").strip()
                if tid:
                    self._sent_cards.pop(tid, None)
                self._emit_log(f"发送欢迎卡片失败，回退纯文本欢迎语: {exc}")

        text_frame = {
            "cmd": "aibot_respond_welcome_msg",
            "headers": {"req_id": req_id},
            "body": {
                "msgtype": "text",
                "text": {"content": text},
            },
        }
        return await self._send_frame(ws, text_frame, wait_ack=False, timeout=4.0)

    async def _handle_event_callback(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        data: dict[str, Any],
    ) -> None:
        body = data.get("body") or {}
        req_id = str((data.get("headers") or {}).get("req_id") or "")
        ev_obj = body.get("event") if isinstance(body.get("event"), dict) else {}
        ev_type = str(
            ev_obj.get("eventtype")
            or ev_obj.get("event_type")
            or ev_obj.get("EventType")
            or body.get("eventtype")
            or body.get("event_type")
            or body.get("EventType")
            or ""
        ).strip().lower()
        try:
            self._on_activity(f"event:{ev_type or 'unknown'}")
        except Exception:
            pass
        if ev_type == "disconnected_event":
            self._kicked_by_other = True
            self._emit_log("收到企业微信 disconnected_event（可能有另一端使用同一 BotID 建立了长连接）")
            self._mark_disconnected_now("检测到多端顶号，连接已断开", ws_ref=ws)
            if not ws.closed:
                try:
                    await ws.close()
                except Exception:
                    pass
            return

        # enter_chat NEVER auto-binds default_chatid or mutates whitelist candidates!
        if ev_type == "enter_chat" and req_id:
            cur_cfg = load_config()
            has_wl = bool(str(cur_cfg.get("wecom_bot_allowed_users") or "").strip())
            userid = str((body.get("from") or {}).get("userid") or "").strip()
            if not has_wl:
                pair_welcome_txt = (
                    "👋 Antigravity 助手已连接，但电脑端尚未完成安全白名单配对。\n"
                    "请先发送任意一条消息（如「配对」），再在电脑端核对 UserID 并确认授权与推送目标。"
                )
                await self._send_welcome_reply(ws, req_id, pair_welcome_txt, template_card=None)
                return
            if not self._is_user_allowed(userid):
                self._emit_log(f"已拦截非白名单用户进入会话的欢迎卡片 ({userid or 'unknown'})")
                return
            bp = self.get_live_bound_project(cur_cfg)
            if bp and not self.is_primary:
                priv_mode = bool(cur_cfg.get("privacy_mode", False))
                raw_bp_name = str(bp.get("project_name") or "已绑定项目").strip()
                bp_name = "已绑定项目" if priv_mode else raw_bp_name
                need_act_hint = not self._is_chat_activated(userid)
                if need_act_hint:
                    self._mark_pending_post_activation_welcome(userid)
                    welcome_txt = (
                        f"👋 「{bp_name}」专属助手已连接！\n"
                        "💡 请先回复「状态」（或「激活」）启用本专属机器人，激活后将自动为你送上完整快捷操作卡，并解锁按钮与任务推送。\n"
                        f"在这里直接打字、发语音或传图片/文件，默认均锁定在 📁{bp_name} 内执行（不串台）。"
                    )
                    welcome_card = (
                        _build_project_bot_activation_card_compat(project_name=bp_name)
                        if cur_cfg.get("wecom_bot_interactive_cards", True)
                        else None
                    )
                else:
                    self._consume_pending_post_activation_welcome(userid)
                    welcome_txt = (
                        f"👋 「{bp_name}」专属助手已连接！\n"
                        f"在这里直接打字、发语音或传图片/文件，默认均锁定在 📁{bp_name} 内执行（不串台）。\n"
                        "发「进行中」看本项目运行中任务，发「列表」看本项目对话，发「新对话」直接开新任务，发「用法」看快捷说明。"
                    )
                    welcome_card = (
                        build_welcome_card(project_name=bp_name, needs_activation_hint=False)
                        if cur_cfg.get("wecom_bot_interactive_cards", True)
                        else None
                    )
            else:
                welcome_txt = (
                    "👋 Antigravity 助手已连接！\n"
                    "直接打字、发语音或传图片/文件就能对话，发「提任务」选项目开新对话，发「进行中」看正在运行的任务，发「项目」查看所有项目和最新对话，发「用法」看快捷说明。"
                )
                welcome_card = None
                if cur_cfg.get("wecom_bot_interactive_cards", True):
                    get_home_fn = getattr(self.controller, "get_home_card_data", None)
                    if callable(get_home_fn):
                        try:
                            home_data = await asyncio.to_thread(
                                self._call_with_optional_kwargs,
                                get_home_fn,
                                chat_key=self._scope_chat_key(userid, cur_cfg),
                                bot_id=self.get_effective_bot_id(cur_cfg),
                                sender_userid=userid,
                            )
                            if isinstance(home_data, dict) and home_data:
                                welcome_card = self._call_with_optional_kwargs(
                                    build_home_status_card,
                                    **home_data,
                                )
                        except Exception as exc:
                            self._emit_log(f"构建进入会话首页状态卡失败，回退欢迎卡: {exc}")
                    if not isinstance(welcome_card, dict) or not welcome_card:
                        welcome_card = build_welcome_card()
            await self._send_welcome_reply(ws, req_id, welcome_txt, template_card=welcome_card)
            return

        if ev_type == "feedback_event":
            fb_ev = extract_feedback_event(body)
            if not fb_ev:
                self._emit_log("收到无法解析的 feedback_event 回调")
                return

            msgid = str(body.get("msgid") or req_id)
            if self._remember_seen(msgid):
                return

            userid = str((body.get("from") or {}).get("userid") or "").strip()
            chattype, chatid = self._resolve_callback_chat(body, userid)

            decision, auth_detail = self._authorize_message(userid, chatid, chattype)
            if decision != "allow":
                self._emit_log(f"已拦截未授权企业微信反馈事件: {auth_detail}")
                return

            cur_cfg = load_config()
            cur_bot_id = self.get_effective_bot_id(cur_cfg)
            rc_enabled = bool(cur_cfg.get("remote_control_enabled", True))
            response_url = str(body.get("response_url") or "").strip()

            fb_id = str(fb_ev.get("feedback_id") or "").strip()
            rating = str(fb_ev.get("rating") or "unknown").strip().lower()
            reason_parts = [str(r).strip() for r in (fb_ev.get("reasons") or []) if str(r).strip()]
            fb_content = str(fb_ev.get("content") or "").strip()
            if fb_content:
                reason_parts.append(fb_content)
            combined_reason = "；".join(reason_parts)

            prev_ctx = self._feedback_store.get(
                fb_id,
                chatid=chatid,
                bot_id=cur_bot_id,
                verify_owner=True,
                require_chat=True,
            )
            already_down = bool(prev_ctx and str(prev_ctx.get("rated") or "") == "down")

            ctx = self._feedback_store.record_rating(
                fb_id,
                rating,
                reason=combined_reason,
                chatid=chatid,
                bot_id=cur_bot_id,
                require_chat=True,
            )
            if rating == "up":
                self._emit_log(f"收到用户点赞反馈 👍 ({userid} -> {chatid}, feedback_id={fb_id})")
                return

            if rating == "down":
                priv_now = bool(cur_cfg.get("privacy_mode", False)) or bool((ctx or {}).get("privacy_mode", False))
                reason_log = "" if priv_now else (f", reason={combined_reason[:80]}" if combined_reason else "")
                self._emit_log(
                    f"收到用户点踩反馈 👎 ({userid} -> {chatid}, feedback_id={fb_id}{reason_log})"
                )
                if already_down:
                    self._emit_log(
                        f"已记录点踩补充原因，跳过重复发送纠偏卡片 ({userid} -> {chatid}, feedback_id={fb_id})"
                    )
                    return
                if rc_enabled and cur_cfg.get("wecom_bot_interactive_cards", True) and ctx is not None:
                    corr_card = build_feedback_correction_card(
                        fb_id,
                        ctx,
                        privacy_mode=priv_now,
                    )
                    await self._send_proactive_card_with_response_fallback(
                        corr_card,
                        chatid=chatid,
                        bot_id=cur_bot_id,
                        response_url=response_url,
                        context_label="点踩纠偏卡片",
                    )
                return

            self._emit_log(f"收到用户反馈事件 ({userid} -> {chatid}, feedback_id={fb_id}, rating={rating})")
            return

        if ev_type == "template_card_event":
            cb_started_mono = time.monotonic()
            card_ev = extract_template_card_event(body)
            if not card_ev:
                self._emit_log("收到无法解析的 template_card_event 回调")
                return

            msgid = str(body.get("msgid") or req_id)
            if self._remember_seen(msgid):
                return

            userid = str((body.get("from") or {}).get("userid") or "").strip()
            chattype, chatid = self._resolve_callback_chat(body, userid)
            self._record_chat_type(chatid, chattype)

            # Strictly verify sender identity & whitelist BEFORE updating card or executing!
            decision, auth_detail = self._authorize_message(userid, chatid, chattype)
            if decision != "allow":
                self._emit_log(f"已拦截未授权企业微信卡片点击: {auth_detail}")
                return

            cur_cfg = load_config()
            cur_bot_id = self.get_effective_bot_id(cur_cfg)
            scope_key = self._scope_chat_key(chatid, cur_cfg)
            rc_enabled = bool(cur_cfg.get("remote_control_enabled", True))
            event_key = str(card_ev.get("event_key") or "").strip()
            task_id = str(card_ev.get("task_id") or "").strip()
            cb_card_type = str(card_ev.get("card_type") or "").strip().lower()
            raw_selected_items = card_ev.get("selected_items")
            response_url = str(body.get("response_url") or "").strip()
            if not event_key:
                self._emit_log("收到空 event_key 的 template_card_event，已忽略")
                return
            action, arg = decode_card_action(event_key)
            act_low = action.lower()

            async def _send_locked_advanced_update(
                replace_text: str,
                *,
                default_card_type: str,
                userids: list[str] | None = None,
                log_prefix: str = "更新高级卡片状态失败",
            ) -> None:
                if ws.closed or not req_id or not task_id:
                    return
                orig_card = self._get_remembered_card(task_id)
                eff_expected_ctype = cb_card_type or default_card_type
                locked_adv = self._build_locked_advanced_card_compat(
                    task_id,
                    original_card=orig_card,
                    replace_text=replace_text,
                    selected_items=raw_selected_items,
                    expected_card_type=eff_expected_ctype,
                    allow_cross_type_fallback=False,
                )
                if not isinstance(locked_adv, dict):
                    self._emit_log(
                        f"未找到高级卡片原始骨架 (task_id={task_id}, card_type={eff_expected_ctype})，已安全跳过跨类型更新"
                    )
                    return
                try:
                    await self._send_frame(
                        ws,
                        build_update_msg_frame(req_id, locked_adv, userids=userids),
                        wait_ack=False,
                        timeout=4.0,
                    )
                except Exception as exc:
                    self._emit_log(f"{log_prefix}: {exc}")

            # High-priority interactive gate callbacks (PreToolUse remote approval & Agent /ask)
            gate_mgr = getattr(self, "gate_manager", None)
            if act_low == "apv" and gate_mgr is not None:
                if not rc_enabled:
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        locked_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="远控已暂停（已转桌面）",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, locked_card),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新已暂停高危审批卡片失败: {exc}")
                    self._emit_log(f"远控已暂停，已拦截高危审批卡片点击 ({userid} -> {chatid}, key={event_key})")
                    return

                apv_decision, _, apv_req_id = arg.partition(":")
                apv_dec_low = apv_decision.strip().lower()
                apv_req_id = apv_req_id.strip()

                apv_orig_map = getattr(self, "_approval_orig_cards", None)
                if not isinstance(apv_orig_map, dict):
                    apv_orig_map = {}
                    self._approval_orig_cards = apv_orig_map

                def _build_apv_tombstone_card(
                    orig_c: dict[str, Any] | None,
                    rid: str,
                    fallback_label: str,
                ) -> dict[str, Any]:
                    info_fn = getattr(gate_mgr, "get_resolved_approval_info", None)
                    info = info_fn(rid) if callable(info_fn) else None
                    rep_txt = (
                        str(info.get("replace_text") or "").strip()
                        if isinstance(info, dict) and info.get("replace_text")
                        else (fallback_label or "审批已失效")
                    )
                    title_ovr = (
                        str(info.get("title") or "").strip()
                        if isinstance(info, dict) and info.get("title")
                        else ""
                    )
                    desc_ovr = (
                        str(info.get("detail") or "").strip()
                        if isinstance(info, dict) and info.get("detail")
                        else ""
                    )
                    return build_updated_card(
                        task_id,
                        original_card=orig_c,
                        replace_text=rep_txt,
                        title_override=title_ovr,
                        desc_override=desc_ovr,
                        lock_buttons=True,
                        clicked_key=event_key,
                    )

                def _record_apv_history(apv_entry: Any, apv_label_str: str) -> None:
                    priv_now = bool(cur_cfg.get("privacy_mode", False)) or bool(
                        getattr(apv_entry, "privacy_mode", False)
                    )
                    risk_sum = str((getattr(apv_entry, "risk", None) or {}).get("summary") or "")
                    risk_cat = str((getattr(apv_entry, "risk", None) or {}).get("category") or "高危操作")
                    add_history_entry(
                        {
                            "event_name": "WeComApproval",
                            "status": "成功",
                            "channel": "企业微信长连接",
                            "workspace": "隐私保护" if priv_now else (getattr(apv_entry, "workspace_name", "") or "远程审批"),
                            "summary": f"{apv_label_str} · {risk_cat}" if priv_now else f"{apv_label_str} · {risk_sum[:40]}",
                            "detail": f"审批人 {userid} 点击卡片：{apv_label_str}",
                            "title": "高危操作远程审批结果",
                            "message": (
                                f"审批ID：{apv_entry.req_id}\n风险类别：{risk_cat}\n审批结果：{apv_label_str}\n审批人：{userid}（隐私模式已隐藏详情）"
                                if priv_now
                                else f"操作：{risk_sum}\n审批结果：{apv_label_str}\n审批人：{userid}"
                            ),
                            "resend_message": "",
                            "target_chatid": chatid,
                            "source_chatid": chatid,
                            "sender_userid": userid,
                            "bot_id": cur_bot_id,
                            "conversation_id": getattr(apv_entry, "conv_id", ""),
                            "pending_retry": False,
                        }
                    )

                # Step 1 of 2-step session exemption confirmation (`apv:session:{rid}`)
                req_sess_fn = getattr(gate_mgr, "request_session_exempt_confirm", None)
                if apv_dec_low == "session" and callable(req_sess_fn):
                    ok_req, msg_req, item_req, rem_sec = req_sess_fn(
                        apv_req_id,
                        userid=userid,
                        chatid=chatid,
                        bot_id=cur_bot_id,
                    )
                    if ok_req and item_req is not None:
                        if task_id and task_id not in apv_orig_map:
                            orig_s1 = self._get_remembered_card(task_id)
                            if isinstance(orig_s1, dict) and orig_s1:
                                if len(apv_orig_map) >= 200:
                                    apv_orig_map.pop(next(iter(apv_orig_map)), None)
                                apv_orig_map[task_id] = dict(orig_s1)
                        if (not ws.closed) and req_id and task_id:
                            item_cid = str(getattr(item_req, "conv_id", "") or "").strip()
                            priv_apv = bool(getattr(item_req, "privacy_mode", False)) or bool(
                                cur_cfg.get("privacy_mode", False)
                            )
                            item_exempt_until = float(
                                getattr(item_req, "session_confirm_exempt_until", 0.0) or 0.0
                            )
                            if item_exempt_until <= 0.0:
                                item_exempt_until = time.time() + float(
                                    getattr(gate_mgr, "SESSION_EXEMPT_TTL_SEC", 8 * 3600.0)
                                )
                            confirm_card = build_approval_session_confirm_card(
                                apv_req_id,
                                workspace_name=str(getattr(item_req, "workspace_name", "") or ""),
                                conv_title=str(getattr(item_req, "conv_title", "") or ""),
                                short_conv_id=item_cid[:8] if item_cid else "",
                                remaining_sec=rem_sec,
                                expires_at=getattr(item_req, "deadline", None),
                                exempt_until=item_exempt_until,
                                privacy_mode=priv_apv,
                                include_workspace=bool(cur_cfg.get("include_workspace", True)),
                                task_id=task_id,
                            )
                            self._remember_card(confirm_card)
                            try:
                                await self._send_frame(
                                    ws,
                                    build_update_msg_frame(req_id, confirm_card),
                                    wait_ack=False,
                                    timeout=4.0,
                                )
                            except Exception as exc:
                                self._emit_log(f"更新高危审批免审二次确认卡片失败: {exc}")
                        self._emit_log(
                            f"高危审批进入本会话免审二次确认 ({userid} -> {chatid}, req_id={apv_req_id}, rem={rem_sec}s)"
                        )
                        return

                    is_apv_unauth = "无权操作" in str(msg_req or "")
                    if not is_apv_unauth and task_id:
                        apv_orig_map.pop(task_id, None)
                    if (not ws.closed) and req_id and task_id and ((not is_apv_unauth) or userid):
                        orig_card = self._get_remembered_card(task_id)
                        upd_card = _build_apv_tombstone_card(orig_card, apv_req_id, msg_req or "审批已失效")
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(
                                    req_id,
                                    upd_card,
                                    userids=[userid] if is_apv_unauth else None,
                                ),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新失效高危审批卡片失败: {exc}")
                    self._emit_log(
                        f"高危审批免审二次确认未通过 ({userid} -> {chatid}, key={event_key}, reason={msg_req})"
                    )
                    return

                # Cancel armed Step-2 session exemption confirmation (`apv:session_cancel:{rid}`)
                if apv_dec_low == "session_cancel":
                    cancel_sess_fn = getattr(gate_mgr, "cancel_session_exempt_confirm", None)
                    if callable(cancel_sess_fn):
                        ok_c, msg_c, item_c, rem_sec = cancel_sess_fn(
                            apv_req_id,
                            userid=userid,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                        )
                    else:
                        ok_c, msg_c, item_c, rem_sec = False, "审批已失效", None, 0
                    if ok_c and item_c is not None:
                        if (not ws.closed) and req_id and task_id:
                            saved_s1 = apv_orig_map.get(task_id)
                            if isinstance(saved_s1, dict) and saved_s1:
                                restored_card = dict(saved_s1)
                                restored_card["task_id"] = task_id
                            else:
                                item_cid = str(getattr(item_c, "conv_id", "") or "").strip()
                                priv_apv = bool(getattr(item_c, "privacy_mode", False)) or bool(
                                    cur_cfg.get("privacy_mode", False)
                                )
                                restored_card = build_approval_card(
                                    apv_req_id,
                                    getattr(item_c, "risk", {}) or {},
                                    workspace_name=str(getattr(item_c, "workspace_name", "") or ""),
                                    conv_title=str(getattr(item_c, "conv_title", "") or ""),
                                    short_conv_id=item_cid[:8] if item_cid else "",
                                    timeout_sec=max(1, int(rem_sec or getattr(item_c, "timeout_sec", 120))),
                                    timeout_action=str(getattr(item_c, "timeout_action", "deny") or "deny"),
                                    privacy_mode=priv_apv,
                                    include_workspace=bool(cur_cfg.get("include_workspace", True)),
                                    expires_at=getattr(item_c, "deadline", None),
                                    task_id=task_id,
                                )
                            self._remember_card(restored_card)
                            try:
                                await self._send_frame(
                                    ws,
                                    build_update_msg_frame(req_id, restored_card),
                                    wait_ack=False,
                                    timeout=4.0,
                                )
                            except Exception as exc:
                                self._emit_log(f"恢复高危审批原始卡片失败: {exc}")
                        self._emit_log(
                            f"高危审批已取消免审二次确认并返回原选项 ({userid} -> {chatid}, req_id={apv_req_id})"
                        )
                        return

                    is_apv_unauth = "无权操作" in str(msg_c or "")
                    if not is_apv_unauth and task_id:
                        apv_orig_map.pop(task_id, None)
                    if (not ws.closed) and req_id and task_id and ((not is_apv_unauth) or userid):
                        orig_card = self._get_remembered_card(task_id)
                        upd_card = _build_apv_tombstone_card(orig_card, apv_req_id, msg_c or "审批已失效")
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(
                                    req_id,
                                    upd_card,
                                    userids=[userid] if is_apv_unauth else None,
                                ),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新失效高危审批卡片失败: {exc}")
                    self._emit_log(
                        f"高危审批返回原选项失败 ({userid} -> {chatid}, key={event_key}, reason={msg_c})"
                    )
                    return

                # Step 2 confirm 8h session exemption (`apv:session_confirm:{rid}`)
                if apv_dec_low == "session_confirm":
                    confirm_sess_fn = getattr(gate_mgr, "confirm_session_exempt", None)
                    if callable(confirm_sess_fn):
                        ok_sc, msg_sc, item_sc = confirm_sess_fn(
                            apv_req_id,
                            userid=userid,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            source="card",
                        )
                    else:
                        ok_sc, msg_sc, item_sc = gate_mgr.resolve_approval(
                            apv_req_id,
                            "session",
                            responder_userid=userid,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                        )
                    if ok_sc:
                        saved_orig = apv_orig_map.pop(task_id, None) if task_id else None
                        orig_card = saved_orig or self._get_remembered_card(task_id)
                        sc_label = "已开启本会话免审(8h)"
                        if (not ws.closed) and req_id and task_id:
                            upd_card = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text=sc_label,
                                lock_buttons=True,
                                clicked_key=event_key,
                            )
                            try:
                                await self._send_frame(
                                    ws,
                                    build_update_msg_frame(req_id, upd_card),
                                    wait_ack=False,
                                    timeout=4.0,
                                )
                            except Exception as exc:
                                self._emit_log(f"更新本会话免审确认卡片状态失败: {exc}")
                        self._emit_log(
                            f"收到高危审批本会话免审二次确认 ({userid} -> {chatid}, key={event_key}, result={sc_label})"
                        )
                        if item_sc is not None:
                            _record_apv_history(item_sc, sc_label)
                        return

                    is_apv_unauth = "无权操作" in str(msg_sc or "")
                    need_step1 = "请先点击" in str(msg_sc or "")
                    if (not is_apv_unauth) and (not need_step1) and task_id:
                        apv_orig_map.pop(task_id, None)
                    if (not ws.closed) and req_id and task_id and ((not is_apv_unauth) or userid):
                        orig_card = self._get_remembered_card(task_id)
                        if need_step1 and isinstance(orig_card, dict) and orig_card:
                            upd_card = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text=msg_sc or "请先点击「本会话免审」",
                                lock_buttons=False,
                                clicked_key=event_key,
                            )
                        else:
                            upd_card = _build_apv_tombstone_card(orig_card, apv_req_id, msg_sc or "审批已失效")
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(
                                    req_id,
                                    upd_card,
                                    userids=[userid] if is_apv_unauth else None,
                                ),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新失效免审确认卡片失败: {exc}")
                    self._emit_log(
                        f"高危审批免审确认未通过 ({userid} -> {chatid}, key={event_key}, reason={msg_sc})"
                    )
                    return

                # 1-step allow / deny (or fallback when mock gate lacks 2-step methods)
                ok_apv, apv_label, apv_entry = self._call_with_optional_kwargs(
                    gate_mgr.resolve_approval,
                    apv_req_id,
                    apv_dec_low,
                    responder_userid=userid,
                    chatid=chatid,
                    bot_id=cur_bot_id,
                    source="card",
                )
                is_apv_unauth = (not ok_apv) and ("无权操作" in str(apv_label or ""))
                if not is_apv_unauth and task_id:
                    saved_orig = apv_orig_map.pop(task_id, None)
                else:
                    saved_orig = None
                if (not ws.closed) and req_id and task_id and ((not is_apv_unauth) or userid):
                    orig_card = saved_orig or self._get_remembered_card(task_id)
                    if ok_apv:
                        upd_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=apv_label or "已处理",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                    else:
                        upd_card = _build_apv_tombstone_card(
                            orig_card,
                            apv_req_id,
                            apv_label or "审批已失效",
                        )
                    try:
                        await self._send_frame(
                            ws,
                            build_update_msg_frame(
                                req_id,
                                upd_card,
                                userids=[userid] if is_apv_unauth else None,
                            ),
                            wait_ack=False,
                            timeout=4.0,
                        )
                    except Exception as exc:
                        self._emit_log(f"更新高危审批卡片状态失败: {exc}")
                self._emit_log(
                    f"收到高危审批卡片点击 ({userid} -> {chatid}, key={event_key}, result={apv_label})"
                )
                if ok_apv and apv_entry is not None:
                    _record_apv_history(apv_entry, apv_label or "已处理")
                return

            if (
                act_low in ("ask_view", "ask_view_dm", "ask_view_pub", "ask_view_pub_confirm", "ask_view_pub_cancel")
                and gate_mgr is not None
            ):
                is_group_ev = str(chattype or "").strip().lower() == "group"
                group_userids = [userid] if (is_group_ev and userid) else None

                if not rc_enabled:
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        locked_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="远控已暂停",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, locked_card, userids=group_userids),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception:
                            pass
                    self._emit_log(f"远控已暂停，已拦截隐私提问展开点击 ({userid} -> {chatid}, key={event_key})")
                    return

                def _build_revealed_opt_card(entry_obj: Any, *, is_group_card: bool) -> dict[str, Any]:
                    rem_s = max(1, int(entry_obj.timeout_sec - max(0.0, time.time() - entry_obj.created_at)))
                    is_sync_rev = getattr(entry_obj, "source_kind", "") == "ask_question_sync"
                    rev_cancel_lbl = "转回电脑端" if is_sync_rev else "取消提问"
                    is_multi = bool(getattr(entry_obj, "multi_select", False))
                    allow_collab = bool(getattr(entry_obj, "allow_group_collab", False))
                    use_vote_rev = (
                        cur_cfg.get("wecom_bot_advanced_cards", True)
                        and len(entry_obj.options or []) >= 2
                        and (is_multi or len(entry_obj.options or []) > 5)
                    )
                    if use_vote_rev:
                        return self._call_with_optional_kwargs(
                            build_ask_vote_card,
                            entry_obj.req_id,
                            entry_obj.question,
                            entry_obj.options,
                            title=entry_obj.title,
                            workspace_name=entry_obj.workspace_name,
                            timeout_sec=rem_s,
                            allow_free_text=entry_obj.allow_free_text,
                            multi_select=is_multi,
                            privacy_mode=False,
                            include_workspace=bool(cur_cfg.get("include_workspace", True)),
                            is_group=is_group_card,
                            allow_group_collab=allow_collab,
                        )
                    return self._call_with_optional_kwargs(
                        build_ask_user_card,
                        entry_obj.req_id,
                        entry_obj.question,
                        entry_obj.options,
                        title=entry_obj.title,
                        workspace_name=entry_obj.workspace_name,
                        timeout_sec=rem_s,
                        allow_free_text=entry_obj.allow_free_text,
                        privacy_mode=False,
                        include_workspace=bool(cur_cfg.get("include_workspace", True)),
                        cancel_text=rev_cancel_lbl,
                        multi_select=is_multi,
                        is_group=is_group_card,
                        allow_group_collab=allow_collab,
                    )

                ask_orig_map = getattr(self, "_ask_orig_cards", None)
                if not isinstance(ask_orig_map, dict):
                    ask_orig_map = {}
                    self._ask_orig_cards = ask_orig_map

                ask_req_id = arg.strip()
                reveal_fn = getattr(self.gate_manager, "reveal_ask", None)
                mark_rev_fn = getattr(self.gate_manager, "mark_ask_revealed", None)

                # Step 1 of 2-step public group reveal confirmation
                if act_low == "ask_view_pub":
                    req_pub_fn = getattr(self.gate_manager, "request_ask_public_reveal_confirm", None)
                    if callable(req_pub_fn):
                        ok_pub, pub_msg, _pub_entry = self._call_with_optional_kwargs(
                            req_pub_fn,
                            ask_req_id,
                            userid=userid,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                        )
                    else:
                        ok_pub, pub_msg = False, "暂不支持群内公开确认"

                    if ok_pub:
                        orig_card = self._get_remembered_card(task_id)
                        if task_id and isinstance(orig_card, dict) and orig_card and task_id not in ask_orig_map:
                            ask_orig_map[task_id] = dict(orig_card)
                            if len(ask_orig_map) > 100:
                                ask_orig_map.pop(next(iter(ask_orig_map)), None)
                        confirm_card = build_ask_public_reveal_confirm_card(ask_req_id, task_id=task_id)
                        if (not ws.closed) and req_id and task_id:
                            try:
                                await self._send_frame(
                                    ws,
                                    build_update_msg_frame(req_id, confirm_card, userids=group_userids),
                                    wait_ack=False,
                                    timeout=4.0,
                                )
                            except Exception as exc:
                                self._emit_log(f"更新群内公开二次确认卡片失败: {exc}")
                    elif (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        is_unauth_pub = "无权" in str(pub_msg or "")
                        upd_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=pub_msg or "提问已失效",
                            sub_title_override=(pub_msg or "无权操作") if is_unauth_pub else "",
                            lock_buttons=not is_unauth_pub,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, upd_card, userids=group_userids),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新群内公开拒绝卡片失败: {exc}")
                    self._emit_log(
                        f"收到隐私提问群内公开二次确认请求 ({userid} -> {chatid}, req_id={ask_req_id}, ok={ok_pub})"
                    )
                    return

                # Cancel Step-1 public group reveal confirmation
                if act_low == "ask_view_pub_cancel":
                    cancel_pub_fn = getattr(self.gate_manager, "cancel_ask_public_reveal_confirm", None)
                    if callable(cancel_pub_fn):
                        ok_can, can_msg, can_entry = self._call_with_optional_kwargs(
                            cancel_pub_fn,
                            ask_req_id,
                            userid=userid,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                        )
                    else:
                        ok_can, can_msg, can_entry = True, "已取消公开", None
                    if (not ws.closed) and req_id and task_id:
                        if ok_can:
                            saved_orig = ask_orig_map.pop(task_id, None)
                            orig_card = saved_orig or self._get_remembered_card(task_id)
                            if (not isinstance(orig_card, dict) or not orig_card) and can_entry is not None:
                                rem_c = max(
                                    1,
                                    int(can_entry.timeout_sec - max(0.0, time.time() - can_entry.created_at)),
                                )
                                orig_card = self._call_with_optional_kwargs(
                                    build_ask_user_card,
                                    can_entry.req_id,
                                    can_entry.question,
                                    can_entry.options,
                                    title=can_entry.title,
                                    workspace_name=can_entry.workspace_name,
                                    timeout_sec=rem_c,
                                    allow_free_text=can_entry.allow_free_text,
                                    privacy_mode=True,
                                    include_workspace=bool(cur_cfg.get("include_workspace", True)),
                                    multi_select=bool(getattr(can_entry, "multi_select", False)),
                                    is_group=is_group_ev,
                                    allow_group_collab=bool(getattr(can_entry, "allow_group_collab", False)),
                                )
                            restored_card = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text="已取消公开",
                                sub_title_override="已取消公开 · 点「到私聊查看」仅发给你本人",
                                lock_buttons=False,
                                clicked_key=event_key,
                            )
                        else:
                            orig_card = self._get_remembered_card(task_id)
                            restored_card = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text=can_msg or "操作已失效",
                                sub_title_override=can_msg or "操作已失效",
                                lock_buttons="无权" not in str(can_msg or ""),
                                clicked_key=event_key,
                            )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, restored_card, userids=group_userids),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"取消群内公开并恢复提问卡片失败: {exc}")
                    self._emit_log(
                        f"收到取消隐私提问群内公开 ({userid} -> {chatid}, req_id={ask_req_id}, ok={ok_can})"
                    )
                    return

                # Step 2: Confirmed public group reveal -> send to group chatid + mark_ask_revealed(target="group")
                if act_low == "ask_view_pub_confirm":
                    conf_pub_fn = getattr(self.gate_manager, "confirm_ask_public_reveal", None)
                    if callable(conf_pub_fn):
                        ok_cf, cf_text, cf_entry = self._call_with_optional_kwargs(
                            conf_pub_fn,
                            ask_req_id,
                            userid=userid,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            commit=False,
                        )
                    else:
                        ok_cf, cf_text, cf_entry = False, "暂不支持确认群内公开", None
                    cf_delivered = False
                    if ok_cf and cf_text:
                        cf_res = await self._async_send_proactive_detailed(
                            cf_text,
                            chatid_override=chatid,
                            conv_id=(cf_entry.conv_id if cf_entry else ""),
                        )
                        cf_delivered = bool(cf_res.get("ok"))
                        if (not cf_delivered) and int(cf_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                r_ok, r_det = await self._async_send_via_response_url(
                                    response_url,
                                    text=f"{cf_text}\n\n> 💡 企微限制(846607)：请先发一句「状态」激活本机器人推送权限。",
                                )
                                cf_delivered = r_ok
                                if not r_ok:
                                    self._emit_log(f"群内公开展开 response_url 回退失败: {r_det}")
                        if cf_delivered and callable(mark_rev_fn):
                            self._call_with_optional_kwargs(
                                mark_rev_fn,
                                ask_req_id,
                                userid=userid,
                                target="group",
                            )
                        if cf_delivered and cf_entry is not None and cf_entry.options and cur_cfg.get("wecom_bot_interactive_cards", True):
                            opt_card = _build_revealed_opt_card(cf_entry, is_group_card=True)
                            await self._async_send_template_card(opt_card, chatid_override=chatid)
                    if (not ws.closed) and req_id and task_id:
                        saved_orig = ask_orig_map.pop(task_id, None) if (ok_cf and cf_delivered) else None
                        orig_card = saved_orig or self._get_remembered_card(task_id)
                        if ok_cf and cf_delivered:
                            cf_lbl = "已公开发送到本群"
                            cf_lock = True
                            cf_uids = None
                        elif ok_cf:
                            cf_lbl = "公开发送失败，请重试"
                            cf_lock = False
                            cf_uids = group_userids
                        else:
                            cf_lbl = cf_text or "确认已失效"
                            cf_lock = "无权" not in str(cf_text or "")
                            cf_uids = group_userids
                        upd_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=cf_lbl,
                            sub_title_override=cf_lbl if not cf_lock else "",
                            lock_buttons=cf_lock,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, upd_card, userids=cf_uids),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新群内公开确认卡片失败: {exc}")
                    self._emit_log(
                        f"收到隐私提问确认公开发送到群 ({userid} -> {chatid}, req_id={ask_req_id}, ok={ok_cf}, delivered={cf_delivered})"
                    )
                    return

                # `ask_view` / `ask_view_dm`:
                # In group chats (or explicit `ask_view_dm`), STRICTLY deliver to clicker's DM (`chatid_override=userid`),
                # NEVER to group `chatid` and NEVER fallback to group `response_url`!
                if is_group_ev or act_low == "ask_view_dm":
                    if callable(reveal_fn):
                        ok_rev, rev_text, rev_entry = self._call_with_optional_kwargs(
                            reveal_fn,
                            ask_req_id,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            userid=userid,
                            target="dm",
                            commit=False,
                        )
                    else:
                        ok_rev, rev_text, rev_entry = (False, "暂不支持展开提问", None)
                    rev_ok = False
                    dm_target = str(userid or "").strip()
                    if ok_rev and rev_text and dm_target:
                        rev_res = await self._async_send_proactive_detailed(
                            rev_text,
                            chatid_override=dm_target,
                            conv_id=(rev_entry.conv_id if rev_entry else ""),
                        )
                        rev_ok = bool(rev_res.get("ok"))
                        if rev_ok:
                            if callable(mark_rev_fn):
                                self._call_with_optional_kwargs(
                                    mark_rev_fn,
                                    ask_req_id,
                                    userid=dm_target,
                                    target="dm",
                                )
                            if rev_entry is not None and rev_entry.options and cur_cfg.get("wecom_bot_interactive_cards", True):
                                opt_card = _build_revealed_opt_card(rev_entry, is_group_card=False)
                                await self._async_send_template_card(opt_card, chatid_override=dm_target)
                        else:
                            self._emit_log(
                                f"群聊私密提问发送至私聊失败 ({dm_target}, req_id={ask_req_id}): {rev_res.get('detail')}"
                            )
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        if ok_rev and rev_ok:
                            card_lbl = "已发到你的私聊"
                            sub_ovr = "已发到你的私聊 · 请在私聊查看并回复"
                            lock_now = False
                        elif ok_rev:
                            card_lbl = "请先私聊机器人发「状态」激活"
                            sub_ovr = "无法发到你的私聊：请先私聊机器人发「状态」激活后再试"
                            lock_now = False
                        else:
                            card_lbl = rev_text or "提问已失效"
                            is_unauth_dm = "无权" in str(rev_text or "")
                            sub_ovr = card_lbl if is_unauth_dm else ""
                            lock_now = not is_unauth_dm
                        upd_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=card_lbl,
                            sub_title_override=sub_ovr,
                            lock_buttons=lock_now,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, upd_card, userids=group_userids),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新群聊私密提问卡片失败: {exc}")
                    self._emit_log(
                        f"收到群聊隐私提问私聊查看点击 ({userid} -> {chatid}, req_id={ask_req_id}, ok={ok_rev}, dm_delivered={rev_ok})"
                    )
                    return

                # Single-chat (DM) `ask_view` reveal flow
                if callable(reveal_fn):
                    try:
                        ok_rev, rev_text, rev_entry = self._call_with_optional_kwargs(
                            reveal_fn,
                            ask_req_id,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            userid=userid,
                            target="dm",
                            commit=not callable(mark_rev_fn),
                        )
                    except TypeError:
                        ok_rev, rev_text, rev_entry = reveal_fn(ask_req_id, chatid=chatid, bot_id=cur_bot_id)
                else:
                    ok_rev, rev_text, rev_entry = (False, "暂不支持展开提问", None)
                rev_ok = False
                if ok_rev and rev_text:
                    rev_res = await self._async_send_proactive_detailed(
                        rev_text,
                        chatid_override=chatid,
                        conv_id=(rev_entry.conv_id if rev_entry else ""),
                    )
                    rev_ok = bool(rev_res.get("ok"))
                    if (not rev_ok) and int(rev_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                        if response_url:
                            r_ok, r_det = await self._async_send_via_response_url(
                                response_url,
                                text=f"{rev_text}\n\n> 💡 企微限制(846607)：请先发一句「状态」激活本机器人推送权限。",
                            )
                            rev_ok = r_ok
                            if not r_ok:
                                self._emit_log(f"隐私提问展开 response_url 回退失败: {r_det}")
                        if not rev_ok:
                            self._emit_log(f"隐私提问展开消息发送失败: {rev_res.get('detail')}")
                            self._notify_activation_needed(chatid, cur_bot_id)
                    if rev_ok and callable(mark_rev_fn):
                        self._call_with_optional_kwargs(
                            mark_rev_fn,
                            ask_req_id,
                            userid=userid,
                            target="dm",
                        )
                    if rev_ok and rev_entry is not None and rev_entry.options and cur_cfg.get("wecom_bot_interactive_cards", True):
                        opt_card = _build_revealed_opt_card(rev_entry, is_group_card=False)
                        await self._async_send_template_card(opt_card, chatid_override=chatid)
                if (not ws.closed) and req_id and task_id:
                    orig_card = self._get_remembered_card(task_id)
                    if ok_rev and rev_ok:
                        card_lbl = "已展开提问内容"
                        lock_now = True
                    elif ok_rev:
                        card_lbl = "展开消息发送失败，请重试"
                        lock_now = False
                    else:
                        card_lbl = rev_text or "提问已失效"
                        lock_now = True
                    upd_card = build_updated_card(
                        task_id,
                        original_card=orig_card,
                        replace_text=card_lbl,
                        lock_buttons=lock_now,
                        clicked_key=event_key,
                    )
                    try:
                        await self._send_frame(
                            ws,
                            build_update_msg_frame(req_id, upd_card),
                            wait_ack=False,
                            timeout=4.0,
                        )
                    except Exception as exc:
                        self._emit_log(f"更新隐私提问展开卡片失败: {exc}")
                self._emit_log(f"收到隐私提问展开点击 ({userid} -> {chatid}, req_id={ask_req_id}, ok={ok_rev}, delivered={rev_ok})")
                return

            if act_low == "ask" and gate_mgr is not None:
                if not rc_enabled:
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        locked_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="远控已暂停",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, locked_card),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新已暂停提问卡片失败: {exc}")
                    self._emit_log(f"远控已暂停，已拦截主动提问卡片点击 ({userid} -> {chatid}, key={event_key})")
                    return

                ask_req_id, _, ask_choice = arg.partition(":")
                ok_ask, ask_label, ask_entry = self.gate_manager.resolve_ask_button(
                    ask_req_id,
                    ask_choice,
                    responder_userid=userid,
                    chatid=chatid,
                    bot_id=cur_bot_id,
                )
                if (not ws.closed) and req_id and task_id:
                    is_ask_unauth = (not ok_ask) and ("无权操作" in str(ask_label or ""))
                    if (not is_ask_unauth) or userid:
                        orig_card = self._get_remembered_card(task_id)
                        upd_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=ask_label or "已处理",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(
                                    req_id,
                                    upd_card,
                                    userids=[userid] if is_ask_unauth else None,
                                ),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新主动提问卡片状态失败: {exc}")
                self._emit_log(
                    f"收到主动提问卡片点击 ({userid} -> {chatid}, key={event_key}, result={ask_label})"
                )
                if ok_ask and ask_entry is not None:
                    priv_ask = bool(cur_cfg.get("privacy_mode", False)) or bool(getattr(ask_entry, "privacy_mode", False))
                    if ask_entry.status == "answered":
                        confirm_txt = (
                            f"✅ 已将你的选择回传给正在等待的 Agent（`{ask_entry.req_id}`，隐私模式已隐藏选项内容）。"
                            if priv_ask
                            else (
                                f"✅ 已将你的选择回传给正在等待的 Agent：\n"
                                f"{ask_entry.selected_index}. {ask_entry.answer}"
                            )
                        )
                    else:
                        if getattr(ask_entry, "source_kind", "") == "ask_question_sync":
                            confirm_txt = "🖥️ 已转回电脑端，请在 Antigravity 桌面端继续选择。"
                        else:
                            confirm_txt = "🚫 已取消本次提问，已通知等待中的 Agent。"
                    try:
                        ask_cf_res = await self._async_send_proactive_detailed(confirm_txt, chatid_override=chatid)
                        if (not ask_cf_res.get("ok")) and int(ask_cf_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=confirm_txt)
                            else:
                                self._emit_log(f"主动提问确认回执发送失败: {ask_cf_res.get('detail')}")
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    add_history_entry(
                        {
                            "event_name": "WeComAskReply",
                            "status": "成功",
                            "channel": "企业微信长连接",
                            "workspace": "隐私保护" if priv_ask else (ask_entry.workspace_name or "主动提问"),
                            "summary": f"隐私提问回复 ({ask_entry.req_id})" if priv_ask else f"{ask_label} · {ask_entry.question[:36]}",
                            "detail": f"回答人 {userid} 点击卡片：{ask_label}",
                            "title": "Agent 主动提问回复",
                            "message": (
                                f"提问ID：{ask_entry.req_id}\n状态：{ask_entry.status}（隐私模式已隐藏问题与回答）"
                                if priv_ask
                                else f"问题：{ask_entry.question}\n结果：{ask_entry.answer or ask_label}"
                            ),
                            "resend_message": "",
                            "target_chatid": chatid,
                            "source_chatid": chatid,
                            "sender_userid": userid,
                            "bot_id": cur_bot_id,
                            "conversation_id": ask_entry.conv_id,
                            "pending_retry": False,
                        }
                    )
                return

            # UX-1: Live gate re-open from Pending Actions inbox (`pend_open:apv:{rid}` / `pend_open:ask:{rid}`)
            if act_low == "pend_open" and gate_mgr is not None:
                po_kind, _, po_id = arg.partition(":")
                po_kind_low = po_kind.strip().lower()
                po_id = po_id.strip()
                if po_kind_low == "apv":
                    get_apv_fn = getattr(gate_mgr, "get_pending_approval", None)
                    item_apv = (
                        get_apv_fn(po_id, chatid=chatid, bot_id=cur_bot_id)
                        if callable(get_apv_fn)
                        else None
                    )
                    if item_apv is not None:
                        rem_s = max(1, int(float(getattr(item_apv, "deadline", time.time() + 60.0)) - time.time()))
                        item_cid = str(getattr(item_apv, "conv_id", "") or "").strip()
                        priv_apv = bool(getattr(item_apv, "privacy_mode", False)) or bool(
                            cur_cfg.get("privacy_mode", False)
                        )
                        fresh_apv_card = build_approval_card(
                            item_apv.req_id,
                            getattr(item_apv, "risk", {}) or {},
                            workspace_name=str(getattr(item_apv, "workspace_name", "") or ""),
                            conv_title=str(getattr(item_apv, "conv_title", "") or ""),
                            short_conv_id=item_cid[:8] if item_cid else "",
                            timeout_sec=rem_s,
                            timeout_action=str(getattr(item_apv, "timeout_action", "deny") or "deny"),
                            privacy_mode=priv_apv,
                            include_workspace=bool(cur_cfg.get("include_workspace", True)),
                            expires_at=getattr(item_apv, "deadline", None),
                        )
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text="已重发审批卡",
                            lock_buttons=False,
                            clicked_key=event_key,
                            log_prefix="更新待办审批卡片状态失败",
                        )
                        await self._send_proactive_card_with_response_fallback(
                            fresh_apv_card,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            context_label="待办重发高危审批卡片",
                        )
                    else:
                        info_fn = getattr(gate_mgr, "get_resolved_approval_info", None)
                        info = info_fn(po_id) if callable(info_fn) else None
                        resolved_msg = str(
                            (info or {}).get("detail")
                            or (info or {}).get("replace_text")
                            or f"审批 `{po_id}` 已处理或已过期。"
                        ).strip()
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text="该审批已处理",
                            lock_buttons=False,
                            clicked_key=event_key,
                            log_prefix="更新已失效待办审批卡片失败",
                        )
                        await self._send_notice_with_response_fallback(
                            f"ℹ️ {resolved_msg}",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    self._emit_log(
                        f"收到待办重开审批卡片点击 ({userid} -> {chatid}, req_id={po_id}, live={item_apv is not None})"
                    )
                    return

                if po_kind_low == "ask":
                    get_ask_fn = getattr(gate_mgr, "get_pending_ask", None)
                    item_ask = (
                        get_ask_fn(po_id, chatid=chatid, bot_id=cur_bot_id)
                        if callable(get_ask_fn)
                        else None
                    )
                    if item_ask is not None:
                        rem_s = max(1, int(float(getattr(item_ask, "deadline", time.time() + 120.0)) - time.time()))
                        priv_ask = bool(getattr(item_ask, "privacy_mode", False)) or bool(
                            cur_cfg.get("privacy_mode", False)
                        )
                        is_sync_ask = getattr(item_ask, "source_kind", "") == "ask_question_sync"
                        ask_cancel_lbl = "转回电脑端" if is_sync_ask else "取消提问"
                        is_group_pend = str(chattype or "").strip().lower() == "group" or bool(
                            getattr(item_ask, "is_group", False)
                        )
                        is_multi_pend = bool(getattr(item_ask, "multi_select", False))
                        allow_collab_pend = bool(getattr(item_ask, "allow_group_collab", False))
                        if priv_ask:
                            fresh_ask_card = self._call_with_optional_kwargs(
                                build_ask_user_card,
                                item_ask.req_id,
                                item_ask.question,
                                item_ask.options,
                                title=item_ask.title,
                                workspace_name=item_ask.workspace_name,
                                timeout_sec=rem_s,
                                allow_free_text=item_ask.allow_free_text,
                                privacy_mode=True,
                                include_workspace=bool(cur_cfg.get("include_workspace", True)),
                                cancel_text=ask_cancel_lbl,
                                multi_select=is_multi_pend,
                                is_group=is_group_pend,
                                allow_group_collab=allow_collab_pend,
                            )
                        elif (
                            cur_cfg.get("wecom_bot_advanced_cards", True)
                            and len(item_ask.options or []) >= 2
                            and (is_multi_pend or len(item_ask.options or []) > 5)
                        ):
                            fresh_ask_card = self._call_with_optional_kwargs(
                                build_ask_vote_card,
                                item_ask.req_id,
                                item_ask.question,
                                item_ask.options,
                                title=item_ask.title,
                                workspace_name=item_ask.workspace_name,
                                timeout_sec=rem_s,
                                allow_free_text=item_ask.allow_free_text,
                                multi_select=is_multi_pend,
                                privacy_mode=False,
                                include_workspace=bool(cur_cfg.get("include_workspace", True)),
                                is_group=is_group_pend,
                                allow_group_collab=allow_collab_pend,
                            )
                        elif item_ask.options and (not is_multi_pend):
                            fresh_ask_card = self._call_with_optional_kwargs(
                                build_compact_waiting_choice_card,
                                workspace_name=item_ask.workspace_name if cur_cfg.get("include_workspace", True) else "",
                                conv_id=item_ask.conv_id,
                                conv_title=item_ask.title,
                                question=item_ask.question,
                                options=item_ask.options,
                                req_id=item_ask.req_id,
                                remaining_sec=rem_s,
                                multi_select=False,
                                privacy_mode=False,
                                is_group=is_group_pend,
                                allow_group_collab=allow_collab_pend,
                            )
                        else:
                            fresh_ask_card = self._call_with_optional_kwargs(
                                build_ask_user_card,
                                item_ask.req_id,
                                item_ask.question,
                                item_ask.options,
                                title=item_ask.title,
                                workspace_name=item_ask.workspace_name,
                                timeout_sec=rem_s,
                                allow_free_text=item_ask.allow_free_text,
                                privacy_mode=False,
                                include_workspace=bool(cur_cfg.get("include_workspace", True)),
                                cancel_text=ask_cancel_lbl,
                                multi_select=is_multi_pend,
                                is_group=is_group_pend,
                                allow_group_collab=allow_collab_pend,
                            )
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text="已重发提问卡",
                            lock_buttons=False,
                            clicked_key=event_key,
                            log_prefix="更新待办提问卡片状态失败",
                        )
                        await self._send_proactive_card_with_response_fallback(
                            fresh_ask_card,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            context_label="待办重发主动提问卡片",
                        )
                    else:
                        info_ask_fn = getattr(gate_mgr, "get_resolved_ask_info", None)
                        info_a = info_ask_fn(po_id) if callable(info_ask_fn) else None
                        resolved_msg = str(
                            (info_a or {}).get("detail")
                            or (info_a or {}).get("replace_text")
                            or f"提问 `{po_id}` 已回答或已超时。"
                        ).strip()
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text="该提问已处理",
                            lock_buttons=False,
                            clicked_key=event_key,
                            log_prefix="更新已失效待办提问卡片失败",
                        )
                        await self._send_notice_with_response_fallback(
                            f"ℹ️ {resolved_msg}",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    self._emit_log(
                        f"收到待办重开提问卡片点击 ({userid} -> {chatid}, req_id={po_id}, live={item_ask is not None})"
                    )
                    return

            # Bug 6: 12s slow-download choice card (`media_wait:wait|text_only|cancel:<gen>`)
            if act_low == "media_wait":
                if not rc_enabled:
                    await self._respond_update_card_inplace(
                        ws,
                        req_id=req_id,
                        task_id=task_id,
                        replace_text="远控已暂停",
                        lock_buttons=True,
                        clicked_key=event_key,
                        log_prefix="更新已暂停慢下载选择卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截慢下载选择卡片 ({userid} -> {chatid}, key={event_key})")
                    return

                mw_choice_raw, _, mw_gen_raw = arg.partition(":")
                mw_choice = mw_choice_raw.strip().lower()
                try:
                    mw_gen = int(mw_gen_raw.strip())
                except (TypeError, ValueError):
                    mw_gen = 0
                mw_media_key = (
                    f"{scope_key}::u:{userid.lower()}"
                    if (chattype == "group" and userid and chatid.lower() != userid.lower())
                    else scope_key
                )
                m_burst_lock_mw, *_ = self._get_media_burst_state()
                _, _, _, _, _, g_wait_pending_mw = self._get_media_gen_state()
                matched_entry: dict[str, Any] | None = None
                owner_mismatch = False
                with m_burst_lock_mw:
                    self._prune_media_wait_pending_unlocked(g_wait_pending_mw)
                    cand_entry = g_wait_pending_mw.get(mw_media_key)
                    if not isinstance(cand_entry, dict) and task_id:
                        for _mk_iter, _ent_iter in g_wait_pending_mw.items():
                            if isinstance(_ent_iter, dict) and str(_ent_iter.get("card_task_id") or "") == task_id:
                                cand_entry = _ent_iter
                                break
                    if isinstance(cand_entry, dict):
                        ent_uid = str(cand_entry.get("userid") or "").strip()
                        if ent_uid and userid and ent_uid.lower() != userid.lower():
                            owner_mismatch = True
                        elif mw_gen > 0 and int(cand_entry.get("gen") or 0) == mw_gen:
                            matched_entry = dict(cand_entry)

                if owner_mismatch:
                    await self._respond_update_card_inplace(
                        ws,
                        req_id=req_id,
                        task_id=task_id,
                        replace_text="仅发起人可操作",
                        lock_buttons=True,
                        clicked_key=event_key,
                        userids=[userid] if userid else None,
                        log_prefix="更新慢下载选择非发起人提示失败",
                    )
                    self._emit_log(f"已拦截非发起人点击慢下载选择卡片 ({userid} -> {chatid}, key={event_key})")
                    return

                if matched_entry is None or mw_choice not in ("wait", "text_only", "cancel"):
                    await self._respond_update_card_inplace(
                        ws,
                        req_id=req_id,
                        task_id=task_id,
                        replace_text="该等待提示已失效",
                        lock_buttons=True,
                        clicked_key=event_key,
                        log_prefix="更新失效慢下载选择卡片失败",
                    )
                    self._emit_log(f"慢下载选择卡片已失效 ({userid} -> {chatid}, key={event_key})")
                    return

                if task_id and not self._try_consume_oneshot_card(task_id):
                    await self._respond_update_card_inplace(
                        ws,
                        req_id=req_id,
                        task_id=task_id,
                        replace_text="该选择已处理",
                        lock_buttons=True,
                        clicked_key=event_key,
                        log_prefix="更新重复慢下载选择卡片失败",
                    )
                    return

                stage_lbl_map = {
                    "wait": "⏳ 继续等待图片...",
                    "text_only": "📥 已收到，只发文字中...",
                    "cancel": "🚫 已取消本次发送",
                }
                await self._respond_update_card_inplace(
                    ws,
                    req_id=req_id,
                    task_id=task_id,
                    replace_text=stage_lbl_map.get(mw_choice, "已处理"),
                    lock_buttons=True,
                    clicked_key=event_key,
                    log_prefix="更新慢下载选择卡片状态失败",
                )
                await self._execute_media_wait_choice(
                    choice=mw_choice,
                    media_key=mw_media_key,
                    pending_entry=matched_entry,
                    ws=ws,
                    req_id="",
                    stream_id="",
                    chatid=chatid,
                    userid=userid,
                    chattype=chattype,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                )
                return

            # In-place card pagination / browsing (ptask_page / proj_page / running_page / fbr / pending_page / bgtasks_page): swap the card directly without spamming a new message!
            if act_low in ("ptask_page", "proj_page", "running_page", "fbr", "pending_page", "bgtasks_page"):
                if (not rc_enabled) and (act_low not in ("pending_page", "bgtasks_page")):
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        locked_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="远控已暂停",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, locked_card),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新企业微信卡片状态失败: {exc}")
                    self._emit_log(f"远控已暂停，已拦截卡片翻页 ({userid} -> {chatid}, key={event_key})")
                    return

                page_fn = getattr(self.controller, "build_card_page", None)
                page_card: dict[str, Any] | None = None
                page_label = "该选择已过期"
                if callable(page_fn):
                    try:
                        page_res = await asyncio.to_thread(
                            self._call_with_optional_kwargs,
                            page_fn,
                            action,
                            arg,
                            task_id=task_id,
                            chat_key=scope_key,
                            sender_userid=userid,
                            bot_id=cur_bot_id,
                        )
                        if isinstance(page_res, tuple) and len(page_res) == 2:
                            if isinstance(page_res[0], dict) and page_res[0]:
                                page_card = page_res[0]
                            page_label = str(page_res[1] or page_label)
                    except Exception as exc:
                        self._emit_log(f"生成企业微信分页卡片异常: {exc}")

                if page_card is None:
                    is_owner_reject_page = "仅发起人" in page_label
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        locked_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=page_label or "该选择已过期",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(
                                    req_id,
                                    locked_card,
                                    userids=[userid] if (is_owner_reject_page and userid) else None,
                                ),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新企业微信卡片状态失败: {exc}")
                    self._emit_log(
                        f"企业微信卡片翻页已失效 ({userid} -> {chatid}, key={event_key}, reason={page_label})"
                    )
                    return

                if (not ws.closed) and req_id and task_id:
                    upd_frame = build_update_msg_frame(req_id, page_card)
                    try:
                        try:
                            upd_ack = await self._send_frame(ws, upd_frame, wait_ack=True, timeout=2.5)
                        except (asyncio.TimeoutError, UnconfirmedSendError):
                            upd_ack = None
                        if isinstance(upd_ack, dict) and upd_ack.get("errcode", 0) != 0:
                            self._emit_log(
                                f"企业微信原地翻页返回 errcode={upd_ack.get('errcode')} ({upd_ack.get('errmsg', '')})，回退为锁旧卡并发送新页卡片"
                            )
                            orig_card = self._get_remembered_card(task_id)
                            fb_locked = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text=page_label or "已翻页",
                                lock_buttons=True,
                                clicked_key=event_key,
                            )
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, fb_locked),
                                wait_ack=False,
                                timeout=2.5,
                            )
                            fresh_card = dict(page_card)
                            page_prefix_map = {
                                "ptask_page": "ptask",
                                "proj_page": "projects",
                                "running_page": "running",
                                "fbr": "fbr",
                                "pending_page": "pending",
                                "bgtasks_page": "bgtasks",
                            }
                            fresh_card["task_id"] = make_task_id(
                                page_prefix_map.get(act_low, "card")
                            )
                            if act_low == "ptask_page":
                                upd_tid_fn = getattr(self.controller, "update_project_task_card_id", None)
                                if callable(upd_tid_fn):
                                    self._call_with_optional_kwargs(
                                        upd_tid_fn,
                                        scope_key,
                                        fresh_card["task_id"],
                                        sender_userid=userid,
                                    )
                            elif act_low == "running_page":
                                upd_run_tid_fn = getattr(self.controller, "update_running_tasks_card_id", None)
                                if callable(upd_run_tid_fn):
                                    upd_run_tid_fn(scope_key, fresh_card["task_id"])
                            elif act_low == "fbr":
                                upd_fbr_tid_fn = getattr(self.controller, "update_file_browser_card_id", None)
                                if callable(upd_fbr_tid_fn):
                                    self._call_with_optional_kwargs(
                                        upd_fbr_tid_fn,
                                        scope_key,
                                        fresh_card["task_id"],
                                        sender_userid=userid,
                                    )
                            await self._async_send_template_card(fresh_card, chatid_override=chatid)
                        else:
                            self._remember_card(page_card)
                    except Exception as exc:
                        self._emit_log(f"更新企业微信分页卡片失败: {exc}")
                self._emit_log(f"收到企业微信卡片翻页 ({userid} -> {chatid}, key={event_key}, {page_label})")
                return

            # Plan 4: Mobile Settings Center in-place refresh (`cfg`)
            # Serialized on dedicated config-write lock (NEVER chat_lock) with 5s callback Stage-1 budget.
            if act_low == "cfg":
                is_view_only = arg.strip().lower().startswith(("view:", "recheck:"))
                is_group_cfg = str(chattype or "").strip().lower() == "group"
                cfg_userids = [userid] if (is_group_cfg and userid) else None
                bp_cfg = self.get_live_bound_project(cur_cfg)
                cfg_scope_ctx: dict[str, Any] = {
                    "chat_key": scope_key,
                    "chat_id": chatid,
                    "chat_type": chattype,
                    "bot_id": cur_bot_id,
                    "project_id": str((bp_cfg or {}).get("project_id") or "").strip(),
                }

                async def _send_cfg_paused_card(paused_cfg: dict[str, Any]) -> None:
                    if (not ws.closed) and req_id and task_id:
                        base_paused = self._call_with_optional_kwargs(
                            build_mobile_settings_card,
                            paused_cfg,
                            view="main",
                            task_id=task_id,
                            status_note="远控已暂停",
                            scope_ctx=cfg_scope_ctx,
                        )
                        locked_card = build_updated_card(
                            task_id,
                            original_card=base_paused,
                            replace_text="远控已暂停",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, locked_card, userids=cfg_userids),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新已暂停设置卡片状态失败: {exc}")

                if (not rc_enabled) and (not is_view_only):
                    await _send_cfg_paused_card(cur_cfg)
                    self._emit_log(f"远控已暂停，已拦截设置卡片修改 ({userid} -> {chatid}, key={event_key})")
                    return

                def _safe_get_hook_status() -> dict[str, Any] | None:
                    try:
                        hk_res = config_store.get_global_hook_status()
                        return hk_res if isinstance(hk_res, dict) else None
                    except Exception:
                        return None

                def _sync_and_check_pretool_hook() -> tuple[dict[str, Any] | None, bool, str]:
                    sync_err_local = ""
                    synced_local = False
                    hk_local: dict[str, Any] | None = None
                    try:
                        raw_hk = config_store.get_global_hook_status()
                        if isinstance(raw_hk, dict):
                            hk_local = raw_hk
                    except Exception as exc_get:
                        return None, False, str(exc_get)

                    if (
                        isinstance(hk_local, dict)
                        and hk_local.get("installed")
                        and hk_local.get("raw_enabled", hk_local.get("enabled"))
                        and hk_local.get("needs_sync")
                    ):
                        try:
                            config_store.install_global_hook(enabled=True)
                            synced_local = True
                        except Exception as exc_inst:
                            sync_err_local = str(exc_inst)
                        try:
                            raw_hk2 = config_store.get_global_hook_status()
                            if isinstance(raw_hk2, dict):
                                hk_local = raw_hk2
                        except Exception as exc_get2:
                            if not sync_err_local:
                                sync_err_local = str(exc_get2)
                    return hk_local, synced_local, sync_err_local

                async def _execute_cfg_work() -> dict[str, Any]:
                    pretool_warn = ""
                    hist_status = "成功"
                    if is_view_only:
                        hk_view = await asyncio.to_thread(_safe_get_hook_status)
                        upd_card_v, toast_v, changed_v = await asyncio.to_thread(
                            self._call_with_optional_kwargs,
                            apply_mobile_setting_action,
                            arg,
                            cfg=cur_cfg,
                            task_id=task_id,
                            hook_status=hk_view,
                            scope_ctx=cfg_scope_ctx,
                        )
                        return {
                            "paused": False,
                            "updated_card": upd_card_v,
                            "toast": toast_v,
                            "changed_fields": changed_v,
                            "pretool_warning": "",
                            "history_status": "成功",
                        }

                    # Serialize mutating cfg writes ONLY on the dedicated config-write lock (shared with fast DND
                    # & push-mode), NEVER acquiring `self._get_chat_lock(scope_key)`!
                    cfg_thr_lock = self._get_config_write_lock()
                    async with self._get_cfg_write_async_lock():
                        def _mutate_cfg_locked() -> tuple[bool, dict[str, Any], dict[str, Any] | None, str, dict[str, Any]]:
                            with cfg_thr_lock:
                                fresh_c = load_config()
                                if not bool(fresh_c.get("remote_control_enabled", True)):
                                    return True, fresh_c, None, "", {}
                                upd_c, t_lbl, chg_f = self._call_with_optional_kwargs(
                                    apply_mobile_setting_action,
                                    arg,
                                    cfg=fresh_c,
                                    task_id=task_id,
                                    scope_ctx=cfg_scope_ctx,
                                )
                                after_c = load_config()
                                return False, after_c, upd_c, t_lbl, chg_f

                        was_paused, after_cfg, upd_card_m, toast_m, changed_m = await asyncio.to_thread(
                            _mutate_cfg_locked
                        )
                        if was_paused:
                            return {"paused": True, "paused_cfg": after_cfg}

                        arg_parts = [p.strip().lower() for p in arg.strip().split(":") if p.strip()]
                        touched_pretool = (
                            (isinstance(changed_m, dict) and "pretool_approval_enabled" in changed_m)
                            or ("pretool" in arg_parts)
                        )
                        if touched_pretool:
                            enabled_now = bool(after_cfg.get("pretool_approval_enabled", False))
                            hk_live, hk_synced, hk_sync_err = await asyncio.to_thread(_sync_and_check_pretool_hook)
                            if hk_synced:
                                self._emit_log("移动端切换高危拦截后已自动同步全局 Hook 配置")
                            if hk_sync_err:
                                self._emit_log(f"移动端切换高危拦截后检查/同步全局 Hook 异常: {hk_sync_err}")

                            pt_info = classify_pretool_status(
                                after_cfg,
                                hook_status=hk_live,
                                sync_error=hk_sync_err,
                            )
                            toast_m = pt_info["toast"]
                            upd_card_m = self._call_with_optional_kwargs(
                                build_mobile_settings_card,
                                after_cfg,
                                view="safety",
                                task_id=task_id,
                                status_note=toast_m,
                                hook_status=hk_live,
                                hook_sync_error=hk_sync_err,
                                scope_ctx=cfg_scope_ctx,
                            )
                            if pt_info["state"] in ("saved_inactive", "needs_pc_fix"):
                                hist_status = "部分成功"
                                if pt_info["state"] == "saved_inactive":
                                    pretool_warn = (
                                        f"⚠️ **高危审批提醒（{pt_info['summary_line']}）**\n"
                                        "手机端已保存「高危操作远程审批」开关，但全局 Hook 尚未就绪，当前不会自动触发高危拦截。\n"
                                        "👉 请在电脑端推送助手安装并启用全局 Hook，重启 Antigravity 后即可生效。"
                                    )
                                else:
                                    pretool_warn = (
                                        f"⚠️ **高危审批提醒（{pt_info['summary_line']}）**\n"
                                        "手机端已保存「高危操作远程审批」开关，但全局 Hook 同步或配置异常，当前可能无法正常拦截。\n"
                                        "👉 请在电脑端推送助手重新同步并修复全局 Hook，重启 Antigravity 后即可生效。"
                                    )
                                self._emit_log(
                                    f"移动端开启高危审批，但全局 Hook 状态={pt_info['state']} ({pt_info['summary_line']})"
                                )
                            elif (not enabled_now) and hk_sync_err:
                                hist_status = "部分成功"

                        return {
                            "paused": False,
                            "updated_card": upd_card_m,
                            "toast": toast_m,
                            "changed_fields": changed_m,
                            "pretool_warning": pretool_warn,
                            "history_status": hist_status,
                        }

                cfg_task = asyncio.create_task(_execute_cfg_work())
                custom_cfg_budget = getattr(self, "_CFG_STAGE1_BUDGET_SEC", None)
                if custom_cfg_budget is not None:
                    cfg_budget = max(0.05, float(custom_cfg_budget))
                else:
                    cfg_budget = min(2.5, max(0.3, 3.8 - (time.monotonic() - cb_started_mono)))

                done_cfg, _pending_cfg = await asyncio.wait({cfg_task}, timeout=cfg_budget)
                cfg_used_stage1 = cfg_task not in done_cfg

                if cfg_used_stage1:
                    # Exceeded Stage-1 budget -> send immediate Stage-1 progress ack within WeCom's 5s window!
                    if (not ws.closed) and req_id and task_id:
                        orig_cfg_s1 = self._get_remembered_card(task_id)
                        stage1_card = build_updated_card(
                            task_id,
                            original_card=orig_cfg_s1,
                            replace_text="⏳ 正在处理设置，请稍候...",
                            sub_title_override="⏳ 正在处理设置并同步配置，完成后将自动送上最新设置卡片…",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, stage1_card, userids=cfg_userids),
                                wait_ack=False,
                                timeout=2.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新设置卡片 Stage-1 处理中状态失败: {exc}")

                try:
                    cfg_res = await cfg_task
                except Exception as exc:
                    self._emit_log(f"处理移动端设置卡片异常: {exc}")
                    if cfg_used_stage1:
                        await self._send_notice_with_response_fallback(
                            f"❌ 处理设置失败：{exc}",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    return

                if cfg_res.get("paused"):
                    if cfg_used_stage1:
                        await self._send_notice_with_response_fallback(
                            "⏸️ 电脑端已暂停远程控制，本次设置修改未生效。",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    else:
                        await _send_cfg_paused_card(cfg_res.get("paused_cfg") or cur_cfg)
                    self._emit_log(f"远控已暂停，已拦截设置卡片修改 ({userid} -> {chatid}, key={event_key})")
                    return

                updated_cfg_card = cfg_res.get("updated_card")
                toast_lbl = str(cfg_res.get("toast") or "").strip()
                changed_fields = cfg_res.get("changed_fields")
                pretool_hook_warning = str(cfg_res.get("pretool_warning") or "").strip()
                pretool_history_status = str(cfg_res.get("history_status") or "成功").strip()

                if cfg_used_stage1:
                    if isinstance(updated_cfg_card, dict) and updated_cfg_card:
                        fresh_card = dict(updated_cfg_card)
                        fresh_card["task_id"] = make_task_id("cfg")
                        await self._send_proactive_card_with_response_fallback(
                            fresh_card,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            context_label="移动端设置更新后新卡片",
                        )
                    if toast_lbl and not pretool_hook_warning:
                        await self._send_notice_with_response_fallback(
                            f"✅ {toast_lbl}",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                elif (not ws.closed) and req_id and task_id and isinstance(updated_cfg_card, dict):
                    upd_frame = build_update_msg_frame(req_id, updated_cfg_card, userids=cfg_userids)
                    try:
                        try:
                            upd_ack = await self._send_frame(ws, upd_frame, wait_ack=True, timeout=2.5)
                        except (asyncio.TimeoutError, UnconfirmedSendError):
                            upd_ack = None
                        if isinstance(upd_ack, dict) and upd_ack.get("errcode", 0) != 0:
                            self._emit_log(
                                f"企业微信设置卡片原地刷新返回 errcode={upd_ack.get('errcode')} ({upd_ack.get('errmsg', '')})，回退为锁旧卡并发送新设置卡片"
                            )
                            orig_card = self._get_remembered_card(task_id)
                            fb_locked = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text=toast_lbl or "设置已更新",
                                lock_buttons=True,
                                clicked_key=event_key,
                            )
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, fb_locked, userids=cfg_userids),
                                wait_ack=False,
                                timeout=2.5,
                            )
                            fresh_card = dict(updated_cfg_card)
                            fresh_card["task_id"] = make_task_id("cfg")
                            await self._send_proactive_card_with_response_fallback(
                                fresh_card,
                                chatid=chatid,
                                bot_id=cur_bot_id,
                                response_url=response_url,
                                context_label="移动端设置新卡片",
                            )
                        else:
                            self._remember_card(updated_cfg_card)
                    except Exception as exc:
                        self._emit_log(f"更新企业微信设置卡片失败: {exc}")

                if pretool_hook_warning:
                    try:
                        w_res = await self._async_send_proactive_detailed(
                            pretool_hook_warning,
                            chatid_override=chatid,
                        )
                        if (not w_res.get("ok")) and int(w_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=pretool_hook_warning)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass

                changed_keys = (
                    ",".join(sorted(changed_fields.keys()))
                    if isinstance(changed_fields, dict) and changed_fields
                    else "none"
                )
                if isinstance(changed_fields, dict) and changed_fields:
                    self._emit_config_changed()
                    safe_summary = str(toast_lbl or "移动端设置已更新")[:60]
                    add_history_entry(
                        {
                            "event_name": "WeComSettings",
                            "status": pretool_history_status,
                            "channel": "企业微信长连接",
                            "workspace": "移动端设置",
                            "summary": safe_summary,
                            "detail": f"操作人 {userid} 修改设置项：{changed_keys}",
                            "title": "企业微信移动端设置变更",
                            "message": f"操作人：{userid}\n变更结果：{safe_summary}\n变更键：{changed_keys}",
                            "resend_message": "",
                            "target_chatid": chatid,
                            "source_chatid": chatid,
                            "sender_userid": userid,
                            "bot_id": cur_bot_id,
                            "conversation_id": "",
                            "pending_retry": False,
                        }
                    )
                self._emit_log(
                    f"收到企业微信设置卡片操作 ({userid} -> {chatid}, key={event_key}, toast={toast_lbl}, changed={changed_keys})"
                )
                return

            # Plan 2: Multi-select `/ask` vote card submission (`vask`)
            if act_low == "vask" and gate_mgr is not None:
                if not rc_enabled:
                    await _send_locked_advanced_update(
                        "远控已暂停",
                        default_card_type="vote_interaction",
                        log_prefix="更新已暂停多选提问卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截多选提问卡片提交 ({userid} -> {chatid}, key={event_key})")
                    return

                ask_req_id = arg.strip()
                if not ask_req_id or not _VASK_REQ_ID_RE.fullmatch(ask_req_id):
                    await _send_locked_advanced_update(
                        "提问标识无效",
                        default_card_type="vote_interaction",
                        log_prefix="更新无效多选提问卡片失败",
                    )
                    self._emit_log(f"已拦截非法 vask 标识 ({userid} -> {chatid}, key={event_key})")
                    return

                indices = extract_ask_indices_from_selection(
                    raw_selected_items,
                    expected_key=f"ask:{ask_req_id}",
                )
                if not indices:
                    hint_txt = "⚠️ 请先勾选至少 1 个选项再点提交"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(f"多选提问卡片空提交已提示 ({userid} -> {chatid}, req_id={ask_req_id})")
                    return

                if task_id and task_id in self._consumed_oneshot_set:
                    self._emit_log(
                        f"已忽略重复提交的多选提问卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该提问已处理",
                        default_card_type="vote_interaction",
                        log_prefix="更新重复多选提问卡片状态失败",
                    )
                    return

                multi_fn = getattr(self.gate_manager, "resolve_ask_multi_select", None)
                if callable(multi_fn):
                    ok_ask, ask_label, ask_entry = multi_fn(
                        ask_req_id,
                        indices,
                        responder_userid=userid,
                        chatid=chatid,
                        bot_id=cur_bot_id,
                    )
                elif len(indices) == 1 and callable(getattr(self.gate_manager, "resolve_ask_button", None)):
                    ok_ask, ask_label, ask_entry = self.gate_manager.resolve_ask_button(
                        ask_req_id,
                        str(indices[0]),
                        responder_userid=userid,
                        chatid=chatid,
                        bot_id=cur_bot_id,
                    )
                else:
                    ok_ask, ask_label, ask_entry = False, "暂不支持多选提交", None

                ask_label_str = str(ask_label or "").strip()
                if not ok_ask:
                    if "无权操作" in ask_label_str:
                        if userid:
                            await _send_locked_advanced_update(
                                ask_label_str,
                                default_card_type="vote_interaction",
                                userids=[userid],
                                log_prefix="更新无权操作多选提问卡片状态失败",
                            )
                        self._emit_log(
                            f"已拦截无权操作的多选主动提问提交 ({userid} -> {chatid}, key={event_key}, result={ask_label_str})"
                        )
                        return

                    if any(tok in ask_label_str for tok in ("单选题", "先查看", "请至少选择")):
                        hint_txt = f"⚠️ {ask_label_str}"
                        try:
                            hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                            if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                                if response_url:
                                    await self._async_send_via_response_url(response_url, text=hint_txt)
                                else:
                                    self._notify_activation_needed(chatid, cur_bot_id)
                        except Exception:
                            pass
                        self._emit_log(
                            f"多选提问卡片可恢复校验未通过 ({userid} -> {chatid}, key={event_key}, indices={indices}, result={ask_label_str})"
                        )
                        return

                    if any(tok in ask_label_str for tok in ("已超时", "已回答", "已结束")):
                        if task_id:
                            self._try_consume_oneshot_card(task_id)
                        await _send_locked_advanced_update(
                            ask_label_str or "该提问已处理",
                            default_card_type="vote_interaction",
                            log_prefix="更新已结束多选提问卡片状态失败",
                        )
                        self._emit_log(
                            f"收到已结束多选主动提问卡片提交 ({userid} -> {chatid}, key={event_key}, indices={indices}, result={ask_label_str})"
                        )
                        return

                    hint_txt = f"⚠️ {ask_label_str or '提交未生效，请重试'}"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(
                        f"多选提问卡片提交未通过 ({userid} -> {chatid}, key={event_key}, indices={indices}, result={ask_label_str})"
                    )
                    return

                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复提交的多选提问卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该提问已处理",
                        default_card_type="vote_interaction",
                        log_prefix="更新重复多选提问卡片状态失败",
                    )
                    return

                await _send_locked_advanced_update(
                    ask_label_str or "已提交",
                    default_card_type="vote_interaction",
                    log_prefix="更新多选提问卡片状态失败",
                )
                self._emit_log(
                    f"收到多选主动提问卡片提交 ({userid} -> {chatid}, key={event_key}, indices={indices}, result={ask_label})"
                )
                if ok_ask and ask_entry is not None:
                    priv_ask = bool(cur_cfg.get("privacy_mode", False)) or bool(getattr(ask_entry, "privacy_mode", False))
                    if ask_entry.status == "answered":
                        if priv_ask:
                            confirm_txt = (
                                f"✅ 已将你的选择回传给正在等待的 Agent（`{ask_entry.req_id}`，隐私模式已隐藏选项内容）。"
                            )
                        else:
                            sel_indices = getattr(ask_entry, "selected_indices", None)
                            if isinstance(sel_indices, (list, tuple)) and len(sel_indices) > 1:
                                idx_csv = ",".join(str(i) for i in sel_indices)
                                confirm_txt = (
                                    f"✅ 已将你的多选结果回传给正在等待的 Agent（第 {idx_csv} 项）：\n"
                                    f"{ask_entry.answer}"
                                )
                            else:
                                confirm_txt = (
                                    f"✅ 已将你的选择回传给正在等待的 Agent：\n"
                                    f"{ask_entry.selected_index}. {ask_entry.answer}"
                                )
                    else:
                        if getattr(ask_entry, "source_kind", "") == "ask_question_sync":
                            confirm_txt = "🖥️ 已转回电脑端，请在 Antigravity 桌面端继续选择。"
                        else:
                            confirm_txt = "🚫 已取消本次提问，已通知等待中的 Agent。"
                    try:
                        ask_cf_res = await self._async_send_proactive_detailed(confirm_txt, chatid_override=chatid)
                        if (not ask_cf_res.get("ok")) and int(ask_cf_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=confirm_txt)
                            else:
                                self._emit_log(f"多选提问确认回执发送失败: {ask_cf_res.get('detail')}")
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    add_history_entry(
                        {
                            "event_name": "WeComAskReply",
                            "status": "成功",
                            "channel": "企业微信长连接",
                            "workspace": "隐私保护" if priv_ask else (ask_entry.workspace_name or "主动提问"),
                            "summary": f"隐私提问回复 ({ask_entry.req_id})" if priv_ask else f"{ask_label} · {ask_entry.question[:36]}",
                            "detail": f"回答人 {userid} 提交多选卡片：{ask_label}",
                            "title": "Agent 主动提问回复",
                            "message": (
                                f"提问ID：{ask_entry.req_id}\n状态：{ask_entry.status}（隐私模式已隐藏问题与回答）"
                                if priv_ask
                                else f"问题：{ask_entry.question}\n结果：{ask_entry.answer or ask_label}"
                            ),
                            "resend_message": "",
                            "target_chatid": chatid,
                            "source_chatid": chatid,
                            "sender_userid": userid,
                            "bot_id": cur_bot_id,
                            "conversation_id": ask_entry.conv_id,
                            "pending_retry": False,
                        }
                    )
                return

            # If WeCom already blocked aibot_send_msg on this unactivated chat with 846607 and
            # the event callback has no response_url, immediately surface clear activation guidance
            # inside the card itself BEFORE vfiles/mtask/fb_act and general actions (without mutating state).
            if self._chat_needs_activation(chatid) and not response_url:
                await self._handle_unactivated_card_click(
                    ws,
                    req_id,
                    task_id,
                    event_key,
                    chatid,
                    userid,
                    cur_bot_id,
                    cb_card_type=cb_card_type,
                    selected_items=raw_selected_items,
                )
                return

            # Waiting-for-user choice vote card submission (`vwait`)
            if act_low == "vwait":
                if not rc_enabled:
                    await _send_locked_advanced_update(
                        "远控已暂停",
                        default_card_type="vote_interaction",
                        log_prefix="更新已暂停等待选择卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截等待选择卡片提交 ({userid} -> {chatid}, key={event_key})")
                    return

                sid = arg.strip()
                if not sid or not _VFILES_CONV_ID_RE.fullmatch(sid):
                    await _send_locked_advanced_update(
                        "参数无效",
                        default_card_type="vote_interaction",
                        log_prefix="更新无效等待选择卡片失败",
                    )
                    self._emit_log(f"已拦截非法 vwait 会话参数 ({userid} -> {chatid}, key={event_key})")
                    return

                indices = extract_ask_indices_from_selection(
                    raw_selected_items,
                    expected_key=f"wait_pick:{sid}",
                )
                if not indices:
                    hint_txt = "⚠️ 请先勾选至少 1 个选项再点提交"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(f"等待选择投票卡片空提交已提示 ({userid} -> {chatid}, sid={sid})")
                    return

                bp_vw = self.get_live_bound_project(cur_cfg)
                if bp_vw is not None:
                    try:
                        vw_meta = get_conversation_meta(sid)
                    except Exception:
                        vw_meta = None
                    if isinstance(vw_meta, dict) and vw_meta and not self._conv_matches_bound_project(
                        sid, bp_vw, cur_bot_id
                    ):
                        bp_name = str(bp_vw.get("project_name") or bp_vw.get("project_id") or "当前项目").strip()
                        deny_txt = f"⛔ 当前机器人已绑定项目「{bp_name}」，不支持跨项目回复会话 `#{sid}`。"
                        try:
                            d_res = await self._async_send_proactive_detailed(deny_txt, chatid_override=chatid)
                            if (not d_res.get("ok")) and int(d_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                                if response_url:
                                    await self._async_send_via_response_url(response_url, text=deny_txt)
                                else:
                                    self._notify_activation_needed(chatid, cur_bot_id)
                        except Exception:
                            pass
                        self._emit_log(f"已拦截跨项目等待选择提交 ({userid} -> {chatid}, sid={sid}, bound={bp_name})")
                        return

                resolve_vw_fn = getattr(self.controller, "resolve_waiting_choice_indices", None)
                if callable(resolve_vw_fn):
                    vw_cmd, vw_label = await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        resolve_vw_fn,
                        sid,
                        indices,
                        task_id=task_id,
                        chat_key=scope_key,
                        bot_id=cur_bot_id,
                    )
                else:
                    # Fail closed: NEVER synthesize an index-only fallback prompt when choice snapshot is unavailable!
                    vw_cmd, vw_label = "", "这道题已失效，请查看当前问题"

                if not str(vw_cmd or "").strip():
                    eff_vw_lbl = str(vw_label or "这道题已失效，请查看当前问题").strip()
                    is_recoverable_vw = (
                        ("单选题" in eff_vw_lbl)
                        or ("请至少选择" in eff_vw_lbl)
                        or ("暂时连不上电脑" in eff_vw_lbl)
                        or ("提交中" in eff_vw_lbl)
                        or ("状态待核对" in eff_vw_lbl)
                    )
                    if is_recoverable_vw:
                        hint_txt = f"⚠️ {eff_vw_lbl}"
                        await self._send_notice_with_response_fallback(
                            hint_txt,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    else:
                        if task_id:
                            self._try_consume_oneshot_card(task_id)
                        await _send_locked_advanced_update(
                            eff_vw_lbl[:18],
                            default_card_type="vote_interaction",
                            log_prefix="更新失效等待选择卡片状态失败",
                        )
                        await self._send_notice_with_response_fallback(
                            f"ℹ️ {eff_vw_lbl}",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    self._emit_log(
                        f"等待选择投票卡片校验未通过 ({userid} -> {chatid}, sid={sid}, indices={indices}, recoverable={is_recoverable_vw}, msg={eff_vw_lbl})"
                    )
                    return

                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复提交的等待选择卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该选择已提交",
                        default_card_type="vote_interaction",
                        log_prefix="更新重复等待选择卡片状态失败",
                    )
                    return

                vw_exec_task = asyncio.create_task(
                    self._run_card_command_core(
                        cmd_text=vw_cmd,
                        replace_label=vw_label or "提交选择",
                        event_key=event_key,
                        userid=userid,
                        chatid=chatid,
                        cur_cfg=cur_cfg,
                        cur_bot_id=cur_bot_id,
                        scope_key=scope_key,
                        chattype=chattype,
                    )
                )
                vw_budget = max(0.1, float(getattr(self, "_FAST_CARD_VERIFY_BUDGET_SEC", 2.5)))
                vw_done, _vw_pend = await asyncio.wait({vw_exec_task}, timeout=vw_budget)

                if vw_exec_task in vw_done:
                    vw_err: Any = None
                    try:
                        vw_replies, vw_next_card, vw_next_card_only, vw_rbid, vw_rplan = vw_exec_task.result()
                    except Exception as exc:
                        vw_err = exc
                        vw_replies = [f"❌ 提交选择时发生异常：{exc}"]
                        vw_next_card, vw_next_card_only, vw_rbid, vw_rplan = None, False, "", []
                    vw_outcome = self._classify_wait_choice_outcome(vw_replies, vw_next_card, vw_err)
                    vw_fin = await self._finalize_wait_choice(task_id, vw_outcome)
                    if vw_outcome == "confirmed":
                        vw_done_lbl = str((vw_fin or {}).get("chosen_label") or "✅ 已提交").strip()[:18] or "✅ 已提交"
                        await _send_locked_advanced_update(
                            vw_done_lbl,
                            default_card_type="vote_interaction",
                            log_prefix="更新已确认等待选择卡片状态失败",
                        )
                    elif vw_outcome == "uncertain":
                        await _send_locked_advanced_update(
                            "⚠️ 状态待核对",
                            default_card_type="vote_interaction",
                            log_prefix="更新待核对等待选择卡片状态失败",
                        )
                    else:
                        if task_id:
                            self._unconsume_oneshot_card(task_id)
                        await self._send_notice_with_response_fallback(
                            "❌ 选择提交失败，可重新勾选并提交。",
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    await self._deliver_card_command_result(
                        cmd_text=vw_cmd,
                        replace_label=vw_label or "提交选择",
                        event_key=event_key,
                        userid=userid,
                        chatid=chatid,
                        cur_cfg=cur_cfg,
                        cur_bot_id=cur_bot_id,
                        scope_key=scope_key,
                        response_url=response_url,
                        replies=vw_replies,
                        next_card=vw_next_card,
                        next_card_only=vw_next_card_only,
                        replay_batch_id=vw_rbid,
                        replay_plan=vw_rplan,
                    )
                    return

                await _send_locked_advanced_update(
                    "📥 提交中，等待电脑确认...",
                    default_card_type="vote_interaction",
                    log_prefix="更新提交中等待选择卡片状态失败",
                )
                vw_err_slow: Any = None
                try:
                    vw_replies, vw_next_card, vw_next_card_only, vw_rbid, vw_rplan = await vw_exec_task
                except Exception as exc:
                    vw_err_slow = exc
                    vw_replies = [f"❌ 提交选择时发生异常：{exc}"]
                    vw_next_card, vw_next_card_only, vw_rbid, vw_rplan = None, False, "", []
                vw_outcome_slow = self._classify_wait_choice_outcome(vw_replies, vw_next_card, vw_err_slow)
                await self._finalize_wait_choice(task_id, vw_outcome_slow)
                if vw_outcome_slow == "failed" and task_id:
                    self._unconsume_oneshot_card(task_id)
                await self._deliver_card_command_result(
                    cmd_text=vw_cmd,
                    replace_label=vw_label or "提交选择",
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                    replies=vw_replies,
                    next_card=vw_next_card,
                    next_card_only=vw_next_card_only,
                    replay_batch_id=vw_rbid,
                    replay_plan=vw_rplan,
                )
                return

            # Plan 2: Multi-select batch file send (`vfiles`)
            if act_low == "vfiles":
                if not rc_enabled:
                    await _send_locked_advanced_update(
                        "远控已暂停",
                        default_card_type="vote_interaction",
                        log_prefix="更新已暂停多选文件卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截批量文件发送卡片 ({userid} -> {chatid}, key={event_key})")
                    return

                sid = arg.strip()
                if sid and not _VFILES_CONV_ID_RE.fullmatch(sid):
                    await _send_locked_advanced_update(
                        "参数无效",
                        default_card_type="vote_interaction",
                        log_prefix="更新无效多选文件卡片失败",
                    )
                    self._emit_log(f"已拦截非法 vfiles 会话参数 ({userid} -> {chatid}, key={event_key})")
                    return

                indices = extract_file_indices_from_selection(
                    raw_selected_items,
                    expected_key=f"files:{sid}" if sid else "files",
                )
                if not indices:
                    hint_txt = "⚠️ 请先勾选至少 1 个文件再点「发送选中」"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(f"多选文件卡片空提交已提示 ({userid} -> {chatid}, key={event_key})")
                    return

                # Pre-lock validation: check index bounds against remembered card & bound-project isolation
                orig_vfiles_card = self._get_remembered_card(task_id) if task_id else None
                max_opt_idx = 20
                if isinstance(orig_vfiles_card, dict):
                    opt_list = ((orig_vfiles_card.get("checkbox") or {}).get("option_list"))
                    if isinstance(opt_list, list) and opt_list:
                        max_opt_idx = min(20, len(opt_list))
                valid_indices = [idx for idx in indices if 1 <= idx <= max_opt_idx]
                if not valid_indices:
                    hint_txt = "⚠️ 所选文件编号超出范围或已失效，请重新发「多选文件」获取最新列表。"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(
                        f"多选文件卡片编号越界已拒绝 ({userid} -> {chatid}, indices={indices}, max={max_opt_idx})"
                    )
                    return

                bp_vf = self.get_live_bound_project(cur_cfg)
                if bp_vf is not None and sid:
                    try:
                        vf_meta = get_conversation_meta(sid)
                    except Exception:
                        vf_meta = None
                    if isinstance(vf_meta, dict) and vf_meta and not self._conv_matches_bound_project(
                        sid, bp_vf, cur_bot_id
                    ):
                        bp_name = str(bp_vf.get("project_name") or bp_vf.get("project_id") or "当前项目").strip()
                        deny_txt = f"⛔ 当前机器人已绑定项目「{bp_name}」，不支持跨项目回传会话 `#{sid}` 的文件。"
                        try:
                            d_res = await self._async_send_proactive_detailed(deny_txt, chatid_override=chatid)
                            if (not d_res.get("ok")) and int(d_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                                if response_url:
                                    await self._async_send_via_response_url(response_url, text=deny_txt)
                                else:
                                    self._notify_activation_needed(chatid, cur_bot_id)
                        except Exception:
                            pass
                        self._emit_log(
                            f"已拦截跨项目多选文件提交 ({userid} -> {chatid}, sid={sid}, bound={bp_name})"
                        )
                        return

                indices = valid_indices
                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复提交的多选文件卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该批量发送已处理",
                        default_card_type="vote_interaction",
                        log_prefix="更新重复多选文件卡片状态失败",
                    )
                    return

                vfiles_label = f"正在发送 {len(indices)} 个文件"
                await _send_locked_advanced_update(
                    vfiles_label,
                    default_card_type="vote_interaction",
                    log_prefix="更新多选文件卡片状态失败",
                )

                idx_csv = ",".join(str(i) for i in indices)
                card_tag = f" @card:{task_id}" if task_id else ""
                vfiles_cmd = (
                    f"#{sid} /vfiles_send {idx_csv}{card_tag}"
                    if sid
                    else f"/vfiles_send {idx_csv}{card_tag}"
                )
                await self._execute_card_command(
                    cmd_text=vfiles_cmd,
                    replace_label=vfiles_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                )
                return

            # Related-file picker multi-select checkbox card (`fpick`)
            if act_low == "fpick":
                if not rc_enabled:
                    await _send_locked_advanced_update(
                        "远控已暂停",
                        default_card_type="vote_interaction",
                        log_prefix="更新已暂停相关文件多选卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截相关文件多选卡片 ({userid} -> {chatid}, key={event_key})")
                    return

                sid = arg.strip()
                if sid and not _VFILES_CONV_ID_RE.fullmatch(sid):
                    await _send_locked_advanced_update(
                        "参数无效",
                        default_card_type="vote_interaction",
                        log_prefix="更新无效相关文件多选卡片失败",
                    )
                    self._emit_log(f"已拦截非法 fpick 会话参数 ({userid} -> {chatid}, key={event_key})")
                    return

                owner_chk_fn = getattr(self.controller, "check_file_picker_vote_owner", None)
                if callable(owner_chk_fn) and task_id:
                    ok_owner, owner_err = await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        owner_chk_fn,
                        task_id,
                        chat_key=scope_key,
                        sender_userid=userid,
                    )
                    if not ok_owner:
                        is_only_owner = "仅发起人" in str(owner_err or "")
                        await _send_locked_advanced_update(
                            str(owner_err or "仅发起人可操作"),
                            default_card_type="vote_interaction",
                            userids=[userid] if (is_only_owner and userid) else None,
                            log_prefix="更新非发起人相关文件多选卡片失败",
                        )
                        self._emit_log(
                            f"已拦截非发起人提交相关文件多选卡 ({userid} -> {chatid}, task_id={task_id}, reason={owner_err})"
                        )
                        return

                indices = extract_file_indices_from_selection(
                    raw_selected_items,
                    expected_key=f"fpick:{sid}" if sid else "fpick",
                )
                if not indices:
                    hint_txt = "⚠️ 请先勾选至少 1 个文件再点「确认已选」"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(f"相关文件多选卡片空提交已提示 ({userid} -> {chatid}, key={event_key})")
                    return

                orig_fpick_card = self._get_remembered_card(task_id) if task_id else None
                max_opt_idx = 20
                if isinstance(orig_fpick_card, dict):
                    opt_list = (orig_fpick_card.get("checkbox") or {}).get("option_list")
                    if isinstance(opt_list, list) and opt_list:
                        max_opt_idx = min(20, len(opt_list))
                valid_indices = [idx for idx in indices if 1 <= idx <= max_opt_idx]
                if not valid_indices:
                    hint_txt = "⚠️ 所选文件编号超出范围或已失效，请重新点「选相关文件」。"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(
                        f"相关文件多选卡片编号越界已拒绝 ({userid} -> {chatid}, indices={indices}, max={max_opt_idx})"
                    )
                    return

                bp_fp = self.get_live_bound_project(cur_cfg)
                if bp_fp is not None and sid:
                    try:
                        fp_meta = get_conversation_meta(sid)
                    except Exception:
                        fp_meta = None
                    if isinstance(fp_meta, dict) and fp_meta and not self._conv_matches_bound_project(
                        sid, bp_fp, cur_bot_id
                    ):
                        bp_name = str(bp_fp.get("project_name") or bp_fp.get("project_id") or "当前项目").strip()
                        deny_txt = f"⛔ 当前机器人已绑定项目「{bp_name}」，不支持跨项目选择会话 `#{sid}` 的文件。"
                        try:
                            d_res = await self._async_send_proactive_detailed(deny_txt, chatid_override=chatid)
                            if (not d_res.get("ok")) and int(d_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                                if response_url:
                                    await self._async_send_via_response_url(response_url, text=deny_txt)
                                else:
                                    self._notify_activation_needed(chatid, cur_bot_id)
                        except Exception:
                            pass
                        self._emit_log(
                            f"已拦截跨项目相关文件多选提交 ({userid} -> {chatid}, sid={sid}, bound={bp_name})"
                        )
                        return

                indices = valid_indices
                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复提交的相关文件多选卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该文件选择已处理",
                        default_card_type="vote_interaction",
                        log_prefix="更新重复相关文件多选卡片状态失败",
                    )
                    return

                fpick_label = f"已选 {len(indices)} 个文件"
                await _send_locked_advanced_update(
                    fpick_label,
                    default_card_type="vote_interaction",
                    log_prefix="更新相关文件多选卡片状态失败",
                )

                idx_csv = ",".join(str(i) for i in indices)
                card_tag = f" @card:{task_id}" if task_id else ""
                fpick_cmd = (
                    f"#{sid} /fpick_apply {idx_csv}{card_tag}"
                    if sid
                    else f"/fpick_apply {idx_csv}{card_tag}"
                )
                await self._execute_card_command(
                    cmd_text=fpick_cmd,
                    replace_label=fpick_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                )
                return

            # Direct-send multi-select checkbox card (`fsend`)
            if act_low == "fsend":
                if not rc_enabled:
                    await _send_locked_advanced_update(
                        "远控已暂停",
                        default_card_type="vote_interaction",
                        log_prefix="更新已暂停直发文件多选卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截直发文件多选卡片 ({userid} -> {chatid}, key={event_key})")
                    return

                sid = arg.strip()
                if sid and not _VFILES_CONV_ID_RE.fullmatch(sid):
                    await _send_locked_advanced_update(
                        "参数无效",
                        default_card_type="vote_interaction",
                        log_prefix="更新无效直发文件多选卡片失败",
                    )
                    self._emit_log(f"已拦截非法 fsend 会话参数 ({userid} -> {chatid}, key={event_key})")
                    return

                owner_chk_fn = getattr(self.controller, "check_file_picker_vote_owner", None)
                if callable(owner_chk_fn) and task_id:
                    ok_owner, owner_err = await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        owner_chk_fn,
                        task_id,
                        chat_key=scope_key,
                        sender_userid=userid,
                    )
                    if not ok_owner:
                        is_only_owner = "仅发起人" in str(owner_err or "")
                        await _send_locked_advanced_update(
                            str(owner_err or "仅发起人可操作"),
                            default_card_type="vote_interaction",
                            userids=[userid] if (is_only_owner and userid) else None,
                            log_prefix="更新非发起人直发文件多选卡片失败",
                        )
                        self._emit_log(
                            f"已拦截非发起人提交直发文件多选卡 ({userid} -> {chatid}, task_id={task_id}, reason={owner_err})"
                        )
                        return

                indices = extract_file_indices_from_selection(
                    raw_selected_items,
                    expected_key=f"fsend:{sid}" if sid else "fsend",
                )
                if not indices:
                    hint_txt = "⚠️ 请先勾选至少 1 个文件再点「📤发送选中」"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(f"直发文件多选卡片空提交已提示 ({userid} -> {chatid}, key={event_key})")
                    return

                orig_fsend_card = self._get_remembered_card(task_id) if task_id else None
                max_opt_idx = 20
                if isinstance(orig_fsend_card, dict):
                    opt_list = (orig_fsend_card.get("checkbox") or {}).get("option_list")
                    if isinstance(opt_list, list) and opt_list:
                        max_opt_idx = min(20, len(opt_list))
                valid_indices = [idx for idx in indices if 1 <= idx <= max_opt_idx]
                if not valid_indices:
                    hint_txt = "⚠️ 所选文件编号超出范围或已失效，请重新点「📤挑文件发我」。"
                    try:
                        hint_res = await self._async_send_proactive_detailed(hint_txt, chatid_override=chatid)
                        if (not hint_res.get("ok")) and int(hint_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=hint_txt)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(
                        f"直发文件多选卡片编号越界已拒绝 ({userid} -> {chatid}, indices={indices}, max={max_opt_idx})"
                    )
                    return

                bp_fs = self.get_live_bound_project(cur_cfg)
                if bp_fs is not None and sid:
                    try:
                        fs_meta = get_conversation_meta(sid)
                    except Exception:
                        fs_meta = None
                    if isinstance(fs_meta, dict) and fs_meta and not self._conv_matches_bound_project(
                        sid, bp_fs, cur_bot_id
                    ):
                        bp_name = str(bp_fs.get("project_name") or bp_fs.get("project_id") or "当前项目").strip()
                        deny_txt = f"⛔ 当前机器人已绑定项目「{bp_name}」，不支持跨项目发送会话 `#{sid}` 的文件。"
                        try:
                            d_res = await self._async_send_proactive_detailed(deny_txt, chatid_override=chatid)
                            if (not d_res.get("ok")) and int(d_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                                if response_url:
                                    await self._async_send_via_response_url(response_url, text=deny_txt)
                                else:
                                    self._notify_activation_needed(chatid, cur_bot_id)
                        except Exception:
                            pass
                        self._emit_log(
                            f"已拦截跨项目直发文件多选提交 ({userid} -> {chatid}, sid={sid}, bound={bp_name})"
                        )
                        return

                indices = valid_indices
                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复提交的直发文件多选卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该文件发送已处理",
                        default_card_type="vote_interaction",
                        log_prefix="更新重复直发文件多选卡片状态失败",
                    )
                    return

                send_cnt = min(len(indices), 5)
                fsend_label = f"正在发 {send_cnt} 个文件"
                await _send_locked_advanced_update(
                    fsend_label,
                    default_card_type="vote_interaction",
                    log_prefix="更新直发文件多选卡片状态失败",
                )

                idx_csv = ",".join(str(i) for i in indices)
                card_tag = f" @card:{task_id}" if task_id else ""
                fsend_cmd = (
                    f"#{sid} /fsend_apply {idx_csv}{card_tag}"
                    if sid
                    else f"/fsend_apply {idx_csv}{card_tag}"
                )
                await self._execute_card_command(
                    cmd_text=fsend_cmd,
                    replace_label=fsend_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                )
                return

            # Plan 2: Multi-dropdown task configuration form submission (`mtask`)
            if act_low == "mtask":
                if not rc_enabled:
                    await _send_locked_advanced_update(
                        "远控已暂停",
                        default_card_type="multiple_interaction",
                        log_prefix="更新已暂停任务表单卡片失败",
                    )
                    self._emit_log(f"远控已暂停，已拦截任务配置表单提交 ({userid} -> {chatid}, key={event_key})")
                    return

                sel = extract_task_form_selection(raw_selected_items)
                form_pid = str(sel.get("project_id") or "").strip() if isinstance(sel, dict) else ""
                form_model = str(sel.get("model") or "").strip() if isinstance(sel, dict) else ""
                form_mode = str(sel.get("mode") or "").strip().lower() if isinstance(sel, dict) else ""

                # Pre-lock validation: reject empty/malformed/cross-project selections BEFORE burning/locking card
                mtask_err = ""
                if not (form_pid or form_model or form_mode):
                    mtask_err = "⚠️ 未读取到有效的任务配置选项，请重新选择后再点「确认配置」。"
                elif form_model and not is_valid_remote_model_id(form_model):
                    mtask_err = f"❌ 无效的模型标识「{form_model[:40]}」，未应用配置。"
                elif form_mode and form_mode not in ("auto", "accept-edits", "plan"):
                    mtask_err = f"❌ 无效的执行模式「{form_mode[:24]}」（仅支持 auto、accept-edits、plan）。"
                elif form_pid and not _is_valid_project_id(form_pid):
                    mtask_err = "❌ 任务表单中的项目标识无效，请重新发「任务表单」选择。"
                else:
                    bp_mt = self.get_live_bound_project(cur_cfg)
                    if bp_mt is not None and form_pid:
                        b_pid = str(bp_mt.get("project_id") or "").strip()
                        b_name = str(bp_mt.get("project_name") or "").strip()
                        if b_pid and form_pid != b_pid:
                            mtask_err = (
                                f"⛔ 当前机器人已绑定项目「{b_name or b_pid}」，不支持跨项目提交到 `{form_pid}`。"
                            )

                if mtask_err:
                    try:
                        m_res = await self._async_send_proactive_detailed(mtask_err, chatid_override=chatid)
                        if (not m_res.get("ok")) and int(m_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                            if response_url:
                                await self._async_send_via_response_url(response_url, text=mtask_err)
                            else:
                                self._notify_activation_needed(chatid, cur_bot_id)
                    except Exception:
                        pass
                    self._emit_log(
                        f"任务配置表单前置校验未通过，未锁卡 ({userid} -> {chatid}, key={event_key}, err={mtask_err[:80]})"
                    )
                    return

                validate_tf_fn = getattr(self.controller, "validate_task_form_submission", None)
                if callable(validate_tf_fn):
                    try:
                        ok_tf, err_tf = await asyncio.to_thread(
                            validate_tf_fn,
                            task_id,
                            chat_key=scope_key,
                            sender_userid=userid,
                        )
                    except Exception as exc:
                        self._emit_log(f"校验任务配置表单会话状态异常: {exc}")
                        ok_tf, err_tf = True, ""
                    if not ok_tf:
                        err_tf_txt = str(err_tf or "该任务表单已过期，请重新发「任务表单」。")
                        is_tf_owner = ("仅表单发起人" in err_tf_txt) or ("仅发起人" in err_tf_txt)
                        await _send_locked_advanced_update(
                            "仅发起人可操作" if is_tf_owner else "表单已过期",
                            default_card_type="multiple_interaction",
                            userids=([userid] if (is_tf_owner and userid) else None),
                            log_prefix="更新过期任务表单卡片状态失败",
                        )
                        try:
                            m_res = await self._async_send_proactive_detailed(err_tf_txt, chatid_override=chatid)
                            if (not m_res.get("ok")) and int(m_res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT:
                                if response_url:
                                    await self._async_send_via_response_url(response_url, text=err_tf_txt)
                                else:
                                    self._notify_activation_needed(chatid, cur_bot_id)
                        except Exception:
                            pass
                        self._emit_log(
                            f"已拒绝失效任务配置表单提交 ({userid} -> {chatid}, task_id={task_id}, err={err_tf_txt[:80]})"
                        )
                        return

                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复提交的任务配置表单卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    await _send_locked_advanced_update(
                        "该配置已提交",
                        default_card_type="multiple_interaction",
                        log_prefix="更新重复任务表单卡片状态失败",
                    )
                    return

                mtask_label = "已提交任务配置"
                await _send_locked_advanced_update(
                    mtask_label,
                    default_card_type="multiple_interaction",
                    log_prefix="更新任务配置表单卡片状态失败",
                )

                mtask_payload: dict[str, Any] = dict(sel) if isinstance(sel, dict) else {}
                if task_id:
                    mtask_payload["card_task_id"] = str(task_id).strip()
                arg_clean = str(arg or "").strip()
                if arg_clean and arg_clean != "submit":
                    mtask_payload["scope"] = arg_clean
                mtask_cmd = f"/mtask_apply {json.dumps(mtask_payload, ensure_ascii=False, separators=(',', ':'))}"
                await self._execute_card_command(
                    cmd_text=mtask_cmd,
                    replace_label=mtask_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                )
                return

            # Plan 8: Feedback correction card action (`fb_act`)
            if act_low == "fb_act":
                if not rc_enabled:
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        locked_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="远控已暂停",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, locked_card),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新已暂停反馈纠偏卡片失败: {exc}")
                    self._emit_log(f"远控已暂停，已拦截反馈纠偏卡片点击 ({userid} -> {chatid}, key={event_key})")
                    return

                fb_cmd, fb_label = resolve_feedback_action_command(
                    arg,
                    self._feedback_store,
                    chatid=chatid,
                    bot_id=cur_bot_id,
                )
                if not fb_cmd:
                    if (not ws.closed) and req_id and task_id:
                        orig_card = self._get_remembered_card(task_id)
                        rej_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text=fb_label or "无权操作",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(
                                    req_id,
                                    rej_card,
                                    userids=[userid] if userid else None,
                                ),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新无权反馈纠偏卡片状态失败: {exc}")
                    self._emit_log(
                        f"已拒绝无效或无权的反馈纠偏卡片点击 ({userid} -> {chatid}, task_id={task_id}, key={event_key}, reason={fb_label})"
                    )
                    return

                if task_id and not self._try_consume_oneshot_card(task_id):
                    self._emit_log(
                        f"已忽略重复点击的反馈纠偏卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                    )
                    if (not ws.closed) and req_id:
                        orig_card = self._get_remembered_card(task_id)
                        dup_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="该操作已处理",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, dup_card),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新重复反馈纠偏卡片状态失败: {exc}")
                    return

                if (not ws.closed) and req_id and task_id:
                    orig_card = self._get_remembered_card(task_id)
                    upd_card = build_updated_card(
                        task_id,
                        original_card=orig_card,
                        replace_text=fb_label or "已处理",
                        lock_buttons=True,
                        clicked_key=event_key,
                    )
                    try:
                        await self._send_frame(
                            ws,
                            build_update_msg_frame(req_id, upd_card),
                            wait_ack=False,
                            timeout=4.0,
                        )
                    except Exception as exc:
                        self._emit_log(f"更新反馈纠偏卡片状态失败: {exc}")

                await self._execute_card_command(
                    cmd_text=fb_cmd,
                    replace_label=fb_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                )
                return

            # Block non-readonly card actions while remote control is paused BEFORE consuming
            # one-shot card tokens so paused remote control never burns valid one-shot cards!
            arg_low = arg.strip().lower()
            is_paused_readonly = (
                (act_low, arg_low) in (
                    ("cmd", "status"), ("cmd", "help"), ("cmd", "running"),
                    ("cmd", "dashboard"), ("cmd", "settings"),
                    ("cmd", "pending"), ("cmd", "bgtasks"),
                )
                or act_low in ("conv_prog", "pending_page", "bgtasks_page", "conv_peek", "task_detail")
                or (act_low == "unread" and arg_low.startswith(("verify:", "ack:")))
            )
            if (not rc_enabled) and (not is_paused_readonly):
                if (not ws.closed) and req_id and task_id:
                    orig_card = self._get_remembered_card(task_id)
                    orig_ctype = str((orig_card or {}).get("card_type") or "").strip().lower()
                    if (orig_ctype or cb_card_type) in ("vote_interaction", "multiple_interaction"):
                        await _send_locked_advanced_update(
                            "远控已暂停",
                            default_card_type=orig_ctype or cb_card_type,
                            log_prefix="更新已暂停高级卡片状态失败",
                        )
                    else:
                        paused_card = build_updated_card(
                            task_id,
                            original_card=orig_card,
                            replace_text="远控已暂停",
                            lock_buttons=True,
                            clicked_key=event_key,
                        )
                        try:
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, paused_card),
                                wait_ack=False,
                                timeout=4.0,
                            )
                        except Exception as exc:
                            self._emit_log(f"更新已暂停卡片状态失败: {exc}")
                self._emit_log(f"远控已暂停，已拦截卡片点击 ({userid} -> {chatid}, key={event_key})")
                return

            # Atomically guard one-shot cards BEFORE any await to eliminate double-click race conditions
            is_oneshot_action = should_lock_card_after_action(
                action,
                arg,
                cmd_text="probe",
                rc_enabled=rc_enabled,
            )
            if is_oneshot_action and task_id and not self._try_consume_oneshot_card(task_id):
                self._emit_log(f"已忽略重复点击的一次性卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})")
                if (not ws.closed) and req_id:
                    orig_card = self._get_remembered_card(task_id)
                    dup_label = "重试请求已失效" if act_low == "retry" else "该操作已处理"
                    dup_card = build_updated_card(
                        task_id,
                        original_card=orig_card,
                        replace_text=dup_label,
                        lock_buttons=True,
                        clicked_key=event_key,
                    )
                    try:
                        await self._send_frame(
                            ws,
                            build_update_msg_frame(req_id, dup_card),
                            wait_ack=False,
                            timeout=4.0,
                        )
                    except Exception as exc:
                        self._emit_log(f"更新重复点击卡片状态失败: {exc}")
                return

            # Bug 6: Closing staging batch via `media:cancel` card button must close active media generation
            if act_low == "media" and arg_low == "cancel":
                mc_media_key = (
                    f"{scope_key}::u:{userid.lower()}"
                    if (chattype == "group" and userid and chatid.lower() != userid.lower())
                    else scope_key
                )
                m_burst_lock_mc, *_ = self._get_media_burst_state()
                _, _, _, _, _, g_wait_pending_mc = self._get_media_gen_state()
                with m_burst_lock_mc:
                    self._close_media_gen_unlocked(mc_media_key, close_all_inflight=True)
                    g_wait_pending_mc.pop(mc_media_key, None)

            # UX-2: Mid-task background detach (`task_bg` / `conv_bg`) immediately halts active progress poller
            if act_low in ("task_bg", "conv_bg"):
                self._signal_bg_detach(scope_key)

            # Bug 9: Execute `unread:clear` / `unread:clear:<snap_id>` FIRST, then update card with verified outcome
            if act_low == "unread" and (arg_low == "clear" or arg_low.startswith("clear:")):
                clear_snap_fn = getattr(self.controller, "clear_unread_snapshot", None)
                if callable(clear_snap_fn):
                    snap_id = arg.split(":", 1)[1].strip() if ":" in arg else ""
                    try:
                        res_uc = await asyncio.to_thread(
                            self._call_with_optional_kwargs,
                            clear_snap_fn,
                            snap_id,
                            chat_key=scope_key,
                            raw_chat_key=chatid,
                            bot_id=cur_bot_id,
                            task_id=task_id,
                            sender_userid=userid,
                        )
                    except Exception as exc:
                        self._emit_log(f"执行清空未读快照异常: {exc}")
                        res_uc = {
                            "ok": False,
                            "card_label": "清空失败",
                            "reply": f"❌ 清空未读暂存失败：{exc}",
                            "refreshed_card": None,
                        }
                    if not isinstance(res_uc, dict):
                        res_uc = {
                            "ok": False,
                            "card_label": "清空失败",
                            "reply": "⚠️ 清空未读暂存返回异常结果，请发「未读」核对。",
                            "refreshed_card": None,
                        }
                    uc_label = str(
                        res_uc.get("card_label") or ("已清空未读" if res_uc.get("ok") else "未清空")
                    ).strip()
                    uc_reply = str(res_uc.get("reply") or "").strip()
                    uc_refreshed_card = res_uc.get("refreshed_card")
                    await self._respond_update_card_inplace(
                        ws,
                        req_id=req_id,
                        task_id=task_id,
                        replace_text=uc_label,
                        lock_buttons=True,
                        clicked_key=event_key,
                        log_prefix="更新清空未读卡片状态失败",
                    )
                    if uc_reply:
                        await self._send_notice_with_response_fallback(
                            uc_reply,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                        )
                    if (
                        isinstance(uc_refreshed_card, dict)
                        and uc_refreshed_card
                        and bool(cur_cfg.get("wecom_bot_interactive_cards", True))
                    ):
                        await self._send_proactive_card_with_response_fallback(
                            uc_refreshed_card,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            context_label="刷新未读列表卡片",
                        )
                    self._emit_log(
                        f"收到企业微信清空未读卡片点击 ({userid} -> {chatid}, snap_id={snap_id or '-'}, label={uc_label})"
                    )
                    return

            resolve_fn = getattr(self.controller, "resolve_card_action_command", None)
            cmd_text, replace_label = ("", "")
            if callable(resolve_fn):
                def _call_resolve_card_action() -> Any:
                    r_kwargs: dict[str, Any] = {"chat_key": scope_key}
                    try:
                        sig = inspect.signature(resolve_fn)
                        params = sig.parameters
                        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                        if has_var_kw or "bot_id" in params:
                            r_kwargs["bot_id"] = cur_bot_id
                        if has_var_kw or "task_id" in params:
                            r_kwargs["task_id"] = task_id
                        if has_var_kw or "sender_userid" in params:
                            r_kwargs["sender_userid"] = userid
                    except (TypeError, ValueError):
                        pass
                    return resolve_fn(action, arg, **r_kwargs)

                resolved = await asyncio.to_thread(_call_resolve_card_action)
                if isinstance(resolved, tuple) and len(resolved) == 2:
                    cmd_text, replace_label = str(resolved[0] or ""), str(resolved[1] or "")

            # Group-chat owner guard: roll back one-shot consumption and show targeted notice ONLY to clicker.
            is_owner_only_reject = (not cmd_text) and ("仅发起人" in replace_label)
            if is_owner_only_reject:
                if is_oneshot_action and task_id:
                    self._unconsume_oneshot_card(task_id)
                if (not ws.closed) and req_id and task_id and userid:
                    orig_card = self._get_remembered_card(task_id)
                    rej_card = build_updated_card(
                        task_id,
                        original_card=orig_card,
                        replace_text=replace_label or "仅发起人可操作",
                        lock_buttons=True,
                        clicked_key=event_key,
                    )
                    try:
                        await self._send_frame(
                            ws,
                            build_update_msg_frame(req_id, rej_card, userids=[userid]),
                            wait_ack=False,
                            timeout=4.0,
                        )
                    except Exception as exc:
                        self._emit_log(f"更新仅发起人可操作提示卡片失败: {exc}")
                self._emit_log(
                    f"已拦截非发起人点击卡片 ({userid} -> {chatid}, task_id={task_id}, key={event_key})"
                )
                return

            # Issue 9: Waiting-choice button callback (`wait_pick`):
            # - Retryable `not cmd_text` ("暂时连不上电脑" / "提交中" / "状态待核对") unlocks & unconsumes oneshot.
            # - Valid `cmd_text` runs Stage-1 verification (2.5s budget) before claiming "✅ 已提交"!
            if act_low == "wait_pick" and (not cmd_text) and replace_label:
                is_retryable_wp = any(
                    tok in replace_label
                    for tok in ("暂时连不上电脑", "提交中", "状态待核对", "请稍后重试")
                )
                if is_retryable_wp:
                    if is_oneshot_action and task_id:
                        self._unconsume_oneshot_card(task_id)
                    orig_wp = self._get_remembered_card(task_id)
                    upd_wp_card = (
                        build_updated_card(
                            task_id,
                            original_card=orig_wp,
                            replace_text=replace_label,
                            sub_title_override=f"⚠️ {replace_label}，可稍后重新点击选项",
                            lock_buttons=False,
                            clicked_key=event_key,
                        )
                        if isinstance(orig_wp, dict) and orig_wp
                        else None
                    )
                    await self._respond_update_card_inplace(
                        ws,
                        req_id=req_id,
                        task_id=task_id,
                        updated_card=upd_wp_card,
                        replace_text=replace_label,
                        lock_buttons=False,
                        clicked_key=event_key,
                        log_prefix="更新可重试等待选择按钮卡片失败",
                    )
                    await self._send_notice_with_response_fallback(
                        f"⚠️ {replace_label}",
                        chatid=chatid,
                        bot_id=cur_bot_id,
                        response_url=response_url,
                    )
                    self._emit_log(
                        f"等待选择按钮暂不可提交，已解锁保留重试 ({userid} -> {chatid}, key={event_key}, label={replace_label})"
                    )
                    return

                await self._respond_update_card_inplace(
                    ws,
                    req_id=req_id,
                    task_id=task_id,
                    replace_text=replace_label,
                    lock_buttons=True,
                    clicked_key=event_key,
                    log_prefix="更新失效等待选择按钮卡片失败",
                )
                await self._send_notice_with_response_fallback(
                    f"ℹ️ {replace_label}",
                    chatid=chatid,
                    bot_id=cur_bot_id,
                    response_url=response_url,
                )
                self._emit_log(
                    f"收到失效或已处理等待选择按钮点击 ({userid} -> {chatid}, key={event_key}, label={replace_label})"
                )
                return

            if act_low == "wait_pick" and bool(cmd_text):
                orig_wp_card = self._get_remembered_card(task_id)
                wp_exec_task = asyncio.create_task(
                    self._run_card_command_core(
                        cmd_text=cmd_text,
                        replace_label=replace_label,
                        event_key=event_key,
                        userid=userid,
                        chatid=chatid,
                        cur_cfg=cur_cfg,
                        cur_bot_id=cur_bot_id,
                        scope_key=scope_key,
                        chattype=chattype,
                    )
                )
                wp_budget = max(0.1, float(getattr(self, "_FAST_CARD_VERIFY_BUDGET_SEC", 2.5)))
                wp_done, _wp_pend = await asyncio.wait({wp_exec_task}, timeout=wp_budget)

                if wp_exec_task in wp_done:
                    wp_err: Any = None
                    try:
                        wp_replies, wp_next_card, wp_next_card_only, wp_rbid, wp_rplan = wp_exec_task.result()
                    except Exception as exc:
                        wp_err = exc
                        wp_replies = [f"❌ 提交选择时发生异常：{exc}"]
                        wp_next_card, wp_next_card_only, wp_rbid, wp_rplan = None, False, "", []
                    wp_outcome = self._classify_wait_choice_outcome(wp_replies, wp_next_card, wp_err)
                    wp_fin = await self._finalize_wait_choice(task_id, wp_outcome)
                    if wp_outcome == "confirmed":
                        wp_lbl = str((wp_fin or {}).get("chosen_label") or "✅ 已提交").strip()[:18] or "✅ 已提交"
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text=wp_lbl,
                            lock_buttons=True,
                            clicked_key=event_key,
                            log_prefix="更新已确认等待选择卡片状态失败",
                        )
                    elif wp_outcome == "uncertain":
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text="⚠️ 状态待核对",
                            lock_buttons=True,
                            clicked_key=event_key,
                            log_prefix="更新待核对等待选择卡片状态失败",
                        )
                    else:
                        if task_id:
                            self._unconsume_oneshot_card(task_id)
                        retry_wp_card = (
                            build_updated_card(
                                task_id,
                                original_card=orig_wp_card,
                                replace_text="❌ 提交失败，可重试",
                                sub_title_override="❌ 提交失败，请检查桌面端状态后重试",
                                lock_buttons=False,
                                clicked_key=event_key,
                            )
                            if isinstance(orig_wp_card, dict) and orig_wp_card
                            else None
                        )
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            updated_card=retry_wp_card,
                            replace_text="❌ 提交失败，可重试",
                            lock_buttons=False,
                            clicked_key=event_key,
                            log_prefix="更新失败可重试等待选择卡片状态失败",
                        )
                    await self._deliver_card_command_result(
                        cmd_text=cmd_text,
                        replace_label=replace_label,
                        event_key=event_key,
                        userid=userid,
                        chatid=chatid,
                        cur_cfg=cur_cfg,
                        cur_bot_id=cur_bot_id,
                        scope_key=scope_key,
                        response_url=response_url,
                        replies=wp_replies,
                        next_card=wp_next_card,
                        next_card_only=wp_next_card_only,
                        replay_batch_id=wp_rbid,
                        replay_plan=wp_rplan,
                    )
                    return

                # Exceeded Stage-1 budget -> send Stage-1 "提交中" within WeCom 5s callback window!
                await self._respond_update_card_inplace(
                    ws,
                    req_id=req_id,
                    task_id=task_id,
                    replace_text="📥 提交中，等待电脑确认...",
                    lock_buttons=True,
                    clicked_key=event_key,
                    log_prefix="更新提交中等待选择卡片状态失败",
                )
                wp_err_slow: Any = None
                try:
                    wp_replies, wp_next_card, wp_next_card_only, wp_rbid, wp_rplan = await wp_exec_task
                except Exception as exc:
                    wp_err_slow = exc
                    wp_replies = [f"❌ 提交选择时发生异常：{exc}"]
                    wp_next_card, wp_next_card_only, wp_rbid, wp_rplan = None, False, "", []
                wp_outcome_slow = self._classify_wait_choice_outcome(wp_replies, wp_next_card, wp_err_slow)
                await self._finalize_wait_choice(task_id, wp_outcome_slow)
                if wp_outcome_slow == "failed" and task_id:
                    self._unconsume_oneshot_card(task_id)
                await self._deliver_card_command_result(
                    cmd_text=cmd_text,
                    replace_label=replace_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                    replies=wp_replies,
                    next_card=wp_next_card,
                    next_card_only=wp_next_card_only,
                    replay_batch_id=wp_rbid,
                    replay_plan=wp_rplan,
                )
                return

            # UX-4: Fast-verify-then-update (2.5s budget) for in-place card refreshes & local mutations
            is_fast_verify_action = bool(cmd_text) and (
                act_low in ("conv_prog", "task_bg", "task_stop", "conv_bg", "conv_fg", "conv_use")
                or (act_low == "unread" and (arg_low == "clear" or arg_low.startswith(("clear:", "verify:", "ack:"))))
                or (act_low == "media" and arg_low in ("cancel", "save", "save_desktop"))
                or (act_low == "fsel" and (arg_low == "clear" or arg_low.startswith("clear:")))
            )
            if is_fast_verify_action and (not ws.closed) and req_id and task_id:
                orig_card = self._get_remembered_card(task_id)
                lock_card = should_lock_card_after_action(
                    action,
                    arg,
                    cmd_text=cmd_text,
                    rc_enabled=rc_enabled,
                )
                if not orig_card:
                    lock_card = True

                exec_task = asyncio.create_task(
                    self._run_card_command_core(
                        cmd_text=cmd_text,
                        replace_label=replace_label,
                        event_key=event_key,
                        userid=userid,
                        chatid=chatid,
                        cur_cfg=cur_cfg,
                        cur_bot_id=cur_bot_id,
                        scope_key=scope_key,
                        chattype=chattype,
                    )
                )
                verify_budget = max(0.1, float(getattr(self, "_FAST_CARD_VERIFY_BUDGET_SEC", 2.5)))
                done_set, _pending_set = await asyncio.wait({exec_task}, timeout=verify_budget)

                if exec_task in done_set:
                    replies_v, next_card_v, next_card_only_v, replay_bid_v, replay_plan_v = exec_task.result()
                    full_text_v = "\n\n".join(replies_v).strip() if replies_v else ""
                    reply_failed_v = (
                        bool(full_text_v)
                        and any(
                            full_text_v.lstrip().startswith(pref)
                            for pref in ("❌", "⚠️", "⛔")
                        )
                    )
                    orig_tid_low = str(task_id or "").strip().lower()
                    is_orig_checklist_card = (
                        isinstance(orig_card, dict)
                        and (
                            orig_tid_low.startswith(("agy_tprog_", "tprog_"))
                            or isinstance(orig_card.get("quote_area"), dict)
                        )
                    )
                    is_orig_prog_card = is_orig_checklist_card or orig_tid_low.startswith(
                        ("agy_cprog_", "cprog_", "agy_prog_", "prog_")
                    )
                    next_is_same_ctype = (
                        isinstance(next_card_v, dict)
                        and bool(next_card_v)
                        and str(next_card_v.get("card_type") or "button_interaction").strip().lower()
                        == str((orig_card or {}).get("card_type") or "button_interaction").strip().lower()
                    )

                    skip_proactive_text = False
                    skip_proactive_card = False

                    if act_low == "conv_prog" and is_orig_prog_card and next_is_same_ctype and next_card_v is not None:
                        upd_st = await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            updated_card=next_card_v,
                            replace_text=replace_label or "进度已刷新",
                            lock_buttons=False,
                            clicked_key=event_key,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            fallback_new_card=next_card_v,
                            log_prefix="原地刷新进度卡片失败",
                        )
                        if upd_st in ("confirmed", "unconfirmed", "fallback_sent"):
                            skip_proactive_card = True
                            # Checklist task-progress cards render all steps inside the card -> zero extra bubbles!
                            next_has_checklist = isinstance(next_card_v.get("quote_area"), dict) or str(
                                next_card_v.get("task_id") or ""
                            ).lower().startswith(("agy_tprog_", "tprog_"))
                            if (is_orig_checklist_card or next_has_checklist or next_card_only_v) and (not reply_failed_v):
                                skip_proactive_text = True
                    elif act_low == "unread" and arg_low.startswith("verify:") and next_is_same_ctype and next_card_v is not None:
                        upd_st = await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            updated_card=next_card_v,
                            replace_text=replace_label or "核对送达状态",
                            lock_buttons=False,
                            clicked_key=event_key,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            fallback_new_card=next_card_v,
                            log_prefix="原地刷新核对送达卡片失败",
                        )
                        if upd_st in ("confirmed", "unconfirmed", "fallback_sent"):
                            skip_proactive_card = True
                    elif act_low in ("task_bg", "task_stop", "conv_bg", "conv_fg"):
                        is_task_stop_info = (
                            act_low == "task_stop"
                            and bool(full_text_v)
                            and (
                                full_text_v.lstrip().startswith("ℹ️")
                                or ("ℹ️" in full_text_v)
                                or ("需在电脑" in full_text_v)
                            )
                        )
                        if is_task_stop_info:
                            if is_oneshot_action and task_id:
                                self._unconsume_oneshot_card(task_id)
                            info_upd_card = (
                                build_updated_card(
                                    task_id,
                                    original_card=orig_card,
                                    replace_text="需电脑端停止",
                                    sub_title_override="ℹ️ 该任务运行在电脑端，需在电脑端停止",
                                    lock_buttons=False,
                                    clicked_key=event_key,
                                )
                                if isinstance(orig_card, dict) and orig_card
                                else None
                            )
                            await self._respond_update_card_inplace(
                                ws,
                                req_id=req_id,
                                task_id=task_id,
                                updated_card=info_upd_card,
                                replace_text="需电脑端停止",
                                lock_buttons=False,
                                clicked_key=event_key,
                                log_prefix="更新桌面端停止引导卡片失败",
                            )
                        elif next_is_same_ctype and next_card_v is not None and (is_orig_prog_card or act_low in ("task_bg", "task_stop")):
                            upd_st = await self._respond_update_card_inplace(
                                ws,
                                req_id=req_id,
                                task_id=task_id,
                                updated_card=next_card_v,
                                replace_text=replace_label or "已更新",
                                lock_buttons=False,
                                clicked_key=event_key,
                                chatid=chatid,
                                bot_id=cur_bot_id,
                                response_url=response_url,
                                fallback_new_card=next_card_v,
                                log_prefix="原地更新任务状态卡片失败",
                            )
                            if upd_st in ("confirmed", "unconfirmed", "fallback_sent"):
                                skip_proactive_card = True
                                if not reply_failed_v:
                                    skip_proactive_text = True
                        else:
                            verified_lbl = (
                                format_action_receipt_label("failed")
                                if reply_failed_v
                                else (replace_label or ("已切至后台" if act_low in ("task_bg", "conv_bg") else "已停止任务" if act_low == "task_stop" else "已更新"))
                            )
                            upd_st = await self._respond_update_card_inplace(
                                ws,
                                req_id=req_id,
                                task_id=task_id,
                                replace_text=verified_lbl,
                                lock_buttons=(lock_card or act_low == "task_stop"),
                                clicked_key=event_key,
                                log_prefix="更新任务操作卡片失败",
                            )
                            if (
                                upd_st in ("confirmed", "unconfirmed")
                                and act_low in ("task_bg", "task_stop")
                                and (not reply_failed_v)
                                and next_card_v is None
                                and len(full_text_v) <= 120
                            ):
                                skip_proactive_text = True
                    else:
                        verified_lbl = (
                            format_action_receipt_label("failed")
                            if reply_failed_v
                            else (replace_label or "已处理")
                        )
                        await self._respond_update_card_inplace(
                            ws,
                            req_id=req_id,
                            task_id=task_id,
                            replace_text=verified_lbl,
                            lock_buttons=lock_card,
                            clicked_key=event_key,
                            log_prefix="更新快速验证卡片状态失败",
                        )

                    await self._deliver_card_command_result(
                        cmd_text=cmd_text,
                        replace_label=replace_label,
                        event_key=event_key,
                        userid=userid,
                        chatid=chatid,
                        cur_cfg=cur_cfg,
                        cur_bot_id=cur_bot_id,
                        scope_key=scope_key,
                        response_url=response_url,
                        replies=[] if skip_proactive_text else replies_v,
                        next_card=None if skip_proactive_card else next_card_v,
                        next_card_only=False if skip_proactive_card else next_card_only_v,
                        replay_batch_id=replay_bid_v,
                        replay_plan=replay_plan_v,
                        history_text_override=full_text_v if skip_proactive_text else None,
                    )
                    return

                # Exceeded 2.5s budget -> send Stage-1 receipt within WeCom's 5s callback window, then deliver final result
                await self._respond_update_card_inplace(
                    ws,
                    req_id=req_id,
                    task_id=task_id,
                    replace_text="📥 已收到，处理中...",
                    lock_buttons=lock_card,
                    clicked_key=event_key,
                    log_prefix="更新处理中卡片状态失败",
                )
                replies_slow, next_card_slow, next_card_only_slow, replay_bid_slow, replay_plan_slow = await exec_task
                await self._deliver_card_command_result(
                    cmd_text=cmd_text,
                    replace_label=replace_label,
                    event_key=event_key,
                    userid=userid,
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    cur_bot_id=cur_bot_id,
                    scope_key=scope_key,
                    response_url=response_url,
                    replies=replies_slow,
                    next_card=next_card_slow,
                    next_card_only=next_card_only_slow,
                    replay_batch_id=replay_bid_slow,
                    replay_plan=replay_plan_slow,
                )
                return

            # Immediately update the clicked card in-place (well within WeCom's 5s deadline).
            # Reusable/browsable cards keep button_list active (omit replace_text) so tapping one
            # option never locks out sibling options; one-shot confirmations still lock cleanly.
            if (not ws.closed) and req_id and task_id:
                orig_card = self._get_remembered_card(task_id)
                lock_card = should_lock_card_after_action(
                    action,
                    arg,
                    cmd_text=cmd_text,
                    rc_enabled=rc_enabled,
                )
                if not orig_card:
                    lock_card = True
                await self._respond_update_card_inplace(
                    ws,
                    req_id=req_id,
                    task_id=task_id,
                    replace_text=replace_label or "已处理",
                    lock_buttons=lock_card,
                    clicked_key=event_key,
                    log_prefix="更新企业微信卡片状态失败",
                )

            await self._execute_card_command(
                cmd_text=cmd_text,
                replace_label=replace_label,
                event_key=event_key,
                userid=userid,
                chatid=chatid,
                cur_cfg=cur_cfg,
                cur_bot_id=cur_bot_id,
                scope_key=scope_key,
                response_url=response_url,
                chattype=chattype,
            )

    async def _handle_unactivated_card_click(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        req_id: str,
        task_id: str,
        event_key: str,
        chatid: str,
        userid: str,
        cur_bot_id: str,
        *,
        cb_card_type: str = "",
        selected_items: Any = None,
    ) -> None:
        if (not ws.closed) and req_id and task_id:
            orig_card = self._get_remembered_card(task_id)
            orig_ctype = str((orig_card or {}).get("card_type") or "").strip().lower()
            eff_ctype = orig_ctype or str(cb_card_type or "").strip().lower()
            if eff_ctype in ("vote_interaction", "multiple_interaction"):
                act_card = self._build_locked_advanced_card_compat(
                    task_id,
                    original_card=orig_card,
                    replace_text="请先发「状态」激活",
                    selected_items=selected_items,
                    expected_card_type=eff_ctype,
                    allow_cross_type_fallback=False,
                )
                if not isinstance(act_card, dict):
                    self._emit_log(
                        f"未找到未激活高级卡片原始骨架 (task_id={task_id}, card_type={eff_ctype})，已安全跳过跨类型更新"
                    )
                else:
                    try:
                        await self._send_frame(
                            ws,
                            build_update_msg_frame(req_id, act_card),
                            wait_ack=False,
                            timeout=4.0,
                        )
                    except Exception as exc:
                        self._emit_log(f"更新未激活提示卡片失败: {exc}")
            else:
                act_lock = not bool(orig_card)
                act_card = build_updated_card(
                    task_id,
                    original_card=orig_card,
                    replace_text="请先发「状态」激活",
                    status_title="" if orig_card else "需先发消息激活推送",
                    status_desc="⚠️ 请先在本窗口发一句「状态」激活推送 (846607)",
                    sub_title_override="企微限制(846607)：新机器人须先收到你主动发的1条消息（推荐发「状态」）才能回复卡片和推送，发完后再点即可",
                    lock_buttons=act_lock,
                    clicked_key=event_key,
                )
                act_frame = build_update_msg_frame(req_id, act_card)
                try:
                    if not act_lock:
                        try:
                            act_ack = await self._send_frame(ws, act_frame, wait_ack=True, timeout=2.5)
                        except asyncio.TimeoutError:
                            act_ack = None
                        if isinstance(act_ack, dict) and act_ack.get("errcode", 0) != 0:
                            fb_act_card = build_updated_card(
                                task_id,
                                original_card=orig_card,
                                replace_text="请先发「状态」激活",
                                status_title="" if orig_card else "需先发消息激活推送",
                                status_desc="⚠️ 请先在本窗口发一句「状态」激活推送 (846607)",
                                sub_title_override="企微限制(846607)：新机器人须先收到你主动发的1条消息（推荐发「状态」）才能回复卡片和推送，发完后再点即可",
                                lock_buttons=True,
                                clicked_key=event_key,
                            )
                            await self._send_frame(
                                ws,
                                build_update_msg_frame(req_id, fb_act_card),
                                wait_ack=False,
                                timeout=2.5,
                            )
                        else:
                            self._remember_card(act_card)
                    else:
                        await self._send_frame(ws, act_frame, wait_ack=False, timeout=4.0)
                except Exception as exc:
                    self._emit_log(f"更新未激活提示卡片失败: {exc}")
        act_detail = format_wecom_send_error(
            "卡片点击回复被拦截",
            WECOM_ERR_PROACTIVE_LIMIT,
            "aibot send msg frequency limit exceeded",
            chat_activated=False,
        )
        self._emit_log(
            f"会话 {chatid} 尚未激活主动推送(846607)，已在卡片内提示先发「状态」激活 (key={event_key})"
        )
        self._notify_activation_needed(chatid, cur_bot_id)
        add_history_entry(
            {
                "event_name": "WeComCardAction",
                "status": "失败",
                "channel": "企业微信长连接",
                "workspace": "企业微信卡片",
                "summary": f"需先发消息激活 · {event_key[:32]}",
                "detail": act_detail,
                "title": "企业微信卡片操作（需先发消息激活）",
                "message": (
                    f"卡片动作：{event_key}\n\n"
                    "原因：企业微信要求先在当前机器人会话中主动发送任意 1 条消息（推荐发「状态」），"
                    "之后才允许机器人推送通知与回复交互卡片（错误码 846607）。"
                ),
                "resend_message": "",
                "target_chatid": chatid,
                "source_chatid": chatid,
                "sender_userid": userid,
                "bot_id": cur_bot_id,
                "conversation_id": "",
                "pending_retry": False,
            }
        )

    async def _run_card_command_core(
        self,
        *,
        cmd_text: str,
        replace_label: str,
        event_key: str,
        userid: str,
        chatid: str,
        cur_cfg: dict[str, Any],
        cur_bot_id: str,
        scope_key: str,
        chattype: str = "",
    ) -> tuple[list[str], dict[str, Any] | None, bool, str, list[dict[str, Any]]]:
        loop = asyncio.get_running_loop()

        def _file_cb(file_path: str) -> tuple[bool, str]:
            fut = asyncio.run_coroutine_threadsafe(
                self._async_send_file(file_path, chatid_override=chatid, media_type="auto"),
                loop,
            )
            try:
                return fut.result(timeout=120)
            except Exception as exc:
                fut.cancel()
                return False, f"上传或发送文件超时/失败：{exc}"

        replies: list[str] = []
        next_card: dict[str, Any] | None = None
        next_card_only = False
        replay_batch_id = ""
        replay_plan: list[dict[str, Any]] = []
        eff_chattype = str(chattype or self._known_chat_types.get(chatid) or "").strip()
        chat_lock = self._get_chat_lock(scope_key)
        fast_card_handled = False
        fast_fn = getattr(self.controller, "handle_fast_control_command", None)
        if (
            chat_lock.locked()
            and callable(fast_fn)
            and isinstance(self.controller, AgyController)
        ):
            try:
                fast_res = await asyncio.to_thread(
                    self._call_with_optional_kwargs,
                    fast_fn,
                    cmd_text,
                    source_chatid=chatid,
                    sender_userid=userid,
                    bot_id=cur_bot_id,
                    chattype=eff_chattype,
                )
                if isinstance(fast_res, tuple) and len(fast_res) == 4 and bool(fast_res[0]):
                    fast_card_handled = True
                    replies = list(fast_res[1] or [])
                    if cur_cfg.get("wecom_bot_interactive_cards", True):
                        cand_card = fast_res[2]
                        if isinstance(cand_card, dict) and cand_card:
                            next_card = cand_card
                            next_card_only = bool(fast_res[3])
            except Exception as exc:
                self._emit_log(f"处理企业微信快捷卡片指令异常: {exc}")
                fast_card_handled = True
                replies = [f"❌ 处理卡片操作时发生异常：{exc}"]

        if not fast_card_handled:
            is_file_upload_card_cmd = bool(_FILE_UPLOAD_LOCK_BYPASS_RE.match(str(cmd_text or "").strip()))
            exec_lock = self._get_file_send_lock(scope_key) if is_file_upload_card_cmd else chat_lock
            async with exec_lock:
                try:
                    replies = await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        self.controller.handle_incoming_text,
                        cmd_text,
                        None,
                        _file_cb,
                        chatid,
                        userid,
                        cur_bot_id,
                        chattype=eff_chattype,
                    )
                except Exception as exc:
                    self._emit_log(f"处理企业微信卡片指令异常: {exc}")
                    replies = [f"❌ 处理卡片操作时发生异常：{exc}"]

                consume_batch = getattr(self.controller, "consume_replay_batch", None)
                if callable(consume_batch) and isinstance(self.controller, AgyController):
                    raw_bid, raw_plan = consume_batch(scope_key)
                    replay_batch_id = str(raw_bid or "").strip()
                    replay_plan = list(raw_plan) if isinstance(raw_plan, (list, tuple)) else []
                else:
                    consume_plan = getattr(self.controller, "consume_replay_plan", None)
                    if callable(consume_plan):
                        raw_plan = consume_plan(scope_key)
                        replay_plan = list(raw_plan) if isinstance(raw_plan, (list, tuple)) else []
                        if replay_plan and isinstance(replay_plan[0], dict):
                            replay_batch_id = str(replay_plan[0].get("_replay_batch_id") or "").strip()

                next_card, next_card_only = self._drain_reply_card(scope_key, cur_cfg)

        return replies, next_card, next_card_only, replay_batch_id, replay_plan

    async def _deliver_card_command_result(
        self,
        *,
        cmd_text: str,
        replace_label: str,
        event_key: str,
        userid: str,
        chatid: str,
        cur_cfg: dict[str, Any],
        cur_bot_id: str,
        scope_key: str,
        response_url: str,
        replies: list[str],
        next_card: dict[str, Any] | None,
        next_card_only: bool,
        replay_batch_id: str,
        replay_plan: list[dict[str, Any]],
        history_text_override: str | None = None,
    ) -> None:
        full_text = "\n\n".join(replies).strip() if replies else ""
        hist_full_text = full_text if history_text_override is None else str(history_text_override or "")
        reply_conv_id = extract_conv_short_id(hist_full_text) if hist_full_text else ""
        ok_reply = True
        reply_status_card = "成功"
        detail_reply = f"已执行卡片操作：{replace_label or cmd_text}"
        send_errcode = 0
        replay_any_priv = False
        text_res: dict[str, Any] = {}
        persist_chunks: list[str] = []
        persist_states: list[str] = []
        persist_indices: list[int] = []
        persist_total = 0
        persist_confirmed = 0
        if replay_plan:
            replay_any_priv = bool(cur_cfg.get("privacy_mode", False)) or any(
                is_undelivered_item_private(it, cur_cfg)
                for it in replay_plan
                if isinstance(it, dict)
            )
            ok_reply, reply_status_card, detail_reply, _c_ok, _c_unc, _c_fail = (
                await self._execute_undelivered_replay_plan(
                    chatid,
                    scope_key,
                    replay_plan,
                    batch_id=replay_batch_id,
                )
            )
            if not ok_reply:
                try:
                    await self._async_send_proactive(f"⚠️ {detail_reply}", chatid_override=chatid)
                except Exception:
                    pass
        elif next_card is not None and next_card_only:
            card_ok, card_detail, card_errcode = await self._async_send_template_card_detailed(
                next_card,
                chatid_override=chatid,
            )
            if card_ok:
                ok_reply = True
                reply_status_card = "成功"
                detail_reply = card_detail
            elif _is_unconfirmed_detail_text(card_detail):
                # Pure card already written to wire; preserve unconfirmed state without duplicating text!
                ok_reply = False
                reply_status_card = "未确认"
                detail_reply = card_detail
            else:
                send_errcode = card_errcode
                self._emit_log(f"卡片后续交互卡片发送失败，自动回退文本发送: {card_detail}")
                if full_text:
                    text_res = await self._async_send_proactive_detailed(
                        full_text,
                        chatid_override=chatid,
                        conv_id=reply_conv_id,
                    )
                    ok_reply = bool(text_res.get("ok"))
                    detail_reply = str(text_res.get("detail") or card_detail)
                    res_st = str(text_res.get("status") or "").strip()
                    if ok_reply:
                        reply_status_card = "成功"
                    elif res_st in ("未确认", "部分成功"):
                        reply_status_card = res_st
                    elif _is_unconfirmed_detail_text(detail_reply):
                        reply_status_card = "未确认"
                    else:
                        reply_status_card = "失败"
                    if not ok_reply and int(text_res.get("errcode") or 0):
                        send_errcode = int(text_res.get("errcode") or 0)
                else:
                    ok_reply, detail_reply = False, card_detail
                    reply_status_card = "失败"
        else:
            if full_text:
                text_res = await self._async_send_proactive_detailed(
                    full_text,
                    chatid_override=chatid,
                    conv_id=reply_conv_id,
                )
                ok_reply = bool(text_res.get("ok"))
                detail_reply = str(text_res.get("detail") or detail_reply)
                res_st = str(text_res.get("status") or "").strip()
                if ok_reply:
                    reply_status_card = "成功"
                elif res_st in ("未确认", "部分成功"):
                    reply_status_card = res_st
                elif _is_unconfirmed_detail_text(detail_reply):
                    reply_status_card = "未确认"
                else:
                    reply_status_card = "失败"
                if not ok_reply:
                    send_errcode = int(text_res.get("errcode") or 0)
            if next_card is not None and ok_reply:
                card_ok, card_detail, card_errcode_follow = await self._async_send_template_card_detailed(
                    next_card,
                    chatid_override=chatid,
                )
                if not card_ok:
                    self._emit_log(f"卡片后续交互卡片发送失败: {card_detail}")
                    if _is_unconfirmed_detail_text(card_detail):
                        ok_reply = False
                        reply_status_card = "未确认"
                        detail_reply = card_detail
                    elif card_errcode_follow == WECOM_ERR_PROACTIVE_LIMIT:
                        if response_url:
                            await self._async_send_via_response_url(response_url, template_card=next_card)
                        elif not self._is_chat_activated(chatid):
                            self._notify_activation_needed(chatid, cur_bot_id)

        # Build normalized per-chunk view from `text_res` for both 846607 unsent-only retry and undelivered persistence
        raw_all_c = list(text_res.get("all_chunks") or []) if isinstance(text_res, dict) else []
        raw_c_states = (
            [str(s or "").strip().lower() for s in (text_res.get("chunk_states") or [])]
            if isinstance(text_res, dict)
            else []
        )
        if raw_all_c and len(raw_c_states) == len(raw_all_c):
            all_c = raw_all_c
            c_states = raw_c_states
        elif isinstance(text_res, dict) and text_res.get("remaining_chunks"):
            all_c = [str(c) for c in (text_res.get("remaining_chunks") or []) if str(c or "").strip()]
            c_states = ["unsent"] * len(all_c)
        elif full_text:
            all_c = split_proactive_chunks(full_text, max_bytes=3400, conv_id=reply_conv_id)
            c_states = ["unsent"] * len(all_c)
        else:
            all_c = []
            c_states = []

        # Issue 8A: On 846607, retry ONLY "unsent" chunks via response_url (<=3900B, ZERO truncation),
        # NEVER resending "confirmed" or "unconfirmed" chunks and NEVER marking truncated replies as "成功"!
        if (not ok_reply) and send_errcode == WECOM_ERR_PROACTIVE_LIMIT:
            is_act_now = self._is_chat_activated(chatid)
            if response_url:
                if is_act_now:
                    tip_suffix = (
                        "\n\n> 💡 企微限制(846607)：当前会话触发企微频控（单会话上限 30条/分钟、1000条/小时），"
                        "本次已通过回调通道送达，请稍候再试。"
                    )
                else:
                    tip_suffix = (
                        "\n\n> 💡 企微限制(846607)：本机器人尚未激活主动推送或触发频控，本次已通过回调通道送达；"
                        "请直接发一句「状态」即可永久激活主动推送与完整回复。"
                    )
                if full_text:
                    unsent_pairs = [
                        (i + 1, c)
                        for i, (c, s) in enumerate(zip(all_c, c_states))
                        if s == "unsent"
                    ]
                    unconf_pairs = [
                        (i + 1, c)
                        for i, (c, s) in enumerate(zip(all_c, c_states))
                        if s == "unconfirmed"
                    ]
                    confirmed_n = sum(1 for s in c_states if s == "confirmed")
                    total_n = len(all_c)
                    if unsent_pairs:
                        unsent_list = [c for _, c in unsent_pairs]
                        ru_payload, still_unsent, carried_n = _split_chunks_for_response_url(
                            unsent_list,
                            tip_suffix=tip_suffix,
                            max_bytes=3900,
                            conv_id=reply_conv_id,
                        )
                        ru_ok, ru_detail = await self._async_send_via_response_url(
                            response_url,
                            text=ru_payload,
                        )
                        if ru_ok:
                            confirmed_n += carried_n
                            if (not still_unsent) and (not unconf_pairs):
                                ok_reply = True
                                reply_status_card = "成功"
                                detail_reply = (
                                    f"{ru_detail}（原主动推送触发企微频控 846607）"
                                    if is_act_now
                                    else f"{ru_detail}（原主动推送命中 846607，已提示先发「状态」激活）"
                                )
                                self._emit_log(
                                    f"卡片回复命中 846607，已自动通过 response_url 送达全部未发分段 ({userid} -> {chatid})"
                                )
                            else:
                                ok_reply = False
                                reply_status_card = "部分成功" if (confirmed_n > 0 or carried_n == 0) else "未确认"
                                rem_total_n = len(still_unsent) + len(unconf_pairs)
                                detail_reply = (
                                    f"已确认 {confirmed_n}/{max(1, total_n)} 段，"
                                    f"剩余 {rem_total_n} 段已暂存待补发"
                                )
                                # Build exact remaining chunks + states + 1-based original indices for persistence
                                rem_entries: list[tuple[int, str, str]] = [
                                    (orig_idx, txt_u, "unconfirmed") for orig_idx, txt_u in unconf_pairs
                                ]
                                if carried_n > 0:
                                    for orig_idx, txt_s in unsent_pairs[carried_n:]:
                                        rem_entries.append((orig_idx, txt_s, "unsent"))
                                else:
                                    base_idx = unsent_pairs[0][0]
                                    extra_whole = len(unsent_pairs) - 1
                                    split_tail_cnt = max(0, len(still_unsent) - extra_whole)
                                    for s_i in range(split_tail_cnt):
                                        rem_entries.append((base_idx, still_unsent[s_i], "unsent"))
                                    for orig_idx, txt_s in unsent_pairs[1:]:
                                        rem_entries.append((orig_idx, txt_s, "unsent"))
                                rem_entries.sort(key=lambda tup: tup[0])
                                persist_indices = [e[0] for e in rem_entries]
                                persist_chunks = [e[1] for e in rem_entries]
                                persist_states = [e[2] for e in rem_entries]
                                persist_total = max(total_n, confirmed_n + len(persist_chunks))
                                persist_confirmed = confirmed_n
                                self._emit_log(
                                    f"卡片回复命中 846607，response_url 已送达前段，剩余 {len(persist_chunks)} 段已转暂存 ({userid} -> {chatid})"
                                )
                        else:
                            self._emit_log(f"卡片回复命中 846607，response_url 回退也失败: {ru_detail}")
                    else:
                        self._emit_log(
                            f"卡片回复命中 846607，无未发分段可重发（未确认 {len(unconf_pairs)} 段保持原态待核对）"
                        )
                elif next_card is not None:
                    ru_ok, ru_detail = await self._async_send_via_response_url(
                        response_url,
                        template_card=next_card,
                    )
                    if ru_ok:
                        ok_reply = True
                        reply_status_card = "成功"
                        detail_reply = (
                            f"{ru_detail}（原主动推送触发企微频控 846607）"
                            if is_act_now
                            else f"{ru_detail}（原主动推送命中 846607，已提示先发「状态」激活）"
                        )
                        self._emit_log(f"卡片回复命中 846607，已自动通过 response_url 送达 ({userid} -> {chatid})")
                    else:
                        self._emit_log(f"卡片回复命中 846607，response_url 回退也失败: {ru_detail}")

            if not ok_reply:
                if (
                    cmd_text == "提任务"
                    or cmd_text.startswith("/proj_task ")
                    or cmd_text.startswith("/mtask_apply ")
                ):
                    cancel_pt = getattr(self.controller, "cancel_pending_project_task", None)
                    if callable(cancel_pt):
                        try:
                            await asyncio.to_thread(
                                self._call_with_optional_kwargs,
                                cancel_pt,
                                scope_key,
                                sender_userid=userid,
                            )
                        except Exception:
                            pass
                if not is_act_now:
                    self._notify_activation_needed(chatid, cur_bot_id)

        # Issue 8A/8B: Persist remaining non-confirmed chunks for any failed/partial non-replay card command
        if (not replay_plan) and (not ok_reply):
            if not persist_chunks and all_c:
                for pos_1, (ch_i, st_i) in enumerate(zip(all_c, c_states), 1):
                    if st_i in ("unconfirmed", "unsent"):
                        persist_indices.append(pos_1)
                        persist_chunks.append(ch_i)
                        persist_states.append(st_i)
                persist_total = len(all_c)
                persist_confirmed = sum(1 for s in c_states if s == "confirmed")
            if persist_chunks:
                priv_u = bool(cur_cfg.get("privacy_mode", False))
                has_unconf_u = any(s == "unconfirmed" for s in persist_states)
                deliv_st_u = "unconfirmed" if has_unconf_u else "unsent"
                safe_reason_u = sanitize_undelivered_reason(detail_reply, privacy_mode=priv_u) or (
                    "暂存待补发" if priv_u else "卡片回复未全部送达"
                )
                try:
                    add_wecom_undelivered(
                        {
                            "source_kind": "card_reply",
                            "event_name": "WeComCardAction",
                            "workspace": "" if priv_u else "企业微信卡片",
                            "summary": "隐私模式已隐藏" if priv_u else (replace_label or cmd_text)[:60],
                            "reason": safe_reason_u,
                            "text": "" if priv_u else "\n\n".join(persist_chunks),
                            "message": "" if priv_u else "\n\n".join(persist_chunks),
                            "chunks": [] if priv_u else list(persist_chunks),
                            "chunk_states": [] if priv_u else list(persist_states),
                            "chunk_indices": [] if priv_u else list(persist_indices),
                            "total_chunks": persist_total or len(persist_chunks),
                            "confirmed_chunks": persist_confirmed,
                            "delivery_state": deliv_st_u,
                            "target_chatid": chatid,
                            "bot_id": cur_bot_id,
                            "conversation_id": "" if priv_u else reply_conv_id,
                            "privacy_mode": priv_u,
                            "privacy_masked": priv_u,
                        }
                    )
                except Exception as exc_u:
                    self._emit_log(f"暂存卡片未送达分段失败: {exc_u}")

        if not ok_reply:
            self._emit_log(f"卡片点击回复发送失败 ({userid} -> {chatid}, key={event_key}): {detail_reply}")

        if replay_plan and replay_any_priv:
            safe_det = sanitize_undelivered_reason(detail_reply, privacy_mode=True) or (
                "已补发断线暂存通知" if ok_reply else "断线暂存补发未全部完成"
            )
            add_history_entry(
                {
                    "event_name": "WeComCardAction",
                    "status": reply_status_card,
                    "channel": "企业微信长连接",
                    "workspace": "",
                    "summary": "隐私模式已隐藏",
                    "detail": safe_det,
                    "title": "企业微信卡片操作",
                    "message": f"补发结果：{safe_det}",
                    "resend_message": "",
                    "target_chatid": chatid,
                    "source_chatid": chatid,
                    "sender_userid": userid,
                    "bot_id": cur_bot_id,
                    "conversation_id": "",
                    "pending_retry": False,
                }
            )
            return

        priv_card = bool(cur_cfg.get("privacy_mode", False))
        if priv_card:
            safe_det_c = sanitize_undelivered_reason(detail_reply, privacy_mode=True) or (
                "卡片操作已完成" if ok_reply else "卡片操作未全部完成"
            )
            add_history_entry(
                {
                    "event_name": "WeComCardAction",
                    "status": reply_status_card,
                    "channel": "企业微信长连接",
                    "workspace": "隐私保护",
                    "summary": "[隐私模式] 卡片操作",
                    "detail": safe_det_c,
                    "title": "企业微信卡片操作",
                    "message": "隐私模式已隐藏卡片操作与回复内容。",
                    "resend_message": "",
                    "target_chatid": chatid,
                    "source_chatid": chatid,
                    "sender_userid": userid,
                    "bot_id": cur_bot_id,
                    "conversation_id": "",
                    "pending_retry": False,
                }
            )
            return

        add_history_entry(
            {
                "event_name": "WeComCardAction",
                "status": reply_status_card,
                "channel": "企业微信长连接",
                "workspace": "企业微信卡片",
                "summary": (replace_label or cmd_text)[:60],
                "detail": detail_reply,
                "title": "企业微信卡片操作",
                "message": f"卡片动作：{event_key} → {cmd_text}\n\n回复内容：\n{hist_full_text}",
                "resend_message": hist_full_text,
                "target_chatid": chatid,
                "source_chatid": chatid,
                "sender_userid": userid,
                "bot_id": cur_bot_id,
                "conversation_id": reply_conv_id,
                "pending_retry": False,
            }
        )

    async def _execute_card_command(
        self,
        *,
        cmd_text: str,
        replace_label: str,
        event_key: str,
        userid: str,
        chatid: str,
        cur_cfg: dict[str, Any],
        cur_bot_id: str,
        scope_key: str,
        response_url: str,
        chattype: str = "",
    ) -> None:
        self._emit_log(
            f"收到企业微信卡片点击 ({userid} -> {chatid}, key={event_key}, cmd={cmd_text or '(noop)'}, resp_url={'有' if response_url else '无'})"
        )
        if not cmd_text:
            return
        replies, next_card, next_card_only, replay_batch_id, replay_plan = await self._run_card_command_core(
            cmd_text=cmd_text,
            replace_label=replace_label,
            event_key=event_key,
            userid=userid,
            chatid=chatid,
            cur_cfg=cur_cfg,
            cur_bot_id=cur_bot_id,
            scope_key=scope_key,
            chattype=chattype,
        )
        await self._deliver_card_command_result(
            cmd_text=cmd_text,
            replace_label=replace_label,
            event_key=event_key,
            userid=userid,
            chatid=chatid,
            cur_cfg=cur_cfg,
            cur_bot_id=cur_bot_id,
            scope_key=scope_key,
            response_url=response_url,
            replies=replies,
            next_card=next_card,
            next_card_only=next_card_only,
            replay_batch_id=replay_batch_id,
            replay_plan=replay_plan,
        )

    def _commit_dispatched_media_batches(
        self,
        *,
        media_key: str,
        scope_key: str,
        userid: str,
        fallback_gen: int = 0,
        fallback_seq: int = 0,
        allow_fallback: bool = False,
    ) -> list[int]:
        """Mark ONLY genuinely dispatched media batch generations as consumed after task submission."""
        m_burst_lock, _m_seq, _m_inf, m_consumed_map, _m_wait, _m_cancel = self._get_media_burst_state()
        g_active, _g_closed, _g_cancelled, _g_inf, g_consumed, _g_pend = self._get_media_gen_state()

        consume_fn = getattr(self.controller, "consume_dispatched_media_batches", None)
        dispatched_gens: list[int] = []
        if callable(consume_fn):
            try:
                raw_batches = self._call_with_optional_kwargs(
                    consume_fn,
                    scope_key,
                    sender_userid=userid,
                )
            except TypeError:
                try:
                    raw_batches = consume_fn(scope_key, userid)
                except Exception:
                    raw_batches = []
            except Exception:
                raw_batches = []
            prefix = f"{media_key}#"
            for bid in (raw_batches or ()):
                s_bid = str(bid or "").strip()
                if s_bid.startswith(prefix):
                    try:
                        g_num = int(s_bid[len(prefix):])
                        if g_num > 0:
                            dispatched_gens.append(g_num)
                    except (TypeError, ValueError):
                        pass
        elif allow_fallback and fallback_gen > 0:
            # Backward-compatibility fallback when controller does not expose consume_dispatched_media_batches yet
            staged_map = getattr(self.controller, "_staged_inbound_media", None)
            still_staged = False
            if isinstance(staged_map, dict):
                still_staged = bool(staged_map.get(media_key) or staged_map.get(scope_key))
            if not still_staged:
                dispatched_gens.append(fallback_gen)

        if dispatched_gens:
            with m_burst_lock:
                c_set = g_consumed.setdefault(media_key, set())
                for g_num in dispatched_gens:
                    if not self._is_media_gen_cancelled_unlocked(media_key, g_num):
                        c_set.add(g_num)
                        if g_active.get(media_key, 1) <= g_num:
                            g_active[media_key] = g_num + 1
                if len(c_set) > 64:
                    max_g = max(c_set)
                    g_consumed[media_key] = {g for g in c_set if g >= max_g - 32}
                if fallback_seq > 0 and fallback_seq > m_consumed_map.get(media_key, 0):
                    m_consumed_map[media_key] = fallback_seq
        return dispatched_gens

    async def _execute_media_wait_choice(
        self,
        *,
        choice: str,
        media_key: str,
        pending_entry: dict[str, Any],
        ws: aiohttp.ClientWebSocketResponse,
        req_id: str,
        stream_id: str,
        chatid: str,
        userid: str,
        chattype: str,
        cur_cfg: dict[str, Any],
        cur_bot_id: str,
        scope_key: str,
        response_url: str,
    ) -> None:
        """Handle 'wait' | 'text_only' | 'cancel' for a timed-out (>12s) inbound image download."""
        m_burst_lock, m_seq_map, m_inflight_map, _m_cons, m_waiting_map, _m_cancel = self._get_media_burst_state()
        g_active, _g_closed, _g_cancelled, g_inflight, _g_cons, g_wait_pending = self._get_media_gen_state()

        pending_gen = int(pending_entry.get("gen") or 0)
        pending_text = str(pending_entry.get("text") or "").strip()
        expected_bid = str(pending_entry.get("expected_batch_id") or f"{media_key}#{pending_gen}")
        eff_chattype = str(chattype or pending_entry.get("chattype") or "").strip()

        async def _send_reply_msg(msg_txt: str, card_obj: dict[str, Any] | None = None) -> None:
            if (not ws.closed) and req_id and stream_id:
                try:
                    await self._send_stream_reply(ws, req_id, stream_id, msg_txt, finish=True)
                except Exception:
                    await self._send_notice_with_response_fallback(
                        msg_txt,
                        chatid=chatid,
                        bot_id=cur_bot_id,
                        response_url=response_url,
                    )
            else:
                await self._send_notice_with_response_fallback(
                    msg_txt,
                    chatid=chatid,
                    bot_id=cur_bot_id,
                    response_url=response_url,
                )
            if isinstance(card_obj, dict) and card_obj and bool(cur_cfg.get("wecom_bot_interactive_cards", True)):
                await self._send_proactive_card_with_response_fallback(
                    card_obj,
                    chatid=chatid,
                    bot_id=cur_bot_id,
                    response_url=response_url,
                    context_label="慢下载等待选择卡片",
                )

        if choice == "cancel":
            with m_burst_lock:
                self._close_media_gen_unlocked(
                    media_key,
                    up_to_gen=pending_gen if pending_gen > 0 else None,
                    close_all_inflight=False,
                )
                g_wait_pending.pop(media_key, None)
            clear_fn = getattr(self.controller, "clear_staged_inbound_media", None)
            if callable(clear_fn):
                try:
                    await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        clear_fn,
                        chat_key=scope_key,
                        sender_userid=userid,
                        batch_id=expected_bid,
                    )
                except Exception as exc:
                    self._emit_log(f"取消慢下载清理暂存附件异常: {exc}")
            await _send_reply_msg("🚫 已取消本次图片与说明的提交，迟到的图片也不会并入后续任务。")
            return

        if choice == "text_only":
            with m_burst_lock:
                self._close_media_gen_unlocked(
                    media_key,
                    up_to_gen=pending_gen if pending_gen > 0 else None,
                    close_all_inflight=False,
                )
                g_wait_pending.pop(media_key, None)
            clear_fn = getattr(self.controller, "clear_staged_inbound_media", None)
            if callable(clear_fn):
                try:
                    await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        clear_fn,
                        chat_key=scope_key,
                        sender_userid=userid,
                        batch_id=expected_bid,
                    )
                except Exception as exc:
                    self._emit_log(f"只发文字清理超时批次暂存附件异常: {exc}")
            loop = asyncio.get_running_loop()

            def _file_cb_to(file_path: str) -> tuple[bool, str]:
                fut = asyncio.run_coroutine_threadsafe(
                    self._async_send_file(file_path, chatid_override=chatid, media_type="auto"),
                    loop,
                )
                try:
                    return fut.result(timeout=120)
                except Exception as exc:
                    fut.cancel()
                    return False, f"上传或发送文件超时/失败：{exc}"

            async with self._get_chat_lock(scope_key):
                try:
                    to_replies = await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        self.controller.handle_incoming_text,
                        pending_text,
                        None,
                        _file_cb_to,
                        chatid,
                        userid,
                        cur_bot_id,
                        chattype=eff_chattype,
                        consume_staged_media=False,
                    )
                except Exception as exc:
                    to_replies = [f"❌ 处理说明指令时发生异常：{exc}"]
                to_card, _ = self._drain_reply_card(scope_key, cur_cfg)
            full_to = "\n\n".join(to_replies).strip() if to_replies else "📥 已按「只发文字」提交。"
            await _send_reply_msg(full_to, to_card)
            return

        # choice == "wait"
        raw_ext = getattr(self, "_MEDIA_WAIT_EXTEND_SEC", None)
        base_to = max(0.05, float(getattr(self, "_MEDIA_WAIT_TIMEOUT_SEC", 12.0)))
        ext_sec = max(0.05, float(raw_ext)) if raw_ext is not None else min(20.0, base_to)
        with m_burst_lock:
            m_waiting_map[media_key] = m_waiting_map.get(media_key, 0) + 1
            cur_seq_snap = m_seq_map.get(media_key, 0)
        wait_outcome = "completed"
        try:
            deadline = time.monotonic() + ext_sec
            while time.monotonic() < deadline:
                with m_burst_lock:
                    if self._is_media_gen_cancelled_unlocked(media_key, pending_gen):
                        wait_outcome = "cancelled"
                        break
                    if (
                        g_inflight.get((media_key, pending_gen), 0) <= 0
                        and m_inflight_map.get(media_key, 0) <= 0
                    ):
                        wait_outcome = "completed"
                        break
                await asyncio.sleep(0.03)
            if wait_outcome != "cancelled":
                with m_burst_lock:
                    if self._is_media_gen_cancelled_unlocked(media_key, pending_gen):
                        wait_outcome = "cancelled"
                    elif (
                        g_inflight.get((media_key, pending_gen), 0) > 0
                        or m_inflight_map.get(media_key, 0) > 0
                    ):
                        wait_outcome = "timed_out"

            if wait_outcome == "cancelled":
                with m_burst_lock:
                    g_wait_pending.pop(media_key, None)
                await _send_reply_msg("ℹ️ 暂存批次已取消，已停止等待。")
                return

            if wait_outcome == "timed_out":
                fresh_card = build_media_wait_timeout_card(
                    pending_gen,
                    privacy_mode=bool(cur_cfg.get("privacy_mode", False)),
                )
                updated_entry = dict(pending_entry)
                updated_entry["created_at"] = time.time()
                updated_entry["card_task_id"] = str(fresh_card.get("task_id") or "")
                with m_burst_lock:
                    g_wait_pending[media_key] = updated_entry
                await _send_reply_msg(
                    "⏳ 图片仍在下载中，请再次选择：回复或点击「继续等 / 只发文字 / 取消」。",
                    fresh_card,
                )
                return

            # Completed! Pop pending and dispatch caption with staged attachments
            with m_burst_lock:
                g_wait_pending.pop(media_key, None)
            loop = asyncio.get_running_loop()

            def _file_cb_w(file_path: str) -> tuple[bool, str]:
                fut = asyncio.run_coroutine_threadsafe(
                    self._async_send_file(file_path, chatid_override=chatid, media_type="auto"),
                    loop,
                )
                try:
                    return fut.result(timeout=120)
                except Exception as exc:
                    fut.cancel()
                    return False, f"上传或发送文件超时/失败：{exc}"

            async with self._get_chat_lock(scope_key):
                try:
                    w_replies = await asyncio.to_thread(
                        self._call_with_optional_kwargs,
                        self.controller.handle_incoming_text,
                        pending_text,
                        None,
                        _file_cb_w,
                        chatid,
                        userid,
                        cur_bot_id,
                        chattype=eff_chattype,
                        consume_staged_media=True,
                        expected_media_batch_id=expected_bid,
                    )
                except Exception as exc:
                    w_replies = [f"❌ 处理说明指令时发生异常：{exc}"]
                w_ok = bool(w_replies) and not any(
                    str(r or "").lstrip().startswith("❌") for r in w_replies
                )
                self._commit_dispatched_media_batches(
                    media_key=media_key,
                    scope_key=scope_key,
                    userid=userid,
                    fallback_gen=pending_gen,
                    fallback_seq=cur_seq_snap,
                    allow_fallback=w_ok,
                )
                w_card, _ = self._drain_reply_card(scope_key, cur_cfg)
            full_w = "\n\n".join(w_replies).strip() if w_replies else "📥 已提交。"
            await _send_reply_msg(full_w, w_card)
        finally:
            with m_burst_lock:
                rem_w = max(0, m_waiting_map.get(media_key, 1) - 1)
                if rem_w == 0:
                    m_waiting_map.pop(media_key, None)
                else:
                    m_waiting_map[media_key] = rem_w

    async def _handle_msg_callback(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        data: dict[str, Any],
    ) -> None:
        req_id = str((data.get("headers") or {}).get("req_id") or "")
        body = data.get("body") or {}
        msgid = str(body.get("msgid") or req_id)
        if self._remember_seen(msgid):
            return

        userid = str((body.get("from") or {}).get("userid") or "").strip()
        chattype, chatid = self._resolve_callback_chat(body, userid)
        self._record_chat_type(chatid, chattype)

        try:
            self._on_activity(f"msg:{chattype}")
        except Exception:
            pass

        # Strictly verify sender identity & whitelist BEFORE extracting quotes, executing tasks, or mutating candidates!
        decision, auth_detail = self._authorize_message(userid, chatid, chattype)
        if decision == "deny":
            self._emit_log(f"已拦截未授权企业微信消息: {auth_detail}")
            return

        if decision == "pairing_only":
            pair_msg = (
                "🔐 当前处于「仅配对模式」（电脑端尚未配置安全白名单），已暂停远程执行与传文件。\n"
                f"• 你的 UserID：`{userid}`\n"
                f"• 当前会话目标 ({'群聊' if chattype == 'group' else '单聊'})：`{chatid}`\n"
                "👉 请在电脑端「推送助手 → 企业微信双向控制」核对上述身份后，点击「确认授权并绑定目标」完成配对。"
            )
            if (not ws.closed) and req_id:
                try:
                    await self._send_stream_reply(
                        ws,
                        req_id,
                        f"pair_{uuid.uuid4().hex[:10]}",
                        pair_msg,
                        finish=True,
                    )
                except Exception:
                    pass
            return

        # User sent an active message to this bot -> WeCom proactive push (aibot_send_msg) is now unlocked!
        self._mark_chat_activated(chatid)

        raw_msgtype = str(body.get("msgtype") or "unknown").strip()
        raw_quote = body.get("quote")
        if isinstance(raw_quote, dict):
            quote_diag = f"dict({str(raw_quote.get('msgtype') or '?').strip()})"
        elif "quote" not in body:
            quote_diag = "absent"
        elif raw_quote is None:
            quote_diag = "null"
        else:
            quote_diag = f"unexpected:{type(raw_quote).__name__}"
            self._emit_log(
                f"收到非预期格式的 quote 字段 ({type(raw_quote).__name__}): {str(raw_quote)[:120]}"
            )
        body_keys = ",".join(sorted(str(k) for k in body.keys()))

        if isinstance(raw_quote, dict):
            payload = await asyncio.to_thread(self._extract_inbound_payload, body)
        else:
            payload = self._extract_inbound_payload(body)
        text = str(payload.get("text") or "")
        unresolved_quote = bool(payload.get("unresolved_quote"))
        quoted_target_prefix = str(payload.get("quoted_target_prefix") or "").strip()
        quoted_multi_targets = list(payload.get("quoted_multi_targets") or [])
        quoted_req_id = str(payload.get("quoted_req_id") or "").strip()
        quoted_text = str(payload.get("quoted_text") or "")
        voice_text = str(payload.get("voice_text") or "")
        media_items = list(payload.get("media_items") or [])
        unsupported_msgtype = str(payload.get("unsupported_msgtype") or "")

        if unsupported_msgtype and not text and not media_items:
            self._emit_log(
                f"收到暂不支持的企业微信消息类型 ({userid} -> {chatid}, msgtype={raw_msgtype}, quote={quote_diag}, keys={body_keys})"
            )
            if (not ws.closed) and req_id:
                try:
                    await self._send_stream_reply(
                        ws,
                        req_id,
                        f"unsup_{uuid.uuid4().hex[:10]}",
                        (
                            f"ℹ️ 暂不支持处理 `{unsupported_msgtype}` 类型的消息。\n"
                            "目前支持直接发送：**文字**、**语音**（自动转文字）、**图片**、**文件**以及**图文混发**！"
                        ),
                        finish=True,
                    )
                except Exception:
                    pass
            return

        if not text and not media_items:
            self._emit_log(
                f"收到无文本内容的企业微信消息 ({userid} -> {chatid}, msgtype={raw_msgtype}, quote={quote_diag}, keys={body_keys})"
            )
            if raw_msgtype.lower() == "voice" and (not ws.closed) and req_id:
                try:
                    await self._send_stream_reply(
                        ws,
                        req_id,
                        f"empty_v_{uuid.uuid4().hex[:10]}",
                        "⚠️ 未能识别到语音中的文字内容，请重试或改用文字发送。",
                        finish=True,
                    )
                except Exception:
                    pass
            return

        cur_cfg = load_config()
        cur_bot_id = self.get_effective_bot_id(cur_cfg)
        scope_key = self._scope_chat_key(chatid, cur_cfg)
        rc_enabled = bool(cur_cfg.get("remote_control_enabled", True))
        response_url = str(body.get("response_url") or "").strip()
        gate_mgr_in = getattr(self, "gate_manager", None)
        has_priv_pending = False
        if gate_mgr_in is not None:
            priv_pend_fn = getattr(gate_mgr_in, "has_private_pending_for_chat", None)
            if callable(priv_pend_fn):
                try:
                    has_priv_pending = bool(priv_pend_fn(chatid, bot_id=cur_bot_id))
                except Exception:
                    has_priv_pending = False
        is_priv_in = bool(cur_cfg.get("privacy_mode", False)) or has_priv_pending
        if is_priv_in:
            if voice_text:
                log_preview = "[隐私模式已隐藏语音内容]"
            elif text:
                log_preview = "[隐私模式已隐藏文本内容]"
            else:
                log_preview = f"[{len(media_items)}个隐私附件]"
        else:
            log_preview = text[:90] if text else f"[{len(media_items)}个附件]"
        self._emit_log(
            f"收到企业微信指令 ({userid} -> {chatid}, msgtype={raw_msgtype}, quote={quote_diag}, keys={body_keys}): {log_preview}"
        )

        bp_msg = self.get_live_bound_project(cur_cfg) if not self.is_primary else None
        pending_post_activation_welcome = (
            (not self.is_primary)
            and bool(bp_msg)
            and bool(text or voice_text)
            and self._consume_pending_post_activation_welcome(userid, chatid)
        )

        # Issue 11B: Zero-side-effect project bot first activation.
        # Pure activation triggers ("激活", "1".."9", etc.) NEVER touch gate or controller;
        # read-only status ("状态" / "/status") bypasses pending gate questions before querying status.
        skip_gate_for_activation = False
        if (
            pending_post_activation_welcome
            and (not media_items)
            and (not quoted_target_prefix)
            and (not quoted_req_id)
        ):
            norm_act = re.sub(r"\s+", "", str(text or voice_text or "")).strip().lower()
            if norm_act in {"激活", "激活机器人", "激活助手", "启用", "1", "2", "3", "4", "5", "6", "7", "8", "9"}:
                act_reply = (
                    "✅ 专属助手已激活！本次激活未触发任何答题或任务操作，下方为你展示快捷操作面板。"
                )
                if (not ws.closed) and req_id:
                    try:
                        await self._send_stream_reply(
                            ws,
                            req_id,
                            f"act_{uuid.uuid4().hex[:10]}",
                            act_reply,
                            finish=True,
                        )
                    except Exception as exc:
                        self._emit_log(f"发送激活确认流式消息失败: {exc}")
                        await self._async_send_proactive(act_reply, chatid_override=chatid)
                else:
                    await self._async_send_proactive(act_reply, chatid_override=chatid)
                await self._maybe_send_post_activation_welcome(
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    bp=bp_msg,
                    already_has_welcome_card=False,
                )
                return
            if norm_act in {"状态", "/status", "status"}:
                skip_gate_for_activation = True

        if quoted_multi_targets:
            start_multi_fn = getattr(self.controller, "start_quoted_multi_target_confirm", None)
            if callable(start_multi_fn):
                if not rc_enabled:
                    paused_mq = (
                        "⏸️ 电脑端已暂停远程控制，当前无法执行需要目标确认的任务或接收附件。\n"
                        "如需恢复远程操控，请在电脑端推送助手顶部点击「恢复远控」。"
                    )
                    if (not ws.closed) and req_id:
                        try:
                            await self._send_stream_reply(
                                ws, req_id, f"mqp_{uuid.uuid4().hex[:10]}", paused_mq, finish=True
                            )
                        except Exception:
                            pass
                    return
                if media_items and not cur_cfg.get("wecom_bot_accept_inbound_media", True):
                    disabled_mq = (
                        "⏸️ 电脑端已关闭「接收企业微信图片/文件附件」功能。\n"
                        "如需向 Antigravity 发送图片或文件，请在电脑端开启该选项后重试。"
                    )
                    if (not ws.closed) and req_id:
                        try:
                            await self._send_stream_reply(
                                ws, req_id, f"mqd_{uuid.uuid4().hex[:10]}", disabled_mq, finish=True
                            )
                        except Exception:
                            pass
                    return
                mq_saved_files: list[dict[str, Any]] = []
                mq_media_errors: list[str] = []
                if media_items:
                    mq_saved_files, mq_media_errors = await self._download_inbound_media_items(media_items)
                    if mq_saved_files:
                        try:
                            await asyncio.to_thread(
                                lambda: self._call_with_optional_kwargs(
                                    self.controller.stage_inbound_media,
                                    mq_saved_files,
                                    chat_key=scope_key,
                                    silent=True,
                                    quoted_prefix="",
                                    sender_userid=userid,
                                    failed_count=len(mq_media_errors),
                                )
                            )
                        except Exception as exc:
                            self._emit_log(f"多目标引用暂存附件异常: {exc}")
                    elif not text:
                        err_lines = "\n".join(f"• {e}" for e in mq_media_errors) or "• 未知下载或解密错误"
                        fail_mq = f"❌ 附件下载或解密失败：\n{err_lines}"
                        if (not ws.closed) and req_id:
                            try:
                                await self._send_stream_reply(
                                    ws, req_id, f"mqf_{uuid.uuid4().hex[:10]}", fail_mq, finish=True
                                )
                            except Exception:
                                pass
                        return
                mq_replies: list[str] = []
                mq_card: dict[str, Any] | None = None
                mq_card_only = False
                async with self._get_chat_lock(scope_key):
                    try:
                        mq_replies = await asyncio.to_thread(
                            start_multi_fn,
                            prompt=text,
                            targets=quoted_multi_targets,
                            chat_key=scope_key,
                            bot_id=cur_bot_id,
                            sender_userid=userid,
                            has_media=bool(mq_saved_files),
                        )
                    except Exception as exc:
                        self._emit_log(f"发起多会话引用目标确认异常: {exc}")
                        mq_replies = []
                    mq_card, mq_card_only = self._drain_reply_card(scope_key, cur_cfg)
                if mq_replies:
                    mq_text = "\n\n".join(mq_replies).strip()
                    if mq_media_errors:
                        mq_text += "\n\n⚠️ 部分附件未能下载：" + "；".join(mq_media_errors)
                        mq_card_only = False
                    if (not ws.closed) and req_id:
                        try:
                            if mq_card is not None and mq_card_only:
                                c_ack = await self._send_card_reply(ws, req_id, mq_card, wait_ack=True, timeout=4.0)
                                if isinstance(c_ack, dict) and c_ack.get("errcode", 0) != 0:
                                    await self._send_stream_reply(
                                        ws,
                                        req_id,
                                        f"mq_{uuid.uuid4().hex[:10]}",
                                        mq_text,
                                        finish=True,
                                        template_card=mq_card,
                                    )
                            else:
                                await self._send_stream_reply(
                                    ws,
                                    req_id,
                                    f"mq_{uuid.uuid4().hex[:10]}",
                                    mq_text,
                                    finish=True,
                                    template_card=mq_card,
                                )
                        except Exception as exc:
                            self._emit_log(f"发送多会话引用目标确认失败: {exc}")
                    else:
                        await self._async_send_proactive(mq_text, chatid_override=chatid)
                        if mq_card is not None:
                            await self._async_send_template_card(mq_card, chatid_override=chatid)
                    if pending_post_activation_welcome:
                        await self._maybe_send_post_activation_welcome(
                            chatid=chatid,
                            cur_cfg=cur_cfg,
                            bp=bp_msg,
                            already_has_welcome_card=False,
                        )
                    return

        if unresolved_quote:
            # Only bypass unresolved_quote if the message safely handles an active gate request in this chat!
            if (
                text
                and (not media_items)
                and (not skip_gate_for_activation)
                and gate_mgr_in is not None
                and gate_mgr_in.has_pending_for_chat(chatid, bot_id=cur_bot_id)
            ):
                q_gate_meta: dict[str, Any] = {}
                try:
                    q_handled, q_reply = await asyncio.to_thread(
                        lambda: self._call_with_optional_kwargs(
                            gate_mgr_in.try_handle_inbound_text,
                            chatid,
                            text,
                            responder_userid=userid,
                            is_voice=bool(voice_text),
                            quoted_prefix="",
                            quoted_req_id=quoted_req_id,
                            quoted_text=quoted_text,
                            unresolved_quote=True,
                            rc_enabled=rc_enabled,
                            bot_id=cur_bot_id,
                            commit_reveal=False,
                            chat_type=chattype,
                            out_meta=q_gate_meta,
                        )
                    )
                except Exception:
                    q_handled, q_reply = False, ""
                if q_handled:
                    if str(q_gate_meta.get("reveal_delivery") or "").strip().lower() == "dm":
                        q_reply = await self._deliver_dm_ask_reveal(
                            gate_mgr_in,
                            q_gate_meta,
                            userid=userid,
                            cur_cfg=cur_cfg,
                            cur_bot_id=cur_bot_id,
                        )
                    suppress_voice_q = bool(cur_cfg.get("privacy_mode", False)) or bool(
                        q_gate_meta.get("is_private_gate")
                    )
                    if voice_text and q_reply and not suppress_voice_q:
                        vp = voice_text.replace("\n", " ").strip()[:60]
                        q_reply = f"🎤 语音识别：{vp}\n\n{q_reply}"
                    q_delivered = False
                    if q_reply:
                        if (not ws.closed) and req_id:
                            try:
                                q_ack = await self._send_stream_reply(
                                    ws,
                                    req_id,
                                    f"gq_{uuid.uuid4().hex[:10]}",
                                    q_reply,
                                    finish=True,
                                    wait_ack=True,
                                    timeout=4.0,
                                )
                                if isinstance(q_ack, dict) and q_ack.get("errcode", 0) != 0:
                                    q_delivered = False
                                else:
                                    q_delivered = True
                            except Exception:
                                q_delivered = False
                        if not q_delivered:
                            try:
                                ok_qfb, _det_qfb = await self._async_send_proactive(
                                    q_reply, chatid_override=chatid
                                )
                                q_delivered = bool(ok_qfb)
                            except Exception:
                                q_delivered = False
                    reveal_rid_q = str(q_gate_meta.get("reveal_req_id") or "").strip()
                    if reveal_rid_q and q_delivered:
                        mark_rev_fn_q = getattr(gate_mgr_in, "mark_ask_revealed", None)
                        if callable(mark_rev_fn_q):
                            try:
                                mark_rev_fn_q(reveal_rid_q)
                            except Exception:
                                pass
                    q_reply_card = q_gate_meta.get("reply_card")
                    if (
                        isinstance(q_reply_card, dict)
                        and q_reply_card
                        and bool(cur_cfg.get("wecom_bot_interactive_cards", True))
                    ):
                        self._stash_approval_orig_card(
                            q_reply_card,
                            gate_mgr=gate_mgr_in,
                            req_id=str(q_gate_meta.get("gate_req_id") or ""),
                            chatid=chatid,
                            bot_id=cur_bot_id,
                        )
                        await self._send_proactive_card_with_response_fallback(
                            q_reply_card,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            context_label="审批二次确认卡片",
                        )
                    if pending_post_activation_welcome:
                        await self._maybe_send_post_activation_welcome(
                            chatid=chatid,
                            cur_cfg=cur_cfg,
                            bp=bp_msg,
                            already_has_welcome_card=False,
                        )
                    return
            warn_reply = (
                "⚠️ 未能从你引用的消息中唯一定位原对话，为防止发错对话已暂停执行。\n"
                "👉 请长按引用带有 `(#会话短码)` 的消息段（长消息每段均已标注），或先发「项目」/「列表」选择目标对话后再发送指令。"
            )
            if (not ws.closed) and req_id:
                try:
                    await self._send_stream_reply(
                        ws,
                        req_id,
                        f"uq_{uuid.uuid4().hex[:10]}",
                        warn_reply,
                        finish=True,
                    )
                except Exception:
                    pass
            if pending_post_activation_welcome:
                await self._maybe_send_post_activation_welcome(
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    bp=bp_msg,
                    already_has_welcome_card=False,
                )
            return

        stream_id = f"st_{uuid.uuid4().hex[:12]}"
        pre_fb_id = (
            f"fb_{uuid.uuid4().hex[:12]}"
            if bool(cur_cfg.get("wecom_bot_feedback_enabled", True))
            else ""
        )
        started_at = time.time()
        stream_state: dict[str, Any] = {
            "opened": False,
            "ai_ack_sent": False,
            "closed": False,
            "ack_text": "",
        }
        loop = asyncio.get_running_loop()

        def _ack_cb(ack_text: str) -> None:
            async def _send_initial_ack() -> None:
                if stream_state["closed"] or ws.closed:
                    return
                clean_ack = str(ack_text or "")
                is_non_ai_ack = (
                    ("正在上传并发送文件" in clean_ack)
                    or ("正在上传" in clean_ack)
                    or ("正在发送文件" in clean_ack)
                    or ("正在查询账户额度" in clean_ack)
                    or ("正在查询额度" in clean_ack)
                )
                first_fb_id = pre_fb_id if ((not stream_state["opened"]) and (not is_non_ai_ack)) else ""
                await self._send_stream_reply(
                    ws,
                    req_id,
                    stream_id,
                    ack_text,
                    finish=False,
                    feedback_id=first_fb_id,
                )
                stream_state["ack_text"] = clean_ack
                stream_state["opened"] = True
                if not is_non_ai_ack:
                    stream_state["ai_ack_sent"] = True

            fut = asyncio.run_coroutine_threadsafe(_send_initial_ack(), loop)
            try:
                fut.result(timeout=5)
                self._emit_log("已通过企业微信流式秒回「收到」")
            except Exception as exc:
                fut.cancel()
                self._emit_log(f"企业微信秒回「收到」失败: {exc}")

        def _file_cb(file_path: str) -> tuple[bool, str]:
            fut = asyncio.run_coroutine_threadsafe(
                self._async_send_file(file_path, chatid_override=chatid, media_type="auto"),
                loop,
            )
            try:
                return fut.result(timeout=120)
            except Exception as exc:
                fut.cancel()
                return False, f"上传或发送文件超时/失败：{exc}"

        saved_files: list[dict[str, Any]] = []
        media_errors: list[str] = []
        replies: list[str] = []
        suppress_reply_card = False
        media_key = (
            f"{scope_key}::u:{userid.lower()}"
            if (chattype == "group" and userid and chatid.lower() != userid.lower())
            else scope_key
        )
        (
            m_burst_lock,
            m_seq_map,
            m_inflight_map,
            m_consumed_map,
            m_waiting_map,
            m_cancel_map,
        ) = self._get_media_burst_state()
        (
            g_active_map,
            g_closed_map,
            g_cancelled_map,
            g_inflight_map,
            g_consumed_map,
            g_wait_pending_map,
        ) = self._get_media_gen_state()
        mixed_media_gen = 0

        if media_items:
            if not cur_cfg.get("remote_control_enabled", True):
                paused_msg = (
                    "⏸️ 电脑端已暂停远程控制，当前已暂停接收与处理图片/文件附件。\n"
                    "如需恢复远程操控或传文件，请在电脑端推送助手顶部点击「恢复远控」。"
                )
                if (not ws.closed) and req_id:
                    try:
                        await self._send_stream_reply(ws, req_id, stream_id, paused_msg, finish=True)
                    except Exception:
                        pass
                return

            if not cur_cfg.get("wecom_bot_accept_inbound_media", True):
                disabled_msg = (
                    "⏸️ 电脑端已关闭「接收企业微信图片/文件附件」功能。\n"
                    "如需向 Antigravity 发送图片或文件，请在电脑端开启该选项后重试。"
                )
                if (not ws.closed) and req_id:
                    try:
                        await self._send_stream_reply(ws, req_id, stream_id, disabled_msg, finish=True)
                    except Exception:
                        pass
                return

            inbound_mode = str(cur_cfg.get("inbound_media_mode") or "stage").strip().lower()
            use_direct_save = (not text) and (not quoted_target_prefix) and (inbound_mode == "save_only")
            download_target_dir: Path | None = None
            if use_direct_save:
                cand_dir = resolve_inbound_save_dir(cur_cfg)
                ok_safe, safe_path = is_safe_inbound_save_dir(cand_dir)
                if ok_safe:
                    download_target_dir = Path(safe_path)
                else:
                    self._emit_log(f"手机直存目录安全校验未通过({safe_path})，回退至默认收件箱目录")
                    use_direct_save = False

            my_burst_seq = 0
            my_gen = 0
            with m_burst_lock:
                cur_g = int(g_active_map.get(media_key, 1))
                c_upto = int(g_closed_map.get(media_key, 0))
                c_set = g_cancelled_map.get(media_key, set())
                cons_set = g_consumed_map.get(media_key, set())
                while cur_g <= c_upto or cur_g in c_set or cur_g in cons_set:
                    cur_g += 1
                g_active_map[media_key] = cur_g
                my_gen = cur_g
                if not text:
                    my_burst_seq = m_seq_map.get(media_key, 0) + 1
                    m_seq_map[media_key] = my_burst_seq
                    m_inflight_map[media_key] = m_inflight_map.get(media_key, 0) + 1
                    g_inflight_map[(media_key, my_gen)] = g_inflight_map.get((media_key, my_gen), 0) + 1
                else:
                    mixed_media_gen = my_gen

            inflight_decremented = False
            media_batch_cancelled = False
            try:
                if (not ws.closed) and req_id:
                    stream_state["opened"] = True
                    stream_state["ack_text"] = "⏳ 收到附件，正在下载解密..."
                    try:
                        await self._send_stream_reply(
                            ws,
                            req_id,
                            stream_id,
                            "⏳ 收到附件，正在下载解密...",
                            finish=False,
                            feedback_id="",
                        )
                    except Exception as exc:
                        self._emit_log(f"企业微信附件流式回执失败: {exc}")

                if download_target_dir is not None:
                    saved_files, media_errors = await self._download_inbound_media_items(
                        media_items,
                        target_dir=download_target_dir,
                    )
                else:
                    saved_files, media_errors = await self._download_inbound_media_items(media_items)
                if not saved_files:
                    err_lines = "\n".join(f"• {e}" for e in media_errors) or "• 未知下载或解密错误"
                    fail_msg = f"❌ 附件下载或解密失败：\n{err_lines}"
                    # If this failed item was the last arrival of a multi-file burst whose earlier siblings
                    # are still downloading or succeeded, decrement inflight first & wait for siblings to finish!
                    sibling_card: dict[str, Any] | None = None
                    if not text:
                        with m_burst_lock:
                            rem_in = max(0, m_inflight_map.get(media_key, 1) - 1)
                            if rem_in == 0:
                                m_inflight_map.pop(media_key, None)
                            else:
                                m_inflight_map[media_key] = rem_in
                            rem_gin = max(0, g_inflight_map.get((media_key, my_gen), 1) - 1)
                            if rem_gin == 0:
                                g_inflight_map.pop((media_key, my_gen), None)
                            else:
                                g_inflight_map[(media_key, my_gen)] = rem_gin
                            inflight_decremented = True
                            still_leader = m_seq_map.get(media_key) == my_burst_seq
                        if still_leader:
                            wait_cap_fail = time.monotonic() + 12.0
                            while time.monotonic() < wait_cap_fail:
                                with m_burst_lock:
                                    if m_seq_map.get(media_key) != my_burst_seq:
                                        still_leader = False
                                        break
                                    if g_inflight_map.get((media_key, my_gen), 0) <= 0 and m_inflight_map.get(media_key, 0) <= 0:
                                        break
                                await asyncio.sleep(0.08)
                        if still_leader:
                            async with self._get_chat_lock(scope_key):
                                try:
                                    extra_sum = await asyncio.to_thread(
                                        lambda: (
                                            self._call_with_optional_kwargs(
                                                self.controller.build_recent_saved_summary,
                                                chat_key=scope_key,
                                                sender_userid=userid,
                                                failed_count=len(media_errors),
                                            )
                                            if use_direct_save
                                            else self._call_with_optional_kwargs(
                                                self.controller.build_staged_inbound_summary,
                                                chat_key=scope_key,
                                                sender_userid=userid,
                                                failed_count=len(media_errors),
                                            )
                                        )
                                    )
                                except Exception:
                                    extra_sum = ""
                                if extra_sum:
                                    fail_msg = f"{fail_msg}\n\n{extra_sum}"
                                    sibling_card, _ = self._drain_reply_card(scope_key, cur_cfg)
                    if (not ws.closed) and req_id:
                        try:
                            await self._send_stream_reply(
                                ws, req_id, stream_id, fail_msg, finish=True, template_card=sibling_card
                            )
                        except Exception:
                            pass
                    else:
                        await self._async_send_proactive(fail_msg, chatid_override=chatid)
                        if sibling_card is not None:
                            await self._async_send_template_card(sibling_card, chatid_override=chatid)
                    return

                if not text:
                    if use_direct_save and download_target_dir is not None:
                        try:
                            await asyncio.to_thread(
                                lambda: self._call_with_optional_kwargs(
                                    self.controller.record_direct_saved_media,
                                    saved_files,
                                    download_target_dir,
                                    chat_key=scope_key,
                                    silent=True,
                                    sender_userid=userid,
                                    failed_count=len(media_errors),
                                )
                            )
                        except Exception as exc:
                            self._emit_log(f"记录手机直存附件异常: {exc}")
                    else:
                        with m_burst_lock:
                            media_batch_cancelled = self._is_media_gen_cancelled_unlocked(media_key, my_gen)
                        if media_batch_cancelled:
                            self._emit_log(
                                f"附件下载完成但批次 {media_key}#{my_gen} 已取消，已跳过暂存队列写入"
                            )
                        else:
                            staged_bid = f"{media_key}#{my_gen}"
                            try:
                                await asyncio.to_thread(
                                    lambda: self._call_with_optional_kwargs(
                                        self.controller.stage_inbound_media,
                                        saved_files,
                                        chat_key=scope_key,
                                        silent=True,
                                        quoted_prefix=quoted_target_prefix,
                                        sender_userid=userid,
                                        failed_count=len(media_errors),
                                        batch_id=staged_bid,
                                    )
                                )
                            except Exception as exc:
                                self._emit_log(f"暂存企业微信附件异常: {exc}")
                            # Issue 3: Close async race if user chose "只发文字"/"取消" while staging was in-flight
                            with m_burst_lock:
                                if self._is_media_gen_cancelled_unlocked(media_key, my_gen):
                                    media_batch_cancelled = True
                            if media_batch_cancelled:
                                clear_fn_race = getattr(self.controller, "clear_staged_inbound_media", None)
                                if callable(clear_fn_race):
                                    try:
                                        await asyncio.to_thread(
                                            self._call_with_optional_kwargs,
                                            clear_fn_race,
                                            chat_key=scope_key,
                                            sender_userid=userid,
                                            batch_id=staged_bid,
                                        )
                                    except Exception as exc:
                                        self._emit_log(f"竞态取消后清理暂存批次异常: {exc}")
                                self._emit_log(
                                    f"附件暂存期间批次 {staged_bid} 已取消，已立即清理该批次暂存"
                                )
                else:
                    try:
                        await asyncio.to_thread(
                            lambda: self._call_with_optional_kwargs(
                                self.controller.stage_inbound_media,
                                saved_files,
                                chat_key=scope_key,
                                silent=True,
                                quoted_prefix=quoted_target_prefix,
                                sender_userid=userid,
                                failed_count=len(media_errors),
                                batch_id=f"{media_key}#{my_gen}",
                            )
                        )
                    except Exception as exc:
                        self._emit_log(f"图文混发暂存附件异常: {exc}")
            finally:
                if (not text) and (not inflight_decremented):
                    with m_burst_lock:
                        rem_in = max(0, m_inflight_map.get(media_key, 1) - 1)
                        if rem_in == 0:
                            m_inflight_map.pop(media_key, None)
                        else:
                            m_inflight_map[media_key] = rem_in
                        rem_gin = max(0, g_inflight_map.get((media_key, my_gen), 1) - 1)
                        if rem_gin == 0:
                            g_inflight_map.pop((media_key, my_gen), None)
                        else:
                            g_inflight_map[(media_key, my_gen)] = rem_gin

            if not text:
                if media_batch_cancelled:
                    suppress_reply_card = True
                    media_reply_card = None
                    replies = [
                        "ℹ️ 附件下载完成，但所属暂存批次已取消，未加入待发队列（不会并入后续任务）。"
                    ]
                else:
                    # Coalesce rapid multi-image/file bursts so 9 photos produce ONE clean summary & card!
                    debounce = max(0.0, float(getattr(self, "media_burst_debounce_sec", 0.75)))
                    is_burst_leader = True
                    if debounce > 0.0:
                        deadline = time.monotonic() + debounce
                        while time.monotonic() < deadline:
                            with m_burst_lock:
                                if m_seq_map.get(media_key) != my_burst_seq:
                                    is_burst_leader = False
                                    break
                                if self._is_media_gen_cancelled_unlocked(media_key, my_gen):
                                    break
                            await asyncio.sleep(min(0.08, max(0.01, deadline - time.monotonic())))

                    if is_burst_leader:
                        wait_cap = time.monotonic() + 12.0
                        while time.monotonic() < wait_cap:
                            with m_burst_lock:
                                if m_seq_map.get(media_key) != my_burst_seq:
                                    is_burst_leader = False
                                    break
                                if self._is_media_gen_cancelled_unlocked(media_key, my_gen):
                                    break
                                if g_inflight_map.get((media_key, my_gen), 0) <= 0 and m_inflight_map.get(media_key, 0) <= 0:
                                    break
                            await asyncio.sleep(0.08)

                    if is_burst_leader and (not use_direct_save):
                        # If a caption arrived while downloading, give it a brief head-start to claim chat_lock
                        # and complete verified dispatch so we don't emit a redundant staged card!
                        wait_cap_c = time.monotonic() + 1.0
                        while time.monotonic() < wait_cap_c:
                            with m_burst_lock:
                                if self._is_media_gen_cancelled_unlocked(media_key, my_gen):
                                    break
                                if my_gen in g_consumed_map.get(media_key, set()):
                                    break
                                if m_waiting_map.get(media_key, 0) <= 0:
                                    break
                            await asyncio.sleep(0.02)

                    if not is_burst_leader:
                        suppress_reply_card = True
                        verb = "已直存" if use_direct_save else "已接收"
                        if cur_cfg.get("privacy_mode", False):
                            concise = f"✅ {verb} {len(saved_files)} 个附件（正与后续附件自动合并…）"
                        else:
                            brief_names = "、".join(
                                f"{it.get('name', '附件')} ({it.get('size_text', '')})" if it.get("size_text") else str(it.get("name", "附件"))
                                for it in saved_files[:3]
                            )
                            concise = f"✅ {verb}：{brief_names}（正与后续附件自动合并…）"
                        if media_errors:
                            concise += f"\n⚠️ 部分失败：{'；'.join(media_errors)}"
                        replies = [concise]
                    else:
                        # Serialize summary generation & reply-card consumption under chat_lock so concurrent
                        # text commands/card clicks never steal or clobber _reply_card_by_chat[scope_key].
                        async with self._get_chat_lock(scope_key):
                            with m_burst_lock:
                                was_cancelled_now = (not use_direct_save) and self._is_media_gen_cancelled_unlocked(
                                    media_key, my_gen
                                )
                                already_consumed = (
                                    (not use_direct_save)
                                    and (not was_cancelled_now)
                                    and (my_gen in g_consumed_map.get(media_key, set()))
                                )
                            if was_cancelled_now or already_consumed:
                                summary_reply = ""
                                media_reply_card = None
                            else:
                                try:
                                    if use_direct_save:
                                        summary_reply = await asyncio.to_thread(
                                            lambda: self._call_with_optional_kwargs(
                                                self.controller.build_recent_saved_summary,
                                                chat_key=scope_key,
                                                sender_userid=userid,
                                                failed_count=len(media_errors),
                                            )
                                        )
                                    else:
                                        summary_reply = await asyncio.to_thread(
                                            lambda: self._call_with_optional_kwargs(
                                                self.controller.build_staged_inbound_summary,
                                                chat_key=scope_key,
                                                sender_userid=userid,
                                                failed_count=len(media_errors),
                                            )
                                        )
                                except Exception as exc:
                                    self._emit_log(f"汇总企业微信附件异常: {exc}")
                                    summary_reply = f"❌ 汇总附件时发生异常：{exc}"
                                media_reply_card, _ = self._drain_reply_card(scope_key, cur_cfg)
                        if was_cancelled_now:
                            suppress_reply_card = True
                            media_reply_card = None
                            replies = [
                                "ℹ️ 附件下载完成，但所属暂存批次已取消，未加入待发队列（不会并入后续任务）。"
                            ]
                        elif already_consumed:
                            suppress_reply_card = True
                            media_reply_card = None
                            if media_errors:
                                replies = [
                                    "✅ 其余附件已与你的说明合并提交。\n\n⚠️ 部分附件处理失败：\n"
                                    + "\n".join(f"• {e}" for e in media_errors)
                                ]
                            else:
                                replies = ["✅ 附件已与你的说明合并提交。"]
                        elif (not use_direct_save) and (not summary_reply):
                            suppress_reply_card = True
                            media_reply_card = None
                            with m_burst_lock:
                                post_consumed = my_gen in g_consumed_map.get(media_key, set())
                                post_cancelled = self._is_media_gen_cancelled_unlocked(media_key, my_gen)
                            if post_consumed:
                                replies = ["✅ 附件已与你的说明合并提交。"]
                            elif post_cancelled:
                                replies = [
                                    "ℹ️ 附件下载完成，但所属暂存批次已取消，未加入待发队列（不会并入后续任务）。"
                                ]
                            else:
                                replies = ["ℹ️ 附件暂存已清空或已过期，未并入任务。"]
                        else:
                            if media_errors and summary_reply:
                                summary_reply += "\n\n⚠️ 部分附件处理失败：\n" + "\n".join(f"• {e}" for e in media_errors)
                            replies = [summary_reply] if summary_reply else []

        reply_card: dict[str, Any] | None = locals().get("media_reply_card")
        reply_card_only = False
        replay_batch_id = ""
        replay_plan: list[dict[str, Any]] = []
        fast_handled = False
        if (not text) and media_items and saved_files and self.gate_manager is not None and replies:
            try:
                has_ask_m, pending_ask_id_m = await asyncio.to_thread(
                    self._find_pending_ask_for_chat,
                    chatid,
                    cur_bot_id,
                    userid=userid,
                    chattype=chattype,
                )
            except Exception:
                has_ask_m, pending_ask_id_m = False, ""
            if has_ask_m:
                ask_tag_m = f" `#{pending_ask_id_m}`" if pending_ask_id_m else ""
                replies[-1] = (
                    f"{replies[-1]}\n\n"
                    f"💡 提醒：当前还有待回答的主动提问{ask_tag_m}，附件已保存；请先回复文字答案或取消提问后再分析附件。"
                )

        gate_meta: dict[str, Any] = {}
        gate_reply_card: dict[str, Any] | None = None
        if text:
            gate_handled = False
            if gate_mgr_in is not None and (not skip_gate_for_activation):
                if not media_items:
                    try:
                        gate_handled, gate_reply = await asyncio.to_thread(
                            lambda: self._call_with_optional_kwargs(
                                gate_mgr_in.try_handle_inbound_text,
                                chatid,
                                text,
                                responder_userid=userid,
                                is_voice=bool(voice_text),
                                quoted_prefix=quoted_target_prefix,
                                quoted_req_id=quoted_req_id,
                                quoted_text=quoted_text,
                                unresolved_quote=False,
                                rc_enabled=rc_enabled,
                                bot_id=cur_bot_id,
                                commit_reveal=False,
                                chat_type=chattype,
                                out_meta=gate_meta,
                            )
                        )
                    except Exception as exc:
                        self._emit_log(f"处理审批/提问文字回复异常: {exc}")
                        gate_handled, gate_reply = False, ""
                    if gate_handled:
                        if str(gate_meta.get("reveal_delivery") or "").strip().lower() == "dm":
                            gate_reply = await self._deliver_dm_ask_reveal(
                                gate_mgr_in,
                                gate_meta,
                                userid=userid,
                                cur_cfg=cur_cfg,
                                cur_bot_id=cur_bot_id,
                            )
                        suppress_reply_card = True
                        replies = [gate_reply] if gate_reply else []
                        cand_g_card = gate_meta.get("reply_card")
                        if (
                            isinstance(cand_g_card, dict)
                            and cand_g_card
                            and bool(cur_cfg.get("wecom_bot_interactive_cards", True))
                        ):
                            gate_reply_card = cand_g_card
                            self._stash_approval_orig_card(
                                gate_reply_card,
                                gate_mgr=gate_mgr_in,
                                req_id=str(gate_meta.get("gate_req_id") or ""),
                                chatid=chatid,
                                bot_id=cur_bot_id,
                            )
                else:
                    # Do NOT silently bypass a pending /ask when the user sends media + text!
                    try:
                        has_ask, pending_ask_id = await asyncio.to_thread(
                            self._find_pending_ask_for_chat,
                            chatid,
                            cur_bot_id,
                            userid=userid,
                            chattype=chattype,
                        )
                    except Exception:
                        has_ask, pending_ask_id = False, ""
                    if has_ask:
                        gate_handled = True
                        suppress_reply_card = True
                        ask_tag = f" `#{pending_ask_id}`" if pending_ask_id else ""
                        priv_ask_media = bool(cur_cfg.get("privacy_mode", False))
                        if saved_files:
                            if priv_ask_media:
                                saved_info = f"已保存并暂存 {len(saved_files)} 个附件（隐私模式已隐藏路径）。"
                            else:
                                path_items = "、".join(
                                    f"{it.get('name', '附件')}（`{it.get('path', '')}`）"
                                    if it.get("path")
                                    else str(it.get("name", "附件"))
                                    for it in saved_files[:5]
                                )
                                saved_info = f"附件已保存并暂存：{path_items}"
                        elif media_errors:
                            saved_info = f"附件未能保存：{'；'.join(media_errors[:3])}"
                        else:
                            saved_info = "附件已保存。"
                        replies = [
                            f"⏸️ 当前有待回答提问{ask_tag}，暂不启动新 AI 任务以免绕过提问。\n"
                            f"• {saved_info}\n"
                            "👉 请直接回复文字答案（或回复「取消提问」/点击原卡片取消）后再分析附件。"
                        ]

            caption_waiting_armed = False
            waited_burst_seq = 0
            waited_gen = 0
            consume_staged_media_flag = True
            expected_media_batch_id = f"{media_key}#{mixed_media_gen}" if mixed_media_gen > 0 else ""
            try:
                if not gate_handled:
                    if not media_items:
                        # Bug 6: Handle text reply ('继续等' / '只发文字' / '取消') to an active 12s slow-download prompt
                        text_mw_choice = _parse_media_wait_text_choice(text)
                        pending_mw_entry: dict[str, Any] | None = None
                        if text_mw_choice:
                            with m_burst_lock:
                                self._prune_media_wait_pending_unlocked(g_wait_pending_map)
                                cand_mw = g_wait_pending_map.get(media_key)
                                if isinstance(cand_mw, dict):
                                    pending_mw_entry = dict(cand_mw)
                        if text_mw_choice and pending_mw_entry is not None:
                            await self._execute_media_wait_choice(
                                choice=text_mw_choice,
                                media_key=media_key,
                                pending_entry=pending_mw_entry,
                                ws=ws,
                                req_id=req_id,
                                stream_id=stream_id,
                                chatid=chatid,
                                userid=userid,
                                chattype=chattype,
                                cur_cfg=cur_cfg,
                                cur_bot_id=cur_bot_id,
                                scope_key=scope_key,
                                response_url=response_url,
                            )
                            return

                        if _is_media_wait_cancel_command(text):
                            with m_burst_lock:
                                self._close_media_gen_unlocked(media_key, close_all_inflight=True)
                                g_wait_pending_map.pop(media_key, None)
                        elif (
                            str(cur_cfg.get("inbound_media_mode") or "stage").strip().lower() != "save_only"
                            and not _should_skip_media_wait_barrier(text)
                        ):
                            need_wait_media = False
                            start_cancel_seq = 0
                            with m_burst_lock:
                                cur_ag = int(g_active_map.get(media_key, 1))
                                cand_gen = 0
                                if g_inflight_map.get((media_key, cur_ag), 0) > 0 and not self._is_media_gen_cancelled_unlocked(media_key, cur_ag):
                                    cand_gen = cur_ag
                                else:
                                    live_inf_gens = [
                                        int(g)
                                        for (mk, g), cnt in g_inflight_map.items()
                                        if mk == media_key and int(cnt or 0) > 0 and not self._is_media_gen_cancelled_unlocked(media_key, int(g))
                                    ]
                                    if live_inf_gens:
                                        cand_gen = max(live_inf_gens)
                                    elif m_inflight_map.get(media_key, 0) > 0 and not self._is_media_gen_cancelled_unlocked(media_key, cur_ag):
                                        cand_gen = cur_ag
                                if cand_gen > 0:
                                    need_wait_media = True
                                    waited_gen = cand_gen
                                    waited_burst_seq = m_seq_map.get(media_key, 0)
                                    start_cancel_seq = m_cancel_map.get(media_key, 0)
                                    m_waiting_map[media_key] = m_waiting_map.get(media_key, 0) + 1
                                    caption_waiting_armed = True
                            if need_wait_media:
                                wait_notice = "📎 检测到刚发的图片/附件正在下载，已保留你的说明，等待下载完成后一起提交…"
                                if (not ws.closed) and req_id and not stream_state["opened"]:
                                    stream_state["opened"] = True
                                    stream_state["ack_text"] = wait_notice
                                    try:
                                        await self._send_stream_reply(
                                            ws,
                                            req_id,
                                            stream_id,
                                            wait_notice,
                                            finish=False,
                                            feedback_id="",
                                        )
                                    except Exception:
                                        pass
                                wait_timeout_s = max(0.05, float(getattr(self, "_MEDIA_WAIT_TIMEOUT_SEC", 12.0)))
                                wait_deadline = time.monotonic() + wait_timeout_s
                                wait_exit_reason = "completed"
                                while time.monotonic() < wait_deadline:
                                    with m_burst_lock:
                                        cur_s = m_seq_map.get(media_key, 0)
                                        if cur_s > waited_burst_seq:
                                            waited_burst_seq = cur_s
                                        if (
                                            self._is_media_gen_cancelled_unlocked(media_key, waited_gen)
                                            or m_cancel_map.get(media_key, 0) != start_cancel_seq
                                        ):
                                            wait_exit_reason = "cancelled"
                                            break
                                        if (
                                            g_inflight_map.get((media_key, waited_gen), 0) <= 0
                                            and m_inflight_map.get(media_key, 0) <= 0
                                        ):
                                            wait_exit_reason = "completed"
                                            break
                                    await asyncio.sleep(0.03)
                                if wait_exit_reason != "cancelled":
                                    with m_burst_lock:
                                        if (
                                            self._is_media_gen_cancelled_unlocked(media_key, waited_gen)
                                            or m_cancel_map.get(media_key, 0) != start_cancel_seq
                                        ):
                                            wait_exit_reason = "cancelled"
                                        elif (
                                            g_inflight_map.get((media_key, waited_gen), 0) > 0
                                            or m_inflight_map.get(media_key, 0) > 0
                                        ):
                                            wait_exit_reason = "timed_out"

                                if wait_exit_reason == "cancelled":
                                    consume_staged_media_flag = False
                                    expected_media_batch_id = ""
                                elif wait_exit_reason == "timed_out":
                                    mw_card = build_media_wait_timeout_card(
                                        waited_gen,
                                        privacy_mode=bool(cur_cfg.get("privacy_mode", False)),
                                    )
                                    with m_burst_lock:
                                        g_wait_pending_map[media_key] = {
                                            "text": text,
                                            "gen": waited_gen,
                                            "created_at": time.time(),
                                            "userid": userid,
                                            "chatid": chatid,
                                            "scope_key": scope_key,
                                            "bot_id": cur_bot_id,
                                            "card_task_id": str(mw_card.get("task_id") or ""),
                                            "chattype": chattype,
                                            "voice_text": voice_text,
                                            "quoted_target_prefix": quoted_target_prefix,
                                            "expected_batch_id": f"{media_key}#{waited_gen}",
                                        }
                                    timeout_prompt = (
                                        "⏳ 图片下载超过 12 秒仍在继续，请选择：回复或点击「继续等 / 只发文字 / 取消」。"
                                    )
                                    if (not ws.closed) and req_id:
                                        try:
                                            await self._send_stream_reply(
                                                ws,
                                                req_id,
                                                stream_id,
                                                timeout_prompt,
                                                finish=True,
                                            )
                                        except Exception:
                                            await self._send_notice_with_response_fallback(
                                                timeout_prompt,
                                                chatid=chatid,
                                                bot_id=cur_bot_id,
                                                response_url=response_url,
                                            )
                                    else:
                                        await self._send_notice_with_response_fallback(
                                            timeout_prompt,
                                            chatid=chatid,
                                            bot_id=cur_bot_id,
                                            response_url=response_url,
                                        )
                                    if bool(cur_cfg.get("wecom_bot_interactive_cards", True)):
                                        await self._send_proactive_card_with_response_fallback(
                                            mw_card,
                                            chatid=chatid,
                                            bot_id=cur_bot_id,
                                            response_url=response_url,
                                            context_label="慢下载超时选择卡片",
                                        )
                                    return
                                else:
                                    expected_media_batch_id = f"{media_key}#{waited_gen}"

                    chat_lock = self._get_chat_lock(scope_key)
                    # Natural-language DND shortcuts bypass `chat_lock` (serialized by `_dnd_write_lock`)
                    # and trigger `on_config_changed()` immediately after persisting to disk.
                    dnd_probe = str(text or "").strip()
                    if _LEADING_CONV_HASH_RE.match(dnd_probe):
                        dnd_probe = _LEADING_CONV_HASH_RE.sub("", dnd_probe, count=1).strip()
                    dnd_matched, dnd_preset, _dnd_label = (
                        parse_mobile_dnd_command(dnd_probe) if (not media_items) else (False, "", "")
                    )
                    if dnd_matched and (isinstance(self.controller, AgyController) or chat_lock.locked()):
                        def _exec_fast_dnd() -> tuple[list[str], dict[str, Any] | None, bool]:
                            with self._dnd_write_lock:
                                fresh_dnd_cfg = load_config()
                                if dnd_preset == "menu":
                                    dnd_txt, dnd_card = build_mobile_settings_text_and_card(fresh_dnd_cfg, view="dnd")
                                    return [dnd_txt], dnd_card, False
                                if not bool(fresh_dnd_cfg.get("remote_control_enabled", True)):
                                    return (
                                        [
                                            "⏸️ 电脑端已暂停远程控制，当前仅保留状态查询与通知。\n"
                                            "如需恢复远程操控或传文件，请在电脑端推送助手顶部点击「恢复远控」。"
                                        ],
                                        None,
                                        False,
                                    )
                                _dnd_card, dnd_toast, dnd_changed = apply_mobile_setting_action(
                                    f"dnd:{dnd_preset}",
                                    cfg=fresh_dnd_cfg,
                                )
                                after_dnd_cfg = load_config()
                                dnd_icon = "🔔" if dnd_preset == "off" else "🔕"
                                reply_txt = (
                                    f"{dnd_icon} {dnd_toast}\n\n"
                                    + build_mobile_settings_summary_text(after_dnd_cfg)
                                )
                                dnd_notice_card = _build_dnd_receipt_notice_card(
                                    dnd_toast=dnd_toast,
                                    dnd_preset=dnd_preset,
                                    cfg=after_dnd_cfg,
                                )
                                return [reply_txt], dnd_notice_card, bool(dnd_changed)

                        try:
                            dnd_replies, dnd_card_out, dnd_mutated = await asyncio.to_thread(_exec_fast_dnd)
                            fast_handled = True
                            replies = list(dnd_replies or [])
                            if (not suppress_reply_card) and cur_cfg.get("wecom_bot_interactive_cards", True):
                                if isinstance(dnd_card_out, dict) and dnd_card_out:
                                    reply_card = dnd_card_out
                                    reply_card_only = False
                            if dnd_mutated:
                                self._emit_config_changed()
                        except Exception as exc:
                            self._emit_log(f"处理企业微信自然语言免打扰指令异常: {exc}")
                            fast_handled = True
                            replies = [f"❌ 处理免打扰指令时发生异常：{exc}"]

                    # UX-3: Fast-path scoped Push Mode text commands (global / group / chat & read-only views)
                    if (not fast_handled) and (not media_items):
                        pm_parsed = parse_mobile_push_mode_command(dnd_probe)
                        if isinstance(pm_parsed, dict):
                            pm_scope = str(pm_parsed.get("scope") or "global").strip().lower()
                            pm_readonly = is_mobile_push_mode_readonly_command(pm_parsed)
                            if (
                                (pm_scope in ("global", "group", "chat") or (pm_readonly and chat_lock.locked()))
                                and (isinstance(self.controller, AgyController) or chat_lock.locked())
                            ):
                                def _exec_fast_push_mode() -> tuple[list[str], dict[str, Any] | None, bool]:
                                    with self._dnd_write_lock:
                                        fresh_pm_cfg = load_config()
                                        bp_pm = self.get_live_bound_project(fresh_pm_cfg)
                                        pm_scope_ctx: dict[str, Any] = {
                                            "chat_key": scope_key,
                                            "chat_id": chatid,
                                            "chat_type": chattype,
                                            "bot_id": cur_bot_id,
                                            "project_id": str((bp_pm or {}).get("project_id") or "").strip(),
                                        }
                                        if pm_readonly:
                                            pm_txt = build_mobile_push_mode_status_text(
                                                fresh_pm_cfg,
                                                scope_ctx=pm_scope_ctx,
                                            )
                                            pm_card = self._call_with_optional_kwargs(
                                                build_mobile_settings_card,
                                                fresh_pm_cfg,
                                                view="push",
                                                scope_ctx=pm_scope_ctx,
                                            )
                                            return [pm_txt], pm_card, False
                                        if not bool(fresh_pm_cfg.get("remote_control_enabled", True)):
                                            return (
                                                [
                                                    "⏸️ 电脑端已暂停远程控制，当前仅保留状态查询与通知。\n"
                                                    "如需恢复远程操控或传文件，请在电脑端推送助手顶部点击「恢复远控」。"
                                                ],
                                                None,
                                                False,
                                            )
                                        pm_mode_val = str(pm_parsed.get("mode") or "").strip().lower()
                                        pm_card_upd, pm_toast, pm_changed = self._call_with_optional_kwargs(
                                            apply_mobile_setting_action,
                                            f"pmode:{pm_scope}:{pm_mode_val}",
                                            cfg=fresh_pm_cfg,
                                            scope_ctx=pm_scope_ctx,
                                        )
                                        after_pm_cfg = load_config()
                                        reply_pm_txt = (
                                            f"🔔 {pm_toast}\n\n"
                                            + build_mobile_push_mode_status_text(
                                                after_pm_cfg,
                                                scope_ctx=pm_scope_ctx,
                                            )
                                        )
                                        return [reply_pm_txt], pm_card_upd, bool(pm_changed)

                                try:
                                    pm_replies, pm_card_out, pm_mutated = await asyncio.to_thread(
                                        _exec_fast_push_mode
                                    )
                                    fast_handled = True
                                    replies = list(pm_replies or [])
                                    if (not suppress_reply_card) and cur_cfg.get("wecom_bot_interactive_cards", True):
                                        if isinstance(pm_card_out, dict) and pm_card_out:
                                            reply_card = pm_card_out
                                            reply_card_only = False
                                    if pm_mutated:
                                        self._emit_config_changed()
                                except Exception as exc:
                                    self._emit_log(f"处理企业微信推送模式指令异常: {exc}")
                                    fast_handled = True
                                    replies = [f"❌ 处理推送模式指令时发生异常：{exc}"]

                    fast_fn = getattr(self.controller, "handle_fast_control_command", None)
                    if (
                        (not fast_handled)
                        and (not media_items)
                        and chat_lock.locked()
                        and callable(fast_fn)
                        and isinstance(self.controller, AgyController)
                    ):
                        try:
                            fast_res = await asyncio.to_thread(
                                self._call_with_optional_kwargs,
                                fast_fn,
                                text,
                                source_chatid=chatid,
                                sender_userid=userid,
                                bot_id=cur_bot_id,
                                chattype=chattype,
                                send_ack=_ack_cb,
                            )
                            if isinstance(fast_res, tuple) and len(fast_res) == 4 and bool(fast_res[0]):
                                fast_handled = True
                                replies = list(fast_res[1] or [])
                                if (not suppress_reply_card) and cur_cfg.get("wecom_bot_interactive_cards", True):
                                    cand_card = fast_res[2]
                                    if isinstance(cand_card, dict) and cand_card:
                                        reply_card = cand_card
                                        reply_card_only = bool(fast_res[3])
                        except Exception as exc:
                            self._emit_log(f"处理企业微信快捷控制指令异常: {exc}")
                            fast_handled = True
                            replies = [f"❌ 处理指令时发生异常：{exc}"]

                    if not fast_handled:
                        is_file_upload_msg = bool(_FILE_UPLOAD_LOCK_BYPASS_RE.match(str(text or "").strip()))
                        exec_lock = self._get_file_send_lock(scope_key) if is_file_upload_msg else chat_lock
                        async with exec_lock:
                            poller_stop = False
                            poller_task: asyncio.Task[Any] | None = None
                            tracker: TranscriptProgressTracker | None = None
                            detach_ev: asyncio.Event | None = None
                            bp_poller = self.get_live_bound_project(cur_cfg)
                            bp_pid_poller = str((bp_poller or {}).get("project_id") or "").strip()
                            is_file_send_cmd = bool(_FILE_SEND_CMD_RE.match(str(text or "").strip()))
                            if (not ws.closed) and req_id and (not is_file_send_cmd):
                                poll_started_at = time.time()
                                active_cid, bp_filter = self._resolve_progress_tracker_target(
                                    cur_cfg,
                                    cur_bot_id,
                                    text=text,
                                    quoted_target_prefix=quoted_target_prefix,
                                    chatid=chatid,
                                    userid=userid,
                                    scope_key=scope_key,
                                    chattype=chattype,
                                )
                                bg_at_start = bool(
                                    active_cid
                                    and is_conv_backgrounded(
                                        active_cid,
                                        scope_key=scope_key,
                                        bot_id=cur_bot_id,
                                    )
                                )
                                push_policy = resolve_effective_push_policy(
                                    cur_cfg,
                                    conv_id=active_cid,
                                    chat_id=chatid,
                                    chat_type=chattype,
                                    bot_id=cur_bot_id,
                                    project_id=bp_pid_poller,
                                    sender_userid=userid,
                                    is_backgrounded=bg_at_start,
                                )
                                if bool(push_policy.get("stream_progress_enabled", True)):
                                    detach_ev = self._get_bg_detach_event(scope_key)
                                    detach_ev.clear()
                                    cli_exclude_ids = await asyncio.to_thread(snapshot_brain_conv_ids)
                                    tracker = TranscriptProgressTracker(
                                        conv_id=active_cid,
                                        started_at=poll_started_at,
                                        privacy_mode=bool(cur_cfg.get("privacy_mode", False)),
                                        max_steps=max(1, int(push_policy.get("progress_max_steps") or 5)),
                                        include_thinking_snippet=bool(
                                            push_policy.get("progress_include_thinking", True)
                                        ),
                                        conv_filter_fn=bp_filter,
                                        exclude_conv_ids=cli_exclude_ids,
                                        allow_cli_fallback=False,
                                        allow_untargeted_discovery=False,
                                    )
                                    discover_ts: float | None = poll_started_at
                                    try:
                                        raw_poll = float(
                                            push_policy.get(
                                                "progress_poll_interval_sec",
                                                cur_cfg.get("wecom_bot_progress_poll_interval_sec", 3),
                                            )
                                        )
                                        if not math.isfinite(raw_poll):
                                            raw_poll = 3.0
                                    except (TypeError, ValueError):
                                        raw_poll = 3.0
                                    poll_sec = max(2.0, min(15.0, raw_poll))

                                    async def _progress_poller() -> None:
                                        try:
                                            while (
                                                (not poller_stop)
                                                and (not ws.closed)
                                                and (not stream_state["closed"])
                                                and (detach_ev is None or not detach_ev.is_set())
                                            ):
                                                sleep_task = asyncio.create_task(asyncio.sleep(poll_sec))
                                                wait_tasks: set[asyncio.Task[Any]] = {sleep_task}
                                                detach_task: asyncio.Task[Any] | None = None
                                                if detach_ev is not None:
                                                    detach_task = asyncio.create_task(detach_ev.wait())
                                                    wait_tasks.add(detach_task)
                                                try:
                                                    await asyncio.wait(
                                                        wait_tasks,
                                                        return_when=asyncio.FIRST_COMPLETED,
                                                    )
                                                finally:
                                                    for _wt in wait_tasks:
                                                        if not _wt.done():
                                                            _wt.cancel()
                                                    await asyncio.gather(
                                                        *wait_tasks, return_exceptions=True
                                                    )
                                                if (
                                                    poller_stop
                                                    or ws.closed
                                                    or stream_state["closed"]
                                                    or (detach_ev is not None and detach_ev.is_set())
                                                ):
                                                    break
                                                if not stream_state["ai_ack_sent"]:
                                                    continue
                                                eff_track_cid = str(
                                                    getattr(tracker, "_conv_id", "") or active_cid or ""
                                                ).strip()
                                                if eff_track_cid and await asyncio.to_thread(
                                                    is_conv_backgrounded,
                                                    eff_track_cid,
                                                    scope_key=scope_key,
                                                    bot_id=cur_bot_id,
                                                ):
                                                    break
                                                assert tracker is not None
                                                changed, thinking_txt = await asyncio.to_thread(
                                                    tracker.poll,
                                                    discover_newer_than=discover_ts,
                                                )
                                                if (
                                                    changed
                                                    and thinking_txt
                                                    and (not poller_stop)
                                                    and (not ws.closed)
                                                    and (detach_ev is None or not detach_ev.is_set())
                                                    and stream_state["ai_ack_sent"]
                                                    and (not stream_state["closed"])
                                                ):
                                                    try:
                                                        await self._send_stream_reply(
                                                            ws,
                                                            req_id,
                                                            stream_id,
                                                            str(stream_state.get("ack_text") or "") or "⏳ 处理中...",
                                                            finish=False,
                                                            thinking_content=thinking_txt,
                                                        )
                                                    except Exception:
                                                        break
                                        except asyncio.CancelledError:
                                            return
                                        except Exception as p_exc:
                                            self._emit_log(f"流式进度轮询异常（已忽略）: {p_exc}")

                                    poller_task = asyncio.create_task(_progress_poller())

                            def _on_target_resolved(info: dict[str, Any]) -> None:
                                nonlocal poller_stop
                                if not isinstance(info, dict):
                                    return
                                eff_cid = str(info.get("conv_id") or "").strip()
                                cli_cid = str(info.get("cli_conv_id") or "").strip()
                                engine_val = str(info.get("engine") or "").strip().lower()
                                target_cid = cli_cid if (engine_val == "cli" and cli_cid) else eff_cid
                                proj_name = str(info.get("project_name") or "").strip()
                                conv_title = str(info.get("title") or "").strip()
                                if tracker is not None and target_cid:
                                    bind_fn = getattr(tracker, "bind_target", None)
                                    if callable(bind_fn):
                                        try:
                                            bind_fn(
                                                conv_id=target_cid,
                                                project_name=proj_name,
                                                title=conv_title,
                                                allow_cli_fallback=(engine_val == "cli" and bool(target_cid)),
                                            )
                                        except Exception:
                                            pass
                                if target_cid:
                                    try:
                                        bg_now = bool(
                                            is_conv_backgrounded(
                                                target_cid,
                                                scope_key=scope_key,
                                                bot_id=cur_bot_id,
                                            )
                                        )
                                    except Exception:
                                        bg_now = False
                                    try:
                                        res_policy = resolve_effective_push_policy(
                                            cur_cfg,
                                            conv_id=target_cid,
                                            chat_id=chatid,
                                            chat_type=chattype,
                                            bot_id=cur_bot_id,
                                            project_id=bp_pid_poller,
                                            sender_userid=userid,
                                            is_backgrounded=bg_now,
                                        )
                                    except Exception:
                                        res_policy = {}
                                    if bg_now or (not bool(res_policy.get("stream_progress_enabled", True))):
                                        poller_stop = True
                                        if detach_ev is not None:
                                            try:
                                                loop.call_soon_threadsafe(detach_ev.set)
                                            except Exception:
                                                pass

                            try:
                                replies = await asyncio.to_thread(
                                    self._call_with_optional_kwargs,
                                    self.controller.handle_incoming_text,
                                    text,
                                    _ack_cb,
                                    _file_cb,
                                    chatid,
                                    userid,
                                    cur_bot_id,
                                    chattype=chattype,
                                    consume_staged_media=consume_staged_media_flag,
                                    expected_media_batch_id=expected_media_batch_id,
                                    on_target_resolved=_on_target_resolved,
                                )
                            except Exception as exc:
                                self._emit_log(f"处理企业微信指令异常: {exc}")
                                replies = [f"❌ 处理指令时发生异常：{exc}"]
                            finally:
                                poller_stop = True
                                if poller_task is not None:
                                    poller_task.cancel()
                                    await asyncio.gather(poller_task, return_exceptions=True)

                            # Bug 6: Mark media generation as consumed ONLY AFTER verified task dispatch!
                            if consume_staged_media_flag and (waited_gen > 0 or mixed_media_gen > 0):
                                dispatch_ok_hint = bool(replies) and not any(
                                    str(r or "").lstrip().startswith("❌") for r in replies
                                )
                                self._commit_dispatched_media_batches(
                                    media_key=media_key,
                                    scope_key=scope_key,
                                    userid=userid,
                                    fallback_gen=waited_gen or mixed_media_gen,
                                    fallback_seq=waited_burst_seq,
                                    allow_fallback=(caption_waiting_armed and dispatch_ok_hint),
                                )

                            consume_batch = getattr(self.controller, "consume_replay_batch", None)
                            if callable(consume_batch) and isinstance(self.controller, AgyController):
                                raw_bid, raw_plan = consume_batch(scope_key)
                                replay_batch_id = str(raw_bid or "").strip()
                                replay_plan = list(raw_plan) if isinstance(raw_plan, (list, tuple)) else []
                            else:
                                consume_plan = getattr(self.controller, "consume_replay_plan", None)
                                if callable(consume_plan):
                                    raw_plan = consume_plan(scope_key)
                                    replay_plan = list(raw_plan) if isinstance(raw_plan, (list, tuple)) else []
                                    if replay_plan and isinstance(replay_plan[0], dict):
                                        replay_batch_id = str(replay_plan[0].get("_replay_batch_id") or "").strip()

                            drained_card, drained_card_only = self._drain_reply_card(
                                scope_key,
                                cur_cfg,
                                suppress=suppress_reply_card,
                            )
                            if drained_card is not None:
                                reply_card = drained_card
                                reply_card_only = drained_card_only
            finally:
                if caption_waiting_armed:
                    with m_burst_lock:
                        rem_w = max(0, m_waiting_map.get(media_key, 1) - 1)
                        if rem_w == 0:
                            m_waiting_map.pop(media_key, None)
                        else:
                            m_waiting_map[media_key] = rem_w

            suppress_voice_echo = bool(cur_cfg.get("privacy_mode", False)) or bool(
                gate_meta.get("is_private_gate")
            )
            if voice_text and replies and not suppress_voice_echo:
                voice_preview = voice_text.replace("\n", " ").strip()[:60]
                replies[0] = f"🎤 语音识别：{voice_preview}\n\n{replies[0]}"
            if media_errors and replies:
                replies[-1] = f"{replies[-1]}\n\n⚠️ 部分附件未能下载：{'；'.join(media_errors)}"

        if not replies:
            if stream_state["opened"] and not stream_state["closed"] and req_id:
                try:
                    await self._send_stream_reply(ws, req_id, stream_id, "📥 已收到（无返回内容）", finish=True)
                except Exception:
                    pass
            if gate_reply_card is not None:
                await self._send_proactive_card_with_response_fallback(
                    gate_reply_card,
                    chatid=chatid,
                    bot_id=cur_bot_id,
                    response_url=response_url,
                    context_label="审批二次确认卡片",
                )
            if pending_post_activation_welcome:
                await self._maybe_send_post_activation_welcome(
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    bp=bp_msg,
                    already_has_welcome_card=False,
                )
            return

        if reply_card is None and (not fast_handled) and (not suppress_reply_card):
            reply_card, reply_card_only = self._drain_reply_card(scope_key, cur_cfg)
        if media_errors:
            reply_card_only = False

        full_text = "\n\n".join(replies).strip()
        reply_conv_id = extract_conv_short_id(full_text)
        elapsed = time.time() - started_at

        # P1 #6: Execute undelivered replay plans item-by-item with full text & strict per-item ACK removal
        if replay_plan:
            replay_any_priv = bool(cur_cfg.get("privacy_mode", False)) or any(
                is_undelivered_item_private(it, cur_cfg)
                for it in replay_plan
                if isinstance(it, dict)
            )
            ok_rp, reply_status, reply_detail, _c_ok, _c_unc, _c_fail = (
                await self._execute_undelivered_replay_plan(
                    chatid,
                    scope_key,
                    replay_plan,
                    batch_id=replay_batch_id,
                )
            )
            summary_line = f"{'✅' if ok_rp else '⚠️'} {reply_detail}"
            if (not ws.closed) and req_id:
                try:
                    await self._send_stream_reply(ws, req_id, stream_id, summary_line, finish=True)
                except Exception:
                    pass
            if replay_any_priv:
                safe_rp_detail = sanitize_undelivered_reason(reply_detail, privacy_mode=True) or (
                    "已补发断线暂存通知" if ok_rp else "断线暂存补发未全部完成"
                )
                hist_ws = ""
                hist_rp_summary = "隐私模式已隐藏"
                hist_rp_detail = safe_rp_detail
                hist_rp_msg = f"补发结果：{safe_rp_detail}"
            else:
                bp_hist = self.get_live_bound_project(cur_cfg)
                hist_ws = str((bp_hist or {}).get("project_name") or "").strip() or "断线补发中心"
                hist_rp_summary = text[:60]
                hist_rp_detail = reply_detail
                hist_rp_msg = f"企业微信来信：\n{text}\n\n补发结果：\n{reply_detail}"
            add_history_entry(
                {
                    "event_name": "WeComRemote",
                    "status": reply_status,
                    "channel": "企业微信长连接",
                    "workspace": hist_ws,
                    "summary": hist_rp_summary,
                    "detail": hist_rp_detail,
                    "title": "企业微信断线补发",
                    "message": hist_rp_msg,
                    "resend_message": "",
                    "target_chatid": chatid,
                    "source_chatid": chatid,
                    "sender_userid": userid,
                    "bot_id": cur_bot_id,
                    "conversation_id": "",
                    "remaining_chunks": [],
                    "pending_retry": False,
                }
            )
            if pending_post_activation_welcome:
                await self._maybe_send_post_activation_welcome(
                    chatid=chatid,
                    cur_cfg=cur_cfg,
                    bp=bp_msg,
                    already_has_welcome_card=False,
                )
            return

        # Use 16KB stream reply (official limit 20480B) + 3.4KB proactive markdown continuations (limit 4096B).
        # Every continuation chunk carries (#short_id) so quoting ANY chunk resolves the original conversation!
        confirmed_cnt = 0
        unconfirmed_cnt = 0
        failed_cnt = 0
        remaining_chunks: list[str] = []
        all_chunks: list[str] = []
        all_chunk_states: list[str] = []
        last_err = ""
        card_sent_inline = False
        try:
            if (not ws.closed) and req_id and elapsed < 540:
                handled_card_only = False
                if reply_card is not None and reply_card_only and not stream_state["opened"]:
                    is_text_notice_only = str(reply_card.get("card_type") or "").strip().lower() == "text_notice"
                    try:
                        card_ack = await self._send_card_reply(
                            ws,
                            req_id,
                            reply_card,
                            wait_ack=True,
                            timeout=4.0,
                        )
                        if isinstance(card_ack, dict) and card_ack.get("errcode", 0) != 0:
                            if is_text_notice_only:
                                self._emit_log(
                                    f"text_notice 轻通知回复返回 errcode={card_ack.get('errcode')} ({card_ack.get('errmsg', '')})，自动安全降级为纯 Markdown 回复"
                                )
                                reply_card = None
                            else:
                                self._emit_log(
                                    f"纯卡片回复返回 errcode={card_ack.get('errcode')} ({card_ack.get('errmsg', '')})，自动回退流式+卡片发送"
                                )
                        else:
                            confirmed_cnt += 1
                            card_sent_inline = True
                            handled_card_only = True
                    except (asyncio.TimeoutError, UnconfirmedSendError):
                        unconfirmed_cnt += 1
                        card_sent_inline = True
                        handled_card_only = True
                    except Exception as card_exc:
                        if is_text_notice_only:
                            self._emit_log(f"text_notice 轻通知回复异常，自动安全降级为纯 Markdown 回复: {card_exc}")
                            reply_card = None
                        else:
                            self._emit_log(f"纯卡片回复发送异常，回退流式发送: {card_exc}")

                if not handled_card_only:
                    chunks = split_wecom_reply_chunks(
                        full_text,
                        first_max_bytes=16000,
                        next_max_bytes=3400,
                        conv_id=reply_conv_id,
                    )
                    first_bytes = len(chunks[0].encode("utf-8"))
                    # Keep lightweight non-interactive `text_notice` cards inline in `stream_with_template_card`.
                    # Send interactive cards (`button_interaction`, `vote_interaction`, `multiple_interaction`)
                    # as standalone `aibot_send_msg` (`msgtype: "template_card"`) right below the finished stream
                    # reply so WeCom clients always render interactive buttons reliably (including after long replies).
                    reply_card_type = str((reply_card or {}).get("card_type") or "").strip().lower()
                    inline_card = (
                        reply_card
                        if (reply_card is not None and len(chunks) == 1 and reply_card_type == "text_notice")
                        else None
                    )
                    # Always consume controller's per-chat feedback eligibility flag so it never leaks
                    # across turns. Only genuine AI replies attach and register a feedback.id.
                    ctrl_dict = getattr(self.controller, "__dict__", {})
                    elig_fn = getattr(self.controller, "consume_reply_feedback_eligible", None)
                    feedback_eligible = bool(reply_conv_id)
                    if callable(elig_fn):
                        try:
                            raw_elig = elig_fn(scope_key)
                        except Exception:
                            raw_elig = None
                        if isinstance(raw_elig, bool):
                            if raw_elig:
                                feedback_eligible = bool(reply_conv_id)
                            elif (
                                ("handle_incoming_text" in ctrl_dict)
                                and ("consume_reply_feedback_eligible" not in ctrl_dict)
                            ):
                                # Preserve legacy E2E compatibility when a test patches handle_incoming_text
                                # directly on a real AgyController instance without setting the internal flag.
                                feedback_eligible = bool(reply_conv_id)
                            else:
                                feedback_eligible = False
                    if fast_handled or (not text):
                        feedback_eligible = False

                    fb_id = ""
                    if bool(cur_cfg.get("wecom_bot_feedback_enabled", True)) and reply_conv_id and feedback_eligible:
                        fb_priv = bool(cur_cfg.get("privacy_mode", False))
                        fb_conv_id = reply_conv_id
                        fb_ws_name = ""
                        try:
                            fb_meta = get_conversation_meta(reply_conv_id)
                        except Exception:
                            fb_meta = None
                        if isinstance(fb_meta, dict) and fb_meta:
                            full_cid = str(fb_meta.get("id") or fb_meta.get("conv_id") or "").strip()
                            if full_cid:
                                fb_conv_id = full_cid
                            fb_ws_name = str(
                                fb_meta.get("project_name") or fb_meta.get("workspace_name") or ""
                            ).strip()
                        bp_fb = self.get_live_bound_project(cur_cfg)
                        allow_fb_reg = (bp_fb is None) or self._conv_matches_bound_project(
                            fb_conv_id, bp_fb, cur_bot_id
                        )
                        if allow_fb_reg:
                            reg_kwargs: dict[str, Any] = {
                                "conv_id": fb_conv_id,
                                "bot_id": cur_bot_id,
                                "chatid": chatid,
                                "userid": userid,
                                "workspace_name": "" if fb_priv else fb_ws_name,
                                "prompt_preview": "" if fb_priv else text[:120],
                                "model": "" if fb_priv else str(cur_cfg.get("remote_model") or ""),
                                "privacy_mode": fb_priv,
                            }
                            if pre_fb_id:
                                try:
                                    reg_sig = inspect.signature(self._feedback_store.register)
                                    if "feedback_id" in reg_sig.parameters or any(
                                        p.kind == inspect.Parameter.VAR_KEYWORD
                                        for p in reg_sig.parameters.values()
                                    ):
                                        reg_kwargs["feedback_id"] = pre_fb_id
                                except (TypeError, ValueError):
                                    pass
                            fb_id = self._feedback_store.register(**reg_kwargs)
                    need_fallback = False
                    stream_failed_conn = False
                    first_state = "confirmed"
                    try:
                        ack = await self._send_stream_reply(
                            ws,
                            req_id,
                            stream_id,
                            chunks[0],
                            finish=True,
                            wait_ack=True,
                            timeout=4.0,
                            template_card=inline_card,
                            feedback_id=fb_id,
                        )
                        if isinstance(ack, dict) and ack.get("errcode", 0) != 0:
                            if first_bytes > 3600:
                                self._emit_log(
                                    f"流式大消息返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动降级为 3.4KB 分段发送"
                                )
                                need_fallback = True
                            elif inline_card is not None:
                                inline_is_notice = (
                                    str(inline_card.get("card_type") or "").strip().lower() == "text_notice"
                                )
                                if inline_is_notice:
                                    self._emit_log(
                                        f"stream_with_template_card 携带 text_notice 返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动安全降级为纯 Markdown stream 回复"
                                    )
                                else:
                                    self._emit_log(
                                        f"stream_with_template_card 返回 errcode={ack.get('errcode')} ({ack.get('errmsg', '')})，自动回退纯文本 stream 并单独补发交互卡片"
                                    )
                                try:
                                    plain_ack = await self._send_stream_reply(
                                        ws,
                                        req_id,
                                        stream_id,
                                        chunks[0],
                                        finish=True,
                                        wait_ack=True,
                                        timeout=4.0,
                                        template_card=None,
                                        feedback_id=fb_id,
                                    )
                                    if isinstance(plain_ack, dict) and plain_ack.get("errcode", 0) != 0:
                                        stream_failed_conn = True
                                        last_err = f"流式回复返回 ({plain_ack.get('errcode')}): {plain_ack.get('errmsg', '')}"
                                    elif inline_is_notice:
                                        # Markdown fallback already delivered the text_notice content;
                                        # do not retry a separate proactive text_notice card.
                                        card_sent_inline = True
                                except (asyncio.TimeoutError, UnconfirmedSendError):
                                    first_state = "unconfirmed"
                                    if inline_is_notice:
                                        card_sent_inline = True
                                except Exception as plain_exc:
                                    self._emit_log(f"纯文本 stream 回退失败，改用主动消息补发: {plain_exc}")
                                    stream_failed_conn = True
                            else:
                                stream_failed_conn = True
                                last_err = f"流式回复返回 ({ack.get('errcode')}): {ack.get('errmsg', '')}"
                        elif inline_card is not None:
                            card_sent_inline = True
                    except (asyncio.TimeoutError, UnconfirmedSendError):
                        first_state = "unconfirmed"
                        if inline_card is not None:
                            card_sent_inline = True
                    except Exception as st_exc:
                        self._emit_log(f"流式回复发送失败，改用主动消息补发: {st_exc}")
                        stream_failed_conn = True

                    if stream_failed_conn:
                        fb_chunks = split_proactive_chunks(full_text, max_bytes=3400, conv_id=reply_conv_id)
                        chunks = [""] + fb_chunks
                    elif need_fallback:
                        fb_chunks = split_wecom_reply_chunks(
                            full_text,
                            first_max_bytes=3400,
                            next_max_bytes=3400,
                            conv_id=reply_conv_id,
                        )
                        fb_stream_id = stream_id if stream_state["opened"] else f"st_fb_{uuid.uuid4().hex[:10]}"
                        fb_stream_ok = True
                        first_state = "confirmed"
                        try:
                            fb_ack = await self._send_stream_reply(
                                ws,
                                req_id,
                                fb_stream_id,
                                fb_chunks[0],
                                finish=True,
                                wait_ack=True,
                                timeout=4.0,
                                feedback_id=fb_id,
                            )
                            if isinstance(fb_ack, dict) and fb_ack.get("errcode", 0) != 0:
                                fb_stream_ok = False
                        except (asyncio.TimeoutError, UnconfirmedSendError):
                            first_state = "unconfirmed"
                        except Exception:
                            fb_stream_ok = False
                        if fb_stream_ok:
                            chunks = fb_chunks
                        else:
                            chunks = [""] + fb_chunks

                    if chunks[0]:
                        all_chunks.append(chunks[0])
                        if first_state == "confirmed":
                            confirmed_cnt += 1
                            all_chunk_states.append("confirmed")
                        else:
                            unconfirmed_cnt += 1
                            all_chunk_states.append("unconfirmed")

                    stream_state["closed"] = True
                    gap = 0.6 if len(chunks) > 6 else 0.45
                    extra_list = chunks[1:]
                    for idx_e, extra in enumerate(extra_list):
                        await asyncio.sleep(gap)
                        ok_e, err_e = await self._async_send_proactive(extra, chatid_override=chatid)
                        if ok_e:
                            confirmed_cnt += 1
                            all_chunks.append(extra)
                            all_chunk_states.append("confirmed")
                        elif "未确认" in err_e or "未收到" in err_e:
                            unconfirmed_cnt += 1
                            last_err = err_e
                            all_chunks.append(extra)
                            all_chunk_states.append("unconfirmed")
                        else:
                            failed_cnt += 1
                            last_err = err_e
                            remaining_chunks = extra_list[idx_e:]
                            for rem_ch in remaining_chunks:
                                all_chunks.append(rem_ch)
                                all_chunk_states.append("unsent")
                            break

                    if (
                        reply_card is not None
                        and not card_sent_inline
                        and failed_cnt == 0
                        and str(reply_card.get("card_type") or "").strip().lower() != "text_notice"
                    ):
                        card_ok, card_detail = await self._async_send_template_card(reply_card, chatid_override=chatid)
                        if (not card_ok) and ("846607" in str(card_detail)) and response_url:
                            r_ok, r_det = await self._async_send_via_response_url(
                                response_url,
                                template_card=reply_card,
                            )
                            if r_ok:
                                card_ok, card_detail = True, "已通过 response_url 补发交互卡片"
                            else:
                                card_detail = f"{card_detail}；response_url 回退失败: {r_det}"
                        if card_ok:
                            card_title = str(((reply_card.get("main_title") or {}).get("title")) or "").strip()
                            btn_cnt = len(reply_card.get("button_list") or [])
                            self._emit_log(
                                f"已发送交互卡片 ({chatid}, type={reply_card.get('card_type')}, title={card_title or '-'}, btns={btn_cnt})"
                            )
                        else:
                            self._emit_log(f"补充发送交互卡片失败（不影响正文回复）: {card_detail}")
            else:
                proactive_card_done = False
                if reply_card is not None and reply_card_only and not stream_state["opened"]:
                    card_ok, card_detail = await self._async_send_template_card(reply_card, chatid_override=chatid)
                    if card_ok:
                        confirmed_cnt += 1
                        proactive_card_done = True
                    elif _is_unconfirmed_detail_text(card_detail):
                        unconfirmed_cnt += 1
                        last_err = card_detail
                        proactive_card_done = True
                        self._emit_log(f"主动纯卡片已发出但回执未确认，避免重复补发文本: {card_detail}")
                    else:
                        self._emit_log(f"主动纯卡片发送失败，自动回退文本发送: {card_detail}")

                if not proactive_card_done:
                    chunks = split_proactive_chunks(full_text, max_bytes=3400, conv_id=reply_conv_id)
                    gap = 0.6 if len(chunks) > 6 else 0.45
                    for idx_c, chunk in enumerate(chunks):
                        ok_e, err_e = await self._async_send_proactive(chunk, chatid_override=chatid)
                        if ok_e:
                            confirmed_cnt += 1
                            all_chunks.append(chunk)
                            all_chunk_states.append("confirmed")
                        elif "未确认" in err_e or "未收到" in err_e:
                            unconfirmed_cnt += 1
                            last_err = err_e
                            all_chunks.append(chunk)
                            all_chunk_states.append("unconfirmed")
                        else:
                            failed_cnt += 1
                            last_err = err_e
                            remaining_chunks = chunks[idx_c:]
                            for rem_ch in remaining_chunks:
                                all_chunks.append(rem_ch)
                                all_chunk_states.append("unsent")
                            break
                        if idx_c + 1 < len(chunks):
                            await asyncio.sleep(gap)

                    if (not ws.closed) and stream_state["opened"] and not stream_state["closed"] and req_id:
                        total_c = len(all_chunks) or len(chunks) or 1
                        if failed_cnt == 0 and unconfirmed_cnt == 0:
                            close_msg = "✅ 执行完成，结果已发送。"
                        elif failed_cnt == 0 and unconfirmed_cnt > 0:
                            close_msg = (
                                f"⚠️ 电脑已完成 · 发送未确认（已确认 {confirmed_cnt}/{total_c} 段）。"
                                "结果已暂存，请点击「核对送达」或发「未读」核对并重发结果（无需重新执行）。"
                            )
                        else:
                            close_msg = (
                                f"⚠️ 电脑已完成 · 结果确认 {confirmed_cnt}/{total_c} 段。"
                                "未送达结果已暂存，请点击「补发剩余」/「核对送达」或发「未读」重发结果（无需重新执行）。"
                            )
                        try:
                            await self._send_stream_reply(ws, req_id, stream_id, close_msg, finish=True)
                        except Exception:
                            pass
                        stream_state["closed"] = True

                    if (
                        reply_card is not None
                        and failed_cnt == 0
                        and str(reply_card.get("card_type") or "").strip().lower() != "text_notice"
                    ):
                        card_ok, card_detail = await self._async_send_template_card(reply_card, chatid_override=chatid)
                        if not card_ok:
                            self._emit_log(f"补充发送交互卡片失败（不影响正文回复）: {card_detail}")
        except Exception as exc:
            failed_cnt += 1
            last_err = str(exc)
            if (not all_chunks) and full_text:
                fb_ex_chunks = split_proactive_chunks(full_text, max_bytes=3400, conv_id=reply_conv_id)
                all_chunks = list(fb_ex_chunks)
                all_chunk_states = ["unsent"] * len(fb_ex_chunks)
                remaining_chunks = list(fb_ex_chunks)
            self._emit_log(f"回复企业微信结果异常: {exc}")

        # Issue 8B: Persist any non-confirmed segments from `<540s` or `>=540s` task replies to
        # `wecom_undelivered.json` and send a task-result delivery card separating "重发结果" from "重新执行".
        if failed_cnt > 0 or unconfirmed_cnt > 0:
            kept_chunks: list[str] = []
            kept_chunk_states: list[str] = []
            kept_chunk_indices: list[int] = []
            for pos_1, (ch_item, st_item) in enumerate(zip(all_chunks, all_chunk_states), 1):
                if st_item in ("unconfirmed", "unsent"):
                    kept_chunks.append(ch_item)
                    kept_chunk_states.append(st_item)
                    kept_chunk_indices.append(pos_1)
            if (not kept_chunks) and remaining_chunks:
                start_idx = confirmed_cnt + unconfirmed_cnt + 1
                for off, ch_item in enumerate(remaining_chunks):
                    kept_chunks.append(ch_item)
                    kept_chunk_states.append("unsent")
                    kept_chunk_indices.append(start_idx + off)
            if kept_chunks:
                priv_und = bool(cur_cfg.get("privacy_mode", False)) or bool(gate_meta.get("is_private_gate"))
                bp_und = self.get_live_bound_project(cur_cfg)
                proj_und = "" if priv_und else (
                    str((bp_und or {}).get("project_name") or "").strip()
                    or extract_conv_context_tag(full_text)
                )
                unsent_n_u = sum(1 for s in kept_chunk_states if s == "unsent")
                unconf_n_u = sum(1 for s in kept_chunk_states if s == "unconfirmed")
                deliv_st_u = "unconfirmed" if unconf_n_u > 0 else "unsent"
                total_c_u = len(all_chunks) or (confirmed_cnt + len(kept_chunks)) or 1
                saved_undeliv: dict[str, Any] = {}
                try:
                    saved_undeliv = add_wecom_undelivered(
                        {
                            "source_kind": "task_result",
                            "event_name": "WeComRemote",
                            "workspace": "" if priv_und else proj_und,
                            "summary": "隐私模式已隐藏" if priv_und else (text or "任务执行结果")[:60],
                            "reason": sanitize_undelivered_reason(last_err, privacy_mode=priv_und)
                            or ("暂存待补发" if priv_und else "长任务结果未全部送达"),
                            "text": "" if priv_und else "\n\n".join(kept_chunks),
                            "message": "" if priv_und else "\n\n".join(kept_chunks),
                            "chunks": [] if priv_und else list(kept_chunks),
                            "chunk_states": [] if priv_und else list(kept_chunk_states),
                            "chunk_indices": [] if priv_und else list(kept_chunk_indices),
                            "total_chunks": total_c_u,
                            "confirmed_chunks": confirmed_cnt,
                            "delivery_state": deliv_st_u,
                            "target_chatid": chatid,
                            "bot_id": cur_bot_id,
                            "conversation_id": "" if priv_und else reply_conv_id,
                            "privacy_mode": priv_und,
                            "privacy_masked": priv_und,
                        }
                    )
                except Exception as exc_su:
                    self._emit_log(f"暂存未送达任务结果失败: {exc_su}")

                saved_uid = str((saved_undeliv or {}).get("id") or "").strip()
                if (
                    saved_uid
                    and bool(cur_cfg.get("wecom_bot_interactive_cards", True))
                    and ((not ws.closed) or bool(response_url))
                ):
                    try:
                        deliv_card = build_task_result_delivery_card(
                            saved_uid,
                            total_chunks=total_c_u,
                            confirmed_chunks=confirmed_cnt,
                            unsent_chunks=unsent_n_u,
                            unconfirmed_chunks=unconf_n_u,
                            chunk_states=kept_chunk_states,
                            chunk_indices=kept_chunk_indices,
                            conv_id="" if priv_und else reply_conv_id,
                            project_name="" if priv_und else proj_und,
                            summary="" if priv_und else (text or "任务执行结果")[:40],
                            privacy_mode=priv_und,
                            verify_mode=False,
                        )
                        await self._send_proactive_card_with_response_fallback(
                            deliv_card,
                            chatid=chatid,
                            bot_id=cur_bot_id,
                            response_url=response_url,
                            context_label="任务结果补发卡片",
                        )
                    except Exception as exc_dc:
                        self._emit_log(f"发送任务结果补发卡片失败: {exc_dc}")

        # Bug 7: Send Step-1 text/voice 8h exemption confirm card after text reply
        if gate_reply_card is not None and failed_cnt == 0:
            await self._send_proactive_card_with_response_fallback(
                gate_reply_card,
                chatid=chatid,
                bot_id=cur_bot_id,
                response_url=response_url,
                context_label="审批二次确认卡片",
            )

        # Commit deferred ask reveal ONLY after full confirmed delivery to WeCom!
        reveal_rid = str(gate_meta.get("reveal_req_id") or "").strip()
        if (
            reveal_rid
            and gate_mgr_in is not None
            and confirmed_cnt > 0
            and failed_cnt == 0
            and unconfirmed_cnt == 0
        ):
            mark_rev_fn = getattr(gate_mgr_in, "mark_ask_revealed", None)
            if callable(mark_rev_fn):
                try:
                    mark_rev_fn(reveal_rid)
                except Exception as exc:
                    self._emit_log(f"提交隐私提问展开状态异常: {exc}")

        if pending_post_activation_welcome:
            await self._maybe_send_post_activation_welcome(
                chatid=chatid,
                cur_cfg=cur_cfg,
                bp=bp_msg,
                already_has_welcome_card=self._is_welcome_card(reply_card),
            )

        if failed_cnt == 0 and unconfirmed_cnt == 0:
            reply_status = "成功"
            reply_detail = f"已完成企业微信双向回复（目标：{chatid}，接口已确认）"
        elif failed_cnt == 0 and unconfirmed_cnt > 0:
            reply_status = "未确认"
            reply_detail = last_err or f"已发出但有 {unconfirmed_cnt} 段未收到企微回执（目标：{chatid}）"
        elif confirmed_cnt > 0 or unconfirmed_cnt > 0:
            reply_status = "部分成功"
            reply_detail = f"部分分段未送达（已确认 {confirmed_cnt} 段，失败 {failed_cnt} 段）：{last_err}"
        else:
            reply_status = "失败"
            reply_detail = last_err or "企业微信双向回复失败"

        priv_hist = bool(cur_cfg.get("privacy_mode", False)) or bool(gate_meta.get("is_private_gate"))
        hist_input = text or (f"[企微附件 x{len(saved_files)}]" if saved_files else "")
        bp_hist = self.get_live_bound_project(cur_cfg)
        hist_ws = str((bp_hist or {}).get("project_name") or "").strip() or "企业微信指令"
        if priv_hist:
            hist_ws = "隐私保护"
            hist_summary = "[隐私模式] 语音回复" if voice_text else "[隐私模式] 隐私消息处理"
            hist_message = "隐私模式已隐藏来信与回复内容。"
            hist_resend = ""
            hist_remaining: list[str] = []
        else:
            hist_summary = hist_input[:60]
            hist_message = f"企业微信来信：\n{hist_input}\n\n回复内容：\n{full_text}"
            hist_resend = full_text
            hist_remaining = remaining_chunks
        add_history_entry(
            {
                "event_name": "WeComRemote",
                "status": reply_status,
                "channel": "企业微信长连接",
                "workspace": hist_ws,
                "summary": hist_summary,
                "detail": reply_detail,
                "title": "企业微信远程控制",
                "message": hist_message,
                "resend_message": hist_resend,
                "target_chatid": chatid,
                "source_chatid": chatid,
                "sender_userid": userid,
                "bot_id": cur_bot_id,
                "conversation_id": reply_conv_id,
                "remaining_chunks": hist_remaining,
                "pending_retry": False,
            }
        )

    async def _execute_undelivered_replay_plan(
        self,
        chatid: str,
        scope_key: str,
        plan_items: list[dict[str, Any]],
        *,
        batch_id: str = "",
    ) -> tuple[bool, str, str, int, int, int]:
        """Deliver each claimed undelivered item full-length and confirm/restore strictly per batch & item_id."""
        cur_cfg = load_config()
        confirmed_items = 0
        unconfirmed_items = 0
        failed_items = 0
        last_err = ""
        total = len(plan_items)
        eff_batch_id = str(batch_id or "").strip()
        if not eff_batch_id and plan_items and isinstance(plan_items[0], dict):
            eff_batch_id = str(plan_items[0].get("_replay_batch_id") or "").strip()

        def _norm_prior_state(it: dict[str, Any]) -> str:
            raw_ps = str(
                it.get("_prior_state")
                or it.get("prior_delivery_state")
                or it.get("delivery_state")
                or "unsent"
            ).strip().lower()
            return "unconfirmed" if raw_ps == "unconfirmed" else "unsent"

        prior_state_by_id: dict[str, str] = {}
        for _it in plan_items:
            if isinstance(_it, dict):
                _iid = str(_it.get("id") or "").strip()
                if _iid:
                    prior_state_by_id[_iid] = _norm_prior_state(_it)

        def _confirm_item(iid: str) -> None:
            if not iid:
                return
            confirm_fn = getattr(self.controller, "confirm_replayed_undelivered", None)
            if callable(confirm_fn):
                if eff_batch_id and isinstance(self.controller, AgyController):
                    confirm_fn(scope_key, {iid}, batch_id=eff_batch_id)
                else:
                    confirm_fn(scope_key, {iid})

        def _restore_items(
            iids: set[str],
            *,
            state: str | None = None,
            reason: str = "",
            remaining_chunks: list[str] | None = None,
            chunk_states: list[str] | None = None,
            prior_states_by_id: dict[str, str] | None = None,
            chunk_states_by_id: dict[str, list[str]] | None = None,
        ) -> None:
            clean_ids = {str(x).strip() for x in iids if str(x).strip()}
            if not clean_ids:
                return
            eff_prior_map: dict[str, str] = {}
            for rid in clean_ids:
                if isinstance(prior_states_by_id, dict) and rid in prior_states_by_id:
                    eff_prior_map[rid] = "unconfirmed" if str(prior_states_by_id[rid]).strip().lower() == "unconfirmed" else "unsent"
                elif state is not None:
                    eff_prior_map[rid] = "unconfirmed" if str(state).strip().lower() == "unconfirmed" else "unsent"
                else:
                    eff_prior_map[rid] = prior_state_by_id.get(rid, "unsent")

            eff_cs_by_id: dict[str, list[str]] = {}
            if isinstance(chunk_states_by_id, dict):
                for rid, cs_list in chunk_states_by_id.items():
                    if rid in clean_ids and isinstance(cs_list, list):
                        eff_cs_by_id[rid] = list(cs_list)
            elif chunk_states is not None and len(clean_ids) == 1:
                only_id = next(iter(clean_ids))
                eff_cs_by_id[only_id] = list(chunk_states)

            restore_fn = getattr(self.controller, "restore_replayed_undelivered", None)
            if callable(restore_fn) and isinstance(self.controller, AgyController):
                supports_prior_map = False
                try:
                    sig = inspect.signature(restore_fn)
                    supports_prior_map = (
                        "prior_states_by_id" in sig.parameters
                        or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                    )
                except (TypeError, ValueError):
                    supports_prior_map = False
                if supports_prior_map or state is not None:
                    self._call_with_optional_kwargs(
                        restore_fn,
                        scope_key,
                        state=state if state is not None else "unsent",
                        batch_id=eff_batch_id,
                        item_ids=clean_ids,
                        reason=reason,
                        remaining_chunks=remaining_chunks,
                        chunk_states=chunk_states,
                        prior_states_by_id=eff_prior_map,
                        chunk_states_by_id=eff_cs_by_id or None,
                    )
                else:
                    # Group by each item's own prior_state so 'unconfirmed' is NEVER downgraded to 'unsent'
                    by_st: dict[str, set[str]] = {}
                    for rid in clean_ids:
                        st_r = eff_prior_map.get(rid, "unsent")
                        by_st.setdefault(st_r, set()).add(rid)
                    for grp_st, grp_ids in by_st.items():
                        self._call_with_optional_kwargs(
                            restore_fn,
                            scope_key,
                            state=grp_st,
                            batch_id=eff_batch_id,
                            item_ids=grp_ids,
                            reason=reason,
                            remaining_chunks=remaining_chunks if len(by_st) == 1 else None,
                            chunk_states=chunk_states if len(by_st) == 1 else None,
                        )
                return
            for rid in clean_ids:
                upd: dict[str, Any] = {
                    "delivery_state": eff_prior_map.get(rid, state or "unsent"),
                    "sending_started_at": 0.0,
                }
                if reason:
                    upd["reason"] = reason
                if remaining_chunks is not None:
                    upd["chunks"] = list(remaining_chunks)
                    cs_for_rid = eff_cs_by_id.get(rid)
                    if isinstance(cs_for_rid, list) and len(cs_for_rid) == len(remaining_chunks):
                        upd["chunk_states"] = list(cs_for_rid)
                    else:
                        upd["chunk_states"] = ["unsent"] * len(remaining_chunks)
                elif rid in eff_cs_by_id:
                    upd["chunk_states"] = list(eff_cs_by_id[rid])
                update_wecom_undelivered(rid, upd)

        handled_ids: set[str] = set()
        try:
            for idx, item in enumerate(plan_items, 1):
                item_id = str(item.get("id") or "").strip()
                prior_state = prior_state_by_id.get(item_id, _norm_prior_state(item))
                replay_mode = str(item.get("_replay_mode") or "all_pending").strip().lower()
                ts_str = str(item.get("timestamp") or "").strip()
                item_conv_id = str(item.get("conversation_id") or "").strip()

                raw_chunks = [str(c).strip() for c in (item.get("chunks") or []) if str(c or "").strip()]
                raw_chunk_states = (
                    [str(s or "").strip().lower() for s in item.get("chunk_states")]
                    if isinstance(item.get("chunk_states"), list)
                    else []
                )
                is_priv_probe = is_undelivered_item_private(item, cur_cfg)

                # Bug 8 / Issue 8B: Chunk-aware replay for 'unsent_only' preserves 'unconfirmed' chunks untouched
                preserved_unconfirmed_chunks: list[str] = []
                selected_chunks: list[str] | None = None
                if (not is_priv_probe) and replay_mode == "unsent_only":
                    if raw_chunks and len(raw_chunk_states) == len(raw_chunks):
                        preserved_unconfirmed_chunks = [
                            ch for ch, st in zip(raw_chunks, raw_chunk_states) if st == "unconfirmed"
                        ]
                        unsent_only_chunks = [
                            ch for ch, st in zip(raw_chunks, raw_chunk_states) if st == "unsent"
                        ]
                        if not unsent_only_chunks:
                            if preserved_unconfirmed_chunks:
                                if item_id:
                                    await asyncio.to_thread(
                                        _restore_items,
                                        {item_id},
                                        state="unconfirmed",
                                        remaining_chunks=preserved_unconfirmed_chunks,
                                        chunk_states=["unconfirmed"] * len(preserved_unconfirmed_chunks),
                                    )
                                    handled_ids.add(item_id)
                                unconfirmed_items += 1
                                continue
                            if item_id:
                                await asyncio.to_thread(_confirm_item, item_id)
                                handled_ids.add(item_id)
                            confirmed_items += 1
                            continue
                        selected_chunks = unsent_only_chunks
                    elif prior_state == "unconfirmed":
                        if item_id:
                            await asyncio.to_thread(
                                _restore_items,
                                {item_id},
                                state="unconfirmed",
                            )
                            handled_ids.add(item_id)
                        unconfirmed_items += 1
                        continue

                # Bug 2: Unified privacy-safe rendering (zero workspace/path/plaintext leak when private)
                full_redacted, safe_chunks, safe_reason, is_priv = render_undelivered_item_for_send(
                    item,
                    cur_cfg,
                    chunks_override=selected_chunks,
                )
                reason_str = safe_reason or (
                    "暂存待补发" if is_priv else str(item.get("reason") or "断线暂存").strip()
                )
                body_txt = "\n\n".join(safe_chunks) if safe_chunks else str(full_redacted or "").strip()
                if not body_txt:
                    if preserved_unconfirmed_chunks and (not is_priv):
                        if item_id:
                            await asyncio.to_thread(
                                _restore_items,
                                {item_id},
                                state="unconfirmed",
                                remaining_chunks=preserved_unconfirmed_chunks,
                                chunk_states=["unconfirmed"] * len(preserved_unconfirmed_chunks),
                            )
                            handled_ids.add(item_id)
                        unconfirmed_items += 1
                    else:
                        if item_id:
                            await asyncio.to_thread(_confirm_item, item_id)
                            handled_ids.add(item_id)
                        confirmed_items += 1
                    continue

                dup_warn = (
                    "⚠️ 该条此前状态为「未确认」，本次按你的确认重发结果（若此前已收到可能出现重复）。\n"
                    if (
                        (prior_state == "unconfirmed" or "unconfirmed" in raw_chunk_states)
                        and not preserved_unconfirmed_chunks
                    )
                    else ""
                )
                header = (
                    f"{dup_warn}📬 断线补发 [{idx}/{total}]"
                    + (f" ({ts_str} · {reason_str})" if ts_str else f" ({reason_str})")
                    + "\n\n"
                )
                send_res = await self._async_send_proactive_detailed(
                    header + body_txt,
                    chatid_override=chatid,
                    conv_id=item_conv_id,
                )
                sent_all_chunks = list(send_res.get("all_chunks") or [])
                sent_chunk_states = list(send_res.get("chunk_states") or [])

                if send_res.get("ok"):
                    if preserved_unconfirmed_chunks and (not is_priv):
                        unconfirmed_items += 1
                        if item_id:
                            await asyncio.to_thread(
                                _restore_items,
                                {item_id},
                                state="unconfirmed",
                                reason="未发分段已补发，剩余未确认分段待核对",
                                remaining_chunks=preserved_unconfirmed_chunks,
                                chunk_states=["unconfirmed"] * len(preserved_unconfirmed_chunks),
                            )
                            handled_ids.add(item_id)
                    else:
                        confirmed_items += 1
                        if item_id:
                            await asyncio.to_thread(_confirm_item, item_id)
                            handled_ids.add(item_id)
                elif send_res.get("status") in ("未确认", "部分成功"):
                    unconfirmed_items += 1
                    raw_err = str(send_res.get("detail") or "已发出但未收到企微回执")
                    last_err = (
                        sanitize_undelivered_reason(raw_err, privacy_mode=True, item=item) or "未收到企微回执"
                        if is_priv
                        else raw_err
                    )
                    rem_ch_out: list[str] | None = None
                    rem_st_out: list[str] | None = None
                    if not is_priv:
                        if sent_all_chunks and len(sent_chunk_states) == len(sent_all_chunks):
                            rem_ch_build = list(preserved_unconfirmed_chunks)
                            rem_st_build = ["unconfirmed"] * len(preserved_unconfirmed_chunks)
                            for ch_s, st_s in zip(sent_all_chunks, sent_chunk_states):
                                if st_s in ("unconfirmed", "unsent"):
                                    rem_ch_build.append(ch_s)
                                    rem_st_build.append(st_s)
                            if rem_ch_build:
                                rem_ch_out = rem_ch_build
                                rem_st_out = rem_st_build
                        else:
                            rem_plain = list(send_res.get("remaining_chunks") or [])
                            if preserved_unconfirmed_chunks or rem_plain:
                                rem_ch_out = list(preserved_unconfirmed_chunks) + rem_plain
                                rem_st_out = (["unconfirmed"] * len(preserved_unconfirmed_chunks)) + (
                                    ["unsent"] * len(rem_plain)
                                )
                    has_unconf_piece = (
                        bool(preserved_unconfirmed_chunks)
                        or prior_state == "unconfirmed"
                        or send_res.get("status") == "未确认"
                        or int(send_res.get("unconfirmed_chunks") or 0) > 0
                        or (isinstance(rem_st_out, list) and "unconfirmed" in rem_st_out)
                    )
                    item_restore_st = "unconfirmed" if has_unconf_piece else "unsent"
                    if item_id:
                        await asyncio.to_thread(
                            _restore_items,
                            {item_id},
                            state=item_restore_st,
                            reason=last_err,
                            remaining_chunks=rem_ch_out,
                            chunk_states=rem_st_out,
                        )
                        handled_ids.add(item_id)
                    ws_down = self._ws is None or self._ws.closed or not self._connected
                    err_code = int(send_res.get("errcode") or 0)
                    unconf_transport = (
                        int(send_res.get("unconfirmed_chunks") or 0) > 0
                        or send_res.get("status") == "未确认"
                    )
                    if ws_down or unconf_transport or err_code == WECOM_ERR_PROACTIVE_LIMIT:
                        rest_ids = {
                            str(r.get("id") or "").strip()
                            for r in plan_items[idx:]
                            if str(r.get("id") or "").strip()
                        }
                        if rest_ids:
                            await asyncio.to_thread(
                                _restore_items,
                                rest_ids,
                                state=None,
                                prior_states_by_id={
                                    rid: prior_state_by_id.get(rid, "unsent") for rid in rest_ids
                                },
                            )
                            handled_ids.update(rest_ids)
                        break
                else:
                    failed_items += 1
                    raw_err = str(send_res.get("detail") or "发送失败")
                    last_err = (
                        sanitize_undelivered_reason(raw_err, privacy_mode=True, item=item)
                        or "发送失败（隐私模式已隐藏错误详情）"
                        if is_priv
                        else raw_err
                    )
                    if item_id:
                        await asyncio.to_thread(
                            _restore_items,
                            {item_id},
                            state=prior_state,
                            reason=last_err,
                            prior_states_by_id={item_id: prior_state},
                        )
                        handled_ids.add(item_id)
                    ws_down = self._ws is None or self._ws.closed or not self._connected
                    err_code = int(send_res.get("errcode") or 0)
                    if ws_down or err_code == WECOM_ERR_PROACTIVE_LIMIT:
                        rest_ids = {
                            str(r.get("id") or "").strip()
                            for r in plan_items[idx:]
                            if str(r.get("id") or "").strip()
                        }
                        if rest_ids:
                            await asyncio.to_thread(
                                _restore_items,
                                rest_ids,
                                state=None,
                                prior_states_by_id={
                                    rid: prior_state_by_id.get(rid, "unsent") for rid in rest_ids
                                },
                            )
                            handled_ids.update(rest_ids)
                        break
                if idx < total:
                    await asyncio.sleep(0.45)
        finally:
            unhandled = {
                str(it.get("id") or "").strip()
                for it in plan_items
                if isinstance(it, dict)
                and str(it.get("id") or "").strip()
                and str(it.get("id") or "").strip() not in handled_ids
            }
            if unhandled:
                try:
                    await asyncio.to_thread(
                        _restore_items,
                        unhandled,
                        state=None,
                        prior_states_by_id={
                            rid: prior_state_by_id.get(rid, "unsent") for rid in unhandled
                        },
                    )
                except Exception:
                    pass
            if eff_batch_id:
                clear_rep = getattr(self.controller, "clear_replayed_undelivered", None)
                if callable(clear_rep) and isinstance(self.controller, AgyController):
                    clear_rep(scope_key, batch_id=eff_batch_id)

        if failed_items == 0 and unconfirmed_items == 0:
            return (
                True,
                "成功",
                f"已补发并确认 {confirmed_items}/{total} 条断线暂存通知（完整正文，无截断）",
                confirmed_items,
                unconfirmed_items,
                failed_items,
            )
        if confirmed_items > 0:
            return (
                False,
                "部分成功",
                f"已确认 {confirmed_items}/{total} 条，未确认 {unconfirmed_items} 条，失败 {failed_items} 条（未确认与失败记录均已保留）：{last_err}",
                confirmed_items,
                unconfirmed_items,
                failed_items,
            )
        if unconfirmed_items > 0:
            return (
                False,
                "未确认",
                f"已确认 {confirmed_items}/{total} 条，未确认 {unconfirmed_items} 条，失败 {failed_items} 条（未删除未确认记录，请核对后再决定是否重发）：{last_err}",
                confirmed_items,
                unconfirmed_items,
                failed_items,
            )
        return (
            False,
            "失败",
            f"断线暂存补发失败（已完整保留暂存记录）：{last_err}",
            confirmed_items,
            unconfirmed_items,
            failed_items,
        )

    # ------------------------------------------------------------------
    # Proactive Push (aibot_send_msg — NO context_token expiry!)
    # ------------------------------------------------------------------
    async def _async_send_proactive_detailed(
        self,
        text: str,
        chatid_override: str = "",
        conv_id: str = "",
    ) -> dict[str, Any]:
        ws = getattr(self, "_ws", None)
        cfg = load_config()
        chatid = (chatid_override or self.get_effective_default_chatid(cfg)).strip()
        eff_bot_id = self.get_effective_bot_id(cfg)
        is_primary = bool(getattr(self, "is_primary", True))
        bot_label = str(getattr(self, "bot_label", "主机器人") or "主机器人")

        if ws is None or ws.closed or not bool(getattr(self, "_connected", False)):
            return {
                "ok": False,
                "status": "失败",
                "detail": f"{bot_label}长连接未在线" if not is_primary else "企业微信智能机器人长连接未在线",
                "chatid": chatid,
                "bot_id": eff_bot_id,
                "errcode": 0,
                "total_chunks": 0,
                "confirmed_chunks": 0,
                "unconfirmed_chunks": 0,
                "failed_chunks": 1,
                "chunk_results": [],
                "remaining_chunks": [],
                "all_chunks": [],
                "chunk_states": [],
            }

        if not chatid:
            return {
                "ok": False,
                "status": "失败",
                "detail": "尚未绑定企业微信接收人（请先在企业微信给机器人发消息，再在电脑端确认授权并绑定目标）",
                "chatid": "",
                "bot_id": eff_bot_id,
                "errcode": 0,
                "total_chunks": 0,
                "confirmed_chunks": 0,
                "unconfirmed_chunks": 0,
                "failed_chunks": 1,
                "chunk_results": [],
                "remaining_chunks": [],
                "all_chunks": [],
                "chunk_states": [],
            }

        chunks = split_proactive_chunks(text, max_bytes=3600, conv_id=conv_id)
        chunk_states: list[str] = ["unsent"] * len(chunks)
        chunk_results: list[dict[str, Any]] = []
        confirmed = 0
        unconfirmed = 0
        failed = 0
        remaining: list[str] = []
        last_err = ""
        last_errcode = 0

        for idx, chunk in enumerate(chunks):
            req_id = f"push_{uuid.uuid4().hex[:12]}"
            frame = {
                "cmd": "aibot_send_msg",
                "headers": {"req_id": req_id},
                "body": {
                    "chatid": chatid,
                    "msgtype": "markdown",
                    "markdown": {"content": chunk},
                },
            }
            try:
                await self._pace_proactive_send(0.2)
                ack = await self._send_frame(ws, frame, wait_ack=True, timeout=10.0)
                if isinstance(ack, dict) and ack.get("errcode", 0) != 0:
                    raw_code = ack.get("errcode")
                    try:
                        code_int = int(raw_code)
                    except (TypeError, ValueError):
                        code_int = 0
                    last_errcode = code_int
                    if code_int == WECOM_ERR_PROACTIVE_LIMIT:
                        self._mark_chat_needs_activation(chatid)
                    err_s = format_wecom_send_error(
                        "企业微信推送失败",
                        raw_code,
                        ack.get("errmsg", ""),
                        chat_activated=self._is_chat_activated(chatid),
                    )
                    chunk_states[idx] = "unsent"
                    chunk_results.append({"index": idx + 1, "state": "failed", "detail": err_s})
                    failed += 1
                    last_err = err_s
                    remaining = chunks[idx:]
                    break
                self._mark_chat_activated(chatid)
                chunk_states[idx] = "confirmed"
                chunk_results.append({"index": idx + 1, "state": "confirmed", "detail": "接口已确认"})
                confirmed += 1
            except UnconfirmedSendError as uexc:
                err_s = f"第 {idx + 1}/{len(chunks)} 段已写入连接但断开前未收到企微回执（状态未确认）"
                chunk_states[idx] = "unconfirmed"
                chunk_results.append({"index": idx + 1, "state": "unconfirmed", "detail": str(uexc) or err_s})
                unconfirmed += 1
                last_err = err_s
                remaining = chunks[idx + 1 :]
                break
            except asyncio.TimeoutError:
                err_s = (
                    f"第 {idx + 1}/{len(chunks)} 段已发出但连接断开前未收到企微回执（状态未确认）"
                    if ws.closed
                    else f"第 {idx + 1}/{len(chunks)} 段已发出但未收到企业微信回执"
                )
                chunk_states[idx] = "unconfirmed"
                chunk_results.append({"index": idx + 1, "state": "unconfirmed", "detail": err_s})
                unconfirmed += 1
                last_err = err_s
                if ws.closed:
                    remaining = chunks[idx + 1 :]
                    break
            except ConnectionError:
                err_s = "企业微信推送时连接已断开"
                chunk_states[idx] = "unsent"
                chunk_results.append({"index": idx + 1, "state": "failed", "detail": err_s})
                failed += 1
                last_err = err_s
                remaining = chunks[idx:]
                break
            except asyncio.CancelledError:
                if self._stop_flag:
                    raise
                err_s = "企业微信推送时连接已断开"
                chunk_states[idx] = "unsent"
                chunk_results.append({"index": idx + 1, "state": "failed", "detail": err_s})
                failed += 1
                last_err = err_s
                remaining = chunks[idx:]
                break
            except Exception as exc:
                err_s = f"企业微信主动推送异常：{exc}"
                chunk_states[idx] = "unsent"
                chunk_results.append({"index": idx + 1, "state": "failed", "detail": err_s})
                failed += 1
                last_err = err_s
                remaining = chunks[idx:]
                break
            if idx + 1 < len(chunks):
                await asyncio.sleep(0.4)

        total = len(chunks)
        bot_tag = f"[{self.bot_label}] " if not self.is_primary else ""
        if failed == 0 and unconfirmed == 0 and not remaining:
            status = "成功"
            ok = True
            detail = f"{bot_tag}已通过企业微信长连接推送至 {chatid}（接口已确认 {confirmed}/{total} 段）"
        elif failed == 0 and unconfirmed > 0 and not remaining:
            status = "未确认"
            ok = False
            detail = f"{bot_tag}已发送至 {chatid} 但有 {unconfirmed}/{total} 段未收到企微回执（状态未确认，请核对后再决定是否补发）"
        elif confirmed > 0 or unconfirmed > 0:
            status = "部分成功"
            ok = False
            detail = f"{bot_tag}分段推送未全部确认（已确认 {confirmed}/{total}，未确认 {unconfirmed}，剩余 {len(remaining)} 段未发）：{last_err}"
        else:
            status = "失败"
            ok = False
            detail = f"{bot_tag}{last_err or '企业微信主动推送失败'}"

        return {
            "ok": ok,
            "status": status,
            "detail": detail,
            "chatid": chatid,
            "bot_id": eff_bot_id,
            "errcode": last_errcode,
            "total_chunks": total,
            "confirmed_chunks": confirmed,
            "unconfirmed_chunks": unconfirmed,
            "failed_chunks": failed,
            "chunk_results": chunk_results,
            "remaining_chunks": remaining,
            "all_chunks": list(chunks),
            "chunk_states": list(chunk_states),
        }

    async def _async_send_proactive(
        self,
        text: str,
        chatid_override: str = "",
        conv_id: str = "",
    ) -> tuple[bool, str]:
        res = await self._async_send_proactive_detailed(text, chatid_override=chatid_override, conv_id=conv_id)
        return bool(res["ok"]), str(res["detail"])

    async def _async_send_template_card_detailed(
        self,
        template_card: dict[str, Any],
        chatid_override: str = "",
        *,
        allow_auto_fallback: bool = True,
    ) -> tuple[bool, str, int]:
        if not isinstance(template_card, dict) or not template_card:
            return False, "无效的卡片内容", 0
        ws = self._ws
        cfg = load_config()
        chatid = (chatid_override or self.get_effective_default_chatid(cfg)).strip()
        if ws is None or ws.closed or not self._connected:
            return False, (f"{self.bot_label}长连接未在线" if not self.is_primary else "企业微信智能机器人长连接未在线"), 0
        if not chatid:
            return False, "尚未绑定企业微信接收人", 0

        self._remember_card(template_card)
        frame = {
            "cmd": "aibot_send_msg",
            "headers": {"req_id": f"card_{uuid.uuid4().hex[:12]}"},
            "body": {
                "chatid": chatid,
                "msgtype": "template_card",
                "template_card": template_card,
            },
        }
        try:
            await self._pace_proactive_send(0.2)
            ack = await self._send_frame(ws, frame, wait_ack=True, timeout=10.0)
            if isinstance(ack, dict) and ack.get("errcode", 0) != 0:
                tid = str(template_card.get("task_id") or "").strip()
                if tid:
                    self._sent_cards.pop(tid, None)
                raw_code = ack.get("errcode")
                try:
                    code_int = int(raw_code)
                except (TypeError, ValueError):
                    code_int = 0
                # Only advanced interactive cards degrade to button_interaction;
                # zero-button `text_notice` cards must NEVER be downgraded to button cards.
                ctype = str(template_card.get("card_type") or "").strip().lower()
                if (
                    allow_auto_fallback
                    and code_int != WECOM_ERR_PROACTIVE_LIMIT
                    and ctype in ("vote_interaction", "multiple_interaction")
                ):
                    fb_card = convert_advanced_card_to_button_fallback(template_card)
                    if isinstance(fb_card, dict) and fb_card:
                        self._emit_log(
                            f"高级卡片返回 errcode={raw_code} ({ack.get('errmsg', '')})，自动回退为 button_interaction 卡片"
                        )
                        self._remember_card(fb_card)
                        fb_frame = {
                            "cmd": "aibot_send_msg",
                            "headers": {"req_id": f"card_fb_{uuid.uuid4().hex[:10]}"},
                            "body": {
                                "chatid": chatid,
                                "msgtype": "template_card",
                                "template_card": fb_card,
                            },
                        }
                        try:
                            await self._pace_proactive_send(0.2)
                            fb_ack = await self._send_frame(ws, fb_frame, wait_ack=True, timeout=10.0)
                        except (UnconfirmedSendError, asyncio.TimeoutError):
                            return False, "降级交互卡片已发出但未收到企业微信回执（状态未确认）", 0
                        except ConnectionError:
                            fb_tid = str(fb_card.get("task_id") or "").strip()
                            if fb_tid:
                                self._sent_cards.pop(fb_tid, None)
                            return False, "发送降级卡片时企业微信长连接已断开", 0
                        except asyncio.CancelledError:
                            fb_tid = str(fb_card.get("task_id") or "").strip()
                            if fb_tid:
                                self._sent_cards.pop(fb_tid, None)
                            if self._stop_flag:
                                raise
                            return False, "发送降级卡片时企业微信长连接已断开", 0
                        except Exception as fb_exc:
                            fb_tid = str(fb_card.get("task_id") or "").strip()
                            if fb_tid:
                                self._sent_cards.pop(fb_tid, None)
                            return False, f"企业微信发送降级卡片异常：{fb_exc}", 0

                        if isinstance(fb_ack, dict) and fb_ack.get("errcode", 0) != 0:
                            fb_tid = str(fb_card.get("task_id") or "").strip()
                            if fb_tid:
                                self._sent_cards.pop(fb_tid, None)
                            fb_raw_code = fb_ack.get("errcode")
                            try:
                                fb_code_int = int(fb_raw_code)
                            except (TypeError, ValueError):
                                fb_code_int = 0
                            if fb_code_int == WECOM_ERR_PROACTIVE_LIMIT:
                                self._mark_chat_needs_activation(chatid)
                            return (
                                False,
                                format_wecom_send_error(
                                    "企业微信发送卡片失败",
                                    fb_raw_code,
                                    fb_ack.get("errmsg", ""),
                                    chat_activated=self._is_chat_activated(chatid),
                                ),
                                fb_code_int,
                            )
                        self._mark_chat_activated(chatid)
                        return True, f"已向 {chatid} 发送交互卡片（已自动降级为按钮卡片）", 0
                if code_int == WECOM_ERR_PROACTIVE_LIMIT:
                    self._mark_chat_needs_activation(chatid)
                return (
                    False,
                    format_wecom_send_error(
                        "企业微信发送卡片失败",
                        raw_code,
                        ack.get("errmsg", ""),
                        chat_activated=self._is_chat_activated(chatid),
                    ),
                    code_int,
                )
            self._mark_chat_activated(chatid)
            return True, f"已向 {chatid} 发送交互卡片", 0
        except UnconfirmedSendError:
            return False, "交互卡片已发出但连接断开前未收到企业微信回执（状态未确认）", 0
        except asyncio.TimeoutError:
            return False, "交互卡片已发出但未收到企业微信回执（状态未确认）", 0
        except ConnectionError:
            tid = str(template_card.get("task_id") or "").strip()
            if tid:
                self._sent_cards.pop(tid, None)
            return False, "发送卡片时企业微信长连接已断开", 0
        except asyncio.CancelledError:
            tid = str(template_card.get("task_id") or "").strip()
            if tid:
                self._sent_cards.pop(tid, None)
            if self._stop_flag:
                raise
            return False, "发送卡片时企业微信长连接已断开", 0
        except Exception as exc:
            tid = str(template_card.get("task_id") or "").strip()
            if tid:
                self._sent_cards.pop(tid, None)
            return False, f"企业微信发送卡片异常：{exc}", 0

    async def _async_send_template_card(
        self,
        template_card: dict[str, Any],
        chatid_override: str = "",
        *,
        allow_auto_fallback: bool = True,
    ) -> tuple[bool, str]:
        ok, detail, _code = await self._async_send_template_card_detailed(
            template_card,
            chatid_override=chatid_override,
            allow_auto_fallback=allow_auto_fallback,
        )
        return ok, detail

    # ------------------------------------------------------------------
    # Chunked Media Upload & File Sending (aibot_upload_media_* + aibot_send_msg)
    # ------------------------------------------------------------------
    @staticmethod
    def _safe_wecom_filename(name: str) -> str:
        raw = (name or "file.bin").strip()
        if len(raw.encode("utf-8")) <= 250:
            return raw
        p = Path(raw)
        ext = p.suffix
        stem = p.stem
        budget = max(20, 245 - len(ext.encode("utf-8")))
        return (truncate_utf8_bytes(stem, budget) or "file") + ext

    async def _async_upload_media(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        file_path: Path,
        media_type: str = "file",
    ) -> tuple[bool, str]:
        if not file_path.is_file():
            return False, f"文件不存在：{file_path}"
        max_bytes = MAX_WECOM_MEDIA_BYTES.get(media_type, MAX_WECOM_FILE_BYTES)
        try:
            pre_size = file_path.stat().st_size
        except OSError as exc:
            return False, f"读取文件属性失败：{exc}"
        if pre_size > max_bytes:
            return (
                False,
                f"文件过大（{format_file_size(pre_size)}），超过企业微信智能机器人 {media_type} 类型 {format_file_size(max_bytes)} 单文件上限",
            )

        def _read_and_hash() -> tuple[bytes, str]:
            with file_path.open("rb") as fh:
                raw = fh.read(max_bytes + 1)
            return raw, hashlib.md5(raw).hexdigest()

        try:
            raw_bytes, md5_hex = await asyncio.to_thread(_read_and_hash)
        except OSError as exc:
            return False, f"读取文件失败：{exc}"

        total_size = len(raw_bytes)
        if total_size < 5:
            return False, f"文件过小（{total_size} 字节，企业微信要求文件至少 5 字节）"
        if total_size > max_bytes:
            return (
                False,
                f"文件过大（{format_file_size(total_size)}），超过企业微信智能机器人 {media_type} 类型 {format_file_size(max_bytes)} 单文件上限",
            )

        total_chunks = math.ceil(total_size / UPLOAD_CHUNK_BYTES)
        if total_chunks > 100:
            return False, f"分片数（{total_chunks}）超过企业微信 100 片上限"

        fname = self._safe_wecom_filename(file_path.name)

        # 1. aibot_upload_media_init
        init_frame = {
            "cmd": "aibot_upload_media_init",
            "headers": {"req_id": f"up_init_{uuid.uuid4().hex[:12]}"},
            "body": {
                "type": media_type,
                "filename": fname,
                "total_size": total_size,
                "total_chunks": total_chunks,
                "md5": md5_hex,
            },
        }
        try:
            init_ack = await self._send_frame(ws, init_frame, wait_ack=True, timeout=15.0)
        except asyncio.CancelledError:
            if self._stop_flag:
                raise
            return False, "初始化文件上传时连接已断开"
        except Exception as exc:
            return False, f"初始化文件上传失败：{exc}"
        if not isinstance(init_ack, dict) or init_ack.get("errcode", 0) != 0:
            code = init_ack.get("errcode") if isinstance(init_ack, dict) else "none"
            msg = init_ack.get("errmsg") if isinstance(init_ack, dict) else str(init_ack)
            return False, f"初始化上传被企微拒绝 ({code}): {msg}"

        init_body = init_ack.get("body") if isinstance(init_ack.get("body"), dict) else {}
        upload_id = str(init_body.get("upload_id") or init_ack.get("upload_id") or "").strip()
        if not upload_id:
            return False, f"初始化上传未返回 upload_id：{str(init_ack)[:160]}"

        self._emit_log(f"开始分片上传文件 {fname} ({format_file_size(total_size)}, {total_chunks}片)...")

        # 2. aibot_upload_media_chunk (0 .. total_chunks - 1)
        for idx in range(total_chunks):
            start = idx * UPLOAD_CHUNK_BYTES
            chunk_bytes = raw_bytes[start : start + UPLOAD_CHUNK_BYTES]
            b64 = base64.b64encode(chunk_bytes).decode("ascii")
            chunk_frame = {
                "cmd": "aibot_upload_media_chunk",
                "headers": {"req_id": f"up_chk_{idx}_{uuid.uuid4().hex[:8]}"},
                "body": {
                    "upload_id": upload_id,
                    "chunk_index": idx,
                    "base64_data": b64,
                },
            }
            try:
                chk_ack = await self._send_frame(ws, chunk_frame, wait_ack=True, timeout=25.0)
            except asyncio.CancelledError:
                if self._stop_flag:
                    raise
                return False, f"上传第 {idx + 1}/{total_chunks} 分片时连接已断开"
            except Exception as exc:
                return False, f"上传第 {idx + 1}/{total_chunks} 分片失败：{exc}"
            if isinstance(chk_ack, dict) and chk_ack.get("errcode", 0) != 0:
                return False, f"第 {idx + 1}/{total_chunks} 分片上传被拒 ({chk_ack.get('errcode')}): {chk_ack.get('errmsg', '')}"

        # 3. aibot_upload_media_finish
        fin_frame = {
            "cmd": "aibot_upload_media_finish",
            "headers": {"req_id": f"up_fin_{uuid.uuid4().hex[:12]}"},
            "body": {"upload_id": upload_id},
        }
        try:
            fin_ack = await self._send_frame(ws, fin_frame, wait_ack=True, timeout=25.0)
        except asyncio.CancelledError:
            if self._stop_flag:
                raise
            return False, "完成文件上传合并时连接已断开"
        except Exception as exc:
            return False, f"完成文件上传合并失败：{exc}"
        if not isinstance(fin_ack, dict) or fin_ack.get("errcode", 0) != 0:
            code = fin_ack.get("errcode") if isinstance(fin_ack, dict) else "none"
            msg = fin_ack.get("errmsg") if isinstance(fin_ack, dict) else str(fin_ack)
            return False, f"文件合并校验失败 ({code}): {msg}"

        fin_body = fin_ack.get("body") if isinstance(fin_ack.get("body"), dict) else {}
        media_id = str(fin_body.get("media_id") or fin_ack.get("media_id") or "").strip()
        if not media_id:
            return False, f"上传完成但未返回 media_id：{str(fin_ack)[:160]}"
        return True, media_id

    async def _async_send_file_detailed(
        self,
        file_path: str | Path,
        chatid_override: str = "",
        media_type: str = "file",
    ) -> tuple[bool, str, int]:
        ws = self._ws
        if ws is None or ws.closed or not self._connected:
            return False, "企业微信智能机器人长连接未在线", 0

        cfg = load_config()
        privacy_mode = bool(cfg.get("privacy_mode", False))
        chatid = (chatid_override or self.get_effective_default_chatid(cfg)).strip()
        if not chatid:
            return False, "尚未绑定企业微信接收人", 0

        p = Path(file_path)
        shown_file_ref = "隐私文件" if privacy_mode else f"文件「{p.name}」"
        try:
            file_size = p.stat().st_size
        except OSError:
            file_size = 0
        raw_req_type = (media_type or "file").strip().lower()
        try:
            resolved_type = resolve_wecom_media_type(p, raw_req_type)
        except ValueError as exc:
            return False, str(exc), 0

        async def _upload_and_send(mtype: str) -> tuple[bool, str, bool, int]:
            """Returns (ok, detail, allow_auto_fallback_to_file, errcode)."""
            ok_up, media_or_err = await self._async_upload_media(ws, p, media_type=mtype)
            if not ok_up:
                self._emit_log(f"文件上传失败 ({p.name}, type={mtype}): {media_or_err}")
                can_fb = any(k in media_or_err for k in ("被企微拒绝", "校验失败", "分片上传被拒", "超过企业微信"))
                return False, media_or_err, can_fb, 0

            send_frame = {
                "cmd": "aibot_send_msg",
                "headers": {"req_id": f"send_file_{uuid.uuid4().hex[:12]}"},
                "body": {
                    "chatid": chatid,
                    "msgtype": mtype,
                    mtype: {"media_id": media_or_err},
                },
            }
            try:
                ack = await self._send_frame(ws, send_frame, wait_ack=True, timeout=15.0)
                if isinstance(ack, dict) and ack.get("errcode", 0) != 0:
                    raw_code = ack.get("errcode")
                    try:
                        code_int = int(raw_code)
                    except (TypeError, ValueError):
                        code_int = 0
                    if code_int == WECOM_ERR_PROACTIVE_LIMIT:
                        self._mark_chat_needs_activation(chatid)
                    err_txt = format_wecom_send_error(
                        "发送文件消息失败",
                        raw_code,
                        ack.get("errmsg", ""),
                        chat_activated=self._is_chat_activated(chatid),
                    )
                    return False, err_txt, (code_int != WECOM_ERR_PROACTIVE_LIMIT), code_int
                self._mark_chat_activated(chatid)
            except UnconfirmedSendError:
                return False, f"{shown_file_ref}已提交发送但连接断开前未收到企业微信回执（状态未确认）", False, 0
            except asyncio.TimeoutError:
                return False, f"{shown_file_ref}已提交发送但未收到企业微信回执（状态未确认）", False, 0
            except ConnectionError:
                return False, "发送文件时企业微信长连接已断开", False, 0
            except asyncio.CancelledError:
                if self._stop_flag:
                    raise
                return False, "发送文件时企业微信长连接已断开", False, 0
            except Exception as exc:
                return False, f"发送文件消息异常：{exc}", False, 0
            return True, "", False, 0

        ok_send, err_send, can_fb, send_errcode = await _upload_and_send(resolved_type)
        if (not ok_send) and raw_req_type == "auto" and resolved_type == "image" and can_fb:
            self._emit_log(f"图片按 image 发送被企微拒绝，自动回退为 file 附件重发 ({p.name}): {err_send}")
            resolved_type = "file"
            ok_send, err_send, _, send_errcode = await _upload_and_send("file")

        if not ok_send:
            return False, err_send, send_errcode

        sz_txt = format_file_size(file_size)
        kind_txt = "图片" if resolved_type == "image" else "文件"
        log_name = "隐私文件" if privacy_mode else p.name
        self._emit_log(f"已发送{kind_txt}到企业微信 ({chatid}, type={resolved_type}): {log_name} ({sz_txt})")
        bot_tag = f"[{self.bot_label}] " if not self.is_primary else ""
        if privacy_mode:
            return True, f"{bot_tag}已将隐私{kind_txt} ({sz_txt}) 直接发送到你的企业微信！", 0
        return True, f"{bot_tag}已将{kind_txt}「{p.name}」({sz_txt}) 直接发送到你的企业微信！", 0

    async def _async_send_file(
        self,
        file_path: str | Path,
        chatid_override: str = "",
        media_type: str = "file",
    ) -> tuple[bool, str]:
        ok, detail, _code = await self._async_send_file_detailed(
            file_path,
            chatid_override=chatid_override,
            media_type=media_type,
        )
        return ok, detail


class WeComBotPool:
    """Multi-bot WeCom WebSocket pool hosting the primary bot plus N project-bound 1-on-1 bots."""

    def __init__(
        self,
        controller: AgyController | None = None,
        on_status: Callable[[bool, str], None] | None = None,
        on_pool_change: Callable[[], None] | None = None,
        on_log: Callable[[str], None] | None = None,
        on_sender_seen: Callable[[str], None] | None = None,
        on_chatid_bound: Callable[[str], None] | None = None,
        on_pairing_candidate: Callable[[str, str, str], None] | None = None,
        on_activity: Callable[[str], None] | None = None,
        on_inbound_saved: Callable[[list[dict[str, Any]], Path], None] | None = None,
        on_config_changed: Callable[[], None] | None = None,
        gate_manager: Any = None,
    ) -> None:
        self._on_status = on_status or (lambda _ok, _txt: None)
        self._on_pool_change = on_pool_change or (lambda: None)
        self._on_log = on_log or (lambda _m: None)
        self._on_sender_seen = on_sender_seen or (lambda _u: None)
        self._on_chatid_bound = on_chatid_bound or (lambda _c: None)
        self._on_pairing_candidate = on_pairing_candidate or (lambda _u, _c, _t: None)
        self._on_activity = on_activity or (lambda _e: None)
        self._on_inbound_saved = on_inbound_saved
        self._on_config_changed = on_config_changed
        self.gate_manager = gate_manager
        self.controller = controller or AgyController(on_log=self._on_log, on_inbound_saved=on_inbound_saved)

        self._pool_lock = threading.RLock()
        self._active_ws_url: str = ""
        self._project_bots: dict[str, WeComBotManager] = {}
        self._project_creds_sig: dict[str, tuple[str, str, str]] = {}
        self._activation_alert_lock = threading.Lock()
        self._activation_alert_ts: dict[tuple[str, str], float] = {}

        self.primary = WeComBotManager(
            controller=self.controller,
            on_status=self._handle_primary_status,
            on_log=self._on_log,
            on_sender_seen=self._on_sender_seen,
            on_chatid_bound=self._on_chatid_bound,
            on_pairing_candidate=self._on_pairing_candidate,
            on_activity=self._on_activity,
            on_inbound_saved=self._on_inbound_saved,
            on_config_changed=self._on_config_changed,
            gate_manager=self.gate_manager,
            profile_id="primary",
            bot_label="主机器人",
            is_primary=True,
        )

    def _handle_primary_status(self, connected: bool, text: str) -> None:
        try:
            self._on_status(connected, text)
        except Exception:
            pass
        try:
            self._on_pool_change()
        except Exception:
            pass

    def _handle_project_status(self, _profile_id: str, _connected: bool, _text: str) -> None:
        try:
            p_ok, p_txt, _ = self.primary.get_status()
            self._on_status(p_ok, p_txt)
        except Exception:
            pass
        try:
            self._on_pool_change()
        except Exception:
            pass

    def _handle_project_bot_activation_needed(self, bot_label: str, bot_id: str, chatid: str) -> None:
        """Alert the user via the primary bot (throttled) when an unactivated project bot hits 846607."""
        cid = str(chatid or "").strip()
        bid = str(bot_id or "").strip()
        if not cid or not self.primary.get_status()[0]:
            return
        now_m = time.monotonic()
        key = (bid or bot_label, cid)
        with self._activation_alert_lock:
            last_m = float(self._activation_alert_ts.get(key) or 0.0)
            if last_m > 0.0 and (now_m - last_m) < 60.0:
                return
            self._activation_alert_ts[key] = now_m

        is_act = False
        with self._pool_lock:
            for pmgr in self._project_bots.values():
                if (bid and pmgr.get_effective_bot_id() == bid) or (bot_label and pmgr.bot_label == bot_label):
                    is_act_fn = getattr(pmgr, "_is_chat_activated", None)
                    if callable(is_act_fn):
                        try:
                            is_act = bool(is_act_fn(cid))
                        except Exception:
                            is_act = False
                    break

        if is_act:
            notice = (
                f"⚠️ **项目专属机器人触发企微频控（846607）**\n"
                f"「**{bot_label}**」当前触发企业微信发送频率限制（单会话上限 30条/分钟、1000条/小时），请稍后再试。"
            )
        else:
            notice = (
                f"⚠️ **项目专属机器人尚未激活主动推送或触发频控（846607）**\n"
                f"你刚才在「**{bot_label}**」点击了卡片按钮，但企业微信拦截了回复。\n"
                f"• 原因：企业微信规定新机器人必须先收到你在单聊中主动发的 **1 条消息**，才允许主动推送和回复卡片（或触发了 30条/分钟 频控）。\n"
                f"👉 **解决方法**：打开「**{bot_label}**」聊天窗口，直接发一句 **`状态`**（或任意文字）即可立即激活，之后点击卡片和自动推送都会恢复正常！"
            )
        try:
            p_loop = self.primary._loop
            if p_loop is not None and p_loop.is_running():
                fut = asyncio.run_coroutine_threadsafe(
                    self.primary._async_send_proactive(notice, chatid_override=cid),
                    p_loop,
                )
                fut.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
            else:
                self.primary.send_proactive_detailed(notice, chatid_override=cid)
            self.primary._emit_log(f"已通过主机器人发送专属机器人「{bot_label}」激活提醒 ({cid})")
        except Exception as exc:
            self.primary._emit_log(f"通过主机器人发送专属机器人激活提醒失败: {exc}")

    def _create_project_manager(self, prof: dict[str, Any]) -> WeComBotManager:
        pid = str(prof["id"])
        bound = resolve_project_bot_workspace(prof)
        return WeComBotManager(
            controller=self.controller,
            on_status=lambda ok, txt, p=pid: self._handle_project_status(p, ok, txt),
            on_log=self._on_log,
            on_sender_seen=self._on_sender_seen,
            on_chatid_bound=self._on_chatid_bound,
            on_pairing_candidate=self._on_pairing_candidate,
            on_activity=self._on_activity,
            on_inbound_saved=self._on_inbound_saved,
            on_activation_needed=self._handle_project_bot_activation_needed,
            on_config_changed=self._on_config_changed,
            gate_manager=self.gate_manager,
            profile_id=pid,
            bot_label=str(prof.get("name") or "项目专属机器人"),
            is_primary=False,
            fixed_bot_id=str(prof.get("bot_id") or ""),
            fixed_secret=str(prof.get("secret") or ""),
            default_chatid_override=str(prof.get("default_chatid") or ""),
            bound_project=bound,
        )

    def has_primary_credentials(self, cfg: dict[str, Any] | None = None) -> bool:
        return self.primary.has_credentials(cfg)

    def has_credentials(self, cfg: dict[str, Any] | None = None) -> bool:
        c = cfg or load_config()
        if self.primary.has_credentials(c):
            return True
        for item in normalize_project_bots_list(c.get("wecom_project_bots")):
            if item.get("enabled", True) and item.get("bot_id") and item.get("secret"):
                return True
        return False

    def is_primary_running(self) -> bool:
        return self.primary.is_running()

    def is_running(self) -> bool:
        if self.primary.is_running():
            return True
        with self._pool_lock:
            return any(mgr.is_running() for mgr in self._project_bots.values())

    def start(self, cfg: dict[str, Any] | None = None) -> None:
        run_cfg = dict(cfg or load_config())
        if self.primary.has_credentials(run_cfg):
            self.primary.start(run_cfg)
        elif self.primary.is_running():
            self.primary.stop()
        self.sync_project_bots(run_cfg, auto_start=True)

    @staticmethod
    def _stop_managers_concurrently(
        items: list[tuple[WeComBotManager, str]],
        *,
        total_timeout: float = 3.5,
    ) -> None:
        """Two-phase concurrent shutdown: signal all managers first, then join under one shared deadline."""
        if not items:
            return
        pending: list[tuple[WeComBotManager, threading.Thread | None, str]] = []
        for mgr, post_status in items:
            try:
                stop_is_custom = (
                    "stop" in getattr(mgr, "__dict__", {})
                    or type(mgr).stop is not WeComBotManager.stop
                )
                if stop_is_custom or not (
                    callable(getattr(mgr, "request_stop", None))
                    and callable(getattr(mgr, "join_stopped", None))
                ):
                    mgr.stop()
                    if post_status:
                        mgr._set_status(False, post_status)
                    continue
                th = mgr.request_stop()
                pending.append((mgr, th, post_status))
            except Exception:
                pass
        deadline = time.monotonic() + max(0.1, float(total_timeout))
        for mgr, th, post_status in pending:
            try:
                remaining = max(0.0, deadline - time.monotonic())
                mgr.join_stopped(th, timeout=remaining, post_status=post_status)
            except Exception:
                pass

    def stop(self) -> None:
        with self._pool_lock:
            managers = list(self._project_bots.values())
        self._stop_managers_concurrently(
            [(self.primary, ""), *[(mgr, "") for mgr in managers]],
            total_timeout=3.5,
        )
        try:
            self._on_pool_change()
        except Exception:
            pass

    def sync_project_bots(self, cfg: dict[str, Any] | None = None, *, auto_start: bool = True) -> None:
        """Hot-reconcile project-bound bot managers without interrupting unchanged live connections."""
        run_cfg = dict(cfg or load_config())
        ws_url = str(run_cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip()
        profiles = normalize_project_bots_list(run_cfg.get("wecom_project_bots"))
        by_id = {p["id"]: p for p in profiles}

        to_stop: list[tuple[WeComBotManager, str]] = []
        to_start: list[tuple[WeComBotManager, dict[str, Any]]] = []

        with self._pool_lock:
            self._active_ws_url = ws_url
            for old_pid in list(self._project_bots.keys()):
                if old_pid not in by_id:
                    to_stop.append((self._project_bots.pop(old_pid), ""))
                    self._project_creds_sig.pop(old_pid, None)

            for pid, prof in by_id.items():
                sig = (ws_url, str(prof.get("bot_id") or ""), str(prof.get("secret") or ""))
                has_creds = bool(prof.get("bot_id") and prof.get("secret"))
                enabled = bool(prof.get("enabled", True))
                existing = self._project_bots.get(pid)
                bound = resolve_project_bot_workspace(prof)

                if existing is None:
                    mgr = self._create_project_manager(prof)
                    self._project_bots[pid] = mgr
                    self._project_creds_sig[pid] = sig
                    if enabled and has_creds and auto_start:
                        to_start.append((mgr, run_cfg))
                    elif not enabled:
                        mgr._set_status(False, "已停用")
                    elif not has_creds:
                        mgr._set_status(False, "未填写 BotID 或 Secret")
                else:
                    existing.update_profile(
                        bot_label=str(prof.get("name") or existing.bot_label),
                        fixed_bot_id=str(prof.get("bot_id") or ""),
                        fixed_secret=str(prof.get("secret") or ""),
                        default_chatid_override=str(prof.get("default_chatid") or ""),
                        bound_project=bound,
                    )
                    prev_sig = self._project_creds_sig.get(pid)
                    self._project_creds_sig[pid] = sig
                    if not enabled:
                        if existing.is_running():
                            to_stop.append((existing, "已停用"))
                        else:
                            existing._set_status(False, "已停用")
                    elif not has_creds:
                        if existing.is_running():
                            to_stop.append((existing, "未填写 BotID 或 Secret"))
                        else:
                            existing._set_status(False, "未填写 BotID 或 Secret")
                    elif prev_sig != sig:
                        if existing.is_running() or auto_start:
                            to_start.append((existing, run_cfg))
                    elif auto_start and not existing.is_running():
                        to_start.append((existing, run_cfg))

        self._stop_managers_concurrently(to_stop, total_timeout=3.5)
        for mgr, rcfg in to_start:
            try:
                mgr.start(rcfg)
            except Exception:
                pass
        try:
            self._on_pool_change()
        except Exception:
            pass

    def start_bot(self, profile_id: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str]:
        run_cfg = dict(cfg or load_config())
        pid = str(profile_id or "").strip()
        if pid == "primary":
            if not self.primary.has_credentials(run_cfg):
                return False, "主机器人尚未填写 BotID 或 Secret"
            self.primary.start(run_cfg)
            return True, "已启动主机器人长连接"
        prof = find_project_bot_by_id(run_cfg, pid)
        if not prof:
            return False, "未找到对应的项目专属机器人配置"
        if not (prof.get("bot_id") and prof.get("secret")):
            return False, f"专属机器人「{prof.get('name', '')}」尚未填写 BotID 或 Secret"
        with self._pool_lock:
            mgr = self._project_bots.get(pid)
            if mgr is None:
                mgr = self._create_project_manager(prof)
                self._project_bots[pid] = mgr
            else:
                mgr.update_profile(
                    bot_label=str(prof.get("name") or mgr.bot_label),
                    fixed_bot_id=str(prof.get("bot_id") or ""),
                    fixed_secret=str(prof.get("secret") or ""),
                    default_chatid_override=str(prof.get("default_chatid") or ""),
                    bound_project=resolve_project_bot_workspace(prof),
                )
            ws_url = str(run_cfg.get("wecom_bot_ws_url") or DEFAULT_WECOM_WS_URL).strip()
            self._project_creds_sig[pid] = (ws_url, str(prof.get("bot_id") or ""), str(prof.get("secret") or ""))
        mgr.start(run_cfg)
        return True, f"已启动专属机器人「{prof.get('name', '')}」长连接"

    def stop_bot(self, profile_id: str) -> tuple[bool, str]:
        pid = str(profile_id or "").strip()
        if pid == "primary":
            self.primary.stop()
            return True, "已断开主机器人长连接"
        with self._pool_lock:
            mgr = self._project_bots.get(pid)
        if mgr is None:
            return False, "该专属机器人未运行"
        mgr.stop()
        return True, f"已断开专属机器人「{mgr.bot_label}」长连接"

    def get_primary_status(self) -> tuple[bool, str, str]:
        return self.primary.get_status()

    def get_online_bot_ids(self, cfg: dict[str, Any] | None = None) -> list[str]:
        """Return bot_ids for all currently connected managers (`get_status()[0] == True`)."""
        c = cfg or load_config()
        online: list[str] = []
        seen: set[str] = set()
        with self._pool_lock:
            mgrs = [self.primary, *self._project_bots.values()]
        for mgr in mgrs:
            try:
                if not mgr.get_status()[0]:
                    continue
                bid = str(mgr.get_active_bot_id() or mgr.get_effective_bot_id(c) or "").strip()
                if bid and bid not in seen:
                    seen.add(bid)
                    online.append(bid)
            except Exception:
                continue
        return online

    def get_active_bot_id(self) -> str:
        return self.primary.get_active_bot_id()

    def get_status(self) -> tuple[bool, str, str]:
        """Return aggregate (any_connected, summary_text, last_sender) preserving exact primary text when no project bots exist."""
        p_ok, p_txt, p_sender = self.primary.get_status()
        with self._pool_lock:
            proj_mgrs = list(self._project_bots.values())
        if not proj_mgrs:
            return p_ok, p_txt, p_sender

        online_proj = 0
        running_proj = 0
        last_sender = p_sender
        for mgr in proj_mgrs:
            m_ok, _m_txt, m_sender = mgr.get_status()
            if m_ok:
                online_proj += 1
            if mgr.is_running():
                running_proj += 1
            if not last_sender and m_sender:
                last_sender = m_sender

        any_ok = p_ok or (online_proj > 0)
        total_proj = len(proj_mgrs)
        if p_ok:
            summary = f"主机器人已在线 + 专属在线 {online_proj}/{total_proj}"
        elif online_proj > 0:
            summary = f"专属机器人在线 {online_proj}/{total_proj}（主机器人：{p_txt}）"
        elif self.primary.is_running() or running_proj > 0:
            summary = f"连接中（主：{p_txt} · 专属在线 {online_proj}/{total_proj}）"
        else:
            summary = f"{p_txt}（专属 {total_proj} 个未连接）"
        return any_ok, summary, last_sender

    def get_bot_statuses(self, cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Return per-bot status rows for GUI table and self-check diagnostics."""
        c = cfg or load_config()
        rows: list[dict[str, Any]] = []
        p_ok, p_txt, _ = self.primary.get_status()
        rows.append(
            {
                "profile_id": "primary",
                "name": "主机器人（总控兜底）",
                "bot_id": str(c.get("wecom_bot_id") or "").strip(),
                "project_id": "",
                "project_name": "全部项目（兜底）",
                "workspace_path": "",
                "enabled": True,
                "running": self.primary.is_running(),
                "connected": p_ok,
                "status_text": p_txt,
                "is_primary": True,
            }
        )
        for prof in normalize_project_bots_list(c.get("wecom_project_bots")):
            pid = prof["id"]
            bound = resolve_project_bot_workspace(prof)
            with self._pool_lock:
                mgr = self._project_bots.get(pid)
            if mgr is not None:
                m_ok, m_txt, _ = mgr.get_status()
                m_run = mgr.is_running()
            else:
                m_ok = False
                m_run = False
                if not prof.get("enabled", True):
                    m_txt = "已停用"
                elif not (prof.get("bot_id") and prof.get("secret")):
                    m_txt = "未配置凭证"
                else:
                    m_txt = "未连接"
            rows.append(
                {
                    "profile_id": pid,
                    "name": prof["name"],
                    "bot_id": prof["bot_id"],
                    "project_id": bound["project_id"],
                    "project_name": bound["project_name"],
                    "workspace_path": bound["workspace_path"],
                    "enabled": bool(prof.get("enabled", True)),
                    "running": m_run,
                    "connected": m_ok,
                    "status_text": m_txt,
                    "is_primary": False,
                }
            )
        return rows

    def get_pairing_candidate(self) -> dict[str, str]:
        cand = self.primary.get_pairing_candidate()
        if cand:
            return cand
        with self._pool_lock:
            mgrs = list(self._project_bots.values())
        for mgr in mgrs:
            c = mgr.get_pairing_candidate()
            if c:
                return c
        return {}

    def get_manager_by_profile_id(self, profile_id: str) -> WeComBotManager | None:
        pid = str(profile_id or "").strip()
        if not pid or pid == "primary":
            return self.primary
        with self._pool_lock:
            return self._project_bots.get(pid)

    def get_manager_by_bot_id(self, bot_id: str, cfg: dict[str, Any] | None = None) -> WeComBotManager | None:
        bid = str(bot_id or "").strip()
        if not bid:
            return self.primary
        c = cfg or load_config()
        if self.primary.get_effective_bot_id(c) == bid:
            return self.primary
        with self._pool_lock:
            mgrs = list(self._project_bots.values())
        for mgr in mgrs:
            if mgr.get_effective_bot_id(c) == bid:
                return mgr
        return None

    def get_feedback_store(self, bot_id: str = "") -> FeedbackContextStore | None:
        mgr = self.get_manager_by_bot_id(bot_id)
        if mgr is None:
            return None
        return mgr.get_feedback_store()

    def resolve_send_manager(
        self,
        bot_id: str = "",
        *,
        allow_primary_fallback: bool = True,
        cfg: dict[str, Any] | None = None,
    ) -> tuple[WeComBotManager | None, str, bool]:
        """Resolve which live WeComBotManager should send an outbound message.

        Returns (manager, effective_bot_id, fell_back_to_primary).
        When `allow_primary_fallback=False` and `bot_id` matches no known manager,
        returns `(None, want_bid, False)` rather than silently falling back to primary.
        """
        c = cfg or load_config()
        want_bid = str(bot_id or "").strip()
        primary_bid = self.primary.get_effective_bot_id(c)
        if not want_bid or want_bid == "primary" or (primary_bid and want_bid == primary_bid):
            return self.primary, primary_bid, False
        mgr = self.get_manager_by_bot_id(want_bid, c)
        if mgr is not None and mgr.get_status()[0]:
            return mgr, mgr.get_effective_bot_id(c), False
        if allow_primary_fallback and self.primary.get_status()[0]:
            return self.primary, primary_bid, True
        if mgr is not None:
            return mgr, mgr.get_effective_bot_id(c), False
        if not allow_primary_fallback:
            return None, want_bid, False
        return self.primary, primary_bid, bool(want_bid)

    def is_bot_connected(
        self,
        bot_id: str = "",
        *,
        allow_primary_fallback: bool = True,
        cfg: dict[str, Any] | None = None,
    ) -> bool:
        mgr, _, _ = self.resolve_send_manager(bot_id, allow_primary_fallback=allow_primary_fallback, cfg=cfg)
        return bool(mgr is not None and mgr.get_status()[0])

    def send_proactive_detailed(
        self,
        text: str,
        chatid_override: str = "",
        conv_id: str = "",
        *,
        bot_id: str = "",
        allow_primary_fallback: bool = True,
    ) -> dict[str, Any]:
        mgr, used_bid, fell_back = self.resolve_send_manager(
            bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        if mgr is None:
            return {
                "ok": False,
                "status": "失败",
                "detail": f"未找到指定的机器人管理器（BotID: {used_bid or bot_id}），已中止发送",
                "chatid": str(chatid_override or "").strip(),
                "bot_id": used_bid or str(bot_id or "").strip(),
                "total_chunks": 0,
                "confirmed_chunks": 0,
                "unconfirmed_chunks": 0,
                "failed_chunks": 1,
                "chunk_results": [],
                "remaining_chunks": [],
            }
        res = mgr.send_proactive_detailed(text, chatid_override=chatid_override, conv_id=conv_id)
        res.setdefault("bot_id", used_bid)
        if (
            (not fell_back)
            and (mgr is not self.primary)
            and allow_primary_fallback
            and (not res.get("ok"))
            and int(res.get("errcode") or 0) == WECOM_ERR_PROACTIVE_LIMIT
            and int(res.get("confirmed_chunks") or 0) == 0
            and int(res.get("unconfirmed_chunks") or 0) == 0
            and self.primary.get_status()[0]
        ):
            eff_chat = str(res.get("chatid") or chatid_override or mgr.get_effective_default_chatid()).strip()
            is_act_fn = getattr(mgr, "_is_chat_activated", None)
            is_act = bool(is_act_fn(eff_chat)) if (callable(is_act_fn) and eff_chat) else False
            if is_act:
                fb_note = (
                    f"\n\n> 💡 专属机器人「{mgr.bot_label}」触发企微频控 846607（单会话上限 30条/分钟、1000条/小时），"
                    f"本次已通过主机器人代发，请稍后重试。"
                )
            else:
                fb_note = (
                    f"\n\n> 💡 专属机器人「{mgr.bot_label}」尚未激活主动推送或触发频控（错误码 846607），"
                    f"本次已通过主机器人代发；请打开「{mgr.bot_label}」单聊发一句「状态」即可激活专属通道。"
                )
            fb_res = self.primary.send_proactive_detailed(
                f"{text}{fb_note}",
                chatid_override=chatid_override,
                conv_id=conv_id,
            )
            if _res_has_wire_activity(fb_res):
                fb_res["bot_id"] = str(fb_res.get("bot_id") or self.primary.get_effective_bot_id())
                fb_res["fallback_to_primary"] = True
                fb_res["fallback_reason"] = "846607_rate_limit" if is_act else "846607_needs_activation"
                act_desc = "代发" if fb_res.get("ok") else "发送但回执未确认"
                reason_tag = (
                    "触发企微频控 846607，单会话上限 30条/分钟、1000条/小时"
                    if is_act
                    else "尚未激活主动推送或触发频控 846607"
                )
                fb_res["detail"] = (
                    f"{fb_res.get('detail', '')}（专属机器人「{mgr.bot_label}」{reason_tag}，已回退主机器人{act_desc}）"
                )
                return fb_res
        if fell_back and _res_has_wire_activity(res):
            act_desc = "送达" if res.get("ok") else "发送但回执未确认"
            res["detail"] = f"{res.get('detail', '')}（专属机器人离线，已回退主机器人{act_desc}）"
            res["fallback_to_primary"] = True
        return res

    def send_proactive(
        self,
        text: str,
        chatid_override: str = "",
        conv_id: str = "",
        *,
        bot_id: str = "",
        allow_primary_fallback: bool = True,
    ) -> tuple[bool, str]:
        res = self.send_proactive_detailed(
            text,
            chatid_override=chatid_override,
            conv_id=conv_id,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        return bool(res.get("ok")), str(res.get("detail") or "")

    def send_file_detailed(
        self,
        file_path: str | Path,
        chatid_override: str = "",
        media_type: str = "file",
        *,
        bot_id: str = "",
        allow_primary_fallback: bool = True,
    ) -> dict[str, Any]:
        eff_media_type = str(media_type or "file").strip() or "file"
        mgr, used_bid, fell_back = self.resolve_send_manager(
            bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        if mgr is None:
            return {
                "ok": False,
                "detail": f"未找到指定的机器人管理器（BotID: {used_bid or bot_id}），已中止发送",
                "bot_id": str(used_bid or bot_id or "").strip(),
                "fallback_used": False,
                "errcode": 0,
            }
        actual_bid = str(used_bid or "").strip()
        use_detailed = (
            ("send_file" not in getattr(mgr, "__dict__", {}) and type(mgr).send_file is WeComBotManager.send_file)
            if isinstance(mgr, WeComBotManager)
            else callable(getattr(type(mgr), "send_file_detailed", None))
        )
        if use_detailed:
            ok, detail, errcode = mgr.send_file_detailed(
                file_path,
                chatid_override=chatid_override,
                media_type=eff_media_type,
            )
        else:
            ok, detail = mgr.send_file(
                file_path,
                chatid_override=chatid_override,
                media_type=eff_media_type,
            )
            errcode = 0
        if (
            (not ok)
            and (not fell_back)
            and (mgr is not self.primary)
            and allow_primary_fallback
            and errcode == WECOM_ERR_PROACTIVE_LIMIT
            and self.primary.get_status()[0]
        ):
            eff_chat_f = str(chatid_override or mgr.get_effective_default_chatid()).strip()
            is_act_fn_f = getattr(mgr, "_is_chat_activated", None)
            is_act_f = bool(is_act_fn_f(eff_chat_f)) if (callable(is_act_fn_f) and eff_chat_f) else False
            fb_ok, fb_det = self.primary.send_file(
                file_path,
                chatid_override=chatid_override,
                media_type=eff_media_type,
            )
            if fb_ok or _is_unconfirmed_detail_text(fb_det):
                prim_bid = self.primary.get_effective_bot_id()
                act_desc = "代发" if fb_ok else "发送但回执未确认"
                reason_tag_f = (
                    "触发企微频控 846607，单会话上限 30条/分钟、1000条/小时"
                    if is_act_f
                    else "尚未激活主动推送或触发频控 846607"
                )
                return {
                    "ok": bool(fb_ok),
                    "status": "成功" if fb_ok else "未确认",
                    "detail": f"{fb_det}（专属机器人「{mgr.bot_label}」{reason_tag_f}，已回退主机器人{act_desc}）",
                    "bot_id": prim_bid or actual_bid,
                    "fallback_used": True,
                    "fallback_reason": "846607_rate_limit" if is_act_f else "846607_needs_activation",
                    "errcode": 0,
                }
        out_detail = str(detail or "")
        if fell_back and (ok or _is_unconfirmed_detail_text(out_detail)):
            act_desc = "送达" if ok else "发送但回执未确认"
            out_detail = f"{out_detail}（专属机器人离线，已回退主机器人{act_desc}）"
        try:
            out_errcode = 0 if ok else int(errcode or 0)
        except (TypeError, ValueError):
            out_errcode = 0
        return {
            "ok": bool(ok),
            "status": "成功" if ok else ("未确认" if _is_unconfirmed_detail_text(out_detail) else "失败"),
            "detail": out_detail,
            "bot_id": actual_bid,
            "fallback_used": bool(fell_back),
            "errcode": out_errcode,
        }

    def send_file(
        self,
        file_path: str | Path,
        chatid_override: str = "",
        media_type: str = "file",
        *,
        bot_id: str = "",
        allow_primary_fallback: bool = True,
    ) -> tuple[bool, str]:
        res = self.send_file_detailed(
            file_path,
            chatid_override=chatid_override,
            media_type=media_type,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        return bool(res.get("ok")), str(res.get("detail") or "")

    @staticmethod
    def _supports_kwarg(fn: Any, kwarg: str) -> bool:
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return False
        params = sig.parameters
        return kwarg in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

    def send_template_card_detailed(
        self,
        template_card: dict[str, Any],
        chatid_override: str = "",
        *,
        bot_id: str = "",
        allow_primary_fallback: bool = True,
        allow_auto_fallback: bool = True,
    ) -> dict[str, Any]:
        mgr, used_bid, fell_back = self.resolve_send_manager(
            bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        if mgr is None:
            return {
                "ok": False,
                "detail": f"未找到指定的机器人管理器（BotID: {used_bid or bot_id}），已中止发送",
                "chatid": str(chatid_override or "").strip(),
                "bot_id": str(used_bid or bot_id or "").strip(),
                "fell_back": False,
                "errcode": 0,
            }
        actual_bid = str(used_bid or "").strip()
        eff_chat = str(chatid_override or mgr.get_effective_default_chatid()).strip()
        use_detailed = (
            ("send_template_card" not in getattr(mgr, "__dict__", {}) and type(mgr).send_template_card is WeComBotManager.send_template_card)
            if isinstance(mgr, WeComBotManager)
            else callable(getattr(type(mgr), "send_template_card_detailed", None))
        )
        if use_detailed:
            det_kwargs: dict[str, Any] = {"chatid_override": chatid_override}
            if (not allow_auto_fallback) and self._supports_kwarg(mgr.send_template_card_detailed, "allow_auto_fallback"):
                det_kwargs["allow_auto_fallback"] = False
            ok, detail, errcode = mgr.send_template_card_detailed(template_card, **det_kwargs)
        else:
            sc_kwargs: dict[str, Any] = {"chatid_override": chatid_override}
            if (not allow_auto_fallback) and self._supports_kwarg(mgr.send_template_card, "allow_auto_fallback"):
                sc_kwargs["allow_auto_fallback"] = False
            ok, detail = mgr.send_template_card(template_card, **sc_kwargs)
            errcode = 0
        if (
            (not ok)
            and (not fell_back)
            and (mgr is not self.primary)
            and allow_primary_fallback
            and errcode == WECOM_ERR_PROACTIVE_LIMIT
            and self.primary.get_status()[0]
        ):
            is_act_fn_c = getattr(mgr, "_is_chat_activated", None)
            is_act_c = bool(is_act_fn_c(eff_chat)) if (callable(is_act_fn_c) and eff_chat) else False
            fb_kwargs: dict[str, Any] = {"chatid_override": chatid_override}
            if (not allow_auto_fallback) and self._supports_kwarg(self.primary.send_template_card, "allow_auto_fallback"):
                fb_kwargs["allow_auto_fallback"] = False
            fb_ok, fb_det = self.primary.send_template_card(template_card, **fb_kwargs)
            if fb_ok or _is_unconfirmed_detail_text(fb_det):
                prim_bid = self.primary.get_effective_bot_id()
                fb_chat = str(chatid_override or self.primary.get_effective_default_chatid()).strip() or eff_chat
                act_desc = "代发" if fb_ok else "发送但回执未确认"
                reason_tag_c = (
                    "触发企微频控 846607，单会话上限 30条/分钟、1000条/小时"
                    if is_act_c
                    else "尚未激活主动推送或触发频控 846607"
                )
                return {
                    "ok": bool(fb_ok),
                    "status": "成功" if fb_ok else "未确认",
                    "detail": f"{fb_det}（专属机器人「{mgr.bot_label}」{reason_tag_c}，已回退主机器人{act_desc}）",
                    "chatid": fb_chat,
                    "bot_id": prim_bid or actual_bid,
                    "fell_back": True,
                    "fallback_reason": "846607_rate_limit" if is_act_c else "846607_needs_activation",
                    "errcode": 0,
                }
        out_detail = str(detail or "")
        if fell_back and (ok or _is_unconfirmed_detail_text(out_detail)):
            act_desc = "送达" if ok else "发送但回执未确认"
            out_detail = f"{out_detail}（专属机器人离线，已回退主机器人{act_desc}）"
        try:
            out_errcode = 0 if ok else int(errcode or 0)
        except (TypeError, ValueError):
            out_errcode = 0
        return {
            "ok": bool(ok),
            "status": "成功" if ok else ("未确认" if _is_unconfirmed_detail_text(out_detail) else "失败"),
            "detail": out_detail,
            "chatid": eff_chat,
            "bot_id": actual_bid,
            "fell_back": bool(fell_back),
            "errcode": out_errcode,
        }

    def send_template_card(
        self,
        template_card: dict[str, Any],
        chatid_override: str = "",
        *,
        bot_id: str = "",
        allow_primary_fallback: bool = True,
        allow_auto_fallback: bool = True,
    ) -> tuple[bool, str]:
        res = self.send_template_card_detailed(
            template_card,
            chatid_override=chatid_override,
            bot_id=bot_id,
            allow_primary_fallback=allow_primary_fallback,
            allow_auto_fallback=allow_auto_fallback,
        )
        return bool(res.get("ok")), str(res.get("detail") or "")

    def send_text_notice(
        self,
        title: str,
        desc: str = "",
        *,
        sub_title: str = "",
        emphasis_title: str = "",
        emphasis_desc: str = "",
        horizontal_items: list[tuple[str, str]] | list[dict[str, Any]] | None = None,
        quote_area: dict[str, Any] | None = None,
        fallback_markdown: str = "",
        chatid_override: str = "",
        bot_id: str = "",
        allow_primary_fallback: bool = True,
    ) -> tuple[bool, str]:
        """Route a proactive `text_notice` light notification (with Markdown fallback) through the bot pool."""
        mgr, used_bid, _fell_back = self.resolve_send_manager(
            bot_id,
            allow_primary_fallback=allow_primary_fallback,
        )
        if mgr is None:
            return False, f"未找到指定的机器人管理器（BotID: {used_bid or bot_id}），已中止发送"
        return mgr.send_text_notice(
            title=title,
            desc=desc,
            sub_title=sub_title,
            emphasis_title=emphasis_title,
            emphasis_desc=emphasis_desc,
            horizontal_items=horizontal_items,
            quote_area=quote_area,
            fallback_markdown=fallback_markdown,
            chatid_override=chatid_override,
        )
