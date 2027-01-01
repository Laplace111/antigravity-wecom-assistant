"""Local Antigravity controller for WeCom (企业微信) bidirectional remote control."""
from __future__ import annotations

import hashlib
import inspect
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from config_store import (
    ANTIGRAVITY_BRAIN_DIR,
    DATA_DIR,
    DEFAULT_REMOTE_MODEL,
    STRONG_REMOTE_MODEL,
    add_wecom_undelivered,
    append_log,
    assign_conv_slot,
    batch_record_conversation_metas,
    batch_set_conv_slots,
    bump_bot_selection_updates,
    bump_scope_selection_updates,
    bump_selection_updates,
    claim_wecom_undelivered_for_sending,
    filter_wecom_undelivered_for_chat,
    find_project_bot_by_bot_id,
    format_model_display,
    get_cli_resume_id,
    get_continuation_chain,
    get_conversation_meta,
    get_global_hook_status,
    is_choice_sync_allowed,
    is_conv_backgrounded,
    is_valid_remote_model_id,
    list_background_convs,
    load_antigravity_projects,
    load_bot_selection,
    load_config,
    load_conv_slots,
    load_conversation_registry,
    load_last_convs,
    load_last_files_for_scope,
    load_last_list_mode,
    load_last_projects,
    load_pinned_slots,
    load_recent_pushed_convs,
    load_scope_selection,
    load_wecom_undelivered,
    make_bot_chat_key,
    make_focus_scope_key,
    mark_conv_background,
    model_for_dispatch,
    normalize_remote_model,
    pin_conv_slot,
    record_conversation_meta,
    remove_wecom_undelivered,
    resolve_conv_slot,
    resolve_inbound_save_dir,
    resolve_project_bot_workspace,
    resolve_strong_model,
    save_cli_resume_id,
    save_last_convs,
    save_last_files,
    save_last_list_mode,
    save_last_projects,
    set_conv_slot,
    unmark_conv_background,
    unpin_conv_slot,
    update_background_conv_status,
    update_bot_selection_if_version,
    update_config_fields,
    update_scope_selection_if_version,
    update_selection_if_version,
    update_wecom_undelivered,
)
from net_utils import redact_secrets
from path_security import (
    get_windows_desktop_dir,
    get_windows_downloads_dir,
    has_unsafe_windows_path_syntax,
    is_within_root,
    safe_brain_conv_dir,
    safe_resolve_path,
)
from system_presence import format_presence_summary
from win_security import assign_process_to_kill_job, close_job_handle, terminate_process_tree
from transcript_parser import (
    UNASSIGNED_PROJECT_NAME,
    DesktopCallError,
    check_conversation_exists,
    compute_waiting_choice_fingerprint,
    create_desktop_conversation,
    extract_conversation_files,
    extract_conversation_turns,
    extract_pending_waiting_choice,
    fetch_conversation_meta,
    is_path_allowed_for_conversation,
    is_sensitive_file,
    is_undelivered_item_private,
    list_live_conversations,
    list_live_conversations_checked,
    list_project_files,
    render_undelivered_item_for_send,
    sanitize_undelivered_reason,
    search_project_files,
    simplify_markdown,
    strip_handoff_wrapper,
)
from wecom_cards import (
    build_background_tasks_card,
    build_compact_waiting_choice_card,
    build_conv_followup_card,
    build_earlier_pages_card,
    build_file_browser_card,
    build_file_confirm_card,
    build_file_selection_action_card,
    build_files_list_card,
    build_home_status_card,
    build_inbound_media_card,
    build_inbound_saved_card,
    build_manual_retry_card,
    build_pending_actions_card,
    build_post_file_send_card,
    build_project_conversations_card,
    build_project_selected_card,
    build_project_task_picker_card,
    build_projects_list_card,
    build_quota_card,
    build_recent_convs_card,
    build_route_confirm_card,
    build_running_tasks_card,
    build_status_action_card,
    build_task_progress_card,
    build_task_result_delivery_card,
    build_undelivered_card,
    build_welcome_card,
    clamp_text,
    encode_card_action,
    make_task_id,
)
try:
    from config_store import (
        load_file_card_snapshot,
        load_last_list_mode_with_ts,
        save_file_card_snapshot,
    )
except ImportError:
    _FALLBACK_FILE_CARD_SNAPSHOTS_LOCK = threading.Lock()
    _FALLBACK_FILE_CARD_SNAPSHOTS: dict[str, dict[str, Any]] = {}

    def save_file_card_snapshot(
        card_task_id: str,
        items_by_idx: dict[str, dict[str, Any]],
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
        tid = str(card_task_id or "").strip()
        if not tid or not isinstance(items_by_idx, dict):
            return
        with _FALLBACK_FILE_CARD_SNAPSHOTS_LOCK:
            _FALLBACK_FILE_CARD_SNAPSHOTS[tid] = {
                "task_id": tid,
                "items_by_idx": {str(k): dict(v) for k, v in items_by_idx.items() if isinstance(v, dict)},
                "conv_id": str(conv_id or "").strip(),
                "cwd": str(cwd or "").strip(),
                "project_id": str(project_id or "").strip(),
                "chat_key": (chat_key or "").strip(),
                "bot_id": str(bot_id or "").strip(),
                "chat_id": str(chat_id or "").strip(),
                "kind": str(kind or "").strip(),
                "owner_userid": str(owner_userid or "").strip(),
                "created_at": time.time(),
            }
            while len(_FALLBACK_FILE_CARD_SNAPSHOTS) > 128:
                oldest = min(
                    _FALLBACK_FILE_CARD_SNAPSHOTS.keys(),
                    key=lambda k: float(_FALLBACK_FILE_CARD_SNAPSHOTS[k].get("created_at") or 0.0),
                )
                _FALLBACK_FILE_CARD_SNAPSHOTS.pop(oldest, None)

    def load_file_card_snapshot(
        card_task_id: str,
        *,
        chat_key: str = "",
        conv_id: str = "",
        bot_id: str = "",
        chat_id: str = "",
        kind: str = "",
        sender_userid: str = "",
        max_age_sec: float = 600.0,
    ) -> tuple[str, dict[str, Any] | None]:
        tid = str(card_task_id or "").strip()
        ck = (chat_key or "").strip()
        cid = str(conv_id or "").strip().lower()
        bid = str(bot_id or "").strip()
        chid = str(chat_id or "").strip()
        kd = str(kind or "").strip().lower()
        suid = str(sender_userid or "").strip()
        if not tid:
            return ("missing", None)
        with _FALLBACK_FILE_CARD_SNAPSHOTS_LOCK:
            rec = _FALLBACK_FILE_CARD_SNAPSHOTS.get(tid)
            if not isinstance(rec, dict):
                return ("missing", None)
            rec_copy = dict(rec)
        rec_kd = str(rec_copy.get("kind") or "").strip().lower()
        if rec_kd and kd and kd != rec_kd:
            return ("mismatch", None)
        if kd == "send_newfile" and rec_kd != "send_newfile":
            return ("mismatch", None)
        rec_bid = str(rec_copy.get("bot_id") or "").strip()
        if rec_bid:
            if not bid or bid.lower() != rec_bid.lower():
                return ("mismatch", None)
        elif rec_kd == "send_newfile" and bid:
            return ("mismatch", None)
        rec_chid = str(rec_copy.get("chat_id") or "").strip()
        if rec_chid and chid and rec_chid != chid:
            return ("mismatch", None)
        rec_ck = str(rec_copy.get("chat_key") or "").strip()
        if rec_ck:
            if ck:
                if rec_ck != ck:
                    return ("mismatch", None)
            elif rec_kd == "send_newfile" or rec_bid or rec_chid:
                return ("mismatch", None)
        rec_cid = str(rec_copy.get("conv_id") or "").strip().lower()
        if rec_kd == "send_newfile" and rec_cid:
            if not cid or not (cid == rec_cid or rec_cid.startswith(cid) or cid.startswith(rec_cid)):
                return ("mismatch", None)
        elif cid and rec_cid and not (cid == rec_cid or rec_cid.startswith(cid) or cid.startswith(rec_cid)):
            return ("mismatch", None)
        rec_owner = str(rec_copy.get("owner_userid") or "").strip()
        if suid and rec_owner and suid.lower() != rec_owner.lower():
            return ("owner_mismatch", None)
        if max_age_sec > 0 and (time.time() - float(rec_copy.get("created_at") or 0.0)) > float(max_age_sec):
            return ("expired", None)
        return ("ok", rec_copy)

    def load_last_list_mode_with_ts(chat_key: str = "") -> tuple[str, float]:
        return (load_last_list_mode(chat_key=chat_key), 0.0)
from plan1_smart_push import resolve_push_action_command
from plan2_advanced_cards import build_file_picker_vote_card, build_files_vote_card, build_task_form_card
from plan3_progress_dashboard import (
    build_conv_progress_text_and_card,
    build_dashboard_report_and_card,
    resolve_transcript_path_for_conv,
)
from plan4_mobile_settings import (
    apply_mobile_setting_action,
    build_mobile_push_mode_status_text,
    build_mobile_settings_card,
    build_mobile_settings_summary_text,
    build_mobile_settings_text_and_card,
    is_mobile_push_mode_readonly_command,
    parse_mobile_dnd_command,
    parse_mobile_push_mode_command,
)
from plan8_coalesce_feedback import (
    ACTION_RECEIPT_STATES,
    build_receipt_line,
    format_action_receipt_label,
)
from push_modes import (
    build_push_mode_override_key,
    format_push_mode_label,
    normalize_push_mode,
    resolve_effective_push_policy,
)
from wecom_crypto import DEFAULT_INBOUND_DIR, copy_inbound_media_to_dir, is_safe_inbound_save_dir

_UUID_LINE_RE = re.compile(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\S+\s+\S+\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s+(\S+)\s*(.*)$"
)
_HASH_TARGET_RE = re.compile(r"^[#＃]([0-9a-fA-F]{4,36})[\s:：]+(.+)$", re.DOTALL)
_HASH_EXTENDED_TARGET_RE = re.compile(r"^[#＃]([A-Za-z0-9_-]{4,64})[\s:：]+(.+)$", re.DOTALL)
_BRACKET_SLOT_RE = re.compile(r"^[\[\【]([1-9]|1[0-2])[\]\】][\s:：]*(.+)$", re.DOTALL)
_DIGIT_SLOT_RE = re.compile(r"^([1-9]|1[0-2])(?:([\s:：,，、]+))(.+)$", re.DOTALL)
_SWITCH_FIXED_SLOT_RE = re.compile(
    r"^(?:切到|切换到|切换|选|用)\s*(?:固定|固定槽|槽位)\s*[\[\【]?([1-9])[\]\】]?(?:号)?$"
    r"|^(?:固定槽|槽位)\s*[\[\【]?([1-9])[\]\】]?(?:号)?$"
)
_DISPATCH_FIXED_SLOT_RE = re.compile(
    r"^(?:固定槽|槽位|切到固定)\s*[\[\【]?([1-9])[\]\】]?(?:号)?[\s:：,，]+(.+)$",
    re.DOTALL,
)
_SWITCH_SLOT_ONLY_RE = re.compile(r"^(?:切到|切换到|切换|选|用)\s*[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?$")
_SWITCH_HASH_RE = re.compile(r"^(?:切到|切换到|切换|选|用)\s*[#＃]([0-9a-fA-F]{4,36})$")
_PEEK_HASH_RE = re.compile(r"^(?:看|查看|打开|展开|读取)\s*[#＃]([0-9a-fA-F]{4,36})$")
_PROGRESS_TARGET_RE = re.compile(
    r"^(?:看进度|查进度|实时进度|任务进度|/progress)\s+(?:[#＃]([0-9a-fA-F]{4,36})|[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?)$",
    re.IGNORECASE,
)
_MARK_BG_CMD_RE = re.compile(
    r"^(?:后台运行|放后台|转后台|转入后台|/bg)(?:\s+(?:[#＃]?([0-9a-fA-F]{4,36})|[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?))?$",
    re.IGNORECASE,
)
_UNMARK_BG_CMD_RE = re.compile(
    r"^(?:取消后台|恢复通知|移回前台|切回前台|/fg)(?:\s+(?:[#＃]?([0-9a-fA-F]{4,36})|[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?))?$",
    re.IGNORECASE,
)
_VIEW_CONV_SLOT_RE = re.compile(
    r"^(?:"
    r"(?:看|查看|打开|展开|读取)\s*(?:第\s*)?[\[\【]?([1-9]|1[0-2])[\]\】]?\s*(?:号|个|条)?\s*(?:对话|内容|记录|详情|完整内容|全部内容|聊天记录)"
    r"|(?:看|查看|打开|展开|读取)\s*(?:对话|内容|详情)\s*[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?"
    r"|[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?\s*(?:的)?\s*(?:内容|详情|对话内容|完整内容|全部内容|记录|对话记录|聊天记录)"
    r")$"
)
_INSPECT_PROJ_RE = re.compile(
    r"^(?:(?:看|查看|展开|打开|进入)\s*(项目\s*)?(.+)|项目\s+(.+)|(.+?)(?:的对话|下的对话|所有对话|全部对话))$"
)
_NEW_CONV_RE = re.compile(
    r"^(?:创建新对话|新建一个对话|新开一个对话|开启新对话|重新开个对话|开个新对话|重开对话|新开对话|开新对话|开新任务|新建对话|新对话|新任务|/new)(?:[\s:：,，]*(.+))?$",
    re.DOTALL | re.IGNORECASE,
)
_CONTINUE_PREFIX_RE = re.compile(r"^(?:续\s*[:：]\s*)+")
_SWITCH_PROJ_RE = re.compile(r"^(?:切项目|换项目|切换项目|切到项目|/cd)[\s:：]+(.+)$", re.IGNORECASE)
_LIST_CONV_FILES_RE = re.compile(
    r"^(?:"
    r"(?:看|查看|列出)?\s*[\[\【]?([1-9]|1[0-2])[\]\】]?(?:号)?\s*(?:对话)?(?:的)?(?:文件|附件|文件列表)"
    r"|(?:看|查看)?(?:对话)?\s*[\[\【]?([1-9]|1[0-2])[\]\】]?\s*(?:的文件|文件)"
    r")$"
)
_SEND_FILE_RE = re.compile(
    r"^(?:"
    r"(?:发文件|发送文件|传文件|发附件|发送附件|下载文件|导出文件)\s*[:：]?\s*(.+)"
    r"|把\s*(?:对话里(?:的)?|项目里(?:的)?|文件\s*)?(.+?)\s*(?:直接)?(?:通过助手)?(?:发给我|发送给我|传给我|发过来|发送过来|发我|发一下)"
    r"|(?:下载|发送|发给我|发一下|给我发|发个|传给我)\s*[:：]?\s*(.+)"
    r")$",
    re.DOTALL,
)
_SOFT_FILE_ORDINAL_RE = re.compile(r"^(?:第\s*)?\d{1,2}\s*(?:个|号|条)?\s*(?:文件|附件)?$")
_SOFT_FILE_EXT_OR_PATH_RE = re.compile(r"(?:[\\/]|\.[A-Za-z0-9]{1,10}(?:$|[\s\"'`]))")
_SOFT_FILE_HINTS = ("文件", "附件", "压缩包", "日志", "pdf", "docx", "xlsx", "pptx", "zip", "png", "jpg")


def _looks_like_soft_file_query(query: str) -> bool:
    """Distinguish real file-transfer queries ('下载 report.pdf', '发给我 1') from normal AI prompts ('下载最新依赖并编译')."""
    q = (query or "").strip().strip("[]【】\"'`").strip()
    if not q or len(q) > 180 or "\n" in q:
        return False
    if _SOFT_FILE_ORDINAL_RE.match(q):
        return True
    if _SOFT_FILE_EXT_OR_PATH_RE.search(q):
        return True
    ql = q.lower()
    return any(tok in ql for tok in _SOFT_FILE_HINTS) and len(q) <= 48
_MEASURE_PREFIX_RE = re.compile(
    r"^(?:个|点|天|小时|分钟|分|秒|次|步|条|份|张|块|元|万|千|百|%|倍|年|月|周|号|楼|层|页|行|列|版|项|件|种|类|处|章|节|段|句|字|篇|图|表|公式|题|轮|遍|回|位|名|台|根|片|颗|组|套|款|笔|对|批|排|格|栏|路|相|级|档|阶|维|度|伏|安|瓦|欧|赫)"
)
_NEXT_LIST_ITEM_RE = re.compile(r"^\s*2[\s.、,，:：)]")
_PIN_SLOT_RE = re.compile(r"^(?:固定|置顶|锁号)\s*[\[\【]?([1-9])[\]\】]?(?:号)?$")
_UNPIN_SLOT_RE = re.compile(r"^(?:取消固定|解除固定|取消置顶|解锁)\s*[\[\【]?([1-9])[\]\】]?(?:号)?$")
_REPLAY_ONE_RE = re.compile(r"^补发\s*[\[\【]?(\d{1,2})[\]\】]?(?:号|条)?$")
_FULL_REPLY_CMDS = frozenset({
    "全文",
    "看全文",
    "查看全文",
    "完整回复",
    "看完整回复",
    "展开全文",
    "展开回复",
    "看完整",
})
_STRIP_PUNCT_CHARS = " \t\r\n?？!！。.,，、~～:："
BARE_MSG_STALE_SEC = 900.0
ROUTE_CONFIRM_TTL_SEC = 600.0
PROJECT_TASK_TTL_SEC = 600.0
INBOUND_MEDIA_TTL_SEC = 600.0
FILE_LIST_TTL_SEC = 600.0
FILE_PICKER_TTL_SEC = 600.0
CONTEXT_FILES_TTL_SEC = 1800.0
MAX_CONTEXT_FILES = 10
MANUAL_RETRY_TTL_SEC = 900.0
MANUAL_RETRY_MAX_ENTRIES = 64
RUNNING_TASKS_VIEW_TTL_SEC = 600.0
TASK_FORM_TTL_SEC = 600.0
MAX_STAGED_INBOUND_MEDIA = 20
RECENT_SAVED_BURST_SEC = 15.0

_FAST_STATUS_CMDS = frozenset({
    "/status",
    "状态",
    "进度",
    "在干嘛",
    "在忙吗",
    "当前项目",
    "当前对话",
})
_FAST_DASHBOARD_CMDS = frozenset({
    "/dashboard",
    "看板",
    "任务看板",
    "活跃看板",
    "全局看板",
})
_FAST_PROGRESS_CMDS = frozenset({
    "/progress",
    "查进度",
    "实时进度",
    "任务进度",
})
_FAST_SETTINGS_CMDS = frozenset({
    "/settings",
    "设置",
    "控制台",
    "设置中心",
})
_FAST_PENDING_CMDS = frozenset({
    "/pending",
    "/todo",
    "pending",
    "todo",
    "待我处理",
    "待办",
    "待处理",
    "待办事项",
    "待确认",
    "查看待办",
})
_FAST_BGTASKS_CMDS = frozenset({
    "/bgtasks",
    "bgtasks",
    "后台任务",
    "查看后台",
    "后台列表",
})
_FAST_QUOTA_CMDS = frozenset({
    "/quota",
    "/usage",
    "quota",
    "usage",
    "额度剩余",
    "剩余额度",
    "额度",
    "查额度",
    "查看额度",
    "额度查询",
    "查询额度",
    "查额度剩余",
    "查看额度剩余",
    "模型额度",
    "配额",
    "剩余配额",
    "配额剩余",
    "查配额",
    "查看配额",
})
QUOTA_CMD_TIMEOUT_SEC = 25
_QUOTA_MODELS_PREFIX_RE = re.compile(r"^\s*models\s+within\s+this\s+group\s*:\s*", re.IGNORECASE)
_QUOTA_PCT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*%?\s*$")
_QUOTA_AUTH_ERR_RE = re.compile(
    r"(?:not\s+logged\s+in|please\s+log\s*in|agy\s+login|unauthenticated|unauthorized|credential|sign\s*in|expired\s+token)",
    re.IGNORECASE,
)
_SWITCH_CONV_MENU_CMDS = frozenset({
    "切换对话",
    "换对话",
    "切对话",
})
_VFILES_CMDS = frozenset({
    "/vfiles",
    "多选文件",
    "批量发文件",
    "批量文件",
    "多选发文件",
})
_PICK_FILES_CMDS = frozenset({
    "/pick_files",
    "选文件",
    "选择文件",
    "选相关文件",
    "相关文件",
    "引用文件",
    "选参考文件",
})
_PROJ_FILES_CMDS = frozenset({
    "/proj_files",
    "项目文件",
    "项目目录",
    "浏览项目文件",
    "浏览文件",
    "看项目文件",
})
_SEND_FILES_PICKER_CMDS = frozenset({
    "/send_files",
    "发文件",
    "发送文件",
    "传文件",
    "发附件",
    "发送附件",
    "选文件发我",
    "选文件发给我",
    "挑文件发我",
    "挑文件发给我",
    "选文件发送",
    "选文件回传",
})
_PROJ_SEND_FILES_CMDS = frozenset({
    "/proj_send_files",
    "发项目文件",
    "发送项目文件",
    "传项目文件",
    "下载项目文件",
    "挑项目文件",
})
_VIEW_SELECTED_FILES_CMDS = frozenset({
    "已选文件",
    "查看已选文件",
    "当前引用文件",
    "引用列表",
})
_CLEAR_SELECTED_FILES_CMDS = frozenset({
    "/fsel_clear",
    "清空引用",
    "清空引用文件",
    "清空已选文件",
    "取消引用文件",
    "取消选文件",
})
_HASH_EXTENDED_RECOGNIZED_CMDS = frozenset({
    "文件",
    "看文件",
    "查看文件",
    "文件列表",
    "对话文件",
    "附件",
    "看内容",
    "查看内容",
    "对话内容",
    "完整内容",
    "完整对话",
    "对话记录",
    "详情",
    "看详情",
    "完整记录",
    "后台运行",
    "放后台",
    "转后台",
    "转入后台",
    "取消后台",
    "恢复通知",
    "移回前台",
    "切回前台",
    "/bg",
    "/fg",
    "/peek_detail",
    *_PICK_FILES_CMDS,
    *_PROJ_FILES_CMDS,
    *_SEND_FILES_PICKER_CMDS,
    *_PROJ_SEND_FILES_CMDS,
    *_VIEW_SELECTED_FILES_CMDS,
    *_CLEAR_SELECTED_FILES_CMDS,
})


_ISO_FRAC_SEC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:?\d{2})?$"
)
_ISO_TZ_NOCOLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def _parse_iso_datetime_compat(raw: str) -> datetime | None:
    """Parse RFC3339 / RFC3339Nano / ISO-8601 timestamps compatibly on Python 3.10+."""
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    m = _ISO_FRAC_SEC_RE.match(s)
    if m:
        head, frac, tz = m.group(1), m.group(2), m.group(3) or ""
        if tz and ":" not in tz:
            tz = f"{tz[:3]}:{tz[3:]}"
        # Python 3.10 datetime.fromisoformat only accepts 0, 3, or 6 fractional digits.
        frac6 = (frac[:6]).ljust(6, "0")
        s = f"{head}.{frac6}{tz}"
    else:
        m_tz = _ISO_TZ_NOCOLON_RE.search(s)
        if m_tz:
            s = s[: m_tz.start()] + f"{m_tz.group(1)}:{m_tz.group(2)}"
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def _parse_iso_timestamp_compat(raw: str) -> float:
    """Parse RFC3339 / RFC3339Nano timestamp into POSIX seconds (0.0 on invalid input)."""
    dt = _parse_iso_datetime_compat(raw)
    if dt is None:
        return 0.0
    try:
        return dt.timestamp()
    except Exception:
        return 0.0


def _quota_group_display_name(raw_name: str) -> str:
    clean = str(raw_name or "").strip()
    low = clean.lower()
    if low == "gemini models":
        return "Gemini 模型"
    if low in ("claude and gpt models", "claude & gpt models"):
        return "Claude & GPT 模型"
    return clean or "模型额度"


def _quota_bucket_display_name(window: str, raw_name: str) -> str:
    w = str(window or "").strip().lower()
    bn = str(raw_name or "").strip()
    bn_low = bn.lower()
    if w in ("weekly", "week", "7d") or "weekly" in bn_low or "周" in bn:
        return "周额度"
    if (
        w in ("5h", "5hour", "5-hour", "five_hour")
        or "five hour" in bn_low
        or "5-hour" in bn_low
        or "5h" in bn_low
        or "5小时" in bn
        or "5 小时" in bn
    ):
        return "5 小时额度"
    if w in ("daily", "day", "24h", "1d") or "daily" in bn_low or "日" in bn:
        return "日额度"
    return bn or (w if w else "额度")


def _format_quota_bar(pct: int, width: int = 10) -> str:
    clamped = max(0, min(100, int(pct)))
    if clamped <= 0:
        filled = 0
    elif clamped >= 100:
        filled = width
    else:
        filled = max(1, min(width - 1, int(clamped * width / 100.0 + 0.5)))
    return ("█" * filled) + ("░" * (width - filled))


def _quota_level_icon(pct: int) -> str:
    if pct >= 50:
        return "🟢"
    if pct >= 20:
        return "🟡"
    if pct > 0:
        return "🟠"
    return "🔴"


def _format_quota_countdown_cn(remaining_sec: int) -> str:
    sec = max(0, int(remaining_sec))
    if sec >= 86400:
        days, rem = divmod(sec, 86400)
        hours = rem // 3600
        return f"{days} 天 {hours} 小时" if hours else f"{days} 天"
    if sec >= 3600:
        hours, rem = divmod(sec, 3600)
        mins = rem // 60
        return f"{hours} 小时 {mins} 分" if mins else f"{hours} 小时"
    if sec >= 60:
        return f"{sec // 60} 分"
    return "不足 1 分钟"


def _format_quota_reset_info(reset_time: str, now_ts: float) -> tuple[str, str]:
    """Return `(short_local_label, chinese_detail_suffix)` for a quota reset RFC3339 timestamp."""
    dt = _parse_iso_datetime_compat(reset_time)
    if dt is None:
        return ("", "")
    try:
        local_dt = dt.astimezone() if dt.tzinfo is not None else dt
        reset_short = local_dt.strftime("%m-%d %H:%M")
        delta = int(round(dt.timestamp() - now_ts))
    except Exception:
        return ("", "")
    if delta <= 0:
        return (reset_short, f"（{reset_short} 重置 · 即将刷新）")
    return (reset_short, f"（{reset_short} 重置 · 约 {_format_quota_countdown_cn(delta)}后）")


def _safe_quota_fraction(raw_frac: Any, raw_pct: Any = None) -> float | None:
    if raw_frac is not None and not isinstance(raw_frac, bool):
        try:
            fval = float(raw_frac)
            if math.isfinite(fval):
                return max(0.0, min(1.0, fval))
        except (TypeError, ValueError):
            pass
    if raw_pct is not None and not isinstance(raw_pct, bool):
        try:
            pval = float(str(raw_pct).strip().rstrip("%"))
            if math.isfinite(pval):
                return max(0.0, min(1.0, pval / 100.0))
        except (TypeError, ValueError):
            pass
    return None


def _parse_quota_tsv(raw_text: str) -> list[dict[str, Any]]:
    """Fallback parser for `agy usage` TSV output (`group\\tbucket\\t35%\\treset_time`)."""
    groups_map: dict[str, dict[str, Any]] = {}
    ordered_groups: list[dict[str, Any]] = []
    for ln in (raw_text or "").splitlines():
        if "\t" not in ln:
            continue
        cols = ln.split("\t")
        if len(cols) < 3:
            continue
        g_name = cols[0].strip()
        b_name = cols[1].strip()
        pct_raw = cols[2].strip()
        reset_raw = cols[3].strip() if len(cols) >= 4 else ""
        if not g_name or not b_name:
            continue
        m_pct = _QUOTA_PCT_RE.match(pct_raw)
        if not m_pct:
            continue
        frac = _safe_quota_fraction(None, m_pct.group(1))
        if frac is None:
            continue
        b_low = b_name.lower()
        win = "weekly" if "week" in b_low else ("5h" if ("five hour" in b_low or "5h" in b_low or "5-hour" in b_low) else "")
        grp = groups_map.get(g_name)
        if grp is None:
            grp = {
                "name": g_name,
                "display_name": _quota_group_display_name(g_name),
                "description": "",
                "models_text": "",
                "buckets": [],
            }
            groups_map[g_name] = grp
            ordered_groups.append(grp)
        grp["buckets"].append(
            {
                "id": "",
                "name": b_name,
                "window": win,
                "display_name": _quota_bucket_display_name(win, b_name),
                "remaining_fraction": frac,
                "remaining_pct": int(round(frac * 100.0)),
                "reset_time": reset_raw,
                "description": "",
            }
        )
    return ordered_groups


def _parse_usage_json_obj(stdout: str) -> dict[str, Any] | None:
    raw = (stdout or "").strip()
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    for line in reversed(raw.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict) and (
                    "command" in obj or "status" in obj or "response" in obj or "error" in obj
                ):
                    return obj
            except json.JSONDecodeError:
                continue
    return None


def parse_agy_usage_output(
    stdout: str,
    *,
    stderr: str = "",
    returncode: int = 0,
) -> dict[str, Any]:
    """Parse `agy usage --json` (or plain TSV) output into a normalized quota dict."""
    parsed = _parse_usage_json_obj(stdout)
    if isinstance(parsed, dict):
        status = str(parsed.get("status") or "").strip().upper()
        if status and status != "SUCCESS":
            err_msg = str(
                parsed.get("error")
                or parsed.get("message")
                or parsed.get("response")
                or stderr
                or f"agy usage 返回状态 {status}"
            ).strip()
            return {
                "ok": False,
                "groups": [],
                "raw_text": "",
                "error": redact_secrets(err_msg[:600]),
            }

        groups: list[dict[str, Any]] = []
        cmd_obj = parsed.get("command")
        cmd_data = cmd_obj.get("data") if isinstance(cmd_obj, dict) else None
        raw_groups = cmd_data.get("groups") if isinstance(cmd_data, dict) else None
        if isinstance(raw_groups, list):
            for raw_g in raw_groups:
                if not isinstance(raw_g, dict):
                    continue
                g_name = str(raw_g.get("name") or "").strip() or "模型额度"
                g_desc = str(raw_g.get("description") or "").strip()
                models_text = _QUOTA_MODELS_PREFIX_RE.sub("", g_desc).strip() if g_desc else ""
                norm_buckets: list[dict[str, Any]] = []
                for raw_b in raw_g.get("buckets") or []:
                    if not isinstance(raw_b, dict):
                        continue
                    frac = _safe_quota_fraction(
                        raw_b.get("remaining_fraction"),
                        raw_b.get("remaining_percent")
                        if raw_b.get("remaining_percent") is not None
                        else raw_b.get("percent"),
                    )
                    if frac is None:
                        continue
                    win = str(raw_b.get("window") or "").strip()
                    b_name = str(raw_b.get("name") or "").strip()
                    norm_buckets.append(
                        {
                            "id": str(raw_b.get("id") or "").strip(),
                            "name": b_name,
                            "window": win,
                            "display_name": _quota_bucket_display_name(win, b_name),
                            "remaining_fraction": frac,
                            "remaining_pct": int(round(frac * 100.0)),
                            "reset_time": str(raw_b.get("reset_time") or "").strip(),
                            "description": str(raw_b.get("description") or "").strip(),
                        }
                    )
                if norm_buckets:
                    groups.append(
                        {
                            "name": g_name,
                            "display_name": _quota_group_display_name(g_name),
                            "description": g_desc,
                            "models_text": models_text,
                            "buckets": norm_buckets,
                        }
                    )

        raw_resp = str(parsed.get("response") or "").strip()
        if not groups and raw_resp:
            groups = _parse_quota_tsv(raw_resp)
        if groups:
            return {"ok": True, "groups": groups, "raw_text": redact_secrets(raw_resp), "error": ""}
        if returncode == 0 and raw_resp:
            return {"ok": True, "groups": [], "raw_text": redact_secrets(raw_resp), "error": ""}

    if returncode != 0:
        err_combined = (stderr or "").strip() or (stdout or "").strip() or f"agy usage 退出码 {returncode}"
        return {
            "ok": False,
            "groups": [],
            "raw_text": "",
            "error": redact_secrets(err_combined[:600]),
        }

    tsv_groups = _parse_quota_tsv(stdout)
    if tsv_groups:
        return {"ok": True, "groups": tsv_groups, "raw_text": redact_secrets((stdout or "").strip()), "error": ""}

    clean_out = (stdout or "").strip()
    if clean_out:
        return {"ok": True, "groups": [], "raw_text": redact_secrets(clean_out), "error": ""}

    return {"ok": False, "groups": [], "raw_text": "", "error": "未获取到账户额度数据，请稍后重试。"}


def format_quota_reply_and_card(
    parsed_usage: dict[str, Any],
    *,
    now_ts: float | None = None,
    read_only: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Format normalized quota data into `(markdown_text, wecom_template_card)`."""
    now = float(now_ts) if now_ts is not None else time.time()
    try:
        time_hhmm = datetime.fromtimestamp(now).strftime("%H:%M")
    except (OSError, OverflowError, ValueError):
        time_hhmm = ""

    if not isinstance(parsed_usage, dict) or not parsed_usage.get("ok"):
        err_raw = str((parsed_usage or {}).get("error") or "查询账户额度失败，请稍后重试。").strip()
        lines = [f"❌ **查询账户额度剩余失败**\n{err_raw}"]
        if _QUOTA_AUTH_ERR_RE.search(err_raw):
            lines.append("\n👉 请在电脑端运行 `agy login` 或登录 Antigravity 客户端后重试。")
        else:
            lines.append("\n👉 可点击下方「重试查询」或稍后再发「额度剩余」。")
        card = build_quota_card(
            [],
            queried_at=now,
            error_msg=err_raw,
            read_only=read_only,
        )
        return ("\n".join(lines), card)

    groups = [g for g in (parsed_usage.get("groups") or []) if isinstance(g, dict)]
    header_time = f"（查询时间：{time_hhmm}）" if time_hhmm else ""
    if not groups:
        raw_txt = str(parsed_usage.get("raw_text") or "").strip() or "（当前未返回具体额度分组数据）"
        text_out = (
            f"🔋 **Antigravity 账户额度剩余**{header_time}\n\n"
            f"{raw_txt}\n\n"
            "💡 点击下方「刷新额度」可随时重新查询。"
        )
        card = build_quota_card([], queried_at=now, read_only=read_only)
        return (text_out, card)

    lines: list[str] = [f"🔋 **Antigravity 账户额度剩余**{header_time}"]
    card_groups: list[dict[str, Any]] = []
    for grp in groups:
        disp_name = str(grp.get("display_name") or _quota_group_display_name(str(grp.get("name") or ""))).strip()
        lines.append(f"\n**{disp_name}**")
        card_buckets: list[dict[str, Any]] = []
        for b in grp.get("buckets") or []:
            if not isinstance(b, dict):
                continue
            pct = max(0, min(100, int(b.get("remaining_pct") or 0)))
            b_disp = str(b.get("display_name") or _quota_bucket_display_name(str(b.get("window") or ""), str(b.get("name") or ""))).strip()
            reset_short, reset_suffix = _format_quota_reset_info(str(b.get("reset_time") or ""), now)
            if not reset_suffix and pct >= 100:
                reset_suffix = "（满额）"
            icon = _quota_level_icon(pct)
            bar = _format_quota_bar(pct)
            lines.append(f"• {b_disp}：{icon} `{bar}` **{pct}%**{reset_suffix}")
            card_buckets.append(
                {
                    "name": str(b.get("name") or b_disp),
                    "window": str(b.get("window") or ""),
                    "remaining_pct": pct,
                    "reset_short": reset_short,
                }
            )
        models_txt = str(grp.get("models_text") or "").strip()
        if models_txt:
            lines.append(f"> 包含：{models_txt}")
        if card_buckets:
            card_groups.append({"name": str(grp.get("name") or disp_name), "buckets": card_buckets})

    lines.append("\n💡 同组模型共享周额度与 5 小时额度；点击下方卡片可随时刷新。")
    card = build_quota_card(card_groups, queried_at=now, read_only=read_only)
    return ("\n".join(lines), card)


def _cards_enabled(cfg: dict[str, Any] | None) -> bool:
    return bool((cfg or {}).get("wecom_bot_interactive_cards", True))


def _advanced_cards_enabled(cfg: dict[str, Any] | None) -> bool:
    return _cards_enabled(cfg) and bool((cfg or {}).get("wecom_bot_advanced_cards", True))


def _call_with_supported_kwargs(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Invoke `fn(*args, **kwargs)` passing only keyword arguments accepted by `fn` (mock-safe)."""
    if not kwargs:
        return fn(*args)
    mock_se = getattr(fn, "_mock_side_effect", None)
    target_for_sig = (
        getattr(fn, "_mock_wraps", None)
        or (mock_se if callable(mock_se) else None)
        or fn
    )
    filtered: dict[str, Any] = {}
    try:
        sig = inspect.signature(target_for_sig)
        params = sig.parameters
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            filtered = dict(kwargs)
        else:
            filtered = {k: v for k, v in kwargs.items() if k in params}
    except (TypeError, ValueError):
        filtered = dict(kwargs)
    while filtered:
        try:
            return fn(*args, **filtered)
        except TypeError as exc:
            msg = str(exc)
            bad_keys = [k for k in filtered if f"'{k}'" in msg or f'"{k}"' in msg]
            if not bad_keys:
                raise
            for bk in bad_keys:
                filtered.pop(bk, None)
    return fn(*args)


def _call_card_builder_compat(
    builder: Callable[..., Any],
    *args: Any,
    optional_kwargs: dict[str, Any] | None = None,
    **kwargs: Any,
) -> Any:
    """Call a card builder, forwarding `optional_kwargs` only when accepted by its signature."""
    if not optional_kwargs:
        return builder(*args, **kwargs)
    mock_se = getattr(builder, "_mock_side_effect", None)
    target_for_sig = (
        getattr(builder, "_mock_wraps", None)
        or (mock_se if callable(mock_se) else None)
        or builder
    )
    extra: dict[str, Any] = {}
    try:
        sig = inspect.signature(target_for_sig)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        for k, v in optional_kwargs.items():
            if has_var_kw or k in params:
                extra[k] = v
    except (TypeError, ValueError):
        extra = dict(optional_kwargs)
    while extra:
        try:
            return builder(*args, **kwargs, **extra)
        except TypeError as exc:
            msg = str(exc)
            bad_keys = [k for k in extra if f"'{k}'" in msg or f'"{k}"' in msg]
            if not bad_keys:
                raise
            for bk in bad_keys:
                extra.pop(bk, None)
    return builder(*args, **kwargs)


_FILE_SNAPSHOT_SHA256_MAX_BYTES = 20 * 1024 * 1024


def _compute_file_sha256_bounded(fpath: str, max_bytes: int = _FILE_SNAPSHOT_SHA256_MAX_BYTES) -> str:
    """Stream-hash a regular file up to max_bytes; returns '' if oversized or unreadable."""
    try:
        st = os.stat(fpath)
        if not stat.S_ISREG(st.st_mode) or int(st.st_size) > int(max_bytes):
            return ""
        h = hashlib.sha256()
        total = 0
        with open(fpath, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > int(max_bytes):
                    return ""
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _build_file_snapshot_items(entries: Any) -> dict[str, dict[str, Any]]:
    """Capture immutable index -> file metadata (+ stat mtime_ns/size/ino/dev/sha256) for a file card snapshot."""
    items_by_idx: dict[str, dict[str, Any]] = {}
    for pair in entries or []:
        if not isinstance(pair, tuple) or len(pair) != 2:
            continue
        idx_raw, item = pair
        if not isinstance(item, dict):
            continue
        fpath = str(item.get("path") or "").strip()
        if not fpath:
            continue
        fname = str(item.get("name") or Path(fpath).name or f"文件{idx_raw}")
        entry: dict[str, Any] = {
            "path": fpath,
            "name": fname,
            "size_text": str(item.get("size_text") or "").strip(),
            "source": str(item.get("source") or "").strip(),
            "outside_workspace": bool(item.get("outside_workspace", False)),
        }
        try:
            st = os.stat(fpath)
            if stat.S_ISREG(st.st_mode):
                entry["mtime_ns"] = int(st.st_mtime_ns)
                entry["size"] = int(st.st_size)
                entry["ino"] = int(getattr(st, "st_ino", 0))
                entry["dev"] = int(getattr(st, "st_dev", 0))
                if int(st.st_size) <= _FILE_SNAPSHOT_SHA256_MAX_BYTES:
                    digest = _compute_file_sha256_bounded(fpath)
                    if digest:
                        entry["sha256"] = digest
        except OSError:
            pass
        items_by_idx[str(idx_raw)] = entry
    return items_by_idx


def _verify_snapshot_file_identity(entry: dict[str, Any]) -> tuple[bool, str]:
    """Fail-closed verification that a snapshot file still exists as a regular file with unchanged identity/content."""
    fpath = str((entry or {}).get("path") or "").strip()
    if not fpath:
        return (False, "missing_path")
    if has_unsafe_windows_path_syntax(fpath) is not None:
        return (False, "unsafe_path")
    p = Path(fpath)
    try:
        st = os.stat(fpath)
    except OSError:
        return (False, "missing_file" if not p.exists() else "stat_failed")
    if not stat.S_ISREG(st.st_mode):
        return (False, "not_regular_file")
    rec_mtime = entry.get("mtime_ns")
    rec_size = entry.get("size")
    rec_ino = entry.get("ino")
    rec_dev = entry.get("dev")
    rec_sha256 = str(entry.get("sha256") or "").strip().lower()
    if rec_size is not None and int(st.st_size) != int(rec_size):
        return (False, "size_changed")
    if rec_mtime is not None and int(st.st_mtime_ns) != int(rec_mtime):
        return (False, "mtime_changed")
    if rec_ino is not None and int(rec_ino) != 0 and int(getattr(st, "st_ino", 0)) != int(rec_ino):
        return (False, "ino_changed")
    if rec_dev is not None and int(rec_dev) != 0 and int(getattr(st, "st_dev", 0)) != int(rec_dev):
        return (False, "dev_changed")
    if rec_sha256:
        cur_sha = _compute_file_sha256_bounded(fpath)
        if not cur_sha or cur_sha.lower() != rec_sha256:
            return (False, "sha256_changed")
    return (True, "ok")


def _build_stale_file_retry_card(conv_id: str = "") -> dict[str, Any]:
    """Build a compact button card prompting the user to reload the latest file list."""
    sid = str(conv_id or "").strip()[:8].lower()
    btn_key = encode_card_action("conv_files", sid) if sid else encode_card_action("cmd", "files")
    return {
        "card_type": "button_interaction",
        "task_id": make_task_id("frefresh"),
        "source": {"desc": "Antigravity 助手", "desc_color": 0},
        "main_title": {
            "title": "文件列表已更新",
            "desc": "未发送旧列表文件，请重新选择",
        },
        "button_list": [
            {"text": "重新选择", "style": 1, "key": btn_key},
        ],
    }


def _is_hash_extended_recognized_cmd(rest: str) -> bool:
    """Return True when the command following a non-hex `#conv_id` prefix is a known control/file/view command."""
    r_low = (rest or "").strip().lower()
    if not r_low:
        return False
    if (
        r_low == "/vfiles_send"
        or r_low.startswith("/vfiles_send ")
        or r_low == "/card_file_send"
        or r_low.startswith("/card_file_send ")
        or r_low == "/send_newfile"
        or r_low.startswith("/send_newfile ")
        or r_low == "/peek_detail"
        or r_low == "/bg"
        or r_low == "/fg"
        or r_low == "/task_stop"
        or r_low.startswith("/task_stop ")
        or r_low in (
            "/pick_files",
            "/proj_files",
            "/send_files",
            "/proj_send_files",
            "/fbr_resume_send",
            "/fpick_vote",
            "/fsend_vote",
            "/fsel_menu",
            "/fsel_ctx",
            "/fsel_send",
            "/fsel_analyze",
            "/fsel_more",
            "/fsel_clear",
        )
        or r_low == "/fpick_apply"
        or r_low.startswith("/fpick_apply ")
        or r_low == "/fsend_apply"
        or r_low.startswith("/fsend_apply ")
        or r_low == "/fbr_send"
        or r_low.startswith("/fbr_send ")
    ):
        return True
    if parse_mobile_push_mode_command(rest) is not None:
        return True
    r_norm = r_low.strip(_STRIP_PUNCT_CHARS)
    if (
        r_norm in _FAST_PROGRESS_CMDS
        or r_norm in _FAST_STATUS_CMDS
        or r_norm in _FAST_QUOTA_CMDS
        or r_norm in _FULL_REPLY_CMDS
        or r_norm in _VFILES_CMDS
        or r_norm in _HASH_EXTENDED_RECOGNIZED_CMDS
    ):
        return True
    m_sf_chk = _SEND_FILE_RE.match((rest or "").strip(_STRIP_PUNCT_CHARS))
    if m_sf_chk:
        exp_q = (m_sf_chk.group(1) or m_sf_chk.group(2) or "").strip()
        soft_q = (m_sf_chk.group(3) or "").strip()
        if exp_q or _looks_like_soft_file_query(soft_q):
            return True
    return False


def _is_route_confirm_special_cmd(prompt_text: str) -> bool:
    """Return True if a preserved prompt on route confirmation is a read-only/file/status command."""
    raw = (prompt_text or "").strip()
    if not raw:
        return False
    return _is_hash_extended_recognized_cmd(raw)
_TASK_FORM_CMD_RE = re.compile(
    r"^(?:任务表单|高级提任务|配置任务|/task_form)(?:[\s:：,，]+(.+))?$",
    re.DOTALL | re.IGNORECASE,
)
_FAST_RUNNING_CMDS = frozenset({
    "/running",
    "/tasks",
    "进行中",
    "进行中任务",
    "进行中的任务",
    "运行中",
    "运行中任务",
    "运行中的任务",
    "活跃任务",
    "正在运行",
    "正在运行的任务",
    "查看进行中",
    "查看进行中任务",
    "查看运行中任务",
    "看进行中",
    "看进行中任务",
})
_FAST_STOP_CMDS = frozenset({
    "/stop",
    "/cancel",
    "stop",
    "cancel",
    "停",
    "停止",
    "别做了",
    "中止",
    "取消",
    "停止任务",
    "取消任务",
})

_SAVE_INBOUND_DEFAULT_CMDS = frozenset({
    "保存",
    "仅保存",
    "只保存",
    "直接保存",
    "存电脑",
    "存到电脑",
    "保存到电脑",
    "存本地",
    "存到本地",
    "保存到本地",
    "存收件箱",
    "存到收件箱",
})
_SAVE_INBOUND_DESKTOP_CMDS = frozenset({
    "存桌面",
    "存到桌面",
    "保存到桌面",
    "放桌面",
    "放到桌面",
})
_SAVE_INBOUND_DOWNLOADS_CMDS = frozenset({
    "存下载",
    "存到下载",
    "保存到下载",
    "存下载目录",
    "存到下载目录",
    "保存到下载目录",
})
_SAVE_INBOUND_PROJECT_CMDS = frozenset({
    "存项目",
    "存到项目",
    "保存到项目",
    "存当前项目",
    "存到当前项目",
    "保存到当前项目",
})
_SAVE_INBOUND_TO_DIR_RE = re.compile(r"^(?:存到|保存到|放到|存至|保存至)\s*[:：]?\s*(.+)$")
_MEDIA_MODE_SAVE_CMDS = frozenset({
    "直存模式",
    "仅保存模式",
    "只保存模式",
    "开启直存",
    "开启直存模式",
    "打开直存",
    "手机直存",
    "文件传输模式",
})
_MEDIA_MODE_STAGE_CMDS = frozenset({
    "暂存模式",
    "ai暂存模式",
    "关闭直存",
    "关闭直存模式",
    "恢复暂存",
    "切回暂存",
    "切回暂存模式",
})

_PICK_PROJECT_TASK_CMDS = frozenset({
    "/task",
    "/newtask",
    "提任务",
    "提个任务",
    "提一个任务",
    "发任务",
    "发个任务",
    "建任务",
    "建个任务",
    "新建任务",
    "新开任务",
    "下发任务",
    "提交任务",
    "对项目新建对话",
    "对项目新建一个对话",
    "对项目开新对话",
    "对项目提任务",
    "对某个项目新建对话",
    "对某个项目新建一个对话",
    "对某个项目提任务",
    "给项目新建对话",
    "给项目新建一个对话",
    "给项目开新对话",
    "给项目提任务",
    "给某个项目新建对话",
    "给某个项目新建一个对话",
    "给某个项目提任务",
    "在项目新建对话",
    "在项目新建一个对话",
    "在项目提任务",
    "选项目新建对话",
    "选项目提任务",
    "项目新建对话",
    "项目提任务",
    "新建项目对话",
    "新开项目对话",
})
_GENERIC_PROJECT_PLACEHOLDERS = frozenset({
    "某个项目",
    "某项目",
    "某个",
    "项目",
    "一个项目",
    "指定项目",
})
_EXPLICIT_PROJ_TASK_RE = re.compile(
    r"^(?:(?:对|给|向|在)\s*(?:项目\s*)?|项目\s+)"
    r"([^\n,，。？！?!]{1,40}?)"
    r"\s*(?:里|中|下|内)?\s*"
    r"(?:"
    r"(?:重新)?(?:创建|新建|新开|开启|开|建)(?:一个|个)?(?:新)?(?:对话|会话|任务)"
    r"(?:[\s,，]*(?:并|然后|并且|来)?(?:提|发|建|提交|下发|布置)(?:一个|个)?(?:新)?任务)?"
    r"|(?:提|发|建|提交|下发|布置)(?:一个|个)?(?:新)?任务"
    r"|新对话|新任务|新会话"
    r")"
    r"(?:$|[\s:：,，、\-—]+(.*)$)",
    re.DOTALL,
)
_VERB_TASK_CMD_RE = re.compile(
    r"^(?:提一个任务|提个任务|提任务|发一个任务|发个任务|发任务|建一个任务|建个任务|建任务|新建任务|新开任务|下发任务|提交任务|/task|/newtask)(?:[\s:：,，、]+(.+))?$",
    re.DOTALL | re.IGNORECASE,
)
_PROJ_INDEX_PREFIX_RE = re.compile(r"^[\[\【]?(\d{1,2})[\]\】]?(?:号)?(?:([\s:：,，、]+)(.+))?$", re.DOTALL)
_PENDING_TASK_CANCEL_CMDS = frozenset({
    "取消",
    "取消新建",
    "取消任务",
    "取消提任务",
    "算了",
    "放弃",
    "不用了",
    "退出",
    "不建了",
})
_TASK_ESCAPE_NAV_CMDS = frozenset({
    "/projects",
    "项目",
    "查项目",
    "项目列表",
    "有哪些项目",
    "有什么项目",
    "所有项目",
    "看看项目",
    "项目和对话",
    "当前项目列表",
    "当前有什么项目",
    "有哪些对话项目",
    "/list",
    "列表",
    "对话列表",
    "任务列表",
    "有哪些对话",
    "看看对话",
    "最近对话",
    "/running",
    "/tasks",
    "进行中",
    "进行中任务",
    "进行中的任务",
    "运行中",
    "运行中任务",
    "运行中的任务",
    "活跃任务",
    "正在运行",
    "正在运行的任务",
    "查看进行中",
    "查看进行中任务",
    "查看运行中任务",
    "看进行中",
    "看进行中任务",
    "未读",
    "漏掉的消息",
    "未送达",
    "查看未读",
    "断线暂存",
    "清空未读",
    "清空暂存",
    "补发",
    "补发全部",
    "全部补发",
    "编号",
    "固定编号",
    "固定列表",
    "槽位",
    "对话编号",
    "锁定编号",
    "锁定全部编号",
    "解锁编号",
    "取消锁定编号",
    "文件",
    "看文件",
    "查看文件",
    "文件列表",
    "对话文件",
    "有哪些文件",
    "附件",
    "项目文件",
    "/pick_files",
    "选文件",
    "选择文件",
    "选相关文件",
    "相关文件",
    "引用文件",
    "选参考文件",
    "/proj_files",
    "项目目录",
    "浏览项目文件",
    "浏览文件",
    "看项目文件",
    "/send_files",
    "发文件",
    "发送文件",
    "传文件",
    "发附件",
    "发送附件",
    "选文件发我",
    "选文件发给我",
    "挑文件发我",
    "挑文件发给我",
    "选文件发送",
    "选文件回传",
    "/proj_send_files",
    "发项目文件",
    "发送项目文件",
    "传项目文件",
    "下载项目文件",
    "挑项目文件",
    "已选文件",
    "查看已选文件",
    "当前引用文件",
    "清空引用",
    "清空引用文件",
    "清空已选文件",
    "取消引用文件",
    "取消选文件",
    "/vfiles",
    "多选文件",
    "批量发文件",
    "批量文件",
    "多选发文件",
    "/task_form",
    "任务表单",
    "高级提任务",
    "配置任务",
    "/dashboard",
    "看板",
    "任务看板",
    "活跃看板",
    "全局看板",
    "/progress",
    "查进度",
    "实时进度",
    "任务进度",
    "/settings",
    "设置",
    "控制台",
    "设置中心",
    "/pending",
    "/todo",
    "pending",
    "todo",
    "待我处理",
    "待办",
    "待处理",
    "待办事项",
    "待确认",
    "查看待办",
    "/bgtasks",
    "bgtasks",
    "后台任务",
    "查看后台",
    "后台列表",
    "/quota",
    "/usage",
    "quota",
    "usage",
    "额度剩余",
    "剩余额度",
    "额度",
    "查额度",
    "查看额度",
    "额度查询",
    "查询额度",
    "查额度剩余",
    "查看额度剩余",
    "模型额度",
    "配额",
    "剩余配额",
    "配额剩余",
    "查配额",
    "查看配额",
    "切换对话",
    "换对话",
    "切对话",
    "/stop",
    "/cancel",
    "停",
    "停止",
    "别做了",
    "中止",
    "停止任务",
})


def _looks_like_numbered_list(text: str) -> bool:
    """Return True if a message starting with '1...' is actually a multi-line numbered list (1... 2...)."""
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return False
    return any(_NEXT_LIST_ITEM_RE.match(ln) for ln in lines[1:4])


def _strip_continue_prefix(title: str) -> str:
    return _CONTINUE_PREFIX_RE.sub("", (title or "").strip()).strip()


def detect_agy_exe() -> str:
    """Locate a real agy.exe binary (never a .cmd/.bat/.ps1 shim vulnerable to cmd.exe parsing)."""
    if os.name == "nt":
        found_exe = shutil.which("agy.exe")
        if found_exe and Path(found_exe).suffix.lower() == ".exe":
            return found_exe
        found = shutil.which("agy")
        if found and Path(found).suffix.lower() == ".exe":
            return found
        for raw_dir in (os.environ.get("PATH") or "").split(os.pathsep):
            d = raw_dir.strip().strip('"')
            if not d:
                continue
            cand = Path(d) / "agy.exe"
            try:
                if cand.is_file():
                    return str(cand)
            except OSError:
                continue
        candidates = [
            Path.home() / "AppData" / "Local" / "agy" / "bin" / "agy.exe",
            Path(r"C:\Program Files\Antigravity\agy.exe"),
        ]
        for p in candidates:
            try:
                if p.is_file():
                    return str(p)
            except OSError:
                continue
        return "agy.exe"
    found = shutil.which("agy")
    return found or "agy"


def split_chunks(text: str, max_len: int = 1500) -> list[str]:
    text = (text or "").strip()
    if not text:
        return ["（无文本输出）"]
    if len(text) <= max_len:
        return [text]
    chunks: list[str] = []
    remaining = text
    while len(remaining) > max_len:
        cut = remaining.rfind("\n", 0, max_len)
        if cut < max_len // 3:
            cut = max_len
        chunks.append(remaining[:cut].rstrip())
        remaining = remaining[cut:].lstrip()
    if remaining:
        chunks.append(remaining)
    return chunks


class AgyController:
    """Manages Antigravity CLI execution, session continuation, and slash commands."""

    def __init__(
        self,
        on_log: Callable[[str], None] | None = None,
        on_inbound_saved: Callable[[list[dict[str, Any]], Path], None] | None = None,
        gate_manager: Any = None,
    ) -> None:
        self._on_log = on_log or (lambda _m: None)
        self._on_inbound_saved = on_inbound_saved
        self._gate_manager = gate_manager
        self._run_lock = threading.Lock()
        self._proc_lock = threading.Lock()
        self._job_lock = threading.Lock()
        self._pages_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._live_cache_lock = threading.Lock()
        self._active_proc: subprocess.Popen[str] | None = None
        self._active_job_handle: int = 0
        self._cancelled_by_user: bool = False
        self._active_prompt: str = ""
        self._active_started_at: float = 0.0
        self._active_task_id: str = ""
        self._active_bot_id: str = ""
        self._active_chat_key: str = ""
        self._active_source_chatid: str = ""
        self._active_workspace: str = ""
        self._active_task_meta: dict[str, Any] | None = None
        self._agy_exe = detect_agy_exe()
        self._earlier_pages: list[str] = []
        self._earlier_pages_by_chat: dict[str, list[str]] = {}
        self._earlier_pages_ts: dict[str, float] = {}
        self._earlier_pages_by_card: dict[str, dict[str, Any]] = {}
        self._earlier_pages_by_member: dict[str, dict[str, Any]] = {}
        self._pending_file_confirm: dict[str, dict[str, Any]] = {}
        self._pending_file_confirm_by_id: dict[str, dict[str, Any]] = {}
        self._pending_manual_retry: dict[str, dict[str, Any]] = {}
        self._pending_manual_retry_by_id: dict[str, dict[str, Any]] = {}
        self._manual_retry_seq: int = 0
        self._pending_route_confirm: dict[str, dict[str, Any]] = {}
        self._pending_project_task: dict[str, dict[str, Any]] = {}
        self._pending_task_form_prompt: dict[str, dict[str, Any]] = {}
        self._task_form_sessions: dict[str, dict[str, Any]] = {}
        self._running_tasks_view_by_chat: dict[str, dict[str, Any]] = {}
        self._pending_actions_view_by_chat: dict[str, dict[str, Any]] = {}
        self._bg_tasks_view_by_chat: dict[str, dict[str, Any]] = {}
        self._displayed_conv_lists: dict[str, dict[str, Any]] = {}
        self._unread_snapshots: dict[str, dict[str, Any]] = {}
        self._latest_unread_snapshot_by_user: dict[str, str] = {}
        self._dispatched_media_batches: dict[str, set[str]] = {}
        self._files_view_ctx: dict[str, dict[str, Any]] = {}
        self._files_list_version_seq: int = 0
        self._file_picker_sessions: dict[str, dict[str, Any]] = {}
        self._file_picker_vote_snapshots: dict[str, dict[str, Any]] = {}
        self._waiting_choice_snapshots: dict[str, dict[str, Any]] = {}
        self._staged_context_files: dict[str, dict[str, Any]] = {}
        self._reply_card_by_chat: dict[str, dict[str, Any]] = {}
        self._reply_card_media_mkey: dict[str, tuple[str, str]] = {}
        self._reply_feedback_eligible: dict[str, bool] = {}
        self._card_only_task_ids: dict[str, bool] = {}
        self._pending_inbound_media: dict[str, dict[str, Any]] = {}
        self._pending_inbound_media_by_target: dict[str, dict[str, dict[str, Any]]] = {}
        self._recent_saved_media: dict[str, dict[str, Any]] = {}
        self._replay_batches: dict[str, dict[str, Any]] = {}
        self._pending_replay_plans_by_chat: dict[str, list[dict[str, Any]]] = {}
        self._replayed_undelivered_by_chat: dict[str, list[dict[str, Any]]] = {}
        self._pending_replay_plan_by_chat: dict[str, list[dict[str, Any]]] = {}
        self._live_cache_data: dict[int, tuple[float, list[dict[str, Any]]]] = {}

    def _prune_stale_replay_batches_unlocked(self, now: float | None = None) -> None:
        ts = float(now if now is not None else time.time())
        evicted: set[str] = set()
        for bid, batch in list(self._replay_batches.items()):
            if (ts - float(batch.get("created_at") or 0.0)) > 3600.0:
                self._replay_batches.pop(bid, None)
                evicted.add(bid)
        while len(self._replay_batches) > 128:
            oldest_bid = min(
                self._replay_batches.keys(),
                key=lambda b: float(self._replay_batches[b].get("created_at") or 0.0),
            )
            self._replay_batches.pop(oldest_bid, None)
            evicted.add(oldest_bid)
        if evicted:
            for ck, q_list in list(self._pending_replay_plans_by_chat.items()):
                kept = [p for p in q_list if str((p or {}).get("batch_id") or "") not in evicted]
                if kept:
                    self._pending_replay_plans_by_chat[ck] = kept
                else:
                    self._pending_replay_plans_by_chat.pop(ck, None)

    def _register_replay_batch(self, chat_key: str, claimed_items: list[dict[str, Any]]) -> str:
        """Create an isolated replay batch so concurrent normal messages/cards never touch it."""
        key = (chat_key or "").strip()
        batch_id = f"rb_{uuid.uuid4().hex[:12]}"
        now = time.time()
        items_map: dict[str, dict[str, Any]] = {}
        plan_items: list[dict[str, Any]] = []
        for idx, raw in enumerate(claimed_items):
            if not isinstance(raw, dict):
                continue
            item_copy = dict(raw)
            item_copy["_replay_batch_id"] = batch_id
            iid = str(item_copy.get("id") or "").strip() or f"_anon_{idx}"
            items_map[iid] = dict(item_copy)
            plan_items.append(item_copy)
        with self._state_lock:
            self._prune_stale_replay_batches_unlocked(now)
            self._replay_batches[batch_id] = {
                "batch_id": batch_id,
                "chat_key": key,
                "created_at": now,
                "items": items_map,
            }
            self._pending_replay_plans_by_chat.setdefault(key, []).append(
                {"batch_id": batch_id, "items": plan_items}
            )
        return batch_id

    def consume_replay_batch(self, chat_key: str = "") -> tuple[str, list[dict[str, Any]]]:
        """Pop the next pending `(batch_id, items)` replay plan for this chat without affecting other batches."""
        key = (chat_key or "").strip()
        with self._state_lock:
            queue = self._pending_replay_plans_by_chat.get(key)
            if not queue:
                return "", []
            plan = queue.pop(0)
            if not queue:
                self._pending_replay_plans_by_chat.pop(key, None)
            bid = str(plan.get("batch_id") or "").strip()
            items = [dict(x) for x in (plan.get("items") or []) if isinstance(x, dict)]
            return bid, items

    def consume_replay_plan(self, chat_key: str = "") -> list[dict[str, Any]]:
        """Pop claimed undelivered items scheduled for per-item ACK-tracked delivery by WeComBotManager."""
        _bid, items = self.consume_replay_batch(chat_key)
        return items

    def clear_replayed_undelivered(self, chat_key: str = "", *, batch_id: str = "") -> None:
        key = (chat_key or "").strip()
        bid = str(batch_id or "").strip()
        with self._state_lock:
            if bid:
                self._replay_batches.pop(bid, None)
                if key in self._pending_replay_plans_by_chat:
                    rem_q = [p for p in self._pending_replay_plans_by_chat[key] if str(p.get("batch_id") or "") != bid]
                    if rem_q:
                        self._pending_replay_plans_by_chat[key] = rem_q
                    else:
                        self._pending_replay_plans_by_chat.pop(key, None)
                return
            for cand_bid, batch in list(self._replay_batches.items()):
                if str(batch.get("chat_key") or "").strip() == key:
                    self._replay_batches.pop(cand_bid, None)
            self._pending_replay_plans_by_chat.pop(key, None)
            self._replayed_undelivered_by_chat.pop(key, None)
            self._pending_replay_plan_by_chat.pop(key, None)

    def confirm_replayed_undelivered(
        self,
        chat_key: str = "",
        item_ids: set[str] | None = None,
        *,
        batch_id: str = "",
    ) -> int:
        """Delete buffered undelivered items ONLY after WeCom ACK confirms full delivery."""
        key = (chat_key or "").strip()
        bid = str(batch_id or "").strip()
        wanted = (
            {str(x).strip() for x in item_ids if str(x).strip()}
            if item_ids is not None
            else None
        )
        ids: set[str] = set()
        with self._state_lock:
            if bid:
                batch = self._replay_batches.get(bid)
                if isinstance(batch, dict):
                    b_items: dict[str, dict[str, Any]] = batch.get("items") or {}
                    if wanted is not None:
                        for iid in wanted:
                            popped = b_items.pop(iid, None)
                            if popped is not None:
                                real_id = str(popped.get("id") or iid).strip()
                                if real_id and not real_id.startswith("_anon_"):
                                    ids.add(real_id)
                        if not b_items:
                            self._replay_batches.pop(bid, None)
                    else:
                        self._replay_batches.pop(bid, None)
                        for iid, rec in b_items.items():
                            real_id = str((rec or {}).get("id") or iid).strip()
                            if real_id and not real_id.startswith("_anon_"):
                                ids.add(real_id)
            elif wanted is not None:
                for cand_bid, batch in list(self._replay_batches.items()):
                    if str(batch.get("chat_key") or "").strip() != key:
                        continue
                    b_items = batch.get("items") or {}
                    for iid in wanted:
                        b_items.pop(iid, None)
                    if not b_items:
                        self._replay_batches.pop(cand_bid, None)
                ids = set(wanted)
            else:
                for cand_bid, batch in list(self._replay_batches.items()):
                    if str(batch.get("chat_key") or "").strip() != key:
                        continue
                    self._replay_batches.pop(cand_bid, None)
                    for iid, rec in (batch.get("items") or {}).items():
                        real_id = str((rec or {}).get("id") or iid).strip()
                        if real_id and not real_id.startswith("_anon_"):
                            ids.add(real_id)
                self._pending_replay_plans_by_chat.pop(key, None)
                legacy_items = self._replayed_undelivered_by_chat.pop(key, None) or []
                self._pending_replay_plan_by_chat.pop(key, None)
                for it in legacy_items:
                    if isinstance(it, dict) and str(it.get("id") or "").strip():
                        ids.add(str(it["id"]).strip())
        if not ids:
            return 0
        return remove_wecom_undelivered(ids)

    def restore_replayed_undelivered(
        self,
        chat_key: str = "",
        *,
        state: str = "unsent",
        batch_id: str = "",
        item_ids: set[str] | None = None,
        reason: str = "",
        remaining_chunks: list[str] | None = None,
        chunk_states_by_id: dict[str, list[str]] | None = None,
        prior_states_by_id: dict[str, str] | None = None,
    ) -> int:
        """Release claimed undelivered items back to unsent/unconfirmed (preserving chunk_states & non-downgrade)."""
        key = (chat_key or "").strip()
        bid = str(batch_id or "").strip()
        wanted = (
            {str(x).strip() for x in item_ids if str(x).strip()}
            if item_ids is not None
            else None
        )
        items: list[dict[str, Any]] = []
        with self._state_lock:
            if bid:
                batch = self._replay_batches.get(bid)
                if isinstance(batch, dict):
                    b_items: dict[str, dict[str, Any]] = batch.get("items") or {}
                    if wanted is not None:
                        for iid in wanted:
                            popped = b_items.pop(iid, None)
                            if isinstance(popped, dict):
                                items.append(popped)
                        if not b_items:
                            self._replay_batches.pop(bid, None)
                    else:
                        self._replay_batches.pop(bid, None)
                        items.extend(v for v in b_items.values() if isinstance(v, dict))
            elif wanted is not None:
                for cand_bid, batch in list(self._replay_batches.items()):
                    if str(batch.get("chat_key") or "").strip() != key:
                        continue
                    b_items = batch.get("items") or {}
                    for iid in wanted:
                        popped = b_items.pop(iid, None)
                        if isinstance(popped, dict):
                            items.append(popped)
                    if not b_items:
                        self._replay_batches.pop(cand_bid, None)
                if not items:
                    for iid in wanted:
                        items.append({"id": iid})
            else:
                for cand_bid, batch in list(self._replay_batches.items()):
                    if str(batch.get("chat_key") or "").strip() != key:
                        continue
                    self._replay_batches.pop(cand_bid, None)
                    items.extend(v for v in (batch.get("items") or {}).values() if isinstance(v, dict))
                self._pending_replay_plans_by_chat.pop(key, None)
                legacy_items = self._replayed_undelivered_by_chat.pop(key, None) or []
                self._pending_replay_plan_by_chat.pop(key, None)
                items.extend(it for it in legacy_items if isinstance(it, dict))
        restored = 0
        existing_by_id = {
            str(x.get("id") or ""): x
            for x in load_wecom_undelivered()
            if isinstance(x, dict) and str(x.get("id") or "").strip()
        }
        prior_map = prior_states_by_id if isinstance(prior_states_by_id, dict) else {}
        cstates_map = chunk_states_by_id if isinstance(chunk_states_by_id, dict) else {}
        req_state = str(state or "unsent").strip().lower() or "unsent"
        for item in items:
            if not isinstance(item, dict):
                continue
            iid = str(item.get("id") or "").strip()
            disk_rec = existing_by_id.get(iid) if iid else None
            explicit_cstates = cstates_map.get(iid) if (iid and iid in cstates_map and isinstance(cstates_map.get(iid), list)) else None
            if explicit_cstates is not None:
                cur_cstates = [str(s or "unsent").strip().lower() for s in explicit_cstates]
            elif remaining_chunks:
                cur_cstates = ["unsent"] * len(remaining_chunks)
            else:
                raw_cs = (disk_rec or item).get("chunk_states")
                cur_cstates = [str(s or "unsent").strip().lower() for s in raw_cs] if isinstance(raw_cs, list) else []

            # Non-downgrade invariant: never downgrade a prior/partial unconfirmed item back to unsent!
            prior_st = (
                str(prior_map.get(iid) or "").strip().lower()
                or str(item.get("_prior_state") or "").strip().lower()
                or str(item.get("prior_delivery_state") or "").strip().lower()
                or str((disk_rec or {}).get("prior_delivery_state") or "").strip().lower()
            )
            eff_state = req_state
            if eff_state == "unsent" and (
                prior_st == "unconfirmed"
                or any(cs == "unconfirmed" for cs in cur_cstates)
            ):
                eff_state = "unconfirmed"

            upd_fields: dict[str, Any] = {"delivery_state": eff_state, "sending_started_at": 0.0}
            if reason:
                upd_fields["reason"] = reason
            if explicit_cstates is not None:
                upd_fields["chunk_states"] = cur_cstates
                if remaining_chunks and len(remaining_chunks) == len(cur_cstates):
                    upd_fields["chunks"] = list(remaining_chunks)
            elif remaining_chunks:
                upd_fields["chunks"] = list(remaining_chunks)
                upd_fields["chunk_states"] = ["unsent"] * len(remaining_chunks)
            try:
                if iid and iid in existing_by_id:
                    update_wecom_undelivered(iid, upd_fields)
                    restored += 1
                elif len(item) > 1 or not iid:
                    rec = {k: v for k, v in item.items() if not str(k).startswith("_")}
                    rec.update(upd_fields)
                    rec.pop("sending_started_at", None)
                    add_wecom_undelivered(rec)
                    restored += 1
            except Exception:
                pass
        if restored:
            self._log(f"因企微补发回复未确认送达，已保留/恢复 {restored} 条断线暂存记录 (状态={req_state})")
        return restored

    def _save_unread_snapshot(
        self,
        snap_id: str,
        *,
        task_id: str = "",
        chat_key: str = "",
        raw_chat_key: str = "",
        bot_id: str = "",
        item_ids: list[str] | tuple[str, ...] = (),
        sender_userid: str = "",
    ) -> None:
        sid = str(snap_id or "").strip()
        if not sid:
            return
        now = time.time()
        clean_ids = [str(x).strip() for x in (item_ids or ()) if str(x or "").strip()]
        ck_clean = str(chat_key or "").strip()
        uid_clean = str(sender_userid or "").strip()
        ukey = self._user_state_key(ck_clean, uid_clean) if ck_clean else ""
        with self._state_lock:
            evicted: set[str] = set()
            for old_k, old_v in list(self._unread_snapshots.items()):
                if not isinstance(old_v, dict) or (now - float(old_v.get("created_at") or 0.0)) > 3600.0:
                    self._unread_snapshots.pop(old_k, None)
                    evicted.add(old_k)
            self._unread_snapshots.pop(sid, None)
            self._unread_snapshots[sid] = {
                "snap_id": sid,
                "task_id": str(task_id or "").strip(),
                "chat_key": ck_clean,
                "raw_chat_key": str(raw_chat_key or "").strip(),
                "bot_id": str(bot_id or "").strip(),
                "sender_userid": uid_clean,
                "item_ids": clean_ids,
                "created_at": now,
            }
            if ukey:
                self._latest_unread_snapshot_by_user[ukey] = sid
            if (not uid_clean) and ck_clean:
                self._latest_unread_snapshot_by_user[ck_clean] = sid
            while len(self._unread_snapshots) > 64:
                oldest = min(
                    self._unread_snapshots.keys(),
                    key=lambda k: float(self._unread_snapshots[k].get("created_at") or 0.0),
                )
                self._unread_snapshots.pop(oldest, None)
                evicted.add(oldest)
            if evicted:
                for ptr_k, ptr_v in list(self._latest_unread_snapshot_by_user.items()):
                    if ptr_v in evicted:
                        self._latest_unread_snapshot_by_user.pop(ptr_k, None)

    def resolve_unread_snapshot_item(
        self,
        idx_1based: int,
        *,
        chat_key: str,
        raw_chat_key: str,
        bot_id: str,
        sender_userid: str = "",
    ) -> tuple[str, dict[str, Any] | None, str]:
        """Resolve a 1-based index in `补发 N` against the user's displayed unread snapshot IDs."""
        ck = str(chat_key or "").strip()
        uid = str(sender_userid or "").strip()
        ukey = self._user_state_key(ck, uid)
        clean_raw = str(raw_chat_key or self._extract_raw_chat_from_key(ck)).strip()
        eff_bid = str(bot_id or "").strip()
        now = time.time()

        snap: dict[str, Any] | None = None
        with self._state_lock:
            evicted: set[str] = set()
            for old_k, old_v in list(self._unread_snapshots.items()):
                if not isinstance(old_v, dict) or (now - float(old_v.get("created_at") or 0.0)) > 3600.0:
                    self._unread_snapshots.pop(old_k, None)
                    evicted.add(old_k)
            if evicted:
                for ptr_k, ptr_v in list(self._latest_unread_snapshot_by_user.items()):
                    if ptr_v in evicted:
                        self._latest_unread_snapshot_by_user.pop(ptr_k, None)
            sid = str(self._latest_unread_snapshot_by_user.get(ukey) or "").strip()
            if (not sid) and ck and ukey == ck:
                sid = str(self._latest_unread_snapshot_by_user.get(ck) or "").strip()
            cand = self._unread_snapshots.get(sid) if sid else None
            if isinstance(cand, dict):
                rec_raw = str(cand.get("raw_chat_key") or "").strip()
                rec_bid = str(cand.get("bot_id") or "").strip()
                raw_ok = (not clean_raw) or (not rec_raw) or (rec_raw == clean_raw)
                bid_ok = (not eff_bid) or (not rec_bid) or (rec_bid.lower() == eff_bid.lower())
                if raw_ok and bid_ok:
                    snap = dict(cand)

        if snap is None:
            return ("no_snapshot", None, "")

        item_ids = [str(x).strip() for x in (snap.get("item_ids") or []) if str(x or "").strip()]
        if not (1 <= int(idx_1based) <= len(item_ids)):
            return (
                "missing",
                None,
                "⚠️ 未读列表已变化，该条目已处理或编号已失效，请先回复「未读」刷新后再选。",
            )
        target_id = item_ids[int(idx_1based) - 1]
        missed, _ = filter_wecom_undelivered_for_chat(
            load_wecom_undelivered(),
            chat_key=clean_raw,
            bot_id=eff_bid,
        )
        for it in missed:
            if isinstance(it, dict) and str(it.get("id") or "").strip() == target_id:
                return ("ok", it, "")
        return (
            "missing",
            None,
            "⚠️ 未读列表已变化，该条目已处理或编号已失效，请先回复「未读」刷新后再选。",
        )

    @staticmethod
    def _inspect_undelivered_item_chunks(item: dict[str, Any]) -> dict[str, Any]:
        raw_states = item.get("chunk_states") if isinstance(item.get("chunk_states"), list) else []
        raw_chunks = item.get("chunks") if isinstance(item.get("chunks"), list) else []
        raw_indices = item.get("chunk_indices") if isinstance(item.get("chunk_indices"), list) else []
        d_state = str(item.get("delivery_state") or "unsent").strip().lower()
        norm_states: list[str] = []
        if raw_states:
            norm_states = [str(s or "unsent").strip().lower() for s in raw_states]
        elif raw_chunks:
            fallback_st = d_state if d_state in ("confirmed", "unconfirmed", "unsent") else "unsent"
            norm_states = [fallback_st] * len(raw_chunks)
        else:
            fallback_st = d_state if d_state in ("confirmed", "unconfirmed", "unsent") else "unsent"
            norm_states = [fallback_st]
        confirmed_cnt = sum(
            1 for s in norm_states if s in ("confirmed", "sent", "ok", "delivered", "done", "acked")
        )
        unconfirmed_cnt = sum(
            1 for s in norm_states if s in ("unconfirmed", "sent_unconfirmed", "unknown", "uncertain", "maybe_sent")
        )
        unsent_cnt = max(0, len(norm_states) - confirmed_cnt - unconfirmed_cnt)
        try:
            declared_total = int(item.get("total_chunks") or 0)
        except (TypeError, ValueError):
            declared_total = 0
        total_cnt = max(1, declared_total, len(norm_states))
        if item.get("confirmed_chunks") is not None:
            try:
                confirmed_cnt = max(confirmed_cnt, int(item.get("confirmed_chunks") or 0))
            except (TypeError, ValueError):
                pass
        elif total_cnt > len(norm_states):
            confirmed_cnt = max(confirmed_cnt, total_cnt - len(norm_states))
        confirmed_cnt = min(total_cnt, confirmed_cnt)
        return {
            "chunk_states": norm_states,
            "chunk_indices": list(raw_indices),
            "total": total_cnt,
            "confirmed": confirmed_cnt,
            "unconfirmed": unconfirmed_cnt,
            "unsent": unsent_cnt,
            "delivery_state": d_state,
        }

    def _build_delivery_card_and_verify_text(
        self,
        item: dict[str, Any],
        cfg: dict[str, Any],
        *,
        verify_mode: bool = False,
    ) -> tuple[dict[str, Any], str, dict[str, Any]]:
        iid = str(item.get("id") or "").strip()
        stats = self._inspect_undelivered_item_chunks(item)
        item_priv = is_undelivered_item_private(item, cfg)
        conv_id = str(item.get("conversation_id") or item.get("conv_id") or "").strip()
        proj_name = "" if item_priv else str(item.get("workspace") or item.get("project_name") or "").strip()
        summary = "" if item_priv else str(item.get("summary") or item.get("title") or "").strip()[:80]
        card = build_task_result_delivery_card(
            iid,
            total_chunks=int(stats["total"]),
            confirmed_chunks=int(stats["confirmed"]),
            unsent_chunks=int(stats["unsent"]),
            unconfirmed_chunks=int(stats["unconfirmed"]),
            chunk_states=list(stats["chunk_states"]),
            chunk_indices=list(stats["chunk_indices"]),
            conv_id=conv_id,
            project_name=proj_name,
            summary=summary,
            privacy_mode=item_priv,
            verify_mode=verify_mode,
        )
        raw_indices = list(stats["chunk_indices"])
        parsed_indices: list[int] = []
        for raw_i in raw_indices:
            try:
                parsed_indices.append(int(raw_i))
            except (TypeError, ValueError):
                continue
        zero_based = bool(parsed_indices) and any(i == 0 for i in parsed_indices)
        hdr_prefix = "🔍 送达状态核对" if verify_mode else "📬 任务结果投递状态"
        lines = [f"{hdr_prefix}（已确认 {stats['confirmed']}/{stats['total']} 段）："]
        if conv_id:
            lines.append(f"🆔 会话：#{conv_id[:8]}")
        if (not item_priv) and proj_name:
            lines.append(f"📁 项目：{proj_name}")
        for pos, st in enumerate(stats["chunk_states"]):
            if pos < len(parsed_indices):
                seg_no = parsed_indices[pos] + 1 if zero_based else max(1, parsed_indices[pos])
            else:
                seg_no = pos + 1
            if st in ("confirmed", "sent", "ok", "delivered", "done", "acked"):
                lines.append(f"• 第 {seg_no} 段：✅ 已确认送达")
            elif st in ("unconfirmed", "sent_unconfirmed", "unknown", "uncertain", "maybe_sent"):
                lines.append(f"• 第 {seg_no} 段：⚠️ 发送未确认（可能已送达）")
            else:
                lines.append(f"• 第 {seg_no} 段：❌ 未发送")
        if stats["unconfirmed"] > 0:
            lines.append("\nℹ️ 若手机已收到对应分段，请点「我已收到」移除队列；若确认未收到，请点「确认重发结果」（可能重复）。")
        elif stats["unsent"] > 0:
            lines.append("\n👉 请点击下方「补发未发段」仅补发尚未发出的分段。")
        else:
            lines.append("\n✅ 各分段均已确认，可点「我已收到」清理记录。")
        return (card, "\n".join(lines), stats)

    def replay_unread_snapshot(
        self,
        snap_id: str,
        *,
        chat_key: str = "",
        raw_chat_key: str = "",
        bot_id: str = "",
        task_id: str = "",
        sender_userid: str = "",
    ) -> dict[str, Any]:
        """Replay ONLY undelivered items captured in the clicked unread card snapshot, leaving newer arrivals intact."""
        cfg = load_config()
        sid = str(snap_id or "").strip()
        tid = str(task_id or "").strip()
        ck = str(chat_key or "").strip()
        clean_raw_chat = str(raw_chat_key or self._extract_raw_chat_from_key(ck)).strip()
        eff_bid = str(bot_id or "").strip() or (
            str(cfg.get("wecom_bot_id") or "").strip() if clean_raw_chat else ""
        )
        now = time.time()

        rec: dict[str, Any] | None = None
        matched_sid = ""
        with self._state_lock:
            for old_k, old_v in list(self._unread_snapshots.items()):
                if not isinstance(old_v, dict) or (now - float(old_v.get("created_at") or 0.0)) > 3600.0:
                    self._unread_snapshots.pop(old_k, None)
            if sid and sid != "_":
                cand = self._unread_snapshots.get(sid)
                if isinstance(cand, dict):
                    rec = dict(cand)
                    matched_sid = sid
            elif tid:
                for k_s, cand in self._unread_snapshots.items():
                    if isinstance(cand, dict) and str(cand.get("task_id") or "").strip() == tid:
                        rec = dict(cand)
                        matched_sid = k_s
                        break

        current_items, _ = filter_wecom_undelivered_for_chat(
            load_wecom_undelivered(),
            chat_key=clean_raw_chat,
            bot_id=eff_bid,
        )

        scope_ok = False
        if isinstance(rec, dict):
            rec_raw = str(rec.get("raw_chat_key") or "").strip()
            rec_bid = str(rec.get("bot_id") or "").strip()
            rec_tid = str(rec.get("task_id") or "").strip()
            raw_ok = (not clean_raw_chat) or (not rec_raw) or (rec_raw == clean_raw_chat)
            bid_ok = (not eff_bid) or (not rec_bid) or (rec_bid.lower() == eff_bid.lower())
            tid_ok = (not tid) or (not rec_tid) or (rec_tid == tid)
            scope_ok = raw_ok and bid_ok and tid_ok

        def _build_refreshed_card_for(items_list: list[dict[str, Any]]) -> dict[str, Any] | None:
            if not items_list:
                return None
            any_new_priv = bool(cfg.get("privacy_mode", False)) or any(
                is_undelivered_item_private(x, cfg) for x in items_list
            )
            latest_sm = ""
            if not any_new_priv:
                for it_n in reversed(items_list):
                    cand_sm = str(it_n.get("summary") or it_n.get("title") or "").strip()[:45]
                    if cand_sm:
                        latest_sm = cand_sm
                        break
            new_snap_id = uuid.uuid4().hex[:10]
            rc = build_undelivered_card(
                len(items_list),
                latest_sm,
                privacy_mode=any_new_priv,
                snapshot_token=new_snap_id,
            )
            self._save_unread_snapshot(
                new_snap_id,
                task_id=str(rc.get("task_id") or "").strip(),
                chat_key=ck or str((rec or {}).get("chat_key") or ""),
                raw_chat_key=clean_raw_chat,
                bot_id=eff_bid,
                item_ids=[str(x.get("id") or "") for x in items_list if str(x.get("id") or "").strip()],
                sender_userid=sender_userid,
            )
            return rc

        if not scope_ok or not isinstance(rec, dict):
            refreshed = _build_refreshed_card_for(current_items) if current_items else None
            msg_exp = "⚠️ 该未读卡片已失效或已过期，未补发任何记录；请发「未读」查看最新列表。"
            return {
                "ok": False,
                "replayed": 0,
                "new_count": len(current_items),
                "card_label": "卡片已失效请刷新",
                "reply": msg_exp,
                "replies": [msg_exp],
                "refreshed_card": refreshed,
            }

        snap_ids = [str(i).strip() for i in (rec.get("item_ids") or []) if str(i or "").strip()]
        snap_id_set = set(snap_ids)
        current_by_id = {
            str(x.get("id") or "").strip(): x
            for x in current_items
            if isinstance(x, dict) and str(x.get("id") or "").strip()
        }
        matched_items = [current_by_id[i] for i in snap_ids if i in current_by_id]
        new_items = [
            x
            for x in current_items
            if isinstance(x, dict) and str(x.get("id") or "").strip() not in snap_id_set
        ]

        if not matched_items:
            with self._state_lock:
                self._unread_snapshots.pop(matched_sid, None)
            refreshed = _build_refreshed_card_for(new_items) if new_items else None
            msg_none = (
                f"ℹ️ 原卡片展示的记录已处理完毕，另有 {len(new_items)} 条新增未读保留，请查看最新未读卡片。"
                if new_items
                else "✅ 该未读卡片展示的记录已全部处理完毕，当前没有待补发项。"
            )
            return {
                "ok": True,
                "replayed": 0,
                "new_count": len(new_items),
                "card_label": f"原项已处理，新增{len(new_items)}条" if new_items else "无待补发记录",
                "reply": msg_none,
                "replies": [msg_none],
                "refreshed_card": refreshed,
            }

        def _item_has_unsent_chunks(it_u: dict[str, Any]) -> bool:
            cs_u = it_u.get("chunk_states")
            if isinstance(cs_u, list) and cs_u:
                return any(str(s or "").strip().lower() == "unsent" for s in cs_u)
            return False

        sending_items = [x for x in matched_items if str(x.get("delivery_state") or "").lower() == "sending"]
        unsent_items = [
            x
            for x in matched_items
            if str(x.get("delivery_state") or "unsent").lower() == "unsent"
            or (
                str(x.get("delivery_state") or "").lower() != "sending"
                and _item_has_unsent_chunks(x)
            )
        ]
        unsent_id_set = {str(x.get("id") or "") for x in unsent_items}
        unconfirmed_items = [
            x
            for x in matched_items
            if str(x.get("delivery_state") or "").lower() == "unconfirmed"
            and str(x.get("id") or "") not in unsent_id_set
        ]
        if not unsent_items:
            notes: list[str] = []
            if sending_items:
                notes.append(f"• {len(sending_items)} 条正在发送中，请等待回执")
            if unconfirmed_items:
                notes.append(
                    f"• {len(unconfirmed_items)} 条状态为「未确认」（可能已送达但未收到企微回执），为防重复未自动批量补发；如确认未收到请发「未读」后用「补发 编号」逐条补发"
                )
            refreshed = _build_refreshed_card_for(new_items) if new_items else None
            msg_skip = "ℹ️ 该卡片内没有「未发送」状态的暂存记录：\n" + "\n".join(notes)
            return {
                "ok": True,
                "replayed": 0,
                "new_count": len(new_items),
                "card_label": "无未发送记录",
                "reply": msg_skip,
                "replies": [msg_skip],
                "refreshed_card": refreshed,
            }

        orig_state_by_id = {
            str(x.get("id") or ""): str(x.get("delivery_state") or "unsent").lower()
            for x in unsent_items
        }
        claimed, skipped_sending = claim_wecom_undelivered_for_sending(
            [str(x.get("id") or "") for x in unsent_items]
        )
        if not claimed:
            msg_busy = "⏳ 该卡片内的暂存通知正在补发中，请等待回执确认。"
            return {
                "ok": False,
                "replayed": 0,
                "new_count": len(new_items),
                "card_label": "正在补发中",
                "reply": msg_busy,
                "replies": [msg_busy],
                "refreshed_card": None,
            }

        out = [f"📬 正在为你补发当前卡片快照中的 {len(claimed)} 条断线期间暂存通知：\n"]
        for i, item in enumerate(claimed, 1):
            iid_c = str(item.get("id") or "")
            item["_replay_mode"] = "unsent_only"
            item["_prior_state"] = orig_state_by_id.get(
                iid_c,
                str(item.get("prior_delivery_state") or "unsent").lower(),
            )
            full_txt_i, _chunks_i, safe_rs_i, item_priv_i = render_undelivered_item_for_send(item, cfg)
            if item_priv_i:
                item["privacy_mode"] = True
            out.append(f"--- [{i}] ({item.get('timestamp', '')} · {safe_rs_i or '断线暂存'}) ---\n{full_txt_i}")
        self._register_replay_batch(ck or str(rec.get("chat_key") or ""), claimed)
        with self._state_lock:
            self._unread_snapshots.pop(matched_sid, None)
        if skipped_sending:
            out.append(f"（另有 {len(skipped_sending)} 条正在发送中，已跳过）")
        if unconfirmed_items:
            out.append(
                f"⚠️ 另有 {len(unconfirmed_items)} 条状态为「未确认」（可能已送达），未自动重发；如需重发请发「未读」后用「补发 编号」。"
            )
        refreshed = _build_refreshed_card_for(new_items) if new_items else None
        if new_items:
            out.append(f"ℹ️ 另有 {len(new_items)} 条新增未读未包含在原卡片中，已为你保留并生成最新未读卡片。")
        replies_out = split_chunks("\n\n".join(out), max_len=1500)
        return {
            "ok": True,
            "replayed": len(claimed),
            "new_count": len(new_items),
            "card_label": f"已补发 {len(claimed)} 条" + (f"，新增{len(new_items)}条保留" if new_items else ""),
            "reply": replies_out[0] if replies_out else "",
            "replies": replies_out,
            "refreshed_card": refreshed,
        }

    def clear_unread_snapshot(
        self,
        snap_id: str,
        *,
        chat_key: str = "",
        raw_chat_key: str = "",
        bot_id: str = "",
        task_id: str = "",
    ) -> dict[str, Any]:
        """Clear ONLY undelivered items captured in the clicked unread card snapshot, preserving newer arrivals."""
        cfg = load_config()
        sid = str(snap_id or "").strip()
        tid = str(task_id or "").strip()
        ck = str(chat_key or "").strip()
        clean_raw_chat = str(raw_chat_key or self._extract_raw_chat_from_key(ck)).strip()
        eff_bid = str(bot_id or "").strip() or (
            str(cfg.get("wecom_bot_id") or "").strip() if clean_raw_chat else ""
        )
        now = time.time()

        rec: dict[str, Any] | None = None
        matched_sid = ""
        with self._state_lock:
            for old_k, old_v in list(self._unread_snapshots.items()):
                if not isinstance(old_v, dict) or (now - float(old_v.get("created_at") or 0.0)) > 3600.0:
                    self._unread_snapshots.pop(old_k, None)
            if sid and sid != "_":
                cand = self._unread_snapshots.get(sid)
                if isinstance(cand, dict):
                    rec = dict(cand)
                    matched_sid = sid
            elif tid:
                for k_s, cand in self._unread_snapshots.items():
                    if isinstance(cand, dict) and str(cand.get("task_id") or "").strip() == tid:
                        rec = dict(cand)
                        matched_sid = k_s
                        break

        current_items, _ = filter_wecom_undelivered_for_chat(
            load_wecom_undelivered(),
            chat_key=clean_raw_chat,
            bot_id=eff_bid,
        )

        scope_ok = False
        if isinstance(rec, dict):
            rec_raw = str(rec.get("raw_chat_key") or "").strip()
            rec_bid = str(rec.get("bot_id") or "").strip()
            rec_tid = str(rec.get("task_id") or "").strip()
            raw_ok = (not clean_raw_chat) or (not rec_raw) or (rec_raw == clean_raw_chat)
            bid_ok = (not eff_bid) or (not rec_bid) or (rec_bid.lower() == eff_bid.lower())
            tid_ok = (not tid) or (not rec_tid) or (rec_tid == tid)
            scope_ok = raw_ok and bid_ok and tid_ok

        if not scope_ok or not isinstance(rec, dict):
            return {
                "ok": False,
                "removed": 0,
                "new_count": len(current_items),
                "card_label": "卡片已失效请刷新",
                "reply": "⚠️ 该未读卡片已失效或已处理，未清理任何记录；请发「未读」查看最新列表。",
                "refreshed_card": None,
            }

        snap_ids = [str(i).strip() for i in (rec.get("item_ids") or []) if str(i or "").strip()]
        snap_id_set = set(snap_ids)
        current_id_set = {
            str(x.get("id") or "").strip()
            for x in current_items
            if isinstance(x, dict) and str(x.get("id") or "").strip()
        }
        ids_to_remove = [i for i in snap_ids if i in current_id_set]
        new_items = [
            x
            for x in current_items
            if isinstance(x, dict) and str(x.get("id") or "").strip() not in snap_id_set
        ]

        removed = remove_wecom_undelivered(ids_to_remove) if ids_to_remove else 0
        with self._state_lock:
            self._unread_snapshots.pop(matched_sid, None)

        refreshed_card: dict[str, Any] | None = None
        if new_items:
            any_new_priv = bool(cfg.get("privacy_mode", False)) or any(
                is_undelivered_item_private(x, cfg) for x in new_items
            )
            latest_sm = ""
            if not any_new_priv:
                for it_n in reversed(new_items):
                    cand_sm = str(it_n.get("summary") or it_n.get("title") or "").strip()[:45]
                    if cand_sm:
                        latest_sm = cand_sm
                        break
            new_snap_id = uuid.uuid4().hex[:10]
            refreshed_card = build_undelivered_card(
                len(new_items),
                latest_sm,
                privacy_mode=any_new_priv,
                snapshot_token=new_snap_id,
            )
            self._save_unread_snapshot(
                new_snap_id,
                task_id=str(refreshed_card.get("task_id") or "").strip(),
                chat_key=ck or str(rec.get("chat_key") or ""),
                raw_chat_key=clean_raw_chat,
                bot_id=eff_bid,
                item_ids=[str(x.get("id") or "") for x in new_items if str(x.get("id") or "").strip()],
            )

        if removed > 0 and new_items:
            return {
                "ok": True,
                "removed": removed,
                "new_count": len(new_items),
                "card_label": f"已清{removed}条，新增{len(new_items)}条保留",
                "reply": f"🧹 已清理 {removed} 条，新增 {len(new_items)} 条仍保留（发「未读」查看最新列表）。",
                "refreshed_card": refreshed_card,
            }
        if removed > 0 and not new_items:
            return {
                "ok": True,
                "removed": removed,
                "new_count": 0,
                "card_label": f"已清理 {removed} 条未读",
                "reply": f"🧹 已清空当前会话的 {removed} 条断线暂存记录（不影响其他会话或机器人）。",
                "refreshed_card": None,
            }
        if removed == 0 and new_items:
            return {
                "ok": True,
                "removed": 0,
                "new_count": len(new_items),
                "card_label": f"原项已清，新增{len(new_items)}条",
                "reply": f"ℹ️ 卡片展示的记录已处理完毕，新增 {len(new_items)} 条仍保留，请发「未读」查看。",
                "refreshed_card": refreshed_card,
            }
        return {
            "ok": True,
            "removed": 0,
            "new_count": 0,
            "card_label": "无待清理记录",
            "reply": "当前会话没有待清空的断线暂存记录。",
            "refreshed_card": None,
        }

    def get_running_tasks_snapshot(self, *, include_live_desktop: bool = True) -> list[dict[str, Any]]:
        """Return unified snapshot of currently running CLI & Desktop tasks for the desktop task manager."""
        tasks: list[dict[str, Any]] = []
        now = time.time()
        with self._proc_lock:
            if self._active_proc is not None and self._active_proc.poll() is None:
                elapsed = int(max(0.0, now - self._active_started_at)) if self._active_started_at else 0
                cfg_snap = load_config()
                meta = self._active_task_meta if isinstance(self._active_task_meta, dict) else {}
                active_bid = str(self._active_bot_id or "").strip()
                bound_active_bot = (
                    find_project_bot_by_bot_id(cfg_snap, active_bid, enabled_only=False)
                    if active_bid
                    else None
                )
                if bound_active_bot is not None:
                    bound_active_proj = resolve_project_bot_workspace(bound_active_bot)
                    active_ws_path = str(
                        meta.get("workspace_path") or bound_active_proj.get("workspace_path") or ""
                    ).strip()
                    active_proj_id = str(
                        meta.get("project_id") or bound_active_proj.get("project_id") or ""
                    ).strip()
                    active_ws_name = str(
                        self._active_workspace
                        or bound_active_proj.get("project_name")
                        or (Path(active_ws_path).name if active_ws_path else "")
                        or "CLI"
                    ).strip()
                    active_target = str(
                        self._active_source_chatid or bound_active_bot.get("default_chatid") or ""
                    ).strip()
                else:
                    active_ws_path = str(meta.get("workspace_path") or cfg_snap.get("remote_cwd") or "").strip()
                    active_proj_id = str(meta.get("project_id") or cfg_snap.get("remote_project_id") or "").strip()
                    active_ws_name = str(
                        self._active_workspace or Path(str(cfg_snap.get("remote_cwd") or "")).name or "CLI"
                    ).strip()
                    active_target = str(
                        self._active_source_chatid or cfg_snap.get("wecom_bot_default_chatid") or ""
                    ).strip()
                tasks.append(
                    {
                        "kind": "cli_running",
                        "id": f"pid:{self._active_proc.pid}",
                        "task_id": self._active_task_id,
                        "bot_id": self._active_bot_id,
                        "chat_key": self._active_chat_key,
                        "workspace": active_ws_name,
                        "workspace_path": active_ws_path,
                        "project_id": active_proj_id,
                        "title": self._active_prompt or "后台 CLI 任务",
                        "status": f"CLI 运行中 ({elapsed}s)",
                        "target": active_target,
                        "source_chatid": str(self._active_source_chatid or "").strip(),
                    }
                )
        if include_live_desktop:
            try:
                live = self._list_live_conversations_cached(page_size=25)
                projects = load_antigravity_projects() if live else {}
                for c in live:
                    if not isinstance(c, dict):
                        continue
                    cid = str(c.get("id") or "").strip()
                    st = c.get("state") or {}
                    rs = str(st.get("runState") or "").strip()
                    if rs not in ("RUN_STATE_RUNNING", "RUN_STATE_WAITING_FOR_USER"):
                        continue
                    meta_c = c.get("metadata") or {}
                    if str(meta_c.get("parentConversationId") or "").strip():
                        continue
                    ann = c.get("annotations") or {}
                    pid = str(meta_c.get("projectId") or "").strip()
                    pinfo = projects.get(pid) if pid else None
                    ws_name = str((pinfo or {}).get("name") or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "桌面工作区"))
                    ws_path_d = str((pinfo or {}).get("primary_path") or "").strip()
                    raw_t = str(ann.get("title") or st.get("summary") or "未命名对话").strip()
                    title = (raw_t.splitlines() or ["未命名对话"])[0][:60]
                    tasks.append(
                        {
                            "kind": "desktop_waiting" if rs == "RUN_STATE_WAITING_FOR_USER" else "desktop_running",
                            "id": cid[:8],
                            "conv_id": cid,
                            "project_id": pid,
                            "workspace": ws_name,
                            "workspace_path": ws_path_d,
                            "title": title,
                            "status": "桌面等待用户输入" if rs == "RUN_STATE_WAITING_FOR_USER" else "桌面运行中",
                            "target": "",
                        }
                    )
            except Exception:
                pass
        return tasks

    def _prune_expired_file_confirms_unlocked(self, now: float | None = None) -> None:
        ts = float(now if now is not None else time.time())
        for rid, pf in list(self._pending_file_confirm_by_id.items()):
            if (ts - float(pf.get("created_at") or 0.0)) > 600.0:
                self._pending_file_confirm_by_id.pop(rid, None)
        for ck, pf in list(self._pending_file_confirm.items()):
            if (ts - float(pf.get("created_at") or 0.0)) > 600.0:
                self._pending_file_confirm.pop(ck, None)

    def _active_file_confirms_for_chat_unlocked(self, chat_key: str, now: float | None = None) -> list[dict[str, Any]]:
        self._prune_expired_file_confirms_unlocked(now)
        key = (chat_key or "").strip()
        matched = [
            pf
            for pf in self._pending_file_confirm_by_id.values()
            if str(pf.get("chat_key") or "").strip() == key
        ]
        matched.sort(key=lambda x: float(x.get("created_at") or 0.0))
        return matched

    def _effective_owner_bot_id(
        self,
        bot_id: str = "",
        cfg: dict[str, Any] | None = None,
        *,
        chat_key: str = "",
    ) -> str:
        bid = str(bot_id or "").strip()
        if not bid and chat_key:
            bid = self._extract_bot_id_from_chat_key(chat_key)
        if not bid:
            data = cfg if isinstance(cfg, dict) else load_config()
            bid = str(data.get("wecom_bot_id") or "").strip()
        return bid

    def _prune_expired_manual_retries_unlocked(self, now: float | None = None) -> None:
        ts = float(now if now is not None else time.time())
        for rid, rec in list(self._pending_manual_retry_by_id.items()):
            if (ts - float(rec.get("created_at") or 0.0)) > MANUAL_RETRY_TTL_SEC:
                self._pending_manual_retry_by_id.pop(rid, None)
        for ck, rec in list(self._pending_manual_retry.items()):
            if (ts - float(rec.get("created_at") or 0.0)) > MANUAL_RETRY_TTL_SEC:
                self._pending_manual_retry.pop(ck, None)

    def _refresh_latest_manual_retry_for_chat_unlocked(self, chat_key: str) -> None:
        key = (chat_key or "").strip()
        rem = [
            rec
            for rec in self._pending_manual_retry_by_id.values()
            if str(rec.get("chat_key") or "").strip() == key
        ]
        if not rem:
            self._pending_manual_retry.pop(key, None)
            return
        rem.sort(key=lambda r: (float(r.get("created_at") or 0.0), int(r.get("seq") or 0)))
        self._pending_manual_retry[key] = rem[-1]

    def _active_manual_retries_for_chat_unlocked(
        self,
        chat_key: str,
        *,
        bot_id: str = "",
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        self._prune_expired_manual_retries_unlocked(now)
        key = (chat_key or "").strip()
        eff_bid = str(bot_id or "").strip()
        matched = [
            rec
            for rec in self._pending_manual_retry_by_id.values()
            if str(rec.get("chat_key") or "").strip() == key
            and (not eff_bid or str(rec.get("bot_id") or "").strip() == eff_bid)
        ]
        matched.sort(key=lambda r: (float(r.get("created_at") or 0.0), int(r.get("seq") or 0)))
        return matched

    def _register_manual_retry(
        self,
        *,
        chat_key: str,
        bot_id: str,
        source_chatid: str,
        entry: dict[str, Any],
        cfg: dict[str, Any] | None = None,
        sender_userid: str = "",
    ) -> str:
        key = (chat_key or "").strip()
        eff_bid = self._effective_owner_bot_id(bot_id, cfg, chat_key=key)
        now = time.time()
        req_id = f"mr_{uuid.uuid4().hex[:12]}"
        with self._state_lock:
            self._prune_expired_manual_retries_unlocked(now)
            self._manual_retry_seq += 1
            rec = dict(entry)
            rec.update(
                {
                    "req_id": req_id,
                    "seq": self._manual_retry_seq,
                    "chat_key": key,
                    "bot_id": eff_bid,
                    "source_chatid": str(source_chatid or "").strip(),
                    "owner_userid": (sender_userid or str(entry.get("owner_userid") or "")).strip(),
                    "card_task_id": "",
                    "created_at": now,
                }
            )
            self._pending_manual_retry_by_id[req_id] = rec
            self._pending_manual_retry[key] = rec
            while len(self._pending_manual_retry_by_id) > MANUAL_RETRY_MAX_ENTRIES:
                oldest_rid = min(
                    self._pending_manual_retry_by_id.keys(),
                    key=lambda r: (
                        float(self._pending_manual_retry_by_id[r].get("created_at") or 0.0),
                        int(self._pending_manual_retry_by_id[r].get("seq") or 0),
                    ),
                )
                evicted = self._pending_manual_retry_by_id.pop(oldest_rid, None)
                if isinstance(evicted, dict):
                    ev_ck = str(evicted.get("chat_key") or "").strip()
                    cur_latest = self._pending_manual_retry.get(ev_ck)
                    if isinstance(cur_latest, dict) and cur_latest.get("req_id") == oldest_rid:
                        self._refresh_latest_manual_retry_for_chat_unlocked(ev_ck)
        return req_id

    def _bind_manual_retry_card_task_id(self, req_id: str, card_task_id: str) -> None:
        """Record the issued retry template_card task_id on a pending manual-retry entry."""
        rid = str(req_id or "").strip()
        tid = str(card_task_id or "").strip()
        if not (rid and tid):
            return
        with self._state_lock:
            rec = self._pending_manual_retry_by_id.get(rid)
            if isinstance(rec, dict):
                rec["card_task_id"] = tid

    def _invalidate_live_cache(self) -> None:
        with self._live_cache_lock:
            self._live_cache_data.clear()

    def _list_live_conversations_cached(
        self,
        page_size: int = 100,
        *,
        force_refresh: bool = False,
        ttl_sec: float = 2.5,
    ) -> list[dict[str, Any]]:
        """TTL-cached wrapper around list_live_conversations (bypassed automatically when mocked in tests)."""
        fn = list_live_conversations
        use_cache = (not force_refresh) and getattr(fn, "__module__", "") == "transcript_parser"
        if not use_cache:
            return fn(page_size=page_size)
        now = time.monotonic()
        with self._live_cache_lock:
            cached = self._live_cache_data.get(page_size)
            if cached is not None and (now - cached[0]) <= ttl_sec:
                return list(cached[1])
        fresh = fn(page_size=page_size)
        with self._live_cache_lock:
            self._live_cache_data[page_size] = (time.monotonic(), list(fresh))
        return fresh

    def _is_allowed_project_path(self, cand_path: Path) -> tuple[bool, str, str]:
        """Verify cand_path lies within a registered Antigravity project folder, known workspace, or scratch dir."""
        resolved = safe_resolve_path(cand_path)
        if resolved is None or not resolved.is_dir():
            return False, "", ""
        for pid, pinfo in load_antigravity_projects().items():
            pname = str(pinfo.get("name") or "")
            primary = str(pinfo.get("primary_path") or "")
            folders = list(pinfo.get("folders") or [])
            if primary and primary not in folders:
                folders.insert(0, primary)
            for folder in folders:
                rf = safe_resolve_path(folder)
                if rf is not None and is_within_root(resolved, rf):
                    return True, pid, pname or resolved.name
        scratch = safe_resolve_path(Path.home() / ".gemini" / "antigravity" / "scratch")
        if scratch is not None and is_within_root(resolved, scratch):
            return True, "outside-of-project", UNASSIGNED_PROJECT_NAME
        for meta in load_conversation_registry().values():
            wp = str(meta.get("workspace_path") or "").strip()
            if not wp or has_unsafe_windows_path_syntax(wp):
                continue
            rw = safe_resolve_path(wp)
            if rw is not None and is_within_root(resolved, rw):
                return True, str(meta.get("project_id") or ""), str(meta.get("project_name") or resolved.name)
        return False, "", ""

    def _set_reply_card(
        self,
        chat_key: str,
        card: dict[str, Any] | None,
        *,
        card_only: bool = False,
    ) -> None:
        key = self._base_chat_key(chat_key)
        if isinstance(card, dict) and card and not _cards_enabled(load_config()):
            with self._state_lock:
                self._reply_card_by_chat.pop(key, None)
            return
        with self._state_lock:
            if isinstance(card, dict) and card:
                self._reply_card_by_chat[key] = card
                tid = str(card.get("task_id") or "").strip()
                if card_only and tid:
                    self._card_only_task_ids[tid] = True
                    while len(self._card_only_task_ids) > 64:
                        self._card_only_task_ids.pop(next(iter(self._card_only_task_ids)), None)
                elif tid:
                    self._card_only_task_ids.pop(tid, None)
            else:
                self._reply_card_by_chat.pop(key, None)

    def consume_reply_card(self, chat_key: str = "") -> dict[str, Any] | None:
        """Pop and return the pending interactive template_card for chat_key, if any."""
        key = self._base_chat_key(chat_key)
        with self._state_lock:
            card = self._reply_card_by_chat.pop(key, None)
            if isinstance(card, dict) and card:
                tid = str(card.get("task_id") or "").strip()
                if tid.startswith("agy_media_"):
                    target_mkey, target_cid = self._reply_card_media_mkey.pop(tid, (key, ""))
                    cur_m = self._pending_inbound_media.get(target_mkey)
                    if isinstance(cur_m, dict):
                        cur_m["card_task_id"] = tid
                    if target_cid:
                        bmap = self._pending_inbound_media_by_target.get(target_mkey)
                        if isinstance(bmap, dict) and isinstance(bmap.get(target_cid), dict):
                            bmap[target_cid]["card_task_id"] = tid
        return card if isinstance(card, dict) and card else None

    def _set_reply_feedback_eligible(self, chat_key: str, eligible: bool = True) -> None:
        """Mark whether the latest reply for chat_key is eligible for 👍/👎 feedback buttons."""
        key = (chat_key or "").strip()
        with self._state_lock:
            if eligible:
                self._reply_feedback_eligible[key] = True
            else:
                self._reply_feedback_eligible.pop(key, None)

    def consume_reply_feedback_eligible(self, chat_key: str = "") -> bool:
        """Atomically pop and return whether the latest reply for chat_key is eligible for 👍/👎 feedback."""
        key = (chat_key or "").strip()
        with self._state_lock:
            return bool(self._reply_feedback_eligible.pop(key, False))

    def set_gate_manager(self, gate_manager: Any) -> None:
        """Attach or replace the InteractiveGateManager for pending approval/ask visibility."""
        self._gate_manager = gate_manager

    def update_project_task_card_id(self, chat_key: str, task_id: str, sender_userid: str = "") -> None:
        """Update the active card_task_id on a pending project-task picker (e.g. after fallback page card)."""
        ukey = self._user_state_key(chat_key, sender_userid)
        tid = str(task_id or "").strip()
        if not (ukey and tid):
            return
        with self._state_lock:
            pt = self._pending_project_task.get(ukey)
            if isinstance(pt, dict):
                pt["card_task_id"] = tid

    def update_running_tasks_card_id(self, chat_key: str, task_id: str) -> None:
        """Update the active card_task_id on a running-tasks card view (e.g. after fallback page card)."""
        key = (chat_key or "").strip()
        tid = str(task_id or "").strip()
        if not (key and tid):
            return
        with self._state_lock:
            rv = self._running_tasks_view_by_chat.get(key)
            if isinstance(rv, dict):
                rv["card_task_id"] = tid

    def is_reply_card_only(self, task_id: str) -> bool:
        """Return True (and clear the flag) when `task_id` is a self-contained card needing no duplicate text."""
        tid = str(task_id or "").strip()
        if not tid:
            return False
        with self._state_lock:
            return bool(self._card_only_task_ids.pop(tid, False))

    @staticmethod
    def _base_chat_key(chat_key: str) -> str:
        ck = (chat_key or "").strip()
        if "::u:" in ck:
            return ck.split("::u:", 1)[0].strip()
        return ck

    @staticmethod
    def _extract_raw_chat_from_key(chat_key: str) -> str:
        ck = (chat_key or "").strip()
        if "::u:" in ck:
            ck = ck.split("::u:", 1)[0].strip()
        if ck.startswith("bot:"):
            _bid, sep, tail = ck[4:].partition(":")
            if sep:
                return tail.strip()
        return ck

    def _user_state_key(self, chat_key: str, sender_userid: str = "") -> str:
        """Scope interactive state per-sender inside group chats while keeping single-chat keys unchanged."""
        ck = (chat_key or "").strip()
        if not ck or "::u:" in ck:
            return ck
        uid = (sender_userid or "").strip()
        if not uid:
            return ck
        raw_chat = self._extract_raw_chat_from_key(ck)
        if raw_chat and raw_chat.lower() == uid.lower():
            return ck
        return f"{ck}::u:{uid.lower()}"

    def _media_state_key(self, chat_key: str, sender_userid: str = "") -> str:
        """Alias of _user_state_key for inbound media and file-picker state isolation."""
        return self._user_state_key(chat_key, sender_userid)

    def _find_group_pending_entry_unlocked(
        self,
        store: dict[str, dict[str, Any]],
        chat_key: str,
        sender_userid: str,
        *,
        task_id: str = "",
        ttl_sec: float = 600.0,
        now: float | None = None,
    ) -> tuple[str, dict[str, Any] | None, str]:
        """Resolve a user's pending entry in `store`, enforcing group-chat owner isolation."""
        ts = float(now if now is not None else time.time())
        base_k = self._base_chat_key(chat_key)
        uid = (sender_userid or "").strip()
        ukey = self._user_state_key(base_k, uid)
        tid = str(task_id or "").strip()
        group_prefix = f"{base_k}::u:" if base_k else ""

        # Prune expired entries scoped to this chat
        for k_it, ent_it in list(store.items()):
            if k_it != base_k and not (group_prefix and k_it.startswith(group_prefix)):
                continue
            if not isinstance(ent_it, dict) or (ts - float(ent_it.get("created_at") or 0.0)) > ttl_sec:
                store.pop(k_it, None)

        if tid:
            for k_it, ent_it in store.items():
                if k_it != base_k and not (group_prefix and k_it.startswith(group_prefix)):
                    continue
                if str(ent_it.get("card_task_id") or "").strip() == tid:
                    owner = str(ent_it.get("owner_userid") or "").strip()
                    if uid and owner and owner.lower() != uid.lower():
                        return ("", None, "仅发起人可操作")
                    return (k_it, ent_it, "")

        cur = store.get(ukey)
        if isinstance(cur, dict):
            owner = str(cur.get("owner_userid") or "").strip()
            if uid and owner and owner.lower() != uid.lower():
                return ("", None, "仅发起人可操作")
            if tid:
                c_tid = str(cur.get("card_task_id") or "").strip()
                if c_tid and c_tid != tid:
                    return ("", None, "该卡片已过期")
            return (ukey, cur, "")

        # Check legacy base_k entry if ukey differs (e.g. single-chat or unmigrated entry)
        if ukey != base_k:
            base_ent = store.get(base_k)
            if isinstance(base_ent, dict):
                owner = str(base_ent.get("owner_userid") or "").strip()
                if uid and owner and owner.lower() != uid.lower():
                    return ("", None, "仅发起人可操作")
                if not owner:
                    if tid:
                        c_tid = str(base_ent.get("card_task_id") or "").strip()
                        if c_tid and c_tid != tid:
                            return ("", None, "该卡片已过期")
                    return (base_k, base_ent, "")

        if uid and base_k:
            for k_it, ent_it in store.items():
                if k_it != base_k and not (group_prefix and k_it.startswith(group_prefix)):
                    continue
                owner = str(ent_it.get("owner_userid") or "").strip()
                if owner and owner.lower() != uid.lower():
                    return ("", None, "仅发起人可操作")

        return ("", None, "")

    @staticmethod
    def _media_cid_matches(cid_a: str, cid_b: str) -> bool:
        a = (cid_a or "").strip().lower()
        b = (cid_b or "").strip().lower()
        if not (a and b):
            return False
        if a == b:
            return True
        if len(a) >= 4 and b.startswith(a):
            return True
        if len(b) >= 4 and a.startswith(b):
            return True
        return False

    def _resolve_media_target_id(self, quoted_prefix: str) -> str:
        qp = (quoted_prefix or "").strip()
        if not qp:
            return ""
        resolved = self._resolve_staged_quoted_prefix(qp)
        if isinstance(resolved, dict) and str(resolved.get("id") or "").strip():
            return str(resolved["id"]).strip()
        return qp.lstrip("#＃").strip("[]【】 ").strip().lower()

    def _prune_media_buckets_unlocked(self, mkey: str, now: float) -> dict[str, dict[str, Any]]:
        buckets = self._pending_inbound_media_by_target.get(mkey)
        if not isinstance(buckets, dict):
            return {}
        for bk, bent in list(buckets.items()):
            if (
                not isinstance(bent, dict)
                or (now - float(bent.get("created_at") or 0.0)) > INBOUND_MEDIA_TTL_SEC
                or not (bent.get("files") or [])
            ):
                buckets.pop(bk, None)
        if not buckets:
            self._pending_inbound_media_by_target.pop(mkey, None)
            return {}
        return buckets

    def _supersede_task_form_sessions_unlocked(self, chat_key: str, sender_userid: str = "") -> bool:
        base_k = self._base_chat_key(chat_key)
        uid = (sender_userid or "").strip()
        ukey = self._user_state_key(base_k, uid)
        is_group_user = bool(uid and ukey != base_k)
        now = time.time()
        had_active = False
        for tid, sess in list(self._task_form_sessions.items()):
            if not isinstance(sess, dict):
                self._task_form_sessions.pop(tid, None)
                continue
            if self._base_chat_key(str(sess.get("chat_key") or "")) == base_k:
                if is_group_user:
                    s_uid = str(sess.get("sender_userid") or "").strip()
                    if s_uid and s_uid.lower() != uid.lower():
                        continue
                if (
                    not sess.get("superseded")
                    and not sess.get("consumed")
                    and (now - float(sess.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC
                ):
                    had_active = True
                if not sess.get("consumed"):
                    sess["superseded"] = True
        return had_active

    def _has_active_task_form_session_unlocked(
        self,
        chat_key: str,
        now: float,
        sender_userid: str = "",
    ) -> bool:
        base_k = self._base_chat_key(chat_key)
        uid = (sender_userid or "").strip()
        ukey = self._user_state_key(base_k, uid)
        is_group_user = bool(uid and ukey != base_k)
        for sess in self._task_form_sessions.values():
            if not isinstance(sess, dict):
                continue
            if self._base_chat_key(str(sess.get("chat_key") or "")) != base_k:
                continue
            if is_group_user:
                s_uid = str(sess.get("sender_userid") or "").strip()
                if s_uid and s_uid.lower() != uid.lower():
                    continue
            if (
                not sess.get("superseded")
                and not sess.get("consumed")
                and (now - float(sess.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC
            ):
                return True
        return False

    def validate_task_form_submission(
        self,
        card_task_id: str,
        *,
        chat_key: str = "",
        sender_userid: str = "",
    ) -> tuple[bool, str]:
        """Pre-validate a WeCom `multiple_interaction` task form submission before mutating state."""
        tid = str(card_task_id or "").strip()
        base_k = self._base_chat_key(chat_key)
        uid = (sender_userid or "").strip()
        ukey = self._user_state_key(base_k, uid)
        is_group_user = bool(uid and ukey != base_k)
        now = time.time()
        with self._state_lock:
            sess = self._task_form_sessions.get(tid) if tid else None
            if isinstance(sess, dict):
                sess_ck = self._base_chat_key(str(sess.get("chat_key") or ""))
                sess_uid = str(sess.get("sender_userid") or "").strip()
                if base_k and sess_ck and sess_ck != base_k:
                    return (False, "该任务表单不属于当前会话，未提交。")
                if uid and sess_uid and sess_uid.lower() != uid.lower():
                    return (False, "仅表单发起人可提交该任务表单。")
                if sess.get("superseded"):
                    return (False, "已有更新的任务表单或该表单已取消，未提交。")
                if sess.get("consumed"):
                    return (False, "该任务表单已提交，请勿重复提交。")
                if (now - float(sess.get("created_at") or 0.0)) > TASK_FORM_TTL_SEC:
                    return (False, "该任务表单已过期，请重新发「任务表单」。")
                return (True, "")

            if base_k:
                ptf = self._pending_task_form_prompt.get(ukey) or (
                    None if is_group_user else self._pending_task_form_prompt.get(base_k)
                )
                if isinstance(ptf, dict) and (now - float(ptf.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC:
                    ptf_tid = str(ptf.get("card_task_id") or "").strip()
                    if ptf_tid and ptf_tid != tid:
                        return (False, "已有更新的任务表单，当前旧表单已失效。")
                for s_tid, s_rec in self._task_form_sessions.items():
                    if not isinstance(s_rec, dict):
                        continue
                    if self._base_chat_key(str(s_rec.get("chat_key") or "")) != base_k:
                        continue
                    if is_group_user:
                        sr_uid = str(s_rec.get("sender_userid") or "").strip()
                        if sr_uid and sr_uid.lower() != uid.lower():
                            continue
                    if (
                        not s_rec.get("superseded")
                        and not s_rec.get("consumed")
                        and (now - float(s_rec.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC
                        and s_tid != tid
                    ):
                        return (False, "已有更新的任务表单，当前旧表单已失效。")
            return (True, "")

    def cancel_pending_project_task(self, chat_key: str = "", sender_userid: str = "") -> bool:
        """Clear any pending project-task prompt state for chat_key/sender (e.g. when card delivery failed)."""
        ukey = self._user_state_key(chat_key, sender_userid)
        with self._state_lock:
            had_pt = self._pending_project_task.pop(ukey, None) is not None
            had_tf = self._pending_task_form_prompt.pop(ukey, None) is not None
            had_tfs = self._supersede_task_form_sessions_unlocked(chat_key, sender_userid=sender_userid)
            return had_pt or had_tf or had_tfs

    def _has_active_staged_inbound_media(self, chat_key: str = "", *, sender_userid: str = "") -> bool:
        mkey = self._media_state_key(chat_key, sender_userid)
        now = time.time()
        with self._state_lock:
            entry = self._pending_inbound_media.get(mkey)
            if isinstance(entry, dict):
                if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                    self._pending_inbound_media.pop(mkey, None)
                elif entry.get("files"):
                    return True
            buckets = self._prune_media_buckets_unlocked(mkey, now)
            return bool(buckets)

    def consume_dispatched_media_batches(self, chat_key: str = "", sender_userid: str = "") -> set[str]:
        """Pop and return media batch_ids whose dispatch was actually verified for (chat_key, sender_userid)."""
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        with self._state_lock:
            return set(self._dispatched_media_batches.pop(mkey, set()))

    def stage_inbound_media(
        self,
        files: list[dict[str, Any]],
        chat_key: str = "",
        *,
        silent: bool = False,
        quoted_prefix: str = "",
        sender_userid: str = "",
        failed_count: int = 0,
        batch_id: str = "",
    ) -> str:
        """Stage downloaded WeCom inbound images/files for the next dispatched prompt or direct PC save."""
        base_key = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_key, sender_userid)
        clean_bid = str(batch_id or "").strip()
        incoming: list[dict[str, Any]] = []
        for item in (files or []):
            if isinstance(item, dict) and str(item.get("path") or "").strip():
                it_copy = dict(item)
                if clean_bid or "batch_id" not in it_copy:
                    it_copy["batch_id"] = clean_bid or str(it_copy.get("batch_id") or "")
                incoming.append(it_copy)
        if not incoming:
            return ""

        now = time.time()
        clean_qp = (quoted_prefix or "").strip()
        new_cid = self._resolve_media_target_id(clean_qp)
        uid_clean = (sender_userid or "").strip()
        inc_failed = max(0, int(failed_count or 0))
        dropped_cnt = 0

        def _merge_file_lists(base_list: list[dict[str, Any]], add_list: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
            merged_l: list[dict[str, Any]] = []
            seen_p: set[str] = set()
            for it in base_list + add_list:
                norm_p = os.path.normcase(os.path.normpath(str(it["path"])))
                if norm_p in seen_p:
                    continue
                seen_p.add(norm_p)
                merged_l.append(it)
            if len(merged_l) > MAX_STAGED_INBOUND_MEDIA:
                return merged_l[-MAX_STAGED_INBOUND_MEDIA:], len(merged_l) - MAX_STAGED_INBOUND_MEDIA
            return merged_l, 0

        with self._state_lock:
            buckets = self._prune_media_buckets_unlocked(mkey, now)
            existing = self._pending_inbound_media.get(mkey)
            existing_valid = (
                isinstance(existing, dict)
                and (now - float(existing.get("created_at") or 0.0)) <= INBOUND_MEDIA_TTL_SEC
            )
            old_qp = str(existing.get("quoted_prefix") or "").strip() if existing_valid else ""
            old_cid = (
                str(existing.get("quoted_conv_id") or "").strip()
                or self._resolve_media_target_id(old_qp)
            ) if existing_valid else ""

            is_diff_target = bool(
                new_cid
                and old_cid
                and not self._media_cid_matches(new_cid, old_cid)
            )

            if is_diff_target:
                # Never merge files quoted to different target conversations!
                target_map = self._pending_inbound_media_by_target.setdefault(mkey, {})
                old_copy = dict(existing)  # type: ignore[arg-type]
                old_copy["quoted_conv_id"] = old_cid
                if not old_copy.get("owner_userid") and uid_clean:
                    old_copy["owner_userid"] = uid_clean
                target_map[old_cid] = old_copy

                prev_new_bucket: dict[str, Any] | None = None
                prev_new_key = new_cid
                for bk, bent in list(target_map.items()):
                    if self._media_cid_matches(bk, new_cid):
                        prev_new_bucket = bent
                        prev_new_key = bk
                        break
                base_files = [
                    dict(item)
                    for item in ((prev_new_bucket or {}).get("files") or [])
                    if isinstance(item, dict) and str(item.get("path") or "").strip()
                ]
                prev_failed = int((prev_new_bucket or {}).get("failed_count") or 0)
                staged_files, dropped_cnt = _merge_file_lists(base_files, incoming)
                new_entry = {
                    "files": staged_files,
                    "created_at": now,
                    "quoted_prefix": clean_qp,
                    "quoted_conv_id": new_cid,
                    "dropped_count": dropped_cnt,
                    "owner_userid": uid_clean or str((prev_new_bucket or {}).get("owner_userid") or ""),
                    "failed_count": prev_failed + inc_failed,
                }
                if prev_new_key != new_cid:
                    target_map.pop(prev_new_key, None)
                target_map[new_cid] = dict(new_entry)
                self._pending_inbound_media[mkey] = new_entry
            else:
                effective_qp = clean_qp or old_qp
                effective_cid = new_cid or old_cid
                base_files = []
                prev_failed = 0
                prev_owner = ""
                if existing_valid and isinstance(existing, dict):
                    base_files = [
                        dict(item)
                        for item in (existing.get("files") or [])
                        if isinstance(item, dict) and str(item.get("path") or "").strip()
                    ]
                    prev_failed = int(existing.get("failed_count") or 0)
                    prev_owner = str(existing.get("owner_userid") or "").strip()
                staged_files, dropped_cnt = _merge_file_lists(base_files, incoming)
                new_entry = {
                    "files": staged_files,
                    "created_at": now,
                    "quoted_prefix": effective_qp,
                    "quoted_conv_id": effective_cid,
                    "dropped_count": dropped_cnt,
                    "owner_userid": uid_clean or prev_owner,
                    "failed_count": prev_failed + inc_failed,
                }
                self._pending_inbound_media[mkey] = new_entry
                if effective_cid:
                    target_map = self._pending_inbound_media_by_target.setdefault(mkey, {})
                    for bk in list(target_map.keys()):
                        if bk != effective_cid and self._media_cid_matches(bk, effective_cid):
                            target_map.pop(bk, None)
                    target_map[effective_cid] = dict(new_entry)

        if silent:
            return ""

        return self.build_staged_inbound_summary(base_key, sender_userid=uid_clean)

    def build_staged_inbound_summary(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        failed_count: int = 0,
    ) -> str:
        """Build a consolidated reply & card for all currently staged inbound media in chat_key."""
        base_key = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_key, sender_userid)
        now = time.time()
        with self._state_lock:
            entry = self._pending_inbound_media.get(mkey)
            if not isinstance(entry, dict):
                return ""
            if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                self._pending_inbound_media.pop(mkey, None)
                return ""
            staged_files = [
                dict(item)
                for item in (entry.get("files") or [])
                if isinstance(item, dict) and str(item.get("path") or "").strip()
            ]
            effective_qp = str(entry.get("quoted_prefix") or "").strip()
            effective_cid = str(entry.get("quoted_conv_id") or "").strip()
            dropped_cnt = int(entry.get("dropped_count") or 0)
            eff_failed = max(int(failed_count or 0), int(entry.get("failed_count") or 0))
        if not staged_files:
            return ""

        cfg = load_config()
        privacy_on = bool(cfg.get("privacy_mode", False))
        cards_on = _cards_enabled(cfg)
        parsed_bid = self._extract_bot_id_from_chat_key(base_key)
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, parsed_bid)
        if bound_bot and bound_proj:
            sel_s = self._load_scoped_selection(cfg, parsed_bid, bound_bot)
            conv_id = str(sel_s.get("remote_conv_id") or "").strip()
            if conv_id and not self._is_in_bound_project(bound_proj, conv_id=conv_id):
                conv_id = ""
            cwd = str(bound_proj.get("workspace_path") or "").strip()
        else:
            conv_id = str(cfg.get("remote_conv_id") or "").strip()
            cwd = str(cfg.get("remote_cwd") or "").strip()
        target_label = ""
        if effective_qp:
            q_resolved = self._resolve_staged_quoted_prefix(effective_qp)
            if q_resolved and (
                not (bound_bot and bound_proj)
                or self._is_in_bound_project(
                    bound_proj,
                    project_id=str(q_resolved.get("project_id") or ""),
                    workspace_path=str(q_resolved.get("workspace_path") or ""),
                    project_name=str(q_resolved.get("project_name") or ""),
                    conv_id=str(q_resolved.get("id") or ""),
                )
            ):
                conv_id = str(q_resolved.get("id") or "").strip()
                q_ws = str(q_resolved.get("workspace_path") or "").strip()
                if q_ws:
                    cwd = q_ws
                q_proj = str(q_resolved.get("project_name") or "").strip()
                q_title = str(q_resolved.get("title") or "").strip()
                if q_proj or q_title:
                    target_label = (
                        f"{q_proj or '引用对话'}"
                        + (f" · {q_title[:24]}" if q_title else "")
                        + (f" (#{conv_id[:8]})" if conv_id else "")
                    )

        proj_name, _, _ = self._resolve_target_meta(
            conv_id,
            cwd,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        if bound_bot and bound_proj:
            proj_name = bound_proj["project_name"]
        elif not conv_id and not effective_qp and str(cfg.get("remote_project_name") or "").strip():
            proj_name = str(cfg.get("remote_project_name") or "").strip()

        save_dir = resolve_inbound_save_dir(cfg)
        if cards_on:
            media_card = _call_with_supported_kwargs(
                build_inbound_media_card,
                staged_files,
                project_name=("隐私保护模式" if privacy_on else proj_name),
                save_dir_label=("本地安全目录" if privacy_on else save_dir.name),
                target_label=("" if privacy_on else target_label),
                failed_count=eff_failed,
                privacy_mode=privacy_on,
            )
            card_tid = str((media_card or {}).get("task_id") or "").strip()
            if card_tid:
                with self._state_lock:
                    self._reply_card_media_mkey[card_tid] = (mkey, effective_cid)
                    while len(self._reply_card_media_mkey) > 64:
                        self._reply_card_media_mkey.pop(next(iter(self._reply_card_media_mkey)), None)
            self._set_reply_card(base_key, media_card)
        else:
            self._set_reply_card(base_key, None)

        max_show = 12
        if privacy_on:
            lines = [f"📎 已接收并暂存 {len(staged_files)} 个附件（隐私保护模式，10 分钟内有效）："]
            for idx, item in enumerate(staged_files[:max_show], 1):
                kind_cn = "图片附件" if str(item.get("kind") or "").lower() == "image" else "文件附件"
                sz = str(item.get("size_text") or "").strip()
                sz_part = f" ({sz})" if sz else ""
                lines.append(f"[{idx}] {kind_cn}{sz_part}")
            if len(staged_files) > max_show:
                lines.append(f"… 等共 {len(staged_files)} 个附件")
            if eff_failed > 0:
                lines.append(f"⚠️ 另有 {eff_failed} 个附件下载或解密失败，未纳入暂存队列。")
            if dropped_cnt > 0:
                lines.append(f"⚠️ 单批最多暂存 {MAX_STAGED_INBOUND_MEDIA} 个附件，最早的 {dropped_cnt} 个已移出队列（本地文件仍保留）。")
            if cards_on:
                lines.append(
                    "\n👉 可直接点击卡片「存到电脑」/「存到桌面」（不触发 AI），"
                    "或发文字/语音说明需求；发「直存模式」可切换为发图直接存电脑。"
                )
            else:
                lines.append(
                    "\n👉 可直接回复「存到电脑」/「存到桌面」（不触发 AI），"
                    "或发文字/语音说明需求；发「直存模式」可切换为发图直接存电脑。"
                )
            return "\n".join(lines)

        scope_desc = f"引用目标：{target_label}" if target_label else f"当前项目：{proj_name}"
        lines = [f"📎 已接收并暂存 {len(staged_files)} 个附件（{scope_desc}，10 分钟内有效）："]
        for idx, item in enumerate(staged_files[:max_show], 1):
            kind_cn = "图片" if str(item.get("kind") or "").lower() == "image" else "文件"
            fpath = str(item.get("path") or "").strip()
            fname = str(item.get("name") or Path(fpath).name or f"附件{idx}")
            sz = str(item.get("size_text") or "").strip()
            sz_part = f" ({sz})" if sz else ""
            lines.append(f"[{idx}] {kind_cn}：{fname}{sz_part}")
            if len(staged_files) <= 6:
                lines.append(f"    {fpath}")
        if len(staged_files) > max_show:
            lines.append(f"… 等共 {len(staged_files)} 个附件")
        if eff_failed > 0:
            lines.append(f"⚠️ 另有 {eff_failed} 个附件下载或解密失败，未纳入暂存队列。")
        if dropped_cnt > 0:
            lines.append(f"⚠️ 单批最多暂存 {MAX_STAGED_INBOUND_MEDIA} 个附件，最早的 {dropped_cnt} 个已移出队列（本地文件仍保留）。")
        if cards_on:
            lines.append(
                "\n👉 可直接点击卡片「存到电脑」/「存到桌面」（不触发 AI），"
                "或发文字/语音说明需求（如「存桌面」「存到 D:\\资料」或直接问 AI）；发「直存模式」可切换为发图直接存电脑。"
            )
        else:
            lines.append(
                "\n👉 可直接回复「存到电脑」/「存到桌面」（不触发 AI），"
                "或发文字/语音说明需求（如「存桌面」「存到 D:\\资料」或直接问 AI）；发「直存模式」可切换为发图直接存电脑。"
            )
        return "\n".join(lines)

    def _notify_inbound_saved(self, files: list[dict[str, Any]], dest_dir: Path) -> None:
        cb = self._on_inbound_saved
        if callable(cb) and files:
            try:
                cb(list(files), dest_dir)
            except Exception as exc:
                self._log(f"手机附件保存回调异常: {exc}")

    def record_direct_saved_media(
        self,
        files: list[dict[str, Any]],
        dest_dir: Path | str,
        chat_key: str = "",
        *,
        silent: bool = False,
        sender_userid: str = "",
        failed_count: int = 0,
    ) -> str:
        """Record files saved directly in save_only mode without polluting next chat prompts."""
        base_key = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_key, sender_userid)
        incoming = [
            dict(item)
            for item in (files or [])
            if isinstance(item, dict) and str(item.get("path") or "").strip()
        ]
        if not incoming:
            return ""
        dest = safe_resolve_path(dest_dir)
        if dest is None:
            return ""
        now = time.time()
        uid_clean = (sender_userid or "").strip()
        inc_failed = max(0, int(failed_count or 0))
        with self._state_lock:
            existing = self._recent_saved_media.get(mkey)
            base_files: list[dict[str, Any]] = []
            prev_failed = 0
            if (
                isinstance(existing, dict)
                and (now - float(existing.get("created_at") or 0.0)) <= RECENT_SAVED_BURST_SEC
                and os.path.normcase(str(existing.get("dest_dir") or "")) == os.path.normcase(str(dest))
            ):
                base_files = [
                    dict(item)
                    for item in (existing.get("files") or [])
                    if isinstance(item, dict) and str(item.get("path") or "").strip()
                ]
                prev_failed = int(existing.get("failed_count") or 0)
            merged: list[dict[str, Any]] = []
            seen: set[str] = set()
            for item in base_files + incoming:
                norm_p = os.path.normcase(os.path.normpath(str(item["path"])))
                if norm_p in seen:
                    continue
                seen.add(norm_p)
                merged.append(item)
            batch = merged[-MAX_STAGED_INBOUND_MEDIA:]
            self._recent_saved_media[mkey] = {
                "files": batch,
                "dest_dir": str(dest),
                "created_at": now,
                "direct_mode": True,
                "owner_userid": uid_clean,
                "failed_count": prev_failed + inc_failed,
            }
        if silent:
            return ""
        return self.build_recent_saved_summary(base_key, sender_userid=uid_clean)

    def build_recent_saved_summary(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        failed_count: int = 0,
    ) -> str:
        """Build consolidated reply, action card, and PC notification for direct-saved inbound files."""
        base_key = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_key, sender_userid)
        now = time.time()
        with self._state_lock:
            entry = self._recent_saved_media.get(mkey)
            if not isinstance(entry, dict):
                return ""
            if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                self._recent_saved_media.pop(mkey, None)
                return ""
            saved_files = [
                dict(item)
                for item in (entry.get("files") or [])
                if isinstance(item, dict) and str(item.get("path") or "").strip()
            ]
            dest_dir = safe_resolve_path(str(entry.get("dest_dir") or ""))
            if dest_dir is None:
                return ""
            direct_mode = bool(entry.get("direct_mode", True))
            eff_failed = max(int(failed_count or 0), int(entry.get("failed_count") or 0))
        if not saved_files:
            return ""

        cfg = load_config()
        privacy_on = bool(cfg.get("privacy_mode", False))
        cards_on = _cards_enabled(cfg)
        if cards_on:
            saved_card = _call_with_supported_kwargs(
                build_inbound_saved_card,
                saved_files,
                dest_dir_name=("本地安全目录" if privacy_on else (dest_dir.name or str(dest_dir))),
                direct_mode=direct_mode,
                failed_count=eff_failed,
                privacy_mode=privacy_on,
            )
            with self._state_lock:
                cur_rs = self._recent_saved_media.get(mkey)
                if isinstance(cur_rs, dict):
                    cur_rs["card_task_id"] = str((saved_card or {}).get("task_id") or "")
            self._set_reply_card(base_key, saved_card)
        else:
            self._set_reply_card(base_key, None)
        self._notify_inbound_saved(saved_files, dest_dir)

        max_show = 12
        if privacy_on:
            lines = [
                f"✅ 已将 {len(saved_files)} 个附件直接保存到电脑（隐私保护模式，未触发 AI）：",
                "📂 目录：本地安全目录",
            ]
            for idx, item in enumerate(saved_files[:max_show], 1):
                kind_cn = "图片附件" if str(item.get("kind") or "").lower() == "image" else "文件附件"
                sz = str(item.get("size_text") or "").strip()
                sz_part = f" ({sz})" if sz else ""
                lines.append(f"[{idx}] {kind_cn}{sz_part}")
        else:
            lines = [
                f"✅ 已将 {len(saved_files)} 个附件直接保存到电脑（未触发 AI）：",
                f"📂 目录：{dest_dir}",
            ]
            for idx, item in enumerate(saved_files[:max_show], 1):
                kind_cn = "图片" if str(item.get("kind") or "").lower() == "image" else "文件"
                fname = str(item.get("name") or Path(str(item.get("path") or "")).name or f"文件{idx}")
                sz = str(item.get("size_text") or "").strip()
                sz_part = f" ({sz})" if sz else ""
                lines.append(f"[{idx}] {kind_cn}：{fname}{sz_part}")
        if len(saved_files) > max_show:
            lines.append(f"… 等共 {len(saved_files)} 个文件")
        if eff_failed > 0:
            lines.append(f"⚠️ 另有 {eff_failed} 个附件下载或保存失败。")
        if cards_on:
            lines.append("\n💡 普通对话不会自动附带这些文件；如需 AI 查看，可点卡片「让AI分析」或发「暂存模式」切回。")
        else:
            lines.append("\n💡 普通对话不会自动附带这些文件；如需 AI 查看，可回复「暂存模式」切回并重发附件。")
        return "\n".join(lines)

    def _has_active_recent_saved_media(self, chat_key: str = "", *, sender_userid: str = "") -> bool:
        mkey = self._media_state_key(chat_key, sender_userid)
        now = time.time()
        with self._state_lock:
            entry = self._recent_saved_media.get(mkey)
            if not isinstance(entry, dict):
                return False
            if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                self._recent_saved_media.pop(mkey, None)
                return False
            return bool(entry.get("files"))

    def _promote_recent_saved_to_staged(self, chat_key: str = "", *, sender_userid: str = "") -> bool:
        """Promote recently saved mobile files into staged queue (merging with any active staged files)."""
        mkey = self._media_state_key(chat_key, sender_userid)
        now = time.time()
        with self._state_lock:
            entry = self._recent_saved_media.get(mkey)
            if not isinstance(entry, dict):
                return False
            if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                self._recent_saved_media.pop(mkey, None)
                return False
            existing_files = [
                dict(item)
                for item in (entry.get("files") or [])
                if isinstance(item, dict) and str(item.get("path") or "").strip() and Path(str(item["path"])).is_file()
            ]
            if not existing_files:
                return False
            prev_staged = self._pending_inbound_media.get(mkey)
            base_staged: list[dict[str, Any]] = []
            prev_qp = ""
            prev_cid = ""
            if isinstance(prev_staged, dict) and (now - float(prev_staged.get("created_at") or 0.0)) <= INBOUND_MEDIA_TTL_SEC:
                base_staged = [
                    dict(it)
                    for it in (prev_staged.get("files") or [])
                    if isinstance(it, dict) and str(it.get("path") or "").strip()
                ]
                prev_qp = str(prev_staged.get("quoted_prefix") or "")
                prev_cid = str(prev_staged.get("quoted_conv_id") or "")
            merged: list[dict[str, Any]] = []
            seen_p: set[str] = set()
            for it in base_staged + existing_files:
                np = os.path.normcase(os.path.normpath(str(it["path"])))
                if np in seen_p:
                    continue
                seen_p.add(np)
                merged.append(it)
            self._pending_inbound_media[mkey] = {
                "files": merged[-MAX_STAGED_INBOUND_MEDIA:],
                "created_at": now,
                "quoted_prefix": prev_qp,
                "quoted_conv_id": prev_cid,
                "dropped_count": 0,
                "owner_userid": (sender_userid or str(entry.get("owner_userid") or "")).strip(),
            }
            return True

    def _find_other_registered_project_for_path(
        self,
        dest_path: Path,
        bound_proj: dict[str, str],
    ) -> str:
        """Return another registered project's name if dest_path falls inside it (non-bound), else ''."""
        best_len = -1
        best_is_bound = True
        best_name = ""

        def _consider(pid: str, pname: str, folder: str) -> None:
            nonlocal best_len, best_is_bound, best_name
            if not folder or pid == "outside-of-project":
                return
            rf = safe_resolve_path(folder)
            if rf is None or not is_within_root(dest_path, rf):
                return
            flen = len(os.path.normcase(str(rf)))
            in_bound = self._is_in_bound_project(
                bound_proj,
                project_id=pid,
                workspace_path=str(rf),
                project_name=pname,
            )
            if flen > best_len or (flen == best_len and in_bound):
                best_len = flen
                best_is_bound = in_bound
                best_name = pname or rf.name

        b_ws = str(bound_proj.get("workspace_path") or "").strip()
        if b_ws:
            _consider(
                str(bound_proj.get("project_id") or "").strip(),
                str(bound_proj.get("project_name") or "").strip(),
                b_ws,
            )

        for pid, pinfo in load_antigravity_projects().items():
            pname = str(pinfo.get("name") or "").strip()
            folders: list[str] = []
            primary = str(pinfo.get("primary_path") or "").strip()
            if primary:
                folders.append(primary)
            for f in list(pinfo.get("folders") or []):
                fs = str(f or "").strip()
                if fs and fs not in folders:
                    folders.append(fs)
            for f in folders:
                _consider(str(pid or "").strip(), pname, f)

        cfg_now = load_config()
        for pb in list(cfg_now.get("wecom_project_bots") or []):
            if not isinstance(pb, dict):
                continue
            pb_pid = str(pb.get("project_id") or "").strip()
            pb_name = str(pb.get("project_name") or pb.get("name") or "").strip()
            pb_ws = str(pb.get("workspace_path") or "").strip()
            if pb_ws:
                _consider(pb_pid, pb_name, pb_ws)

        if best_len >= 0 and not best_is_bound:
            return best_name or str(dest_path)
        return ""

    def _resolve_custom_save_dir(
        self,
        raw_dest: str,
        chat_key: str = "",
        *,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> tuple[bool, Path | None, str]:
        """Resolve a user-specified target directory or project name for saving inbound media."""
        target = (raw_dest or "").strip().strip("\"'`「」[]【】").strip()
        if not target:
            return False, None, "请指定要保存到的目录路径或项目名（例如：存桌面、存到 D:\\资料）"
        unsafe_reason = has_unsafe_windows_path_syntax(target)
        if unsafe_reason:
            return False, None, f"🛡️ 安全拦截：不允许使用该路径格式（{unsafe_reason}）。"
        low = target.lower()
        if low in ("桌面", "desktop"):
            p_desk = safe_resolve_path(get_windows_desktop_dir())
            return (True, p_desk, "") if p_desk is not None else (False, None, "🛡️ 安全拦截：桌面目录路径无效。")
        if low in ("下载", "下载目录", "downloads"):
            p_dl = safe_resolve_path(get_windows_downloads_dir())
            return (True, p_dl, "") if p_dl is not None else (False, None, "🛡️ 安全拦截：下载目录路径无效。")
        if low in ("电脑", "默认", "默认目录", "收件箱"):
            p_def = safe_resolve_path(resolve_inbound_save_dir())
            return (True, p_def, "") if p_def is not None else (False, None, "🛡️ 安全拦截：默认保存目录路径无效。")

        # Check explicit path (absolute or ~/...)
        if target.startswith("~") or Path(target).is_absolute():
            ok_safe, detail = is_safe_inbound_save_dir(target)
            if not ok_safe:
                return False, None, f"🛡️ 安全拦截：{detail}"
            resolved_dest = Path(detail)
            if bound_bot and bound_proj:
                other_proj = self._find_other_registered_project_for_path(resolved_dest, bound_proj)
                if other_proj:
                    return False, None, self._cross_project_block_reply(bound_bot, bound_proj, other_proj)
            return True, resolved_dest, ""

        # Explicitly reject leading slash/backslash paths (e.g. `\OtherDir` / `/OtherDir`)
        # which are not `is_absolute()` on Windows yet escape `base / target` to the current drive root!
        if target.startswith(("\\", "/")):
            return (
                False,
                None,
                f"🛡️ 安全拦截：不允许使用以斜杠开头的盘根相对路径（{target}），请输入完整路径（如 D:\\资料）或子文件夹名。",
            )

        # Try matching an Antigravity project by name (enforce bound-project isolation for project bots!)
        matched_projs = self._match_projects(target, chat_key=chat_key, strict_name_only=True)
        matched_proj = matched_projs[0] if len(matched_projs) == 1 else None
        if matched_proj:
            if bound_bot and bound_proj:
                if not self._is_in_bound_project(
                    bound_proj,
                    project_id=str(matched_proj.get("project_id") or ""),
                    workspace_path=str(matched_proj.get("workspace_path") or ""),
                    project_name=str(matched_proj.get("project_name") or ""),
                ):
                    return False, None, self._cross_project_block_reply(bound_bot, bound_proj, target)
            ws = str(matched_proj.get("workspace_path") or "").strip()
            if ws:
                dest = Path(ws) / "wecom_files"
                ok_safe, detail = is_safe_inbound_save_dir(dest)
                if not ok_safe:
                    return False, None, f"🛡️ 安全拦截：{detail}"
                return True, Path(detail), ""

        # Otherwise treat as a subfolder under default save dir (if safe single/relative folder name)
        if not any(ch in target for ch in (":", "*", "?", "<", ">", "|")) and ".." not in Path(target).parts:
            base_save_dir = safe_resolve_path(resolve_inbound_save_dir())
            if base_save_dir is None:
                return False, None, "🛡️ 安全拦截：默认保存目录路径无效。"
            dest = base_save_dir / target
            if not is_within_root(dest, base_save_dir):
                return False, None, f"🛡️ 安全拦截：目标路径超出默认收件箱目录（{target}）。"
            ok_safe, detail = is_safe_inbound_save_dir(dest)
            if not ok_safe:
                return False, None, f"🛡️ 安全拦截：{detail}"
            return True, Path(detail), ""

        return False, None, f"无法识别目标目录「{target}」，请输入完整路径（如 D:\\资料）或发「存桌面」「存下载」「存项目」。"

    def save_staged_inbound_media(
        self,
        chat_key: str = "",
        *,
        dest_kind: str = "default",
        custom_dir: str = "",
        active_cwd: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        sender_userid: str = "",
    ) -> str:
        """Save all currently staged inbound files directly to PC without triggering Antigravity AI."""
        base_key = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_key, sender_userid)
        cfg = load_config()
        privacy_on = bool(cfg.get("privacy_mode", False))
        cards_on = _cards_enabled(cfg)
        if bound_bot is None and base_key:
            parsed_bid = self._extract_bot_id_from_chat_key(base_key)
            if parsed_bid:
                bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, parsed_bid)
        now = time.time()
        with self._state_lock:
            entry = self._pending_inbound_media.get(mkey)
            if not isinstance(entry, dict) or (now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC):
                self._pending_inbound_media.pop(mkey, None)
                return "当前没有暂存的企业微信附件（或已超过 10 分钟过期）。"
            staged_files = [
                dict(item)
                for item in (entry.get("files") or [])
                if isinstance(item, dict) and str(item.get("path") or "").strip()
            ]
        if not staged_files:
            self.clear_staged_inbound_media(base_key, sender_userid=sender_userid)
            return "当前没有暂存的企业微信附件。"

        kind = (dest_kind or "default").strip().lower()
        dest_dir_opt: Path | None
        if kind == "desktop":
            dest_dir_opt = safe_resolve_path(get_windows_desktop_dir())
        elif kind == "downloads":
            dest_dir_opt = safe_resolve_path(get_windows_downloads_dir())
        elif kind == "project":
            if bound_bot and bound_proj:
                base_ws = (active_cwd or str(bound_proj.get("workspace_path") or "")).strip()
            else:
                base_ws = (active_cwd or str(cfg.get("remote_cwd") or "")).strip()
            if not base_ws:
                return "❌ 当前尚未选中项目目录，请先发「存桌面」或「存到电脑」。"
            dest_dir_opt = safe_resolve_path(Path(base_ws).expanduser() / "wecom_files")
        elif kind == "custom":
            ok_c, resolved_c, err_c = self._resolve_custom_save_dir(
                custom_dir,
                chat_key=base_key,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )
            if not ok_c or resolved_c is None:
                return err_c
            dest_dir_opt = resolved_c
        else:
            dest_dir_opt = safe_resolve_path(resolve_inbound_save_dir(cfg))

        if dest_dir_opt is None:
            return "🛡️ 安全拦截：目标保存目录路径无效或存在不安全格式。"
        dest_dir: Path = dest_dir_opt

        ok_safe, safe_detail = is_safe_inbound_save_dir(dest_dir)
        if not ok_safe:
            return f"🛡️ 安全拦截：{safe_detail}"
        dest_dir = Path(safe_detail)

        inbox_res = safe_resolve_path(DEFAULT_INBOUND_DIR)
        inbox_norm = os.path.normcase(str(inbox_res)) if inbox_res is not None else ""
        saved_items: list[dict[str, Any]] = []
        saved_src_norms: set[str] = set()
        failed_notes: list[str] = []
        for item in staged_files:
            src_str = str(item.get("path") or "").strip()
            src_p = Path(src_str)
            if not src_p.is_file():
                failed_notes.append(f"{item.get('name') or src_p.name}（源文件已不存在）")
                continue
            try:
                src_res = safe_resolve_path(src_p)
                if src_res is None:
                    failed_notes.append(f"{item.get('name') or src_p.name}（源路径无效或不安全）")
                    continue
                is_in_inbox = bool(inbox_norm) and os.path.normcase(str(src_res)).startswith(
                    inbox_norm.rstrip("\\/") + os.sep
                )
                dst_p = copy_inbound_media_to_dir(
                    src_res,
                    dest_dir,
                    preferred_name=str(item.get("name") or src_res.name),
                    move=is_in_inbox,
                )
                saved_src_norms.add(os.path.normcase(os.path.normpath(src_str)))
                saved_src_norms.add(os.path.normcase(os.path.normpath(str(src_res))))
                saved_entry = dict(item)
                saved_entry["path"] = str(dst_p)
                saved_entry["name"] = dst_p.name
                saved_items.append(saved_entry)
            except Exception as exc:
                failed_notes.append(f"{item.get('name') or src_p.name}：{exc}")

        if not saved_items:
            if privacy_on:
                return f"❌ 保存附件失败（共 {len(failed_notes) or len(staged_files)} 个附件未能落盘）。"
            err_body = "\n".join(f"• {e}" for e in failed_notes) or "• 未知错误"
            return f"❌ 保存附件失败：\n{err_body}"

        # Remove ONLY the saved source items under _state_lock so concurrently arriving uploads aren't wiped!
        direct_mode = str(cfg.get("inbound_media_mode") or "stage").strip().lower() == "save_only"
        saved_card: dict[str, Any] | None = None
        if cards_on:
            saved_card = _call_with_supported_kwargs(
                build_inbound_saved_card,
                saved_items,
                dest_dir_name=("本地安全目录" if privacy_on else (dest_dir.name or str(dest_dir))),
                direct_mode=direct_mode,
                failed_count=len(failed_notes),
                privacy_mode=privacy_on,
            )
        with self._state_lock:
            cur_pending = self._pending_inbound_media.get(mkey)
            if isinstance(cur_pending, dict):
                remaining = [
                    it
                    for it in (cur_pending.get("files") or [])
                    if isinstance(it, dict)
                    and os.path.normcase(os.path.normpath(str(it.get("path") or ""))) not in saved_src_norms
                ]
                if remaining:
                    cur_pending["files"] = remaining
                else:
                    self._pending_inbound_media.pop(mkey, None)
            bmap = self._pending_inbound_media_by_target.get(mkey)
            if isinstance(bmap, dict):
                for bk, bent in list(bmap.items()):
                    if not isinstance(bent, dict):
                        bmap.pop(bk, None)
                        continue
                    rem_b = [
                        it
                        for it in (bent.get("files") or [])
                        if isinstance(it, dict)
                        and os.path.normcase(os.path.normpath(str(it.get("path") or ""))) not in saved_src_norms
                    ]
                    if rem_b:
                        bent["files"] = rem_b
                    else:
                        bmap.pop(bk, None)
                if not bmap:
                    self._pending_inbound_media_by_target.pop(mkey, None)
            self._recent_saved_media[mkey] = {
                "files": saved_items[-MAX_STAGED_INBOUND_MEDIA:],
                "dest_dir": str(dest_dir),
                "created_at": time.time(),
                "direct_mode": direct_mode,
                "owner_userid": (sender_userid or "").strip(),
                "card_task_id": str((saved_card or {}).get("task_id") or ""),
                "failed_count": len(failed_notes),
            }
        self._set_reply_card(base_key, saved_card)
        self._notify_inbound_saved(saved_items, dest_dir)

        if privacy_on:
            lines = [
                f"✅ 已将 {len(saved_items)} 个附件保存到电脑（隐私保护模式，未触发 AI）：",
                "📂 保存目录：本地安全目录",
            ]
            for idx, item in enumerate(saved_items[:12], 1):
                kind_cn = "图片附件" if str(item.get("kind") or "").lower() == "image" else "文件附件"
                sz = str(item.get("size_text") or "").strip()
                sz_part = f" ({sz})" if sz else ""
                lines.append(f"[{idx}] {kind_cn}{sz_part}")
            if len(saved_items) > 12:
                lines.append(f"… 等共 {len(saved_items)} 个文件")
            if failed_notes:
                lines.append(f"\n⚠️ 另有 {len(failed_notes)} 个附件未能保存。")
            lines.append("\n💡 如经常只需存电脑，可发「直存模式」免点确认直接落盘。")
            return "\n".join(lines)

        lines = [
            f"✅ 已将 {len(saved_items)} 个附件保存到电脑（未触发 AI）：",
            f"📂 保存目录：{dest_dir}",
        ]
        for idx, item in enumerate(saved_items[:12], 1):
            kind_cn = "图片" if str(item.get("kind") or "").lower() == "image" else "文件"
            sz = str(item.get("size_text") or "").strip()
            sz_part = f" ({sz})" if sz else ""
            lines.append(f"[{idx}] {kind_cn}：{item['name']}{sz_part}")
        if len(saved_items) > 12:
            lines.append(f"… 等共 {len(saved_items)} 个文件")
        if failed_notes:
            lines.append("\n⚠️ 部分文件未能保存：\n" + "\n".join(f"• {e}" for e in failed_notes))
        lines.append("\n💡 如经常只需存电脑，可发「直存模式」免点确认直接落盘。")
        return "\n".join(lines)

    def _resolve_staged_quoted_prefix(self, prefix: str) -> dict[str, Any] | None:
        raw = (prefix or "").strip()
        if not raw:
            return None
        if raw.startswith(("#", "＃")):
            return self._resolve_conv_by_prefix(raw[1:])
        m_slot = re.match(r"^[\[\【]([1-9])[\]\】]$", raw)
        if m_slot:
            return self._resolve_conv_by_slot(int(m_slot.group(1)))
        return None

    def _peek_staged_inbound_quoted_prefix(self, chat_key: str = "", *, sender_userid: str = "") -> str:
        mkey = self._media_state_key(chat_key, sender_userid)
        now = time.time()
        with self._state_lock:
            entry = self._pending_inbound_media.get(mkey)
            if not isinstance(entry, dict):
                return ""
            if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                self._pending_inbound_media.pop(mkey, None)
                return ""
            return str(entry.get("quoted_prefix") or "").strip()

    def clear_staged_inbound_media(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        batch_id: str = "",
    ) -> int:
        """Clear staged inbound media for chat_key (optionally scoped to a single `batch_id`) without deleting disk files."""
        mkey = self._media_state_key(chat_key, sender_userid)
        clean_bid = str(batch_id or "").strip()
        seen_paths: set[str] = set()
        with self._state_lock:
            if not clean_bid:
                entry = self._pending_inbound_media.pop(mkey, None)
                if isinstance(entry, dict):
                    for it in entry.get("files") or []:
                        if isinstance(it, dict) and str(it.get("path") or "").strip():
                            seen_paths.add(os.path.normcase(os.path.normpath(str(it["path"]))))
                buckets = self._pending_inbound_media_by_target.pop(mkey, None)
                if isinstance(buckets, dict):
                    for bent in buckets.values():
                        if isinstance(bent, dict):
                            for it in bent.get("files") or []:
                                if isinstance(it, dict) and str(it.get("path") or "").strip():
                                    seen_paths.add(os.path.normcase(os.path.normpath(str(it["path"]))))
                return len(seen_paths)

            entry = self._pending_inbound_media.get(mkey)
            if isinstance(entry, dict):
                kept_main: list[dict[str, Any]] = []
                for it in entry.get("files") or []:
                    if not isinstance(it, dict):
                        continue
                    if str(it.get("batch_id") or "").strip() == clean_bid:
                        p_str = str(it.get("path") or "").strip()
                        if p_str:
                            seen_paths.add(os.path.normcase(os.path.normpath(p_str)))
                    else:
                        kept_main.append(it)
                if kept_main:
                    entry["files"] = kept_main
                else:
                    self._pending_inbound_media.pop(mkey, None)

            buckets = self._pending_inbound_media_by_target.get(mkey)
            if isinstance(buckets, dict):
                for bk, bent in list(buckets.items()):
                    if not isinstance(bent, dict):
                        buckets.pop(bk, None)
                        continue
                    kept_b: list[dict[str, Any]] = []
                    for it in bent.get("files") or []:
                        if not isinstance(it, dict):
                            continue
                        if str(it.get("batch_id") or "").strip() == clean_bid:
                            p_str = str(it.get("path") or "").strip()
                            if p_str:
                                seen_paths.add(os.path.normcase(os.path.normpath(p_str)))
                        else:
                            kept_b.append(it)
                    if kept_b:
                        bent["files"] = kept_b
                    else:
                        buckets.pop(bk, None)
                if not buckets:
                    self._pending_inbound_media_by_target.pop(mkey, None)
                elif mkey not in self._pending_inbound_media:
                    newest_bk = max(
                        buckets.keys(),
                        key=lambda k: float(buckets[k].get("created_at") or 0.0),
                    )
                    self._pending_inbound_media[mkey] = dict(buckets[newest_bk])
        return len(seen_paths)

    def _consume_staged_inbound_media(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        target_conv_id: str = "",
        explicit_target: bool = False,
        allow_cross_target: bool = False,
        expected_batch_id: str = "",
    ) -> list[dict[str, Any]]:
        mkey = self._media_state_key(chat_key, sender_userid)
        t_cid = (target_conv_id or "").strip()
        clean_exp_bid = str(expected_batch_id or "").strip()
        now = time.time()
        with self._state_lock:
            buckets = self._prune_media_buckets_unlocked(mkey, now)
            cur = self._pending_inbound_media.get(mkey)
            if isinstance(cur, dict) and (now - float(cur.get("created_at") or 0.0)) > INBOUND_MEDIA_TTL_SEC:
                self._pending_inbound_media.pop(mkey, None)
                cur = None

            if clean_exp_bid:
                extracted: list[dict[str, Any]] = []
                seen_norm: set[str] = set()

                def _split_batch(files_in: list[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                    matched_f: list[dict[str, Any]] = []
                    kept_f: list[dict[str, Any]] = []
                    for it in files_in or []:
                        if not isinstance(it, dict):
                            continue
                        if str(it.get("batch_id") or "").strip() == clean_exp_bid:
                            p_s = str(it.get("path") or "").strip()
                            if p_s:
                                np = os.path.normcase(os.path.normpath(p_s))
                                if np not in seen_norm:
                                    seen_norm.add(np)
                                    matched_f.append(dict(it))
                        else:
                            kept_f.append(it)
                    return matched_f, kept_f

                if t_cid and buckets:
                    for bk in list(buckets.keys()):
                        if self._media_cid_matches(bk, t_cid):
                            bent = buckets.get(bk)
                            if isinstance(bent, dict):
                                m_f, k_f = _split_batch(bent.get("files") or [])
                                extracted.extend(m_f)
                                if k_f:
                                    bent["files"] = k_f
                                else:
                                    buckets.pop(bk, None)
                    if not buckets:
                        self._pending_inbound_media_by_target.pop(mkey, None)

                skip_cur = False
                if explicit_target and t_cid and (not allow_cross_target) and isinstance(cur, dict):
                    cur_cid = str(cur.get("quoted_conv_id") or "").strip() or self._resolve_media_target_id(
                        str(cur.get("quoted_prefix") or "")
                    )
                    if cur_cid and not self._media_cid_matches(cur_cid, t_cid):
                        skip_cur = True

                if (not skip_cur) and isinstance(cur, dict):
                    m_cur, k_cur = _split_batch(cur.get("files") or [])
                    extracted.extend(m_cur)
                    if k_cur:
                        cur["files"] = k_cur
                    else:
                        self._pending_inbound_media.pop(mkey, None)

                if isinstance(buckets, dict):
                    for bk in list(buckets.keys()):
                        if explicit_target and t_cid and (not allow_cross_target) and not self._media_cid_matches(bk, t_cid):
                            continue
                        bent = buckets.get(bk)
                        if isinstance(bent, dict):
                            m_b, k_b = _split_batch(bent.get("files") or [])
                            extracted.extend(m_b)
                            if k_b:
                                bent["files"] = k_b
                            else:
                                buckets.pop(bk, None)
                    if not buckets:
                        self._pending_inbound_media_by_target.pop(mkey, None)
                    elif mkey not in self._pending_inbound_media:
                        newest_bk = max(
                            buckets.keys(),
                            key=lambda k: float(buckets[k].get("created_at") or 0.0),
                        )
                        self._pending_inbound_media[mkey] = dict(buckets[newest_bk])

                return extracted

            if t_cid and buckets:
                matched_bk = ""
                for bk in buckets.keys():
                    if self._media_cid_matches(bk, t_cid):
                        matched_bk = bk
                        break
                if matched_bk:
                    bucket = buckets.pop(matched_bk, None)
                    if not buckets:
                        self._pending_inbound_media_by_target.pop(mkey, None)
                    if isinstance(cur, dict):
                        cur_cid = str(cur.get("quoted_conv_id") or "").strip() or self._resolve_media_target_id(
                            str(cur.get("quoted_prefix") or "")
                        )
                        if cur_cid and self._media_cid_matches(cur_cid, t_cid):
                            self._pending_inbound_media.pop(mkey, None)
                            if buckets:
                                newest_bk = max(
                                    buckets.keys(),
                                    key=lambda k: float(buckets[k].get("created_at") or 0.0),
                                )
                                self._pending_inbound_media[mkey] = dict(buckets[newest_bk])
                    if isinstance(bucket, dict):
                        return [
                            dict(item)
                            for item in (bucket.get("files") or [])
                            if isinstance(item, dict) and str(item.get("path") or "").strip()
                        ]

            if explicit_target and t_cid and (not allow_cross_target) and isinstance(cur, dict):
                cur_cid = str(cur.get("quoted_conv_id") or "").strip() or self._resolve_media_target_id(
                    str(cur.get("quoted_prefix") or "")
                )
                if cur_cid and not self._media_cid_matches(cur_cid, t_cid):
                    return []

            entry = self._pending_inbound_media.pop(mkey, None)
            if not isinstance(entry, dict):
                return []
            if now - float(entry.get("created_at") or 0.0) > INBOUND_MEDIA_TTL_SEC:
                return []
            ent_cid = str(entry.get("quoted_conv_id") or "").strip() or self._resolve_media_target_id(
                str(entry.get("quoted_prefix") or "")
            )
            if ent_cid and isinstance(buckets, dict):
                for bk in list(buckets.keys()):
                    if self._media_cid_matches(bk, ent_cid):
                        buckets.pop(bk, None)
                if not buckets:
                    self._pending_inbound_media_by_target.pop(mkey, None)
                else:
                    newest_bk = max(
                        buckets.keys(),
                        key=lambda k: float(buckets[k].get("created_at") or 0.0),
                    )
                    self._pending_inbound_media[mkey] = dict(buckets[newest_bk])
            return [
                dict(item)
                for item in (entry.get("files") or [])
                if isinstance(item, dict) and str(item.get("path") or "").strip()
            ]

    @staticmethod
    def build_inbound_media_prompt(user_prompt: str, files: list[dict[str, Any]]) -> str:
        """Wrap user prompt with exact local paths of staged WeCom images/files for direct inspection."""
        valid = [
            item
            for item in (files or [])
            if isinstance(item, dict) and str(item.get("path") or "").strip()
        ]
        if not valid:
            return user_prompt
        lines = [
            "【用户通过企业微信发送了以下已保存的本地附件，请直接读取/查看这些文件后再完成任务】："
        ]
        for idx, item in enumerate(valid, 1):
            kind_cn = "图片" if str(item.get("kind") or "").lower() == "image" else "文件"
            fpath = str(item.get("path") or "").strip()
            fname = str(item.get("name") or Path(fpath).name or f"附件{idx}")
            sz = str(item.get("size_text") or "").strip()
            sz_tag = f" ({sz})" if sz else ""
            lines.append(f"{idx}. [{kind_cn}] {fname}{sz_tag} — 本地路径：{fpath}")
        lines.append(f"\n【用户说明】：\n{user_prompt}")
        return "\n".join(lines)

    @staticmethod
    def build_context_files_prompt(user_prompt: str, files: list[dict[str, Any]]) -> str:
        """Wrap user prompt with user-selected project/conversation reference files (`@文件`)."""
        valid = [
            item
            for item in (files or [])
            if isinstance(item, dict) and str(item.get("path") or "").strip()
        ]
        if not valid:
            return user_prompt
        lines = [
            "【用户在企业微信中为本次对话指定了以下相关参考文件，请优先读取并围绕这些文件处理】："
        ]
        for idx, item in enumerate(valid, 1):
            fpath = str(item.get("path") or "").strip()
            fname = str(item.get("rel_path") or item.get("name") or Path(fpath).name or f"文件{idx}")
            sz = str(item.get("size_text") or "").strip()
            sz_tag = f" ({sz})" if sz else ""
            lines.append(f"{idx}. {fname}{sz_tag} — 本地路径：{fpath}")
        lines.append(f"\n【用户要求】：\n{user_prompt}")
        return "\n".join(lines)

    @staticmethod
    def _attach_file_snapshot_meta(entry: dict[str, Any]) -> dict[str, Any]:
        out = dict(entry)
        fpath = str(out.get("path") or "").strip()
        if fpath and str(out.get("kind") or "file").lower() != "dir":
            try:
                st = os.stat(fpath)
                if stat.S_ISREG(st.st_mode):
                    out["size"] = int(st.st_size)
                    out["mtime_ns"] = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                    out["ino"] = int(getattr(st, "st_ino", 0))
                    out["dev"] = int(getattr(st, "st_dev", 0))
                    if int(st.st_size) <= _FILE_SNAPSHOT_SHA256_MAX_BYTES:
                        digest = _compute_file_sha256_bounded(fpath)
                        if digest:
                            out["sha256"] = digest
            except OSError:
                pass
        return out

    @staticmethod
    def _norm_picker_path(path_str: Any) -> str:
        s = str(path_str or "").strip()
        if not s:
            return ""
        return os.path.normcase(os.path.normpath(s))

    def _prune_file_picker_state_unlocked(self, now: float | None = None) -> None:
        ts = float(now if now is not None else time.time())
        for sk, srec in list(self._file_picker_sessions.items()):
            if not isinstance(srec, dict) or (ts - float(srec.get("created_at") or 0.0)) > FILE_PICKER_TTL_SEC:
                self._file_picker_sessions.pop(sk, None)
        while len(self._file_picker_sessions) > 64:
            oldest = min(
                self._file_picker_sessions.keys(),
                key=lambda k: float(self._file_picker_sessions[k].get("created_at") or 0.0),
            )
            self._file_picker_sessions.pop(oldest, None)

        for tid, vrec in list(self._file_picker_vote_snapshots.items()):
            if not isinstance(vrec, dict) or (ts - float(vrec.get("created_at") or 0.0)) > FILE_PICKER_TTL_SEC:
                self._file_picker_vote_snapshots.pop(tid, None)
        while len(self._file_picker_vote_snapshots) > 64:
            oldest_v = min(
                self._file_picker_vote_snapshots.keys(),
                key=lambda k: float(self._file_picker_vote_snapshots[k].get("created_at") or 0.0),
            )
            self._file_picker_vote_snapshots.pop(oldest_v, None)

        for ck, crec in list(self._staged_context_files.items()):
            if not isinstance(crec, dict) or (ts - float(crec.get("created_at") or 0.0)) > CONTEXT_FILES_TTL_SEC:
                self._staged_context_files.pop(ck, None)
        while len(self._staged_context_files) > 64:
            oldest_c = min(
                self._staged_context_files.keys(),
                key=lambda k: float(self._staged_context_files[k].get("created_at") or 0.0),
            )
            self._staged_context_files.pop(oldest_c, None)

    def _find_file_picker_session_unlocked(
        self,
        chat_key: str,
        *,
        sender_userid: str = "",
        task_id: str = "",
        now: float | None = None,
    ) -> tuple[str, dict[str, Any] | None, str]:
        ts = float(now if now is not None else time.time())
        self._prune_file_picker_state_unlocked(ts)
        base_k = self._base_chat_key(chat_key)
        uid = (sender_userid or "").strip()
        mkey = self._media_state_key(base_k, uid)
        tid = str(task_id or "").strip()
        group_prefix = f"{base_k}::u:" if base_k else ""

        if tid:
            for sk, srec in self._file_picker_sessions.items():
                if sk != base_k and not (group_prefix and sk.startswith(group_prefix)):
                    continue
                known_tids = {
                    str(srec.get("card_task_id") or "").strip(),
                    str(srec.get("vote_card_task_id") or "").strip(),
                    str(srec.get("action_card_task_id") or "").strip(),
                }
                known_tids.discard("")
                if tid in known_tids:
                    owner = str(srec.get("owner_userid") or "").strip()
                    if uid and owner and owner.lower() != uid.lower():
                        return ("", None, "仅发起人可操作")
                    return (sk, srec, "")

        cur = self._file_picker_sessions.get(mkey)
        if isinstance(cur, dict):
            owner = str(cur.get("owner_userid") or "").strip()
            if uid and owner and owner.lower() != uid.lower():
                return ("", None, "仅发起人可操作")
            if tid:
                known_tids = {
                    str(cur.get("card_task_id") or "").strip(),
                    str(cur.get("vote_card_task_id") or "").strip(),
                    str(cur.get("action_card_task_id") or "").strip(),
                }
                known_tids.discard("")
                if known_tids and tid not in known_tids:
                    return ("", None, "文件选择卡片已更新，请使用最新卡片")
            return (mkey, cur, "")

        # Check whether another group member owns the active session for this chat
        if uid and base_k:
            for sk, srec in self._file_picker_sessions.items():
                if sk != base_k and not (group_prefix and sk.startswith(group_prefix)):
                    continue
                owner = str(srec.get("owner_userid") or "").strip()
                if owner and owner.lower() != uid.lower():
                    if not tid:
                        return ("", None, "仅发起人可操作")
        return ("", None, "")

    def check_file_picker_vote_owner(
        self,
        task_id: str,
        *,
        chat_key: str = "",
        sender_userid: str = "",
    ) -> tuple[bool, str]:
        """Verify group-chat ownership of an `fpick` multi-select vote card before consuming it."""
        tid = str(task_id or "").strip()
        uid = (sender_userid or "").strip()
        base_k = self._base_chat_key(chat_key)
        if not tid:
            return (True, "")
        with self._state_lock:
            self._prune_file_picker_state_unlocked()
            snap = self._file_picker_vote_snapshots.get(tid)
            if not isinstance(snap, dict):
                return (True, "")
            snap_chat = self._base_chat_key(str(snap.get("chat_key") or ""))
            if base_k and snap_chat and snap_chat != base_k:
                return (False, "文件选择卡片已过期")
            owner = str(snap.get("owner_userid") or "").strip()
            if uid and owner and owner.lower() != uid.lower():
                return (False, "仅发起人可操作")
        return (True, "")

    def update_file_browser_card_id(
        self,
        chat_key: str,
        new_task_id: str,
        *,
        sender_userid: str = "",
    ) -> None:
        """Keep active file browser session bound when WeCom in-place update falls back to a new card."""
        tid = str(new_task_id or "").strip()
        if not tid:
            return
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        with self._state_lock:
            sess = self._file_picker_sessions.get(mkey)
            if isinstance(sess, dict):
                sess["card_task_id"] = tid
                sess["created_at"] = time.time()

    def stage_context_files(
        self,
        files: list[dict[str, Any]],
        *,
        conv_id: str = "",
        project_id: str = "",
        project_name: str = "",
        conv_title: str = "",
        cwd: str = "",
        chat_key: str = "",
        sender_userid: str = "",
        action_card_task_id: str = "",
    ) -> list[dict[str, Any]]:
        """Stage validated local project/conversation files as `@文件` context for the next prompt."""
        base_k = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_k, sender_userid)
        clean_files: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in files or []:
            if not isinstance(raw, dict):
                continue
            fpath = str(raw.get("path") or "").strip()
            if not fpath:
                continue
            nk = self._norm_picker_path(fpath)
            if not nk or nk in seen:
                continue
            seen.add(nk)
            clean_files.append(self._attach_file_snapshot_meta(raw))
            if len(clean_files) >= MAX_CONTEXT_FILES:
                break
        if not clean_files:
            return []
        now = time.time()
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            self._staged_context_files[mkey] = {
                "files": clean_files,
                "conv_id": str(conv_id or "").strip(),
                "project_id": str(project_id or "").strip(),
                "project_name": str(project_name or "").strip(),
                "conv_title": str(conv_title or "").strip(),
                "cwd": str(cwd or "").strip(),
                "owner_userid": (sender_userid or "").strip(),
                "chat_key": base_k,
                "action_card_task_id": str(action_card_task_id or "").strip(),
                "created_at": now,
            }
        return clean_files

    def peek_staged_context_files(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
    ) -> dict[str, Any] | None:
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        now = time.time()
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            rec = self._staged_context_files.get(mkey)
            if not isinstance(rec, dict) or not rec.get("files"):
                return None
            out = dict(rec)
            out["files"] = [dict(f) for f in (rec.get("files") or []) if isinstance(f, dict)]
            return out

    def clear_staged_context_files(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        clear_picker: bool = True,
    ) -> int:
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        with self._state_lock:
            rec = self._staged_context_files.pop(mkey, None)
            cnt = len(rec.get("files") or []) if isinstance(rec, dict) else 0
            if clear_picker:
                sess = self._file_picker_sessions.get(mkey)
                if isinstance(sess, dict):
                    cnt = max(cnt, len(sess.get("selected_files") or []))
                    sess["selected_files"] = []
                    sess["selected_paths"] = []
        return cnt

    def _restore_staged_context_record(
        self,
        rec: dict[str, Any] | None,
        *,
        chat_key: str = "",
        sender_userid: str = "",
    ) -> None:
        if not isinstance(rec, dict) or not rec.get("files"):
            return
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        restored = dict(rec)
        restored["created_at"] = time.time()
        with self._state_lock:
            if mkey not in self._staged_context_files:
                self._staged_context_files[mkey] = restored

    def _filter_allowed_picker_files(
        self,
        files: list[dict[str, Any]],
        *,
        conv_id: str = "",
        cwd: str = "",
        project_id: str = "",
        bound_proj: dict[str, str] | None = None,
        allow_outside: bool = False,
    ) -> list[dict[str, Any]]:
        eff_allow_outside = False if bound_proj is not None else bool(allow_outside)
        extra_dirs = self._collect_extra_dirs(conv_id, cwd, project_id=project_id)
        if bound_proj is not None:
            bp_ws = str(bound_proj.get("workspace_path") or "").strip()
            if bp_ws and bp_ws not in extra_dirs:
                extra_dirs.insert(0, bp_ws)
        valid: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in files or []:
            if not isinstance(raw, dict):
                continue
            fpath = str(raw.get("path") or "").strip()
            if not fpath or has_unsafe_windows_path_syntax(fpath) is not None:
                continue
            p_obj = Path(fpath)
            try:
                if not p_obj.is_file():
                    continue
            except OSError:
                continue
            if is_sensitive_file(p_obj) is not None:
                continue
            allowed, scope = is_path_allowed_for_conversation(
                p_obj,
                conv_id=conv_id,
                workspace_path=cwd,
                extra_dirs=extra_dirs,
                allow_outside_workspace=eff_allow_outside,
            )
            if not allowed:
                continue
            nk = self._norm_picker_path(fpath)
            if nk in seen:
                continue
            seen.add(nk)
            item = dict(raw)
            item["outside_workspace"] = scope == "outside_allowed"
            valid.append(item)
        return valid

    def _consume_staged_context_files(
        self,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        target_conv_id: str = "",
        target_project_id: str = "",
        target_cwd: str = "",
        want_new_conv: bool = False,
        bound_proj: dict[str, str] | None = None,
        cfg: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        """Consume staged `@文件` context ONLY when target conversation/project matches strictly."""
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        now = time.time()
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            rec = self._staged_context_files.get(mkey)
            if not isinstance(rec, dict) or not rec.get("files"):
                return ([], None)
            staged_cid = str(rec.get("conv_id") or "").strip()
            staged_pid = str(rec.get("project_id") or "").strip()
            tgt_cid = str(target_conv_id or "").strip()
            tgt_pid = str(target_project_id or "").strip()
            if bound_proj is not None and not tgt_pid:
                tgt_pid = str(bound_proj.get("project_id") or "").strip()
            if staged_pid and tgt_pid and staged_pid != tgt_pid:
                return ([], None)
            if staged_cid:
                if tgt_cid and not self._media_cid_matches(staged_cid, tgt_cid):
                    return ([], None)
                if want_new_conv and (not staged_pid or not tgt_pid or staged_pid != tgt_pid):
                    return ([], None)
            popped = self._staged_context_files.pop(mkey, None)
        if not isinstance(popped, dict):
            return ([], None)
        cur_cfg = cfg if isinstance(cfg, dict) else load_config()
        allow_outside = False if bound_proj is not None else bool(cur_cfg.get("file_send_allow_outside_workspace", False))
        eff_cid = str(target_conv_id or popped.get("conv_id") or "").strip()
        eff_cwd = str(target_cwd or popped.get("cwd") or "").strip()
        eff_pid = str(target_project_id or popped.get("project_id") or "").strip()
        valid = self._filter_allowed_picker_files(
            list(popped.get("files") or []),
            conv_id=eff_cid,
            cwd=eff_cwd,
            project_id=eff_pid,
            bound_proj=bound_proj,
            allow_outside=allow_outside,
        )
        return (valid, popped if valid else None)

    def _collect_file_picker_entries(
        self,
        source_mode: str,
        conv_id: str,
        cwd: str,
        project_id: str,
        *,
        subdir: str = "",
        bound_proj: dict[str, str] | None = None,
        cfg: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], str, str, str, str]:
        """Collect normalized entries (`kind`: `dir`/`file`) for either conversation or project mode."""
        cur_cfg = cfg if isinstance(cfg, dict) else load_config()
        allow_outside = False if bound_proj is not None else bool(cur_cfg.get("file_send_allow_outside_workspace", False))
        extra_dirs = self._collect_extra_dirs(conv_id, cwd, project_id=project_id)
        if bound_proj is not None:
            bp_ws = str(bound_proj.get("workspace_path") or "").strip()
            if bp_ws and bp_ws not in extra_dirs:
                extra_dirs.insert(0, bp_ws)

        mode = "proj" if str(source_mode or "").strip().lower() == "proj" else "conv"
        if mode == "proj":
            ws_root = cwd
            if bound_proj is not None and bound_proj.get("workspace_path"):
                ws_root = str(bound_proj.get("workspace_path") or ws_root)
            listing = list_project_files(
                workspace_path=ws_root,
                conv_id=conv_id,
                extra_dirs=extra_dirs,
                subdir=subdir,
                limit=120,
            )
            if not listing.get("ok"):
                return ([], str(listing.get("root") or ""), "", "", str(listing.get("error") or "无法读取项目目录"))
            entries = [
                self._attach_file_snapshot_meta(e)
                for e in (listing.get("entries") or [])
                if isinstance(e, dict)
            ]
            return (
                entries,
                str(listing.get("root") or ""),
                str(listing.get("subdir") or ""),
                str(listing.get("parent_subdir") or ""),
                "",
            )

        conv_files = extract_conversation_files(
            conv_id,
            workspace_path=cwd,
            limit=60,
            extra_dirs=extra_dirs,
            allow_outside_workspace=allow_outside,
        )
        entries_c: list[dict[str, Any]] = []
        for cf in conv_files or []:
            if not isinstance(cf, dict):
                continue
            item = self._attach_file_snapshot_meta(cf)
            item["kind"] = "file"
            entries_c.append(item)
        return (entries_c, cwd, "", "", "")

    def _build_file_browser_card_from_session(
        self,
        session: dict[str, Any],
        cfg: dict[str, Any],
        *,
        task_id: str = "",
        auto_switched_note: str = "",
    ) -> dict[str, Any]:
        entries = list(session.get("entries") or [])
        has_workspace = bool(str(session.get("cwd") or "").strip() or str(session.get("root_dir") or "").strip())
        has_conv = bool(str(session.get("conv_id") or "").strip())
        source_mode = str(session.get("source_mode") or "conv")
        can_switch = has_workspace if source_mode == "conv" else has_conv
        allow_vote = _advanced_cards_enabled(cfg)
        purpose = str(session.get("purpose") or "pick")
        view_rev = int(session.get("view_rev") or 1)
        return build_file_browser_card(
            entries,
            source_mode=source_mode,
            conv_id=str(session.get("conv_id") or ""),
            project_name=str(session.get("project_name") or ""),
            conv_title=str(session.get("conv_title") or ""),
            subdir=str(session.get("subdir") or ""),
            selected_paths=list(session.get("selected_paths") or []),
            page=int(session.get("page") or 1),
            can_switch_mode=can_switch,
            allow_vote_card=allow_vote,
            auto_switched_note=auto_switched_note,
            task_id=task_id,
            purpose=purpose,
            view_rev=view_rev,
        )

    def _open_file_browser(
        self,
        conv_id: str,
        cwd: str,
        project_id: str = "",
        *,
        source_mode: str = "conv",
        subdir: str = "",
        chat_key: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        keep_existing_selection: bool = False,
        purpose: str = "pick",
        resume_if_active: bool = False,
    ) -> str:
        """Open (or resume) the interactive file browser card for a conversation/project."""
        cfg_now = load_config()
        req_purpose = "send" if str(purpose or "").strip().lower() == "send" else "pick"
        eff_cwd = (cwd or "").strip()
        eff_pid = (project_id or "").strip()
        if bound_proj is not None:
            eff_pid = str(bound_proj.get("project_id") or eff_pid).strip()
            eff_cwd = str(bound_proj.get("workspace_path") or eff_cwd).strip()
        if not eff_cwd and conv_id:
            cm = get_conversation_meta(conv_id) or {}
            cand_ws = str(cm.get("workspace_path") or "").strip()
            if cand_ws and Path(cand_ws).is_dir():
                eff_cwd = cand_ws
            if not eff_pid:
                eff_pid = str(cm.get("project_id") or "").strip()
        if not eff_cwd and eff_pid and eff_pid != "outside-of-project":
            pinfo = load_antigravity_projects().get(eff_pid) or {}
            cand_p = str(pinfo.get("primary_path") or "").strip()
            if cand_p and Path(cand_p).is_dir():
                eff_cwd = cand_p

        proj_name, conv_title, sn = self._resolve_target_meta(
            conv_id,
            eff_cwd,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        base_k = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_k, sender_userid)
        now = time.time()

        req_mode = "proj" if str(source_mode or "").strip().lower() == "proj" else "conv"
        req_subdir = str(subdir or "").strip()
        req_page = 1
        if resume_if_active:
            with self._state_lock:
                self._prune_file_picker_state_unlocked(now)
                res_s = self._file_picker_sessions.get(mkey)
                if isinstance(res_s, dict) and str(res_s.get("purpose") or "pick") == req_purpose:
                    res_cid = str(res_s.get("conv_id") or "").strip()
                    res_pid = str(res_s.get("project_id") or "").strip()
                    if (not conv_id or not res_cid or self._media_cid_matches(res_cid, conv_id)) and (
                        not eff_pid or not res_pid or res_pid == eff_pid
                    ):
                        req_mode = "proj" if str(res_s.get("source_mode") or "conv") == "proj" else "conv"
                        req_subdir = str(res_s.get("subdir") or "") if req_mode == "proj" else ""
                        req_page = max(1, int(res_s.get("page") or 1))
                        if not eff_cwd and str(res_s.get("cwd") or "").strip():
                            eff_cwd = str(res_s.get("cwd") or "").strip()
        if req_mode == "conv" and not conv_id:
            req_mode = "proj"

        entries, root_dir, norm_sub, parent_sub, err_msg = self._collect_file_picker_entries(
            req_mode,
            conv_id,
            eff_cwd,
            eff_pid,
            subdir=req_subdir,
            bound_proj=bound_proj,
            cfg=cfg_now,
        )
        if err_msg and req_subdir:
            req_subdir = ""
            req_page = 1
            entries, root_dir, norm_sub, parent_sub, err_msg = self._collect_file_picker_entries(
                req_mode,
                conv_id,
                eff_cwd,
                eff_pid,
                subdir="",
                bound_proj=bound_proj,
                cfg=cfg_now,
            )
        auto_note = ""
        eff_mode = req_mode
        if req_mode == "conv" and not entries and (eff_cwd or eff_pid):
            p_entries, p_root, p_sub, p_parent, p_err = self._collect_file_picker_entries(
                "proj",
                conv_id,
                eff_cwd,
                eff_pid,
                subdir="",
                bound_proj=bound_proj,
                cfg=cfg_now,
            )
            if not p_err and (p_entries or p_root):
                eff_mode = "proj"
                entries, root_dir, norm_sub, parent_sub, err_msg = p_entries, p_root, p_sub, p_parent, ""
                req_page = 1
                auto_note = "对话暂无关联文件，已切到项目目录"

        selected_files: list[dict[str, Any]] = []
        selected_paths: list[str] = []

        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            prev_sess = self._file_picker_sessions.get(mkey)
            prev_staged = self._staged_context_files.get(mkey)
            if req_purpose == "pick":
                if keep_existing_selection and isinstance(prev_sess, dict):
                    prev_cid = str(prev_sess.get("conv_id") or "").strip()
                    prev_pid = str(prev_sess.get("project_id") or "").strip()
                    if (not conv_id or not prev_cid or self._media_cid_matches(prev_cid, conv_id)) and (
                        not eff_pid or not prev_pid or prev_pid == eff_pid
                    ):
                        selected_files = [dict(f) for f in (prev_sess.get("selected_files") or []) if isinstance(f, dict)]
                        selected_paths = [str(f.get("path") or "") for f in selected_files if str(f.get("path") or "").strip()]
                elif isinstance(prev_staged, dict) and prev_staged.get("files"):
                    st_cid = str(prev_staged.get("conv_id") or "").strip()
                    st_pid = str(prev_staged.get("project_id") or "").strip()
                    if (not conv_id or not st_cid or self._media_cid_matches(st_cid, conv_id)) and (
                        not eff_pid or not st_pid or st_pid == eff_pid
                    ):
                        selected_files = [dict(f) for f in (prev_staged.get("files") or []) if isinstance(f, dict)]
                        selected_paths = [str(f.get("path") or "") for f in selected_files if str(f.get("path") or "").strip()]

            sess_obj: dict[str, Any] = {
                "conv_id": conv_id,
                "cwd": root_dir or eff_cwd,
                "root_dir": root_dir or eff_cwd,
                "project_id": eff_pid,
                "project_name": proj_name,
                "conv_title": conv_title,
                "source_mode": eff_mode,
                "purpose": req_purpose,
                "view_rev": 1,
                "subdir": norm_sub,
                "parent_subdir": parent_sub,
                "page": req_page,
                "entries": entries,
                "selected_files": selected_files,
                "selected_paths": selected_paths,
                "owner_userid": (sender_userid or "").strip(),
                "chat_key": base_k,
                "card_task_id": "",
                "vote_card_task_id": "",
                "action_card_task_id": "",
                "created_at": now,
            }
            self._file_picker_sessions[mkey] = sess_obj

        card = self._build_file_browser_card_from_session(
            sess_obj,
            cfg_now,
            auto_switched_note=auto_note,
        )
        card_tid = str(card.get("task_id") or "").strip()
        with self._state_lock:
            cur_s = self._file_picker_sessions.get(mkey)
            if isinstance(cur_s, dict):
                cur_s["card_task_id"] = card_tid

        if _cards_enabled(cfg_now):
            self._set_reply_card(chat_key, card, card_only=True)
        else:
            self._set_reply_card(chat_key, None)

        sn_tag = f"[{sn}] " if sn else ""
        id_tag = f" (#{conv_id[:8]})" if conv_id else ""
        mode_cn = f"项目目录 /{norm_sub}" if (eff_mode == "proj" and norm_sub) else ("项目目录" if eff_mode == "proj" else "对话关联文件")
        if err_msg and not entries:
            return f"{sn_tag}⚠️ {err_msg}（📁 {proj_name} · {conv_title}{id_tag}）。"
        head_icon = "📤" if req_purpose == "send" else "📂"
        lines = [f"{sn_tag}{head_icon} {mode_cn}（📁 {proj_name} · {conv_title}{id_tag}，共 {len(entries)} 项）："]
        if auto_note:
            lines.append(f"ℹ️ {auto_note}")
        if not entries:
            lines.append("（当前暂无可选文件）")
        else:
            for idx, ent in enumerate(entries[:15], 1):
                if str(ent.get("kind") or "file").lower() == "dir":
                    lines.append(f"[{idx}] 📁 {ent.get('name', '')}/")
                else:
                    sz = f" ({ent.get('size_text')})" if ent.get("size_text") else ""
                    lines.append(f"[{idx}] 📄 {ent.get('name', '')}{sz}")
        if req_purpose == "send":
            lines.append("\n💡 在卡片中点击文件即可直接发给你，点目录进入子目录，多文件可点「☑️多选发我」，点「📎选引用」可勾选为对话上下文；发「发文件 文件名」也可精确查找。")
        else:
            if selected_files:
                lines.append(f"\n☑️ 当前已选 {len(selected_files)} 个文件：{'、'.join(str(f.get('name') or '') for f in selected_files[:5])}")
            lines.append("\n💡 可在卡片中点击勾选文件、切换对话/项目目录或打开多选卡；发「发文件 文件名」也可直接回传。")
        return "\n".join(lines)

    def _open_file_picker_vote(
        self,
        conv_id: str,
        cwd: str,
        project_id: str = "",
        *,
        chat_key: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        direct_send: bool = False,
    ) -> str:
        """Send a `vote_interaction` multi-select checkbox card for the active browser view's files."""
        cfg_now = load_config()
        is_direct = bool(direct_send)
        base_k = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_k, sender_userid)
        now = time.time()
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            sess = self._file_picker_sessions.get(mkey)
            sess_copy = dict(sess) if isinstance(sess, dict) else None

        if sess_copy is None:
            # Initialize a fresh session if invoked directly
            self._open_file_browser(
                conv_id,
                cwd,
                project_id,
                source_mode="conv",
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                purpose="send" if is_direct else "pick",
            )
            with self._state_lock:
                sess = self._file_picker_sessions.get(mkey)
                sess_copy = dict(sess) if isinstance(sess, dict) else None

        if not isinstance(sess_copy, dict):
            return "⚠️ 当前没有可用的文件列表，请先发「挑文件发我」或「选文件」。"

        eff_cid = str(sess_copy.get("conv_id") or conv_id or "").strip()
        eff_cwd = str(sess_copy.get("cwd") or cwd or "").strip()
        eff_pid = str(sess_copy.get("project_id") or project_id or "").strip()
        src_mode = str(sess_copy.get("source_mode") or "conv")
        subdir = str(sess_copy.get("subdir") or "")
        sess_purpose = "send" if is_direct else str(sess_copy.get("purpose") or "pick")
        all_entries = [e for e in (sess_copy.get("entries") or []) if isinstance(e, dict)]
        file_entries = [e for e in all_entries if str(e.get("kind") or "file").lower() != "dir"]

        if not file_entries:
            return self._open_file_browser(
                eff_cid,
                eff_cwd,
                eff_pid,
                source_mode=src_mode,
                subdir=subdir,
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                keep_existing_selection=(not is_direct),
                purpose=sess_purpose,
            )

        # If user is viewing a later page (> 1) with > 10 files, align the 10-option vote window to that slice
        cur_page = max(1, int(sess_copy.get("page") or 1))
        if cur_page > 1 and len(file_entries) > 10:
            approx_offset = min(max(0, (cur_page - 1) * 2), max(0, len(file_entries) - 10))
            vote_files = file_entries[approx_offset : approx_offset + 10]
        else:
            vote_files = file_entries[:10]

        if not (_cards_enabled(cfg_now) and _advanced_cards_enabled(cfg_now)):
            return self._open_file_browser(
                eff_cid,
                eff_cwd,
                eff_pid,
                source_mode=src_mode,
                subdir=subdir,
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                keep_existing_selection=(not is_direct),
                purpose=sess_purpose,
            )

        src_lbl = f"/{subdir}" if (src_mode == "proj" and subdir) else ("项目目录" if src_mode == "proj" else "对话文件")
        v_card = _call_card_builder_compat(
            build_file_picker_vote_card,
            vote_files,
            conv_id=eff_cid,
            title="多选直接发文件" if is_direct else "多选相关文件",
            source_label=src_lbl,
            preselected_paths=None if is_direct else list(sess_copy.get("selected_paths") or []),
            optional_kwargs={"direct_send": is_direct},
        )
        if not v_card:
            return self._open_file_browser(
                eff_cid,
                eff_cwd,
                eff_pid,
                source_mode=src_mode,
                subdir=subdir,
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                keep_existing_selection=(not is_direct),
                purpose=sess_purpose,
            )

        v_tid = str(v_card.get("task_id") or "").strip()
        snap_items = {str(idx): self._attach_file_snapshot_meta(ent) for idx, ent in enumerate(vote_files, 1)}
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            if v_tid:
                self._file_picker_vote_snapshots[v_tid] = {
                    "task_id": v_tid,
                    "items_by_idx": snap_items,
                    "conv_id": eff_cid,
                    "cwd": eff_cwd,
                    "project_id": eff_pid,
                    "project_name": str(sess_copy.get("project_name") or ""),
                    "conv_title": str(sess_copy.get("conv_title") or ""),
                    "chat_key": base_k,
                    "owner_userid": (sender_userid or "").strip(),
                    "direct_send": is_direct,
                    "created_at": now,
                }
            cur_s = self._file_picker_sessions.get(mkey)
            if isinstance(cur_s, dict):
                cur_s["vote_card_task_id"] = v_tid
                cur_s["created_at"] = now

        self._set_reply_card(chat_key, v_card, card_only=True)
        head_txt = f"☑️ 多选直接发文件（{src_lbl}，展示 {len(vote_files)} 个）：" if is_direct else f"☑️ 多选相关文件（{src_lbl}，展示 {len(vote_files)} 个）："
        lines = [head_txt]
        for idx, f in enumerate(vote_files, 1):
            sz = f" ({f.get('size_text')})" if f.get("size_text") else ""
            lines.append(f"[{idx}] {f.get('name', '')}{sz}")
        if is_direct:
            lines.append("\n👉 请在多选卡片中勾选最多 5 个文件后点「📤发送选中」，将直接发到你的企业微信。")
        else:
            lines.append("\n👉 请在多选卡片中勾选文件后点「确认已选」，下一步可选择设为上下文或回传企微。")
        return "\n".join(lines)

    def _apply_file_picker_vote(
        self,
        indices: list[int],
        *,
        card_tid: str = "",
        conv_id: str = "",
        cwd: str = "",
        project_id: str = "",
        chat_key: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> str:
        """Apply submitted `vote_interaction` indices and present the dual-purpose Action Card."""
        cfg_now = load_config()
        base_k = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_k, sender_userid)
        now = time.time()

        snap: dict[str, Any] | None = None
        if card_tid:
            with self._state_lock:
                self._prune_file_picker_state_unlocked(now)
                cand = self._file_picker_vote_snapshots.get(card_tid)
                if isinstance(cand, dict):
                    snap = dict(cand)
        if not isinstance(snap, dict):
            return "⚠️ 多选文件卡片已过期或失效，请重新点「选相关文件」。"

        snap_chat = self._base_chat_key(str(snap.get("chat_key") or ""))
        if base_k and snap_chat and snap_chat != base_k:
            return "⚠️ 多选文件卡片会话不匹配，请重新点「选相关文件」。"
        owner = str(snap.get("owner_userid") or "").strip()
        if sender_userid and owner and owner.lower() != sender_userid.strip().lower():
            return "⚠️ 该文件选择由其他成员发起，仅发起人可操作。"

        eff_cid = str(snap.get("conv_id") or conv_id or "").strip()
        eff_cwd = str(snap.get("cwd") or cwd or "").strip()
        eff_pid = str(snap.get("project_id") or project_id or "").strip()
        if bound_proj is not None and not self._is_in_bound_project(
            bound_proj,
            project_id=eff_pid,
            workspace_path=eff_cwd,
            conv_id=eff_cid,
        ):
            return self._cross_project_block_reply(bound_bot or {}, bound_proj, f"会话 #{eff_cid[:8]}")

        items_map = snap.get("items_by_idx") if isinstance(snap.get("items_by_idx"), dict) else {}
        picked: list[dict[str, Any]] = []
        changed_cnt = 0
        for idx_val in indices:
            ent = items_map.get(str(idx_val))
            if not isinstance(ent, dict):
                continue
            ok_ident, _ = _verify_snapshot_file_identity(ent)
            if not ok_ident:
                changed_cnt += 1
                continue
            picked.append(dict(ent))

        allow_outside = False if bound_proj is not None else bool(cfg_now.get("file_send_allow_outside_workspace", False))
        validated = self._filter_allowed_picker_files(
            picked,
            conv_id=eff_cid,
            cwd=eff_cwd,
            project_id=eff_pid,
            bound_proj=bound_proj,
            allow_outside=allow_outside,
        )[:MAX_CONTEXT_FILES]

        if not validated:
            if changed_cnt > 0:
                return "⚠️ 所选文件已变动或不可用，未选中任何文件，请重新点「选相关文件」。"
            return "⚠️ 未匹配到有效文件，请重新点「选相关文件」。"

        proj_name = str(snap.get("project_name") or "").strip()
        conv_title = str(snap.get("conv_title") or "").strip()
        if not proj_name or not conv_title:
            proj_name, conv_title, _ = self._resolve_target_meta(
                eff_cid,
                eff_cwd,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )

        vote_option_norms = {
            self._norm_picker_path(ent.get("path"))
            for ent in items_map.values()
            if isinstance(ent, dict) and str(ent.get("path") or "").strip()
        }
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            sess = self._file_picker_sessions.get(mkey)
            if not isinstance(sess, dict):
                sess = {
                    "conv_id": eff_cid,
                    "cwd": eff_cwd,
                    "root_dir": eff_cwd,
                    "project_id": eff_pid,
                    "project_name": proj_name,
                    "conv_title": conv_title,
                    "source_mode": "conv",
                    "subdir": "",
                    "parent_subdir": "",
                    "page": 1,
                    "entries": list(validated),
                    "owner_userid": (sender_userid or "").strip(),
                    "chat_key": base_k,
                    "card_task_id": "",
                    "vote_card_task_id": card_tid,
                }
                self._file_picker_sessions[mkey] = sess
            # Preserve selections made from other directories/tabs that were not part of this vote card
            prev_cid = str(sess.get("conv_id") or "").strip()
            same_conv = (not eff_cid) or (not prev_cid) or self._media_cid_matches(prev_cid, eff_cid)
            merged_files: list[dict[str, Any]] = []
            seen_merged: set[str] = set()
            if same_conv:
                for prev_f in sess.get("selected_files") or []:
                    if not isinstance(prev_f, dict):
                        continue
                    pn = self._norm_picker_path(prev_f.get("path"))
                    if pn and pn not in vote_option_norms and pn not in seen_merged:
                        seen_merged.add(pn)
                        merged_files.append(dict(prev_f))
            for vf in validated:
                vn = self._norm_picker_path(vf.get("path"))
                if vn and vn not in seen_merged:
                    seen_merged.add(vn)
                    merged_files.append(dict(vf))
            merged_files = merged_files[:MAX_CONTEXT_FILES]
            sess["selected_files"] = merged_files
            sess["selected_paths"] = [str(f.get("path") or "") for f in merged_files]
            sess["created_at"] = now

        action_card = build_file_selection_action_card(
            merged_files,
            conv_id=eff_cid,
            project_name=proj_name,
            conv_title=conv_title,
            staged_as_context=False,
        )
        act_tid = str(action_card.get("task_id") or "").strip()
        with self._state_lock:
            cur_s = self._file_picker_sessions.get(mkey)
            if isinstance(cur_s, dict):
                cur_s["action_card_task_id"] = act_tid

        if _cards_enabled(cfg_now):
            self._set_reply_card(chat_key, action_card, card_only=True)
        else:
            self._set_reply_card(chat_key, None)

        lines = [f"✅ 已选择 {len(merged_files)} 个相关文件（📁 {proj_name} · {conv_title}）："]
        for i, f in enumerate(merged_files, 1):
            sz = f" ({f.get('size_text')})" if f.get("size_text") else ""
            lines.append(f"{i}. {f.get('rel_path') or f.get('name')}{sz}")
        lines.append("\n👉 请在卡片中选择「📎设为上下文」「📤回传企微」或「🔍立即分析」。")
        return "\n".join(lines)

    def _send_file_batch_direct(
        self,
        valid: list[dict[str, Any]],
        *,
        conv_id: str,
        cwd: str,
        project_id: str,
        chat_key: str,
        send_file_cb: Callable[[str], tuple[bool, str]] | None,
        send_ack: Callable[[str], None] | None,
        bound_bot: dict[str, Any] | None,
        bound_proj: dict[str, str] | None,
        resume_browser: bool = False,
        extra_remaining_files: list[tuple[int, dict[str, Any]]] | None = None,
        sender_userid: str = "",
        chattype: str = "",
    ) -> list[str]:
        if not send_file_cb:
            return ["❌ 当前通道暂不支持直接传文件，请通过企业微信长连接操作。"]
        batch = valid[:5]
        truncated = max(0, len(valid) - 5)
        if len(batch) == 1:
            only = batch[0]
            return self._send_validated_file(
                fpath=str(only["path"]),
                fname=str(only.get("name") or Path(str(only["path"])).name),
                fsize=str(only.get("size_text") or ""),
                conv_id=conv_id,
                cwd=cwd,
                project_id=project_id,
                chat_key=chat_key,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                confirmed=False,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                extra_remaining_files=extra_remaining_files,
                resume_browser=resume_browser,
                sender_userid=sender_userid,
                chattype=chattype,
                file_identity=only,
            )
        results_send: list[tuple[int, str, str]] = []
        confirm_cards: list[tuple[str, dict[str, Any] | None]] = []
        for idx_s, ent_s in enumerate(batch, 1):
            self._set_reply_card(chat_key, None)
            fname_s = str(ent_s.get("name") or Path(str(ent_s["path"])).name)
            res_one = self._send_validated_file(
                fpath=str(ent_s["path"]),
                fname=fname_s,
                fsize=str(ent_s.get("size_text") or ""),
                conv_id=conv_id,
                cwd=cwd,
                project_id=project_id,
                chat_key=chat_key,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                confirmed=False,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                sender_userid=sender_userid,
                chattype=chattype,
                file_identity=ent_s,
            )
            joined_one = "\n".join(str(x) for x in res_one)
            results_send.append((idx_s, fname_s, joined_one))
            m_fc_id = re.search(r"\b(fc_[0-9a-fA-F]{6,20})\b", joined_one)
            if m_fc_id and ("附件发送确认" in joined_one or "即将发到" in joined_one):
                with self._state_lock:
                    fc_card = self._reply_card_by_chat.get(self._base_chat_key(chat_key))
                confirm_cards.append((m_fc_id.group(1), fc_card if isinstance(fc_card, dict) else None))
        lines_s = [f"📤 批量回传结果（共处理 {len(results_send)} 个已选文件）："]
        for idx_s, fname_s, msg_s in results_send:
            lines_s.append(f"\n• [{idx_s}] {fname_s}：{msg_s}")
        if truncated > 0:
            lines_s.append(f"\nℹ️ 单次最多回传 5 个文件，其余 {truncated} 个未发送。")
        if len(confirm_cards) == 1 and isinstance(confirm_cards[0][1], dict):
            self._set_reply_card(chat_key, confirm_cards[0][1])
        elif len(confirm_cards) >= 2:
            self._set_reply_card(chat_key, None)
            fc_cmds = "、".join(f"确认发送 {fid}" for fid, _ in confirm_cards)
            lines_s.append(f"\n⚠️ 本批次有 {len(confirm_cards)} 个文件需逐一确认：{fc_cmds}。")
        elif resume_browser and _cards_enabled(load_config()):
            pid_for_card = str(project_id or "").strip()
            if not pid_for_card and conv_id:
                pid_for_card = str((get_conversation_meta(conv_id) or {}).get("project_id") or "").strip()
            post_card = _call_card_builder_compat(
                build_post_file_send_card,
                f"{len(results_send)} 个文件",
                list(extra_remaining_files or []),
                conv_id=conv_id,
                project_id=pid_for_card,
                optional_kwargs={"allow_project_browse": True, "resume_browser": True},
            )
            post_tid = str((post_card or {}).get("task_id") or "").strip()
            if post_tid and extra_remaining_files:
                save_file_card_snapshot(
                    post_tid,
                    _build_file_snapshot_items(extra_remaining_files),
                    conv_id=conv_id,
                    cwd=cwd,
                    project_id=pid_for_card,
                    chat_key=chat_key,
                    owner_userid=sender_userid,
                )
            self._set_reply_card(chat_key, post_card)
        else:
            self._set_reply_card(chat_key, None)
        return ["\n".join(lines_s)]

    def _apply_file_send_vote(
        self,
        indices: list[int],
        *,
        card_tid: str = "",
        conv_id: str = "",
        cwd: str = "",
        project_id: str = "",
        chat_key: str = "",
        sender_userid: str = "",
        chattype: str = "",
        send_file_cb: Callable[[str], tuple[bool, str]] | None = None,
        send_ack: Callable[[str], None] | None = None,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> list[str]:
        """Directly upload and send checked files from an `fsend` `vote_interaction` card."""
        cfg_now = load_config()
        base_k = self._base_chat_key(chat_key)
        now = time.time()

        snap: dict[str, Any] | None = None
        if card_tid:
            with self._state_lock:
                self._prune_file_picker_state_unlocked(now)
                cand = self._file_picker_vote_snapshots.get(card_tid)
                if isinstance(cand, dict) and bool(cand.get("direct_send")):
                    snap = dict(cand)
        if not isinstance(snap, dict):
            return ["⚠️ 多选发文件卡片已过期或失效，请重新点「📤挑文件发我」。"]

        snap_chat = self._base_chat_key(str(snap.get("chat_key") or ""))
        if base_k and snap_chat and snap_chat != base_k:
            return ["⚠️ 多选发文件卡片会话不匹配，请重新点「📤挑文件发我」。"]
        owner = str(snap.get("owner_userid") or "").strip()
        if sender_userid and owner and owner.lower() != sender_userid.strip().lower():
            return ["⚠️ 该文件选择由其他成员发起，仅发起人可操作。"]

        eff_cid = str(snap.get("conv_id") or conv_id or "").strip()
        eff_cwd = str(snap.get("cwd") or cwd or "").strip()
        eff_pid = str(snap.get("project_id") or project_id or "").strip()
        if bound_proj is not None and not self._is_in_bound_project(
            bound_proj,
            project_id=eff_pid,
            workspace_path=eff_cwd,
            conv_id=eff_cid,
        ):
            return [self._cross_project_block_reply(bound_bot or {}, bound_proj, f"会话 #{eff_cid[:8]}")]

        items_map = snap.get("items_by_idx") if isinstance(snap.get("items_by_idx"), dict) else {}
        picked: list[dict[str, Any]] = []
        changed_cnt = 0
        for idx_val in indices:
            ent = items_map.get(str(idx_val))
            if not isinstance(ent, dict):
                continue
            ok_ident, _ = _verify_snapshot_file_identity(ent)
            if not ok_ident:
                changed_cnt += 1
                continue
            picked.append(dict(ent))

        allow_outside = False if bound_proj is not None else bool(cfg_now.get("file_send_allow_outside_workspace", False))
        validated = self._filter_allowed_picker_files(
            picked,
            conv_id=eff_cid,
            cwd=eff_cwd,
            project_id=eff_pid,
            bound_proj=bound_proj,
            allow_outside=allow_outside,
        )
        if not validated:
            if changed_cnt > 0:
                return ["⚠️ 所选文件已变动或不可用，未发送文件，请重新点「📤挑文件发我」。"]
            return ["⚠️ 未匹配到可发送的有效文件，请重新点「📤挑文件发我」。"]

        sent_norms = {self._norm_picker_path(f.get("path")) for f in validated[:5]}
        rem_siblings: list[tuple[int, dict[str, Any]]] = []
        for k_s in sorted((k for k in items_map.keys() if str(k).isdigit()), key=lambda x: int(str(x))):
            ent_r = items_map.get(k_s)
            if not isinstance(ent_r, dict):
                continue
            if self._norm_picker_path(ent_r.get("path")) not in sent_norms:
                rem_siblings.append((int(str(k_s)), dict(ent_r)))

        return self._send_file_batch_direct(
            validated,
            conv_id=eff_cid,
            cwd=eff_cwd,
            project_id=eff_pid,
            chat_key=chat_key,
            send_file_cb=send_file_cb,
            send_ack=send_ack,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            resume_browser=True,
            extra_remaining_files=rem_siblings,
            sender_userid=sender_userid,
            chattype=chattype,
        )

    def _handle_fbr_send_item(
        self,
        card_tid: str,
        rev_tok: str,
        idx_tok: str,
        *,
        conv_id: str = "",
        cwd: str = "",
        project_id: str = "",
        chat_key: str = "",
        sender_userid: str = "",
        chattype: str = "",
        send_file_cb: Callable[[str], tuple[bool, str]] | None = None,
        send_ack: Callable[[str], None] | None = None,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> list[str]:
        """Handle 1-tap direct send (`fbr_send`) from a direct-send browser card or degraded vote card."""
        if not send_file_cb:
            return ["❌ 当前通道暂不支持直接传文件，请通过企业微信长连接操作。"]
        tid = str(card_tid or "").strip()
        raw_idx = str(idx_tok or "").strip().lower()
        base_k = self._base_chat_key(chat_key)
        now = time.time()

        chosen_ent: dict[str, Any] | None = None
        sibling_files: list[tuple[int, dict[str, Any]]] = []
        eff_cid = str(conv_id or "").strip()
        eff_cwd = str(cwd or "").strip()
        eff_pid = str(project_id or "").strip()

        if raw_idx.startswith("v") and raw_idx[1:].isdigit():
            v_key = raw_idx[1:]
            with self._state_lock:
                self._prune_file_picker_state_unlocked(now)
                vsnap = self._file_picker_vote_snapshots.get(tid) if tid else None
                snap_copy = dict(vsnap) if isinstance(vsnap, dict) else None
            if not isinstance(snap_copy, dict) or not bool(snap_copy.get("direct_send")):
                return ["⚠️ 文件发送列表已过期，请重新点「📤挑文件发我」。"]
            snap_chat = self._base_chat_key(str(snap_copy.get("chat_key") or ""))
            if base_k and snap_chat and snap_chat != base_k:
                return ["⚠️ 文件发送卡片会话不匹配，请重新点「📤挑文件发我」。"]
            owner = str(snap_copy.get("owner_userid") or "").strip()
            if sender_userid and owner and owner.lower() != sender_userid.strip().lower():
                return ["⚠️ 该文件列表由其他成员发起，仅发起人可操作。"]
            items_map = snap_copy.get("items_by_idx") if isinstance(snap_copy.get("items_by_idx"), dict) else {}
            ent_v = items_map.get(v_key)
            if not isinstance(ent_v, dict):
                return ["⚠️ 文件列表已变更，请重新点「📤挑文件发我」。"]
            chosen_ent = dict(ent_v)
            eff_cid = str(snap_copy.get("conv_id") or eff_cid).strip()
            eff_cwd = str(snap_copy.get("cwd") or eff_cwd).strip()
            eff_pid = str(snap_copy.get("project_id") or eff_pid).strip()
            chosen_norm = self._norm_picker_path(chosen_ent.get("path"))
            for k_s in sorted((k for k in items_map.keys() if str(k).isdigit()), key=lambda x: int(str(x))):
                ent_r = items_map.get(k_s)
                if isinstance(ent_r, dict) and self._norm_picker_path(ent_r.get("path")) != chosen_norm:
                    sibling_files.append((int(str(k_s)), dict(ent_r)))
        elif raw_idx.isdigit():
            f_idx = int(raw_idx)
            try:
                req_rev = int(str(rev_tok or "0").strip())
            except (TypeError, ValueError):
                req_rev = 0
            with self._state_lock:
                _sk, sess, err_o = self._find_file_picker_session_unlocked(
                    chat_key,
                    sender_userid=sender_userid,
                    task_id=tid,
                    now=now,
                )
                sess_copy = dict(sess) if isinstance(sess, dict) else None
                if isinstance(sess_copy, dict):
                    sess_copy["entries"] = [dict(e) for e in (sess.get("entries") or []) if isinstance(e, dict)]
            if err_o:
                return [f"⚠️ {err_o}。"]
            if not isinstance(sess_copy, dict):
                return ["⚠️ 文件浏览列表已过期，请重新点「📤挑文件发我」。"]
            cur_rev = int(sess_copy.get("view_rev") or 1)
            if req_rev > 0 and req_rev != cur_rev:
                return ["⚠️ 目录已切换，未发送旧列表中的文件，请点击当前卡片中的文件。"]
            ents = sess_copy["entries"]
            if not (1 <= f_idx <= len(ents)) or str(ents[f_idx - 1].get("kind") or "file").lower() == "dir":
                return ["⚠️ 文件列表已变更，请重新点「📤挑文件发我」。"]
            chosen_ent = dict(ents[f_idx - 1])
            eff_cid = str(sess_copy.get("conv_id") or eff_cid).strip()
            eff_cwd = str(sess_copy.get("cwd") or eff_cwd).strip()
            eff_pid = str(sess_copy.get("project_id") or eff_pid).strip()
            chosen_norm = self._norm_picker_path(chosen_ent.get("path"))
            for pos_i, ent_r in enumerate(ents, 1):
                if str(ent_r.get("kind") or "file").lower() == "dir":
                    continue
                if self._norm_picker_path(ent_r.get("path")) != chosen_norm:
                    sibling_files.append((pos_i, dict(ent_r)))
        else:
            return ["⚠️ 文件编号无效，请重新点「📤挑文件发我」。"]

        if bound_proj is not None and not self._is_in_bound_project(
            bound_proj,
            project_id=eff_pid,
            workspace_path=eff_cwd,
            conv_id=eff_cid,
        ):
            return [self._cross_project_block_reply(bound_bot or {}, bound_proj, f"会话 #{eff_cid[:8]}")]

        ok_id, _ = _verify_snapshot_file_identity(chosen_ent)
        if not ok_id:
            return ["⚠️ 该文件已变动或已被删除，未发送文件，请刷新列表后重试。"]

        fpath = str(chosen_ent.get("path") or "").strip()
        fname = str(chosen_ent.get("name") or Path(fpath).name)
        fsize = str(chosen_ent.get("size_text") or "")
        return self._send_validated_file(
            fpath=fpath,
            fname=fname,
            fsize=fsize,
            conv_id=eff_cid,
            cwd=eff_cwd,
            project_id=eff_pid,
            chat_key=chat_key,
            send_file_cb=send_file_cb,
            send_ack=send_ack,
            confirmed=False,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            extra_remaining_files=sibling_files,
            resume_browser=True,
            sender_userid=sender_userid,
            chattype=chattype,
            file_identity=chosen_ent,
        )

    def _resolve_selected_files_for_action(
        self,
        chat_key: str,
        sender_userid: str = "",
        *,
        conv_id: str = "",
        bound_proj: dict[str, str] | None = None,
        cfg: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str]:
        base_k = self._base_chat_key(chat_key)
        mkey = self._media_state_key(base_k, sender_userid)
        now = time.time()
        with self._state_lock:
            self._prune_file_picker_state_unlocked(now)
            sess = self._file_picker_sessions.get(mkey)
            staged = self._staged_context_files.get(mkey)
            src_rec: dict[str, Any] | None = None
            if isinstance(sess, dict) and sess.get("selected_files"):
                src_rec = dict(sess)
                src_rec["_files_list"] = [dict(f) for f in (sess.get("selected_files") or []) if isinstance(f, dict)]
            elif isinstance(staged, dict) and staged.get("files"):
                src_rec = dict(staged)
                src_rec["_files_list"] = [dict(f) for f in (staged.get("files") or []) if isinstance(f, dict)]
            else:
                # Check if another user owns a session in group chat
                _, _, err_owner = self._find_file_picker_session_unlocked(
                    base_k,
                    sender_userid=sender_userid,
                    now=now,
                )
                if err_owner:
                    return ([], None, err_owner)
                return ([], None, "")

        src_cid = str(src_rec.get("conv_id") or "").strip()
        if conv_id and src_cid and not self._media_cid_matches(src_cid, conv_id):
            return ([], None, "已选文件属于其他对话，请重新点「选相关文件」")
        eff_cid = str(conv_id or src_cid).strip()
        eff_cwd = str(src_rec.get("cwd") or "").strip()
        eff_pid = str(src_rec.get("project_id") or "").strip()
        cur_cfg = cfg if isinstance(cfg, dict) else load_config()
        allow_outside = False if bound_proj is not None else bool(cur_cfg.get("file_send_allow_outside_workspace", False))
        valid = self._filter_allowed_picker_files(
            list(src_rec.get("_files_list") or []),
            conv_id=eff_cid,
            cwd=eff_cwd,
            project_id=eff_pid,
            bound_proj=bound_proj,
            allow_outside=allow_outside,
        )
        return (valid, src_rec, "")

    def _open_file_selection_menu(
        self,
        conv_id: str,
        cwd: str,
        project_id: str = "",
        *,
        chat_key: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> str:
        cfg_now = load_config()
        valid, src_rec, err_msg = self._resolve_selected_files_for_action(
            chat_key,
            sender_userid=sender_userid,
            conv_id=conv_id,
            bound_proj=bound_proj,
            cfg=cfg_now,
        )
        if err_msg:
            return f"⚠️ {err_msg}。"
        if not valid or src_rec is None:
            return "ℹ️ 当前尚未选中任何相关文件，请先发「选文件」或点卡片勾选文件。"

        eff_cid = str(src_rec.get("conv_id") or conv_id or "").strip()
        eff_cwd = str(src_rec.get("cwd") or cwd or "").strip()
        proj_name = str(src_rec.get("project_name") or "").strip()
        conv_title = str(src_rec.get("conv_title") or "").strip()
        if not proj_name or not conv_title:
            proj_name, conv_title, _ = self._resolve_target_meta(
                eff_cid,
                eff_cwd,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )

        staged_now = self.peek_staged_context_files(chat_key, sender_userid=sender_userid)
        already_staged = bool(
            staged_now
            and {self._norm_picker_path(f.get("path")) for f in staged_now.get("files") or []}
            == {self._norm_picker_path(f.get("path")) for f in valid}
        )
        card = build_file_selection_action_card(
            valid,
            conv_id=eff_cid,
            project_name=proj_name,
            conv_title=conv_title,
            staged_as_context=already_staged,
        )
        act_tid = str(card.get("task_id") or "").strip()
        mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
        with self._state_lock:
            sess = self._file_picker_sessions.get(mkey)
            if isinstance(sess, dict):
                sess["action_card_task_id"] = act_tid
                sess["created_at"] = time.time()
        if _cards_enabled(cfg_now):
            self._set_reply_card(chat_key, card, card_only=True)
        else:
            self._set_reply_card(chat_key, None)

        lines = [f"📎 当前已选 {len(valid)} 个相关文件（📁 {proj_name} · {conv_title}）："]
        for idx, f in enumerate(valid, 1):
            sz = f" ({f.get('size_text')})" if f.get("size_text") else ""
            lines.append(f"{idx}. {f.get('rel_path') or f.get('name')}{sz}")
        lines.append("\n👉 请在卡片中点「📎设为上下文」「📤回传企微」或「🔍立即分析」（回复「清空引用」可清空）。")
        return "\n".join(lines)

    def _handle_fsel_action(
        self,
        verb: str,
        conv_id: str,
        cwd: str,
        project_id: str,
        *,
        cfg: dict[str, Any],
        send_file_cb: Callable[[str], tuple[bool, str]] | None,
        send_ack: Callable[[str], None] | None,
        source_chatid: str,
        sender_userid: str,
        bot_id: str,
        chat_key: str,
        bound_bot: dict[str, Any] | None,
        bound_proj: dict[str, str] | None,
        chattype: str = "",
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[str]:
        v = str(verb or "").strip().lower()
        if v == "clear":
            cnt = self.clear_staged_context_files(chat_key, sender_userid=sender_userid, clear_picker=True)
            if cnt > 0:
                return [f"✅ 已清空 {cnt} 个已选参考文件（不会删除电脑本地文件）。"]
            return ["当前没有已选的参考文件。"]

        if v == "more":
            mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
            with self._state_lock:
                sess = self._file_picker_sessions.get(mkey)
                s_mode = str(sess.get("source_mode") or "conv") if isinstance(sess, dict) else "conv"
                s_sub = str(sess.get("subdir") or "") if isinstance(sess, dict) else ""
                s_cid = str(sess.get("conv_id") or conv_id or "") if isinstance(sess, dict) else conv_id
                s_cwd = str(sess.get("cwd") or cwd or "") if isinstance(sess, dict) else cwd
                s_pid = str(sess.get("project_id") or project_id or "") if isinstance(sess, dict) else project_id
            return [
                self._open_file_browser(
                    s_cid,
                    s_cwd,
                    s_pid,
                    source_mode=s_mode,
                    subdir=s_sub,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    keep_existing_selection=True,
                )
            ]

        valid, src_rec, err_msg = self._resolve_selected_files_for_action(
            chat_key,
            sender_userid=sender_userid,
            conv_id=conv_id,
            bound_proj=bound_proj,
            cfg=cfg,
        )
        if err_msg:
            return [f"⚠️ {err_msg}。"]
        if not valid or src_rec is None:
            return ["⚠️ 已选文件已过期或为空，请重新点「选相关文件」。"]

        eff_cid = str(src_rec.get("conv_id") or conv_id or "").strip()
        eff_cwd = str(src_rec.get("cwd") or cwd or "").strip()
        eff_pid = str(src_rec.get("project_id") or project_id or "").strip()
        proj_name = str(src_rec.get("project_name") or "").strip()
        conv_title = str(src_rec.get("conv_title") or "").strip()
        if not proj_name or not conv_title:
            proj_name, conv_title, _ = self._resolve_target_meta(
                eff_cid,
                eff_cwd,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )

        if bound_proj is not None and not self._is_in_bound_project(
            bound_proj,
            project_id=eff_pid,
            workspace_path=eff_cwd,
            conv_id=eff_cid,
        ):
            return [self._cross_project_block_reply(bound_bot or {}, bound_proj, f"会话 #{eff_cid[:8]}")]

        if v == "ctx":
            staged = self.stage_context_files(
                valid,
                conv_id=eff_cid,
                project_id=eff_pid,
                project_name=proj_name,
                conv_title=conv_title,
                cwd=eff_cwd,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            card = build_file_selection_action_card(
                staged,
                conv_id=eff_cid,
                project_name=proj_name,
                conv_title=conv_title,
                staged_as_context=True,
            )
            mkey = self._media_state_key(self._base_chat_key(chat_key), sender_userid)
            with self._state_lock:
                if isinstance(self._staged_context_files.get(mkey), dict):
                    self._staged_context_files[mkey]["action_card_task_id"] = str(card.get("task_id") or "")
                if isinstance(self._file_picker_sessions.get(mkey), dict):
                    self._file_picker_sessions[mkey]["action_card_task_id"] = str(card.get("task_id") or "")
            if _cards_enabled(cfg):
                self._set_reply_card(chat_key, card)
            names_preview = "\n".join(
                f"• {f.get('rel_path') or f.get('name')}" + (f" ({f.get('size_text')})" if f.get("size_text") else "")
                for f in staged
            )
            id_tag = f" (#{eff_cid[:8]})" if eff_cid else ""
            return [
                f"📎 已为对话挂载 {len(staged)} 个参考文件（📁 {proj_name} · {conv_title}{id_tag}，30 分钟内有效）：\n"
                f"{names_preview}\n\n"
                "👉 现在直接发送文字或语音指令，AI 会自动读取并围绕这些文件处理；也可点卡片「立即分析」「回传企微」或发「清空引用」。"
            ]

        if v == "send":
            return self._send_file_batch_direct(
                valid,
                conv_id=eff_cid,
                cwd=eff_cwd,
                project_id=eff_pid,
                chat_key=chat_key,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                sender_userid=sender_userid,
                chattype=chattype,
            )

        if v == "analyze":
            self.stage_context_files(
                valid,
                conv_id=eff_cid,
                project_id=eff_pid,
                project_name=proj_name,
                conv_title=conv_title,
                cwd=eff_cwd,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            quoted_t = (
                {
                    "id": eff_cid,
                    "project_id": eff_pid,
                    "project_name": proj_name,
                    "workspace_path": eff_cwd,
                    "title": conv_title,
                }
                if eff_cid
                else None
            )
            return self._dispatch_task_prompt(
                prompt="请读取并详细分析以上选中的相关文件，总结核心内容、关键逻辑与可优化建议",
                active_cid=eff_cid,
                active_cwd=eff_cwd,
                active_proj_id=eff_pid,
                active_proj_name=proj_name,
                quoted_target=quoted_t,
                source_conv_id=eff_cid,
                source_proj_id=eff_pid,
                source_proj_name=proj_name,
                want_new_conv=not bool(eff_cid),
                cfg=cfg,
                send_ack=send_ack,
                source_chatid=source_chatid,
                sender_userid=sender_userid,
                bot_id=bot_id,
                chat_key=chat_key,
                chattype=chattype,
                on_target_resolved=on_target_resolved,
            )

        return ["⚠️ 不支持的文件操作。"]

    def _resolve_project_by_id(self, project_id: str, chat_key: str = "") -> dict[str, Any] | None:
        pid = str(project_id or "").strip()
        if not pid:
            return None
        if pid == "outside-of-project":
            return {
                "project_id": "outside-of-project",
                "project_name": UNASSIGNED_PROJECT_NAME,
                "workspace_path": "",
            }
        projects = load_antigravity_projects()
        if pid in projects:
            pinfo = projects[pid] or {}
            return {
                "project_id": pid,
                "project_name": str(pinfo.get("name") or pid),
                "workspace_path": str(pinfo.get("primary_path") or ""),
            }
        for row in load_last_projects(chat_key=chat_key):
            if str(row.get("project_id") or "").strip() == pid:
                return {
                    "project_id": pid,
                    "project_name": str(row.get("project_name") or pid),
                    "workspace_path": str(row.get("workspace_path") or ""),
                }
        for row in self._collect_all_projects(include_unassigned=True):
            if str(row.get("project_id") or "").strip() == pid:
                return {
                    "project_id": pid,
                    "project_name": str(row.get("project_name") or pid),
                    "workspace_path": str(row.get("workspace_path") or ""),
                }
        return None

    def register_waiting_choice_snapshot(
        self,
        card_task_id: str,
        *,
        conv_id: str,
        question: str,
        options: list[str],
        multi_select: bool = False,
        chat_key: str = "",
        bot_id: str = "",
        chat_id: str = "",
        waiting_sig: str = "",
        step_index: int = -1,
        choice_kind: str = "",
        question_fingerprint: str = "",
    ) -> None:
        """Cache verbatim options + fingerprint for a WaitingReminder choice card so taps validate live state."""
        tid = str(card_task_id or "").strip()
        cid = str(conv_id or "").strip()
        sid = cid[:8].lower()
        clean_opts = [str(o or "").strip()[:160] for o in (options or []) if str(o or "").strip()][:10]
        if not sid or not clean_opts:
            return
        now = time.time()
        key_id = tid or f"wait:{sid}:{int(now * 1000)}"
        try:
            norm_step = int(step_index) if not isinstance(step_index, bool) else -1
        except (TypeError, ValueError):
            norm_step = -1
        norm_kind = str(choice_kind or "").strip().lower()
        norm_wsig = str(waiting_sig or "").strip()
        fp = str(question_fingerprint or "").strip() or compute_waiting_choice_fingerprint(
            norm_kind,
            norm_step,
            str(question or "").strip(),
            clean_opts,
            multi_select=bool(multi_select),
        )
        with self._state_lock:
            snaps = getattr(self, "_waiting_choice_snapshots", None)
            if not isinstance(snaps, dict):
                snaps = {}
                self._waiting_choice_snapshots = snaps
            for old_k, rec in list(snaps.items()):
                if (now - float(rec.get("created_at") or 0.0)) > 3600.0:
                    snaps.pop(old_k, None)
                    continue
                if (
                    old_k != key_id
                    and str(rec.get("status") or "pending").strip().lower() == "pending"
                    and str(rec.get("conv_id") or "").strip().lower() == cid.lower()
                ):
                    rec_fp = str(rec.get("question_fingerprint") or "").strip()
                    rec_wsig = str(rec.get("waiting_sig") or "").strip()
                    rec_step = int(rec.get("step_index") if rec.get("step_index") is not None else -1)
                    if (
                        (rec_fp and rec_fp != fp)
                        or (norm_wsig and rec_wsig and rec_wsig != norm_wsig)
                        or (norm_step >= 0 and rec_step >= 0 and rec_step != norm_step)
                    ):
                        rec["status"] = "superseded"
            while len(snaps) >= 64:
                oldest_k = min(snaps.keys(), key=lambda k: float(snaps[k].get("created_at") or 0.0))
                snaps.pop(oldest_k, None)
            snaps[key_id] = {
                "task_id": tid,
                "conv_id": cid,
                "sid": sid,
                "question": str(question or "").strip()[:200],
                "options": clean_opts,
                "multi_select": bool(multi_select),
                "chat_key": str(chat_key or "").strip(),
                "bot_id": str(bot_id or "").strip(),
                "chat_id": str(chat_id or "").strip(),
                "waiting_sig": norm_wsig,
                "step_index": norm_step,
                "choice_kind": norm_kind,
                "question_fingerprint": fp,
                "status": "pending",
                "created_at": now,
            }

    def mark_waiting_choices_desktop_answered(self, conv_id: str) -> int:
        """Mark all pending waiting-choice snapshots for `conv_id` as already answered on desktop."""
        cid_low = str(conv_id or "").strip().lower()
        if not cid_low:
            return 0
        marked = 0
        with self._state_lock:
            snaps = getattr(self, "_waiting_choice_snapshots", None)
            if not isinstance(snaps, dict):
                return 0
            for rec in snaps.values():
                if not isinstance(rec, dict):
                    continue
                if str(rec.get("status") or "pending").strip().lower() not in ("pending", "uncertain"):
                    continue
                rcid = str(rec.get("conv_id") or "").strip().lower()
                if rcid and (rcid == cid_low or (len(cid_low) >= 6 and rcid.startswith(cid_low))):
                    rec["status"] = "desktop_answered"
                    marked += 1
        return marked

    def _find_waiting_choice_snapshot(
        self,
        sid: str,
        *,
        task_id: str = "",
        chat_key: str = "",
        bot_id: str = "",
    ) -> dict[str, Any] | None:
        sid_low = str(sid or "").strip().lower()
        tid = str(task_id or "").strip()
        if not tid:
            return None
        ck = str(chat_key or "").strip()
        bid = str(bot_id or "").strip()
        now = time.time()

        def _scope_ok(rec: dict[str, Any]) -> bool:
            if (now - float(rec.get("created_at") or 0.0)) > 3600.0:
                return False
            rbid = str(rec.get("bot_id") or "").strip()
            if (rbid or bid) and rbid.lower() != bid.lower():
                return False
            rck = str(rec.get("chat_key") or "").strip()
            if rck:
                if not ck or rck != ck:
                    return False
            if sid_low:
                rcid = str(rec.get("conv_id") or "").strip().lower()
                rsid = str(rec.get("sid") or "").strip().lower()
                if not (rcid.startswith(sid_low) or rsid == sid_low):
                    return False
            return True

        with self._state_lock:
            snaps = getattr(self, "_waiting_choice_snapshots", None)
            if not isinstance(snaps, dict):
                return None
            rec = snaps.get(tid)
            if not isinstance(rec, dict):
                return None
            if not _scope_ok(rec):
                return None
            return dict(rec)

    def _verify_waiting_choice_live_state(self, snap: dict[str, Any]) -> tuple[str, str]:
        """Verify live LS/transcript state before committing a mobile waiting-choice tap."""
        full_cid = str(snap.get("conv_id") or "").strip()
        tid = str(snap.get("task_id") or "").strip()
        if not full_cid:
            return ("invalidated", "这道题已失效，请查看当前问题")

        def _set_snap_status(new_status: str) -> None:
            if not tid:
                return
            with self._state_lock:
                snaps = getattr(self, "_waiting_choice_snapshots", None)
                if isinstance(snaps, dict) and isinstance(snaps.get(tid), dict):
                    snaps[tid]["status"] = new_status

        try:
            meta = fetch_conversation_meta(full_cid) or {}
        except Exception:
            meta = {}
        try:
            live_choice = extract_pending_waiting_choice(full_cid)
        except Exception:
            live_choice = None

        run_state = str((meta if isinstance(meta, dict) else {}).get("run_state") or "").strip()
        snap_fp = str(snap.get("question_fingerprint") or "").strip()
        try:
            snap_step = int(snap.get("step_index") if snap.get("step_index") is not None else -1)
        except (TypeError, ValueError):
            snap_step = -1

        if isinstance(live_choice, dict):
            questions = live_choice.get("questions") if isinstance(live_choice.get("questions"), list) else []
            q0 = questions[0] if (questions and isinstance(questions[0], dict)) else {}
            live_opts = [str(o or "").strip() for o in (q0.get("options") or []) if str(o or "").strip()]
            try:
                live_step = int(live_choice.get("step_index") if live_choice.get("step_index") is not None else -1)
            except (TypeError, ValueError):
                live_step = -1
            live_fp = compute_waiting_choice_fingerprint(
                str(live_choice.get("kind") or ""),
                live_step,
                str(q0.get("question") or ""),
                live_opts,
                multi_select=bool(q0.get("multi_select", False)),
            )
            if snap_fp and live_fp != snap_fp:
                _set_snap_status("superseded")
                return ("invalidated", "这道题已失效，请查看当前问题")
            if run_state and run_state != "RUN_STATE_WAITING_FOR_USER":
                _set_snap_status("desktop_answered")
                return ("desktop_answered", "这道题已在电脑处理，未重复提交")
            return ("ok", "")

        # live_choice is None
        if run_state and run_state != "RUN_STATE_WAITING_FOR_USER":
            _set_snap_status("desktop_answered")
            return ("desktop_answered", "这道题已在电脑处理，未重复提交")

        tpath = resolve_transcript_path_for_conv(full_cid)
        if tpath is not None:
            try:
                if tpath.is_file():
                    raw_tail = tpath.read_text(encoding="utf-8", errors="replace")[-16384:]
                    saw_user_after = False
                    for ln in reversed(raw_tail.splitlines()[-30:]):
                        ln = ln.strip()
                        if not ln.startswith("{"):
                            continue
                        try:
                            obj = json.loads(ln)
                        except Exception:
                            continue
                        if not isinstance(obj, dict):
                            continue
                        stype = str(obj.get("type") or obj.get("stepType") or "").upper()
                        sidx = obj.get("stepIndex")
                        try:
                            sidx_i = int(sidx) if sidx is not None else -1
                        except (TypeError, ValueError):
                            sidx_i = -1
                        if "USER_INPUT" in stype:
                            if snap_step < 0 or sidx_i < 0 or sidx_i > snap_step:
                                saw_user_after = True
                            break
                        if "PLANNER_RESPONSE" in stype:
                            break
                    if saw_user_after:
                        _set_snap_status("desktop_answered")
                        return ("desktop_answered", "这道题已在电脑处理，未重复提交")
                    _set_snap_status("superseded")
                    return ("invalidated", "这道题已失效，请查看当前问题")
            except OSError:
                pass

        # Fail closed when live choice, desktop run_state, AND transcript are all unavailable!
        if not run_state:
            return ("unreachable", "暂时连不上电脑，点击重新核对")
        return ("ok", "")

    def finalize_waiting_choice_submission(
        self,
        task_id: str,
        outcome: str,
        *,
        reason: str = "",
    ) -> dict[str, Any]:
        """Finalize a `submitting` waiting-choice snapshot after desktop dispatch confirms/fails/uncertain."""
        tid = str(task_id or "").strip()
        out_low = str(outcome or "").strip().lower()
        if not tid or out_low not in ("confirmed", "failed", "uncertain"):
            return {"ok": False, "status": "", "chosen_label": ""}
        with self._state_lock:
            snaps = getattr(self, "_waiting_choice_snapshots", None)
            rec = snaps.get(tid) if isinstance(snaps, dict) else None
            if not isinstance(rec, dict):
                return {"ok": False, "status": "", "chosen_label": ""}
            chosen_lbl = str(rec.get("chosen_label") or "").strip()
            if out_low == "confirmed":
                rec["status"] = "submitted_mobile"
                rec.pop("submitting_at", None)
                if reason:
                    rec["finalize_reason"] = str(reason)
                return {"ok": True, "status": "submitted_mobile", "chosen_label": chosen_lbl}
            if out_low == "failed":
                rec["status"] = "pending"
                rec.pop("submitting_at", None)
                if reason:
                    rec["finalize_reason"] = str(reason)
                return {"ok": True, "status": "pending", "chosen_label": chosen_lbl}
            rec["status"] = "uncertain"
            rec.pop("submitting_at", None)
            if reason:
                rec["finalize_reason"] = str(reason)
            return {"ok": True, "status": "uncertain", "chosen_label": chosen_lbl}

    def resolve_waiting_choice_indices(
        self,
        sid: str,
        indices: list[int],
        *,
        task_id: str = "",
        chat_key: str = "",
        bot_id: str = "",
    ) -> tuple[str, str]:
        """Fail-closed resolution of waiting-choice taps into verbatim prompt command + toast."""
        raw_sid = str(sid or "").strip()
        if not raw_sid or not re.fullmatch(r"[0-9a-fA-F]{6,16}", raw_sid):
            return ("", "操作参数无效")
        sid_low = raw_sid.lower()
        valid_indices: list[int] = []
        seen_idx: set[int] = set()
        for raw_i in indices or []:
            if isinstance(raw_i, bool) or not isinstance(raw_i, int):
                continue
            if 1 <= raw_i <= 10 and raw_i not in seen_idx:
                seen_idx.add(raw_i)
                valid_indices.append(raw_i)
        if not valid_indices:
            return ("", "请至少选择一个有效选项")

        tid = str(task_id or "").strip()
        snap = self._find_waiting_choice_snapshot(
            sid_low,
            task_id=tid,
            chat_key=chat_key,
            bot_id=bot_id,
        )
        if snap is None:
            return ("", "这道题已失效，请查看当前问题")

        cur_status = str(snap.get("status") or "pending").strip().lower()
        if cur_status == "submitted_mobile":
            return ("", "该选择已提交")
        if cur_status == "submitting":
            return ("", "提交中，请稍候")
        if cur_status == "desktop_answered":
            return ("", "这道题已在电脑处理，未重复提交")
        if cur_status == "dismissed_pc":
            return ("", "已转回电脑端选择")
        if cur_status == "uncertain":
            live_st_u, live_rsn_u = self._verify_waiting_choice_live_state(snap)
            if live_st_u in ("desktop_answered", "invalidated"):
                return ("", live_rsn_u or "这道题已失效，请查看当前问题")
            if live_st_u == "unreachable":
                return ("", live_rsn_u or "暂时连不上电脑，点击重新核对")
            return ("", "上次提交状态待核对，请先发「列表」或到电脑确认，避免重复提交")
        if cur_status != "pending":
            return ("", "这道题已失效，请查看当前问题")

        opts = list(snap.get("options") or [])
        if (not snap.get("multi_select")) and len(valid_indices) > 1:
            return ("", "该选择为单选题，请只选择 1 项")
        if not all(1 <= i <= len(opts) for i in valid_indices):
            return ("", "这道题已失效，请查看当前问题")

        live_status, live_reason = self._verify_waiting_choice_live_state(snap)
        if live_status == "unreachable":
            return ("", live_reason or "暂时连不上电脑，点击重新核对")
        if live_status != "ok":
            return ("", live_reason or "这道题已失效，请查看当前问题")

        if len(valid_indices) == 1:
            i_only = valid_indices[0]
            chosen_label = clamp_text(opts[i_only - 1], 12)
        else:
            chosen_label = f"{len(valid_indices)} 项"

        # Atomically claim snapshot as `submitting` (NOT `submitted_mobile`) until desktop confirms!
        with self._state_lock:
            snaps = getattr(self, "_waiting_choice_snapshots", None)
            live_rec = snaps.get(tid) if isinstance(snaps, dict) else None
            if not isinstance(live_rec, dict):
                return ("", "这道题已失效，请查看当前问题")
            live_st_now = str(live_rec.get("status") or "pending").strip().lower()
            if live_st_now == "submitted_mobile":
                return ("", "该选择已提交")
            if live_st_now == "submitting":
                return ("", "提交中，请稍候")
            if live_st_now == "desktop_answered":
                return ("", "这道题已在电脑处理，未重复提交")
            if live_st_now == "uncertain":
                return ("", "上次提交状态待核对，请先发「列表」或到电脑确认，避免重复提交")
            if live_st_now != "pending":
                return ("", "这道题已失效，请查看当前问题")
            live_rec["status"] = "submitting"
            live_rec["submitting_at"] = time.time()
            live_rec["chosen_label"] = chosen_label

        q_raw = str(snap.get("question") or "").strip()
        q_short = clamp_text(" ".join(q_raw.splitlines()), 80) if q_raw else ""
        q_ctx = f"针对刚才等待选择的问题「{q_short}」，" if q_short else ""
        if len(valid_indices) == 1:
            i = valid_indices[0]
            chosen = opts[i - 1]
            return (
                f"#{sid_low} {q_ctx}我选择：{i}. {chosen}。请直接按此选择继续执行。",
                "📥 提交中，等待电脑确认...",
            )
        chosen_joined = "；".join(f"{i}. {opts[i - 1]}" for i in valid_indices)
        return (
            f"#{sid_low} {q_ctx}我多选以下项：{chosen_joined}。请直接按这些选择继续执行。",
            "📥 提交中，等待电脑确认...",
        )

    def resolve_card_action_command(
        self,
        action: str,
        arg: str,
        chat_key: str = "",
        task_id: str = "",
        sender_userid: str = "",
        *,
        bot_id: str = "",
    ) -> tuple[str, str]:
        """Map a decoded WeCom template_card `(action, arg)` to `(command_text, replace_text)`.

        Validates underlying pending state for stateful/one-shot cards so expired or superseded
        card clicks never trigger unintended file sends, bogus AI tasks, or CLI cancellation.
        """
        key = (chat_key or "").strip()
        uid = (sender_userid or "").strip()
        act = str(action or "").strip().lower()
        val = str(arg or "").strip()
        val_low = val.lower()
        tid_check = str(task_id or "").strip()
        now = time.time()

        def _resolve_card_history_more(raw_arg_hm: str) -> tuple[str, str]:
            sid_part = str(raw_arg_hm or "").partition(":")[0].strip()
            if sid_part and not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", sid_part):
                return ("", "会话参数无效")
            base_k_hm = self._base_chat_key(key)
            ukey_hm = self._user_state_key(key, uid)
            with self._pages_lock:
                for old_tid, old_rec in list(self._earlier_pages_by_card.items()):
                    if not isinstance(old_rec, dict) or (now - float(old_rec.get("created_at") or 0.0)) > 1800.0:
                        self._earlier_pages_by_card.pop(old_tid, None)
                card_rec = dict(self._earlier_pages_by_card[tid_check]) if (tid_check and tid_check in self._earlier_pages_by_card) else None
            if isinstance(card_rec, dict):
                rec_ck = self._base_chat_key(str(card_rec.get("chat_key") or ""))
                ck_ok = (not rec_ck) or (not base_k_hm) or (rec_ck == base_k_hm)
                rec_owner = str(card_rec.get("owner_userid") or "").strip()
                if uid and rec_owner and rec_owner.lower() != uid.lower() and ukey_hm != base_k_hm:
                    return ("", "仅发起人可操作")
                rec_cid = str(card_rec.get("conv_id") or "").strip()
                sid_ok = (not sid_part) or (not rec_cid) or rec_cid.lower().startswith(sid_part.lower())
                if ck_ok and sid_ok:
                    eff_sid = sid_part or rec_cid[:8].lower()
                    return (f"/history_more {tid_check} {eff_sid}".strip(), "已点：看更早")
            if sid_part:
                return (f"/history_more _ {sid_part}", "分页已过期，正在刷新原对话")
            return ("", "分页已过期，请重新查看对话")

        if act == "cmd":
            if val_low == "more" and tid_check:
                with self._pages_lock:
                    has_card_pg = tid_check in self._earlier_pages_by_card
                if has_card_pg:
                    return _resolve_card_history_more("")
            cmd_map = {
                "task": ("提任务", "已点：提任务"),
                "projects": ("项目", "已点：查看项目"),
                "list": ("列表", "已点：最近对话"),
                "running": ("进行中任务", "已点：进行中任务"),
                "status": ("状态", "已点：当前状态"),
                "help": ("用法", "已点：使用说明"),
                "more": ("看更早", "已点：看更早"),
                "files": ("文件", "已点：关联文件"),
                "pick_files": ("/pick_files", "已点：选相关文件"),
                "proj_files": ("/proj_files", "已点：项目目录"),
                "send_files": ("/send_files", "已点：挑文件发我"),
                "proj_send_files": ("/proj_send_files", "已点：发项目文件"),
                "dashboard": ("看板", "已点：活跃看板"),
                "settings": ("设置", "已点：设置中心"),
                "task_form": ("任务表单", "已点：任务表单"),
                "vfiles": ("多选文件", "已点：多选文件"),
                "pending": ("待我处理", "已点：待我处理"),
                "bgtasks": ("后台任务", "已点：后台任务"),
                "quota": ("额度剩余", "已点：额度剩余"),
                "switch_menu": ("切换对话", "已点：切换对话"),
            }
            return cmd_map.get(val_low, ("", ""))

        if act == "pend_open" and val:
            raw_arg = str(arg or "")
            if not raw_arg.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_arg) or len(val) > 80:
                return ("", "操作参数无效")
            return (f"/pend_open {val}", "已点：打开待办")

        if act == "push_act" and val:
            raw_arg = str(arg or "")
            if not raw_arg.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_arg):
                return ("", "操作参数无效")
            p_verb, p_sep, p_sid = val.partition(":")
            p_verb_low = p_verb.lower()
            if p_sep and p_verb_low == "show_diff":
                if re.fullmatch(r"[0-9a-fA-F]{6,16}", p_sid):
                    sid_low = p_sid.lower()
                    return (
                        f"#{sid_low} 请简要总结本次代码改动的文件清单与核心变更点",
                        "📥 已收到，正在提交...",
                    )
                return ("", "操作参数无效")
            cmd_pa, lbl_pa = resolve_push_action_command(val)
            if not cmd_pa:
                return ("", lbl_pa)
            if p_verb_low == "newfiles":
                return (cmd_pa, lbl_pa)
            return (cmd_pa, "📥 已收到，正在提交...")

        if act == "wait_pick" and val:
            raw_arg = str(arg or "")
            if not raw_arg.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_arg):
                return ("", "操作参数无效")
            w_sid, w_sep, w_idx = val.partition(":")
            if (w_sep and w_idx.strip().lower() == "pc") or val_low == "pc":
                if tid_check:
                    with self._state_lock:
                        snaps = getattr(self, "_waiting_choice_snapshots", None)
                        rec_pc = snaps.get(tid_check) if isinstance(snaps, dict) else None
                        if isinstance(rec_pc, dict):
                            rbid = str(rec_pc.get("bot_id") or "").strip()
                            rck = str(rec_pc.get("chat_key") or "").strip()
                            bid_ok = (not rbid and not bot_id) or (rbid.lower() == str(bot_id or "").strip().lower())
                            ck_ok = (not rck) or (rck == key)
                            if bid_ok and ck_ok and str(rec_pc.get("status") or "pending").lower() == "pending":
                                rec_pc["status"] = "dismissed_pc"
                return ("", "已转回电脑端选择")
            if not w_sep or not w_idx.isdigit():
                return ("", "操作参数无效")
            return self.resolve_waiting_choice_indices(
                w_sid,
                [int(w_idx)],
                task_id=tid_check,
                chat_key=key,
                bot_id=bot_id,
            )

        if act == "route":
            with self._state_lock:
                _rk, pr, err_r = self._find_group_pending_entry_unlocked(
                    self._pending_route_confirm,
                    key,
                    uid,
                    task_id=tid_check,
                    ttl_sec=ROUTE_CONFIRM_TTL_SEC,
                    now=now,
                )
            if err_r:
                return ("", err_r if err_r != "该卡片已过期" else "该确认卡片已过期")
            if not isinstance(pr, dict):
                return ("", "该确认已过期")
            pr_owner = str(pr.get("owner_userid") or "").strip()
            if uid and pr_owner and pr_owner.lower() != uid.lower():
                return ("", "仅发起人可操作")
            pr_tid = str(pr.get("card_task_id") or "").strip()
            if tid_check and pr_tid and tid_check != pr_tid:
                return ("", "该确认卡片已过期")
            if val in ("1", "2", "3", "4"):
                cands = pr.get("candidates") or []
                if 1 <= int(val) <= len(cands):
                    return (val, f"已选：候选 {val}")
                return ("", "该候选已失效")
            if val_low == "new":
                return ("新开", "已选：新开对话")
            if val_low == "cancel":
                return ("取消", "已取消发送")
            return ("", "")

        if act == "ptask":
            with self._state_lock:
                _pk, pt, err_p = self._find_group_pending_entry_unlocked(
                    self._pending_project_task,
                    key,
                    uid,
                    task_id=tid_check,
                    ttl_sec=PROJECT_TASK_TTL_SEC,
                    now=now,
                )
            if err_p:
                return ("", err_p if err_p != "该卡片已过期" else "该选择卡片已过期")
            if not isinstance(pt, dict):
                return ("", "该选择已过期")
            pt_owner = str(pt.get("owner_userid") or "").strip()
            if uid and pt_owner and pt_owner.lower() != uid.lower():
                return ("", "仅发起人可操作")
            pt_tid = str(pt.get("card_task_id") or "").strip()
            if tid_check and pt_tid and tid_check != pt_tid:
                return ("", "该选择卡片已过期")
            stage = str(pt.get("stage") or "")
            if val_low == "cancel":
                if stage in ("pick_project", "await_prompt"):
                    return ("取消", "已取消提任务")
                return ("", "该选择已过期")
            if stage != "pick_project":
                return ("", "该选择已过期")
            if val.isdigit():
                projs = pt.get("projects") or []
                idx_num = int(val)
                if 1 <= idx_num <= len(projs):
                    return (val, f"已选：项目 {val}")
                return ("", "该项目编号已失效")
            return ("", "")

        if act == "proj":
            if val.isdigit():
                last_projs = load_last_projects(chat_key=key)
                idx_num = int(val)
                if 1 <= idx_num <= len(last_projs):
                    return (f"项目 {val}", f"已选：项目 {val}")
                return ("", "项目列表已刷新")
            return ("", "")

        if act == "proj_id" and val:
            resolved_p = self._resolve_project_by_id(val, chat_key=key)
            if resolved_p:
                pname = clamp_text(str(resolved_p.get("project_name") or val), 10)
                return (f"项目 id:{val}", f"已选：{pname}")
            return ("", "该项目已不存在")

        if act == "ptask_proj" and val:
            resolved_p = self._resolve_project_by_id(val, chat_key=key)
            if resolved_p:
                pname = clamp_text(str(resolved_p.get("project_name") or val), 10)
                return (f"/proj_task {val}", f"新开：{pname}")
            return ("", "该项目已不存在")

        if act == "file":
            idx_part, _sep, sid_part = val.partition(":")
            idx_part = idx_part.strip()
            sid_part = sid_part.strip()
            if idx_part in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
                if tid_check:
                    snap_state, snap_rec = load_file_card_snapshot(
                        tid_check,
                        chat_key=key,
                        sender_userid=uid,
                        max_age_sec=FILE_LIST_TTL_SEC,
                    )
                    if snap_state == "owner_mismatch":
                        return ("", "仅发起人可操作")
                    if snap_state == "ok" and isinstance(snap_rec, dict):
                        rec_cid = str(snap_rec.get("conv_id") or "").strip()
                        snap_items = snap_rec.get("items_by_idx")
                        if not isinstance(snap_items, dict):
                            snap_items = snap_rec.get("items") if isinstance(snap_rec.get("items"), dict) else {}
                        sid_ok = (not sid_part) or (not rec_cid) or (rec_cid[:8].lower() == sid_part.lower())
                        if sid_ok and idx_part in snap_items:
                            cmd_s = (
                                f"#{sid_part} /card_file_send {tid_check} {idx_part}"
                                if sid_part
                                else f"/card_file_send {tid_check} {idx_part}"
                            )
                            return (cmd_s, f"已点：发文件 {idx_part}")
                        return ("", "列表已更新，未发送文件")
                    if snap_state in ("expired", "mismatch") or (
                        snap_state == "missing"
                        and tid_check.startswith(("agy_files_", "agy_fnext_", "agy_vfiles_"))
                    ):
                        return ("", "列表已更新，未发送文件")
                if sid_part:
                    return (f"#{sid_part} 发文件 {idx_part}", f"已点：发文件 {idx_part}")
                return (f"发文件 {idx_part}", f"已点：发文件 {idx_part}")
            return ("", "")

        if act == "fconfirm":
            dec_tok, _, req_tok = val.partition(":")
            dec_low = dec_tok.strip().lower()
            req_id = req_tok.strip()
            ukey_fc = self._user_state_key(key, uid)
            with self._state_lock:
                self._prune_expired_file_confirms_unlocked(now)
                pf: dict[str, Any] | None = None
                if req_id:
                    cand_pf = self._pending_file_confirm_by_id.get(req_id)
                    if isinstance(cand_pf, dict) and str(cand_pf.get("chat_key") or "").strip() == key:
                        pf = cand_pf
                else:
                    # Legacy card without req_id: resolve strictly for this user in group chats
                    act_list = self._active_file_confirms_for_chat_unlocked(key, now)
                    own_list = [
                        x
                        for x in act_list
                        if (not uid)
                        or (not str(x.get("owner_userid") or "").strip())
                        or str(x.get("owner_userid") or "").strip().lower() == uid.lower()
                    ]
                    if not own_list and act_list:
                        return ("", "仅发起人可操作")
                    if len(own_list) == 1:
                        pf = own_list[0]
                        req_id = str(pf.get("req_id") or "")
                    elif len(own_list) > 1:
                        return ("", "存在多个待确认文件，请点击新卡片确认")
                    else:
                        pf = self._pending_file_confirm.get(ukey_fc)
                        if pf is None and ukey_fc == key:
                            pf = self._pending_file_confirm.get(key)
            if not isinstance(pf, dict):
                return ("", "附件确认已过期")
            pf_owner = str(pf.get("owner_userid") or "").strip()
            if uid and pf_owner and pf_owner.lower() != uid.lower():
                return ("", "仅发起人可操作")
            if dec_low == "yes":
                return (f"/fconfirm_yes {req_id}".strip() if req_id else "确认发送", "📥 已收到，准备发文件...")
            if dec_low == "no":
                return (f"/fconfirm_no {req_id}".strip() if req_id else "取消发送", "已取消发送")
            return ("", "")

        if act == "retry":
            mode_tok, _sep, req_tok = val.partition(":")
            mode_low = mode_tok.strip().lower()
            req_id = req_tok.strip()
            if mode_low not in ("desktop", "cli"):
                return ("", "")
            eff_bid = self._effective_owner_bot_id(bot_id, chat_key=key)
            tid_in = str(task_id or "").strip()
            with self._state_lock:
                self._prune_expired_manual_retries_unlocked(now)
                pmr: dict[str, Any] | None = None
                if req_id:
                    cand = self._pending_manual_retry_by_id.get(req_id)
                    if isinstance(cand, dict):
                        cand_ck = str(cand.get("chat_key") or "").strip()
                        cand_bid = str(cand.get("bot_id") or "").strip()
                        cand_tid = str(cand.get("card_task_id") or "").strip()
                        tid_ok = (not tid_in) or (not cand_tid) or (tid_in == cand_tid)
                        if cand_ck == key and cand_bid == eff_bid and tid_ok:
                            pmr = cand
                else:
                    if tid_in:
                        for cand in self._pending_manual_retry_by_id.values():
                            if (
                                str(cand.get("card_task_id") or "").strip() == tid_in
                                and str(cand.get("chat_key") or "").strip() == key
                                and str(cand.get("bot_id") or "").strip() == eff_bid
                            ):
                                pmr = cand
                                req_id = str(cand.get("req_id") or "").strip()
                                break
                    if pmr is None and not tid_in:
                        act_retries = self._active_manual_retries_for_chat_unlocked(key, bot_id=eff_bid, now=now)
                        if len(act_retries) == 1:
                            pmr = act_retries[0]
                            req_id = str(pmr.get("req_id") or "").strip()
                        elif len(act_retries) > 1:
                            return ("", "存在多个待重试任务，请点击新卡片")
                        else:
                            legacy = self._pending_manual_retry.get(key)
                            if isinstance(legacy, dict) and (
                                not legacy.get("bot_id") or str(legacy.get("bot_id")).strip() == eff_bid
                            ):
                                pmr = legacy
            if not isinstance(pmr, dict):
                return ("", "重试请求已失效" if (req_id or tid_in) else "重试请求已过期")
            pmr_owner = str(pmr.get("owner_userid") or "").strip()
            if uid and pmr_owner and pmr_owner.lower() != uid.lower():
                return ("", "仅发起人可操作")
            if mode_low == "desktop":
                return (f"/retry_desktop {req_id}".strip() if req_id else "强制重试", "📥 已收到，正在重试...")
            return (f"/retry_cli {req_id}".strip() if req_id else "改用CLI重试", "📥 已收到，正在提交...")

        if act == "unread":
            if val_low.startswith("all:"):
                snap_tok = val.split(":", 1)[1].strip()
                cmd_rep = f"/replay_unread_snap {snap_tok or '_'} {tid_check}".strip()
                return (cmd_rep, "📥 已收到，正在补发...")
            if val_low == "all":
                has_tid_snap = False
                if tid_check:
                    with self._state_lock:
                        has_tid_snap = any(
                            isinstance(v_s, dict) and str(v_s.get("task_id") or "").strip() == tid_check
                            for v_s in self._unread_snapshots.values()
                        )
                if has_tid_snap:
                    return (f"/replay_unread_snap _ {tid_check}", "📥 已收到，正在补发...")
                return ("补发全部", "已点：补发全部")
            if val_low.startswith("resend_unsent:"):
                uid_item = val.split(":", 1)[1].strip()
                if not uid_item:
                    return ("", "操作参数无效")
                return (f"/unread_resend_unsent {uid_item}", "📥 已收到，正在补发...")
            if val_low.startswith("resend_all:"):
                uid_item = val.split(":", 1)[1].strip()
                if not uid_item:
                    return ("", "操作参数无效")
                return (f"/unread_resend_all {uid_item}", "📥 已收到，正在重发...")
            if val_low.startswith("verify:"):
                uid_item = val.split(":", 1)[1].strip()
                if not uid_item:
                    return ("", "操作参数无效")
                return (f"/unread_verify {uid_item}", "🔍 正在核对送达...")
            if val_low.startswith("ack:"):
                uid_item = val.split(":", 1)[1].strip()
                if not uid_item:
                    return ("", "操作参数无效")
                return (f"/unread_ack {uid_item}", "✅ 已确认收到")
            if val_low.startswith("clear:"):
                snap_tok = val.split(":", 1)[1].strip()
                cmd_clr = f"/clear_unread_snap {snap_tok or '_'} {tid_check}".strip()
                return (cmd_clr, "📥 已收到，正在清理...")
            if val_low == "clear":
                if tid_check:
                    return (f"/clear_unread_snap _ {tid_check}", "📥 已收到，正在清理...")
                return ("清空未读", "已清空未读")
            return ("", "")

        if act == "media":
            mkey = self._media_state_key(key, uid)
            base_k = self._base_chat_key(key)
            group_prefix = f"{base_k}::u:" if base_k else ""

            def _is_other_group_owner(store: dict[str, dict[str, Any]]) -> bool:
                if not uid:
                    return False
                with self._state_lock:
                    for sk, s_ent in store.items():
                        if not isinstance(s_ent, dict):
                            continue
                        if sk != base_k and not (group_prefix and sk.startswith(group_prefix)):
                            continue
                        if (now - float(s_ent.get("created_at") or 0.0)) > INBOUND_MEDIA_TTL_SEC:
                            continue
                        s_owner = str(s_ent.get("owner_userid") or "").strip()
                        if not s_owner or s_owner.lower() == uid.lower():
                            continue
                        s_tid = str(s_ent.get("card_task_id") or "").strip()
                        if tid_check:
                            if s_tid and s_tid == tid_check:
                                return True
                        elif sk != mkey:
                            return True
                return False

            def _staged_card_matches() -> tuple[bool, str]:
                if _is_other_group_owner(self._pending_inbound_media):
                    return (False, "仅发起人可操作")
                if not self._has_active_staged_inbound_media(base_k, sender_userid=uid):
                    return (False, "附件暂存已过期")
                with self._state_lock:
                    cur_m = self._pending_inbound_media.get(mkey)
                    if isinstance(cur_m, dict):
                        m_owner = str(cur_m.get("owner_userid") or "").strip()
                        if uid and m_owner and m_owner.lower() != uid.lower():
                            return (False, "仅发起人可操作")
                        if tid_check:
                            m_tid = str(cur_m.get("card_task_id") or "").strip()
                            if m_tid and tid_check != m_tid:
                                return (False, "附件暂存已过期")
                return (True, "")

            def _saved_card_matches() -> tuple[bool, str]:
                if _is_other_group_owner(self._recent_saved_media):
                    return (False, "仅发起人可操作")
                if not self._has_active_recent_saved_media(base_k, sender_userid=uid):
                    return (False, "附件记录已过期")
                with self._state_lock:
                    cur_s = self._recent_saved_media.get(mkey)
                    if isinstance(cur_s, dict):
                        s_owner = str(cur_s.get("owner_userid") or "").strip()
                        if uid and s_owner and s_owner.lower() != uid.lower():
                            return (False, "仅发起人可操作")
                        if tid_check:
                            s_tid = str(cur_s.get("card_task_id") or "").strip()
                            if s_tid and tid_check != s_tid:
                                return (False, "附件记录已过期")
                return (True, "")

            if val_low == "cancel":
                ok_m, err_m = _staged_card_matches()
                if not ok_m:
                    return ("", err_m)
                return ("取消暂存", "已取消暂存")
            if val_low == "save":
                ok_m, err_m = _staged_card_matches()
                if not ok_m:
                    return ("", err_m)
                return ("存到电脑", "已存到电脑")
            if val_low == "save_desktop":
                ok_m, err_m = _staged_card_matches()
                if not ok_m:
                    return ("", err_m)
                return ("存到桌面", "已存到桌面")
            if val_low == "analyze":
                ok_m, err_m = _staged_card_matches()
                if not ok_m:
                    return ("", err_m)
                qp = self._peek_staged_inbound_quoted_prefix(base_k, sender_userid=uid)
                base_cmd = "请读取并详细分析上述附件的内容，总结核心信息并给出处理建议"
                cmd = f"{qp} {base_cmd}" if qp else base_cmd
                return (cmd, "📥 已收到，正在提交...")
            if val_low == "newtask":
                ok_m, err_m = _staged_card_matches()
                if not ok_m:
                    return ("", err_m)
                return (
                    "提任务 请读取并详细分析上述附件的内容，总结核心信息并给出处理建议",
                    "已选：选项目新开",
                )
            if val_low == "analyze_saved":
                ok_s, err_s = _saved_card_matches()
                if not ok_s:
                    return ("", err_s)
                return ("/media_analyze_saved", "📥 已收到，正在提交...")
            if val_low == "newtask_saved":
                ok_s, err_s = _saved_card_matches()
                if not ok_s:
                    return ("", err_s)
                return ("/media_newtask_saved", "已选：选项目新开")
            if val_low == "mode_stage":
                return ("暂存模式", "已切回暂存")
            if val_low == "mode_save":
                return ("直存模式", "已开启直存")
            return ("", "")

        if act == "conv_more":
            return _resolve_card_history_more(val)
        if act == "conv_full" and val:
            return (f"#{val} 全文", "已点：展开全文")
        if act == "conv_detail" and val:
            return (f"#{val} 看内容", "已点：对话记录")
        if act == "conv_files" and val:
            return (f"#{val} 文件", "已点：关联文件")
        if act == "conv_fpick" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /pick_files", "已点：选相关文件")
        if act == "conv_pfiles" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /proj_files", "已点：项目目录")
        if act == "conv_fsend" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /send_files", "已点：相关文件")
        if act == "conv_pfiles_send" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /proj_send_files", "已点：发项目文件")
        if act == "conv_use" and val:
            return (f"/use {val}", "已切到此对话")
        if act == "conv_prog" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} 实时进度", "已点：查实时进度")
        if act == "conv_peek" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /peek_detail", "已点：查看详情")
        if act == "conv_bg" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /bg", "已转入后台")
        if act == "conv_fg" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "会话参数无效")
            return (f"#{val} /fg", "已取消后台")
        if act == "task_bg" and val:
            if val_low == "current":
                return ("/bg", "已转入后台")
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "任务参数无效")
            return (f"#{val} /bg", "已转入后台")
        if act == "task_stop" and val:
            if not re.fullmatch(r"[A-Za-z0-9_-]{3,48}", val):
                return ("", "任务参数无效")
            return (f"/task_stop {val}", "📥 已收到，正在停止...")
        if act == "task_detail" and val:
            if val_low == "current":
                return ("看内容", "已点：查看详情")
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", val):
                return ("", "任务参数无效")
            return (f"#{val} /peek_detail", "已点：查看详情")

        if act == "fbr_send":
            parts_fs = val.split(":")
            idx_tok_fs = parts_fs[0].strip().lower() if len(parts_fs) >= 1 else ""
            rev_tok_fs = parts_fs[1].strip() if len(parts_fs) >= 2 else "0"
            sid_tok_fs = parts_fs[2].strip() if len(parts_fs) >= 3 else ""
            if sid_tok_fs and not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", sid_tok_fs):
                return ("", "会话参数无效")
            if not rev_tok_fs.isdigit():
                return ("", "文件列表参数无效")
            if idx_tok_fs.startswith("v") and idx_tok_fs[1:].isdigit():
                v_num_str = idx_tok_fs[1:]
                base_k_fs = self._base_chat_key(key)
                with self._state_lock:
                    self._prune_file_picker_state_unlocked(now)
                    vsnap_fs = self._file_picker_vote_snapshots.get(tid_check) if tid_check else None
                    vsnap_copy = dict(vsnap_fs) if isinstance(vsnap_fs, dict) else None
                if not isinstance(vsnap_copy, dict) or not bool(vsnap_copy.get("direct_send")):
                    return ("", "文件列表已过期，请重新点「挑文件发我」")
                snap_chat_fs = self._base_chat_key(str(vsnap_copy.get("chat_key") or ""))
                if base_k_fs and snap_chat_fs and snap_chat_fs != base_k_fs:
                    return ("", "文件列表已过期，请重新点「挑文件发我」")
                v_owner = str(vsnap_copy.get("owner_userid") or "").strip()
                if uid and v_owner and v_owner.lower() != uid.lower():
                    return ("", "仅发起人可操作")
                v_items = vsnap_copy.get("items_by_idx") if isinstance(vsnap_copy.get("items_by_idx"), dict) else {}
                v_ent = v_items.get(v_num_str)
                if not isinstance(v_ent, dict):
                    return ("", "文件列表已变更，请刷新")
                ok_vid, _ = _verify_snapshot_file_identity(v_ent)
                if not ok_vid:
                    return ("", "该文件已变动，请刷新列表")
                fname_v = clamp_text(str(v_ent.get("name") or "文件"), 8)
                cmd_vs = (
                    f"#{sid_tok_fs} /fbr_send {tid_check} 0 {idx_tok_fs}"
                    if sid_tok_fs
                    else f"/fbr_send {tid_check} 0 {idx_tok_fs}"
                )
                return (cmd_vs, f"正在发：{fname_v}")

            if not idx_tok_fs.isdigit():
                return ("", "文件编号无效")
            f_idx_fs = int(idx_tok_fs)
            req_rev_fs = int(rev_tok_fs)
            with self._state_lock:
                _sk_fs, sess_fs, err_fs = self._find_file_picker_session_unlocked(
                    key,
                    sender_userid=uid,
                    task_id=tid_check,
                    now=now,
                )
                sess_fs_copy = dict(sess_fs) if isinstance(sess_fs, dict) else None
                if isinstance(sess_fs_copy, dict):
                    sess_fs_copy["entries"] = [dict(e) for e in (sess_fs.get("entries") or []) if isinstance(e, dict)]
            if err_fs:
                return ("", err_fs)
            if not isinstance(sess_fs_copy, dict):
                return ("", "文件列表已过期，请重新点「挑文件发我」")
            cur_rev_fs = int(sess_fs_copy.get("view_rev") or 1)
            if req_rev_fs > 0 and req_rev_fs != cur_rev_fs:
                return ("", "目录已切换，请点当前列表")
            ents_fs = sess_fs_copy["entries"]
            if not (1 <= f_idx_fs <= len(ents_fs)) or str(ents_fs[f_idx_fs - 1].get("kind") or "file").lower() == "dir":
                return ("", "文件列表已变更，请刷新")
            ent_fs = ents_fs[f_idx_fs - 1]
            ok_fid, _ = _verify_snapshot_file_identity(ent_fs)
            if not ok_fid:
                return ("", "该文件已变动，请刷新列表")
            fname_fs = clamp_text(str(ent_fs.get("name") or "文件"), 8)
            eff_tid_fs = tid_check or str(sess_fs_copy.get("card_task_id") or "").strip() or "active"
            cmd_fs = (
                f"#{sid_tok_fs} /fbr_send {eff_tid_fs} {cur_rev_fs} {f_idx_fs}"
                if sid_tok_fs
                else f"/fbr_send {eff_tid_fs} {cur_rev_fs} {f_idx_fs}"
            )
            return (cmd_fs, f"正在发：{fname_fs}")

        if act == "fbr_open":
            sub_tok, _, sid_tok = val.partition(":")
            sub_low = sub_tok.strip().lower()
            sid_clean = sid_tok.strip()
            if sid_clean and not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", sid_clean):
                return ("", "会话参数无效")
            # `resume_send` and `browse` can be invoked from post-send/sibling cards (`agy_fnext_*`),
            # so validate group-chat ownership without requiring their task_id to match `agy_fbr_*`.
            eff_tid_open = "" if sub_low in ("resume_send", "browse") else tid_check
            with self._state_lock:
                _sk, sess, err_o = self._find_file_picker_session_unlocked(
                    key,
                    sender_userid=uid,
                    task_id=eff_tid_open,
                    now=now,
                )
            if err_o:
                return ("", err_o)
            if sub_low == "browse":
                return (f"#{sid_clean} /pick_files" if sid_clean else "/pick_files", "打开文件浏览")
            if sub_low == "resume_send":
                return (
                    f"#{sid_clean} /fbr_resume_send" if sid_clean else "/fbr_resume_send",
                    "继续挑文件",
                )
            if not isinstance(sess, dict):
                return ("", "文件列表已过期，请重新点「挑文件发我」")
            if sub_low == "vote":
                return (f"#{sid_clean} /fpick_vote" if sid_clean else "/fpick_vote", "已开：多选勾选卡")
            if sub_low == "vsend":
                return (f"#{sid_clean} /fsend_vote" if sid_clean else "/fsend_vote", "已开：多选发我")
            if sub_low == "send":
                if not sess.get("selected_files"):
                    return ("", "请先勾选至少 1 个文件")
                return (f"#{sid_clean} /fsel_send" if sid_clean else "/fsel_send", "📥 已收到，准备发文件...")
            if sub_low == "done":
                if not sess.get("selected_files"):
                    return ("", "请先勾选至少 1 个文件")
                return (f"#{sid_clean} /fsel_menu" if sid_clean else "/fsel_menu", "已选文件操作")
            return ("", "")

        if act == "fsel":
            sub_tok, _, sid_tok = val.partition(":")
            sub_low = sub_tok.strip().lower()
            sid_clean = sid_tok.strip()
            if sid_clean and not re.fullmatch(r"[A-Za-z0-9_-]{4,36}", sid_clean):
                return ("", "会话参数无效")
            if sub_low not in ("ctx", "send", "analyze", "more", "clear"):
                return ("", "")
            base_k = self._base_chat_key(key)
            mkey = self._media_state_key(base_k, uid)
            with self._state_lock:
                self._prune_file_picker_state_unlocked(now)
                _sk, sess, err_o = self._find_file_picker_session_unlocked(
                    key,
                    sender_userid=uid,
                    task_id=tid_check,
                    now=now,
                )
                if err_o:
                    return ("", err_o)
                staged_rec = self._staged_context_files.get(mkey)
                if isinstance(staged_rec, dict):
                    st_owner = str(staged_rec.get("owner_userid") or "").strip()
                    if uid and st_owner and st_owner.lower() != uid.lower():
                        return ("", "仅发起人可操作")
                has_files = bool(
                    (isinstance(sess, dict) and sess.get("selected_files"))
                    or (isinstance(staged_rec, dict) and staged_rec.get("files"))
                )
            if sub_low in ("ctx", "send", "analyze") and not has_files:
                return ("", "已选文件已过期，请重新选择")
            verb_map = {
                "ctx": ("/fsel_ctx", "已设为上下文"),
                "send": ("/fsel_send", "📥 已收到，准备发文件..."),
                "analyze": ("/fsel_analyze", "📥 已收到，正在提交..."),
                "more": ("/fsel_more", "继续选择文件"),
                "clear": ("/fsel_clear", "已清空已选"),
            }
            cmd_v, lbl_v = verb_map[sub_low]
            return (f"#{sid_clean} {cmd_v}" if sid_clean else cmd_v, lbl_v)

        if act == "send_newfile":
            raw_arg = str(arg or "")
            if (
                not val
                or not raw_arg.isascii()
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_arg)
                or not re.fullmatch(r"[0-9a-fA-F]{6,16}", val)
            ):
                return ("", "会话参数无效")
            cmd_nf = f"#{val.lower()} /send_newfile {tid_check}" if tid_check else f"#{val.lower()} /send_newfile"
            return (cmd_nf, "📥 已收到，准备回传")

        return ("", "")

    def build_card_page(
        self,
        action: str,
        arg: str,
        *,
        task_id: str = "",
        chat_key: str = "",
        sender_userid: str = "",
        bot_id: str = "",
    ) -> tuple[dict[str, Any] | None, str]:
        """Build an in-place paginated replacement card for `ptask_page` / `proj_page` / `running_page` / `fbr` actions."""
        key = (chat_key or "").strip()
        act = str(action or "").strip().lower()
        try:
            page_num = max(1, int(str(arg or "1").strip()))
        except (TypeError, ValueError):
            page_num = 1
        now = time.time()

        if act == "fbr":
            raw_fbr = str(arg or "").strip()
            sub_tok, _, val_tok = raw_fbr.partition(":")
            sub_low = sub_tok.strip().lower()
            val_clean = val_tok.strip()
            cfg_now = load_config()
            _bb, bound_proj = self._resolve_bound_bot_context(cfg_now, bot_id)
            with self._state_lock:
                sk, sess, err_o = self._find_file_picker_session_unlocked(
                    key,
                    sender_userid=sender_userid,
                    task_id=task_id,
                    now=now,
                )
                if err_o:
                    return (None, err_o)
                if not isinstance(sess, dict):
                    return (None, "文件列表已过期，请重新点「选相关文件」")
                sess_copy = dict(sess)
                sess_copy["entries"] = [dict(e) for e in (sess.get("entries") or []) if isinstance(e, dict)]
                sess_copy["selected_files"] = [dict(f) for f in (sess.get("selected_files") or []) if isinstance(f, dict)]
                sess_copy["selected_paths"] = list(sess.get("selected_paths") or [])
                vote_snap_for_tid = (
                    dict(self._file_picker_vote_snapshots[task_id])
                    if (task_id and task_id == str(sess.get("vote_card_task_id") or "") and task_id in self._file_picker_vote_snapshots)
                    else None
                )

            eff_cid = str(sess_copy.get("conv_id") or "")
            eff_cwd = str(sess_copy.get("cwd") or "")
            eff_pid = str(sess_copy.get("project_id") or "")
            if bound_proj is not None and not self._is_in_bound_project(
                bound_proj,
                project_id=eff_pid,
                workspace_path=eff_cwd,
                conv_id=eff_cid,
            ):
                return (None, "已拦截跨项目文件浏览")

            label = "已更新文件列表"
            if sub_low == "page":
                try:
                    req_p = max(1, int(val_clean or "1"))
                except (TypeError, ValueError):
                    req_p = 1
                sess_copy["page"] = req_p
                label = f"已切到第 {req_p} 页"
            elif sub_low == "mode":
                new_mode = "proj" if val_clean.lower() == "proj" else "conv"
                entries_m, root_m, norm_sub_m, parent_sub_m, err_m = self._collect_file_picker_entries(
                    new_mode,
                    eff_cid,
                    eff_cwd,
                    eff_pid,
                    subdir="",
                    bound_proj=bound_proj,
                    cfg=cfg_now,
                )
                if err_m and not entries_m:
                    return (None, err_m)
                sess_copy["source_mode"] = new_mode
                sess_copy["subdir"] = norm_sub_m
                sess_copy["parent_subdir"] = parent_sub_m
                if root_m:
                    sess_copy["root_dir"] = root_m
                    if not sess_copy.get("cwd"):
                        sess_copy["cwd"] = root_m
                sess_copy["entries"] = entries_m
                sess_copy["page"] = 1
                sess_copy["view_rev"] = int(sess_copy.get("view_rev") or 1) + 1
                label = "已切到项目目录" if new_mode == "proj" else "已切到对话文件"
            elif sub_low == "dir":
                try:
                    d_idx = int(val_clean)
                except (TypeError, ValueError):
                    return (None, "目录参数无效")
                ents = sess_copy["entries"]
                if not (1 <= d_idx <= len(ents)) or str(ents[d_idx - 1].get("kind") or "").lower() != "dir":
                    return (None, "目录已变更，请刷新")
                target_sub = str(ents[d_idx - 1].get("rel_path") or ents[d_idx - 1].get("name") or "").strip()
                entries_d, root_d, norm_sub_d, parent_sub_d, err_d = self._collect_file_picker_entries(
                    "proj",
                    eff_cid,
                    eff_cwd,
                    eff_pid,
                    subdir=target_sub,
                    bound_proj=bound_proj,
                    cfg=cfg_now,
                )
                if err_d:
                    return (None, err_d)
                sess_copy["source_mode"] = "proj"
                sess_copy["subdir"] = norm_sub_d
                sess_copy["parent_subdir"] = parent_sub_d
                if root_d:
                    sess_copy["root_dir"] = root_d
                sess_copy["entries"] = entries_d
                sess_copy["page"] = 1
                sess_copy["view_rev"] = int(sess_copy.get("view_rev") or 1) + 1
                label = f"已进入 /{norm_sub_d or target_sub}"
            elif sub_low == "up":
                parent_sub = str(sess_copy.get("parent_subdir") or "")
                entries_u, root_u, norm_sub_u, next_parent_u, err_u = self._collect_file_picker_entries(
                    "proj",
                    eff_cid,
                    eff_cwd,
                    eff_pid,
                    subdir=parent_sub,
                    bound_proj=bound_proj,
                    cfg=cfg_now,
                )
                if err_u:
                    return (None, err_u)
                sess_copy["source_mode"] = "proj"
                sess_copy["subdir"] = norm_sub_u
                sess_copy["parent_subdir"] = next_parent_u
                if root_u:
                    sess_copy["root_dir"] = root_u
                sess_copy["entries"] = entries_u
                sess_copy["page"] = 1
                sess_copy["view_rev"] = int(sess_copy.get("view_rev") or 1) + 1
                label = f"返回 /{norm_sub_u}" if norm_sub_u else "返回项目根目录"
            elif sub_low == "refresh":
                entries_r, root_r, norm_sub_r, parent_sub_r, err_r = self._collect_file_picker_entries(
                    str(sess_copy.get("source_mode") or "conv"),
                    eff_cid,
                    eff_cwd,
                    eff_pid,
                    subdir=str(sess_copy.get("subdir") or ""),
                    bound_proj=bound_proj,
                    cfg=cfg_now,
                )
                if err_r and not entries_r:
                    return (None, err_r)
                sess_copy["entries"] = entries_r
                sess_copy["subdir"] = norm_sub_r
                sess_copy["parent_subdir"] = parent_sub_r
                if root_r:
                    sess_copy["root_dir"] = root_r
                sess_copy["view_rev"] = int(sess_copy.get("view_rev") or 1) + 1
                label = "已刷新文件列表"
            elif sub_low == "purpose":
                new_purpose = "send" if val_clean.lower() == "send" else "pick"
                sess_copy["purpose"] = new_purpose
                sess_copy["view_rev"] = int(sess_copy.get("view_rev") or 1) + 1
                if new_purpose == "pick" and not sess_copy.get("selected_files"):
                    with self._state_lock:
                        prev_st = self._staged_context_files.get(sk)
                        if isinstance(prev_st, dict) and prev_st.get("files"):
                            st_cid = str(prev_st.get("conv_id") or "").strip()
                            st_pid = str(prev_st.get("project_id") or "").strip()
                            if (not eff_cid or not st_cid or self._media_cid_matches(st_cid, eff_cid)) and (
                                not eff_pid or not st_pid or st_pid == eff_pid
                            ):
                                restored_f = [dict(f) for f in (prev_st.get("files") or []) if isinstance(f, dict)]
                                sess_copy["selected_files"] = restored_f
                                sess_copy["selected_paths"] = [
                                    str(f.get("path") or "") for f in restored_f if str(f.get("path") or "").strip()
                                ]
                label = "已切到直接发文件模式" if new_purpose == "send" else "已切到选引用模式"
            elif sub_low == "tog":
                try:
                    f_idx = int(val_clean)
                except (TypeError, ValueError):
                    return (None, "文件编号无效")
                chosen_ent: dict[str, Any] | None = None
                if isinstance(vote_snap_for_tid, dict):
                    vmap = vote_snap_for_tid.get("items_by_idx")
                    if isinstance(vmap, dict) and isinstance(vmap.get(str(f_idx)), dict):
                        chosen_ent = dict(vmap[str(f_idx)])
                if chosen_ent is None:
                    ents = sess_copy["entries"]
                    if 1 <= f_idx <= len(ents) and str(ents[f_idx - 1].get("kind") or "file").lower() != "dir":
                        chosen_ent = dict(ents[f_idx - 1])
                if chosen_ent is None:
                    return (None, "文件列表已变更，请刷新")
                ok_id, _ = _verify_snapshot_file_identity(chosen_ent)
                if not ok_id:
                    return (None, "该文件已变动，请刷新列表")
                target_path = str(chosen_ent.get("path") or "").strip()
                target_norm = self._norm_picker_path(target_path)
                cur_files = list(sess_copy["selected_files"])
                existing_idx = next(
                    (i for i, f in enumerate(cur_files) if self._norm_picker_path(f.get("path")) == target_norm),
                    -1,
                )
                fname_lbl = clamp_text(str(chosen_ent.get("name") or "文件"), 10)
                if existing_idx >= 0:
                    cur_files.pop(existing_idx)
                    label = f"已取消：{fname_lbl}"
                else:
                    if len(cur_files) >= MAX_CONTEXT_FILES:
                        label = f"最多可选 {MAX_CONTEXT_FILES} 个文件"
                    else:
                        cur_files.append(chosen_ent)
                        label = f"已勾选：{fname_lbl}"
                sess_copy["selected_files"] = cur_files
                sess_copy["selected_paths"] = [str(f.get("path") or "") for f in cur_files]
            else:
                return (None, "不支持的浏览操作")

            card_out = self._build_file_browser_card_from_session(
                sess_copy,
                cfg_now,
                task_id=task_id,
            )
            sess_copy["card_task_id"] = str(card_out.get("task_id") or task_id)
            sess_copy["created_at"] = now
            with self._state_lock:
                self._file_picker_sessions[sk] = sess_copy
            return (card_out, label)

        if act == "ptask_page":
            with self._state_lock:
                _pk, pt, err_p = self._find_group_pending_entry_unlocked(
                    self._pending_project_task,
                    key,
                    sender_userid,
                    task_id=task_id,
                    ttl_sec=PROJECT_TASK_TTL_SEC,
                    now=now,
                )
                if err_p:
                    return (None, err_p)
                if isinstance(pt, dict) and str(pt.get("stage") or "") == "pick_project":
                    pt["created_at"] = now
                    projs = list(pt.get("projects") or [])
                    pending_prompt = str(pt.get("pending_prompt") or "")
                    header = str(pt.get("header") or "")
                    model_short = str(pt.get("model_short") or "")
                else:
                    projs = []
                    pending_prompt = ""
                    header = ""
                    model_short = ""
            if not projs:
                return (None, "该选择已过期")
            cfg_now = load_config()
            if not model_short:
                model_short = format_model_display(str(cfg_now.get("remote_model") or ""), short=True)
            include_task_form = _advanced_cards_enabled(cfg_now)
            card = _call_card_builder_compat(
                build_project_task_picker_card,
                projs,
                pending_prompt=pending_prompt,
                header=header,
                model_short=model_short,
                page=page_num,
                task_id=task_id,
                optional_kwargs={"include_task_form": include_task_form},
            )
            return (card, f"已切到第 {page_num} 页")

        if act == "proj_page":
            view_k_p = self._user_state_key(key, sender_userid)
            rows = load_last_projects(chat_key=view_k_p) if load_last_list_mode(chat_key=view_k_p) == "projects" else []
            if not rows and view_k_p != key and load_last_list_mode(chat_key=key) == "projects":
                rows = load_last_projects(chat_key=key)
            if not rows:
                rows = self._collect_all_projects(include_unassigned=False)[:30]
                if rows:
                    save_last_projects(rows, chat_key=view_k_p)
                    save_last_list_mode("projects", chat_key=view_k_p)
            if not rows:
                return (None, "暂无可用项目")
            card = build_projects_list_card(rows, page=page_num, task_id=task_id)
            return (card, f"已切到第 {page_num} 页")

        if act == "running_page":
            view_k_r = self._user_state_key(key, sender_userid)
            with self._state_lock:
                rv = self._running_tasks_view_by_chat.get(view_k_r) or (
                    self._running_tasks_view_by_chat.get(key) if view_k_r != key else None
                )
                if rv is not None and (now - float(rv.get("created_at") or 0.0)) > RUNNING_TASKS_VIEW_TTL_SEC:
                    self._running_tasks_view_by_chat.pop(view_k_r, None)
                    rv = None
                if isinstance(rv, dict):
                    rv_tid = str(rv.get("card_task_id") or "").strip()
                    tid_check = str(task_id or "").strip()
                    if tid_check and rv_tid and tid_check != rv_tid:
                        rv = None
                if isinstance(rv, dict):
                    rv["created_at"] = now
                    rv_tasks = list(rv.get("tasks") or [])
                    rv_proj = str(rv.get("project_name") or "")
                    rv_ro = bool(rv.get("read_only", False))
                    rv_priv = bool(rv.get("privacy_mode", False))
                    rv_off = bool(rv.get("ls_offline", False))
                else:
                    rv_tasks = []
                    rv_proj = ""
                    rv_ro = False
                    rv_priv = False
                    rv_off = False
            if not rv_tasks:
                return (None, "任务列表已刷新，请重新点「进行中任务」")
            card = build_running_tasks_card(
                rv_tasks,
                project_name=rv_proj,
                read_only=rv_ro,
                privacy_mode=rv_priv,
                ls_offline=rv_off,
                page=page_num,
                task_id=task_id,
            )
            return (card, f"已切到第 {page_num} 页")

        if act == "pending_page":
            view_k_pd = self._user_state_key(key, sender_userid)
            with self._state_lock:
                pv = self._pending_actions_view_by_chat.get(view_k_pd) or (
                    self._pending_actions_view_by_chat.get(key) if view_k_pd != key else None
                )
                if pv is not None and (now - float(pv.get("created_at") or 0.0)) > RUNNING_TASKS_VIEW_TTL_SEC:
                    self._pending_actions_view_by_chat.pop(view_k_pd, None)
                    pv = None
                if isinstance(pv, dict):
                    pv["created_at"] = now
                    pv_items = list(pv.get("items") or [])
                    pv_proj = str(pv.get("project_name") or "")
                    pv_ro = bool(pv.get("read_only", False))
                    pv_priv = bool(pv.get("privacy_mode", False))
                else:
                    pv_items = []
                    pv_proj = ""
                    pv_ro = False
                    pv_priv = False
            if not pv_items:
                return (None, "待办列表已刷新，请重新点「待我处理」")
            card = build_pending_actions_card(
                pv_items,
                project_name=pv_proj,
                read_only=pv_ro,
                privacy_mode=pv_priv,
                page=page_num,
                task_id=task_id,
            )
            return (card, f"已切到第 {page_num} 页")

        if act == "bgtasks_page":
            view_k_bg = self._user_state_key(key, sender_userid)
            with self._state_lock:
                bv = self._bg_tasks_view_by_chat.get(view_k_bg) or (
                    self._bg_tasks_view_by_chat.get(key) if view_k_bg != key else None
                )
                if bv is not None and (now - float(bv.get("created_at") or 0.0)) > RUNNING_TASKS_VIEW_TTL_SEC:
                    self._bg_tasks_view_by_chat.pop(view_k_bg, None)
                    bv = None
                if isinstance(bv, dict):
                    bv["created_at"] = now
                    bv_items = list(bv.get("items") or [])
                    bv_banner = str(bv.get("foreground_banner") or "")
                    bv_ro = bool(bv.get("read_only", False))
                    bv_priv = bool(bv.get("privacy_mode", False))
                else:
                    bv_items = []
                    bv_banner = ""
                    bv_ro = False
                    bv_priv = False
            if not bv_items:
                return (None, "后台任务列表已刷新，请重新点「后台任务」")
            card = build_background_tasks_card(
                bv_items,
                foreground_banner=bv_banner,
                read_only=bv_ro,
                privacy_mode=bv_priv,
                page=page_num,
                task_id=task_id,
            )
            return (card, f"已切到第 {page_num} 页")

        return (None, "不支持的翻页操作")

    def _log(self, msg: str) -> None:
        append_log(f"[AgyCtrl] {msg}")
        try:
            self._on_log(msg)
        except Exception:
            pass

    def is_busy(self) -> bool:
        with self._proc_lock:
            return self._active_proc is not None and self._active_proc.poll() is None

    def _is_active_task_owned_by_unlocked(
        self,
        *,
        bot_id: str = "",
        chat_key: str = "",
        task_id: str = "",
        cfg: dict[str, Any] | None = None,
    ) -> bool:
        owner_tid = str(self._active_task_id or "").strip()
        owner_bid = str(self._active_bot_id or "").strip()
        owner_ck = str(self._active_chat_key or "").strip()
        req_tid = str(task_id or "").strip()
        if req_tid and req_tid != owner_tid:
            return False
        req_ck = str(chat_key or "").strip()
        req_bid = self._effective_owner_bot_id(bot_id, cfg, chat_key=req_ck)
        return (req_bid == owner_bid) and (req_ck == owner_ck)

    def get_active_cli_task_info(self) -> dict[str, Any] | None:
        """Return active CLI process ownership metadata, or None when idle."""
        with self._proc_lock:
            if self._active_proc is None or self._active_proc.poll() is not None:
                return None
            return {
                "task_id": self._active_task_id,
                "bot_id": self._active_bot_id,
                "chat_key": self._active_chat_key,
                "source_chatid": self._active_source_chatid,
                "workspace": self._active_workspace,
                "prompt": self._active_prompt,
                "started_at": self._active_started_at,
                "pid": self._active_proc.pid,
            }

    def has_active_cli_for_chat(
        self,
        *,
        bot_id: str = "",
        chat_key: str = "",
        cfg: dict[str, Any] | None = None,
    ) -> bool:
        with self._proc_lock:
            if self._active_proc is None or self._active_proc.poll() is not None:
                return False
            return self._is_active_task_owned_by_unlocked(bot_id=bot_id, chat_key=chat_key, cfg=cfg)

    def cancel_running(
        self,
        bot_id: str = "",
        *,
        chat_key: str = "",
        task_id: str = "",
        allow_global: bool = True,
    ) -> tuple[bool, str]:
        cfg = load_config()
        raw_bid = str(bot_id or "").strip()
        raw_ck = str(chat_key or "").strip()
        raw_tid = str(task_id or "").strip()
        is_global_cancel = bool(allow_global and not raw_bid and not raw_ck and not raw_tid)

        ownership_denied = False
        with self._proc_lock:
            proc = self._active_proc
            job_handle = self._active_job_handle
            is_active = proc is not None and proc.poll() is None
            if is_active:
                if (not is_global_cancel) and (
                    not self._is_active_task_owned_by_unlocked(
                        bot_id=raw_bid,
                        chat_key=raw_ck,
                        task_id=raw_tid,
                        cfg=cfg,
                    )
                ):
                    ownership_denied = True
                else:
                    self._cancelled_by_user = True
        if ownership_denied:
            self._log(
                f"已拒绝跨会话/跨机器人中止请求 (req_bot={raw_bid or '-'}, req_chat={raw_ck or '-'}, req_task={raw_tid or '-'})"
            )
            return (
                False,
                "⛔ 当前正在执行的后台 CLI 任务属于其他会话或机器人，无权跨会话中止（如需全局中止请在电脑端操作）。",
            )
        if not is_active or proc is None:
            bound_bot, _ = self._resolve_bound_bot_context(cfg, raw_bid)
            sel = self._load_scoped_selection(cfg, raw_bid, bound_bot)
            cid = str(sel.get("remote_conv_id") or "").strip()
            if cid and fetch_conversation_meta(cid).get("run_state") == "RUN_STATE_RUNNING":
                return (
                    False,
                    "ℹ️ 当前任务正在 Antigravity 桌面客户端中执行，远程仅可中止后台 CLI 任务；如需立即停止请在桌面端点击停止按钮。",
                )
            return False, "当前没有正在执行的后台 Antigravity 任务。"
        try:
            with self._job_lock:
                with self._proc_lock:
                    cur_job = self._active_job_handle if self._active_proc is proc else 0
                terminate_process_tree(proc, cur_job)
            mode_lbl = "桌面端全局中止" if is_global_cancel else "远程指令中止"
            self._log(f"已按{mode_lbl}正在执行的 agy 任务及其子进程树")
            return True, "🛑 已中止当前正在执行的 Antigravity 任务。"
        except Exception as exc:
            return False, f"中止任务失败：{exc}"

    def list_conversations(self, limit: int = 8) -> list[dict[str, str]]:
        try:
            proc = subprocess.run(
                [self._agy_exe, "conversations", "list", "--sort", "age", "--limit", str(limit)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            items: list[dict[str, str]] = []
            for line in out.splitlines():
                m = _UUID_LINE_RE.match(line.strip())
                if m:
                    items.append(
                        {
                            "id": m.group(1),
                            "modified": m.group(2),
                            "status": m.group(3),
                            "title": m.group(4).strip() or "（无标题）",
                        }
                    )
            return items
        except Exception as exc:
            self._log(f"获取对话列表失败: {exc}")
            return []

    @staticmethod
    def _extract_bot_id_from_chat_key(chat_key: str) -> str:
        ck = str(chat_key or "").strip()
        if not ck.startswith("bot:"):
            return ""
        bid, _sep, _tail = ck[4:].partition(":")
        return bid.strip()

    def _resolve_bound_bot_context(
        self,
        cfg: dict[str, Any] | None,
        bot_id: str,
    ) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
        bid = str(bot_id or "").strip()
        if not bid:
            return None, None
        data = cfg if isinstance(cfg, dict) else load_config()
        bound_bot = find_project_bot_by_bot_id(data, bid, enabled_only=False)
        if bound_bot is None:
            return None, None
        bound_proj = resolve_project_bot_workspace(bound_bot)
        if not bound_proj.get("project_id") and bound_proj.get("workspace_path"):
            mpid, mname = self._match_project_id_for_cwd(
                bound_proj["workspace_path"],
                preferred_project_name=bound_proj.get("project_name", ""),
            )
            if mpid:
                bound_proj["project_id"] = mpid
                if mname and (not bound_proj.get("project_name") or bound_proj["project_name"] == "已绑定项目"):
                    bound_proj["project_name"] = mname
        return bound_bot, bound_proj

    def _focus_scope_key(
        self,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        cfg: dict[str, Any] | None = None,
    ) -> str:
        ck = str(chat_key or "").strip()
        if not ck:
            return ""
        raw_chat = self._extract_raw_chat_from_key(ck)
        if not raw_chat:
            return ""
        eff_bid = str(bot_id or "").strip() or self._extract_bot_id_from_chat_key(ck)
        return make_focus_scope_key(eff_bid, raw_chat, sender_userid, cfg=cfg)

    def _load_scoped_selection(
        self,
        cfg: dict[str, Any],
        bot_id: str,
        bound_bot: dict[str, Any] | None,
        *,
        chat_key: str = "",
        sender_userid: str = "",
    ) -> dict[str, Any]:
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        if fsk:
            return load_scope_selection(fsk, bot_id=bot_id, bound_bot=bound_bot, cfg=cfg)
        if bound_bot is not None and str(bot_id or "").strip():
            return load_bot_selection(str(bot_id).strip())
        return {
            "remote_conv_id": str(cfg.get("remote_conv_id") or "").strip(),
            "remote_conv_state": str(cfg.get("remote_conv_state") or "unbound").strip() or "unbound",
            "remote_project_id": str(cfg.get("remote_project_id") or "").strip(),
            "remote_project_name": str(cfg.get("remote_project_name") or "").strip(),
            "remote_cwd": str(cfg.get("remote_cwd") or "").strip(),
            "remote_selection_version": int(cfg.get("remote_selection_version") or 0),
            "remote_selection_at": float(cfg.get("remote_selection_at") or 0.0),
        }

    @staticmethod
    def _effective_cfg_with_selection(
        cfg: dict[str, Any],
        sel: dict[str, Any],
        bound_proj: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        merged = dict(cfg)
        merged["remote_conv_id"] = str(sel.get("remote_conv_id") or "").strip()
        merged["remote_conv_state"] = str(sel.get("remote_conv_state") or "unbound").strip() or "unbound"
        merged["remote_selection_version"] = int(sel.get("remote_selection_version") or 0)
        merged["remote_selection_at"] = float(sel.get("remote_selection_at") or 0.0)
        if bound_proj is not None:
            merged["remote_project_id"] = str(bound_proj.get("project_id") or sel.get("remote_project_id") or "").strip()
            merged["remote_project_name"] = str(bound_proj.get("project_name") or sel.get("remote_project_name") or "").strip()
            sel_cwd = str(sel.get("remote_cwd") or "").strip()
            b_cwd = str(bound_proj.get("workspace_path") or "").strip()
            merged["remote_cwd"] = b_cwd or sel_cwd
        else:
            merged["remote_project_id"] = str(sel.get("remote_project_id") or "").strip()
            merged["remote_project_name"] = str(sel.get("remote_project_name") or "").strip()
            merged["remote_cwd"] = str(sel.get("remote_cwd") or "").strip()
        return merged

    def _bump_scoped_selection(
        self,
        updates: dict[str, Any],
        *,
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        chat_key: str = "",
        sender_userid: str = "",
    ) -> dict[str, Any]:
        bid = str(bot_id or "").strip()
        cfg_now = load_config()
        if bound_bot is None and bid:
            bound_bot, bound_proj = self._resolve_bound_bot_context(cfg_now, bid)
        fsk = self._focus_scope_key(chat_key, bid, sender_userid, cfg_now)
        if fsk:
            sel = bump_scope_selection_updates(
                fsk,
                updates,
                bot_id=bid,
                bound_bot=bound_bot,
                cfg=cfg_now,
                mirror_legacy=("::u:" not in fsk),
            )
            return self._effective_cfg_with_selection(load_config(), sel, bound_proj)
        if bound_bot is not None and bid:
            sel = bump_bot_selection_updates(bid, updates)
            return self._effective_cfg_with_selection(load_config(), sel, bound_proj)
        return bump_selection_updates(updates)

    def _update_scoped_selection_if_version(
        self,
        expected_version: int,
        updates: dict[str, Any],
        *,
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        chat_key: str = "",
        sender_userid: str = "",
    ) -> tuple[bool, dict[str, Any]]:
        bid = str(bot_id or "").strip()
        cfg_now = load_config()
        if bound_bot is None and bid:
            bound_bot, _ = self._resolve_bound_bot_context(cfg_now, bid)
        fsk = self._focus_scope_key(chat_key, bid, sender_userid, cfg_now)
        if fsk:
            return update_scope_selection_if_version(
                fsk,
                expected_version,
                updates,
                bot_id=bid,
                bound_bot=bound_bot,
                cfg=cfg_now,
                mirror_legacy=("::u:" not in fsk),
            )
        if bound_bot is not None and bid:
            return update_bot_selection_if_version(bid, expected_version, updates)
        return update_selection_if_version(expected_version, updates)

    def _format_foreground_reminder(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        viewed_conv_id: str = "",
        privacy_mode: bool = False,
    ) -> str:
        sel = self._load_scoped_selection(
            cfg,
            bot_id,
            bound_bot,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )
        fg_cid = str(sel.get("remote_conv_id") or "").strip()
        if bound_bot and bound_proj and fg_cid and not self._is_in_bound_project(bound_proj, conv_id=fg_cid):
            fg_cid = ""
        if privacy_mode:
            if fg_cid:
                return f"📌 当前前台目标仍为：隐私会话 · #{fg_cid[:8]}（下一条消息将发往此处）"
            return "📌 当前前台目标仍为：隐私会话（下一条消息将发往此处）"
        fg_cwd = str(sel.get("remote_cwd") or (bound_proj or {}).get("workspace_path") or "").strip()
        fg_proj, _fg_title, _sn = self._resolve_target_meta(
            fg_cid,
            fg_cwd,
            use_global_slot=False,
            bound_proj=bound_proj,
        )
        if bound_bot and bound_proj:
            fg_proj = str(bound_proj.get("project_name") or fg_proj).strip()
        elif not fg_cid and str(sel.get("remote_project_name") or "").strip():
            fg_proj = str(sel.get("remote_project_name") or "").strip()
        target_part = f"#{fg_cid[:8]}" if fg_cid else "本对话"
        _ = viewed_conv_id
        return f"📌 当前前台目标仍为：{fg_proj} · {target_part}（下一条消息将发往此处）"

    def _is_in_bound_project(
        self,
        bound_proj: dict[str, str],
        *,
        project_id: str = "",
        workspace_path: str = "",
        project_name: str = "",
        conv_id: str = "",
    ) -> bool:
        pid = str(project_id or "").strip()
        wpath = str(workspace_path or "").strip()
        pname = str(project_name or "").strip()
        cid = str(conv_id or "").strip()
        if cid and (not pid or not wpath or not pname):
            meta = get_conversation_meta(cid) or {}
            if not pid:
                pid = str(meta.get("project_id") or "").strip()
            if not wpath:
                wpath = str(meta.get("workspace_path") or "").strip()
            if not pname:
                pname = str(meta.get("project_name") or "").strip()
            if not pid:
                live_m = fetch_conversation_meta(cid) or {}
                pid = str(live_m.get("project_id") or "").strip()

        b_pid = str(bound_proj.get("project_id") or "").strip()
        b_ws = str(bound_proj.get("workspace_path") or "").strip()
        b_name = str(bound_proj.get("project_name") or "").strip().lower()

        if b_pid and pid:
            return b_pid == pid

        cand_folders: list[str] = []
        if b_ws:
            cand_folders.append(b_ws)
        if b_pid and b_pid != "outside-of-project":
            pinfo = load_antigravity_projects().get(b_pid) or {}
            pp = str(pinfo.get("primary_path") or "").strip()
            if pp and pp not in cand_folders:
                cand_folders.append(pp)
            for f in list(pinfo.get("folders") or []):
                fs = str(f or "").strip()
                if fs and fs not in cand_folders:
                    cand_folders.append(fs)

        if wpath and cand_folders:
            nw = os.path.normcase(os.path.normpath(wpath))
            for folder in cand_folders:
                nf = os.path.normcase(os.path.normpath(folder))
                if nf and (nw == nf or nw.startswith(nf + os.sep)):
                    return True
            return False

        if pname and b_name:
            return pname.lower() == b_name

        return False

    @staticmethod
    def _cross_project_block_reply(
        bound_bot: dict[str, Any],
        bound_proj: dict[str, str],
        attempted_label: str = "",
    ) -> str:
        bot_name = str(bound_bot.get("name") or "项目专属机器人").strip()
        proj_name = str(bound_proj.get("project_name") or "已绑定项目").strip()
        target_note = f"（目标：{attempted_label}）" if attempted_label else ""
        return (
            f"🔒 当前为项目专属机器人「{bot_name}」，已锁定在项目 📁{proj_name}，"
            f"已拦截跨项目操作以防串台{target_note}。\n"
            "👉 如需操作其他项目，请切换到对应项目的专属机器人或主机器人（总控）发送指令。"
        )

    def _query_matches_bound_project(
        self,
        query: str,
        bound_proj: dict[str, str],
        chat_key: str = "",
    ) -> bool:
        q = (query or "").strip().strip("[]【】「」\"'` ").strip()
        if not q:
            return False
        b_pid = str(bound_proj.get("project_id") or "").strip()
        b_ws = str(bound_proj.get("workspace_path") or "").strip()
        b_name = str(bound_proj.get("project_name") or "").strip()

        if q.lower().startswith("id:"):
            return bool(b_pid and q[3:].strip() == b_pid)
        if b_pid and q == b_pid:
            return True
        if b_pid == "outside-of-project" and q.lower() in (
            "独立", "独立对话", "无项目", "无所属项目", "scratch", "outside", "outside-of-project"
        ):
            return True
        if b_name and q.lower() == b_name.lower():
            return True
        if b_ws and q.lower() == Path(b_ws).name.lower():
            return True

        bound_pool = [
            {
                "project_id": b_pid,
                "project_name": b_name,
                "workspace_path": b_ws,
                "folders": [b_ws] if b_ws else [],
            }
        ]
        # Verify against full project list first so a short query matching another project doesn't falsely pass
        all_hits = self._match_projects(q, chat_key=chat_key, strict_name_only=False)
        if all_hits:
            return all(
                self._is_in_bound_project(
                    bound_proj,
                    project_id=str(h.get("project_id") or ""),
                    workspace_path=str(h.get("workspace_path") or ""),
                    project_name=str(h.get("project_name") or ""),
                )
                for h in all_hits
            )
        local_hits = self._match_projects(q, chat_key=chat_key, pool=bound_pool, strict_name_only=False)
        return bool(local_hits)

    def _collect_bound_project_convs(
        self,
        bound_proj: dict[str, str],
        limit: int = 9,
    ) -> tuple[list[dict[str, Any]], int]:
        """Collect conversations strictly inside bound_proj (live desktop first, registry fallback)."""
        b_pid = str(bound_proj.get("project_id") or "").strip()
        b_name = str(bound_proj.get("project_name") or "已绑定项目").strip()
        b_ws = str(bound_proj.get("workspace_path") or "").strip()

        live_convs = self._list_live_conversations_cached(page_size=100)
        reg_snapshot = load_conversation_registry()
        matched: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        meta_batch: list[dict[str, Any]] = []

        for c in live_convs:
            cid = str(c.get("id") or "").strip()
            if not cid or cid in seen_ids:
                continue
            meta = c.get("metadata") or {}
            pid = str(meta.get("projectId") or "outside-of-project").strip() or "outside-of-project"
            existing = reg_snapshot.get(cid)
            ws_cand = str((existing or {}).get("workspace_path") or "")
            pname_cand = str((existing or {}).get("project_name") or "")
            if not self._is_in_bound_project(
                bound_proj,
                project_id=pid,
                workspace_path=ws_cand,
                project_name=pname_cand,
                conv_id=cid,
            ):
                continue
            seen_ids.add(cid)
            ann = c.get("annotations") or {}
            st = c.get("state") or {}
            title = str(ann.get("title") or st.get("summary") or "未命名对话").strip().splitlines()[0][:80]
            upd = self._fmt_iso_local(str(st.get("updateTime") or ""))
            run_state = str(st.get("runState") or "")
            ws_use = b_ws or ws_cand
            eff_pid = b_pid or pid
            meta_batch.append(
                {
                    "conv_id": cid,
                    "workspace_name": b_name,
                    "workspace_path": ws_use,
                    "title": title,
                    "project_id": eff_pid,
                }
            )
            matched.append(
                {
                    "id": cid,
                    "project_id": eff_pid,
                    "project_name": b_name,
                    "workspace_path": ws_use,
                    "title": title,
                    "updated": upd,
                    "running": run_state == "RUN_STATE_RUNNING",
                    "waiting": run_state == "RUN_STATE_WAITING_FOR_USER",
                }
            )
        if meta_batch:
            batch_record_conversation_metas(meta_batch)

        if not matched:
            for meta in sorted(reg_snapshot.values(), key=lambda x: str(x.get("updated_at") or ""), reverse=True):
                cid = str(meta.get("id") or "").strip()
                if not cid or cid in seen_ids:
                    continue
                if not self._is_in_bound_project(
                    bound_proj,
                    project_id=str(meta.get("project_id") or ""),
                    workspace_path=str(meta.get("workspace_path") or ""),
                    project_name=str(meta.get("project_name") or ""),
                    conv_id=cid,
                ):
                    continue
                seen_ids.add(cid)
                matched.append(
                    {
                        "id": cid,
                        "project_id": b_pid or str(meta.get("project_id") or ""),
                        "project_name": b_name,
                        "workspace_path": b_ws or str(meta.get("workspace_path") or ""),
                        "title": str(meta.get("title") or "未命名对话")[:80],
                        "updated": str(meta.get("updated_at") or "")[5:16],
                        "running": False,
                        "waiting": False,
                    }
                )

        return matched[:limit], len(matched)

    def _build_bound_project_conversations_reply(
        self,
        bound_bot: dict[str, Any],
        bound_proj: dict[str, str],
        chat_key: str = "",
        *,
        sender_userid: str = "",
    ) -> str:
        """Render the isolated conversation list strictly for a project-bound bot (never touches global slots)."""
        b_pid = str(bound_proj.get("project_id") or "").strip()
        b_name = str(bound_proj.get("project_name") or "已绑定项目").strip()
        bot_name = str(bound_bot.get("name") or "项目专属机器人").strip()
        view_key = self._user_state_key(chat_key, sender_userid)

        top_matched, total_cnt = self._collect_bound_project_convs(bound_proj, limit=9)
        if not top_matched:
            save_last_convs([], chat_key=view_key)
            save_last_list_mode("project_convs", chat_key=view_key)
            self._set_reply_card(
                chat_key,
                build_project_conversations_card(b_name, b_pid, []),
                card_only=True,
            )
            return (
                f"🤖 {bot_name} · 📂 专属项目「{b_name}」下暂无最近对话。\n"
                "👉 直接发消息、或发「提任务 / 新对话 你的要求」即可在此项目新开对话！"
            )

        save_last_convs(top_matched, chat_key=view_key)
        save_last_list_mode("project_convs", chat_key=view_key)
        self._set_reply_card(chat_key, build_project_conversations_card(b_name, b_pid, top_matched))

        lines = [
            f"🤖 {bot_name} · 📂 专属项目「{b_name}」下的对话（共 {total_cnt} 条，展示最近 {len(top_matched)} 条）：\n"
        ]
        for idx, m in enumerate(top_matched, 1):
            run_tag = " ⏳运行中" if m.get("running") else (" ⏸️等待确认" if m.get("waiting") else "")
            time_tag = f" ({m['updated']})" if m.get("updated") else ""
            lines.append(f"[{idx}] {m['title']}{run_tag}{time_tag}")
        lines.append(
            "\n👉 回复数字（如「1」）选中并查看完整内容；发「1 你的要求」直接操控；发「提任务 / 新对话 你的要求」在本项目新开对话！"
        )
        return "\n".join(lines)

    def _help_text(
        self,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> str:
        if bound_bot and bound_proj:
            bot_name = str(bound_bot.get("name") or "项目专属机器人").strip()
            proj_name = str(bound_proj.get("project_name") or "已绑定项目").strip()
            return (
                f"🤖 {bot_name}（已锁定 📁{proj_name}，不串台、不用 @）：\n"
                "• 提任务 / 任务表单 → 本项目新开对话；发「列表」或数字「1」切换查看\n"
                "• 看板 / 实时进度 / 设置 → 查活跃任务与进度，手机一键调免打扰与模型\n"
                "• 引用消息 → 精准续聊原对话（引用回复「全文」展开完整回复）\n"
                "• 语音 / 图片 / 文件 → 直接发语音转文字、传图存电脑，发「发文件 / 挑文件发我 / 选文件」直接挑文件回传或引用\n"
                "• 未读 / 状态 / 额度剩余 → 查断线暂存、当前状态与账户额度；直接点下方卡片按钮更快 👇"
            )
        return (
            "💬 直接像聊天一样说话即可控制电脑上的 Antigravity：\n"
            "• 提任务 / 任务表单 → 选项目新建对话或一步配齐模型与模式（发「项目 / 列表」切换）\n"
            "• 看板 / 实时进度 / 设置 → 查全局活跃任务与进度，手机一键调免打扰、模型与开关\n"
            "• 引用消息 → 精准续聊原对话（引用回复「全文」可展开精简前的完整回复）\n"
            "• 语音 / 图片 / 文件 → 发语音自动转文字、传图暂存或直存，发「发文件 / 挑文件发我 / 选文件」直接挑文件回传或引用\n"
            "• 未读 / 状态 / 额度剩余 / 停 → 查断线暂存、状态与额度、中止后台任务；直接点下方卡片按钮更快 👇"
        )

    def _format_slots_summary(self) -> str:
        slots = load_conv_slots()
        pinned = load_pinned_slots()
        cfg = load_config()
        locked_all = bool(cfg.get("lock_conv_slots", False))
        if not slots:
            return "目前尚未分配任何对话编号（1~9）。发「项目」或「列表」可查看对话。"
        lines = [
            f"📌 当前对话编号映射（全局防覆盖：{'已开启' if locked_all else '未开启'}）："
        ]
        for n in range(1, 10):
            cid = slots.get(str(n))
            if not cid:
                continue
            pin_tag = " 📌已固定" if n in pinned else ""
            if cid.startswith("proj:"):
                pid = cid.split(":", 1)[1]
                pname = (load_antigravity_projects().get(pid) or {}).get("name") or pid
                lines.append(f"[{n}] 📁 项目：{pname}{pin_tag}")
            else:
                meta = get_conversation_meta(cid) or {}
                pname = str(meta.get("project_name") or "").strip()
                title = str(meta.get("title") or "历史对话").strip()
                ptag = f"📁{pname} · " if pname else ""
                lines.append(f"[{n}] {ptag}{title} (#{cid[:8]}){pin_tag}")
        lines.append("\n👉 发「固定 1」锁死 1 号槽位不被后台任务覆盖；发「取消固定 1」解锁；发「锁定编号」锁定全部槽位。")
        return "\n".join(lines)

    def _resolve_target_meta(
        self,
        conv_id: str,
        cwd: str,
        *,
        use_global_slot: bool = True,
        bound_proj: dict[str, str] | None = None,
    ) -> tuple[str, str, int]:
        """Return (project_name, conv_title, slot_num) for clean, readable context banners."""
        meta = get_conversation_meta(conv_id) if conv_id else None
        p_path = (meta or {}).get("workspace_path") or cwd or ""
        p_name = str((meta or {}).get("project_name") or "").strip()
        if not p_name:
            pid = str((meta or {}).get("project_id") or "").strip()
            if pid == "outside-of-project":
                p_name = UNASSIGNED_PROJECT_NAME
            elif pid:
                pinfo = load_antigravity_projects().get(pid)
                if pinfo:
                    p_name = str(pinfo.get("name") or "").strip()
        if not p_name and p_path:
            _, p_name = self._match_project_id_for_cwd(p_path)
        if not p_name and bound_proj:
            p_name = str(bound_proj.get("project_name") or "").strip()
        if not p_name:
            p_name = "默认工作区"
        title = (meta or {}).get("title") or ("当前对话" if conv_id else "新对话")
        slot_num = assign_conv_slot(conv_id) if (conv_id and use_global_slot) else 0
        return p_name, title, slot_num

    def _resolve_conv_by_prefix(self, prefix: str) -> dict[str, Any] | None:
        pref = prefix.strip().lower().lstrip("#＃")
        if len(pref) < 4:
            return None
        reg_hit = get_conversation_meta(pref)
        # 1. Check live Desktop conversations first (instant & carries exact project_id!)
        projects = load_antigravity_projects()
        for c in list_live_conversations(page_size=100):
            cid = str(c.get("id") or "").strip()
            if cid.lower().startswith(pref):
                meta_c = c.get("metadata") or {}
                ann = c.get("annotations") or {}
                st = c.get("state") or {}
                pid = str(meta_c.get("projectId") or "").strip()
                pinfo = projects.get(pid) or {}
                pname = str(pinfo.get("name") or (reg_hit or {}).get("project_name") or ("独立对话（无所属项目）" if pid == "outside-of-project" else ""))
                ppath = str(pinfo.get("primary_path") or (reg_hit or {}).get("workspace_path") or "")
                ctitle = str(ann.get("title") or st.get("summary") or (reg_hit or {}).get("title") or "未命名对话").strip()
                record_conversation_meta(cid, pname, ppath, ctitle, project_id=pid)
                return {
                    "id": cid,
                    "project_id": pid,
                    "title": ctitle,
                    "project_name": pname,
                    "workspace_path": ppath,
                }
        if reg_hit:
            return reg_hit
        # 2. Fallback to agy CLI conversation list
        cli_items = self.list_conversations(limit=50)
        cli_hit = next((it for it in cli_items if it["id"].lower().startswith(pref)), None)
        if cli_hit:
            return {
                "id": cli_hit["id"],
                "title": cli_hit.get("title") or "未命名对话",
                "project_name": "",
                "workspace_path": "",
            }
        return None

    def _resolve_conv_by_slot(self, slot_num: int) -> dict[str, Any] | None:
        cid = resolve_conv_slot(slot_num)
        if not cid:
            return None
        if cid.startswith("proj:"):
            pid = cid.split(":", 1)[1]
            pinfo = load_antigravity_projects().get(pid)
            if pinfo:
                return {
                    "id": "",
                    "project_id": pid,
                    "title": "新对话",
                    "project_name": pinfo["name"],
                    "workspace_path": pinfo.get("primary_path") or "",
                }
            return None
        meta = get_conversation_meta(cid)
        if meta:
            return meta
        return {"id": cid, "title": "历史对话", "project_name": "", "workspace_path": ""}

    def _resolve_conv_for_list_or_slot(
        self,
        slot_num: int,
        chat_key: str = "",
        *,
        sender_userid: str = "",
        bound_proj: dict[str, str] | None = None,
    ) -> dict[str, Any] | None:
        """Resolve a numbered reference strictly against the user's visible list snapshot first, then global slot."""
        view_key = self._user_state_key(chat_key, sender_userid)
        cur_list_mode, cur_list_ts = load_last_list_mode_with_ts(chat_key=view_key)
        now = time.time()

        def _load_displayed_convs() -> list[dict[str, Any]]:
            disk_convs = load_last_convs(chat_key=view_key)
            if disk_convs:
                return disk_convs
            with self._state_lock:
                mem = self._displayed_conv_lists.get(view_key)
            if isinstance(mem, dict) and (now - float(mem.get("saved_at") or 0.0)) <= RUNNING_TASKS_VIEW_TTL_SEC:
                return [dict(c) for c in (mem.get("convs") or []) if isinstance(c, dict)]
            return []

        if bound_proj is not None:
            if cur_list_mode == "running_empty":
                return None
            if cur_list_mode == "running_convs" and cur_list_ts > 0 and (now - cur_list_ts) > RUNNING_TASKS_VIEW_TTL_SEC:
                return None
            raw_convs = _load_displayed_convs()
            scoped_convs = [
                dict(r)
                for r in raw_convs
                if isinstance(r, dict)
                and self._is_in_bound_project(
                    bound_proj,
                    project_id=str(r.get("project_id") or ""),
                    workspace_path=str(r.get("workspace_path") or ""),
                    project_name=str(r.get("project_name") or ""),
                    conv_id=str(r.get("id") or r.get("conv_id") or ""),
                )
            ]
            if not scoped_convs and cur_list_mode != "running_convs":
                scoped_convs, _ = self._collect_bound_project_convs(bound_proj, limit=9)
                if scoped_convs:
                    save_last_convs(scoped_convs, chat_key=view_key)
            if 1 <= slot_num <= len(scoped_convs):
                row = dict(scoped_convs[slot_num - 1])
                cid = str(row.get("id") or row.get("conv_id") or "").strip()
                if cid and not row.get("id"):
                    row["id"] = cid
                if cid and (not row.get("workspace_path") or not row.get("project_name") or not row.get("project_id")):
                    meta = get_conversation_meta(cid) or {}
                    if not row.get("workspace_path"):
                        row["workspace_path"] = meta.get("workspace_path", "") or bound_proj.get("workspace_path", "")
                    if not row.get("project_name"):
                        row["project_name"] = meta.get("project_name", "") or bound_proj.get("project_name", "")
                    if not row.get("project_id"):
                        row["project_id"] = meta.get("project_id", "") or bound_proj.get("project_id", "")
                return row
            return None

        if cur_list_mode == "running_empty":
            return None

        if cur_list_mode == "running_convs":
            if cur_list_ts > 0 and (now - cur_list_ts) > RUNNING_TASKS_VIEW_TTL_SEC:
                return None
            last_convs = _load_displayed_convs()
            if 1 <= slot_num <= len(last_convs):
                row = dict(last_convs[slot_num - 1])
                cid = str(row.get("id") or row.get("conv_id") or "").strip()
                if cid and not row.get("id"):
                    row["id"] = cid
                if cid and (not row.get("workspace_path") or not row.get("project_name") or not row.get("project_id")):
                    meta = get_conversation_meta(cid) or {}
                    if not row.get("workspace_path"):
                        row["workspace_path"] = meta.get("workspace_path", "")
                    if not row.get("project_name"):
                        row["project_name"] = meta.get("project_name", "")
                    if not row.get("project_id"):
                        row["project_id"] = meta.get("project_id", "")
                return row
            return None

        if cur_list_mode in ("recent_convs", "project_convs"):
            last_convs = _load_displayed_convs()
            if 1 <= slot_num <= len(last_convs):
                row = dict(last_convs[slot_num - 1])
                cid = str(row.get("id") or row.get("conv_id") or "").strip()
                if cid and not row.get("id"):
                    row["id"] = cid
                if cid and (not row.get("workspace_path") or not row.get("project_name")):
                    meta = get_conversation_meta(cid) or {}
                    if not row.get("workspace_path"):
                        row["workspace_path"] = meta.get("workspace_path", "")
                    if not row.get("project_name"):
                        row["project_name"] = meta.get("project_name", "")
                    if not row.get("project_id"):
                        row["project_id"] = meta.get("project_id", "")
                return row
        if 1 <= slot_num <= 9:
            return self._resolve_conv_by_slot(slot_num)
        return None

    @staticmethod
    def _fmt_iso_local(iso_str: str) -> str:
        if not iso_str:
            return ""
        dt = _parse_iso_datetime_compat(iso_str)
        if dt is not None:
            try:
                return dt.astimezone().strftime("%m-%d %H:%M")
            except Exception:
                pass
        return iso_str[5:16].replace("T", " ")

    def _collect_all_projects(self, include_unassigned: bool = False) -> list[dict[str, Any]]:
        """Collect all known Antigravity projects ordered by recent activity, with folder metadata."""
        projects = load_antigravity_projects()
        live_convs = self._list_live_conversations_cached(page_size=100)
        reg_snapshot = load_conversation_registry()

        latest_by_proj: dict[str, dict[str, Any]] = {}
        meta_batch: list[dict[str, Any]] = []
        for c in live_convs:
            cid = str(c.get("id") or "").strip()
            if not cid:
                continue
            meta = c.get("metadata") or {}
            ann = c.get("annotations") or {}
            st = c.get("state") or {}
            pid = str(meta.get("projectId") or "outside-of-project").strip() or "outside-of-project"
            if pid in latest_by_proj:
                continue
            title = str(ann.get("title") or st.get("summary") or "未命名对话").strip().splitlines()[0][:80]
            run_state = str(st.get("runState") or "")
            upd = self._fmt_iso_local(str(st.get("updateTime") or ""))
            pinfo = projects.get(pid)
            pname = pinfo["name"] if pinfo else (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else pid[:12])
            ppath = (pinfo or {}).get("primary_path") or ""
            pfolders = list((pinfo or {}).get("folders") or [])
            existing = reg_snapshot.get(cid)
            ws_use = ppath or (existing or {}).get("workspace_path") or ""
            meta_batch.append(
                {
                    "conv_id": cid,
                    "workspace_name": pname,
                    "workspace_path": ws_use,
                    "title": title,
                    "project_id": pid,
                }
            )
            latest_by_proj[pid] = {
                "project_id": pid,
                "project_name": pname,
                "workspace_path": ws_use,
                "folders": pfolders or ([ws_use] if ws_use else []),
                "conv_id": cid,
                "title": title,
                "running": run_state == "RUN_STATE_RUNNING",
                "waiting": run_state == "RUN_STATE_WAITING_FOR_USER",
                "updated": upd,
                "raw_time": str(st.get("updateTime") or ""),
            }
        if meta_batch:
            batch_record_conversation_metas(meta_batch)

        if not latest_by_proj:
            reg = load_conversation_registry()
            for meta in sorted(
                reg.values(),
                key=lambda x: (
                    str(x.get("updated_at") or ""),
                    float(x.get("updated_at_ts") or 0.0),
                    int(x.get("updated_seq") or 0),
                ),
                reverse=True,
            ):
                pname = str(meta.get("project_name") or "默认工作区")
                pid_reg = str(meta.get("project_id") or "").strip()
                key = pid_reg or pname
                if key in latest_by_proj:
                    continue
                pinfo = projects.get(pid_reg) if pid_reg else None
                ws_use = str((pinfo or {}).get("primary_path") or meta.get("workspace_path") or "")
                latest_by_proj[key] = {
                    "project_id": pid_reg or pname,
                    "project_name": str((pinfo or {}).get("name") or pname),
                    "workspace_path": ws_use,
                    "folders": list((pinfo or {}).get("folders") or ([ws_use] if ws_use else [])),
                    "conv_id": str(meta.get("id") or ""),
                    "title": str(meta.get("title") or "未命名对话")[:80],
                    "running": False,
                    "waiting": False,
                    "updated": str(meta.get("updated_at") or "")[5:16],
                    "raw_time": str(meta.get("updated_at") or ""),
                    "updated_at_ts": float(meta.get("updated_at_ts") or 0.0),
                    "updated_seq": int(meta.get("updated_seq") or 0),
                }

        rows = sorted(
            latest_by_proj.values(),
            key=lambda x: (
                str(x.get("raw_time") or ""),
                float(x.get("updated_at_ts") or 0.0),
                int(x.get("updated_seq") or 0),
            ),
            reverse=True,
        )
        seen_pids = {str(r.get("project_id") or "") for r in rows}
        for pid, pinfo in projects.items():
            if pid not in seen_pids:
                pp = str(pinfo.get("primary_path") or "")
                rows.append(
                    {
                        "project_id": pid,
                        "project_name": str(pinfo.get("name") or pid),
                        "workspace_path": pp,
                        "folders": list(pinfo.get("folders") or ([pp] if pp else [])),
                        "conv_id": "",
                        "title": "（暂无最近对话，选择后将新建对话）",
                        "running": False,
                        "waiting": False,
                        "updated": "",
                        "raw_time": "",
                    }
                )
                seen_pids.add(pid)

        if include_unassigned and "outside-of-project" not in seen_pids:
            scratch_dir = str(Path.home() / ".gemini" / "antigravity" / "scratch")
            rows.append(
                {
                    "project_id": "outside-of-project",
                    "project_name": UNASSIGNED_PROJECT_NAME,
                    "workspace_path": scratch_dir,
                    "folders": [scratch_dir],
                    "conv_id": "",
                    "title": "（无所属项目）",
                    "running": False,
                    "waiting": False,
                    "updated": "",
                    "raw_time": "",
                }
            )
        return rows

    def _build_projects_summary(self, chat_key: str = "", *, sender_userid: str = "") -> str:
        """List all Antigravity projects and the latest conversation under each project."""
        rows = self._collect_all_projects(include_unassigned=False)
        if not rows:
            return "暂时没有检测到项目，直接发消息就会在默认目录开始新对话。"

        top_rows = rows[:30]
        view_key = self._user_state_key(chat_key, sender_userid)
        save_last_projects(top_rows, chat_key=view_key)
        save_last_list_mode("projects", chat_key=view_key)
        self._set_reply_card(chat_key, build_projects_list_card(top_rows, page=1), card_only=True)

        slot_mappings: list[tuple[int, str]] = []
        lines = ["📂 当前所有项目及最新对话："]
        for idx, r in enumerate(top_rows, 1):
            if idx <= 9:
                target_key = r["conv_id"] if r["conv_id"] else f"proj:{r['project_id']}"
                slot_mappings.append((idx, target_key))
            run_tag = " ⏳运行中" if r["running"] else (" ⏸️等待确认" if r.get("waiting") else "")
            time_tag = f" ({r['updated']})" if r["updated"] else ""
            lines.append(f"\n[{idx}] 📁 {r['project_name']}{run_tag}{time_tag}")
            lines.append(f"    最新对话：{r['title']}")
        if slot_mappings:
            batch_set_conv_slots(slot_mappings, respect_pinned=True)

        lines.append(
            "\n👉 回复数字（如「2」）展开该项目对话；发「2 提任务 你的要求」或「对 项目名 新建对话 你的要求」直接开新对话！"
        )
        return "\n".join(lines)

    def _build_project_conversations(
        self,
        query: str,
        chat_key: str = "",
        *,
        exact_only: bool = False,
        sender_userid: str = "",
    ) -> str | None:
        """Drill down into a specific project (by slot number or name), persist project selection, and list its conversations."""
        q = query.strip().strip("[]【】").rstrip("号").strip()
        if not q:
            return None

        view_key = self._user_state_key(chat_key, sender_userid)
        projects = load_antigravity_projects()
        last_projs = load_last_projects(chat_key=view_key)
        if not last_projs and view_key != chat_key:
            last_projs = load_last_projects(chat_key=chat_key)
        chosen_pid = ""
        chosen_name = ""
        chosen_path = ""

        if q.lower().startswith("id:"):
            raw_pid = q[3:].strip()
            resolved_p = self._resolve_project_by_id(raw_pid, chat_key=chat_key)
            if resolved_p:
                chosen_pid = str(resolved_p.get("project_id") or "")
                chosen_name = str(resolved_p.get("project_name") or "")
                chosen_path = str(resolved_p.get("workspace_path") or "")
        elif q.isdigit() and 1 <= int(q) <= len(last_projs):
            row = last_projs[int(q) - 1]
            chosen_pid = str(row.get("project_id") or "")
            chosen_name = str(row.get("project_name") or "")
            chosen_path = str(row.get("workspace_path") or "")
        else:
            ql = q.lower()
            if ql in ("独立", "独立对话", "无项目", "outside"):
                chosen_pid = "outside-of-project"
                chosen_name = UNASSIGNED_PROJECT_NAME
            else:
                # Pass 1: exact project name match always wins over substring match
                for pid, pinfo in projects.items():
                    if ql == str(pinfo.get("name") or "").lower():
                        chosen_pid = pid
                        chosen_name = pinfo["name"]
                        chosen_path = pinfo.get("primary_path") or ""
                        break
                if not chosen_pid:
                    for row in last_projs:
                        rn = str(row.get("project_name") or "")
                        if ql == rn.lower():
                            chosen_pid = str(row.get("project_id") or "")
                            chosen_name = rn
                            chosen_path = str(row.get("workspace_path") or "")
                            break
                # Pass 2: substring match only when allowed and query has >= 2 chars
                if (not chosen_pid) and (not exact_only) and len(ql) >= 2:
                    for pid, pinfo in projects.items():
                        if ql in str(pinfo.get("name") or "").lower():
                            chosen_pid = pid
                            chosen_name = pinfo["name"]
                            chosen_path = pinfo.get("primary_path") or ""
                            break
                    if not chosen_pid:
                        for row in last_projs:
                            rn = str(row.get("project_name") or "")
                            if ql in rn.lower():
                                chosen_pid = str(row.get("project_id") or "")
                                chosen_name = rn
                                chosen_path = str(row.get("workspace_path") or "")
                                break

        if not chosen_pid:
            return None

        with self._state_lock:
            self._files_view_ctx.pop(view_key, None)

        # Always persist the selected project (whether it has existing conversations or not!)
        # so subsequent 「创建新对话 你的要求」 or 「状态」 targets this exact project instead of the previous project!
        sel_updates: dict[str, Any] = {
            "remote_project_id": chosen_pid,
            "remote_project_name": chosen_name,
            "remote_conv_id": "",
            "remote_conv_state": "awaiting_new",
        }
        if chosen_pid == "outside-of-project":
            scratch_dir = Path.home() / ".gemini" / "antigravity" / "scratch"
            scratch_dir.mkdir(parents=True, exist_ok=True)
            chosen_path = str(scratch_dir)
            sel_updates["remote_cwd"] = chosen_path
        elif chosen_path and Path(chosen_path).is_dir():
            sel_updates["remote_cwd"] = chosen_path
        else:
            sel_updates["remote_cwd"] = ""
        self._bump_scoped_selection(
            sel_updates,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )

        live_convs = self._list_live_conversations_cached(page_size=100)
        reg_snapshot = load_conversation_registry()
        matched: list[dict[str, Any]] = []
        meta_batch: list[dict[str, Any]] = []
        for c in live_convs:
            cid = str(c.get("id") or "").strip()
            meta = c.get("metadata") or {}
            pid = str(meta.get("projectId") or "outside-of-project").strip() or "outside-of-project"
            if pid != chosen_pid:
                continue
            ann = c.get("annotations") or {}
            st = c.get("state") or {}
            title = str(ann.get("title") or st.get("summary") or "未命名对话").strip().splitlines()[0][:80]
            upd = self._fmt_iso_local(str(st.get("updateTime") or ""))
            run_state = str(st.get("runState") or "")
            running = run_state == "RUN_STATE_RUNNING"
            waiting = run_state == "RUN_STATE_WAITING_FOR_USER"
            existing = reg_snapshot.get(cid)
            ws_path_use = chosen_path or (existing or {}).get("workspace_path") or ""
            meta_batch.append(
                {
                    "conv_id": cid,
                    "workspace_name": chosen_name,
                    "workspace_path": ws_path_use,
                    "title": title,
                    "project_id": chosen_pid,
                }
            )
            matched.append(
                {
                    "id": cid,
                    "project_id": chosen_pid,
                    "project_name": chosen_name,
                    "workspace_path": ws_path_use,
                    "title": title,
                    "updated": upd,
                    "running": running,
                    "waiting": waiting,
                }
            )
        if meta_batch:
            batch_record_conversation_metas(meta_batch)

        if not matched:
            save_last_convs([], chat_key=view_key)
            save_last_list_mode("convs", chat_key=view_key)
            self._set_reply_card(
                chat_key,
                build_project_conversations_card(chosen_name, chosen_pid, []),
                card_only=True,
            )
            return f"📂 项目「{chosen_name}」下暂无最近对话。\n已为你切到该项目，直接发消息或发「创建新对话 你的要求」就会在此项目新建对话！"

        top_matched = matched[:9]
        save_last_convs(top_matched, chat_key=view_key)
        save_last_list_mode("project_convs", chat_key=view_key)
        self._set_reply_card(chat_key, build_project_conversations_card(chosen_name, chosen_pid, top_matched))
        pinned = load_pinned_slots()
        bound_map = batch_set_conv_slots(
            [(idx, m["id"]) for idx, m in enumerate(top_matched, 1)],
            respect_pinned=True,
        )
        lines = [f"📂 项目「{chosen_name}」下的具体对话（共 {len(matched)} 条，展示最近 {len(top_matched)} 条，当前已选中该项目）：\n"]
        for idx, m in enumerate(top_matched, 1):
            bound_ok = bool(bound_map.get(idx, False))
            run_tag = " ⏳运行中" if m["running"] else (" ⏸️等待确认" if m.get("waiting") else "")
            time_tag = f" ({m['updated']})" if m["updated"] else ""
            pin_note = " (固定槽已保留)" if (idx in pinned and not bound_ok) else ""
            lines.append(f"[{idx}] {m['title']}{run_tag}{time_tag}{pin_note}")

        lines.append("\n👉 回复单个数字（如「1」）选中并查看完整内容；发「1 你的要求」直接操控；发「创建新对话 你的要求」在此项目新开对话！")
        lines.append("💡 发「项目」可返回总项目列表。")
        return "\n".join(lines)

    @staticmethod
    def _format_single_turn(turn: dict[str, Any]) -> str:
        idx = turn.get("index", 1)
        ts = str(turn.get("time") or "").strip()
        ts_part = f" · {ts}" if ts else ""
        parts = [f"━━━━━━━━━━━━━━━━\n【第 {idx} 轮{ts_part}】"]
        user_txt = str(turn.get("user") or "").strip()
        if user_txt:
            parts.append(f"👤 我：\n{user_txt}")
        replies = [str(r).strip() for r in (turn.get("replies") or []) if str(r).strip()]
        if replies:
            parts.append("🤖 Antigravity：\n" + "\n\n".join(replies))
        elif user_txt:
            parts.append("🤖 Antigravity：（本轮暂无文本回复）")
        return "\n\n".join(parts)

    def _format_conversation_detail(
        self,
        conv_id: str,
        proj_name: str,
        conv_title: str,
        slot_num: int,
        max_burst_bytes: int = 54000,
        chat_key: str = "",
        *,
        foreground_banner: str = "",
        is_foreground: bool = True,
        is_backgrounded: bool = False,
        read_only: bool = False,
        peek_only: bool = False,
        sender_userid: str = "",
    ) -> str:
        """Render as much of the conversation transcript as possible without truncation; paginate ultra-long chats."""
        base_k = self._base_chat_key(chat_key)
        ukey_pg = self._user_state_key(chat_key, sender_userid)
        with self._pages_lock:
            self._earlier_pages_by_member.pop(ukey_pg, None)
            if ukey_pg == base_k:
                self._earlier_pages_by_chat[base_k] = []
            if not base_k:
                self._earlier_pages = []
        sn_tag = f"[{slot_num}] " if slot_num else ""
        detail = extract_conversation_turns(conv_id) if conv_id else {}
        turns: list[dict[str, Any]] = detail.get("turns") or []
        live_title = str(detail.get("title") or "").strip() or conv_title or "当前对话"
        run_state = str(detail.get("run_state") or "")
        summary = str(detail.get("summary") or "").strip()
        running_line = "\n⏳ 状态：该对话当前正在运行中" if run_state == "RUN_STATE_RUNNING" else ""

        id_tag = f" (#{conv_id[:8]})" if conv_id else ""
        header_lines = [
            f"{sn_tag}📂 项目：{proj_name}",
            f"💬 对话：{sn_tag}{live_title}{id_tag}",
        ]
        if running_line:
            header_lines.append("⏳ 状态：正在运行中")

        clean_fg_banner = str(foreground_banner or "").strip()
        if peek_only:
            switch_tip = (
                f"💡 发送「切到 #{conv_id[:8]}」或点下方「切到此对话」即可切换前台目标"
                if conv_id
                else "💡 发送「切换对话」可切换前台目标"
            )
            footer_parts = ["━━━━━━━━━━━━━━━━"]
            if clean_fg_banner:
                footer_parts.append(clean_fg_banner)
            footer_parts.append(switch_tip)
            footer = "\n".join(footer_parts)
        else:
            footer = (
                "━━━━━━━━━━━━━━━━\n"
                f"👉 已选中 {sn_tag or '当前对话'}，现在直接发消息即可继续操作此对话（发「项目」返回总列表）"
            )
        conv_meta_reg = get_conversation_meta(conv_id) if conv_id else None
        conv_proj_id = str((conv_meta_reg or {}).get("project_id") or "").strip()

        def _followup_card(rem_pages: int) -> dict[str, Any] | None:
            return _call_card_builder_compat(
                build_conv_followup_card,
                conv_id,
                workspace_name=proj_name,
                conv_title=live_title,
                project_id=conv_proj_id,
                exclude_action="conv_detail",
                remain_pages=rem_pages,
                optional_kwargs={
                    "foreground_banner": clean_fg_banner,
                    "is_foreground": is_foreground,
                    "is_backgrounded": is_backgrounded,
                    "read_only": read_only,
                },
            )

        if not turns:
            if summary:
                header_lines.append(f"\n📝 对话摘要：\n{summary}")
            else:
                header_lines.append("\n（该对话本地暂无可读取的聊天记录文件，可能为新建对话或尚未产生文本回复）")
            header_lines.append("\n" + footer)
            self._set_reply_card(chat_key, _followup_card(0))
            return "\n".join(header_lines)

        turn_blocks = [self._format_single_turn(t) for t in turns]
        total_turns = len(turn_blocks)

        full_body = "\n\n".join(turn_blocks)
        full_header = "\n".join(header_lines + [f"📊 共 {total_turns} 轮对话（完整展示，无截断）"])
        candidate_full = f"{full_header}\n\n{full_body}\n\n{footer}"
        if len(candidate_full.encode("utf-8")) <= max_burst_bytes:
            self._set_reply_card(chat_key, _followup_card(0))
            return candidate_full

        # Ultra-long conversation: show the newest complete turns fitting in max_burst_bytes,
        # and store earlier turns in self._earlier_pages so user can reply 「看更早」 for 100% history.
        overhead = len((full_header + "\n\n" + footer).encode("utf-8")) + 600
        budget = max(12000, max_burst_bytes - overhead)

        shown_indices: list[int] = []
        used = 0
        for i in range(total_turns - 1, -1, -1):
            blk_bytes = len(turn_blocks[i].encode("utf-8")) + 2
            if shown_indices and used + blk_bytes > budget:
                break
            shown_indices.append(i)
            used += blk_bytes
        shown_indices.reverse()

        first_shown = shown_indices[0]  # 0-based
        shown_text = "\n\n".join(turn_blocks[i] for i in shown_indices)

        # Handle the extreme edge case where even the single newest turn alone exceeds budget
        earlier_blocks: list[str] = turn_blocks[:first_shown]
        if len(shown_text.encode("utf-8")) > budget:
            enc_lines = shown_text.splitlines(keepends=True)
            tail_lines: list[str] = []
            tail_bytes = 0
            split_at = len(enc_lines)
            for idx_l in range(len(enc_lines) - 1, -1, -1):
                lb = len(enc_lines[idx_l].encode("utf-8"))
                if tail_lines and tail_bytes + lb > budget:
                    break
                tail_lines.append(enc_lines[idx_l])
                tail_bytes += lb
                split_at = idx_l
            tail_lines.reverse()
            head_part = "".join(enc_lines[:split_at]).rstrip()
            if head_part:
                earlier_blocks.append(f"【第 {first_shown + 1} 轮前半部分】\n{head_part}")
            shown_text = "".join(tail_lines).lstrip()

        # Pack earlier_blocks into reverse-chronological pages (~46 KB each) so each 「看更早」 steps back cleanly
        pages: list[str] = []
        if earlier_blocks:
            page_budget = 46000
            cur_page: list[str] = []
            cur_b = 0
            for blk in reversed(earlier_blocks):
                bb = len(blk.encode("utf-8")) + 2
                if cur_page and cur_b + bb > page_budget:
                    cur_page.reverse()
                    pages.append("\n\n".join(cur_page))
                    cur_page = [blk]
                    cur_b = bb
                else:
                    cur_page.append(blk)
                    cur_b += bb
            if cur_page:
                cur_page.reverse()
                pages.append("\n\n".join(cur_page))
        remain_pages = len(pages)
        if remain_pages > 0:
            card_pg = _followup_card(remain_pages) or build_earlier_pages_card(
                remain_pages,
                conv_id=conv_id,
                project_id=conv_proj_id,
            )
            card_pg_tid = str((card_pg or {}).get("task_id") or "").strip()
            now_p = time.time()
            page_state = {
                "conv_id": conv_id,
                "chat_key": base_k,
                "ukey": ukey_pg,
                "owner_userid": (sender_userid or "").strip(),
                "proj_name": proj_name,
                "conv_title": live_title,
                "project_id": conv_proj_id,
                "pages": list(pages),
                "next_idx": 0,
                "created_at": now_p,
                "is_foreground": is_foreground,
                "is_backgrounded": is_backgrounded,
                "read_only": read_only,
                "peek_only": peek_only,
                "foreground_banner": clean_fg_banner,
            }
            with self._pages_lock:
                for k_old, ts_old in list(self._earlier_pages_ts.items()):
                    if now_p - ts_old > 1800.0:
                        self._earlier_pages_ts.pop(k_old, None)
                        self._earlier_pages_by_chat.pop(k_old, None)
                for tid_old, rec_old in list(self._earlier_pages_by_card.items()):
                    if not isinstance(rec_old, dict) or (now_p - float(rec_old.get("created_at") or 0.0)) > 1800.0:
                        self._earlier_pages_by_card.pop(tid_old, None)
                for mk_old, rec_old in list(self._earlier_pages_by_member.items()):
                    if not isinstance(rec_old, dict) or (now_p - float(rec_old.get("created_at") or 0.0)) > 1800.0:
                        self._earlier_pages_by_member.pop(mk_old, None)
                if card_pg_tid:
                    self._earlier_pages_by_card[card_pg_tid] = dict(page_state)
                    while len(self._earlier_pages_by_card) > 60:
                        oldest_tid = min(
                            self._earlier_pages_by_card.keys(),
                            key=lambda k: float(self._earlier_pages_by_card[k].get("created_at") or 0.0),
                        )
                        self._earlier_pages_by_card.pop(oldest_tid, None)
                self._earlier_pages_by_member[ukey_pg] = dict(page_state)
                while len(self._earlier_pages_by_member) > 60:
                    oldest_mk = min(
                        self._earlier_pages_by_member.keys(),
                        key=lambda k: float(self._earlier_pages_by_member[k].get("created_at") or 0.0),
                    )
                    self._earlier_pages_by_member.pop(oldest_mk, None)
                if base_k and ukey_pg == base_k:
                    self._earlier_pages_by_chat[base_k] = list(pages)
                    self._earlier_pages_ts[base_k] = now_p
                    while len(self._earlier_pages_by_chat) > 30:
                        oldest_k = min(
                            self._earlier_pages_by_chat.keys(),
                            key=lambda k: self._earlier_pages_ts.get(k, 0.0),
                        )
                        self._earlier_pages_by_chat.pop(oldest_k, None)
                        self._earlier_pages_ts.pop(oldest_k, None)
                elif not base_k:
                    self._earlier_pages = list(pages)
                    self._earlier_pages_by_chat[""] = list(pages)
                    self._earlier_pages_ts[""] = now_p
            self._set_reply_card(chat_key, card_pg)
        else:
            self._set_reply_card(chat_key, _followup_card(0))
        range_tip = (
            f"第 {first_shown + 1}~{total_turns} 轮"
            if first_shown + 1 < total_turns
            else f"最新第 {total_turns} 轮"
        )
        more_hint = (
            f"📌 本对话共 {total_turns} 轮（内容极长），已展示 {range_tip}；"
            f"还有更早内容（共 {remain_pages} 批），回复「看更早」即可继续查看全部历史！"
        )
        hdr = "\n".join(header_lines + [more_hint])
        if peek_only:
            ftr_parts = [
                "━━━━━━━━━━━━━━━━",
                f"📌 回复「看更早」继续查看更早对话（剩余 {remain_pages} 批）；",
            ]
            if clean_fg_banner:
                ftr_parts.append(clean_fg_banner)
            if conv_id:
                ftr_parts.append(f"💡 发送「切到 #{conv_id[:8]}」或点下方「切到此对话」即可切换前台目标")
            ftr = "\n".join(ftr_parts)
        else:
            ftr = (
                "━━━━━━━━━━━━━━━━\n"
                f"📌 回复「看更早」继续查看更早对话（剩余 {remain_pages} 批）；\n"
                f"👉 已选中 {sn_tag or '当前对话'}，直接发消息即可继续操作此对话（发「项目」返回总列表）"
            )
        return f"{hdr}\n\n{shown_text}\n\n{ftr}"

    def _format_latest_reply_full(
        self,
        conv_id: str,
        proj_name: str,
        conv_title: str,
        slot_num: int,
        *,
        chat_key: str = "",
        project_id: str = "",
    ) -> str:
        """Return the complete, untruncated latest assistant reply for a conversation (triggered by 「全文」)."""
        detail = extract_conversation_turns(conv_id) if conv_id else {}
        turns: list[dict[str, Any]] = detail.get("turns") or []
        live_title = str(detail.get("title") or "").strip() or conv_title or "当前对话"
        slot_tail = f" [{slot_num}]" if slot_num else ""
        id_tag = f" · `#{conv_id[:8]}`" if conv_id else ""

        latest_replies: list[str] = []
        latest_ts = ""
        for t in reversed(turns):
            reps = [str(r).strip() for r in (t.get("replies") or []) if str(r).strip()]
            if reps:
                latest_replies = reps
                latest_ts = str(t.get("time") or "").strip()
                break

        time_part = f" · {latest_ts}" if latest_ts else ""
        proj_disp = (proj_name or "").strip() or "默认工作区"
        header = (
            f"**📄 完整回复{slot_tail}**\n"
            f"> 📁 项目：**{proj_disp}**\n"
            f"> 💬 对话：**{live_title}**{id_tag}{time_part}"
        )
        if not latest_replies:
            summary = str(detail.get("summary") or "").strip()
            body = summary if summary else "（该对话暂无可读取的完整回复文本）"
        else:
            body = "\n\n".join(latest_replies)
        footer = "> 💡 如需查看更早的多轮对话记录，可回复「对话记录」"
        if conv_id:
            pid = str(project_id or "").strip()
            if not pid:
                pid = str((get_conversation_meta(conv_id) or {}).get("project_id") or "").strip()
            self._set_reply_card(
                chat_key,
                build_conv_followup_card(
                    conv_id,
                    workspace_name=proj_disp,
                    conv_title=live_title,
                    project_id=pid,
                    exclude_action="conv_full",
                ),
            )
        return f"{header}\n\n{body}\n\n{footer}"

    def _peek_conversation_detail(
        self,
        chosen: dict[str, Any],
        cfg: dict[str, Any],
        slot_num: int = 0,
        chat_key: str = "",
        *,
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> list[str]:
        """Read-only peek of a conversation's transcript & actions WITHOUT mutating foreground focus."""
        cid = str(chosen.get("id") or chosen.get("conv_id") or "").strip()
        chosen_ws = str(chosen.get("workspace_path") or (bound_proj or {}).get("workspace_path") or "").strip()
        privacy_on = bool(cfg.get("privacy_mode", False))
        read_only = not bool(cfg.get("remote_control_enabled", True))
        fg_reminder = self._format_foreground_reminder(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            sender_userid=sender_userid,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            viewed_conv_id=cid,
            privacy_mode=privacy_on,
        )
        if not cid:
            pname = str(chosen.get("project_name") or "默认工作区").strip()
            return [
                f"📂 项目：{pname}\n该项目下暂无历史对话。\n{fg_reminder}"
            ]
        sel = self._load_scoped_selection(
            cfg,
            bot_id,
            bound_bot,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )
        cur_fg_cid = str(sel.get("remote_conv_id") or "").strip()
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        is_bg = is_conv_backgrounded(cid, scope_key=fsk, bot_id=bot_id) or is_conv_backgrounded(cid, bot_id=bot_id)
        proj_name, conv_title, sn = self._resolve_target_meta(
            cid,
            chosen_ws,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        return [
            self._format_conversation_detail(
                cid,
                proj_name,
                conv_title,
                sn or slot_num,
                chat_key=chat_key,
                foreground_banner=fg_reminder,
                is_foreground=(cid == cur_fg_cid),
                is_backgrounded=is_bg,
                read_only=read_only,
                peek_only=True,
                sender_userid=sender_userid,
            )
        ]

    def _select_and_show_conversation(
        self,
        chosen: dict[str, Any],
        cfg: dict[str, Any],
        slot_num: int,
        chat_key: str = "",
        *,
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        explicit_switch: bool = False,
    ) -> list[str]:
        cid = str(chosen.get("id") or chosen.get("conv_id") or "").strip()
        pid = str(chosen.get("project_id") or "").strip()
        pname = str(chosen.get("project_name") or "").strip()
        if not pid and cid:
            meta_reg = get_conversation_meta(cid) or {}
            pid = str(meta_reg.get("project_id") or "").strip()
            pname = pname or str(meta_reg.get("project_name") or "").strip()
        if bound_proj is not None:
            pid = str(bound_proj.get("project_id") or pid).strip()
            pname = str(bound_proj.get("project_name") or pname).strip()
        updates: dict[str, Any] = {
            "remote_conv_id": cid,
            "remote_conv_state": "bound" if cid else "awaiting_new",
            "remote_project_id": pid,
            "remote_project_name": pname,
        }
        chosen_ws = str(chosen.get("workspace_path") or (bound_proj or {}).get("workspace_path") or "").strip()
        updates["remote_cwd"] = chosen_ws if (chosen_ws and Path(chosen_ws).is_dir()) else ""
        view_key = self._user_state_key(chat_key, sender_userid)
        with self._state_lock:
            self._files_view_ctx.pop(view_key, None)
        cfg = self._bump_scoped_selection(
            updates,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )
        cur_list_mode_before = load_last_list_mode(chat_key=view_key)
        if explicit_switch or cur_list_mode_before not in ("running_convs", "recent_convs", "project_convs"):
            save_last_list_mode("convs", chat_key=view_key)
        if not cid:
            return [
                f"[{slot_num}] ✅ 已切换前台目标\n"
                f"📁 当前项目：{pname or chosen.get('project_name')}\n"
                "💬 当前对话：待新建\n"
                "👉 下一条普通消息将发往此处（在这个项目下新建对话）。"
            ]
        proj_name, conv_title, sn = self._resolve_target_meta(
            cid,
            str(cfg.get("remote_cwd") or ""),
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        is_bg = is_conv_backgrounded(cid, scope_key=fsk, bot_id=bot_id) or is_conv_backgrounded(cid, bot_id=bot_id)
        detail_txt = self._format_conversation_detail(
            cid,
            proj_name,
            conv_title,
            sn or slot_num,
            chat_key=chat_key,
            is_foreground=True,
            is_backgrounded=is_bg,
            read_only=not bool(cfg.get("remote_control_enabled", True)),
            peek_only=False,
            sender_userid=sender_userid,
        )
        if explicit_switch:
            sn_lead = f"[{sn or slot_num}] " if (sn or slot_num) else ""
            banner = (
                f"✅ 已切换前台目标\n"
                f"📁 当前项目：{proj_name}\n"
                f"💬 当前对话：{sn_lead}{conv_title} (#{cid[:8]})\n"
                f"👉 下一条普通消息将发往此处\n\n"
            )
            return [banner + detail_txt]
        return [detail_txt]

    def _find_project_dir(self, query: str) -> tuple[str, Path] | None:
        raw = query.strip().strip('"').strip("'")
        if not raw or has_unsafe_windows_path_syntax(raw):
            return None
        p = Path(raw).expanduser()
        if p.is_absolute():
            ok_proj, _pid, pname = self._is_allowed_project_path(p)
            if ok_proj:
                resolved = safe_resolve_path(p)
                if resolved is not None:
                    return (pname or resolved.name), resolved
            return None

        q_low = raw.lower()
        # 1. Exact match first, then substring match against real Antigravity projects
        all_projs = list(load_antigravity_projects().values())
        for pinfo in all_projs:
            pname = str(pinfo.get("name") or "")
            ppath = str(pinfo.get("primary_path") or "")
            if ppath and Path(ppath).is_dir() and pname.lower() == q_low:
                rp = safe_resolve_path(ppath)
                if rp is not None:
                    return pname, rp
        for pinfo in all_projs:
            pname = str(pinfo.get("name") or "")
            ppath = str(pinfo.get("primary_path") or "")
            if ppath and Path(ppath).is_dir():
                if q_low in pname.lower() or q_low in ppath.lower():
                    rp = safe_resolve_path(ppath)
                    if rp is not None:
                        return pname, rp

        candidates: list[Path] = []
        reg = load_conversation_registry()
        for meta in sorted(reg.values(), key=lambda x: x.get("updated_at", ""), reverse=True):
            wp = str(meta.get("workspace_path") or "").strip()
            if wp:
                pp = Path(wp)
                if pp.is_dir() and pp not in candidates:
                    candidates.append(pp)
        scratch = Path.home() / ".gemini" / "antigravity" / "scratch"
        if scratch.is_dir():
            for child in scratch.iterdir():
                if child.is_dir() and child not in candidates:
                    candidates.append(child)

        for cand in candidates:
            if cand.name.lower() == q_low:
                rc = safe_resolve_path(cand)
                if rc is not None:
                    return cand.name, rc
        for cand in candidates:
            if q_low in cand.name.lower() or q_low in str(cand).lower():
                rc = safe_resolve_path(cand)
                if rc is not None:
                    return cand.name, rc
        return None

    def _collect_pending_actions_for_scope(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
        sender_userid: str = "",
        allow_live_fetch: bool = True,
    ) -> list[dict[str, Any]]:
        """Aggregate & deterministically sort all pending actions (approvals, asks, choices, undelivered, confirms, retries)."""
        items: list[dict[str, Any]] = []
        clean_raw_chat = str(raw_chat_key or self._extract_raw_chat_from_key(chat_key)).strip()
        eff_bid = str(bot_id or (bound_bot or {}).get("bot_id") or "").strip()
        eff_undeliv_bid = eff_bid or (str(cfg.get("wecom_bot_id") or "").strip() if clean_raw_chat else "")
        privacy_on = bool(cfg.get("privacy_mode", False))
        uid = str(sender_userid or "").strip()
        now = time.time()
        gate_conv_ids: set[str] = set()

        # 1 & 2. Pending gate approvals & asks
        gm = getattr(self, "_gate_manager", None)
        if gm is not None and callable(getattr(gm, "list_pending_items", None)):
            try:
                pending_snap = gm.list_pending_items() or {}
            except Exception:
                pending_snap = {}

            def _gate_visible(item: dict[str, Any]) -> bool:
                it_chat = str(item.get("chatid") or "").strip()
                if clean_raw_chat and it_chat and it_chat != clean_raw_chat:
                    return False
                if bound_bot and bound_proj:
                    it_bid = str(item.get("bot_id") or "").strip()
                    if it_bid:
                        return bool(eff_bid and it_bid == eff_bid)
                    return self._is_in_bound_project(
                        bound_proj,
                        project_name=str(item.get("workspace_name") or ""),
                        conv_id=str(item.get("conv_id") or ""),
                    )
                return True

            for it in list(pending_snap.get("approvals") or []):
                if not isinstance(it, dict) or not _gate_visible(it):
                    continue
                rid = str(it.get("req_id") or "").strip()
                cid = str(it.get("conv_id") or "").strip()
                if cid:
                    gate_conv_ids.add(cid)
                rem = it.get("remaining_sec")
                items.append(
                    {
                        "kind": "approval",
                        "item_key": f"apv:{rid}",
                        "req_id": rid,
                        "conv_id": cid,
                        "workspace": str(it.get("workspace_name") or "").strip(),
                        "category": str(it.get("category") or "高危操作").strip(),
                        "title": str(it.get("summary") or it.get("tool_name") or "高危审批").strip(),
                        "remaining_sec": max(0, int(rem)) if rem is not None and not isinstance(rem, bool) else None,
                        "privacy_mode": privacy_on or bool(it.get("privacy_mode", False)),
                        "_priority": 0,
                    }
                )
            for it in list(pending_snap.get("asks") or []):
                if not isinstance(it, dict) or not _gate_visible(it):
                    continue
                rid = str(it.get("req_id") or "").strip()
                cid = str(it.get("conv_id") or "").strip()
                if cid:
                    gate_conv_ids.add(cid)
                rem = it.get("remaining_sec")
                items.append(
                    {
                        "kind": "ask",
                        "item_key": f"ask:{rid}",
                        "req_id": rid,
                        "conv_id": cid,
                        "workspace": str(it.get("workspace_name") or "").strip(),
                        "title": str(it.get("title") or it.get("question") or "Agent 提问").strip(),
                        "question": str(it.get("question") or "").strip(),
                        "remaining_sec": max(0, int(rem)) if rem is not None and not isinstance(rem, bool) else None,
                        "privacy_mode": privacy_on or bool(it.get("privacy_mode", False)),
                        "_priority": 1,
                    }
                )

        # 3. Non-gate live RUN_STATE_WAITING_FOR_USER desktop convs
        if allow_live_fetch:
            try:
                live_convs = self._list_live_conversations_cached(page_size=40)
            except Exception:
                live_convs = []
            if live_convs:
                projects = load_antigravity_projects()
                reg_snapshot = load_conversation_registry()
                seen_w: set[str] = set()
                for c in live_convs:
                    if not isinstance(c, dict):
                        continue
                    cid = str(c.get("id") or "").strip()
                    if not cid or cid in seen_w or cid in gate_conv_ids:
                        continue
                    st = c.get("state") or {}
                    if str(st.get("runState") or "").strip() != "RUN_STATE_WAITING_FOR_USER":
                        continue
                    meta_c = c.get("metadata") or {}
                    if str(meta_c.get("parentConversationId") or "").strip():
                        continue
                    pid = str(meta_c.get("projectId") or "outside-of-project").strip() or "outside-of-project"
                    pinfo = projects.get(pid) if pid else None
                    existing = reg_snapshot.get(cid)
                    pname = str(
                        (pinfo or {}).get("name")
                        or (existing or {}).get("project_name")
                        or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "桌面工作区")
                    ).strip()
                    ws_path = str((pinfo or {}).get("primary_path") or (existing or {}).get("workspace_path") or "").strip()
                    if bound_bot and bound_proj:
                        if not self._is_in_bound_project(
                            bound_proj,
                            project_id=pid,
                            workspace_path=ws_path,
                            project_name=pname,
                            conv_id=cid,
                        ):
                            continue
                        pname = str(bound_proj.get("project_name") or pname).strip()
                    seen_w.add(cid)
                    ann = c.get("annotations") or {}
                    raw_t = str(ann.get("title") or st.get("summary") or "等待用户输入").strip()
                    title = (raw_t.splitlines() or ["等待用户输入"])[0][:60]
                    items.append(
                        {
                            "kind": "waiting_choice",
                            "item_key": f"wait:{cid[:8].lower()}",
                            "conv_id": cid,
                            "workspace": pname,
                            "title": title,
                            "remaining_sec": None,
                            "privacy_mode": privacy_on,
                            "_priority": 2,
                        }
                    )

        # 4. Scoped undelivered items (delivery_state != "confirmed")
        try:
            missed_scoped, _ = filter_wecom_undelivered_for_chat(
                load_wecom_undelivered(),
                chat_key=clean_raw_chat,
                bot_id=eff_undeliv_bid,
            )
        except Exception:
            missed_scoped = []
        for uitem in missed_scoped:
            if not isinstance(uitem, dict):
                continue
            dstate = str(uitem.get("delivery_state") or "unsent").strip().lower()
            if dstate == "confirmed":
                continue
            iid = str(uitem.get("id") or "").strip()
            if not iid:
                continue
            upriv = is_undelivered_item_private(uitem, cfg)
            is_unconf = dstate == "unconfirmed"
            items.append(
                {
                    "kind": "unconfirmed" if is_unconf else "undelivered",
                    "item_key": f"undeliv:{iid}",
                    "id": iid,
                    "conv_id": str(uitem.get("conversation_id") or "").strip(),
                    "workspace": "" if upriv else str(uitem.get("workspace") or "").strip(),
                    "title": (
                        "🔒 隐私保护通知"
                        if upriv
                        else str(uitem.get("summary") or uitem.get("title") or "未送达通知").strip()[:45]
                    ),
                    "remaining_sec": None,
                    "privacy_mode": upriv,
                    "_priority": 3 if is_unconf else 4,
                }
            )

        # 5. Active file confirms & manual retries scoped to chat/user
        base_ck = self._base_chat_key(chat_key)
        eff_owner_bid = self._effective_owner_bot_id(bot_id, cfg, chat_key=base_ck)
        with self._state_lock:
            fcs = self._active_file_confirms_for_chat_unlocked(base_ck, now)
            mrs = self._active_manual_retries_for_chat_unlocked(base_ck, bot_id=eff_owner_bid, now=now)
        for pf in fcs:
            pf_owner = str(pf.get("owner_userid") or "").strip()
            if uid and pf_owner and pf_owner.lower() != uid.lower():
                continue
            rid = str(pf.get("req_id") or "").strip()
            if not rid:
                continue
            rem_fc = max(0, int(600.0 - (now - float(pf.get("created_at") or now))))
            items.append(
                {
                    "kind": "file_confirm",
                    "short_label": "文件",
                    "full_label": "附件确认",
                    "item_key": f"fconfirm:{rid}",
                    "req_id": rid,
                    "conv_id": str(pf.get("conv_id") or "").strip(),
                    "title": "附件发送确认" if privacy_on else f"确认发文件：{str(pf.get('name') or '附件')}",
                    "remaining_sec": rem_fc,
                    "privacy_mode": privacy_on,
                    "_priority": 4,
                }
            )
        for pmr in mrs:
            pmr_owner = str(pmr.get("owner_userid") or "").strip()
            if uid and pmr_owner and pmr_owner.lower() != uid.lower():
                continue
            rid = str(pmr.get("req_id") or "").strip()
            if not rid:
                continue
            rem_mr = max(0, int(MANUAL_RETRY_TTL_SEC - (now - float(pmr.get("created_at") or now))))
            items.append(
                {
                    "kind": "retry",
                    "short_label": "重试",
                    "full_label": "任务重试",
                    "item_key": f"retry:{rid}",
                    "req_id": rid,
                    "conv_id": str(pmr.get("conv_id") or "").strip(),
                    "workspace": "" if privacy_on else str(pmr.get("project_name") or "").strip(),
                    "title": "待确认重试任务" if privacy_on else f"待重试：{str(pmr.get('title') or '任务')[:36]}",
                    "remaining_sec": rem_mr,
                    "privacy_mode": privacy_on,
                    "_priority": 4,
                }
            )

        items.sort(
            key=lambda it: (
                0 if it.get("remaining_sec") is not None else 1,
                float(it["remaining_sec"]) if it.get("remaining_sec") is not None else float("inf"),
                int(it.get("_priority", 9)),
                str(it.get("item_key") or ""),
            )
        )
        return items

    def _collect_scope_overview_counts(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
        sender_userid: str = "",
        allow_live_fetch: bool = True,
    ) -> dict[str, int]:
        """Compute lightweight `{running_count, pending_count, error_count}` overview badges for home card."""
        running_count = 0
        error_count = 0
        base_ck = self._base_chat_key(chat_key)
        eff_bid = str(bot_id or (bound_bot or {}).get("bot_id") or "").strip()
        eff_owner_bid = self._effective_owner_bot_id(bot_id, cfg, chat_key=base_ck)

        with self._proc_lock:
            if self._active_proc is not None and self._active_proc.poll() is None:
                if bound_bot and bound_proj:
                    owned = self._is_active_task_owned_by_unlocked(bot_id=eff_bid, chat_key=base_ck, cfg=cfg)
                    if owned or (eff_bid and str(self._active_bot_id or "").strip() == eff_bid):
                        running_count += 1
                else:
                    running_count += 1

        if allow_live_fetch:
            try:
                live_convs = self._list_live_conversations_cached(page_size=40)
            except Exception:
                live_convs = []
            for c in live_convs:
                if not isinstance(c, dict):
                    continue
                cid = str(c.get("id") or "").strip()
                if not cid:
                    continue
                meta_c = c.get("metadata") or {}
                if str(meta_c.get("parentConversationId") or "").strip():
                    continue
                st = c.get("state") or {}
                rs = str(st.get("runState") or "").strip()
                if rs not in ("RUN_STATE_RUNNING", "RUN_STATE_ERROR", "RUN_STATE_FAILED"):
                    continue
                if bound_bot and bound_proj:
                    pid = str(meta_c.get("projectId") or "outside-of-project").strip() or "outside-of-project"
                    if not self._is_in_bound_project(bound_proj, project_id=pid, conv_id=cid):
                        continue
                if rs == "RUN_STATE_RUNNING":
                    running_count += 1
                else:
                    error_count += 1

        now = time.time()
        with self._state_lock:
            mrs = self._active_manual_retries_for_chat_unlocked(base_ck, bot_id=eff_owner_bid, now=now)
        error_count += len(mrs)

        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        for bg in list_background_convs(scope_key=fsk, bot_id=bot_id):
            if str(bg.get("status") or "").strip().lower() in ("error", "failed"):
                error_count += 1

        pending_items = self._collect_pending_actions_for_scope(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            sender_userid=sender_userid,
            allow_live_fetch=allow_live_fetch,
        )
        return {
            "running_count": running_count,
            "pending_count": len(pending_items),
            "error_count": error_count,
        }

    def get_home_card_data(
        self,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        *,
        allow_live_fetch: bool = False,
    ) -> dict[str, Any]:
        """Lightweight home-card data & prebuilt card for WeCom `enter_chat` welcome and status views."""
        cfg = load_config()
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, bot_id)
        raw_chat_key = self._extract_raw_chat_from_key(chat_key)
        eff_ck = make_bot_chat_key(raw_chat_key, bot_id, cfg) if raw_chat_key else (chat_key or "").strip()
        sel = self._load_scoped_selection(
            cfg,
            bot_id,
            bound_bot,
            chat_key=eff_ck,
            sender_userid=sender_userid,
        )
        conv_id = str(sel.get("remote_conv_id") or "").strip()
        if bound_bot and bound_proj and conv_id and not self._is_in_bound_project(bound_proj, conv_id=conv_id):
            conv_id = ""
        cwd = str(sel.get("remote_cwd") or (bound_proj or {}).get("workspace_path") or "").strip()
        proj_name, conv_title, _sn = self._resolve_target_meta(
            conv_id,
            cwd,
            use_global_slot=False,
            bound_proj=bound_proj,
        )
        bound_proj_name = ""
        if bound_bot and bound_proj:
            bound_proj_name = str(bound_proj.get("project_name") or "").strip()
            proj_name = bound_proj_name or proj_name
        elif not conv_id and str(sel.get("remote_project_name") or "").strip():
            proj_name = str(sel.get("remote_project_name") or "").strip()
        counts = self._collect_scope_overview_counts(
            cfg,
            chat_key=eff_ck,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            sender_userid=sender_userid,
            allow_live_fetch=allow_live_fetch,
        )
        read_only = not bool(cfg.get("remote_control_enabled", True))
        privacy_on = bool(cfg.get("privacy_mode", False))
        card = build_home_status_card(
            project_name=proj_name,
            conv_id=conv_id,
            conv_title=conv_title if conv_id else "",
            running_count=counts["running_count"],
            pending_count=counts["pending_count"],
            error_count=counts["error_count"],
            bound_project_name=bound_proj_name,
            read_only=read_only,
            privacy_mode=privacy_on,
        )
        return {
            "project_name": proj_name,
            "conv_id": conv_id,
            "conv_title": conv_title if conv_id else "",
            "running_count": counts["running_count"],
            "pending_count": counts["pending_count"],
            "error_count": counts["error_count"],
            "bound_project_name": bound_proj_name,
            "read_only": read_only,
            "privacy_mode": privacy_on,
            "card": card,
        }

    def _build_pending_actions_text_and_card(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
        sender_userid: str = "",
    ) -> tuple[str, dict[str, Any]]:
        """Build unified 「待我处理」 inbox summary text and paginated interactive card."""
        items = self._collect_pending_actions_for_scope(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            sender_userid=sender_userid,
            allow_live_fetch=True,
        )
        read_only = not bool(cfg.get("remote_control_enabled", True))
        privacy_on = bool(cfg.get("privacy_mode", False))
        card_proj_name = str(bound_proj.get("project_name") or "").strip() if (bound_bot and bound_proj) else ""
        card = build_pending_actions_card(
            items,
            project_name=card_proj_name,
            read_only=read_only,
            privacy_mode=privacy_on,
            page=1,
        )
        view_key = self._user_state_key(chat_key, sender_userid)
        with self._state_lock:
            self._pending_actions_view_by_chat[view_key] = {
                "items": list(items),
                "project_name": card_proj_name,
                "read_only": read_only,
                "privacy_mode": privacy_on,
                "card_task_id": str(card.get("task_id") or "").strip(),
                "created_at": time.time(),
            }
            while len(self._pending_actions_view_by_chat) > 64:
                oldest = min(
                    self._pending_actions_view_by_chat.keys(),
                    key=lambda k: float(self._pending_actions_view_by_chat[k].get("created_at") or 0.0),
                )
                self._pending_actions_view_by_chat.pop(oldest, None)

        if not items:
            txt = "✅ 当前暂无待我处理的事项（所有审批、等待选择、未读通知均已清空）。"
            if read_only:
                txt += "\n（当前远控已暂停，仅支持只读查看与刷新）"
            return txt, card

        kind_labels = {
            "approval": "🛡️ 高危审批",
            "ask": "❓ Agent提问",
            "waiting_choice": "💬 等你选择",
            "unconfirmed": "📬 未确认投递",
            "undelivered": "📬 未读通知",
            "file_confirm": "📎 附件确认",
            "retry": "🔁 待重试任务",
        }
        lines = [f"🟠 **待我处理**（共 {len(items)} 项，按紧急程度排序）："]
        for idx, it in enumerate(items[:12], 1):
            klbl = kind_labels.get(str(it.get("kind") or ""), "🟠 待处理")
            item_priv = privacy_on or bool(it.get("privacy_mode", False))
            rem = it.get("remaining_sec")
            rem_part = f"（剩余 {int(rem)}s）" if rem is not None else ""
            cid = str(it.get("conv_id") or "").strip()
            sid_part = f" `#{cid[:8]}`" if cid else ""
            if item_priv:
                lines.append(f"[{idx}] {klbl}{sid_part}{rem_part}")
            else:
                ws = str(it.get("workspace") or "").strip()
                ws_part = f" 📁{ws} ·" if (ws and ws != card_proj_name) else ""
                title = str(it.get("title") or klbl).strip()[:50]
                lines.append(f"[{idx}] {klbl}{ws_part} {title}{sid_part}{rem_part}")
        if len(items) > 12:
            lines.append(f"… 另有 {len(items) - 12} 项，请在下方卡片翻页查看")
        if read_only:
            lines.append("\n（当前远控已暂停，仅支持只读查看与刷新）")
        else:
            lines.append("\n👉 点击下方卡片按钮直接打开对应处理卡片。")
        return "\n".join(lines), card

    def _build_background_tasks_text_and_card(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Build UX-2 background tasks list text and paginated card without changing foreground focus."""
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        bg_items = list_background_convs(scope_key=fsk, bot_id=bot_id)
        if not bg_items and ("::u:" not in fsk) and bot_id:
            bg_items = list_background_convs(bot_id=bot_id)
        if bound_bot and bound_proj:
            bg_items = [
                it
                for it in bg_items
                if self._is_in_bound_project(
                    bound_proj,
                    project_id=str(it.get("project_id") or ""),
                    project_name=str(it.get("project_name") or ""),
                    conv_id=str(it.get("conv_id") or ""),
                )
            ]

        # Enrich with live desktop state if available
        if bg_items:
            try:
                live_convs = self._list_live_conversations_cached(page_size=40)
            except Exception:
                live_convs = []
            live_by_id = {
                str(c.get("id") or "").strip(): c
                for c in live_convs
                if isinstance(c, dict) and str(c.get("id") or "").strip()
            }
            for it in bg_items:
                cid = str(it.get("conv_id") or "").strip()
                lc = live_by_id.get(cid)
                if lc is not None:
                    rs = str((lc.get("state") or {}).get("runState") or "").strip()
                    it["run_state"] = rs
                    new_st = ""
                    if rs == "RUN_STATE_RUNNING":
                        new_st = "running"
                    elif rs == "RUN_STATE_WAITING_FOR_USER":
                        new_st = "waiting"
                    elif rs == "RUN_STATE_IDLE":
                        new_st = "completed"
                    elif rs in ("RUN_STATE_ERROR", "RUN_STATE_FAILED"):
                        new_st = "error"
                    if new_st and new_st != str(it.get("status") or "").strip().lower():
                        it["status"] = new_st
                        update_background_conv_status(cid, new_st)
                it["bg_id"] = f"#B{it.get('bg_num') or 1}"

        privacy_on = bool(cfg.get("privacy_mode", False))
        read_only = not bool(cfg.get("remote_control_enabled", True))
        fg_banner = self._format_foreground_reminder(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            sender_userid=sender_userid,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            privacy_mode=privacy_on,
        )
        card = build_background_tasks_card(
            bg_items,
            foreground_banner=fg_banner,
            read_only=read_only,
            privacy_mode=privacy_on,
            page=1,
        )
        view_key = self._user_state_key(chat_key, sender_userid)
        with self._state_lock:
            self._bg_tasks_view_by_chat[view_key] = {
                "items": [dict(x) for x in bg_items],
                "foreground_banner": fg_banner,
                "read_only": read_only,
                "privacy_mode": privacy_on,
                "card_task_id": str(card.get("task_id") or "").strip(),
                "created_at": time.time(),
            }
            while len(self._bg_tasks_view_by_chat) > 64:
                oldest = min(
                    self._bg_tasks_view_by_chat.keys(),
                    key=lambda k: float(self._bg_tasks_view_by_chat[k].get("created_at") or 0.0),
                )
                self._bg_tasks_view_by_chat.pop(oldest, None)

        if not bg_items:
            return f"📋 当前没有后台运行的任务。\n{fg_banner}", card

        lines = [f"📋 **后台任务列表**（共 {len(bg_items)} 项，查看结果不会改变前台目标）："]
        st_badge = {
            "running": "🟢运行中",
            "waiting": "🟠待确认",
            "completed": "✅已完成",
            "error": "🔴异常",
        }
        for it in bg_items[:12]:
            btag = f"#B{it.get('bg_num') or 1}"
            badge = st_badge.get(str(it.get("status") or "running").lower(), "🟢运行中")
            sid = str(it.get("conv_id") or "")[:8]
            if privacy_on:
                lines.append(f"• {btag} {badge} · `#{sid}`")
            else:
                pname = str(it.get("project_name") or "").strip()
                title = str(it.get("title") or f"对话 #{sid}").strip()[:42]
                p_part = f"📁{pname} · " if pname else ""
                lines.append(f"• {btag} {badge} · {p_part}{title} (`#{sid}`)")
        lines.append(f"\n{fg_banner}")
        lines.append("💡 发「取消后台 #短ID」可恢复通知，发「切到 #短ID」可显式切换前台目标。")
        return "\n".join(lines), card

    def _build_push_scope_ctx(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        raw_chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        active_cid: str = "",
        active_proj_id: str = "",
        bound_proj: dict[str, str] | None = None,
        chattype: str = "",
    ) -> dict[str, Any]:
        eff_pid = str((bound_proj or {}).get("project_id") or active_proj_id or cfg.get("remote_project_id") or "").strip()
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        is_bg = bool(
            active_cid
            and (
                is_conv_backgrounded(active_cid, scope_key=fsk, bot_id=bot_id)
                or is_conv_backgrounded(active_cid, bot_id=bot_id)
            )
        )
        return {
            "chat_key": chat_key,
            "chat_id": raw_chat_key or self._extract_raw_chat_from_key(chat_key),
            "bot_id": bot_id,
            "project_id": eff_pid,
            "conv_id": active_cid,
            "chat_type": chattype,
            "sender_userid": sender_userid,
            "is_backgrounded": is_bg,
        }

    def _handle_mobile_push_mode_command(
        self,
        parsed: dict[str, Any],
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        raw_chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        active_cid: str = "",
        active_proj_id: str = "",
        chattype: str = "",
    ) -> tuple[list[str], dict[str, Any] | None]:
        """Handle read-only view or scoped mutation for UX-3 mobile push mode commands."""
        scope_ctx = self._build_push_scope_ctx(
            cfg,
            chat_key=chat_key,
            raw_chat_key=raw_chat_key,
            bot_id=bot_id,
            sender_userid=sender_userid,
            active_cid=active_cid,
            active_proj_id=active_proj_id,
            bound_proj=bound_proj,
            chattype=chattype,
        )
        hook_st = get_global_hook_status()
        if is_mobile_push_mode_readonly_command(parsed):
            target_q = str(parsed.get("target") or "").strip()
            if parsed.get("scope") == "project" and target_q and not (bound_bot and bound_proj):
                hits = self._match_projects(target_q, chat_key=self._user_state_key(chat_key, sender_userid))
                if len(hits) == 1:
                    scope_ctx["project_id"] = str(hits[0].get("project_id") or "").strip()
            txt = build_mobile_push_mode_status_text(cfg, scope_ctx=scope_ctx)
            card = build_mobile_settings_card(
                cfg,
                view="push",
                hook_status=hook_st,
                scope_ctx=scope_ctx,
            )
            return ([txt], card if _cards_enabled(cfg) else None)

        if not cfg.get("remote_control_enabled", True):
            return (
                [
                    "⏸️ 电脑端已暂停远程控制，当前仅保留状态查询与通知。\n"
                    "如需修改推送模式，请在电脑端推送助手顶部点击「恢复远控」。"
                ],
                None,
            )

        pm_scope = str(parsed.get("scope") or "global").strip().lower()
        pm_mode = str(parsed.get("mode") or "standard").strip().lower()
        if pm_scope == "project":
            target_q = str(parsed.get("target") or "").strip()
            if bound_bot and bound_proj:
                if target_q and not self._query_matches_bound_project(target_q, bound_proj, chat_key=chat_key):
                    return ([self._cross_project_block_reply(bound_bot, bound_proj, target_q)], None)
                scope_ctx["project_id"] = str(bound_proj.get("project_id") or "").strip()
            elif target_q:
                hits = self._match_projects(target_q, chat_key=self._user_state_key(chat_key, sender_userid))
                if not hits:
                    return ([f"❌ 未找到名为「{target_q}」的项目，无法设置该项目推送模式。"], None)
                if len(hits) > 1:
                    names = "、".join(str(m.get("project_name") or "") for m in hits[:4])
                    return ([f"⚠️ 匹配到多个项目（{names}），请写更完整的项目名称。"], None)
                scope_ctx["project_id"] = str(hits[0].get("project_id") or "").strip()
            if not scope_ctx.get("project_id"):
                return (["⚠️ 当前未选中具体项目，请先指定项目名（例如：项目推送模式 项目名 极简）。"], None)
        elif pm_scope == "conv":
            if not scope_ctx.get("conv_id"):
                return (["⚠️ 当前未选中具体对话，请先切换对话或使用 `#会话短ID 本对话推送模式 极简`。"], None)
        elif pm_scope == "chat":
            if not (scope_ctx.get("chat_key") or scope_ctx.get("chat_id")):
                return (["⚠️ 缺少当前会话标识，无法设置本会话推送模式。"], None)

        updated_card, toast, _updates = apply_mobile_setting_action(
            f"pmode:{pm_scope}:{pm_mode}",
            cfg=cfg,
            hook_status=hook_st,
            scope_ctx=scope_ctx,
        )
        new_cfg = load_config()
        status_txt = build_mobile_push_mode_status_text(new_cfg, scope_ctx=scope_ctx)
        return ([f"✅ {toast}\n\n{status_txt}"], updated_card if _cards_enabled(new_cfg) else None)

    def _build_status_text_and_card(
        self,
        cfg: dict[str, Any],
        conv_id_override: str = "",
        cwd_override: str = "",
        chat_key: str = "",
        *,
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
    ) -> tuple[str, dict[str, Any]]:
        conv_id = (conv_id_override or str(cfg.get("remote_conv_id") or "")).strip()
        cwd = (cwd_override or str(cfg.get("remote_cwd") or "")).strip()
        proj_name, conv_title, slot_num = self._resolve_target_meta(
            conv_id,
            cwd,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        if bound_bot and bound_proj:
            proj_name = str(bound_proj.get("project_name") or proj_name).strip()
        elif not conv_id and str(cfg.get("remote_project_name") or "").strip():
            proj_name = str(cfg.get("remote_project_name") or "").strip()
        live_state = fetch_conversation_meta(conv_id).get("run_state") if conv_id else ""
        conv_exists = check_conversation_exists(conv_id) if conv_id else "unknown"
        active_owned = False
        active_busy_other = False
        active_prompt_preview = ""
        with self._proc_lock:
            if self._active_proc is not None and self._active_proc.poll() is None:
                if self._is_active_task_owned_by_unlocked(bot_id=bot_id, chat_key=chat_key, cfg=cfg):
                    active_owned = True
                    active_prompt_preview = self._active_prompt[:36]
                else:
                    active_busy_other = True
        if active_owned:
            busy = f"后台 CLI 处理中：{active_prompt_preview}"
        elif active_busy_other:
            busy = "⏳ 后台 CLI 正忙（其他会话任务执行中）"
        elif live_state == "RUN_STATE_RUNNING":
            busy = "⏳ 桌面端该对话正在运行中"
        elif live_state == "RUN_STATE_WAITING_FOR_USER":
            busy = "⏸️ 桌面端该对话正在等待确认"
        else:
            busy = "空闲，随时可以发指令"
        engine = str(cfg.get("remote_exec_engine") or "desktop").strip().lower()
        engine_note = "desktop（续聊会新建带精简摘要+原对话路径的对话）" if engine == "desktop" else "cli（后台 agy.exe）"
        model_short = format_model_display(str(cfg.get("remote_model") or ""), short=True)
        conv_state = str(cfg.get("remote_conv_state") or "unbound")
        if conv_id:
            sn_tag = f"[{slot_num}] " if slot_num else ""
            conv_line = f"{sn_tag}{conv_title} (#{conv_id[:8]})"
        elif conv_state == "awaiting_new":
            conv_line = "等待新建对话（下条消息将在当前项目开新对话）"
        else:
            conv_line = "新对话（下条消息自动新建）"
        if bound_bot:
            eff_bid = str(bot_id or bound_bot.get("bot_id") or "").strip()
            undelivered_cnt = len(
                filter_wecom_undelivered_for_chat(
                    load_wecom_undelivered(),
                    chat_key=raw_chat_key,
                    bot_id=eff_bid,
                )[0]
            )
        else:
            eff_primary_bid = (bot_id or "").strip() or (
                str(cfg.get("wecom_bot_id") or "").strip() if raw_chat_key else ""
            )
            undelivered_cnt = len(
                filter_wecom_undelivered_for_chat(
                    load_wecom_undelivered(),
                    chat_key=raw_chat_key,
                    bot_id=eff_primary_bid,
                )[0]
            )
        rc_state = "已启用" if cfg.get("remote_control_enabled", True) else "已暂停"
        extra_lines = []
        if conv_id and conv_exists == "not_found" and not self._is_live_cli_conversation(conv_id):
            extra_lines.append("• ⚠️ 桌面端该对话已被删除（下次直接发消息时将自动解绑并请你重选目标）")
        sel_at = float(cfg.get("remote_selection_at") or 0.0)
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        recent_pushed = load_recent_pushed_convs(chat_key=chat_key, limit=3)
        recent_pushed = [
            p
            for p in recent_pushed
            if not p.get("background")
            and not is_conv_backgrounded(str(p.get("id") or ""), scope_key=fsk, bot_id=bot_id)
            and not is_conv_backgrounded(str(p.get("id") or ""), bot_id=bot_id)
        ]
        if bound_proj is not None:
            recent_pushed = [
                p
                for p in recent_pushed
                if self._is_in_bound_project(
                    bound_proj,
                    project_id=str(p.get("project_id") or ""),
                    workspace_path=str(p.get("workspace_path") or ""),
                    project_name=str(p.get("project_name") or ""),
                    conv_id=str(p.get("id") or ""),
                )
            ]
        newer_other = next(
            (
                p
                for p in recent_pushed
                if str(p.get("id") or "").strip() not in ("", conv_id)
                and float(p.get("pushed_at") or 0.0) > sel_at
            ),
            None,
        )
        if newer_other:
            np_id = str(newer_other.get("id") or "").strip()
            np_proj = str(newer_other.get("project_name") or "").strip() or "未知项目"
            np_title = str(newer_other.get("title") or np_id[:8]).strip()[:32]
            extra_lines.append(
                f"• 🔔 最新推送来自另一对话：📁{np_proj} · {np_title} (#{np_id[:8]})（直接发消息时会先请你确认目标）"
            )
        if cfg.get("push_only_when_away", False):
            extra_lines.append(f"• 🖥️ {format_presence_summary(cfg)}")
        if undelivered_cnt > 0:
            extra_lines.append(f"• 📬 断线暂存通知：{undelivered_cnt} 条（发「未读」查看，发「补发全部」补发）")
        extra_block = ("\n" + "\n".join(extra_lines)) if extra_lines else ""

        counts = self._collect_scope_overview_counts(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            sender_userid=sender_userid,
            allow_live_fetch=True,
        )
        overview_line = f"🟢 运行中 {counts['running_count']}  🟠 待确认 {counts['pending_count']}  🔴 异常 {counts['error_count']}"
        status_card = build_home_status_card(
            project_name=proj_name,
            conv_id=conv_id,
            conv_title=conv_title if conv_id else "",
            running_count=counts["running_count"],
            pending_count=counts["pending_count"],
            error_count=counts["error_count"],
            bound_project_name=(str(bound_proj.get("project_name") or "").strip() if (bound_bot and bound_proj) else ""),
            read_only=not bool(cfg.get("remote_control_enabled", True)),
            privacy_mode=bool(cfg.get("privacy_mode", False)),
        )
        if bound_bot and bound_proj:
            bot_name = str(bound_bot.get("name") or "项目专属机器人").strip()
            header_line = f"🤖 专属机器人：{bot_name}（已锁定 📁{proj_name}）\n📊 当前状态："
            tail_hint = "👉 直接打字即可在本项目对话，发「待办」查看待我处理，发「提任务」在本项目新开对话，发「列表」查看本项目对话。"
        else:
            header_line = "📊 当前状态："
            tail_hint = "👉 直接打字即可对话，发「待办」查看待我处理，发「提任务」选项目开新对话，发「项目」或「列表」查看全部任务。"
        text_out = (
            f"{header_line}\n"
            f"• 概览：{overview_line}\n"
            f"• 状态：{busy}\n"
            f"• 引擎：{engine_note} · 模型：{model_short} · 远控：{rc_state}\n"
            f"• 📁 项目：{proj_name}\n"
            f"• 💬 对话：{conv_line}{extra_block}\n"
            f"{tail_hint}"
        )
        return text_out, status_card

    def fetch_quota_usage(self, *, timeout_sec: int = QUOTA_CMD_TIMEOUT_SEC) -> dict[str, Any]:
        """Query Antigravity account quota via `agy usage --json` without disturbing active CLI tasks."""
        try:
            eff_timeout = max(5, int(timeout_sec))
        except (TypeError, ValueError):
            eff_timeout = QUOTA_CMD_TIMEOUT_SEC
        env = dict(os.environ)
        env["AGY_IM_SILENT_HOOK"] = "1"
        try:
            proc = subprocess.run(
                [self._agy_exe, "usage", "--json"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=eff_timeout,
                env=env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except FileNotFoundError:
            return {
                "ok": False,
                "groups": [],
                "raw_text": "",
                "error": f"未找到 Antigravity CLI（{self._agy_exe}），请确认本机已安装 agy。",
            }
        except subprocess.TimeoutExpired:
            self._log(f"查询账户额度超时（>{eff_timeout}s）")
            return {
                "ok": False,
                "groups": [],
                "raw_text": "",
                "error": f"查询账户额度超时（超过 {eff_timeout} 秒），请稍后重试或检查本机网络连接。",
            }
        except Exception as exc:
            self._log(f"查询账户额度异常: {exc}")
            return {
                "ok": False,
                "groups": [],
                "raw_text": "",
                "error": redact_secrets(f"调用 agy usage 异常：{exc}"),
            }

        return parse_agy_usage_output(
            proc.stdout or "",
            stderr=proc.stderr or "",
            returncode=proc.returncode,
        )

    def _build_quota_text_and_card(
        self,
        cfg: dict[str, Any],
        *,
        send_ack: Callable[[str], None] | None = None,
        now_ts: float | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Run account quota query and return `(markdown_reply, optional_quota_card)`."""
        if callable(send_ack):
            try:
                send_ack("⏳ 正在查询账户额度剩余...")
            except Exception:
                pass
        parsed = self.fetch_quota_usage()
        text_out, card = format_quota_reply_and_card(
            parsed,
            now_ts=now_ts,
            read_only=not bool(cfg.get("remote_control_enabled", True)),
        )
        return text_out, (card if _cards_enabled(cfg) else None)

    def _collect_running_tasks_for_scope(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
        force_refresh: bool = True,
    ) -> dict[str, Any]:
        """Collect in-progress desktop/CLI tasks and pending approvals/asks scoped to current bot & chat."""
        approvals: list[dict[str, Any]] = []
        asks: list[dict[str, Any]] = []
        cli_tasks: list[dict[str, Any]] = []
        desktop_convs: list[dict[str, Any]] = []

        clean_raw_chat = str(raw_chat_key or "").strip()
        eff_bid = str(bot_id or (bound_bot or {}).get("bot_id") or "").strip()

        gm = getattr(self, "_gate_manager", None)
        if gm is not None and callable(getattr(gm, "list_pending_items", None)):
            try:
                pending_snap = gm.list_pending_items() or {}
            except Exception:
                pending_snap = {}

            def _gate_visible(item: dict[str, Any]) -> bool:
                it_chat = str(item.get("chatid") or "").strip()
                if clean_raw_chat and it_chat and it_chat != clean_raw_chat:
                    return False
                if bound_bot and bound_proj:
                    it_bid = str(item.get("bot_id") or "").strip()
                    if it_bid:
                        return bool(eff_bid and it_bid == eff_bid)
                    return self._is_in_bound_project(
                        bound_proj,
                        project_name=str(item.get("workspace_name") or ""),
                        conv_id=str(item.get("conv_id") or ""),
                    )
                return True

            for it in list(pending_snap.get("approvals") or []):
                if not isinstance(it, dict) or not _gate_visible(it):
                    continue
                approvals.append(
                    {
                        "kind": "approval",
                        "req_id": str(it.get("req_id") or "").strip(),
                        "conv_id": str(it.get("conv_id") or "").strip(),
                        "workspace": str(it.get("workspace_name") or "").strip(),
                        "category": str(it.get("category") or "高危操作").strip(),
                        "title": str(it.get("summary") or it.get("tool_name") or "高危操作").strip(),
                        "remaining_sec": max(0, int(it.get("remaining_sec") or 0)),
                        "privacy_mode": bool(it.get("privacy_mode", False)),
                    }
                )
            for it in list(pending_snap.get("asks") or []):
                if not isinstance(it, dict) or not _gate_visible(it):
                    continue
                asks.append(
                    {
                        "kind": "ask",
                        "req_id": str(it.get("req_id") or "").strip(),
                        "conv_id": str(it.get("conv_id") or "").strip(),
                        "workspace": str(it.get("workspace_name") or "").strip(),
                        "title": str(it.get("title") or it.get("question") or "Agent 提问").strip(),
                        "question": str(it.get("question") or "").strip(),
                        "remaining_sec": max(0, int(it.get("remaining_sec") or 0)),
                        "privacy_mode": bool(it.get("privacy_mode", False)),
                    }
                )

        now = time.time()
        with self._proc_lock:
            if self._active_proc is not None and self._active_proc.poll() is None:
                owned = self._is_active_task_owned_by_unlocked(bot_id=bot_id, chat_key=chat_key, cfg=cfg)
                elapsed = int(max(0.0, now - self._active_started_at)) if self._active_started_at else 0
                act_ws = str(self._active_workspace or Path(str(cfg.get("remote_cwd") or "")).name or "CLI").strip()
                act_prompt = str(self._active_prompt or "后台 CLI 任务").strip()
                act_bid = str(self._active_bot_id or "").strip()
                act_src_chat = str(self._active_source_chatid or "").strip()
                visible_cli = True
                if bound_bot and bound_proj:
                    if owned or (eff_bid and act_bid == eff_bid):
                        visible_cli = True
                    elif (not act_bid) and self._is_in_bound_project(bound_proj, project_name=act_ws):
                        visible_cli = True
                    else:
                        visible_cli = False
                if visible_cli:
                    same_chat_or_owned = (
                        owned
                        or (not clean_raw_chat)
                        or (not act_src_chat)
                        or (act_src_chat == clean_raw_chat)
                    )
                    cli_tasks.append(
                        {
                            "kind": "cli_running",
                            "conv_id": "",
                            "workspace": act_ws if same_chat_or_owned else "其他会话",
                            "title": (act_prompt[:60] if same_chat_or_owned else "其他会话任务执行中"),
                            "elapsed_sec": elapsed,
                            "status": f"CLI运行中 ({elapsed}s)",
                            "owned": owned,
                            "same_chat": same_chat_or_owned,
                        }
                    )

        ls_ok = True
        live_convs: list[dict[str, Any]] = []
        try:
            use_checked = (
                type(self)._list_live_conversations_cached is AgyController._list_live_conversations_cached
                and "_list_live_conversations_cached" not in getattr(self, "__dict__", {})
                and getattr(list_live_conversations, "__module__", "") == "transcript_parser"
            )
            if use_checked:
                ls_ok, live_convs = list_live_conversations_checked(page_size=100)
            else:
                live_convs = self._list_live_conversations_cached(page_size=100, force_refresh=force_refresh)
        except Exception:
            ls_ok = False
            live_convs = []

        if live_convs:
            projects = load_antigravity_projects()
            reg_snapshot = load_conversation_registry()
            seen_cids: set[str] = set()
            for c in live_convs:
                if not isinstance(c, dict):
                    continue
                cid = str(c.get("id") or "").strip()
                if not cid or cid in seen_cids:
                    continue
                st = c.get("state") or {}
                rs = str(st.get("runState") or "").strip()
                if rs not in ("RUN_STATE_RUNNING", "RUN_STATE_WAITING_FOR_USER"):
                    continue
                meta_c = c.get("metadata") or {}
                if str(meta_c.get("parentConversationId") or "").strip():
                    continue
                pid = str(meta_c.get("projectId") or "outside-of-project").strip() or "outside-of-project"
                pinfo = projects.get(pid) if pid else None
                existing = reg_snapshot.get(cid)
                pname = str(
                    (pinfo or {}).get("name")
                    or (existing or {}).get("project_name")
                    or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "桌面工作区")
                ).strip()
                ws_path = str((pinfo or {}).get("primary_path") or (existing or {}).get("workspace_path") or "").strip()
                if bound_bot and bound_proj:
                    if not self._is_in_bound_project(
                        bound_proj,
                        project_id=pid,
                        workspace_path=ws_path,
                        project_name=pname,
                        conv_id=cid,
                    ):
                        continue
                    pname = str(bound_proj.get("project_name") or pname).strip()
                    ws_path = str(bound_proj.get("workspace_path") or ws_path).strip()
                    pid = str(bound_proj.get("project_id") or pid).strip()
                seen_cids.add(cid)
                ann = c.get("annotations") or {}
                raw_t = str(ann.get("title") or st.get("summary") or "未命名对话").strip()
                title = (raw_t.splitlines() or ["未命名对话"])[0][:80]
                raw_time = str(st.get("updateTime") or "")
                upd = self._fmt_iso_local(raw_time)
                waiting = rs == "RUN_STATE_WAITING_FOR_USER"
                desktop_convs.append(
                    {
                        "kind": "desktop_waiting" if waiting else "desktop_running",
                        "id": cid,
                        "conv_id": cid,
                        "project_id": pid,
                        "project_name": pname,
                        "workspace": pname,
                        "workspace_path": ws_path,
                        "title": title,
                        "updated": upd,
                        "raw_time": raw_time,
                        "running": not waiting,
                        "waiting": waiting,
                        "status": "等待确认" if waiting else "运行中",
                    }
                )
            desktop_convs.sort(key=lambda x: str(x.get("raw_time") or ""), reverse=True)
            desktop_convs.sort(key=lambda x: 0 if x.get("waiting") else 1)

        all_items = approvals + asks + cli_tasks + desktop_convs
        return {
            "approvals": approvals,
            "asks": asks,
            "cli_tasks": cli_tasks,
            "desktop_convs": desktop_convs,
            "all_items": all_items,
            "ls_ok": ls_ok,
        }

    def _build_running_tasks_text_and_card(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
        mutate_slots: bool = False,
    ) -> tuple[str, dict[str, Any]]:
        """Build unified text summary + interactive card for currently running/waiting tasks and pending gates."""
        snap = self._collect_running_tasks_for_scope(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            force_refresh=True,
        )
        approvals = snap["approvals"]
        asks = snap["asks"]
        cli_tasks = snap["cli_tasks"]
        desktop_convs = snap["desktop_convs"]
        all_items = snap["all_items"]
        ls_offline = not bool(snap["ls_ok"])

        rc_enabled = bool(cfg.get("remote_control_enabled", True))
        read_only = not rc_enabled
        privacy_on = bool(cfg.get("privacy_mode", False))
        card_proj_name = str(bound_proj.get("project_name") or "").strip() if (bound_bot and bound_proj) else ""
        bot_name = str(bound_bot.get("name") or "项目专属机器人").strip() if bound_bot else ""
        view_key = self._user_state_key(chat_key, sender_userid)
        displayed_convs = desktop_convs[:12]

        # ALWAYS persist per-user displayed list snapshot on BOTH normal & fast-control paths
        # (prevents stale "files" mode or pinned slot [1] from hijacking numeric replies to the visible list!).
        if displayed_convs:
            save_last_convs(displayed_convs, chat_key=view_key)
            save_last_list_mode("running_convs", chat_key=view_key)
            with self._state_lock:
                self._displayed_conv_lists[view_key] = {
                    "mode": "running_convs",
                    "convs": [dict(d) for d in displayed_convs],
                    "saved_at": time.time(),
                    "bot_id": str(bot_id or "").strip(),
                }
        else:
            save_last_convs([], chat_key=view_key)
            save_last_list_mode("running_empty", chat_key=view_key)
            with self._state_lock:
                self._displayed_conv_lists[view_key] = {
                    "mode": "running_empty",
                    "convs": [],
                    "saved_at": time.time(),
                    "bot_id": str(bot_id or "").strip(),
                }

        if mutate_slots and rc_enabled and desktop_convs:
            meta_batch = [
                {
                    "conv_id": d["conv_id"],
                    "workspace_name": d["project_name"],
                    "workspace_path": d["workspace_path"],
                    "title": d["title"],
                    "project_id": d["project_id"],
                }
                for d in desktop_convs[:20]
                if d.get("conv_id")
            ]
            if meta_batch:
                batch_record_conversation_metas(meta_batch)
            if not (bound_bot and bound_proj):
                batch_set_conv_slots(
                    [(idx, d["conv_id"]) for idx, d in enumerate(displayed_convs[:9], 1)],
                    respect_pinned=True,
                )

        card = build_running_tasks_card(
            all_items,
            project_name=card_proj_name,
            read_only=read_only,
            privacy_mode=privacy_on,
            ls_offline=ls_offline,
            page=1,
        )
        with self._state_lock:
            self._running_tasks_view_by_chat[view_key] = {
                "tasks": list(all_items),
                "project_name": card_proj_name,
                "read_only": read_only,
                "privacy_mode": privacy_on,
                "ls_offline": ls_offline,
                "card_task_id": str(card.get("task_id") or "").strip(),
                "created_at": time.time(),
            }

        if not all_items:
            if bound_bot and bound_proj:
                if ls_offline:
                    text_out = (
                        f"🤖 {bot_name} · ℹ️ 未检测到 Antigravity 桌面服务连接，"
                        f"项目「{card_proj_name}」当前无后台 CLI 或挂起任务。"
                    )
                else:
                    text_out = f"🤖 {bot_name} · ✅ 项目「{card_proj_name}」当前暂无进行中的任务。"
            else:
                if ls_offline:
                    text_out = "ℹ️ 当前未检测到 Antigravity 桌面服务连接，后台 CLI 与待审批/待回答均为空。"
                else:
                    text_out = "✅ 当前暂无进行中的任务（桌面端、后台 CLI 及审批/提问均空闲）。"
            if read_only:
                text_out += "\n（当前远控已暂停，仅支持只读查看与刷新）"
            return text_out, card

        total_cnt = len(all_items)
        lines: list[str] = []
        if privacy_on:
            header = (
                f"🤖 {bot_name} · 🔒 当前进行中的任务（隐私模式，共 {total_cnt} 项）："
                if (bound_bot and bound_proj)
                else f"🔒 当前进行中的任务（隐私模式，共 {total_cnt} 项）："
            )
            lines.append(header)
            if approvals:
                lines.append(f"\n🛡️ 待审批（{len(approvals)} 项）：")
                for apv in approvals:
                    lines.append(
                        f"• {apv['category']}（审批ID：`{apv['req_id']}`，剩余 {apv['remaining_sec']}s）"
                    )
            if asks:
                lines.append(f"\n❓ 待回答（{len(asks)} 项）：")
                for ask in asks:
                    lines.append(f"• 提问ID：`{ask['req_id']}`（剩余 {ask['remaining_sec']}s）")
            if cli_tasks:
                lines.append(f"\n⚡ 后台 CLI 运行中（{len(cli_tasks)} 项）：")
                for ct in cli_tasks:
                    lines.append(f"• 后台任务执行中（已运行 {ct['elapsed_sec']}s）")
            if desktop_convs:
                lines.append(f"\n💬 桌面端活跃对话（{len(desktop_convs)} 项）：")
                for idx, dc in enumerate(desktop_convs[:12], 1):
                    st_tag = "⏸️ 等待确认" if dc["waiting"] else "⏳ 运行中"
                    t_tag = f", {dc['updated']}" if dc.get("updated") else ""
                    lines.append(f"[{idx}] {st_tag} · 会话 `#{dc['conv_id'][:8]}`{t_tag}")
        else:
            if bound_bot and bound_proj:
                lines.append(
                    f"🤖 {bot_name} · 🔄 本项目进行中的任务（📁{card_proj_name}，共 {total_cnt} 项）："
                )
            else:
                lines.append(f"🔄 当前进行中的任务（共 {total_cnt} 项）：")
            if approvals:
                lines.append(f"\n🛡️ 待审批（{len(approvals)} 项）：")
                for apv in approvals:
                    if apv.get("privacy_mode"):
                        lines.append(
                            f"• [{apv['category']}] 隐私保护（审批ID：`{apv['req_id']}`，剩余 {apv['remaining_sec']}s）"
                        )
                    else:
                        ws_tag = f"📁{apv['workspace']} · " if (apv.get("workspace") and not card_proj_name) else ""
                        lines.append(
                            f"• [{apv['category']}] {ws_tag}{apv['title'][:50]}（审批ID：`{apv['req_id']}`，剩余 {apv['remaining_sec']}s）"
                        )
            if asks:
                lines.append(f"\n❓ 待回答（{len(asks)} 项）：")
                for ask in asks:
                    if ask.get("privacy_mode"):
                        lines.append(f"• 隐私保护提问（提问ID：`{ask['req_id']}`，剩余 {ask['remaining_sec']}s）")
                    else:
                        ws_tag = f"📁{ask['workspace']} · " if (ask.get("workspace") and not card_proj_name) else ""
                        lines.append(
                            f"• {ws_tag}{ask['title'][:50]}（提问ID：`{ask['req_id']}`，剩余 {ask['remaining_sec']}s）"
                        )
            if cli_tasks:
                lines.append(f"\n⚡ 后台 CLI 运行中（{len(cli_tasks)} 项）：")
                for ct in cli_tasks:
                    ws_tag = f"📁{ct['workspace']} · " if (ct.get("workspace") and not card_proj_name) else ""
                    lines.append(f"• {ws_tag}{ct['title']}（已运行 {ct['elapsed_sec']}s）")
            if desktop_convs:
                sec_hdr = "本项目活跃对话" if (bound_bot and bound_proj) else "桌面端活跃对话"
                lines.append(f"\n💬 {sec_hdr}（{len(desktop_convs)} 项）：")
                for idx, dc in enumerate(desktop_convs[:12], 1):
                    st_tag = "⏸️ 等待确认" if dc["waiting"] else "⏳ 运行中"
                    ws_tag = f"📁{dc['workspace']} · " if (dc.get("workspace") and not card_proj_name) else ""
                    t_tag = f", {dc['updated']}" if dc.get("updated") else ""
                    lines.append(f"[{idx}] {st_tag} · {ws_tag}{dc['title']} (`#{dc['conv_id'][:8]}`{t_tag})")
                if len(desktop_convs) > 12:
                    lines.append(f"… 另有 {len(desktop_convs) - 12} 个活跃对话，可在下方卡片翻页查看")

        if ls_offline:
            lines.append("\n⚠️ 提示：未连接到 Antigravity 桌面服务，以上仅包含后台 CLI 与挂起项。")
        if read_only:
            lines.append("\n（当前远控已暂停，仅支持只读查看与刷新）")
        elif desktop_convs:
            lines.append("\n👉 点击下方卡片可直达对应对话或一键刷新，也可回复数字（如「1」）切到对应对话。")
        else:
            lines.append("\n👉 点击下方卡片可一键刷新最新进度；待审批/提问可直接回复或点击原卡片处理。")

        return "\n".join(lines), card

    def _running_tasks_text(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
    ) -> str:
        text_out, run_card = self._build_running_tasks_text_and_card(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            sender_userid=sender_userid,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            mutate_slots=bool(cfg.get("remote_control_enabled", True)),
        )
        self._set_reply_card(chat_key, run_card)
        return text_out

    def _status_text(
        self,
        cfg: dict[str, Any],
        conv_id_override: str = "",
        cwd_override: str = "",
        chat_key: str = "",
        *,
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
    ) -> str:
        text_out, status_card = self._build_status_text_and_card(
            cfg,
            conv_id_override=conv_id_override,
            cwd_override=cwd_override,
            chat_key=chat_key,
            bot_id=bot_id,
            sender_userid=sender_userid,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
        )
        self._set_reply_card(chat_key, status_card)
        return text_out

    def _build_dashboard_text_and_card(
        self,
        cfg: dict[str, Any],
        *,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        raw_chat_key: str = "",
    ) -> tuple[str, dict[str, Any]]:
        """Build the Plan 3 active task dashboard report and quick-action card."""
        running_tasks = self.get_running_tasks_snapshot(include_live_desktop=True)
        pending: dict[str, Any] = {"approvals": [], "asks": []}
        gm = getattr(self, "_gate_manager", None)
        if gm is not None and callable(getattr(gm, "list_pending_items", None)):
            try:
                raw_pending = gm.list_pending_items()
                if isinstance(raw_pending, dict):
                    pending = raw_pending
            except Exception:
                pending = {"approvals": [], "asks": []}
        clean_raw_chat = (raw_chat_key or "").strip()
        clean_chat_key = (chat_key or "").strip()
        eff_bot_id = str(bot_id or (bound_bot or {}).get("bot_id") or "").strip()
        req_owner_bid = self._effective_owner_bot_id(eff_bot_id, cfg, chat_key=clean_chat_key)

        scoped_running_tasks: list[dict[str, Any]] = []
        for task in list(running_tasks or []):
            if not isinstance(task, dict):
                continue
            kind = str(task.get("kind") or "").strip().lower()
            if kind != "cli_running":
                scoped_running_tasks.append(task)
                continue

            item_bid = str(task.get("bot_id") or "").strip()
            item_ck = str(task.get("chat_key") or "").strip()
            item_src_chat = str(
                task.get("source_chatid") if "source_chatid" in task else (task.get("target") or "")
            ).strip()
            item_ws = str(task.get("workspace") or "").strip()
            item_ws_path = str(task.get("workspace_path") or "").strip()
            item_pid = str(task.get("project_id") or "").strip()
            item_tid = str(task.get("task_id") or "").strip()

            with self._proc_lock:
                owned_live = (
                    self._active_proc is not None
                    and self._active_proc.poll() is None
                    and self._is_active_task_owned_by_unlocked(
                        bot_id=eff_bot_id,
                        chat_key=clean_chat_key,
                        task_id=item_tid,
                        cfg=cfg,
                    )
                )

            if bound_bot and bound_proj:
                if owned_live or (eff_bot_id and item_bid == eff_bot_id):
                    visible_cli = True
                elif (not item_bid) and self._is_in_bound_project(
                    bound_proj,
                    project_id=item_pid,
                    workspace_path=item_ws_path,
                    project_name=item_ws,
                ):
                    visible_cli = True
                else:
                    visible_cli = False
                if not visible_cli:
                    continue

            owned = owned_live or (
                bool(clean_chat_key)
                and bool(item_ck)
                and item_ck == clean_chat_key
                and ((not item_bid) or (not req_owner_bid) or item_bid == req_owner_bid)
            )
            same_chat_or_owned = (
                owned
                or (not clean_raw_chat)
                or (bool(item_src_chat) and item_src_chat == clean_raw_chat)
                or ((not item_src_chat) and (not item_ck))
            )
            if same_chat_or_owned:
                scoped_running_tasks.append(task)
            else:
                redacted_task = dict(task)
                redacted_task["workspace"] = "其他会话"
                redacted_task.pop("workspace_name", None)
                redacted_task["title"] = "其他会话任务执行中"
                if bound_bot and bound_proj:
                    if not redacted_task.get("project_id") and bound_proj.get("project_id"):
                        redacted_task["project_id"] = str(bound_proj["project_id"])
                    if not redacted_task.get("workspace_path") and bound_proj.get("workspace_path"):
                        redacted_task["workspace_path"] = str(bound_proj["workspace_path"])
                scoped_running_tasks.append(redacted_task)

        scoped_approvals: list[dict[str, Any]] = []
        for it in list(pending.get("approvals") or []):
            if not isinstance(it, dict):
                continue
            it_chat = str(it.get("chatid") or "").strip()
            if clean_raw_chat and it_chat and it_chat != clean_raw_chat:
                continue
            scoped_approvals.append(it)
        scoped_asks: list[dict[str, Any]] = []
        for it in list(pending.get("asks") or []):
            if not isinstance(it, dict):
                continue
            it_chat = str(it.get("chatid") or "").strip()
            if clean_raw_chat and it_chat and it_chat != clean_raw_chat:
                continue
            scoped_asks.append(it)
        read_only = not bool(cfg.get("remote_control_enabled", True))
        privacy_on = bool(cfg.get("privacy_mode", False))
        fg_banner = self._format_foreground_reminder(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            sender_userid=sender_userid,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            privacy_mode=privacy_on,
        )
        pend_items = self._collect_pending_actions_for_scope(
            cfg,
            chat_key=chat_key,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            raw_chat_key=raw_chat_key,
            sender_userid=sender_userid,
            allow_live_fetch=False,
        )
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        bg_list = list_background_convs(scope_key=fsk, bot_id=bot_id)
        if not bg_list and ("::u:" not in fsk) and bot_id:
            bg_list = list_background_convs(bot_id=bot_id)
        return _call_with_supported_kwargs(
            build_dashboard_report_and_card,
            running_tasks=scoped_running_tasks,
            pending_approvals=scoped_approvals,
            pending_asks=scoped_asks,
            bound_proj=bound_proj,
            bot_id=(eff_bot_id if bound_proj is not None else ""),
            privacy_mode=privacy_on,
            include_progress=True,
            read_only=read_only,
            is_in_bound_project_fn=self._is_in_bound_project,
            foreground_banner=fg_banner,
            pending_count=len(pend_items),
            background_count=len(bg_list),
        )

    def _build_conv_progress_reply_and_card(
        self,
        conv_id: str,
        *,
        cfg: dict[str, Any],
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        checklist_mode: bool | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Build a Plan 3 live progress report and action card for a single conversation."""
        cid = str(conv_id or "").strip()
        read_only = not bool(cfg.get("remote_control_enabled", True))
        privacy_on = bool(cfg.get("privacy_mode", False))
        if not cid:
            return (
                "ℹ️ 当前尚未选中对话，请先发「看板」或「列表」选择一个对话查看实时进度。",
                build_status_action_card(read_only=read_only),
            )
        if bound_bot and bound_proj and not self._is_in_bound_project(bound_proj, conv_id=cid):
            return (
                self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{cid[:8]}"),
                None,
            )
        meta = dict(get_conversation_meta(cid) or {})
        live_meta = fetch_conversation_meta(cid) or {}
        live_state = str(live_meta.get("run_state") or "").strip()
        if not meta.get("title") and live_meta.get("title"):
            meta["title"] = str(live_meta["title"])
        tpath = resolve_transcript_path_for_conv(cid)
        if tpath is None:
            cli_cid = str(get_cli_resume_id(cid) or "").strip()
            if cli_cid and cli_cid != cid:
                tpath = resolve_transcript_path_for_conv(cli_cid)
        sel = self._load_scoped_selection(
            cfg,
            bot_id,
            bound_bot,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )
        cur_fg_cid = str(sel.get("remote_conv_id") or "").strip()
        is_fg = bool(cid and cur_fg_cid and cid == cur_fg_cid)
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        is_bg = is_conv_backgrounded(cid, scope_key=fsk, bot_id=bot_id) or is_conv_backgrounded(cid, bot_id=bot_id)
        fg_banner = (
            self._format_foreground_reminder(
                cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                viewed_conv_id=cid,
                privacy_mode=privacy_on,
            )
            if (not is_fg and chat_key)
            else ""
        )
        eff_checklist = bool(checklist_mode) if checklist_mode is not None else True
        return _call_with_supported_kwargs(
            build_conv_progress_text_and_card,
            cid,
            meta=meta,
            run_state=live_state,
            transcript_path=tpath,
            privacy_mode=privacy_on,
            read_only=read_only,
            foreground_banner=fg_banner,
            is_foreground=is_fg,
            is_backgrounded=is_bg,
            checklist_mode=eff_checklist,
        )

    def handle_fast_control_command(
        self,
        raw_text: str,
        *,
        source_chatid: str = "",
        sender_userid: str = "",
        bot_id: str = "",
        chattype: str = "",
        send_ack: Callable[[str], None] | None = None,
    ) -> tuple[bool, list[str], dict[str, Any] | None, bool]:
        """Handle read-only status/quota/pending/bgtasks/push-mode queries and CLI stop commands without chat lock.

        Returns `(handled, replies, reply_card, card_only)` directly without mutating shared per-chat card
        or replay slots so an in-flight long task on the same chat cannot be interfered with.
        """
        text = (raw_text or "").strip()
        if not text:
            return (False, [], None, False)
        norm = text.lower().strip(_STRIP_PUNCT_CHARS)
        is_status_cmd = norm in _FAST_STATUS_CMDS
        is_quota_cmd = norm in _FAST_QUOTA_CMDS
        is_running_cmd = norm in _FAST_RUNNING_CMDS
        is_dashboard_cmd = norm in _FAST_DASHBOARD_CMDS
        is_progress_cmd = norm in _FAST_PROGRESS_CMDS
        is_settings_cmd = norm in _FAST_SETTINGS_CMDS
        is_pending_cmd = norm in _FAST_PENDING_CMDS
        is_bgtasks_cmd = norm in _FAST_BGTASKS_CMDS
        is_stop_cmd = norm in _FAST_STOP_CMDS
        pm_parsed = parse_mobile_push_mode_command(text)
        hash_progress_pref = ""
        hash_peek_pref = ""
        hash_pm_parsed: dict[str, Any] | None = None
        prog_target_match = _PROGRESS_TARGET_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if not (
            is_status_cmd
            or is_quota_cmd
            or is_running_cmd
            or is_dashboard_cmd
            or is_progress_cmd
            or is_settings_cmd
            or is_pending_cmd
            or is_bgtasks_cmd
            or is_stop_cmd
            or pm_parsed is not None
            or prog_target_match is not None
        ):
            m_fast_hash = _HASH_TARGET_RE.match(text)
            if not m_fast_hash:
                m_ext_fast = _HASH_EXTENDED_TARGET_RE.match(text)
                if m_ext_fast:
                    ext_fast_rest = m_ext_fast.group(2).strip()
                    ext_fast_rest_norm = ext_fast_rest.lower().strip(_STRIP_PUNCT_CHARS)
                    if (
                        ext_fast_rest_norm in _FAST_PROGRESS_CMDS
                        or ext_fast_rest_norm in _FAST_QUOTA_CMDS
                        or ext_fast_rest.lower() == "/peek_detail"
                        or parse_mobile_push_mode_command(ext_fast_rest) is not None
                    ):
                        m_fast_hash = m_ext_fast
            if m_fast_hash:
                rest_raw = m_fast_hash.group(2).strip()
                rest_norm = rest_raw.lower().strip(_STRIP_PUNCT_CHARS)
                if rest_norm in _FAST_QUOTA_CMDS:
                    is_quota_cmd = True
                elif rest_norm in _FAST_PROGRESS_CMDS:
                    hash_progress_pref = m_fast_hash.group(1)
                elif rest_raw.lower() == "/peek_detail":
                    hash_peek_pref = m_fast_hash.group(1)
                else:
                    cand_hpm = parse_mobile_push_mode_command(rest_raw)
                    if cand_hpm is not None:
                        hash_progress_pref = m_fast_hash.group(1)
                        hash_pm_parsed = cand_hpm
        if not (
            is_status_cmd
            or is_quota_cmd
            or is_running_cmd
            or is_dashboard_cmd
            or is_progress_cmd
            or is_settings_cmd
            or is_pending_cmd
            or is_bgtasks_cmd
            or is_stop_cmd
            or pm_parsed is not None
            or prog_target_match is not None
            or hash_progress_pref
            or hash_peek_pref
        ):
            return (False, [], None, False)

        cfg = load_config()
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, bot_id)
        raw_chat_key = (source_chatid or sender_userid or "").strip()
        chat_key = make_bot_chat_key(raw_chat_key, bot_id, cfg)
        ukey = self._user_state_key(chat_key, sender_userid)

        if is_quota_cmd:
            q_text, q_card = self._build_quota_text_and_card(cfg, send_ack=send_ack)
            return (True, [q_text], q_card, False)

        if is_pending_cmd:
            pend_text, pend_card = self._build_pending_actions_text_and_card(
                cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                raw_chat_key=raw_chat_key,
                sender_userid=sender_userid,
            )
            return (True, [pend_text], pend_card if _cards_enabled(cfg) else None, False)

        if is_bgtasks_cmd:
            bg_text, bg_card = self._build_background_tasks_text_and_card(
                cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )
            return (True, [bg_text], bg_card if _cards_enabled(cfg) else None, False)

        if pm_parsed is not None or hash_pm_parsed is not None:
            eff_pm = hash_pm_parsed if hash_pm_parsed is not None else pm_parsed
            sel_pm = self._load_scoped_selection(cfg, bot_id, bound_bot, chat_key=chat_key, sender_userid=sender_userid)
            pm_cid = str(sel_pm.get("remote_conv_id") or "").strip()
            pm_pid = str((bound_proj or {}).get("project_id") or sel_pm.get("remote_project_id") or "").strip()
            if hash_pm_parsed is not None and hash_progress_pref:
                chosen_hpm = self._resolve_conv_by_prefix(hash_progress_pref)
                if not chosen_hpm:
                    return (
                        True,
                        [f"❌ 未找到被引用的会话 #{hash_progress_pref}，发「项目」或「列表」查看现有对话吧。"],
                        None,
                        False,
                    )
                pm_cid = str(chosen_hpm.get("id") or "").strip()
                if bound_bot and bound_proj and not self._is_in_bound_project(
                    bound_proj,
                    project_id=str(chosen_hpm.get("project_id") or ""),
                    workspace_path=str(chosen_hpm.get("workspace_path") or ""),
                    project_name=str(chosen_hpm.get("project_name") or ""),
                    conv_id=pm_cid,
                ):
                    return (
                        True,
                        [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{hash_progress_pref}")],
                        None,
                        False,
                    )
            pm_replies, pm_card = self._handle_mobile_push_mode_command(
                eff_pm,  # type: ignore[arg-type]
                cfg,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                active_cid=pm_cid,
                active_proj_id=pm_pid,
                chattype=chattype,
            )
            return (True, pm_replies, pm_card, False)

        if is_settings_cmd:
            sel_st = self._load_scoped_selection(cfg, bot_id, bound_bot, chat_key=chat_key, sender_userid=sender_userid)
            scope_ctx = self._build_push_scope_ctx(
                cfg,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                active_cid=str(sel_st.get("remote_conv_id") or "").strip(),
                active_proj_id=str(sel_st.get("remote_project_id") or "").strip(),
                bound_proj=bound_proj,
                chattype=chattype,
            )
            set_text, set_card = _call_with_supported_kwargs(
                build_mobile_settings_text_and_card,
                cfg,
                hook_status=get_global_hook_status(),
                scope_ctx=scope_ctx,
            )
            return (True, [set_text], set_card if _cards_enabled(cfg) else None, False)

        if is_dashboard_cmd:
            dash_text, dash_card = self._build_dashboard_text_and_card(
                cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                raw_chat_key=raw_chat_key,
            )
            return (True, [dash_text], dash_card, False)

        if hash_peek_pref:
            chosen_pk = self._resolve_conv_by_prefix(hash_peek_pref)
            if not chosen_pk:
                return (
                    True,
                    [f"❌ 未找到被引用的会话 #{hash_peek_pref}，发「项目」或「列表」查看现有对话吧。"],
                    None,
                    False,
                )
            pk_cid = str(chosen_pk.get("id") or "").strip()
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen_pk.get("project_id") or ""),
                workspace_path=str(chosen_pk.get("workspace_path") or ""),
                project_name=str(chosen_pk.get("project_name") or ""),
                conv_id=pk_cid,
            ):
                return (
                    True,
                    [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{hash_peek_pref}")],
                    None,
                    False,
                )
            # Capture reply card locally without leaking to shared slot
            pk_replies = self._peek_conversation_detail(
                chosen_pk,
                cfg,
                0,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )
            pk_card = self.consume_reply_card(chat_key)
            return (True, pk_replies, pk_card, False)

        if prog_target_match is not None:
            pt_hash = (prog_target_match.group(1) or "").strip()
            pt_slot = (prog_target_match.group(2) or "").strip()
            if pt_hash:
                chosen_pt = self._resolve_conv_by_prefix(pt_hash)
                miss_msg = f"❌ 未找到会话 #{pt_hash}，发「项目」或「列表」查看现有对话吧。"
            else:
                chosen_pt = self._resolve_conv_for_list_or_slot(
                    int(pt_slot),
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_proj=bound_proj,
                )
                miss_msg = f"还没有编号 [{pt_slot}] 的对话，发「进行中」或「列表」看看现有编号吧。"
            if not chosen_pt:
                return (True, [miss_msg], None, False)
            pt_cid = str(chosen_pt.get("id") or "").strip()
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen_pt.get("project_id") or ""),
                workspace_path=str(chosen_pt.get("workspace_path") or ""),
                project_name=str(chosen_pt.get("project_name") or ""),
                conv_id=pt_cid,
            ):
                return (
                    True,
                    [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{pt_cid[:8]}")],
                    None,
                    False,
                )
            prog_text, prog_card = self._build_conv_progress_reply_and_card(
                pt_cid,
                cfg=cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                checklist_mode=True,
            )
            return (True, [prog_text], prog_card, False)

        if hash_progress_pref:
            chosen_hp = self._resolve_conv_by_prefix(hash_progress_pref)
            if not chosen_hp:
                return (
                    True,
                    [f"❌ 未找到被引用的会话 #{hash_progress_pref}，发「项目」或「列表」查看现有对话吧。"],
                    None,
                    False,
                )
            hp_cid = str(chosen_hp.get("id") or "").strip()
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen_hp.get("project_id") or ""),
                workspace_path=str(chosen_hp.get("workspace_path") or ""),
                project_name=str(chosen_hp.get("project_name") or ""),
                conv_id=hp_cid,
            ):
                return (
                    True,
                    [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{hash_progress_pref}")],
                    None,
                    False,
                )
            prog_text, prog_card = self._build_conv_progress_reply_and_card(
                hp_cid,
                cfg=cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                checklist_mode=True,
            )
            return (True, [prog_text], prog_card, False)

        if is_progress_cmd:
            sel = self._load_scoped_selection(
                cfg,
                bot_id,
                bound_bot,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            if bound_bot and bound_proj:
                sel_cid = str(sel.get("remote_conv_id") or "").strip()
                if sel_cid and not self._is_in_bound_project(bound_proj, conv_id=sel_cid):
                    sel_cid = ""
                active_cid = sel_cid
            else:
                active_cid = str(sel.get("remote_conv_id") or "").strip()
            prog_text, prog_card = self._build_conv_progress_reply_and_card(
                active_cid,
                cfg=cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                checklist_mode=True,
            )
            return (True, [prog_text], prog_card, False)

        if is_running_cmd:
            run_text, run_card = self._build_running_tasks_text_and_card(
                cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                raw_chat_key=raw_chat_key,
                mutate_slots=False,
            )
            return (True, [run_text], run_card, False)

        if is_status_cmd:
            sel = self._load_scoped_selection(
                cfg,
                bot_id,
                bound_bot,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            if bound_bot and bound_proj:
                sel_cid = str(sel.get("remote_conv_id") or "").strip()
                if sel_cid and not self._is_in_bound_project(bound_proj, conv_id=sel_cid):
                    sel = dict(sel)
                    sel["remote_conv_id"] = ""
                    sel["remote_conv_state"] = "unbound"
                scoped_cfg = self._effective_cfg_with_selection(cfg, sel, bound_proj)
                active_cid = str(sel.get("remote_conv_id") or "").strip()
                b_ws = str(bound_proj.get("workspace_path") or "").strip()
                sel_ws = str(sel.get("remote_cwd") or "").strip()
                if b_ws and Path(b_ws).is_dir():
                    active_cwd = b_ws
                elif sel_ws and Path(sel_ws).is_dir() and self._is_in_bound_project(bound_proj, workspace_path=sel_ws):
                    active_cwd = sel_ws
                else:
                    active_cwd = b_ws
            else:
                scoped_cfg = self._effective_cfg_with_selection(cfg, sel)
                active_cid = str(sel.get("remote_conv_id") or "").strip()
                active_cwd = str(sel.get("remote_cwd") or "").strip()
            st_text, st_card = self._build_status_text_and_card(
                scoped_cfg,
                conv_id_override=active_cid,
                cwd_override=active_cwd,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                raw_chat_key=raw_chat_key,
            )
            return (True, [st_text], st_card, False)

        if not cfg.get("remote_control_enabled", True):
            return (
                True,
                [
                    "⏸️ 电脑端已暂停远程控制，当前仅保留状态查询与通知。\n"
                    "如需恢复远程操控或传文件，请在电脑端推送助手顶部点击「恢复远控」。"
                ],
                None,
                False,
            )

        # Preserve contextual interactive cancellation ("取消") when this chat/user has no active CLI task
        # and currently holds a pending project-task / route-confirm / staged-media flow (or another member
        # in a group chat holds an active project picker so handle_incoming_text can return the guard).
        if norm == "取消" and not self.has_active_cli_for_chat(bot_id=bot_id, chat_key=chat_key, cfg=cfg):
            now = time.time()
            has_pending_interactive = False
            with self._state_lock:
                pt = self._pending_project_task.get(ukey)
                if isinstance(pt, dict) and (now - float(pt.get("created_at") or 0.0)) <= PROJECT_TASK_TTL_SEC:
                    has_pending_interactive = True
                pr = self._pending_route_confirm.get(ukey)
                if isinstance(pr, dict) and (now - float(pr.get("created_at") or 0.0)) <= ROUTE_CONFIRM_TTL_SEC:
                    has_pending_interactive = True
                tf = self._pending_task_form_prompt.get(ukey)
                if isinstance(tf, dict) and (now - float(tf.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC:
                    has_pending_interactive = True
                if self._has_active_task_form_session_unlocked(chat_key, now, sender_userid=sender_userid):
                    has_pending_interactive = True
                if not has_pending_interactive and ukey != chat_key:
                    # Check if another member in this group has an active project picker so we defer to the non-mutating guard
                    _pk_o, _pt_o, err_o = self._find_group_pending_entry_unlocked(
                        self._pending_project_task,
                        chat_key,
                        sender_userid,
                        ttl_sec=PROJECT_TASK_TTL_SEC,
                        now=now,
                    )
                    if err_o == "仅发起人可操作":
                        has_pending_interactive = True
            if has_pending_interactive or self._has_active_staged_inbound_media(chat_key, sender_userid=sender_userid):
                return (False, [], None, False)

        _, msg = self.cancel_running(bot_id=bot_id, chat_key=chat_key, allow_global=False)
        return (True, [msg], None, False)

    def _collect_extra_dirs(self, conv_id: str, cwd: str, project_id: str = "") -> list[str]:
        dirs: list[str] = []
        proj_id = (project_id or "").strip()
        if not proj_id and conv_id:
            proj_id = fetch_conversation_meta(conv_id).get("project_id") or ""
            if not proj_id:
                proj_id = str((get_conversation_meta(conv_id) or {}).get("project_id") or "").strip()
        if not proj_id and cwd:
            proj_id, _ = self._match_project_id_for_cwd(cwd)
        if proj_id and proj_id != "outside-of-project":
            pinfo = load_antigravity_projects().get(proj_id) or {}
            for f in pinfo.get("folders") or []:
                if f and Path(f).is_dir() and f not in dirs:
                    dirs.append(f)
        if cwd and Path(cwd).is_dir() and cwd not in dirs:
            dirs.append(cwd)
        scratch = Path.home() / ".gemini" / "antigravity" / "scratch"
        if proj_id == "outside-of-project" or (not proj_id and not cwd):
            if scratch.is_dir() and str(scratch) not in dirs:
                dirs.append(str(scratch))
        return dirs

    def _store_files_view_ctx(
        self,
        chat_key: str,
        *,
        sender_userid: str = "",
        conv_id: str = "",
        cwd: str = "",
        project_id: str = "",
        items_by_idx: dict[str, dict[str, Any]] | None = None,
    ) -> int:
        ukey = self._user_state_key(chat_key, sender_userid)
        now_ts = time.time()
        with self._state_lock:
            self._files_list_version_seq += 1
            ver = self._files_list_version_seq
            for old_k, old_v in list(self._files_view_ctx.items()):
                if not isinstance(old_v, dict) or (now_ts - float(old_v.get("created_at") or 0.0)) > max(FILE_LIST_TTL_SEC * 2, 1800.0):
                    self._files_view_ctx.pop(old_k, None)
            self._files_view_ctx[ukey] = {
                "conv_id": str(conv_id or "").strip(),
                "cwd": str(cwd or "").strip(),
                "project_id": str(project_id or "").strip(),
                "owner_userid": str(sender_userid or "").strip(),
                "list_version": ver,
                "items_by_idx": {str(k): dict(v) for k, v in (items_by_idx or {}).items() if isinstance(v, dict)},
                "created_at": now_ts,
            }
            while len(self._files_view_ctx) > 128:
                oldest_k = min(
                    self._files_view_ctx.keys(),
                    key=lambda k: float((self._files_view_ctx.get(k) or {}).get("created_at") or 0.0),
                )
                self._files_view_ctx.pop(oldest_k, None)
            return ver

    def _build_files_list_reply(
        self,
        conv_id: str,
        cwd: str,
        chat_key: str = "",
        project_id: str = "",
        *,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        sender_userid: str = "",
    ) -> str:
        ukey = self._user_state_key(chat_key, sender_userid)
        proj_name, conv_title, sn = self._resolve_target_meta(
            conv_id,
            cwd,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        sn_tag = f"[{sn}] " if sn else ""
        cfg_now = load_config()
        allow_outside = False if bound_proj is not None else bool(cfg_now.get("file_send_allow_outside_workspace", False))
        extra_dirs = self._collect_extra_dirs(conv_id, cwd, project_id=project_id)
        files = extract_conversation_files(
            conv_id,
            workspace_path=cwd,
            limit=20,
            extra_dirs=extra_dirs,
            allow_outside_workspace=allow_outside,
        )
        if not files:
            save_last_files([], conv_id=conv_id, chat_key=ukey)
            self._store_files_view_ctx(
                chat_key,
                sender_userid=sender_userid,
                conv_id=conv_id,
                cwd=cwd,
                project_id=project_id,
                items_by_idx={},
            )
            self._set_reply_card(
                chat_key,
                _call_card_builder_compat(
                    build_files_list_card,
                    [],
                    back_conv_id=conv_id,
                    include_back=True,
                    optional_kwargs={"allow_project_browse": bool(cwd or project_id)},
                ),
            )
            return (
                f"{sn_tag}📎 对话「{conv_title}」里暂未自动识别到允许回传的现存文件。\n"
                "💡 你可点击下方卡片「📁项目目录」浏览并勾选项目文件，或直接发「发文件 文件名」（如：发文件 main.pdf）查找！"
            )
        snap_items = _build_file_snapshot_items(enumerate(files, 1))
        save_last_files(files, conv_id=conv_id, chat_key=ukey)
        save_last_list_mode("files", chat_key=ukey)
        self._store_files_view_ctx(
            chat_key,
            sender_userid=sender_userid,
            conv_id=conv_id,
            cwd=cwd,
            project_id=project_id,
            items_by_idx=snap_items,
        )
        allow_multi_select = _advanced_cards_enabled(cfg_now) and len(files) >= 2
        files_card = _call_card_builder_compat(
            build_files_list_card,
            files,
            back_conv_id=conv_id,
            include_back=True,
            optional_kwargs={
                "allow_multi_select": allow_multi_select,
                "allow_project_browse": bool(cwd or project_id),
            },
        )
        files_tid = str((files_card or {}).get("task_id") or "").strip()
        if files_tid:
            save_file_card_snapshot(
                files_tid,
                snap_items,
                conv_id=conv_id,
                cwd=cwd,
                project_id=project_id,
                chat_key=chat_key,
                owner_userid=sender_userid,
            )
        self._set_reply_card(chat_key, files_card)
        id_tag = f" (#{conv_id[:8]})" if conv_id else ""
        lines = [
            f"{sn_tag}📎 对话关联文件（📁 {proj_name} · {conv_title}{id_tag}，共 {len(files)} 个）：\n"
        ]
        for idx, f in enumerate(files[:15], 1):
            src_tag = "产物" if f.get("source") == "对话产物" else "文件"
            ext_tag = " · ⚠️项目外" if f.get("outside_workspace") else ""
            lines.append(f"[{idx}] {f['name']} ({f['size_text']} · {src_tag}{ext_tag})")
            lines.append(f"    {f['path']}")
        browse_hint = "；也可点「📁发项目文件」浏览整个项目目录直接挑文件" if (cwd or project_id) else ""
        lines.append(f"\n👉 核对路径后，回复数字（如「1」）或发「发文件 1」即可把文件传到企业微信{browse_hint}！")
        return "\n".join(lines)

    def _build_files_vote_reply(
        self,
        conv_id: str,
        cwd: str,
        chat_key: str = "",
        project_id: str = "",
        *,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        sender_userid: str = "",
    ) -> str:
        ukey = self._user_state_key(chat_key, sender_userid)
        proj_name, conv_title, sn = self._resolve_target_meta(
            conv_id,
            cwd,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        sn_tag = f"[{sn}] " if sn else ""
        cfg_now = load_config()
        allow_outside = False if bound_proj is not None else bool(cfg_now.get("file_send_allow_outside_workspace", False))
        extra_dirs = self._collect_extra_dirs(conv_id, cwd, project_id=project_id)
        files = extract_conversation_files(
            conv_id,
            workspace_path=cwd,
            limit=20,
            extra_dirs=extra_dirs,
            allow_outside_workspace=allow_outside,
        )
        if not files:
            save_last_files([], conv_id=conv_id, chat_key=ukey)
            self._store_files_view_ctx(
                chat_key,
                sender_userid=sender_userid,
                conv_id=conv_id,
                cwd=cwd,
                project_id=project_id,
                items_by_idx={},
            )
            self._set_reply_card(
                chat_key,
                _call_card_builder_compat(
                    build_files_list_card,
                    [],
                    back_conv_id=conv_id,
                    include_back=True,
                    optional_kwargs={"allow_project_browse": bool(cwd or project_id)},
                ),
            )
            return (
                f"{sn_tag}📎 对话「{conv_title}」里暂未自动识别到允许回传的现存文件。\n"
                "💡 你可点击下方卡片「📁项目目录」浏览并勾选项目文件，或直接发「发文件 文件名」（如：发文件 main.pdf）查找！"
            )
        snap_items = _build_file_snapshot_items(enumerate(files, 1))
        save_last_files(files, conv_id=conv_id, chat_key=ukey)
        save_last_list_mode("files", chat_key=ukey)
        self._store_files_view_ctx(
            chat_key,
            sender_userid=sender_userid,
            conv_id=conv_id,
            cwd=cwd,
            project_id=project_id,
            items_by_idx=snap_items,
        )
        v_card: dict[str, Any] | None = None
        adv_enabled = _advanced_cards_enabled(cfg_now)
        cards_on = _cards_enabled(cfg_now)
        if adv_enabled and len(files) >= 1:
            v_card = build_files_vote_card(files, conv_id=conv_id)
        if v_card:
            v_tid = str(v_card.get("task_id") or "").strip()
            if v_tid:
                save_file_card_snapshot(
                    v_tid,
                    snap_items,
                    conv_id=conv_id,
                    cwd=cwd,
                    project_id=project_id,
                    chat_key=chat_key,
                    owner_userid=sender_userid,
                )
            self._set_reply_card(chat_key, v_card)
        elif cards_on:
            f_card = build_files_list_card(files, back_conv_id=conv_id, include_back=True)
            f_tid = str((f_card or {}).get("task_id") or "").strip()
            if f_tid:
                save_file_card_snapshot(
                    f_tid,
                    snap_items,
                    conv_id=conv_id,
                    cwd=cwd,
                    project_id=project_id,
                    chat_key=chat_key,
                    owner_userid=sender_userid,
                )
            self._set_reply_card(chat_key, f_card)
        else:
            self._set_reply_card(chat_key, None)
        id_tag = f" (#{conv_id[:8]})" if conv_id else ""
        lines = [
            f"{sn_tag}📎 对话关联文件（📁 {proj_name} · {conv_title}{id_tag}，共 {len(files)} 个）：\n"
        ]
        for idx, f in enumerate(files[:15], 1):
            src_tag = "产物" if f.get("source") == "对话产物" else "文件"
            ext_tag = " · ⚠️项目外" if f.get("outside_workspace") else ""
            lines.append(f"[{idx}] {f['name']} ({f['size_text']} · {src_tag}{ext_tag})")
            lines.append(f"    {f['path']}")
        if v_card:
            lines.append("\n👉 在下方多选卡片勾选最多 5 个文件点「发送选中」，或直接发「发文件 1」。")
        elif cards_on:
            lines.append("\n👉 高级多选卡未开启，可点击下方按钮回传文件，或直接发「发文件 1」（单次最多 5 个可用 `/vfiles_send 1,2`）。")
        else:
            lines.append("\n👉 交互卡片未开启，请直接回复数字（如「1」）或发「发文件 1」回传文件（单次最多 5 个可用 `/vfiles_send 1,2`）。")
        return "\n".join(lines)

    def _send_validated_file(
        self,
        fpath: str,
        fname: str,
        fsize: str,
        conv_id: str,
        cwd: str,
        project_id: str,
        chat_key: str,
        send_file_cb: Callable[[str], tuple[bool, str]],
        send_ack: Callable[[str], None] | None,
        confirmed: bool = False,
        *,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        source_card_task_id: str = "",
        source_snapshot: dict[str, Any] | None = None,
        extra_remaining_files: list[tuple[int, dict[str, Any]]] | None = None,
        resume_browser: bool = False,
        sender_userid: str = "",
        chattype: str = "",
        file_identity: dict[str, Any] | None = None,
    ) -> list[str]:
        cfg_now = load_config()
        privacy_on = bool(cfg_now.get("privacy_mode", False))
        ukey = self._user_state_key(chat_key, sender_userid)
        ct_low = str(chattype or "").strip().lower()
        if ct_low == "group":
            is_group_chat = True
        elif ct_low == "single":
            is_group_chat = False
        else:
            is_group_chat = bool((sender_userid or "").strip()) and ukey != (chat_key or "").strip()

        allow_outside = False if bound_proj is not None else bool(cfg_now.get("file_send_allow_outside_workspace", False))
        extra_dirs = self._collect_extra_dirs(conv_id, cwd, project_id=project_id)
        if bound_proj is not None:
            bp_ws = str(bound_proj.get("workspace_path") or "").strip()
            if bp_ws and bp_ws not in extra_dirs:
                extra_dirs.insert(0, bp_ws)
        allowed, scope = is_path_allowed_for_conversation(
            fpath,
            conv_id=conv_id,
            workspace_path=cwd,
            extra_dirs=extra_dirs,
            allow_outside_workspace=allow_outside,
        )
        if not allowed:
            if scope.startswith("sensitive:"):
                reason = scope.split(":", 1)[1]
                return [f"🛡️ 安全拦截：出于凭证保护策略，禁止通过聊天软件直接发送敏感文件（{reason}）。"]
            if bound_bot and bound_proj:
                return [
                    f"🛡️ 专属机器人隔离拦截：文件「{fname}」位于本项目「{bound_proj['project_name']}」与本对话产物目录之外，禁止跨项目回传。"
                ]
            if privacy_on:
                return [
                    "🛡️ 安全策略拦截：该文件位于当前项目与本对话产物目录之外（🔒 隐私模式已隐藏路径与文件名）。"
                ]
            return [
                f"🛡️ 安全策略拦截：文件「{fname}」位于当前项目与本对话产物目录之外。\n"
                f"📂 路径：{fpath}\n"
                "默认仅允许回传当前项目目录或本对话产物目录内的文件；如确需放行，请在配置中开启 file_send_allow_outside_workspace。"
            ]

        if not Path(fpath).is_file():
            if privacy_on:
                return ["❌ 文件已不存在（🔒 隐私模式已隐藏路径与文件名）。"]
            return [f"❌ 文件已不存在：{fpath}"]

        # Cross-project / outside-workspace OR group-chat files ALWAYS require explicit preview & confirmation before upload!
        if (scope == "outside_allowed" or is_group_chat) and not confirmed:
            req_id = f"fc_{uuid.uuid4().hex[:10]}"
            now_ts = time.time()
            ident_meta: dict[str, Any]
            if isinstance(file_identity, dict) and file_identity.get("path"):
                ident_meta = dict(file_identity)
                if "mtime_ns" not in ident_meta or "size" not in ident_meta:
                    refreshed_id = _build_file_snapshot_items(
                        [(1, {"path": fpath, "name": fname, "size_text": fsize})]
                    ).get("1")
                    if isinstance(refreshed_id, dict):
                        ident_meta = refreshed_id
            else:
                ident_meta = (
                    _build_file_snapshot_items(
                        [(1, {"path": fpath, "name": fname, "size_text": fsize})]
                    ).get("1")
                    or {"path": fpath, "name": fname, "size_text": fsize}
                )
            proj_label_fc, _ct_fc, _sn_fc = self._resolve_target_meta(
                conv_id,
                cwd,
                use_global_slot=False,
                bound_proj=bound_proj,
            )
            raw_chat_fc = self._extract_raw_chat_from_key(chat_key)
            target_label = ("" if privacy_on else raw_chat_fc) if is_group_chat else ""
            entry_fc = {
                "req_id": req_id,
                "chat_key": (chat_key or "").strip(),
                "ukey": ukey,
                "owner_userid": (sender_userid or "").strip(),
                "is_group": is_group_chat,
                "chattype": str(chattype or "").strip() or ("group" if is_group_chat else "single"),
                "file_identity": ident_meta,
                "path": fpath,
                "fpath": fpath,
                "name": fname,
                "fname": fname,
                "size_text": fsize,
                "fsize": fsize,
                "conv_id": conv_id,
                "cwd": cwd,
                "project_id": project_id,
                "project_label": proj_label_fc,
                "target_label": target_label,
                "created_at": now_ts,
            }
            with self._state_lock:
                self._prune_expired_file_confirms_unlocked(now_ts)
                self._pending_file_confirm_by_id[req_id] = entry_fc
                self._pending_file_confirm[ukey] = entry_fc
                if len(self._pending_file_confirm_by_id) > 40:
                    oldest_rid = min(
                        self._pending_file_confirm_by_id.keys(),
                        key=lambda r: float(self._pending_file_confirm_by_id[r].get("created_at") or 0.0),
                    )
                    self._pending_file_confirm_by_id.pop(oldest_rid, None)
            self._set_reply_card(
                chat_key,
                _call_card_builder_compat(
                    build_file_confirm_card,
                    fname,
                    fsize,
                    fpath,
                    req_id=req_id,
                    optional_kwargs={
                        "is_group": is_group_chat,
                        "target_label": target_label,
                        "project_label": proj_label_fc,
                        "conv_id": conv_id,
                        "privacy_mode": privacy_on,
                        "allow_reselect": True,
                    },
                ),
            )
            if is_group_chat:
                if privacy_on:
                    cid_line = f"🆔 会话：#{conv_id[:8]}\n" if conv_id else ""
                    return [
                        "⚠️ 附件发送确认 — 即将发到群聊（全群可见）：\n"
                        f"{cid_line}"
                        f"🔒 隐私模式已隐藏路径与文件名（大小：{fsize or '未知大小'}）\n"
                        f"🆔 请求编号：`{req_id}`\n"
                        f"👉 核对无误后请点击卡片「确认发到群」，或回复「确认发送 {req_id}」；回复「取消发送 {req_id}」可取消。"
                    ]
                tgt_disp = f"「{target_label}」" if target_label else "当前群聊"
                ext_note = "（项目外文件 · 全群可见）" if scope == "outside_allowed" else "（全群可见）"
                src_line = (
                    f"📁 来源：{proj_label_fc}" + (f" #{conv_id[:8]}" if conv_id else "") + "\n"
                    if (proj_label_fc or conv_id)
                    else ""
                )
                return [
                    f"⚠️ 附件发送确认 — 即将发到{tgt_disp}{ext_note}：\n"
                    f"{src_line}"
                    f"📄 文件：{fname}" + (f" ({fsize})" if fsize else "") + "\n"
                    f"🆔 请求编号：`{req_id}`\n"
                    f"👉 核对无误后请点击卡片「确认发到群」，或回复「确认发送 {req_id}」；回复「取消发送 {req_id}」可取消。"
                ]
            if privacy_on:
                return [
                    "⚠️ 附件发送确认（该文件位于当前项目与本对话产物目录之外）：\n"
                    f"🔒 隐私模式已隐藏路径与文件名（大小：{fsize or '未知大小'}）\n"
                    f"🆔 请求编号：`{req_id}`\n"
                    f"👉 核对无误后请点击本消息卡片，或回复「确认发送 {req_id}」；回复「取消发送 {req_id}」可取消。"
                ]
            return [
                "⚠️ 附件发送确认（该文件位于当前项目与本对话产物目录之外）：\n"
                f"📄 文件：{fname}" + (f" ({fsize})" if fsize else "") + "\n"
                f"📂 完整路径：{fpath}\n"
                f"🆔 请求编号：`{req_id}`\n"
                f"👉 核对路径无误后请点击本消息卡片，或回复「确认发送 {req_id}」；回复「取消发送 {req_id}」可取消。"
            ]

        if send_ack:
            if privacy_on:
                send_ack("⏳ 收到！正在上传并发送文件（🔒 隐私模式已隐藏路径与文件名）...")
            else:
                send_ack(f"⏳ 收到！正在上传并发送文件：{fname} ({fsize})...")
        ok, detail = send_file_cb(fpath)
        if ok:
            remaining: list[tuple[int, dict[str, Any]]] = []
            norm_sent = os.path.normcase(str(fpath))
            snap_rec: dict[str, Any] | None = source_snapshot if isinstance(source_snapshot, dict) else None
            if snap_rec is None and str(source_card_task_id or "").strip():
                s_state, s_loaded = load_file_card_snapshot(
                    str(source_card_task_id).strip(),
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    max_age_sec=FILE_LIST_TTL_SEC,
                )
                if s_state == "ok" and isinstance(s_loaded, dict):
                    snap_rec = s_loaded
            if extra_remaining_files is not None:
                for orig_i, item_f in extra_remaining_files:
                    if isinstance(item_f, dict) and os.path.normcase(str(item_f.get("path") or "")) != norm_sent:
                        remaining.append((int(orig_i), dict(item_f)))
            elif isinstance(snap_rec, dict) or str(source_card_task_id or "").strip():
                snap_items = (
                    snap_rec.get("items_by_idx")
                    if isinstance(snap_rec, dict) and isinstance(snap_rec.get("items_by_idx"), dict)
                    else (
                        snap_rec.get("items")
                        if isinstance(snap_rec, dict) and isinstance(snap_rec.get("items"), dict)
                        else {}
                    )
                )
                ordered_keys = sorted(
                    [k for k in snap_items.keys() if str(k).isdigit()],
                    key=lambda k: int(str(k)),
                )
                for k_str in ordered_keys:
                    item_f = snap_items.get(k_str)
                    if not isinstance(item_f, dict):
                        continue
                    if os.path.normcase(str(item_f.get("path") or "")) != norm_sent:
                        remaining.append((int(str(k_str)), dict(item_f)))
            else:
                cache_state, scoped_files, _ = load_last_files_for_scope(conv_id=conv_id, chat_key=ukey)
                if cache_state == "ok" and scoped_files:
                    for idx_f, item_f in enumerate(scoped_files, 1):
                        if os.path.normcase(str(item_f.get("path") or "")) != norm_sent:
                            remaining.append((idx_f, item_f))
            pid_for_card = str(project_id or "").strip()
            if not pid_for_card and conv_id:
                pid_for_card = str((get_conversation_meta(conv_id) or {}).get("project_id") or "").strip()
            post_card = _call_card_builder_compat(
                build_post_file_send_card,
                "文件" if privacy_on else fname,
                [] if privacy_on else remaining,
                conv_id=conv_id,
                project_id=pid_for_card,
                optional_kwargs={
                    "allow_project_browse": bool(cwd or pid_for_card or resume_browser),
                    "resume_browser": bool(resume_browser),
                },
            )
            post_tid = str((post_card or {}).get("task_id") or "").strip()
            if post_tid and remaining and not privacy_on:
                save_file_card_snapshot(
                    post_tid,
                    _build_file_snapshot_items(remaining),
                    conv_id=conv_id,
                    cwd=cwd,
                    project_id=pid_for_card,
                    chat_key=chat_key,
                    owner_userid=sender_userid,
                )
            self._set_reply_card(chat_key, post_card)
            if privacy_on:
                return ["✅ 文件已发送（🔒 隐私模式已隐藏路径与文件名）。"]
            return [f"✅ {detail}\n📂 路径：{fpath}"]
        if privacy_on:
            return ["❌ 发送文件失败（🔒 隐私模式已隐藏路径与文件名）。"]
        return [f"❌ 发送文件失败（{fname}）：{detail}"]

    def _handle_send_file_request(
        self,
        query: str,
        conv_id: str,
        cwd: str,
        send_file_cb: Callable[[str], tuple[bool, str]] | None,
        send_ack: Callable[[str], None] | None,
        chat_key: str = "",
        project_id: str = "",
        *,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        allow_viewed_file_ctx: bool = False,
        sender_userid: str = "",
        chattype: str = "",
    ) -> list[str]:
        if not send_file_cb:
            return ["❌ 当前通道暂不支持直接传文件，请通过企业微信长连接发送「发文件 xxx」。"]

        ukey = self._user_state_key(chat_key, sender_userid)
        uid_clean = (sender_userid or "").strip()
        q = query.strip().strip("[]【】\"'`").strip()
        unsafe_reason = has_unsafe_windows_path_syntax(q)
        if unsafe_reason:
            return [f"🛡️ 安全拦截：文件路径包含不安全语法（{unsafe_reason}），已拒绝发送。"]
        # Security guard on direct path queries before searching
        p_direct_chk = Path(q)
        if p_direct_chk.is_absolute():
            block_reason = is_sensitive_file(p_direct_chk)
            if block_reason:
                return [f"🛡️ 安全拦截：出于凭证保护策略，禁止通过聊天软件直接发送敏感文件（{block_reason}）。"]

        cfg_now = load_config()
        allow_outside = False if bound_proj is not None else bool(cfg_now.get("file_send_allow_outside_workspace", False))

        # Handle "第1个文件" / "1号文件" / "1" strictly scoped to (ukey, conv_id) with TTL & identity verification!
        eff_conv_id = conv_id
        eff_cwd = cwd
        eff_proj_id = project_id
        m_ord = re.match(r"^(?:第\s*)?(\d{1,2})\s*(?:个|号|条)?\s*(?:文件|附件)?$", q)
        vctx_valid: dict[str, Any] | None = None
        vctx_expired = False
        if m_ord:
            now_sf = time.time()
            with self._state_lock:
                raw_vctx = self._files_view_ctx.get(ukey)
                vctx_copy = dict(raw_vctx) if isinstance(raw_vctx, dict) else None
            if isinstance(vctx_copy, dict):
                v_owner = str(vctx_copy.get("owner_userid") or "").strip()
                owner_ok = (not uid_clean) or (not v_owner) or (v_owner.lower() == uid_clean.lower())
                if owner_ok:
                    if (now_sf - float(vctx_copy.get("created_at") or 0.0)) > FILE_LIST_TTL_SEC:
                        vctx_expired = True
                    else:
                        vctx_valid = vctx_copy
                        if allow_viewed_file_ctx:
                            v_cid = str(vctx_copy.get("conv_id") or "").strip()
                            if v_cid and v_cid != eff_conv_id:
                                eff_conv_id = v_cid
                                eff_cwd = str(vctx_copy.get("cwd") or "").strip()
                                eff_proj_id = str(vctx_copy.get("project_id") or "").strip()

        extra_dirs = self._collect_extra_dirs(eff_conv_id, eff_cwd, project_id=eff_proj_id)
        if bound_proj is not None:
            bp_ws = str(bound_proj.get("workspace_path") or "").strip()
            if bp_ws and bp_ws not in extra_dirs:
                extra_dirs.insert(0, bp_ws)

        chosen_entry: dict[str, Any] | None = None
        if m_ord:
            idx = int(m_ord.group(1))
            if vctx_expired:
                return ["⚠️ 文件列表已过期或文件已变更（缓存已过期），请先回复「文件」刷新后再选。"]
            cache_state, scoped_files, _ = load_last_files_for_scope(conv_id=eff_conv_id, chat_key=ukey)
            if cache_state == "ok":
                snap_items = (
                    vctx_valid.get("items_by_idx")
                    if (
                        isinstance(vctx_valid, dict)
                        and str(vctx_valid.get("conv_id") or "").strip() == str(eff_conv_id or "").strip()
                        and isinstance(vctx_valid.get("items_by_idx"), dict)
                        and vctx_valid.get("items_by_idx")
                    )
                    else None
                )
                if isinstance(snap_items, dict):
                    snap_ent = snap_items.get(str(idx))
                    if not isinstance(snap_ent, dict):
                        return [f"❌ 当前对话文件列表没有编号 [{idx}]（共 {len(snap_items)} 个），发「文件」重新查看。"]
                    ok_id, _why_id = _verify_snapshot_file_identity(snap_ent)
                    if not ok_id:
                        return ["⚠️ 文件列表已过期或文件已变更，请先回复「文件」刷新后再选。"]
                    chosen_entry = dict(snap_ent)
                elif 1 <= idx <= len(scoped_files):
                    cand_ent = dict(scoped_files[idx - 1])
                    ok_id, _why_id = _verify_snapshot_file_identity(cand_ent)
                    if not ok_id:
                        return ["⚠️ 文件列表已过期或文件已变更，请先回复「文件」刷新后再选。"]
                    chosen_entry = cand_ent
                else:
                    return [f"❌ 当前对话文件列表没有编号 [{idx}]（共 {len(scoped_files)} 个），发「文件」重新查看。"]
            elif cache_state == "expired":
                return ["⚠️ 文件列表已过期或文件已变更（缓存已过期），请先回复「文件」刷新后再选。"]
            elif cache_state == "mismatch":
                refreshed = self._build_files_list_reply(
                    eff_conv_id,
                    eff_cwd,
                    chat_key=chat_key,
                    project_id=eff_proj_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    sender_userid=sender_userid,
                )
                return [
                    f"⚠️ 检测到已切换到其他对话，为防止误发旧对话的附件，已取消沿用旧编号 [{idx}]。\n"
                    f"已为你重新列出当前对话的文件，请核对路径后再回复编号：\n\n{refreshed}"
                ]
            else:
                refreshed = self._build_files_list_reply(
                    eff_conv_id,
                    eff_cwd,
                    chat_key=chat_key,
                    project_id=eff_proj_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    sender_userid=sender_userid,
                )
                return [
                    f"ℹ️ 当前对话尚未列出文件编号，请先核对下方文件列表路径后再回复编号：\n\n{refreshed}"
                ]
        else:
            matches = search_project_files(
                q,
                conv_id=eff_conv_id,
                workspace_path=eff_cwd,
                extra_dirs=extra_dirs,
                limit=10,
                allow_outside_workspace=allow_outside,
            )
            if not matches:
                if p_direct_chk.is_absolute() and p_direct_chk.is_file() and not allow_outside:
                    if bound_bot and bound_proj:
                        return [
                            f"🛡️ 专属机器人隔离拦截：文件「{p_direct_chk.name}」位于本项目「{bound_proj['project_name']}」与本对话产物目录之外，禁止跨项目回传。"
                        ]
                    return [
                        f"🛡️ 安全策略拦截：文件「{p_direct_chk.name}」位于当前项目与本对话产物目录之外。\n"
                        "默认仅允许回传当前项目目录或本对话产物目录内的文件；如确需放行，请在配置中开启 file_send_allow_outside_workspace。"
                    ]
                return [
                    f"❌ 在当前对话和项目里没找到匹配「{q}」的文件。\n"
                    "💡 你可以先发「文件」查看当前对话里的文件列表，或直接发项目内文件名/路径。"
                ]
            # Only auto-send when there is a UNIQUE match; multiple matches (including same-name files!) ALWAYS ask user to pick path!
            if len(matches) == 1:
                chosen_entry = matches[0]
            else:
                snap_matches = _build_file_snapshot_items(enumerate(matches, 1))
                save_last_files(matches, conv_id=eff_conv_id, chat_key=ukey)
                save_last_list_mode("files", chat_key=ukey)
                self._store_files_view_ctx(
                    chat_key,
                    sender_userid=sender_userid,
                    conv_id=eff_conv_id,
                    cwd=eff_cwd,
                    project_id=eff_proj_id,
                    items_by_idx=snap_matches,
                )
                allow_multi_select = _advanced_cards_enabled(cfg_now) and len(matches) >= 2
                disambig_card = _call_card_builder_compat(
                    build_files_list_card,
                    matches,
                    title=f"选择文件：{q}",
                    back_conv_id=eff_conv_id,
                    include_back=True,
                    optional_kwargs={"allow_multi_select": allow_multi_select},
                )
                disambig_tid = str((disambig_card or {}).get("task_id") or "").strip()
                if disambig_tid:
                    save_file_card_snapshot(
                        disambig_tid,
                        snap_matches,
                        conv_id=eff_conv_id,
                        cwd=eff_cwd,
                        project_id=eff_proj_id,
                        chat_key=chat_key,
                        owner_userid=sender_userid,
                    )
                self._set_reply_card(chat_key, disambig_card)
                lines = [f"🔎 找到 {len(matches)} 个匹配「{q}」的文件，请核对完整路径后回复数字发送：\n"]
                for idx, f in enumerate(matches[:9], 1):
                    ext_tag = " · ⚠️项目外" if f.get("outside_workspace") else ""
                    lines.append(f"[{idx}] {f['name']} ({f['size_text']}{ext_tag})")
                    lines.append(f"    {f['path']}")
                lines.append("\n👉 核对路径后回复单个数字（如「1」）确认发送！")
                return ["\n".join(lines)]

        return self._send_validated_file(
            fpath=str(chosen_entry["path"]),
            fname=str(chosen_entry["name"]),
            fsize=str(chosen_entry.get("size_text") or ""),
            conv_id=eff_conv_id,
            cwd=eff_cwd,
            project_id=eff_proj_id,
            chat_key=chat_key,
            send_file_cb=send_file_cb,
            send_ack=send_ack,
            confirmed=False,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            sender_userid=sender_userid,
            chattype=chattype,
            file_identity=chosen_entry,
        )

    def _find_recent_desktop_conv(
        self,
        title: str,
        project_id: str,
        since_ts: float,
        pre_ids: set[str] | None = None,
        request_tag: str = "",
    ) -> dict[str, Any] | None:
        """Verify after an uncertain/timed-out CreateConversation whether Desktop actually created the task.

        Prioritizes matching a unique per-request tag; otherwise excludes pre-existing conversations and
        requires strict (project_id, exact title, createTime >= since_ts - 2s) with a UNIQUE candidate.
        """
        want_title = " ".join((title or "").strip()[:60].split())
        want_tag = str(request_tag or "").strip()
        if not want_title and not want_tag:
            return None
        live = list_live_conversations(page_size=25)
        if not live:
            return None

        # Priority 1: Exact unique per-request tag match (immune to title collisions & clock skew)
        if want_tag:
            tag_matches: list[dict[str, Any]] = []
            for c in live:
                if not isinstance(c, dict):
                    continue
                cid = str(c.get("id") or "").strip()
                if not cid or (pre_ids and cid in pre_ids):
                    continue
                meta_c = c.get("metadata") or {}
                ann = c.get("annotations") or {}
                all_tags = []
                for src in (c.get("tags"), meta_c.get("tags"), ann.get("tags")):
                    if isinstance(src, list):
                        all_tags.extend(str(t).strip() for t in src)
                if want_tag in all_tags:
                    tag_matches.append(c)
            if len(tag_matches) == 1:
                return tag_matches[0]
            if len(tag_matches) > 1:
                return None

        if not want_title:
            return None

        # Priority 2: Strict fallback — exclude pre_ids, match project + exact title + createTime, require unique!
        candidates: list[dict[str, Any]] = []
        for c in live:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "").strip()
            if not cid:
                continue
            if pre_ids and cid in pre_ids:
                continue
            meta_c = c.get("metadata") or {}
            ann = c.get("annotations") or {}
            st = c.get("state") or {}
            pid = str(meta_c.get("projectId") or "").strip()
            if project_id and project_id != "outside-of-project":
                if pid != project_id:
                    continue
            elif project_id == "outside-of-project":
                if pid and pid != "outside-of-project":
                    continue
            raw_ctitle = str(ann.get("title") or st.get("summary") or "").strip()
            c_title = " ".join((raw_ctitle.splitlines() or [""])[0].split())
            if not c_title or c_title != want_title:
                continue
            # Strictly require createTime (never updateTime) and disallow conversations created before submission
            raw_time = str(meta_c.get("createTime") or st.get("createTime") or "").strip()
            if not raw_time:
                continue
            ts_val = _parse_iso_timestamp_compat(raw_time)
            if ts_val <= 0.0 or ts_val < since_ts - 2.0:
                continue
            candidates.append(c)
        return candidates[0] if len(candidates) == 1 else None

    def _resolve_verified_project_cwd(
        self,
        proj_id: str,
        candidate_cwd: str = "",
        proj_name: str = "",
        *,
        bound_proj: dict[str, str] | None = None,
        require_for_named_project: bool = True,
    ) -> tuple[str, str]:
        """Verify that a local working directory exists and belongs to the target project.

        Returns `(verified_cwd, error_message)`. Never falls back to an unrelated project's directory.
        """
        pid = str(proj_id or "").strip()
        cand = str(candidate_cwd or "").strip()
        pname = str(proj_name or "").strip()

        if pid == "outside-of-project":
            scratch_dir = Path.home() / ".gemini" / "antigravity" / "scratch"
            scratch_dir.mkdir(parents=True, exist_ok=True)
            return str(scratch_dir), ""

        def _norm(p: str) -> str:
            return os.path.normcase(os.path.normpath(p)) if p else ""

        def _in_folder(path_str: str, folder_str: str) -> bool:
            np = _norm(path_str)
            nf = _norm(folder_str)
            if not (np and nf):
                return False
            return np == nf or np.startswith(nf.rstrip(os.sep) + os.sep)

        projects = load_antigravity_projects()

        if pid:
            pinfo = projects.get(pid) if isinstance(projects, dict) else None
            pinfo_d = pinfo if isinstance(pinfo, dict) else {}
            disp_name = pname or str(pinfo_d.get("name") or pid)
            known_folders: list[str] = []
            pp = str(pinfo_d.get("primary_path") or "").strip()
            if pp:
                known_folders.append(pp)
            for f in list(pinfo_d.get("folders") or []):
                fs = str(f or "").strip()
                if fs and fs not in known_folders:
                    known_folders.append(fs)
            if bound_proj and str(bound_proj.get("project_id") or "").strip() == pid:
                bp_ws = str(bound_proj.get("workspace_path") or "").strip()
                if bp_ws and bp_ws not in known_folders:
                    known_folders.append(bp_ws)

            # 1) Accept candidate_cwd ONLY if it exists AND belongs to pid
            if cand and Path(cand).is_dir():
                if known_folders:
                    if any(_in_folder(cand, kf) for kf in known_folders):
                        return cand, ""
                else:
                    matched_pid, _ = self._match_project_id_for_cwd(cand)
                    if (not matched_pid) or matched_pid == pid:
                        return cand, ""

            # 2) Otherwise check verified folders registered for pid
            for kf in known_folders:
                if Path(kf).is_dir():
                    return kf, ""

            if (not known_folders) and (not cand) and (not require_for_named_project):
                return "", ""

            return (
                "",
                f"❌ 目标项目「{disp_name}」的本地工作目录不存在或已移动，无法确认目录归属（已中止执行并保留当前选择）。\n"
                "👉 请先在 Antigravity 中重新打开或重新绑定该项目目录后再试。",
            )

        # No explicit project_id
        if cand:
            if Path(cand).is_dir():
                if bound_proj and not self._is_in_bound_project(bound_proj, workspace_path=cand):
                    return (
                        "",
                        f"❌ 工作目录（{cand}）不属于当前机器人绑定的项目「{bound_proj.get('project_name') or '已绑定项目'}」，已中止执行。",
                    )
                return cand, ""
            disp = pname or cand
            return (
                "",
                f"❌ 目标项目「{disp}」的本地工作目录不存在或已移动（{cand}），已中止执行并保留当前选择。\n"
                "👉 请先在 Antigravity 中重新打开或重新绑定该项目目录后再试。",
            )

        if bound_proj:
            b_pid = str(bound_proj.get("project_id") or "").strip()
            b_ws = str(bound_proj.get("workspace_path") or "").strip()
            b_name = str(bound_proj.get("project_name") or pname).strip()
            if b_pid or b_ws:
                return self._resolve_verified_project_cwd(
                    b_pid,
                    b_ws,
                    b_name,
                    bound_proj=None,
                    require_for_named_project=require_for_named_project,
                )

        if require_for_named_project and pname:
            return (
                "",
                f"❌ 目标项目「{pname}」缺少可用的本地工作目录，已中止执行并保留当前选择。\n"
                "👉 请先在 Antigravity 中重新打开或重新绑定该项目目录后再试。",
            )

        return "", ""

    @staticmethod
    def _emit_target_resolved(
        callback: Callable[[dict[str, Any]], None] | None,
        *,
        conv_id: str = "",
        cli_conv_id: str = "",
        project_id: str = "",
        project_name: str = "",
        title: str = "",
        engine: str = "",
        is_new_conv: bool = False,
    ) -> None:
        if not callable(callback):
            return
        payload = {
            "conv_id": str(conv_id or "").strip(),
            "cli_conv_id": str(cli_conv_id or "").strip(),
            "project_id": str(project_id or "").strip(),
            "project_name": str(project_name or "").strip(),
            "title": str(title or "").strip(),
            "engine": str(engine or "").strip(),
            "is_new_conv": bool(is_new_conv),
        }
        try:
            callback(payload)
        except Exception:
            pass

    def _run_cli_task(
        self,
        prompt: str,
        active_cid: str,
        active_cwd: str,
        active_proj_id: str,
        active_proj_name: str,
        send_ack: Callable[[str], None] | None,
        desktop_fallback_reason: str = "",
        source_chatid: str = "",
        sender_userid: str = "",
        bot_id: str = "",
        display_prompt: str = "",
        staged_media: list[dict[str, Any]] | None = None,
        staged_context_rec: dict[str, Any] | None = None,
        chat_key: str = "",
        model_override: str = "",
        mode_override: str = "",
        staged_quoted_prefix: str = "",
        chattype: str = "",
        on_dispatch_verified: Callable[[], None] | None = None,
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[str]:
        base_cfg = load_config()
        bound_bot, bound_proj = self._resolve_bound_bot_context(base_cfg, bot_id)
        verified_cwd = ""
        if active_proj_id or active_cwd or bound_proj or (active_proj_name and not active_cid):
            verified_cwd, cwd_err = self._resolve_verified_project_cwd(
                active_proj_id,
                active_cwd,
                active_proj_name,
                bound_proj=bound_proj,
                require_for_named_project=not bool(active_cid),
            )
            if cwd_err:
                if staged_media:
                    self.stage_inbound_media(
                        staged_media,
                        chat_key=chat_key or source_chatid,
                        silent=True,
                        quoted_prefix=staged_quoted_prefix,
                        sender_userid=sender_userid,
                    )
                if staged_context_rec:
                    self._restore_staged_context_record(
                        staged_context_rec,
                        chat_key=chat_key or source_chatid,
                        sender_userid=sender_userid,
                    )
                return [cwd_err]

        if not self._run_lock.acquire(blocking=False):
            if staged_media:
                self.stage_inbound_media(
                    staged_media,
                    chat_key=chat_key or source_chatid,
                    silent=True,
                    quoted_prefix=staged_quoted_prefix,
                    sender_userid=sender_userid,
                )
            if staged_context_rec:
                self._restore_staged_context_record(
                    staged_context_rec,
                    chat_key=chat_key or source_chatid,
                    sender_userid=sender_userid,
                )
            eff_ck = (chat_key or "").strip() or make_bot_chat_key((source_chatid or sender_userid or "").strip(), bot_id, base_cfg)
            if self.has_active_cli_for_chat(bot_id=bot_id, chat_key=eff_ck, cfg=base_cfg):
                return ["⏳ 收到，但上一个任务还在处理中，稍等一会儿，或发「停」中止它。"]
            return ["⏳ 收到，但后台已有其他会话的 CLI 任务正在处理中，请稍等片刻后再试。"]

        try:
            clean_disp = (display_prompt or strip_handoff_wrapper(prompt)).strip() or prompt
            upd_cli: dict[str, Any] = {
                "remote_conv_id": active_cid,
                "remote_conv_state": "bound" if active_cid else "awaiting_new",
                "remote_project_id": active_proj_id,
                "remote_project_name": active_proj_name,
                "remote_cwd": verified_cwd if (verified_cwd and Path(verified_cwd).is_dir()) else "",
            }
            cfg = self._bump_scoped_selection(
                upd_cli,
                bot_id=bot_id,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            if verified_cwd or model_override or mode_override:
                cfg = dict(cfg)
                if verified_cwd:
                    cfg["remote_cwd"] = verified_cwd
                if model_override:
                    cfg["remote_model"] = model_override
                if mode_override:
                    cfg["remote_mode_agy"] = mode_override
            expected_ver = int(cfg.get("remote_selection_version") or 0)

            eff_cwd_meta = verified_cwd or active_cwd
            proj_name, conv_title, slot_num = self._resolve_target_meta(
                active_cid,
                eff_cwd_meta,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )
            if not active_cid and active_proj_name:
                proj_name = active_proj_name
            eff_cli_pid = active_proj_id or (
                str(bound_proj.get("project_id") or "").strip() if bound_proj else ""
            )
            if not eff_cli_pid and eff_cwd_meta:
                eff_cli_pid, _ = self._match_project_id_for_cwd(eff_cwd_meta, preferred_project_name=proj_name)
            eff_cli_cid = str(get_cli_resume_id(active_cid) or "").strip() if active_cid else ""
            self._emit_target_resolved(
                on_target_resolved,
                conv_id=active_cid,
                cli_conv_id=eff_cli_cid,
                project_id=eff_cli_pid,
                project_name=proj_name,
                title=conv_title if active_cid else "",
                engine="cli",
                is_new_conv=not bool(active_cid),
            )
            privacy_on_cli = bool(cfg.get("privacy_mode", False))
            cid_tag_priv = f"#{active_cid[:8]}" if active_cid else "新会话"
            conv_disp = f"[{slot_num}] {conv_title}" if slot_num else "新对话"
            slot_lead = f"[{slot_num}] " if slot_num else ""
            fallback_line = (
                f"\n⚠️ 桌面端未连接（{desktop_fallback_reason[:80]}），已自动回退到后台 CLI 执行"
                if desktop_fallback_reason
                else ""
            )
            ctx_files_cli = (
                list(staged_context_rec.get("files") or [])
                if isinstance(staged_context_rec, dict)
                else []
            )
            ctx_line_cli = (
                f"📄 已引用文件：{len(ctx_files_cli)} 个\n"
                if ctx_files_cli
                else ""
            )
            if send_ack:
                if privacy_on_cli:
                    send_ack(
                        f"{slot_lead}📥 已收到，正在启动后台 CLI...\n"
                        f"🆔 会话：{cid_tag_priv}\n"
                        f"{ctx_line_cli}"
                        "🔒 隐私模式已隐藏项目名、标题与指令详情。"
                    )
                else:
                    send_ack(
                        f"{slot_lead}📥 已收到，正在启动后台 CLI...\n"
                        f"📁 项目：{proj_name}\n"
                        f"💬 对话：{conv_disp}\n"
                        f"{ctx_line_cli}"
                        f"📋 你的要求：{clean_disp[:120]}{fallback_line}"
                    )

            started_once = False

            def _on_proc_started() -> None:
                nonlocal started_once
                if started_once:
                    return
                started_once = True
                if callable(on_dispatch_verified):
                    try:
                        on_dispatch_verified()
                    except Exception:
                        pass
                if send_ack:
                    try:
                        if privacy_on_cli:
                            send_ack(
                                f"{slot_lead}⏳ 执行中（后台 CLI）\n"
                                f"🆔 会话：{cid_tag_priv}\n"
                                "🔒 隐私模式已隐藏项目名与标题。"
                            )
                        else:
                            send_ack(
                                f"{slot_lead}⏳ 执行中（后台 CLI）\n"
                                f"📁 项目：{proj_name}\n"
                                f"💬 对话：{conv_disp}"
                            )
                    except Exception:
                        pass

            return self._run_agy_prompt(
                prompt,
                cfg,
                expected_version=expected_ver,
                source_chatid=source_chatid,
                sender_userid=sender_userid,
                bot_id=bot_id,
                display_prompt=clean_disp,
                chat_key=chat_key,
                chattype=chattype,
                on_process_started=_on_proc_started,
                on_target_resolved=on_target_resolved,
                _target_already_emitted=True,
            )
        finally:
            self._run_lock.release()

    def handle_incoming_text(
        self,
        raw_text: str,
        send_ack: Callable[[str], None] | None = None,
        send_file_cb: Callable[[str], tuple[bool, str]] | None = None,
        source_chatid: str = "",
        sender_userid: str = "",
        bot_id: str = "",
        chat_key: str = "",
        consume_staged_media: bool = True,
        chattype: str = "",
        expected_media_batch_id: str = "",
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[str]:
        """Handle natural Chinese messages and optional slash commands cleanly."""
        text = (raw_text or "").strip()
        if not text:
            return []

        cfg = load_config()
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, bot_id)
        raw_chat_key = (source_chatid or sender_userid or "").strip()
        if raw_chat_key:
            chat_key = make_bot_chat_key(raw_chat_key, bot_id, cfg)
        elif (chat_key or "").strip():
            chat_key = (chat_key or "").strip()
            raw_chat_key = self._extract_raw_chat_from_key(chat_key)
        else:
            chat_key = make_bot_chat_key("", bot_id, cfg)
        ukey = self._user_state_key(chat_key, sender_userid)
        view_key = ukey
        self._set_reply_card(chat_key, None)
        self._set_reply_feedback_eligible(chat_key, False)

        # If caller (e.g. quote auto-routing) prepended an immutable "#short_id <cmd>" target,
        # resolve it into a scoped target WITHOUT prematurely clobbering global config on read-only commands!
        quoted_target: dict[str, Any] | None = None
        m_early_hash = _HASH_TARGET_RE.match(text)
        early_hash_strict = bool(m_early_hash)
        if not m_early_hash:
            m_ext_hash = _HASH_EXTENDED_TARGET_RE.match(text)
            if m_ext_hash:
                ext_pref, ext_rest = m_ext_hash.group(1), m_ext_hash.group(2).strip()
                if _is_hash_extended_recognized_cmd(ext_rest):
                    m_early_hash = m_ext_hash
                    early_hash_strict = True
                else:
                    chosen_ext = self._resolve_conv_by_prefix(ext_pref)
                    if chosen_ext:
                        if bound_bot and bound_proj and not self._is_in_bound_project(
                            bound_proj,
                            project_id=str(chosen_ext.get("project_id") or ""),
                            workspace_path=str(chosen_ext.get("workspace_path") or ""),
                            project_name=str(chosen_ext.get("project_name") or ""),
                            conv_id=str(chosen_ext.get("id") or ""),
                        ):
                            return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{ext_pref}")]
                        quoted_target = chosen_ext
                        text = ext_rest
        if m_early_hash:
            early_pref, early_rest = m_early_hash.group(1), m_early_hash.group(2).strip()
            if early_rest.lower().strip(_STRIP_PUNCT_CHARS) in _FAST_QUOTA_CMDS:
                text = early_rest
            else:
                chosen_early = self._resolve_conv_by_prefix(early_pref)
                if chosen_early:
                    if bound_bot and bound_proj and not self._is_in_bound_project(
                        bound_proj,
                        project_id=str(chosen_early.get("project_id") or ""),
                        workspace_path=str(chosen_early.get("workspace_path") or ""),
                        project_name=str(chosen_early.get("project_name") or ""),
                        conv_id=str(chosen_early.get("id") or ""),
                    ):
                        return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{early_pref}")]
                    quoted_target = chosen_early
                    text = early_rest
                elif early_hash_strict:
                    return [f"❌ 未找到被引用的会话 #{early_pref}，发「项目」或「列表」查看现有对话吧。"]
        elif quoted_target is None:
            m_early_br = _BRACKET_SLOT_RE.match(text)
            if m_early_br:
                br_slot = int(m_early_br.group(1))
                br_rest = m_early_br.group(2).strip()
                br_rest_norm = br_rest.lower().strip(_STRIP_PUNCT_CHARS)
                if br_rest_norm in (
                    "/status", "状态", "进度", "当前对话",
                    "文件", "看文件", "查看文件", "文件列表", "对话文件", "附件",
                    "看内容", "查看内容", "对话内容", "完整内容", "完整对话", "对话记录", "详情",
                ) or br_rest_norm in _FULL_REPLY_CMDS or br_rest_norm in _FAST_PROGRESS_CMDS or br_rest_norm in _VFILES_CMDS or br_rest_norm in _PICK_FILES_CMDS or br_rest_norm in _PROJ_FILES_CMDS or br_rest_norm in _SEND_FILES_PICKER_CMDS or br_rest_norm in _PROJ_SEND_FILES_CMDS:
                    conflict_cands = self._detect_slot_conflict(
                        br_slot,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                        bracketed=True,
                        bound_proj=bound_proj,
                    )
                    if conflict_cands:
                        return self._trigger_slot_conflict_confirm(
                            slot_num=br_slot,
                            prompt=br_rest,
                            candidates=conflict_cands,
                            cfg=cfg,
                            chat_key=chat_key,
                            sender_userid=sender_userid,
                            active_cwd=str(cfg.get("remote_cwd") or "").strip(),
                            active_proj_id=str(cfg.get("remote_project_id") or "").strip(),
                            active_proj_name=str(cfg.get("remote_project_name") or "").strip(),
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                        )
                    chosen_br = self._resolve_conv_for_list_or_slot(
                        br_slot,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                        bound_proj=bound_proj,
                    )
                    if chosen_br:
                        quoted_target = chosen_br
                        text = br_rest

        sel = self._load_scoped_selection(
            cfg,
            bot_id,
            bound_bot,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )
        if bound_bot and bound_proj:
            sel_cid = str(sel.get("remote_conv_id") or "").strip()
            if sel_cid and not self._is_in_bound_project(bound_proj, conv_id=sel_cid):
                sel = dict(sel)
                sel["remote_conv_id"] = ""
                sel["remote_conv_state"] = "unbound"
            scoped_cfg = self._effective_cfg_with_selection(cfg, sel, bound_proj)
            active_cid = str((quoted_target or {}).get("id") or sel.get("remote_conv_id") or "").strip()
            q_ws = str((quoted_target or {}).get("workspace_path") or "").strip()
            b_ws = str(bound_proj.get("workspace_path") or "").strip()
            sel_ws = str(sel.get("remote_cwd") or "").strip()
            if q_ws and Path(q_ws).is_dir():
                active_cwd = q_ws
            elif b_ws and Path(b_ws).is_dir():
                active_cwd = b_ws
            elif sel_ws and Path(sel_ws).is_dir() and self._is_in_bound_project(bound_proj, workspace_path=sel_ws):
                active_cwd = sel_ws
            else:
                active_cwd = b_ws
            active_proj_id = str(bound_proj.get("project_id") or "").strip()
            active_proj_name = str(bound_proj.get("project_name") or "").strip()
        else:
            scoped_cfg = self._effective_cfg_with_selection(cfg, sel)
            active_cid = str((quoted_target or {}).get("id") or sel.get("remote_conv_id") or "").strip()
            q_ws = str((quoted_target or {}).get("workspace_path") or "").strip()
            q_pid = str((quoted_target or {}).get("project_id") or "").strip()
            if quoted_target:
                active_cwd = q_ws if (q_ws and Path(q_ws).is_dir()) else ("" if q_pid else q_ws)
            else:
                active_cwd = str(sel.get("remote_cwd") or "").strip()
            active_proj_id = str(
                q_pid
                or ("" if quoted_target else sel.get("remote_project_id") or "")
            ).strip()
            active_proj_name = str(
                (quoted_target or {}).get("project_name")
                or ("" if quoted_target else sel.get("remote_project_name") or "")
            ).strip()

        low = text.lower()
        norm = low.strip(_STRIP_PUNCT_CHARS)

        if norm in ("/help", "/h", "help", "帮助", "用法", "怎么用", "菜单", "指令") or text.strip() in ("?", "？"):
            if cfg.get("remote_control_enabled", True):
                welcome_proj = bound_proj["project_name"] if (bound_bot and bound_proj) else ""
                self._set_reply_card(chat_key, build_welcome_card(project_name=welcome_proj))
            return [self._help_text(bound_bot=bound_bot, bound_proj=bound_proj)]

        if norm in _FAST_STATUS_CMDS:
            return [
                self._status_text(
                    scoped_cfg,
                    conv_id_override=active_cid,
                    cwd_override=active_cwd,
                    chat_key=chat_key,
                    bot_id=bot_id,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    raw_chat_key=raw_chat_key,
                )
            ]

        if norm in _FAST_QUOTA_CMDS:
            q_text, q_card = self._build_quota_text_and_card(scoped_cfg, send_ack=send_ack)
            self._set_reply_card(chat_key, q_card)
            return [q_text]

        if norm in _FAST_PENDING_CMDS:
            pend_text, pend_card = self._build_pending_actions_text_and_card(
                scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                raw_chat_key=raw_chat_key,
                sender_userid=sender_userid,
            )
            self._set_reply_card(chat_key, pend_card)
            return [pend_text]

        if norm in _FAST_BGTASKS_CMDS:
            bg_text, bg_card = self._build_background_tasks_text_and_card(
                scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )
            self._set_reply_card(chat_key, bg_card)
            return [bg_text]

        if norm in _FAST_RUNNING_CMDS:
            return [
                self._running_tasks_text(
                    scoped_cfg,
                    chat_key=chat_key,
                    bot_id=bot_id,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    raw_chat_key=raw_chat_key,
                )
            ]

        if norm in _FAST_DASHBOARD_CMDS:
            dash_text, dash_card = self._build_dashboard_text_and_card(
                scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                raw_chat_key=raw_chat_key,
            )
            self._set_reply_card(chat_key, dash_card)
            return [dash_text]

        if low == "/peek_detail":
            if not active_cid:
                return ["当前尚未选中具体对话，请先发「项目」或「列表」选一个对话查看。"]
            peek_chosen = quoted_target or {
                "id": active_cid,
                "workspace_path": active_cwd,
                "project_id": active_proj_id,
                "project_name": active_proj_name,
            }
            return self._peek_conversation_detail(
                peek_chosen,
                scoped_cfg,
                0,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )

        m_peek_h = _PEEK_HASH_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_peek_h and not quoted_target:
            ph_pref = m_peek_h.group(1)
            chosen_ph = self._resolve_conv_by_prefix(ph_pref)
            if not chosen_ph:
                return [f"❌ 未找到会话 #{ph_pref}，发「项目」或「列表」查看现有对话吧。"]
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen_ph.get("project_id") or ""),
                workspace_path=str(chosen_ph.get("workspace_path") or ""),
                project_name=str(chosen_ph.get("project_name") or ""),
                conv_id=str(chosen_ph.get("id") or ""),
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{ph_pref}")]
            return self._peek_conversation_detail(
                chosen_ph,
                scoped_cfg,
                0,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )

        m_prog_t = _PROGRESS_TARGET_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_prog_t and not quoted_target:
            pt_hash = (m_prog_t.group(1) or "").strip()
            pt_slot = (m_prog_t.group(2) or "").strip()
            if pt_hash:
                chosen_pt = self._resolve_conv_by_prefix(pt_hash)
                if not chosen_pt:
                    return [f"❌ 未找到会话 #{pt_hash}，发「项目」或「列表」查看现有对话吧。"]
            else:
                chosen_pt = self._resolve_conv_for_list_or_slot(
                    int(pt_slot),
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_proj=bound_proj,
                )
                if not chosen_pt:
                    return [f"还没有编号 [{pt_slot}] 的对话，发「进行中」或「列表」看看现有编号吧。"]
            pt_cid = str(chosen_pt.get("id") or "").strip()
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen_pt.get("project_id") or ""),
                workspace_path=str(chosen_pt.get("workspace_path") or ""),
                project_name=str(chosen_pt.get("project_name") or ""),
                conv_id=pt_cid,
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{pt_cid[:8]}")]
            prog_text, prog_card = self._build_conv_progress_reply_and_card(
                pt_cid,
                cfg=scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                checklist_mode=True,
            )
            self._set_reply_card(chat_key, prog_card)
            return [prog_text]

        if norm in _FAST_PROGRESS_CMDS:
            prog_text, prog_card = self._build_conv_progress_reply_and_card(
                active_cid,
                cfg=scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                checklist_mode=True,
            )
            self._set_reply_card(chat_key, prog_card)
            return [prog_text]

        if norm in _FAST_SETTINGS_CMDS:
            scope_ctx_s = self._build_push_scope_ctx(
                cfg,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                active_cid=active_cid,
                active_proj_id=active_proj_id,
                bound_proj=bound_proj,
                chattype=chattype,
            )
            set_text, set_card = _call_with_supported_kwargs(
                build_mobile_settings_text_and_card,
                cfg,
                hook_status=get_global_hook_status(),
                scope_ctx=scope_ctx_s,
            )
            self._set_reply_card(chat_key, set_card)
            return [set_text]

        # UX 3: Read-only push mode view allowed even when remote_control_enabled is False
        pm_parsed = parse_mobile_push_mode_command(text)
        if pm_parsed is not None and is_mobile_push_mode_readonly_command(pm_parsed):
            pm_replies, pm_card = self._handle_mobile_push_mode_command(
                pm_parsed,
                cfg,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                active_cid=active_cid,
                active_proj_id=active_proj_id,
                chattype=chattype,
            )
            self._set_reply_card(chat_key, pm_card)
            return pm_replies

        # Allow read-only DND panel ("静音" / "免打扰") before the remote_control_enabled pause guard,
        # and support quoted DND commands (e.g. `#sid 静音30分钟`) regardless of `quoted_target`.
        dnd_matched, dnd_preset, _dnd_label = parse_mobile_dnd_command(text)
        if dnd_matched and dnd_preset == "menu":
            dnd_txt, dnd_card = _call_with_supported_kwargs(
                build_mobile_settings_text_and_card,
                cfg,
                view="dnd",
                hook_status=get_global_hook_status(),
            )
            self._set_reply_card(chat_key, dnd_card)
            return [dnd_txt]

        # Independent remote control pause guard (allows help/status/pending/bgtasks/running/dashboard/progress/settings/push-view/dnd-menu while blocking actions)
        if not cfg.get("remote_control_enabled", True):
            return [
                "⏸️ 电脑端已暂停远程控制，当前仅保留状态查询与通知。\n"
                "如需恢复远程操控或传文件，请在电脑端推送助手顶部点击「恢复远控」。"
            ]

        # UX 3: Mutating push mode commands (strictly after remote_control_enabled guard!)
        if pm_parsed is not None:
            pm_replies, pm_card = self._handle_mobile_push_mode_command(
                pm_parsed,
                cfg,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                active_cid=active_cid,
                active_proj_id=active_proj_id,
                chattype=chattype,
            )
            self._set_reply_card(chat_key, pm_card)
            return pm_replies

        # Natural Chinese / slash DND commands (mutating -> strictly after remote_control_enabled guard!)
        if dnd_matched:
            dnd_card, dnd_toast, _changed = apply_mobile_setting_action(f"dnd:{dnd_preset}", cfg=cfg)
            self._set_reply_card(chat_key, dnd_card)
            dnd_icon = "🔔" if dnd_preset == "off" else "🔕"
            return [
                f"{dnd_icon} {dnd_toast}\n\n"
                + _call_with_supported_kwargs(
                    build_mobile_settings_summary_text,
                    load_config(),
                    hook_status=get_global_hook_status(),
                )
            ]

        if norm in ("取消暂存", "清空暂存附件", "取消附件"):
            cleared = self.clear_staged_inbound_media(chat_key, sender_userid=sender_userid)
            if cleared > 0:
                return [f"✅ 已取消暂存的 {cleared} 个企业微信附件（已保存的本地文件不会被删除）。"]
            return ["当前没有暂存的企业微信附件。"]

        # Switch mobile inbound media handling mode ("直存模式" vs "暂存模式")
        if norm in _MEDIA_MODE_SAVE_CMDS:
            update_config_fields({"inbound_media_mode": "save_only"})
            save_dir = resolve_inbound_save_dir()
            return [
                f"✅ 已切换为「直存电脑模式」：\n"
                f"📂 默认保存目录：{save_dir}\n"
                "• 之后手机直接发图片或文件，将自动解密保存到上述目录，**不会触发 AI**（多图连发自动合并汇总）。\n"
                "• 若发图时附带文字指令（图文混发），仍会自动交给 AI 处理；发「暂存模式」可随时切回。"
            ]
        if norm in _MEDIA_MODE_STAGE_CMDS:
            update_config_fields({"inbound_media_mode": "stage"})
            return [
                "✅ 已切换为「AI 暂存模式」：\n"
                "• 手机发图片/文件后会先合并暂存（最多 20 个，10 分钟内有效），可发文字喂给 AI，也可点卡片「存到电脑/存到桌面」直接保存。"
            ]

        # Side-effect-free saved-media card commands (promote ONLY here after remote_control_enabled check!)
        if low in ("/media_analyze_saved", "/media_newtask_saved"):
            if not self._promote_recent_saved_to_staged(chat_key, sender_userid=sender_userid):
                return ["ℹ️ 已保存的附件记录已过期或源文件已移走，请重新发送图片或文件。"]
            if low == "/media_analyze_saved":
                text = "请读取并详细分析上述附件的内容，总结核心信息并给出处理建议"
            else:
                text = "提任务 请读取并详细分析上述附件的内容，总结核心信息并给出处理建议"
            norm = text.strip(_STRIP_PUNCT_CHARS)
            low = norm.lower()

        # Direct-save staged inbound media without triggering AI (supports both post-stage commands & mixed "存桌面"+images)
        if self._has_active_staged_inbound_media(chat_key, sender_userid=sender_userid):
            if norm in _SAVE_INBOUND_DEFAULT_CMDS:
                return [
                    self.save_staged_inbound_media(
                        chat_key,
                        dest_kind="default",
                        active_cwd=active_cwd,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                ]
            if norm in _SAVE_INBOUND_DESKTOP_CMDS:
                return [
                    self.save_staged_inbound_media(
                        chat_key,
                        dest_kind="desktop",
                        active_cwd=active_cwd,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                ]
            if norm in _SAVE_INBOUND_DOWNLOADS_CMDS:
                return [
                    self.save_staged_inbound_media(
                        chat_key,
                        dest_kind="downloads",
                        active_cwd=active_cwd,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                ]
            if norm in _SAVE_INBOUND_PROJECT_CMDS:
                return [
                    self.save_staged_inbound_media(
                        chat_key,
                        dest_kind="project",
                        active_cwd=active_cwd,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                ]
            m_save_dir = _SAVE_INBOUND_TO_DIR_RE.match(text.strip(_STRIP_PUNCT_CHARS))
            if m_save_dir:
                raw_dest = (m_save_dir.group(1) or "").strip()
                if raw_dest:
                    return [
                        self.save_staged_inbound_media(
                            chat_key,
                            dest_kind="custom",
                            custom_dir=raw_dest,
                            active_cwd=active_cwd,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                            sender_userid=sender_userid,
                        )
                    ]

        # Pending interactive project-task flow ("提任务" -> pick project / await prompt; isolated per user in group chats)
        pending_task: dict[str, Any] | None = None
        other_group_picker_active = False
        now_pt_chk = time.time()
        with self._state_lock:
            _pt = self._pending_project_task.get(ukey)
            if _pt is not None:
                if now_pt_chk - float(_pt.get("created_at") or 0.0) > PROJECT_TASK_TTL_SEC:
                    self._pending_project_task.pop(ukey, None)
                else:
                    pending_task = _pt
            if pending_task is None and ukey != chat_key:
                _pk_o, _pt_o, err_o = self._find_group_pending_entry_unlocked(
                    self._pending_project_task,
                    chat_key,
                    sender_userid,
                    ttl_sec=PROJECT_TASK_TTL_SEC,
                    now=now_pt_chk,
                )
                if err_o == "仅发起人可操作":
                    other_group_picker_active = True

        # Non-mutating guard when another group member has an active pick_project and User B sends bare digit / "取消"
        if pending_task is None and other_group_picker_active and not quoted_target:
            if norm == "取消" and not self.has_active_cli_for_chat(bot_id=bot_id, chat_key=chat_key, cfg=cfg):
                with self._state_lock:
                    has_own_route = isinstance(self._pending_route_confirm.get(ukey), dict)
                    has_own_tf = isinstance(self._pending_task_form_prompt.get(ukey), dict) or self._has_active_task_form_session_unlocked(
                        chat_key, now_pt_chk, sender_userid=sender_userid
                    )
                if not has_own_route and not has_own_tf and not self._has_active_staged_inbound_media(chat_key, sender_userid=sender_userid):
                    return ["⚠️ 当前群内有其他成员正在选择项目，仅发起人可选择或取消；如需发起你的任务，请发送「提任务」。"]
            if norm.isdigit() and 1 <= len(norm) <= 2:
                own_mode = load_last_list_mode(chat_key=ukey)
                with self._state_lock:
                    has_own_route_d = isinstance(self._pending_route_confirm.get(ukey), dict)
                if (not has_own_route_d) and own_mode not in ("files", "projects", "running_convs", "recent_convs", "project_convs"):
                    return ["⚠️ 当前群内有其他成员正在选择项目，仅发起人可选择或取消；如需发起你的任务，请发送「提任务」。"]

        carried_task_form_prompt = ""
        if pending_task is not None and not quoted_target:
            if norm in _PENDING_TASK_CANCEL_CMDS:
                with self._state_lock:
                    self._pending_project_task.pop(ukey, None)
                    self._pending_task_form_prompt.pop(ukey, None)
                    self._supersede_task_form_sessions_unlocked(chat_key, sender_userid=sender_userid)
                save_last_list_mode("convs", chat_key=ukey)
                return ["✅ 已取消本次新建对话提任务。"]

            text_clean_esc = text.strip(_STRIP_PUNCT_CHARS)
            m_sf_esc = _SEND_FILE_RE.match(text_clean_esc)
            is_escape_cmd = (
                norm in _TASK_ESCAPE_NAV_CMDS
                or norm in _PICK_PROJECT_TASK_CMDS
                or norm in _FULL_REPLY_CMDS
                or norm in ("看内容", "看更早", "看更多", "继续看", "上一页", "详情", "看详情", "完整记录", "确认发送", "取消发送", "强制重试", "重试桌面", "改用cli重试", "cli重试")
                or parse_mobile_push_mode_command(text) is not None
                or bool(_VERB_TASK_CMD_RE.match(text))
                or bool(_EXPLICIT_PROJ_TASK_RE.match(text))
                or bool(_TASK_FORM_CMD_RE.match(text))
                or bool(_SWITCH_PROJ_RE.match(text))
                or bool(_PIN_SLOT_RE.match(text_clean_esc))
                or bool(_UNPIN_SLOT_RE.match(text_clean_esc))
                or bool(_REPLAY_ONE_RE.match(text_clean_esc))
                or bool(_SWITCH_FIXED_SLOT_RE.match(text_clean_esc))
                or bool(_DISPATCH_FIXED_SLOT_RE.match(text))
                or bool(_SWITCH_SLOT_ONLY_RE.match(text_clean_esc))
                or bool(_SWITCH_HASH_RE.match(text_clean_esc))
                or bool(_PEEK_HASH_RE.match(text_clean_esc))
                or bool(_PROGRESS_TARGET_RE.match(text_clean_esc))
                or bool(_MARK_BG_CMD_RE.match(text_clean_esc))
                or bool(_UNMARK_BG_CMD_RE.match(text_clean_esc))
                or bool(_VIEW_CONV_SLOT_RE.match(text_clean_esc))
                or bool(_LIST_CONV_FILES_RE.match(text_clean_esc))
                or bool(m_sf_esc and (m_sf_esc.group(1) or m_sf_esc.group(2)))
                or bool(re.match(r"^项目\s+\d+$", norm))
                or low.startswith((
                    "/use ",
                    "/mode ",
                    "/model",
                    "/list ",
                    "/proj_task ",
                    "/fconfirm_",
                    "/retry_",
                    "/card_file_send",
                    "/send_newfile",
                    "/clear_unread_snap",
                    "/replay_unread_snap",
                    "/unread_resend_unsent",
                    "/unread_resend_all",
                    "/unread_verify",
                    "/unread_ack",
                    "/history_more",
                    "/pend_open",
                    "/task_stop",
                    "/peek_detail",
                    "/bg",
                    "/fg",
                    "/vfiles_send",
                    "/pick_files",
                    "/proj_files",
                    "/send_files",
                    "/proj_send_files",
                    "/fbr_send",
                    "/fbr_resume_send",
                    "/fpick_vote",
                    "/fsend_vote",
                    "/fpick_apply",
                    "/fsend_apply",
                    "/fsel_",
                    "/mtask_apply",
                    "/fb_retry_strong",
                    "项目 id:",
                ))
            )
            if is_escape_cmd:
                if _TASK_FORM_CMD_RE.match(text):
                    carried_task_form_prompt = str(pending_task.get("pending_prompt") or "").strip()
                with self._state_lock:
                    self._pending_project_task.pop(ukey, None)
            else:
                pt_stage = str(pending_task.get("stage") or "pick_project")
                if pt_stage == "await_prompt":
                    with self._state_lock:
                        popped_task = self._pending_project_task.pop(ukey, None)
                    if popped_task is None:
                        return ["ℹ️ 该新建任务选择已被处理或已过期。"]
                    sel_proj = popped_task.get("selected_project") or {}
                    fresh_base = load_config()
                    fresh_scoped = (
                        self._effective_cfg_with_selection(
                            fresh_base,
                            self._load_scoped_selection(
                                fresh_base,
                                bot_id,
                                bound_bot,
                                chat_key=chat_key,
                                sender_userid=sender_userid,
                            ),
                            bound_proj,
                        )
                        if bound_bot
                        else fresh_base
                    )
                    return self._dispatch_new_project_task(
                        proj=sel_proj,
                        prompt=text,
                        cfg=fresh_scoped,
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chat_key=chat_key,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id or str(popped_task.get("expected_media_batch_id") or ""),
                        on_target_resolved=on_target_resolved,
                    )

                # stage == "pick_project"
                pt_projects = list(pending_task.get("projects") or [])
                pt_prompt = str(pending_task.get("pending_prompt") or "").strip()

                m_idx = _PROJ_INDEX_PREFIX_RE.match(text)
                if m_idx:
                    idx_num = int(m_idx.group(1))
                    sep_txt = m_idx.group(2) or ""
                    inline_task = (m_idx.group(3) or "").strip()
                    is_pure_list = bool(
                        idx_num == 1
                        and "、" in sep_txt
                        and _looks_like_numbered_list(text)
                    )
                    if not is_pure_list:
                        if 1 <= idx_num <= len(pt_projects):
                            with self._state_lock:
                                popped_pt = self._pending_project_task.pop(ukey, None)
                            if popped_pt is None:
                                return ["ℹ️ 该项目选择已被处理或已过期。"]
                            pt_projects = list(popped_pt.get("projects") or [])
                            pt_prompt = str(popped_pt.get("pending_prompt") or "").strip()
                            if not (1 <= idx_num <= len(pt_projects)):
                                return ["ℹ️ 该项目选择列表已失效，请重新发「提任务」。"]
                            chosen_p = pt_projects[idx_num - 1]
                            final_task = inline_task or pt_prompt
                            if final_task:
                                return self._dispatch_new_project_task(
                                    proj=chosen_p,
                                    prompt=final_task,
                                    cfg=load_config(),
                                    send_ack=send_ack,
                                    source_chatid=source_chatid,
                                    sender_userid=sender_userid,
                                    bot_id=bot_id,
                                    chat_key=chat_key,
                                    consume_staged_media=consume_staged_media,
                                    chattype=chattype,
                                    expected_media_batch_id=expected_media_batch_id or str(popped_pt.get("expected_media_batch_id") or ""),
                                    on_target_resolved=on_target_resolved,
                                )
                            return [
                                self._select_project_for_new_task(
                                    chosen_p,
                                    chat_key=chat_key,
                                    sender_userid=sender_userid,
                                )
                            ]
                        return [
                            f"❌ 没有编号 [{idx_num}] 的项目（当前共 {len(pt_projects)} 个），"
                            f"请回复 1~{len(pt_projects)}（也可写「1 你的任务」），或回复「取消」退出。"
                        ]

                # Try matching a project name (optionally followed by inline task) within the picker list
                matched_ps, inline_task, raw_q = self._split_leading_project_and_task(
                    text,
                    chat_key=ukey,
                    pool=pt_projects,
                    strict_name_only=False,
                )
                if len(matched_ps) == 1:
                    with self._state_lock:
                        popped_pt2 = self._pending_project_task.pop(ukey, None)
                    if popped_pt2 is None:
                        return ["ℹ️ 该项目选择已被处理或已过期。"]
                    final_task = inline_task or str(popped_pt2.get("pending_prompt") or "").strip()
                    if final_task:
                        return self._dispatch_new_project_task(
                            proj=matched_ps[0],
                            prompt=final_task,
                            cfg=load_config(),
                            send_ack=send_ack,
                            source_chatid=source_chatid,
                            sender_userid=sender_userid,
                            bot_id=bot_id,
                            chat_key=chat_key,
                            consume_staged_media=consume_staged_media,
                            chattype=chattype,
                            expected_media_batch_id=expected_media_batch_id or str(popped_pt2.get("expected_media_batch_id") or ""),
                            on_target_resolved=on_target_resolved,
                        )
                    return [
                        self._select_project_for_new_task(
                            matched_ps[0],
                            chat_key=chat_key,
                            sender_userid=sender_userid,
                        )
                    ]
                if len(matched_ps) > 1:
                    return [
                        self._start_project_task_picker(
                            chat_key=chat_key,
                            projects=matched_ps,
                            header=f"🔎 找到 {len(matched_ps)} 个匹配「{raw_q}」的项目，请回复编号确认：",
                            pending_prompt=inline_task or pt_prompt,
                            sender_userid=sender_userid,
                        )
                    ]

                # User typed a task description directly without picking project number yet -> cache it cleanly!
                if not pt_prompt:
                    return [
                        self._start_project_task_picker(
                            chat_key=chat_key,
                            projects=pt_projects or None,
                            header="📌 已暂存你的任务，请先回复项目编号立即新建对话并执行：",
                            pending_prompt=text,
                            sender_userid=sender_userid,
                        )
                    ]
                return [
                    f"❌ 请先回复项目编号 1~{len(pt_projects)}（或项目名称）提交已暂存的任务，也可回复「取消」放弃。"
                ]
        elif pending_task is not None and quoted_target:
            with self._state_lock:
                self._pending_project_task.pop(ukey, None)

        # Pending anti-misroute target confirmation (1-tap digit selection / 新开 / 取消; isolated per user in group chats)
        pending_route: dict[str, Any] | None = None
        other_group_route_active = False
        now_rt_chk = time.time()
        with self._state_lock:
            _pr = self._pending_route_confirm.get(ukey)
            if _pr is not None:
                if now_rt_chk - float(_pr.get("created_at") or 0.0) > ROUTE_CONFIRM_TTL_SEC:
                    self._pending_route_confirm.pop(ukey, None)
                else:
                    pending_route = _pr
            if pending_route is None and ukey != chat_key:
                _rk_o, _pr_o, err_ro = self._find_group_pending_entry_unlocked(
                    self._pending_route_confirm,
                    chat_key,
                    sender_userid,
                    ttl_sec=ROUTE_CONFIRM_TTL_SEC,
                    now=now_rt_chk,
                )
                if err_ro == "仅发起人可操作":
                    other_group_route_active = True

        if pending_route is None and other_group_route_active and not quoted_target:
            if norm in ("取消发送", "新开", "开新对话", "新开对话"):
                return ["⚠️ 该目标确认由其他成员发起，仅发起人可操作。"]

        if pending_route is not None and not quoted_target:
            pr_owner = str(pending_route.get("owner_userid") or "").strip()
            cur_uid_r = (sender_userid or "").strip()
            if pr_owner and cur_uid_r and pr_owner.lower() != cur_uid_r.lower():
                if (
                    norm in ("取消", "取消发送", "算了", "放弃", "不用了", "新开", "开新对话", "新开对话", "新建对话", "新对话")
                    or (len(norm) == 1 and norm.isdigit() and "1" <= norm <= "9")
                ):
                    return ["⚠️ 该目标确认由其他成员发起，仅发起人可操作。"]
                pending_route = None

        if pending_route is not None and not quoted_target:
            if norm in ("取消", "取消发送", "算了", "放弃", "不用了"):
                with self._state_lock:
                    self._pending_route_confirm.pop(ukey, None)
                    self._pending_task_form_prompt.pop(ukey, None)
                    self._supersede_task_form_sessions_unlocked(chat_key, sender_userid=sender_userid)
                return ["✅ 已取消发送该待确认指令。"]

            cands = pending_route.get("candidates") or []
            if len(norm) == 1 and norm.isdigit() and "1" <= norm <= "9" and cands:
                pick_idx = int(norm)
                if 1 <= pick_idx <= len(cands):
                    with self._state_lock:
                        popped_route = self._pending_route_confirm.pop(ukey, None)
                    if popped_route is None:
                        return ["ℹ️ 该待确认指令已被处理或已过期。"]
                    popped_cands = popped_route.get("candidates") or []
                    if not (1 <= pick_idx <= len(popped_cands)):
                        return ["ℹ️ 该待确认候选列表已失效，请重新发送你的指令。"]
                    chosen_r = popped_cands[pick_idx - 1]
                    r_cid = str(chosen_r.get("id") or "").strip()
                    r_ws = str(chosen_r.get("workspace_path") or "").strip()
                    r_pid = str(chosen_r.get("project_id") or "").strip()
                    r_pname = str(chosen_r.get("project_name") or "").strip()
                    preserved_prompt = str(popped_route.get("prompt") or "").strip()
                    is_media_only = bool(popped_route.get("media_only", False))

                    if is_media_only and r_cid:
                        mkey_r = self._media_state_key(chat_key, sender_userid)
                        q_pref_bind = f"#{r_cid[:8]}"
                        now_b = time.time()
                        with self._state_lock:
                            cur_m = self._pending_inbound_media.get(mkey_r)
                            if isinstance(cur_m, dict) and (now_b - float(cur_m.get("created_at") or 0.0)) <= INBOUND_MEDIA_TTL_SEC:
                                cur_m["quoted_prefix"] = q_pref_bind
                                cur_m["quoted_conv_id"] = r_cid
                                cur_m["created_at"] = now_b
                                self._pending_inbound_media_by_target.setdefault(mkey_r, {})[r_cid] = dict(cur_m)
                        summary_m = self.build_staged_inbound_summary(chat_key, sender_userid=sender_userid)
                        return [summary_m or f"✅ 已将暂存附件绑定到目标对话 `#{r_cid[:8]}`。"]

                    if preserved_prompt and r_cid and _is_route_confirm_special_cmd(preserved_prompt):
                        target_tok = (
                            r_cid[:8]
                            if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", r_cid)
                            else r_cid
                        )
                        return self.handle_incoming_text(
                            f"#{target_tok} {preserved_prompt}",
                            send_ack=send_ack,
                            send_file_cb=send_file_cb,
                            source_chatid=source_chatid,
                            sender_userid=sender_userid,
                            bot_id=bot_id,
                            consume_staged_media=consume_staged_media,
                            chattype=chattype,
                            expected_media_batch_id=expected_media_batch_id or str(popped_route.get("expected_media_batch_id") or ""),
                            on_target_resolved=on_target_resolved,
                        )

                    same_proj_default = (not r_pid) or (r_pid == str(popped_route.get("default_proj_id") or "").strip())
                    if r_ws and Path(r_ws).is_dir():
                        r_cwd = r_ws
                    elif bound_proj and bound_proj.get("workspace_path") and Path(bound_proj["workspace_path"]).is_dir():
                        r_cwd = bound_proj["workspace_path"]
                    elif same_proj_default:
                        r_cwd = str(popped_route.get("default_cwd") or "")
                    else:
                        r_cwd = ""
                    save_last_list_mode("convs", chat_key=ukey)
                    fresh_base_r = load_config()
                    fresh_scoped_r = (
                        self._effective_cfg_with_selection(
                            fresh_base_r,
                            self._load_scoped_selection(
                                fresh_base_r,
                                bot_id,
                                bound_bot,
                                chat_key=chat_key,
                                sender_userid=sender_userid,
                            ),
                            bound_proj,
                        )
                        if bound_bot
                        else fresh_base_r
                    )
                    if not preserved_prompt:
                        return self._select_and_show_conversation(
                            chosen_r,
                            fresh_scoped_r,
                            0,
                            chat_key=chat_key,
                            bot_id=bot_id,
                            sender_userid=sender_userid,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                        )
                    return self._dispatch_task_prompt(
                        prompt=preserved_prompt,
                        active_cid=r_cid,
                        active_cwd=r_cwd,
                        active_proj_id=r_pid,
                        active_proj_name=r_pname,
                        quoted_target=chosen_r,
                        source_conv_id=r_cid,
                        source_proj_id=r_pid,
                        source_proj_name=r_pname,
                        want_new_conv=False,
                        cfg=fresh_scoped_r,
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chat_key=chat_key,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id or str(popped_route.get("expected_media_batch_id") or ""),
                        on_target_resolved=on_target_resolved,
                    )
                return [
                    f"❌ 请输入 1~{len(cands)} 之间的数字选择目标对话，回复「新开」开新对话，或回复「取消」放弃。"
                ]

            if norm in ("新开", "开新对话", "新开对话", "新建对话", "新对话"):
                with self._state_lock:
                    popped_route = self._pending_route_confirm.pop(ukey, None)
                if popped_route is None:
                    return ["ℹ️ 该待确认指令已被处理或已过期。"]
                r_cwd = str(popped_route.get("default_cwd") or active_cwd)
                r_pid = str(popped_route.get("default_proj_id") or (bound_proj or {}).get("project_id") or "")
                r_pname = str(popped_route.get("default_proj_name") or (bound_proj or {}).get("project_name") or "")
                save_last_list_mode("convs", chat_key=ukey)
                fresh_base_n = load_config()
                fresh_scoped_n = (
                    self._effective_cfg_with_selection(
                        fresh_base_n,
                        self._load_scoped_selection(
                            fresh_base_n,
                            bot_id,
                            bound_bot,
                            chat_key=chat_key,
                            sender_userid=sender_userid,
                        ),
                        bound_proj,
                    )
                    if bound_bot
                    else fresh_base_n
                )
                return self._dispatch_task_prompt(
                    prompt=str(popped_route.get("prompt") or ""),
                    active_cid="",
                    active_cwd=r_cwd,
                    active_proj_id=r_pid,
                    active_proj_name=r_pname,
                    quoted_target=None,
                    source_conv_id="",
                    source_proj_id=r_pid,
                    source_proj_name=r_pname,
                    want_new_conv=True,
                    cfg=fresh_scoped_n,
                    send_ack=send_ack,
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    chat_key=chat_key,
                    consume_staged_media=consume_staged_media,
                    chattype=chattype,
                    expected_media_batch_id=expected_media_batch_id or str(popped_route.get("expected_media_batch_id") or ""),
                    on_target_resolved=on_target_resolved,
                )

            # Any other command or fresh text clears stale pending confirmation
            with self._state_lock:
                self._pending_route_confirm.pop(ukey, None)
        elif pending_route is not None and quoted_target:
            with self._state_lock:
                self._pending_route_confirm.pop(ukey, None)

        if norm in _FAST_STOP_CMDS:
            if norm == "取消" and not self.has_active_cli_for_chat(bot_id=bot_id, chat_key=chat_key, cfg=cfg):
                with self._state_lock:
                    popped_tf = self._pending_task_form_prompt.pop(ukey, None)
                    had_tfs = self._supersede_task_form_sessions_unlocked(chat_key, sender_userid=sender_userid)
                if (
                    isinstance(popped_tf, dict)
                    and (time.time() - float(popped_tf.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC
                ) or had_tfs:
                    return ["✅ 已取消本次任务配置表单。"]
                if self._has_active_staged_inbound_media(chat_key, sender_userid=sender_userid):
                    cleared = self.clear_staged_inbound_media(chat_key, sender_userid=sender_userid)
                    return [f"✅ 已取消暂存的 {cleared} 个企业微信附件（已保存的本地文件不会被删除）。"]
            with self._state_lock:
                self._pending_task_form_prompt.pop(ukey, None)
                self._supersede_task_form_sessions_unlocked(chat_key, sender_userid=sender_userid)
            _, msg = self.cancel_running(bot_id=bot_id, chat_key=chat_key, allow_global=False)
            return [msg]

        # UX 4: Honest task stop command from progress card (`/task_stop <tok>`)
        if low == "/task_stop" or low.startswith("/task_stop "):
            stop_tok = text[len("/task_stop"):].strip()
            active_info = self.get_active_cli_task_info()
            if active_info is not None and self.has_active_cli_for_chat(bot_id=bot_id, chat_key=chat_key, cfg=cfg):
                act_tid = str(active_info.get("task_id") or "").strip()
                if stop_tok in ("", "current", act_tid) or stop_tok.startswith("pid:"):
                    ok_st, _msg_st = self.cancel_running(bot_id=bot_id, chat_key=chat_key, allow_global=False)
                    if ok_st:
                        return ["🛑 已停止任务（后台 CLI 进程已终止）。"]
            if stop_tok and stop_tok != "current":
                chosen_st = self._resolve_conv_by_prefix(stop_tok)
                if chosen_st:
                    if bound_bot and bound_proj and not self._is_in_bound_project(
                        bound_proj,
                        project_id=str(chosen_st.get("project_id") or ""),
                        workspace_path=str(chosen_st.get("workspace_path") or ""),
                        project_name=str(chosen_st.get("project_name") or ""),
                        conv_id=str(chosen_st.get("id") or ""),
                    ):
                        return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{stop_tok}")]
                    return ["ℹ️ 桌面端任务需在电脑 Antigravity 窗口点击停止（远程仅可中止后台 CLI 任务）。"]
            ok_fb, msg_fb = self.cancel_running(bot_id=bot_id, chat_key=chat_key, allow_global=False)
            if ok_fb:
                return ["🛑 已停止任务（后台 CLI 进程已终止）。"]
            if "桌面" in msg_fb:
                return ["ℹ️ 桌面端任务需在电脑 Antigravity 窗口点击停止（远程仅可中止后台 CLI 任务）。"]
            return [msg_fb]

        # Bug 9: Snapshot-scoped clear unread card callback (`/clear_unread_snap <snap_id> [task_id]`)
        if low == "/clear_unread_snap" or low.startswith("/clear_unread_snap "):
            parts_cu = text[len("/clear_unread_snap"):].strip().split()
            snap_tok_cu = parts_cu[0].strip() if len(parts_cu) >= 1 else ""
            tid_cu = parts_cu[1].strip() if len(parts_cu) >= 2 else ""
            res_cu = self.clear_unread_snapshot(
                "" if snap_tok_cu == "_" else snap_tok_cu,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                task_id=tid_cu,
            )
            if isinstance(res_cu.get("refreshed_card"), dict):
                self._set_reply_card(chat_key, res_cu["refreshed_card"])
            return [str(res_cu.get("reply") or "已完成未读清理检查。")]

        # Issue 8C: Snapshot-scoped replay unread card callback (`/replay_unread_snap <snap_id> [task_id]`)
        if low == "/replay_unread_snap" or low.startswith("/replay_unread_snap "):
            parts_ru = text[len("/replay_unread_snap"):].strip().split()
            snap_tok_ru = parts_ru[0].strip() if len(parts_ru) >= 1 else ""
            tid_ru = parts_ru[1].strip() if len(parts_ru) >= 2 else ""
            res_ru = self.replay_unread_snapshot(
                "" if snap_tok_ru == "_" else snap_tok_ru,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=bot_id,
                task_id=tid_ru,
                sender_userid=sender_userid,
            )
            if isinstance(res_ru.get("refreshed_card"), dict):
                self._set_reply_card(chat_key, res_ru["refreshed_card"])
            replies_ru = res_ru.get("replies")
            if isinstance(replies_ru, list) and replies_ru:
                return [str(x) for x in replies_ru]
            return [str(res_ru.get("reply") or "已完成未读补发检查。")]

        # Issue 8D: Task result delivery card actions (`/unread_resend_unsent`, `/unread_resend_all`, `/unread_verify`, `/unread_ack`)
        if low.startswith(("/unread_resend_unsent ", "/unread_resend_all ", "/unread_verify ", "/unread_ack ")) or low in (
            "/unread_resend_unsent",
            "/unread_resend_all",
            "/unread_verify",
            "/unread_ack",
        ):
            u_parts = text.split(None, 1)
            u_verb = u_parts[0].strip().lower()
            u_item_id = u_parts[1].strip() if len(u_parts) >= 2 else ""
            if not u_item_id:
                return ["⚠️ 缺少记录编号，请发「未读」查看待补发列表。"]
            eff_bid_u = (bot_id or "").strip() or (str(cfg.get("wecom_bot_id") or "").strip() if raw_chat_key else "")
            scoped_u, _ = filter_wecom_undelivered_for_chat(
                load_wecom_undelivered(),
                chat_key=raw_chat_key,
                bot_id=eff_bid_u,
            )
            matched_u = next(
                (x for x in scoped_u if isinstance(x, dict) and str(x.get("id") or "").strip() == u_item_id),
                None,
            )
            if not isinstance(matched_u, dict):
                return ["ℹ️ 该结果记录已处理或不在当前会话待补发队列中。"]

            if u_verb == "/unread_ack":
                remove_wecom_undelivered({u_item_id})
                return ["✅ 已确认收到该结果，已从待补发队列移除。"]

            if u_verb == "/unread_verify":
                v_card, v_txt, _v_stats = self._build_delivery_card_and_verify_text(
                    matched_u, cfg, verify_mode=True
                )
                self._set_reply_card(chat_key, v_card)
                return [v_txt]

            if u_verb == "/unread_resend_unsent":
                v_card, v_txt, u_stats = self._build_delivery_card_and_verify_text(
                    matched_u, cfg, verify_mode=True
                )
                has_unsent = int(u_stats.get("unsent") or 0) > 0 or (
                    not (matched_u.get("chunk_states")) and str(matched_u.get("delivery_state") or "unsent").lower() == "unsent"
                )
                if not has_unsent:
                    if int(u_stats.get("unconfirmed") or 0) > 0:
                        self._set_reply_card(chat_key, v_card)
                        return [
                            f"ℹ️ 该结果没有「未发送」分段，但有 {u_stats['unconfirmed']} 段处于「发送未确认（可能已送达）」状态，为防重复未自动重发。\n\n{v_txt}"
                        ]
                    self._set_reply_card(chat_key, v_card)
                    return ["✅ 该结果各分段均已确认送达，无需补发（可点「我已收到」清理队列）。"]
                prior_st_u = str(matched_u.get("delivery_state") or "unsent").lower()
                claimed_u, skipped_u = claim_wecom_undelivered_for_sending([u_item_id])
                if skipped_u or not claimed_u:
                    return ["⏳ 该结果正在补发中，请等待回执确认，避免重复发送。"]
                ci_u = claimed_u[0]
                ci_u["_replay_mode"] = "unsent_only"
                ci_u["_prior_state"] = prior_st_u
                full_txt_u, _chunks_u, _rs_u, priv_u = render_undelivered_item_for_send(ci_u, cfg)
                if priv_u:
                    ci_u["privacy_mode"] = True
                self._register_replay_batch(chat_key, [ci_u])
                return split_chunks(
                    f"📬 正在补发未发送分段（{ci_u.get('timestamp', '')}）：\n\n{full_txt_u}",
                    max_len=1500,
                )

            # `/unread_resend_all`
            prior_st_all = str(matched_u.get("delivery_state") or "unsent").lower()
            claimed_all, skipped_all = claim_wecom_undelivered_for_sending([u_item_id])
            if skipped_all or not claimed_all:
                return ["⏳ 该结果正在补发中，请等待回执确认，避免重复发送。"]
            ci_all = claimed_all[0]
            ci_all["_replay_mode"] = "all_pending"
            ci_all["_prior_state"] = prior_st_all
            full_txt_all, _chunks_all, _rs_all, priv_all = render_undelivered_item_for_send(ci_all, cfg)
            if priv_all:
                ci_all["privacy_mode"] = True
            self._register_replay_batch(chat_key, [ci_all])
            dup_warn_all = "⚠️ 本次将重发所有待确认/未发分段；如手机此前已收到未确认分段，可能会产生重复消息。\n\n"
            return split_chunks(
                f"{dup_warn_all}📬 正在重发该任务结果（{ci_all.get('timestamp', '')}）：\n\n{full_txt_all}",
                max_len=1500,
            )

        # Issue 11A: Card-scoped conversation history pagination (`/history_more <tid|_> [sid]`)
        if low == "/history_more" or low.startswith("/history_more "):
            hm_parts = text[len("/history_more"):].strip().split()
            hm_tid = hm_parts[0].strip() if len(hm_parts) >= 1 else ""
            hm_sid = hm_parts[1].strip() if len(hm_parts) >= 2 else ""
            base_k_hm = self._base_chat_key(chat_key)
            uid_hm = (sender_userid or "").strip()
            now_hm = time.time()

            hm_rec: dict[str, Any] | None = None
            hm_owner_denied = False
            if hm_tid and hm_tid != "_":
                with self._pages_lock:
                    for old_tid, old_rec in list(self._earlier_pages_by_card.items()):
                        if not isinstance(old_rec, dict) or (now_hm - float(old_rec.get("created_at") or 0.0)) > 1800.0:
                            self._earlier_pages_by_card.pop(old_tid, None)
                    cand_hm = self._earlier_pages_by_card.get(hm_tid)
                    if isinstance(cand_hm, dict):
                        rec_ck = self._base_chat_key(str(cand_hm.get("chat_key") or ""))
                        ck_ok = (not rec_ck) or (not base_k_hm) or (rec_ck == base_k_hm)
                        rec_owner = str(cand_hm.get("owner_userid") or "").strip()
                        if uid_hm and rec_owner and rec_owner.lower() != uid_hm.lower() and ukey != base_k_hm:
                            hm_owner_denied = True
                        else:
                            rec_cid = str(cand_hm.get("conv_id") or "").strip()
                            sid_ok = (not hm_sid) or (not rec_cid) or rec_cid.lower().startswith(hm_sid.lower())
                            if ck_ok and sid_ok:
                                hm_rec = dict(cand_hm)
                                hm_rec["pages"] = list(cand_hm.get("pages") or [])
            if hm_owner_denied:
                return ["⚠️ 该分页卡片由其他成员打开，仅发起人可操作。"]

            if isinstance(hm_rec, dict):
                full_cid_hm = str(hm_rec.get("conv_id") or "").strip()
                p_id_hm = str(hm_rec.get("project_id") or "").strip()
                p_name_hm = str(hm_rec.get("proj_name") or "").strip()
                c_title_hm = str(hm_rec.get("conv_title") or "").strip()
                if bound_bot and bound_proj and full_cid_hm and not self._is_in_bound_project(
                    bound_proj,
                    project_id=p_id_hm,
                    conv_id=full_cid_hm,
                ):
                    return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{full_cid_hm[:8]}")]
                pages_hm = list(hm_rec.get("pages") or [])
                cur_idx_hm = int(hm_rec.get("next_idx") or 0)
                if 0 <= cur_idx_hm < len(pages_hm):
                    page_txt_hm = pages_hm[cur_idx_hm]
                    next_idx_hm = cur_idx_hm + 1
                    left_hm = len(pages_hm) - next_idx_hm
                    next_card_hm = (
                        _call_card_builder_compat(
                            build_conv_followup_card,
                            full_cid_hm,
                            workspace_name=p_name_hm,
                            conv_title=c_title_hm,
                            project_id=p_id_hm,
                            exclude_action="conv_detail",
                            remain_pages=left_hm,
                            optional_kwargs={
                                "foreground_banner": str(hm_rec.get("foreground_banner") or ""),
                                "is_foreground": bool(hm_rec.get("is_foreground", False)),
                                "is_backgrounded": bool(hm_rec.get("is_backgrounded", False)),
                                "read_only": bool(hm_rec.get("read_only", False)),
                            },
                        )
                        if full_cid_hm
                        else (build_earlier_pages_card(left_hm, conv_id=full_cid_hm, project_id=p_id_hm) if left_hm > 0 else None)
                    )
                    next_tid_hm = str((next_card_hm or {}).get("task_id") or "").strip()
                    next_state_hm = dict(hm_rec)
                    next_state_hm["next_idx"] = next_idx_hm
                    next_state_hm["created_at"] = now_hm
                    with self._pages_lock:
                        if hm_tid in self._earlier_pages_by_card and isinstance(self._earlier_pages_by_card[hm_tid], dict):
                            self._earlier_pages_by_card[hm_tid]["next_idx"] = next_idx_hm
                        if left_hm > 0 and next_tid_hm:
                            self._earlier_pages_by_card[next_tid_hm] = dict(next_state_hm)
                            while len(self._earlier_pages_by_card) > 60:
                                oldest_t = min(
                                    self._earlier_pages_by_card.keys(),
                                    key=lambda k: float(self._earlier_pages_by_card[k].get("created_at") or 0.0),
                                )
                                self._earlier_pages_by_card.pop(oldest_t, None)
                        self._earlier_pages_by_member[ukey] = dict(next_state_hm)
                    self._set_reply_card(chat_key, next_card_hm)
                    tail_hm = (
                        f"\n\n━━━━━━━━━━━━━━━━\n📌 还有 {left_hm} 批更早内容，继续点击「看更早记录」或回复「看更早」查看。"
                        if left_hm > 0
                        else "\n\n━━━━━━━━━━━━━━━━\n✅ 以上就是该对话从第 1 轮起的全部完整内容！"
                    )
                    return [f"📜 更早对话记录（#{full_cid_hm[:8]}）：\n\n{page_txt_hm}{tail_hm}"]
                return ["✅ 该对话的全部内容已经展示完毕，没有更早的未读片段了。"]

            # Expired/missing snapshot: NEVER serve another conversation's history — reload ONLY original `hm_sid`!
            if hm_sid:
                chosen_hm = self._resolve_conv_by_prefix(hm_sid)
                if not chosen_hm:
                    return [f"⚠️ 原分页已过期，且未找到会话 #{hm_sid}，请发「列表」重新选择对话。"]
                hm_cid = str(chosen_hm.get("id") or "").strip()
                hm_pid = str(chosen_hm.get("project_id") or "").strip()
                hm_ws = str(chosen_hm.get("workspace_path") or "").strip()
                hm_pname = str(chosen_hm.get("project_name") or "").strip()
                if bound_bot and bound_proj and not self._is_in_bound_project(
                    bound_proj,
                    project_id=hm_pid,
                    workspace_path=hm_ws,
                    project_name=hm_pname,
                    conv_id=hm_cid,
                ):
                    return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{hm_sid}")]
                cur_fg_hm = str(sel.get("remote_conv_id") or "").strip()
                is_fg_hm = bool(hm_cid and hm_cid == cur_fg_hm)
                fsk_hm = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
                is_bg_hm = is_conv_backgrounded(hm_cid, scope_key=fsk_hm, bot_id=bot_id) or is_conv_backgrounded(
                    hm_cid, bot_id=bot_id
                )
                fg_rem_hm = (
                    self._format_foreground_reminder(
                        scoped_cfg,
                        chat_key=chat_key,
                        bot_id=bot_id,
                        sender_userid=sender_userid,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        viewed_conv_id=hm_cid,
                        privacy_mode=bool(cfg.get("privacy_mode", False)),
                    )
                    if not is_fg_hm
                    else ""
                )
                p_nm_r, c_tt_r, sn_r = self._resolve_target_meta(
                    hm_cid,
                    hm_ws,
                    use_global_slot=(bound_bot is None),
                    bound_proj=bound_proj,
                )
                reloaded_txt = self._format_conversation_detail(
                    hm_cid,
                    p_nm_r,
                    c_tt_r,
                    sn_r,
                    chat_key=chat_key,
                    foreground_banner=fg_rem_hm,
                    is_foreground=is_fg_hm,
                    is_backgrounded=is_bg_hm,
                    read_only=not bool(cfg.get("remote_control_enabled", True)),
                    peek_only=not is_fg_hm,
                    sender_userid=sender_userid,
                )
                return [f"ℹ️ 原分页已过期，已为你重新加载该对话最新记录。\n\n{reloaded_txt}"]
            return ["⚠️ 原分页已过期，请发「看内容」或「列表」重新打开对话。"]

        # UX 1: Pending inbox open-item callback (`/pend_open <item_key>`)
        if low == "/pend_open" or low.startswith("/pend_open "):
            item_key = text[len("/pend_open"):].strip()
            p_kind, _, p_val = item_key.partition(":")
            p_kind = p_kind.strip().lower()
            p_val = p_val.strip()
            privacy_on_po = bool(cfg.get("privacy_mode", False))
            if p_kind == "wait" and p_val:
                chosen_w = self._resolve_conv_by_prefix(p_val)
                if not chosen_w:
                    return ["这道题已失效，请查看当前问题"]
                w_cid = str(chosen_w.get("id") or "").strip()
                if bound_bot and bound_proj and not self._is_in_bound_project(
                    bound_proj,
                    project_id=str(chosen_w.get("project_id") or ""),
                    workspace_path=str(chosen_w.get("workspace_path") or ""),
                    project_name=str(chosen_w.get("project_name") or ""),
                    conv_id=w_cid,
                ):
                    return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{p_val}")]
                live_m = fetch_conversation_meta(w_cid) or {}
                live_rs = str(live_m.get("run_state") or "").strip()
                if live_rs and live_rs != "RUN_STATE_WAITING_FOR_USER":
                    self.mark_waiting_choices_desktop_answered(w_cid)
                    return ["这道题已在电脑处理，未重复提交"]
                live_choice = extract_pending_waiting_choice(w_cid)
                if isinstance(live_choice, dict) and isinstance(live_choice.get("questions"), list) and live_choice["questions"]:
                    q0 = live_choice["questions"][0] if isinstance(live_choice["questions"][0], dict) else {}
                    q_txt = str(q0.get("question") or "").strip()
                    q_opts = [str(o or "").strip() for o in (q0.get("options") or []) if str(o or "").strip()]
                    if q_opts:
                        w_proj, w_title, _ = self._resolve_target_meta(
                            w_cid,
                            str(chosen_w.get("workspace_path") or ""),
                            use_global_slot=False,
                            bound_proj=bound_proj,
                        )
                        w_card = build_compact_waiting_choice_card(
                            workspace_name=w_proj,
                            conv_id=w_cid,
                            conv_title=w_title,
                            question=q_txt,
                            options=q_opts,
                            multi_select=bool(q0.get("multi_select", False)),
                            privacy_mode=privacy_on_po,
                        )
                        self.register_waiting_choice_snapshot(
                            str(w_card.get("task_id") or ""),
                            conv_id=w_cid,
                            question=q_txt,
                            options=q_opts,
                            multi_select=bool(q0.get("multi_select", False)),
                            chat_key=chat_key,
                            bot_id=bot_id,
                            chat_id=raw_chat_key,
                            step_index=int(live_choice.get("step_index") if live_choice.get("step_index") is not None else -1),
                            choice_kind=str(live_choice.get("kind") or ""),
                        )
                        self._set_reply_card(chat_key, w_card)
                        if privacy_on_po:
                            return [f"⏸️ 会话 `#{w_cid[:8]}` 正在等待选择，请在电脑端或点击下方卡片处理。"]
                        return [f"💬 **{w_proj} · 等你选择** (`#{w_cid[:8]}`)\n{q_txt}\n👉 请点击下方卡片选择，或直接引用回复。"]
                if live_rs == "RUN_STATE_WAITING_FOR_USER":
                    return self._peek_conversation_detail(
                        chosen_w,
                        scoped_cfg,
                        0,
                        chat_key=chat_key,
                        bot_id=bot_id,
                        sender_userid=sender_userid,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                    )
                return ["这道题已失效，请查看当前问题"]
            if p_kind == "undeliv":
                if p_val:
                    eff_bid_po = (bot_id or "").strip() or (
                        str(cfg.get("wecom_bot_id") or "").strip() if raw_chat_key else ""
                    )
                    scoped_po, _ = filter_wecom_undelivered_for_chat(
                        load_wecom_undelivered(),
                        chat_key=raw_chat_key,
                        bot_id=eff_bid_po,
                    )
                    found_u = next(
                        (x for x in scoped_po if isinstance(x, dict) and str(x.get("id") or "").strip() == p_val),
                        None,
                    )
                    if isinstance(found_u, dict):
                        d_card, d_txt, _d_stats = self._build_delivery_card_and_verify_text(
                            found_u, cfg, verify_mode=False
                        )
                        self._set_reply_card(chat_key, d_card)
                        return [d_txt]
                return self.handle_incoming_text(
                    "未读",
                    send_ack=send_ack,
                    send_file_cb=send_file_cb,
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    chat_key=chat_key,
                    consume_staged_media=False,
                    chattype=chattype,
                )
            if p_kind in ("apv", "ask") and p_val:
                gm = getattr(self, "_gate_manager", None)
                found_g: dict[str, Any] | None = None
                if gm is not None and callable(getattr(gm, "list_pending_items", None)):
                    try:
                        ps = gm.list_pending_items() or {}
                        pool_g = ps.get("approvals" if p_kind == "apv" else "asks") or []
                        for it_g in pool_g:
                            if isinstance(it_g, dict) and str(it_g.get("req_id") or "").strip() == p_val:
                                found_g = it_g
                                break
                    except Exception:
                        found_g = None
                if not found_g:
                    return ["ℹ️ 该待处理事项已处理或已过期。"]
                g_priv = privacy_on_po or bool(found_g.get("privacy_mode", False))
                rem_g = int(found_g.get("remaining_sec") or 0)
                if p_kind == "apv":
                    if g_priv:
                        return [f"🛡️ 高危审批 `{p_val}` 待处理（剩余 {rem_g}s），请回复 `允许 {p_val}` 或 `拒绝 {p_val}`。"]
                    return [
                        f"🛡️ 高危审批 `{p_val}`（{found_g.get('category', '高危操作')} · 剩余 {rem_g}s）：\n"
                        f"{found_g.get('summary') or found_g.get('tool_name') or ''}\n"
                        f"👉 请在原审批卡片点击按钮，或回复 `允许 {p_val}` / `拒绝 {p_val}`。"
                    ]
                if g_priv:
                    return [f"❓ Agent 提问 `{p_val}` 待回答（剩余 {rem_g}s），请在原卡片点击查看或直接回复。"]
                return [
                    f"❓ Agent 提问 `{p_val}`（剩余 {rem_g}s）：\n"
                    f"{found_g.get('question') or found_g.get('title') or ''}\n"
                    f"👉 请在原提问卡片点击选项或直接回复答案。"
                ]
            if p_kind == "fconfirm" and p_val:
                uid_po = (sender_userid or "").strip()
                with self._state_lock:
                    self._prune_expired_file_confirms_unlocked()
                    pf_o = self._pending_file_confirm_by_id.get(p_val)
                if not isinstance(pf_o, dict) or str(pf_o.get("chat_key") or "").strip() != chat_key:
                    return ["ℹ️ 该附件发送确认已过期或已处理。"]
                pf_owner = str(pf_o.get("owner_userid") or "").strip()
                if uid_po and pf_owner and pf_owner.lower() != uid_po.lower():
                    return ["⚠️ 该附件确认由其他成员发起，仅发起人可操作。"]
                self._set_reply_card(
                    chat_key,
                    _call_card_builder_compat(
                        build_file_confirm_card,
                        str(pf_o.get("name") or "文件"),
                        str(pf_o.get("size_text") or ""),
                        str(pf_o.get("path") or ""),
                        req_id=p_val,
                        optional_kwargs={
                            "is_group": bool(pf_o.get("is_group", False)),
                            "target_label": str(pf_o.get("target_label") or ""),
                            "project_label": str(pf_o.get("project_label") or ""),
                            "conv_id": str(pf_o.get("conv_id") or ""),
                            "privacy_mode": privacy_on_po,
                            "allow_reselect": bool(pf_o.get("is_group", False)),
                        },
                    ),
                )
                if privacy_on_po:
                    return [f"📎 请点击下方卡片确认是否发送文件（请求编号：`{p_val}`，🔒 隐私模式已隐藏路径与文件名）"]
                return [f"📎 请点击下方卡片确认是否发送文件：{pf_o.get('name', p_val)}"]
            if p_kind == "retry" and p_val:
                uid_po = (sender_userid or "").strip()
                eff_bid_po = self._effective_owner_bot_id(bot_id, cfg, chat_key=chat_key)
                with self._state_lock:
                    self._prune_expired_manual_retries_unlocked()
                    pmr_o = self._pending_manual_retry_by_id.get(p_val)
                if (
                    not isinstance(pmr_o, dict)
                    or str(pmr_o.get("chat_key") or "").strip() != chat_key
                    or str(pmr_o.get("bot_id") or "").strip() != eff_bid_po
                ):
                    return ["ℹ️ 该重试请求已过期或已处理。"]
                pmr_owner = str(pmr_o.get("owner_userid") or "").strip()
                if uid_po and pmr_owner and pmr_owner.lower() != uid_po.lower():
                    return ["⚠️ 该重试请求由其他成员发起，仅发起人可操作。"]
                rc_retry = build_manual_retry_card(
                    "待人工确认重试",
                    str(pmr_o.get("prompt") or "")[:100],
                    req_id=p_val,
                    privacy_mode=privacy_on_po,
                )
                self._bind_manual_retry_card_task_id(p_val, str(rc_retry.get("task_id") or ""))
                self._set_reply_card(chat_key, rc_retry)
                if privacy_on_po:
                    return [f"🔁 请点击下方卡片选择「重试桌面」或「改用 CLI」处理任务（请求编号：`{p_val}`，隐私模式已隐藏详情）。"]
                return [f"🔁 请点击下方卡片选择「重试桌面」或「改用 CLI」处理任务：{str(pmr_o.get('title') or p_val)[:40]}"]
            return ["ℹ️ 该待办事项已失效或不支持直接打开，请发「待我处理」刷新列表。"]

        # UX 2: Mark / Unmark conversation as background task
        m_bg = _MARK_BG_CMD_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_bg:
            bg_hash = (m_bg.group(1) or "").strip()
            bg_slot = (m_bg.group(2) or "").strip()
            bg_target_cid = active_cid
            bg_target_pid = active_proj_id
            bg_target_pname = active_proj_name
            bg_target_ws = active_cwd
            bg_target_title = ""
            if bg_hash:
                chosen_bg = self._resolve_conv_by_prefix(bg_hash)
                if not chosen_bg:
                    return [f"❌ 未找到会话 #{bg_hash}，无法转入后台。"]
                bg_target_cid = str(chosen_bg.get("id") or "").strip()
                bg_target_pid = str(chosen_bg.get("project_id") or "").strip()
                bg_target_pname = str(chosen_bg.get("project_name") or "").strip()
                bg_target_ws = str(chosen_bg.get("workspace_path") or "").strip()
                bg_target_title = str(chosen_bg.get("title") or "").strip()
            elif bg_slot:
                chosen_bg = self._resolve_conv_for_list_or_slot(
                    int(bg_slot),
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_proj=bound_proj,
                )
                if not chosen_bg:
                    return [f"还没有编号 [{bg_slot}] 的对话，发「进行中」或「列表」看看现有编号吧。"]
                bg_target_cid = str(chosen_bg.get("id") or "").strip()
                bg_target_pid = str(chosen_bg.get("project_id") or "").strip()
                bg_target_pname = str(chosen_bg.get("project_name") or "").strip()
                bg_target_ws = str(chosen_bg.get("workspace_path") or "").strip()
                bg_target_title = str(chosen_bg.get("title") or "").strip()
            if not bg_target_cid:
                return ["⚠️ 当前尚未选中具体对话，请先切换对话或发「后台运行 #短ID」。"]
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=bg_target_pid,
                workspace_path=bg_target_ws,
                project_name=bg_target_pname,
                conv_id=bg_target_cid,
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{bg_target_cid[:8]}")]
            p_nm_bg, c_tt_bg, _ = self._resolve_target_meta(
                bg_target_cid,
                bg_target_ws,
                use_global_slot=False,
                bound_proj=bound_proj,
            )
            fsk_bg = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
            bg_ent = mark_conv_background(
                bg_target_cid,
                scope_key=fsk_bg,
                bot_id=bot_id,
                chat_key=chat_key,
                owner_userid=sender_userid,
                project_id=bg_target_pid or str((bound_proj or {}).get("project_id") or ""),
                project_name=bg_target_pname or p_nm_bg,
                title=bg_target_title or c_tt_bg,
            )
            bnum = int((bg_ent or {}).get("bg_num") or 1)
            fg_rem_bg = self._format_foreground_reminder(
                scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                privacy_mode=bool(cfg.get("privacy_mode", False)),
            )
            return [
                f"🌙 已将对话 `#{bg_target_cid[:8]}` 转入后台运行（编号 `#B{bnum}`）：\n"
                "• 后台期间推送将降为极简模式，且完成通知不会打断你的当前前台目标。\n"
                f"{fg_rem_bg}\n"
                "💡 发「后台任务」随时查看列表，发「取消后台」恢复正常通知。"
            ]

        m_unbg = _UNMARK_BG_CMD_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_unbg:
            fg_hash = (m_unbg.group(1) or "").strip()
            fg_slot = (m_unbg.group(2) or "").strip()
            fg_target_cid = active_cid
            if fg_hash:
                chosen_fg = self._resolve_conv_by_prefix(fg_hash)
                fg_target_cid = str((chosen_fg or {}).get("id") or fg_hash).strip()
            elif fg_slot:
                chosen_fg = self._resolve_conv_for_list_or_slot(
                    int(fg_slot),
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_proj=bound_proj,
                )
                if not chosen_fg:
                    return [f"还没有编号 [{fg_slot}] 的对话，发「后台任务」查看现有后台列表吧。"]
                fg_target_cid = str(chosen_fg.get("id") or "").strip()
            if not fg_target_cid:
                return ["⚠️ 请指定要取消后台的对话（例如「取消后台 #短ID」）。"]
            fsk_fg = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
            removed_bg = unmark_conv_background(fg_target_cid, scope_key=fsk_fg, bot_id=bot_id)
            if not removed_bg:
                removed_bg = unmark_conv_background(fg_target_cid, bot_id=bot_id)
            if removed_bg:
                return [f"☀️ 已将对话 `#{fg_target_cid[:8]}` 移出后台，恢复正常推送通知。"]
            return [f"ℹ️ 对话 `#{fg_target_cid[:8]}` 当前不在后台任务列表中。"]

        # Pending external-file & group-file confirmation commands (strict per-request ID + owner_userid + identity binding!)
        m_fconf_yes = re.match(r"^(?:/fconfirm_yes|确认发送|确认发文件|确认传文件)(?:\s+(fc_[0-9a-fA-F]{6,20}))?$", text.strip(_STRIP_PUNCT_CHARS), re.IGNORECASE)
        if m_fconf_yes:
            req_id_arg = str(m_fconf_yes.group(1) or "").strip()
            uid_fc = (sender_userid or "").strip()
            now_fc = time.time()
            pending_f: dict[str, Any] | None = None
            multi_pending: list[dict[str, Any]] = []
            owner_denied_fc = False
            with self._state_lock:
                self._prune_expired_file_confirms_unlocked(now_fc)
                if req_id_arg:
                    cand = self._pending_file_confirm_by_id.get(req_id_arg)
                    if isinstance(cand, dict) and str(cand.get("chat_key") or "").strip() == chat_key:
                        c_owner = str(cand.get("owner_userid") or "").strip()
                        if uid_fc and c_owner and c_owner.lower() != uid_fc.lower():
                            owner_denied_fc = True
                        else:
                            pending_f = self._pending_file_confirm_by_id.pop(req_id_arg, None)
                            for k_fc_clean in (ukey, chat_key):
                                cur_latest = self._pending_file_confirm.get(k_fc_clean)
                                if isinstance(cur_latest, dict) and cur_latest.get("req_id") == req_id_arg:
                                    self._pending_file_confirm.pop(k_fc_clean, None)
                else:
                    act_list = self._active_file_confirms_for_chat_unlocked(chat_key, now_fc)
                    own_list = [
                        pf_x
                        for pf_x in act_list
                        if (not uid_fc) or (not str(pf_x.get("owner_userid") or "").strip()) or str(pf_x.get("owner_userid") or "").strip().lower() == uid_fc.lower()
                    ]
                    if not own_list and act_list:
                        owner_denied_fc = True
                    elif len(own_list) == 1:
                        only_rid = str(own_list[0].get("req_id") or "")
                        pending_f = self._pending_file_confirm_by_id.pop(only_rid, None)
                        for k_fc_clean in (ukey, chat_key):
                            cur_latest = self._pending_file_confirm.get(k_fc_clean)
                            if isinstance(cur_latest, dict) and cur_latest.get("req_id") == only_rid:
                                self._pending_file_confirm.pop(k_fc_clean, None)
                    elif len(own_list) > 1:
                        multi_pending = list(own_list)
                    else:
                        leg_fc = self._pending_file_confirm.get(ukey)
                        leg_key = ukey
                        if leg_fc is None and ukey == chat_key:
                            leg_fc = self._pending_file_confirm.get(chat_key)
                            leg_key = chat_key
                        if isinstance(leg_fc, dict):
                            leg_owner = str(leg_fc.get("owner_userid") or "").strip()
                            if uid_fc and leg_owner and leg_owner.lower() != uid_fc.lower():
                                owner_denied_fc = True
                            else:
                                pending_f = self._pending_file_confirm.pop(leg_key, None)
            if owner_denied_fc:
                return ["⚠️ 该附件发送确认由其他成员发起，仅发起人可操作。"]
            if multi_pending:
                lines_mc = ["⚠️ 当前有多个待确认的附件请求，请点击对应文件的确认卡片，或回复带编号的确认指令："]
                for it_mc in multi_pending:
                    if bool(cfg.get("privacy_mode", False)):
                        lines_mc.append(f"• `{it_mc['req_id']}` · 待确认附件")
                    else:
                        lines_mc.append(f"• `{it_mc['req_id']}` · {it_mc['name']} ({it_mc['path']})")
                lines_mc.append(f"\n👉 例如回复：`确认发送 {multi_pending[0]['req_id']}`")
                return ["\n".join(lines_mc)]
            if not pending_f:
                return ["ℹ️ 该附件发送确认已过期或已处理，不会重复发送。"]
            if now_fc - float(pending_f.get("created_at") or 0) > 600:
                return ["⚠️ 该附件发送确认已超时（超过 10 分钟），请重新发送「发文件 ...」确认路径。"]
            file_ident_fc = pending_f.get("file_identity")
            if isinstance(file_ident_fc, dict) and file_ident_fc.get("path"):
                ok_id_fc, _why_fc = _verify_snapshot_file_identity(file_ident_fc)
                if not ok_id_fc:
                    return ["⚠️ 原文件已变更或不存在，已取消发送，请先回复「文件」刷新后再选。"]
            if not send_file_cb:
                return ["❌ 当前通道不支持直接传文件。"]
            return self._send_validated_file(
                fpath=str(pending_f.get("path") or pending_f.get("fpath") or ""),
                fname=str(pending_f.get("name") or pending_f.get("fname") or ""),
                fsize=str(pending_f.get("size_text") or pending_f.get("fsize") or ""),
                conv_id=str(pending_f.get("conv_id") or ""),
                cwd=str(pending_f.get("cwd") or ""),
                project_id=str(pending_f.get("project_id") or ""),
                chat_key=chat_key,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                confirmed=True,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                sender_userid=sender_userid,
                chattype=str(chattype or pending_f.get("chattype") or ""),
            )

        m_fconf_no = re.match(r"^(?:/fconfirm_no|取消发送|取消发文件|取消传文件)(?:\s+(fc_[0-9a-fA-F]{6,20}))?$", text.strip(_STRIP_PUNCT_CHARS), re.IGNORECASE)
        if m_fconf_no:
            req_id_arg = str(m_fconf_no.group(1) or "").strip()
            uid_fc = (sender_userid or "").strip()
            with self._state_lock:
                self._prune_expired_file_confirms_unlocked()
                if req_id_arg:
                    cand = self._pending_file_confirm_by_id.get(req_id_arg)
                    if isinstance(cand, dict) and str(cand.get("chat_key") or "").strip() == chat_key:
                        c_owner = str(cand.get("owner_userid") or "").strip()
                        if uid_fc and c_owner and c_owner.lower() != uid_fc.lower():
                            return ["⚠️ 该附件发送确认由其他成员发起，仅发起人可操作。"]
                        self._pending_file_confirm_by_id.pop(req_id_arg, None)
                        for k_fc_clean in (ukey, chat_key):
                            cur_latest = self._pending_file_confirm.get(k_fc_clean)
                            if isinstance(cur_latest, dict) and cur_latest.get("req_id") == req_id_arg:
                                self._pending_file_confirm.pop(k_fc_clean, None)
                        if bool(cfg.get("privacy_mode", False)):
                            return ["✅ 已取消该附件的发送请求。"]
                        return [f"✅ 已取消附件「{cand.get('name', req_id_arg)}」的发送请求。"]
                    return ["ℹ️ 该附件发送确认已过期或已处理。"]
                act_list = self._active_file_confirms_for_chat_unlocked(chat_key)
                own_list = [
                    pf_x
                    for pf_x in act_list
                    if (not uid_fc) or (not str(pf_x.get("owner_userid") or "").strip()) or str(pf_x.get("owner_userid") or "").strip().lower() == uid_fc.lower()
                ]
                if not own_list and act_list:
                    return ["⚠️ 该附件发送确认由其他成员发起，仅发起人可操作。"]
                removed_cnt = 0
                for pf_x in own_list:
                    self._pending_file_confirm_by_id.pop(str(pf_x.get("req_id") or ""), None)
                    removed_cnt += 1
                for k_fc_clean in (ukey, chat_key):
                    cur_latest = self._pending_file_confirm.get(k_fc_clean)
                    if isinstance(cur_latest, dict):
                        l_owner = str(cur_latest.get("owner_userid") or "").strip()
                        if (not uid_fc) or (not l_owner) or l_owner.lower() == uid_fc.lower():
                            self._pending_file_confirm.pop(k_fc_clean, None)
                            if removed_cnt == 0:
                                removed_cnt = 1
            return [f"✅ 已取消 {removed_cnt} 项待确认附件发送。" if removed_cnt else "当前没有待确认发送的附件。"]

        # Immutable file card snapshot send (`/card_file_send <card_task_id> <idx>`)
        if low == "/card_file_send" or low.startswith("/card_file_send "):
            if not send_file_cb:
                return ["❌ 当前通道暂不支持直接传文件，请通过企业微信长连接发送「发文件 xxx」。"]
            raw_cfs = text[len("/card_file_send"):].strip()
            cfs_parts = raw_cfs.split()
            cfs_tid = cfs_parts[0].strip() if len(cfs_parts) >= 1 else ""
            cfs_idx = cfs_parts[1].strip() if len(cfs_parts) >= 2 else ""

            def _stale_card_file_reply(conv_hint: str = "") -> list[str]:
                sid_hint = str(conv_hint or active_cid or "").strip()
                if _cards_enabled(cfg):
                    self._set_reply_card(chat_key, _build_stale_file_retry_card(sid_hint))
                return ["⚠️ 文件列表已更新或文件已变动，未发送文件。请点击下方按钮重新选择，或回复「文件」。"]

            if not (cfs_tid and cfs_idx and cfs_idx.isdigit()):
                return _stale_card_file_reply(active_cid)
            snap_state, snap_rec = load_file_card_snapshot(
                cfs_tid,
                chat_key=chat_key,
                sender_userid=sender_userid,
                max_age_sec=FILE_LIST_TTL_SEC,
            )
            if snap_state == "owner_mismatch":
                return ["⚠️ 该文件列表由其他成员打开，请自己发送「文件」查看。"]
            if snap_state != "ok" or not isinstance(snap_rec, dict):
                return _stale_card_file_reply(active_cid)
            snap_cid = str(snap_rec.get("conv_id") or "").strip()
            if quoted_target and active_cid and snap_cid and snap_cid[:8].lower() != active_cid[:8].lower():
                return _stale_card_file_reply(active_cid)
            snap_items = snap_rec.get("items_by_idx")
            if not isinstance(snap_items, dict):
                snap_items = snap_rec.get("items") if isinstance(snap_rec.get("items"), dict) else {}
            entry_cfs = snap_items.get(cfs_idx)
            if not isinstance(entry_cfs, dict):
                return _stale_card_file_reply(snap_cid or active_cid)
            ok_ident, _ident_reason = _verify_snapshot_file_identity(entry_cfs)
            if not ok_ident:
                return _stale_card_file_reply(snap_cid or active_cid)
            eff_cfs_cid = snap_cid or active_cid
            eff_cfs_cwd = str(snap_rec.get("cwd") or active_cwd).strip()
            eff_cfs_pid = str(snap_rec.get("project_id") or active_proj_id).strip()
            return self._send_validated_file(
                fpath=str(entry_cfs.get("path") or ""),
                fname=str(entry_cfs.get("name") or Path(str(entry_cfs.get("path") or "")).name),
                fsize=str(entry_cfs.get("size_text") or ""),
                conv_id=eff_cfs_cid,
                cwd=eff_cfs_cwd,
                project_id=eff_cfs_pid,
                chat_key=chat_key,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                confirmed=False,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                source_card_task_id=cfs_tid,
                source_snapshot=snap_rec,
                sender_userid=sender_userid,
                chattype=chattype,
                file_identity=entry_cfs,
            )

        # Bug 1: Strictly snapshot-bound single-artifact direct send (`/send_newfile <card_task_id>` or `#sid /send_newfile <tid>`)
        if low == "/send_newfile" or low.startswith("/send_newfile "):
            eff_conv_id = active_cid

            def _stale_newfile_reply(conv_hint: str = "", msg_override: str = "") -> list[str]:
                sid_hint = str(conv_hint or eff_conv_id or "").strip()
                if _cards_enabled(cfg):
                    self._set_reply_card(chat_key, _build_stale_file_retry_card(sid_hint))
                return [
                    msg_override
                    or "⚠️ 该快捷发送按钮已失效或过期，未发送任何文件。请点击下方按钮重新选择，或回复「文件」。"
                ]

            raw_nf_args = text[len("/send_newfile"):].strip().split()
            snap_tid = raw_nf_args[0].strip() if raw_nf_args else ""
            if not snap_tid:
                return _stale_newfile_reply(eff_conv_id)

            snap_state, snap_rec = load_file_card_snapshot(
                snap_tid,
                chat_key=chat_key,
                conv_id=eff_conv_id,
                bot_id=bot_id,
                kind="send_newfile",
                sender_userid=sender_userid,
                max_age_sec=FILE_LIST_TTL_SEC,
            )
            if snap_state == "owner_mismatch":
                return ["⚠️ 该文件列表由其他成员打开，请自己发送「文件」查看。"]
            if snap_state != "ok" or not isinstance(snap_rec, dict):
                return _stale_newfile_reply(eff_conv_id)

            snap_items = snap_rec.get("items_by_idx")
            if not isinstance(snap_items, dict):
                snap_items = snap_rec.get("items") if isinstance(snap_rec.get("items"), dict) else {}
            entry_nf = snap_items.get("1")
            if not isinstance(entry_nf, dict):
                return _stale_newfile_reply(eff_conv_id)

            snap_cid = str(snap_rec.get("conv_id") or eff_conv_id).strip()
            snap_cwd = str(snap_rec.get("cwd") or active_cwd).strip()
            snap_pid = str(snap_rec.get("project_id") or active_proj_id).strip()

            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=snap_pid,
                workspace_path=snap_cwd,
                conv_id=snap_cid,
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{snap_cid[:8]}")]

            fpath_nf = str(entry_nf.get("path") or "").strip()
            fname_nf = str(entry_nf.get("name") or (Path(fpath_nf).name if fpath_nf else "文件"))
            fsize_nf = str(entry_nf.get("size_text") or "")

            if not fpath_nf or has_unsafe_windows_path_syntax(fpath_nf) is not None:
                return _stale_newfile_reply(
                    snap_cid,
                    "⚠️ 该快捷发送按钮对应的文件路径无效，未发送任何文件。请点击下方按钮重新选择，或回复「文件」。",
                )

            sens_nf = is_sensitive_file(Path(fpath_nf))
            if sens_nf:
                return _stale_newfile_reply(
                    snap_cid,
                    f"🛡️ 安全拦截：出于凭证保护策略，禁止通过聊天软件直接发送敏感文件（{sens_nf}），未发送任何文件。",
                )

            extra_dirs = self._collect_extra_dirs(snap_cid, snap_cwd, project_id=snap_pid)
            if bound_proj is not None:
                bp_ws = str(bound_proj.get("workspace_path") or "").strip()
                if bp_ws and bp_ws not in extra_dirs:
                    extra_dirs.insert(0, bp_ws)
            ok_nf, scope_nf = is_path_allowed_for_conversation(
                fpath_nf,
                conv_id=snap_cid,
                workspace_path=snap_cwd,
                extra_dirs=extra_dirs,
                allow_outside_workspace=False,
            )
            if not (ok_nf and scope_nf == "inside"):
                if scope_nf.startswith("sensitive:"):
                    reason_nf = scope_nf.split(":", 1)[1]
                    return _stale_newfile_reply(
                        snap_cid,
                        f"🛡️ 安全拦截：出于凭证保护策略，禁止通过聊天软件直接发送敏感文件（{reason_nf}），未发送任何文件。",
                    )
                return _stale_newfile_reply(
                    snap_cid,
                    "🛡️ 安全策略拦截：该文件已超出当前会话允许的目录范围，未发送任何文件。请点击下方按钮重新选择，或回复「文件」。",
                )

            ok_ident_nf, ident_reason_nf = _verify_snapshot_file_identity(entry_nf)
            if not ok_ident_nf:
                reason_map_nf = {
                    "missing_file": "已被删除或移动",
                    "not_regular_file": "已不是常规文件",
                    "size_changed": "大小已变化",
                    "mtime_changed": "已被修改",
                    "ino_changed": "已被替换",
                    "dev_changed": "已被替换",
                    "sha256_changed": "内容已发生变化",
                }
                why_nf = reason_map_nf.get(ident_reason_nf, "已变动")
                return _stale_newfile_reply(
                    snap_cid,
                    f"⚠️ 原文件「{fname_nf}」{why_nf}，未发送任何文件。请点击下方按钮重新选择，或回复「文件」。",
                )

            if not send_file_cb:
                return ["❌ 当前通道暂不支持直接传文件，请通过企业微信长连接发送「发文件 xxx」。"]
            return self._send_validated_file(
                fpath=fpath_nf,
                fname=fname_nf,
                fsize=fsize_nf,
                conv_id=snap_cid,
                cwd=snap_cwd,
                project_id=snap_pid,
                chat_key=chat_key,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                confirmed=False,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                source_card_task_id=snap_tid,
                source_snapshot=snap_rec,
                sender_userid=sender_userid,
                chattype=chattype,
                file_identity=entry_nf,
            )

        # Related-file picker multi-select vote submit (`/fpick_apply 1,2 [@card:<tid>]` or `#sid /fpick_apply ...`)
        if low == "/fpick_apply" or low.startswith("/fpick_apply "):
            raw_fp = text[len("/fpick_apply"):].strip()
            fp_tokens = [tok.strip() for tok in re.split(r"[\s,，;；]+", raw_fp) if tok.strip()]
            fp_indices: list[int] = []
            seen_fp: set[int] = set()
            fp_card_tid = ""
            for tok in fp_tokens:
                if tok.lower().startswith("@card:"):
                    cand_tid = tok[6:].strip()
                    if cand_tid and not fp_card_tid:
                        fp_card_tid = cand_tid
                    continue
                if not tok.isdigit():
                    continue
                iv = int(tok)
                if 1 <= iv <= 20 and iv not in seen_fp:
                    seen_fp.add(iv)
                    fp_indices.append(iv)
            if not fp_indices:
                return ["⚠️ 请先在多选卡片中勾选至少 1 个文件再点「确认已选」。"]
            return [
                self._apply_file_picker_vote(
                    fp_indices,
                    card_tid=fp_card_tid,
                    conv_id=active_cid,
                    cwd=active_cwd,
                    project_id=active_proj_id,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
            ]

        if low == "/fpick_vote":
            return [
                self._open_file_picker_vote(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
            ]

        if low == "/fsend_vote":
            return [
                self._open_file_picker_vote(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    direct_send=True,
                )
            ]

        if low == "/fsend_apply" or low.startswith("/fsend_apply "):
            raw_fs_app = text[len("/fsend_apply"):].strip()
            fs_tokens = [tok.strip() for tok in re.split(r"[\s,，;；]+", raw_fs_app) if tok.strip()]
            fs_indices: list[int] = []
            seen_fs: set[int] = set()
            fs_card_tid = ""
            for tok in fs_tokens:
                if tok.lower().startswith("@card:"):
                    cand_tid = tok[6:].strip()
                    if cand_tid and not fs_card_tid:
                        fs_card_tid = cand_tid
                    continue
                if not tok.isdigit():
                    continue
                iv = int(tok)
                if 1 <= iv <= 20 and iv not in seen_fs:
                    seen_fs.add(iv)
                    fs_indices.append(iv)
            if not fs_indices:
                return ["⚠️ 请先在多选卡片中勾选至少 1 个文件再点「📤发送选中」。"]
            return self._apply_file_send_vote(
                fs_indices,
                card_tid=fs_card_tid,
                conv_id=active_cid,
                cwd=active_cwd,
                project_id=active_proj_id,
                chat_key=chat_key,
                sender_userid=sender_userid,
                chattype=chattype,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )

        if low == "/fbr_send" or low.startswith("/fbr_send "):
            raw_fbr_s = text[len("/fbr_send"):].strip()
            fbr_s_parts = raw_fbr_s.split()
            if len(fbr_s_parts) < 3:
                return ["⚠️ 文件发送参数无效，请重新点「📤挑文件发我」。"]
            return self._handle_fbr_send_item(
                fbr_s_parts[0],
                fbr_s_parts[1],
                fbr_s_parts[2],
                conv_id=active_cid,
                cwd=active_cwd,
                project_id=active_proj_id,
                chat_key=chat_key,
                sender_userid=sender_userid,
                chattype=chattype,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )

        if low == "/fbr_resume_send":
            return [
                self._open_file_browser(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    source_mode="conv",
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    purpose="send",
                    resume_if_active=True,
                )
            ]

        if low == "/fsel_menu":
            return [
                self._open_file_selection_menu(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
            ]

        if low in ("/fsel_ctx", "/fsel_send", "/fsel_analyze", "/fsel_more", "/fsel_clear"):
            return self._handle_fsel_action(
                low[len("/fsel_"):],
                active_cid,
                active_cwd,
                active_proj_id,
                cfg=scoped_cfg,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                source_chatid=source_chatid,
                sender_userid=sender_userid,
                bot_id=bot_id,
                chat_key=chat_key,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                chattype=chattype,
                on_target_resolved=on_target_resolved,
            )

        # Plan 2: Multi-select file batch send callback (`/vfiles_send 1,3,5 [@card:<tid>]` or `#sid /vfiles_send ...`)
        if low == "/vfiles_send" or low.startswith("/vfiles_send "):
            raw_vfiles = text[len("/vfiles_send"):].strip()
            raw_tokens = [tok.strip() for tok in re.split(r"[\s,，;；]+", raw_vfiles) if tok.strip()]
            parsed_indices: list[int] = []
            seen_idx: set[int] = set()
            vfiles_card_tid = ""
            for tok in raw_tokens:
                if tok.lower().startswith("@card:"):
                    cand_tid = tok[6:].strip()
                    if cand_tid and not vfiles_card_tid:
                        vfiles_card_tid = cand_tid
                    continue
                if not tok.isdigit():
                    continue
                idx_val = int(tok)
                if 1 <= idx_val <= 20 and idx_val not in seen_idx:
                    seen_idx.add(idx_val)
                    parsed_indices.append(idx_val)
            if not parsed_indices:
                return ["⚠️ 请先在多选卡片中勾选至少 1 个有效文件编号，或直接发「发文件 1」。"]
            truncated_count = max(0, len(parsed_indices) - 5)
            batch_indices = parsed_indices[:5]

            if vfiles_card_tid:
                if not send_file_cb:
                    return ["❌ 当前通道暂不支持直接传文件，请通过企业微信长连接发送「发文件 xxx」。"]
                v_state, v_snap = load_file_card_snapshot(
                    vfiles_card_tid,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    max_age_sec=FILE_LIST_TTL_SEC,
                )
                if v_state == "owner_mismatch":
                    return ["⚠️ 该文件列表由其他成员打开，请自己发送「文件」查看。"]
                if v_state != "ok" or not isinstance(v_snap, dict):
                    return ["⚠️ 多选文件列表已更新或过期，未发送文件。请重新回复「多选文件」获取最新列表。"]
                v_snap_cid = str(v_snap.get("conv_id") or "").strip()
                if quoted_target and active_cid and v_snap_cid and v_snap_cid[:8].lower() != active_cid[:8].lower():
                    return ["⚠️ 多选文件列表已更新或过期，未发送文件。请重新回复「多选文件」获取最新列表。"]
                v_items = v_snap.get("items_by_idx")
                if not isinstance(v_items, dict):
                    v_items = v_snap.get("items") if isinstance(v_snap.get("items"), dict) else {}
                eff_v_cid = v_snap_cid or active_cid
                eff_v_cwd = str(v_snap.get("cwd") or active_cwd).strip()
                eff_v_pid = str(v_snap.get("project_id") or active_proj_id).strip()

                if len(batch_indices) == 1:
                    only_idx = batch_indices[0]
                    only_ent = v_items.get(str(only_idx))
                    if not isinstance(only_ent, dict) or not _verify_snapshot_file_identity(only_ent)[0]:
                        return ["⚠️ 多选文件列表已更新或文件已变动，未发送文件。请重新回复「多选文件」获取最新列表。"]
                    return self._send_validated_file(
                        fpath=str(only_ent.get("path") or ""),
                        fname=str(only_ent.get("name") or Path(str(only_ent.get("path") or "")).name),
                        fsize=str(only_ent.get("size_text") or ""),
                        conv_id=eff_v_cid,
                        cwd=eff_v_cwd,
                        project_id=eff_v_pid,
                        chat_key=chat_key,
                        send_file_cb=send_file_cb,
                        send_ack=send_ack,
                        confirmed=False,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        source_card_task_id=vfiles_card_tid,
                        source_snapshot=v_snap,
                        sender_userid=sender_userid,
                        chattype=chattype,
                        file_identity=only_ent,
                    )

                batch_results_snap: list[tuple[int, str]] = []
                confirm_cards_snap: list[tuple[str, dict[str, Any] | None]] = []
                for idx_val in batch_indices:
                    self._set_reply_card(chat_key, None)
                    ent_i = v_items.get(str(idx_val))
                    if not isinstance(ent_i, dict) or not _verify_snapshot_file_identity(ent_i)[0]:
                        batch_results_snap.append((idx_val, "⚠️ 文件已变动或不在快照列表中，未发送。"))
                        continue
                    res_one = self._send_validated_file(
                        fpath=str(ent_i.get("path") or ""),
                        fname=str(ent_i.get("name") or Path(str(ent_i.get("path") or "")).name),
                        fsize=str(ent_i.get("size_text") or ""),
                        conv_id=eff_v_cid,
                        cwd=eff_v_cwd,
                        project_id=eff_v_pid,
                        chat_key=chat_key,
                        send_file_cb=send_file_cb,
                        send_ack=send_ack,
                        confirmed=False,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        source_card_task_id=vfiles_card_tid,
                        source_snapshot=v_snap,
                        sender_userid=sender_userid,
                        chattype=chattype,
                        file_identity=ent_i,
                    )
                    joined_one = "\n".join(str(x) for x in res_one)
                    batch_results_snap.append((idx_val, joined_one))
                    m_fc_id = re.search(r"\b(fc_[0-9a-fA-F]{6,20})\b", joined_one)
                    if m_fc_id and ("附件发送确认" in joined_one or "即将发到" in joined_one):
                        with self._state_lock:
                            fc_card = self._reply_card_by_chat.get(self._base_chat_key(chat_key))
                        confirm_cards_snap.append((m_fc_id.group(1), fc_card if isinstance(fc_card, dict) else None))
                summary_lines_s = [f"📦 批量回传结果（共处理 {len(batch_results_snap)} 个文件）："]
                for idx_val, msg_txt in batch_results_snap:
                    summary_lines_s.append(f"\n• 文件 [{idx_val}]：{msg_txt}")
                if truncated_count > 0:
                    summary_lines_s.append(
                        f"\nℹ️ 单次最多批量回传 5 个文件，其余 {truncated_count} 个未发送，可再次勾选。"
                    )
                if len(confirm_cards_snap) == 1 and isinstance(confirm_cards_snap[0][1], dict):
                    self._set_reply_card(chat_key, confirm_cards_snap[0][1])
                elif len(confirm_cards_snap) >= 2:
                    self._set_reply_card(chat_key, None)
                    fc_cmds = "、".join(f"确认发送 {fid}" for fid, _ in confirm_cards_snap)
                    summary_lines_s.append(
                        f"\n⚠️ 本批次有 {len(confirm_cards_snap)} 个文件需逐一确认，请分别回复：{fc_cmds}（或回复「取消发送」全部取消）。"
                    )
                else:
                    self._set_reply_card(chat_key, None)
                return ["\n".join(summary_lines_s)]

            allow_vctx = not bool(quoted_target)
            if len(batch_indices) == 1:
                return self._handle_send_file_request(
                    str(batch_indices[0]),
                    active_cid,
                    active_cwd,
                    send_file_cb,
                    send_ack,
                    chat_key=chat_key,
                    project_id=active_proj_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    allow_viewed_file_ctx=allow_vctx,
                    sender_userid=sender_userid,
                    chattype=chattype,
                )
            batch_results: list[tuple[int, str]] = []
            confirm_cards: list[tuple[str, dict[str, Any] | None]] = []
            for idx_val in batch_indices:
                self._set_reply_card(chat_key, None)
                res_one = self._handle_send_file_request(
                    str(idx_val),
                    active_cid,
                    active_cwd,
                    send_file_cb,
                    send_ack,
                    chat_key=chat_key,
                    project_id=active_proj_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    allow_viewed_file_ctx=allow_vctx,
                    sender_userid=sender_userid,
                    chattype=chattype,
                )
                first_msg = str(res_one[0]) if res_one else ""
                if (
                    first_msg.startswith("❌ 当前通道暂不支持直接传文件")
                    or first_msg.startswith("⚠️ 检测到")
                    or first_msg.startswith("⚠️ 文件列表已过期")
                    or first_msg.startswith("ℹ️ 当前对话尚未列出文件编号")
                ):
                    return res_one
                joined_one = "\n".join(str(x) for x in res_one)
                batch_results.append((idx_val, joined_one))
                m_fc_id = re.search(r"\b(fc_[0-9a-fA-F]{6,20})\b", joined_one)
                if m_fc_id and ("附件发送确认" in joined_one or "即将发到" in joined_one):
                    with self._state_lock:
                        fc_card = self._reply_card_by_chat.get(self._base_chat_key(chat_key))
                    confirm_cards.append((m_fc_id.group(1), fc_card if isinstance(fc_card, dict) else None))
            summary_lines = [f"📦 批量回传结果（共处理 {len(batch_results)} 个文件）："]
            for idx_val, msg_txt in batch_results:
                summary_lines.append(f"\n• 文件 [{idx_val}]：{msg_txt}")
            if truncated_count > 0:
                summary_lines.append(
                    f"\nℹ️ 单次最多批量回传 5 个文件，其余 {truncated_count} 个未发送，可再次勾选。"
                )
            if len(confirm_cards) == 1 and isinstance(confirm_cards[0][1], dict):
                self._set_reply_card(chat_key, confirm_cards[0][1])
            elif len(confirm_cards) >= 2:
                self._set_reply_card(chat_key, None)
                fc_cmds = "、".join(f"确认发送 {fid}" for fid, _ in confirm_cards)
                summary_lines.append(
                    f"\n⚠️ 本批次有 {len(confirm_cards)} 个项目外文件需逐一确认，请分别回复：{fc_cmds}（或回复「取消发送」全部取消）。"
                )
            else:
                self._set_reply_card(chat_key, None)
            return ["\n".join(summary_lines)]

        # Plan 2: One-step task form apply callback (`/mtask_apply <json>`)
        if low == "/mtask_apply" or low.startswith("/mtask_apply "):
            raw_json = text[len("/mtask_apply"):].strip()
            try:
                form_payload = json.loads(raw_json) if raw_json else None
            except (ValueError, TypeError):
                return ["❌ 任务表单参数格式无效，请重新发「任务表单」配置。"]
            if not isinstance(form_payload, dict):
                return ["❌ 任务表单参数格式无效，请重新发「任务表单」配置。"]

            form_tid = str(form_payload.get("card_task_id") or "").strip()
            form_scope = str(form_payload.get("scope") or "").strip().lower()

            raw_proj_id = form_payload.get("project_id")
            if raw_proj_id is not None and not isinstance(raw_proj_id, str):
                return ["❌ 任务表单中的项目参数无效。"]
            form_project_id = str(raw_proj_id or "").strip()

            raw_model_obj = form_payload.get("model")
            if raw_model_obj is not None and not isinstance(raw_model_obj, str):
                return ["❌ 任务表单中的模型参数无效。"]
            form_model = str(raw_model_obj or "").strip()

            raw_mode_obj = form_payload.get("mode")
            if raw_mode_obj is not None and not isinstance(raw_mode_obj, str):
                return ["❌ 任务表单中的执行模式参数无效。"]
            form_mode = str(raw_mode_obj or "").strip().lower()

            cfg_updates: dict[str, Any] = {}
            applied_notes: list[str] = []
            if form_model:
                if not is_valid_remote_model_id(form_model):
                    return [f"❌ 无效的模型标识「{form_model[:40]}」，未应用配置。"]
                norm_model = normalize_remote_model(form_model)
                cfg_updates["remote_model"] = norm_model
                applied_notes.append(f"模型：{format_model_display(norm_model, short=True)}")
            if form_mode:
                if form_mode not in ("auto", "accept-edits", "plan"):
                    return [f"❌ 无效的执行模式「{form_mode[:24]}」（仅支持 auto、accept-edits、plan）。"]
                cfg_updates["remote_mode_agy"] = form_mode
                applied_notes.append(f"模式：{form_mode}")

            # Enforce bound-project isolation BEFORE validating/consuming session or persisting any config mutations!
            if bound_bot and bound_proj and form_project_id:
                if not self._is_in_bound_project(bound_proj, project_id=form_project_id):
                    return [self._cross_project_block_reply(bound_bot, bound_proj, form_project_id)]

            # Validate task form session binding atomically BEFORE any config mutation or prompt popping!
            now_tf = time.time()
            stashed_prompt = ""
            stale_msg = ""
            uid_tf = (sender_userid or "").strip()
            with self._state_lock:
                sess_tf = self._task_form_sessions.get(form_tid) if form_tid else None
                if isinstance(sess_tf, dict):
                    s_ck = str(sess_tf.get("chat_key") or "").strip()
                    s_uid = str(sess_tf.get("sender_userid") or "").strip()
                    if s_ck and s_ck != chat_key:
                        stale_msg = "⚠️ 已有更新的任务表单或该表单已失效，未提交任务，也未修改全局配置。"
                    elif uid_tf and s_uid and s_uid.lower() != uid_tf.lower():
                        stale_msg = "⚠️ 仅表单发起人可提交该任务表单，未提交任务，也未修改全局配置。"
                    elif (
                        sess_tf.get("superseded")
                        or sess_tf.get("consumed")
                        or (now_tf - float(sess_tf.get("created_at") or 0.0)) > TASK_FORM_TTL_SEC
                    ):
                        stale_msg = "⚠️ 已有更新的任务表单或该表单已失效，未提交任务，也未修改全局配置。"
                    else:
                        sess_tf["consumed"] = True
                        stashed_prompt = str(sess_tf.get("prompt") or "").strip()
                        cur_ptf = self._pending_task_form_prompt.get(ukey)
                        if isinstance(cur_ptf, dict) and str(cur_ptf.get("card_task_id") or "").strip() == form_tid:
                            self._pending_task_form_prompt.pop(ukey, None)
                else:
                    cur_ptf = self._pending_task_form_prompt.get(ukey)
                    if isinstance(cur_ptf, dict) and (now_tf - float(cur_ptf.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC:
                        ptf_tid = str(cur_ptf.get("card_task_id") or "").strip()
                        if ptf_tid and ptf_tid != form_tid:
                            stale_msg = "⚠️ 已有更新的任务表单或该表单已失效，未提交任务，也未修改全局配置。"
                    if not stale_msg:
                        is_grp_tf = bool(uid_tf and ukey != chat_key)
                        for s_tid, s_rec in self._task_form_sessions.items():
                            if not isinstance(s_rec, dict):
                                continue
                            if str(s_rec.get("chat_key") or "").strip() != chat_key:
                                continue
                            if is_grp_tf:
                                sr_u = str(s_rec.get("sender_userid") or "").strip()
                                if sr_u and sr_u.lower() != uid_tf.lower():
                                    continue
                            if (
                                not s_rec.get("superseded")
                                and not s_rec.get("consumed")
                                and (now_tf - float(s_rec.get("created_at") or 0.0)) <= TASK_FORM_TTL_SEC
                                and s_tid != form_tid
                            ):
                                stale_msg = "⚠️ 已有更新的任务表单或该表单已失效，未提交任务，也未修改全局配置。"
                                break
                    # Synthetic/legacy callback without prior session -> config-only apply (stashed_prompt = "")
            if stale_msg:
                return [stale_msg]

            cfg_note = " · ".join(applied_notes)
            engine_now = str(cfg.get("remote_exec_engine") or "desktop").strip().lower()
            desktop_mode_warn = (
                "\n⚠️ 注意：当前为桌面直连引擎，执行模式仅在 CLI 引擎下生效。"
                if (engine_now == "desktop" and bool(form_mode))
                else ""
            )

            # Decision 5A:
            # - When stashed_prompt is non-empty AND scope != "default": ephemeral per-task override ONLY (never mutate global config!)
            # - When stashed_prompt is empty OR scope == "default": persist global defaults via update_config_fields
            ephemeral_only = bool(stashed_prompt) and form_scope != "default"
            if cfg_updates and not ephemeral_only:
                update_config_fields(cfg_updates)

            def _build_dispatch_cfg() -> dict[str, Any]:
                fresh_base_tf = dict(load_config())
                if bound_bot:
                    eff_d = dict(
                        self._effective_cfg_with_selection(
                            fresh_base_tf,
                            self._load_scoped_selection(
                                fresh_base_tf,
                                bot_id,
                                bound_bot,
                                chat_key=chat_key,
                                sender_userid=sender_userid,
                            ),
                            bound_proj,
                        )
                    )
                else:
                    eff_d = fresh_base_tf
                if ephemeral_only and cfg_updates:
                    eff_d.update(cfg_updates)
                return eff_d

            def _attach_form_note(msgs: list[str]) -> list[str]:
                if not msgs:
                    return msgs
                scope_lbl = "（仅本次生效，未修改全局默认）" if ephemeral_only else "（已更新为全局默认）"
                extra_parts: list[str] = []
                if cfg_note:
                    extra_parts.append(f"⚙️ 本次任务参数：{cfg_note}{scope_lbl}")
                if desktop_mode_warn:
                    extra_parts.append(desktop_mode_warn.strip())
                if not extra_parts:
                    return msgs
                out = list(msgs)
                out[0] = "\n".join(extra_parts) + "\n" + str(out[0])
                return out

            if bound_bot and bound_proj:
                if stashed_prompt:
                    res_b = self._dispatch_new_project_task(
                        proj=bound_proj,
                        prompt=stashed_prompt,
                        cfg=_build_dispatch_cfg(),
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chat_key=chat_key,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id,
                        on_target_resolved=on_target_resolved,
                    )
                    return _attach_form_note(res_b)
                sel_msg = self._select_project_for_new_task(
                    bound_proj,
                    chat_key=chat_key,
                    bot_id=bot_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    sender_userid=sender_userid,
                )
                with self._state_lock:
                    cur_sel_card = self._reply_card_by_chat.get(self._base_chat_key(chat_key))
                if isinstance(cur_sel_card, dict) and cur_sel_card:
                    self._set_reply_card(chat_key, cur_sel_card, card_only=False)
                if cfg_note:
                    return [f"⚙️ 已更新配置（{cfg_note}，已更新为全局默认）{desktop_mode_warn}\n{sel_msg}"]
                return [sel_msg]

            if form_project_id:
                resolved_p = self._resolve_project_by_id(form_project_id, chat_key=ukey)
                if not resolved_p:
                    if cfg_note and not ephemeral_only:
                        return [f"⚙️ 已保存配置（{cfg_note}，已更新为全局默认）{desktop_mode_warn}，但未找到项目 `{form_project_id}`，请发「项目」重新选择。"]
                    return [f"❌ 未找到项目 `{form_project_id}`，请发「项目」重新查看列表。"]
                if stashed_prompt:
                    res_p = self._dispatch_new_project_task(
                        proj=resolved_p,
                        prompt=stashed_prompt,
                        cfg=_build_dispatch_cfg(),
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chat_key=chat_key,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id,
                        on_target_resolved=on_target_resolved,
                    )
                    return _attach_form_note(res_p)
                sel_msg = self._select_project_for_new_task(
                    resolved_p,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                )
                with self._state_lock:
                    cur_sel_card = self._reply_card_by_chat.get(self._base_chat_key(chat_key))
                if isinstance(cur_sel_card, dict) and cur_sel_card:
                    self._set_reply_card(chat_key, cur_sel_card, card_only=False)
                if cfg_note:
                    return [f"⚙️ 已更新配置（{cfg_note}，已更新为全局默认）{desktop_mode_warn}\n{sel_msg}"]
                return [sel_msg]

            if stashed_prompt:
                cur_pid_fb = str(cfg.get("remote_project_id") or "").strip()
                cur_cwd_fb = str(cfg.get("remote_cwd") or "").strip()
                cur_pname_fb = str(cfg.get("remote_project_name") or "").strip()
                if cur_pid_fb or cur_cwd_fb:
                    res_cur = self._dispatch_new_project_task(
                        proj={
                            "project_id": cur_pid_fb,
                            "project_name": cur_pname_fb,
                            "workspace_path": cur_cwd_fb,
                        },
                        prompt=stashed_prompt,
                        cfg=_build_dispatch_cfg(),
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chat_key=chat_key,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id,
                        on_target_resolved=on_target_resolved,
                    )
                    return _attach_form_note(res_cur)
                return [
                    self._start_project_task_picker(
                        chat_key=chat_key,
                        header="📌 请选择目标项目以提交暂存任务：",
                        pending_prompt=stashed_prompt,
                        sender_userid=sender_userid,
                    )
                ]

            fresh_cfg_tf = load_config()
            m_disp = format_model_display(str(fresh_cfg_tf.get("remote_model") or ""), short=True)
            mode_disp = str(fresh_cfg_tf.get("remote_mode_agy") or "auto")
            if cfg_note:
                return [f"✅ 已保存新任务配置：{cfg_note}（已更新为全局默认）{desktop_mode_warn}\n👉 直接发「提任务」或发送指令即可使用新配置。"]
            return [f"ℹ️ 当前配置未变更（模型：{m_disp} · 模式：{mode_disp}）。"]

        # Plan 8: Negative-feedback retry with stronger default model (`/fb_retry_strong {sid}` or `/fb_retry_strong {sid} {reason}`)
        if low == "/fb_retry_strong" or low.startswith("/fb_retry_strong "):
            m_fb_strong = re.match(
                r"^/fb_retry_strong\s+([0-9a-fA-F]{6,16})(?:\s+(.*))?$",
                text.strip(),
                re.DOTALL | re.IGNORECASE,
            )
            if not m_fb_strong:
                return ["❌ 重做参数无效，请点击原推送卡片上的反馈按钮。"]
            fb_sid = m_fb_strong.group(1)
            fb_reason = (m_fb_strong.group(2) or "").strip()[:300]
            chosen_fb = self._resolve_conv_by_prefix(fb_sid)
            if not chosen_fb:
                return ["❌ 未找到该原对话，无法重做。"]
            fb_cid = str(chosen_fb.get("id") or "").strip()
            fb_pid = str(chosen_fb.get("project_id") or "").strip()
            fb_ws = str(chosen_fb.get("workspace_path") or "").strip()
            fb_pname = str(chosen_fb.get("project_name") or "").strip()
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=fb_pid,
                workspace_path=fb_ws,
                project_name=fb_pname,
                conv_id=fb_cid,
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{fb_sid}")]
            prev_model = str(cfg.get("remote_model") or "").strip()
            # Single-shot in-memory stronger-model override ONLY — NEVER mutate persisted global config!
            fresh_base_fb = dict(load_config())
            strong_model = resolve_strong_model(fresh_base_fb) or STRONG_REMOTE_MODEL
            fresh_base_fb["remote_model"] = strong_model
            fresh_scoped_fb = (
                dict(
                    self._effective_cfg_with_selection(
                        fresh_base_fb,
                        self._load_scoped_selection(fresh_base_fb, bot_id, bound_bot),
                        bound_proj,
                    )
                )
                if bound_bot
                else fresh_base_fb
            )
            fresh_scoped_fb["remote_model"] = strong_model
            self._log(
                f"反馈重做 (/fb_retry_strong #{fb_sid})：本次单次覆盖模型为 {strong_model}"
                f"（全局配置 {prev_model or 'default'} 保持不变）"
            )
            if bound_bot and bound_proj:
                fb_pid = str(bound_proj.get("project_id") or fb_pid).strip()
                fb_pname = str(bound_proj.get("project_name") or fb_pname).strip()
                b_ws_fb = str(bound_proj.get("workspace_path") or "").strip()
                fb_cwd = fb_ws if (fb_ws and Path(fb_ws).is_dir()) else b_ws_fb
            else:
                fb_cwd = fb_ws if (fb_ws and Path(fb_ws).is_dir()) else ("" if fb_pid else fb_ws)
            if fb_reason:
                retry_strong_prompt = (
                    f"用户反馈上一轮结果存在以下问题：{fb_reason}。\n"
                    "请针对该问题深入审视并改进上一轮的方案与结果，"
                    "重点检查遗漏、边界条件与潜在错误。"
                )
            else:
                retry_strong_prompt = (
                    "请使用更深入严谨的分析重新审视并改进上一轮的方案与结果，"
                    "重点检查遗漏、边界条件与潜在错误。"
                )
            return self._dispatch_task_prompt(
                prompt=retry_strong_prompt,
                active_cid=fb_cid,
                active_cwd=fb_cwd,
                active_proj_id=fb_pid,
                active_proj_name=fb_pname,
                quoted_target=chosen_fb,
                source_conv_id=fb_cid,
                source_proj_id=fb_pid,
                source_proj_name=fb_pname,
                want_new_conv=False,
                cfg=fresh_scoped_fb,
                send_ack=send_ack,
                source_chatid=source_chatid,
                sender_userid=sender_userid,
                bot_id=bot_id,
                chat_key=chat_key,
                consume_staged_media=False,
                chattype=chattype,
                on_target_resolved=on_target_resolved,
            )

        # Plan 2: One-step Task Form (`任务表单` / `高级提任务` / `配置任务` / `/task_form`)
        if not quoted_target:
            m_tf = _TASK_FORM_CMD_RE.match(text)
            if m_tf:
                inline_prompt = (m_tf.group(1) or "").strip() or carried_task_form_prompt
                with self._state_lock:
                    self._pending_route_confirm.pop(ukey, None)
                    self._pending_task_form_prompt.pop(ukey, None)
                cur_model = str(cfg.get("remote_model") or "")
                cur_mode = str(cfg.get("remote_mode_agy") or "auto")
                model_disp = format_model_display(cur_model, short=True)
                adv_cards_on = _advanced_cards_enabled(cfg)
                form_card: dict[str, Any] | None = None
                if adv_cards_on:
                    if bound_bot and bound_proj:
                        form_card = build_task_form_card(
                            [],
                            current_model=cur_model,
                            current_mode=cur_mode,
                            pending_prompt=inline_prompt,
                            model_presets=cfg,
                        )
                    else:
                        all_projs = self._collect_all_projects(include_unassigned=False)[:20]
                        form_card = build_task_form_card(
                            all_projs,
                            current_project_id=str(cfg.get("remote_project_id") or ""),
                            current_model=cur_model,
                            current_mode=cur_mode,
                            pending_prompt=inline_prompt,
                            model_presets=cfg,
                        )
                if adv_cards_on and form_card:
                    now_tf_set = time.time()
                    form_tid = str(form_card.get("task_id") or "").strip()
                    with self._state_lock:
                        self._supersede_task_form_sessions_unlocked(chat_key, sender_userid=sender_userid)
                        if form_tid:
                            self._task_form_sessions[form_tid] = {
                                "chat_key": chat_key,
                                "sender_userid": (sender_userid or "").strip(),
                                "prompt": inline_prompt,
                                "has_prompt": bool(inline_prompt),
                                "created_at": now_tf_set,
                                "superseded": False,
                                "consumed": False,
                            }
                            while len(self._task_form_sessions) > 64:
                                oldest_tid = min(
                                    self._task_form_sessions.keys(),
                                    key=lambda k: float(
                                        (self._task_form_sessions.get(k) or {}).get("created_at") or 0.0
                                    ),
                                )
                                self._task_form_sessions.pop(oldest_tid, None)
                        if inline_prompt:
                            for ck_old, ent_old in list(self._pending_task_form_prompt.items()):
                                if (
                                    not isinstance(ent_old, dict)
                                    or (now_tf_set - float(ent_old.get("created_at") or 0.0)) > TASK_FORM_TTL_SEC
                                ):
                                    self._pending_task_form_prompt.pop(ck_old, None)
                            self._pending_task_form_prompt[ukey] = {
                                "prompt": inline_prompt,
                                "created_at": now_tf_set,
                                "card_task_id": form_tid,
                                "owner_userid": (sender_userid or "").strip(),
                            }
                            while len(self._pending_task_form_prompt) > 64:
                                oldest_ck = min(
                                    self._pending_task_form_prompt.keys(),
                                    key=lambda k: float(
                                        (self._pending_task_form_prompt.get(k) or {}).get("created_at") or 0.0
                                    ),
                                )
                                self._pending_task_form_prompt.pop(oldest_ck, None)
                    self._set_reply_card(chat_key, form_card)
                    stash_line = f"📌 已暂存任务：{inline_prompt[:60]}\n" if inline_prompt else ""
                    if bound_bot and bound_proj:
                        return [
                            f"📝 任务配置表单（已锁定 📁{bound_proj['project_name']} · 当前：{model_disp} / {cur_mode}）：\n"
                            f"{stash_line}"
                            "👉 请在下方表单卡片选择执行模型与模式后点「确认配置」。"
                        ]
                    return [
                        f"📝 新任务配置表单（当前：{model_disp} / {cur_mode}）：\n"
                        f"{stash_line}"
                        "👉 请在下方表单卡片一步选定项目、模型与模式后点「确认配置」。"
                    ]
                disabled_lbl = "交互卡片未开启" if not _cards_enabled(cfg) else "高级交互卡未开启"
                if bound_bot and bound_proj:
                    if inline_prompt:
                        return self._dispatch_new_project_task(
                            proj=bound_proj,
                            prompt=inline_prompt,
                            cfg=scoped_cfg,
                            send_ack=send_ack,
                            source_chatid=source_chatid,
                            sender_userid=sender_userid,
                            bot_id=bot_id,
                            chat_key=chat_key,
                            consume_staged_media=consume_staged_media,
                            chattype=chattype,
                            expected_media_batch_id=expected_media_batch_id,
                            on_target_resolved=on_target_resolved,
                        )
                    sel_fb = self._select_project_for_new_task(
                        bound_proj,
                        chat_key=chat_key,
                        bot_id=bot_id,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                    return [f"ℹ️ {disabled_lbl}，已切回常规提任务流程（可用 `/model`、`/mode` 调整）。\n{sel_fb}"]
                return [
                    self._start_project_task_picker(
                        chat_key=chat_key,
                        header=f"ℹ️ {disabled_lbl}，已切回常规选项目提任务：",
                        pending_prompt=inline_prompt,
                        sender_userid=sender_userid,
                    )
                ]

        # Manual retry commands after an uncertain/rejected Desktop submission (strict per-req_id + owner_userid binding!)
        m_retry_cmd = re.match(
            r"^(?P<verb>/retry_desktop|/retry_cli|强制重试|重试桌面|改用cli重试|cli重试)(?:\s+(?P<rid>[A-Za-z0-9_-]{3,64}))?$",
            text.strip(_STRIP_PUNCT_CHARS),
            re.IGNORECASE,
        )
        if m_retry_cmd:
            verb_low = str(m_retry_cmd.group("verb") or "").strip().lower()
            req_id_arg = str(m_retry_cmd.group("rid") or "").strip()
            is_cli_retry = verb_low in ("/retry_cli", "改用cli重试", "cli重试")
            eff_bid = self._effective_owner_bot_id(bot_id, cfg, chat_key=chat_key)
            uid_rt = (sender_userid or "").strip()
            now_rt = time.time()
            pending_r: dict[str, Any] | None = None
            owner_denied_rt = False
            with self._state_lock:
                self._prune_expired_manual_retries_unlocked(now_rt)
                if req_id_arg:
                    cand = self._pending_manual_retry_by_id.get(req_id_arg)
                    if isinstance(cand, dict):
                        cand_ck = str(cand.get("chat_key") or "").strip()
                        cand_bid = str(cand.get("bot_id") or "").strip()
                        if cand_ck == chat_key and cand_bid == eff_bid:
                            c_owner = str(cand.get("owner_userid") or "").strip()
                            if uid_rt and c_owner and c_owner.lower() != uid_rt.lower():
                                owner_denied_rt = True
                            else:
                                pending_r = self._pending_manual_retry_by_id.pop(req_id_arg, None)
                                self._refresh_latest_manual_retry_for_chat_unlocked(chat_key)
                else:
                    act_list = self._active_manual_retries_for_chat_unlocked(chat_key, bot_id=eff_bid, now=now_rt)
                    own_list = [
                        r_it
                        for r_it in act_list
                        if (not uid_rt) or (not str(r_it.get("owner_userid") or "").strip()) or str(r_it.get("owner_userid") or "").strip().lower() == uid_rt.lower()
                    ]
                    if not own_list and act_list:
                        owner_denied_rt = True
                    elif own_list:
                        latest_rec = own_list[-1]
                        latest_rid = str(latest_rec.get("req_id") or "").strip()
                        pending_r = self._pending_manual_retry_by_id.pop(latest_rid, None)
                        self._refresh_latest_manual_retry_for_chat_unlocked(chat_key)
                    else:
                        legacy = self._pending_manual_retry.get(chat_key)
                        if isinstance(legacy, dict) and (
                            not legacy.get("bot_id") or str(legacy.get("bot_id")).strip() == eff_bid
                        ):
                            leg_owner = str(legacy.get("owner_userid") or "").strip()
                            if uid_rt and leg_owner and leg_owner.lower() != uid_rt.lower():
                                owner_denied_rt = True
                            else:
                                pending_r = self._pending_manual_retry.pop(chat_key, None)
            if owner_denied_rt:
                return ["⚠️ 该重试请求由其他成员发起，仅发起人可操作。"]
            if not pending_r:
                if req_id_arg:
                    return ["⚠️ 该重试请求已失效、已处理或不属于当前会话，未提交任何任务。"]
                return ["当前没有待人工确认重试的任务。"]
            if now_rt - float(pending_r.get("created_at") or 0) > MANUAL_RETRY_TTL_SEC:
                return ["⚠️ 该待重试任务已失效（超过 15 分钟），请重新发送你的指令。"]
            privacy_on_rt = bool(cfg.get("privacy_mode", False))
            if is_cli_retry:
                cli_res = self._run_cli_task(
                    prompt=str(pending_r["prompt"]),
                    active_cid=str(pending_r.get("conv_id") or ""),
                    active_cwd=str(pending_r.get("cwd") or ""),
                    active_proj_id=str(pending_r.get("project_id") or ""),
                    active_proj_name=str(pending_r.get("project_name") or ""),
                    send_ack=send_ack,
                    desktop_fallback_reason="",
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    chat_key=chat_key,
                    model_override=str(pending_r.get("model") or "").strip(),
                    chattype=chattype,
                    on_target_resolved=on_target_resolved,
                )
                if cli_res and str(cli_res[0]).startswith("⏳ 收到，但"):
                    re_rid = self._register_manual_retry(
                        chat_key=chat_key,
                        bot_id=bot_id,
                        source_chatid=source_chatid,
                        cfg=cfg,
                        entry=pending_r,
                        sender_userid=sender_userid,
                    )
                    re_reason = str(cli_res[0] or "后台 CLI 正忙，请稍后重试").strip()[:60]
                    re_card = build_manual_retry_card(
                        re_reason,
                        str(pending_r.get("prompt") or ""),
                        req_id=re_rid,
                        privacy_mode=privacy_on_rt,
                    )
                    self._bind_manual_retry_card_task_id(re_rid, str(re_card.get("task_id") or ""))
                    self._set_reply_card(chat_key, re_card)
                return cli_res
            # Retry Desktop CreateConversation explicitly
            sel_ver = int(
                self._load_scoped_selection(
                    load_config(),
                    bot_id,
                    bound_bot,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                ).get("remote_selection_version")
                or 0
            )
            retry_model = normalize_remote_model(str(pending_r.get("model") or ""))
            retry_dispatch_model = model_for_dispatch(retry_model)
            pre_live_ids_r = {str(c.get("id") or "").strip() for c in list_live_conversations(page_size=25) if c.get("id")}
            req_tag_r = f"im-req-{uuid.uuid4().hex[:10]}"
            submit_ts_r = time.time()
            dc_kwargs_r: dict[str, Any] = {
                "prompt": str(pending_r["dispatch_prompt"]),
                "project_id": str(pending_r.get("project_id") or ""),
                "title": str(pending_r.get("title") or ""),
                "model": retry_dispatch_model,
            }
            try:
                sig_t = getattr(create_desktop_conversation, "__wrapped__", create_desktop_conversation)
                if not callable(sig_t):
                    sig_t = create_desktop_conversation
                sig_r = inspect.signature(sig_t)
                if "request_tag" in sig_r.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_r.parameters.values()
                ):
                    dc_kwargs_r["request_tag"] = req_tag_r
            except (TypeError, ValueError):
                pass
            ok_dc, dc_res = create_desktop_conversation(**dc_kwargs_r)
            self._invalidate_live_cache()
            p_name = str(pending_r.get("project_name") or "")
            p_cwd = str(pending_r.get("cwd") or "")
            p_pid = str(pending_r.get("project_id") or "")
            p_title = str(pending_r.get("title") or "")
            p_parent = str(pending_r.get("conv_id") or "").strip() if not pending_r.get("want_new_conv") else ""
            if ok_dc and isinstance(dc_res, dict):
                new_cid = str(dc_res.get("id") or "").strip()
                self._emit_target_resolved(
                    on_target_resolved,
                    conv_id=new_cid,
                    cli_conv_id="",
                    project_id=p_pid,
                    project_name=p_name,
                    title=p_title,
                    engine="desktop",
                    is_new_conv=bool(pending_r.get("want_new_conv") or not p_parent),
                )
                record_conversation_meta(
                    new_cid,
                    p_name,
                    p_cwd,
                    p_title,
                    project_id=p_pid,
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    continued_from=p_parent,
                    chattype=chattype,
                )
                sn = assign_conv_slot(new_cid) if bound_bot is None else 0
                upd_dc: dict[str, Any] = {
                    "remote_conv_id": new_cid,
                    "remote_conv_state": "bound",
                    "remote_project_id": p_pid,
                    "remote_project_name": p_name,
                    "remote_cwd": p_cwd if (p_cwd and Path(p_cwd).is_dir()) else "",
                }
                self._update_scoped_selection_if_version(
                    sel_ver,
                    upd_dc,
                    bot_id=bot_id,
                    bound_bot=bound_bot,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                )
                sn_lead = f"[{sn}] " if sn else ""
                if privacy_on_rt:
                    return [
                        f"{sn_lead}📤 已提交到电脑 · 开始执行\n"
                        f"🆔 会话：#{new_cid[:8]}\n"
                        "🔒 隐私模式已隐藏项目名、标题与指令详情，请在电脑端查看。"
                    ]
                return [
                    f"{sn_lead}📤 已提交到电脑 · 已按人工确认重新提交到桌面端开始执行\n"
                    f"📁 项目：{p_name}\n"
                    f"💬 桌面对话：{sn_lead}{p_title} (#{new_cid[:8]})"
                ]
            err_kind_r = getattr(dc_res, "kind", "uncertain")
            if err_kind_r == "uncertain":
                matched_r = self._find_recent_desktop_conv(
                    p_title,
                    p_pid,
                    submit_ts_r,
                    pre_ids=pre_live_ids_r,
                    request_tag=req_tag_r,
                )
                if matched_r and matched_r.get("id"):
                    new_cid = str(matched_r["id"]).strip()
                    self._emit_target_resolved(
                        on_target_resolved,
                        conv_id=new_cid,
                        cli_conv_id="",
                        project_id=p_pid,
                        project_name=p_name,
                        title=p_title,
                        engine="desktop",
                        is_new_conv=bool(pending_r.get("want_new_conv") or not p_parent),
                    )
                    record_conversation_meta(
                        new_cid,
                        p_name,
                        p_cwd,
                        p_title,
                        project_id=p_pid,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        continued_from=p_parent,
                        chattype=chattype,
                    )
                    sn = assign_conv_slot(new_cid) if bound_bot is None else 0
                    upd_dc_m: dict[str, Any] = {
                        "remote_conv_id": new_cid,
                        "remote_conv_state": "bound",
                        "remote_project_id": p_pid,
                        "remote_project_name": p_name,
                        "remote_cwd": p_cwd if (p_cwd and Path(p_cwd).is_dir()) else "",
                    }
                    self._update_scoped_selection_if_version(
                        sel_ver,
                        upd_dc_m,
                        bot_id=bot_id,
                        bound_bot=bound_bot,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                    )
                    sn_lead = f"[{sn}] " if sn else ""
                    if privacy_on_rt:
                        return [
                            f"{sn_lead}📤 已提交到电脑 · 桌面端响应超时，但已核对到该对话已成功创建并开始执行（未重复提交）\n"
                            f"🆔 会话：#{new_cid[:8]}\n"
                            "🔒 隐私模式已隐藏项目名、标题与指令详情，请在电脑端查看。"
                        ]
                    return [
                        f"{sn_lead}📤 已提交到电脑 · 桌面端响应超时，但已核对到该对话已成功创建并开始执行（未重复提交）\n"
                        f"📁 项目：{p_name}\n"
                        f"💬 桌面对话：{sn_lead}{p_title} (#{new_cid[:8]})"
                    ]
            re_rid_f = self._register_manual_retry(
                chat_key=chat_key,
                bot_id=bot_id,
                source_chatid=source_chatid,
                cfg=cfg,
                entry=pending_r,
                sender_userid=sender_userid,
            )
            re_card_f = build_manual_retry_card(
                f"重试桌面失败：{str(dc_res)[:60]}",
                str(pending_r.get("prompt") or ""),
                req_id=re_rid_f,
                privacy_mode=privacy_on_rt,
            )
            self._bind_manual_retry_card_task_id(re_rid_f, str(re_card_f.get("task_id") or ""))
            self._set_reply_card(chat_key, re_card_f)
            if privacy_on_rt:
                return ["❌ 手动重试桌面端仍失败（🔒 隐私模式已隐藏错误详情）。\n👉 可点击下方卡片再次重试或改用 CLI 执行。"]
            return [f"❌ 手动重试桌面端仍失败：{dc_res}\n👉 可点击下方卡片再次重试或改用 CLI 执行。"]

        # Pinned slot commands ("固定对话编号")
        if norm in ("编号", "固定编号", "固定列表", "槽位", "对话编号"):
            if bound_bot and bound_proj:
                return [self._build_bound_project_conversations_reply(bound_bot, bound_proj, chat_key=chat_key)]
            save_last_list_mode("convs", chat_key=chat_key)
            return [self._format_slots_summary()]

        if norm in ("锁定编号", "锁定全部编号"):
            if bound_bot and bound_proj:
                return [
                    f"ℹ️ 专属机器人「{bound_bot['name']}」的编号 [1]~[9] 已按项目独立隔离，不会受其他项目后台任务影响，无需全局锁定。"
                ]
            update_config_fields({"lock_conv_slots": True})
            return ["📌 已开启「全局防覆盖」：后台新任务不会覆盖已占用的 1~9 号对话槽位（发「解锁编号」可恢复自动复用）。"]

        if norm in ("解锁编号", "取消锁定编号"):
            if bound_bot and bound_proj:
                return [f"ℹ️ 专属机器人「{bound_bot['name']}」使用本项目独立对话列表，不修改主机器人的全局槽位锁定状态。"]
            update_config_fields({"lock_conv_slots": False})
            return ["🔓 已关闭「全局防覆盖」（单个手动固定的槽位仍保持受保护）。"]

        m_pin = _PIN_SLOT_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_pin:
            if bound_bot and bound_proj:
                return [
                    f"ℹ️ 专属机器人「{bound_bot['name']}」的编号 [1]~[9] 仅展示本项目对话且已与其他项目隔离；如需管理主机器人全局固定槽位请在主机器人操作。"
                ]
            sn_pin = int(m_pin.group(1))
            cid_to_pin = str((quoted_target or {}).get("id") or "").strip()
            ok_p, res_p = pin_conv_slot(sn_pin, conv_id=cid_to_pin)
            if not ok_p:
                return [f"❌ {res_p}"]
            meta_p = get_conversation_meta(res_p) or {}
            t_p = str(meta_p.get("title") or res_p[:8])
            return [f"📌 已固定编号 [{sn_pin}] → {t_p} (#{res_p[:8]})\n后台任务将不再悄悄替换该编号（发「取消固定 {sn_pin}」解除）。"]

        m_unpin = _UNPIN_SLOT_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_unpin:
            if bound_bot and bound_proj:
                return [f"ℹ️ 专属机器人「{bound_bot['name']}」不使用全局固定槽位，如需取消全局固定请在主机器人操作。"]
            sn_u = int(m_unpin.group(1))
            ok_u, res_u = unpin_conv_slot(sn_u)
            if not ok_u:
                return [f"❌ {res_u}"]
            return [f"🔓 已取消固定编号 [{sn_u}]。"]

        # Undelivered / Offline replay center commands (strictly isolated per bot_id & raw_chat_key; never deleted before ACK!)
        effective_bot_id = (bot_id or "").strip() or (str(cfg.get("wecom_bot_id") or "").strip() if raw_chat_key else "")
        privacy_on = bool(cfg.get("privacy_mode", False))
        _state_labels = {
            "unsent": "未发送",
            "sending": "发送中",
            "confirmed": "已确认",
            "unconfirmed": "未确认(可能已送达)",
        }

        if norm in ("未读", "漏掉的消息", "未送达", "查看未读", "断线暂存"):
            missed, unowned_cnt = filter_wecom_undelivered_for_chat(
                load_wecom_undelivered(),
                chat_key=raw_chat_key,
                bot_id=effective_bot_id,
            )
            if not missed:
                hint_legacy = (
                    "\nℹ️ 另有缺少归属信息的旧暂存记录，请在电脑端「断线补发中心」逐条核对。"
                    if unowned_cnt > 0
                    else ""
                )
                return [f"✅ 当前会话目前没有因断线暂存的未送达通知。{hint_legacy}"]
            lines = [f"📬 当前会话断线补发中心（共 {len(missed)} 条未送达记录，默认不自动重放）：\n"]
            latest_card_summary = ""
            any_item_priv = privacy_on
            for i, item in enumerate(missed, 1):
                item_priv = is_undelivered_item_private(item, cfg)
                any_item_priv = any_item_priv or item_priv
                st_label = _state_labels.get(str(item.get("delivery_state") or "unsent").lower(), "未发送")
                if item_priv:
                    disp_head = "🔒 隐私保护通知"
                else:
                    ws_t = str(item.get("workspace") or "").strip() if cfg.get("include_workspace", True) else ""
                    sm_t = str(item.get("summary") or item.get("title") or "通知").strip()[:45]
                    disp_head = f"{ws_t + ' · ' if ws_t else ''}{sm_t}"
                    latest_card_summary = sm_t
                rs_t = sanitize_undelivered_reason(
                    item.get("reason", ""),
                    privacy_mode=item_priv,
                    item=item,
                ) or "断线暂存"
                lines.append(f"[{i}] ({item.get('timestamp', '')} · {st_label}) {disp_head}")
                lines.append(f"    原因：{rs_t}")
            if unowned_cnt > 0:
                lines.append("\nℹ️ 另有缺少归属信息的旧暂存记录，请在电脑端「断线补发中心」逐条核对。")
            lines.append("\n👉 回复「补发全部」或「补发 1」手动补发当前会话记录；回复「清空未读」清除当前会话暂存。")
            snap_id_u = uuid.uuid4().hex[:10]
            undeliv_card = build_undelivered_card(
                len(missed),
                "" if any_item_priv else latest_card_summary,
                privacy_mode=any_item_priv,
                snapshot_token=snap_id_u,
            )
            self._save_unread_snapshot(
                snap_id_u,
                task_id=str(undeliv_card.get("task_id") or "").strip(),
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=effective_bot_id,
                item_ids=[str(x.get("id") or "") for x in missed if str(x.get("id") or "").strip()],
                sender_userid=sender_userid,
            )
            self._set_reply_card(chat_key, undeliv_card)
            return split_chunks("\n".join(lines), max_len=1500)

        if norm in ("清空未读", "清空暂存"):
            missed, unowned_cnt = filter_wecom_undelivered_for_chat(
                load_wecom_undelivered(),
                chat_key=raw_chat_key,
                bot_id=effective_bot_id,
            )
            ids_scoped = {str(x.get("id") or "") for x in missed if str(x.get("id") or "").strip()}
            removed = remove_wecom_undelivered(ids_scoped) if ids_scoped else 0
            if removed:
                return [f"🧹 已清空当前会话的 {removed} 条断线暂存记录（不影响其他会话或机器人）。"]
            if unowned_cnt > 0:
                return ["当前会话没有可清空的断线暂存记录（缺少归属信息的旧记录请在电脑端「断线补发中心」处理）。"]
            return ["当前会话没有待清空的断线暂存记录。"]

        m_rep_one = _REPLAY_ONE_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_rep_one:
            idx_r = int(m_rep_one.group(1))
            snap_st_r, snap_it_r, snap_err_r = self.resolve_unread_snapshot_item(
                idx_r,
                chat_key=chat_key,
                raw_chat_key=raw_chat_key,
                bot_id=effective_bot_id,
                sender_userid=sender_userid,
            )
            if snap_st_r == "missing":
                return [snap_err_r]
            if snap_st_r == "ok" and isinstance(snap_it_r, dict):
                item = snap_it_r
            else:
                missed, _ = filter_wecom_undelivered_for_chat(
                    load_wecom_undelivered(),
                    chat_key=raw_chat_key,
                    bot_id=effective_bot_id,
                )
                if not (1 <= idx_r <= len(missed)):
                    return [f"❌ 当前会话没有编号 [{idx_r}] 的暂存通知（当前共 {len(missed)} 条），发「未读」查看。"]
                item = missed[idx_r - 1]
            prior_state = str(item.get("delivery_state") or "unsent").lower()
            claimed, skipped_sending = claim_wecom_undelivered_for_sending([str(item.get("id") or "")])
            if skipped_sending or not claimed:
                return [f"⏳ 第 [{idx_r}] 条暂存通知正在补发中，请等待回执确认，避免重复发送。"]
            claimed_item = claimed[0]
            claimed_item["_replay_mode"] = "all_pending"
            claimed_item["_prior_state"] = prior_state
            full_txt_one, _chunks_one, _safe_rs_one, item_priv_one = render_undelivered_item_for_send(claimed_item, cfg)
            if item_priv_one:
                claimed_item["privacy_mode"] = True
            self._register_replay_batch(chat_key, [claimed_item])
            dup_warn = "⚠️ 该条此前已发出但未收到回执，本次补发可能重复。\n\n" if prior_state == "unconfirmed" else ""
            return split_chunks(
                f"{dup_warn}📬 正在补发第 [{idx_r}] 条断线暂存通知（{claimed_item.get('timestamp', '')}）：\n\n{full_txt_one}",
                max_len=1500,
            )

        if norm in ("补发", "补发全部", "全部补发"):
            missed, unowned_cnt = filter_wecom_undelivered_for_chat(
                load_wecom_undelivered(),
                chat_key=raw_chat_key,
                bot_id=effective_bot_id,
            )
            if not missed:
                hint_legacy = (
                    "（另有缺少归属信息的旧记录请在电脑端「断线补发中心」逐条核对）"
                    if unowned_cnt > 0
                    else ""
                )
                return [f"✅ 当前会话目前没有待补发的断线暂存消息。{hint_legacy}"]

            def _item_has_unsent_chunks(it_u: dict[str, Any]) -> bool:
                cs_u = it_u.get("chunk_states")
                if isinstance(cs_u, list) and cs_u:
                    return any(str(s or "").strip().lower() == "unsent" for s in cs_u)
                return False

            sending_items = [x for x in missed if str(x.get("delivery_state") or "").lower() == "sending"]
            unsent_items = [
                x
                for x in missed
                if str(x.get("delivery_state") or "unsent").lower() == "unsent"
                or (
                    str(x.get("delivery_state") or "").lower() != "sending"
                    and _item_has_unsent_chunks(x)
                )
            ]
            unsent_id_set = {str(x.get("id") or "") for x in unsent_items}
            unconfirmed_items = [
                x
                for x in missed
                if str(x.get("delivery_state") or "").lower() == "unconfirmed"
                and str(x.get("id") or "") not in unsent_id_set
            ]
            if not unsent_items:
                notes: list[str] = []
                if sending_items:
                    notes.append(f"• {len(sending_items)} 条正在发送中，请等待回执")
                if unconfirmed_items:
                    notes.append(
                        f"• {len(unconfirmed_items)} 条状态为「未确认」（可能已送达但未收到企微回执），为防重复未自动批量补发；如确认未收到请发「未读」后用「补发 编号」逐条补发"
                    )
                return ["ℹ️ 当前会话没有「未发送」状态的暂存记录：\n" + "\n".join(notes)]
            orig_state_by_id = {
                str(x.get("id") or ""): str(x.get("delivery_state") or "unsent").lower()
                for x in unsent_items
            }
            claimed, skipped_sending = claim_wecom_undelivered_for_sending(
                [str(x.get("id") or "") for x in unsent_items]
            )
            if not claimed:
                return ["⏳ 当前会话的暂存通知正在补发中，请等待回执确认。"]
            out = [f"📬 正在为你补发当前会话的 {len(claimed)} 条断线期间暂存通知：\n"]
            for i, item in enumerate(claimed, 1):
                iid_c = str(item.get("id") or "")
                item["_replay_mode"] = "unsent_only"
                item["_prior_state"] = orig_state_by_id.get(
                    iid_c,
                    str(item.get("prior_delivery_state") or "unsent").lower(),
                )
                full_txt_i, _chunks_i, safe_rs_i, item_priv_i = render_undelivered_item_for_send(item, cfg)
                if item_priv_i:
                    item["privacy_mode"] = True
                out.append(f"--- [{i}] ({item.get('timestamp', '')} · {safe_rs_i or '断线暂存'}) ---\n{full_txt_i}")
            self._register_replay_batch(chat_key, claimed)
            if skipped_sending:
                out.append(f"（另有 {len(skipped_sending)} 条正在发送中，已跳过）")
            if unconfirmed_items:
                out.append(
                    f"⚠️ 另有 {len(unconfirmed_items)} 条状态为「未确认」（可能已送达），未自动重发；如需重发请发「未读」后用「补发 编号」。"
                )
            return split_chunks("\n\n".join(out), max_len=1500)

        if norm in ("看更早", "更早", "更多", "继续看", "看剩余", "剩余内容", "下一页", "看全部", "查看更早"):
            now_m = time.time()
            base_k_m = self._base_chat_key(chat_key)
            mem_state_m: dict[str, Any] | None = None
            page_txt = ""
            left = 0
            with self._pages_lock:
                for mk_old, mv_old in list(self._earlier_pages_by_member.items()):
                    if not isinstance(mv_old, dict) or (now_m - float(mv_old.get("created_at") or 0.0)) > 1800.0:
                        self._earlier_pages_by_member.pop(mk_old, None)
                m_ent = self._earlier_pages_by_member.get(ukey)
                if isinstance(m_ent, dict):
                    m_pages = m_ent.get("pages") or []
                    m_idx = int(m_ent.get("next_idx") or 0)
                    if 0 <= m_idx < len(m_pages):
                        page_txt = m_pages[m_idx]
                        m_ent["next_idx"] = m_idx + 1
                        m_ent["created_at"] = now_m
                        left = len(m_pages) - (m_idx + 1)
                        mem_state_m = dict(m_ent)
                    else:
                        return ["✅ 当前对话的全部内容已经展示完毕，没有更早的未读片段了。（发「看内容」可重新查看当前对话）"]
                else:
                    if ukey == base_k_m:
                        pages_ref = self._earlier_pages_by_chat.get(base_k_m)
                        if pages_ref is None and not base_k_m:
                            pages_ref = self._earlier_pages
                    else:
                        pages_ref = None
                    if not pages_ref:
                        return ["✅ 当前对话的全部内容已经展示完毕，没有更早的未读片段了。（发「看内容」可重新查看当前对话）"]
                    page_txt = pages_ref.pop(0)
                    left = len(pages_ref)

            if isinstance(mem_state_m, dict):
                stored_cid = str(mem_state_m.get("conv_id") or "").strip()
                stored_pname = str(mem_state_m.get("proj_name") or "").strip()
                stored_title = str(mem_state_m.get("conv_title") or "").strip()
                stored_pid = str(mem_state_m.get("project_id") or "").strip()
                if stored_cid:
                    next_c_m = _call_card_builder_compat(
                        build_conv_followup_card,
                        stored_cid,
                        workspace_name=stored_pname,
                        conv_title=stored_title,
                        project_id=stored_pid,
                        exclude_action="conv_detail",
                        remain_pages=left,
                        optional_kwargs={
                            "foreground_banner": str(mem_state_m.get("foreground_banner") or ""),
                            "is_foreground": bool(mem_state_m.get("is_foreground", False)),
                            "is_backgrounded": bool(mem_state_m.get("is_backgrounded", False)),
                            "read_only": bool(mem_state_m.get("read_only", False)),
                        },
                    )
                else:
                    next_c_m = build_earlier_pages_card(left) if left > 0 else None
                next_tid_m = str((next_c_m or {}).get("task_id") or "").strip()
                if left > 0 and next_tid_m:
                    with self._pages_lock:
                        self._earlier_pages_by_card[next_tid_m] = dict(mem_state_m)
                self._set_reply_card(chat_key, next_c_m)
            elif active_cid:
                proj_name, conv_title, _sn = self._resolve_target_meta(
                    active_cid,
                    active_cwd,
                    use_global_slot=(bound_bot is None),
                    bound_proj=bound_proj,
                )
                pid_more = active_proj_id or str((get_conversation_meta(active_cid) or {}).get("project_id") or "").strip()
                self._set_reply_card(
                    chat_key,
                    build_conv_followup_card(
                        active_cid,
                        workspace_name=proj_name,
                        conv_title=conv_title,
                        project_id=pid_more,
                        exclude_action="conv_detail",
                        remain_pages=left,
                    ),
                )
            elif left > 0:
                self._set_reply_card(chat_key, build_earlier_pages_card(left))
            tail_tip = (
                f"\n\n━━━━━━━━━━━━━━━━\n📌 还有 {left} 批更早内容，继续回复「看更早」查看。"
                if left > 0
                else "\n\n━━━━━━━━━━━━━━━━\n✅ 以上就是该对话从第 1 轮起的全部完整内容！"
            )
            return [f"📜 更早对话记录：\n\n{page_txt}{tail_tip}"]

        if norm in _FULL_REPLY_CMDS:
            if not active_cid:
                return ["当前尚未选中具体对话，请引用任意一条推送消息并回复「全文」，或发「项目」选择对话。"]
            proj_name, conv_title, sn = self._resolve_target_meta(
                active_cid,
                active_cwd,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )
            return [
                self._format_latest_reply_full(
                    active_cid,
                    proj_name,
                    conv_title,
                    sn,
                    chat_key=chat_key,
                    project_id=active_proj_id,
                )
            ]

        if norm in (
            "看内容",
            "查看内容",
            "对话内容",
            "完整内容",
            "完整对话",
            "查看对话",
            "看对话",
            "对话记录",
            "历史记录",
            "聊天记录",
            "详情",
            "展开",
            "看详情",
            "完整记录",
        ):
            if not active_cid:
                return ["当前尚未选中具体对话，请先发「项目」或「列表」选一个对话查看。"]
            # UX 2: Viewing a conversation is strictly read-only and NEVER mutates foreground focus!
            cur_fg_cid_v = str(sel.get("remote_conv_id") or "").strip()
            is_peeking_other = bool(quoted_target and active_cid != cur_fg_cid_v)
            fg_rem_v = self._format_foreground_reminder(
                scoped_cfg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                viewed_conv_id=active_cid,
                privacy_mode=privacy_on,
            )
            fsk_v = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
            is_bg_v = is_conv_backgrounded(active_cid, scope_key=fsk_v, bot_id=bot_id) or is_conv_backgrounded(
                active_cid, bot_id=bot_id
            )
            proj_name, conv_title, sn = self._resolve_target_meta(
                active_cid,
                active_cwd,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )
            return [
                self._format_conversation_detail(
                    active_cid,
                    proj_name,
                    conv_title,
                    sn,
                    chat_key=chat_key,
                    foreground_banner=fg_rem_v if is_peeking_other else "",
                    is_foreground=(active_cid == cur_fg_cid_v),
                    is_backgrounded=is_bg_v,
                    read_only=not bool(cfg.get("remote_control_enabled", True)),
                    peek_only=is_peeking_other,
                    sender_userid=sender_userid,
                )
            ]

        # Explicit conversation content query by slot: "看对话1" / "1的内容" / "查看1内容" -> read-only peek!
        m_vc = _VIEW_CONV_SLOT_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_vc and not quoted_target:
            slot_num = int(m_vc.group(1) or m_vc.group(2) or m_vc.group(3))
            chosen = self._resolve_conv_for_list_or_slot(
                slot_num,
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_proj=bound_proj,
            )
            if not chosen:
                return [f"还没有编号 [{slot_num}] 的对话，发「项目」或「列表」看看现有编号吧。"]
            return self._peek_conversation_detail(
                chosen,
                scoped_cfg,
                slot_num,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
            )

        if norm in _PICK_FILES_CMDS:
            return [
                self._open_file_browser(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    source_mode="conv",
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
            ]

        if norm in _PROJ_FILES_CMDS:
            return [
                self._open_file_browser(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    source_mode="proj",
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
            ]

        if norm in _SEND_FILES_PICKER_CMDS:
            return [
                self._open_file_browser(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    source_mode="conv",
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    purpose="send",
                )
            ]

        if norm in _PROJ_SEND_FILES_CMDS:
            return [
                self._open_file_browser(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    source_mode="proj",
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    purpose="send",
                )
            ]

        if norm in _VIEW_SELECTED_FILES_CMDS:
            return [
                self._open_file_selection_menu(
                    active_cid,
                    active_cwd,
                    active_proj_id,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
            ]

        if norm in _CLEAR_SELECTED_FILES_CMDS:
            return self._handle_fsel_action(
                "clear",
                active_cid,
                active_cwd,
                active_proj_id,
                cfg=scoped_cfg,
                send_file_cb=send_file_cb,
                send_ack=send_ack,
                source_chatid=source_chatid,
                sender_userid=sender_userid,
                bot_id=bot_id,
                chat_key=chat_key,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                chattype=chattype,
                on_target_resolved=on_target_resolved,
            )

        if norm in ("文件", "看文件", "查看文件", "文件列表", "对话文件", "有哪些文件", "附件"):
            return [
                self._build_files_list_reply(
                    active_cid,
                    active_cwd,
                    chat_key=chat_key,
                    project_id=active_proj_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    sender_userid=sender_userid,
                )
            ]

        if norm in _VFILES_CMDS:
            vf_cid = active_cid
            vf_cwd = active_cwd
            vf_pid = active_proj_id
            if not quoted_target:
                with self._state_lock:
                    vctx_vf = self._files_view_ctx.get(ukey)
                if isinstance(vctx_vf, dict) and (time.time() - float(vctx_vf.get("created_at") or 0.0)) <= FILE_LIST_TTL_SEC:
                    vc_id = str(vctx_vf.get("conv_id") or "").strip()
                    vc_cwd = str(vctx_vf.get("cwd") or "").strip()
                    vc_pid = str(vctx_vf.get("project_id") or "").strip()
                    if vc_id and (
                        bound_proj is None
                        or self._is_in_bound_project(
                            bound_proj,
                            project_id=vc_pid,
                            workspace_path=vc_cwd,
                            conv_id=vc_id,
                        )
                    ):
                        vf_cid = vc_id
                        vf_cwd = vc_cwd
                        vf_pid = vc_pid
            return [
                self._build_files_vote_reply(
                    vf_cid,
                    vf_cwd,
                    chat_key=chat_key,
                    project_id=vf_pid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    sender_userid=sender_userid,
                )
            ]

        m_lf = _LIST_CONV_FILES_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_lf and not quoted_target:
            slot_num = int(m_lf.group(1) or m_lf.group(2))
            chosen = self._resolve_conv_for_list_or_slot(
                slot_num,
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_proj=bound_proj,
            )
            if not chosen:
                return [f"还没有编号 [{slot_num}] 的对话，发「项目」或「列表」看看现有编号吧。"]
            cid = str(chosen.get("id") or "").strip()
            # Never leak previous project's active_cwd/active_proj_id onto an outside-of-project or CLI conversation!
            cwd_use = str(chosen.get("workspace_path") or (bound_proj or {}).get("workspace_path") or "").strip()
            pid_use = str(chosen.get("project_id") or (bound_proj or {}).get("project_id") or "").strip()
            return [
                self._build_files_list_reply(
                    cid,
                    cwd_use,
                    chat_key=chat_key,
                    project_id=pid_use,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    sender_userid=sender_userid,
                )
            ]

        # Bare number ("1".."30" in projects mode, "1".."20" in files mode, "1".."12" in running_convs, "1".."9" otherwise):
        # Strictly scoped to `view_key` (`ukey`) in group chats — NEVER fall back to shared group `chat_key` files state!
        if norm.isdigit() and 1 <= len(norm) <= 2:
            num_val = int(norm)
            last_mode, last_ts = load_last_list_mode_with_ts(chat_key=view_key)
            if (not last_mode) and view_key == chat_key:
                last_mode, last_ts = load_last_list_mode_with_ts(chat_key=chat_key)
            if 1 <= num_val <= 20 and last_mode == "files":
                f_cid_chk = active_cid
                f_cwd_chk = active_cwd
                f_pid_chk = active_proj_id
                vctx_num_expired = False
                if not quoted_target:
                    with self._state_lock:
                        vctx_num = self._files_view_ctx.get(view_key)
                        vctx_num_copy = dict(vctx_num) if isinstance(vctx_num, dict) else None
                    if isinstance(vctx_num_copy, dict):
                        vn_owner = str(vctx_num_copy.get("owner_userid") or "").strip()
                        if (not (sender_userid or "").strip()) or (not vn_owner) or (vn_owner.lower() == (sender_userid or "").strip().lower()):
                            if (time.time() - float(vctx_num_copy.get("created_at") or 0.0)) > FILE_LIST_TTL_SEC:
                                vctx_num_expired = True
                            else:
                                vc = str(vctx_num_copy.get("conv_id") or "").strip()
                                if vc:
                                    f_cid_chk = vc
                                    f_cwd_chk = str(vctx_num_copy.get("cwd") or "").strip()
                                    f_pid_chk = str(vctx_num_copy.get("project_id") or "").strip()
                if vctx_num_expired:
                    return ["⚠️ 文件列表已过期或文件已变更（缓存已过期），请先回复「文件」刷新后再选。"]
                f_state, f_list, _ = load_last_files_for_scope(conv_id=f_cid_chk, chat_key=view_key)
                if f_state == "ok" and f_list:
                    return self._handle_send_file_request(
                        norm,
                        f_cid_chk,
                        f_cwd_chk,
                        send_file_cb,
                        send_ack,
                        chat_key=chat_key,
                        project_id=f_pid_chk,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        allow_viewed_file_ctx=(not quoted_target),
                        sender_userid=sender_userid,
                        chattype=chattype,
                    )
                if (not quoted_target) and f_state in ("mismatch", "expired"):
                    return self._handle_send_file_request(
                        norm,
                        active_cid,
                        active_cwd,
                        send_file_cb,
                        send_ack,
                        chat_key=chat_key,
                        project_id=active_proj_id,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        allow_viewed_file_ctx=False,
                        sender_userid=sender_userid,
                        chattype=chattype,
                    )
                return ["⚠️ 文件列表已过期或文件已变更，请先回复「文件」刷新后再选。"]
            if not quoted_target:
                if last_mode == "running_empty":
                    return ["ℹ️ 当前暂无进行中的任务，没有可切换的进行中编号；发「进行中」刷新，或发「切到固定 1」切换到固定槽位。"]
                if last_mode == "running_convs":
                    now_rl = time.time()
                    if last_ts > 0 and (now_rl - last_ts) > RUNNING_TASKS_VIEW_TTL_SEC:
                        return ["⚠️ 刚才的「进行中」列表已过期，为防切错任务，请发「进行中」刷新后再选，或发「切到固定 1」切换到固定槽位。"]
                    displayed_rl = load_last_convs(chat_key=view_key)
                    if not displayed_rl:
                        with self._state_lock:
                            mem_rl = self._displayed_conv_lists.get(view_key)
                        if isinstance(mem_rl, dict):
                            displayed_rl = list(mem_rl.get("convs") or [])
                    max_rl = max(12, len(displayed_rl))
                    if 1 <= num_val <= len(displayed_rl):
                        chosen_rl = self._resolve_conv_for_list_or_slot(
                            num_val,
                            chat_key=chat_key,
                            sender_userid=sender_userid,
                            bound_proj=bound_proj,
                        )
                        if chosen_rl:
                            return self._select_and_show_conversation(
                                chosen_rl,
                                scoped_cfg,
                                num_val,
                                chat_key=chat_key,
                                bot_id=bot_id,
                                sender_userid=sender_userid,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                            )
                    if 1 <= num_val <= max_rl:
                        fix_hint = f"或发「切到固定 {num_val}」" if 1 <= num_val <= 9 else ""
                        return [f"❌ 当前进行中列表共 {len(displayed_rl)} 项，没有编号 [{num_val}]，发「进行中」刷新{fix_hint}。"]
                if (not bound_bot) and last_mode == "projects":
                    proj_convs = self._build_project_conversations(norm, chat_key=chat_key, sender_userid=sender_userid)
                    if proj_convs:
                        return [proj_convs]
                    return [f"❌ 没有编号 [{num_val}] 的项目，请重新发送「项目」查看最新列表。"]
                if 1 <= num_val <= 9:
                    slot_num = num_val
                    chosen = self._resolve_conv_for_list_or_slot(
                        slot_num,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                        bound_proj=bound_proj,
                    )
                    if chosen:
                        return self._select_and_show_conversation(
                            chosen,
                            scoped_cfg,
                            slot_num,
                            chat_key=chat_key,
                            bot_id=bot_id,
                            sender_userid=sender_userid,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                        )

        # Direct project-id new-task shortcut (from card button 「此项目新开」)
        if not quoted_target and low.startswith("/proj_task "):
            raw_pid = text[11:].strip()
            if bound_bot and bound_proj:
                if not self._is_in_bound_project(bound_proj, project_id=raw_pid):
                    return [self._cross_project_block_reply(bound_bot, bound_proj, raw_pid)]
                return [
                    self._select_project_for_new_task(
                        bound_proj,
                        chat_key=chat_key,
                        bot_id=bot_id,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                ]
            resolved_p = self._resolve_project_by_id(raw_pid, chat_key=ukey)
            if not resolved_p:
                return ["❌ 未找到对应项目，发「项目」重新查看列表吧。"]
            return [self._select_project_for_new_task(resolved_p, chat_key=chat_key, sender_userid=sender_userid)]

        # Standalone project-task picker ("提任务" / "对项目新建对话" / "/task")
        if not quoted_target and norm in _PICK_PROJECT_TASK_CMDS:
            with self._state_lock:
                self._pending_route_confirm.pop(ukey, None)
                self._pending_task_form_prompt.pop(ukey, None)
            if bound_bot and bound_proj:
                return [
                    self._select_project_for_new_task(
                        bound_proj,
                        chat_key=chat_key,
                        bot_id=bot_id,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        sender_userid=sender_userid,
                    )
                ]
            return [self._start_project_task_picker(chat_key=chat_key, sender_userid=sender_userid)]

        # One-shot explicit project new-conversation / task ("对 项目A 新建对话 xxx" / "给 项目A 提任务：xxx" / "在 项目A 里新建一个对话 xxx")
        if not quoted_target:
            m_ep = _EXPLICIT_PROJ_TASK_RE.match(text)
            if m_ep:
                raw_proj_q = (m_ep.group(1) or "").strip()
                task_body = (m_ep.group(2) or "").strip()
                if bound_bot and bound_proj:
                    with self._state_lock:
                        self._pending_route_confirm.pop(ukey, None)
                    if raw_proj_q in _GENERIC_PROJECT_PLACEHOLDERS or self._query_matches_bound_project(
                        raw_proj_q, bound_proj, chat_key=ukey
                    ):
                        if task_body:
                            return self._dispatch_new_project_task(
                                proj=bound_proj,
                                prompt=task_body,
                                cfg=scoped_cfg,
                                send_ack=send_ack,
                                source_chatid=source_chatid,
                                sender_userid=sender_userid,
                                bot_id=bot_id,
                                chat_key=chat_key,
                                consume_staged_media=consume_staged_media,
                                chattype=chattype,
                                expected_media_batch_id=expected_media_batch_id,
                                on_target_resolved=on_target_resolved,
                            )
                        return [
                            self._select_project_for_new_task(
                                bound_proj,
                                chat_key=chat_key,
                                bot_id=bot_id,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                                sender_userid=sender_userid,
                            )
                        ]
                    return [self._cross_project_block_reply(bound_bot, bound_proj, raw_proj_q)]
                if raw_proj_q in _GENERIC_PROJECT_PLACEHOLDERS:
                    with self._state_lock:
                        self._pending_route_confirm.pop(ukey, None)
                    hdr = (
                        "🚀 已记下你的任务，请回复项目编号立即新建对话并执行："
                        if task_body
                        else ""
                    )
                    return [
                        self._start_project_task_picker(
                            chat_key=chat_key,
                            header=hdr,
                            pending_prompt=task_body,
                            sender_userid=sender_userid,
                        )
                    ]
                matched_ps = self._match_projects(raw_proj_q, chat_key=ukey)
                return self._resolve_and_execute_project_task(
                    matches=matched_ps,
                    task_prompt=task_body,
                    raw_proj_query=raw_proj_q,
                    chat_key=chat_key,
                    cfg=cfg,
                    send_ack=send_ack,
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    consume_staged_media=consume_staged_media,
                    chattype=chattype,
                    expected_media_batch_id=expected_media_batch_id,
                    on_target_resolved=on_target_resolved,
                )

            m_vt = _VERB_TASK_CMD_RE.match(text)
            if m_vt:
                rest_vt = (m_vt.group(1) or "").strip()
                with self._state_lock:
                    self._pending_route_confirm.pop(ukey, None)
                    self._pending_task_form_prompt.pop(ukey, None)
                if bound_bot and bound_proj:
                    if not rest_vt:
                        return [
                            self._select_project_for_new_task(
                                bound_proj,
                                chat_key=chat_key,
                                bot_id=bot_id,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                                sender_userid=sender_userid,
                            )
                        ]
                    m_explicit_proj_kw = re.match(r"^项目\s+([^\s:：,，]+)(?:[\s:：,，]+(.+))?$", rest_vt, re.DOTALL)
                    if m_explicit_proj_kw:
                        pq = m_explicit_proj_kw.group(1).strip()
                        tb = (m_explicit_proj_kw.group(2) or "").strip()
                        if not self._query_matches_bound_project(pq, bound_proj, chat_key=ukey):
                            return [self._cross_project_block_reply(bound_bot, bound_proj, pq)]
                        if tb:
                            return self._dispatch_new_project_task(
                                proj=bound_proj,
                                prompt=tb,
                                cfg=scoped_cfg,
                                send_ack=send_ack,
                                source_chatid=source_chatid,
                                sender_userid=sender_userid,
                                bot_id=bot_id,
                                chat_key=chat_key,
                                consume_staged_media=consume_staged_media,
                                chattype=chattype,
                                expected_media_batch_id=expected_media_batch_id,
                                on_target_resolved=on_target_resolved,
                            )
                        return [
                            self._select_project_for_new_task(
                                bound_proj,
                                chat_key=chat_key,
                                bot_id=bot_id,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                                sender_userid=sender_userid,
                            )
                        ]
                    matched_ps_b, task_body_b, raw_q_b = self._split_leading_project_and_task(
                        rest_vt,
                        chat_key=ukey,
                        strict_name_only=True,
                    )
                    if matched_ps_b:
                        in_bound = [
                            m
                            for m in matched_ps_b
                            if self._is_in_bound_project(
                                bound_proj,
                                project_id=str(m.get("project_id") or ""),
                                workspace_path=str(m.get("workspace_path") or ""),
                                project_name=str(m.get("project_name") or ""),
                            )
                        ]
                        if not in_bound:
                            return [self._cross_project_block_reply(bound_bot, bound_proj, raw_q_b)]
                        if task_body_b:
                            return self._dispatch_new_project_task(
                                proj=bound_proj,
                                prompt=task_body_b,
                                cfg=scoped_cfg,
                                send_ack=send_ack,
                                source_chatid=source_chatid,
                                sender_userid=sender_userid,
                                bot_id=bot_id,
                                chat_key=chat_key,
                                consume_staged_media=consume_staged_media,
                                chattype=chattype,
                                expected_media_batch_id=expected_media_batch_id,
                                on_target_resolved=on_target_resolved,
                            )
                        return [
                            self._select_project_for_new_task(
                                bound_proj,
                                chat_key=chat_key,
                                bot_id=bot_id,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                                sender_userid=sender_userid,
                            )
                        ]
                    return self._dispatch_new_project_task(
                        proj=bound_proj,
                        prompt=rest_vt,
                        cfg=scoped_cfg,
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chat_key=chat_key,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id,
                        on_target_resolved=on_target_resolved,
                    )
                if not rest_vt:
                    return [self._start_project_task_picker(chat_key=chat_key, sender_userid=sender_userid)]
                m_explicit_proj_kw = re.match(r"^项目\s+([^\s:：,，]+)(?:[\s:：,，]+(.+))?$", rest_vt, re.DOTALL)
                if m_explicit_proj_kw:
                    pq = m_explicit_proj_kw.group(1).strip()
                    tb = (m_explicit_proj_kw.group(2) or "").strip()
                    matched_ps = self._match_projects(pq, chat_key=ukey)
                    return self._resolve_and_execute_project_task(
                        matches=matched_ps,
                        task_prompt=tb,
                        raw_proj_query=pq,
                        chat_key=chat_key,
                        cfg=cfg,
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id,
                        on_target_resolved=on_target_resolved,
                    )
                matched_ps, task_body, raw_q = self._split_leading_project_and_task(
                    rest_vt,
                    chat_key=ukey,
                    strict_name_only=False,
                )
                if matched_ps:
                    return self._resolve_and_execute_project_task(
                        matches=matched_ps,
                        task_prompt=task_body,
                        raw_proj_query=raw_q,
                        chat_key=chat_key,
                        cfg=cfg,
                        send_ack=send_ack,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        consume_staged_media=consume_staged_media,
                        chattype=chattype,
                        expected_media_batch_id=expected_media_batch_id,
                        on_target_resolved=on_target_resolved,
                    )
                return [
                    self._start_project_task_picker(
                        chat_key=chat_key,
                        header="🚀 已记下你的任务，请回复项目编号立即新建对话并执行：",
                        pending_prompt=rest_vt,
                        sender_userid=sender_userid,
                    )
                ]

        if norm in (
            "/projects",
            "项目",
            "查项目",
            "项目列表",
            "有哪些项目",
            "有什么项目",
            "所有项目",
            "看看项目",
            "项目和对话",
            "当前项目列表",
            "当前有什么项目",
            "有哪些对话项目",
        ):
            if bound_bot and bound_proj:
                return [
                    self._build_bound_project_conversations_reply(
                        bound_bot,
                        bound_proj,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                    )
                ]
            return [self._build_projects_summary(chat_key=chat_key, sender_userid=sender_userid)]

        # Drill down into project OR read-only peek conversation slot depending on current list mode:
        m_insp = _INSPECT_PROJ_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_insp and not quoted_target:
            explicit_proj_word = bool(m_insp.group(1) or m_insp.group(3) or m_insp.group(4))
            q_proj = (m_insp.group(2) or m_insp.group(3) or m_insp.group(4) or "").strip()
            q_clean = q_proj.strip("[]【】").rstrip("号").strip()
            cur_list_mode = load_last_list_mode(chat_key=view_key)
            if bound_bot and bound_proj:
                if (not explicit_proj_word) and q_clean.isdigit() and 1 <= int(q_clean) <= 12:
                    slot_num = int(q_clean)
                    chosen = self._resolve_conv_for_list_or_slot(
                        slot_num,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                        bound_proj=bound_proj,
                    )
                    if chosen:
                        return self._peek_conversation_detail(
                            chosen,
                            scoped_cfg,
                            slot_num,
                            chat_key=chat_key,
                            bot_id=bot_id,
                            sender_userid=sender_userid,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                        )
                    return [f"还没有编号 [{slot_num}] 的本项目对话，发「列表」看看现有编号吧。"]
                if q_proj and (len(q_proj) <= 28 or q_proj.lower().startswith("id:")):
                    if self._query_matches_bound_project(q_proj, bound_proj, chat_key=ukey):
                        return [
                            self._build_bound_project_conversations_reply(
                                bound_bot,
                                bound_proj,
                                chat_key=chat_key,
                                sender_userid=sender_userid,
                            )
                        ]
                    if explicit_proj_word or q_proj.lower().startswith("id:"):
                        return [self._cross_project_block_reply(bound_bot, bound_proj, q_proj)]
                    other_hits = self._match_projects(q_proj, chat_key=ukey, strict_name_only=True)
                    if other_hits:
                        return [self._cross_project_block_reply(bound_bot, bound_proj, q_proj)]
            else:
                if (not explicit_proj_word) and q_clean.isdigit() and 1 <= int(q_clean) <= 12 and cur_list_mode != "projects":
                    slot_num = int(q_clean)
                    chosen = self._resolve_conv_for_list_or_slot(
                        slot_num,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                    )
                    if chosen:
                        return self._peek_conversation_detail(
                            chosen,
                            scoped_cfg,
                            slot_num,
                            chat_key=chat_key,
                            bot_id=bot_id,
                            sender_userid=sender_userid,
                        )
                if q_proj and (len(q_proj) <= 28 or q_proj.lower().startswith("id:")):
                    proj_convs = self._build_project_conversations(
                        q_proj,
                        chat_key=chat_key,
                        exact_only=(not explicit_proj_word),
                        sender_userid=sender_userid,
                    )
                    if proj_convs:
                        return [proj_convs]
                    if explicit_proj_word and q_clean.isdigit():
                        return ["❌ 该项目编号已失效或列表已刷新，请重新发送「项目」查看最新列表。"]

        if norm in (
            "/list",
            "列表",
            "对话列表",
            "任务列表",
            "有哪些对话",
            "看看对话",
            "最近对话",
            *_SWITCH_CONV_MENU_CMDS,
        ) or low.startswith("/list "):
            if bound_bot and bound_proj:
                return [
                    self._build_bound_project_conversations_reply(
                        bound_bot,
                        bound_proj,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                    )
                ]
            is_switch_menu = norm in _SWITCH_CONV_MENU_CMDS
            live = self._list_live_conversations_cached(page_size=12)
            projects = load_antigravity_projects()
            pinned = load_pinned_slots()
            if live:
                reg_snapshot = load_conversation_registry()
                conv_rows: list[dict[str, Any]] = []
                meta_batch: list[dict[str, Any]] = []
                slot_batch: list[tuple[int, str]] = []
                display_entries: list[tuple[int, str, str, str]] = []
                for c in live[:8]:
                    cid = str(c.get("id") or "").strip()
                    if not cid:
                        continue
                    idx = len(conv_rows) + 1
                    meta_c = c.get("metadata") or {}
                    ann = c.get("annotations") or {}
                    st = c.get("state") or {}
                    pid = str(meta_c.get("projectId") or "")
                    pinfo = projects.get(pid)
                    pname = pinfo["name"] if pinfo else (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "")
                    disp_pname = pinfo["name"] if pinfo else ("独立对话" if pid == "outside-of-project" else "")
                    ppath = (pinfo or {}).get("primary_path") or ""
                    raw_t = str(ann.get("title") or st.get("summary") or "未命名对话").strip()
                    title = (raw_t.splitlines() or ["未命名对话"])[0][:80]
                    existing = reg_snapshot.get(cid)
                    ws_p = ppath or (existing or {}).get("workspace_path", "")
                    meta_batch.append(
                        {
                            "conv_id": cid,
                            "workspace_name": pname or (existing or {}).get("project_name", ""),
                            "workspace_path": ws_p,
                            "title": title,
                            "project_id": pid,
                        }
                    )
                    slot_batch.append((idx, cid))
                    conv_rows.append({"id": cid, "project_id": pid, "project_name": pname, "workspace_path": ws_p, "title": title})
                    proj_tag = f"📁{disp_pname} · " if disp_pname else ""
                    rs = str(st.get("runState") or "")
                    run_tag = " ⏳" if rs == "RUN_STATE_RUNNING" else (" ⏸️" if rs == "RUN_STATE_WAITING_FOR_USER" else "")
                    display_entries.append((idx, proj_tag, title, run_tag))
                if meta_batch:
                    batch_record_conversation_metas(meta_batch)
                bound_map = batch_set_conv_slots(slot_batch, respect_pinned=True) if slot_batch else {}
                hdr_list = (
                    "🔀 请选择要切换为前台目标的对话（点击下方按钮，或发「切到 编号 / 切到 #短ID」）："
                    if is_switch_menu
                    else "📚 最近对话（发「切到1」或直接发「1 你的要求」即可操控本列表对应对话）："
                )
                lines = [hdr_list]
                for idx, proj_tag, title, run_tag in display_entries:
                    pin_note = " (固定槽已保留)" if (idx in pinned and not bound_map.get(idx, False)) else ""
                    lines.append(f"[{idx}] {proj_tag}{title}{run_tag}{pin_note}")
                save_last_convs(conv_rows, chat_key=view_key)
                save_last_list_mode("recent_convs", chat_key=view_key)
                self._set_reply_card(chat_key, build_recent_convs_card(conv_rows))
                return ["\n".join(lines)]

            items = self.list_conversations(limit=8)
            if not items:
                return ["暂时没找到历史对话，直接发消息就会为你新建一个。"]
            fallback_rows: list[dict[str, Any]] = []
            slot_batch_fb: list[tuple[int, str]] = []
            fb_display: list[tuple[int, str, str]] = []
            for idx, it in enumerate(items, 1):
                slot_batch_fb.append((idx, it["id"]))
                meta = get_conversation_meta(it["id"]) or {}
                proj = f"📁{meta['project_name']} · " if meta.get("project_name") else ""
                fb_display.append((idx, proj, it["title"][:30]))
                fallback_rows.append(
                    {
                        "id": it["id"],
                        "project_id": str(meta.get("project_id") or ""),
                        "project_name": str(meta.get("project_name") or ""),
                        "workspace_path": str(meta.get("workspace_path") or ""),
                        "title": it["title"],
                    }
                )
            bound_fb = batch_set_conv_slots(slot_batch_fb, respect_pinned=True) if slot_batch_fb else {}
            hdr_fb = (
                "🔀 请选择要切换为前台目标的对话（点击下方按钮，或发「切到 编号」）："
                if is_switch_menu
                else "📚 最近对话（发「切到1」或直接发「1 你的要求」即可操控本列表对应对话）："
            )
            lines = [hdr_fb]
            for idx, proj, short_t in fb_display:
                pin_note = " (固定槽已保留)" if (idx in pinned and not bound_fb.get(idx, False)) else ""
                lines.append(f"[{idx}] {proj}{short_t}{pin_note}")
            save_last_convs(fallback_rows, chat_key=view_key)
            save_last_list_mode("recent_convs", chat_key=view_key)
            self._set_reply_card(chat_key, build_recent_convs_card(fallback_rows))
            return ["\n".join(lines)]

        # Explicit fixed-slot switch: "切到固定 1" / "固定槽 1" / "槽位 2" -> strictly global slot!
        m_sw_fix = _SWITCH_FIXED_SLOT_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_sw_fix and not quoted_target:
            if bound_bot and bound_proj:
                return [
                    f"ℹ️ 专属机器人「{bound_bot['name']}」使用本项目独立对话列表，不使用主机器人的全局固定槽位。"
                ]
            slot_fix = int(m_sw_fix.group(1) or m_sw_fix.group(2))
            chosen_fix = self._resolve_conv_by_slot(slot_fix)
            if not chosen_fix:
                return [f"固定槽位 [{slot_fix}] 当前为空，发「编号」查看当前槽位映射。"]
            return self._select_and_show_conversation(
                chosen_fix,
                scoped_cfg,
                slot_fix,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                explicit_switch=True,
            )

        # Explicit switch by #short_id: "切到 #sid" / "切换 #sid" / "切换到 #sid"
        m_sw_hash = _SWITCH_HASH_RE.match(text.strip(_STRIP_PUNCT_CHARS))
        if m_sw_hash and not quoted_target:
            sw_pref = m_sw_hash.group(1)
            chosen_sh = self._resolve_conv_by_prefix(sw_pref)
            if not chosen_sh:
                return [f"没找到对应对话 `#{sw_pref}`，发「列表」看看现有对话吧。"]
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen_sh.get("project_id") or ""),
                workspace_path=str(chosen_sh.get("workspace_path") or ""),
                project_name=str(chosen_sh.get("project_name") or ""),
                conv_id=str(chosen_sh.get("id") or ""),
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{sw_pref}")]
            return self._select_and_show_conversation(
                chosen_sh,
                scoped_cfg,
                0,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                explicit_switch=True,
            )

        # Natural slot switch without prompt: "切到1" / "切换2" / "选3" (supports 1..12) -> explicit foreground switch!
        m_sw = _SWITCH_SLOT_ONLY_RE.match(text)
        if m_sw and not quoted_target:
            slot_num = int(m_sw.group(1))
            chosen = self._resolve_conv_for_list_or_slot(
                slot_num,
                chat_key=chat_key,
                sender_userid=sender_userid,
                bound_proj=bound_proj,
            )
            if not chosen:
                return [f"还没有编号 [{slot_num}] 的项目/对话，发「项目」或「列表」看看现有编号吧。"]
            return self._select_and_show_conversation(
                chosen,
                scoped_cfg,
                slot_num,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                explicit_switch=True,
            )

        if low.startswith("/use "):
            prefix = text[5:].strip().lstrip("#＃")
            chosen = (
                self._resolve_conv_for_list_or_slot(
                    int(prefix),
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                    bound_proj=bound_proj,
                )
                if prefix.isdigit() and 1 <= int(prefix) <= 12
                else self._resolve_conv_by_prefix(prefix)
            )
            if not chosen:
                return [f"没找到对应对话 `{prefix}`，发「列表」看看现有编号吧。"]
            if bound_bot and bound_proj and not self._is_in_bound_project(
                bound_proj,
                project_id=str(chosen.get("project_id") or ""),
                workspace_path=str(chosen.get("workspace_path") or ""),
                project_name=str(chosen.get("project_name") or ""),
                conv_id=str(chosen.get("id") or ""),
            ):
                return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{prefix}")]
            sn_arg = int(prefix) if (prefix.isdigit() and 1 <= int(prefix) <= 12) else 0
            return self._select_and_show_conversation(
                chosen,
                scoped_cfg,
                sn_arg,
                chat_key=chat_key,
                bot_id=bot_id,
                sender_userid=sender_userid,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                explicit_switch=True,
            )

        m_proj = _SWITCH_PROJ_RE.match(text)
        if m_proj:
            q = m_proj.group(1).strip()
            if bound_bot and bound_proj:
                if self._query_matches_bound_project(q, bound_proj, chat_key=ukey):
                    upd_same: dict[str, Any] = {
                        "remote_conv_id": "",
                        "remote_conv_state": "awaiting_new",
                        "remote_project_id": bound_proj["project_id"],
                        "remote_project_name": bound_proj["project_name"],
                    }
                    if bound_proj.get("workspace_path") and Path(bound_proj["workspace_path"]).is_dir():
                        upd_same["remote_cwd"] = bound_proj["workspace_path"]
                    self._bump_scoped_selection(
                        upd_same,
                        bot_id=bot_id,
                        bound_bot=bound_bot,
                        bound_proj=bound_proj,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                    )
                    save_last_list_mode("convs", chat_key=view_key)
                    return [
                        f"✅ 当前专属机器人已锁定在项目：📁 {bound_proj['project_name']}\n"
                        "下一条消息将在这个项目里开新对话。"
                    ]
                return [self._cross_project_block_reply(bound_bot, bound_proj, q)]
            found = self._find_project_dir(q)
            if not found:
                return [f"❌ 没找到名为「{q}」的项目，发「项目」可以查看全部项目列表。"]
            pname, found_dir = found
            matched_pid, _ = self._match_project_id_for_cwd(str(found_dir), preferred_project_name=pname)
            self._bump_scoped_selection(
                {
                    "remote_cwd": str(found_dir),
                    "remote_conv_id": "",
                    "remote_conv_state": "awaiting_new",
                    "remote_project_id": matched_pid,
                    "remote_project_name": pname,
                },
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            save_last_list_mode("convs", chat_key=view_key)
            return [f"✅ 收到！已切换到项目：\n📁 {pname} ({found_dir})\n下一条消息将在这个项目里开新对话。"]

        if low.startswith("/mode "):
            mval = text[6:].strip().lower()
            if mval not in ("auto", "accept-edits", "plan"):
                return ["❌ 模式仅支持：auto、accept-edits、plan"]
            update_config_fields({"remote_mode_agy": mval})
            engine = str(cfg.get("remote_exec_engine") or "desktop").strip().lower()
            if engine == "desktop":
                return [
                    f"✅ 已保存 CLI 备用执行模式为：{mval}\n"
                    f"⚠️ 注意：当前为「桌面直连」引擎，桌面端请求暂不支持传入 {mval} 模式；该模式仅在切换至「CLI 引擎」或离线回退 CLI 时生效。\n"
                    f"👉 如需按 {mval} 限制运行，请发「设置」将执行引擎切换为 CLI。"
                ]
            return [f"✅ 收到！已切换 CLI 执行模式为：{mval}（下次任务立即生效）。"]

        if low == "/model" or low.startswith("/model "):
            val = text[6:].strip() if len(text) > 6 else ""
            if not val:
                cur_disp = format_model_display(str(cfg.get("remote_model") or ""))
                def_disp = format_model_display(DEFAULT_REMOTE_MODEL)
                return [
                    f"当前模型：{cur_disp}\n"
                    f"默认模型：{def_disp}\n"
                    "发 `/model default` 可恢复客户端默认模型，或发 `/model <模型ID>` 指定模型。"
                ]
            if not is_valid_remote_model_id(val):
                return [f"❌ 无效的模型标识「{val[:40]}」（仅允许字母、数字及 ._:/()-，且不能以 - 开头）。"]
            new_model = normalize_remote_model(val)
            update_config_fields({"remote_model": new_model})
            return [f"✅ 收到！已设置模型为：{format_model_display(new_model)}"]

        prompt = text
        want_new_conv = False

        # 1) Strip optional project/slot/hash prefix first (skipped if already locked by an immutable quoted target!)
        if not quoted_target:
            cur_list_mode = load_last_list_mode(chat_key=view_key)
            chosen_prefix: dict[str, Any] | None = None

            # Explicit fixed-slot dispatch: "固定槽 1 xxx" / "槽位 2 xxx" / "切到固定 1 xxx"
            m_fix_disp = _DISPATCH_FIXED_SLOT_RE.match(text)
            if m_fix_disp:
                if bound_bot and bound_proj:
                    return [
                        f"ℹ️ 专属机器人「{bound_bot['name']}」使用本项目独立对话列表，不使用主机器人的全局固定槽位。"
                    ]
                slot_fd = int(m_fix_disp.group(1))
                rest_fd = m_fix_disp.group(2).strip()
                chosen_fd = self._resolve_conv_by_slot(slot_fd)
                if not chosen_fd:
                    return [f"固定槽位 [{slot_fd}] 当前为空，发「编号」查看当前槽位映射。"]
                chosen_prefix = chosen_fd
                prompt = rest_fd

            # When user just viewed 「项目」, leading project index ("2 新对话 xxx" / "2 提任务 xxx" / "10 新对话 xxx")
            # resolves directly from last_projects (supports >9 projects & immune to pinned conversation slots!)
            if chosen_prefix is None and (not bound_bot) and cur_list_mode == "projects":
                m_pidx = _PROJ_INDEX_PREFIX_RE.match(text)
                if m_pidx and m_pidx.group(3):
                    p_idx = int(m_pidx.group(1))
                    sep_p = m_pidx.group(2) or ""
                    rest_p = m_pidx.group(3).strip()
                    has_punct_p = any(ch in sep_p for ch in (":", "：", ",", "，", "、"))
                    is_list_p = bool(p_idx == 1 and "、" in sep_p and _looks_like_numbered_list(text))
                    if (not is_list_p) and (has_punct_p or not _MEASURE_PREFIX_RE.match(rest_p)):
                        last_projs = load_last_projects(chat_key=view_key)
                        if 1 <= p_idx <= len(last_projs):
                            row_p = last_projs[p_idx - 1]
                            m_p_verb = _VERB_TASK_CMD_RE.match(rest_p)
                            m_p_new = _NEW_CONV_RE.match(rest_p)
                            if m_p_verb or m_p_new:
                                task_p = (
                                    (m_p_verb.group(1) if m_p_verb else m_p_new.group(1)) or ""
                                ).strip()
                                if task_p:
                                    return self._dispatch_new_project_task(
                                        proj=row_p,
                                        prompt=task_p,
                                        cfg=cfg,
                                        send_ack=send_ack,
                                        source_chatid=source_chatid,
                                        sender_userid=sender_userid,
                                        bot_id=bot_id,
                                        chat_key=chat_key,
                                        consume_staged_media=consume_staged_media,
                                        chattype=chattype,
                                        expected_media_batch_id=expected_media_batch_id,
                                        on_target_resolved=on_target_resolved,
                                    )
                                return [
                                    self._select_project_for_new_task(
                                        row_p,
                                        chat_key=chat_key,
                                        sender_userid=sender_userid,
                                    )
                                ]
                            chosen_prefix = {
                                "id": str(row_p.get("conv_id") or "").strip(),
                                "project_id": str(row_p.get("project_id") or "").strip(),
                                "project_name": str(row_p.get("project_name") or "").strip(),
                                "workspace_path": str(row_p.get("workspace_path") or "").strip(),
                                "title": str(row_p.get("title") or "").strip(),
                            }
                            prompt = rest_p

            if chosen_prefix is None:
                m_br = _BRACKET_SLOT_RE.match(text)
                m_hash = _HASH_TARGET_RE.match(text)
                m_dig = _DIGIT_SLOT_RE.match(text)

                def _resolve_idx_in_mode(slot_n: int) -> dict[str, Any] | None:
                    return self._resolve_conv_for_list_or_slot(
                        slot_n,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                        bound_proj=bound_proj,
                    )

                def _allow_two_digit_slot(slot_n: int) -> bool:
                    if slot_n <= 9:
                        return True
                    if cur_list_mode not in ("running_convs", "recent_convs", "project_convs"):
                        return False
                    return len(load_last_convs(chat_key=view_key)) >= slot_n

                if m_br:
                    slot_num = int(m_br.group(1))
                    if _allow_two_digit_slot(slot_num):
                        br_prompt_body = m_br.group(2).strip()
                        conflict_cands = self._detect_slot_conflict(
                            slot_num,
                            chat_key=chat_key,
                            sender_userid=sender_userid,
                            bracketed=True,
                            bound_proj=bound_proj,
                        )
                        if conflict_cands:
                            return self._trigger_slot_conflict_confirm(
                                slot_num=slot_num,
                                prompt=br_prompt_body,
                                candidates=conflict_cands,
                                cfg=scoped_cfg,
                                chat_key=chat_key,
                                sender_userid=sender_userid,
                                active_cwd=active_cwd,
                                active_proj_id=active_proj_id,
                                active_proj_name=active_proj_name,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                            )
                        chosen_prefix = _resolve_idx_in_mode(slot_num)
                        if chosen_prefix:
                            prompt = br_prompt_body
                elif m_hash:
                    prefix, target_prompt = m_hash.group(1), m_hash.group(2).strip()
                    chosen_prefix = self._resolve_conv_by_prefix(prefix)
                    if not chosen_prefix:
                        return [f"❌ 未找到会话 #{prefix}，发「列表」看看现有编号吧。"]
                    if bound_bot and bound_proj and not self._is_in_bound_project(
                        bound_proj,
                        project_id=str(chosen_prefix.get("project_id") or ""),
                        workspace_path=str(chosen_prefix.get("workspace_path") or ""),
                        project_name=str(chosen_prefix.get("project_name") or ""),
                        conv_id=str(chosen_prefix.get("id") or ""),
                    ):
                        return [self._cross_project_block_reply(bound_bot, bound_proj, f"会话 #{prefix}")]
                    prompt = target_prompt
                elif m_dig and not _looks_like_numbered_list(text):
                    slot_num = int(m_dig.group(1))
                    sep = m_dig.group(2)
                    rest = m_dig.group(3).strip()
                    has_punct = any(ch in sep for ch in (":", "：", ",", "，", "、"))
                    if _allow_two_digit_slot(slot_num) and (has_punct or not _MEASURE_PREFIX_RE.match(rest)):
                        conflict_cands_dig = self._detect_slot_conflict(
                            slot_num,
                            chat_key=chat_key,
                            sender_userid=sender_userid,
                            bracketed=False,
                            bound_proj=bound_proj,
                        )
                        if conflict_cands_dig:
                            return self._trigger_slot_conflict_confirm(
                                slot_num=slot_num,
                                prompt=rest,
                                candidates=conflict_cands_dig,
                                cfg=scoped_cfg,
                                chat_key=chat_key,
                                sender_userid=sender_userid,
                                active_cwd=active_cwd,
                                active_proj_id=active_proj_id,
                                active_proj_name=active_proj_name,
                                bound_bot=bound_bot,
                                bound_proj=bound_proj,
                            )
                        chosen_prefix = _resolve_idx_in_mode(slot_num)
                        if chosen_prefix:
                            prompt = rest

            if chosen_prefix:
                active_cid = str(chosen_prefix.get("id") or "").strip()
                cw = str(chosen_prefix.get("workspace_path") or (bound_proj or {}).get("workspace_path") or "").strip()
                active_cwd = cw if (cw and Path(cw).is_dir()) else ""
                active_proj_id = str(chosen_prefix.get("project_id") or (bound_proj or {}).get("project_id") or "").strip()
                active_proj_name = str(chosen_prefix.get("project_name") or (bound_proj or {}).get("project_name") or "").strip()
                quoted_target = chosen_prefix

        # 1b) If the post-prefix prompt is 「全文」/「看全文」 (e.g. "4 全文" or "[4] 看全文"), return full latest reply!
        if prompt.strip(_STRIP_PUNCT_CHARS).lower() in _FULL_REPLY_CMDS:
            if not active_cid:
                return ["未找到对应对话，请发「项目」或「列表」查看现有编号。"]
            proj_name, conv_title, sn = self._resolve_target_meta(
                active_cid,
                active_cwd,
                use_global_slot=(bound_bot is None),
                bound_proj=bound_proj,
            )
            return [
                self._format_latest_reply_full(
                    active_cid,
                    proj_name,
                    conv_title,
                    sn,
                    chat_key=chat_key,
                    project_id=active_proj_id,
                )
            ]

        # 2) Check if the (remaining) prompt is a file-send request (e.g., "把 main.pdf 发给我", "发文件 1", "1 发文件 ch04.tex")!
        m_sf = _SEND_FILE_RE.match(prompt.strip(_STRIP_PUNCT_CHARS))
        if m_sf:
            explicit_q = (m_sf.group(1) or m_sf.group(2) or "").strip()
            soft_q = (m_sf.group(3) or "").strip()
            file_q = explicit_q if explicit_q else (soft_q if _looks_like_soft_file_query(soft_q) else "")
            if file_q and len(file_q) <= 260:
                return self._handle_send_file_request(
                    file_q,
                    active_cid,
                    active_cwd,
                    send_file_cb,
                    send_ack,
                    chat_key=chat_key,
                    project_id=active_proj_id,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                    allow_viewed_file_ctx=(not quoted_target),
                    sender_userid=sender_userid,
                    chattype=chattype,
                )

        # 3) Check if the (remaining) prompt asks to create a brand-new conversation!
        source_conv_id = active_cid
        source_meta = get_conversation_meta(source_conv_id) if source_conv_id else None
        source_proj_name = str(
            (quoted_target or {}).get("project_name")
            or (source_meta or {}).get("project_name")
            or active_proj_name
            or ""
        ).strip()
        source_proj_id = str(
            (quoted_target or {}).get("project_id")
            or (source_meta or {}).get("project_id")
            or active_proj_id
            or ""
        ).strip()

        m_new = _NEW_CONV_RE.match(prompt)
        if m_new:
            rest = (m_new.group(1) or "").strip()
            if (not quoted_target) and rest:
                m_new_proj_kw = re.match(r"^项目\s+([^\s:：,，]+)(?:[\s:：,，]+(.+))?$", rest, re.DOTALL)
                if m_new_proj_kw:
                    pq = m_new_proj_kw.group(1).strip()
                    tb = (m_new_proj_kw.group(2) or "").strip()
                    if bound_bot and bound_proj:
                        if not self._query_matches_bound_project(pq, bound_proj, chat_key=ukey):
                            return [self._cross_project_block_reply(bound_bot, bound_proj, pq)]
                        rest = tb
                    else:
                        matched_ps = self._match_projects(pq, chat_key=ukey)
                        return self._resolve_and_execute_project_task(
                            matches=matched_ps,
                            task_prompt=tb,
                            raw_proj_query=pq,
                            chat_key=chat_key,
                            cfg=cfg,
                            send_ack=send_ack,
                            source_chatid=source_chatid,
                            sender_userid=sender_userid,
                            bot_id=bot_id,
                            consume_staged_media=consume_staged_media,
                            chattype=chattype,
                            expected_media_batch_id=expected_media_batch_id,
                            on_target_resolved=on_target_resolved,
                        )
                else:
                    matched_ps, task_body, raw_q = self._split_leading_project_and_task(
                        rest,
                        chat_key=ukey,
                        strict_name_only=True,
                    )
                    if matched_ps:
                        if bound_bot and bound_proj:
                            in_bound_new = [
                                m
                                for m in matched_ps
                                if self._is_in_bound_project(
                                    bound_proj,
                                    project_id=str(m.get("project_id") or ""),
                                    workspace_path=str(m.get("workspace_path") or ""),
                                    project_name=str(m.get("project_name") or ""),
                                )
                            ]
                            if not in_bound_new:
                                return [self._cross_project_block_reply(bound_bot, bound_proj, raw_q)]
                            rest = task_body
                        else:
                            return self._resolve_and_execute_project_task(
                                matches=matched_ps,
                                task_prompt=task_body,
                                raw_proj_query=raw_q,
                                chat_key=chat_key,
                                cfg=cfg,
                                send_ack=send_ack,
                                source_chatid=source_chatid,
                                sender_userid=sender_userid,
                                bot_id=bot_id,
                                consume_staged_media=consume_staged_media,
                                chattype=chattype,
                                expected_media_batch_id=expected_media_batch_id,
                                on_target_resolved=on_target_resolved,
                            )

            want_new_conv = True
            active_cid = ""
            resolved_new_cwd = active_cwd
            src_pid = str((bound_proj or {}).get("project_id") or source_proj_id).strip()
            if bound_bot and bound_proj:
                source_proj_name = str(bound_proj.get("project_name") or source_proj_name).strip()
                if bound_proj.get("workspace_path") and Path(bound_proj["workspace_path"]).is_dir():
                    resolved_new_cwd = bound_proj["workspace_path"]
            if not src_pid and source_conv_id:
                src_pid = str(fetch_conversation_meta(source_conv_id).get("project_id") or "").strip()
            if src_pid == "outside-of-project":
                scratch_dir = Path.home() / ".gemini" / "antigravity" / "scratch"
                scratch_dir.mkdir(parents=True, exist_ok=True)
                resolved_new_cwd = str(scratch_dir)
                source_proj_name = UNASSIGNED_PROJECT_NAME
            elif src_pid:
                pinfo_src = load_antigravity_projects().get(src_pid) or {}
                pp_src = str(pinfo_src.get("primary_path") or "").strip()
                if pp_src and Path(pp_src).is_dir():
                    resolved_new_cwd = pp_src
                if pinfo_src.get("name"):
                    source_proj_name = str(pinfo_src["name"])
            active_cwd = resolved_new_cwd
            source_proj_id = src_pid
            active_proj_id = src_pid
            active_proj_name = source_proj_name

            save_last_list_mode("convs", chat_key=view_key)
            with self._state_lock:
                self._files_view_ctx.pop(ukey, None)
            upd_new: dict[str, Any] = {
                "remote_conv_id": "",
                "remote_conv_state": "awaiting_new",
                "remote_project_id": src_pid,
                "remote_project_name": source_proj_name,
                "remote_cwd": active_cwd if (active_cwd and Path(active_cwd).is_dir()) else "",
            }
            scoped_cfg = self._bump_scoped_selection(
                upd_new,
                bot_id=bot_id,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            if not rest:
                proj_name = source_proj_name or self._resolve_target_meta(
                    "",
                    active_cwd,
                    use_global_slot=(bound_bot is None),
                    bound_proj=bound_proj,
                )[0]
                return [f"✅ 收到！已开启新对话。\n📁 当前项目：{proj_name}\n直接说出你想做的事就行。"]
            prompt = rest

        # Any task dispatch resets stale list mode (e.g. "files"/"projects") back to "convs"
        save_last_list_mode("convs", chat_key=view_key)

        # If a previously quoted image/file was staged without text and user now sends a bare follow-up,
        # check for multiple distinct staged target buckets first (never blindly merge or pick one!),
        # otherwise inherit the single staged quoted conversation target accurately.
        if (not want_new_conv) and (not quoted_target):
            mkey_in = self._media_state_key(chat_key, sender_userid)
            now_mt = time.time()
            active_media_buckets: list[tuple[str, dict[str, Any]]] = []
            with self._state_lock:
                bmap_in = self._prune_media_buckets_unlocked(mkey_in, now_mt)
                if len(bmap_in) >= 2:
                    active_media_buckets = sorted(
                        [(bk, dict(bv)) for bk, bv in bmap_in.items()],
                        key=lambda kv: float(kv[1].get("created_at") or 0.0),
                        reverse=True,
                    )
            if len(active_media_buckets) >= 2:
                media_cands: list[dict[str, Any]] = []
                for bk, bv in active_media_buckets[:4]:
                    qp_b = str(bv.get("quoted_prefix") or "").strip()
                    res_b = self._resolve_staged_quoted_prefix(qp_b) if qp_b else None
                    if not res_b:
                        res_b = self._resolve_conv_by_prefix(bk)
                    cid_b = str((res_b or {}).get("id") or bk).strip()
                    meta_b = get_conversation_meta(cid_b) or {}
                    pid_b = str((res_b or {}).get("project_id") or meta_b.get("project_id") or "").strip()
                    ws_b = str((res_b or {}).get("workspace_path") or meta_b.get("workspace_path") or "").strip()
                    pname_b = str((res_b or {}).get("project_name") or meta_b.get("project_name") or "").strip()
                    if not pname_b and ws_b:
                        pname_b = Path(ws_b).name
                    title_b = str((res_b or {}).get("title") or meta_b.get("title") or f"对话 #{cid_b[:8]}").strip()
                    if bound_bot and bound_proj and not self._is_in_bound_project(
                        bound_proj,
                        project_id=pid_b,
                        workspace_path=ws_b,
                        project_name=pname_b,
                        conv_id=cid_b,
                    ):
                        continue
                    f_cnt = len(bv.get("files") or [])
                    media_cands.append(
                        {
                            "id": cid_b,
                            "project_id": pid_b,
                            "project_name": pname_b or "默认工作区",
                            "workspace_path": ws_b,
                            "title": title_b,
                            "tag": f"{f_cnt}个暂存附件",
                        }
                    )
                if len(media_cands) >= 2:
                    privacy_on_mt = bool(scoped_cfg.get("privacy_mode", False))
                    rc_card_mt = _call_with_supported_kwargs(
                        build_route_confirm_card,
                        "media_target_conflict",
                        prompt,
                        media_cands,
                        active_proj_name="",
                        privacy_mode=privacy_on_mt,
                    )
                    cards_on_mt = _cards_enabled(scoped_cfg)
                    with self._state_lock:
                        self._pending_route_confirm[ukey] = {
                            "prompt": prompt,
                            "candidates": media_cands,
                            "default_cwd": active_cwd,
                            "default_proj_id": source_proj_id,
                            "default_proj_name": source_proj_name,
                            "created_at": time.time(),
                            "reason": "media_target_conflict",
                            "owner_userid": (sender_userid or "").strip(),
                            "expected_media_batch_id": expected_media_batch_id,
                            "card_task_id": str((rc_card_mt or {}).get("task_id") or "") if cards_on_mt else "",
                        }
                    self._set_reply_card(chat_key, rc_card_mt if cards_on_mt else None)
                    return [
                        self._format_route_confirm_reply(
                            reason="media_target_conflict",
                            prompt=prompt,
                            candidates=media_cands,
                            active_cid=active_cid,
                            active_cwd=active_cwd,
                            active_proj_name=source_proj_name,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                            privacy_mode=privacy_on_mt,
                        )
                    ]

            staged_qp = self._peek_staged_inbound_quoted_prefix(chat_key, sender_userid=sender_userid)
            if staged_qp:
                q_staged = self._resolve_staged_quoted_prefix(staged_qp)
                if q_staged and (
                    not (bound_bot and bound_proj)
                    or self._is_in_bound_project(
                        bound_proj,
                        project_id=str(q_staged.get("project_id") or ""),
                        workspace_path=str(q_staged.get("workspace_path") or ""),
                        project_name=str(q_staged.get("project_name") or ""),
                        conv_id=str(q_staged.get("id") or ""),
                    )
                ):
                    quoted_target = q_staged
                    active_cid = str(q_staged.get("id") or "").strip()
                    q_ws_s = str(q_staged.get("workspace_path") or "").strip()
                    if q_ws_s and Path(q_ws_s).is_dir():
                        active_cwd = q_ws_s
                    active_proj_id = str(q_staged.get("project_id") or (bound_proj or {}).get("project_id") or "").strip()
                    active_proj_name = str(q_staged.get("project_name") or (bound_proj or {}).get("project_name") or "").strip()
                    source_conv_id = active_cid
                    source_proj_id = active_proj_id
                    source_proj_name = active_proj_name

        # 3b) Anti-misroute & deleted-conversation safety guards before dispatching!
        if not want_new_conv:
            privacy_on_rg = bool(scoped_cfg.get("privacy_mode", False))
            if not quoted_target:
                guard_hit = self._check_bare_message_route_guard(
                    active_cid=active_cid,
                    active_cwd=active_cwd,
                    active_proj_id=source_proj_id,
                    active_proj_name=source_proj_name,
                    cfg=scoped_cfg,
                    chat_key=chat_key,
                    bot_id=bot_id,
                    sender_userid=sender_userid,
                    bound_bot=bound_bot,
                    bound_proj=bound_proj,
                )
                if guard_hit is not None:
                    reason, cands, stale_min = guard_hit
                    rc_card = _call_with_supported_kwargs(
                        build_route_confirm_card,
                        reason,
                        prompt,
                        cands,
                        active_proj_name=source_proj_name,
                        privacy_mode=privacy_on_rg,
                    )
                    with self._state_lock:
                        self._pending_route_confirm[ukey] = {
                            "prompt": prompt,
                            "candidates": cands,
                            "default_cwd": active_cwd,
                            "default_proj_id": source_proj_id,
                            "default_proj_name": source_proj_name,
                            "created_at": time.time(),
                            "reason": reason,
                            "owner_userid": (sender_userid or "").strip(),
                            "expected_media_batch_id": expected_media_batch_id,
                            "card_task_id": str((rc_card or {}).get("task_id") or "") if _cards_enabled(scoped_cfg) else "",
                        }
                    self._set_reply_card(chat_key, rc_card)
                    return [
                        self._format_route_confirm_reply(
                            reason=reason,
                            prompt=prompt,
                            candidates=cands,
                            active_cid=active_cid,
                            active_cwd=active_cwd,
                            active_proj_name=source_proj_name,
                            stale_minutes=stale_min,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                            privacy_mode=privacy_on_rg,
                        )
                    ]
            elif active_cid and check_conversation_exists(active_cid) == "not_found":
                _bdir, local_tr_c, local_tr_f = self._resolve_conv_log_paths(active_cid)
                has_local_tr = bool((local_tr_c and local_tr_c.exists()) or (local_tr_f and local_tr_f.exists()) or get_cli_resume_id(active_cid))
                if not has_local_tr:
                    self._log(f"被引用的对话 #{active_cid[:8]} 在桌面端已删除且无本地记录，已拦截并提示确认")
                    cands = self._build_route_candidates(
                        active_cid=active_cid,
                        active_cwd=active_cwd,
                        active_proj_id=source_proj_id,
                        active_proj_name=source_proj_name,
                        chat_key=chat_key,
                        active_deleted=True,
                        bound_proj=bound_proj,
                    )
                    rc_card_q = _call_with_supported_kwargs(
                        build_route_confirm_card,
                        "deleted_quoted",
                        prompt,
                        cands,
                        active_proj_name=source_proj_name,
                        privacy_mode=privacy_on_rg,
                    )
                    with self._state_lock:
                        self._pending_route_confirm[ukey] = {
                            "prompt": prompt,
                            "candidates": cands,
                            "default_cwd": active_cwd,
                            "default_proj_id": source_proj_id,
                            "default_proj_name": source_proj_name,
                            "created_at": time.time(),
                            "reason": "deleted_quoted",
                            "owner_userid": (sender_userid or "").strip(),
                            "expected_media_batch_id": expected_media_batch_id,
                            "card_task_id": str((rc_card_q or {}).get("task_id") or "") if _cards_enabled(scoped_cfg) else "",
                        }
                    self._set_reply_card(chat_key, rc_card_q)
                    return [
                        self._format_route_confirm_reply(
                            reason="deleted_quoted",
                            prompt=prompt,
                            candidates=cands,
                            active_cid=active_cid,
                            active_cwd=active_cwd,
                            active_proj_name=source_proj_name,
                            bound_bot=bound_bot,
                            bound_proj=bound_proj,
                            privacy_mode=privacy_on_rg,
                        )
                    ]

        return self._dispatch_task_prompt(
            prompt=prompt,
            active_cid=active_cid,
            active_cwd=active_cwd,
            active_proj_id=active_proj_id,
            active_proj_name=active_proj_name,
            quoted_target=quoted_target,
            source_conv_id=source_conv_id,
            source_proj_id=source_proj_id,
            source_proj_name=source_proj_name,
            want_new_conv=want_new_conv,
            cfg=scoped_cfg,
            send_ack=send_ack,
            source_chatid=source_chatid,
            sender_userid=sender_userid,
            bot_id=bot_id,
            chat_key=chat_key,
            consume_staged_media=consume_staged_media,
            chattype=chattype,
            expected_media_batch_id=expected_media_batch_id,
            on_target_resolved=on_target_resolved,
        )

    @staticmethod
    def _compact_proj_key(text: str) -> str:
        return re.sub(r"[\s_\-]+", "", (text or "").strip().lower())

    def _match_projects(
        self,
        query: str,
        chat_key: str = "",
        pool: list[dict[str, Any]] | None = None,
        strict_name_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Resolve a project query (index, name, alias, or directory path) with strict tiering to avoid false matches."""
        raw = (query or "").strip().strip("[]【】「」\"'` ").strip()
        if not raw:
            return []

        all_projs = list(pool) if pool is not None else self._collect_all_projects(include_unassigned=True)

        # 1. Numeric index match (skipped in strict_name_only mode)
        if not strict_name_only:
            idx_clean = raw.lstrip("第").rstrip("号个").strip()
            if idx_clean.isdigit():
                idx_num = int(idx_clean)
                if pool is not None:
                    return [pool[idx_num - 1]] if 1 <= idx_num <= len(pool) else []
                last_mode = load_last_list_mode(chat_key=chat_key)
                last_projs = load_last_projects(chat_key=chat_key)
                if last_mode in ("projects", "pick_project_for_task") and 1 <= idx_num <= len(last_projs):
                    return [last_projs[idx_num - 1]]
                if 1 <= idx_num <= 9:
                    slot_item = self._resolve_conv_by_slot(idx_num)
                    if slot_item:
                        s_pid = str(slot_item.get("project_id") or "").strip()
                        s_ws = str(slot_item.get("workspace_path") or "").strip()
                        s_name = str(slot_item.get("project_name") or "").strip()
                        if not s_pid and slot_item.get("id"):
                            s_pid = str(fetch_conversation_meta(str(slot_item["id"])).get("project_id") or "").strip()
                        if not s_pid and s_ws:
                            s_pid, s_name = self._match_project_id_for_cwd(s_ws, preferred_project_name=s_name)
                        if s_pid or s_ws:
                            return [
                                {
                                    "project_id": s_pid,
                                    "project_name": s_name or (Path(s_ws).name if s_ws else "默认工作区"),
                                    "workspace_path": s_ws,
                                    "folders": [s_ws] if s_ws else [],
                                }
                            ]
                if 1 <= idx_num <= len(last_projs):
                    return [last_projs[idx_num - 1]]
                return []

        # 2. Unassigned / standalone alias match
        raw_low = raw.lower()
        if raw_low in ("独立", "独立对话", "无项目", "无所属项目", "scratch", "outside", "outside-of-project"):
            scratch_dir = str(Path.home() / ".gemini" / "antigravity" / "scratch")
            return [
                {
                    "project_id": "outside-of-project",
                    "project_name": UNASSIGNED_PROJECT_NAME,
                    "workspace_path": scratch_dir,
                    "folders": [scratch_dir],
                }
            ]

        # 3. Direct filesystem directory path (skipped in strict_name_only mode; restricted to registered projects/scratch)
        if not strict_name_only and (":" in raw or "\\" in raw or "/" in raw):
            if has_unsafe_windows_path_syntax(raw):
                return []
            try:
                cand_path = Path(raw).expanduser()
                ok_proj, pid_ok, pname_ok = self._is_allowed_project_path(cand_path)
                if ok_proj:
                    resolved_p = safe_resolve_path(cand_path)
                    if resolved_p is not None:
                        resolved = str(resolved_p)
                        pid, pname = self._match_project_id_for_cwd(resolved)
                        return [
                            {
                                "project_id": pid or pid_ok,
                                "project_name": pname or pname_ok or resolved_p.name,
                                "workspace_path": resolved,
                                "folders": [resolved],
                            }
                        ]
            except OSError:
                pass

        # 4. Tiered name & path matching
        variants: list[str] = [raw_low]
        if raw_low.endswith("项目") and len(raw_low) > 2:
            variants.append(raw_low[:-2].strip())
        if raw_low.startswith("项目") and len(raw_low) > 2:
            variants.append(raw_low[2:].strip())
        variants = [v for v in dict.fromkeys(variants) if v]

        def _entry_basenames(item: dict[str, Any]) -> list[str]:
            names: list[str] = []
            for f in list(item.get("folders") or []) + [str(item.get("workspace_path") or "")]:
                if f:
                    bn = Path(f).name.strip().lower()
                    if bn and bn not in names:
                        names.append(bn)
            return names

        # Tier 1: exact project name or folder basename match
        for v in variants:
            exact = [
                it
                for it in all_projs
                if str(it.get("project_name") or "").strip().lower() == v or v in _entry_basenames(it)
            ]
            if exact:
                return exact

        if strict_name_only:
            return []

        # Tier 2: case-insensitive substring on project_name
        for v in variants:
            if len(v) < 2:
                continue
            sub = [it for it in all_projs if v in str(it.get("project_name") or "").strip().lower()]
            if sub:
                return sub

        # Tier 3: compact (space/hyphen/underscore-insensitive) match on project_name
        for v in variants:
            cv = self._compact_proj_key(v)
            if len(cv) < 2:
                continue
            comp = [it for it in all_projs if cv in self._compact_proj_key(str(it.get("project_name") or ""))]
            if comp:
                return comp

        # Tier 4: substring match on folder paths
        for v in variants:
            if len(v) < 2:
                continue
            path_hits = [
                it
                for it in all_projs
                if any(
                    v in str(f or "").lower()
                    for f in (list(it.get("folders") or []) + [str(it.get("workspace_path") or "")])
                )
            ]
            if path_hits:
                return path_hits

        return []

    def _split_leading_project_and_task(
        self,
        rest: str,
        chat_key: str = "",
        pool: list[dict[str, Any]] | None = None,
        strict_name_only: bool = False,
    ) -> tuple[list[dict[str, Any]], str, str]:
        """Extract a leading target project and optional task body from text like '<proj>：<task>' or '<proj> <task>'."""
        s = (rest or "").strip()
        if not s:
            return [], "", ""

        all_projs = list(pool) if pool is not None else self._collect_all_projects(include_unassigned=True)

        # 1. Explicit colon / newline separation on the first line ("推送助手：修复单测")
        # In strict_name_only mode (e.g. "新对话 1: 检查接口"), forbid numeric indexes and raw paths before the colon,
        # while still allowing unambiguous project name substrings ("新对话 推送助手：验证心跳").
        m_sep = re.match(r"^([^\n:：]{1,36})[:：]\s*(.*)$", s, re.DOTALL)
        if m_sep:
            head = m_sep.group(1).strip()
            body = m_sep.group(2).strip()
            head_idx_clean = head.strip("[]【】「」\"'` ").lstrip("第").rstrip("号个").strip()
            head_blocked = strict_name_only and (
                head_idx_clean.isdigit() or ":" in head or "\\" in head or "/" in head
            )
            if not head_blocked:
                hits = self._match_projects(head, chat_key=chat_key, pool=all_projs, strict_name_only=False)
                if hits:
                    return hits, body, head

        # 2. Exact known project-name prefix (supports multi-word names like "My App 帮我检查")
        s_low = s.lower()
        ordered_projs = sorted(
            all_projs,
            key=lambda x: len(str(x.get("project_name") or "")),
            reverse=True,
        )
        for p in ordered_projs:
            pname = str(p.get("project_name") or "").strip()
            if not pname:
                continue
            plen = len(pname)
            if s_low.startswith(pname.lower()):
                if len(s) == plen:
                    return [p], "", pname
                next_ch = s[plen]
                if next_ch in " \t\r\n:：,，、":
                    tail = s[plen:].lstrip(" \t\r\n:：,，、")
                    return [p], tail, pname

        # 3. Whole string matches a project with no task body yet ("提任务 推送助手" / "新对话 platform")
        if "\n" not in s and len(s) <= 36:
            hits_whole = self._match_projects(s, chat_key=chat_key, pool=all_projs, strict_name_only=strict_name_only)
            if hits_whole:
                return hits_whole, "", s

        # 4. Whitespace-separated first token ("提任务 推送助手 帮我跑测试" / "提任务 2 帮我跑测试")
        m_tok = re.match(r"^([^\s:：,，]+)[\s,，、]+(.+)$", s, re.DOTALL)
        if m_tok:
            first_tok = m_tok.group(1).strip()
            tail = m_tok.group(2).strip()
            hits_tok = self._match_projects(first_tok, chat_key=chat_key, pool=all_projs, strict_name_only=strict_name_only)
            if hits_tok:
                return hits_tok, tail, first_tok

        return [], s, ""

    def _format_project_task_picker(
        self,
        projects: list[dict[str, Any]],
        header: str = "",
        pending_prompt: str = "",
    ) -> str:
        model_short = format_model_display(str(load_config().get("remote_model") or ""), short=True)
        head_line = header or f"🚀 请选择要新建对话的项目（默认模型：{model_short}）："
        lines = [head_line]
        if pending_prompt:
            preview = pending_prompt.replace("\n", " ").strip()[:120]
            lines.append(f"📋 待提任务：{preview}")
        lines.append("")
        for idx, r in enumerate(projects, 1):
            pname = str(r.get("project_name") or r.get("project_id") or "未命名项目")
            lines.append(f"[{idx}] 📁 {pname}")
        if pending_prompt:
            lines.append(f"\n👉 回复项目编号（1~{len(projects)}）立即新建对话并执行，回复「取消」放弃。")
        else:
            lines.append(
                "\n👉 直接回复「编号 任务内容」（如：1 帮我跑一下单测）一步新建并执行；\n"
                "也可先回「编号」（如：1）选中项目，下条再发任务；发「取消」退出。"
            )
        return "\n".join(lines)

    def _start_project_task_picker(
        self,
        chat_key: str = "",
        projects: list[dict[str, Any]] | None = None,
        header: str = "",
        pending_prompt: str = "",
        *,
        sender_userid: str = "",
    ) -> str:
        proj_list = list(projects) if projects is not None else self._collect_all_projects(include_unassigned=True)[:30]
        if not proj_list:
            return "暂时没有检测到可用项目，请先在 Antigravity 中打开一个项目后再试。"
        cfg_now = load_config()
        model_short = format_model_display(str(cfg_now.get("remote_model") or ""), short=True)
        include_task_form = _advanced_cards_enabled(cfg_now)
        ukey = self._user_state_key(chat_key, sender_userid)
        save_last_projects(proj_list, chat_key=ukey)
        save_last_list_mode("pick_project_for_task", chat_key=ukey)
        picker_card = _call_card_builder_compat(
            build_project_task_picker_card,
            proj_list,
            pending_prompt=pending_prompt,
            header=header,
            model_short=model_short,
            page=1,
            optional_kwargs={"include_task_form": include_task_form},
        )
        with self._state_lock:
            self._pending_task_form_prompt.pop(ukey, None)
            self._pending_project_task[ukey] = {
                "stage": "pick_project",
                "projects": proj_list,
                "pending_prompt": (pending_prompt or "").strip(),
                "header": header,
                "model_short": model_short,
                "selected_project": None,
                "owner_userid": (sender_userid or "").strip(),
                "created_at": time.time(),
                "card_task_id": str(picker_card.get("task_id") or ""),
            }
        self._set_reply_card(chat_key, picker_card, card_only=True)
        return self._format_project_task_picker(proj_list, header=header, pending_prompt=pending_prompt)

    def _select_project_for_new_task(
        self,
        proj: dict[str, Any],
        chat_key: str = "",
        *,
        bot_id: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        sender_userid: str = "",
    ) -> str:
        pid = str(proj.get("project_id") or "").strip()
        pname = str(proj.get("project_name") or "").strip()
        p_cwd = str(proj.get("workspace_path") or "").strip()
        if pid == "outside-of-project":
            pname = UNASSIGNED_PROJECT_NAME
        elif pid:
            pinfo = load_antigravity_projects().get(pid) or {}
            if pinfo.get("name"):
                pname = str(pinfo["name"])
        verified_cwd, cwd_err = self._resolve_verified_project_cwd(
            pid,
            p_cwd,
            pname,
            bound_proj=bound_proj,
            require_for_named_project=True,
        )
        if cwd_err:
            return cwd_err
        p_cwd = verified_cwd

        upd: dict[str, Any] = {
            "remote_conv_id": "",
            "remote_conv_state": "awaiting_new",
            "remote_project_id": pid,
            "remote_project_name": pname,
            "remote_cwd": p_cwd,
        }
        cfg_now = self._bump_scoped_selection(
            upd,
            bot_id=bot_id,
            bound_bot=bound_bot,
            bound_proj=bound_proj,
            chat_key=chat_key,
            sender_userid=sender_userid,
        )
        ukey = self._user_state_key(chat_key, sender_userid)
        save_last_list_mode("convs", chat_key=ukey)
        model_short = format_model_display(str(cfg_now.get("remote_model") or ""), short=True)
        sel_card = build_project_selected_card(pname or "默认工作区", project_id=pid, model_short=model_short)
        with self._state_lock:
            self._pending_route_confirm.pop(ukey, None)
            self._pending_task_form_prompt.pop(ukey, None)
            self._files_view_ctx.pop(ukey, None)
            self._pending_project_task[ukey] = {
                "stage": "await_prompt",
                "projects": [],
                "pending_prompt": "",
                "selected_project": {
                    "project_id": pid,
                    "project_name": pname,
                    "workspace_path": p_cwd,
                },
                "owner_userid": (sender_userid or "").strip(),
                "created_at": time.time(),
                "card_task_id": str(sel_card.get("task_id") or ""),
            }
        self._set_reply_card(chat_key, sel_card, card_only=True)
        return (
            f"✅ 已选中项目：📁 {pname or '默认工作区'}（将新建独立对话 · {model_short}）\n"
            "👉 请直接发送你的任务内容即可开始执行（发「取消」可取消）"
        )

    def _resolve_and_execute_project_task(
        self,
        matches: list[dict[str, Any]],
        task_prompt: str,
        raw_proj_query: str,
        chat_key: str,
        cfg: dict[str, Any],
        send_ack: Callable[[str], None] | None,
        source_chatid: str,
        sender_userid: str,
        bot_id: str,
        *,
        consume_staged_media: bool = True,
        chattype: str = "",
        expected_media_batch_id: str = "",
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[str]:
        ukey = self._user_state_key(chat_key, sender_userid)
        with self._state_lock:
            self._pending_route_confirm.pop(ukey, None)
        if len(matches) == 1:
            chosen = matches[0]
            if task_prompt:
                return self._dispatch_new_project_task(
                    proj=chosen,
                    prompt=task_prompt,
                    cfg=cfg,
                    send_ack=send_ack,
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    chat_key=chat_key,
                    consume_staged_media=consume_staged_media,
                    chattype=chattype,
                    expected_media_batch_id=expected_media_batch_id,
                    on_target_resolved=on_target_resolved,
                )
            return [self._select_project_for_new_task(chosen, chat_key=chat_key, sender_userid=sender_userid)]

        if len(matches) > 1:
            return [
                self._start_project_task_picker(
                    chat_key=chat_key,
                    projects=matches,
                    header=f"🔎 找到 {len(matches)} 个匹配「{raw_proj_query}」的项目，请回复编号确认：",
                    pending_prompt=task_prompt,
                    sender_userid=sender_userid,
                )
            ]

        not_found_hdr = (
            f"❌ 未找到名为「{raw_proj_query}」的项目，已暂存你的任务，请直接回复下方项目编号新建对话并执行："
            if task_prompt
            else f"❌ 未找到名为「{raw_proj_query}」的项目，请从下方选择目标项目："
        )
        return [
            self._start_project_task_picker(
                chat_key=chat_key,
                projects=None,
                header=not_found_hdr,
                pending_prompt=task_prompt,
                sender_userid=sender_userid,
            )
        ]

    def _dispatch_new_project_task(
        self,
        proj: dict[str, Any],
        prompt: str,
        cfg: dict[str, Any],
        send_ack: Callable[[str], None] | None,
        source_chatid: str,
        sender_userid: str,
        bot_id: str,
        chat_key: str,
        *,
        consume_staged_media: bool = True,
        chattype: str = "",
        expected_media_batch_id: str = "",
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[str]:
        """Atomically switch to the target project and create a brand-new conversation with the given task."""
        pid = str(proj.get("project_id") or "").strip()
        pname = str(proj.get("project_name") or "").strip()
        p_cwd = str(proj.get("workspace_path") or "").strip()
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, bot_id)
        ukey = self._user_state_key(chat_key, sender_userid)
        if pid == "outside-of-project":
            pname = UNASSIGNED_PROJECT_NAME
        elif pid:
            pinfo = load_antigravity_projects().get(pid) or {}
            if pinfo.get("name"):
                pname = str(pinfo["name"])

        verified_cwd, cwd_err = self._resolve_verified_project_cwd(
            pid,
            p_cwd,
            pname,
            bound_proj=bound_proj,
            require_for_named_project=True,
        )
        if cwd_err:
            with self._state_lock:
                self._pending_project_task.pop(ukey, None)
                self._pending_route_confirm.pop(ukey, None)
                self._pending_task_form_prompt.pop(ukey, None)
            return [cwd_err]
        p_cwd = verified_cwd

        save_last_list_mode("convs", chat_key=ukey)
        with self._state_lock:
            self._pending_project_task.pop(ukey, None)
            self._pending_route_confirm.pop(ukey, None)
            self._pending_task_form_prompt.pop(ukey, None)

        upd_new: dict[str, Any] = {
            "remote_conv_id": "",
            "remote_conv_state": "awaiting_new",
            "remote_project_id": pid,
            "remote_project_name": pname,
            "remote_cwd": p_cwd,
        }
        fresh_cfg = dict(
            self._bump_scoped_selection(
                upd_new,
                bot_id=bot_id,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
        )
        if isinstance(cfg, dict):
            if cfg.get("remote_model") is not None:
                fresh_cfg["remote_model"] = cfg["remote_model"]
            if cfg.get("remote_mode_agy") is not None:
                fresh_cfg["remote_mode_agy"] = cfg["remote_mode_agy"]

        return self._dispatch_task_prompt(
            prompt=prompt,
            active_cid="",
            active_cwd=p_cwd,
            active_proj_id=pid,
            active_proj_name=pname,
            quoted_target=None,
            source_conv_id="",
            source_proj_id=pid,
            source_proj_name=pname,
            want_new_conv=True,
            cfg=fresh_cfg,
            send_ack=send_ack,
            source_chatid=source_chatid,
            sender_userid=sender_userid,
            bot_id=bot_id,
            chat_key=chat_key,
            consume_staged_media=consume_staged_media,
            chattype=chattype,
            expected_media_batch_id=expected_media_batch_id,
            on_target_resolved=on_target_resolved,
        )

    @staticmethod
    def _parse_iso_ts(iso_str: str) -> float:
        return _parse_iso_timestamp_compat(iso_str)

    @staticmethod
    def _fmt_ts_hm(ts: float) -> str:
        if not ts or ts <= 0:
            return ""
        try:
            return datetime.fromtimestamp(ts).strftime("%H:%M")
        except Exception:
            return ""

    def _build_route_candidates(
        self,
        active_cid: str,
        active_cwd: str,
        active_proj_id: str,
        active_proj_name: str,
        chat_key: str = "",
        active_deleted: bool = False,
        max_items: int = 4,
        *,
        bound_proj: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Build a deduplicated candidate list (recent pushed -> live -> active bound) for 1-tap confirmation."""
        projects = load_antigravity_projects()
        candidates: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _enrich(
            cid: str,
            pid: str = "",
            pname: str = "",
            ws: str = "",
            title: str = "",
            tag: str = "",
            pushed_at: float = 0.0,
        ) -> dict[str, Any]:
            meta = get_conversation_meta(cid) or {}
            pid_u = (pid or "").strip() or str(meta.get("project_id") or "").strip()
            pinfo = projects.get(pid_u) if pid_u and pid_u != "outside-of-project" else None
            pname_u = (
                (pname or "").strip()
                or str((pinfo or {}).get("name") or "").strip()
                or (UNASSIGNED_PROJECT_NAME if pid_u == "outside-of-project" else "")
                or str(meta.get("project_name") or "").strip()
            )
            ws_u = (
                (ws or "").strip()
                or str((pinfo or {}).get("primary_path") or "").strip()
                or str(meta.get("workspace_path") or "").strip()
            )
            if not pname_u and ws_u:
                pname_u = Path(ws_u).name
            title_u = (title or "").strip() or str(meta.get("title") or "").strip() or f"对话 #{cid[:8]}"
            return {
                "id": cid,
                "project_id": pid_u,
                "project_name": pname_u or "默认工作区",
                "workspace_path": ws_u,
                "title": title_u,
                "tag": tag,
                "pushed_at": pushed_at,
            }

        recent_pushed = load_recent_pushed_convs(chat_key=chat_key, limit=6)
        for idx_p, p in enumerate(recent_pushed):
            cid = str(p.get("id") or "").strip()
            if not cid or cid in seen or (active_deleted and cid == active_cid):
                continue
            if bound_proj is not None and not self._is_in_bound_project(
                bound_proj,
                project_id=str(p.get("project_id") or ""),
                workspace_path=str(p.get("workspace_path") or ""),
                project_name=str(p.get("project_name") or ""),
                conv_id=cid,
            ):
                continue
            seen.add(cid)
            p_ts = float(p.get("pushed_at") or 0.0)
            hm = self._fmt_ts_hm(p_ts)
            base_tag = "最新推送" if idx_p == 0 else "近期推送"
            tag = f"{base_tag} {hm}".strip()
            candidates.append(
                _enrich(
                    cid,
                    pid=str(p.get("project_id") or ""),
                    pname=str(p.get("project_name") or ""),
                    ws=str(p.get("workspace_path") or ""),
                    title=str(p.get("title") or ""),
                    tag=tag,
                    pushed_at=p_ts,
                )
            )
            if len(candidates) >= max_items:
                break

        if len(candidates) < max_items:
            for c in list_live_conversations(page_size=25 if bound_proj else 12):
                cid = str(c.get("id") or "").strip()
                if not cid or cid in seen or (active_deleted and cid == active_cid):
                    continue
                meta_c = c.get("metadata") or {}
                ann = c.get("annotations") or {}
                st = c.get("state") or {}
                pid = str(meta_c.get("projectId") or "").strip()
                if bound_proj is not None and not self._is_in_bound_project(
                    bound_proj,
                    project_id=pid,
                    conv_id=cid,
                ):
                    continue
                seen.add(cid)
                ctitle = str(ann.get("title") or st.get("summary") or "").strip().splitlines()[0][:60] if (ann.get("title") or st.get("summary")) else ""
                hm = self._fmt_ts_hm(self._parse_iso_ts(str(st.get("updateTime") or "")))
                tag = f"桌面活跃 {hm}".strip()
                candidates.append(_enrich(cid, pid=pid, title=ctitle, tag=tag))
                if len(candidates) >= max_items:
                    break

        if active_cid and not active_deleted:
            found_active = next((it for it in candidates if it["id"] == active_cid), None)
            if found_active is not None:
                found_active["tag"] = f"{found_active['tag']} · 原默认绑定".strip(" ·")
            else:
                active_item = _enrich(
                    active_cid,
                    pid=active_proj_id,
                    pname=active_proj_name,
                    ws=active_cwd,
                    tag="原默认绑定",
                )
                if len(candidates) >= max_items:
                    candidates[-1] = active_item
                else:
                    candidates.append(active_item)

        return candidates[:max_items]

    def _check_bare_message_route_guard(
        self,
        active_cid: str,
        active_cwd: str,
        active_proj_id: str,
        active_proj_name: str,
        cfg: dict[str, Any],
        chat_key: str = "",
        *,
        bot_id: str = "",
        sender_userid: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> tuple[str, list[dict[str, Any]], int] | None:
        """Detect deleted bound conv, interleaved pushes from other convs, or stale bindings on bare messages."""
        conv_state = str(cfg.get("remote_conv_state") or "unbound").strip()
        sel_at = float(cfg.get("remote_selection_at") or 0.0)
        sel_ver = int(cfg.get("remote_selection_version") or 0)
        fsk = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
        recent_pushed = load_recent_pushed_convs(chat_key=chat_key, limit=6)
        # UX 2: Backgrounded conversations NEVER interrupt or hijack the user's foreground!
        recent_pushed = [
            p
            for p in recent_pushed
            if not p.get("background")
            and not is_conv_backgrounded(str(p.get("id") or ""), scope_key=fsk, bot_id=bot_id)
            and not is_conv_backgrounded(str(p.get("id") or ""), bot_id=bot_id)
        ]
        if bound_proj is not None:
            recent_pushed = [
                p
                for p in recent_pushed
                if self._is_in_bound_project(
                    bound_proj,
                    project_id=str(p.get("project_id") or ""),
                    workspace_path=str(p.get("workspace_path") or ""),
                    project_name=str(p.get("project_name") or ""),
                    conv_id=str(p.get("id") or ""),
                )
            ]

        if not active_cid:
            if conv_state == "awaiting_new":
                return None
            if conv_state == "unbound" and recent_pushed:
                has_newer = (
                    any(float(p.get("pushed_at") or 0.0) > sel_at for p in recent_pushed)
                    if sel_at > 0
                    else True
                )
                if has_newer:
                    self._log("当前未绑定对话但存在近期推送记录，已拦截裸消息等待目标确认")
                    cands = self._build_route_candidates(
                        active_cid="",
                        active_cwd=active_cwd,
                        active_proj_id=active_proj_id,
                        active_proj_name=active_proj_name,
                        chat_key=chat_key,
                        active_deleted=False,
                        bound_proj=bound_proj,
                    )
                    return "unbound_with_pushes", cands, 0
            return None

        # 1) Bound conversation deleted on Desktop -> auto-unbind & ask confirmation
        if check_conversation_exists(active_cid) == "not_found" and not self._is_live_cli_conversation(active_cid):
            self._update_scoped_selection_if_version(
                sel_ver,
                {
                    "remote_conv_id": "",
                    "remote_conv_state": "unbound",
                },
                bot_id=bot_id,
                bound_bot=bound_bot,
                chat_key=chat_key,
                sender_userid=sender_userid,
            )
            self._log(f"原默认绑定对话 #{active_cid[:8]} 在桌面端已被删除，已自动解绑并拦截裸消息")
            cands = self._build_route_candidates(
                active_cid=active_cid,
                active_cwd=active_cwd,
                active_proj_id=active_proj_id,
                active_proj_name=active_proj_name,
                chat_key=chat_key,
                active_deleted=True,
                bound_proj=bound_proj,
            )
            return "deleted_bound", cands, 0

        # 2) Interleaved push from ANOTHER conversation after the current target was selected
        other_pushed = [
            p
            for p in recent_pushed
            if str(p.get("id") or "").strip() not in ("", active_cid)
            and float(p.get("pushed_at") or 0.0) > sel_at
        ]
        if other_pushed:
            self._log(
                f"检测到其它对话在选定后推送过新通知，已拦截裸消息等待目标确认 "
                f"(默认=#{active_cid[:8]}, 最新推送=#{str(other_pushed[0].get('id') or '')[:8]})"
            )
            cands = self._build_route_candidates(
                active_cid=active_cid,
                active_cwd=active_cwd,
                active_proj_id=active_proj_id,
                active_proj_name=active_proj_name,
                chat_key=chat_key,
                active_deleted=False,
                bound_proj=bound_proj,
            )
            return "interleaved_push", cands, 0

        # 3) Stale binding (> 15 min) with other pushed or newer desktop-active conversations
        now_ts = time.time()
        if sel_at > 0 and (now_ts - sel_at) > BARE_MSG_STALE_SEC:
            has_other = any(str(p.get("id") or "").strip() not in ("", active_cid) for p in recent_pushed)
            if not has_other:
                for c in list_live_conversations(page_size=25 if bound_proj else 12):
                    cid = str(c.get("id") or "").strip()
                    if cid and cid != active_cid:
                        if bound_proj is not None:
                            c_pid = str((c.get("metadata") or {}).get("projectId") or "").strip()
                            if not self._is_in_bound_project(bound_proj, project_id=c_pid, conv_id=cid):
                                continue
                        upd_ts = self._parse_iso_ts(str((c.get("state") or {}).get("updateTime") or ""))
                        if upd_ts > sel_at:
                            has_other = True
                            break
            if has_other:
                stale_min = max(1, int((now_ts - sel_at) // 60))
                self._log(
                    f"当前默认绑定 (#{active_cid[:8]}) 已超过 {stale_min} 分钟未操作且存在其它活跃对话，已拦截裸消息等待确认"
                )
                cands = self._build_route_candidates(
                    active_cid=active_cid,
                    active_cwd=active_cwd,
                    active_proj_id=active_proj_id,
                    active_proj_name=active_proj_name,
                    chat_key=chat_key,
                    active_deleted=False,
                    bound_proj=bound_proj,
                )
                return "stale_binding", cands, stale_min

        return None

    def _detect_slot_conflict(
        self,
        slot_num: int,
        *,
        chat_key: str = "",
        sender_userid: str = "",
        bracketed: bool = True,
        bound_proj: dict[str, str] | None = None,
    ) -> list[dict[str, Any]] | None:
        """Detect divergence between global notification slot `[N]` and recent/running list position `N`."""
        if bound_proj is not None or slot_num > 9:
            return None
        view_key = self._user_state_key(chat_key, sender_userid)
        cur_list_mode, last_list_ts = load_last_list_mode_with_ts(chat_key=view_key)
        if cur_list_mode not in ("running_convs", "recent_convs", "project_convs"):
            return None
        last_convs = load_last_convs(chat_key=view_key)
        if not (1 <= slot_num <= len(last_convs)):
            return None
        list_row = dict(last_convs[slot_num - 1])
        slot_row = self._resolve_conv_by_slot(slot_num)
        list_cid = str(list_row.get("id") or "").strip()
        slot_cid = str((slot_row or {}).get("id") or "").strip()
        if not (list_cid and slot_cid and list_cid != slot_cid):
            return None

        if not bracketed:
            recent_pushed = load_recent_pushed_convs(chat_key=chat_key, limit=12)
            has_newer_slot_push = any(
                str(p.get("id") or "").strip() == slot_cid
                and float(p.get("pushed_at") or 0.0) > float(last_list_ts or 0.0)
                for p in recent_pushed
            )
            if not has_newer_slot_push:
                return None

        projects = load_antigravity_projects()

        def _norm_cand(raw: dict[str, Any], tag_lbl: str) -> dict[str, Any]:
            cid = str(raw.get("id") or "").strip()
            meta = get_conversation_meta(cid) or {}
            pid = str(raw.get("project_id") or meta.get("project_id") or "").strip()
            pinfo = projects.get(pid) if pid and pid != "outside-of-project" else None
            ws = (
                str(raw.get("workspace_path") or "").strip()
                or str((pinfo or {}).get("primary_path") or "").strip()
                or str(meta.get("workspace_path") or "").strip()
            )
            pname = (
                str(raw.get("project_name") or "").strip()
                or str((pinfo or {}).get("name") or "").strip()
                or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "")
                or str(meta.get("project_name") or "").strip()
                or (Path(ws).name if ws else "默认工作区")
            )
            title = str(raw.get("title") or meta.get("title") or f"对话 #{cid[:8]}").strip()
            return {
                "id": cid,
                "project_id": pid,
                "project_name": pname,
                "workspace_path": ws,
                "title": title,
                "tag": tag_lbl,
            }

        return [
            _norm_cand(slot_row or {}, f"通知编号 [{slot_num}]"),
            _norm_cand(list_row, f"列表第 {slot_num} 项"),
        ]

    def _trigger_slot_conflict_confirm(
        self,
        *,
        slot_num: int,
        prompt: str,
        candidates: list[dict[str, Any]],
        cfg: dict[str, Any],
        chat_key: str = "",
        sender_userid: str = "",
        active_cwd: str = "",
        active_proj_id: str = "",
        active_proj_name: str = "",
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
    ) -> list[str]:
        privacy_on = bool(cfg.get("privacy_mode", False))
        cards_on = _cards_enabled(cfg)
        rc_card = _call_with_supported_kwargs(
            build_route_confirm_card,
            "slot_conflict",
            prompt,
            candidates,
            active_proj_name="",
            privacy_mode=privacy_on,
        )
        ukey_sc = self._user_state_key(chat_key, sender_userid)
        with self._state_lock:
            self._pending_route_confirm[ukey_sc] = {
                "prompt": prompt,
                "candidates": candidates,
                "default_cwd": active_cwd,
                "default_proj_id": active_proj_id,
                "default_proj_name": active_proj_name,
                "created_at": time.time(),
                "reason": "slot_conflict",
                "slot_num": slot_num,
                "owner_userid": (sender_userid or "").strip(),
                "card_task_id": str((rc_card or {}).get("task_id") or "") if cards_on else "",
            }
        self._set_reply_card(chat_key, rc_card if cards_on else None)
        return [
            self._format_route_confirm_reply(
                reason="slot_conflict",
                prompt=prompt,
                candidates=candidates,
                active_cid="",
                active_cwd=active_cwd,
                active_proj_name=active_proj_name,
                bound_bot=bound_bot,
                bound_proj=bound_proj,
                privacy_mode=privacy_on,
            )
        ]

    def start_quoted_multi_target_confirm(
        self,
        prompt: str,
        targets: list[dict[str, Any]],
        *,
        chat_key: str = "",
        bot_id: str = "",
        sender_userid: str = "",
        has_media: bool = False,
    ) -> list[str]:
        """Prompt user to pick one target conversation when quoting a message containing multiple tasks."""
        key = self._base_chat_key(chat_key)
        cfg = load_config()
        privacy_on = bool(cfg.get("privacy_mode", False))
        cards_on = _cards_enabled(cfg)
        clean_prompt = (prompt or "").strip()
        projects = load_antigravity_projects()

        cands: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for raw in (targets or []):
            if not isinstance(raw, dict):
                continue
            cid = str(raw.get("id") or raw.get("conv_id") or "").strip()
            if not cid or cid in seen_ids:
                continue
            seen_ids.add(cid)
            meta = get_conversation_meta(cid) or {}
            pid = str(raw.get("project_id") or meta.get("project_id") or "").strip()
            pinfo = projects.get(pid) if pid and pid != "outside-of-project" else None
            ws = (
                str(raw.get("workspace_path") or "").strip()
                or str((pinfo or {}).get("primary_path") or "").strip()
                or str(meta.get("workspace_path") or "").strip()
            )
            pname = (
                str(raw.get("project_name") or "").strip()
                or str((pinfo or {}).get("name") or "").strip()
                or (UNASSIGNED_PROJECT_NAME if pid == "outside-of-project" else "")
                or str(meta.get("project_name") or "").strip()
                or (Path(ws).name if ws else "默认工作区")
            )
            title = str(raw.get("title") or meta.get("title") or f"对话 #{cid[:8]}").strip()
            cands.append(
                {
                    "id": cid,
                    "project_id": pid,
                    "project_name": pname,
                    "workspace_path": ws,
                    "title": title,
                    "tag": str(raw.get("tag") or "").strip(),
                }
            )
            if len(cands) >= 4:
                break

        if not cands:
            return ["❌ 未能从该引用消息中解析出有效目标对话，请发「列表」查看现有对话。"]

        media_only = bool((not clean_prompt) and has_media)
        rc_card = _call_with_supported_kwargs(
            build_route_confirm_card,
            "multi_quoted",
            clean_prompt,
            cands,
            active_proj_name="",
            privacy_mode=privacy_on,
        )
        card_tid = str((rc_card or {}).get("task_id") or "") if cards_on else ""
        ukey_mq = self._user_state_key(key, sender_userid)
        with self._state_lock:
            self._pending_route_confirm[ukey_mq] = {
                "prompt": clean_prompt,
                "candidates": cands,
                "default_cwd": "",
                "default_proj_id": "",
                "default_proj_name": "",
                "created_at": time.time(),
                "reason": "multi_quoted",
                "owner_userid": (sender_userid or "").strip(),
                "media_only": media_only,
                "card_task_id": card_tid,
            }
        self._set_reply_card(key, rc_card if cards_on else None)

        n = len(cands)
        if privacy_on:
            if media_only:
                lines = [f"这条消息包含 {n} 个任务。已保留你发送的附件，请选择目标对话（或回复编号 1~{n}）："]
            else:
                lines = [f"这条消息包含 {n} 个任务。已保留你的要求，请选择目标对话（或回复编号 1~{n}）："]
            for idx, item in enumerate(cands, 1):
                cid_short = str(item.get("id") or "")[:8]
                lines.append(f"[{idx}] 隐私保护会话 (`#{cid_short}`)")
            lines.append(f"\n👉 直接回复数字 **1~{n}** 确认目标，或回复「取消」放弃。")
            return ["\n".join(lines)]

        if media_only:
            lines = [f"这条消息包含 {n} 个任务。已保留你发送的附件，请选择目标对话（或回复编号 1~{n}）："]
        else:
            preview = clean_prompt.replace("\n", " ").strip()[:80]
            lines = [f"这条消息包含 {n} 个任务。已保留你的要求「{preview}」，请选择目标对话（或回复编号 1~{n}）："]
        for idx, item in enumerate(cands, 1):
            pname = str(item.get("project_name") or "默认工作区")
            title = str(item.get("title") or item.get("id", "")[:8])[:36]
            cid_short = str(item.get("id") or "")[:8]
            tag = str(item.get("tag") or "").strip()
            tag_s = f"  ← {tag}" if tag else ""
            lines.append(f"[{idx}] 📁{pname} · {title} (`#{cid_short}`){tag_s}")
        lines.append(f"\n👉 直接回复数字 **1~{n}** 立即确认（无需重打字），或回复「取消」放弃。")
        return ["\n".join(lines)]

    def _format_route_confirm_reply(
        self,
        reason: str,
        prompt: str,
        candidates: list[dict[str, Any]],
        active_cid: str,
        active_cwd: str,
        active_proj_name: str,
        stale_minutes: int = 0,
        *,
        bound_bot: dict[str, Any] | None = None,
        bound_proj: dict[str, str] | None = None,
        privacy_mode: bool = False,
    ) -> str:
        cur_proj, cur_title, _ = self._resolve_target_meta(
            active_cid,
            active_cwd,
            use_global_slot=(bound_bot is None),
            bound_proj=bound_proj,
        )
        if active_proj_name:
            cur_proj = active_proj_name
        preview = "（隐私保护模式已隐藏）" if privacy_mode else prompt.replace("\n", " ").strip()[:100]

        if reason == "slot_conflict":
            headline = (
                "🛡️ 检测到编号冲突：当前「通知编号」与刚才「列表编号」指向不同对话，为防发错对话请确认目标："
            )
        elif reason == "media_target_conflict":
            headline = (
                "📎 检测到你分别给多个不同对话暂存了附件，请确认本次说明要随哪个对话的附件一起发送："
            )
        elif reason == "multi_quoted":
            headline = f"这条消息包含 {len(candidates)} 个任务，请选择目标对话："
        elif reason == "deleted_bound":
            if privacy_mode:
                headline = f"⚠️ 原默认绑定对话 (`#{active_cid[:8]}`) 在电脑桌面端已被删除，已自动解除绑定，请重新选择目标："
            else:
                headline = (
                    f"⚠️ 你原先默认绑定的对话（📁{cur_proj} · {cur_title[:28]} `#{active_cid[:8]}`）"
                    "在电脑桌面端已被删除，已自动解除绑定，为防发错对话已暂停执行："
                )
        elif reason == "deleted_quoted":
            if privacy_mode:
                headline = f"⚠️ 引用的对话 (`#{active_cid[:8]}`) 在电脑桌面端已被删除且无本地历史记录，请重新选择目标："
            else:
                headline = (
                    f"⚠️ 你引用的对话（📁{cur_proj} · {cur_title[:28]} `#{active_cid[:8]}`）"
                    "在电脑桌面端已被删除且无本地历史记录，无法续接原上下文："
                )
        elif reason == "interleaved_push":
            if privacy_mode:
                headline = "🛡️ 期间有其它对话推送过新消息，为防止发错对话，请确认这条消息要发给哪个对话："
            else:
                headline = (
                    "🛡️ 为防止发错对话，请确认这条消息要发给哪个对话：\n"
                    f"> 期间有其它对话推送过新消息（原默认绑定：📁{cur_proj} · {cur_title[:26]} `#{active_cid[:8]}`）"
                )
        elif reason == "stale_binding":
            if privacy_mode:
                headline = f"🛡️ 当前默认绑定已超过 {stale_minutes} 分钟未操作，且有其它活跃对话，请确认目标："
            else:
                headline = (
                    "🛡️ 为防止发错对话，请确认这条消息要发给哪个对话：\n"
                    f"> 当前默认绑定（📁{cur_proj} · {cur_title[:26]} `#{active_cid[:8]}`）已超过 {stale_minutes} 分钟未操作，且有其它活跃对话"
                )
        else:
            headline = "🛡️ 当前未固定默认对话，请确认这条消息要发给哪个近期推送的对话："

        lines = [headline, f"📋 待发指令：{preview}"]
        if candidates:
            lines.append("")
            for idx, item in enumerate(candidates, 1):
                cid_short = str(item.get("id") or "")[:8]
                tag = str(item.get("tag") or "").strip()
                tag_s = f"  ← {tag}" if tag else ""
                if privacy_mode:
                    lines.append(f"[{idx}] 隐私保护会话 (`#{cid_short}`){tag_s}")
                else:
                    pname = str(item.get("project_name") or "默认工作区")
                    title = str(item.get("title") or item.get("id", "")[:8])[:36]
                    lines.append(f"[{idx}] 📁{pname} · {title} (`#{cid_short}`){tag_s}")
            lines.append(
                f"\n👉 直接回复数字 **1~{len(candidates)}** 立即发送（无需重打字），"
                "回复「新开」用该指令开新对话，或回复「取消」放弃。"
            )
        else:
            proj_disp = "隐私保护项目" if privacy_mode else f"📁{cur_proj}"
            lines.append(
                f"\n👉 回复「新开」用该指令在 {proj_disp} 开新对话，发「项目」切换其它项目，或回复「取消」放弃。"
            )
        lines.append("💡 平时长按「引用」某条推送消息回复可直接精准送达原对话，无需确认。")
        return "\n".join(lines)

    def _dispatch_task_prompt(
        self,
        prompt: str,
        active_cid: str,
        active_cwd: str,
        active_proj_id: str,
        active_proj_name: str,
        quoted_target: dict[str, Any] | None,
        source_conv_id: str,
        source_proj_id: str,
        source_proj_name: str,
        want_new_conv: bool,
        cfg: dict[str, Any],
        send_ack: Callable[[str], None] | None,
        source_chatid: str,
        sender_userid: str,
        bot_id: str,
        chat_key: str,
        consume_staged_media: bool = True,
        chattype: str = "",
        expected_media_batch_id: str = "",
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[str]:
        """Dispatch a resolved user prompt to Desktop ConversationService (preferred) or CLI fallback."""
        clean_prompt = prompt
        privacy_on_dp = bool(cfg.get("privacy_mode", False))
        ukey_dp = self._user_state_key(chat_key, sender_userid)
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, bot_id)
        staged_qp_before = (
            self._peek_staged_inbound_quoted_prefix(chat_key, sender_userid=sender_userid)
            if consume_staged_media
            else ""
        )
        staged_media = (
            self._consume_staged_inbound_media(
                chat_key,
                sender_userid=sender_userid,
                target_conv_id=active_cid,
                explicit_target=bool(quoted_target),
                expected_batch_id=expected_media_batch_id,
            )
            if consume_staged_media
            else []
        )
        staged_batch_ids = {
            str(it.get("batch_id") or "").strip()
            for it in staged_media
            if isinstance(it, dict) and str(it.get("batch_id") or "").strip()
        }

        def _mark_media_batches_dispatched() -> None:
            if not staged_batch_ids:
                return
            mkey_disp = self._media_state_key(self._base_chat_key(chat_key or source_chatid), sender_userid)
            with self._state_lock:
                self._dispatched_media_batches.setdefault(mkey_disp, set()).update(staged_batch_ids)

        staged_quoted_prefix = (
            f"#{active_cid[:8]}"
            if (staged_media and quoted_target and active_cid)
            else (staged_qp_before if staged_media else "")
        )
        eff_target_pid_ctx = (
            source_proj_id
            or active_proj_id
            or str((quoted_target or {}).get("project_id") or "").strip()
            or str((bound_proj or {}).get("project_id") or "").strip()
        )
        staged_ctx_files, staged_ctx_rec = (
            self._consume_staged_context_files(
                chat_key,
                sender_userid=sender_userid,
                target_conv_id=active_cid,
                target_project_id=eff_target_pid_ctx,
                target_cwd=active_cwd,
                want_new_conv=want_new_conv,
                bound_proj=bound_proj,
                cfg=cfg,
            )
            if consume_staged_media
            else ([], None)
        )
        effective_prompt = clean_prompt
        if staged_ctx_files:
            effective_prompt = self.build_context_files_prompt(effective_prompt, staged_ctx_files)
        if staged_media:
            effective_prompt = self.build_inbound_media_prompt(effective_prompt, staged_media)
        # 4) Prefer native Antigravity Desktop ConversationService/CreateConversation when engine == "desktop"!
        engine = str(cfg.get("remote_exec_engine") or "desktop").strip().lower()
        desktop_fallback_reason = ""
        if engine == "desktop":
            conv_id = active_cid
            lookup_cid = conv_id or source_conv_id
            cwd = active_cwd
            proj_id = source_proj_id or str((quoted_target or {}).get("project_id") or "").strip()
            proj_name = source_proj_name
            if bound_bot and bound_proj:
                proj_id = str(bound_proj.get("project_id") or proj_id).strip()
                proj_name = str(bound_proj.get("project_name") or proj_name).strip()
                if (not cwd or not Path(cwd).is_dir()) and bound_proj.get("workspace_path"):
                    cwd = str(bound_proj["workspace_path"])
            if lookup_cid and not proj_id:
                live_meta = fetch_conversation_meta(lookup_cid)
                proj_id = str(live_meta.get("project_id") or "").strip()
            if not proj_id and not quoted_target and not lookup_cid and not bound_bot:
                proj_id = str(cfg.get("remote_project_id") or "").strip()
            if proj_id and proj_id != "outside-of-project":
                pinfo = load_antigravity_projects().get(proj_id)
                if pinfo:
                    proj_name = str(pinfo.get("name") or "")
                verified_dc_cwd, _ = self._resolve_verified_project_cwd(
                    proj_id,
                    cwd,
                    proj_name,
                    bound_proj=bound_proj,
                    require_for_named_project=False,
                )
                cwd = verified_dc_cwd
            elif proj_id == "outside-of-project":
                proj_name = UNASSIGNED_PROJECT_NAME
            if not proj_id:
                proj_id, proj_name_cwd = self._match_project_id_for_cwd(cwd, preferred_project_name=source_proj_name)
                if not proj_name:
                    proj_name = proj_name_cwd
            if not proj_name:
                proj_name, _, _ = self._resolve_target_meta(
                    lookup_cid,
                    cwd,
                    use_global_slot=(bound_bot is None),
                    bound_proj=bound_proj,
                )

            is_desktop_continue = bool(conv_id and not want_new_conv)
            first_prompt_line = (clean_prompt.splitlines() or ["新对话"])[0][:36].strip() or "新对话"
            if is_desktop_continue:
                _, orig_title, _ = self._resolve_target_meta(
                    conv_id,
                    cwd,
                    use_global_slot=(bound_bot is None),
                    bound_proj=bound_proj,
                )
                base_title = _strip_continue_prefix(orig_title)
                dispatch_prompt = self._build_desktop_handoff_prompt(conv_id, effective_prompt)
                new_title = f"续：{base_title[:28]}" if base_title and base_title != "当前对话" else first_prompt_line
            else:
                dispatch_prompt = effective_prompt
                new_title = first_prompt_line

            model_use = normalize_remote_model(str(cfg.get("remote_model") or ""))
            dispatch_model = model_for_dispatch(model_use)
            sel_ver = int(
                self._load_scoped_selection(
                    cfg,
                    bot_id,
                    bound_bot,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                ).get("remote_selection_version")
                or 0
            )
            req_tag = f"im-req-{uuid.uuid4().hex[:10]}"
            pre_live_ids: set[str] | None = None
            if getattr(list_live_conversations, "__module__", "") == "transcript_parser":
                pre_live_ids = {
                    str(c.get("id") or "").strip()
                    for c in self._list_live_conversations_cached(page_size=40)
                    if str(c.get("id") or "").strip()
                }
            submit_ts = time.time()
            dc_kwargs: dict[str, Any] = {
                "prompt": dispatch_prompt,
                "project_id": proj_id,
                "title": new_title,
                "model": dispatch_model,
            }
            try:
                sig_target = getattr(create_desktop_conversation, "side_effect", None)
                if not callable(sig_target):
                    sig_target = create_desktop_conversation
                sig_dc = inspect.signature(sig_target)
                if "request_tag" in sig_dc.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_dc.parameters.values()
                ):
                    dc_kwargs["request_tag"] = req_tag
            except (TypeError, ValueError):
                pass
            ok_dc, dc_res = create_desktop_conversation(**dc_kwargs)
            self._invalidate_live_cache()
            if ok_dc and isinstance(dc_res, dict):
                _mark_media_batches_dispatched()
                new_cid = str(dc_res.get("id") or "").strip()
                self._emit_target_resolved(
                    on_target_resolved,
                    conv_id=new_cid,
                    cli_conv_id="",
                    project_id=proj_id,
                    project_name=proj_name,
                    title=new_title,
                    engine="desktop",
                    is_new_conv=bool(want_new_conv or not is_desktop_continue),
                )
                record_conversation_meta(
                    new_cid,
                    proj_name,
                    cwd,
                    new_title,
                    project_id=proj_id,
                    source_chatid=source_chatid,
                    sender_userid=sender_userid,
                    bot_id=bot_id,
                    continued_from=conv_id if is_desktop_continue else "",
                    chattype=chattype,
                )
                sn = assign_conv_slot(new_cid) if bound_bot is None else 0
                upd_dc: dict[str, Any] = {
                    "remote_conv_id": new_cid,
                    "remote_conv_state": "bound",
                    "remote_project_id": proj_id,
                    "remote_project_name": proj_name,
                    "remote_cwd": cwd if (cwd and Path(cwd).is_dir()) else "",
                }
                with self._state_lock:
                    self._files_view_ctx.pop(ukey_dp, None)
                self._update_scoped_selection_if_version(
                    sel_ver,
                    upd_dc,
                    bot_id=bot_id,
                    bound_bot=bound_bot,
                    chat_key=chat_key,
                    sender_userid=sender_userid,
                )
                if _cards_enabled(cfg) and new_cid:
                    fsk_dc = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
                    init_prog_card = build_task_progress_card(
                        title=new_title,
                        project_name=proj_name,
                        conv_id=new_cid,
                        elapsed_text="刚刚提交",
                        checklist_items=[{"status": "running", "label": "已提交到电脑端，开始执行"}],
                        run_state="RUN_STATE_RUNNING",
                        target_token=new_cid[:8].lower(),
                        is_backgrounded=is_conv_backgrounded(new_cid, scope_key=fsk_dc, bot_id=bot_id),
                        read_only=False,
                        privacy_mode=privacy_on_dp,
                        include_refresh=True,
                        can_stop=False,
                    )
                    self._set_reply_card(chat_key, init_prog_card)
                self._log(
                    f"已传入 Antigravity 桌面端执行 (项目={proj_name}, 模型={model_use}, id={new_cid[:8]}, 标题={new_title})"
                )
                sn_lead = f"[{sn}] " if sn else ""
                if privacy_on_dp:
                    media_line_p = f"📎 附件：{len(staged_media)} 个\n" if staged_media else ""
                    ctx_line_p = f"📄 引用文件：{len(staged_ctx_files)} 个\n" if staged_ctx_files else ""
                    return [
                        f"{sn_lead}📤 已提交到电脑 · 开始执行\n"
                        f"🆔 会话：#{new_cid[:8]}\n"
                        f"{media_line_p}"
                        f"{ctx_line_p}"
                        "🔒 隐私模式已隐藏项目名、标题与指令详情，请在电脑端查看。"
                    ]
                conv_kind = "新建续聊对话（精简摘要 + 原对话按需回溯）" if is_desktop_continue else "桌面对话"
                model_disp = format_model_display(model_use)
                media_line = f"📎 已附带附件：{len(staged_media)} 个\n" if staged_media else ""
                ctx_names = "、".join(str(f.get("name") or "") for f in staged_ctx_files[:3])
                ctx_more = f" 等{len(staged_ctx_files)}个" if len(staged_ctx_files) > 3 else ""
                ctx_line = (
                    f"📄 已引用文件：{len(staged_ctx_files)} 个（{ctx_names}{ctx_more}）\n"
                    if staged_ctx_files
                    else ""
                )
                return [
                    f"{sn_lead}📤 已提交到电脑 · 开始执行（已传入电脑 Antigravity 桌面端）\n"
                    f"📁 项目：{proj_name}\n"
                    f"💬 {conv_kind}：{sn_lead}{new_title} (#{new_cid[:8]})\n"
                    f"🤖 模型：{model_disp}\n"
                    f"{media_line}"
                    f"{ctx_line}"
                    f"📋 你的要求：{clean_prompt[:160]}\n"
                    "💡 现在在 Antigravity 客户端侧边栏即可实时查看，执行完成或需要确认时会推送回当前聊天！"
                ]

            err_kind = getattr(dc_res, "kind", "uncertain")
            if err_kind == "unreachable":
                desktop_fallback_reason = str(dc_res)
                active_cwd = cwd if proj_id else (cwd or active_cwd)
                active_proj_id = proj_id or active_proj_id
                active_proj_name = proj_name or active_proj_name
                self._log(f"桌面端 ConversationService 未连接 ({dc_res})，自动回退到 agy.exe 后台模式")
            elif err_kind == "uncertain":
                matched_dc = self._find_recent_desktop_conv(
                    new_title,
                    proj_id,
                    submit_ts,
                    pre_ids=pre_live_ids,
                    request_tag=req_tag,
                )
                if matched_dc and matched_dc.get("id"):
                    _mark_media_batches_dispatched()
                    new_cid = str(matched_dc["id"]).strip()
                    self._emit_target_resolved(
                        on_target_resolved,
                        conv_id=new_cid,
                        cli_conv_id="",
                        project_id=proj_id,
                        project_name=proj_name,
                        title=new_title,
                        engine="desktop",
                        is_new_conv=bool(want_new_conv or not is_desktop_continue),
                    )
                    record_conversation_meta(
                        new_cid,
                        proj_name,
                        cwd,
                        new_title,
                        project_id=proj_id,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        continued_from=conv_id if is_desktop_continue else "",
                        chattype=chattype,
                    )
                    sn = assign_conv_slot(new_cid) if bound_bot is None else 0
                    upd_dc_v: dict[str, Any] = {
                        "remote_conv_id": new_cid,
                        "remote_conv_state": "bound",
                        "remote_project_id": proj_id,
                        "remote_project_name": proj_name,
                        "remote_cwd": cwd if (cwd and Path(cwd).is_dir()) else "",
                    }
                    with self._state_lock:
                        self._files_view_ctx.pop(ukey_dp, None)
                    self._update_scoped_selection_if_version(
                        sel_ver,
                        upd_dc_v,
                        bot_id=bot_id,
                        bound_bot=bound_bot,
                        chat_key=chat_key,
                        sender_userid=sender_userid,
                    )
                    if _cards_enabled(cfg) and new_cid:
                        fsk_dc_v = self._focus_scope_key(chat_key, bot_id, sender_userid, cfg)
                        init_prog_card_v = build_task_progress_card(
                            title=new_title,
                            project_name=proj_name,
                            conv_id=new_cid,
                            elapsed_text="刚刚提交",
                            checklist_items=[{"status": "running", "label": "已核对电脑端受理，开始执行"}],
                            run_state="RUN_STATE_RUNNING",
                            target_token=new_cid[:8].lower(),
                            is_backgrounded=is_conv_backgrounded(new_cid, scope_key=fsk_dc_v, bot_id=bot_id),
                            read_only=False,
                            privacy_mode=privacy_on_dp,
                            include_refresh=True,
                            can_stop=False,
                        )
                        self._set_reply_card(chat_key, init_prog_card_v)
                    sn_lead = f"[{sn}] " if sn else ""
                    self._log(f"桌面端创建回包超时，但已核对到对话已受理 ({new_cid[:8]})，避免重复执行")
                    if privacy_on_dp:
                        return [
                            f"{sn_lead}📤 已提交到电脑 · 桌面端响应超时，但已核对到该对话已成功创建并开始执行（未重复提交）\n"
                            f"🆔 会话：#{new_cid[:8]}\n"
                            "🔒 隐私模式已隐藏项目名、标题与指令详情，请在电脑端查看。"
                        ]
                    return [
                        f"{sn_lead}📤 已提交到电脑 · 桌面端响应超时，但已核对到该对话已成功创建并开始执行（未重复提交）\n"
                        f"📁 项目：{proj_name}\n"
                        f"💬 桌面对话：{sn_lead}{new_title} (#{new_cid[:8]})"
                    ]
                retry_req_id = self._register_manual_retry(
                    chat_key=chat_key,
                    bot_id=bot_id,
                    source_chatid=source_chatid,
                    cfg=cfg,
                    sender_userid=sender_userid,
                    entry={
                        "prompt": effective_prompt,
                        "dispatch_prompt": dispatch_prompt,
                        "project_id": proj_id,
                        "project_name": proj_name,
                        "title": new_title,
                        "model": model_use,
                        "conv_id": conv_id,
                        "cwd": cwd,
                        "want_new_conv": want_new_conv,
                    },
                )
                retry_card = build_manual_retry_card(
                    str(dc_res),
                    clean_prompt[:100],
                    req_id=retry_req_id,
                    privacy_mode=privacy_on_dp,
                )
                self._bind_manual_retry_card_task_id(retry_req_id, str(retry_card.get("task_id") or ""))
                self._set_reply_card(chat_key, retry_card)
                self._log(f"桌面端创建请求状态未知 ({dc_res})，为避免重复执行已暂停自动回退")
                if privacy_on_dp:
                    return [
                        "⚠️ 桌面端创建对话请求超时或回包异常，当前无法确认桌面端是否已受理该任务。\n"
                        "🔒 隐私模式已隐藏指令与错误详情。\n"
                        "🛡️ 为避免重复执行同一任务，已暂停自动回退到 CLI。\n"
                        "👉 请先发「项目」或「列表」确认；如确认未创建，回复「强制重试」重试桌面端，或回复「改用CLI重试」切到 CLI 执行。"
                    ]
                return [
                    "⚠️ 桌面端创建对话请求超时或回包异常，当前无法确认桌面端是否已受理该任务。\n"
                    f"详情：{dc_res}\n"
                    "🛡️ 为避免重复执行同一任务，已暂停自动回退到 CLI。\n"
                    "👉 请先发「项目」或「列表」确认；如确认未创建，回复「强制重试」重试桌面端，或回复「改用CLI重试」切到 CLI 执行。"
                ]
            else:
                retry_req_id = self._register_manual_retry(
                    chat_key=chat_key,
                    bot_id=bot_id,
                    source_chatid=source_chatid,
                    cfg=cfg,
                    sender_userid=sender_userid,
                    entry={
                        "prompt": effective_prompt,
                        "dispatch_prompt": dispatch_prompt,
                        "project_id": proj_id,
                        "project_name": proj_name,
                        "title": new_title,
                        "model": model_use,
                        "conv_id": conv_id,
                        "cwd": cwd,
                        "want_new_conv": want_new_conv,
                    },
                )
                retry_card = build_manual_retry_card(
                    str(dc_res),
                    clean_prompt[:100],
                    req_id=retry_req_id,
                    privacy_mode=privacy_on_dp,
                )
                self._bind_manual_retry_card_task_id(retry_req_id, str(retry_card.get("task_id") or ""))
                self._set_reply_card(chat_key, retry_card)
                self._log(f"桌面端明确拒绝创建对话 ({dc_res})，等待人工确认")
                if privacy_on_dp:
                    return [
                        "❌ 桌面端拒绝创建该对话（🔒 隐私模式已隐藏指令与错误详情）。\n"
                        "👉 如需改为后台 CLI 执行，请回复「改用CLI重试」。"
                    ]
                return [
                    f"❌ 桌面端拒绝创建该对话：{dc_res}\n"
                    "👉 如需改为后台 CLI 执行，请回复「改用CLI重试」。"
                ]

        # 5) Fallback execution via agy.exe -p (only when Desktop is unreachable or user explicitly chose CLI engine)
        return self._run_cli_task(
            prompt=effective_prompt,
            active_cid=active_cid,
            active_cwd=active_cwd,
            active_proj_id=active_proj_id,
            active_proj_name=active_proj_name,
            send_ack=send_ack,
            desktop_fallback_reason=desktop_fallback_reason,
            source_chatid=source_chatid,
            sender_userid=sender_userid,
            bot_id=bot_id,
            display_prompt=clean_prompt,
            staged_media=staged_media,
            staged_context_rec=staged_ctx_rec,
            chat_key=chat_key,
            model_override=str(cfg.get("remote_model") or "").strip(),
            mode_override=str(cfg.get("remote_mode_agy") or "").strip(),
            staged_quoted_prefix=staged_quoted_prefix,
            chattype=chattype,
            on_dispatch_verified=_mark_media_batches_dispatched,
            on_target_resolved=on_target_resolved,
        )

    def _match_project_id_for_cwd(self, cwd: str, preferred_project_name: str = "") -> tuple[str, str]:
        """Find best-matching Antigravity project_id & display name (longest/exact folder wins, never misclassifies nested projects!)."""
        norm_cwd = os.path.normcase(os.path.normpath(cwd)) if cwd else ""
        pref_low = (preferred_project_name or "").strip().lower()
        best_pid = ""
        best_name = ""
        best_score = -1

        for pid, pinfo in load_antigravity_projects().items():
            pname = str(pinfo.get("name") or "")
            primary = str(pinfo.get("primary_path") or "")
            norm_primary = os.path.normcase(os.path.normpath(primary)) if primary else ""
            folders = list(pinfo.get("folders") or [])
            if primary and primary not in folders:
                folders.insert(0, primary)

            if norm_cwd:
                for folder in folders:
                    nf = os.path.normcase(os.path.normpath(folder))
                    score = -1
                    if norm_cwd == nf:
                        score = 10000 + len(nf) if nf == norm_primary else 5000 + len(nf)
                    elif norm_cwd.startswith(nf + os.sep):
                        score = len(nf)
                    if score >= 0:
                        if pref_low and pname.lower() == pref_low:
                            score += 20000
                        if score > best_score:
                            best_score = score
                            best_pid = pid
                            best_name = pname or Path(cwd).name
            elif pref_low and pname.lower() == pref_low:
                return pid, pname

        if best_pid:
            return best_pid, best_name
        return "", (Path(cwd).name if cwd else "默认工作区")

    @staticmethod
    def _compact_handoff_text(
        text: str,
        max_chars: int,
        head_chars: int,
        sep: str = "\n...(中间略，完整内容见上方原对话日志)...\n",
    ) -> str:
        """Keep short text verbatim; trim long text preserving both opening context and closing conclusions."""
        s = (text or "").strip()
        if len(s) <= max_chars:
            return s
        tail_chars = max(80, max_chars - head_chars - len(sep))
        head = s[:head_chars].rstrip()
        tail = s[-tail_chars:].lstrip()
        return f"{head}{sep}{tail}"

    @staticmethod
    def _is_live_cli_conversation(conv_id: str) -> bool:
        """Return True if conv_id belongs to a live local CLI agy.exe session rather than a deleted Desktop conv."""
        cid = str(conv_id or "").strip()
        if not cid:
            return False
        if get_cli_resume_id(cid):
            return True
        cli_dir = safe_brain_conv_dir(cid, Path.home() / ".gemini" / "antigravity-cli" / "brain")
        return bool(cli_dir is not None and cli_dir.is_dir())

    @staticmethod
    def _resolve_conv_log_paths(conv_id: str) -> tuple[Path | None, Path | None, Path | None]:
        """Locate (brain_dir, compact_transcript, full_transcript) for a conversation."""
        brain_dir = safe_brain_conv_dir(conv_id, ANTIGRAVITY_BRAIN_DIR)
        if brain_dir is None or not brain_dir.is_dir():
            cli_dir = safe_brain_conv_dir(conv_id, Path.home() / ".gemini" / "antigravity-cli" / "brain")
            if cli_dir is not None and cli_dir.is_dir():
                brain_dir = cli_dir
            else:
                return None, None, None
        logs_dir = brain_dir / ".system_generated" / "logs"
        compact_log = logs_dir / "transcript.jsonl"
        full_log = logs_dir / "transcript_full.jsonl"
        return (
            brain_dir,
            compact_log if compact_log.exists() else None,
            full_log if full_log.exists() else None,
        )

    def _build_desktop_handoff_prompt(self, desktop_conv_id: str, user_prompt: str) -> str:
        """Build a compact Plan-C handoff anchor (latest-turn digest + exact source log/artifact paths for on-demand lookup)."""
        detail = extract_conversation_turns(desktop_conv_id)
        turns = detail.get("turns") or []
        total_turns = int(detail.get("total_turns") or len(turns))
        meta = get_conversation_meta(desktop_conv_id) or {}
        title = str(detail.get("title") or meta.get("title") or "").strip()
        ws_path = str(meta.get("workspace_path") or "").strip()
        allow_outside = bool(load_config().get("file_send_allow_outside_workspace", False))
        conv_files = extract_conversation_files(
            desktop_conv_id,
            workspace_path=ws_path,
            limit=20,
            allow_outside_workspace=allow_outside,
        )
        artifact_files = [f for f in conv_files if f.get("source") == "对话产物"][:4]
        ref_files = [f for f in conv_files if f.get("source") != "对话产物"][:5]

        parts = [
            f"[远程续接上下文：续接本机 Antigravity 对话「{title or desktop_conv_id[:8]}」(ID: {desktop_conv_id})。"
            "若下方精简摘要已足够执行请直接动手，勿浪费轮次翻旧日志；"
            "仅当需要更早轮次、完整工具输出/报错或原对话产物细节时，再按需查阅下方原对话日志（优先看末尾或检索）或产物文件]"
        ]

        meta_lines: list[str] = []
        brain_dir, compact_log, full_log = self._resolve_conv_log_paths(desktop_conv_id)
        if compact_log and full_log:
            meta_lines.append(f"原对话日志：{compact_log}（截断字段完整版：{full_log}）")
        elif compact_log:
            meta_lines.append(f"原对话日志：{compact_log}")
        elif full_log:
            meta_lines.append(f"原对话日志：{full_log}")
        elif brain_dir:
            meta_lines.append(f"原对话目录：{brain_dir}")

        if ws_path and Path(ws_path).is_dir():
            meta_lines.append(f"原对话工作目录：{ws_path}")
        if meta_lines:
            parts.append("\n".join(meta_lines))

        ancestors = get_continuation_chain(desktop_conv_id, max_depth=4)
        if ancestors:
            chain_lines: list[str] = []
            for anc_id in ancestors:
                anc_meta = get_conversation_meta(anc_id) or {}
                anc_title = _strip_continue_prefix(str(anc_meta.get("title") or "").strip()) or anc_id[:8]
                _, anc_compact, anc_full = self._resolve_conv_log_paths(anc_id)
                anc_log = anc_compact or anc_full
                if anc_log:
                    chain_lines.append(f"- {anc_id}（{anc_title}）→ {anc_log}")
                else:
                    chain_lines.append(f"- {anc_id}（{anc_title}）")
            parts.append("前序续聊链（如需更早历史可依次回溯）：\n" + "\n".join(chain_lines))

        if artifact_files:
            parts.append("原对话产物：\n" + "\n".join(f"- {f['path']}" for f in artifact_files))
        if ref_files:
            parts.append("近期关联文件：\n" + "\n".join(f"- {f['path']}" for f in ref_files))

        if turns:
            last_turn = turns[-1]
            u_raw = strip_handoff_wrapper(str(last_turn.get("user") or "").strip())
            r_raw = "\n".join(str(x) for x in (last_turn.get("replies") or [])).strip()
            seg: list[str] = []
            if u_raw:
                u_compact = self._compact_handoff_text(u_raw, max_chars=280, head_chars=140, sep="\n...(略)...\n")
                seg.append(f"用户：{u_compact}")
            if r_raw:
                r_compact = self._compact_handoff_text(r_raw, max_chars=720, head_chars=200)
                seg.append(f"助手：{r_compact}")
            elif len(turns) >= 2:
                prev_r = "\n".join(str(x) for x in (turns[-2].get("replies") or [])).strip()
                if prev_r:
                    seg.append(f"上轮助手：{self._compact_handoff_text(prev_r, max_chars=720, head_chars=200)}")
            if seg:
                turn_hdr = (
                    f"最近 1 轮摘要（共 {total_turns} 轮，更早轮次按需查上方日志）："
                    if total_turns > 1
                    else "最近 1 轮摘要："
                )
                parts.append(turn_hdr + "\n" + "\n".join(seg))
        else:
            summary = str(detail.get("summary") or "").strip()
            if summary:
                parts.append(f"原对话概要：{summary[:300]}")

        parts.append(f"【用户最新要求】：\n{user_prompt}")
        return "\n\n".join(parts)

    @staticmethod
    def _detect_cli_permission_denial(cli_conv_id: str) -> str:
        """Check if a headless CLI run ended empty because non-interactive tool permission was auto-denied."""
        cli_dir = safe_brain_conv_dir(cli_conv_id, Path.home() / ".gemini" / "antigravity-cli" / "brain")
        if cli_dir is None:
            return ""
        tp = cli_dir / ".system_generated" / "logs" / "transcript.jsonl"
        if not tp.exists():
            return ""
        try:
            tail = tp.read_text(encoding="utf-8", errors="replace")[-4000:]
            if "permission check failed" in tail or "user denied permission" in tail:
                return "后台 CLI 模式因无终端交互，工具调用被权限策略自动拦截。"
        except OSError:
            pass
        return ""

    def _invoke_agy_once(
        self,
        prompt_text: str,
        cwd: str,
        resume_id: str,
        cfg: dict[str, Any],
        *,
        on_process_started: Callable[[], None] | None = None,
    ) -> tuple[int, str, str, dict[str, Any] | None]:
        tmp_prompt_file: Path | None = None
        arg_prompt = prompt_text
        if len(arg_prompt) > 6000:
            try:
                tmp_dir = Path(tempfile.gettempdir()) / "agy_wecom_prompts"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(prefix="prompt_", suffix=".txt", dir=str(tmp_dir))
                tmp_prompt_file = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(arg_prompt)
                arg_prompt = f"请先完整读取并严格按以下本地任务文件中的内容执行：{tmp_prompt_file}"
            except OSError:
                if tmp_prompt_file is not None:
                    try:
                        tmp_prompt_file.unlink(missing_ok=True)
                    except OSError:
                        pass
                    tmp_prompt_file = None
                arg_prompt = arg_prompt[:6000]

        if arg_prompt.startswith("-"):
            cmd = [self._agy_exe, f"-p={arg_prompt}", "--output-format", "json"]
        else:
            cmd = [self._agy_exe, "-p", arg_prompt, "--output-format", "json"]
        if resume_id and not resume_id.startswith("-"):
            cmd.extend(["--resume", resume_id])

        mode = str(cfg.get("remote_mode_agy") or "auto").strip()
        if mode in ("auto", "accept-edits", "plan"):
            cmd.extend(["--mode", mode])

        raw_model = str(cfg.get("remote_model") or "").strip()
        model = model_for_dispatch(raw_model) if (not raw_model or is_valid_remote_model_id(raw_model)) else ""
        if model and is_valid_remote_model_id(model):
            cmd.extend(["--model", model])

        if cfg.get("remote_skip_permissions", False):
            cmd.append("--dangerously-skip-permissions")

        timeout_sec = max(30, int(cfg.get("remote_timeout_sec", 300)))
        env = dict(os.environ)
        env["AGY_IM_SILENT_HOOK"] = "1"

        job_handle = 0
        try:
            with self._proc_lock:
                self._cancelled_by_user = False
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            job_handle = assign_process_to_kill_job(proc)
            try:
                with self._proc_lock:
                    meta = self._active_task_meta if isinstance(self._active_task_meta, dict) else {}
                    self._active_proc = proc
                    self._active_job_handle = job_handle
                    self._active_task_id = str(meta.get("task_id") or f"cli_{uuid.uuid4().hex[:12]}")
                    self._active_bot_id = str(meta.get("bot_id") or "")
                    self._active_chat_key = str(meta.get("chat_key") or "")
                    self._active_source_chatid = str(meta.get("source_chatid") or "")
                    self._active_workspace = str(meta.get("workspace") or "")
                    self._active_prompt = str(meta.get("display_prompt") or prompt_text[:80])
                    self._active_started_at = time.time()

                # Stage-2 verified execution receipt + media-batch confirmation ONLY after Popen succeeds!
                if callable(on_process_started):
                    try:
                        on_process_started()
                    except Exception:
                        pass

                try:
                    stdout, stderr = proc.communicate(timeout=timeout_sec)
                except subprocess.TimeoutExpired:
                    with self._job_lock:
                        terminate_process_tree(proc, job_handle)
                    try:
                        proc.communicate(timeout=5)
                    except Exception:
                        for pipe in (proc.stdout, proc.stderr):
                            if pipe is not None:
                                try:
                                    pipe.close()
                                except Exception:
                                    pass
                    raise
            finally:
                with self._job_lock:
                    with self._proc_lock:
                        self._active_proc = None
                        self._active_job_handle = 0
                        self._active_task_id = ""
                        self._active_bot_id = ""
                        self._active_chat_key = ""
                        self._active_source_chatid = ""
                        self._active_workspace = ""
                        self._active_prompt = ""
                        self._active_started_at = 0.0
                    close_job_handle(job_handle)
                    job_handle = 0
        finally:
            if job_handle:
                try:
                    close_job_handle(job_handle)
                except Exception:
                    pass
            if tmp_prompt_file is not None:
                try:
                    tmp_prompt_file.unlink(missing_ok=True)
                except OSError:
                    pass

        return proc.returncode, stdout, stderr, self._parse_agy_json(stdout)

    def _run_agy_prompt(
        self,
        prompt: str,
        cfg: dict[str, Any],
        expected_version: int | None = None,
        source_chatid: str = "",
        sender_userid: str = "",
        bot_id: str = "",
        display_prompt: str = "",
        chat_key: str = "",
        chattype: str = "",
        on_process_started: Callable[[], None] | None = None,
        on_target_resolved: Callable[[dict[str, Any]], None] | None = None,
        _target_already_emitted: bool = False,
    ) -> list[str]:
        privacy_on_agy = bool(cfg.get("privacy_mode", False))
        bound_bot, bound_proj = self._resolve_bound_bot_context(cfg, bot_id)
        cwd = str(cfg.get("remote_cwd") or "").strip()
        target_pid = str((bound_proj or {}).get("project_id") or cfg.get("remote_project_id") or "").strip()
        target_pname = str((bound_proj or {}).get("project_name") or cfg.get("remote_project_name") or "").strip()
        if target_pid or bound_proj:
            verified_cwd, cwd_err = self._resolve_verified_project_cwd(
                target_pid,
                cwd,
                target_pname,
                bound_proj=bound_proj,
                require_for_named_project=False,
            )
            if cwd_err:
                return [cwd_err]
            cwd = verified_cwd
        if not cwd or not Path(cwd).is_dir():
            cwd = str(Path.home() / ".gemini" / "antigravity" / "scratch")
            Path(cwd).mkdir(parents=True, exist_ok=True)
        matched_pid, ws_name = self._match_project_id_for_cwd(cwd)
        if target_pname and (not matched_pid):
            ws_name = target_pname
        if bound_bot and bound_proj:
            matched_pid = str(bound_proj.get("project_id") or matched_pid).strip()
            ws_name = str(bound_proj.get("project_name") or ws_name).strip()

        conv_id = str(cfg.get("remote_conv_id") or "").strip()
        # Determine whether conv_id is already a CLI session or a Desktop App conversation
        mapped_cli_id = get_cli_resume_id(conv_id) if conv_id else ""
        desktop_brain = safe_brain_conv_dir(conv_id, ANTIGRAVITY_BRAIN_DIR) if conv_id else None
        is_desktop_only = bool(
            conv_id
            and not mapped_cli_id
            and desktop_brain is not None
            and (desktop_brain / ".system_generated" / "logs" / "transcript.jsonl").exists()
        )

        effective_resume = mapped_cli_id if mapped_cli_id else ("" if is_desktop_only else conv_id)
        effective_prompt = self._build_desktop_handoff_prompt(conv_id, prompt) if is_desktop_only else prompt
        cid_ref_base = f"#{conv_id[:8]}" if conv_id else "新会话"

        if not _target_already_emitted:
            _p_init, _t_init, _ = self._resolve_target_meta(
                conv_id,
                cwd,
                use_global_slot=False,
                bound_proj=bound_proj,
            )
            self._emit_target_resolved(
                on_target_resolved,
                conv_id=conv_id,
                cli_conv_id=effective_resume,
                project_id=matched_pid or target_pid,
                project_name=ws_name or _p_init,
                title=_t_init if conv_id else "",
                engine="cli",
                is_new_conv=not bool(conv_id),
            )

        self._log(
            f"执行远程任务 (项目={ws_name}, 桌面会话={conv_id[:8] if conv_id else 'new'}, "
            f"CLI续接={effective_resume[:8] if effective_resume else 'fresh'}): {prompt[:80]}"
        )
        raw_owner_ck = (source_chatid or sender_userid or "").strip()
        eff_owner_ck = (chat_key or "").strip() or make_bot_chat_key(raw_owner_ck, bot_id, cfg)
        eff_owner_bid = self._effective_owner_bot_id(bot_id, cfg, chat_key=eff_owner_ck)
        self._set_reply_feedback_eligible(eff_owner_ck, False)
        task_meta = {
            "task_id": f"cli_{uuid.uuid4().hex[:12]}",
            "bot_id": eff_owner_bid,
            "chat_key": eff_owner_ck,
            "source_chatid": str(source_chatid or "").strip(),
            "workspace": ws_name,
            "workspace_path": cwd,
            "project_id": matched_pid,
            "display_prompt": (display_prompt or strip_handoff_wrapper(prompt) or prompt)[:80],
        }
        with self._proc_lock:
            self._active_task_meta = task_meta
        try:
            rc, stdout, stderr, parsed = _call_with_supported_kwargs(
                self._invoke_agy_once,
                effective_prompt,
                cwd,
                effective_resume,
                cfg,
                on_process_started=on_process_started,
            )
            with self._proc_lock:
                was_cancelled = self._cancelled_by_user
                self._cancelled_by_user = False
            if was_cancelled:
                if privacy_on_agy:
                    return [f"🛑 任务已被中止（{cid_ref_base}）。\n🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"]
                return [f"🛑 任务已被中止。\n📁 项目：{ws_name}"]

            # Retry ONLY on structured failure indicating missing resume trajectory — NEVER on status==SUCCESS or response prose!
            should_retry_resume = False
            if effective_resume:
                if parsed is not None:
                    p_status = str(parsed.get("status") or "").upper()
                    p_err = str(parsed.get("error") or "").lower()
                    if p_status != "SUCCESS" and (
                        "trajectory not found" in p_err
                        or (rc != 0 and "trajectory not found" in (stderr or "").lower())
                    ):
                        should_retry_resume = True
                elif rc != 0 and "trajectory not found" in (stderr or "").lower():
                    should_retry_resume = True

            if should_retry_resume:
                self._log(f"CLI 会话 {effective_resume[:8]} 续接失败 (trajectory not found)，切换为携带上下文的新会话执行")
                handoff = self._build_desktop_handoff_prompt(conv_id, prompt) if conv_id else prompt
                rc, stdout, stderr, parsed = _call_with_supported_kwargs(
                    self._invoke_agy_once,
                    handoff,
                    cwd,
                    "",
                    cfg,
                    on_process_started=on_process_started,
                )
                with self._proc_lock:
                    was_cancelled = self._cancelled_by_user
                    self._cancelled_by_user = False
                if was_cancelled:
                    if privacy_on_agy:
                        return [f"🛑 任务已被中止（{cid_ref_base}）。\n🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"]
                    return [f"🛑 任务已被中止。\n📁 项目：{ws_name}"]

            if parsed is not None:
                new_cli_cid = str(parsed.get("conversation_id") or "").strip()
                target_cid = conv_id or new_cli_cid
                if conv_id and new_cli_cid and conv_id != new_cli_cid:
                    save_cli_resume_id(conv_id, new_cli_cid)
                    existing_cli = get_conversation_meta(new_cli_cid)
                    clean_title_src = (display_prompt or strip_handoff_wrapper(prompt)).strip() or prompt
                    title_cli = (existing_cli or {}).get("title") or clean_title_src.splitlines()[0][:36].strip()
                    record_conversation_meta(
                        conv_id=new_cli_cid,
                        workspace_name=ws_name,
                        workspace_path=cwd,
                        title=title_cli,
                        project_id=matched_pid,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        continued_from=conv_id,
                        chattype=chattype,
                    )
                elif new_cli_cid:
                    existing = get_conversation_meta(new_cli_cid)
                    clean_title_src = (display_prompt or strip_handoff_wrapper(prompt)).strip() or prompt
                    title_to_save = (existing or {}).get("title") or clean_title_src.splitlines()[0][:36].strip()
                    record_conversation_meta(
                        conv_id=new_cli_cid,
                        workspace_name=ws_name,
                        workspace_path=cwd,
                        title=title_to_save,
                        project_id=matched_pid,
                        source_chatid=source_chatid,
                        sender_userid=sender_userid,
                        bot_id=bot_id,
                        chattype=chattype,
                    )
                    # Version-guarded CAS writeback: never clobber a newer project/conv selection made while CLI ran!
                    if expected_version is not None:
                        updated, _ = self._update_scoped_selection_if_version(
                            expected_version,
                            {
                                "remote_conv_id": new_cli_cid,
                                "remote_conv_state": "bound",
                                "remote_project_id": matched_pid,
                                "remote_project_name": ws_name,
                            },
                            bot_id=bot_id,
                            bound_bot=bound_bot,
                            chat_key=eff_owner_ck,
                            sender_userid=sender_userid,
                        )
                        if not updated:
                            self._log(
                                f"CLI 任务在项目 {ws_name} 完成 ({new_cli_cid[:8]})，因用户已切换目标，未覆盖当前选中项目/对话"
                            )
                    else:
                        if bound_bot is not None and str(bot_id or "").strip():
                            bump_bot_selection_updates(
                                str(bot_id).strip(),
                                {
                                    "remote_conv_id": new_cli_cid,
                                    "remote_conv_state": "bound",
                                    "remote_project_id": matched_pid,
                                    "remote_project_name": ws_name,
                                },
                            )
                        else:
                            update_config_fields({"remote_conv_id": new_cli_cid, "remote_conv_state": "bound"})

                proj_name, conv_title, slot_num = self._resolve_target_meta(
                    target_cid,
                    cwd,
                    use_global_slot=(bound_bot is None),
                    bound_proj=bound_proj,
                )
                if new_cli_cid and new_cli_cid != effective_resume:
                    self._emit_target_resolved(
                        on_target_resolved,
                        conv_id=target_cid,
                        cli_conv_id=new_cli_cid,
                        project_id=matched_pid or target_pid,
                        project_name=proj_name or ws_name,
                        title=conv_title,
                        engine="cli",
                        is_new_conv=not bool(conv_id),
                    )
                id_tag = f" (#{target_cid[:8]})" if target_cid else ""
                cid_tag_p = f"#{target_cid[:8]}" if target_cid else "新会话"
                conv_line = (f"[{slot_num}] {conv_title}" if slot_num else conv_title) + id_tag
                slot_lead = f"[{slot_num}] " if slot_num else ""
                status = str(parsed.get("status") or "").upper()
                dur = float(parsed.get("duration_seconds") or 0.0)
                if status == "SUCCESS":
                    reply = simplify_markdown(str(parsed.get("response") or "")).strip()
                    has_real_reply = bool(reply)
                    if not reply:
                        perm_err = self._detect_cli_permission_denial(new_cli_cid or effective_resume)
                        if perm_err:
                            if privacy_on_agy:
                                return [
                                    f"{slot_lead}⚠️ 未执行成功（{dur:.1f}s · {cid_tag_p}）\n"
                                    "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                                ]
                            return split_chunks(
                                f"{slot_lead}⚠️ 未执行成功\n"
                                f"📁 项目：{proj_name}\n"
                                f"💬 对话：{conv_line}\n"
                                "━━━━━━━━━━\n"
                                f"{perm_err}\n"
                                "💡 建议：保持电脑 Antigravity 桌面端运行以使用「桌面原生模式」，或在推送助手界面勾选「自动放行工具权限」。",
                                max_len=1500,
                            )
                        reply = "（任务已完成，无文本输出）"
                    if has_real_reply:
                        self._set_reply_feedback_eligible(eff_owner_ck, True)
                    if privacy_on_agy:
                        return [
                            f"{slot_lead}✅ 执行完成（{dur:.1f}s）\n"
                            f"🆔 会话：{cid_tag_p}\n"
                            "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                        ]
                    header = (
                        f"{slot_lead}✅ 执行完成（{dur:.1f}s）\n"
                        f"📁 项目：{proj_name}\n"
                        f"💬 对话：{conv_line}\n"
                        "━━━━━━━━━━\n"
                    )
                    return split_chunks(header + reply, max_len=1500)
                if privacy_on_agy:
                    return [
                        f"{slot_lead}❌ 执行失败（{dur:.1f}s）\n"
                        f"🆔 会话：{cid_tag_p}\n"
                        "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                    ]
                err_txt = str(parsed.get("error") or parsed.get("response") or stderr or "未知错误").strip()
                return split_chunks(
                    f"{slot_lead}❌ 执行失败\n📁 项目：{proj_name}\n💬 对话：{conv_line}\n━━━━━━━━━━\n{err_txt}",
                    max_len=1500,
                )

            combined = (stdout or "").strip() or (stderr or "").strip()
            if rc == 0 and combined:
                self._set_reply_feedback_eligible(eff_owner_ck, True)
                if privacy_on_agy:
                    return [
                        f"✅ 执行完成（{cid_ref_base}）\n"
                        "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                    ]
                return split_chunks(f"✅ 执行完成\n📁 项目：{ws_name}\n━━━━━━━━━━\n" + simplify_markdown(combined), max_len=1500)
            if rc != 0:
                if privacy_on_agy:
                    return [
                        f"❌ 执行失败（code={rc} · {cid_ref_base}）\n"
                        "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                    ]
                return split_chunks(f"❌ 执行失败（code={rc} · 项目：{ws_name}）：\n{combined[:1200]}", max_len=1500)
            if privacy_on_agy:
                return [
                    f"✅ 执行完成（{cid_ref_base}）\n"
                    "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                ]
            return [f"✅ 执行完成（项目：{ws_name}，无文本输出）。"]

        except subprocess.TimeoutExpired:
            timeout_sec = max(30, int(cfg.get("remote_timeout_sec", 300)))
            self._log(f"远程任务超时（{timeout_sec}s）已中止")
            if privacy_on_agy:
                return [
                    f"⏱️ 任务执行超过 {timeout_sec} 秒已自动中止（{cid_ref_base}）。\n"
                    "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                ]
            return [f"⏱️ 任务执行超过 {timeout_sec} 秒已自动中止。\n📁 项目：{ws_name}"]
        except FileNotFoundError:
            if privacy_on_agy:
                return ["❌ 未找到 Antigravity CLI，请检查电脑端 agy 是否已安装。"]
            return [f"❌ 未找到 Antigravity CLI（{self._agy_exe}），请检查 agy 是否已安装。"]
        except Exception as exc:
            self._log(f"执行 agy 异常: {exc}")
            if privacy_on_agy:
                return [
                    f"❌ 调用 Antigravity 异常（{cid_ref_base}）。\n"
                    "🔒 隐私模式已隐藏项目名与回复正文，请在电脑端查看。"
                ]
            return [f"❌ 调用 Antigravity 异常：{exc}"]
        finally:
            with self._proc_lock:
                self._active_task_meta = None

    @staticmethod
    def _parse_agy_json(stdout: str) -> dict[str, Any] | None:
        raw = (stdout or "").strip()
        if not raw:
            return None
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
        # Sometimes CLI prints extra lines before/after the final JSON line
        for line in reversed(raw.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict) and ("status" in obj or "response" in obj):
                        return obj
                except json.JSONDecodeError:
                    continue
        return None
