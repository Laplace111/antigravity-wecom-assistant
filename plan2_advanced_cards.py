"""Plan 2: WeCom AI Bot advanced interactive cards (`vote_interaction` & `multiple_interaction`).

Standard-library only module providing:
- Multi-select file batch download card (`vote_interaction`)
- Multi/single-select Agent ask-user card (`vote_interaction`, privacy-mode safe)
- Unified new-task configuration form card (`multiple_interaction`)
- Resilient WeCom `selected_items` callback parsers & validated extractors
- In-place locked card builder (`disable: True` + allowlisted schema) for `aibot_respond_update_msg`
- Automatic graceful fallback to `button_interaction` when WeCom rejects advanced card types
"""
from __future__ import annotations

import math
import ntpath
import os
import posixpath
import re
from typing import Any

from config_store import (
    DEFAULT_REMOTE_MODEL,
    format_model_display,
    is_valid_remote_model_id,
    normalize_remote_model,
    parse_remote_model_presets,
)
from net_utils import truncate_utf8_bytes
from wecom_cards import (
    DEFAULT_SOURCE,
    MAX_BUTTONS,
    MAX_BUTTON_TEXT_CHARS,
    MAX_DESC_CHARS,
    MAX_HITEM_KEY_CHARS,
    MAX_HITEM_VALUE_CHARS,
    MAX_HITEMS,
    MAX_KEY_BYTES,
    MAX_REPLACE_TEXT_CHARS,
    MAX_SUB_TITLE_CHARS,
    MAX_TITLE_CHARS,
    _format_cn_countdown,
    build_ask_user_card,
    build_files_list_card,
    build_updated_card,
    build_waiting_choice_card,
    build_waiting_reminder_card,
    clamp_button_text,
    clamp_text,
    decode_card_action,
    encode_card_action,
    make_task_id,
    sanitize_task_id,
)

# ---------------------------------------------------------------------------
# Protocol & UX limits (WeCom AI Bot template_card official limits)
# ---------------------------------------------------------------------------

MAX_VOTE_OPTIONS = 10
MAX_FILES_BATCH_SEND = 5
MAX_VOTE_OPTION_TEXT_CHARS = 24
MAX_SELECT_LIST = 3
MAX_SELECT_OPTIONS = 10
MAX_SELECT_TITLE_CHARS = 12
MAX_SELECT_OPTION_TEXT_CHARS = 20

VALID_FORM_MODES: tuple[str, ...] = ("auto", "accept-edits", "plan")

FORM_MODEL_OPTIONS: list[tuple[str, str]] = [
    ("default", "客户端默认"),
    ("pro", "Pro"),
    ("flash", "Flash"),
]

FORM_MODE_OPTIONS: list[tuple[str, str]] = [
    ("auto", "自动执行 (auto)"),
    ("accept-edits", "仅改代码 (accept-edits)"),
    ("plan", "仅做规划 (plan)"),
]

_MAX_PARSE_DEPTH = 8
_MAX_FILES_FALLBACK_INDEX = 9
_FOREIGN_FORM_KEYS = frozenset({"project", "project_id", "model", "mode"})

# Strict validation regexes (ASCII digits, bounded length, \A...\Z anchored, blocks injection & DoS)
_SAFE_CONV_ID_DISALLOWED_RE = re.compile(r"[^A-Za-z0-9_-]+")
_SAFE_REQ_ID_DISALLOWED_RE = re.compile(r"[^A-Za-z0-9_@-]+")
_PROJECT_ID_FORBIDDEN_RE = re.compile(
    r'[\x00-\x1f\x7f\u0080-\u009f\u2028\u2029/\\;|&`$<>(){}\[\]"\'!*?~#]'
)
_FILE_OPT_ID_RE = re.compile(r"\A[fF]?([0-9]{1,6})\Z")
_ASK_OPT_ID_RE = re.compile(r"\A(?:opt_)?([0-9]{1,6})\Z", re.IGNORECASE)
_LEADING_NUM_PREFIX_RE = re.compile(r"\A[0-9]{1,4}\.\s*")
_TRAILING_SIZE_PAREN_RE = re.compile(r"\s*\([^()]+\)\s*\Z")
_TIMEOUT_SUFFIX_RE = re.compile(r"\(([0-9]{1,6})s\)")
_VOTE_HINT_RE = re.compile(
    r"(?:\s*·\s*)?(?:多选后点提交|单选后点提交)(?:或直接回复)?(?:\s*\([0-9]{1,6}s\))?"
)
_CONTROL_WS_RE = re.compile(r"[\x00-\x1f\x7f\s]+")


# ---------------------------------------------------------------------------
# Internal sanitization & formatting helpers
# ---------------------------------------------------------------------------


def _sanitize_conv_id(conv_id: str) -> str:
    cleaned = _SAFE_CONV_ID_DISALLOWED_RE.sub("", str(conv_id or "").strip())
    return cleaned[:8].lower()


def _sanitize_req_id(req_id: str) -> str:
    cleaned = _SAFE_REQ_ID_DISALLOWED_RE.sub("", str(req_id or "").strip())
    return cleaned[:64]


def _is_valid_project_id(value: Any) -> bool:
    """Validate project_id allowing Unicode/Chinese/space/_-prefixed slugs while blocking injection."""
    if not isinstance(value, str):
        return False
    if _PROJECT_ID_FORBIDDEN_RE.search(value):
        return False
    raw = value.strip()
    if not raw:
        return False
    if raw[0] in ("-", "."):
        return False
    if ".." in raw:
        return False
    if len(raw.encode("utf-8")) > MAX_KEY_BYTES:
        return False
    return True


def _safe_timeout(timeout_sec: Any, default: int = 300) -> int:
    if isinstance(timeout_sec, bool):
        return default
    try:
        val = int(timeout_sec)
        return val if val > 0 else default
    except (TypeError, ValueError, OverflowError):
        return default


def _clone_source(source: dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(source, dict):
        desc = clamp_text(str(source.get("desc") or ""), 24)
        if desc:
            out = dict(source)
            out["desc"] = desc
            return out
    return dict(DEFAULT_SOURCE)


def _extract_file_name(item: dict[str, Any]) -> str:
    for key in ("name", "filename"):
        val = clamp_text(str(item.get(key) or ""), 200)
        if val:
            return val
    for key in ("rel_path", "path", "full_path"):
        raw = str(item.get(key) or "").strip()
        if raw:
            base = clamp_text(ntpath.basename(raw) or posixpath.basename(raw), 200)
            if base:
                return base
    return ""


def _format_file_size(item: dict[str, Any]) -> str:
    for key in ("size_text", "size"):
        val = item.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, str):
            text = clamp_text(val, 24)
            if text:
                return text
        elif isinstance(val, (int, float)):
            try:
                num = float(val)
            except (OverflowError, ValueError):
                continue
            if (not math.isfinite(num)) or num < 0:
                continue
            if num < 1024:
                return f"{int(num)}B"
            if num < 1024 * 1024:
                return f"{num / 1024:.1f}KB"
            if num < 1024 * 1024 * 1024:
                return f"{num / (1024 * 1024):.1f}MB"
            return f"{num / (1024 * 1024 * 1024):.1f}GB"
    return ""


def _normalize_mode(value: Any, default: str = "auto") -> str:
    mode = str(value or "").strip().lower()
    return mode if mode in VALID_FORM_MODES else default


def _strip_option_number_prefix(text: str) -> str:
    cleaned = _LEADING_NUM_PREFIX_RE.sub("", str(text or "").strip()).strip()
    return cleaned or str(text or "").strip()


def _append_hitem(hitems: list[dict[str, str]], keyname: str, value: str) -> None:
    if len(hitems) >= MAX_HITEMS:
        return
    clean_k = clamp_text(keyname, MAX_HITEM_KEY_CHARS)
    clean_v = clamp_text(value, MAX_HITEM_VALUE_CHARS)
    if clean_k and clean_v:
        hitems.append({"keyname": clean_k, "value": clean_v})


def _encode_suffixed_action(action: str, prefix_arg: str, suffix: str) -> str:
    """Encode `agy:{action}:{prefix_arg}:{suffix}` reserving UTF-8 byte budget for `:{suffix}`."""
    clean_suffix = _CONTROL_WS_RE.sub(" ", str(suffix or "")).strip()
    clean_prefix = _CONTROL_WS_RE.sub(" ", str(prefix_arg or "")).strip()
    if not clean_prefix or not clean_suffix:
        return encode_card_action(action, clean_suffix or clean_prefix)

    header = encode_card_action(action, "") + ":"
    header_bytes = len(header.encode("utf-8"))
    remaining = MAX_KEY_BYTES - header_bytes
    if remaining <= 0:
        return encode_card_action(action, "")

    # Reserve at least half the remaining budget (or full suffix size if smaller) for `:{suffix}`
    max_suffix_bytes = max(1, remaining - 2)
    trimmed_suffix = truncate_utf8_bytes(clean_suffix, min(max_suffix_bytes, max(32, remaining // 2)))
    if not trimmed_suffix:
        return encode_card_action(action, clean_prefix)

    sep_and_suffix = f":{trimmed_suffix}"
    prefix_budget = remaining - len(sep_and_suffix.encode("utf-8"))
    if prefix_budget <= 0:
        return encode_card_action(action, trimmed_suffix)

    trimmed_prefix = truncate_utf8_bytes(clean_prefix, prefix_budget)
    if not trimmed_prefix:
        return encode_card_action(action, trimmed_suffix)

    return encode_card_action(action, f"{trimmed_prefix}:{trimmed_suffix}")


# ---------------------------------------------------------------------------
# 1. vote_interaction builders
# ---------------------------------------------------------------------------


def build_files_vote_card(
    files: list[dict[str, Any]],
    *,
    conv_id: str = "",
    title: str = "多选批量回传文件",
    task_id: str = "",
    source: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Build a WeCom `vote_interaction` multi-select card for batch file download.

    Returns ``None`` when ``files`` has fewer than 1 valid file entry.
    """
    if not files:
        return None

    valid_files: list[tuple[str, str]] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        fname = _extract_file_name(item)
        if not fname:
            continue
        size_text = _format_file_size(item)
        valid_files.append((fname, size_text))

    if not valid_files:
        return None

    sid = _sanitize_conv_id(conv_id)
    tid = sanitize_task_id(task_id) if str(task_id or "").strip() else make_task_id("vfiles")

    total = len(valid_files)
    shown_files = valid_files[:MAX_VOTE_OPTIONS]
    shown = len(shown_files)

    option_list: list[dict[str, Any]] = []
    for idx, (fname, size_text) in enumerate(shown_files, 1):
        raw_label = f"{idx}. {fname} ({size_text})" if size_text else f"{idx}. {fname}"
        option_list.append(
            {
                "id": f"f{idx}",
                "text": clamp_text(raw_label, MAX_VOTE_OPTION_TEXT_CHARS) or f"{idx}. 文件{idx}",
                "is_checked": False,
            }
        )

    clean_title = clamp_text(title or "多选批量回传文件", MAX_TITLE_CHARS) or "多选批量回传文件"
    if total > shown:
        raw_desc = f"共 {total} 个（前 {shown} 个），每次最多批量发送 {MAX_FILES_BATCH_SEND} 个文件"
    elif total > MAX_FILES_BATCH_SEND:
        raw_desc = f"共 {total} 个文件，每次最多批量发送 {MAX_FILES_BATCH_SEND} 个文件"
    else:
        raw_desc = f"共 {total} 个文件，勾选 1~{shown} 个文件后点发送选中"
    clean_desc = clamp_text(raw_desc, MAX_DESC_CHARS)

    main_title: dict[str, str] = {"title": clean_title}
    if clean_desc:
        main_title["desc"] = clean_desc

    return {
        "card_type": "vote_interaction",
        "task_id": tid,
        "source": _clone_source(source),
        "main_title": main_title,
        "checkbox": {
            "question_key": f"files:{sid}" if sid else "files",
            "mode": 1,
            "option_list": option_list,
        },
        "submit_button": {
            "text": clamp_button_text("发送选中"),
            "key": encode_card_action("vfiles", sid),
        },
    }


def build_file_picker_vote_card(
    files: list[dict[str, Any]],
    *,
    conv_id: str = "",
    title: str = "多选相关文件",
    source_label: str = "",
    preselected_paths: list[str] | set[str] | None = None,
    task_id: str = "",
    source: dict[str, Any] | None = None,
    direct_send: bool = False,
) -> dict[str, Any] | None:
    """Build a WeCom `vote_interaction` multi-select card for picking or directly sending files.

    - `direct_send=False`: Selected files go to the follow-up action card (`@文件` context or send).
    - `direct_send=True`: Submitting sends the checked files directly to WeCom (up to 5 per batch).
    Returns ``None`` when ``files`` contains no valid file entries.
    """
    if not files:
        return None

    presel_set: set[str] = set()
    for raw_p in preselected_paths or []:
        s_p = str(raw_p or "").strip()
        if s_p:
            presel_set.add(os.path.normcase(os.path.normpath(s_p)))

    valid_files: list[tuple[str, str, bool]] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        if str(item.get("kind") or "file").lower() == "dir":
            continue
        fname = _extract_file_name(item)
        if not fname:
            continue
        size_text = _format_file_size(item)
        raw_path = str(item.get("path") or "").strip()
        is_checked = bool(raw_path and os.path.normcase(os.path.normpath(raw_path)) in presel_set)
        valid_files.append((fname, size_text, is_checked))

    if not valid_files:
        return None

    sid = _sanitize_conv_id(conv_id)
    is_direct = bool(direct_send)
    action_prefix = "fsend" if is_direct else "fpick"
    tid = sanitize_task_id(task_id) if str(task_id or "").strip() else make_task_id(action_prefix)

    total = len(valid_files)
    shown_files = valid_files[:MAX_VOTE_OPTIONS]
    shown = len(shown_files)

    option_list: list[dict[str, Any]] = []
    for idx, (fname, size_text, is_checked) in enumerate(shown_files, 1):
        raw_label = f"{idx}. {fname} ({size_text})" if size_text else f"{idx}. {fname}"
        option_list.append(
            {
                "id": f"f{idx}",
                "text": clamp_text(raw_label, MAX_VOTE_OPTION_TEXT_CHARS) or f"{idx}. 文件{idx}",
                "is_checked": bool(is_checked),
            }
        )

    default_title = "多选直接发文件" if is_direct else "多选相关文件"
    clean_title = clamp_text(title or default_title, MAX_TITLE_CHARS) or default_title
    src_lbl = clamp_text(str(source_label or ""), 12)
    if is_direct:
        if total > shown:
            raw_desc = f"{src_lbl + '·' if src_lbl else ''}前{shown}/{total}个，勾选直接发你(单次最多{MAX_FILES_BATCH_SEND}个)"
        else:
            raw_desc = f"{src_lbl + '·' if src_lbl else ''}共{total}个，勾选直接发你(单次最多{MAX_FILES_BATCH_SEND}个)"
    elif total > shown:
        raw_desc = f"{src_lbl + '·' if src_lbl else ''}前{shown}/{total}个，勾选后可设上下文或回传"
    else:
        raw_desc = f"{src_lbl + '·' if src_lbl else ''}共{total}个，勾选后可设上下文或回传"
    clean_desc = clamp_text(raw_desc, MAX_DESC_CHARS)

    main_title: dict[str, str] = {"title": clean_title}
    if clean_desc:
        main_title["desc"] = clean_desc

    return {
        "card_type": "vote_interaction",
        "task_id": tid,
        "source": _clone_source(source),
        "main_title": main_title,
        "checkbox": {
            "question_key": f"{action_prefix}:{sid}" if sid else action_prefix,
            "mode": 1,
            "option_list": option_list,
        },
        "submit_button": {
            "text": clamp_button_text("📤发送选中" if is_direct else "确认已选"),
            "key": encode_card_action(action_prefix, sid),
        },
    }


def build_ask_vote_card(
    req_id: str,
    question: str,
    options: list[str],
    *,
    title: str = "",
    workspace_name: str = "",
    conv_title: str = "",
    timeout_sec: int = 300,
    remaining_sec: int | float | None = None,
    allow_free_text: bool = True,
    multi_select: bool = True,
    privacy_mode: bool = False,
    include_workspace: bool = True,
    task_id: str = "",
) -> dict[str, Any]:
    """Build a WeCom `vote_interaction` card for an Agent-initiated ask-user question.

    Strictly respects ``privacy_mode`` by delegating directly to ``build_ask_user_card``
    without exposing titles, questions, workspaces, or options. Falls back to
    ``build_ask_user_card`` when fewer than 2 unique non-empty options remain.
    Preserves original 1-based option indices (`opt_{orig_idx}`) for 1:1 backend alignment.
    """
    safe_timeout = _safe_timeout(timeout_sec, default=300)
    rid = _sanitize_req_id(req_id) or "ask"

    if privacy_mode:
        card = build_ask_user_card(
            rid,
            question,
            options,
            title=title,
            workspace_name=workspace_name,
            timeout_sec=safe_timeout,
            allow_free_text=allow_free_text,
            privacy_mode=True,
            include_workspace=include_workspace,
        )
        if str(task_id or "").strip():
            card["task_id"] = sanitize_task_id(task_id)
        return card

    clean_opts: list[tuple[int, str]] = []
    seen_opts: set[str] = set()
    for orig_idx, raw_opt in enumerate(options or [], 1):
        opt = clamp_text(str(raw_opt or ""), 120)
        if not opt or opt in seen_opts:
            continue
        seen_opts.add(opt)
        clean_opts.append((orig_idx, opt))
        if len(clean_opts) >= MAX_VOTE_OPTIONS:
            break

    if len(clean_opts) < 2:
        card = build_ask_user_card(
            rid,
            question,
            [opt for _, opt in clean_opts],
            title=title,
            workspace_name=workspace_name,
            timeout_sec=safe_timeout,
            allow_free_text=allow_free_text,
            privacy_mode=False,
            include_workspace=include_workspace,
        )
        if len(clean_opts) == 1 and card.get("button_list"):
            orig_idx, opt_text = clean_opts[0]
            if orig_idx != 1:
                card["button_list"][0]["key"] = encode_card_action("ask", f"{rid}:{orig_idx}")
                card["button_list"][0]["text"] = clamp_button_text(f"{orig_idx}.{opt_text}")
        if str(task_id or "").strip():
            card["task_id"] = sanitize_task_id(task_id)
        return card

    tid = sanitize_task_id(task_id) if str(task_id or "").strip() else make_task_id("vask")

    raw_title = clamp_text(str(title or ""), 120)
    raw_question = clamp_text(str(question or ""), 200)
    clean_ctitle = clamp_text(str(conv_title or ""), 60)
    ws = clamp_text(str(workspace_name or ""), 60) if include_workspace else ""
    card_source = _clone_source(None)
    if ws:
        card_source["desc"] = clamp_text(f"Antigravity · {clamp_text(ws, 12)}", 24)

    has_remaining = (remaining_sec is not None) and (not isinstance(remaining_sec, bool))
    mode_hint = "多选后点提交" if multi_select else "单选后点提交"

    if has_remaining:
        ws_hdr = ws or raw_title or "任务"
        rem_tail = f" · 等你选择 · 还剩 {_format_cn_countdown(remaining_sec)}"
        ws_budget = MAX_TITLE_CHARS - len(rem_tail)
        if ws_budget >= 2:
            card_title = f"{clamp_text(ws_hdr, ws_budget)}{rem_tail}"
        else:
            card_title = clamp_text(rem_tail.lstrip(" ·"), MAX_TITLE_CHARS)
        if raw_question and clean_ctitle:
            q_budget = max(8, MAX_DESC_CHARS - len(clamp_text(clean_ctitle, 12)) - 3)
            raw_desc = f"{clamp_text(clean_ctitle, 12)} · {clamp_text(raw_question, q_budget)}"
        elif raw_question:
            q_budget = max(8, MAX_DESC_CHARS - len(mode_hint) - 3)
            raw_desc = f"{clamp_text(raw_question, q_budget)} · {mode_hint}"
        elif clean_ctitle:
            c_budget = max(8, MAX_DESC_CHARS - len(mode_hint) - 3)
            raw_desc = f"{clamp_text(clean_ctitle, c_budget)} · {mode_hint}"
        elif allow_free_text:
            raw_desc = f"{mode_hint}或直接回复"
        else:
            raw_desc = mode_hint
    else:
        card_title = clamp_text(raw_title or raw_question or "❓ Agent 向你提问", MAX_TITLE_CHARS) or "❓ Agent 向你提问"
        tail = f"{mode_hint} ({safe_timeout}s)"
        if raw_title and raw_question:
            q_budget = max(8, MAX_DESC_CHARS - len(tail) - 3)
            raw_desc = f"{clamp_text(raw_question, q_budget)} · {tail}"
        elif ws:
            raw_desc = f"{clamp_text(ws, 14)} · {tail}"
        elif clean_ctitle:
            raw_desc = f"{clamp_text(clean_ctitle, 14)} · {tail}"
        elif allow_free_text:
            raw_desc = f"{mode_hint}或直接回复 ({safe_timeout}s)"
        else:
            raw_desc = tail
    clean_desc = clamp_text(raw_desc, MAX_DESC_CHARS)

    main_title: dict[str, str] = {"title": card_title}
    if clean_desc:
        main_title["desc"] = clean_desc

    option_list: list[dict[str, Any]] = [
        {
            "id": f"opt_{orig_idx}",
            "text": clamp_text(f"{orig_idx}. {opt}", MAX_VOTE_OPTION_TEXT_CHARS) or f"{orig_idx}. 选项{orig_idx}",
            "is_checked": False,
        }
        for orig_idx, opt in clean_opts
    ]

    return {
        "card_type": "vote_interaction",
        "task_id": tid,
        "source": card_source,
        "main_title": main_title,
        "checkbox": {
            "question_key": f"ask:{rid}",
            "mode": 1 if multi_select else 0,
            "option_list": option_list,
        },
        "submit_button": {
            "text": clamp_button_text("提交选择"),
            "key": encode_card_action("vask", rid),
        },
    }


def build_waiting_choice_vote_card(
    event: dict[str, Any],
    *,
    waiting_sec: int = 15,
    remaining_sec: int | float | None = None,
    conv_title: str = "",
    privacy_mode: bool = False,
    include_workspace: bool = True,
    include_task_desc: bool = True,
    task_id: str = "",
) -> dict[str, Any] | None:
    """Build a WeCom `vote_interaction` card for a stuck conversation with multi-select or 5+ options."""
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
    sid = _sanitize_conv_id(cid)
    if not sid:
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
    raw_opts = q0.get("options") if isinstance(q0.get("options"), list) else []
    clean_opts: list[tuple[int, str]] = []
    seen_opts: set[str] = set()
    for orig_idx, raw_opt in enumerate(raw_opts, 1):
        opt = clamp_text(str(raw_opt or ""), 120)
        if not opt or opt in seen_opts:
            continue
        seen_opts.add(opt)
        clean_opts.append((orig_idx, opt))
        if len(clean_opts) >= MAX_VOTE_OPTIONS:
            break

    if len(clean_opts) < 2:
        return build_waiting_choice_card(
            event,
            waiting_sec=waiting_sec,
            remaining_sec=remaining_sec,
            privacy_mode=False,
            include_workspace=include_workspace,
            include_task_desc=include_task_desc,
            task_id=task_id,
        )

    tid = sanitize_task_id(task_id) if str(task_id or "").strip() else make_task_id("vwait")
    multi_select = bool(q0.get("multi_select"))
    ws = clamp_text(str(event.get("workspace_name") or ""), 60) if include_workspace else ""
    card_source = _clone_source(None)
    if ws:
        card_source["desc"] = clamp_text(f"Antigravity · {clamp_text(ws, 12)}", 24)

    header = clamp_text(str(q0.get("header") or ""), 60)
    raw_q = clamp_text(str(q0.get("question") or ""), 200)
    clean_ctitle = clamp_text(str(conv_title or ""), 60)
    has_remaining = (remaining_sec is not None) and (not isinstance(remaining_sec, bool))
    if has_remaining:
        ws_hdr = ws or header or "任务"
        rem_tail = f" · 等你选择 · 还剩 {_format_cn_countdown(remaining_sec)}"
        ws_budget = MAX_TITLE_CHARS - len(rem_tail)
        if ws_budget >= 2:
            card_title = f"{clamp_text(ws_hdr, ws_budget)}{rem_tail}"
        else:
            card_title = clamp_text(rem_tail.lstrip(" ·"), MAX_TITLE_CHARS)
    elif header:
        card_title = clamp_text(f"💬 {header}", MAX_TITLE_CHARS)
    elif ws:
        card_title = clamp_text(f"💬 {clamp_text(ws, 10)}等待选择", MAX_TITLE_CHARS)
    else:
        card_title = "💬 对话等待你做选择"

    mode_hint = "多选后点提交" if multi_select else "单选后点提交"
    if clean_ctitle:
        prefix = f"任务 #{sid} {clamp_text(clean_ctitle, 10)}"
        q_part = raw_q or mode_hint
        q_budget = max(6, MAX_DESC_CHARS - len(prefix) - 3)
        desc = clamp_text(f"{prefix} · {clamp_text(q_part, q_budget)}", MAX_DESC_CHARS)
    else:
        suffix = f" · {mode_hint} · #{sid}"
        q_budget = max(6, MAX_DESC_CHARS - len(suffix))
        desc = clamp_text(f"{clamp_text(raw_q or '请选择选项继续', q_budget)}{suffix}", MAX_DESC_CHARS)

    option_list = [
        {
            "id": f"opt_{orig_idx}",
            "text": clamp_text(f"{orig_idx}. {opt}", MAX_VOTE_OPTION_TEXT_CHARS) or f"{orig_idx}. 选项{orig_idx}",
            "is_checked": False,
        }
        for orig_idx, opt in clean_opts
    ]

    return {
        "card_type": "vote_interaction",
        "task_id": tid,
        "source": card_source,
        "main_title": {"title": card_title, "desc": desc},
        "checkbox": {
            "question_key": f"wait_pick:{sid}",
            "mode": 1 if multi_select else 0,
            "option_list": option_list,
        },
        "submit_button": {
            "text": clamp_button_text("提交选择"),
            "key": encode_card_action("vwait", sid),
        },
    }


# ---------------------------------------------------------------------------
# 2. multiple_interaction builder
# ---------------------------------------------------------------------------


def build_task_form_card(
    projects: list[dict[str, Any]],
    *,
    current_project_id: str = "",
    current_model: str = "",
    current_mode: str = "auto",
    pending_prompt: str = "",
    task_id: str = "",
    source: dict[str, Any] | None = None,
    exec_engine: str = "",
    model_presets: list[tuple[str, str]] | str | dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Build a WeCom `multiple_interaction` form card for project + model + mode selection."""
    select_list: list[dict[str, Any]] = []

    # 1) Project dropdown (optional when projects is empty, e.g. bound-project bot)
    cur_pid = current_project_id.strip() if _is_valid_project_id(current_project_id) else ""

    # Pre-scan explicit valid project IDs so synthetic fallback IDs never collide with real ones
    explicit_pids: set[str] = set()
    for proj in projects or []:
        if not isinstance(proj, dict):
            continue
        raw_pid_obj = proj.get("project_id")
        if raw_pid_obj is None or raw_pid_obj == "":
            raw_pid_obj = proj.get("id")
        if isinstance(raw_pid_obj, str) and _is_valid_project_id(raw_pid_obj):
            explicit_pids.add(raw_pid_obj.strip())

    all_proj_options: list[dict[str, str]] = []
    seen_pids: set[str] = set()
    for proj in projects or []:
        if not isinstance(proj, dict):
            continue
        raw_pid_obj = proj.get("project_id")
        if raw_pid_obj is None or raw_pid_obj == "":
            raw_pid_obj = proj.get("id")
        has_raw_pid = raw_pid_obj is not None and str(raw_pid_obj).strip() != ""

        pname = ""
        for k in ("project_name", "name", "title"):
            val = clamp_text(str(proj.get(k) or ""), 120)
            if val:
                pname = val
                break

        if has_raw_pid:
            if not _is_valid_project_id(raw_pid_obj):
                continue
            safe_pid = str(raw_pid_obj).strip()
        else:
            # Never emit unresolvable synthetic IDs like `p1`/`p2`; use a real valid identifier
            # (non-colliding project name) when resolvable, otherwise skip the invalid item.
            if not pname or not _is_valid_project_id(pname):
                continue
            if pname in explicit_pids or pname in seen_pids:
                continue
            safe_pid = pname

        if safe_pid in seen_pids:
            continue
        seen_pids.add(safe_pid)

        label = clamp_text(pname or safe_pid, MAX_SELECT_OPTION_TEXT_CHARS) or safe_pid[:MAX_SELECT_OPTION_TEXT_CHARS]
        all_proj_options.append({"id": safe_pid, "text": label})

    if all_proj_options:
        proj_options = all_proj_options[:MAX_SELECT_OPTIONS]
        proj_ids_shown = {opt["id"] for opt in proj_options}
        if cur_pid and cur_pid not in proj_ids_shown:
            matched = next((opt for opt in all_proj_options if opt["id"] == cur_pid), None)
            if matched is not None:
                proj_options = [matched, *all_proj_options[: MAX_SELECT_OPTIONS - 1]]
                proj_ids_shown = {opt["id"] for opt in proj_options}
        selected_pid = cur_pid if (cur_pid and cur_pid in proj_ids_shown) else proj_options[0]["id"]
        select_list.append(
            {
                "question_key": "project",
                "title": clamp_text("目标项目", MAX_SELECT_TITLE_CHARS),
                "selected_id": selected_pid,
                "option_list": proj_options,
            }
        )

    # 2) Model dropdown
    raw_model = str(current_model or "").strip()
    if raw_model and is_valid_remote_model_id(raw_model):
        norm_model = normalize_remote_model(raw_model)
    else:
        norm_model = DEFAULT_REMOTE_MODEL

    if model_presets is not None:
        model_entries: list[tuple[str, str]] = list(parse_remote_model_presets(model_presets))
    else:
        model_entries = list(FORM_MODEL_OPTIONS)
    known_model_ids = {mid for mid, _ in model_entries}
    if norm_model not in known_model_ids:
        custom_label = format_model_display(norm_model, short=True)
        model_entries = [(norm_model, custom_label), *model_entries]

    model_options: list[dict[str, str]] = []
    seen_models: set[str] = set()
    for mid, label in model_entries:
        if not mid or mid in seen_models:
            continue
        seen_models.add(mid)
        model_options.append(
            {
                "id": mid,
                "text": clamp_text(label, MAX_SELECT_OPTION_TEXT_CHARS) or mid[:MAX_SELECT_OPTION_TEXT_CHARS],
            }
        )
        if len(model_options) >= MAX_SELECT_OPTIONS:
            break

    select_list.append(
        {
            "question_key": "model",
            "title": clamp_text("执行模型", MAX_SELECT_TITLE_CHARS),
            "selected_id": norm_model if norm_model in seen_models else model_options[0]["id"],
            "option_list": model_options,
        }
    )

    # 3) Mode dropdown
    norm_mode = _normalize_mode(current_mode, default="auto")
    mode_options = [
        {
            "id": mode_id,
            "text": clamp_text(label, MAX_SELECT_OPTION_TEXT_CHARS),
        }
        for mode_id, label in FORM_MODE_OPTIONS[:MAX_SELECT_OPTIONS]
    ]
    select_list.append(
        {
            "question_key": "mode",
            "title": clamp_text("执行模式", MAX_SELECT_TITLE_CHARS),
            "selected_id": norm_mode,
            "option_list": mode_options,
        }
    )

    select_list = select_list[:MAX_SELECT_LIST]
    if not select_list:
        return None

    tid = sanitize_task_id(task_id) if str(task_id or "").strip() else make_task_id("mtask")
    clean_prompt = clamp_text(str(pending_prompt or ""), 120)
    is_desktop_engine = str(exec_engine or "").strip().lower() == "desktop"
    if is_desktop_engine:
        if clean_prompt:
            prefix = "任务："
            suffix = "（模式仅CLI生效）"
            prompt_budget = max(4, MAX_DESC_CHARS - len(prefix) - len(suffix))
            desc = f"{prefix}{clamp_text(clean_prompt, prompt_budget)}{suffix}"
        else:
            desc = clamp_text("桌面直连：模式仅CLI生效，选好点确认", MAX_DESC_CHARS)
    elif clean_prompt:
        desc = clamp_text(f"任务：{clean_prompt}", MAX_DESC_CHARS)
    else:
        desc = clamp_text("选好项目/模型/模式后点确认", MAX_DESC_CHARS)

    main_title: dict[str, str] = {"title": clamp_text("新任务配置表单", MAX_TITLE_CHARS)}
    if desc:
        main_title["desc"] = desc

    return {
        "card_type": "multiple_interaction",
        "task_id": tid,
        "source": _clone_source(source),
        "main_title": main_title,
        "select_list": select_list,
        "submit_button": {
            "text": clamp_button_text("确认配置"),
            "key": encode_card_action("mtask", "submit"),
        },
    }


# ---------------------------------------------------------------------------
# 3. Callback `selected_items` parsers & validated extractors
# ---------------------------------------------------------------------------

_WRAPPER_KEYS = ("selected_items", "SelectedItems", "selected_item", "SelectedItem")


def _extract_option_values(raw: Any, *, _depth: int = 0) -> list[str]:
    if _depth >= _MAX_PARSE_DEPTH or raw is None or isinstance(raw, bool):
        return []
    out: list[str] = []
    if isinstance(raw, str):
        if not raw.strip():
            return out
        val = raw.strip(" ")
        if val:
            out.append(val)
        return out
    if isinstance(raw, int):
        out.append(str(raw))
        return out
    if isinstance(raw, (list, tuple)):
        for elem in raw:
            out.extend(_extract_option_values(elem, _depth=_depth + 1))
        return out
    if isinstance(raw, dict):
        for key in ("option_id", "OptionId", "option_ids", "OptionIds", "id", "value"):
            if key in raw and raw[key] is not None:
                out.extend(_extract_option_values(raw[key], _depth=_depth + 1))
        return out
    return out


def _merge_selected_maps(dst: dict[str, list[str]], src: dict[str, list[str]]) -> None:
    for qkey, vals in src.items():
        bucket = dst.setdefault(qkey, [])
        seen = set(bucket)
        for val in vals:
            if val and val not in seen:
                seen.add(val)
                bucket.append(val)


def parse_selected_items_map(selected_items: Any, *, _depth: int = 0) -> dict[str, list[str]]:
    """Parse all WeCom `selected_items` callback shapes into `{question_key: [option_ids...]}`.

    Guards against deeply nested payload DoS (`_MAX_PARSE_DEPTH = 8`) and handles
    nested PascalCase/camelCase wrappers even inside lists.
    """
    if _depth >= _MAX_PARSE_DEPTH or selected_items is None:
        return {}

    result: dict[str, list[str]] = {}

    if isinstance(selected_items, dict):
        has_wrapper = any(k in selected_items for k in _WRAPPER_KEYS)
        if has_wrapper:
            for wk in _WRAPPER_KEYS:
                if wk in selected_items and selected_items[wk] is not None:
                    nested = parse_selected_items_map(selected_items[wk], _depth=_depth + 1)
                    _merge_selected_maps(result, nested)
            if "question_key" not in selected_items and "QuestionKey" not in selected_items:
                return result
        items: list[Any] = [selected_items]
    elif isinstance(selected_items, (list, tuple)):
        items = list(selected_items)
    else:
        return {}

    for entry in items:
        if isinstance(entry, (list, tuple)):
            _merge_selected_maps(result, parse_selected_items_map(entry, _depth=_depth + 1))
            continue
        if not isinstance(entry, dict):
            continue

        # Unwrap nested selected_item(s)/SelectedItem(s) wrapper dicts appearing inside a list
        has_entry_wrapper = any(k in entry for k in _WRAPPER_KEYS)
        has_qkey = ("question_key" in entry) or ("QuestionKey" in entry)
        if has_entry_wrapper and not has_qkey:
            _merge_selected_maps(result, parse_selected_items_map(entry, _depth=_depth + 1))
            continue

        raw_qkey = entry.get("question_key")
        if raw_qkey is None:
            raw_qkey = entry.get("QuestionKey")
        if not isinstance(raw_qkey, str):
            continue
        qkey = raw_qkey.strip()
        if not qkey:
            continue

        raw_vals: list[str] = []
        for field in ("option_ids", "OptionIds", "option_id", "OptionId"):
            if field in entry and entry[field] is not None:
                raw_vals.extend(_extract_option_values(entry[field], _depth=_depth + 1))

        bucket = result.setdefault(qkey, [])
        seen = set(bucket)
        for val in raw_vals:
            if val and val not in seen:
                seen.add(val)
                bucket.append(val)

    return result


def extract_file_indices_from_selection(
    selected_items: Any,
    *,
    max_index: int = 20,
    expected_key: str = "",
) -> list[int]:
    """Extract sorted unique 1-based file indices from `f1`, `f2`, ... or `'1'`, `'2'` within `1..max_index`."""
    if isinstance(max_index, bool):
        return []
    try:
        cap = int(max_index)
    except (TypeError, ValueError, OverflowError):
        return []
    if cap < 1:
        return []

    sel_map = parse_selected_items_map(selected_items)
    if not sel_map:
        return []

    clean_expected = str(expected_key or "").strip()
    if clean_expected:
        target_keys = [clean_expected] if clean_expected in sel_map else []
    else:
        file_keys = [
            k
            for k in sel_map
            if k in ("files", "fpick", "fsend") or k.startswith(("files:", "fpick:", "fsend:"))
        ]
        if file_keys:
            target_keys = file_keys
        else:
            target_keys = [
                k for k in sel_map if k not in _FOREIGN_FORM_KEYS and k != "ask" and not k.startswith("ask:")
            ]

    indices: set[int] = set()
    for key in target_keys:
        for oid in sel_map.get(key, []):
            match = _FILE_OPT_ID_RE.fullmatch(str(oid).strip(" "))
            if not match:
                continue
            idx = int(match.group(1))
            if 1 <= idx <= cap:
                indices.add(idx)

    return sorted(indices)


def extract_ask_indices_from_selection(
    selected_items: Any,
    *,
    max_index: int = 20,
    expected_key: str = "",
) -> list[int]:
    """Extract sorted unique 1-based ask option indices from `opt_1`, `opt_2`, ... or `'1'`, `'2'`."""
    if isinstance(max_index, bool):
        return []
    try:
        cap = int(max_index)
    except (TypeError, ValueError, OverflowError):
        return []
    if cap < 1:
        return []

    sel_map = parse_selected_items_map(selected_items)
    if not sel_map:
        return []

    clean_expected = str(expected_key or "").strip()
    if clean_expected:
        target_keys = [clean_expected] if clean_expected in sel_map else []
    else:
        ask_keys = [k for k in sel_map if k == "ask" or k.startswith("ask:")]
        if ask_keys:
            target_keys = ask_keys
        else:
            target_keys = [
                k for k in sel_map if k not in _FOREIGN_FORM_KEYS and k != "files" and not k.startswith("files:")
            ]

    indices: set[int] = set()
    for key in target_keys:
        for oid in sel_map.get(key, []):
            match = _ASK_OPT_ID_RE.fullmatch(str(oid).strip(" "))
            if not match:
                continue
            idx = int(match.group(1))
            if 1 <= idx <= cap:
                indices.add(idx)

    return sorted(indices)


def extract_task_form_selection(selected_items: Any) -> dict[str, str]:
    """Extract validated `{"project_id", "model", "mode"}` from a `multiple_interaction` callback."""
    sel_map = parse_selected_items_map(selected_items)

    proj_vals = sel_map.get("project") or sel_map.get("project_id") or []
    raw_project = proj_vals[0] if proj_vals else ""
    project_id = raw_project.strip() if _is_valid_project_id(raw_project) else ""

    model_vals = sel_map.get("model") or []
    raw_model = model_vals[0].strip() if model_vals else ""
    if raw_model and is_valid_remote_model_id(raw_model):
        model = normalize_remote_model(raw_model)
    else:
        model = ""

    mode_vals = sel_map.get("mode") or []
    raw_mode = mode_vals[0].strip().lower() if mode_vals else ""
    mode = raw_mode if raw_mode in VALID_FORM_MODES else ""

    return {
        "project_id": project_id,
        "model": model,
        "mode": mode,
    }


# ---------------------------------------------------------------------------
# 4. In-place lock updater (`disable: True`, allowlisted schema) & fallback
# ---------------------------------------------------------------------------


def _sanitize_submit_button(card: dict[str, Any]) -> dict[str, str] | None:
    sb = card.get("submit_button")
    if not isinstance(sb, dict):
        return None
    text = clamp_button_text(str(sb.get("text") or ""))
    key = truncate_utf8_bytes(str(sb.get("key") or "").strip(), MAX_KEY_BYTES)
    if not text or not key:
        return None
    return {"text": text, "key": key}


def _sanitize_main_title(card: dict[str, Any], default_title: str = "操作已提交") -> dict[str, str]:
    mt = card.get("main_title") if isinstance(card.get("main_title"), dict) else {}
    title = clamp_text(str(mt.get("title") or ""), MAX_TITLE_CHARS) or default_title
    desc = clamp_text(str(mt.get("desc") or ""), MAX_DESC_CHARS)
    out: dict[str, str] = {"title": title}
    if desc:
        out["desc"] = desc
    return out


def _sanitize_locked_checkbox(
    card: dict[str, Any],
    selected_map: dict[str, list[str]] | None = None,
) -> dict[str, Any] | None:
    cb = card.get("checkbox")
    if not isinstance(cb, dict):
        return None
    raw_qkey = cb.get("question_key")
    if not isinstance(raw_qkey, str):
        return None
    qkey = truncate_utf8_bytes(raw_qkey.strip(), MAX_KEY_BYTES)
    if not qkey:
        return None

    raw_mode = cb.get("mode")
    mode = raw_mode if (not isinstance(raw_mode, bool) and raw_mode in (0, 1)) else 1

    raw_opts = cb.get("option_list")
    if not isinstance(raw_opts, list) or not raw_opts:
        return None

    clean_opts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for opt in raw_opts:
        if not isinstance(opt, dict):
            continue
        oid = truncate_utf8_bytes(str(opt.get("id") or "").strip(), MAX_KEY_BYTES)
        otext = clamp_text(str(opt.get("text") or ""), MAX_VOTE_OPTION_TEXT_CHARS)
        if not oid or not otext or oid in seen_ids:
            continue
        seen_ids.add(oid)
        clean_opts.append(
            {
                "id": oid,
                "text": otext,
                "is_checked": bool(opt.get("is_checked", False)),
            }
        )
        if len(clean_opts) >= MAX_VOTE_OPTIONS:
            break

    if not clean_opts:
        return None

    chosen_ids: list[str] = []
    if selected_map:
        matched_vals = selected_map.get(qkey)
        if matched_vals is None:
            matched_vals = selected_map.get(raw_qkey.strip())
        if matched_vals is None and len(selected_map) == 1:
            matched_vals = next(iter(selected_map.values()))
        if matched_vals:
            for raw_val in matched_vals:
                cand = truncate_utf8_bytes(str(raw_val).strip(), MAX_KEY_BYTES)
                if cand:
                    chosen_ids.append(cand)

    if chosen_ids:
        if mode == 0:
            first_valid = next((cid for cid in chosen_ids if cid in seen_ids), "")
            chosen_set = {first_valid} if first_valid else set()
        else:
            chosen_set = set(chosen_ids)
        for opt in clean_opts:
            opt["is_checked"] = opt["id"] in chosen_set

    return {
        "question_key": qkey,
        "mode": mode,
        "disable": True,
        "option_list": clean_opts,
    }


def _sanitize_locked_select_list(
    card: dict[str, Any],
    selected_map: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]] | None:
    sl = card.get("select_list")
    if not isinstance(sl, list) or not sl:
        return None

    clean_list: list[dict[str, Any]] = []
    seen_qkeys: set[str] = set()
    for entry in sl:
        if not isinstance(entry, dict):
            continue
        raw_qk = entry.get("question_key")
        if not isinstance(raw_qk, str):
            continue
        qk = truncate_utf8_bytes(raw_qk.strip(), MAX_KEY_BYTES)
        if not qk or qk in seen_qkeys:
            continue

        raw_opts = entry.get("option_list")
        if not isinstance(raw_opts, list) or not raw_opts:
            continue

        clean_opts: list[dict[str, str]] = []
        seen_opt_ids: set[str] = set()
        for opt in raw_opts:
            if not isinstance(opt, dict):
                continue
            oid = truncate_utf8_bytes(str(opt.get("id") or "").strip(), MAX_KEY_BYTES)
            otext = clamp_text(str(opt.get("text") or ""), MAX_SELECT_OPTION_TEXT_CHARS)
            if not oid or not otext or oid in seen_opt_ids:
                continue
            seen_opt_ids.add(oid)
            clean_opts.append({"id": oid, "text": otext})
            if len(clean_opts) >= MAX_SELECT_OPTIONS:
                break

        if not clean_opts:
            continue

        seen_qkeys.add(qk)
        chosen_id = ""
        if selected_map:
            matched_vals = selected_map.get(qk)
            if matched_vals is None:
                matched_vals = selected_map.get(raw_qk.strip())
            if matched_vals:
                for raw_val in matched_vals:
                    cand = truncate_utf8_bytes(str(raw_val).strip(), MAX_KEY_BYTES)
                    if cand and cand in seen_opt_ids:
                        chosen_id = cand
                        break

        raw_sel = str(entry.get("selected_id") or "").strip()
        if chosen_id:
            selected_id = chosen_id
        else:
            selected_id = raw_sel if raw_sel in seen_opt_ids else clean_opts[0]["id"]
        sel_title = clamp_text(str(entry.get("title") or ""), MAX_SELECT_TITLE_CHARS)

        item: dict[str, Any] = {
            "question_key": qk,
            "disable": True,
            "selected_id": selected_id,
            "option_list": clean_opts,
        }
        if sel_title:
            item["title"] = sel_title
        clean_list.append(item)
        if len(clean_list) >= MAX_SELECT_LIST:
            break

    return clean_list or None


def build_locked_advanced_card(
    task_id: str,
    *,
    original_card: dict[str, Any] | None = None,
    replace_text: str = "已提交",
    selected_items: Any = None,
    expected_card_type: str = "",
    allow_cross_type_fallback: bool = True,
) -> dict[str, Any] | None:
    """Construct an allowlisted locked card (`disable: True`) for `aibot_respond_update_msg`.

    When ``selected_items`` is provided, preserves the user's actual checkbox
    selections (`vote_interaction`) or dropdown choices (`multiple_interaction`)
    on the locked card. Never copies unsupported/unknown fields from
    ``original_card``. When ``allow_cross_type_fallback=False`` and the target
    card is `vote_interaction` / `multiple_interaction` without valid original
    controls, returns ``None`` instead of emitting an illegal cross-type
    `button_interaction` update.
    """
    clean_tid = sanitize_task_id(task_id)
    clean_replace = clamp_text(replace_text, MAX_REPLACE_TEXT_CHARS) or "已提交"
    selected_map = (
        parse_selected_items_map(selected_items) if selected_items is not None else None
    )

    orig_ctype = (
        str(original_card.get("card_type") or "").strip().lower()
        if isinstance(original_card, dict)
        else ""
    )
    if isinstance(original_card, dict):
        ctype = orig_ctype
        clean_sb = _sanitize_submit_button(original_card)

        if ctype == "vote_interaction" and clean_sb is not None:
            clean_cb = _sanitize_locked_checkbox(original_card, selected_map=selected_map)
            if clean_cb is not None:
                return {
                    "card_type": "vote_interaction",
                    "task_id": clean_tid,
                    "source": _clone_source(original_card.get("source")),
                    "main_title": _sanitize_main_title(original_card),
                    "checkbox": clean_cb,
                    "submit_button": clean_sb,
                    "replace_text": clean_replace,
                }

        if ctype == "multiple_interaction" and clean_sb is not None:
            clean_sl = _sanitize_locked_select_list(original_card, selected_map=selected_map)
            if clean_sl is not None:
                return {
                    "card_type": "multiple_interaction",
                    "task_id": clean_tid,
                    "source": _clone_source(original_card.get("source")),
                    "main_title": _sanitize_main_title(original_card),
                    "select_list": clean_sl,
                    "submit_button": clean_sb,
                    "replace_text": clean_replace,
                }

    target_ctype = str(expected_card_type or "").strip().lower() or orig_ctype
    if (not allow_cross_type_fallback) and target_ctype in (
        "vote_interaction",
        "multiple_interaction",
    ):
        return None

    return build_updated_card(
        clean_tid,
        original_card=original_card,
        replace_text=clean_replace,
        lock_buttons=True,
    )


def _trim_button_list(buttons: list[dict[str, Any]], max_buttons: int, *, keep_last: bool = True) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for btn in buttons:
        if not isinstance(btn, dict):
            continue
        bkey = str(btn.get("key") or "").strip()
        if not bkey or bkey in seen_keys:
            continue
        seen_keys.add(bkey)
        deduped.append(btn)
    cap = max(1, min(int(max_buttons), MAX_BUTTONS))
    if len(deduped) <= cap:
        return deduped
    if cap == 1 or not keep_last:
        return deduped[:cap]
    return [*deduped[: cap - 1], deduped[-1]]


def _convert_vote_card_to_button_fallback(
    card: dict[str, Any],
    *,
    btn_cap: int,
    tid: str,
    source: dict[str, Any],
    orig_title: str,
    orig_desc: str,
    sb_action: str,
    sb_arg: str,
) -> dict[str, Any] | None:
    checkbox = card.get("checkbox")
    if not isinstance(checkbox, dict):
        return None
    qkey = str(checkbox.get("question_key") or "").strip()
    raw_options = checkbox.get("option_list")
    if not isinstance(raw_options, list) or not raw_options:
        return None

    valid_opts: list[dict[str, str]] = []
    for idx, opt in enumerate(raw_options, 1):
        if not isinstance(opt, dict):
            continue
        oid = str(opt.get("id") or "").strip() or f"opt_{idx}"
        otext = clamp_text(str(opt.get("text") or ""), 120)
        if not otext:
            continue
        valid_opts.append({"id": oid, "text": otext})

    if not valid_opts:
        return None

    opt_cap = max(1, min(5, btn_cap - 1)) if btn_cap >= 2 else 1

    # Flavor 1: files vote card (`vfiles` -> `file:{idx}:{sid}` with indices bounded to 1..9)
    if sb_action == "vfiles" or qkey == "files" or qkey.startswith("files:"):
        raw_sid = sb_arg if sb_action == "vfiles" else (qkey.partition(":")[2] if qkey.startswith("files:") else "")
        sid = _sanitize_conv_id(raw_sid)

        file_dicts: list[dict[str, Any]] = []
        parsed_indices: list[int] = []
        seen_file_indices: set[int] = set()
        for pos, opt in enumerate(valid_opts, 1):
            match = _FILE_OPT_ID_RE.fullmatch(opt["id"])
            if match:
                fidx = int(match.group(1))
            else:
                fidx = pos
            if not (1 <= fidx <= _MAX_FILES_FALLBACK_INDEX) or fidx in seen_file_indices:
                continue
            seen_file_indices.add(fidx)
            parsed_indices.append(fidx)
            clean_name = _strip_option_number_prefix(opt["text"])
            clean_name_no_size = _TRAILING_SIZE_PAREN_RE.sub("", clean_name).strip() or clean_name
            file_dicts.append({"name": clean_name_no_size})

        fallback = build_files_list_card(
            file_dicts[:opt_cap],
            title=orig_title or "一键回传文件",
            back_conv_id=sid,
            include_back=(btn_cap >= 2),
        )
        file_btn_count = min(opt_cap, len(parsed_indices))
        for btn_i in range(file_btn_count):
            real_idx = parsed_indices[btn_i]
            file_arg = f"{real_idx}:{sid}" if sid else str(real_idx)
            fallback["button_list"][btn_i]["key"] = encode_card_action("file", file_arg)
            fallback["button_list"][btn_i]["text"] = clamp_button_text(
                f"{real_idx}.{file_dicts[btn_i]['name']}"
            )

        fallback["button_list"] = _trim_button_list(fallback["button_list"], btn_cap, keep_last=(btn_cap >= 2))
        fallback["task_id"] = tid
        fallback["source"] = source
        total_valid = len(parsed_indices)
        if total_valid > opt_cap:
            fallback["main_title"]["desc"] = clamp_text(
                f"展示前 {opt_cap} 个（共 {total_valid} 个，也可回复编号）",
                MAX_DESC_CHARS,
            )
            fallback["sub_title_text"] = clamp_text(
                f"已自动降级为单点模式（前 {opt_cap}/{total_valid} 个，其余可回复文件编号）",
                MAX_SUB_TITLE_CHARS,
            )
        elif total_valid > 0:
            fallback["sub_title_text"] = clamp_text(
                "已自动降级为单点模式，点击按钮即可回传文件",
                MAX_SUB_TITLE_CHARS,
            )
        return fallback

    # Flavor 1b: related-file picker vote card (`fpick` -> `fbr:tog:{idx}` + open browser fallback)
    if sb_action == "fpick" or qkey == "fpick" or qkey.startswith("fpick:"):
        raw_sid = sb_arg if sb_action == "fpick" else (qkey.partition(":")[2] if qkey.startswith("fpick:") else "")
        sid = _sanitize_conv_id(raw_sid)

        buttons_fp: list[dict[str, Any]] = []
        hitems_fp: list[dict[str, str]] = []
        shown_count = 0
        for pos, opt in enumerate(valid_opts, 1):
            match = _FILE_OPT_ID_RE.fullmatch(opt["id"])
            fidx = int(match.group(1)) if match else pos
            if fidx < 1 or fidx > MAX_VOTE_OPTIONS:
                continue
            clean_name = _strip_option_number_prefix(opt["text"])
            clean_name_no_size = _TRAILING_SIZE_PAREN_RE.sub("", clean_name).strip() or clean_name
            if len(buttons_fp) < opt_cap:
                buttons_fp.append(
                    {
                        "text": clamp_button_text(f"☐{fidx}.{clean_name_no_size}") or f"文件{fidx}",
                        "style": 1 if not buttons_fp else 2,
                        "key": encode_card_action("fbr", f"tog:{fidx}"),
                    }
                )
                _append_hitem(hitems_fp, f"文件{fidx}", clean_name)
                shown_count += 1

        if btn_cap >= 2:
            buttons_fp.append(
                {
                    "text": clamp_button_text("📁浏览目录"),
                    "style": 2,
                    "key": encode_card_action("conv_fpick", sid) if sid else encode_card_action("cmd", "pick_files"),
                }
            )
        buttons_fp = _trim_button_list(buttons_fp, btn_cap, keep_last=(btn_cap >= 2))
        if not buttons_fp:
            return None

        total_fp = len(valid_opts)
        fp_desc = (
            f"展示前 {shown_count}/{total_fp} 个，可点击勾选或浏览目录"
            if total_fp > shown_count
            else "已降级为按钮模式，点击勾选或浏览目录"
        )
        out_fp: dict[str, Any] = {
            "card_type": "button_interaction",
            "task_id": tid,
            "source": source,
            "main_title": {
                "title": clamp_text(orig_title or "选择相关文件", MAX_TITLE_CHARS) or "选择相关文件",
                "desc": clamp_text(fp_desc, MAX_DESC_CHARS),
            },
            "sub_title_text": clamp_text(
                "多选复选框不可用，已自动切换为按钮卡片选择模式",
                MAX_SUB_TITLE_CHARS,
            ),
            "button_list": buttons_fp,
        }
        if hitems_fp:
            out_fp["horizontal_content_list"] = hitems_fp[:MAX_HITEMS]
        return out_fp

    # Flavor 1c: direct-send multi-select vote card (`fsend` -> `fbr_send:v{idx}:0:{sid}` + browse fallback)
    if sb_action == "fsend" or qkey == "fsend" or qkey.startswith("fsend:"):
        raw_sid = sb_arg if sb_action == "fsend" else (qkey.partition(":")[2] if qkey.startswith("fsend:") else "")
        sid = _sanitize_conv_id(raw_sid)

        buttons_fs: list[dict[str, Any]] = []
        hitems_fs: list[dict[str, str]] = []
        shown_count_fs = 0
        for pos, opt in enumerate(valid_opts, 1):
            match = _FILE_OPT_ID_RE.fullmatch(opt["id"])
            fidx = int(match.group(1)) if match else pos
            if fidx < 1 or fidx > MAX_VOTE_OPTIONS:
                continue
            clean_name = _strip_option_number_prefix(opt["text"])
            clean_name_no_size = _TRAILING_SIZE_PAREN_RE.sub("", clean_name).strip() or clean_name
            if len(buttons_fs) < opt_cap:
                fs_arg = f"v{fidx}:0:{sid}" if sid else f"v{fidx}:0"
                buttons_fs.append(
                    {
                        "text": clamp_button_text(f"📤{fidx}.{clean_name_no_size}") or f"文件{fidx}",
                        "style": 1 if not buttons_fs else 2,
                        "key": encode_card_action("fbr_send", fs_arg),
                    }
                )
                _append_hitem(hitems_fs, f"文件{fidx}", clean_name)
                shown_count_fs += 1

        if btn_cap >= 2:
            buttons_fs.append(
                {
                    "text": clamp_button_text("📁挑文件发我"),
                    "style": 2,
                    "key": encode_card_action("conv_fsend", sid) if sid else encode_card_action("cmd", "send_files"),
                }
            )
        buttons_fs = _trim_button_list(buttons_fs, btn_cap, keep_last=(btn_cap >= 2))
        if not buttons_fs:
            return None

        total_fs = len(valid_opts)
        fs_desc = (
            f"展示前 {shown_count_fs}/{total_fs} 个，点击按钮直接发给你"
            if total_fs > shown_count_fs
            else "已降级为按钮模式，点击文件直接发给你"
        )
        out_fs: dict[str, Any] = {
            "card_type": "button_interaction",
            "task_id": tid,
            "source": source,
            "main_title": {
                "title": clamp_text(orig_title or "直接发送文件", MAX_TITLE_CHARS) or "直接发送文件",
                "desc": clamp_text(fs_desc, MAX_DESC_CHARS),
            },
            "sub_title_text": clamp_text(
                "多选复选框不可用，已自动切换为单点直接回传模式",
                MAX_SUB_TITLE_CHARS,
            ),
            "button_list": buttons_fs,
        }
        if hitems_fs:
            out_fs["horizontal_content_list"] = hitems_fs[:MAX_HITEMS]
        return out_fs

    # Flavor 2: ask vote card (`vask` -> `ask:{rid}:{idx}`)
    if sb_action == "vask" or qkey == "ask" or qkey.startswith("ask:"):
        raw_rid = sb_arg if sb_action == "vask" else (qkey.partition(":")[2] if qkey.startswith("ask:") else "")
        rid = _sanitize_req_id(raw_rid) or "ask"

        clean_opt_texts: list[str] = []
        parsed_indices: list[int] = []
        seen_ask_indices: set[int] = set()
        for pos, opt in enumerate(valid_opts, 1):
            match = _ASK_OPT_ID_RE.fullmatch(opt["id"])
            oidx = int(match.group(1)) if match else pos
            if oidx < 1 or oidx in seen_ask_indices:
                continue
            seen_ask_indices.add(oidx)
            parsed_indices.append(oidx)
            clean_opt_texts.append(_strip_option_number_prefix(opt["text"]))

        timeout_match = _TIMEOUT_SUFFIX_RE.search(orig_desc)
        parsed_timeout = _safe_timeout(timeout_match.group(1), default=300) if timeout_match else 300
        cleaned_question = _VOTE_HINT_RE.sub("", orig_desc).strip(" ·-")
        src_desc = str(source.get("desc") or "")
        src_ws = src_desc.split("·", 1)[1].strip() if "·" in src_desc else ""
        if not cleaned_question or (src_ws and cleaned_question == src_ws):
            question_for_btn = orig_title or "请选择一项"
        else:
            question_for_btn = cleaned_question

        fallback = build_ask_user_card(
            rid,
            question_for_btn,
            clean_opt_texts[:opt_cap],
            title=orig_title or "❓ Agent 向你提问",
            timeout_sec=parsed_timeout,
            privacy_mode=False,
        )
        opt_btn_count = min(opt_cap, len(parsed_indices))
        for btn_i in range(opt_btn_count):
            real_idx = parsed_indices[btn_i]
            fallback["button_list"][btn_i]["key"] = encode_card_action("ask", f"{rid}:{real_idx}")
            fallback["button_list"][btn_i]["text"] = clamp_button_text(
                f"{real_idx}.{clean_opt_texts[btn_i]}"
            )
            if isinstance(fallback.get("horizontal_content_list"), list) and btn_i < len(fallback["horizontal_content_list"]):
                fallback["horizontal_content_list"][btn_i]["keyname"] = clamp_text(
                    f"选项{real_idx}", MAX_HITEM_KEY_CHARS
                )

        fallback["button_list"] = _trim_button_list(fallback["button_list"], btn_cap, keep_last=(btn_cap >= 2))
        fallback["task_id"] = tid
        fallback["source"] = source
        if len(parsed_indices) > opt_cap:
            fallback["sub_title_text"] = clamp_text(
                f"{question_for_btn}（已降级单选，展示前 {opt_cap}/{len(parsed_indices)} 项）",
                MAX_SUB_TITLE_CHARS,
            )
        return fallback

    # Flavor 2b: waiting-choice vote card (`vwait` -> `wait_pick:{sid}:{idx}`)
    if sb_action == "vwait" or qkey.startswith("wait_pick:"):
        sid = _sanitize_conv_id(sb_arg if sb_action == "vwait" else qkey.partition(":")[2])
        if sid:
            buttons_w: list[dict[str, Any]] = []
            hitems_w: list[dict[str, str]] = []
            for pos, opt in enumerate(valid_opts[:opt_cap], 1):
                match = _ASK_OPT_ID_RE.fullmatch(opt["id"])
                oidx = int(match.group(1)) if match else pos
                clean_lbl = _strip_option_number_prefix(opt["text"])
                buttons_w.append(
                    {
                        "text": clamp_button_text(f"{oidx}.{clean_lbl}") or f"选项{oidx}",
                        "style": 1 if pos == 1 else 2,
                        "key": encode_card_action("wait_pick", f"{sid}:{oidx}"),
                    }
                )
                _append_hitem(hitems_w, f"选项{oidx}", clean_lbl)
            if btn_cap >= 2 and len(buttons_w) < btn_cap:
                buttons_w.append(
                    {
                        "text": clamp_button_text("对话记录"),
                        "style": 2,
                        "key": encode_card_action("conv_detail", sid),
                    }
                )
            out_w: dict[str, Any] = {
                "card_type": "button_interaction",
                "task_id": tid,
                "source": source,
                "main_title": {
                    "title": clamp_text(orig_title or "💬 对话等待你做选择", MAX_TITLE_CHARS),
                    "desc": clamp_text(orig_desc, MAX_DESC_CHARS),
                },
                "sub_title_text": clamp_text("多选复选框不可用，已自动切换为单点按钮选择", MAX_SUB_TITLE_CHARS),
                "button_list": _trim_button_list(buttons_w, btn_cap, keep_last=(btn_cap >= 2)),
            }
            if hitems_w:
                out_w["horizontal_content_list"] = hitems_w[:MAX_HITEMS]
            return out_w

    # Flavor 3: generic vote card fallback (reserves UTF-8 byte budget for unique `:{opt['id']}` suffix)
    action_name = sb_action or "vote"
    buttons: list[dict[str, Any]] = []
    hitems: list[dict[str, str]] = []
    for idx, opt in enumerate(valid_opts[:opt_cap], 1):
        buttons.append(
            {
                "text": clamp_button_text(opt["text"]) or f"选项{idx}",
                "style": 1 if idx == 1 else 2,
                "key": _encode_suffixed_action(action_name, sb_arg, opt["id"]),
            }
        )
        _append_hitem(hitems, f"选项{idx}", opt["text"])
    if btn_cap >= 2 and len(buttons) < btn_cap:
        buttons.append(
            {
                "text": clamp_button_text("取消"),
                "style": 3,
                "key": _encode_suffixed_action(action_name, sb_arg, "cancel"),
            }
        )

    main_title: dict[str, str] = {"title": clamp_text(orig_title or "请选择", MAX_TITLE_CHARS) or "请选择"}
    clean_desc = clamp_text(orig_desc, MAX_DESC_CHARS)
    if clean_desc:
        main_title["desc"] = clean_desc
    out: dict[str, Any] = {
        "card_type": "button_interaction",
        "task_id": tid,
        "source": source,
        "main_title": main_title,
        "sub_title_text": clamp_text("已自动降级为单点按钮模式", MAX_SUB_TITLE_CHARS),
        "button_list": _trim_button_list(buttons, btn_cap, keep_last=(btn_cap >= 2)),
    }
    if hitems:
        out["horizontal_content_list"] = hitems
    return out


def _convert_multiple_card_to_button_fallback(
    card: dict[str, Any],
    *,
    btn_cap: int,
    tid: str,
    source: dict[str, Any],
    orig_title: str,
    orig_desc: str,
) -> dict[str, Any] | None:
    select_list = card.get("select_list")
    if not isinstance(select_list, list) or not select_list:
        return None

    by_key: dict[str, dict[str, Any]] = {}
    for entry in select_list:
        if not isinstance(entry, dict):
            continue
        raw_qk = entry.get("question_key")
        if not isinstance(raw_qk, str):
            continue
        qk = raw_qk.strip()
        if qk:
            by_key[qk] = entry

    if not by_key:
        return None

    def _selected_label(entry: dict[str, Any] | None) -> str:
        if not isinstance(entry, dict):
            return ""
        sel_id = str(entry.get("selected_id") or "").strip()
        opts = entry.get("option_list") if isinstance(entry.get("option_list"), list) else []
        for opt in opts:
            if isinstance(opt, dict) and str(opt.get("id") or "").strip() == sel_id:
                return clamp_text(str(opt.get("text") or sel_id), 60)
        return clamp_text(sel_id, 60)

    model_entry = by_key.get("model")
    mode_entry = by_key.get("mode")
    proj_entry = by_key.get("project") or by_key.get("project_id")

    selected_model_id = str((model_entry or {}).get("selected_id") or "").strip()
    model_short = (
        format_model_display(selected_model_id, short=True)
        if selected_model_id and is_valid_remote_model_id(selected_model_id)
        else _selected_label(model_entry)
    )
    selected_mode_label = _selected_label(mode_entry)
    pending_prompt = clamp_text(orig_desc[3:], 96) if orig_desc.startswith("任务：") else ""

    # Subcase A: project form -> emit stateless `agy:ptask_proj:{project_id}` buttons (zero index drift!)
    proj_opts_raw = proj_entry.get("option_list") if isinstance(proj_entry, dict) else None
    if isinstance(proj_opts_raw, list) and proj_opts_raw:
        projects: list[tuple[str, str]] = []
        seen_pids: set[str] = set()
        for opt in proj_opts_raw:
            if not isinstance(opt, dict):
                continue
            raw_pid = opt.get("id")
            if not _is_valid_project_id(raw_pid):
                continue
            pid = str(raw_pid).strip()
            if pid in seen_pids:
                continue
            seen_pids.add(pid)
            pname = clamp_text(str(opt.get("text") or pid), 60) or pid
            projects.append((pid, pname))

        if projects:
            selected_pid = str(proj_entry.get("selected_id") or "").strip() if isinstance(proj_entry, dict) else ""
            needs_more_btn = btn_cap >= 2 and len(projects) > btn_cap
            proj_cap = (btn_cap - 1) if (btn_cap >= 2 and (needs_more_btn or len(projects) >= btn_cap)) else btn_cap
            proj_cap = max(1, min(proj_cap, len(projects)))

            shown_projects = projects[:proj_cap]
            buttons: list[dict[str, Any]] = []
            hitems: list[dict[str, str]] = []
            for idx, (pid, pname) in enumerate(shown_projects, 1):
                is_primary = (pid == selected_pid) if selected_pid else (idx == 1)
                buttons.append(
                    {
                        "text": clamp_button_text(f"{idx}.{pname}") or f"项目{idx}",
                        "style": 1 if is_primary else 2,
                        "key": encode_card_action("ptask_proj", pid),
                    }
                )
                _append_hitem(hitems, f"项目{idx}", pname)

            if btn_cap >= 2 and len(buttons) < btn_cap:
                buttons.append(
                    {
                        "text": clamp_button_text("全部项目"),
                        "style": 2,
                        "key": encode_card_action("cmd", "projects"),
                    }
                )

            if model_short:
                _append_hitem(hitems, "当前模型", model_short)
            if selected_mode_label:
                _append_hitem(hitems, "当前模式", selected_mode_label)

            clean_model = clamp_text(model_short, 14)
            if clean_model:
                raw_desc = f"共 {len(projects)} 个项目 · 模型 {clean_model}"
            else:
                raw_desc = f"共 {len(projects)} 个项目，点击直接新开独立对话"
            clean_desc = clamp_text(raw_desc, MAX_DESC_CHARS)
            main_title: dict[str, str] = {
                "title": clamp_text(orig_title or "选择项目新建任务", MAX_TITLE_CHARS) or "选择项目新建任务",
            }
            if clean_desc:
                main_title["desc"] = clean_desc

            if pending_prompt:
                sub_text = f"待提任务：{pending_prompt}"
            elif len(projects) > len(shown_projects):
                sub_text = f"表单卡已降级为快捷按钮（前 {len(shown_projects)}/{len(projects)} 个项目，点全部项目查看更多）"
            else:
                sub_text = "表单卡已降级为快捷按钮，点击项目即可新开独立对话"

            out: dict[str, Any] = {
                "card_type": "button_interaction",
                "task_id": tid,
                "source": source,
                "main_title": main_title,
                "sub_title_text": clamp_text(sub_text, MAX_SUB_TITLE_CHARS),
                "button_list": _trim_button_list(buttons, btn_cap, keep_last=(btn_cap >= 2 and len(projects) > proj_cap)),
            }
            if hitems:
                out["horizontal_content_list"] = hitems[:MAX_HITEMS]
            return out

    # Subcase B: bound-project / settings-only form -> bound-project-safe buttons only
    hitems_b: list[dict[str, str]] = []
    if model_short:
        _append_hitem(hitems_b, "当前模型", model_short)
    if selected_mode_label:
        _append_hitem(hitems_b, "当前模式", selected_mode_label)
    if pending_prompt:
        _append_hitem(hitems_b, "待提任务", pending_prompt)

    quick_buttons: list[dict[str, Any]] = [
        {"text": clamp_button_text("最近对话"), "style": 1, "key": encode_card_action("cmd", "list")},
        {"text": clamp_button_text("设置中心"), "style": 2, "key": encode_card_action("cmd", "settings")},
        {"text": clamp_button_text("活跃看板"), "style": 2, "key": encode_card_action("cmd", "dashboard")},
        {"text": clamp_button_text("当前状态"), "style": 2, "key": encode_card_action("cmd", "status")},
    ]
    buttons_b = _trim_button_list(quick_buttons, btn_cap, keep_last=False)

    clean_desc_b = clamp_text(orig_desc or "已自动降级为快捷配置按钮", MAX_DESC_CHARS)
    main_title_b: dict[str, str] = {
        "title": clamp_text(orig_title or "任务配置快捷面板", MAX_TITLE_CHARS) or "任务配置快捷面板",
    }
    if clean_desc_b:
        main_title_b["desc"] = clean_desc_b

    out_b: dict[str, Any] = {
        "card_type": "button_interaction",
        "task_id": tid,
        "source": source,
        "main_title": main_title_b,
        "sub_title_text": clamp_text(
            "表单卡已降级为快捷按钮 · 可发送 /model 或 /mode 调整配置",
            MAX_SUB_TITLE_CHARS,
        ),
        "button_list": buttons_b,
    }
    if hitems_b:
        out_b["horizontal_content_list"] = hitems_b[:MAX_HITEMS]
    return out_b


def convert_advanced_card_to_button_fallback(
    card: dict[str, Any],
    *,
    max_buttons: int = 6,
) -> dict[str, Any] | None:
    """Convert a `vote_interaction` or `multiple_interaction` card into a schema-safe `button_interaction` fallback.

    Returns ``None`` if ``card`` is not a convertible advanced card.
    """
    if not isinstance(card, dict):
        return None

    ctype = str(card.get("card_type") or "").strip().lower()
    if ctype not in ("vote_interaction", "multiple_interaction"):
        return None

    if isinstance(max_buttons, bool):
        btn_cap = MAX_BUTTONS
    else:
        try:
            btn_cap = max(1, min(int(max_buttons), MAX_BUTTONS))
        except (TypeError, ValueError, OverflowError):
            btn_cap = MAX_BUTTONS

    raw_tid = str(card.get("task_id") or "").strip()
    tid = sanitize_task_id(raw_tid) if raw_tid else make_task_id("fallback")
    source = _clone_source(card.get("source"))
    orig_mt = card.get("main_title") if isinstance(card.get("main_title"), dict) else {}
    orig_title = clamp_text(str(orig_mt.get("title") or ""), 120)
    orig_desc = clamp_text(str(orig_mt.get("desc") or ""), 200)
    sb = card.get("submit_button") if isinstance(card.get("submit_button"), dict) else {}
    sb_action, sb_arg = decode_card_action(str(sb.get("key") or ""))

    if ctype == "vote_interaction":
        return _convert_vote_card_to_button_fallback(
            card,
            btn_cap=btn_cap,
            tid=tid,
            source=source,
            orig_title=orig_title,
            orig_desc=orig_desc,
            sb_action=sb_action,
            sb_arg=sb_arg,
        )

    return _convert_multiple_card_to_button_fallback(
        card,
        btn_cap=btn_cap,
        tid=tid,
        source=source,
        orig_title=orig_title,
        orig_desc=orig_desc,
    )
