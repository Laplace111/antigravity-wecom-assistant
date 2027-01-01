"""Plan 3: Live execution streaming progress (`thinking_content`) and global active task dashboard.

Standard-library only module (importing internal helpers from `wecom_cards`,
`config_store`, `path_security`, and `net_utils`).
"""
from __future__ import annotations

import inspect
import json
import math
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from config_store import ANTIGRAVITY_BRAIN_DIR, get_conversation_meta
from net_utils import redact_secrets, truncate_utf8_bytes
from path_security import (
    has_unsafe_windows_path_syntax,
    is_within_root,
    safe_brain_conv_dir,
    safe_resolve_path,
)
from wecom_cards import (
    MAX_BUTTONS,
    MAX_SUB_TITLE_CHARS,
    _build_button_card,
    clamp_button_text,
    clamp_text,
    encode_card_action,
)

MAX_THINKING_BYTES: int = 1800
ANTIGRAVITY_CLI_BRAIN_DIR: Path = Path.home() / ".gemini" / "antigravity-cli" / "brain"

_DEFAULT_TAIL_BYTES = 131072
_MAX_TAIL_RETRY_BYTES = 2 * 1024 * 1024
_MAX_TASK_MD_BYTES = 65536
_TASK_MD_STALE_SEC = 3600.0
_HEARTBEAT_INTERVAL_SEC = 15

_GFM_CHECKBOX_RE = re.compile(r"^\s*[-*+]\s*\[([xX/~ ])\]\s+(.+)$")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->")
_PRIVACY_SAFE_STAGE_RE = re.compile(r"^(?:已完成阶段|待执行阶段)(?:\s+\d+)?$")
_PRIVACY_SAFE_CHECKLIST_LABELS: frozenset[str] = frozenset(
    {
        "当前执行步骤",
        "待执行阶段",
        "🔍 检索代码",
        "🗂️ 分析结构",
        "🌐 检索网络资料",
        "🤖 调度子任务",
        "📖 读取文件",
        "✏️ 修改文件",
        "⚡ 执行命令",
        "🔧 执行工具",
        "检索代码",
        "分析结构",
        "检索网络资料",
        "调度子任务",
        "读取文件",
        "修改文件",
        "执行命令",
        "执行工具",
        "修改与处理",
        "验证并整理结果",
        "整理输出最终结果",
    }
)
_CHECKLIST_LEADING_EMOJI_PREFIXES: tuple[str, ...] = (
    "📖 ",
    "✏️ ",
    "✏ ",
    "⚡ ",
    "🔍 ",
    "📋 ",
    "🌐 ",
    "🤖 ",
    "🗂️ ",
    "🗂 ",
    "🔧 ",
)


def _strip_checklist_leading_emoji(label: str) -> str:
    s = _clean_single_line(label)
    for prefix in _CHECKLIST_LEADING_EMOJI_PREFIXES:
        if s.startswith(prefix):
            stripped = s[len(prefix) :].strip()
            if stripped:
                return stripped
    return s

_SAFE_CONV_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_TIMESTAMP_RE = re.compile(r"^[0-9T:\-+. Z/]{4,32}$")
_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:")
_ELAPSED_SEC_RE = re.compile(r"(\d+)\s*s\b", re.IGNORECASE)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_WHITESPACE_RE = re.compile(r"\s+")
_LINE_ANCHOR_RE = re.compile(r"#L\d+(?:-L\d+)?$", re.IGNORECASE)
_LINE_RANGE_SUFFIX_RE = re.compile(r":\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$")
_MD_LEAD_RE = re.compile(r"^[\s>#*\-\d.)]+")
_SENTENCE_BREAK_RE = re.compile(r"(?:[。！？；]|[.!?](?=\s|$))")
_GENERIC_WORKSPACE_NAMES: frozenset[str] = frozenset(
    {
        "cli",
        "桌面工作区",
        "已绑定项目",
        "未知项目",
        "未命名项目",
        "默认工作区",
    }
)

_READ_TOOLS: frozenset[str] = frozenset(
    {
        "read_file",
        "mcp_agy-fast_fast_read_slices",
        "view_file",
    }
)
_EDIT_TOOLS: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "mcp_agy-fast_fast_apply_edits",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
_CMD_TOOLS: frozenset[str] = frozenset(
    {
        "run_command",
        "mcp_agy-fast_fast_run_checks",
    }
)
_SEARCH_TOOLS: frozenset[str] = frozenset(
    {
        "batch_search",
        "mcp_agy-fast_fast_batch_search",
        "grep_search",
        "find_by_name",
    }
)
_OUTLINE_TOOLS: frozenset[str] = frozenset(
    {
        "quick_outline",
        "mcp_agy-fast_fast_quick_outline",
    }
)
_WEB_TOOLS: frozenset[str] = frozenset({"search_web"})
_SUBAGENT_TOOLS: frozenset[str] = frozenset({"invoke_subagent"})

_PATH_ARG_KEYS: tuple[str, ...] = (
    "path",
    "targetfile",
    "target_file",
    "absolutepath",
    "absolute_path",
    "filepath",
    "file_path",
    "targetpath",
    "target_path",
    "scriptpath",
    "script_path",
    "file",
)
_SUMMARY_ARG_KEYS: tuple[str, ...] = (
    "toolsummary",
    "tool_summary",
    "summary",
    "description",
)
_CMD_ARG_KEYS: tuple[str, ...] = (
    "commandline",
    "command_line",
    "command",
    "cmd",
)


def _clean_single_line(text: Any) -> str:
    raw = _CONTROL_CHAR_RE.sub(" ", str(text or ""))
    return _WHITESPACE_RE.sub(" ", raw).strip()


def _safe_conv_id(conv_id: Any) -> str:
    cid = str(conv_id or "").strip()
    if (
        not cid
        or not cid.strip(".")
        or cid.endswith(".")
        or not _SAFE_CONV_ID_RE.fullmatch(cid)
        or has_unsafe_windows_path_syntax(cid) is not None
    ):
        return ""
    return cid


def _safe_short_id(conv_id: Any) -> str:
    cid = _safe_conv_id(conv_id)
    return cid[:8].lower() if cid else ""


def _safe_req_id(req_id: Any) -> str:
    rid = str(req_id or "").strip()
    if rid and _SAFE_REQ_ID_RE.fullmatch(rid):
        return rid
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "", rid)[:32]
    return cleaned or "unknown"


def _unwrap_json_value(value: Any, max_depth: int = 3) -> Any:
    """Safely unwrap single- or multi-level JSON-encoded strings (common in transcript.jsonl args)."""
    cur = value
    for _ in range(max_depth):
        if not isinstance(cur, str):
            return cur
        stripped = cur.strip()
        if not stripped:
            return ""
        if stripped[0] in ('"', "{", "["):
            try:
                decoded = json.loads(stripped)
            except (json.JSONDecodeError, ValueError, TypeError):
                # Fallback for imperfectly escaped outer-quoted strings like "\"d:\\foo\\bar.py\""
                if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
                    inner = stripped[1:-1].replace("\\\\", "\\").replace('\\"', '"')
                    return inner
                return cur
            if decoded is None:
                return ""
            cur = decoded
            if not isinstance(cur, str):
                return cur
        else:
            return cur
    return cur


def _normalize_args(raw_args: Any) -> dict[str, Any]:
    unwrapped = _unwrap_json_value(raw_args)
    if isinstance(unwrapped, dict):
        return unwrapped
    return {}


def _lookup_arg_ci(args: dict[str, Any], keys: tuple[str, ...]) -> Any:
    if not args:
        return None
    lower_map = {str(k).lower(): v for k, v in args.items()}
    for key in keys:
        if key in lower_map and lower_map[key] is not None:
            return lower_map[key]
    return None


def _extract_basename(raw_path: Any) -> str:
    unwrapped = _unwrap_json_value(raw_path)
    if not isinstance(unwrapped, str):
        return ""
    s = unwrapped.strip().strip("\"'`")
    if not s:
        return ""
    if s.lower().startswith("file:///"):
        s = s[8:]
    if "::" in s:
        s = s.split("::", 1)[0]
    s = _LINE_ANCHOR_RE.sub("", s)
    # Strip trailing path separators before basename split
    s = s.rstrip("/\\")
    if not s:
        return ""
    parts = [seg for seg in re.split(r"[/\\]+", s) if seg and seg not in (".", "..")]
    if not parts:
        return ""
    last = parts[-1]
    # Remove line-range suffixes like app.py:10-40 (preserving Windows drive prefixes already split out)
    last = _LINE_RANGE_SUFFIX_RE.sub("", last)
    last = _clean_single_line(last).strip("\"'`")
    if not last or last.endswith(":"):
        return ""
    return clamp_text(last, 32)


def _extract_path_basename_from_args(args: dict[str, Any], tool_low: str) -> str:
    direct = _lookup_arg_ci(args, _PATH_ARG_KEYS)
    if direct is not None:
        base = _extract_basename(direct)
        if base:
            return base

    # Handle structured multi-file tools (fast_apply_edits, fast_read_slices)
    for list_key in ("edits", "slices", "lineRanges", "lineranges", "symbols", "outlines", "paths"):
        raw_list = _lookup_arg_ci(args, (list_key.lower(),))
        if raw_list is None:
            continue
        unwrapped = _unwrap_json_value(raw_list)
        if isinstance(unwrapped, list):
            for item in unwrapped:
                item_val = _unwrap_json_value(item)
                if isinstance(item_val, dict):
                    p = _lookup_arg_ci(item_val, _PATH_ARG_KEYS)
                    base = _extract_basename(p)
                    if base:
                        return base
                elif isinstance(item_val, str):
                    base = _extract_basename(item_val)
                    if base:
                        return base
    return ""


def _extract_cmd_label_from_args(args: dict[str, Any]) -> str:
    summary_raw = _lookup_arg_ci(args, _SUMMARY_ARG_KEYS)
    if summary_raw is not None:
        summary_val = _unwrap_json_value(summary_raw)
        if isinstance(summary_val, str):
            clean_sum = _clean_single_line(redact_secrets(summary_val))
            if clean_sum:
                return clamp_text(clean_sum, 48)

    cmd_raw = _lookup_arg_ci(args, _CMD_ARG_KEYS)
    if cmd_raw is not None:
        cmd_val = _unwrap_json_value(cmd_raw)
        if isinstance(cmd_val, str):
            clean_cmd = _clean_single_line(redact_secrets(cmd_val))
            if clean_cmd:
                return clean_cmd[:28]

    # Handle fast_run_checks `commands` array
    cmds_raw = _lookup_arg_ci(args, ("commands",))
    if cmds_raw is not None:
        cmds_val = _unwrap_json_value(cmds_raw)
        if isinstance(cmds_val, list):
            for item in cmds_val:
                item_val = _unwrap_json_value(item)
                if isinstance(item_val, dict):
                    name_val = _unwrap_json_value(_lookup_arg_ci(item_val, ("name",)))
                    if isinstance(name_val, str):
                        clean_name = _clean_single_line(redact_secrets(name_val))
                        if clean_name:
                            return clamp_text(clean_name, 48)
                    c_val = _unwrap_json_value(_lookup_arg_ci(item_val, _CMD_ARG_KEYS))
                    if isinstance(c_val, str):
                        clean_c = _clean_single_line(redact_secrets(c_val))
                        if clean_c:
                            return clean_c[:28]
                elif isinstance(item_val, str):
                    clean_s = _clean_single_line(redact_secrets(item_val))
                    if clean_s:
                        return clean_s[:28]
    return ""


def summarize_tool_call(tool_call: dict[str, Any], *, privacy_mode: bool = False) -> str:
    """Translate an Antigravity `transcript.jsonl` `tool_calls` entry into a crisp Chinese progress line."""
    if not isinstance(tool_call, dict):
        return ""
    raw_name = _clean_single_line(tool_call.get("name") or tool_call.get("tool_name") or "")
    if not raw_name:
        return ""

    match_name = raw_name
    if ":" in match_name:
        prefix, _, tail = match_name.partition(":")
        if prefix.lower() in ("default_api", "tool", "tools"):
            match_name = tail.strip() or match_name
    tool_low = match_name.lower()

    if tool_low in _SEARCH_TOOLS:
        return "🔍 检索代码"
    if tool_low in _OUTLINE_TOOLS:
        return "🗂️ 分析结构"
    if tool_low in _WEB_TOOLS:
        return "🌐 检索网络资料"
    if tool_low in _SUBAGENT_TOOLS:
        return "🤖 调度子任务"

    if tool_low in _READ_TOOLS:
        if privacy_mode:
            return "📖 读取文件"
        args = _normalize_args(tool_call.get("args"))
        base = _extract_path_basename_from_args(args, tool_low)
        return f"📖 读取 {base}" if base else "📖 读取文件"

    if tool_low in _EDIT_TOOLS:
        if privacy_mode:
            return "✏️ 修改文件"
        args = _normalize_args(tool_call.get("args"))
        base = _extract_path_basename_from_args(args, tool_low)
        return f"✏️ 修改 {base}" if base else "✏️ 修改文件"

    if tool_low in _CMD_TOOLS:
        if privacy_mode:
            return "⚡ 执行命令"
        args = _normalize_args(tool_call.get("args"))
        label = _extract_cmd_label_from_args(args)
        return f"⚡ 执行命令：{label}" if label else "⚡ 执行命令"

    if privacy_mode:
        return "🔧 执行工具"
    return f"🔧 调用 {match_name[:24]}"


def _extract_thinking_snippet(raw_thinking: Any, *, max_chars: int = 60) -> str:
    """Extract the first clean sentence (<= max_chars) from a model `thinking` text block."""
    if not isinstance(raw_thinking, str):
        return ""
    cleaned = _CONTROL_CHAR_RE.sub(" ", raw_thinking)
    first_line = ""
    for line in cleaned.splitlines():
        cand = _MD_LEAD_RE.sub("", line).strip()
        if cand:
            first_line = cand
            break
    if not first_line:
        return ""
    first_line = _WHITESPACE_RE.sub(" ", first_line).strip()
    first_line = redact_secrets(first_line)
    m = _SENTENCE_BREAK_RE.search(first_line)
    sentence = first_line[: m.end()].strip() if m else first_line
    return clamp_text(sentence, max_chars)


def _parse_jsonl_chunk(raw_chunk: bytes) -> list[dict[str, Any]]:
    if not raw_chunk:
        return []
    text = raw_chunk.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
    entries: list[dict[str, Any]] = []
    # Split strictly on '\n' (never str.splitlines, which splits on \u2028/\u2029 inside JSON strings)
    for raw_line in text.split("\n"):
        line = raw_line.rstrip("\r").lstrip("\ufeff").strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            # Tolerate incomplete trailing line being actively written or malformed lines
            continue
        if isinstance(obj, dict):
            entries.append(obj)
    return entries


def _read_tail_window(fh: Any, size: int, window_bytes: int) -> bytes:
    if size <= 0 or window_bytes <= 0:
        return b""
    if size > window_bytes:
        start_pos = size - window_bytes
        fh.seek(start_pos - 1)
        prev_byte = fh.read(1)
        if prev_byte != b"\n":
            # Discard partial leading line when seeking into the middle of a line (bounded read)
            discarded = fh.readline(window_bytes + 1)
            if not discarded.endswith(b"\n"):
                return b""
        return fh.read(window_bytes)
    fh.seek(0)
    return fh.read(min(size, window_bytes))


def _read_tail_jsonl_entries(path: Path, tail_bytes: int) -> list[dict[str, Any]]:
    """Read and parse JSON dict objects from the last `tail_bytes` of a JSONL file safely."""
    limit = min(max(1, int(tail_bytes)), _MAX_TAIL_RETRY_BYTES)
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size <= 0:
                return []
            raw_chunk = _read_tail_window(fh, size, limit)
            entries = _parse_jsonl_chunk(raw_chunk)
            # Perform one bounded retry up to 2 MB when a single long trailing line exceeds tail_bytes
            if not entries and size > limit and limit < _MAX_TAIL_RETRY_BYTES:
                retry_limit = min(size, _MAX_TAIL_RETRY_BYTES)
                retry_chunk = _read_tail_window(fh, size, retry_limit)
                entries = _parse_jsonl_chunk(retry_chunk)
            return entries
    except OSError:
        return []


def format_elapsed_duration(elapsed_sec: int | float | None) -> str:
    """Format an elapsed duration in seconds into crisp Chinese text."""
    if elapsed_sec is None or isinstance(elapsed_sec, bool):
        return ""
    try:
        val = float(elapsed_sec)
    except (TypeError, ValueError):
        return ""
    if (not math.isfinite(val)) or val < 0:
        return ""
    total = int(val)
    if total < 60:
        return f"{total} 秒"
    if total < 3600:
        mins, rem = divmod(total, 60)
        return f"{mins} 分" if rem == 0 else f"{mins} 分 {rem} 秒"
    hours, rem_h = divmod(total, 3600)
    mins = rem_h // 60
    return f"{hours} 小时 {mins} 分"


def _parse_iso_timestamp(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if math.isfinite(val) and val > 0 else None
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (ValueError, OSError, OverflowError):
        return None


def _classify_tool_phase(tool_call: dict[str, Any]) -> str:
    if not isinstance(tool_call, dict):
        return "other"
    raw_name = _clean_single_line(tool_call.get("name") or tool_call.get("tool_name") or "")
    if not raw_name:
        return "other"
    match_name = raw_name
    if ":" in match_name:
        prefix, _, tail = match_name.partition(":")
        if prefix.lower() in ("default_api", "tool", "tools"):
            match_name = tail.strip() or match_name
    tool_low = match_name.lower()
    if tool_low in _EDIT_TOOLS:
        return "edit"
    if tool_low in _CMD_TOOLS:
        return "cmd"
    if tool_low in _READ_TOOLS:
        return "read"
    if tool_low in _SEARCH_TOOLS:
        return "search"
    if tool_low in _OUTLINE_TOOLS:
        return "outline"
    if tool_low in _WEB_TOOLS:
        return "web"
    if tool_low in _SUBAGENT_TOOLS:
        return "subagent"
    return "other"


def _infer_upcoming_phase(tracked_steps: list[dict[str, Any]]) -> str:
    """Return an honest generic next-phase label based on observed tool progression (never fake filenames)."""
    if not tracked_steps:
        return "整理输出最终结果"
    kinds = [str(st.get("kind") or "other") for st in tracked_steps]
    last_kind = kinds[-1]
    saw_edit = "edit" in kinds
    saw_cmd = "cmd" in kinds
    if last_kind == "cmd":
        return "整理输出最终结果"
    if last_kind == "edit" or (saw_edit and not saw_cmd):
        return "验证并整理结果"
    if last_kind in ("read", "search", "outline", "web", "subagent"):
        return "修改与处理"
    return "整理输出最终结果"


def _resolve_task_md_in_root(cid: str, raw_root: Path) -> Path | None:
    root = safe_resolve_path(raw_root)
    if root is None:
        return None
    direct_conv = root / cid
    if _is_symlink_or_junction(direct_conv):
        return None
    conv_dir = safe_brain_conv_dir(cid, root)
    if conv_dir is None:
        return None
    if os.path.normcase(str(conv_dir)) != os.path.normcase(str(direct_conv)):
        return None
    cand = conv_dir / "task.md"
    if _is_symlink_or_junction(cand):
        return None
    resolved = safe_resolve_path(cand)
    if resolved is None or not is_within_root(resolved, conv_dir):
        return None
    if os.path.normcase(str(resolved)) != os.path.normcase(str(cand)):
        return None
    try:
        if not resolved.is_file():
            return None
    except OSError:
        return None
    return resolved


def _resolve_task_md_for_conv(
    conv_id: str,
    brain_dir: Path | str | None = None,
) -> Path | None:
    """Safely locate `<brain_dir>/<conv_id>/task.md`, blocking traversal/symlinks/junctions."""
    cid = _safe_conv_id(conv_id)
    if not cid:
        return None
    raw_roots: list[Path] = (
        [Path(brain_dir)]
        if brain_dir is not None and str(brain_dir).strip()
        else [ANTIGRAVITY_BRAIN_DIR, ANTIGRAVITY_CLI_BRAIN_DIR]
    )
    seen_roots: set[str] = set()
    for raw_root in raw_roots:
        norm_key = os.path.normcase(os.path.normpath(str(raw_root)))
        if norm_key in seen_roots:
            continue
        seen_roots.add(norm_key)
        found = _resolve_task_md_in_root(cid, raw_root)
        if found is not None:
            return found
    return None


def _read_task_md_checklist(
    task_md_path: Path,
    *,
    max_bytes: int = _MAX_TASK_MD_BYTES,
) -> list[dict[str, str]]:
    """Bounded read (<= 64 KB) and GFM checkbox parser for Antigravity `task.md`."""
    if _is_symlink_or_junction(task_md_path):
        return []
    limit = min(max(1, int(max_bytes)), _MAX_TASK_MD_BYTES)
    try:
        with task_md_path.open("rb") as fh:
            raw = fh.read(limit)
    except OSError:
        return []
    if not raw:
        return []
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
    items: list[dict[str, str]] = []
    for raw_line in text.splitlines():
        m = _GFM_CHECKBOX_RE.match(raw_line)
        if not m:
            continue
        mark = m.group(1)
        raw_lbl = _HTML_COMMENT_RE.sub("", m.group(2))
        lbl = _clean_single_line(redact_secrets(raw_lbl))
        if len(lbl) >= 4 and lbl.startswith("**") and lbl.endswith("**"):
            lbl = lbl[2:-2].strip()
        if not lbl:
            continue
        if mark in ("x", "X"):
            state = "done"
        elif mark in ("/", "~"):
            state = "active"
        else:
            state = "pending"
        items.append({"state": state, "label": clamp_text(lbl, 48)})
    return items


def _select_task_md_checklist_items(
    raw_items: list[dict[str, str]],
    *,
    fallback_active_label: str = "",
    is_finished: bool = False,
    privacy_mode: bool = False,
) -> list[dict[str, str]]:
    """Pick <= 4 focused checklist items from parsed `task.md` entries."""
    done_all = [it for it in raw_items if it.get("state") == "done"]
    active_all = [it for it in raw_items if it.get("state") == "active"]
    pending_all = [it for it in raw_items if it.get("state") == "pending"]

    chosen_done = done_all[-2:]
    chosen_active: list[dict[str, str]] = []
    if active_all:
        chosen_active = [active_all[0]]
    elif (not is_finished) and fallback_active_label:
        chosen_active = [{"state": "active", "label": clamp_text(fallback_active_label, 48)}]

    rem_slots = max(0, 4 - len(chosen_done) - len(chosen_active))
    chosen_pending = pending_all[: min(2, rem_slots)]

    selected = (chosen_done + chosen_active + chosen_pending)[:4]
    if not privacy_mode:
        return [
            {"state": str(it["state"]), "label": clamp_text(_clean_single_line(it["label"]), 48)}
            for it in selected
            if str(it.get("label") or "").strip()
        ]

    masked: list[dict[str, str]] = []
    done_idx = 0
    pending_count = sum(1 for it in selected if it.get("state") == "pending")
    pending_idx = 0
    for it in selected:
        st = str(it.get("state") or "pending")
        if st == "done":
            done_idx += 1
            masked.append({"state": "done", "label": f"已完成阶段 {done_idx}"})
        elif st == "active":
            masked.append({"state": "active", "label": "当前执行步骤"})
        else:
            pending_idx += 1
            lbl = "待执行阶段" if pending_count <= 1 else f"待执行阶段 {pending_idx}"
            masked.append({"state": "pending", "label": lbl})
    return masked


def _is_user_turn_boundary(obj: dict[str, Any]) -> bool:
    entry_type = str(obj.get("type") or "").strip().upper()
    entry_source = str(obj.get("source") or "").strip().upper()
    return entry_type == "USER_INPUT" or entry_source == "USER_EXPLICIT"


def extract_transcript_progress(
    transcript_path: str | Path,
    *,
    max_steps: int = 5,
    privacy_mode: bool = False,
    tail_bytes: int = _DEFAULT_TAIL_BYTES,
    include_thinking_snippet: bool = True,
    conv_id: str = "",
    brain_dir: Path | str | None = None,
    run_state: str = "RUN_STATE_RUNNING",
    infer_upcoming: bool = True,
) -> dict[str, Any]:
    """Extract live current-turn execution progress from the tail of `transcript.jsonl`."""
    empty: dict[str, Any] = {
        "has_activity": False,
        "turn_steps": 0,
        "latest_step": "",
        "recent_steps": [],
        "thinking_text": "",
        "updated_at": "",
        "model": "",
        "turn_started_at": None,
        "elapsed_sec": None,
        "checklist_items": [],
        "checklist_source": "none",
    }
    if not transcript_path:
        return empty
    if has_unsafe_windows_path_syntax(transcript_path) is not None:
        return empty
    path = safe_resolve_path(transcript_path)
    if path is None:
        return empty
    try:
        if not path.is_file():
            return empty
    except OSError:
        return empty

    entries = _read_tail_jsonl_entries(path, tail_bytes)
    if not entries:
        return empty

    last_user_idx = -1
    for idx, obj in enumerate(entries):
        if _is_user_turn_boundary(obj):
            last_user_idx = idx

    turn_entries = entries[last_user_idx + 1 :] if last_user_idx >= 0 else entries
    updated_at = ""
    model = ""
    turn_started_at: float | None = None
    last_entry_ts: float | None = None

    if last_user_idx >= 0:
        raw_u_ts = entries[last_user_idx].get("created_at") or entries[last_user_idx].get("timestamp") or ""
        u_ts = _clean_single_line(raw_u_ts)
        if u_ts:
            updated_at = u_ts
        turn_started_at = _parse_iso_timestamp(raw_u_ts)

    deduped_tool_steps: list[str] = []
    tracked_steps: list[dict[str, Any]] = []
    latest_thinking_snippet = ""

    for obj in turn_entries:
        raw_ts = obj.get("created_at") or obj.get("timestamp") or obj.get("updated_at") or ""
        ts = _clean_single_line(raw_ts)
        if ts:
            updated_at = ts
        parsed_ts = _parse_iso_timestamp(raw_ts)
        if parsed_ts is not None:
            if turn_started_at is None:
                turn_started_at = parsed_ts
            last_entry_ts = parsed_ts
        m = _clean_single_line(obj.get("model") or "")
        if m:
            model = m

        entry_type = str(obj.get("type") or "").strip().upper()
        entry_status = str(obj.get("status") or "").strip().upper()

        raw_tcs = obj.get("tool_calls")
        tc_list: list[Any] = []
        if isinstance(raw_tcs, list):
            tc_list = raw_tcs
        elif isinstance(raw_tcs, dict):
            tc_list = [raw_tcs]

        if tc_list:
            # A subsequent response emitting new tool calls implies earlier emitted tool calls completed
            for prev in tracked_steps:
                prev["state"] = "done"
            for tc in tc_list:
                if not isinstance(tc, dict):
                    continue
                label = summarize_tool_call(tc, privacy_mode=privacy_mode)
                if label and (not deduped_tool_steps or deduped_tool_steps[-1] != label):
                    deduped_tool_steps.append(label)
                if label:
                    kind = _classify_tool_phase(tc)
                    if tracked_steps and tracked_steps[-1]["label"] == label:
                        tracked_steps[-1]["state"] = "active"
                        tracked_steps[-1]["kind"] = kind
                    else:
                        tracked_steps.append({"label": label, "kind": kind, "state": "active"})
        elif entry_type in ("TOOL_OUTPUT", "GENERIC") and entry_status in ("DONE", "ERROR"):
            for prev in tracked_steps:
                prev["state"] = "done"
        elif entry_type == "PLANNER_RESPONSE" and (
            entry_status in ("DONE", "ERROR") or bool(str(obj.get("content") or "").strip())
        ):
            for prev in tracked_steps:
                prev["state"] = "done"

        if (not privacy_mode) and include_thinking_snippet:
            raw_thinking = obj.get("thinking")
            if isinstance(raw_thinking, str) and raw_thinking.strip():
                snippet = _extract_thinking_snippet(raw_thinking, max_chars=60)
                if snippet:
                    latest_thinking_snippet = snippet

    rs_upper = str(run_state or "").strip().upper()
    is_finished = rs_upper in ("RUN_STATE_IDLE", "IDLE", "COMPLETED", "DONE", "RUN_STATE_ERROR", "ERROR", "FAILED")
    is_running = rs_upper in ("", "RUN_STATE_RUNNING", "RUNNING", "DESKTOP_RUNNING", "CLI_RUNNING")
    if is_finished:
        for prev in tracked_steps:
            prev["state"] = "done"

    elapsed_sec: int | None = None
    if turn_started_at is not None:
        ref_now = last_entry_ts if (is_finished and last_entry_ts is not None) else time.time()
        elapsed_sec = max(0, int(ref_now - turn_started_at))

    turn_steps = len(turn_entries)
    has_activity = turn_steps > 0
    step_limit = max(0, int(max_steps))

    if deduped_tool_steps:
        all_steps = deduped_tool_steps
    elif (not privacy_mode) and include_thinking_snippet and latest_thinking_snippet:
        all_steps = [f"💭 {latest_thinking_snippet}"]
    else:
        all_steps = []

    latest_step = all_steps[-1] if all_steps else ""
    recent_steps = all_steps[-step_limit:] if (all_steps and step_limit > 0) else []

    thinking_text = ""
    if has_activity and include_thinking_snippet:
        lines = [f"第 {turn_steps} 步"]
        for step in recent_steps:
            lines.append(f"• {step}")
        thinking_text = truncate_utf8_bytes("\n".join(lines), MAX_THINKING_BYTES, suffix="…")

    # Derive focused <= 4 checklist items (Tier 1: fresh task.md, Tier 2: transcript tool steps)
    checklist_items: list[dict[str, str]] = []
    checklist_source = "none"

    active_records = [r for r in tracked_steps if r["state"] == "active"]
    latest_active_rec = active_records[-1] if active_records else None

    clean_cid = _safe_conv_id(conv_id)
    if clean_cid:
        task_md_path = _resolve_task_md_for_conv(clean_cid, brain_dir)
        if task_md_path is not None:
            is_fresh = False
            try:
                task_mtime = task_md_path.stat().st_mtime
                if turn_started_at is None or task_mtime >= (turn_started_at - _TASK_MD_STALE_SEC):
                    is_fresh = True
            except OSError:
                is_fresh = False
            if is_fresh:
                raw_md_items = _read_task_md_checklist(task_md_path)
                if raw_md_items:
                    checklist_items = _select_task_md_checklist_items(
                        raw_md_items,
                        fallback_active_label=(
                            _strip_checklist_leading_emoji(str(latest_active_rec["label"]))
                            if latest_active_rec
                            else ""
                        ),
                        is_finished=is_finished,
                        privacy_mode=privacy_mode,
                    )
                    if checklist_items:
                        checklist_source = "task_md"

    if not checklist_items and tracked_steps:
        done_records = [r for r in tracked_steps if r["state"] == "done"]
        unique_done: list[dict[str, Any]] = []
        seen_done: set[str] = set()
        for rec in reversed(done_records):
            lbl = _strip_checklist_leading_emoji(str(rec.get("label") or ""))
            if lbl and lbl not in seen_done:
                seen_done.add(lbl)
                unique_done.append({"label": lbl})
                if len(unique_done) >= 2:
                    break
        unique_done.reverse()

        for rec in unique_done:
            checklist_items.append({"state": "done", "label": str(rec["label"])})
        if latest_active_rec is not None and len(checklist_items) < 4:
            active_lbl = _strip_checklist_leading_emoji(str(latest_active_rec["label"]))
            if active_lbl:
                checklist_items.append({"state": "active", "label": active_lbl})
        if is_running and infer_upcoming and len(checklist_items) < 4:
            checklist_items.append({"state": "pending", "label": _infer_upcoming_phase(tracked_steps)})
        checklist_items = checklist_items[:4]
        if checklist_items:
            checklist_source = "transcript"

    safe_updated_at = (
        updated_at
        if (not privacy_mode or (updated_at and _SAFE_TIMESTAMP_RE.fullmatch(updated_at)))
        else ""
    )

    return {
        "has_activity": has_activity,
        "turn_steps": turn_steps,
        "latest_step": latest_step,
        "recent_steps": recent_steps,
        "thinking_text": thinking_text,
        "updated_at": safe_updated_at,
        "model": "" if privacy_mode else model,
        "turn_started_at": turn_started_at,
        "elapsed_sec": elapsed_sec,
        "checklist_items": checklist_items,
        "checklist_source": checklist_source,
    }


def _mask_checklist_label_for_privacy(
    state: str,
    label: str,
    *,
    done_idx: int,
    pending_idx: int,
    pending_total: int,
) -> str:
    clean = _clean_single_line(label)
    if clean in _PRIVACY_SAFE_CHECKLIST_LABELS or bool(_PRIVACY_SAFE_STAGE_RE.fullmatch(clean)):
        return clean
    if state == "done":
        return f"已完成阶段 {done_idx}"
    if state == "active":
        return "当前执行步骤"
    return "待执行阶段" if pending_total <= 1 else f"待执行阶段 {pending_idx}"


def format_task_checklist_text(
    *,
    title: str = "",
    project_name: str = "",
    conv_id: str = "",
    elapsed_sec: int | float | None = None,
    checklist_items: list[dict[str, str]] | tuple[dict[str, str], ...] = (),
    run_state: str = "RUN_STATE_RUNNING",
    privacy_mode: bool = False,
    foreground_banner: str = "",
) -> str:
    """Format a compact task checklist progress view (strictly privacy-safe when `privacy_mode=True`)."""
    rs = str(run_state or "").strip().upper()
    if rs in ("RUN_STATE_WAITING_FOR_USER", "WAITING", "PENDING", "DESKTOP_WAITING"):
        icon = "⏸️"
        priv_title = "任务等待确认"
    elif rs in _COMPLETED_RUN_STATES:
        icon = "✅"
        priv_title = "任务已完成"
    elif rs in _ERROR_RUN_STATES:
        icon = "❌"
        priv_title = "任务异常结束"
    else:
        icon = "⏳"
        priv_title = "任务执行中"

    sid = _safe_short_id(conv_id)
    lines: list[str] = []

    if privacy_mode:
        lines.append(f"{icon} {priv_title}")
        lines.append(f"📁 隐私保护项目 · #{sid}" if sid else "📁 隐私保护项目")
    else:
        clean_title = clamp_text(_clean_single_line(title) or "当前任务", 48)
        if rs in ("", "RUN_STATE_RUNNING", "RUNNING", "DESKTOP_RUNNING", "CLI_RUNNING") and (
            "运行中" not in clean_title and not clean_title.startswith("正在")
        ):
            lines.append(f"{icon} {clean_title} · 运行中")
        else:
            lines.append(f"{icon} {clean_title}")
        clean_proj = clamp_text(_clean_single_line(project_name), 32)
        if clean_proj and sid:
            lines.append(f"📁 {clean_proj} · #{sid}")
        elif clean_proj:
            lines.append(f"📁 {clean_proj}")
        elif sid:
            lines.append(f"📁 #{sid}")

    dur = format_elapsed_duration(elapsed_sec)
    if dur:
        lines.append(f"已运行 {dur}")

    valid_items = [
        it
        for it in (checklist_items or ())
        if isinstance(it, dict) and str(it.get("label") or "").strip()
    ][:4]
    pending_total = sum(1 for it in valid_items if str(it.get("state") or "").strip().lower() == "pending")
    done_idx = 0
    pending_idx = 0
    for it in valid_items:
        st = str(it.get("state") or "pending").strip().lower()
        if st not in ("done", "active", "pending"):
            st = "pending"
        if st == "done":
            done_idx += 1
        elif st == "pending":
            pending_idx += 1
        raw_lbl = str(it.get("label") or "")
        if privacy_mode:
            lbl = _mask_checklist_label_for_privacy(
                st,
                raw_lbl,
                done_idx=done_idx,
                pending_idx=pending_idx,
                pending_total=pending_total,
            )
        else:
            lbl = clamp_text(_clean_single_line(raw_lbl), 48)
        mark = "✅" if st == "done" else ("🔵" if st == "active" else "⬜")
        lines.append(f"{mark} {lbl}")

    clean_banner = _clean_single_line(foreground_banner)
    if clean_banner:
        lines.append(clean_banner)

    return "\n".join(lines)


def _is_symlink_or_junction(path: Path) -> bool:
    """Return True if path is a symlink, Windows NTFS junction/reparse point, or fails lstat unexpectedly."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True
    elif os.name == "nt":
        try:
            st = os.lstat(path)
            if bool(getattr(st, "st_file_attributes", 0) & 0x400):
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
    return False


def _resolve_transcript_in_root(cid: str, raw_root: Path) -> Path | None:
    """Safely locate `<raw_root>/<cid>/.system_generated/logs/transcript.jsonl`, blocking traversal/symlinks/junctions."""
    root = safe_resolve_path(raw_root)
    if root is None:
        return None

    direct_conv = root / cid
    if _is_symlink_or_junction(direct_conv):
        return None

    conv_dir = safe_brain_conv_dir(cid, root)
    if conv_dir is None:
        return None
    if os.path.normcase(str(conv_dir)) != os.path.normcase(str(direct_conv)):
        return None

    sys_gen = conv_dir / ".system_generated"
    logs_dir = sys_gen / "logs"
    cand = logs_dir / "transcript.jsonl"
    for seg in (sys_gen, logs_dir, cand):
        if _is_symlink_or_junction(seg):
            return None

    resolved = safe_resolve_path(cand)
    if resolved is None or not is_within_root(resolved, conv_dir):
        return None
    if os.path.normcase(str(resolved)) != os.path.normcase(str(cand)):
        return None
    try:
        if not resolved.is_file():
            return None
    except OSError:
        return None
    return resolved


def resolve_transcript_path_for_conv(
    conv_id: str,
    brain_dir: Path | None = None,
    *,
    extra_brain_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> Path | None:
    """Safely locate `<brain_dir>/<conv_id>/.system_generated/logs/transcript.jsonl`, blocking traversal/symlinks/junctions."""
    cid = _safe_conv_id(conv_id)
    if not cid:
        return None
    raw_roots: list[Path] = (
        [Path(brain_dir)]
        if brain_dir is not None
        else [ANTIGRAVITY_BRAIN_DIR, ANTIGRAVITY_CLI_BRAIN_DIR]
    )
    if extra_brain_dirs:
        for extra in extra_brain_dirs:
            if extra is not None:
                raw_roots.append(Path(extra))

    seen_roots: set[str] = set()
    for raw_root in raw_roots:
        norm_key = os.path.normcase(os.path.normpath(str(raw_root)))
        if norm_key in seen_roots:
            continue
        seen_roots.add(norm_key)
        found = _resolve_transcript_in_root(cid, raw_root)
        if found is not None:
            return found
    return None


def snapshot_brain_conv_ids(brain_dir: Path | None = None) -> set[str]:
    """Quickly snapshot existing conversation directory IDs in a brain root using `os.scandir`."""
    raw_root = Path(brain_dir) if brain_dir is not None else ANTIGRAVITY_CLI_BRAIN_DIR
    root = safe_resolve_path(raw_root)
    if root is None:
        return set()
    ids: set[str] = set()
    try:
        with os.scandir(root) as it:
            for entry in it:
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                    if os.name == "nt":
                        st = entry.stat(follow_symlinks=False)
                        if bool(getattr(st, "st_file_attributes", 0) & 0x400):
                            continue
                except OSError:
                    continue
                cid = _safe_conv_id(entry.name)
                if cid:
                    ids.add(cid)
    except OSError:
        return set()
    return ids


class TranscriptProgressTracker:
    """Thread-safe tracker for a single running task's live streaming `thinking_content` updates."""

    def __init__(
        self,
        *,
        conv_id: str = "",
        transcript_path: str | Path | None = None,
        brain_dir: Path | str | None = None,
        started_at: float | None = None,
        privacy_mode: bool = False,
        max_steps: int = 5,
        conv_filter_fn: Callable[[str], bool] | None = None,
        exclude_conv_ids: set[str] | None = None,
        allow_cli_fallback: bool = False,
        include_thinking_snippet: bool = True,
        project_name: str = "",
        title: str = "",
        allow_untargeted_discovery: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self._has_explicit_target: bool = bool(
            str(conv_id or "").strip()
            or (transcript_path is not None and str(transcript_path).strip())
        )
        self._conv_id: str = _safe_conv_id(conv_id)
        self._brain_dir_explicit: bool = brain_dir is not None and bool(str(brain_dir).strip())
        self._brain_dir: Path = Path(brain_dir) if self._brain_dir_explicit else ANTIGRAVITY_BRAIN_DIR
        self._transcript_path: Path | None = None
        if transcript_path is not None and str(transcript_path).strip():
            resolved = safe_resolve_path(transcript_path)
            if resolved is not None:
                self._transcript_path = resolved
        self._started_at: float = float(started_at) if started_at is not None else time.time()
        self._privacy_mode: bool = bool(privacy_mode)
        self._max_steps: int = max(1, int(max_steps))
        self._conv_filter_fn: Callable[[str], bool] | None = conv_filter_fn
        self._exclude_conv_ids: frozenset[str] = frozenset(
            str(x).strip() for x in (exclude_conv_ids or ()) if str(x).strip()
        )
        self._allow_cli_fallback: bool = bool(allow_cli_fallback)
        self._allow_untargeted_discovery: bool = bool(allow_untargeted_discovery)
        self._include_thinking_snippet: bool = bool(include_thinking_snippet)
        self._project_name: str = _clean_single_line(project_name)
        self._title: str = _clean_single_line(title)
        self._last_fingerprint: tuple[Any, ...] | None = None
        self._last_thinking_text: str = ""
        self._last_progress: dict[str, Any] = {}

    @property
    def transcript_path(self) -> Path | None:
        with self._lock:
            return self._transcript_path

    @property
    def last_thinking_text(self) -> str:
        with self._lock:
            return self._last_thinking_text

    def bind_target(
        self,
        conv_id: str = "",
        *,
        transcript_path: str | Path | None = None,
        project_name: str = "",
        title: str = "",
        allow_cli_fallback: bool | None = None,
    ) -> None:
        """Thread-safely bind/rebind this tracker to a concrete conversation or transcript path."""
        with self._lock:
            old_conv_id = self._conv_id
            old_tpath = self._transcript_path
            old_proj = self._project_name
            old_title = self._title

            raw_cid = str(conv_id or "").strip()
            self._conv_id = _safe_conv_id(raw_cid)

            has_tpath = transcript_path is not None and bool(str(transcript_path).strip())
            if has_tpath:
                resolved = safe_resolve_path(transcript_path)
                self._transcript_path = resolved
                self._has_explicit_target = True
            else:
                self._transcript_path = None
                self._has_explicit_target = bool(raw_cid)

            if project_name:
                self._project_name = _clean_single_line(project_name)
            if title:
                self._title = _clean_single_line(title)
            if allow_cli_fallback is not None:
                self._allow_cli_fallback = bool(allow_cli_fallback)

            target_changed = (
                self._conv_id != old_conv_id
                or self._transcript_path != old_tpath
            )
            if target_changed:
                self._last_fingerprint = None
                self._last_thinking_text = ""
                self._last_progress = {}
            elif self._project_name != old_proj or self._title != old_title:
                self._last_fingerprint = None

    def _format_elapsed_only(self, elapsed_s: int) -> str:
        """Format an elapsed-only preparing heartbeat without reading any transcript files."""
        dur = format_elapsed_duration(max(0, int(elapsed_s))) or "0 秒"
        lines: list[str] = []
        if not self._privacy_mode:
            if self._title:
                lines.append(f"⏳ {clamp_text(self._title, 42)}")
            if self._project_name:
                sid_tag = f" · #{_safe_short_id(self._conv_id)}" if self._conv_id else ""
                lines.append(f"📁 {clamp_text(self._project_name, 28)}{sid_tag}")
        if lines:
            lines.append(f"已运行 {dur} · 正在准备执行...")
        else:
            lines.append(f"⏳ 已运行 {dur} · 正在准备执行...")
        return truncate_utf8_bytes("\n".join(lines), MAX_THINKING_BYTES, suffix="…")

    def _discover_recent_transcript_unlocked(
        self,
        newer_than: float,
        *,
        roots_override: list[Path] | None = None,
        bypass_filter_for_new_cli: bool = False,
    ) -> Path | None:
        if roots_override is not None:
            raw_roots = list(roots_override)
        elif self._brain_dir_explicit:
            raw_roots = [self._brain_dir]
        else:
            raw_roots = [ANTIGRAVITY_BRAIN_DIR, ANTIGRAVITY_CLI_BRAIN_DIR]

        cli_root_resolved = safe_resolve_path(ANTIGRAVITY_CLI_BRAIN_DIR)
        cli_root_norm = (
            os.path.normcase(os.path.normpath(str(cli_root_resolved)))
            if cli_root_resolved is not None
            else ""
        )

        threshold = float(newer_than)
        best_path: Path | None = None
        best_mtime: float = -1.0
        seen_roots: set[str] = set()
        for raw_root in raw_roots:
            root = safe_resolve_path(raw_root)
            if root is None:
                continue
            norm_key = os.path.normcase(os.path.normpath(str(root)))
            if norm_key in seen_roots:
                continue
            seen_roots.add(norm_key)
            is_cli_root = bool(cli_root_norm and norm_key == cli_root_norm)
            skip_filter = bool(bypass_filter_for_new_cli and is_cli_root)

            # Stage 1: Fast `os.scandir` sweep with cached stat metadata to reject excluded,
            # symlink/junction, filtered, or clearly stale brand-new CLI dirs before inner I/O.
            dir_candidates: list[tuple[float, str, str]] = []
            try:
                with os.scandir(root) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                                continue
                            st_dir = entry.stat(follow_symlinks=False)
                            if os.name == "nt" and bool(getattr(st_dir, "st_file_attributes", 0) & 0x400):
                                continue
                            dir_mtime = float(st_dir.st_mtime)
                        except OSError:
                            continue

                        cid = _safe_conv_id(entry.name)
                        if not cid or cid in self._exclude_conv_ids:
                            continue
                        if is_cli_root and skip_filter and dir_mtime < (threshold - 5.0):
                            # Freshly spawned CLI directories always have dir_mtime >= started_at
                            continue
                        if (not skip_filter) and self._conv_filter_fn is not None:
                            try:
                                if not bool(self._conv_filter_fn(cid)):
                                    continue
                            except Exception:
                                continue
                        dir_candidates.append((dir_mtime, cid, entry.path))
            except OSError:
                continue

            # Stage 2: Check newest directories first with a single lstat on `transcript.jsonl`;
            # only invoke full security resolution `_resolve_transcript_in_root` on fresh winners.
            dir_candidates.sort(key=lambda x: x[0], reverse=True)
            for _dir_mtime, cid, entry_path in dir_candidates:
                fast_tpath = os.path.join(entry_path, ".system_generated", "logs", "transcript.jsonl")
                try:
                    st_t = os.lstat(fast_tpath)
                except OSError:
                    continue
                if st_t.st_mtime < threshold or st_t.st_mtime <= best_mtime:
                    continue
                cand = _resolve_transcript_in_root(cid, root)
                if cand is None:
                    continue
                try:
                    mtime = cand.stat().st_mtime
                except OSError:
                    continue
                if mtime >= threshold and mtime > best_mtime:
                    best_mtime = mtime
                    best_path = cand
        return best_path

    def poll(
        self,
        *,
        now: float | None = None,
        discover_newer_than: float | None = None,
    ) -> tuple[bool, str]:
        """Poll transcript progress and return `(changed, thinking_text)` clamped to `MAX_THINKING_BYTES`."""
        with self._lock:
            cur_now = float(now) if now is not None else time.time()
            elapsed_s = max(0, int(cur_now - self._started_at))

            if not self._allow_untargeted_discovery and not self._conv_id and self._transcript_path is None:
                # Strict isolation: NEVER scan filesystem or discover arbitrary transcripts until a concrete target is bound.
                thinking_text = self._format_elapsed_only(elapsed_s)
                elapsed_bucket = elapsed_s // _HEARTBEAT_INTERVAL_SEC
                fingerprint = ("", 0, elapsed_bucket, ())
                self._last_progress = {
                    "has_activity": False,
                    "turn_steps": 0,
                    "latest_step": "",
                    "recent_steps": [],
                    "thinking_text": "",
                    "updated_at": "",
                    "model": "",
                    "turn_started_at": None,
                    "elapsed_sec": None,
                    "checklist_items": [],
                    "checklist_source": "none",
                }
                if fingerprint == self._last_fingerprint:
                    return (False, self._last_thinking_text or thinking_text)
                self._last_fingerprint = fingerprint
                self._last_thinking_text = thinking_text
                return (True, thinking_text)

            if self._transcript_path is None:
                if self._conv_id:
                    found = resolve_transcript_path_for_conv(
                        self._conv_id,
                        self._brain_dir if self._brain_dir_explicit else None,
                    )
                    if found is not None:
                        self._transcript_path = found
                    elif (
                        self._allow_untargeted_discovery
                        and self._allow_cli_fallback
                        and discover_newer_than is not None
                    ):
                        cli_found = self._discover_recent_transcript_unlocked(
                            discover_newer_than,
                            roots_override=[ANTIGRAVITY_CLI_BRAIN_DIR],
                            bypass_filter_for_new_cli=True,
                        )
                        if cli_found is not None:
                            self._transcript_path = cli_found
                elif (
                    self._allow_untargeted_discovery
                    and not self._has_explicit_target
                    and discover_newer_than is not None
                ):
                    found = self._discover_recent_transcript_unlocked(
                        discover_newer_than,
                        bypass_filter_for_new_cli=self._allow_cli_fallback,
                    )
                    if found is not None:
                        self._transcript_path = found

            stale_prior_turn = False
            if self._transcript_path is not None:
                try:
                    st_mtime = self._transcript_path.stat().st_mtime
                    if st_mtime < (self._started_at - 0.5):
                        stale_prior_turn = True
                except OSError:
                    stale_prior_turn = True

            # When a desktop conversation falls back to CLI continuation, its desktop transcript stays
            # stale while a brand-new CLI transcript directory appears after `started_at`.
            if (
                stale_prior_turn
                and self._allow_untargeted_discovery
                and self._allow_cli_fallback
                and discover_newer_than is not None
            ):
                cli_found = self._discover_recent_transcript_unlocked(
                    discover_newer_than,
                    roots_override=[ANTIGRAVITY_CLI_BRAIN_DIR],
                    bypass_filter_for_new_cli=True,
                )
                if cli_found is not None:
                    self._transcript_path = cli_found
                    stale_prior_turn = False

            if self._transcript_path is not None and not stale_prior_turn:
                eff_cid = self._conv_id
                if not eff_cid:
                    try:
                        if (
                            self._transcript_path.name == "transcript.jsonl"
                            and self._transcript_path.parent.name == "logs"
                            and self._transcript_path.parent.parent.name == ".system_generated"
                        ):
                            eff_cid = _safe_conv_id(self._transcript_path.parent.parent.parent.name)
                    except Exception:
                        eff_cid = ""
                prog = extract_transcript_progress(
                    self._transcript_path,
                    max_steps=self._max_steps,
                    privacy_mode=self._privacy_mode,
                    include_thinking_snippet=self._include_thinking_snippet,
                    conv_id=eff_cid,
                    brain_dir=(self._brain_dir if self._brain_dir_explicit else None),
                    run_state="RUN_STATE_RUNNING",
                    infer_upcoming=True,
                )
            else:
                prog = {
                    "has_activity": False,
                    "turn_steps": 0,
                    "latest_step": "",
                    "recent_steps": [],
                    "thinking_text": "",
                    "updated_at": "",
                    "model": "",
                    "turn_started_at": None,
                    "elapsed_sec": None,
                    "checklist_items": [],
                    "checklist_source": "none",
                }

            turn_steps = int(prog.get("turn_steps") or 0)
            has_activity = bool(prog.get("has_activity"))
            latest_step = str(prog.get("latest_step") or "")
            recent_steps = list(prog.get("recent_steps") or [])
            checklist_items = [
                it
                for it in (prog.get("checklist_items") or [])
                if isinstance(it, dict) and str(it.get("label") or "").strip()
            ][:4]

            dur = format_elapsed_duration(elapsed_s) or "0 秒"
            if has_activity and turn_steps > 0:
                header = f"已运行 {dur} · 第 {turn_steps} 步"
            else:
                header = f"已运行 {dur} · 正在准备执行..."

            lines: list[str] = []
            if not self._privacy_mode:
                if self._title:
                    lines.append(f"⏳ {clamp_text(self._title, 42)}")
                if self._project_name:
                    sid_tag = f" · #{_safe_short_id(self._conv_id)}" if self._conv_id else ""
                    lines.append(f"📁 {clamp_text(self._project_name, 28)}{sid_tag}")
            lines.append(header)

            if checklist_items:
                for it in checklist_items:
                    st = str(it.get("state") or "pending").strip().lower()
                    mark = "✅" if st == "done" else ("🔵" if st == "active" else "⬜")
                    lines.append(f"{mark} {it['label']}")
            else:
                for step in recent_steps:
                    lines.append(f"• {step}")

            thinking_text = truncate_utf8_bytes("\n".join(lines), MAX_THINKING_BYTES, suffix="…")
            elapsed_bucket = elapsed_s // _HEARTBEAT_INTERVAL_SEC
            checklist_sig = tuple(
                (str(it.get("state") or ""), str(it.get("label") or "")) for it in checklist_items
            )
            fingerprint = (latest_step, turn_steps, elapsed_bucket, checklist_sig)

            self._last_progress = prog
            if fingerprint == self._last_fingerprint:
                return (False, self._last_thinking_text or thinking_text)

            self._last_fingerprint = fingerprint
            self._last_thinking_text = thinking_text
            return (True, thinking_text)


def _norm_path_for_compare(raw_path: str) -> str:
    s = str(raw_path or "").strip()
    if not s or has_unsafe_windows_path_syntax(s) is not None:
        return ""
    return os.path.normcase(os.path.normpath(s))


def _is_path_within(path_str: str, root_str: str) -> bool:
    np_ = _norm_path_for_compare(path_str)
    nr_ = _norm_path_for_compare(root_str)
    if not np_ or not nr_:
        return False
    if np_ == nr_:
        return True
    prefix = nr_ if nr_.endswith(os.sep) else (nr_ + os.sep)
    return np_.startswith(prefix)


def _extract_item_project_fields(item: dict[str, Any]) -> tuple[str, str, str, str]:
    pid = str(item.get("project_id") or "").strip()
    wpath = str(item.get("workspace_path") or "").strip()
    pname = str(
        item.get("workspace_name")
        or item.get("project_name")
        or item.get("workspace")
        or ""
    ).strip()
    cid = _safe_conv_id(item.get("conv_id") or "")
    return (pid, wpath, pname, cid)


def _looks_like_absolute_path(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s:
        return False
    if s.startswith("\\\\") or bool(_DRIVE_PATH_RE.match(s)):
        return True
    try:
        return Path(s).is_absolute()
    except (OSError, ValueError):
        return False


def _is_item_private(item: dict[str, Any]) -> bool:
    return bool(item.get("privacy_mode") or item.get("enqueued_privacy_mode"))


def _matches_bound_project_default(
    item: dict[str, Any],
    bound_proj: dict[str, str],
    *,
    bot_id: str = "",
) -> bool:
    """Fail-closed project matcher when `is_in_bound_project_fn` is not supplied."""
    if not isinstance(item, dict) or not isinstance(bound_proj, dict) or not bound_proj:
        return False

    eff_bot_id = str(bot_id or bound_proj.get("bot_id") or "").strip()
    item_bot_id = str(item.get("bot_id") or "").strip()
    if eff_bot_id and item_bot_id and item_bot_id != eff_bot_id:
        return False

    b_pid = str(bound_proj.get("project_id") or "").strip()
    b_ws = str(bound_proj.get("workspace_path") or "").strip()
    b_name = str(
        bound_proj.get("project_name")
        or bound_proj.get("workspace_name")
        or bound_proj.get("name")
        or ""
    ).strip()
    if not b_name and b_ws:
        b_name = Path(b_ws).name.strip()

    if not (b_pid or b_ws or b_name):
        return False

    pid, wpath, pname, cid = _extract_item_project_fields(item)
    if cid and (not pid or not wpath or not pname):
        try:
            meta = get_conversation_meta(cid) or {}
            if not pid:
                pid = str(meta.get("project_id") or "").strip()
            if not wpath:
                wpath = str(meta.get("workspace_path") or "").strip()
            if not pname:
                pname = str(meta.get("project_name") or meta.get("workspace_name") or "").strip()
        except Exception:
            pass

    if b_pid and pid:
        return b_pid.lower() == pid.lower()

    if b_ws and wpath:
        return _is_path_within(wpath, b_ws)

    # Only take the path branch when pname is an actual absolute/drive/UNC path (not display names like "UI/UX")
    if b_ws and pname and _looks_like_absolute_path(pname):
        return _is_path_within(pname, b_ws)

    b_name_low = b_name.lower()
    pname_low = pname.lower()
    if (
        b_name_low
        and pname_low
        and b_name_low not in _GENERIC_WORKSPACE_NAMES
        and pname_low not in _GENERIC_WORKSPACE_NAMES
    ):
        return b_name_low == pname_low

    return False


def _filter_items_for_bound_project(
    items: list[dict[str, Any]],
    bound_proj: dict[str, str] | None,
    is_in_bound_project_fn: Callable[..., bool] | None,
    *,
    bot_id: str = "",
) -> list[dict[str, Any]]:
    valid_items = [it for it in (items or []) if isinstance(it, dict)]
    eff_bot_id = str(bot_id or "").strip()
    if not eff_bot_id and isinstance(bound_proj, dict):
        eff_bot_id = str(bound_proj.get("bot_id") or "").strip()

    if bound_proj is None:
        if not eff_bot_id:
            return valid_items
        return [
            it
            for it in valid_items
            if not (
                str(it.get("bot_id") or "").strip()
                and str(it.get("bot_id") or "").strip() != eff_bot_id
            )
        ]

    if not isinstance(bound_proj, dict) or not bound_proj:
        return []

    out: list[dict[str, Any]] = []
    for it in valid_items:
        item_bot_id = str(it.get("bot_id") or "").strip()
        if eff_bot_id and item_bot_id and item_bot_id != eff_bot_id:
            continue
        if is_in_bound_project_fn is not None:
            pid, wpath, pname, cid = _extract_item_project_fields(it)
            try:
                matched = bool(
                    is_in_bound_project_fn(
                        bound_proj,
                        project_id=pid,
                        workspace_path=wpath,
                        project_name=pname,
                        conv_id=cid,
                    )
                )
            except Exception:
                matched = False
        else:
            matched = _matches_bound_project_default(it, bound_proj, bot_id=eff_bot_id)
        if matched:
            out.append(it)
    return out


def _extract_elapsed_sec(item: dict[str, Any]) -> int | None:
    if item.get("elapsed_sec") is not None:
        try:
            return max(0, int(item["elapsed_sec"]))
        except (TypeError, ValueError):
            pass
    status_raw = str(item.get("status") or "")
    m = _ELAPSED_SEC_RE.search(status_raw)
    if m:
        try:
            return max(0, int(m.group(1)))
        except ValueError:
            pass
    return None


def _extract_remaining_sec(item: dict[str, Any]) -> int | None:
    if item.get("remaining_sec") is not None:
        try:
            return max(0, int(item["remaining_sec"]))
        except (TypeError, ValueError):
            pass
    return None


def build_dashboard_report_and_card(
    *,
    running_tasks: list[dict[str, Any]],
    pending_approvals: list[dict[str, Any]],
    pending_asks: list[dict[str, Any]],
    bound_proj: dict[str, str] | None = None,
    bot_id: str = "",
    privacy_mode: bool = False,
    include_progress: bool = True,
    read_only: bool = False,
    brain_dir: Path | None = None,
    is_in_bound_project_fn: Callable[..., bool] | None = None,
    foreground_banner: str = "",
    pending_count: int = 0,
    background_count: int = 0,
) -> tuple[str, dict[str, Any]]:
    """Build the global (or project-scoped) active task dashboard Markdown summary and quick-action card."""
    filtered_tasks = _filter_items_for_bound_project(
        running_tasks, bound_proj, is_in_bound_project_fn, bot_id=bot_id
    )
    filtered_approvals = _filter_items_for_bound_project(
        pending_approvals, bound_proj, is_in_bound_project_fn, bot_id=bot_id
    )
    filtered_asks = _filter_items_for_bound_project(
        pending_asks, bound_proj, is_in_bound_project_fn, bot_id=bot_id
    )

    # Propagate per-item privacy_mode / enqueued_privacy_mode across all sections sharing a conv_id
    private_convs: set[str] = set()
    for it in (*filtered_tasks, *filtered_approvals, *filtered_asks):
        if _is_item_private(it):
            item_cid = _safe_conv_id(it.get("conv_id") or "")
            if item_cid:
                private_convs.add(item_cid)

    running_list: list[dict[str, Any]] = []
    waiting_list: list[dict[str, Any]] = []
    for task in filtered_tasks:
        kind = str(task.get("kind") or "").strip().lower()
        if kind == "desktop_waiting":
            waiting_list.append(task)
        elif kind in ("cli_running", "desktop_running"):
            running_list.append(task)

    # Enrich desktop tasks with latest transcript step (non-mutating, privacy-aware)
    progress_by_conv: dict[str, dict[str, Any]] = {}
    if include_progress:
        for task in (*running_list, *waiting_list):
            kind = str(task.get("kind") or "").strip().lower()
            if kind not in ("desktop_running", "desktop_waiting"):
                continue
            cid = _safe_conv_id(task.get("conv_id") or "")
            if not cid or cid in progress_by_conv:
                continue
            tpath = resolve_transcript_path_for_conv(cid, brain_dir)
            if tpath is not None:
                progress_by_conv[cid] = extract_transcript_progress(
                    tpath,
                    max_steps=3,
                    privacy_mode=(privacy_mode or (cid in private_convs)),
                )

    eff_pending = max(0, int(pending_count or 0))
    eff_bg = max(0, int(background_count or 0))
    clean_banner = _clean_single_line(foreground_banner)
    is_idle = not (running_list or waiting_list or filtered_approvals or filtered_asks)

    # Build Markdown report
    lines: list[str] = []
    if bound_proj is not None:
        if privacy_mode:
            lines.append("📊 **活跃任务看板**（当前绑定项目）")
        else:
            b_ws_hdr = str(bound_proj.get("workspace_path") or "").strip() if isinstance(bound_proj, dict) else ""
            b_name = _clean_single_line(
                (bound_proj.get("project_name") if isinstance(bound_proj, dict) else "")
                or (bound_proj.get("workspace_name") if isinstance(bound_proj, dict) else "")
                or (bound_proj.get("name") if isinstance(bound_proj, dict) else "")
                or (Path(b_ws_hdr).name if b_ws_hdr else "")
                or "已绑定项目"
            )
            lines.append(f"📊 **活跃任务看板**（项目：{clamp_text(b_name, 30)}）")
    else:
        lines.append("📊 **活跃任务看板**")

    if clean_banner:
        lines.append(clean_banner)

    if is_idle:
        if eff_pending > 0 or eff_bg > 0:
            extra_parts: list[str] = []
            if eff_pending > 0:
                extra_parts.append(f"待我处理 **{eff_pending}**")
            if eff_bg > 0:
                extra_parts.append(f"后台运行 **{eff_bg}**")
            lines.append(f"当前暂无运行中的任务或待处理审批/提问（{' ｜ '.join(extra_parts)}）。")
        else:
            lines.append("当前暂无运行中的任务或待处理审批/提问。")
    else:
        summary_line = (
            f"运行中 **{len(running_list)}** ｜ 等待回复 **{len(waiting_list)}** ｜ "
            f"待审批 **{len(filtered_approvals)}** ｜ 待回答 **{len(filtered_asks)}**"
        )
        if eff_pending > 0:
            summary_line += f" ｜ 待我处理 **{eff_pending}**"
        if eff_bg > 0:
            summary_line += f" ｜ 后台运行 **{eff_bg}**"
        lines.append(summary_line)

    if running_list:
        lines.append("")
        lines.append(f"**⚡ 运行中 ({len(running_list)})**")
        for task in running_list:
            kind = str(task.get("kind") or "").strip().lower()
            cid = _safe_conv_id(task.get("conv_id") or "")
            item_priv = bool(privacy_mode or _is_item_private(task) or (cid and cid in private_convs))
            if kind == "cli_running":
                elapsed = _extract_elapsed_sec(task)
                elapsed_note = f"已运行 {elapsed}s" if elapsed is not None else "运行中"
                if item_priv:
                    tid = _safe_req_id(task.get("task_id") or task.get("id") or "cli")
                    lines.append(f"• [CLI] `#{tid}` · {elapsed_note}")
                else:
                    ws = clamp_text(_clean_single_line(task.get("workspace") or task.get("workspace_name") or "CLI"), 24)
                    title = clamp_text(_clean_single_line(task.get("title") or "后台 CLI 任务"), 42)
                    lines.append(f"• [CLI] 📁 {ws} — {title}（{elapsed_note}）")
            else:
                sid = _safe_short_id(cid) or _safe_req_id(task.get("id") or "")[:8]
                prog = progress_by_conv.get(cid) or {}
                latest_step = str(prog.get("latest_step") or "")
                turn_steps = int(prog.get("turn_steps") or 0)
                if item_priv:
                    step_suffix = (
                        f" · {latest_step}"
                        if latest_step
                        else (f" · 第 {turn_steps} 步" if turn_steps > 0 else " · 运行中")
                    )
                    lines.append(f"• [桌面] `#{sid}`{step_suffix}")
                else:
                    ws = clamp_text(_clean_single_line(task.get("workspace") or task.get("workspace_name") or "桌面工作区"), 24)
                    title = clamp_text(_clean_single_line(task.get("title") or "未命名对话"), 42)
                    lines.append(f"• [桌面] `#{sid}` 📁 {ws} — {title}")
                    if latest_step:
                        lines.append(f"  └ 最新进度：{latest_step}")

    if waiting_list:
        lines.append("")
        lines.append(f"**⏳ 等待用户回复 ({len(waiting_list)})**")
        for task in waiting_list:
            cid = _safe_conv_id(task.get("conv_id") or "")
            item_priv = bool(privacy_mode or _is_item_private(task) or (cid and cid in private_convs))
            sid = _safe_short_id(cid) or _safe_req_id(task.get("id") or "")[:8]
            prog = progress_by_conv.get(cid) or {}
            latest_step = str(prog.get("latest_step") or "")
            if item_priv:
                step_suffix = f" · {latest_step}" if latest_step else " · 等待回复"
                lines.append(f"• [等待] `#{sid}`{step_suffix}")
            else:
                ws = clamp_text(_clean_single_line(task.get("workspace") or task.get("workspace_name") or "桌面工作区"), 24)
                title = clamp_text(_clean_single_line(task.get("title") or "未命名对话"), 42)
                lines.append(f"• `#{sid}` 📁 {ws} — {title}")
                if latest_step:
                    lines.append(f"  └ 最新进度：{latest_step}")

    if filtered_approvals:
        lines.append("")
        lines.append(f"**🛡️ 待审批 ({len(filtered_approvals)})**")
        for ap in filtered_approvals:
            cid = _safe_conv_id(ap.get("conv_id") or "")
            item_priv = bool(privacy_mode or _is_item_private(ap) or (cid and cid in private_convs))
            rid = _safe_req_id(ap.get("req_id") or "")
            sid = _safe_short_id(cid)
            elapsed = _extract_elapsed_sec(ap)
            remaining = _extract_remaining_sec(ap)
            time_parts: list[str] = []
            if elapsed is not None:
                time_parts.append(f"已等 {elapsed}s")
            if remaining is not None:
                time_parts.append(f"剩余 {remaining}s")
            time_str = " / ".join(time_parts)
            if item_priv:
                conv_part = f" · `#{sid}`" if sid else ""
                t_part = f" · {time_str}" if time_str else ""
                lines.append(f"• 审批 `#{rid}`{conv_part}{t_part}")
            else:
                cat = clamp_text(_clean_single_line(ap.get("category") or "高危操作"), 16)
                ws = clamp_text(_clean_single_line(ap.get("workspace_name") or ap.get("workspace") or ""), 22)
                detail = clamp_text(
                    _clean_single_line(
                        ap.get("summary")
                        or ap.get("tool_name")
                        or ap.get("conv_title")
                        or ap.get("title")
                        or "待确认操作"
                    ),
                    44,
                )
                ws_part = f" 📁 {ws}" if ws else ""
                t_part = f"（{time_str}）" if time_str else ""
                lines.append(f"• `#{rid}` [{cat}]{ws_part} — {detail}{t_part}")

    if filtered_asks:
        lines.append("")
        lines.append(f"**❓ 待回答提问 ({len(filtered_asks)})**")
        for ask in filtered_asks:
            cid = _safe_conv_id(ask.get("conv_id") or "")
            item_priv = bool(privacy_mode or _is_item_private(ask) or (cid and cid in private_convs))
            rid = _safe_req_id(ask.get("req_id") or "")
            sid = _safe_short_id(cid)
            elapsed = _extract_elapsed_sec(ask)
            remaining = _extract_remaining_sec(ask)
            time_parts = []
            if elapsed is not None:
                time_parts.append(f"已等 {elapsed}s")
            if remaining is not None:
                time_parts.append(f"剩余 {remaining}s")
            time_str = " / ".join(time_parts)
            if item_priv:
                conv_part = f" · `#{sid}`" if sid else ""
                t_part = f" · {time_str}" if time_str else ""
                lines.append(f"• 提问 `#{rid}`{conv_part}{t_part}")
            else:
                ws = clamp_text(_clean_single_line(ask.get("workspace_name") or ask.get("workspace") or ""), 22)
                q_text = clamp_text(_clean_single_line(ask.get("title") or ask.get("question") or "待确认问题"), 44)
                ws_part = f" 📁 {ws}" if ws else ""
                t_part = f"（{time_str}）" if time_str else ""
                lines.append(f"• `#{rid}`{ws_part} — {q_text}{t_part}")

    report_md = "\n".join(lines)

    # Build companion quick-action card (max 6 buttons)
    if is_idle:
        if read_only:
            buttons: list[dict[str, Any]] = [
                {"text": "刷新看板", "style": 1, "key": encode_card_action("cmd", "dashboard")},
                {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
                {"text": "刷新状态", "style": 2, "key": encode_card_action("cmd", "status")},
            ]
        elif bound_proj is not None:
            buttons = [
                {"text": "刷新看板", "style": 1, "key": encode_card_action("cmd", "dashboard")},
                {"text": "本项目对话", "style": 2, "key": encode_card_action("cmd", "list")},
                {"text": "提任务", "style": 2, "key": encode_card_action("cmd", "task")},
                {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
            ]
        else:
            buttons = [
                {"text": "刷新看板", "style": 1, "key": encode_card_action("cmd", "dashboard")},
                {"text": "查看项目", "style": 2, "key": encode_card_action("cmd", "projects")},
                {"text": "最近对话", "style": 2, "key": encode_card_action("cmd", "list")},
                {"text": "提任务", "style": 2, "key": encode_card_action("cmd", "task")},
                {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
            ]
        if eff_pending > 0 and len(buttons) < MAX_BUTTONS:
            buttons.insert(
                0,
                {
                    "text": clamp_button_text(f"待我处理 {eff_pending}"),
                    "style": 1,
                    "key": encode_card_action("cmd", "pending"),
                },
            )
            if len(buttons) > 1 and buttons[1].get("style") == 1:
                buttons[1]["style"] = 2
        card_desc = (
            f"待我处理 {eff_pending} 项"
            if eff_pending > 0
            else (f"后台运行 {eff_bg} 项" if eff_bg > 0 else "当前无运行中任务或待处理事项")
        )
        hitems: list[tuple[str, str]] = []
    else:
        buttons = [
            {"text": "刷新看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
        ]
        if eff_pending > 0 and len(buttons) < MAX_BUTTONS:
            buttons.append(
                {
                    "text": clamp_button_text(f"待我处理 {eff_pending}"),
                    "style": 1,
                    "key": encode_card_action("cmd", "pending"),
                }
            )
        seen_sids: set[str] = set()
        conv_btn_count = 0

        # Prioritize waiting conversations first (quick switch when writable, progress when read_only),
        # then running conversations (progress), then pending approvals/asks carrying a conv_id.
        prioritized_convs: list[tuple[str, str]] = []
        for task in waiting_list:
            sid = _safe_short_id(task.get("conv_id") or "")
            if sid:
                prioritized_convs.append((sid, "prog" if read_only else "use"))
        for task in running_list:
            sid = _safe_short_id(task.get("conv_id") or "")
            if sid:
                prioritized_convs.append((sid, "prog"))
        for item in (*filtered_approvals, *filtered_asks):
            sid = _safe_short_id(item.get("conv_id") or "")
            if sid:
                prioritized_convs.append((sid, "prog"))

        tail_slots = 2 if read_only else 1
        for sid, mode in prioritized_convs:
            if conv_btn_count >= 3 or len(buttons) >= MAX_BUTTONS - tail_slots:
                break
            if sid in seen_sids:
                continue
            seen_sids.add(sid)
            if mode == "use" and not read_only:
                buttons.append(
                    {
                        "text": f"切到 #{sid[:4]}",
                        "style": 1 if (conv_btn_count == 0 and eff_pending == 0) else 2,
                        "key": encode_card_action("conv_use", sid),
                    }
                )
            else:
                buttons.append(
                    {
                        "text": f"进度 #{sid[:4]}",
                        "style": 1 if (conv_btn_count == 0 and eff_pending == 0) else 2,
                        "key": encode_card_action("conv_prog", sid),
                    }
                )
            conv_btn_count += 1

        if len(buttons) < MAX_BUTTONS:
            buttons.append({"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")})
        if read_only and len(buttons) < MAX_BUTTONS:
            buttons.append({"text": "刷新状态", "style": 2, "key": encode_card_action("cmd", "status")})

        card_desc = (
            f"运行 {len(running_list)} · 等待 {len(waiting_list)} · "
            f"审批 {len(filtered_approvals)} · 提问 {len(filtered_asks)}"
        )
        if eff_bg > 0:
            card_desc = f"{card_desc} · 后台 {eff_bg}"
        hitems = [
            ("运行中", f"{len(running_list)} 项"),
            ("等待中", f"{len(waiting_list)} 项"),
            ("待审批", f"{len(filtered_approvals)} 项"),
            ("待回答", f"{len(filtered_asks)} 项"),
        ]

    card = _build_button_card(
        title="活跃任务看板",
        desc=card_desc,
        sub_title=clean_banner,
        horizontal_items=hitems,
        buttons=buttons,
        task_prefix="dash",
    )
    return (report_md, card)


_COMPLETED_RUN_STATES: frozenset[str] = frozenset(
    {
        "RUN_STATE_IDLE",
        "IDLE",
        "RUN_STATE_COMPLETED",
        "RUN_STATE_DONE",
        "COMPLETED",
        "DONE",
    }
)
_ERROR_RUN_STATES: frozenset[str] = frozenset(
    {
        "RUN_STATE_ERROR",
        "RUN_STATE_FAILED",
        "ERROR",
        "FAILED",
    }
)


def _is_finished_run_state(run_state: str) -> bool:
    rs = str(run_state or "").strip().upper()
    return rs in _COMPLETED_RUN_STATES or rs in _ERROR_RUN_STATES


def _format_run_state_label(run_state: str, *, has_activity: bool) -> str:
    rs = str(run_state or "").strip().upper()
    if rs in ("RUN_STATE_RUNNING", "RUNNING", "DESKTOP_RUNNING", "CLI_RUNNING"):
        return "⚡ 运行中"
    if rs in ("RUN_STATE_WAITING_FOR_USER", "WAITING", "PENDING", "DESKTOP_WAITING"):
        return "⏳ 等待用户输入"
    if rs in _COMPLETED_RUN_STATES:
        return "✅ 空闲 / 已完成"
    if rs in _ERROR_RUN_STATES:
        return "❌ 异常结束"
    return "ℹ️ 有活动记录" if has_activity else "ℹ️ 暂无实时状态"


def _build_task_progress_card_compat(
    *,
    conv_id: str,
    short_conv_id: str,
    title: str,
    project_name: str,
    elapsed_sec: int | float | None,
    checklist_items: list[dict[str, str]],
    run_state: str,
    privacy_mode: bool,
    read_only: bool,
    is_foreground: bool,
    is_backgrounded: bool,
    foreground_banner: str,
    state_label: str,
    can_stop: bool | None = None,
) -> dict[str, Any]:
    """Delegate to `wecom_cards.build_task_progress_card` when available, with a schema-safe fallback."""
    clean_banner = _clean_single_line(foreground_banner)
    dur = format_elapsed_duration(elapsed_sec)
    elapsed_text = f"已运行 {dur}" if dur else ""
    eff_can_stop = True if can_stop is None else bool(can_stop)
    try:
        import wecom_cards as _wc

        builder = getattr(_wc, "build_task_progress_card", None)
        if callable(builder):
            candidate_kwargs: dict[str, Any] = {
                "conv_id": conv_id,
                "short_conv_id": short_conv_id,
                "title": title,
                "project_name": project_name,
                "workspace_name": project_name,
                "elapsed_text": elapsed_text,
                "elapsed_sec": elapsed_sec,
                "checklist_items": checklist_items,
                "run_state": run_state,
                "target_token": short_conv_id,
                "privacy_mode": privacy_mode,
                "read_only": read_only,
                "is_foreground": is_foreground,
                "is_backgrounded": is_backgrounded,
                "include_refresh": True,
                "foreground_banner": clean_banner,
                "can_stop": eff_can_stop,
            }
            try:
                sig = inspect.signature(builder)
                params = sig.parameters
                has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                call_kwargs = (
                    candidate_kwargs
                    if has_varkw
                    else {k: v for k, v in candidate_kwargs.items() if k in params}
                )
            except (TypeError, ValueError):
                call_kwargs = {
                    "conv_id": conv_id,
                    "title": title,
                    "project_name": project_name,
                    "elapsed_text": elapsed_text,
                    "checklist_items": checklist_items,
                    "run_state": run_state,
                    "is_backgrounded": is_backgrounded,
                    "read_only": read_only,
                    "privacy_mode": privacy_mode,
                    "include_refresh": True,
                }
            built = builder(**call_kwargs)
            if isinstance(built, dict) and built.get("card_type"):
                if clean_banner and not built.get("sub_title_text"):
                    built["sub_title_text"] = clamp_text(clean_banner, MAX_SUB_TITLE_CHARS)
                if (not read_only) and (not is_foreground) and short_conv_id:
                    btns = built.get("button_list")
                    if isinstance(btns, list) and len(btns) < MAX_BUTTONS:
                        use_key = encode_card_action("conv_use", short_conv_id)
                        if not any(isinstance(b, dict) and b.get("key") == use_key for b in btns):
                            btns.append({"text": "切到此对话", "style": 2, "key": use_key})
                return built
    except Exception:
        pass

    rs_up = str(run_state or "").strip().upper()
    is_completed = rs_up in _COMPLETED_RUN_STATES
    is_error = rs_up in _ERROR_RUN_STATES
    is_waiting = rs_up in ("RUN_STATE_WAITING_FOR_USER", "WAITING", "PENDING", "DESKTOP_WAITING")
    is_finished = is_completed or is_error
    fb_icon = "✅" if is_completed else ("⚠️" if is_error else ("🟠" if is_waiting else "🟢"))
    fb_priv_label = "任务已完成" if is_completed else ("任务异常" if is_error else ("任务等待确认" if is_waiting else "任务执行中"))

    if privacy_mode:
        card_title = f"{fb_icon} {fb_priv_label} #{short_conv_id}"
    else:
        card_title = (
            f"{fb_icon} {clamp_text(_clean_single_line(title), 15)}"
            if title
            else f"{fb_icon} {fb_priv_label} #{short_conv_id}"
        )
    card_desc = f"已运行 {dur} · {state_label}" if dur else state_label
    active_lbl = next(
        (str(it.get("label") or "") for it in checklist_items if str(it.get("state") or "") == "active"),
        "",
    )
    if privacy_mode and active_lbl and active_lbl not in _PRIVACY_SAFE_CHECKLIST_LABELS:
        active_lbl = "当前执行步骤"
    default_sub = (
        "任务已结束，可查看对话记录或相关文件"
        if is_finished
        else (
            "可查看详情、转入后台或停止当前任务"
            if eff_can_stop
            else "桌面端任务请在电脑窗口停止，可查看详情或刷新进度"
        )
    )
    sub_title = clean_banner or active_lbl or default_sub

    hitems: list[tuple[str, str]] = [("会话", f"#{short_conv_id}")]
    if (not privacy_mode) and project_name:
        hitems.append(("项目", clamp_text(_clean_single_line(project_name), 24)))
    if dur:
        hitems.append(("已运行", dur))
    if is_backgrounded:
        hitems.append(("模式", "后台运行"))
    if (not is_finished) and (not read_only) and (not eff_can_stop):
        hitems.append(("停止方式", "桌面端任务请在电脑窗口停止"))

    if is_finished:
        if read_only:
            buttons: list[dict[str, Any]] = [
                {"text": "对话记录", "style": 1, "key": encode_card_action("conv_detail", short_conv_id)},
                {"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", short_conv_id)},
                {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            ]
        else:
            buttons = [
                {"text": "对话记录", "style": 1, "key": encode_card_action("conv_detail", short_conv_id)},
                {"text": "展开全文", "style": 2, "key": encode_card_action("conv_full", short_conv_id)},
                {"text": clamp_button_text("📁相关文件"), "style": 2, "key": encode_card_action("conv_fsend", short_conv_id)},
            ]
            if is_backgrounded:
                buttons.append({"text": "取消后台", "style": 2, "key": encode_card_action("conv_fg", short_conv_id)})
            else:
                buttons.append({"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")})
            if not is_foreground:
                buttons.append({"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", short_conv_id)})
    elif read_only:
        buttons = [
            {"text": "刷新进度", "style": 1, "key": encode_card_action("conv_prog", short_conv_id)},
            {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
        ]
    else:
        buttons = [
            {"text": "查看详情", "style": 1, "key": encode_card_action("conv_detail", short_conv_id)},
            {
                "text": "取消后台" if is_backgrounded else "后台运行",
                "style": 2,
                "key": encode_card_action("conv_fg" if is_backgrounded else "task_bg", short_conv_id),
            },
        ]
        if eff_can_stop:
            buttons.append({"text": "停止任务", "style": 3, "key": encode_card_action("task_stop", short_conv_id)})
        if not is_foreground:
            buttons.append({"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", short_conv_id)})
        buttons.append({"text": "刷新进度", "style": 2, "key": encode_card_action("conv_prog", short_conv_id)})

    return _build_button_card(
        title=card_title,
        desc=card_desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons[:MAX_BUTTONS],
        task_prefix="cprog",
    )


def build_conv_progress_text_and_card(
    conv_id: str,
    *,
    meta: dict[str, Any] | None = None,
    run_state: str = "",
    transcript_path: str | Path | None = None,
    brain_dir: Path | str | None = None,
    privacy_mode: bool = False,
    read_only: bool = False,
    foreground_banner: str = "",
    is_foreground: bool = False,
    is_backgrounded: bool = False,
    checklist_mode: bool = False,
    can_stop: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build a focused live-progress report and action card for a single conversation."""
    cid = _safe_conv_id(conv_id)
    sid = _safe_short_id(cid)
    if not cid or not sid:
        fallback_buttons = (
            [
                {"text": "活跃看板", "style": 1, "key": encode_card_action("cmd", "dashboard")},
                {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
            ]
            if read_only
            else [
                {"text": "活跃看板", "style": 1, "key": encode_card_action("cmd", "dashboard")},
                {"text": "最近对话", "style": 2, "key": encode_card_action("cmd", "list")},
            ]
        )
        fallback_card = _build_button_card(
            title="会话进度不可用",
            desc="会话 ID 无效，请返回看板选择",
            buttons=fallback_buttons,
            task_prefix="cprog",
        )
        return ("⚠️ 会话 ID 无效，无法查看实时进度。", fallback_card)

    resolved_tpath: Path | None = None
    if transcript_path is not None and str(transcript_path).strip():
        cand = safe_resolve_path(transcript_path)
        if cand is not None:
            try:
                if cand.is_file():
                    resolved_tpath = cand
            except OSError:
                resolved_tpath = None
    else:
        resolved_tpath = resolve_transcript_path_for_conv(
            cid,
            Path(brain_dir) if (brain_dir is not None and str(brain_dir).strip()) else None,
        )

    eff_run_state = str(run_state or "").strip() or "RUN_STATE_RUNNING"
    prog = (
        extract_transcript_progress(
            resolved_tpath,
            max_steps=6,
            privacy_mode=privacy_mode,
            include_thinking_snippet=(not checklist_mode),
            conv_id=cid,
            brain_dir=brain_dir,
            run_state=eff_run_state,
            infer_upcoming=True,
        )
        if resolved_tpath is not None
        else {
            "has_activity": False,
            "turn_steps": 0,
            "latest_step": "",
            "recent_steps": [],
            "thinking_text": "",
            "updated_at": "",
            "model": "",
            "turn_started_at": None,
            "elapsed_sec": None,
            "checklist_items": [],
            "checklist_source": "none",
        }
    )

    has_activity = bool(prog.get("has_activity"))
    turn_steps = int(prog.get("turn_steps") or 0)
    recent_steps = list(prog.get("recent_steps") or [])
    checklist_items = list(prog.get("checklist_items") or [])
    state_label = _format_run_state_label(run_state, has_activity=has_activity)

    meta_dict = meta if isinstance(meta, dict) else {}
    proj_name = _clean_single_line(
        meta_dict.get("project_name")
        or meta_dict.get("workspace_name")
        or _extract_basename(meta_dict.get("workspace_path") or "")
        or ""
    )
    title = _clean_single_line(meta_dict.get("title") or "")
    clean_banner = _clean_single_line(foreground_banner)

    if checklist_mode:
        if not checklist_items and resolved_tpath is None:
            task_md_path = _resolve_task_md_for_conv(cid, brain_dir)
            if task_md_path is not None:
                raw_md = _read_task_md_checklist(task_md_path)
                if raw_md:
                    is_fin = _is_finished_run_state(eff_run_state)
                    checklist_items = _select_task_md_checklist_items(
                        raw_md,
                        is_finished=is_fin,
                        privacy_mode=privacy_mode,
                    )
        elapsed_val = prog.get("elapsed_sec")
        report_md = format_task_checklist_text(
            title=title,
            project_name=proj_name,
            conv_id=cid,
            elapsed_sec=elapsed_val,
            checklist_items=checklist_items,
            run_state=eff_run_state,
            privacy_mode=privacy_mode,
            foreground_banner=clean_banner,
        )
        if can_stop is None:
            eff_can_stop = (
                bool(meta_dict.get("can_stop"))
                if meta_dict.get("can_stop") is not None
                else True
            )
        else:
            eff_can_stop = bool(can_stop)
        card = _build_task_progress_card_compat(
            conv_id=cid,
            short_conv_id=sid,
            title=title,
            project_name=proj_name,
            elapsed_sec=elapsed_val,
            checklist_items=checklist_items,
            run_state=eff_run_state,
            privacy_mode=privacy_mode,
            read_only=read_only,
            is_foreground=is_foreground,
            is_backgrounded=is_backgrounded,
            foreground_banner=clean_banner,
            state_label=state_label,
            can_stop=eff_can_stop,
        )
        return (report_md, card)

    lines: list[str] = [f"📡 **会话实时进度** `#{sid}`"]

    if not privacy_mode:
        if proj_name:
            lines.append(f"📁 项目：{clamp_text(proj_name, 32)}")
        if title:
            lines.append(f"📝 标题：{clamp_text(title, 48)}")

    lines.append(f"📌 状态：{state_label}")

    if resolved_tpath is None:
        lines.append("暂未找到该会话的本地实时日志，可能尚未开始或已被清理。")
    elif not has_activity:
        lines.append("当前轮次尚无执行步骤记录。")
    else:
        model_note = ""
        if not privacy_mode and prog.get("model"):
            model_note = f"（模型：{clamp_text(str(prog['model']), 28)}）"
        lines.append(f"🔄 当前轮次已执行 **{turn_steps}** 步{model_note}")
        if recent_steps:
            lines.append("**最近步骤：**")
            for step in recent_steps:
                lines.append(f"• {step}")

    updated_at = _clean_single_line(prog.get("updated_at") or "")
    if not updated_at and not privacy_mode:
        updated_at = _clean_single_line(meta_dict.get("updated_at") or "")
    if updated_at and (not privacy_mode or _SAFE_TIMESTAMP_RE.fullmatch(updated_at)):
        lines.append(f"🕒 最近更新：{updated_at}")

    if clean_banner:
        lines.append(clean_banner)

    report_md = "\n".join(lines)

    desc = f"{state_label} · 第 {turn_steps} 步" if turn_steps > 0 else state_label
    is_finished = _is_finished_run_state(eff_run_state)
    if read_only:
        if is_finished:
            prog_buttons = [
                {"text": "对话记录", "style": 1, "key": encode_card_action("conv_detail", sid)},
                {"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)},
                {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            ]
        else:
            prog_buttons = [
                {"text": "刷新进度", "style": 1, "key": encode_card_action("conv_prog", sid)},
                {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
                {"text": "设置中心", "style": 2, "key": encode_card_action("cmd", "settings")},
            ]
    else:
        if is_finished:
            prog_buttons = [
                {"text": "对话记录", "style": 1, "key": encode_card_action("conv_detail", sid)},
                {"text": "展开全文", "style": 2, "key": encode_card_action("conv_full", sid)},
                {"text": clamp_button_text("📁相关文件"), "style": 2, "key": encode_card_action("conv_fsend", sid)},
                {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            ]
        else:
            prog_buttons = [
                {"text": "刷新进度", "style": 1, "key": encode_card_action("conv_prog", sid)},
                {"text": "对话记录", "style": 2, "key": encode_card_action("conv_detail", sid)},
                {"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)},
                {"text": "活跃看板", "style": 2, "key": encode_card_action("cmd", "dashboard")},
            ]
        if clean_banner or is_backgrounded:
            if (not is_foreground) and len(prog_buttons) < MAX_BUTTONS:
                prog_buttons.append({"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", sid)})
            if len(prog_buttons) < MAX_BUTTONS:
                if is_backgrounded:
                    prog_buttons.append(
                        {
                            "text": "取消后台",
                            "style": 2,
                            "key": encode_card_action("conv_fg", sid),
                        }
                    )
                elif not is_finished:
                    prog_buttons.append(
                        {
                            "text": "后台运行",
                            "style": 2,
                            "key": encode_card_action("conv_bg", sid),
                        }
                    )

    card = _build_button_card(
        title=f"会话 #{sid} 进度",
        desc=desc,
        sub_title=clean_banner,
        horizontal_items=[
            ("会话", f"#{sid}"),
            ("步数", f"{turn_steps} 步"),
        ],
        buttons=prog_buttons,
        task_prefix="cprog",
    )
    return (report_md, card)
