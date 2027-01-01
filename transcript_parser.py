"""Parse Antigravity hook payloads, transcript.jsonl files, and format IM messages."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import posixpath
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

from config_store import (
    ANTIGRAVITY_BRAIN_DIR,
    DATA_DIR,
    GEMINI_CONFIG_DIR,
    assign_conv_slot,
    get_conv_slot,
    get_conversation_meta,
    load_antigravity_projects,
    load_ls_session,
    record_conversation_meta,
    sanitize_utf8_text,
)
from net_utils import urlopen_loopback, validate_loopback_host_port
from path_security import (
    has_unsafe_windows_path_syntax,
    is_sensitive_file_path,
    is_within_root as _path_is_within_root,
    safe_brain_conv_dir,
    safe_resolve_path,
)

MAX_LS_RPC_RESPONSE_BYTES = 4 * 1024 * 1024

UNASSIGNED_PROJECT_NAME = "独立对话（无所属项目）"
_HANDOFF_HEADER_PREFIX = "[远程续接上下文："
_HANDOFF_USER_REQ_MARKER = "【用户最新要求】："

_USER_REQ_RE = re.compile(r"<USER_REQUEST>(.*?)</USER_REQUEST>", re.DOTALL)
_TAG_BLOCK_RE = re.compile(
    r"<(ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_INSTRUCTION|CONTEXT_SUMMARY)>.*?</\1>",
    re.DOTALL,
)
_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_FILE_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(file:///[^)]+\)")
_FILE_URI_EXTRACT_RE = re.compile(r"file:///([A-Za-z]:/[^)\"'<>|\r\n#]+)")
_QUOTED_WIN_PATH_RE = re.compile(r"[\"`']([A-Za-z]:(?:\\|/)[^\"`'\r\n<>|*?]{3,260})[\"`']")
_SPACED_WIN_FILE_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z]:(?:\\|/)[^\r\n\"'`<>|*?:]{2,240}?\.(?:[A-Za-z][A-Za-z0-9_]{0,11}|7z))(?=$|[\s\"'`<>|\r\n\]）)。，,;；:：#])"
)
_WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]:(?:\\|/)[^\s\"'`<>|\r\n\]）)。，,;；]+)")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_SKIP_SCAN_DIRS = {".git", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".system_generated", "dist", "build"}
_INTERNAL_FILE_EXTS = {".lock", ".db", ".db-wal", ".db-shm", ".tmp", ".pyc"}
_ISO_FRAC_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$")
_ISO_TZ_COMPACT_RE = re.compile(r"^([+-])(\d{2})(\d{2})$")
_QUICK_CREATED_AT_RE = re.compile(r'"created_at"\s*:\s*"([^"]{8,40})"')
_QUICK_MODEL_RE = re.compile(r'"model"\s*:\s*"([^"]{1,100})"')
_FULL_STEP_PREFIX_RE = re.compile(rb'^\s*(?:\xef\xbb\xbf)?\{\s*"step_index"\s*:\s*(\d+)\s*[,}]')
_FULL_TRANSCRIPT_TAIL_THRESHOLD_BYTES = 2 * 1024 * 1024
_FULL_TRANSCRIPT_TAIL_WINDOW_BYTES = 4 * 1024 * 1024
_SENSITIVE_FILENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "authorized_keys",
    "known_hosts",
    "credentials.json",
    "secrets.json",
    "secret.json",
    "token.json",
    "oauth_creds.json",
    "bridge_token",
    "hooks.json",
    ".npmrc",
    ".netrc",
    ".pypirc",
    ".git-credentials",
    "login data",
    "cookies",
    "cookies.sqlite",
    "local state",
    "web data",
    "key4.db",
    "logins.json",
    "ls_session.json",
}
_SENSITIVE_EXTS = {".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore"}
_SENSITIVE_DIR_NAMES = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".gcloud"}

REASON_LABELS = {
    "NO_TOOL_CALL": "已完成",
    "ERROR": "执行出错",
    "USER_CANCELED": "已取消",
    "WAITING_FOR_USER": "等待确认",
    "AWAITING_CONFIRMATION": "等待确认",
    "RUN_STATE_WAITING_FOR_USER": "等待确认",
    "MAX_INVOCATIONS": "达到最大调用轮数",
    "MAX_FORCED_INVOCATIONS": "达到强制继续上限",
    "MAX_TOKEN_BUDGET_EXCEEDED": "超出 Token 预算",
    "TERMINAL_STEP_TYPE": "任务结束",
    "TERMINAL_CUSTOM_HOOK": "被钩子终止",
    "INJECTED_RESPONSE": "已返回响应",
}


def _parse_optional_bool(value: Any) -> bool | None:
    """Parse an optional boolean field (accepts real bools or 'true'/'false' strings)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def is_subagent_hook_payload(
    hook_payload: dict[str, Any],
    conv_meta: dict[str, Any] | None = None,
) -> bool:
    """Return True if hook payload or LS metadata explicitly identifies this conversation as a subagent."""
    payload = hook_payload if isinstance(hook_payload, dict) else {}
    meta = conv_meta if isinstance(conv_meta, dict) else {}
    parent_conv_id = str(
        meta.get("parent_conversation_id")
        or payload.get("parentConversationId")
        or payload.get("parent_conversation_id")
        or ""
    ).strip()
    if parent_conv_id:
        return True
    conv_id = str(payload.get("conversationId") or payload.get("conversation_id") or "").strip()
    root_conv_id = str(
        meta.get("root_conversation_id")
        or payload.get("rootConversationId")
        or payload.get("root_conversation_id")
        or ""
    ).strip()
    return bool(conv_id and root_conv_id and root_conv_id != conv_id)


def is_intermediate_stop_payload(
    hook_payload: dict[str, Any],
    *,
    run_state: str = "",
    has_running_children: bool | None = None,
) -> bool:
    """Return True when a Stop hook fired only because the turn paused for async background work.

    Antigravity emits Stop with `terminationReason: "NO_TOOL_CALL"` and `fullyIdle: false` whenever
    the agent ends a turn while background commands, timers, workflows, or child subagents are still
    running; the runtime automatically wakes the conversation once they complete and later fires a
    final Stop with `fullyIdle: true`.

    Errors, manual cancellations, waiting-for-user states, and limit/hook terminations are NEVER
    classified as intermediate pauses so urgent notifications are never suppressed.
    """
    payload = hook_payload if isinstance(hook_payload, dict) else {}
    ev_name = str(payload.get("hookEventName") or payload.get("event_name") or "Stop").strip()
    if ev_name != "Stop":
        return False
    if str(payload.get("error") or "").strip():
        return False
    if str(run_state or "").strip() == "RUN_STATE_WAITING_FOR_USER":
        return False
    reason = str(
        payload.get("terminationReason")
        or payload.get("termination_reason")
        or ""
    ).strip().upper()
    if reason not in ("", "NO_TOOL_CALL"):
        return False
    raw_fi = payload.get("fullyIdle") if "fullyIdle" in payload else payload.get("fully_idle")
    fully_idle = _parse_optional_bool(raw_fi)
    if fully_idle is False:
        return True
    if fully_idle is True:
        return False
    return bool(has_running_children)


class DesktopCallError(str):
    """String error carrying structured Desktop ConversationService failure kind.

    kind is one of:
      - 'unreachable': desktop service not connected / connection refused (safe to fall back to CLI)
      - 'rejected': explicit API rejection before task execution (do not silently duplicate)
      - 'uncertain': timeout or malformed response after send (task may already be running!)
    """

    kind: str

    def __new__(cls, message: str, kind: str = "uncertain") -> "DesktopCallError":
        obj = super().__new__(cls, message)
        obj.kind = kind
        return obj


_INBOUND_MEDIA_HEADER_PREFIX = "【用户通过企业微信发送了以下已保存的本地附件"
_INBOUND_MEDIA_USER_MARKER = "【用户说明】："


def strip_handoff_wrapper(text: str) -> str:
    """Strip our own remote handoff / inbound media envelopes so only the real user request remains."""
    s = (text or "").strip()
    if s.startswith(_HANDOFF_HEADER_PREFIX) and _HANDOFF_USER_REQ_MARKER in s:
        extracted = s.rsplit(_HANDOFF_USER_REQ_MARKER, 1)[-1].strip()
        if extracted:
            s = extracted
    if s.startswith(_INBOUND_MEDIA_HEADER_PREFIX) and _INBOUND_MEDIA_USER_MARKER in s:
        extracted = s.rsplit(_INBOUND_MEDIA_USER_MARKER, 1)[-1].strip()
        if extracted:
            s = extracted
    return s


def clean_user_prompt(raw: str) -> str:
    if not raw:
        return ""
    start = raw.find("<USER_REQUEST>")
    if start != -1:
        body_start = start + len("<USER_REQUEST>")
        end = raw.find("</USER_REQUEST>", body_start)
        if end != -1:
            return strip_handoff_wrapper(raw[body_start:end].strip())
    text = _TAG_BLOCK_RE.sub("", raw)
    return strip_handoff_wrapper(text.strip())


def is_sensitive_file(path: Path | str) -> str | None:
    """Return a block reason if sending this file over IM would risk leaking local secrets/credentials."""
    return is_sensitive_file_path(
        path,
        data_dir=DATA_DIR,
        gemini_config_dir=GEMINI_CONFIG_DIR,
    )


def _is_within_root(path: Path, root: Path) -> bool:
    return _path_is_within_root(path, root)


_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$")
_HR_LINE_RE = re.compile(r"^\s*(?:(?:[-*_]\s*){3,}|━{3,}|─{3,})\s*$")
_BODY_HEADING_RE = re.compile(r"^\s*#{1,6}\s+(.*)$")
_FENCE_OPEN_RE = re.compile(r"^\s*```[A-Za-z0-9_+-]*\s*$")
_FENCE_CLOSE_RE = re.compile(r"^\s*```\s*$")
_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*•+]|\d+[.)、])\s+")


def get_status_icon(status_label: str, event_name: str = "") -> str:
    """Map notification status label to a clear visual status icon."""
    st = (status_label or "").strip()
    if event_name == "Test" or "测试" in st:
        return "🔔"
    if st in ("已完成", "已返回响应", "任务结束"):
        return "✅"
    if "等待确认" in st:
        return "⏸️"
    if "出错" in st or "失败" in st or "错误" in st:
        return "❌"
    if "取消" in st or "终止" in st:
        return "⏹️"
    if "上限" in st or "预算" in st or "轮数" in st:
        return "⚠️"
    if "新对话" in st or event_name == "SessionStart":
        return "🚀"
    if "运行中" in st:
        return "⏳"
    return "📌"


def _close_unbalanced_markdown(text: str) -> str:
    """Ensure truncated markdown never leaves dangling bold (**) or inline code (`) markers,
    without corrupting already-balanced formatting or `**` inside inline code spans."""
    s = text
    if not s:
        return ""

    # 1. Balance inline code backticks (`) first
    if s.count("`") % 2 == 1:
        idx = s.rfind("`")
        if idx != -1:
            s = s[:idx] + s[idx + 1 :]

    # 2. Find `**` tokens strictly OUTSIDE inline code spans (`...`)
    bold_positions: list[int] = []
    in_code = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "`":
            in_code = not in_code
            i += 1
            continue
        if (not in_code) and ch == "*" and i + 1 < n and s[i + 1] == "*":
            bold_positions.append(i)
            i += 2
            continue
        i += 1

    if len(bold_positions) % 2 == 1:
        last_pos = bold_positions[-1]
        s = s[:last_pos] + s[last_pos + 2 :]

    # 3. Strip only a lone trailing single '*' left behind by splitting a '**' across the cut
    if s.endswith("*") and not s.endswith("**"):
        s = s[:-1]

    return s.rstrip()


def _trim_at_sentence(text: str, max_chars: int) -> tuple[str, bool]:
    """Trim text cleanly near sentence/line boundaries without breaking inline markdown."""
    s = (text or "").strip()
    if max_chars <= 0 or len(s) <= max_chars:
        return s, False

    limit = max(12, max_chars - 1)
    cut = s[:limit]
    min_keep = max(10, int(limit * 0.55))

    best_pos = -1
    clean_stop = False

    # Priority 1: line break
    nl_pos = cut.rfind("\n")
    if nl_pos >= min_keep:
        best_pos = nl_pos
        clean_stop = True

    # Priority 2: sentence-ending punctuation
    if best_pos == -1:
        for ch in ("。", "！", "？"):
            p = cut.rfind(ch)
            if p >= min_keep and p > best_pos:
                best_pos = p + 1
                clean_stop = True
        for seq in (". ", "! ", "? "):
            p = cut.rfind(seq)
            if p >= min_keep and p + 1 > best_pos:
                best_pos = p + 1
                clean_stop = True

    # Priority 3: clause punctuation
    if best_pos == -1:
        for ch in ("；", "，", ";", ",", "、", " "):
            p = cut.rfind(ch)
            if p >= min_keep and p > best_pos:
                best_pos = p
                clean_stop = False

    trimmed = cut[:best_pos] if best_pos != -1 else cut
    trimmed = _close_unbalanced_markdown(trimmed).rstrip(" \t\r\n,，;；:：、(-（")
    if not trimmed:
        trimmed = _close_unbalanced_markdown(cut).rstrip()
    if clean_stop and trimmed.endswith(("。", "！", "？", ".", "!", "?")):
        return trimmed, True
    return trimmed + "…", True


def _summarize_markdown_table(table_lines: list[str]) -> str:
    """Collapse a dense Markdown table into a single clean summary line for IM notifications."""
    raw_cells = [c.strip() for c in table_lines[0].strip().strip("|").split("|")]
    headers: list[str] = []
    for c in raw_cells:
        clean_c = re.sub(r"[*`]", "", c).strip()
        if clean_c:
            headers.append(clean_c[:16])
    data_rows = [ln for ln in table_lines[2:] if ln.strip() and "|" in ln]
    header_desc = " / ".join(headers[:3]) + ("…" if len(headers) > 3 else "")
    if header_desc:
        return f"📋 [表格：{header_desc}，共 {len(data_rows)} 行]"
    return f"📋 [表格，共 {len(data_rows)} 行]"


def _clean_wecom_markdown(text: str, collapse_blocks: bool = True) -> str:
    """Clean dense Markdown into crisp WeCom-friendly Markdown with optional table/code collapsing."""
    if not text:
        return ""
    norm_text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm_text.split("\n")
    result: list[str] = []
    i = 0
    n = len(lines)

    def _clean_inline(s: str) -> str:
        s = _MD_IMAGE_RE.sub(lambda m: f"[图片: {m.group(1).strip()}]" if m.group(1).strip() else "[图片]", s)
        return _MD_LINK_RE.sub(r"\1", s)

    while i < n:
        ln = lines[i]

        # 1. Fenced code blocks (only pure opening fence lines, never inline ```code``` on one line)
        if _FENCE_OPEN_RE.match(ln):
            j = i + 1
            code_lines: list[str] = []
            while j < n and not _FENCE_CLOSE_RE.match(lines[j]):
                code_lines.append(lines[j])
                j += 1
            non_empty_code = [c for c in code_lines if c.strip()]
            code_body = "\n".join(code_lines).strip()
            if collapse_blocks and (len(non_empty_code) > 3 or len(code_body) > 140):
                result.append(f"💻 [代码块，共 {len(non_empty_code)} 行]")
            elif code_body:
                if collapse_blocks and len(non_empty_code) == 1 and len(code_body) <= 80:
                    result.append(f"`{code_body.strip('`')}`")
                else:
                    result.append(code_body)
            i = j + 1 if j < n else n
            continue

        ln_clean = _clean_inline(ln)

        # 2. Markdown tables (collapse in digest modes; keep readable in full mode)
        if collapse_blocks and "|" in ln_clean and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]):
            tbl = [ln_clean, lines[i + 1]]
            j = i + 2
            while j < n and "|" in lines[j] and lines[j].strip():
                tbl.append(_clean_inline(lines[j]))
                j += 1
            result.append(_summarize_markdown_table(tbl))
            i = j
            continue

        # 3. Horizontal rule dividers -> blank separator
        if _HR_LINE_RE.match(ln_clean):
            if result and result[-1] != "":
                result.append("")
            i += 1
            continue

        # 4. Downgrade body headings so they don't compete with the top project card heading
        mh = _BODY_HEADING_RE.match(ln_clean)
        if mh:
            hd = mh.group(1).rstrip(" \t#").strip().strip("*")
            if hd:
                result.append(f"**{hd}**")
            i += 1
            continue

        result.append(ln_clean.rstrip())
        i += 1

    joined = "\n".join(result)
    joined = _MULTI_NEWLINE_RE.sub("\n\n", joined)
    return joined.strip()


def _is_heading_only_line(line: str) -> bool:
    s = (line or "").strip()
    return bool(s.startswith("**") and s.endswith("**") and len(s) >= 5 and "**" not in s[2:-2])


def _extract_closing_action_line(blocks: list[str], max_len: int = 130) -> str:
    """Detect a concise closing question or error callout that shouldn't be lost during condensation."""
    if len(blocks) < 2:
        return ""
    last_lines = [ln.strip() for ln in blocks[-1].splitlines() if ln.strip()]
    if not last_lines:
        return ""
    cand = last_lines[-1]
    if len(cand) > max_len or _LIST_ITEM_RE.match(cand) or cand.startswith(("📋 [表格", "💻 [代码块")):
        return ""
    if cand.endswith(("?", "？")) or cand.startswith(("[错误]", "错误信息", "❌", "⚠️")):
        return cand
    return ""


_DIGEST_OPTION_LINE_RE = re.compile(
    r"^[ \t]{0,8}(?:[-*•][ \t]{1,4})?"
    r"(?:\*{1,2})?"
    r"(?:"
    r"(?:(?:方案|选项|Option)[ \t]{0,2}([1-9])(?:\*{1,2})?"
    r"(?:[ \t]{0,2}[(（][^()（）\n]{1,16}[)）])?(?:\*{1,2})?[ \t]{0,2}[:：.、)）\-—–][ \t]{0,4})"
    r"|"
    r"(?:[(（]([1-9])[)）](?:\*{1,2})?[ \t]{0,4})"
    r"|"
    r"(?:([1-9])(?:\*{1,2})?\.(?:\*{1,2})?(?:[ \t]{1,4}|(?=[\u4e00-\u9fff])))"
    r"|"
    r"(?:([1-9])(?:\*{1,2})?[、)）](?:\*{1,2})?[ \t]{0,4})"
    r")"
    r"([^\s].*?)[ \t]*$",
    re.IGNORECASE,
)
_DIGEST_STRONG_CHOICE_CUES = (
    "请选择",
    "选哪",
    "你更倾向",
    "更倾向",
    "以下方案",
    "供你选择",
    "回复数字",
    "选一个",
    "哪一个",
    "哪种方案",
    "哪个方案",
    "哪项",
    "回复对应",
    "回复序号",
    "下一步",
    "可选方案",
    "可选操作",
    "which option",
    "which approach",
    "pick one",
    "select one",
    "choose ",
)
_DIGEST_CHANGELOG_INTRO_CUES = (
    "完成了",
    "已完成",
    "修改了",
    "更新了",
    "修复了",
    "做了以下",
    "改动如下",
    "修改如下",
    "变更如下",
    "更新如下",
    "总结如下",
    "涉及文件",
    "影响范围",
    "注意事项",
    "执行步骤",
    "测试结果",
    "changelog",
    "summary of changes",
    "files changed",
)
_DIGEST_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def _extract_closing_option_block(cleaned: str, max_len: int = 180) -> tuple[str, int]:
    """Detect a short numbered tail option block (2-3 options) to preserve in summary digests.

    Returns `(option_block_text, start_line_index_in_cleaned)` or `("", -1)` when none applies.
    """
    if not cleaned or max_len < 48:
        return ("", -1)

    raw_lines = cleaned.splitlines()
    if len(raw_lines) < 3:
        return ("", -1)

    # Scan only the trailing ~16 lines
    scan_start = max(0, len(raw_lines) - 16)
    sequences: list[list[tuple[int, int, str, bool]]] = []
    current: list[tuple[int, int, str, bool]] = []

    for idx in range(scan_start, len(raw_lines)):
        ln = raw_lines[idx]
        m = _DIGEST_OPTION_LINE_RE.match(ln)
        if m:
            explicit_num = m.group(1)
            num_str = explicit_num or m.group(2) or m.group(3) or m.group(4)
            if not num_str:
                continue
            num = int(num_str)
            clean_ln = ln.strip()
            if num == 1:
                if current:
                    sequences.append(current)
                current = [(idx, 1, clean_ln, bool(explicit_num))]
            elif current and num == current[-1][1] + 1:
                prev_idx = current[-1][0]
                between = [b for b in raw_lines[prev_idx + 1 : idx] if b.strip()]
                if len(between) <= 1 and (idx - prev_idx) <= 2:
                    current.append((idx, num, clean_ln, bool(explicit_num)))
                else:
                    sequences.append(current)
                    current = []
            else:
                if current:
                    sequences.append(current)
                    current = []
        elif current and (idx - current[-1][0] > 2):
            sequences.append(current)
            current = []

    if current:
        sequences.append(current)
    if not sequences:
        return ("", -1)

    seq = sequences[-1]
    if not (2 <= len(seq) <= 3):
        return ("", -1)

    first_idx = seq[0][0]
    last_idx = seq[-1][0]
    after_non_empty = [ln.strip() for ln in raw_lines[last_idx + 1 :] if ln.strip()]
    if len(after_non_empty) > 1 or sum(len(x) for x in after_non_empty) > 60:
        return ("", -1)

    before_indices = [i for i in range(max(0, first_idx - 4), first_idx) if raw_lines[i].strip()]
    before_lines = [raw_lines[i].strip() for i in before_indices]
    intro_low = "\n".join(before_lines[-2:]).lower()
    combined_low = ("\n".join(before_lines[-3:] + after_non_empty)).lower()

    all_explicit = all(item[3] for item in seq)
    has_choice_cue = all_explicit or any(cue in combined_low for cue in _DIGEST_STRONG_CHOICE_CUES)
    clean_cue_text = _DIGEST_URL_RE.sub("", "\n".join(before_lines[-2:] + after_non_empty))
    has_q_cue = ("?" in clean_cue_text) or ("？" in clean_cue_text)

    if not (has_choice_cue or has_q_cue):
        return ("", -1)
    if (not all_explicit) and (not any(cue in combined_low for cue in _DIGEST_STRONG_CHOICE_CUES)):
        if any(cue in intro_low for cue in _DIGEST_CHANGELOG_INTRO_CUES):
            return ("", -1)

    opt_lines = [item[2] for item in seq]
    lead_line = ""
    start_idx = first_idx
    if before_indices:
        cand_lead = raw_lines[before_indices[-1]].strip()
        cand_low = cand_lead.lower()
        if (
            len(cand_lead) <= 60
            and not _LIST_ITEM_RE.match(cand_lead)
            and (
                any(cue in cand_low for cue in _DIGEST_STRONG_CHOICE_CUES)
                or cand_lead.endswith(("?", "？", ":", "："))
            )
        ):
            lead_line = cand_lead
            start_idx = before_indices[-1]

    # Compose option block within max_len while preserving all 2-3 option lines
    if lead_line:
        with_lead = "\n".join([lead_line] + opt_lines)
        if len(with_lead) <= max_len:
            return (with_lead, start_idx)
        # Drop lead line if options alone fit cleanly
        start_idx = first_idx

    opts_only = "\n".join(opt_lines)
    if len(opts_only) <= max_len:
        return (opts_only, start_idx)

    # Fair per-option clamp within max_len so every option remains visible
    k = len(opt_lines)
    avail = max_len - (k - 1)
    per_cap = avail // k
    if per_cap < 10:
        return ("", -1)
    clamped_opts: list[str] = []
    for ln in opt_lines:
        if len(ln) <= per_cap:
            clamped_opts.append(ln)
        else:
            head = ln[: per_cap - 1].rstrip(" \t")
            clamped_opts.append(f"{head}…" if head else ln[:per_cap])
    return ("\n".join(clamped_opts), start_idx)


def build_reply_digest(text: str, max_chars: int = 400, mode: str = "summary") -> tuple[str, bool, int]:
    """Condense a potentially long model reply into a scannable WeCom digest.

    Returns (formatted_text, was_condensed, original_char_count).
    """
    raw = (text or "").strip()
    orig_len = len(raw)
    if not raw:
        return "", False, 0

    mode_norm = (mode or "summary").strip().lower()
    if mode_norm not in ("summary", "brief", "full"):
        mode_norm = "summary"

    if mode_norm == "full":
        cleaned = _clean_wecom_markdown(raw, collapse_blocks=False)
        trimmed, cut = _trim_at_sentence(cleaned, max_chars)
        return trimmed, cut, orig_len

    cleaned = _clean_wecom_markdown(raw, collapse_blocks=True)
    structural_condensed = (
        ("📋 [表格：" in cleaned and "📋 [表格：" not in raw)
        or ("💻 [代码块，" in cleaned and "💻 [代码块，" not in raw)
    )

    if mode_norm == "brief":
        eff_max = max(80, min(max_chars, 200)) if max_chars > 200 else max(80, max_chars)
        all_non_empty = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
        non_empty = [ln for ln in all_non_empty if not _is_heading_only_line(ln)]
        if not non_empty:
            non_empty = all_non_empty
        brief_src = "\n".join(non_empty[:3])
        extra_lines_cut = len(non_empty) > 3
        trimmed, cut = _trim_at_sentence(brief_src, eff_max)
        return trimmed, bool(structural_condensed or extra_lines_cut or cut), orig_len

    # mode_norm == "summary"
    if len(cleaned) <= max_chars:
        return cleaned, structural_condensed, orig_len

    blocks = [b.strip() for b in re.split(r"\n\s*\n", cleaned) if b.strip()]
    tail_line = ""
    tail_budget = 0
    tail_is_option_block = False
    option_start_idx = -1

    if max_chars >= 260:
        opt_cap = min(200, int(max_chars * 0.50))
        opt_block, option_start_idx = _extract_closing_option_block(cleaned, max_len=opt_cap)
        if opt_block and (len(opt_block) + 2 <= opt_cap + 2):
            tail_line = opt_block
            tail_budget = len(tail_line) + 2
            tail_is_option_block = True
        else:
            tail_line = _extract_closing_action_line(blocks)
            tail_budget = (
                (len(tail_line) + 2)
                if (tail_line and len(tail_line) + 2 <= int(max_chars * 0.38))
                else 0
            )
            if not tail_budget:
                tail_line = ""

    head_budget = max(80, max_chars - tail_budget)
    if tail_is_option_block and option_start_idx >= 0:
        head_src = "\n".join(cleaned.splitlines()[:option_start_idx]).strip()
        head_blocks = [b.strip() for b in re.split(r"\n\s*\n", head_src) if b.strip()]
    else:
        head_blocks = blocks[:-1] if (tail_line and len(blocks[-1].splitlines()) == 1) else blocks

    out_lines: list[str] = []
    used = 0

    for b_idx, blk in enumerate(head_blocks):
        if tail_line and (not tail_is_option_block) and b_idx == len(blocks) - 1:
            blk_lines = [ln for ln in blk.splitlines() if ln.strip() and ln.strip() != tail_line]
        else:
            blk_lines = [ln for ln in blk.splitlines() if ln.strip()]
        if not blk_lines:
            continue

        if out_lines:
            if used + 2 >= head_budget:
                break
            out_lines.append("")
            used += 1

        for l_idx, ln in enumerate(blk_lines):
            remaining = head_budget - used - (1 if out_lines and out_lines[-1] != "" else 0)
            if remaining < 24:
                break

            piece = ln.strip()
            # Keep the opening paragraph readable without swallowing the entire budget when more blocks follow
            if b_idx == 0 and l_idx == 0 and len(head_blocks) > 1 and not _LIST_ITEM_RE.match(piece):
                first_cap = max(120, int(head_budget * 0.62))
                if len(piece) > first_cap:
                    piece, _ = _trim_at_sentence(piece, first_cap)
            elif _LIST_ITEM_RE.match(piece) and len(piece) > 96 and remaining > 96:
                piece, _ = _trim_at_sentence(piece, 96)

            if len(piece) > remaining:
                if _is_heading_only_line(piece):
                    break
                piece, _ = _trim_at_sentence(piece, remaining)
                if piece:
                    out_lines.append(piece)
                    used += len(piece) + 1
                used = head_budget
                break

            out_lines.append(piece)
            used += len(piece) + 1

        if used >= head_budget - 20:
            break

    # Remove dangling empty lines or orphan sub-headings at the end of head section
    while out_lines and (not out_lines[-1].strip() or _is_heading_only_line(out_lines[-1])):
        out_lines.pop()

    head_text = "\n".join(out_lines).strip()
    if not head_text:
        if tail_is_option_block and option_start_idx > 0:
            fallback_src = "\n".join(cleaned.splitlines()[:option_start_idx]).strip()
            head_text, _ = _trim_at_sentence(fallback_src, head_budget) if fallback_src else ("", False)
        elif not tail_is_option_block:
            head_text, _ = _trim_at_sentence(cleaned, head_budget)

    if tail_line and tail_line not in head_text:
        combined = f"{head_text}\n\n{tail_line}" if head_text else tail_line
    else:
        combined = head_text

    if len(combined) > max_chars + 16:
        if tail_is_option_block and tail_line:
            allowed_head = max(40, max_chars - len(tail_line) - 2)
            trimmed_head, _ = _trim_at_sentence(head_text, allowed_head)
            combined = f"{trimmed_head}\n\n{tail_line}" if trimmed_head else tail_line
        else:
            combined, _ = _trim_at_sentence(combined, max_chars)

    return _close_unbalanced_markdown(combined), True, orig_len


def _extract_clean_task_line(event: dict[str, Any], conv_title: str, max_chars: int) -> str:
    """Extract a deduplicated single-line instruction snippet when include_task_desc is enabled."""
    raw = str(event.get("last_user_input") or "").strip()
    if not raw:
        td = str(event.get("task_desc") or "").strip()
        if "最新指令：" in td:
            raw = td.split("最新指令：", 1)[1].strip()
        else:
            lines = [ln.strip() for ln in td.splitlines() if ln.strip()]
            if lines and conv_title and lines[0] == conv_title:
                lines = lines[1:]
            raw = " ".join(lines)
    if not raw or raw == "（无任务描述）":
        return ""
    cleaned = simplify_markdown(raw)
    single = re.sub(r"\s+", " ", cleaned).strip()
    if not single:
        return ""
    if conv_title and single == conv_title:
        return ""
    trimmed, _ = _trim_at_sentence(single, max(24, max_chars))
    return trimmed


def simplify_markdown(text: str) -> str:
    """Convert dense Markdown into clean IM-friendly plain text."""
    if not text:
        return ""
    out = _MD_LINK_RE.sub(r"\1", text)
    out = re.sub(r"```[a-zA-Z0-9_-]*\n?", "", out)
    out = out.replace("```", "")
    out = re.sub(r"(?m)^#{1,6}\s+", "", out)
    out = re.sub(r"\*\*(.+?)\*\*", r"\1", out)
    out = _MULTI_NEWLINE_RE.sub("\n\n", out)
    return out.strip()


def clean_conversation_markdown(text: str) -> str:
    """Preserve readable Markdown while stripping noisy local file:/// URLs."""
    if not text:
        return ""
    out = _FILE_MD_LINK_RE.sub(r"\1", text)
    out = _MULTI_NEWLINE_RE.sub("\n\n", out)
    return out.strip()


def _fmt_transcript_time(iso_str: str) -> str:
    if not iso_str:
        return ""
    try:
        s = str(iso_str).strip()
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        m = _ISO_FRAC_RE.match(s)
        if m:
            base, frac, tz = m.group(1), m.group(2), (m.group(3) or "").strip()
            frac_us = f".{frac[:6].ljust(6, '0')}" if frac else ""
            tz_m = _ISO_TZ_COMPACT_RE.match(tz)
            if tz_m:
                tz = f"{tz_m.group(1)}{tz_m.group(2)}:{tz_m.group(3)}"
            s = f"{base}{frac_us}{tz}"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%m-%d %H:%M")
    except Exception:
        return str(iso_str)[5:16].replace("T", " ")


def _has_truncated_content(obj: dict[str, Any]) -> bool:
    tf = obj.get("truncated_fields")
    return isinstance(tf, (list, tuple, set)) and "content" in tf


def extract_conversation_turns(conv_id: str) -> dict[str, Any]:
    """Read full chronological user & assistant turns from transcript_full.jsonl (fallback transcript.jsonl)."""
    cid = (conv_id or "").strip()
    meta = fetch_conversation_meta(cid) if cid else {}
    res: dict[str, Any] = {
        "turns": [],
        "total_turns": 0,
        "title": meta.get("title") or "",
        "summary": meta.get("summary") or "",
        "run_state": meta.get("run_state") or "",
        "source_file": "",
    }
    if not cid:
        return res

    conv_dir = safe_brain_conv_dir(cid, ANTIGRAVITY_BRAIN_DIR)
    if conv_dir is None:
        return res
    logs_dir = conv_dir / ".system_generated" / "logs"
    full_path = logs_dir / "transcript_full.jsonl"
    compact_path = logs_dir / "transcript.jsonl"
    src_path = full_path if full_path.exists() else (compact_path if compact_path.exists() else None)
    if not src_path:
        return res

    res["source_file"] = str(src_path)
    use_full = src_path == full_path
    records: list[tuple[bool, bool, dict[str, Any]]] = []
    wanted_steps: set[int] = set()

    try:
        with src_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                # Fast pre-filter skips massive TOOL_OUTPUT lines without json.loads overhead
                if ("USER_INPUT" not in line) and ("USER_EXPLICIT" not in line) and ('"MODEL"' not in line):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue

                is_user = obj.get("type") == "USER_INPUT" or obj.get("source") == "USER_EXPLICIT"
                is_reply = (
                    obj.get("source") == "MODEL"
                    and obj.get("type") in ("PLANNER_RESPONSE", "ASSISTANT_MESSAGE", "MODEL_RESPONSE")
                )
                if not (is_user or is_reply):
                    continue
                records.append((is_user, is_reply, obj))
                if (not use_full) and _has_truncated_content(obj):
                    si = obj.get("step_index")
                    if isinstance(si, int) and not isinstance(si, bool):
                        wanted_steps.add(si)
    except OSError:
        return res

    full_map = _read_full_transcript_lines(compact_path, wanted_steps) if (wanted_steps and not use_full) else {}
    turns: list[dict[str, Any]] = []
    cur_turn: dict[str, Any] | None = None

    for is_user, is_reply, obj in records:
        content = str(obj.get("content") or "")
        if (not use_full) and _has_truncated_content(obj):
            si = obj.get("step_index")
            if isinstance(si, int) and not isinstance(si, bool):
                full_obj = full_map.get(si)
                if full_obj and full_obj.get("content"):
                    content = str(full_obj["content"])

        ts_txt = _fmt_transcript_time(str(obj.get("created_at") or ""))

        if is_user:
            cleaned = clean_user_prompt(content)
            if not cleaned:
                continue
            cur_turn = {
                "index": len(turns) + 1,
                "time": ts_txt,
                "user": clean_conversation_markdown(cleaned),
                "replies": [],
            }
            turns.append(cur_turn)
        elif is_reply:
            cleaned = clean_conversation_markdown(content)
            if not cleaned:
                continue
            if cur_turn is None:
                cur_turn = {
                    "index": len(turns) + 1,
                    "time": ts_txt,
                    "user": "",
                    "replies": [],
                }
                turns.append(cur_turn)
            if not cur_turn["replies"] or cur_turn["replies"][-1] != cleaned:
                cur_turn["replies"].append(cleaned)

    res["turns"] = turns
    res["total_turns"] = len(turns)
    return res


def truncate_text(text: str, max_chars: int) -> str:
    text = (text or "").strip()
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    return text[: max(10, max_chars - 6)].rstrip() + "\n...(已截断)"


def _read_full_transcript_lines(
    transcript_path: Path,
    step_indices: set[int],
) -> dict[int, dict[str, Any]]:
    """Fetch multiple step entries from transcript_full.jsonl with fast step_index byte pre-filtering."""
    if not step_indices or transcript_path.name == "transcript_full.jsonl":
        return {}
    full_path = transcript_path.with_name("transcript_full.jsonl")
    if not full_path.exists():
        return {}
    found: dict[int, dict[str, Any]] = {}
    remaining = {si for si in step_indices if isinstance(si, int) and not isinstance(si, bool)}
    if not remaining:
        return {}

    def _build_target_re(rem: set[int]) -> re.Pattern[bytes]:
        alts = b"|".join(str(si).encode("ascii") for si in sorted(rem))
        return re.compile(rb'"step_index"\s*:\s*(?:' + alts + rb')(?=[,\s}])')

    target_re = _build_target_re(remaining)

    def _scan_stream(fh: Any, end_offset: int | None = None) -> None:
        nonlocal target_re
        while remaining:
            if end_offset is not None and fh.tell() >= end_offset:
                break
            raw_line = fh.readline()
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            # Fast O(1) prefix check for standard `{"step_index": N, ...}` records avoids scanning multi-MB payloads
            m_prefix = _FULL_STEP_PREFIX_RE.match(stripped[:128])
            if m_prefix is not None:
                if int(m_prefix.group(1)) not in remaining:
                    continue
            else:
                if b'"step_index"' not in stripped or target_re.search(stripped) is None:
                    continue
            try:
                text = stripped.decode("utf-8-sig", errors="replace")
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            si = obj.get("step_index")
            if isinstance(si, int) and not isinstance(si, bool) and si in remaining:
                found[si] = obj
                remaining.discard(si)
                if remaining:
                    target_re = _build_target_re(remaining)

    try:
        file_size = full_path.stat().st_size
        with full_path.open("rb") as fh:
            if file_size > _FULL_TRANSCRIPT_TAIL_THRESHOLD_BYTES:
                tail_offset = max(0, file_size - _FULL_TRANSCRIPT_TAIL_WINDOW_BYTES)
                fh.seek(tail_offset)
                if tail_offset > 0:
                    # Skip the partial line crossing tail_offset; head pass will cover it cleanly
                    fh.readline()
                aligned_tail_start = fh.tell()
                _scan_stream(fh)
                if remaining and aligned_tail_start > 0:
                    fh.seek(0)
                    _scan_stream(fh, end_offset=aligned_tail_start)
            else:
                _scan_stream(fh)
    except OSError:
        pass
    return found


def _read_full_transcript_line(transcript_path: Path, step_index: int | None) -> dict[str, Any] | None:
    if step_index is None or isinstance(step_index, bool) or not isinstance(step_index, int):
        return None
    return _read_full_transcript_lines(transcript_path, {step_index}).get(step_index)


_ASK_QUESTION_TOOL_NAMES = frozenset({
    "ask_question",
    "askuserquestion",
    "default_api:ask_question",
})
_RECOMMENDED_OPT_PREFIX_RE = re.compile(
    r"^\s*(?:[(（]\s*(?:recommended|推荐|首选)\s*[)）]|[\[【]\s*(?:recommended|推荐|首选)\s*[\]】])",
    re.IGNORECASE,
)
_ANSWER_STEP_MARKER_RE = re.compile(r"(?:^|\n)\s*A\d+\s*:")
_SAFE_TRANSCRIPT_CONV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{3,127}$")


def is_ask_question_tool_name(tool_name: Any) -> bool:
    """Return True if `tool_name` refers to Antigravity's built-in `ask_question` / `AskUserQuestion` tool."""
    raw = str(tool_name or "").strip().lower()
    if not raw:
        return False
    if raw in _ASK_QUESTION_TOOL_NAMES:
        return True
    if raw.endswith(":ask_question") or raw.endswith(".ask_question"):
        return True
    return False


def _decode_maybe_json_value(raw: Any, *, _depth: int = 0) -> Any:
    """Decode JSON-encoded tool arg strings (as logged in Antigravity transcript.jsonl) safely."""
    if _depth >= 3 or not isinstance(raw, str):
        return raw
    s = raw.strip()
    if not s:
        return raw
    if (
        (s.startswith("[") and s.endswith("]"))
        or (s.startswith("{") and s.endswith("}"))
        or (s.startswith('"') and s.endswith('"') and len(s) >= 2)
    ):
        try:
            parsed = json.loads(s)
        except (json.JSONDecodeError, TypeError, ValueError):
            return raw
        if isinstance(parsed, str) and parsed != raw:
            return _decode_maybe_json_value(parsed, _depth=_depth + 1)
        return parsed
    return raw


def _parse_single_question_item(item: Any) -> dict[str, Any] | None:
    obj = _decode_maybe_json_value(item)
    if not isinstance(obj, dict):
        return None
    q_raw = _decode_maybe_json_value(obj.get("question") or obj.get("prompt") or obj.get("text") or "")
    q_text = sanitize_utf8_text(str(q_raw or "")).strip()
    if not q_text:
        return None
    if len(q_text) > 1500:
        q_text = q_text[:1500] + "…"

    h_raw = _decode_maybe_json_value(obj.get("header") or obj.get("title") or "")
    header = sanitize_utf8_text(str(h_raw or "")).strip()[:80]

    raw_multi = obj.get("is_multi_select")
    if raw_multi is None:
        raw_multi = obj.get("multi_select")
    if raw_multi is None:
        raw_multi = obj.get("multiSelect")
    parsed_multi = _parse_optional_bool(_decode_maybe_json_value(raw_multi))
    multi_select = bool(parsed_multi)

    raw_opts = _decode_maybe_json_value(obj.get("options"))
    options: list[str] = []
    seen_opts: set[str] = set()
    recommended_index: int | None = None
    if isinstance(raw_opts, list):
        for raw_opt in raw_opts:
            opt_val = _decode_maybe_json_value(raw_opt)
            opt_str = ""
            if isinstance(opt_val, str):
                opt_str = sanitize_utf8_text(opt_val).strip()
            elif isinstance(opt_val, dict):
                lbl = sanitize_utf8_text(
                    str(
                        _decode_maybe_json_value(
                            opt_val.get("label")
                            or opt_val.get("text")
                            or opt_val.get("title")
                            or opt_val.get("value")
                            or ""
                        )
                    )
                ).strip()
                desc = sanitize_utf8_text(
                    str(_decode_maybe_json_value(opt_val.get("description") or ""))
                ).strip()
                if lbl and desc and desc not in lbl:
                    opt_str = f"{lbl}（{desc}）"
                else:
                    opt_str = lbl or desc
            elif opt_val is not None:
                opt_str = sanitize_utf8_text(str(opt_val)).strip()
            if not opt_str:
                continue
            if len(opt_str) > 160:
                opt_str = opt_str[:159].rstrip() + "…"
            if opt_str in seen_opts:
                continue
            seen_opts.add(opt_str)
            options.append(opt_str)
            if recommended_index is None and _RECOMMENDED_OPT_PREFIX_RE.match(opt_str):
                recommended_index = len(options)
            if len(options) >= 10:
                break

    if multi_select and len(options) < 2:
        multi_select = False

    return {
        "question": q_text,
        "header": header,
        "options": options,
        "multi_select": multi_select,
        "recommended_index": recommended_index,
    }


def parse_ask_question_tool_args(tool_args: Any) -> list[dict[str, Any]]:
    """Parse `ask_question` / `AskUserQuestion` tool arguments into normalized question dicts."""
    decoded = _decode_maybe_json_value(tool_args)
    if not isinstance(decoded, dict):
        if isinstance(decoded, list):
            out = [_parse_single_question_item(x) for x in decoded]
            return [x for x in out if x is not None][:6]
        return []

    raw_questions = _decode_maybe_json_value(decoded.get("questions"))
    out_list: list[dict[str, Any]] = []
    if isinstance(raw_questions, list):
        for item in raw_questions:
            parsed = _parse_single_question_item(item)
            if parsed is not None:
                out_list.append(parsed)
                if len(out_list) >= 6:
                    break
        return out_list

    # Fallback: single flat question object `{question, options, is_multi_select}`
    single = _parse_single_question_item(decoded)
    return [single] if single is not None else []


def compute_waiting_choice_fingerprint(
    choice_kind: str,
    step_index: int,
    question: str,
    options: list[str] | tuple[str, ...],
    multi_select: bool = False,
) -> str:
    """Return a stable 24-hex-char SHA-256 fingerprint for a waiting choice prompt."""
    norm_kind = sanitize_utf8_text(str(choice_kind or "")).strip().lower()
    if isinstance(step_index, bool):
        norm_step = -1
    else:
        try:
            norm_step = int(step_index)
        except (TypeError, ValueError):
            norm_step = -1
    norm_question = re.sub(r"\s+", " ", sanitize_utf8_text(str(question or ""))).strip()
    norm_options: list[str] = []
    if options is not None and not isinstance(options, (str, bytes)):
        for opt in options:
            if opt is None:
                continue
            cleaned_opt = sanitize_utf8_text(str(opt)).strip()
            if cleaned_opt:
                norm_options.append(cleaned_opt)
    payload = {
        "choice_kind": norm_kind,
        "step_index": norm_step,
        "question": norm_question,
        "options": norm_options,
        "multi_select": bool(multi_select),
    }
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def extract_pending_waiting_choice(
    conversation_id: str,
    *,
    transcript_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Inspect the tail of a waiting conversation's transcript for an unanswered choice or plan feedback.

    Returns a structured dict with keys `kind` (`"ask_question"` | `"plan_feedback"` | `"text_options"`),
    `step_index`, `intro_text`, and `questions` (list of normalized question dicts), or `None`.
    """
    path: Path | None = None
    if transcript_path is not None and str(transcript_path).strip():
        cand = Path(transcript_path)
        if cand.is_file():
            path = cand
    else:
        cid = str(conversation_id or "").strip()
        if not cid or not _SAFE_TRANSCRIPT_CONV_ID_RE.fullmatch(cid):
            return None
        conv_dir = safe_brain_conv_dir(cid, ANTIGRAVITY_BRAIN_DIR)
        if conv_dir is None:
            return None
        cand = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
        if cand.is_file():
            path = cand

    if path is None:
        return None

    tail_rev = _read_tail_lines_reversed(path, max_bytes=256 * 1024)
    if not tail_rev:
        return None

    # Parse up to 40 tail lines in reverse until the latest PLANNER_RESPONSE (stopping at USER_INPUT)
    after_steps: list[dict[str, Any]] = []
    latest_planner: dict[str, Any] | None = None
    for raw_line in tail_rev[:40]:
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        otype = str(obj.get("type") or "")
        osrc = str(obj.get("source") or "")
        if otype == "USER_INPUT" or osrc == "USER_EXPLICIT":
            break
        if osrc == "MODEL" and otype in ("PLANNER_RESPONSE", "ASSISTANT_MESSAGE", "MODEL_RESPONSE"):
            latest_planner = obj
            break
        after_steps.append(obj)

    if latest_planner is None:
        return None

    # Resolve full line if `tool_calls` or `content` was truncated in compact transcript.jsonl
    trunc_fields = latest_planner.get("truncated_fields")
    si_raw = latest_planner.get("step_index")
    step_idx = si_raw if (isinstance(si_raw, int) and not isinstance(si_raw, bool)) else -1
    if (
        isinstance(trunc_fields, list)
        and ("tool_calls" in trunc_fields or "content" in trunc_fields)
        and step_idx >= 0
    ):
        full_obj = _read_full_transcript_line(path, step_idx)
        if isinstance(full_obj, dict):
            latest_planner = full_obj

    tool_calls = latest_planner.get("tool_calls")
    intro_raw = str(latest_planner.get("content") or "").strip()
    intro_clean = _clean_wecom_markdown(intro_raw)[:260] if intro_raw else ""

    completed_results_after = [
        s for s in after_steps
        if str(s.get("type") or "") in ("GENERIC", "TOOL_OUTPUT")
        and str(s.get("status") or "").upper() in ("DONE", "ERROR")
    ]
    has_answer_after = any(
        _ANSWER_STEP_MARKER_RE.search(str(s.get("content") or ""))
        for s in completed_results_after
    )

    if isinstance(tool_calls, list) and tool_calls:
        # 1. Unanswered `ask_question` / `AskUserQuestion` tool call
        if (not has_answer_after) and len(completed_results_after) < len(tool_calls):
            for tc in reversed(tool_calls):
                if not isinstance(tc, dict):
                    continue
                if is_ask_question_tool_name(tc.get("name")):
                    questions = parse_ask_question_tool_args(tc.get("args"))
                    if questions:
                        return {
                            "kind": "ask_question",
                            "step_index": step_idx,
                            "intro_text": intro_clean,
                            "questions": questions,
                        }

        # 2. Pending Artifact / Plan Approval (`RequestFeedback: true`)
        for tc in reversed(tool_calls):
            if not isinstance(tc, dict):
                continue
            tc_name = str(tc.get("name") or "").strip().lower()
            if tc_name not in ("write_file", "edit_file", "write_to_file"):
                continue
            tc_args = _decode_maybe_json_value(tc.get("args"))
            if not isinstance(tc_args, dict):
                continue
            meta = _decode_maybe_json_value(tc_args.get("ArtifactMetadata"))
            if not isinstance(meta, dict):
                continue
            req_fb = _parse_optional_bool(_decode_maybe_json_value(meta.get("RequestFeedback")))
            if req_fb is not True:
                continue
            raw_path = str(_decode_maybe_json_value(tc_args.get("Path") or "") or "").strip()
            art_name = Path(raw_path).name if raw_path else "计划文档"
            summary = sanitize_utf8_text(str(_decode_maybe_json_value(meta.get("Summary") or "") or "")).strip()
            q_body = f"计划文档「{art_name}」等待你确认是否执行："
            if summary:
                q_body = f"{q_body}\n{summary[:240]}"
            return {
                "kind": "plan_feedback",
                "step_index": step_idx,
                "intro_text": intro_clean,
                "artifact_name": art_name,
                "questions": [
                    {
                        "question": q_body,
                        "header": "计划确认",
                        "options": [
                            "批准并继续执行 (Proceed)",
                            "暂缓，我来补充修改意见",
                        ],
                        "multi_select": False,
                        "recommended_index": 1,
                    }
                ],
            }

    # 3. Fallback: prose numbered options in latest PLANNER_RESPONSE when waiting for user
    if intro_raw:
        try:
            from plan1_smart_push import _detect_tail_options, _strip_fenced_code_blocks

            stripped = _strip_fenced_code_blocks(intro_raw)
            opts = _detect_tail_options(stripped, is_waiting_state=True)
            if len(opts) >= 2:
                lead_lines = [ln.strip() for ln in intro_clean.splitlines() if ln.strip()]
                q_lead = lead_lines[0][:180] if lead_lines else "请选择接下来的方案："
                return {
                    "kind": "text_options",
                    "step_index": step_idx,
                    "intro_text": intro_clean,
                    "questions": [
                        {
                            "question": q_lead,
                            "header": "选择方案",
                            "options": list(opts[:10]),
                            "multi_select": False,
                            "recommended_index": None,
                        }
                    ],
                }
        except Exception:
            pass

    return None


def parse_transcript(transcript_path: str | Path) -> dict[str, Any]:
    """Extract first/latest user request and latest assistant reply from transcript.jsonl in O(1) memory."""
    result: dict[str, Any] = {
        "first_user_input": "",
        "last_user_input": "",
        "latest_reply": "",
        "model": "",
        "updated_at": "",
        "step_count": 0,
    }
    path = Path(transcript_path) if transcript_path else None
    if not path or not path.exists():
        return result

    first_user_obj: dict[str, Any] | None = None
    last_user_obj: dict[str, Any] | None = None
    turn_reply_objs: list[dict[str, Any]] = []
    last_model = ""
    reply_model = ""
    step_count = 0
    updated_at = ""
    last_skipped_created_edges: tuple[str, str] | None = None

    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                # Lightweight string pre-filter avoids expensive json.loads() on massive TOOL_OUTPUT lines
                if (
                    "USER_INPUT" not in line
                    and "USER_EXPLICIT" not in line
                    and not (
                        '"MODEL"' in line
                        and (
                            "PLANNER_RESPONSE" in line
                            or "ASSISTANT_MESSAGE" in line
                            or "MODEL_RESPONSE" in line
                        )
                    )
                ):
                    if line.startswith("{") and line.endswith("}"):
                        step_count += 1
                        head_seg = line[:512]
                        tail_seg = line[-512:] if len(line) > 512 else ""
                        if '"created_at"' in head_seg or (tail_seg and '"created_at"' in tail_seg):
                            last_skipped_created_edges = (head_seg, tail_seg)
                        if not reply_model:
                            if '"model"' in head_seg:
                                mm = _QUICK_MODEL_RE.search(head_seg)
                                if mm and mm.group(1):
                                    last_model = mm.group(1)
                            elif tail_seg and '"model"' in tail_seg:
                                mm = _QUICK_MODEL_RE.search(tail_seg)
                                if mm and mm.group(1):
                                    last_model = mm.group(1)
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue

                step_count += 1
                if obj.get("created_at"):
                    updated_at = str(obj["created_at"])
                    last_skipped_created_edges = None
                if obj.get("model"):
                    last_model = str(obj["model"])

                is_user = obj.get("type") == "USER_INPUT" or obj.get("source") == "USER_EXPLICIT"
                if is_user:
                    raw_c = str(obj.get("content") or "")
                    if clean_user_prompt(raw_c) or _has_truncated_content(obj):
                        if first_user_obj is None:
                            first_user_obj = obj
                        last_user_obj = obj
                        # Reset reply tracking after each new user input so a failed turn
                        # never splices the previous turn's answer onto the new error!
                        turn_reply_objs = []
                        reply_model = ""
                    continue

                has_reply_body = bool(str(obj.get("content") or "").strip()) or _has_truncated_content(obj)
                is_reply = (
                    obj.get("source") == "MODEL"
                    and obj.get("type") in ("PLANNER_RESPONSE", "ASSISTANT_MESSAGE", "MODEL_RESPONSE")
                    and has_reply_body
                )
                if is_reply:
                    turn_reply_objs.append(obj)
                    if len(turn_reply_objs) > 6:
                        turn_reply_objs = turn_reply_objs[-6:]
                    if obj.get("model"):
                        reply_model = str(obj["model"])
    except OSError:
        return result

    if last_skipped_created_edges is not None:
        for seg in last_skipped_created_edges:
            if not seg:
                continue
            cm = _QUICK_CREATED_AT_RE.search(seg)
            if cm and cm.group(1):
                updated_at = cm.group(1)
                break

    result["step_count"] = step_count
    result["updated_at"] = updated_at
    result["model"] = reply_model or last_model

    # Resolve any truncated entries in a single pass through transcript_full.jsonl
    wanted_steps: set[int] = set()
    for candidate in (first_user_obj, last_user_obj, *turn_reply_objs):
        if candidate and _has_truncated_content(candidate):
            si = candidate.get("step_index")
            if isinstance(si, int) and not isinstance(si, bool):
                wanted_steps.add(si)
    full_map = _read_full_transcript_lines(path, wanted_steps) if wanted_steps else {}

    def _resolve_content(obj: dict[str, Any] | None) -> str:
        if not obj:
            return ""
        content = str(obj.get("content") or "")
        si = obj.get("step_index")
        if _has_truncated_content(obj) and isinstance(si, int) and not isinstance(si, bool):
            full_obj = full_map.get(si)
            if full_obj and full_obj.get("content"):
                content = str(full_obj["content"])
        return content

    if first_user_obj is not None:
        result["first_user_input"] = clean_user_prompt(_resolve_content(first_user_obj))
    if last_user_obj is not None:
        result["last_user_input"] = clean_user_prompt(_resolve_content(last_user_obj))
    for cand_reply in reversed(turn_reply_objs):
        resolved_txt = _resolve_content(cand_reply).strip()
        if resolved_txt:
            result["latest_reply"] = resolved_txt
            if cand_reply.get("model"):
                result["model"] = str(cand_reply["model"])
            break

    return result


def _ls_rpc_post(
    method: str,
    payload: dict[str, Any],
    *,
    timeout: float,
    max_bytes: int = MAX_LS_RPC_RESPONSE_BYTES,
) -> tuple[dict[str, Any] | None, str | None]:
    """Send a Connect-RPC POST strictly to the validated loopback Language Server (no proxy, no redirects)."""
    ls_addr, csrf = load_ls_session()
    if not (ls_addr and csrf):
        return None, "missing_session"
    validated = validate_loopback_host_port(ls_addr)
    if validated is None:
        return None, "invalid_ls_address"
    url_host, port = validated
    url = f"http://{url_host}:{port}/product.v1.ConversationService/{method}"
    req = urllib.request.Request(
        url,
        data=sanitize_utf8_text(json.dumps(payload, ensure_ascii=False)).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
    )
    with urlopen_loopback(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("LS RPC response exceeded size limit")
        data = json.loads(raw.decode("utf-8", errors="replace"))
        return (data if isinstance(data, dict) else {}), None


def fetch_conversation_meta(conversation_id: str) -> dict[str, str]:
    """Optional fast lookup of title/summary/projectId from local Antigravity ConversationService."""
    cid = (conversation_id or "").strip()
    if not cid:
        return {}
    try:
        data, err = _ls_rpc_post("GetConversation", {"conversationId": cid}, timeout=0.9)
        if err or not data:
            return {}
        conv = data.get("conversation") or data
        annotations = conv.get("annotations") or {}
        metadata = conv.get("metadata") or {}
        state = conv.get("state") or {}
        return {
            "title": str(annotations.get("title") or "").strip(),
            "summary": str(state.get("summary") or "").strip(),
            "run_state": str(state.get("runState") or "").strip(),
            "project_id": str(metadata.get("projectId") or "").strip(),
            "parent_conversation_id": str(metadata.get("parentConversationId") or "").strip(),
            "root_conversation_id": str(metadata.get("rootConversationId") or "").strip(),
        }
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return {}
    except Exception:
        return {}


def has_running_child_conversations(conversation_id: str) -> bool:
    """Return True if any direct child subagent of conversation_id is actively running in Desktop LS."""
    cid = (conversation_id or "").strip()
    if not cid:
        return False
    try:
        data, err = _ls_rpc_post(
            "ListConversations",
            {"parentConversationId": cid, "pageSize": 50},
            timeout=0.9,
        )
        if err or not data:
            return False
        convs = data.get("conversations") or []
        if not isinstance(convs, list):
            return False
        for c in convs:
            if not isinstance(c, dict):
                continue
            st = c.get("state") or {}
            rs = str(st.get("runState") or "").strip()
            if rs in ("RUN_STATE_RUNNING", "RUN_STATE_WAITING_FOR_USER"):
                return True
        return False
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return False
    except Exception:
        return False


def check_conversation_exists(conversation_id: str) -> str:
    """Check whether a conversation still exists in Desktop ConversationService.

    Returns 'exists', 'not_found' (explicit Connect-RPC not_found on live LS), or 'unknown' (LS offline/other service).
    """
    cid = (conversation_id or "").strip()
    if not cid:
        return "unknown"
    try:
        data, err = _ls_rpc_post("GetConversation", {"conversationId": cid}, timeout=0.9)
        if err or not data:
            return "unknown"
        conv = data.get("conversation") or data
        if isinstance(conv, dict) and (conv.get("id") or conv.get("state") or conv.get("metadata")):
            return "exists"
        return "unknown"
    except urllib.error.HTTPError as exc:
        try:
            ctype = str(exc.headers.get("Content-Type") or "").lower() if exc.headers else ""
            raw_err = exc.read(8192).decode("utf-8", errors="replace")
        except Exception:
            ctype = ""
            raw_err = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass

        # Require a valid Connect-RPC JSON error so an unrelated HTTP server's HTML 404 on an old port
        # can NEVER falsely mark a live conversation as deleted!
        err_obj: dict[str, Any] | None = None
        if raw_err.strip().startswith("{"):
            try:
                parsed_err = json.loads(raw_err)
                if isinstance(parsed_err, dict):
                    err_obj = parsed_err
            except json.JSONDecodeError:
                err_obj = None
        if err_obj is not None:
            rpc_code = str(err_obj.get("code") or "").strip().lower()
            rpc_msg = str(err_obj.get("message") or "").strip().lower()
            if rpc_code == "not_found" or (exc.code in (400, 404, 410) and ("not_found" in rpc_msg or "not found" in rpc_msg)):
                return "not_found"
            if exc.code in (404, 410) and "application/json" in ctype and ("code" in err_obj or "message" in err_obj):
                return "not_found"
        return "unknown"
    except Exception:
        return "unknown"


def list_live_conversations_checked(page_size: int = 80) -> tuple[bool, list[dict[str, Any]]]:
    """Query Antigravity ConversationService/ListConversations returning (ok, conversations) to distinguish LS outage from empty."""
    try:
        data, err = _ls_rpc_post(
            "ListConversations",
            {"pageSize": min(100, max(10, page_size)), "includeArchived": False},
            timeout=2.0,
        )
        if err or data is None:
            return False, []
        convs = data.get("conversations") or []
        return True, (convs if isinstance(convs, list) else [])
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return False, []
    except Exception:
        return False, []


def list_live_conversations(page_size: int = 80) -> list[dict[str, Any]]:
    """Query Antigravity ConversationService/ListConversations for live cross-project conversations."""
    _ok, convs = list_live_conversations_checked(page_size=page_size)
    return convs


def create_desktop_conversation(
    prompt: str,
    project_id: str = "",
    title: str = "",
    model: str = "",
    request_tag: str = "",
) -> tuple[bool, dict[str, Any] | str]:
    """Create a real Antigravity Desktop App conversation via ConversationService/CreateConversation."""
    tags = ["im-remote"]
    clean_tag = str(request_tag or "").strip()
    if clean_tag and clean_tag not in tags:
        tags.append(clean_tag)
    payload: dict[str, Any] = {
        "prompt": [{"text": prompt}],
        "tags": tags,
    }
    if project_id and project_id != "outside-of-project":
        payload["projectId"] = project_id
    if title:
        payload["title"] = title[:60]
    if model:
        payload["model"] = model

    try:
        data, err = _ls_rpc_post("CreateConversation", payload, timeout=8.0)
        if err == "missing_session":
            return False, DesktopCallError("未连接到 Antigravity 桌面服务", kind="unreachable")
        if err == "invalid_ls_address":
            return False, DesktopCallError("Antigravity 桌面服务地址校验未通过（仅允许本机回环地址）", kind="rejected")
        conv = (data or {}).get("conversation") or data
        if isinstance(conv, dict) and conv.get("id"):
            return True, conv
        return False, DesktopCallError(f"创建对话返回异常：{str(data)[:160]}", kind="uncertain")
    except urllib.error.HTTPError as exc:
        body_snip = ""
        try:
            body_snip = exc.read(4096).decode("utf-8", errors="replace")[:160]
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        kind = "rejected" if exc.code in (400, 401, 403, 404, 405, 422, 501) else "uncertain"
        detail = f"创建桌面端对话被拒绝 (HTTP {exc.code})" + (f"：{body_snip}" if body_snip else "")
        return False, DesktopCallError(detail, kind=kind)
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(
            reason,
            (
                TimeoutError,
                socket.timeout,
                ConnectionResetError,
                ConnectionAbortedError,
                BrokenPipeError,
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
            ),
        ) or getattr(reason, "winerror", None) in (10053, 10054):
            return False, DesktopCallError(f"创建桌面端对话连接中断或响应超时：{reason}", kind="uncertain")
        if isinstance(reason, (ConnectionRefusedError, socket.gaierror, FileNotFoundError)) or getattr(
            reason, "winerror", None
        ) in (
            10061,
            10065,
            10051,
        ):
            return False, DesktopCallError(f"无法连接到 Antigravity 桌面服务：{reason}", kind="unreachable")
        low = str(reason or exc).lower()
        if any(k in low for k in ("timed out", "timeout", "reset", "aborted", "remote end closed", "broken pipe")):
            return False, DesktopCallError(f"创建桌面端对话连接中断或超时：{reason}", kind="uncertain")
        if "refused" in low or "actively refused" in low:
            return False, DesktopCallError(f"无法连接到 Antigravity 桌面服务：{reason}", kind="unreachable")
        return False, DesktopCallError(f"创建桌面端对话网络异常：{reason}", kind="uncertain")
    except (
        TimeoutError,
        socket.timeout,
        ConnectionResetError,
        ConnectionAbortedError,
        BrokenPipeError,
        http.client.RemoteDisconnected,
        http.client.BadStatusLine,
        http.client.IncompleteRead,
        json.JSONDecodeError,
    ) as exc:
        return False, DesktopCallError(f"创建桌面端对话超时或连接中断：{exc}", kind="uncertain")
    except (UnicodeError, TypeError) as exc:
        return False, DesktopCallError(f"创建桌面端对话请求参数序列化失败：{exc}", kind="rejected")
    except Exception as exc:
        return False, DesktopCallError(f"创建桌面端对话失败：{exc}", kind="uncertain")


def format_file_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _make_file_entry(p: Path, source: str) -> dict[str, Any] | None:
    try:
        resolved = safe_resolve_path(p)
        if resolved is None or not resolved.is_file():
            return None
        st = resolved.stat()
        return {
            "name": resolved.name,
            "path": str(resolved),
            "size": st.st_size,
            "size_text": format_file_size(st.st_size),
            "source": source,
            "mtime": st.st_mtime,
        }
    except OSError:
        return None


def _clean_candidate_path(raw: str) -> str:
    s = urllib.parse.unquote(raw.strip().strip("\"'`"))
    # Strip trailing punctuation or #L12-L34 line anchors
    s = re.sub(r"#L\d+(?:-L\d+)?$", "", s)
    s = s.rstrip(".,;:!?)]}）】，。；：'\"`")
    s = s.replace("\\\\", "\\")
    return s


def _read_tail_lines_reversed(path: Path, max_bytes: int = 8 * 1024 * 1024) -> list[str]:
    """Read up to max_bytes from the end of a file and return lines in reverse order without loading huge files."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                # Discard partial leading line after seeking
                fh.readline()
            chunk = fh.read()
        lines = chunk.decode("utf-8", errors="replace").splitlines()
        lines.reverse()
        return lines
    except OSError:
        return []
def _collect_paths_from_obj(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and k.lower() in ("path", "targetfile", "absolutepath", "filepath", "scriptpath", "file"):
                out.append(v)
            else:
                _collect_paths_from_obj(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_paths_from_obj(item, out)


def build_allowed_file_roots(
    conv_id: str = "",
    workspace_path: str = "",
    extra_dirs: list[str] | None = None,
) -> list[Path]:
    """Return resolved roots strictly scoped to the current project workspace & this conversation's artifacts."""
    roots: list[Path] = []
    seen: set[str] = set()

    def _push(raw: str | Path) -> None:
        if not raw:
            return
        p = safe_resolve_path(raw)
        if p is None or not p.is_dir():
            return
        key = os.path.normcase(os.path.normpath(str(p)))
        if key not in seen:
            seen.add(key)
            roots.append(p)

    if workspace_path:
        _push(workspace_path)
    for ed in extra_dirs or []:
        _push(ed)
    if conv_id:
        conv_dir = safe_brain_conv_dir(conv_id, ANTIGRAVITY_BRAIN_DIR)
        if conv_dir is not None:
            _push(conv_dir)
    return roots


def is_path_allowed_for_conversation(
    path: Path | str,
    conv_id: str = "",
    workspace_path: str = "",
    extra_dirs: list[str] | None = None,
    allow_outside_workspace: bool = False,
) -> tuple[bool, str]:
    """Verify a resolved real path against sensitive-file policy and current project/artifact boundaries.

    Returns (allowed, scope_or_reason):
      - (True, 'inside'): safely within current project workspace or this conversation's artifacts dir
      - (True, 'outside_allowed'): outside current project, permitted only because allow_outside_workspace=True
      - (False, 'sensitive:<detail>'): blocked by sensitive file policy (always blocked)
      - (False, 'outside_workspace'): blocked because path is outside current project and conversation artifacts
    """
    block_reason = is_sensitive_file(path)
    if block_reason:
        return False, f"sensitive:{block_reason}"

    resolved = safe_resolve_path(path)
    if resolved is None:
        return False, "invalid_path"

    allowed_roots = build_allowed_file_roots(
        conv_id=conv_id,
        workspace_path=workspace_path,
        extra_dirs=extra_dirs,
    )
    if any(_is_within_root(resolved, r) for r in allowed_roots):
        return True, "inside"
    if allow_outside_workspace:
        return True, "outside_allowed"
    return False, "outside_workspace"


def extract_conversation_files(
    conv_id: str,
    workspace_path: str = "",
    limit: int = 30,
    extra_dirs: list[str] | None = None,
    allow_outside_workspace: bool = False,
) -> list[dict[str, Any]]:
    """Collect real existing files from a conversation's artifacts dir and transcript references."""
    cid = (conv_id or "").strip()
    seen: set[str] = set()
    results: list[dict[str, Any]] = []

    def _add(p: Path, source: str) -> None:
        try:
            if has_unsafe_windows_path_syntax(p) is not None:
                return
            if not p.is_file():
                return
            if p.suffix.lower() in _INTERNAL_FILE_EXTS:
                return
            allowed, scope = is_path_allowed_for_conversation(
                p,
                conv_id=cid,
                workspace_path=workspace_path,
                extra_dirs=extra_dirs,
                allow_outside_workspace=allow_outside_workspace,
            )
            if not allowed:
                return
            low_str = str(p).lower()
            if "\\.system_generated\\" in low_str or "/.system_generated/" in low_str:
                return
            res_p = safe_resolve_path(p)
            if res_p is None:
                return
            key = os.path.normcase(os.path.normpath(str(res_p)))
            if key in seen:
                return
            entry = _make_file_entry(res_p, source)
            if entry:
                entry["outside_workspace"] = scope == "outside_allowed"
                seen.add(key)
                results.append(entry)
        except OSError:
            pass

    # 1. Artifacts inside ~/.gemini/antigravity/brain/<conv_id>
    if cid:
        brain_dir = safe_brain_conv_dir(cid, ANTIGRAVITY_BRAIN_DIR)
        if brain_dir is not None and brain_dir.is_dir():
            art_files: list[Path] = []
            for root, dirs, files in os.walk(brain_dir):
                dirs[:] = [d for d in dirs if d not in _SKIP_SCAN_DIRS and not d.startswith(".")]
                rel_depth = len(Path(root).relative_to(brain_dir).parts)
                if rel_depth >= 2:
                    dirs[:] = []
                for fn in files:
                    if not fn.startswith("."):
                        art_files.append(Path(root) / fn)
            def _safe_mtime(p_item: Path) -> float:
                try:
                    return p_item.stat().st_mtime
                except OSError:
                    return 0.0

            art_files.sort(key=_safe_mtime, reverse=True)
            for af in art_files:
                _add(af, "对话产物")

        # 2. Referenced file paths from transcript_full.jsonl / transcript.jsonl (most recent first!)
        if brain_dir is not None:
            logs_dir = brain_dir / ".system_generated" / "logs"
            src = logs_dir / "transcript_full.jsonl"
            if not src.exists():
                src = logs_dir / "transcript.jsonl"
            if src.exists():
                lines_rev = _read_tail_lines_reversed(src)
                for raw_line in lines_rev:
                    if len(results) >= limit:
                        break
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue

                    candidates: list[str] = []
                    if obj.get("tool_calls"):
                        _collect_paths_from_obj(obj.get("tool_calls"), candidates)
                    content = str(obj.get("content") or "")
                    if content:
                        for m in _FILE_URI_EXTRACT_RE.finditer(content):
                            candidates.append(m.group(1))
                        for m in _QUOTED_WIN_PATH_RE.finditer(content):
                            candidates.append(m.group(1))
                        for m in _SPACED_WIN_FILE_RE.finditer(content):
                            candidates.append(m.group(1))
                        for m in _WIN_ABS_PATH_RE.finditer(content):
                            candidates.append(m.group(1))

                    for raw_p in candidates:
                        cleaned = _clean_candidate_path(raw_p)
                        if not cleaned or len(cleaned) < 4 or has_unsafe_windows_path_syntax(cleaned) is not None:
                            continue
                        p = Path(cleaned)
                        if not p.is_absolute() and workspace_path:
                            p = Path(workspace_path) / cleaned
                        _add(p, "对话提及")
                        if len(results) >= limit:
                            break

    return results[:limit]


def search_project_files(
    query: str,
    conv_id: str = "",
    workspace_path: str = "",
    extra_dirs: list[str] | None = None,
    limit: int = 12,
    allow_outside_workspace: bool = False,
) -> list[dict[str, Any]]:
    """Resolve a user-specified file strictly within current project & conversation artifacts unless allowed."""
    q = _clean_candidate_path(query)
    if not q:
        return []

    search_roots = build_allowed_file_roots(
        conv_id="",
        workspace_path=workspace_path,
        extra_dirs=extra_dirs,
    )
    allowed_roots = build_allowed_file_roots(
        conv_id=conv_id,
        workspace_path=workspace_path,
        extra_dirs=extra_dirs,
    )
    conv_files = (
        extract_conversation_files(
            conv_id,
            workspace_path=workspace_path,
            limit=60,
            extra_dirs=extra_dirs,
            allow_outside_workspace=allow_outside_workspace,
        )
        if conv_id
        else []
    )

    # 1. Direct existing absolute path (reject unsafe UNC/extended/ADS syntax BEFORE any FS syscall!)
    if has_unsafe_windows_path_syntax(q) is not None:
        return []
    p_direct = Path(q)
    if p_direct.is_absolute() and p_direct.is_file():
        allowed, scope = is_path_allowed_for_conversation(
            p_direct,
            conv_id=conv_id,
            workspace_path=workspace_path,
            extra_dirs=extra_dirs,
            allow_outside_workspace=allow_outside_workspace,
        )
        if allowed:
            e = _make_file_entry(p_direct, "指定路径")
            if e:
                e["outside_workspace"] = scope == "outside_allowed"
                return [e]
        return []

    # 2. Direct relative path inside workspace_path or extra_dirs (with symlink/traversal protection)
    for root in search_roots:
        rel_p = root / q
        if rel_p.is_file():
            allowed, scope = is_path_allowed_for_conversation(
                rel_p,
                conv_id=conv_id,
                workspace_path=workspace_path,
                extra_dirs=extra_dirs,
                allow_outside_workspace=False,
            )
            if allowed and _is_within_root(rel_p, root):
                e = _make_file_entry(rel_p, "项目文件")
                if e:
                    e["outside_workspace"] = False
                    return [e]

    q_low = q.lower()

    scored: list[tuple[int, float, dict[str, Any]]] = []
    seen: set[str] = set()

    def _score_and_add(entry: dict[str, Any], in_conv: bool) -> None:
        key = os.path.normcase(os.path.normpath(entry["path"]))
        if key in seen:
            return
        name_low = entry["name"].lower()
        stem_low = Path(entry["name"]).stem.lower()
        path_low = entry["path"].lower()
        tier = 0
        if name_low == q_low:
            tier = 200
        elif stem_low == q_low:
            tier = 90
        elif q_low in name_low:
            tier = 70
        elif q_low in path_low:
            tier = 40
        else:
            return
        if in_conv:
            tier += 15
        seen.add(key)
        scored.append((tier, float(entry.get("mtime") or 0), entry))

    for cf in conv_files:
        _score_and_add(cf, in_conv=True)

    # Scan ONLY current project roots (+ this conversation's artifact root).
    # Never expand scan to external parent dirs of transcript-mentioned files unless allow_outside_workspace=True!
    walk_roots: list[Path] = list(allowed_roots)
    if allow_outside_workspace:
        for cf in conv_files[:6]:
            raw_cf_path = str(cf.get("path") or "")
            if has_unsafe_windows_path_syntax(raw_cf_path) is not None:
                continue
            par_res = safe_resolve_path(Path(raw_cf_path).parent)
            if par_res is None:
                continue
            try:
                if par_res.is_dir() and par_res not in walk_roots and ".system_generated" not in str(par_res).lower():
                    walk_roots.append(par_res)
            except OSError:
                pass

    scanned = 0
    for root in walk_roots:
        if scanned >= 4000:
            break
        try:
            for cur_root, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs if d not in _SKIP_SCAN_DIRS and not d.startswith(".")]
                try:
                    depth = len(Path(cur_root).relative_to(root).parts)
                except ValueError:
                    depth = 0
                if depth >= 4:
                    dirs[:] = []
                for fn in files:
                    scanned += 1
                    if scanned > 4000:
                        break
                    fn_low = fn.lower()
                    if q_low in fn_low or q_low in os.path.join(cur_root, fn).lower():
                        fp = Path(cur_root) / fn
                        if fp.suffix.lower() in _INTERNAL_FILE_EXTS:
                            continue
                        allowed, scope = is_path_allowed_for_conversation(
                            fp,
                            conv_id=conv_id,
                            workspace_path=workspace_path,
                            extra_dirs=extra_dirs,
                            allow_outside_workspace=allow_outside_workspace,
                        )
                        if not allowed:
                            continue
                        e = _make_file_entry(fp, "项目文件")
                        if e:
                            e["outside_workspace"] = scope == "outside_allowed"
                            _score_and_add(e, in_conv=False)
                if scanned > 4000:
                    break
        except OSError:
            continue

    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    # If we have exact filename matches (tier >= 200), prefer returning all exact matches so caller can disambiguate
    exact = [x[2] for x in scored if x[0] >= 200]
    if exact:
        return exact[:limit]
    return [x[2] for x in scored[:limit]]


def _normalize_project_subdir(raw_subdir: str) -> tuple[bool, str]:
    """Validate and normalize a relative POSIX subdirectory under a project root."""
    s = str(raw_subdir or "").strip()
    if not s:
        return True, ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        return False, ""
    if has_unsafe_windows_path_syntax(s) is not None:
        return False, ""
    if s.startswith(("/", "\\")):
        return False, ""
    parts = [p for p in re.split(r"[\\/]+", s) if p]
    clean_parts: list[str] = []
    for part in parts:
        if part in (".", "..") or ":" in part or part.startswith("."):
            return False, ""
        if part in _SKIP_SCAN_DIRS:
            return False, ""
        clean_parts.append(part)
    return True, "/".join(clean_parts)


def list_project_files(
    workspace_path: str = "",
    *,
    conv_id: str = "",
    extra_dirs: list[str] | None = None,
    subdir: str = "",
    limit: int = 120,
) -> dict[str, Any]:
    """List direct subdirectories and safe files under a project's workspace directory.

    Enforces root containment (no ``..`` or symlink escape), hides internal/dot/skipped
    directories, and filters every file through sensitive-file & conversation allowlist checks.
    """
    cand_roots: list[str] = []
    if (workspace_path or "").strip():
        cand_roots.append((workspace_path or "").strip())
    for d in extra_dirs or []:
        ds = str(d or "").strip()
        if ds and ds not in cand_roots:
            cand_roots.append(ds)

    root: Path | None = None
    for raw_r in cand_roots:
        if has_unsafe_windows_path_syntax(raw_r) is not None:
            continue
        rp = safe_resolve_path(raw_r)
        if rp is not None:
            try:
                if rp.is_dir():
                    root = rp
                    break
            except OSError:
                continue

    if root is None:
        return {
            "ok": False,
            "error": "未找到可用的项目目录",
            "root": "",
            "root_name": "",
            "subdir": "",
            "parent_subdir": "",
            "entries": [],
            "total_entries": 0,
            "dir_count": 0,
            "file_count": 0,
        }

    ok_sub, norm_sub = _normalize_project_subdir(subdir)
    if not ok_sub:
        return {
            "ok": False,
            "error": "目录路径无效或超出项目范围",
            "root": str(root),
            "root_name": root.name,
            "subdir": "",
            "parent_subdir": "",
            "entries": [],
            "total_entries": 0,
            "dir_count": 0,
            "file_count": 0,
        }

    target_dir = safe_resolve_path(root / norm_sub) if norm_sub else root
    if target_dir is None or not _is_within_root(target_dir, root):
        return {
            "ok": False,
            "error": "目标目录超出项目范围",
            "root": str(root),
            "root_name": root.name,
            "subdir": "",
            "parent_subdir": "",
            "entries": [],
            "total_entries": 0,
            "dir_count": 0,
            "file_count": 0,
        }
    try:
        if not target_dir.is_dir():
            return {
                "ok": False,
                "error": "目标目录不存在",
                "root": str(root),
                "root_name": root.name,
                "subdir": "",
                "parent_subdir": "",
                "entries": [],
                "total_entries": 0,
                "dir_count": 0,
                "file_count": 0,
            }
    except OSError:
        return {
            "ok": False,
            "error": "无法读取项目目录",
            "root": str(root),
            "root_name": root.name,
            "subdir": "",
            "parent_subdir": "",
            "entries": [],
            "total_entries": 0,
            "dir_count": 0,
            "file_count": 0,
        }

    cap = max(1, min(int(limit or 120), 400))
    dir_entries: list[dict[str, Any]] = []
    file_entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        with os.scandir(target_dir) as it:
            for dent in it:
                name = dent.name
                if not name or name.startswith("."):
                    continue
                if has_unsafe_windows_path_syntax(name) is not None:
                    continue
                child_path = Path(dent.path)
                res_child = safe_resolve_path(child_path)
                if res_child is None or not _is_within_root(res_child, root):
                    continue
                key = os.path.normcase(os.path.normpath(str(res_child)))
                if key in seen:
                    continue
                try:
                    is_dir = res_child.is_dir()
                    is_file = (not is_dir) and res_child.is_file()
                except OSError:
                    continue
                rel_posix = f"{norm_sub}/{name}" if norm_sub else name
                if is_dir:
                    if name in _SKIP_SCAN_DIRS:
                        continue
                    seen.add(key)
                    dir_entries.append(
                        {
                            "kind": "dir",
                            "name": name,
                            "rel_path": rel_posix,
                            "path": str(res_child),
                            "source": "项目目录",
                        }
                    )
                elif is_file:
                    if res_child.suffix.lower() in _INTERNAL_FILE_EXTS:
                        continue
                    if is_sensitive_file(res_child) is not None:
                        continue
                    allowed, _scope = is_path_allowed_for_conversation(
                        res_child,
                        conv_id=conv_id,
                        workspace_path=str(root),
                        extra_dirs=extra_dirs,
                        allow_outside_workspace=False,
                    )
                    if not allowed:
                        continue
                    f_entry = _make_file_entry(res_child, "项目文件")
                    if not f_entry:
                        continue
                    f_entry["kind"] = "file"
                    f_entry["rel_path"] = rel_posix
                    f_entry["outside_workspace"] = False
                    seen.add(key)
                    file_entries.append(f_entry)
    except OSError:
        return {
            "ok": False,
            "error": "读取项目目录失败",
            "root": str(root),
            "root_name": root.name,
            "subdir": norm_sub,
            "parent_subdir": posixpath.dirname(norm_sub) if norm_sub else "",
            "entries": [],
            "total_entries": 0,
            "dir_count": 0,
            "file_count": 0,
        }

    dir_entries.sort(key=lambda d: str(d.get("name") or "").lower())
    file_entries.sort(key=lambda f: float(f.get("mtime") or 0.0), reverse=True)
    combined = [*dir_entries, *file_entries]
    parent_sub = posixpath.dirname(norm_sub) if norm_sub else ""
    return {
        "ok": True,
        "root": str(root),
        "root_name": root.name,
        "subdir": norm_sub,
        "parent_subdir": parent_sub,
        "entries": combined[:cap],
        "total_entries": len(combined),
        "dir_count": len(dir_entries),
        "file_count": len(file_entries),
    }


def find_latest_transcript() -> tuple[str, Path] | None:
    """Find the most recently modified Antigravity conversation transcript on this machine."""
    if not ANTIGRAVITY_BRAIN_DIR.exists():
        return None
    candidates: list[tuple[float, str, Path]] = []
    try:
        for conv_dir in ANTIGRAVITY_BRAIN_DIR.iterdir():
            if not conv_dir.is_dir():
                continue
            tpath = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
            if tpath.exists():
                try:
                    mtime = tpath.stat().st_mtime
                    candidates.append((mtime, conv_dir.name, tpath))
                except OSError:
                    pass
    except OSError:
        return None
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    _, conv_id, path = candidates[0]
    return conv_id, path


def _is_config_runner_dir(path_str: str) -> bool:
    """Return True if path_str points to ~/.gemini/config (default hook runner CWD, not a real project)."""
    raw = str(path_str or "").strip()
    if not raw or has_unsafe_windows_path_syntax(raw) is not None:
        return False
    ws_res = safe_resolve_path(raw)
    cfg_res = safe_resolve_path(GEMINI_CONFIG_DIR)
    if ws_res is not None and cfg_res is not None:
        return ws_res == cfg_res
    return os.path.normcase(os.path.normpath(raw)) == os.path.normcase(os.path.normpath(str(GEMINI_CONFIG_DIR)))


def _is_in_brain_dir(path_str: str) -> bool:
    """Return True if path_str lies inside ~/.gemini/antigravity/brain."""
    raw = str(path_str or "").strip()
    if not raw or has_unsafe_windows_path_syntax(raw) is not None:
        return False
    ws_res = safe_resolve_path(raw)
    brain_res = safe_resolve_path(ANTIGRAVITY_BRAIN_DIR)
    if ws_res is None or brain_res is None:
        return False
    return ws_res == brain_res or brain_res in ws_res.parents


def match_project_for_paths(
    paths: list[str],
    projects: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, str]:
    """Match candidate workspace paths against Antigravity projects (exact/longest folder match wins).

    Returns (project_id, project_name, matched_path).
    """
    clean_paths = [str(p).strip() for p in (paths or []) if str(p or "").strip() and not _is_config_runner_dir(str(p))]
    if not clean_paths:
        return "", "", ""
    proj_map = projects if projects is not None else load_antigravity_projects()
    if not proj_map:
        return "", "", ""

    best_pid = ""
    best_name = ""
    best_path = ""
    best_score = -1

    for cand in clean_paths:
        norm_cand = os.path.normcase(os.path.normpath(cand))
        for pid, pinfo in proj_map.items():
            pname = str(pinfo.get("name") or "").strip()
            primary = str(pinfo.get("primary_path") or "").strip()
            norm_primary = os.path.normcase(os.path.normpath(primary)) if primary else ""
            folders = list(pinfo.get("folders") or [])
            if primary and primary not in folders:
                folders.insert(0, primary)
            for folder in folders:
                nf = os.path.normcase(os.path.normpath(folder))
                prefix = nf if nf.endswith(os.sep) else (nf + os.sep)
                score = -1
                if norm_cand == nf:
                    score = (10000 + len(nf)) if nf == norm_primary else (5000 + len(nf))
                elif norm_cand.startswith(prefix):
                    score = len(nf)
                if score > best_score:
                    best_score = score
                    best_pid = pid
                    best_name = pname or Path(cand).name
                    best_path = primary or cand

    return best_pid, best_name, best_path


def _resolve_event_project_name(event: dict[str, Any]) -> str:
    """Resolve a non-empty project display name for an event, falling back to project_id/registry/path."""
    ws_name = str(event.get("workspace_name") or event.get("project_name") or "").strip()
    if ws_name:
        return ws_name

    projects = load_antigravity_projects()
    pid = str(event.get("project_id") or "").strip()
    if pid == "outside-of-project":
        return UNASSIGNED_PROJECT_NAME
    if pid and pid in projects:
        pname = str(projects[pid].get("name") or "").strip()
        if pname:
            return pname

    conv_id = str(event.get("conversation_id") or "").strip()
    reg_meta = get_conversation_meta(conv_id) if conv_id else None
    if reg_meta:
        reg_pid = str(reg_meta.get("project_id") or "").strip()
        if reg_pid == "outside-of-project":
            return UNASSIGNED_PROJECT_NAME
        if reg_pid and reg_pid in projects:
            pname = str(projects[reg_pid].get("name") or "").strip()
            if pname:
                return pname
        reg_name = str(reg_meta.get("project_name") or "").strip()
        if reg_name and reg_name not in ("config",):
            return reg_name

    ws_path = str(event.get("workspace_path") or (reg_meta or {}).get("workspace_path") or "").strip()
    if ws_path:
        _, matched_name, _ = match_project_for_paths([ws_path], projects=projects)
        if matched_name:
            return matched_name
        if _is_in_brain_dir(ws_path):
            return UNASSIGNED_PROJECT_NAME
        if not _is_config_runner_dir(ws_path):
            return Path(ws_path).name or "默认工作区"

    return "默认工作区"


def build_event_from_hook(hook_payload: dict[str, Any], readonly: bool = False) -> dict[str, Any]:
    """Normalize a raw Antigravity hook payload into our structured notification event.

    When readonly=True or the event belongs to a subagent, neither conv_registry nor conv_slots is mutated.
    """
    event_name = str(hook_payload.get("hookEventName") or "Stop")
    conv_id = str(hook_payload.get("conversationId") or "")
    transcript_path = str(hook_payload.get("transcriptPath") or "")
    if not transcript_path and conv_id:
        conv_dir = safe_brain_conv_dir(conv_id, ANTIGRAVITY_BRAIN_DIR)
        if conv_dir is not None:
            fallback = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
            if fallback.exists():
                transcript_path = str(fallback)

    parsed = parse_transcript(transcript_path) if transcript_path else {}
    conv_meta = fetch_conversation_meta(conv_id)
    projects = load_antigravity_projects()
    reg_meta = get_conversation_meta(conv_id) if conv_id else None

    raw_ws_paths = hook_payload.get("workspacePaths") or []
    workspace_paths = [str(p).strip() for p in raw_ws_paths if str(p or "").strip()]
    cwd = str(hook_payload.get("cwd") or "").strip()
    usable_cwd = "" if _is_config_runner_dir(cwd) else cwd
    workspace_raw = workspace_paths[0] if workspace_paths else usable_cwd

    # Resolve the real Antigravity sidebar project name with resilient fallbacks:
    # 1. Live ConversationService project_id -> 2. Hook payload projectId/Name ->
    # 3. Local conv_registry project_id -> 4. Folder-path match against ~/.gemini/config/projects ->
    # 5. Local conv_registry project_name -> 6. Brain dir check -> 7. Folder basename / 默认工作区
    proj_id = str(conv_meta.get("project_id") or hook_payload.get("projectId") or "").strip()
    workspace_name = ""

    if proj_id == "outside-of-project":
        workspace_name = UNASSIGNED_PROJECT_NAME
    elif proj_id and proj_id in projects:
        pinfo = projects[proj_id]
        workspace_name = str(pinfo.get("name") or "").strip()
        if not workspace_raw and pinfo.get("primary_path"):
            workspace_raw = str(pinfo["primary_path"])

    if not workspace_name:
        payload_proj_name = str(hook_payload.get("projectName") or "").strip()
        if payload_proj_name:
            workspace_name = payload_proj_name

    if not workspace_name and reg_meta:
        reg_pid = str(reg_meta.get("project_id") or "").strip()
        if reg_pid == "outside-of-project":
            proj_id = proj_id or reg_pid
            workspace_name = UNASSIGNED_PROJECT_NAME
        elif reg_pid and reg_pid in projects:
            proj_id = proj_id or reg_pid
            pinfo = projects[reg_pid]
            workspace_name = str(pinfo.get("name") or "").strip()
            if not workspace_raw and pinfo.get("primary_path"):
                workspace_raw = str(pinfo["primary_path"])

    if not workspace_name:
        candidate_paths = list(workspace_paths)
        if usable_cwd and usable_cwd not in candidate_paths:
            candidate_paths.append(usable_cwd)
        reg_ws = str((reg_meta or {}).get("workspace_path") or "").strip()
        if reg_ws and reg_ws not in candidate_paths:
            candidate_paths.append(reg_ws)
        matched_pid, matched_name, matched_path = match_project_for_paths(candidate_paths, projects=projects)
        if matched_name:
            proj_id = proj_id or matched_pid
            workspace_name = matched_name
            if not workspace_raw and matched_path:
                workspace_raw = matched_path

    if not workspace_name and reg_meta:
        reg_name = str(reg_meta.get("project_name") or "").strip()
        if reg_name and reg_name not in ("默认工作区", "config", "scratch"):
            workspace_name = reg_name
            if not workspace_raw and reg_meta.get("workspace_path"):
                workspace_raw = str(reg_meta["workspace_path"])

    if not workspace_name and workspace_raw:
        if _is_in_brain_dir(workspace_raw):
            workspace_name = UNASSIGNED_PROJECT_NAME
        elif not _is_config_runner_dir(workspace_raw):
            workspace_name = Path(workspace_raw).name

    if not workspace_name:
        workspace_name = "默认工作区"

    last_input = clean_user_prompt(str(hook_payload.get("lastUserInput") or ""))
    if not last_input:
        last_input = parsed.get("last_user_input") or ""
    first_input = parsed.get("first_user_input") or last_input

    task_title = conv_meta.get("title") or conv_meta.get("summary") or ""
    title_from_user_input = bool(not task_title and first_input)
    conv_title = task_title or (first_input.splitlines()[0][:40].strip() if first_input else "未命名对话")

    reason = str(hook_payload.get("terminationReason") or "")
    error = str(hook_payload.get("error") or "").strip()
    # Classify as subagent when an explicit parentConversationId or differing rootConversationId is present;
    # never misclassify top-level turns with empty text (e.g. image-only, early error, or unflushed transcript).
    is_subagent = is_subagent_hook_payload(hook_payload, conv_meta)

    slot_num = 0
    if conv_id:
        if readonly or is_subagent:
            slot_num = get_conv_slot(conv_id)
        else:
            record_conversation_meta(
                conv_id=conv_id,
                workspace_name=workspace_name,
                workspace_path=workspace_raw,
                title=conv_title,
                project_id=proj_id,
            )
            slot_num = assign_conv_slot(conv_id)

    if task_title and last_input and task_title != last_input:
        task_desc = f"{task_title}\n最新指令：{last_input}"
    elif task_title:
        task_desc = task_title
    elif first_input and last_input and first_input != last_input:
        task_desc = f"{first_input}\n最新指令：{last_input}"
    else:
        task_desc = last_input or "（无任务描述）"

    run_state = str(conv_meta.get("run_state") or "").strip()
    raw_fully_idle = hook_payload.get("fullyIdle") if "fullyIdle" in hook_payload else hook_payload.get("fully_idle")
    fully_idle = _parse_optional_bool(raw_fully_idle)
    has_running_children: bool | None = None
    if (
        event_name == "Stop"
        and fully_idle is None
        and (not is_subagent)
        and conv_id
        and (not error)
        and run_state != "RUN_STATE_WAITING_FOR_USER"
        and reason.strip().upper() in ("", "NO_TOOL_CALL")
    ):
        has_running_children = has_running_child_conversations(conv_id)
    is_intermediate_stop = is_intermediate_stop_payload(
        hook_payload,
        run_state=run_state,
        has_running_children=has_running_children,
    )

    status_override = str(hook_payload.get("statusLabelOverride") or "").strip()
    if status_override:
        status_label = status_override
    elif event_name == "SessionStart":
        status_label = "新对话已启动"
    elif event_name == "Snapshot":
        if run_state == "RUN_STATE_RUNNING":
            status_label = "运行中（对话快照）"
        elif run_state == "RUN_STATE_WAITING_FOR_USER":
            status_label = "等待确认（对话快照）"
        else:
            status_label = "对话快照"
    else:
        if not reason and run_state == "RUN_STATE_WAITING_FOR_USER":
            status_label = "等待确认"
        elif is_intermediate_stop:
            status_label = "后台任务运行中"
        else:
            status_label = REASON_LABELS.get(reason, reason or "任务更新")

    latest_reply = parsed.get("latest_reply") or ""
    if error and not latest_reply:
        latest_reply = f"错误信息：{error}"
    elif error:
        latest_reply = f"{latest_reply}\n[错误] {error}"

    model_name = str(hook_payload.get("modelName") or parsed.get("model") or "")

    produced_files: list[dict[str, Any]] = []
    if event_name == "Stop" and (not is_subagent) and conv_id:
        try:
            raw_files = extract_conversation_files(
                conv_id,
                workspace_path=workspace_raw,
                limit=5,
                allow_outside_workspace=False,
            )
            cutoff_ts = time.time() - 600.0
            for f_item in raw_files or []:
                if not isinstance(f_item, dict):
                    continue
                f_mtime = f_item.get("mtime")
                if f_mtime is None:
                    f_path_str = str(f_item.get("path") or "").strip()
                    if f_path_str:
                        try:
                            f_mtime = Path(f_path_str).stat().st_mtime
                        except OSError:
                            f_mtime = None
                if f_mtime is not None:
                    try:
                        if float(f_mtime) < cutoff_ts:
                            continue
                    except (TypeError, ValueError):
                        pass
                produced_files.append(f_item)
                if len(produced_files) >= 5:
                    break
        except Exception:
            produced_files = []

    return {
        "event_name": event_name,
        "conversation_id": conv_id,
        "short_conv_id": conv_id[:8] if conv_id else "",
        "conv_slot": slot_num,
        "conversation_title": sanitize_utf8_text(conv_title),
        "title_from_user_input": title_from_user_input,
        "project_id": proj_id,
        "workspace_name": sanitize_utf8_text(workspace_name),
        "workspace_path": workspace_raw,
        "status_label": status_label,
        "termination_reason": reason,
        "run_state": run_state,
        "error": sanitize_utf8_text(error),
        "last_user_input": sanitize_utf8_text(last_input),
        "task_desc": sanitize_utf8_text(task_desc),
        "latest_reply": sanitize_utf8_text(latest_reply),
        "model": model_name,
        "transcript_path": transcript_path,
        "is_subagent": is_subagent,
        "fully_idle": fully_idle,
        "is_intermediate_stop": is_intermediate_stop,
        "produced_files": produced_files,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def resolve_visible_event_fields(event: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Centralized visibility policy shared across notification text, cards, receipts, balloons, and unread lists."""
    ev = event if isinstance(event, dict) else {}
    c = cfg if isinstance(cfg, dict) else {}
    privacy_mode = bool(
        c.get("privacy_mode", False)
        or ev.get("enqueued_privacy_mode", False)
        or ev.get("privacy_mode", False)
    )
    include_ws = (not privacy_mode) and bool(c.get("include_workspace", True))
    include_task = (not privacy_mode) and bool(c.get("include_task_desc", False))
    status_label = str(ev.get("status_label") or "任务更新").strip() or "任务更新"

    if privacy_mode:
        return {
            "privacy_mode": True,
            "include_workspace": False,
            "include_task_desc": False,
            "workspace_name": "",
            "conversation_title": "隐私保护会话",
            "status_label": status_label,
            "summary": status_label,
        }

    ws_name = _resolve_event_project_name(ev) if include_ws else ""
    raw_title = str(ev.get("conversation_title") or ev.get("title") or "").strip()
    if (not include_task) and ev.get("title_from_user_input"):
        raw_title = "当前对话"
    conv_title_clean = re.sub(r"\s+", " ", raw_title).strip()
    if len(conv_title_clean) > 68:
        conv_title_clean, _ = _trim_at_sentence(conv_title_clean, 68)

    if conv_title_clean and conv_title_clean != "当前对话":
        summary = conv_title_clean[:60]
    elif include_task and str(ev.get("task_desc") or "").strip():
        summary = (str(ev.get("task_desc") or "").splitlines() or [status_label])[0][:60]
    else:
        summary = status_label

    return {
        "privacy_mode": False,
        "include_workspace": include_ws,
        "include_task_desc": include_task,
        "workspace_name": ws_name,
        "conversation_title": conv_title_clean,
        "status_label": status_label,
        "summary": summary,
    }


def format_notification_text(event: dict[str, Any], cfg: dict[str, Any], readonly: bool = False) -> str:
    """Render structured event into a high-scannability WeCom Markdown card (or classic layout)."""
    prefix = str(cfg.get("title_prefix") or "").strip()
    vis = resolve_visible_event_fields(event, cfg)
    status_label = vis["status_label"]
    event_name = str(event.get("event_name") or "Stop").strip()
    ts = str(event.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    short_ts = ts[5:16] if len(ts) >= 16 else ts

    conv_id = str(event.get("conversation_id") or "").strip()
    if bool(event.get("suppress_global_slot", False)):
        slot_num = 0
    else:
        slot_num = int(event.get("conv_slot") or 0)
        if not slot_num and conv_id:
            slot_num = get_conv_slot(conv_id) if readonly else assign_conv_slot(conv_id)

    short_id = conv_id[:8] if conv_id else ""
    style = str(cfg.get("message_style") or "card").strip().lower()
    if style not in ("card", "classic"):
        style = "card"

    # Privacy mode: expose only slot/status/time and immutable short ID (hide project, title, prompt, reply, paths)
    if vis["privacy_mode"]:
        slot_tail = f" [{slot_num}]" if slot_num else ""
        if style == "card":
            prefix_part = f"{prefix} " if prefix else ""
            lines = [f"**🔒 {prefix_part}{status_label}{slot_tail}**"]
            meta_parts: list[str] = []
            if short_id:
                meta_parts.append(f"`#{short_id}`")
            if short_ts:
                meta_parts.append(short_ts)
            tail = f" · {' · '.join(meta_parts)}" if meta_parts else ""
            lines.append(f"> 💬 对话：**隐私保护会话**{tail}")
            lines.append("")
            lines.append("已开启隐私模式，项目名称与对话内容已隐藏（引用回复「详情」可查看）。")
            return sanitize_utf8_text("\n".join(lines).strip())

        slot_lead = f"[{slot_num}] " if slot_num else ""
        hdr_prefix = f"{prefix} " if prefix else ""
        lines = [f"{slot_lead}{hdr_prefix}{status_label} ({short_ts})"]
        if slot_num or short_id:
            slot_tag = f"[{slot_num}] " if slot_num else ""
            id_tag = f" (#{short_id})" if short_id else ""
            lines.append(f"💬 对话：{slot_tag}隐私保护会话{id_tag}")
        lines.append("🔒 已开启隐私模式，项目名称、任务内容与回复正文已隐藏。")
        if slot_num or short_id:
            lines.append("👉 长按引用本消息可查看或续聊")
        return sanitize_utf8_text("\n".join(lines).strip())

    include_ws = vis["include_workspace"]
    include_task = vis["include_task_desc"]
    include_reply = bool(cfg.get("include_latest_reply", cfg.get("include_reply", True)))
    include_model = bool(cfg.get("include_model", False))
    include_footer = bool(cfg.get("include_footer_hint", False))
    digest_mode = str(cfg.get("reply_digest_mode") or "summary").strip().lower()
    if digest_mode not in ("summary", "brief", "full"):
        digest_mode = "summary"

    ws_name = vis["workspace_name"]
    conv_title_clean = vis["conversation_title"]

    reply_max = int(cfg.get("max_reply_chars", 400))
    task_max = int(cfg.get("max_task_chars", 80))

    if style == "card":
        icon = get_status_icon(status_label, event_name)
        prefix_part = f"{prefix} " if prefix else ""
        slot_tail = f" [{slot_num}]" if slot_num else ""
        lines = [f"**{icon} {prefix_part}{status_label}{slot_tail}**"]

        if include_ws and ws_name:
            lines.append(f"> 📁 项目：**{ws_name}**")

        meta_parts: list[str] = []
        if short_id:
            meta_parts.append(f"`#{short_id}`")
        if short_ts:
            meta_parts.append(short_ts)
        if include_model and event.get("model"):
            meta_parts.append(str(event["model"]).strip())
        meta_tail = f" · {' · '.join(meta_parts)}" if meta_parts else ""

        if conv_title_clean or meta_parts:
            display_title = conv_title_clean or "当前对话"
            lines.append(f"> 💬 对话：**{display_title}**{meta_tail}")

        if include_task:
            task_line = _extract_clean_task_line(event, conv_title_clean, task_max)
            if task_line:
                lines.append(f"> 📝 {task_line}")

        if include_reply:
            digest_text, was_condensed, orig_len = build_reply_digest(
                str(event.get("latest_reply") or ""),
                max_chars=reply_max,
                mode=digest_mode,
            )
            event["reply_was_condensed"] = bool(was_condensed)
            if digest_text:
                lines.append("")
                lines.append(digest_text)
                if was_condensed:
                    lines.append("")
                    if conv_id or slot_num:
                        lines.append(f"> *(已精简，原文共 {orig_len} 字 · 引用回复「全文」查看完整内容)*")
                    else:
                        lines.append(f"> *(已精简，原文共 {orig_len} 字)*")
            elif event_name != "SessionStart":
                lines.append("")
                lines.append("（本次未检测到文本回复）")

        if include_footer and (slot_num or short_id):
            lines.append("")
            lines.append("> 💡 引用回复可续聊 · 发「全文」看完整回复 · 发「项目」切项目")

        return sanitize_utf8_text("\n".join(lines).strip())

    # Classic structured three-section layout (deduplicated & digest-aware)
    slot_lead = f"[{slot_num}] " if slot_num else ""
    hdr_prefix = f"{prefix} " if prefix else ""
    header = (
        f"{slot_lead}{hdr_prefix}{status_label}"
        + (f" · {ws_name}" if (include_ws and ws_name) else "")
        + f" ({short_ts})"
    )
    lines = [header]

    if include_ws and ws_name:
        lines.append(f"📁 项目：{ws_name}")

    if conv_title_clean or slot_num or short_id:
        slot_tag = f"[{slot_num}] " if slot_num else ""
        id_tag = f" (#{short_id})" if short_id else ""
        lines.append(f"💬 对话：{slot_tag}{conv_title_clean or '当前对话'}{id_tag}")

    if include_model and event.get("model"):
        lines.append(f"🤖 模型：{event['model']}")

    if include_task:
        task_line = _extract_clean_task_line(event, conv_title_clean, task_max)
        if task_line:
            lines.append(f"📝 指令：{task_line}")

    if include_reply:
        digest_text, was_condensed, orig_len = build_reply_digest(
            str(event.get("latest_reply") or ""),
            max_chars=reply_max,
            mode=digest_mode,
        )
        event["reply_was_condensed"] = bool(was_condensed)
        if digest_text:
            lines.append(f"📩 回复：\n{digest_text}")
            if was_condensed and (conv_id or slot_num):
                lines.append(f"（已精简，原文共 {orig_len} 字 · 引用回复「全文」查看完整内容）")
        elif event_name != "SessionStart":
            lines.append("📩 回复：（本次未检测到文本回复）")

    if include_footer and (slot_num or short_id):
        lines.append("👉 引用本消息可续聊；发「全文」看完整回复，发「项目」切项目")

    return sanitize_utf8_text("\n".join(lines).strip())


_SAFE_PRIVACY_STATUS_LABELS = frozenset(
    {
        *REASON_LABELS.values(),
        "任务已完成",
        "等待用户输入",
        "等待确认",
        "等待审批",
        "等待输入",
        "任务已中断",
        "任务已取消",
        "任务出错",
        "执行失败",
        "任务更新",
        "任务完成",
        "新对话已启动",
        "运行中（对话快照）",
        "等待确认（对话快照）",
        "对话快照",
        "后台任务运行中",
        "通知",
        "隐私保护通知",
        "未发出通知",
        "断线补发通知",
    }
)
_SAFE_COALESCED_LABEL_RE = re.compile(r"^聚合通知（\d{1,4}\s*项(?:任务完成)?）$")


def is_undelivered_item_private(
    item: dict[str, Any] | None,
    cfg: dict[str, Any] | None = None,
) -> bool:
    """Return True if an undelivered item must be privacy-redacted under current or enqueued policy."""
    c = cfg if isinstance(cfg, dict) else {}
    if bool(c.get("privacy_mode")):
        return True
    it = item if isinstance(item, dict) else {}
    if bool(
        it.get("privacy_mode")
        or it.get("privacy_masked")
        or it.get("enqueued_privacy_mode")
    ):
        return True
    ev = it.get("event")
    if isinstance(ev, dict) and bool(
        ev.get("privacy_mode")
        or ev.get("privacy_masked")
        or ev.get("enqueued_privacy_mode")
    ):
        return True
    return False


def sanitize_undelivered_reason(
    reason: Any,
    *,
    privacy_mode: bool,
    item: dict[str, Any] | None = None,
) -> str:
    """Return raw cleaned reason when non-private, or strictly allowlisted safe label when private."""
    raw = sanitize_utf8_text(str(reason or "")).strip()
    eff_priv = bool(privacy_mode) or is_undelivered_item_private(item)
    if not eff_priv:
        return raw
    if not raw:
        return ""
    low = raw.lower()
    if "846607" in low and any(k in low for k in ("频控", "频率", "rate", "limit", "上限")):
        return "发送频率受限 (846607)"
    if "846607" in low:
        return "会话尚未激活或触发频控 (846607)"
    if any(k in low for k in ("未确认", "timeout", "超时", "回执")):
        return "未收到企微回执"
    if any(k in low for k in ("断开", "断线", "offline", "未连接", "连接")):
        return "连接已断开（断线暂存）"
    if any(k in low for k in ("暂存", "免打扰")):
        return "暂存待补发"
    return "发送失败（隐私模式已隐藏错误详情）"


def _pick_safe_privacy_status_label(item: dict[str, Any]) -> str:
    """Select an allowlisted status label for privacy-mode undelivered resend; never leak titles/paths."""
    for key in ("status_label", "title"):
        cand = sanitize_utf8_text(str(item.get(key) or "")).strip()
        if not cand:
            continue
        if cand in _SAFE_PRIVACY_STATUS_LABELS or _SAFE_COALESCED_LABEL_RE.fullmatch(cand):
            return cand
    return "隐私保护通知"


def render_undelivered_item_for_send(
    item: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    chunks_override: list[str] | None = None,
) -> tuple[str, list[str], str, bool]:
    """Render an undelivered notification item for resend with strict unified privacy redaction.

    Returns `(full_text, chunks, safe_reason, effective_privacy_mode)`.
    """
    it = item if isinstance(item, dict) else {}
    eff_priv = is_undelivered_item_private(it, cfg)
    safe_reason = sanitize_undelivered_reason(it.get("reason", ""), privacy_mode=eff_priv, item=it)

    if not eff_priv:
        if chunks_override is not None:
            chunks = [str(c) for c in chunks_override if str(c or "").strip()]
        else:
            raw_chunks = it.get("chunks") if isinstance(it.get("chunks"), list) else []
            chunks = [str(c) for c in raw_chunks if str(c or "").strip()]
            if not chunks:
                raw_text = str(it.get("text") or "").strip()
                chunks = [raw_text] if raw_text else []
        full_text = str(it.get("text") or "").strip() or "\n\n".join(chunks)
        return (full_text, chunks, safe_reason, False)

    safe_status_label = _pick_safe_privacy_status_label(it)
    safe_ev: dict[str, Any] = {
        "event_name": str(it.get("event_name") or "Stop"),
        "status_label": safe_status_label,
        "conversation_id": str(it.get("conversation_id") or ""),
        "timestamp": str(it.get("timestamp") or ""),
        "privacy_mode": True,
        "enqueued_privacy_mode": True,
        "workspace": "",
        "workspace_path": "",
        "workspace_name": "",
        "task_desc": "",
        "latest_reply": "",
        "title": "",
        "conversation_title": "",
    }
    eff_cfg = dict(cfg or {}) if isinstance(cfg, dict) else {}
    eff_cfg["privacy_mode"] = True
    eff_cfg["include_workspace"] = False
    eff_cfg["include_task_desc"] = False
    eff_cfg["include_latest_reply"] = False
    eff_cfg["include_model"] = False
    redacted = format_notification_text(safe_ev, eff_cfg, readonly=True)
    return (redacted, [redacted], safe_reason, True)
