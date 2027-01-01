"""Plan 1: Single-bubble WeCom task push card + context-adaptive action buttons.

Standard-library only helper module built on top of `wecom_cards` and
`transcript_parser`. Provides:

- Context signal analysis (`analyze_push_context`) for error recovery,
  confirmation waiting, tail numbered option selection, and newly produced files.
- Context-adaptive button composition (`build_adaptive_push_buttons`) with
  classic 4-button fallback and strict privacy-mode zero-leakage guarantees.
- Single-bubble push policy (`can_use_single_bubble_push`) and card builder
  (`build_single_bubble_push_card`) utilizing WeCom native `quote_area`.
- Strict callback action resolver (`resolve_push_action_command`) and
  one-shot dispatch guard (`is_oneshot_push_action`).
"""
from __future__ import annotations

import re
from typing import Any

from transcript_parser import (
    build_reply_digest,
    get_status_icon,
    resolve_visible_event_fields,
)
from wecom_cards import (
    DEFAULT_SOURCE,
    MAX_BUTTONS,
    MAX_BUTTON_TEXT_CHARS,
    MAX_DESC_CHARS,
    MAX_SUB_TITLE_CHARS,
    MAX_TITLE_CHARS,
    _build_button_card,
    clamp_button_text,
    clamp_text,
    encode_card_action,
)

__all__ = [
    "MAX_QUOTE_TITLE_CHARS",
    "MAX_QUOTE_TEXT_CHARS",
    "MAX_QUOTE_LINES",
    "clamp_text_multiline",
    "options_visible_in_text",
    "extract_single_sendable_file_entry",
    "analyze_push_context",
    "build_adaptive_push_buttons",
    "can_use_single_bubble_push",
    "build_single_bubble_push_card",
    "resolve_push_action_command",
    "is_oneshot_push_action",
]

MAX_QUOTE_TITLE_CHARS = 30
MAX_QUOTE_TEXT_CHARS = 240
MAX_QUOTE_LINES = 4

_CONTROL_CHAR_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_UNICODE_NL_RE = re.compile(r"(?:\r\n|\r|\x85|\u2028|\u2029)")
_HORIZ_WS_RE = re.compile(r"[ \t]+")
_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)

_SAFE_CONV_SID_RE = re.compile(r"\A[0-9a-z_-]{1,16}\Z", re.ASCII)
_HEX_SID_RE = re.compile(r"\A[0-9a-f]{6,16}\Z", re.ASCII)
_PUSH_ACTION_ARG_RE = re.compile(r"\A([a-z0-9_]+):([0-9a-f]{6,16})\Z", re.ASCII)

_ERROR_STATUS_KEYWORDS = ("出错", "失败", "异常", "报错", "错误")
_ERROR_TERMINATION_REASONS = frozenset({
    "ERROR",
    "FAILED",
    "EXECUTION_ERROR",
    "TERMINATION_REASON_ERROR",
})
_WAITING_TERMINATION_REASONS = frozenset({
    "WAITING_FOR_USER",
    "AWAITING_CONFIRMATION",
    "RUN_STATE_WAITING_FOR_USER",
})

_CONFIRM_ZH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"是否继续"),
    re.compile(r"要继续吗"),
    re.compile(r"要推进吗"),
    re.compile(r"请确认"),
    re.compile(r"是否执行"),
    re.compile(r"(?<!不)需要我继续"),
    re.compile(r"可以开始吗"),
    re.compile(r"可以继续吗"),
    re.compile(r"是否需要"),
    re.compile(r"要不要"),
    re.compile(r"回复确认"),
)
_CONFIRM_EN_RE = re.compile(
    r"(?:"
    r"\b(?:would[ \t]+you[ \t]+like(?:[ \t]+me)?[ \t]+to|should[ \t]+i|shall[ \t]+i|"
    r"do[ \t]+you[ \t]+want(?:[ \t]+me)?[ \t]+to|want[ \t]+me[ \t]+to|may[ \t]+i|"
    r"can[ \t]+i|ready[ \t]+to|please)[ \t]+"
    r"(?:proceed|continue|confirm)[^?\n]{0,60}\?"
    r"|"
    r"\b(?:proceed|continue|confirm)[ \t]{0,4}\?"
    r")",
    re.IGNORECASE,
)

# Linear-time numbered option line matcher (bounded whitespace, no adjacent \s*):
# - Group 1: explicit prefix form (`方案1：...`, `方案1（推荐）：...`, `选项1：...`, `Option 1: ...`)
# - Group 2: parenthesized numeric form (`(1) ...`, `（1）...`)
# - Group 3: numeric dot form (`1. ...`, `**1.** ...`) — blocks decimals/versions like `1.5`
# - Group 4: numeric Chinese/right-paren form (`1、...`, `1) ...`, `1）...`)
# - Group 5: option label text
_OPTION_LINE_RE = re.compile(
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

_STRONG_CHOICE_CUES = (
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
    "which option",
    "which approach",
    "pick one",
    "select one",
    "choose ",
)

_PLEASANTRY_QUESTION_CUES = (
    "还有其他问题",
    "还有什么需要",
    "还有什么可以",
    "还需要其他",
    "有其他问题",
    "需要其他帮助",
    "anything else",
    "need anything else",
    "any other questions",
)

_CHANGELOG_INTRO_CUES = (
    "完成了",
    "已完成",
    "修改了",
    "更新了",
    "修复了",
    "做了以下",
    "包含以下",
    "本次做了",
    "以下修改",
    "以下改动",
    "以下变更",
    "以下调整",
    "以下内容",
    "改动如下",
    "修改如下",
    "变更如下",
    "更新如下",
    "修复如下",
    "调整如下",
    "处理如下",
    "更改如下",
    "总结如下",
    "结果如下",
    "主要改动",
    "改动点",
    "修改点",
    "变更点",
    "改动清单",
    "修改清单",
    "变更清单",
    "本次改动",
    "本次修改",
    "本次更新",
    "变更记录",
    "更新日志",
    "执行日志",
    "执行步骤",
    "操作步骤",
    "完成步骤",
    "测试结果",
    "验证结果",
    "涉及文件",
    "影响范围",
    "注意事项",
    "结论",
    "原因",
    "改动",
    "changelog",
    "what changed",
    "summary of changes",
    "summary",
    "notes",
    "files changed",
    "changes",
    "highlights",
    "completed steps",
    "steps taken",
)

_CHANGELOG_ITEM_PREFIX_RE = re.compile(
    r"^(?:"
    r"已(?:修复|新增|添加|增加|更新|优化|删除|移除|完成|解决|调整|重构|实现|补充|通过|提交|清理|合并|更改|升级|迁移)"
    r"|(?:修复|新增|添加|增加|更新|优化|删除|移除|完成|解决|调整|重构|实现|补充|修改|清理|更改|升级|迁移)了"
    r"|(?:fixed|added|updated|removed|refactored|implemented|completed|resolved|deleted|upgraded|migrated|step\s*\d+)\b"
    r")",
    re.IGNORECASE,
)

_HEADING_LINE_RE = re.compile(r"^\s*#{1,6}\s+")
_CHOICE_HINT_IN_Q_RE = re.compile(r"(?:哪|选|还是|或者|偏好|倾向|\bwhich\b|\bprefer\b|\bchoose\b|\bor\b)", re.IGNORECASE)
_ACTIONABLE_NEXT_STEP_CUES = (
    "下一步",
    "后续建议",
    "建议如下",
    "可选方向",
    "可选方案",
    "可选操作",
    "推荐方案",
    "建议：",
    "建议:",
    "next step",
    "next steps",
    "options:",
    "alternatives:",
)

_ONESHOT_PUSH_VERBS = frozenset({"fix", "cont", "opt1", "opt2", "opt3", "show_diff"})
_VALID_PUSH_VERBS = frozenset({"fix", "cont", "opt1", "opt2", "opt3", "newfiles", "show_diff"})
_CODE_FILE_EXTENSIONS = frozenset({
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".go",
    ".rs",
    ".java",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".cs",
    ".vue",
    ".svelte",
    ".css",
    ".scss",
    ".html",
    ".sql",
    ".sh",
    ".ps1",
})
_HR_LINE_RE = re.compile(r"^\s*[-*_]{3,}\s*$")
_QUOTE_MD_STRIP_RE = re.compile(r"(?:\*\*|__|`)")
_MD_LINK_UNWRAP_RE = re.compile(r"\[([^\]]+)\]\([^)\s]+\)")
_OPTION_ITEM_TAIL_STRIP_CHARS = "….\u2026 \t"
_OPT_BTN_MD_STRIP_RE = re.compile(r"(?:\*\*|__|~~|`|\*)")
_OPT_BTN_LEADING_PREFIX_RE = re.compile(
    r"^(?:[-*•][ \t]{1,4})?"
    r"(?:"
    r"(?:方案|选项|Option)[ \t]{0,2}[1-9](?:[ \t]{0,2}[(（][^()（）]{1,16}[)）])?[ \t]{0,2}[:：.、)）\-—–]?"
    r"|[(（][1-9][)）]"
    r"|[1-9][.、)）]"
    r")[ \t]{0,4}",
    re.IGNORECASE,
)
_OPT_BTN_LEADING_TAG_RE = re.compile(
    r"^(?:[(（][ \t]*(?:推荐|首选|默认|recommended|default)[ \t]*[)）]|[\[【][ \t]*(?:推荐|首选|默认|recommended|default)[ \t]*[\]】])[ \t]*",
    re.IGNORECASE,
)
_OPT_BTN_CLAUSE_SPLIT_RE = re.compile(r"(?:[：，；。]|[:;,](?=\s|$)|——|\s+[-—–]\s+)")
_OPT_BTN_TRAILING_PAREN_RE = re.compile(r"[ \t]*(?:[(（][^()（）]{1,32}[)）]|[\[【][^\[\]【】]{1,32}[\]】])[ \t]*$")
_OPT_BTN_EDGE_PUNCT = " \t:：.、，,;；!！?？-—–_/|\\'\"“”‘’·•。"
_OPT_BTN_WRAP_PAIRS: tuple[tuple[str, str], ...] = (
    ("(", ")"),
    ("（", "）"),
    ("[", "]"),
    ("【", "】"),
    ("《", "》"),
    ("“", "”"),
    ("‘", "’"),
    ('"', '"'),
    ("'", "'"),
)
_HAS_WORD_CHAR_RE = re.compile(r"[^\W_]", re.UNICODE)


def _normalize_for_option_match(text: str) -> str:
    raw = _UNICODE_NL_RE.sub("\n", str(text or ""))
    raw = _CONTROL_CHAR_KEEP_NL_RE.sub(" ", raw)
    raw = _MD_LINK_UNWRAP_RE.sub(r"\1", raw)
    raw = _QUOTE_MD_STRIP_RE.sub("", raw)
    lines = [_HORIZ_WS_RE.sub(" ", ln).strip() for ln in raw.split("\n")]
    return "\n".join(lines).lower()


def _option_label_matches_item(opt_norm: str, item_norm: str) -> bool:
    """Return True if normalized option label is clearly represented in a rendered option item."""
    if not opt_norm or not item_norm:
        return False
    opt_core = opt_norm.rstrip(_OPTION_ITEM_TAIL_STRIP_CHARS)
    if not opt_core:
        opt_core = opt_norm
    if opt_core in item_norm:
        return True
    # Clamped rendering (ends with ellipsis): require meaningful non-empty prefix >= 4 chars
    if item_norm.endswith("…") or item_norm.endswith("..."):
        stem = item_norm.rstrip(_OPTION_ITEM_TAIL_STRIP_CHARS)
        if len(stem) >= 4 and opt_core.startswith(stem):
            return True
    return False


def options_visible_in_text(text: str, options: list[str]) -> bool:
    """Verify every detected option label and its numbered marker visibly appear in `text`.

    Prevents blind-clicking `选1`/`选2`/`选3` buttons when the rendered message or
    single-bubble `quote_area` truncated or hid the option labels.
    """
    if not isinstance(text, str) or not text.strip():
        return False
    if not isinstance(options, (list, tuple)) or not options:
        return False

    norm_opts: list[str] = []
    opt_cores: list[str] = []
    for raw_opt in options:
        cleaned = _normalize_for_option_match(_clean_option_label(str(raw_opt or "")))
        if not cleaned:
            return False
        norm_opts.append(cleaned)
        core = cleaned.rstrip(_OPTION_ITEM_TAIL_STRIP_CHARS) or cleaned
        opt_cores.append(core)

    norm_text = _normalize_for_option_match(_strip_fenced_code_blocks(text))
    if not norm_text:
        return False

    # Find numbered option items matching 1..k in strictly increasing position order
    prev_pos = -1
    matched_items: list[str] = []
    for idx, opt_norm in enumerate(norm_opts, start=1):
        marker_re = re.compile(
            rf"(?:^|\n)[ \t>]{{0,8}}(?:[-*•][ \t]{{1,4}})?(?:"
            rf"(?:方案|选项|option)[ \t]{{0,2}}{idx}"
            rf"(?:[ \t]{{0,2}}[(（][^()（）\n]{{1,16}}[)）])?"
            rf"[ \t]{{0,2}}[:：.、)）\-—–][ \t]{{0,4}}"
            rf"|[(（]{idx}[)）][ \t]{{0,4}}"
            rf"|{idx}(?:\.(?:[ \t]{{1,4}}|(?=[^\d\s]))|[、)）][ \t]{{0,4}})"
            rf")([^\n]+)",
            re.IGNORECASE,
        )
        matched_pos = -1
        matched_item = ""
        for m in marker_re.finditer(norm_text):
            if m.start() <= prev_pos:
                continue
            item_norm = m.group(1).strip()
            if _option_label_matches_item(opt_norm, item_norm):
                matched_pos = m.start()
                matched_item = item_norm
                break
        if matched_pos < 0:
            return False
        prev_pos = matched_pos
        matched_items.append(matched_item)

    # Reject over-clipped shared-prefix renderings where distinct options look identical
    for i in range(len(opt_cores)):
        for j in range(i + 1, len(opt_cores)):
            if opt_cores[i] != opt_cores[j] and matched_items[i] == matched_items[j]:
                return False

    return True


def _clean_lead_line(line: str) -> str:
    s = _CONTROL_CHAR_KEEP_NL_RE.sub(" ", str(line or ""))
    s = _UNICODE_NL_RE.sub(" ", s)
    s = _HEADING_LINE_RE.sub("", s)
    s = _QUOTE_MD_STRIP_RE.sub("", s)
    s = _HORIZ_WS_RE.sub(" ", s).strip()
    return s


def _find_tail_option_span(stripped_reply: str) -> tuple[int, int, list[str]]:
    """Locate the start/end line indices of the tail numbered option sequence in `stripped_reply`."""
    raw_lines = stripped_reply.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    sequences: list[list[tuple[int, int]]] = []
    current: list[tuple[int, int]] = []

    for idx, line in enumerate(raw_lines):
        m = _OPTION_LINE_RE.match(line)
        if m:
            num_str = m.group(1) or m.group(2) or m.group(3) or m.group(4)
            if not num_str or not _clean_option_label(m.group(5)):
                continue
            num = int(num_str)
            if num == 1:
                if current:
                    sequences.append(current)
                current = [(idx, 1)]
            elif current and num == current[-1][1] + 1:
                prev_idx = current[-1][0]
                between = raw_lines[prev_idx + 1 : idx]
                non_blank_between = [b for b in between if b.strip()]
                has_heading = any(_HEADING_LINE_RE.match(b) for b in non_blank_between)
                if len(between) <= 3 and len(non_blank_between) <= 2 and not has_heading:
                    current.append((idx, num))
                else:
                    sequences.append(current)
                    current = []
            else:
                if current:
                    sequences.append(current)
                    current = []
        elif current:
            if _HEADING_LINE_RE.match(line) or (idx - current[-1][0] > 3):
                sequences.append(current)
                current = []

    if current:
        sequences.append(current)

    for seq in reversed(sequences):
        if 2 <= len(seq) <= 3:
            return (seq[0][0], seq[-1][0], raw_lines)
    return (-1, -1, raw_lines)


def _compose_option_preserving_quote(
    reply_src: str,
    options: list[str],
    *,
    max_chars: int = MAX_QUOTE_TEXT_CHARS,
    max_lines: int = MAX_QUOTE_LINES,
) -> tuple[str, bool]:
    """Compose a WeCom `quote_area` digest that guarantees all `options` fit cleanly.

    Allocates `k = len(options)` lines to `"1. ..."` .. `f"{k}. ..."` and up to
    `max_lines - k` lead line(s) (typically the prompt immediately preceding option 1),
    clamping option labels fairly via water-filling when the char budget is tight.
    Returns `(quote_text, was_condensed)`.
    """
    opts = [_clean_option_label(o) for o in (options or [])[:3] if _clean_option_label(o)]
    k = len(opts)
    if k == 0 or max_chars <= 0 or max_lines < k:
        return ("", True)

    stripped = _strip_fenced_code_blocks(str(reply_src or "")).strip()
    first_idx, last_idx, raw_lines = _find_tail_option_span(stripped) if stripped else (-1, -1, [])

    before_lines: list[str] = []
    after_lines: list[str] = []
    if first_idx >= 0:
        for ln in raw_lines[:first_idx]:
            if _HR_LINE_RE.match(ln):
                continue
            cl = _clean_lead_line(ln)
            if cl:
                before_lines.append(cl)
        for ln in raw_lines[last_idx + 1 :]:
            if _HR_LINE_RE.match(ln):
                continue
            cl = _clean_lead_line(ln)
            if cl:
                after_lines.append(cl)
    elif stripped:
        for ln in raw_lines:
            if _HR_LINE_RE.match(ln):
                continue
            cl = _clean_lead_line(ln)
            if cl:
                before_lines.append(cl)

    opt_lines_full = [f"{i}. {opt}" for i, opt in enumerate(opts, start=1)]
    opt_newlines = k - 1
    opt_total_full = sum(len(ln) for ln in opt_lines_full) + opt_newlines

    max_lead_lines = max(0, max_lines - k)
    lead_candidates: list[str] = []
    if before_lines and max_lead_lines > 0:
        lead_candidates = before_lines[-max_lead_lines:]
    elif after_lines and max_lead_lines > 0:
        lead_candidates = after_lines[:1]

    span_non_empty = (
        sum(1 for ln in raw_lines[first_idx : last_idx + 1] if ln.strip())
        if first_idx >= 0
        else k
    )
    was_condensed = bool(
        (len(before_lines) > len(lead_candidates))
        or (len(after_lines) > (1 if (not before_lines and lead_candidates) else 0))
        or (span_non_empty > k)
        or ("```" in str(reply_src or "") or "~~~" in str(reply_src or ""))
    )

    final_leads: list[str] = []
    final_opts: list[str] = []

    if opt_total_full <= max_chars:
        final_opts = list(opt_lines_full)
        rem = max_chars - opt_total_full
        # Try keeping all lead candidates if they fit; otherwise clamp first lead or keep closest prompt
        if lead_candidates:
            all_leads_len = sum(len(ln) for ln in lead_candidates) + len(lead_candidates)
            if all_leads_len <= rem:
                final_leads = list(lead_candidates)
            else:
                if len(lead_candidates) == 2:
                    first_lead, second_lead = lead_candidates[0], lead_candidates[1]
                    rem_for_first = rem - len(second_lead) - 2
                    if rem_for_first >= 12:
                        clamped_first = clamp_text(first_lead, rem_for_first)
                        if clamped_first:
                            if clamped_first != first_lead:
                                was_condensed = True
                            final_leads = [clamped_first, second_lead]
                if not final_leads:
                    primary_lead = lead_candidates[-1]
                    if len(lead_candidates) > 1:
                        was_condensed = True
                    if rem >= 7:
                        lead_cap = rem - 1  # reserve 1 char for '\n'
                        clamped_lead = clamp_text(primary_lead, lead_cap)
                        if clamped_lead:
                            if clamped_lead != primary_lead:
                                was_condensed = True
                            final_leads = [clamped_lead]
                    else:
                        was_condensed = True
    else:
        # Tight char budget: dedicate 100% of max_chars to the k option lines via water-filling
        was_condensed = True
        avail = max(0, max_chars - opt_newlines)
        indexed = sorted(enumerate(opt_lines_full), key=lambda pair: len(pair[1]))
        allocs: dict[int, int] = {}
        rem_budget = avail
        for pos, (orig_i, full_ln) in enumerate(indexed):
            rem_cnt = k - pos
            share = rem_budget // rem_cnt if rem_cnt > 0 else 0
            if len(full_ln) <= share:
                allocs[orig_i] = len(full_ln)
                rem_budget -= len(full_ln)
            else:
                # Give any extra remainder chars fairly to earlier remaining options
                extra = 1 if (rem_budget - share * rem_cnt) > 0 else 0
                take = max(1, share + extra) if rem_budget > 0 else 0
                allocs[orig_i] = min(len(full_ln), take)
                rem_budget = max(0, rem_budget - allocs[orig_i])
        for i, full_ln in enumerate(opt_lines_full):
            cap = allocs.get(i, 0)
            if cap <= 0:
                continue
            final_opts.append(full_ln if len(full_ln) <= cap else clamp_text(full_ln, cap))

    composed = "\n".join(final_leads + final_opts)
    clamped, cut = _clamp_text_multiline_with_flag(
        composed,
        max_chars=max_chars,
        max_lines=max_lines,
    )
    return (clamped, bool(was_condensed or cut))


def _clamp_text_multiline_with_flag(
    text: str,
    max_chars: int = MAX_QUOTE_TEXT_CHARS,
    max_lines: int = MAX_QUOTE_LINES,
) -> tuple[str, bool]:
    """Clamp multiline text within char and line caps, returning `(clamped, was_cut)`."""
    if max_chars <= 0 or max_lines <= 0:
        return ("", bool(str(text or "").strip()))
    raw = _CONTROL_CHAR_KEEP_NL_RE.sub(" ", str(text or ""))
    raw = _UNICODE_NL_RE.sub("\n", raw)
    lines = [_HORIZ_WS_RE.sub(" ", ln).strip() for ln in raw.split("\n")]
    non_empty = [ln for ln in lines if ln]
    if not non_empty:
        return ("", False)

    truncated_lines = len(non_empty) > max_lines
    kept = non_empty[:max_lines]
    joined = "\n".join(kept)

    if len(joined) > max_chars:
        if max_chars == 1:
            return ("…", True)
        head = joined[: max_chars - 1].rstrip(" \n\u200d")
        if not head:
            head = joined[: max_chars - 1]
        return (f"{head}…", True)

    if truncated_lines:
        if joined.endswith("…"):
            return (joined, True)
        if len(joined) < max_chars:
            return (f"{joined}…", True)
        if max_chars == 1:
            return ("…", True)
        head = joined[: max_chars - 1].rstrip(" \n\u200d")
        if not head:
            head = joined[: max_chars - 1]
        return (f"{head}…", True)

    return (joined, False)


def clamp_text_multiline(
    text: str,
    max_chars: int = MAX_QUOTE_TEXT_CHARS,
    max_lines: int = MAX_QUOTE_LINES,
) -> str:
    """Cleanly clamp multiline text for WeCom `quote_area` within char and line caps."""
    clamped, _ = _clamp_text_multiline_with_flag(
        text,
        max_chars=max_chars,
        max_lines=max_lines,
    )
    return clamped


def _strip_fenced_code_blocks(text: str) -> str:
    """Remove Markdown fenced code blocks (``` or ~~~), including unclosed trailing fences."""
    if not text:
        return ""
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        m = _FENCE_LINE_RE.match(line)
        if m:
            marker = m.group(1)
            ch = marker[0]
            ln = len(marker)
            if not in_fence:
                if ch == "`" and "`" in line[m.end() :]:
                    out.append(line)
                    continue
                in_fence = True
                fence_char = ch
                fence_len = ln
                continue
            stripped = line.strip()
            if ch == fence_char and ln >= fence_len and stripped == ch * len(stripped):
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def _clean_option_label(raw: str) -> str:
    """Normalize an extracted option label into a clean readable string."""
    s = str(raw or "").strip()
    # Remove simple bold/code wrappers around the label
    s = s.replace("**", "").replace("__", "")
    s = clamp_text(s, 60)
    return s


def _strip_wrapping_pairs(text: str) -> str:
    s = text.strip()
    while len(s) >= 2:
        matched = False
        for left, right in _OPT_BTN_WRAP_PAIRS:
            if s.startswith(left) and s.endswith(right):
                inner = s[len(left) : -len(right)].strip()
                if left == right or (left not in inner and right not in inner):
                    s = inner
                    matched = True
                    break
        if not matched:
            break
    return s


def _format_option_button_text(idx: int, raw_opt: str) -> str:
    """Format an option button as `1.核心短语` (<= MAX_BUTTON_TEXT_CHARS), falling back to `选1`."""
    prefix = f"{idx}."
    max_phrase_chars = max(1, MAX_BUTTON_TEXT_CHARS - len(prefix))

    s = _CONTROL_CHAR_KEEP_NL_RE.sub(" ", str(raw_opt or ""))
    s = _UNICODE_NL_RE.sub(" ", s)
    s = _MD_LINK_UNWRAP_RE.sub(r"\1", s)
    s = _OPT_BTN_MD_STRIP_RE.sub("", s)
    s = _HORIZ_WS_RE.sub(" ", s).strip()
    s = _OPT_BTN_LEADING_PREFIX_RE.sub("", s).strip()
    s = _strip_wrapping_pairs(s.strip(_OPT_BTN_EDGE_PUNCT)).strip(_OPT_BTN_EDGE_PUNCT)

    if not s or not _HAS_WORD_CHAR_RE.search(s):
        return clamp_button_text(f"选{idx}", MAX_BUTTON_TEXT_CHARS)

    if len(s) > max_phrase_chars:
        untagged = _OPT_BTN_LEADING_TAG_RE.sub("", s).strip(_OPT_BTN_EDGE_PUNCT)
        if untagged and _HAS_WORD_CHAR_RE.search(untagged):
            s = untagged

    if len(s) > max_phrase_chars:
        parts = _OPT_BTN_CLAUSE_SPLIT_RE.split(s, maxsplit=1)
        head = _strip_wrapping_pairs(parts[0].strip(_OPT_BTN_EDGE_PUNCT)).strip(_OPT_BTN_EDGE_PUNCT)
        if len(head) > max_phrase_chars:
            no_paren = _OPT_BTN_TRAILING_PAREN_RE.sub("", head).strip(_OPT_BTN_EDGE_PUNCT)
            if len(no_paren) >= 2 and _HAS_WORD_CHAR_RE.search(no_paren):
                head = no_paren
        if len(head) >= 2 and _HAS_WORD_CHAR_RE.search(head):
            s = head
        else:
            no_paren = _OPT_BTN_TRAILING_PAREN_RE.sub("", s).strip(_OPT_BTN_EDGE_PUNCT)
            if len(no_paren) >= 2 and _HAS_WORD_CHAR_RE.search(no_paren):
                s = no_paren

    s = s.strip(_OPT_BTN_EDGE_PUNCT)
    if not s or not _HAS_WORD_CHAR_RE.search(s):
        return clamp_button_text(f"选{idx}", MAX_BUTTON_TEXT_CHARS)
    return clamp_button_text(f"{prefix}{s}", MAX_BUTTON_TEXT_CHARS)


def _extract_valid_files(
    event: dict[str, Any],
    new_files: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any] | str]:
    """Return valid non-empty file entries from explicit `new_files` or event payloads."""
    source: Any = None
    if new_files is not None:
        source = new_files
    else:
        ev = event if isinstance(event, dict) else {}
        produced = ev.get("produced_files")
        ev_new = ev.get("new_files")
        if isinstance(produced, (list, tuple)) and len(produced) > 0:
            source = produced
        elif isinstance(ev_new, (list, tuple)):
            source = ev_new
        elif isinstance(produced, (list, tuple)):
            source = produced

    if not isinstance(source, (list, tuple)):
        return []

    valid: list[dict[str, Any] | str] = []
    for item in source:
        if isinstance(item, str):
            stripped = item.strip()
            if stripped:
                valid.append(stripped)
        elif isinstance(item, dict):
            if any(str(v).strip() for v in item.values() if v is not None):
                valid.append(item)
    return valid


def _clean_single_file_name(raw_name: Any) -> str:
    """Sanitize a file `name` field for safe display on a direct-send button."""
    if not isinstance(raw_name, str):
        return ""
    s = _CONTROL_CHAR_KEEP_NL_RE.sub(" ", raw_name)
    s = _UNICODE_NL_RE.sub(" ", s)
    s = _HORIZ_WS_RE.sub(" ", s).strip()
    if not s:
        return ""
    if "/" in s or "\\" in s:
        parts = [p.strip() for p in s.replace("\\", "/").split("/") if p.strip()]
        s = parts[-1] if parts else ""
    if not s or s in (".", ".."):
        return ""
    return s


def _get_single_sendable_file_name(valid_files: list[dict[str, Any] | str]) -> str:
    """Return filename iff `valid_files` has exactly 1 in-workspace dict file with non-empty `name`."""
    if len(valid_files) != 1:
        return ""
    only = valid_files[0]
    if not isinstance(only, dict):
        return ""
    if bool(only.get("outside_workspace")):
        return ""
    return _clean_single_file_name(only.get("name"))


def extract_single_sendable_file_entry(produced_files: Any) -> dict[str, Any] | None:
    """Return the single in-workspace sendable file dict iff `produced_files` yields a direct-send button."""
    if isinstance(produced_files, dict):
        valid_files = _extract_valid_files(produced_files)
    elif isinstance(produced_files, (list, tuple)):
        valid_files = _extract_valid_files({}, new_files=list(produced_files))
    else:
        return None
    if len(valid_files) != 1:
        return None
    only = valid_files[0]
    if not isinstance(only, dict):
        return None
    if bool(only.get("outside_workspace")):
        return None
    if not _clean_single_file_name(only.get("name")):
        return None
    if not str(only.get("path") or "").strip():
        return None
    return dict(only)


def _extract_file_extension(item: dict[str, Any] | str) -> str:
    raw = ""
    if isinstance(item, str):
        raw = item.strip()
    elif isinstance(item, dict):
        raw = str(item.get("name") or "").strip() or str(item.get("path") or "").strip()
    if not raw:
        return ""
    base = raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not base or "." not in base:
        return ""
    stem, _dot, ext = base.rpartition(".")
    if not stem or not ext:
        return ""
    return f".{ext.lower()}"


def _has_code_file(valid_files: list[dict[str, Any] | str]) -> bool:
    """Return True if at least one valid file has a recognized source-code extension."""
    for item in valid_files:
        if _extract_file_extension(item) in _CODE_FILE_EXTENSIONS:
            return True
    return False


def _count_valid_files(
    event: dict[str, Any],
    new_files: list[dict[str, Any]] | None = None,
) -> int:
    """Count valid non-empty file entries from explicit `new_files` or event payloads."""
    return len(_extract_valid_files(event, new_files=new_files))


def _contains_confirm_cue(tail_text: str) -> bool:
    if not tail_text:
        return False
    for pat in _CONFIRM_ZH_PATTERNS:
        if pat.search(tail_text):
            return True
    if _CONFIRM_EN_RE.search(tail_text):
        return True
    return False


def _has_strong_choice_cue(text: str) -> bool:
    low = text.lower()
    return any(cue in low for cue in _STRONG_CHOICE_CUES)


def _has_meaningful_question_cue(before_text: str, trailing_text: str) -> bool:
    """Check for `?`/`？` question cue while ignoring URLs, closing pleasantries, and pure confirms."""
    clean_before = _URL_RE.sub("", before_text)
    clean_trailing = _URL_RE.sub("", trailing_text)
    if "?" in clean_before or "？" in clean_before:
        return True
    if "?" in clean_trailing or "？" in clean_trailing:
        low_trail = clean_trailing.lower()
        if any(p in low_trail for p in _PLEASANTRY_QUESTION_CUES):
            return False
        if _contains_confirm_cue(clean_trailing) and not _CHOICE_HINT_IN_Q_RE.search(clean_trailing):
            return False
        return True
    return False


def _detect_tail_options(stripped_reply: str, *, is_waiting_state: bool = False) -> list[str]:
    """Extract 2..3 consecutive numbered options from the tail of a fence-stripped reply."""
    text = (stripped_reply or "").strip()
    if not text:
        return []

    # Inspect only the tail (~700 chars), avoiding cutting mid-line at the start
    cut_mid_line = len(text) > 700 and text[-701] != "\n"
    tail = text[-700:]
    raw_lines = tail.split("\n")
    start_scan_idx = 1 if (cut_mid_line and len(raw_lines) > 1) else 0

    # Each item: (line_idx, num, clean_label, raw_line_len, is_explicit_prefix)
    sequences: list[list[tuple[int, int, str, int, bool]]] = []
    current: list[tuple[int, int, str, int, bool]] = []

    for idx in range(start_scan_idx, len(raw_lines)):
        line = raw_lines[idx]
        m = _OPTION_LINE_RE.match(line)
        if m:
            explicit_num = m.group(1)
            paren_num = m.group(2)
            dot_num = m.group(3)
            zh_num = m.group(4)
            raw_label = m.group(5)
            num_str = explicit_num or paren_num or dot_num or zh_num
            if not num_str:
                continue
            num = int(num_str)
            clean_label = _clean_option_label(raw_label)
            if not clean_label:
                continue
            is_explicit = bool(explicit_num)
            raw_len = len(line.strip())

            if num == 1:
                if current:
                    sequences.append(current)
                current = [(idx, 1, clean_label, raw_len, is_explicit)]
            elif current and num == current[-1][1] + 1:
                prev_idx = current[-1][0]
                between = raw_lines[prev_idx + 1 : idx]
                non_blank_between = [b for b in between if b.strip()]
                has_heading = any(_HEADING_LINE_RE.match(b) for b in non_blank_between)
                if len(between) <= 3 and len(non_blank_between) <= 2 and not has_heading:
                    current.append((idx, num, clean_label, raw_len, is_explicit))
                else:
                    sequences.append(current)
                    current = []
            else:
                if current:
                    sequences.append(current)
                    current = []
        else:
            # Break active sequence on headings or long gap
            if current:
                if _HEADING_LINE_RE.match(line):
                    sequences.append(current)
                    current = []
                elif idx - current[-1][0] > 3:
                    sequences.append(current)
                    current = []

    if current:
        sequences.append(current)

    if not sequences:
        return []

    seq = sequences[-1]
    if not (2 <= len(seq) <= 3):
        return []

    first_idx = seq[0][0]
    last_idx = seq[-1][0]

    before_non_empty = [ln.strip() for ln in raw_lines[:first_idx] if ln.strip()]
    after_non_empty = [ln.strip() for ln in raw_lines[last_idx + 1 :] if ln.strip()]

    # Reject if substantial prose follows the numbered items (not tail options)
    trailing_text = "\n".join(after_non_empty)
    if len(after_non_empty) > 2 or len(trailing_text) > 160:
        return []

    before_context = "\n".join(before_non_empty[-4:])
    intro_context = "\n".join(before_non_empty[-2:]).lower()
    combined_cue_text = f"{before_context}\n{trailing_text}"

    all_explicit_opt = all(item[4] for item in seq)
    strong_choice = all_explicit_opt or _has_strong_choice_cue(combined_cue_text)
    question_cue = _has_meaningful_question_cue(before_context, trailing_text)

    # Guard against step-by-step logs & changelogs
    changelog_intro = any(cue in intro_context for cue in _CHANGELOG_INTRO_CUES)
    changelog_items = sum(1 for item in seq if _CHANGELOG_ITEM_PREFIX_RE.match(item[2]))
    looks_like_changelog = (not strong_choice) and (
        changelog_intro or changelog_items >= 2 or changelog_items == len(seq)
    )
    if looks_like_changelog:
        return []

    # Branch 1: Explicit choice or meaningful question cue
    if strong_choice or question_cue:
        return [item[2] for item in seq[:3]]

    # Branch 2: Compact tail lines (<= 80 chars each, no prose paragraphs after them,
    # and no multi-line prose blocks interleaved between items).
    # Require waiting-for-user status or an explicit actionable/next-step intro cue so
    # ordinary numbered summaries/conclusions on completed replies are never misclassified.
    if after_non_empty:
        return []
    if not (is_waiting_state or any(cue in intro_context for cue in _ACTIONABLE_NEXT_STEP_CUES)):
        return []
    for i in range(1, len(seq)):
        between = raw_lines[seq[i - 1][0] + 1 : seq[i][0]]
        if any(b.strip() for b in between):
            return []
    if all(item[3] <= 80 for item in seq):
        return [item[2] for item in seq[:3]]

    return []


def _is_status_waiting_state(ev: dict[str, Any]) -> bool:
    """Return True if event metadata (status/run_state/termination_reason) indicates waiting."""
    status_label = str(ev.get("status_label") or "").strip()
    termination_reason = str(ev.get("termination_reason") or "").strip().upper()
    run_state = str(ev.get("run_state") or "").strip()
    return bool(
        run_state == "RUN_STATE_WAITING_FOR_USER"
        or termination_reason in _WAITING_TERMINATION_REASONS
        or "等待确认" in status_label
        or "等待输入" in status_label
    )


def analyze_push_context(
    event: dict[str, Any],
    *,
    was_condensed: bool = False,
    new_files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Analyze a push event to detect contextual adaptive action signals.

    Returns a dictionary with keys:
      - `has_error`: bool
      - `awaiting_confirm`: bool
      - `detected_options`: list[str] (up to 3 option labels)
      - `new_files_count`: int
      - `has_adaptive_actions`: bool
    """
    _ = was_condensed  # Reserved in signature; does not alone activate adaptive buttons
    ev = event if isinstance(event, dict) else {}

    error_str = str(ev.get("error") or "").strip()
    status_label = str(ev.get("status_label") or "").strip()
    termination_reason = str(ev.get("termination_reason") or "").strip().upper()
    latest_reply = str(ev.get("latest_reply") or "")

    has_error = bool(
        error_str
        or any(kw in status_label for kw in _ERROR_STATUS_KEYWORDS)
        or termination_reason in _ERROR_TERMINATION_REASONS
    )

    stripped_reply = _strip_fenced_code_blocks(latest_reply).strip()
    tail_confirm = stripped_reply[-240:] if stripped_reply else ""

    is_waiting_state = _is_status_waiting_state(ev)

    awaiting_confirm = bool(
        is_waiting_state
        or _contains_confirm_cue(tail_confirm)
    )

    detected_options = _detect_tail_options(stripped_reply, is_waiting_state=is_waiting_state)
    new_files_count = _count_valid_files(ev, new_files=new_files)

    has_adaptive_actions = bool(
        has_error
        or awaiting_confirm
        or detected_options
        or new_files_count > 0
    )

    return {
        "has_error": has_error,
        "awaiting_confirm": awaiting_confirm,
        "detected_options": detected_options,
        "new_files_count": new_files_count,
        "has_adaptive_actions": has_adaptive_actions,
    }


def _is_effective_privacy(
    event: Any,
    cfg: dict[str, Any] | None = None,
    privacy_mode: bool = False,
) -> bool:
    """Resolve sticky effective privacy mode across explicit flag, cfg, and event markers."""
    ev = event if isinstance(event, dict) else {}
    c = cfg if isinstance(cfg, dict) else {}
    return bool(
        privacy_mode
        or c.get("privacy_mode", False)
        or ev.get("enqueued_privacy_mode", False)
        or ev.get("privacy_mode", False)
    )


def _extract_safe_sid(event: Any) -> str:
    """Extract and validate short conversation ID (`conv_id[:8].lower()`)."""
    if not isinstance(event, dict):
        return ""
    raw = event.get("conversation_id")
    if raw is None:
        return ""
    raw_str = raw if isinstance(raw, str) else str(raw)
    if "\n" in raw_str or "\r" in raw_str or "\x00" in raw_str:
        return ""
    conv_id = raw_str.strip(" ")
    if not conv_id:
        return ""
    head = conv_id[:8]
    if not head.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in head):
        return ""
    sid = head.lower()
    if not _SAFE_CONV_SID_RE.fullmatch(sid):
        return ""
    return sid


def _build_classic_buttons(sid: str, *, was_condensed: bool = False) -> list[dict[str, Any]]:
    return [
        {
            "text": "展开全文",
            "style": 1 if was_condensed else 2,
            "key": encode_card_action("conv_full", sid),
        },
        {"text": "对话记录", "style": 2, "key": encode_card_action("conv_detail", sid)},
        {"text": "关联文件", "style": 2, "key": encode_card_action("conv_files", sid)},
        {"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", sid)},
    ]


def _build_compact_classic_buttons(sid: str, *, was_condensed: bool = False) -> list[dict[str, Any]]:
    btns: list[dict[str, Any]] = []
    if was_condensed:
        btns.append(
            {
                "text": "展开全文",
                "style": 1,
                "key": encode_card_action("conv_full", sid),
            }
        )
    btns.append({"text": "查看文件", "style": 2, "key": encode_card_action("conv_files", sid)})
    btns.append({"text": "切到此对话", "style": 2, "key": encode_card_action("conv_use", sid)})
    return btns


def build_adaptive_push_buttons(
    event: dict[str, Any],
    *,
    was_condensed: bool = False,
    privacy_mode: bool = False,
    adaptive: bool = True,
    new_files: list[dict[str, Any]] | None = None,
    allow_reply_signals: bool = True,
    allow_option_buttons: bool = True,
    compact: bool = False,
) -> list[dict[str, Any]]:
    """Build push action buttons with optional context-adaptive prioritization.

    Enforces strict zero-leakage in `privacy_mode=True` and preserves the exact
    classic 4 buttons when `adaptive=False` or no adaptive signal is active.
    Optional keyword-only flags:
    - `allow_reply_signals=False`: suppress reply-derived `opt1..3` and reply-cued
      `继续执行` while retaining status-based `排查修复` / `RUN_STATE_WAITING_FOR_USER`
      and `新产物(N)`.
    - `allow_option_buttons=False`: skip `选1`/`选2`/`选3` and promote `展开全文`
      as primary `style=1` when condensed or options were hidden.
    - `compact=True`: UX 1 streamlined mode (2–4 highest-signal buttons, omitting
      low-frequency `对话记录` / `进行中任务`).
    """
    sid = _extract_safe_sid(event)
    if not sid:
        return []

    if _is_effective_privacy(event, privacy_mode=privacy_mode):
        return [
            {
                "text": "查看详情",
                "style": 1,
                "key": encode_card_action("conv_detail", sid),
            }
        ]

    if not adaptive or not _HEX_SID_RE.fullmatch(sid):
        if compact:
            return _build_compact_classic_buttons(sid, was_condensed=was_condensed)
        return _build_classic_buttons(sid, was_condensed=was_condensed)

    ev = event if isinstance(event, dict) else {}
    ctx = analyze_push_context(ev, was_condensed=was_condensed, new_files=new_files)
    valid_files = _extract_valid_files(ev, new_files=new_files)
    single_sendable_name = _get_single_sendable_file_name(valid_files)
    has_code_changes = _has_code_file(valid_files)

    has_error = bool(ctx["has_error"])
    raw_detected_options = list(ctx["detected_options"]) if allow_reply_signals else []
    options_suppressed = bool(raw_detected_options and not allow_option_buttons)
    detected_options = raw_detected_options if allow_option_buttons else []
    if allow_reply_signals:
        awaiting_confirm = bool(ctx["awaiting_confirm"]) and not options_suppressed
    else:
        awaiting_confirm = _is_status_waiting_state(ev)
    new_files_count = int(ctx["new_files_count"])

    promote_full = bool(was_condensed or options_suppressed)
    has_eff_actions = bool(
        has_error
        or detected_options
        or options_suppressed
        or awaiting_confirm
        or new_files_count > 0
    )

    if not has_eff_actions:
        if compact:
            return _build_compact_classic_buttons(sid, was_condensed=promote_full)
        return _build_classic_buttons(sid, was_condensed=promote_full)

    max_btns = 4 if compact else MAX_BUTTONS
    buttons: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    def _add_btn(text: str, style: int, key: str) -> None:
        if len(buttons) >= max_btns or not key or key in seen_keys:
            return
        seen_keys.add(key)
        buttons.append(
            {
                "text": clamp_button_text(text, MAX_BUTTON_TEXT_CHARS),
                "style": style,
                "key": key,
            }
        )

    # Priority 1: Error troubleshooting
    if has_error:
        _add_btn("排查修复", 1, encode_card_action("push_act", f"fix:{sid}"))

    # Priority 2: Tail numbered options (up to 3, with concise option keywords), or view-full when suppressed
    if detected_options:
        for idx in range(1, min(3, len(detected_options)) + 1):
            style = 1 if (idx == 1 and not has_error) else 2
            opt_label = _format_option_button_text(idx, detected_options[idx - 1])
            _add_btn(opt_label, style, encode_card_action("push_act", f"opt{idx}:{sid}"))
    elif options_suppressed:
        style = 1 if not has_error else 2
        _add_btn("展开全文", style, encode_card_action("conv_full", sid))
    # Priority 3: Confirmation continuation
    elif awaiting_confirm:
        style = 1 if not has_error else 2
        _add_btn("继续执行", style, encode_card_action("push_act", f"cont:{sid}"))

    # Priority 4: Newly produced files shortcut (1-tap direct send for a single in-workspace file)
    has_newfiles_btn = False
    if new_files_count > 0:
        before_len = len(buttons)
        if single_sendable_name:
            _add_btn(
                clamp_button_text(f"📎发{single_sendable_name}", MAX_BUTTON_TEXT_CHARS),
                2,
                encode_card_action("send_newfile", sid),
            )
        else:
            _add_btn(
                clamp_button_text(f"新产物({new_files_count})", MAX_BUTTON_TEXT_CHARS),
                2,
                encode_card_action("push_act", f"newfiles:{sid}"),
            )
        has_newfiles_btn = len(buttons) > before_len

    # Priority 5: Fill remaining slots with essential navigation
    has_primary = any(b["style"] == 1 for b in buttons)
    full_style = 1 if (promote_full and not has_primary) else 2

    if compact:
        if promote_full:
            _add_btn("展开全文", full_style, encode_card_action("conv_full", sid))
        if not has_newfiles_btn:
            _add_btn("查看文件", 2, encode_card_action("conv_files", sid))
        _add_btn("切到此对话", 2, encode_card_action("conv_use", sid))
    else:
        _add_btn("展开全文", full_style, encode_card_action("conv_full", sid))
        _add_btn("对话记录", 2, encode_card_action("conv_detail", sid))
        if not has_newfiles_btn:
            _add_btn("关联文件", 2, encode_card_action("conv_files", sid))
        _add_btn("切到此对话", 2, encode_card_action("conv_use", sid))

    # Priority 6: Code-change adaptive button in remaining spare slot (never displaces core buttons)
    if has_code_changes and not has_error and not raw_detected_options:
        _add_btn("看改动", 2, encode_card_action("push_act", f"show_diff:{sid}"))

    return buttons


def can_use_single_bubble_push(
    event: dict[str, Any],
    cfg: dict[str, Any],
    *,
    message: str = "",
) -> bool:
    """Return True if a push notification can be delivered as a single-bubble card."""
    _ = message  # Reserved for caller context; long full replies checked via latest_reply
    if not isinstance(cfg, dict) or not isinstance(event, dict):
        return False
    if not bool(cfg.get("wecom_bot_single_bubble_push", False)):
        return False
    if not bool(cfg.get("wecom_bot_interactive_cards", True)):
        return False
    if not _extract_safe_sid(event):
        return False
    if str(event.get("event_name") or "").strip() == "Test":
        return False

    if _is_effective_privacy(event, cfg=cfg):
        return True

    digest_mode = str(cfg.get("reply_digest_mode") or "summary").strip().lower()
    latest_reply = str(event.get("latest_reply") or "")
    if digest_mode == "full":
        body_text = latest_reply if latest_reply.strip() else str(event.get("error") or "")
        if body_text.strip():
            _clamped, was_cut = _clamp_text_multiline_with_flag(
                body_text,
                max_chars=MAX_QUOTE_TEXT_CHARS,
                max_lines=MAX_QUOTE_LINES,
            )
            if was_cut:
                return False

    return True


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def build_single_bubble_push_card(
    event: dict[str, Any],
    *,
    cfg: dict[str, Any] | None = None,
    was_condensed: bool | None = None,
    adaptive: bool = True,
    new_files: list[dict[str, Any]] | None = None,
    compact: bool = False,
) -> dict[str, Any] | None:
    """Build a unified single-bubble WeCom `button_interaction` push card.

    Merges status header, key metadata (`horizontal_content_list`), reply digest
    (`quote_area`), and adaptive action buttons (`button_list`) into one card
    while strictly matching `resolve_visible_event_fields` privacy/visibility rules.
    Guarantees that `选1`/`选2`/`选3` buttons are never rendered unless all
    selectable options visibly appear in `quote_area`.
    """
    sid = _extract_safe_sid(event)
    if not sid:
        return None

    eff_cfg = dict(cfg) if isinstance(cfg, dict) else {}
    if _is_effective_privacy(event, cfg=eff_cfg):
        eff_cfg["privacy_mode"] = True
    vis = resolve_visible_event_fields(event, eff_cfg)
    status_label = vis["status_label"]

    if vis["privacy_mode"]:
        priv_buttons = build_adaptive_push_buttons(
            event,
            was_condensed=False,
            privacy_mode=True,
            adaptive=False,
        )
        if not priv_buttons:
            return None
        return _build_button_card(
            title=clamp_text(f"🔒 {status_label}", MAX_TITLE_CHARS),
            desc=f"会话 #{sid}",
            sub_title="已开启隐私模式，项目与正文已隐藏",
            horizontal_items=[
                {"keyname": "状态", "value": status_label},
                {"keyname": "会话", "value": f"#{sid}"},
            ],
            buttons=priv_buttons,
            task_prefix="push",
            source=DEFAULT_SOURCE,
        )

    include_ws = bool(vis["include_workspace"])
    include_task = bool(vis["include_task_desc"])
    include_reply = bool(
        eff_cfg.get("include_latest_reply", eff_cfg.get("include_reply", True))
    )
    include_model = bool(eff_cfg.get("include_model", False))

    ws_name = str(vis["workspace_name"] or "").strip()
    conv_title = str(vis["conversation_title"] or "").strip() or "当前对话"
    event_name = str(event.get("event_name") or "Stop").strip()
    icon = get_status_icon(status_label, event_name)
    raw_prefix = str(eff_cfg.get("title_prefix") or "").strip()
    prefix = f"{raw_prefix} " if raw_prefix else ""

    title = clamp_text(f"{icon} {prefix}{status_label}", MAX_TITLE_CHARS)
    suffix = f" · #{sid}"
    title_budget = max(4, MAX_DESC_CHARS - len(suffix))
    clean_conv_title = clamp_text(conv_title, title_budget) or "当前对话"
    desc = f"{clean_conv_title}{suffix}"

    sub_title = ""
    if include_task:
        raw_task = str(event.get("task_desc") or "").strip()
        first_task_line = (raw_task.splitlines() or [""])[0].strip()
        if (
            first_task_line
            and first_task_line != "（无任务描述）"
            and first_task_line != conv_title
        ):
            sub_title = clamp_text(first_task_line, MAX_SUB_TITLE_CHARS)

    ctx = analyze_push_context(event, new_files=new_files)
    detected_options = list(ctx["detected_options"][:3])
    new_files_count = int(ctx["new_files_count"])

    # Reply digest for quote_area
    digest_mode = str(eff_cfg.get("reply_digest_mode") or "summary").strip().lower()
    if digest_mode not in ("summary", "brief", "full"):
        digest_mode = "summary"
    cfg_max_reply = _safe_int(eff_cfg.get("max_reply_chars", 400), 400)
    quote_max = min(cfg_max_reply, MAX_QUOTE_TEXT_CHARS) if cfg_max_reply > 0 else MAX_QUOTE_TEXT_CHARS

    digest_text = ""
    digest_condensed = False
    orig_len = 0
    quote_text = ""
    multiline_cut = False
    option_quote_used = False
    option_quote_condensed = False

    if include_reply:
        reply_src = str(event.get("latest_reply") or "").strip()
        if not reply_src and str(event.get("error") or "").strip():
            reply_src = f"错误信息：{str(event.get('error') or '').strip()}"
        if reply_src:
            digest_text, digest_condensed, orig_len = build_reply_digest(
                reply_src,
                max_chars=quote_max,
                mode=digest_mode,
            )
            if digest_text:
                quote_text, multiline_cut = _clamp_text_multiline_with_flag(
                    digest_text,
                    max_chars=quote_max,
                    max_lines=MAX_QUOTE_LINES,
                )
            # Option-preserving composition: keep ALL detected options visible within quote_area
            if detected_options and not options_visible_in_text(quote_text, detected_options):
                opt_quote, opt_cut = _compose_option_preserving_quote(
                    reply_src,
                    detected_options,
                    max_chars=quote_max,
                    max_lines=MAX_QUOTE_LINES,
                )
                if opt_quote and (
                    options_visible_in_text(opt_quote, detected_options) or not quote_text
                ):
                    quote_text = opt_quote
                    option_quote_used = True
                    option_quote_condensed = bool(opt_cut or (len(opt_quote) < orig_len))

    base_condensed = (
        bool(event.get("reply_was_condensed", False))
        if was_condensed is None
        else bool(was_condensed)
    )
    was_condensed_eff = bool(
        base_condensed or digest_condensed or multiline_cut or option_quote_condensed
    )

    # Hard invariant: never allow `选1..3` unless reply is included AND all options are visible
    allow_reply_signals = bool(include_reply)
    allow_option_buttons = bool(
        include_reply
        and (
            not detected_options
            or options_visible_in_text(quote_text, detected_options)
        )
    )

    # Horizontal metadata list (up to 4 clean items)
    hitems: list[tuple[str, str]] = []
    if include_ws and ws_name:
        hitems.append(("项目", ws_name))

    suppress_slot = bool(event.get("suppress_global_slot", False))
    slot_num = 0 if suppress_slot else _safe_int(event.get("conv_slot"), 0)
    session_val = f"[{slot_num}] #{sid}" if slot_num > 0 else f"#{sid}"
    hitems.append(("会话", session_val))

    if not compact:
        ts = str(event.get("timestamp") or "").strip()
        short_ts = ts[5:16] if len(ts) >= 16 else ts
        if short_ts:
            hitems.append(("时间", short_ts))

    if new_files_count > 0:
        hitems.append(("新产物", f"{new_files_count} 个"))

    model_name = str(event.get("model") or "").strip()
    if include_model and model_name:
        hitems.append(("模型", model_name))

    hitems = hitems[:4]

    buttons = build_adaptive_push_buttons(
        event,
        was_condensed=was_condensed_eff,
        privacy_mode=False,
        adaptive=adaptive,
        new_files=new_files,
        allow_reply_signals=allow_reply_signals,
        allow_option_buttons=allow_option_buttons,
        compact=compact,
    )
    if not buttons:
        return None

    card = _build_button_card(
        title=title,
        desc=desc,
        sub_title=sub_title,
        horizontal_items=hitems,
        buttons=buttons,
        task_prefix="push",
        source=DEFAULT_SOURCE,
    )

    if quote_text:
        if option_quote_used:
            q_title = f"待选方案（原文 {orig_len} 字）" if (was_condensed_eff and orig_len > 0) else "待选方案"
        elif ctx["has_error"]:
            q_title = f"错误摘要（原文 {orig_len} 字）" if (was_condensed_eff and orig_len > 0) else "错误详情"
        elif detected_options:
            q_title = f"待选方案（原文 {orig_len} 字）" if (was_condensed_eff and orig_len > 0) else "待选方案"
        elif ctx["awaiting_confirm"]:
            q_title = f"等待确认（原文 {orig_len} 字）" if (was_condensed_eff and orig_len > 0) else "等待确认"
        else:
            q_title = f"回复摘要（原文 {orig_len} 字）" if (was_condensed_eff and orig_len > 0) else "回复内容"

        card["quote_area"] = {
            "type": 0,
            "title": clamp_text(q_title, MAX_QUOTE_TITLE_CHARS),
            "quote_text": quote_text,
        }

    return card


def _parse_push_action_arg(arg: Any) -> tuple[str, str]:
    """Strictly parse `{verb}:{sid}` where `sid` matches `\\A[0-9a-f]{6,16}\\Z`."""
    if not isinstance(arg, str) or not arg.isascii():
        return ("", "")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in arg):
        return ("", "")
    cleaned = arg.strip(" ").lower()
    if not cleaned:
        return ("", "")
    m = _PUSH_ACTION_ARG_RE.fullmatch(cleaned)
    if not m:
        return ("", "")
    verb, sid = m.group(1), m.group(2)
    if verb not in _VALID_PUSH_VERBS:
        return ("", "")
    return (verb, sid)


def resolve_push_action_command(arg: str) -> tuple[str, str]:
    """Resolve a `push_act` callback argument `{verb}:{sid}` into `(command, toast)`."""
    verb, sid = _parse_push_action_arg(arg)
    if not verb or not sid:
        return ("", "操作参数无效")

    if verb == "fix":
        return (
            f"#{sid} 请分析刚才的报错原因并直接排查修复，修复后验证结果",
            "已触发：排查修复",
        )
    if verb == "cont":
        return (
            f"#{sid} 确认，请按当前方案继续执行",
            "已触发：继续执行",
        )
    if verb in ("opt1", "opt2", "opt3"):
        n = verb[-1]
        return (
            f"#{sid} 我选择第 {n} 项，请按此方案继续执行",
            f"已选：第{n}项",
        )
    if verb == "newfiles":
        return (
            f"#{sid} 文件",
            "已点：查看新产物",
        )
    if verb == "show_diff":
        return (
            f"#{sid} 请总结本次代码改动的关键 diff 与影响范围",
            "已触发：看改动",
        )
    return ("", "操作参数无效")


def is_oneshot_push_action(arg: str) -> bool:
    """Return True for state-changing dispatch actions (`fix`/`cont`/`opt1..3`/`show_diff`), False otherwise."""
    verb, sid = _parse_push_action_arg(arg)
    if not verb or not sid:
        return False
    return verb in _ONESHOT_PUSH_VERBS
